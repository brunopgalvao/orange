//! The trie itself: canonical shape, incremental updates, proof generation,
//! and nodes loaded on demand from a [`NodeSource`] for a trie kept on disk.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::proof::{Proof, Terminal};
use crate::{BRANCH_TAG, EMPTY, Hash, HashFn, LEAF_TAG, NODE_LEN, bit, branch_hash, leaf_hash};

/// Where a trie opened from a root finds the nodes it has not loaded: a store
/// that keeps every node under its *place*, a number the store gave it when
/// it wrote it (spec 22 §3.1). A trie built in memory needs none.
pub trait NodeSource {
    /// The node kept at `at`, whose hash its parent or root row says is
    /// `hash`, if the source holds it. The trie checks the hash itself.
    fn node(&self, hash: &Hash, at: u64) -> Option<Stored>;
}

/// A node as a source keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stored {
    /// Its preimage (spec 10 §4): `0x00 ‖ path ‖ value_hash` for a leaf,
    /// `0x01 ‖ left ‖ right` for a branch.
    pub preimage: [u8; NODE_LEN],
    /// The places of a branch's left and right child, 0 for an empty one;
    /// both 0 for a leaf.
    pub children: (u64, u64),
}

/// One entry: its path, its value hash and the leaf hash of the two.
#[derive(Debug)]
struct Leaf {
    path: Hash,
    value_hash: Hash,
    hash: Hash,
    /// Where the source keeps the node; 0 for one it does not hold yet. Set
    /// through a shared trie once a store has laid the node out, so atomic;
    /// it orders nothing else.
    at: AtomicU64,
}

/// A subtree with at least two entries, and its cached hash.
#[derive(Debug)]
struct Branch {
    left: Node,
    right: Node,
    hash: Hash,
    /// As a leaf's.
    at: AtomicU64,
}

impl Clone for Branch {
    fn clone(&self) -> Branch {
        Branch {
            left: self.left.clone(),
            right: self.right.clone(),
            hash: self.hash,
            at: AtomicU64::new(self.at.load(Relaxed)),
        }
    }
}

impl Branch {
    /// Takes up what an update did to its children: another hash, and so
    /// another node, which no source holds.
    fn rehash(&mut self, hash: HashFn) {
        self.hash = branch_hash(hash, &self.left.hash(), &self.right.hash());
        *self.at.get_mut() = 0;
    }
}

/// A subtree. Children are shared, so cloning a trie is O(1) and an update
/// to a clone copies only the nodes on the updated path. A `Stub` is a node
/// the trie has not loaded from its source yet: its hash and its place are
/// known, its contents are read when a path first passes through it.
#[derive(Debug, Clone)]
enum Node {
    Empty,
    Leaf(Arc<Leaf>),
    Branch(Arc<Branch>),
    Stub(Hash, u64),
}

impl Node {
    fn hash(&self) -> Hash {
        match self {
            Node::Empty => EMPTY,
            Node::Leaf(leaf) => leaf.hash,
            Node::Branch(branch) => branch.hash,
            Node::Stub(hash, _) => *hash,
        }
    }

    fn branch(left: Node, right: Node, hash: HashFn) -> Node {
        let digest = branch_hash(hash, &left.hash(), &right.hash());
        Node::Branch(Arc::new(Branch {
            left,
            right,
            hash: digest,
            at: AtomicU64::new(0),
        }))
    }

    /// Where the source keeps the node; 0 for one it does not hold and for
    /// an empty subtree, which is no node.
    fn at(&self) -> u64 {
        match self {
            Node::Empty => 0,
            Node::Leaf(leaf) => leaf.at.load(Relaxed),
            Node::Branch(branch) => branch.at.load(Relaxed),
            Node::Stub(_, at) => *at,
        }
    }

    /// The node's preimage (spec 10 §4), for a loaded leaf or branch.
    fn preimage(&self) -> Option<[u8; NODE_LEN]> {
        let mut out = [0u8; NODE_LEN];
        let (tag, a, b) = match self {
            Node::Leaf(leaf) => (LEAF_TAG, leaf.path, leaf.value_hash),
            Node::Branch(branch) => (BRANCH_TAG, branch.left.hash(), branch.right.hash()),
            Node::Empty | Node::Stub(..) => return None,
        };
        out[0] = tag;
        out[1..33].copy_from_slice(&a);
        out[33..].copy_from_slice(&b);
        Some(out)
    }
}

/// A child named by its hash and place in a stored branch: empty, or a stub to load.
fn child(hash: Hash, at: u64) -> Node {
    if hash == EMPTY {
        Node::Empty
    } else {
        Node::Stub(hash, at)
    }
}

/// The hash function and the source of unloaded nodes, as every update
/// needs them.
#[derive(Clone, Copy)]
struct Ctx<'a> {
    hash: HashFn,
    source: Option<&'a dyn NodeSource>,
}

impl Ctx<'_> {
    /// The node kept at `at` whose hash is `hash`, from the source.
    ///
    /// # Panics
    /// If the source holds no such node there: a store that lost a node of a root it
    /// still serves is corrupt, and nothing here can repair it.
    fn load(&self, hash: &Hash, at: u64) -> Node {
        let stored = self.source.and_then(|s| s.node(hash, at));
        decode(self.hash, hash, at, stored).expect("a trie node its source holds")
    }
}

/// The node `stored` at `at`, if it is the one whose hash is `hash`.
fn decode(hasher: HashFn, hash: &Hash, at: u64, stored: Option<Stored>) -> Option<Node> {
    let stored = stored.filter(|s| hasher(&s.preimage) == *hash)?;
    let bytes = &stored.preimage;
    let (a, b) = crate::node_halves(bytes);
    match bytes[0] {
        LEAF_TAG => Some(Node::Leaf(Arc::new(Leaf {
            path: a,
            value_hash: b,
            hash: *hash,
            at: AtomicU64::new(at),
        }))),
        BRANCH_TAG => Some(Node::Branch(Arc::new(Branch {
            left: child(a, stored.children.0),
            right: child(b, stored.children.1),
            hash: *hash,
            at: AtomicU64::new(at),
        }))),
        _ => None,
    }
}

/// Replaces a stub with the node it names, so that the update below it can
/// proceed in memory.
fn resolve(node: &mut Node, ctx: Ctx<'_>) {
    if let Node::Stub(hash, at) = node {
        *node = ctx.load(hash, *at);
    }
}

/// What an insert did.
enum Edit {
    /// The key held this value already.
    Unchanged,
    /// The key held another value.
    Replaced,
    /// The key was absent.
    Added,
}

/// Inserts `leaf` into the subtree `node` at `depth`, whose entries all share
/// the leaf's first `depth` path bits, rehashing the nodes it passes.
fn insert(node: &mut Node, depth: usize, leaf: Arc<Leaf>, ctx: Ctx<'_>) -> Edit {
    match node {
        Node::Empty => {
            *node = Node::Leaf(leaf);
            Edit::Added
        }
        Node::Leaf(existing) if existing.path == leaf.path => {
            if existing.value_hash == leaf.value_hash {
                Edit::Unchanged
            } else {
                *node = Node::Leaf(leaf);
                Edit::Replaced
            }
        }
        Node::Leaf(existing) => {
            *node = split(Arc::clone(existing), leaf, depth, ctx.hash);
            Edit::Added
        }
        Node::Branch(branch) => {
            let branch = Arc::make_mut(branch);
            let child = if bit(&leaf.path, depth) {
                &mut branch.right
            } else {
                &mut branch.left
            };
            let edit = insert(child, depth + 1, leaf, ctx);
            if !matches!(edit, Edit::Unchanged) {
                branch.rehash(ctx.hash);
            }
            edit
        }
        // A subtree not loaded yet: load it, then go on as if it had been.
        Node::Stub(hash, at) => {
            let (hash, at) = (*hash, *at);
            *node = ctx.load(&hash, at);
            insert(node, depth, leaf, ctx)
        }
    }
}

/// The subtree at `depth` holding exactly the two leaves `a` and `b`, whose
/// paths differ but agree on their first `depth` bits: a branch where they
/// first differ, under one branch with an empty side per shared bit.
fn split(a: Arc<Leaf>, b: Arc<Leaf>, depth: usize, hash: HashFn) -> Node {
    let (a_right, b_right) = (bit(&a.path, depth), bit(&b.path, depth));
    let (left, right) = if a_right == b_right {
        let below = split(a, b, depth + 1, hash);
        if a_right {
            (Node::Empty, below)
        } else {
            (below, Node::Empty)
        }
    } else if a_right {
        (Node::Leaf(b), Node::Leaf(a))
    } else {
        (Node::Leaf(a), Node::Leaf(b))
    };
    Node::branch(left, right, hash)
}

/// Removes the entry at `path` from the subtree `node` at `depth`; returns
/// whether it was there. A branch left with one leaf and an empty side
/// becomes that leaf, which then rises as far as its new siblings allow.
fn remove(node: &mut Node, depth: usize, path: &Hash, ctx: Ctx<'_>) -> bool {
    match node {
        Node::Empty => false,
        Node::Leaf(leaf) => {
            if leaf.path != *path {
                return false;
            }
            *node = Node::Empty;
            true
        }
        Node::Branch(branch) => {
            let branch = Arc::make_mut(branch);
            let right = bit(path, depth);
            let (child, other) = if right {
                (&mut branch.right, &mut branch.left)
            } else {
                (&mut branch.left, &mut branch.right)
            };
            if !remove(child, depth + 1, path, ctx) {
                return false;
            }
            // Whether the other side is a leaf that must rise is only known
            // once it is loaded.
            if matches!(child, Node::Empty) {
                resolve(other, ctx);
            }
            let lone = match (&branch.left, &branch.right) {
                (Node::Leaf(leaf), Node::Empty) | (Node::Empty, Node::Leaf(leaf)) => {
                    Some(Arc::clone(leaf))
                }
                _ => None,
            };
            match lone {
                Some(leaf) => *node = Node::Leaf(leaf),
                None => {
                    branch.rehash(ctx.hash);
                }
            }
            true
        }
        // A subtree not loaded yet: load it, then go on as if it had been.
        Node::Stub(hash, at) => {
            let (hash, at) = (*hash, *at);
            *node = ctx.load(&hash, at);
            remove(node, depth, path, ctx)
        }
    }
}

/// A binary Merkle trie over `(key, value)` entries (spec 10).
///
/// Cloning is O(1): the clone shares every node, and later updates to
/// either copy only the nodes on their paths. A host uses this to compute
/// the root of committed state plus pending writes without touching the
/// committed trie. A trie opened from a root with [`Trie::from_root`] loads
/// the nodes a path needs from its [`NodeSource`] as updates and proofs
/// reach them, and keeps the ones updates passed.
#[derive(Clone)]
pub struct Trie {
    root: Node,
    len: usize,
    hash: HashFn,
    source: Option<Arc<dyn NodeSource>>,
}

impl fmt::Debug for Trie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Trie")
            .field("root", &self.root)
            .field("len", &self.len)
            .field("lazy", &self.source.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "keccak")]
impl Default for Trie {
    fn default() -> Trie {
        Trie::new()
    }
}

/// A node of a trie that its source does not hold yet, as [`Trie::fresh`]
/// lists them.
#[derive(Debug, Clone)]
pub struct Fresh {
    node: Node,
    depth: usize,
}

impl Fresh {
    /// How many branches lie above it.
    #[must_use]
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Whether it is a leaf.
    #[must_use]
    pub fn is_leaf(&self) -> bool {
        matches!(self.node, Node::Leaf(_))
    }

    /// Says where the source keeps it from now on, in every trie that shares
    /// it; 0 takes that back.
    pub fn place(&self, at: u64) {
        if let Node::Leaf(leaf) = &self.node {
            leaf.at.store(at, Relaxed);
        } else if let Node::Branch(branch) = &self.node {
            branch.at.store(at, Relaxed);
        }
    }

    /// Where it was placed.
    #[must_use]
    pub fn at(&self) -> u64 {
        self.node.at()
    }

    /// What the source is to keep, once its children are placed.
    ///
    /// # Panics
    /// Never: [`Trie::fresh`] lists loaded nodes.
    #[must_use]
    pub fn stored(&self) -> Stored {
        Stored {
            preimage: self.node.preimage().expect("a loaded node"),
            children: match &self.node {
                Node::Branch(b) => (b.left.at(), b.right.at()),
                _ => (0, 0),
            },
        }
    }
}

/// The places of the nodes of the subtree `node`, but the one at `kept`.
fn places(node: &Node, kept: u64, ctx: Ctx<'_>, out: &mut Vec<u64>) {
    let mut node = node.clone();
    let at = node.at();
    if at != 0 {
        if at == kept {
            return;
        }
        out.push(at);
    }
    resolve(&mut node, ctx);
    if let Node::Branch(b) = &node {
        places(&b.left, kept, ctx, out);
        places(&b.right, kept, ctx, out);
    }
}

/// Whether the node at `at` lies on `path` in the subtree `node` at `depth`.
fn holds(node: &Node, mut depth: usize, path: &Hash, at: u64, ctx: Ctx<'_>) -> bool {
    let mut node = node.clone();
    while node.at() != at {
        resolve(&mut node, ctx);
        let Node::Branch(b) = &node else {
            return false;
        };
        let next = if bit(path, depth) { &b.right } else { &b.left };
        node = next.clone();
        depth += 1;
    }
    true
}

/// The places the subtree `old` has and `new`, at the same position of a trie
/// that updates made from `old`'s, has not. Updates move leaves only: down
/// when a neighbour comes, up when the last one goes.
fn gone(old: &Node, new: &Node, depth: usize, ctx: Ctx<'_>, out: &mut Vec<u64>) {
    let at = old.at();
    if at != 0 && at == new.at() {
        return;
    }
    let (mut old, mut new) = (old.clone(), new.clone());
    resolve(&mut old, ctx);
    resolve(&mut new, ctx);
    match (&old, &new) {
        (Node::Empty, _) => {}
        (Node::Branch(a), Node::Branch(b)) => {
            if at != 0 {
                out.push(at);
            }
            gone(&a.left, &b.left, depth + 1, ctx, out);
            gone(&a.right, &b.right, depth + 1, ctx, out);
        }
        // The leaf may have sunk below the new branch, along its path.
        (Node::Leaf(leaf), Node::Branch(_)) => {
            if at != 0 && !holds(&new, depth, &leaf.path, at, ctx) {
                out.push(at);
            }
        }
        // The new leaf, if any, may have risen out of the old branch.
        _ => places(&old, new.at(), ctx, out),
    }
}

impl Trie {
    /// An empty trie hashing with `keccak256`.
    #[cfg(feature = "keccak")]
    #[must_use]
    pub fn new() -> Trie {
        Trie::with_hasher(crate::keccak256)
    }

    /// An empty trie hashing with `hash`, which must be `keccak256` for the
    /// roots of spec 10.
    #[must_use]
    pub fn with_hasher(hash: HashFn) -> Trie {
        Trie {
            root: Node::Empty,
            len: 0,
            hash,
            source: None,
        }
    }

    /// The trie whose root is `root`, kept at `at`, and whose nodes `source`
    /// holds, with `len` entries: nothing is read until a path needs it. An
    /// [`EMPTY`] root is the empty trie.
    #[must_use]
    pub fn from_root(
        root: Hash,
        at: u64,
        len: usize,
        hash: HashFn,
        source: Arc<dyn NodeSource>,
    ) -> Trie {
        Trie {
            root: child(root, at),
            len,
            hash,
            source: Some(source),
        }
    }

    fn ctx(&self) -> Ctx<'_> {
        Ctx {
            hash: self.hash,
            source: self.source.as_deref(),
        }
    }

    /// The hash function.
    #[must_use]
    pub fn hasher(&self) -> HashFn {
        self.hash
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the trie has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The root hash; [`crate::EMPTY`] for an empty trie.
    #[must_use]
    pub fn root(&self) -> Hash {
        self.root.hash()
    }

    /// Sets `key` to `value`.
    pub fn insert(&mut self, key: &[u8], value: &[u8]) {
        let (path, value_hash) = ((self.hash)(key), (self.hash)(value));
        self.insert_hashed(path, value_hash);
    }

    /// Sets the entry at `path` to `value_hash`, both already hashed.
    pub fn insert_hashed(&mut self, path: Hash, value_hash: Hash) {
        let leaf = Arc::new(Leaf {
            path,
            value_hash,
            hash: leaf_hash(self.hash, &path, &value_hash),
            at: AtomicU64::new(0),
        });
        let ctx = Ctx {
            hash: self.hash,
            source: self.source.as_deref(),
        };
        if matches!(insert(&mut self.root, 0, leaf, ctx), Edit::Added) {
            self.len += 1;
        }
    }

    /// Removes `key`; returns whether it was present.
    pub fn remove(&mut self, key: &[u8]) -> bool {
        let path = (self.hash)(key);
        self.remove_hashed(&path)
    }

    /// Removes the entry at `path`; returns whether it was present.
    pub fn remove_hashed(&mut self, path: &Hash) -> bool {
        let ctx = Ctx {
            hash: self.hash,
            source: self.source.as_deref(),
        };
        let removed = remove(&mut self.root, 0, path, ctx);
        if removed {
            self.len -= 1;
        }
        removed
    }

    /// The value hash stored for `key`, if present.
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<Hash> {
        let path = (self.hash)(key);
        match self.prove_hashed(&path).terminal {
            Terminal::Leaf {
                path: found,
                value_hash,
            } if found == path => Some(value_hash),
            _ => None,
        }
    }

    /// The proof for `key` against [`Trie::root`]: of its value hash if
    /// present, of its absence otherwise.
    #[must_use]
    pub fn prove(&self, key: &[u8]) -> Proof {
        let path = (self.hash)(key);
        self.prove_hashed(&path)
    }

    /// The proof for the entry at `path` (spec 10 §5.2). Nodes the trie has
    /// not loaded are read from its source for the proof and not kept.
    #[must_use]
    pub fn prove_hashed(&self, path: &Hash) -> Proof {
        let ctx = self.ctx();
        let mut siblings = Vec::new();
        let mut node = self.root.clone();
        loop {
            node = match node {
                Node::Stub(hash, at) => ctx.load(&hash, at),
                Node::Empty => {
                    return Proof {
                        siblings,
                        terminal: Terminal::Empty,
                    };
                }
                Node::Leaf(leaf) => {
                    return Proof {
                        siblings,
                        terminal: Terminal::Leaf {
                            path: leaf.path,
                            value_hash: leaf.value_hash,
                        },
                    };
                }
                Node::Branch(branch) => {
                    let (next, sibling) = if bit(path, siblings.len()) {
                        (&branch.right, &branch.left)
                    } else {
                        (&branch.left, &branch.right)
                    };
                    siblings.push(sibling.hash());
                    next.clone()
                }
            };
        }
    }

    /// Where the source keeps the root node; 0 for one it does not hold and
    /// for an empty trie.
    #[must_use]
    pub fn root_at(&self) -> u64 {
        self.root.at()
    }

    /// The nodes the source does not hold yet, each before those below it:
    /// what a store writes to hold the whole trie. A placed node ends the
    /// walk, since whatever lies below one is placed too, so a second trie's
    /// list leaves out what the first one's had once that is placed.
    #[must_use]
    pub fn fresh(&self) -> Vec<Fresh> {
        fn walk(node: &Node, depth: usize, out: &mut Vec<Fresh>) {
            // A stub came from the source, placed or not.
            if node.at() != 0 || matches!(node, Node::Empty | Node::Stub(..)) {
                return;
            }
            out.push(Fresh {
                node: node.clone(),
                depth,
            });
            if let Node::Branch(b) = node {
                walk(&b.left, depth + 1, out);
                walk(&b.right, depth + 1, out);
            }
        }
        let mut out = Vec::new();
        walk(&self.root, 0, &mut out);
        out
    }

    /// The places of the nodes this trie has and `new` has not, where
    /// updates made `new` from this trie or from one it shares nodes with:
    /// what a store may drop once nothing reads this trie. It walks the
    /// changed paths alone.
    #[must_use]
    pub fn gone_in(&self, new: &Trie) -> Vec<u64> {
        let mut out = Vec::new();
        gone(&self.root, &new.root, 0, self.ctx(), &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    // The test source counts in a cell; no thread shares it.
    #![allow(clippy::arc_with_non_send_sync)]

    use alloc::collections::BTreeMap;
    use core::cell::RefCell;

    use super::*;
    use crate::keccak256;

    #[test]
    fn empty_trie() {
        let mut t = Trie::default();
        assert!(t.is_empty());
        assert_eq!(t.len(), 0);
        assert_eq!(t.root(), EMPTY);
        assert!(!t.remove(b"absent"));
        assert_eq!(t.get(b"absent"), None);
        let p = t.prove(b"absent");
        assert!(p.siblings.is_empty());
        assert_eq!(p.terminal, Terminal::Empty);
        assert_eq!(t.hasher()(b"x"), keccak256(b"x"));
        assert!(alloc::format!("{t:?}").contains("Trie"));
        assert!(t.fresh().is_empty());
        assert_eq!(t.root_at(), 0);
    }

    #[test]
    fn one_entry_is_its_leaf() {
        let mut t = Trie::new();
        t.insert(b"k", b"v");
        let (path, value_hash) = (keccak256(b"k"), keccak256(b"v"));
        assert_eq!(t.root(), leaf_hash(keccak256, &path, &value_hash));
        assert_eq!(t.get(b"k"), Some(value_hash));
        // Same value: nothing changes. Another value: replaced, still one entry.
        t.insert(b"k", b"v");
        assert_eq!(t.len(), 1);
        t.insert(b"k", b"w");
        assert_eq!(t.len(), 1);
        assert_eq!(t.get(b"k"), Some(keccak256(b"w")));
        let nodes = t.fresh();
        assert_eq!(nodes.len(), 1);
        assert!(nodes[0].is_leaf() && nodes[0].depth() == 0);
        let stored = nodes[0].stored();
        assert_eq!(keccak256(&stored.preimage), t.root());
        assert_eq!((stored.preimage[0], stored.children), (LEAF_TAG, (0, 0)));
        assert!(t.remove(b"k"));
        assert!(!t.remove(b"k"));
        assert_eq!(t.root(), EMPTY);
    }

    #[test]
    fn clones_share_until_written() {
        let mut a = Trie::new();
        for i in 0u8..20 {
            a.insert(&[i], &[i]);
        }
        let root = a.root();
        let mut b = a.clone();
        b.insert(b"new", b"x");
        assert!(b.remove(&[3]));
        // Absent keys and unchanged values leave both alone.
        assert!(!b.remove(b"never"));
        b.insert(&[4], &[4]);
        assert_eq!(a.root(), root);
        assert_ne!(b.root(), root);
        assert_eq!(a.len(), 20);
        assert_eq!(b.len(), 20);
    }

    /// A node source over a map, counting what it serves.
    #[derive(Default)]
    struct Store {
        nodes: RefCell<BTreeMap<u64, Stored>>,
        placed: RefCell<u64>,
        reads: RefCell<usize>,
    }

    impl Store {
        /// Places and keeps every node of `trie` not kept yet; how many.
        fn keep(&self, trie: &Trie) -> usize {
            let fresh = trie.fresh();
            for node in &fresh {
                *self.placed.borrow_mut() += 1;
                node.place(*self.placed.borrow());
            }
            for node in &fresh {
                self.nodes.borrow_mut().insert(node.at(), node.stored());
            }
            fresh.len()
        }

        /// Keeps what `new` has over `old`, drops what it has not, and
        /// checks that what is left is `new`, whole and nothing besides.
        fn step(self: &Arc<Self>, old: &Trie, new: &Trie) {
            self.keep(new);
            for at in old.gone_in(new) {
                assert!(self.nodes.borrow_mut().remove(&at).is_some(), "{at}");
            }
            let reopened = self.reopen(new);
            let mut all = Vec::new();
            places(&reopened.root, 0, reopened.ctx(), &mut all);
            all.sort_unstable();
            assert_eq!(all, self.nodes.borrow().keys().copied().collect::<Vec<_>>());
        }

        fn reopen(self: &Arc<Self>, trie: &Trie) -> Trie {
            Trie::from_root(
                trie.root(),
                trie.root_at(),
                trie.len(),
                keccak256,
                self.clone(),
            )
        }
    }

    impl NodeSource for Store {
        fn node(&self, _: &Hash, at: u64) -> Option<Stored> {
            *self.reads.borrow_mut() += 1;
            self.nodes.borrow().get(&at).copied()
        }
    }

    #[test]
    fn a_trie_opened_from_a_root_loads_what_its_paths_need() {
        let keys: Vec<Vec<u8>> = (0u8..40).map(|i| alloc::vec![i, i ^ 0x55]).collect();
        let refs: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
        let mut built = Trie::new();
        for key in &refs {
            built.insert(key, key);
        }
        let store = Arc::new(Store::default());
        assert!(store.keep(&built) >= 79, "40 leaves and their branches");
        assert_eq!(store.keep(&built), 0, "everything is placed");
        let root = built.root();
        // Opened lazily: nothing read yet, the root known.
        let mut lazy = store.reopen(&built);
        assert_eq!((lazy.root(), lazy.len()), (root, 40));
        assert_eq!(lazy.root_at(), built.root_at());
        assert_eq!(*store.reads.borrow(), 0);
        assert!(alloc::format!("{lazy:?}").contains("lazy: true"));
        // Proofs read a path and keep nothing.
        for key in &refs {
            assert_eq!(lazy.prove(key), built.prove(key));
            assert_eq!(lazy.get(key), Some(keccak256(key)));
        }
        assert_eq!(lazy.get(b"absent"), None);
        assert_eq!(lazy.prove(b"absent"), built.prove(b"absent"));
        let after_proofs = *store.reads.borrow();
        assert!(after_proofs > 40, "{after_proofs}");
        assert!(lazy.fresh().is_empty());
        // Updates resolve the nodes they pass and agree with the built trie.
        let before = lazy.clone();
        built.insert(b"new", b"1");
        lazy.insert(b"new", b"1");
        assert_eq!(lazy.root(), built.root());
        assert_eq!(lazy.len(), 41);
        built.insert(refs[7], b"changed");
        lazy.insert(refs[7], b"changed");
        lazy.insert(refs[7], b"changed");
        assert_eq!(lazy.root(), built.root());
        assert!(built.remove(refs[3]));
        assert!(lazy.remove(refs[3]));
        assert!(!lazy.remove(refs[3]));
        assert!(!lazy.remove(b"never"));
        assert_eq!(lazy.root(), built.root());
        assert_eq!(lazy.len(), 40);
        // Only the paths that changed are fresh, the root first.
        let fresh = lazy.fresh();
        assert!(fresh.len() < 40, "{}", fresh.len());
        assert_eq!(keccak256(&fresh[0].stored().preimage), lazy.root());
        assert_eq!(fresh.iter().filter(|n| n.is_leaf()).count(), 2);
        // Removing down to a lone leaf beside a stub loads the stub to let
        // the leaf rise; a clone of the lazy trie goes its own way.
        let mut fork = lazy.clone();
        for key in refs.iter().skip(1) {
            fork.remove(key);
        }
        assert!(fork.remove(b"new"));
        let mut only_first = Trie::new();
        only_first.insert(refs[0], refs[0]);
        assert_eq!(fork.root(), only_first.root());
        assert_eq!(fork.len(), 1);
        assert_eq!(lazy.root(), built.root());
        // Everything persisted again reopens to the same root and proofs.
        store.step(&before, &lazy);
        let reopened = store.reopen(&lazy);
        for key in refs.iter().copied().chain([&b"new"[..]]) {
            assert_eq!(reopened.prove(key), built.prove(key), "{key:?}");
        }
        assert_eq!(Trie::from_root(EMPTY, 0, 0, keccak256, store).root(), EMPTY);
    }

    /// A path that starts with `bits`, then the bits of `tail`.
    fn path(bits: u8, tail: u8) -> Hash {
        let mut out = [tail; 32];
        out[0] = bits;
        out
    }

    #[test]
    fn what_an_update_adds_and_leaves_behind_is_exact() {
        let store = Arc::new(Store::default());
        let mut trie = Trie::new();
        // Each step from the trie the one before left, held in memory and
        // opened from the store: `gone_in` loads what it must compare.
        let mut step = |edit: &dyn Fn(&mut Trie)| {
            let old = trie.clone();
            let mut lazy = store.reopen(&old);
            edit(&mut trie);
            edit(&mut lazy);
            assert_eq!(lazy.root(), trie.root());
            let at = |t: &Trie| {
                let mut gone = old.gone_in(t);
                gone.sort_unstable();
                gone
            };
            assert_eq!(at(&trie), at(&lazy));
            store.step(&old, &trie);
            trie.clone()
        };
        let one = step(&|t| t.insert_hashed(path(0b1010_0000, 0), [1; 32]));
        let leaf = one.root_at();
        // A neighbour comes: the leaf sinks to depth 3 and keeps its place.
        let two = step(&|t| t.insert_hashed(path(0b1011_0000, 0), [2; 32]));
        assert_eq!(one.gone_in(&two), []);
        assert!(!two.fresh().iter().any(Fresh::is_leaf));
        // The neighbour goes: the leaf rises to the root, its place kept,
        // and the branches above both go with the neighbour.
        let three = step(&|t| assert!(t.remove_hashed(&path(0b1011_0000, 0))));
        assert_eq!((three.root_at(), two.gone_in(&three).len()), (leaf, 5));
        // A leaf that sinks and is rewritten at once does not stay.
        step(&|t| {
            t.insert_hashed(path(0b1010_0001, 0), [3; 32]);
            t.insert_hashed(path(0b1010_0000, 0), [4; 32]);
        });
        // A leaf replaced; a value deleted and restored is a new leaf.
        step(&|t| t.insert_hashed(path(0b1010_0000, 0), [5; 32]));
        let before = step(&|_| {});
        let restored = step(&|t| {
            assert!(t.remove_hashed(&path(0b1010_0000, 0)));
            t.insert_hashed(path(0b1010_0000, 0), [5; 32]);
        });
        assert_eq!(restored.root(), before.root());
        assert_ne!(restored.root_at(), before.root_at());
        // A write of the value held already changes nothing.
        let same = step(&|t| t.insert_hashed(path(0b1010_0000, 0), [5; 32]));
        assert_eq!(same.root_at(), restored.root_at());
        // A subtree of many leaves, removed down to one and then none.
        step(&|t| {
            for i in 0..64 {
                t.insert_hashed(path(i, i), [i; 32]);
            }
        });
        step(&|t| {
            for i in 1..64 {
                assert!(t.remove_hashed(&path(i, i)));
            }
        });
        step(&|t| {
            for p in [path(0, 0), path(0b1010_0000, 0), path(0b1010_0001, 0)] {
                assert!(t.remove_hashed(&p));
            }
        });
        assert!(store.nodes.borrow().is_empty());
    }

    #[test]
    fn a_place_taken_back_leaves_the_node_fresh() {
        let mut trie = Trie::new();
        for i in 0..9u8 {
            trie.insert(&[i], &[i]);
        }
        let fresh = trie.fresh();
        for (at, node) in (1..).zip(&fresh) {
            node.place(at);
        }
        assert!(trie.fresh().is_empty());
        for node in &fresh {
            node.place(0);
        }
        assert_eq!(trie.fresh().len(), fresh.len());
        // A stub is its source's, even one that says no place: a store that
        // checks a branch's children sees it.
        let stub = Trie::from_root([1; 32], 0, 1, keccak256, Arc::new(Store::default()));
        assert!(stub.fresh().is_empty());
    }

    #[test]
    fn node_decoding_rejects_what_is_not_the_node() {
        let decode = |hash: &Hash, preimage: [u8; NODE_LEN]| {
            let children = (3, 4);
            decode(keccak256, hash, 9, Some(Stored { preimage, children }))
        };
        assert!(super::decode(keccak256, &EMPTY, 9, None).is_none());
        let mut bad = [0u8; NODE_LEN];
        bad[0] = 7;
        assert!(decode(&keccak256(&bad), bad).is_none());
        let mut branch = [0u8; NODE_LEN];
        branch[0] = BRANCH_TAG;
        branch[33..].copy_from_slice(&[1; 32]);
        // Another node than the one asked for.
        assert!(decode(&[9; 32], branch).is_none());
        let node = decode(&keccak256(&branch), branch).unwrap();
        assert_eq!((node.hash(), node.at()), (keccak256(&branch), 9));
        assert_eq!(node.preimage(), Some(branch));
        assert!(Node::Empty.preimage().is_none());
        assert!(Node::Stub([9; 32], 1).preimage().is_none());
    }

    #[test]
    #[should_panic(expected = "a trie node its source holds")]
    fn a_missing_node_is_a_corrupt_source() {
        let store = Arc::new(Store::default());
        let lazy = Trie::from_root([1; 32], 1, 1, keccak256, store);
        let _ = lazy.prove(b"k");
    }

    #[test]
    #[should_panic(expected = "a trie node its source holds")]
    fn a_node_with_another_hash_is_a_corrupt_source() {
        let store = Arc::new(Store::default());
        let mut trie = Trie::new();
        trie.insert(b"k", b"v");
        store.keep(&trie);
        let lazy = Trie::from_root([1; 32], trie.root_at(), 1, keccak256, store);
        let _ = lazy.prove(b"k");
    }
}
