//! Where the chain store keeps trie nodes (spec 22 §3.1–§3.3): in chunks, a
//! page's worth of nodes that one transaction wrote, each node under a place
//! that the branch above it names; with the lists of the nodes each version
//! was the last to reach, and the marks of those dropped from a chunk that
//! is still mostly held.

use std::collections::HashMap;

use orange_trie::{BRANCH_TAG, EMPTY, Hash, LEAF_TAG, NODE_LEN, Stored, node_halves};
use redb::{ReadableTable, Table, TableDefinition};

use crate::disk::{StoreError, ok};

/// `chunk` -> `present (u64) ‖ leaves (u64) ‖ nodes`: which slots hold a node,
/// which of them a leaf, and the nodes in slot order, a leaf as `path ‖
/// value hash`, a branch as `left ‖ right ‖ place of left ‖ place of right`.
pub(crate) const CHUNKS: TableDefinition<u64, &[u8]> = TableDefinition::new("chunks");

/// `(version, part)` -> the places of nodes no later version reaches, `u64`
/// little-endian each.
pub(crate) const STALE: TableDefinition<(u64, u32), &[u8]> = TableDefinition::new("stale");

/// `chunk` -> the slots dropped though still in the row, and the slots of
/// the row. A chunk has none until one of its nodes is dropped.
pub(crate) const DEAD: TableDefinition<u64, (u64, u64)> = TableDefinition::new("dead");

pub(crate) type ChunkTable<'txn> = Table<'txn, u64, &'static [u8]>;
pub(crate) type StaleTable<'txn> = Table<'txn, (u64, u32), &'static [u8]>;
pub(crate) type DeadTable<'txn> = Table<'txn, u64, (u64, u64)>;

/// The first chunk's id: place 0 names no node.
pub(crate) const FIRST_CHUNK: u64 = 1;

/// A place in no chunk, for a node that a transaction will lay out.
pub(crate) const CLAIMED: u64 = 1;

/// Bits of a place that number the slot in its chunk.
const SLOT_BITS: u32 = 6;
const LEAF_LEN: usize = 64;
const BRANCH_LEN: usize = 80;
/// Bytes of nodes in a chunk: with its two bit maps and the engine's own
/// header a row then fills one page of 4 KiB.
const BODY: usize = 4_056;
/// Bytes of the two bit maps before the nodes.
const MAPS: usize = 16;
const _: () = assert!(BODY / LEAF_LEN < 1 << SLOT_BITS, "a slot for every node");

/// Places a row of [`STALE`] lists: a page's worth too.
const PART: usize = 500;

/// What a listed node that its chunk does not hold is.
const GONE: StoreError = StoreError::Corrupt("a stale node is gone already");

fn node_len(is_leaf: bool) -> usize {
    if is_leaf { LEAF_LEN } else { BRANCH_LEN }
}

/// The slots of `bits`, lowest first.
fn slots(bits: u64) -> impl Iterator<Item = u32> {
    (0..u64::BITS).filter(move |slot| bits >> slot & 1 == 1)
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"))
}

/// A chunk's row, taken apart.
#[derive(Clone, Copy)]
struct Row<'a> {
    present: u64,
    leaves: u64,
    nodes: &'a [u8],
}

impl<'a> Row<'a> {
    /// `None` for bytes that are no chunk.
    fn read(row: &'a [u8]) -> Option<Row<'a>> {
        let row = Row {
            present: u64_at(row.get(..MAPS)?, 0),
            leaves: u64_at(row, 8),
            nodes: &row[MAPS..],
        };
        let whole = row.leaves & !row.present == 0 && row.offset(row.present) == row.nodes.len();
        whole.then_some(row)
    }

    /// The bytes that the nodes in `slots` take.
    fn offset(&self, slots: u64) -> usize {
        let leaves = (slots & self.leaves).count_ones() as usize;
        slots.count_ones() as usize * BRANCH_LEN - leaves * (BRANCH_LEN - LEAF_LEN)
    }

    fn is_leaf(&self, slot: u32) -> bool {
        self.leaves >> slot & 1 == 1
    }

    /// The bytes of the node in `slot`, which holds one.
    fn bytes(&self, slot: u32) -> &'a [u8] {
        let start = self.offset(self.present & ((1 << slot) - 1));
        &self.nodes[start..start + node_len(self.is_leaf(slot))]
    }

    fn get(&self, slot: u32) -> Option<Stored> {
        if self.present >> slot & 1 == 0 {
            return None;
        }
        let bytes = self.bytes(slot);
        let is_leaf = self.is_leaf(slot);
        let mut preimage = [if is_leaf { LEAF_TAG } else { BRANCH_TAG }; NODE_LEN];
        preimage[1..].copy_from_slice(&bytes[..LEAF_LEN]);
        let children = if is_leaf {
            (0, 0)
        } else {
            (u64_at(bytes, LEAF_LEN), u64_at(bytes, LEAF_LEN + 8))
        };
        Some(Stored { preimage, children })
    }

    /// The row without the nodes in `dead`.
    fn without(&self, dead: u64) -> Vec<u8> {
        let present = self.present & !dead;
        let mut out = Vec::with_capacity(MAPS + self.nodes.len());
        out.extend_from_slice(&present.to_le_bytes());
        out.extend_from_slice(&(self.leaves & present).to_le_bytes());
        for slot in slots(present) {
            out.extend_from_slice(self.bytes(slot));
        }
        out
    }
}

/// The chunk that holds `at`.
pub(crate) fn chunk_of(at: u64) -> u64 {
    at >> SLOT_BITS
}

fn slot_of(at: u64) -> u32 {
    (at & ((1 << SLOT_BITS) - 1)) as u32
}

/// The node at `at`, given the row of its chunk.
pub(crate) fn node_in(row: &[u8], at: u64) -> Option<Stored> {
    Row::read(row)?.get(slot_of(at))
}

/// Gives nodes their places, chunk after chunk, in the order they come.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Layout {
    chunk: u64,
    slots: u64,
    used: usize,
}

impl Layout {
    /// Lays out from the start of `chunk`, which is not written yet.
    pub(crate) fn from(chunk: u64) -> Layout {
        Layout {
            chunk,
            slots: 0,
            used: 0,
        }
    }

    /// The place of the next node.
    pub(crate) fn next(&mut self, is_leaf: bool) -> u64 {
        let len = node_len(is_leaf);
        if self.used + len > BODY {
            *self = Layout::from(self.chunk + 1);
        }
        let at = self.chunk << SLOT_BITS | self.slots;
        self.slots += 1;
        self.used += len;
        at
    }

    /// The first chunk that nothing was laid out in.
    pub(crate) fn free(&self) -> u64 {
        self.chunk + u64::from(self.slots > 0)
    }
}

/// Refuses a node named without a place in a chunk below `free`: the row
/// that names it would lose the subtree.
pub(crate) fn check_placed(hash: &Hash, at: u64, free: u64) -> Result<(), StoreError> {
    if *hash == EMPTY || (FIRST_CHUNK..free).contains(&chunk_of(at)) {
        return Ok(());
    }
    Err(StoreError::Corrupt(
        "a trie node was named before it was placed",
    ))
}

/// [`check_placed`] for the children of a branch, before it is written.
pub(crate) fn check_children(node: &Stored, free: u64) -> Result<(), StoreError> {
    if node.preimage[0] == BRANCH_TAG {
        let (left, right) = node_halves(&node.preimage);
        check_placed(&left, node.children.0, free)?;
        check_placed(&right, node.children.1, free)?;
    }
    Ok(())
}

/// Writes nodes into chunk rows at the places a [`Layout`] gives them.
pub(crate) struct Writer {
    layout: Layout,
    present: u64,
    leaves: u64,
    nodes: Vec<u8>,
    /// Bytes of keys and rows written.
    bytes: u64,
}

impl Writer {
    /// Writes from the start of `chunk`.
    pub(crate) fn from(chunk: u64) -> Writer {
        Writer {
            layout: Layout::from(chunk),
            present: 0,
            leaves: 0,
            nodes: Vec::with_capacity(BODY),
            bytes: 0,
        }
    }

    /// Adds `node`, whose children are placed; returns its own place.
    pub(crate) fn put(
        &mut self,
        table: &mut ChunkTable<'_>,
        node: &Stored,
    ) -> Result<u64, StoreError> {
        let is_leaf = node.preimage[0] == LEAF_TAG;
        let open = self.layout.chunk;
        let at = self.layout.next(is_leaf);
        if chunk_of(at) != open {
            self.write(table, open)?;
        }
        self.present |= 1 << slot_of(at);
        self.nodes.extend_from_slice(&node.preimage[1..]);
        if is_leaf {
            self.leaves |= 1 << slot_of(at);
        } else {
            self.nodes.extend_from_slice(&node.children.0.to_le_bytes());
            self.nodes.extend_from_slice(&node.children.1.to_le_bytes());
        }
        Ok(at)
    }

    /// Writes the last chunk; returns the next free one and the bytes
    /// written.
    pub(crate) fn finish(mut self, table: &mut ChunkTable<'_>) -> Result<(u64, u64), StoreError> {
        if self.present != 0 {
            self.write(table, self.layout.chunk)?;
        }
        Ok((self.layout.free(), self.bytes))
    }

    fn write(&mut self, table: &mut ChunkTable<'_>, chunk: u64) -> Result<(), StoreError> {
        let row = Row {
            present: self.present,
            leaves: self.leaves,
            nodes: &self.nodes,
        }
        .without(0);
        ok(table.insert(chunk, row.as_slice()))?;
        self.bytes += 8 + row.len() as u64;
        (self.present, self.leaves) = (0, 0);
        self.nodes.clear();
        Ok(())
    }
}

/// Writes a trie whose nodes come children first, as
/// [`orange_trie::SortedRoot`] completes them. What it holds in memory is
/// the chunk being filled and the places of the nodes whose parent has not
/// come yet, at most two for each bit of a path.
pub(crate) struct Loader {
    writer: Writer,
    waiting: HashMap<Hash, u64>,
}

impl Loader {
    pub(crate) fn from(chunk: u64) -> Loader {
        Loader {
            writer: Writer::from(chunk),
            waiting: HashMap::new(),
        }
    }

    pub(crate) fn add(
        &mut self,
        table: &mut ChunkTable<'_>,
        hash: Hash,
        preimage: [u8; NODE_LEN],
    ) -> Result<(), StoreError> {
        let mut children = (0, 0);
        if preimage[0] == BRANCH_TAG {
            let (left, right) = node_halves(&preimage);
            children.0 = self.waiting.remove(&left).unwrap_or(0);
            children.1 = self.waiting.remove(&right).unwrap_or(0);
        }
        let node = Stored { preimage, children };
        check_children(&node, self.writer.layout.free())?;
        let at = self.writer.put(table, &node)?;
        self.waiting.insert(hash, at);
        Ok(())
    }

    /// The place of `root`, 0 for an empty trie, with what
    /// [`Writer::finish`] returns.
    pub(crate) fn finish(
        self,
        table: &mut ChunkTable<'_>,
        root: &Hash,
    ) -> Result<(u64, u64, u64), StoreError> {
        let at = self.waiting.get(root).copied().unwrap_or(0);
        let (free, bytes) = self.writer.finish(table)?;
        Ok((at, free, bytes))
    }
}

/// Lists `places` under `last`, the last version that reaches them, after
/// what is listed there already; returns the bytes written.
pub(crate) fn leave(
    table: &mut StaleTable<'_>,
    last: u64,
    mut places: Vec<u64>,
) -> Result<u64, StoreError> {
    places.sort_unstable();
    let listed = ok(table.range((last, 0)..=(last, u32::MAX)))?.count();
    let from = u32::try_from(listed).expect("parts numbered by u32");
    let mut bytes = 0;
    for (part, places) in (from..).zip(places.chunks(PART)) {
        let row: Vec<u8> = places.iter().flat_map(|at| at.to_le_bytes()).collect();
        ok(table.insert((last, part), row.as_slice()))?;
        bytes += 12 + row.len() as u64;
    }
    Ok(bytes)
}

/// Takes what is listed under the versions below `oldest`, in order.
pub(crate) fn take(table: &mut StaleTable<'_>, oldest: u64) -> Result<Vec<u64>, StoreError> {
    let mut places = Vec::new();
    for row in ok(table.extract_from_if((0, 0)..(oldest, 0), |_, _| true))? {
        let (_, row) = ok(row)?;
        places.extend(row.value().chunks_exact(8).map(|at| u64_at(at, 0)));
    }
    places.sort_unstable();
    Ok(places)
}

/// Drops the nodes at `places`, in order, from their chunks: a chunk's row
/// goes once all its nodes are dropped, is rewritten without them once half
/// are, and until then keeps them, marked in `dead`. So a row is rewritten
/// at most six times, each time to at most half of what it held.
pub(crate) fn drop_nodes(
    chunks: &mut ChunkTable<'_>,
    dead: &mut DeadTable<'_>,
    places: &[u64],
) -> Result<(), StoreError> {
    for places in places.chunk_by(|a, b| chunk_of(*a) == chunk_of(*b)) {
        let chunk = chunk_of(places[0]);
        let dropped = places.iter().fold(0u64, |m, at| m | 1 << slot_of(*at));
        let known = ok(dead.get(chunk))?.map(|row| row.value());
        let (before, held) = match known {
            Some(known) => known,
            None => (0, present(chunks, chunk)?),
        };
        // Each place once, each still held.
        if dropped.count_ones() as usize != places.len() || dropped & (before | !held) != 0 {
            return Err(GONE);
        }
        let all = before | dropped;
        if all == held {
            ok(chunks.remove(chunk))?;
            ok(dead.remove(chunk))?;
        } else if all.count_ones() * 2 >= held.count_ones() {
            let row = ok(chunks.get(chunk))?.map(|row| row.value().to_vec());
            let left = row
                .as_deref()
                .and_then(Row::read)
                .filter(|row| row.present == held)
                .ok_or(GONE)?
                .without(all);
            ok(chunks.insert(chunk, left.as_slice()))?;
            ok(dead.insert(chunk, (0, held & !all)))?;
        } else {
            ok(dead.insert(chunk, (all, held)))?;
        }
    }
    Ok(())
}

/// The slots the row of `chunk` holds.
fn present(chunks: &ChunkTable<'_>, chunk: u64) -> Result<u64, StoreError> {
    let row = ok(chunks.get(chunk))?;
    let row = row.as_ref().and_then(|row| Row::read(row.value()));
    Ok(row.ok_or(GONE)?.present)
}

#[cfg(test)]
mod tests {
    use redb::backends::InMemoryBackend;
    use redb::{Database, ReadableTableMetadata, WriteTransaction};

    use super::*;

    fn leaf(n: u8) -> Stored {
        let mut preimage = [n; NODE_LEN];
        preimage[0] = LEAF_TAG;
        Stored {
            preimage,
            children: (0, 0),
        }
    }

    fn branch(n: u8) -> Stored {
        let mut preimage = [n; NODE_LEN];
        preimage[0] = BRANCH_TAG;
        Stored {
            preimage,
            children: (64 + u64::from(n), 65),
        }
    }

    /// The row of `nodes` in `slots`.
    fn row(nodes: &[(u32, Stored)]) -> Vec<u8> {
        let (mut present, mut leaves, mut bytes) = (0u64, 0u64, Vec::new());
        for (slot, node) in nodes {
            present |= 1 << slot;
            bytes.extend_from_slice(&node.preimage[1..]);
            if node.preimage[0] == LEAF_TAG {
                leaves |= 1 << slot;
            } else {
                bytes.extend_from_slice(&node.children.0.to_le_bytes());
                bytes.extend_from_slice(&node.children.1.to_le_bytes());
            }
        }
        [&present.to_le_bytes()[..], &leaves.to_le_bytes(), &bytes].concat()
    }

    /// Runs `f` in a transaction of an empty database.
    fn within(f: impl FnOnce(&WriteTransaction)) {
        let db = Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .unwrap();
        f(&db.begin_write().unwrap());
    }

    #[test]
    fn a_node_is_read_from_any_slot_and_the_rest_stay_when_some_go() {
        let sets: [Vec<(u32, Stored)>; 4] = [
            vec![(0, branch(1)), (5, leaf(2)), (62, branch(3)), (63, leaf(4))],
            (0..63u8).map(|s| (s.into(), leaf(s))).collect(),
            (0..50u8).map(|s| (s.into(), branch(s))).collect(),
            vec![(63, branch(9))],
        ];
        for nodes in sets {
            let bytes = row(&nodes);
            for slot in 0..64 {
                let want = nodes.iter().find(|n| n.0 == slot).map(|n| n.1);
                assert_eq!(node_in(&bytes, 7 << 6 | u64::from(slot)), want);
            }
            let read = Row::read(&bytes).unwrap();
            assert_eq!(read.without(0), bytes);
            // Every other node goes, then the first and the last.
            let last = nodes.len() - 1;
            for drop in [
                |i: usize, _| i.is_multiple_of(2),
                |i: usize, last| i == 0 || i == last,
            ] {
                let (dead, left): (Vec<_>, Vec<_>) =
                    nodes.iter().enumerate().partition(|(i, _)| drop(*i, last));
                let dead = dead.iter().fold(0, |m, (_, n)| m | 1u64 << n.0);
                let left: Vec<_> = left.into_iter().map(|(_, n)| *n).collect();
                assert_eq!(read.without(dead), row(&left));
            }
        }
        // Bytes that are no chunk: short, a leaf in no slot, a node cut off.
        let whole = row(&[(3, leaf(1))]);
        assert!(node_in(&whole, 3).is_some());
        let mut stray = whole.clone();
        stray[8] = 1;
        for bad in [&whole[..9], &stray, &whole[..whole.len() - 1]] {
            assert!(node_in(bad, 3).is_none());
        }
    }

    #[test]
    fn a_full_chunk_fills_its_page_and_no_more() {
        for (node, fit) in [(leaf(1), 63), (branch(1), 50)] {
            within(|txn| {
                let mut table = txn.open_table(CHUNKS).unwrap();
                let mut layout = Layout::from(FIRST_CHUNK);
                assert_eq!(layout.free(), FIRST_CHUNK);
                let mut writer = Writer::from(FIRST_CHUNK);
                for i in 0..=2 * fit {
                    let at = writer.put(&mut table, &node).unwrap();
                    assert_eq!(at, (1 + i / fit) << 6 | (i % fit));
                    // The places laid out beforehand are the ones written.
                    assert_eq!(layout.next(node.preimage[0] == LEAF_TAG), at);
                }
                assert_eq!(layout.free(), 4);
                let (free, bytes) = writer.finish(&mut table).unwrap();
                assert_eq!((free, table.len().unwrap()), (4, 3));
                let longest = table.get(1).unwrap().unwrap().value().len();
                assert!((4_000..=MAPS + BODY).contains(&longest), "{longest}");
                assert!(bytes > 2 * longest as u64);
                assert_eq!(table.stats().unwrap().leaf_pages(), 3, "a page each");
            });
        }
        within(|txn| {
            let mut table = txn.open_table(CHUNKS).unwrap();
            let writer = Writer::from(9);
            assert_eq!(writer.finish(&mut table).unwrap(), (9, 0));
        });
    }

    #[test]
    fn a_chunk_is_rewritten_when_half_is_dead_and_goes_when_all_is() {
        within(|txn| {
            let mut table = txn.open_table(CHUNKS).unwrap();
            let mut dead = txn.open_table(DEAD).unwrap();
            let mut writer = Writer::from(1);
            for i in 0..73 {
                writer.put(&mut table, &leaf(i)).unwrap();
            }
            writer.finish(&mut table).unwrap();
            let held = |table: &ChunkTable<'_>, chunk| present(table, chunk).map(u64::count_ones);
            let place = |chunk: u64, slot: u64| chunk << 6 | slot;
            // Fewer than half: the row stays whole.
            let mut first: Vec<u64> = (0..31).map(|slot| place(1, slot)).collect();
            first.push(place(2, 9));
            drop_nodes(&mut table, &mut dead, &first).unwrap();
            assert_eq!(held(&table, 1), Ok(63));
            assert_eq!(held(&table, 2), Ok(10));
            // Dropped already, listed twice, or in a chunk that never was.
            for wrong in [
                vec![place(1, 3)],
                vec![place(1, 40), place(1, 40)],
                vec![place(5, 0)],
            ] {
                let refused = drop_nodes(&mut table, &mut dead, &wrong);
                assert_eq!(refused, Err(GONE));
            }
            // One more is half: the dead ones leave the row.
            drop_nodes(&mut table, &mut dead, &[place(1, 31)]).unwrap();
            assert_eq!(held(&table, 1), Ok(31));
            let left = table.get(1).unwrap().unwrap().value().to_vec();
            assert_eq!(node_in(&left, place(1, 31)), None);
            assert_eq!(node_in(&left, place(1, 32)), Some(leaf(32)));
            // All of one chunk, whether some went before or none did.
            let rest: Vec<u64> = (32..63).map(|slot| place(1, slot)).collect();
            drop_nodes(&mut table, &mut dead, &rest).unwrap();
            let rest: Vec<u64> = (0..9).map(|slot| place(2, slot)).collect();
            drop_nodes(&mut table, &mut dead, &rest).unwrap();
            assert_eq!((table.len().unwrap(), dead.len().unwrap()), (0, 0));
            // A row that is not what its marks say.
            dead.insert(7, (0, 0b111)).unwrap();
            let refused = drop_nodes(&mut table, &mut dead, &[place(7, 0), place(7, 1)]);
            assert_eq!(refused, Err(GONE));
        });
    }

    #[test]
    fn stale_places_are_listed_in_parts_and_taken_in_order() {
        within(|txn| {
            let mut table = txn.open_table(STALE).unwrap();
            assert_eq!(leave(&mut table, 3, Vec::new()), Ok(0));
            leave(&mut table, 4, (0..1_200).rev().collect()).unwrap();
            assert_eq!(table.len().unwrap(), 3);
            // More for the same version goes after what it has.
            leave(&mut table, 4, vec![5_000]).unwrap();
            leave(&mut table, 5, vec![2_000, 1_999]).unwrap();
            leave(&mut table, 6, vec![1]).unwrap();
            assert_eq!(take(&mut table, 4), Ok(Vec::new()));
            let mut want: Vec<u64> = (0..1_200).collect();
            want.extend([1_999, 2_000, 5_000]);
            assert_eq!(take(&mut table, 6), Ok(want));
            assert_eq!(table.len().unwrap(), 1);
        });
    }
}
