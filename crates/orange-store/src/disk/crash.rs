//! The store over a disk that fails (spec 22 §4): the power goes at every
//! single operation, with whatever the disk had not synced landing or not;
//! or one operation is refused and the caller tries again. What reopens is
//! always a commit, whole, and the store goes on from it.

use super::tests::{Step, audit, rebuilt};
use super::*;

/// What the database asks of its file.
#[derive(Debug, Clone)]
enum Op {
    Write(usize, Vec<u8>),
    SetLen(usize),
    Sync,
}

/// What a disk holds. What the database writes lands in the disk's cache
/// (`seen`); what it syncs reaches the platter (`durable`).
#[derive(Debug, Default, Clone)]
struct Platter {
    durable: Vec<u8>,
    seen: Vec<u8>,
    /// The writes since the last sync.
    unsynced: Vec<(usize, Vec<u8>)>,
}

impl Platter {
    fn holding(image: Vec<u8>) -> Platter {
        Platter {
            durable: image.clone(),
            seen: image,
            unsynced: Vec::new(),
        }
    }

    fn take(&mut self, op: Op) {
        match op {
            Op::Write(at, data) => {
                self.seen[at..at + data.len()].copy_from_slice(&data);
                self.unsynced.push((at, data));
            }
            Op::SetLen(len) => self.seen.resize(len, 0),
            Op::Sync => {
                self.durable.clone_from(&self.seen);
                self.unsynced.clear();
            }
        }
    }

    /// What the platter may hold once the power is gone: nothing of what was
    /// not synced, all of it, every other write, the others, all but a last
    /// one torn after 200 bytes, or the last one alone; each once.
    fn left(&self) -> Vec<Vec<u8>> {
        const TORN: usize = 200;
        let last = self.unsynced.len().saturating_sub(1);
        let with = |landed: &dyn Fn(usize) -> usize| {
            let mut image = self.durable.clone();
            image.resize(self.seen.len().max(image.len()), 0);
            for (i, (at, data)) in self.unsynced.iter().enumerate() {
                let data = &data[..landed(i).min(data.len())];
                image[*at..at + data.len()].copy_from_slice(data);
            }
            image
        };
        let all = |landed: bool| if landed { usize::MAX } else { 0 };
        let mut out = vec![self.durable.clone()];
        for image in [
            self.seen.clone(),
            with(&|i| all(i % 2 == 0)),
            with(&|i| all(i % 2 == 1)),
            with(&|i| if i == last { TORN } else { usize::MAX }),
            with(&|i| all(i == last)),
        ] {
            if !out.contains(&image) {
                out.push(image);
            }
        }
        out
    }
}

/// A [`Platter`], what was asked of it, and the operation it refuses, if any.
type Asked = (Platter, Vec<Op>, Option<usize>);

/// The backend the tests open the store over, shared with the test.
#[derive(Debug, Clone, Default)]
struct Disk(Arc<std::sync::Mutex<Asked>>);

type Io<T> = Result<T, std::io::Error>;

fn index(n: u64) -> usize {
    usize::try_from(n).expect("an offset in memory")
}

impl Disk {
    /// A disk whose platter holds `image` and that refuses its operation
    /// number `refuses`.
    fn holding(image: Vec<u8>, refuses: Option<usize>) -> Disk {
        let platter = Platter::holding(image);
        Disk(Arc::new(std::sync::Mutex::new((
            platter,
            Vec::new(),
            refuses,
        ))))
    }

    fn with<T>(&self, f: impl FnOnce(&mut Asked) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn seen(&self) -> Vec<u8> {
        self.with(|(platter, ..)| platter.seen.clone())
    }

    /// How many operations it was asked.
    fn ops(&self) -> usize {
        self.with(|(_, ops, _)| ops.len())
    }

    fn operate(&self, op: Op) -> Io<()> {
        self.with(|(platter, ops, refuses)| {
            ops.push(op.clone());
            if *refuses == Some(ops.len() - 1) {
                return Err(std::io::Error::other("refused"));
            }
            platter.take(op);
            Ok(())
        })
    }

    /// Opens the store over this disk.
    fn open(&self) -> Result<DiskStore, StoreError> {
        let database = ok(builder().create_with_backend(self.clone()))?;
        let mut store = DiskStore::over(PathBuf::from("crash"), database)?;
        store.prune_step = 2;
        Ok(store)
    }
}

impl redb::StorageBackend for Disk {
    fn len(&self) -> Io<u64> {
        Ok(self.with(|(platter, ..)| platter.seen.len() as u64))
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Io<()> {
        let start = index(offset);
        self.with(|(platter, ..)| out.copy_from_slice(&platter.seen[start..start + out.len()]));
        Ok(())
    }

    fn set_len(&self, len: u64) -> Io<()> {
        self.operate(Op::SetLen(index(len)))
    }

    fn sync_data(&self) -> Io<()> {
        self.operate(Op::Sync)
    }

    fn write(&self, offset: u64, data: &[u8]) -> Io<()> {
        self.operate(Op::Write(index(offset), data.to_vec()))
    }
}

/// Everything a store answers from what it committed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Image {
    /// The entries and the header root of every kept version.
    versions: BTreeMap<u64, (Entries, Option<Hash>)>,
    /// The state as it is, node-local keys included, and its root.
    state: Entries,
    root: Hash,
    kernel: Option<Hash>,
    genesis: Option<Hash>,
}

impl Image {
    /// Takes the image of a store with nothing buffered, after an [`audit`]:
    /// its hashes make the roots those of the nodes, and the images of the
    /// uncut run are held against the entries.
    fn of(s: &DiskStore) -> Image {
        audit(s);
        let kept = s.versions().into_iter();
        Image {
            versions: kept
                .flat_map(|(oldest, latest)| oldest..=latest)
                .map(|v| {
                    (
                        v,
                        (s.entries_at(v).unwrap(), s.trie_at(v).map(|t| t.root())),
                    )
                })
                .collect(),
            state: s.scan(&[]),
            root: s.state_trie().root(),
            kernel: s.kernel(),
            genesis: s.genesis_root(),
        }
    }

    /// Whether this is what `last` or `next`, the image one step later, was,
    /// or a commit between them: a long prune makes one every two versions.
    fn lies_between(&self, last: &Image, next: &Image) -> bool {
        let mut pruning = last.clone();
        while pruning != *self && pruning.versions.len() > next.versions.len() + 2 {
            pruning.versions.pop_first();
            pruning.versions.pop_first();
        }
        pruning == *self || next == self
    }
}

fn key(i: u32) -> Vec<u8> {
    [b"acct/", &i.to_be_bytes()[..]].concat()
}

/// Seals `version` as a block that wrote `value` to `keys`.
fn block(
    s: &mut DiskStore,
    version: u64,
    keys: std::ops::Range<u32>,
    value: &[u8],
) -> Result<(), StoreError> {
    for i in keys {
        s.set(&key(i), value);
    }
    let header = s.state_trie();
    s.set(&[b"block/", &version.to_be_bytes()[..]].concat(), b"header");
    s.seal(version, Some(&header))
}

/// A chain's life, short: what the sweeps cut at every operation.
const CHAIN: [Step; 14] = [
    |s| {
        s.set(b"local/finalized", b"0");
        s.set_kernel([1; 32]);
        block(s, 0, 0..150, b"genesis")
    },
    |s| block(s, 1, 0..40, b"1"),
    |s| {
        s.set(b"local/finalized", b"1");
        s.flush()
    },
    // The span of version 2 in two transactions, which write a key each on
    // its own and two between them.
    |s| {
        s.set(&key(3), b"switch");
        s.delete(&key(4));
        s.set(&key(5), b"switch");
        s.set_kernel([2; 32]);
        s.flush()
    },
    |s| {
        s.delete(&key(5));
        s.delete(&key(6));
        block(s, 2, 2..5, b"2")
    },
    // Back to older values: the nodes are new all the same.
    |s| block(s, 3, 0..10, b"genesis"),
    // A commit that fails before it reaches the disk, and lands when tried
    // again.
    |s| {
        s.inject(Fault::DropNextCommit);
        let _ = block(s, 4, 60..90, b"4");
        block(s, 4, 60..90, b"4")
    },
    |s| s.prune(1),
    |s| {
        for i in 90..130 {
            s.delete(&key(i));
        }
        block(s, 5, 40..60, b"5")
    },
    |s| block(s, 6, 0..90, b"6"),
    |s| block(s, 7, 100..101, b"7"),
    // Three transactions of at most two versions.
    |s| s.prune(6),
    |s| s.compact().map(drop),
    |s| block(s, 8, 0..3, b"8"),
];

/// A node that joins: the genesis, a span over it, the snapshot's state.
const IMPORT: [Step; 6] = [
    |s| {
        s.set_kernel([1; 32]);
        block(s, 0, 0..70, b"genesis")
    },
    |s| {
        s.set(&key(1), b"span");
        s.delete(&key(2));
        s.flush()
    },
    |s| {
        let mut entries: Entries = (30..150).map(|i| (key(i), b"snapshot".to_vec())).collect();
        entries.sort_by_key(|(k, _)| orange_trie::keccak256(k));
        let root = rebuilt(&entries);
        let local = [(b"local/finalized".to_vec(), b"9".to_vec())];
        let entries = entries.into_iter().map(Ok::<_, StoreError>);
        s.load(9, &root, entries, &local, |_, _| Some([3; 32]))
    },
    |s| block(s, 10, 0..100, b"10"),
    |s| s.prune(10),
    |s| s.compact().map(drop),
];

/// The file of a store just created.
fn created() -> Vec<u8> {
    let disk = Disk::default();
    drop(disk.open().unwrap());
    disk.seen()
}

/// Seals one more block and prunes to it: the store goes on.
fn goes_on(s: &mut DiskStore) {
    let next = s.versions().map_or(0, |(_, latest)| latest + 1);
    block(s, next, 7..20, b"after").unwrap();
    s.prune(next).unwrap();
    audit(s);
    assert_eq!(s.get(&key(7)), Some(b"after".to_vec()));
}

#[test]
fn the_chain_the_sweeps_cut_does_all_a_store_does() {
    let disk = Disk::default();
    let mut s = disk.open().unwrap();
    let (mut most, mut rewritten, mut deleted, mut batches) = (0, false, false, 0);
    for step in CHAIN {
        let before = s.chunk;
        step(&mut s).unwrap();
        most = most.max(s.chunk - before);
        let txn = s.db.begin_read().unwrap();
        for row in txn.open_table(DEAD).unwrap().iter().unwrap() {
            rewritten |= row.unwrap().1.value().0 == 0;
        }
        let chunks = txn.open_table(CHUNKS).unwrap();
        deleted |= chunks.get(FIRST_CHUNK).unwrap().is_none();
        for row in txn.open_table(PAST).unwrap().iter().unwrap() {
            batches = batches.max(1 + row.unwrap().0.value().1);
        }
    }
    assert!(most >= 3 && rewritten && deleted && batches == 2);
}

#[test]
fn a_power_loss_at_any_operation_leaves_a_commit_whole() {
    for steps in [&CHAIN[..], &IMPORT] {
        // One run: what the disk is asked before the power goes does not
        // depend on when it goes. After the open and after each step, how
        // many operations had been done and what the store answers.
        let created = created();
        let disk = Disk::holding(created.clone(), None);
        let mut s = disk.open().unwrap();
        let mut done = vec![(disk.ops(), Image::of(&s))];
        for step in steps {
            step(&mut s).unwrap();
            done.push((disk.ops(), Image::of(&s)));
        }
        for (_, image) in &done {
            let state = image.state.iter().filter(|(k, _)| committed(k));
            assert_eq!(image.root, rebuilt(&state.cloned().collect::<Entries>()));
        }
        drop(s);
        assert!(done.is_sorted_by(|a, b| a.0 < b.0), "every step is cut");
        let ops = disk.with(|(_, ops, _)| std::mem::take(ops));
        assert!(
            ops.len() > done.last().unwrap().0,
            "and the drop after them"
        );
        let mut platter = Platter::holding(created);
        for cut in 0..=ops.len() {
            // The steps that had returned when the power went.
            let returned = done.partition_point(|(ops, _)| *ops <= cut);
            let last = &done[returned.saturating_sub(1)].1;
            let next = &done[returned.min(steps.len())].1;
            for (n, left) in platter.left().into_iter().enumerate() {
                let mut s = Disk::holding(left, None).open().unwrap();
                assert!(
                    Image::of(&s).lies_between(last, next),
                    "torn at operation {cut}, disk {n}"
                );
                goes_on(&mut s);
            }
            if let Some(op) = ops.get(cut) {
                platter.take(op.clone());
            }
        }
    }
}

#[test]
fn a_call_tried_again_after_one_refused_operation_harms_nothing() {
    let (mut refused, mut unseen) = (0, 0);
    for steps in [&CHAIN[..], &IMPORT] {
        // Each step from the file the ones before it left.
        let mut file = created();
        for step in steps {
            let disk = Disk::holding(file.clone(), None);
            let mut s = disk.open().unwrap();
            let last = Image::of(&s);
            step(&mut s).unwrap();
            let next = Image::of(&s);
            drop(s);
            for at in 0..disk.ops() {
                let disk = Disk::holding(file.clone(), Some(at));
                // The caller tries the same call again. The engine takes
                // nothing more after an error of the disk's, nor the store
                // after a commit it cannot tell of.
                if let Ok(mut s) = disk.open() {
                    if step(&mut s).is_ok() {
                        unseen += 1;
                    } else {
                        assert!(step(&mut s).is_err(), "operation {at}");
                        refused += 1;
                    }
                }
                let mut s = Disk::holding(disk.seen(), None).open().unwrap();
                assert!(Image::of(&s).lies_between(&last, &next), "operation {at}");
                goes_on(&mut s);
            }
            file = disk.seen();
        }
    }
    // Those a caller does not see come in the drop and at the end of a
    // compaction.
    assert!(refused > unseen && unseen > 0, "{refused} and {unseen}");
}
