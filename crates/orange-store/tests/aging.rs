//! How the chain store slows down as full blocks pile up, on the store alone
//! (spec 22 §3, §8): no kernel, no driver, no network. A measurement, ignored
//! by default; it takes about two minutes:
//!
//! ```text
//! cargo test --release -p orange-store --test aging -- --ignored --nocapture
//! ```
//!
//! `TMPDIR` says which disk; the store file grows to about 1 GiB there.
//!
//! The blocks write the keys that a full block of `orange-node`'s `limits`
//! test writes (its large calls, the most storage writes that fit a block):
//! 5 700 held slots overwritten and a dozen keys of accounts, receipts and
//! bookkeeping. They reach the store as a node's do: an overlay's writes,
//! the header's trie taken before the bookkeeping, a seal, a prune to the
//! history budget of spec 20 §5.1, and the flush of the finalized height.
//! With the default budget the store keeps 92 versions, so it forgets
//! nothing for the first 91 blocks and one version with every block after.
//!
//! One line is printed for every ten blocks, in medians per block:
//!
//! - **hash**: updating the tries, which is no work of the disk's;
//! - **seal**, **prune**, **flush**: the store's three transactions;
//! - **probe**: 4 096 scattered pages written to a file of their own and
//!   synced, right after those blocks: what the disk gives at that moment.
//!
//! A last line sums up the blocks that pruned, since those are the ones a
//! node lives with, and says how long the file takes to open again.
//!
//! `ORANGE_STORE_BLOCKS` sets how many blocks (100) and
//! `ORANGE_STORE_HISTORY_KEYS` the history budget (524 288 key writes): a
//! budget of 60 000 begins to prune after ten blocks, on a small store, which
//! tells the cost of pruning from that of size. `ORANGE_STORE_SLOTS` sets the
//! slots held (50 000), and `ORANGE_STORE_RANDOM` has each block overwrite
//! slots anywhere among them instead of the next ones in turn. In turn, the
//! trie nodes one block writes are all replaced by the same later one, which
//! suits a store that keeps them together; anywhere, they go a few at a time.
//!
//! On 2026-12-25, on an M4 Pro Mac with other work running (load averages 5 to
//! 14), 110 blocks with the defaults took the store 34 ms a block at first,
//! 41 ms at 90 blocks and 66 ms once it pruned, 73 ms at the 95th percentile;
//! a million slots overwritten at random 162 ms, 159 ms and 218 ms; and 500
//! blocks at a budget of 60 000 about 105 ms a block while pruning, the file
//! at 128 MiB from the 20th block to the last. Format 1, which kept nodes
//! under their hashes (spec 22 §3.1), took 1 833 ms, 6 290 ms and 817 ms for
//! the blocks that pruned, the same hour on the same machine.
//!
//! The assertions are about correctness only. Nothing fails for being slow.

use std::fmt::Write as _;
use std::io::{Seek, SeekFrom, Write as _};
use std::time::{Duration, Instant};

use orange_host::{Overlay, Storage};
use orange_scratch::Scratch;
use orange_store::DiskStore;
use orange_trie::keccak256;

/// Slots held from the genesis on, overwritten in turn.
const HELD: usize = 50_000;
/// Slots one block overwrites.
const WRITES: u64 = 5_700;
/// Accounts of the genesis.
const ACCOUNTS: u64 = 1_000;
/// A node's default history budget: 1 024 blocks of 512 key writes.
const HISTORY_KEYS: usize = 1_024 * 512;
/// Blocks a line sums up.
const LINE: usize = 10;

fn setting(name: &str, default: usize) -> usize {
    std::env::var(name).map_or(default, |n| n.parse().expect("a number"))
}

/// `prefix`, then the first `len` bytes of a hash that `n` names.
fn key(prefix: &str, n: u64, len: usize) -> Vec<u8> {
    let name = keccak256(&[prefix.as_bytes(), &n.to_be_bytes()].concat());
    [prefix.as_bytes(), &name[..len]].concat()
}

fn slot(i: u64) -> Vec<u8> {
    [b"slot/".as_slice(), &[0xC0; 20], &key("", i, 32)].concat()
}

/// A value of `len` bytes that no other `n` has.
fn value(n: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0xA5; len];
    out[..8].copy_from_slice(&n.to_be_bytes());
    out
}

/// What the store's work on one block took.
struct Spent {
    hash: Duration,
    seal: Duration,
    prune: Duration,
    flush: Duration,
}

impl Spent {
    fn store(&self) -> Duration {
        self.seal + self.prune + self.flush
    }
}

/// Runs `work` and returns what it took.
fn timed(work: impl FnOnce()) -> Duration {
    let start = Instant::now();
    work();
    start.elapsed()
}

/// Which slots the blocks overwrite.
struct Slots {
    held: u64,
    random: bool,
}

impl Slots {
    /// The slot that write `n`, counted from the first block on, goes to.
    fn written_by(&self, n: u64) -> Vec<u8> {
        if self.random {
            let any = keccak256(&n.to_le_bytes());
            let any = u64::from_be_bytes(any[..8].try_into().unwrap());
            return slot(any % self.held);
        }
        slot(n % self.held)
    }
}

/// One full block at `height`, as a node's step makes it.
fn block(state: &mut Overlay<DiskStore>, height: u64, slots: &Slots, budget: usize) -> Spent {
    let mut header = None;
    let hash = timed(|| {
        state.push();
        let first = (height - 1) * WRITES;
        for i in first..first + WRITES {
            state.set(&slots.written_by(i), &value(height, 32));
        }
        for n in 0..3 {
            state.set(&key("acct/", n, 20), &value(height, 56));
        }
        for n in 2 * height..2 * height + 2 {
            state.set(&key("receipt/", n, 32), &value(n, 104));
            state.set(&key("txraw/", n, 32), &value(n, 197));
        }
        header = Some(state.state_trie());
        // The bookkeeping, which is not under the header's root.
        let number = height.to_be_bytes();
        state.set(&[b"block/", &number[..]].concat(), &value(height, 511));
        state.set(&[b"bnum/", &number[..]].concat(), &value(height, 32));
        state.set(&key("bhash/", height, 32), &number);
        state.set(b"meta/height", &number);
        state.set(b"meta/parent", &value(height, 32));
        let log = [b"local/log/prop/", &number[..]].concat();
        state.set(&log, &value(height, 700));
        state.commit();
    });
    let store = state.base_mut();
    let seal = timed(|| store.seal(height, header.as_ref()).unwrap());
    let prune = timed(|| store.prune(store.oldest_within(budget)).unwrap());
    let flush = timed(|| {
        store.set(b"local/finalized", &height.to_be_bytes());
        store.flush().unwrap();
    });
    Spent {
        hash,
        seal,
        prune,
        flush,
    }
}

/// Writes 4 096 pages out of order into a file at `path` and syncs it.
fn probe(path: &std::path::Path) -> Duration {
    const PAGES: u64 = 4_096;
    let mut file = std::fs::File::create(path).unwrap();
    timed(|| {
        for i in 0..PAGES {
            // An odd factor visits every page once.
            let page = i * 1_597 % PAGES;
            file.seek(SeekFrom::Start(page * 4_096)).unwrap();
            file.write_all(&[0xA5; 4_096]).unwrap();
        }
        file.sync_data().unwrap();
    })
}

/// The load averages of the last 1, 5 and 15 minutes, as `uptime` has them.
fn load() -> String {
    let out = std::process::Command::new("uptime").output();
    out.ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.rsplit(':').next().map(|l| l.trim().to_owned()))
        .unwrap_or_else(|| "unknown".to_owned())
}

/// The median of `part` over `blocks`, in milliseconds.
fn median(blocks: &[Spent], part: impl Fn(&Spent) -> Duration) -> f64 {
    let mut all: Vec<Duration> = blocks.iter().map(part).collect();
    all.sort_unstable();
    all[all.len() / 2].as_secs_f64() * 1e3
}

#[test]
#[ignore = "timing; run explicitly in release mode"]
fn full_blocks_pile_up() {
    let blocks = setting("ORANGE_STORE_BLOCKS", 100) as u64;
    let budget = setting("ORANGE_STORE_HISTORY_KEYS", HISTORY_KEYS);
    let slots = Slots {
        held: setting("ORANGE_STORE_SLOTS", HELD) as u64,
        random: setting("ORANGE_STORE_RANDOM", 0) != 0,
    };
    if cfg!(debug_assertions) {
        eprintln!("UNOPTIMIZED build, figures mean nothing");
    }
    let dir = Scratch::dir("store", "aging");
    let probed = Scratch::new("store", "aging-probe");
    let mut state = Overlay::new(DiskStore::open(&dir).unwrap());
    for i in 0..slots.held {
        state.set(&slot(i), &value(u64::MAX, 32));
    }
    for n in 0..ACCOUNTS {
        state.set(&key("acct/", n, 20), &value(0, 56));
    }
    state.base_mut().seal(0, None).unwrap();
    eprintln!(
        "medians per block, ms\n\
         blocks      store   hash   seal  prune  flush  versions    nodes   MiB  KiB of entries  probe  load"
    );
    let mut spent = Vec::new();
    let mut pruning = Vec::new();
    let mut written = state.base().stats().write_bytes;
    for height in 1..=blocks {
        let before = state.base().versions().unwrap().0;
        spent.push(block(&mut state, height, &slots, budget));
        if state.base().versions().unwrap().0 > before {
            pruning.push(spent[spent.len() - 1].store());
        }
        if spent.len() < LINE && height < blocks {
            continue;
        }
        let done = state.base().stats();
        let mut line = format!("{:>4}-{height:<5}", height + 1 - spent.len() as u64);
        for part in [
            Spent::store,
            |s: &Spent| s.hash,
            |s: &Spent| s.seal,
            |s: &Spent| s.prune,
            |s: &Spent| s.flush,
        ] {
            let _ = write!(line, "{:>7.0}", median(&spent, part));
        }
        eprintln!(
            "{line}{:>10}{:>9}{:>6}{:>16}{:>7.0}  {}",
            done.versions,
            done.nodes,
            done.size_bytes >> 20,
            ((done.write_bytes - written) / spent.len() as u64) >> 10,
            probe(&probed).as_secs_f64() * 1e3,
            load()
        );
        written = done.write_bytes;
        spent.clear();
    }
    // The store holds what the blocks wrote, before and after a reopen.
    let root = state.state_trie().root();
    let store = state.base();
    let versions = store.versions().unwrap();
    assert_eq!(versions.1, blocks);
    assert!(store.history_keys() <= budget || versions.0 == versions.1);
    let last = slots.written_by(blocks * WRITES - 1);
    assert_eq!(store.get(&last), Some(value(blocks, 32)));
    drop(state);
    let start = Instant::now();
    let store = DiskStore::open(&dir).unwrap();
    let opened = start.elapsed().as_secs_f64() * 1e3;
    pruning.sort_unstable();
    let at = |percent: usize| {
        let ms = pruning.get((pruning.len() * percent / 100).min(pruning.len().max(1) - 1));
        ms.map_or(0.0, |d| d.as_secs_f64() * 1e3)
    };
    eprintln!(
        "{} blocks that pruned: median {:.0} ms, p95 {:.0} ms, worst {:.0} ms; \
         opened again in {opened:.0} ms, {} MiB",
        pruning.len(),
        at(50),
        at(95),
        at(100),
        store.stats().size_bytes >> 20
    );
    assert_eq!(store.versions(), Some(versions));
    assert_eq!(store.state_trie().root(), root);
    assert_eq!(store.get(&last), Some(value(blocks, 32)));
}
