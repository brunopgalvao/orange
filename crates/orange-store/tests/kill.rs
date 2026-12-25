//! A process that writes blocks is killed at random moments, again and
//! again over one data directory (spec 22 §4): no block whose seal had
//! returned is ever lost, and every version kept reads back whole. The
//! crash tests inside the crate cut the power at every disk operation; this
//! one has the real file, the real lock and the real signal.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write as _};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use orange_fuzz::Rng;
use orange_host::Storage;
use orange_scratch::Scratch;
use orange_store::{DiskStore, Entries};
use orange_trie::{Trie, keccak256};

/// Names the data directory to the process that is killed.
const DIR: &str = "ORANGE_STORE_KILL_DIR";
const ROUNDS: u64 = 60;
/// Versions kept.
const WINDOW: u64 = 8;

/// The committed writes of block `version`: 40 of 400 keys, some deleted.
fn writes(version: u64) -> impl Iterator<Item = (Vec<u8>, Option<Vec<u8>>)> {
    (0..40).map(move |i| {
        let key = format!("acct/{}", (version * 7 + i * 13) % 400);
        let value = !(version + i).is_multiple_of(5);
        let value = value.then(|| [version.to_be_bytes(), i.to_be_bytes()].concat());
        (key.into_bytes(), value)
    })
}

/// Not a test of its own: what the killed process runs, block after block
/// from where its directory left off, saying which are sealed.
#[test]
fn the_writer() {
    let Some(dir) = std::env::var_os(DIR) else {
        return;
    };
    let mut store = DiskStore::open(Path::new(&dir)).unwrap();
    let mut out = std::io::stdout();
    let mut version = store.versions().map_or(0, |(_, latest)| latest + 1);
    loop {
        for (key, value) in writes(version) {
            match value {
                Some(value) => store.set(&key, &value),
                None => drop(store.delete(&key)),
            }
        }
        let header = store.state_trie();
        store.seal(version, Some(&header)).unwrap();
        writeln!(out, "\nsealed {version}").unwrap();
        out.flush().unwrap();
        let oldest = version.saturating_sub(WINDOW);
        store.prune(oldest).unwrap();
        writeln!(out, "\npruned {oldest}").unwrap();
        out.flush().unwrap();
        store.set(b"local/finalized", &version.to_be_bytes());
        store.flush().unwrap();
        version += 1;
    }
}

#[test]
fn a_killed_process_loses_no_sealed_block() {
    let dir = Scratch::dir("store", "kill");
    let mut rng = Rng::new(22);
    // What the state was after each block, by the writes alone.
    let mut state: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut states: BTreeMap<u64, Entries> = BTreeMap::new();
    let mut sealed = None;
    let mut pruned = 0;
    for round in 0..ROUNDS {
        let mut writer = Command::new(std::env::current_exe().unwrap())
            .args(["the_writer", "--exact", "--nocapture"])
            .env(DIR, dir.as_os_str())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(writer.stdout.take().unwrap()).lines();
        // What it says, up to a number of blocks sealed.
        let mut listen = |mut blocks: usize| {
            while blocks > 0
                && let Some(Ok(line)) = lines.next()
            {
                let number = |what| line.strip_prefix(what)?.parse::<u64>().ok();
                if let Some(version) = number("sealed ") {
                    sealed = Some(version);
                    blocks -= 1;
                }
                pruned = number("pruned ").unwrap_or(pruned);
            }
        };
        // A few blocks, or none, and then any moment of the next one; every
        // third time, right after a seal, most often before its prune.
        listen(rng.index(12));
        if round % 3 == 0 {
            listen(1);
        } else {
            std::thread::sleep(Duration::from_micros(rng.below(30_000)));
        }
        writer.kill().unwrap();
        writer.wait().unwrap();
        listen(usize::MAX);

        let store = DiskStore::open(&dir).unwrap();
        let Some((oldest, head)) = store.versions() else {
            assert_eq!(sealed, None, "round {round}");
            continue;
        };
        // The last block it said was sealed, or the one after, killed
        // between the seal and saying so.
        assert!(
            sealed.is_none_or(|v| (v..=v + 1).contains(&head)),
            "{sealed:?} and {head}"
        );
        let from = states.last_key_value().map_or(0, |(v, _)| v + 1);
        for version in from..=head {
            for (key, value) in writes(version) {
                match value {
                    Some(value) => drop(state.insert(key, value)),
                    None => drop(state.remove(&key)),
                }
            }
            states.insert(version, state.clone().into_iter().collect());
        }
        // Nor does a prune that had returned come undone. The store may hold
        // more than its window: every kill between a seal and its prune
        // leaves one version more, until a prune comes through.
        assert!((pruned..=head.saturating_sub(WINDOW)).contains(&oldest));
        for version in oldest..=head {
            assert_eq!(store.entries_at(version).unwrap(), states[&version]);
            let mut trie = Trie::new();
            for (key, value) in &states[&version] {
                trie.insert(key, value);
            }
            let kept = store.trie_at(version).unwrap();
            assert_eq!(kept.root(), trie.root());
            for (key, value) in states[&version].iter().step_by(17) {
                assert_eq!(kept.get(key), Some(keccak256(value)));
            }
        }
        sealed = Some(head);
        states.retain(|version, _| *version >= oldest);
    }
    // The kills left nothing behind either: pruned to its head, the store
    // holds one trie.
    let mut store = DiskStore::open(&dir).unwrap();
    let head = store.head();
    assert!(head > ROUNDS, "{head}");
    store.prune(head).unwrap();
    let mut trie = Trie::new();
    for (key, value) in &states[&head] {
        trie.insert(key, value);
    }
    assert_eq!(store.stats().nodes, trie.fresh().len() as u64);
}
