//! The driver's node-local data on disk, so that a validator that restarts
//! resumes the view it left with what it did there and never votes twice in
//! one view (spec 06 §4.2, spec 08 §3 and §7).
//!
//! A store is a directory with two files: [`STATE_FILE`], the latest
//! `PersistState`, replaced atomically; and [`JOURNAL_FILE`], every
//! `persist_set` the kernel made, appended in order as `key length ‖ value
//! length` (both `u32` little-endian) `‖ key ‖ value`. Opening a store
//! replays the journal into the tables the node opens with and reads the
//! state the driver resumes from; a record cut short by a crash is dropped,
//! since nothing that depended on it was ever sent. The host syncs the store
//! before it sends anything the driver produced ([`crate::Transport::poll`]),
//! so a vote a peer holds is always a vote the node remembers after a
//! restart. The journal is rewritten from the live tables once it outgrows
//! twice them by more than [`COMPACTION_SLACK`], which is looked at each
//! time the journal has grown by [`COMPACTION_CHECK`]: measuring the tables
//! costs a pass over them, too much for every sync, which comes before
//! every send. For the same reason a sync rewrites at most
//! [`COMPACTION_STEP`] of them and the next goes on from there: with the
//! bulk lane full (spec 06 §5.2) the tables hold some 300 MB, which every
//! validator would otherwise write at about the same block, between two
//! messages.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::ops::Bound;
use std::path::{Path, PathBuf};

use orange_abi::bridge::anchor;

use crate::durable::{replace, sync};

/// The latest `PersistState`.
pub const STATE_FILE: &str = "driver.state";

/// The journal of `persist_set` writes.
pub const JOURNAL_FILE: &str = "persist.log";

/// How far the journal may outgrow twice the live tables before it is
/// rewritten from them.
pub const COMPACTION_SLACK: u64 = 1 << 20;

/// How much the journal grows between two looks at whether it should be
/// compacted.
pub const COMPACTION_CHECK: u64 = COMPACTION_SLACK / 4;

/// How much of the tables one sync rewrites when it compacts the journal,
/// and the rest of the record that passes it.
pub const COMPACTION_STEP: usize = 1 << 20;

/// The new journal while it is written, beside the old one.
const COMPACTION_FILE: &str = "persist.tmp";

/// The node-local tables and driver state.
pub type Tables = BTreeMap<Vec<u8>, Vec<u8>>;

/// An open store directory.
#[derive(Debug)]
pub struct DriverStore {
    dir: PathBuf,
    journal: File,
    journal_len: u64,
    /// What `open` read, until the host takes it.
    loaded: Option<(Tables, Option<Vec<u8>>)>,
    /// `persist_set` writes not yet journaled.
    pub(crate) pending: Vec<(Vec<u8>, Vec<u8>)>,
    /// The state as last written.
    last_state: Option<Vec<u8>>,
    /// The journal length at which compaction is next looked at.
    check_at: u64,
    compaction: Option<Compaction>,
    /// Whether the journal got its name since the directory was last synced.
    renamed: bool,
}

/// A journal being rewritten: the tables up to a key as they were when the
/// rewrite passed them, and every write since it began, which the journal in
/// use gets too.
#[derive(Debug)]
struct Compaction {
    file: File,
    len: u64,
    /// The last key copied from the tables.
    after: Option<Vec<u8>>,
}

impl Compaction {
    /// Adds the writes `since` the last call and up to [`COMPACTION_STEP`]
    /// more of the tables; whether that was the rest of them.
    fn step(&mut self, since: &[u8], live: &Tables) -> io::Result<bool> {
        let mut bytes = since.to_vec();
        let from = self
            .after
            .as_ref()
            .map_or(Bound::Unbounded, Bound::Excluded);
        let mut rest = live.range::<Vec<u8>, _>((from, Bound::Unbounded));
        let mut last = None;
        let whole = loop {
            if bytes.len() >= since.len() + COMPACTION_STEP {
                break false;
            }
            let Some((key, value)) = rest.next() else {
                break true;
            };
            record(&mut bytes, key, value);
            last = Some(key.clone());
        };
        self.after = last.or(self.after.take());
        self.file.write_all(&bytes)?;
        self.file.sync_data()?;
        self.len += bytes.len() as u64;
        Ok(whole)
    }
}

/// A record's length field: `persist_set` takes `u32` lengths (spec 05 §4.6).
fn length(n: usize) -> [u8; 4] {
    u32::try_from(n)
        .expect("persist_set lengths are u32")
        .to_le_bytes()
}

/// One journal record.
fn record(out: &mut Vec<u8>, key: &[u8], value: &[u8]) {
    out.extend_from_slice(&length(key.len()));
    out.extend_from_slice(&length(value.len()));
    out.extend_from_slice(key);
    out.extend_from_slice(value);
}

/// The tables a journal holds, and how many of its bytes are whole records.
fn replay(bytes: &[u8]) -> (Tables, u64) {
    let mut tables = Tables::new();
    let mut at = 0usize;
    while let Some(header) = bytes.get(at..at + 8) {
        let key_len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let value_len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
        let key_end = at + 8 + key_len;
        let Some(key) = bytes.get(at + 8..key_end) else {
            break;
        };
        let Some(value) = bytes.get(key_end..key_end + value_len) else {
            break;
        };
        tables.insert(key.to_vec(), value.to_vec());
        at = key_end + value_len;
    }
    (tables, at as u64)
}

/// How many bytes `tables` take as journal records.
fn serialized_len(tables: &Tables) -> u64 {
    tables
        .iter()
        .map(|(key, value)| 8 + key.len() as u64 + value.len() as u64)
        .sum()
}

fn open_journal(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(path)
}

impl DriverStore {
    /// Opens the store in `dir`, creating it when it does not exist, and
    /// reads what a previous run left.
    ///
    /// # Errors
    /// If the directory or either file cannot be created or read.
    pub fn open(dir: &Path) -> io::Result<DriverStore> {
        fs::create_dir_all(dir)?;
        let mut journal = open_journal(&dir.join(JOURNAL_FILE))?;
        let mut bytes = Vec::new();
        journal.read_to_end(&mut bytes)?;
        let (tables, complete) = replay(&bytes);
        if complete < bytes.len() as u64 {
            // A record cut short by a crash was never synced before a send
            // that relied on it; the journal ends at the last whole one.
            journal.set_len(complete)?;
        }
        let state = match fs::read(dir.join(STATE_FILE)) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        Ok(DriverStore {
            dir: dir.to_path_buf(),
            journal,
            journal_len: complete,
            last_state: state.clone(),
            loaded: Some((tables, state)),
            pending: Vec::new(),
            check_at: 0,
            compaction: None,
            renamed: false,
        })
    }

    /// The directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// What the previous run left, once: the tables to open the node with
    /// and the state to start the driver from.
    pub fn take_loaded(&mut self) -> (Tables, Option<Vec<u8>>) {
        self.loaded.take().unwrap_or_default()
    }

    /// Whether anything waits to be written.
    #[must_use]
    pub fn is_dirty(&self, state: Option<&[u8]>) -> bool {
        !self.pending.is_empty() || (state.is_some() && self.last_state.as_deref() != state)
    }

    /// Writes the driver `state` when it changed and the pending
    /// `persist_set` writes, synced to disk, and compacts the journal, a
    /// step in each call, when it has outgrown the `live` tables. The state goes first: a crash in
    /// between leaves a state that knows every vote, with tables that may
    /// lack the last proposal, which the driver asks its peers for again.
    ///
    /// # Errors
    /// The first write that fails; what failed to reach disk is written
    /// again by the next call.
    pub fn sync(&mut self, state: Option<&[u8]>, live: &Tables) -> io::Result<()> {
        if let Some(state) = state
            && self.last_state.as_deref() != Some(state)
        {
            replace(&self.dir.join(STATE_FILE), state)?;
            self.last_state = Some(state.to_vec());
        }
        // A power cut could bring the old journal back, without what the new
        // one got since.
        if self.renamed {
            sync(&self.dir)?;
            self.renamed = false;
        }
        let mut bytes = Vec::new();
        if !self.pending.is_empty() {
            for (key, value) in &self.pending {
                record(&mut bytes, key, value);
            }
            // A write that failed part way left its first bytes behind:
            // the batch goes after the last whole record, not after them.
            self.journal.set_len(self.journal_len)?;
            self.journal.write_all(&bytes)?;
            self.journal.sync_data()?;
            self.journal_len += bytes.len() as u64;
            self.pending.clear();
        }
        // Taken: one that fails is given up, and the next call begins anew.
        let compaction = match self.compaction.take() {
            Some(running) => running,
            None if self.journal_len < self.check_at => return Ok(()),
            None if self.journal_len > 2 * serialized_len(live) + COMPACTION_SLACK => {
                // What the file already has, of a run that stopped, goes.
                let file = open_journal(&self.dir.join(COMPACTION_FILE))?;
                file.set_len(0)?;
                bytes.clear();
                Compaction {
                    file,
                    len: 0,
                    after: None,
                }
            }
            None => {
                self.check_at = self.journal_len + COMPACTION_CHECK;
                return Ok(());
            }
        };
        self.compact(compaction, &bytes, live)
    }

    /// Goes on with a compaction, and puts the new journal in place once it
    /// has all of the tables.
    fn compact(&mut self, mut to: Compaction, since: &[u8], live: &Tables) -> io::Result<()> {
        if !to.step(since, live)? {
            self.compaction = Some(to);
            return Ok(());
        }
        fs::rename(self.dir.join(COMPACTION_FILE), self.dir.join(JOURNAL_FILE))?;
        self.renamed = true;
        self.journal = to.file;
        self.journal_len = to.len;
        self.check_at = self.journal_len + COMPACTION_CHECK;
        sync(&self.dir)?;
        self.renamed = false;
        Ok(())
    }
}

/// The tables keyed by a height, little-endian after the prefix: the
/// finalized proposal's hash, its vote certificate and its threshold
/// certificate.
const BY_HEIGHT: [&[u8]; 3] = [b"final/", b"cert/", b"bcert/"];

/// The tables keyed by a view, little-endian after the prefix: block votes,
/// finalize votes and threshold partials per `(view, hash)`, and the
/// notarized hash per view.
const BY_VIEW: [&[u8]; 4] = [b"votes/", b"fin/", b"part/", b"notar/"];

/// The first hash each validator signed per kind and view: `sig/ ‖ kind ‖
/// view ‖ validator`.
const SIGNED: &[u8] = b"sig/";

/// What the reference kernel's driver keeps of each DKG run it took part
/// in (spec 15 §6.4): what it sent in each phase, `dkg/out/ ‖ epoch ‖
/// phase`; its rotation share, `dkg/rshare2/ ‖ active ‖ target`; and the
/// handoff it combined, `dkg/handoff/ ‖ target ‖ epoch`; ids and epochs
/// big-endian. Each prefix with where, after it, the epoch it is pruned by
/// lies.
const BY_RUN: [(&[u8], usize); 3] = [(b"dkg/out/", 0), (b"dkg/rshare2/", 8), (b"dkg/handoff/", 8)];

/// How many epochs of DKG runs, counting back from the newest the tables
/// hold, a node keeps the records of (spec 22 §8.1). A run is over within
/// the epoch after its own; the margin covers any key age.
pub const DKG_RETENTION: u64 = 256;

/// The epoch a DKG run record of `key` belongs to, if it is one.
fn run_epoch(key: &[u8]) -> Option<u64> {
    let (prefix, at) = BY_RUN.iter().find(|(p, _)| key.starts_with(p))?;
    let bytes = key.get(prefix.len() + at..prefix.len() + at + 8)?;
    Some(u64::from_be_bytes(bytes.try_into().ok()?))
}

/// The `u64` that starts at `at` in `bytes`, little-endian.
fn le64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

/// A stored threshold certificate and what the proposal it certifies
/// anchors (spec 17 §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertifiedAnchor {
    /// The certificate's bytes (spec 12 §7).
    pub certificate: Vec<u8>,
    /// The height the certified proposal anchors; 0 for none.
    pub height: u64,
}

/// The threshold certificate `tables` hold for the finalized `height`, with
/// the height that the proposal it names anchors, read in place: the kernel's `finality_proof` query answers with the
/// proposal's hash preimage, for which it decodes and hashes the whole
/// proposal, up to a megabyte and more, and a relayer that looks for the
/// certificate it needs would have it do so for a thousand of them.
/// Nothing here is checked: a certificate chosen by this is then asked for.
#[must_use]
pub fn certified_anchor(tables: &Tables, height: u64) -> Option<CertifiedAnchor> {
    let certificate = tables.get(&[b"bcert/".as_slice(), &height.to_le_bytes()].concat())?;
    let hash = orange_abi::rotation::threshold_certificate(certificate)?.block_hash;
    let proposal = tables.get(&[b"prop/".as_slice(), &hash].concat())?;
    Some(CertifiedAnchor {
        certificate: certificate.clone(),
        height: le64(proposal, anchor::ANCHOR_HEIGHT)?,
    })
}

/// Deletes from `tables` what consensus no longer needs below `cutoff`, a
/// finalized height (spec 22 §8.1): the proposals of heights below it, the
/// hash and certificates of every finalized height below it, and the
/// proposals, votes, partials, notarizations and first signatures of the
/// views below the view of the proposal finalized at `cutoff`, whatever
/// height such a proposal claims: a faulty leader chooses it, and the views
/// of the proposals finalized from `cutoff` up rise with their heights; and
/// the records of the
/// DKG runs more than [`DKG_RETENTION`] epochs older than the newest.
/// Everything else (the driver state, the entry and tip certificates,
/// evidence, the DKG pool) stays. Returns how many entries went.
pub fn prune_tables(tables: &mut Tables, cutoff: u64) -> usize {
    let newest_run = tables.keys().filter_map(|k| run_epoch(k)).max();
    let view_at = tables
        .get(&[b"final/".as_slice(), &cutoff.to_le_bytes()].concat())
        .and_then(|hash| tables.get(&[b"prop/".as_slice(), hash].concat()))
        .and_then(|proposal| le64(proposal, 0));
    let before = tables.len();
    tables.retain(|key, value| {
        let below = |bytes: &[u8], at: usize| {
            view_at.is_some_and(|v| le64(bytes, at).is_some_and(|w| w < v))
        };
        if let Some(prefix) = BY_HEIGHT.iter().find(|p| key.starts_with(p)) {
            return le64(key, prefix.len()).is_none_or(|h| h >= cutoff);
        }
        if key.starts_with(b"prop/") {
            // A proposal's encoding starts with its view and its height.
            return le64(value, 8).is_none_or(|h| h >= cutoff) && !below(value, 0);
        }
        if let Some(prefix) = BY_VIEW.iter().find(|p| key.starts_with(p)) {
            return !below(key, prefix.len());
        }
        if key.starts_with(SIGNED) {
            return !below(key, SIGNED.len() + 1);
        }
        if let (Some(epoch), Some(newest)) = (run_epoch(key), newest_run) {
            return epoch + DKG_RETENTION >= newest;
        }
        true
    });
    before - tables.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_anchor_is_read_in_place() {
        let hash = [7; 32];
        let certificate = orange_abi::rotation::certificate_bytes(3, 9, &hash, &[1; 48]);
        let mut proposal = vec![0u8; 200];
        proposal[56..64].copy_from_slice(&8u64.to_le_bytes());
        let certified = [b"bcert/".as_slice(), &9u64.to_le_bytes()].concat();
        let named = [b"prop/".as_slice(), &hash].concat();
        let mut tables = Tables::new();
        assert_eq!(certified_anchor(&tables, 9), None);
        tables.insert(certified.clone(), certificate.clone());
        assert_eq!(certified_anchor(&tables, 9), None);
        tables.insert(named.clone(), proposal);
        let found = CertifiedAnchor {
            certificate,
            height: 8,
        };
        assert_eq!(certified_anchor(&tables, 9), Some(found));
        // Torn records answer nothing.
        tables.insert(named, vec![0; 60]);
        assert_eq!(certified_anchor(&tables, 9), None);
        tables.insert(certified, vec![2]);
        assert_eq!(certified_anchor(&tables, 9), None);
    }

    fn scratch(name: &str) -> orange_scratch::Scratch {
        orange_scratch::Scratch::new("store", name)
    }

    fn tables(pairs: &[(&[u8], &[u8])]) -> Tables {
        pairs
            .iter()
            .map(|(k, v)| (k.to_vec(), v.to_vec()))
            .collect()
    }

    #[test]
    fn pruning_keeps_what_consensus_still_needs() {
        let at = |prefix: &[u8], n: u64| [prefix, &n.to_le_bytes()[..]].concat();
        // Proposals: view and height first, as the encoding starts.
        let proposal = |view: u64, height: u64| [view.to_le_bytes(), height.to_le_bytes()].concat();
        let mut t = Tables::new();
        for b in 1..=6u8 {
            let (h, hash) = (u64::from(b), [b; 32]);
            t.insert(at(b"final/", h), hash.to_vec());
            t.insert(at(b"cert/", h), vec![1]);
            t.insert(at(b"bcert/", h), vec![2]);
            t.insert([b"prop/".as_slice(), &hash].concat(), proposal(10 * h, h));
            t.insert([at(b"votes/", 10 * h), hash.to_vec()].concat(), vec![3]);
            t.insert([at(b"fin/", 10 * h), hash.to_vec()].concat(), vec![3]);
            t.insert([at(b"part/", 10 * h), hash.to_vec()].concat(), vec![3]);
            t.insert(at(b"notar/", 10 * h), hash.to_vec());
            t.insert(
                [b"sig/".as_slice(), &[1], &(10 * h).to_le_bytes(), &[0; 4]].concat(),
                vec![4],
            );
        }
        // A proposal that lost its view at height 2, the driver's own keys,
        // evidence, and keys too short to carry a height or a view.
        t.insert(b"prop/fork".to_vec(), proposal(21, 2));
        // Two that a faulty leader gave a height no chain reaches: the one of a
        // view left behind goes, whatever its height.
        t.insert(b"prop/high".to_vec(), proposal(39, u64::MAX));
        t.insert(b"prop/ahead".to_vec(), proposal(41, u64::MAX));
        t.insert(b"simplex/state".to_vec(), vec![5]);
        t.insert(b"evidence/x".to_vec(), vec![6]);
        t.insert(b"final/x".to_vec(), vec![7]);
        t.insert(b"prop/short".to_vec(), vec![8]);
        t.insert(b"votes/x".to_vec(), vec![9]);
        // DKG run records: epochs 3 and 300 of each kind; 3 is more than
        // DKG_RETENTION epochs older than 300. A record too short to name
        // its epoch, and the pool, stay.
        let run = |prefix: &[u8], epoch: u64, at: usize| {
            let mut key = prefix.to_vec();
            key.extend(vec![0; at]);
            key.extend(epoch.to_be_bytes());
            key.push(1);
            key
        };
        for epoch in [3, 300] {
            t.insert(run(b"dkg/out/", epoch, 0), vec![10]);
            t.insert(run(b"dkg/rshare2/", epoch, 8), vec![10]);
            t.insert(run(b"dkg/handoff/", epoch, 8), vec![10]);
        }
        t.insert(b"dkg/out/x".to_vec(), vec![11]);
        t.insert(b"dkg/pool".to_vec(), vec![12]);
        let all = t.len();
        // Below height 4 and view 40 everything goes: three heights of nine
        // entries each, the fork's proposal and the high one; and the three
        // records of the old DKG run.
        assert_eq!(prune_tables(&mut t, 4), 3 * 9 + 2 + 3);
        assert_eq!(t.len(), all - 32);
        assert!(t.contains_key(b"prop/ahead".as_slice()));
        for kept in [
            run(b"dkg/out/", 300, 0),
            run(b"dkg/rshare2/", 300, 8),
            run(b"dkg/handoff/", 300, 8),
            b"dkg/out/x".to_vec(),
            b"dkg/pool".to_vec(),
        ] {
            assert!(t.contains_key(&kept), "{kept:?}");
        }
        for h in 4..=6u64 {
            assert!(t.contains_key(&at(b"final/", h)));
            assert!(t.contains_key(&at(b"notar/", 10 * h)));
        }
        assert!(!t.contains_key(&at(b"final/", 3)));
        assert!(!t.contains_key(&at(b"notar/", 30)));
        for kept in [
            &b"simplex/state"[..],
            b"evidence/x",
            b"final/x",
            b"prop/short",
            b"votes/x",
        ] {
            assert!(t.contains_key(kept), "{kept:?}");
        }
        // Again at the same height: nothing more. At a height the tables do
        // not hold, the view-keyed entries stay, the heights go.
        assert_eq!(prune_tables(&mut t, 4), 0);
        let mut gap = t.clone();
        gap.remove(&at(b"final/", 5));
        assert_eq!(prune_tables(&mut gap, 5), 4);
        assert!(gap.contains_key(&at(b"notar/", 40)));
    }

    #[test]
    fn a_fresh_store_is_empty_and_a_synced_one_comes_back() {
        let dir = scratch("roundtrip");
        let mut store = DriverStore::open(&dir).unwrap();
        assert_eq!(store.dir(), dir.path());
        assert_eq!(store.take_loaded(), (Tables::new(), None));
        assert_eq!(store.take_loaded(), (Tables::new(), None));
        assert!(!store.is_dirty(None));
        // Nothing to write: no files change.
        store.sync(None, &Tables::new()).unwrap();
        assert!(!dir.join(STATE_FILE).exists());
        store.pending.push((b"a".to_vec(), b"1".to_vec()));
        assert!(store.is_dirty(None));
        assert!(store.is_dirty(Some(b"s1")));
        let live = tables(&[(b"a", b"1")]);
        store.sync(Some(b"s1"), &live).unwrap();
        assert!(!store.is_dirty(Some(b"s1")));
        assert!(store.is_dirty(Some(b"s2")));
        store.pending.push((b"a".to_vec(), b"2".to_vec()));
        store.pending.push((b"b".to_vec(), b"".to_vec()));
        let live = tables(&[(b"a", b"2"), (b"b", b"")]);
        store.sync(Some(b"s2"), &live).unwrap();
        // The same state again is not rewritten.
        let written = fs::metadata(dir.join(STATE_FILE))
            .unwrap()
            .modified()
            .unwrap();
        store.sync(Some(b"s2"), &live).unwrap();
        assert_eq!(
            fs::metadata(dir.join(STATE_FILE))
                .unwrap()
                .modified()
                .unwrap(),
            written
        );
        drop(store);
        let mut again = DriverStore::open(&dir).unwrap();
        assert_eq!(again.take_loaded(), (live.clone(), Some(b"s2".to_vec())));
        assert!(!again.is_dirty(Some(b"s2")));
        // A record cut short is dropped and the journal ends at the whole ones.
        let whole = fs::metadata(dir.join(JOURNAL_FILE)).unwrap().len();
        let mut journal = OpenOptions::new()
            .append(true)
            .open(dir.join(JOURNAL_FILE))
            .unwrap();
        journal.write_all(&[3, 0, 0, 0, 5, 0, 0, 0, b'x']).unwrap();
        drop(journal);
        let mut cut = DriverStore::open(&dir).unwrap();
        assert_eq!(cut.take_loaded().0, live);
        assert_eq!(fs::metadata(dir.join(JOURNAL_FILE)).unwrap().len(), whole);
        // What a write that failed part way left behind is overwritten by
        // the retry, not kept before it, where it would cut off every
        // record after it on the next open.
        let mut journal = OpenOptions::new()
            .append(true)
            .open(dir.join(JOURNAL_FILE))
            .unwrap();
        journal.write_all(&[0xff, 0xff, 0, 0, 0, 0, 0]).unwrap();
        drop(journal);
        cut.pending.push((b"c".to_vec(), b"3".to_vec()));
        cut.sync(None, &live).unwrap();
        drop(cut);
        let (retried, _) = DriverStore::open(&dir).unwrap().take_loaded();
        assert_eq!(retried.get(b"c".as_slice()), Some(&b"3".to_vec()));
        assert_eq!(retried.len(), live.len() + 1);
        // A header alone, and a key without its value, are cut short too.
        assert_eq!(replay(&[1, 0, 0, 0, 1, 0, 0, 0]).1, 0);
        assert_eq!(replay(&[1, 0, 0, 0, 1, 0, 0, 0, b'k']).1, 0);
        assert_eq!(replay(&[0, 0, 0, 0, 0, 0, 0, 0]).1, 8);
    }

    #[test]
    fn the_journal_is_compacted_once_it_outgrows_the_tables() {
        let dir = scratch("compact");
        let mut store = DriverStore::open(&dir).unwrap();
        let value = vec![7u8; 4096];
        let live = tables(&[(b"k", &value)]);
        // The tables are measured once, at the first sync, and then not
        // again until the journal has grown by COMPACTION_CHECK: a sync
        // comes before every send, and a pass over large tables each time
        // cost a node most of its time and memory (found by the soak test).
        store.pending.push((b"k".to_vec(), value.clone()));
        store.sync(Some(b"s"), &live).unwrap();
        assert_eq!(store.check_at, 4105 + COMPACTION_CHECK);
        store.sync(Some(b"s"), &live).unwrap();
        assert_eq!(store.check_at, 4105 + COMPACTION_CHECK);
        // Rewriting one key past the slack leaves a journal of one record,
        // looked at every COMPACTION_CHECK bytes of journal.
        for _ in 0..399 {
            store.pending.push((b"k".to_vec(), value.clone()));
            store.sync(Some(b"s"), &live).unwrap();
        }
        // 400 records would be 1 642 000 bytes; the rewrite kept the bound.
        let len = fs::metadata(dir.join(JOURNAL_FILE)).unwrap().len();
        assert!(
            len <= 2 * 4105 + COMPACTION_SLACK + COMPACTION_CHECK + 4105,
            "{len}"
        );
        assert!(len < 400 * 4105, "{len}");
        assert_eq!((len % 4105, store.journal_len), (0, len));
        // Appends continue on the rewritten journal.
        store.pending.push((b"j".to_vec(), b"2".to_vec()));
        store.sync(None, &live).unwrap();
        let mut again = DriverStore::open(&dir).unwrap();
        let (tables, state) = again.take_loaded();
        assert_eq!(tables.get(b"j".as_slice()), Some(&b"2".to_vec()));
        assert_eq!(tables.get(b"k".as_slice()), Some(&value));
        assert_eq!(state, Some(b"s".to_vec()));
    }

    /// Large tables are rewritten a step at a time, between which the driver
    /// goes on writing: before, behind and past the point the rewrite is at.
    #[test]
    fn a_compaction_takes_many_syncs_and_loses_nothing() {
        let dir = scratch("steps");
        let mut store = DriverStore::open(&dir).unwrap();
        let mut live = Tables::new();
        let set = |store: &mut DriverStore, live: &mut Tables, k: u8, v: u8| {
            let value = vec![v; COMPACTION_STEP / 4];
            store.pending.push((vec![k], value.clone()));
            live.insert(vec![k], value);
        };
        // Ten steps of tables, written twice and a little more.
        for round in 0..2 {
            (0..40).for_each(|k| set(&mut store, &mut live, k, round));
        }
        (0..5).for_each(|k| set(&mut store, &mut live, k, 2));
        store.sync(None, &live).unwrap();
        let tmp = dir.join(COMPACTION_FILE);
        let size = |path: &Path| fs::metadata(path).unwrap().len();
        let step = COMPACTION_STEP as u64;
        assert!((step..step + step / 2).contains(&size(&tmp)));
        // A crash here: the journal in use has it all, and the next run
        // begins the rewrite anew.
        let mut store = DriverStore::open(&dir).unwrap();
        assert!(store.take_loaded().0 == live);
        let mut syncs = 0;
        while tmp.exists() {
            // Behind the rewrite, and ahead of it until it is through.
            for k in [0, 39] {
                set(&mut store, &mut live, k, 3 + syncs);
            }
            let (before, was) = (size(&tmp), syncs);
            store.sync(None, &live).unwrap();
            syncs += 1;
            // A step and the writes of this sync, never the whole.
            if was > 0 && tmp.exists() {
                assert!(size(&tmp) - before < 2 * step, "{syncs}");
            }
            // The journal in use never lacks what was written.
            let kept = DriverStore::open(&dir).unwrap().take_loaded().0;
            assert!(kept == live, "{syncs}");
        }
        assert!((9..=12).contains(&syncs), "{syncs}");
        assert!(!tmp.exists());
        assert_eq!(size(&dir.join(JOURNAL_FILE)), store.journal_len);
        set(&mut store, &mut live, 7, 200);
        store.sync(None, &live).unwrap();
        assert!(DriverStore::open(&dir).unwrap().take_loaded().0 == live);
    }

    /// A compaction the disk refuses is given up and begun again; one whose
    /// new name the directory did not take is not relied on before it has.
    #[cfg(unix)]
    #[test]
    fn a_compaction_the_disk_refuses_is_begun_again() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("compact-refused");
        let mode = |mode| fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
        let mut store = DriverStore::open(&dir).unwrap();
        let live = tables(&[(b"k", &[7; 4096])]);
        for _ in 0..600 {
            store.pending.push((b"k".to_vec(), vec![7; 4096]));
        }
        // Nothing new can be made in the directory.
        mode(0o500);
        assert!(store.sync(None, &live).is_err());
        assert!(store.compaction.is_none() && store.pending.is_empty());
        // The rename goes through, the directory's sync does not.
        mode(0o300);
        assert!(store.sync(None, &live).is_err());
        assert_eq!((store.renamed, store.journal_len), (true, 4105));
        store.pending.push((b"l".to_vec(), b"1".to_vec()));
        assert!(store.sync(None, &live).is_err());
        assert_eq!(store.pending.len(), 1);
        mode(0o700);
        store.sync(None, &live).unwrap();
        assert!(!store.renamed);
        let kept = DriverStore::open(&dir).unwrap().take_loaded().0;
        assert_eq!((kept.len(), kept[&b"k"[..]].len()), (2, 4096));
    }

    #[cfg(unix)]
    #[test]
    fn disk_refusals_are_reported_and_retried() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("refusals");
        let mut store = DriverStore::open(&dir).unwrap();
        store.pending.push((b"a".to_vec(), b"1".to_vec()));
        let live = tables(&[(b"a", b"1")]);
        // A directory that cannot be written refuses the state file.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        assert!(store.sync(Some(b"s"), &live).is_err());
        assert!(store.is_dirty(Some(b"s")));
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        store.sync(Some(b"s"), &live).unwrap();
        assert!(!store.is_dirty(Some(b"s")));
        // A directory that cannot be read cannot be synced, and the state
        // renamed into it is not durable until it is: written again.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o300)).unwrap();
        assert!(store.sync(Some(b"t"), &live).is_err());
        assert!(store.is_dirty(Some(b"t")));
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        store.sync(Some(b"t"), &live).unwrap();
        assert!(!store.is_dirty(Some(b"t")));
        // A state file that cannot be read, or a journal that cannot be opened, refuses to open.
        fs::set_permissions(dir.join(STATE_FILE), fs::Permissions::from_mode(0o000)).unwrap();
        assert!(DriverStore::open(&dir).is_err());
        fs::set_permissions(dir.join(STATE_FILE), fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(dir.join(JOURNAL_FILE), fs::Permissions::from_mode(0o000)).unwrap();
        assert!(DriverStore::open(&dir).is_err());
        fs::set_permissions(dir.join(JOURNAL_FILE), fs::Permissions::from_mode(0o600)).unwrap();
        assert!(DriverStore::open(&dir).is_ok());
        // A file where the directory should be.
        let file = scratch("refusals-file");
        fs::write(&file, "x").unwrap();
        assert!(DriverStore::open(&file).is_err());
    }
}
