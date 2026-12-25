//! The chain store on disk (spec 22 §2–§4): one `redb` file per node.
//!
//! Tables:
//!
//! | Table | Key | Value |
//! |---|---|---|
//! | `state` | the stored key | `marks (12 bytes) ‖ value`: the flat state, `local/` keys included, each committed key with the versions that wrote it last |
//! | `gone` | the stored key | the marks of a deleted key that a kept version may have held |
//! | `past` | `(version, batch, first key)` | what the keys `version`'s span wrote held before it, in key order, a page's worth to a row (`past.rs`) |
//! | `chunks` | chunk id | up to 63 trie nodes that one transaction wrote (`chunks.rs`) |
//! | `stale` | `(version, part)` | the places of the nodes no version after `version` reaches |
//! | `dead` | chunk id | the nodes dropped from a chunk whose row still has them, and those the row has |
//! | `versions` | version | `root? ‖ written (u32) ‖ entries (u64) ‖ place (u64)`: the header root the version's trie is kept for, if any, and its place, how many keys its span wrote and how many committed entries it holds |
//! | `meta` | name | `latest`, `oldest`, `current` (the root of the state as it is) and `at` (its place), `entries`, `chunk` (the next chunk id), `held` (nodes), `spanned` (keys the open span has flushed), `kernel` (the code hash of the kernel that wrote last), `genesis` (the genesis root), `format` |
//!
//! A *version* is a sealed block height: the genesis state is version 0 and
//! each executed block seals its height. Between seals the store buffers the
//! kernel's writes in memory and reads through them; [`DiskStore::seal`]
//! writes the block's state, history, trie nodes and version row in one
//! transaction and [`DiskStore::flush`] writes the buffer without sealing
//! (after `kernel_init`, a finalization or a kernel switch).
//!
//! Everything a block adds besides the flat state lies together, in the
//! order blocks came: its trie nodes in chunks, each node naming the places
//! of its children, and its history under its version. What a block leaves
//! behind it finds by comparing the tries before and after, and lists under
//! the last version that needs it; pruning reads those lists. No node has a
//! count, and none is looked up by its hash.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};

use orange_host::storage::committed;
use orange_host::{Storage, Writes};
use orange_trie::{EMPTY, Fresh, Hash, NODE_LEN, NodeSource, SortedRoot, Stored, Trie};
use redb::{
    Database, ReadOnlyTable, ReadTransaction, ReadableDatabase, ReadableTable, Table,
    TableDefinition, TableHandle, WriteTransaction,
};

use crate::chunks::{self, CHUNKS, CLAIMED, DEAD, FIRST_CHUNK, Layout, Loader, STALE, Writer};
use crate::past::{self, GONE, MARKS, Marks, PAST, PastRead, Record, Runs, Then};

/// The file under the data directory that holds the chain store.
pub const CHAIN_FILE: &str = "chain.redb";

/// Entries of the state in key order: what a scan holds.
pub type Entries = Vec<(Vec<u8>, Vec<u8>)>;

/// A version the store does not keep: reading as it, or listing its
/// entries, needs history the store has pruned or never had. Holds the
/// versions it keeps, oldest and latest, `None` before the first seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotKept(pub Option<(u64, u64)>);

/// Where a new store file is laid out before it is renamed to [`CHAIN_FILE`].
pub const CREATING_FILE: &str = "chain.redb.new";

/// The store layout this release writes; a file of another format is refused
/// and left as it was. Format 1 kept trie nodes under their hashes.
pub const FORMAT: u32 = 2;

/// A file whose freed pages outweigh its live ones by this many bytes is
/// compacted when it is opened.
pub const COMPACTION_SLACK: u64 = 8 << 20;

/// The most memory the engine's page cache takes (spec 22 §8): the engine's
/// own default is 1 GiB, which a node grows into within an hour of blocks,
/// pages it wrote once and never reads again included.
pub const CACHE_BYTES: usize = 64 << 20;

/// The most versions one transaction of a prune forgets: a node that leaves
/// `--archive`, or shortens its window, has any number to forget, and a
/// transaction holds what it changes in memory.
pub const PRUNE_STEP: u64 = 64;

/// The engine, its page cache bounded by [`CACHE_BYTES`].
fn builder() -> redb::Builder {
    let mut builder = redb::Builder::new();
    builder.set_cache_size(CACHE_BYTES);
    builder
}

const STATE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("state");
const VERSIONS: TableDefinition<u64, &[u8]> = TableDefinition::new("versions");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

type StateTable<'txn> = Table<'txn, &'static [u8], &'static [u8]>;

/// Why the store could not do what was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// The database refused: an I/O error, a lock, a corrupt file.
    Db(String),
    /// The file is of another format than this release writes.
    Format(u32),
    /// The file's contents contradict each other.
    Corrupt(&'static str),
    /// A fault injected by `DiskStore::inject` (tests of crash recovery,
    /// built only with the `fault-injection` feature).
    #[cfg(any(test, feature = "fault-injection"))]
    Injected,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Db(why) => write!(f, "chain store: {why}"),
            StoreError::Format(found) => {
                let way = if *found < FORMAT {
                    ": to go on, stop the old host and join from a snapshot into a new data \
                     directory (--sync-from-peers or --snapshot)"
                } else {
                    ""
                };
                write!(
                    f,
                    "chain store: format {found}, this release reads format {FORMAT}; the file is \
                     left as it was{way}"
                )
            }
            StoreError::Corrupt(what) => write!(f, "chain store is corrupt: {what}"),
            #[cfg(any(test, feature = "fault-injection"))]
            StoreError::Injected => write!(f, "chain store: injected fault"),
        }
    }
}

impl std::error::Error for StoreError {}

/// `r` with the database's error, whichever of its types, as a store error.
pub(crate) fn ok<T, E: Into<redb::Error>>(r: Result<T, E>) -> Result<T, StoreError> {
    r.map_err(|e| StoreError::Db(e.into().to_string()))
}

/// A file system error, as a store error; by value, as `map_err` takes it.
#[allow(clippy::needless_pass_by_value)]
fn io_error(e: std::io::Error) -> StoreError {
    StoreError::Db(e.to_string())
}

/// A read the store cannot survive failing: a disk that errors under a
/// kernel call leaves the node nothing to answer with.
pub(crate) fn read<T>(r: Result<T, redb::StorageError>) -> T {
    r.expect("chain store read")
}

/// A fault to inject into the next write, for tests of crash recovery: not
/// part of a release build, only of this crate's tests and of builds with
/// the `fault-injection` feature, which other crates' tests enable.
#[cfg(any(test, feature = "fault-injection"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The next transaction is built and then dropped instead of committed,
    /// as a crash in the middle of a block's write leaves the file.
    DropNextCommit,
    /// The next transaction commits and the store is told it failed, as when
    /// the disk fails right after the commit reached it.
    LoseNextCommit,
}

/// What the store has done, for telemetry (spec 11 §4).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StoreStats {
    /// Size of the store file in bytes.
    pub size_bytes: u64,
    /// Bytes of keys, values and nodes written since the store was opened.
    pub write_bytes: u64,
    /// Bytes the last commit wrote.
    pub last_commit_bytes: u64,
    /// Transactions committed since the store was opened.
    pub commits: u64,
    /// Trie nodes written since the store was opened.
    pub nodes_written: u64,
    /// Versions the store keeps, oldest to latest.
    pub versions: u64,
    /// Trie nodes the file holds: those the kept roots reach, and those only
    /// versions below them reached until a prune drops them.
    pub nodes: u64,
}

type NodesRead = ReadOnlyTable<u64, &'static [u8]>;

/// Where the lazily loaded tries read their nodes: the `chunks` table as of
/// the last commit, shared by the store and every trie it hands out and
/// renewed after each commit. Empty while the file is compacted and once
/// the store is dropped, when a trie that outlived it finds nothing.
#[derive(Default)]
struct Nodes {
    table: RwLock<Option<NodesRead>>,
}

impl Nodes {
    fn renew(&self, table: Option<NodesRead>) {
        *self.table.write().unwrap_or_else(PoisonError::into_inner) = table;
    }
}

impl NodeSource for Nodes {
    fn node(&self, _: &Hash, at: u64) -> Option<Stored> {
        let table = self.table.read().unwrap_or_else(PoisonError::into_inner);
        let row = read(table.as_ref()?.get(chunks::chunk_of(at)))?;
        chunks::node_in(row.value(), at)
    }
}

/// The read side: one transaction and its tables, renewed after each commit
/// so that reads see what was written and cost no transaction each.
struct Reader {
    txn: ReadTransaction,
    state: ReadOnlyTable<&'static [u8], &'static [u8]>,
    gone: ReadOnlyTable<&'static [u8], &'static [u8]>,
    past: PastRead,
    versions: ReadOnlyTable<u64, &'static [u8]>,
}

impl Reader {
    /// Opens a reader on the database as it is, and points `nodes` at the
    /// same snapshot's node table.
    fn open(database: &Database, nodes: &Nodes) -> Result<Reader, StoreError> {
        let reader = Reader::begin(database)?;
        nodes.renew(Some(ok(reader.txn.open_table(CHUNKS))?));
        Ok(reader)
    }

    /// A reader on the database as it is, leaving the node table alone.
    fn begin(database: &Database) -> Result<Reader, StoreError> {
        let txn = ok(database.begin_read())?;
        Ok(Reader {
            state: ok(txn.open_table(STATE))?,
            gone: ok(txn.open_table(GONE))?,
            past: ok(txn.open_table(PAST))?,
            versions: ok(txn.open_table(VERSIONS))?,
            txn,
        })
    }

    /// The value of the committed `key` when version `at` was sealed, given
    /// its state row, if it has one. Writes buffered since the last commit
    /// change no sealed version, so the answer is the file's alone.
    fn as_of(&self, key: &[u8], at: u64, row: Option<&[u8]>) -> Option<Vec<u8>> {
        if let Some(row) = row {
            return match past::before(&self.past, key, at, Marks::decode(row)) {
                Then::Same => Some(row[MARKS..].to_vec()),
                Then::Was(old) => old,
            };
        }
        let marks = Marks::decode(read(self.gone.get(key))?.value());
        match past::before(&self.past, key, at, marks) {
            Then::Same => None,
            Then::Was(old) => old,
        }
    }

    /// See [`DiskStore::each_entry_at`]; `kept` are the versions kept.
    fn each_entry_at<E: From<NotKept>>(
        &self,
        kept: Option<(u64, u64)>,
        version: u64,
        mut f: impl FnMut(&[u8], &[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        if !kept.is_some_and(|(oldest, latest)| (oldest..=latest).contains(&version)) {
            return Err(NotKept(kept).into());
        }
        // Every key the state holds, and every one it held in a kept version
        // and no longer does; none is among both.
        let mut state = read(self.state.iter()).map(read).peekable();
        let mut gone = read(self.gone.iter()).map(read).peekable();
        loop {
            let from_state = match (state.peek(), gone.peek()) {
                (Some((s, _)), Some((g, _))) => s.value() < g.value(),
                (s, _) => s.is_some(),
            };
            let next = if from_state {
                state.next()
            } else {
                gone.next()
            };
            let Some((key, row)) = next else {
                return Ok(());
            };
            let key = key.value();
            if committed(key) {
                let row = from_state.then(|| row.value());
                if let Some(value) = self.as_of(key, version, row) {
                    f(key, &value)?;
                }
            }
        }
    }
}

/// A chain store frozen as it was when [`DiskStore::frozen`] was called:
/// what a snapshot export reads on a thread of its own while the node goes
/// on (spec 22 §7.4).
pub struct Frozen {
    reader: Reader,
    kept: Option<(u64, u64)>,
}

impl Frozen {
    /// [`DiskStore::each_entry_at`] as of the freeze, whatever the store
    /// has done since.
    ///
    /// # Errors
    /// As [`DiskStore::each_entry_at`].
    pub fn each_entry_at<E: From<NotKept>>(
        &self,
        version: u64,
        f: impl FnMut(&[u8], &[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        self.reader.each_entry_at(self.kept, version, f)
    }
}

/// A version row: whether the root is a header root, the root and its place,
/// the writes of the span and the committed entries at the version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VersionRow {
    root: Option<Hash>,
    at: u64,
    written: u32,
    entries: u64,
}

impl VersionRow {
    fn encode(&self) -> [u8; 53] {
        let mut out = [0u8; 53];
        if let Some(root) = self.root {
            out[0] = 1;
            out[1..33].copy_from_slice(&root);
        }
        out[33..37].copy_from_slice(&self.written.to_le_bytes());
        out[37..45].copy_from_slice(&self.entries.to_le_bytes());
        out[45..].copy_from_slice(&self.at.to_le_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Option<VersionRow> {
        let bytes: &[u8; 53] = bytes.try_into().ok()?;
        let mut root = EMPTY;
        root.copy_from_slice(&bytes[1..33]);
        Some(VersionRow {
            root: (bytes[0] == 1).then_some(root),
            written: u32::from_le_bytes(bytes[33..37].try_into().expect("4 bytes")),
            entries: u64::from_le_bytes(bytes[37..45].try_into().expect("8 bytes")),
            at: u64::from_le_bytes(bytes[45..].try_into().expect("8 bytes")),
        })
    }
}

/// The nodes a transaction writes, in the order of their places. Dropped
/// before the transaction landed, by an error or a panic, it takes the
/// places back: nothing holds the nodes, so the next try must write them.
struct Laid {
    nodes: Vec<Fresh>,
    /// The first chunk after them.
    free: u64,
    landed: bool,
}

impl Laid {
    /// Lays out what the file does not hold yet of the trie behind a header
    /// root and of the current one, from the start of `chunk`: the nodes
    /// nearest the root first, since the next block replaces those first.
    fn out(header: Option<&Trie>, current: &Trie, chunk: u64) -> Laid {
        let mut laid = Laid {
            nodes: Vec::new(),
            free: chunk,
            landed: false,
        };
        for trie in header.into_iter().chain([current]) {
            // Claimed, a node the two tries share is listed once.
            let fresh = trie.fresh();
            for node in &fresh {
                node.place(CLAIMED);
            }
            laid.nodes.extend(fresh);
        }
        laid.nodes.sort_by_key(Fresh::depth);
        let mut layout = Layout::from(chunk);
        for node in &laid.nodes {
            node.place(layout.next(node.is_leaf()));
        }
        laid.free = layout.free();
        laid
    }
}

impl Drop for Laid {
    fn drop(&mut self) {
        if !self.landed {
            for node in &self.nodes {
                node.place(0);
            }
        }
    }
}

/// What a commit wrote besides the trie nodes.
struct Written {
    /// Committed entries in the state, and keys the open span has written.
    entries: u64,
    spanned: u64,
    bytes: u64,
}

/// `value` behind `marks`, as a state row.
fn state_row(marks: Marks, value: &[u8]) -> Vec<u8> {
    [&marks.encode()[..], value].concat()
}

/// The chain store of one node.
pub struct DiskStore {
    path: PathBuf,
    db: Database,
    /// The node table the tries read, as of the last commit.
    nodes: Arc<Nodes>,
    /// The read side; `None` only while the file is being compacted.
    reader: Option<Reader>,
    /// The trie of the state as it is, pending writes included.
    trie: Trie,
    /// The trie as of the last commit, every node of it placed: what the
    /// next commit compares with to find what it leaves behind.
    saved: Trie,
    /// The next chunk of trie nodes.
    chunk: u64,
    /// Writes since the last commit, by key.
    pending: Writes,
    /// Committed keys the open span has written to the file already.
    spanned: u64,
    /// Whether the last commit may or may not have reached the disk: until
    /// the store is opened again nothing more is written, since what the
    /// fields here say may be a commit behind the file.
    unsure: bool,
    /// [`PRUNE_STEP`]; the crash tests take smaller ones.
    prune_step: u64,
    oldest: u64,
    latest: u64,
    /// Whether any version has been sealed: a fresh store has none.
    sealed: bool,
    /// Committed entries in the state.
    entries: u64,
    view: Option<u64>,
    kernel: Option<Hash>,
    genesis: Option<Hash>,
    stats: StoreStats,
    #[cfg(any(test, feature = "fault-injection"))]
    fault: Option<Fault>,
}

impl fmt::Debug for DiskStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiskStore")
            .field("path", &self.path)
            .field("oldest", &self.oldest)
            .field("latest", &self.latest)
            .field("pending", &self.pending.len())
            .finish_non_exhaustive()
    }
}

impl DiskStore {
    /// Opens the store in `dir` (creating the directory and the file as
    /// needed) and reads what a previous run left: the heads, the trie root
    /// and the kernel. Nothing of the state is read until it is asked for.
    ///
    /// # Errors
    /// When the file cannot be created, opened or read, is of another
    /// format, or is held by another process.
    pub fn open(dir: &Path) -> Result<DiskStore, StoreError> {
        std::fs::create_dir_all(dir).map_err(io_error)?;
        let path = dir.join(CHAIN_FILE);
        if !path.exists() {
            Self::create(dir, &path)?;
        }
        let database = ok(builder().create(&path))?;
        Self::over(path, database)
    }

    /// Creates a new store file at `path`, whole or not at all: a crash
    /// while the database lays out a new file leaves one that does not open,
    /// so the file is laid out and stamped under [`CREATING_FILE`] and only
    /// then renamed into place, the directory synced after.
    fn create(dir: &Path, path: &Path) -> Result<(), StoreError> {
        let creating = dir.join(CREATING_FILE);
        // What an earlier crash left half laid out.
        let _ = std::fs::remove_file(&creating);
        let mut database = ok(builder().create(&creating))?;
        Self::prepare(&mut database)?;
        drop(database);
        std::fs::rename(&creating, path).map_err(io_error)?;
        std::fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(io_error)
    }

    /// Opens the store over `database`, whose file is `path`: what
    /// [`DiskStore::open`] does once the file is open, and what the crash
    /// tests do over a database whose writes they cut short.
    fn over(path: PathBuf, mut database: Database) -> Result<DiskStore, StoreError> {
        let meta = Self::prepare(&mut database)?;
        let db = database;
        let number = |name: &str| {
            meta.get(name)
                .and_then(|b| b.as_slice().try_into().ok())
                .map(u64::from_le_bytes)
        };
        let hash = |name: &str| -> Option<Hash> {
            meta.get(name).and_then(|b| b.as_slice().try_into().ok())
        };
        let (latest, sealed) = number("latest").map_or((0, false), |l| (l, true));
        let current = hash("current").unwrap_or(EMPTY);
        let entries = number("entries").unwrap_or(0);
        let node_table = Arc::new(Nodes::default());
        let reader = Some(Reader::open(&db, &node_table)?);
        let trie = Trie::from_root(
            current,
            number("at").unwrap_or(0),
            usize::try_from(entries).unwrap_or(usize::MAX),
            orange_trie::keccak256,
            node_table.clone(),
        );
        let size_bytes = std::fs::metadata(&path).map_or(0, |m| m.len());
        let oldest = number("oldest").unwrap_or(0);
        Ok(DiskStore {
            path,
            db,
            nodes: node_table,
            reader,
            saved: trie.clone(),
            trie,
            chunk: number("chunk").unwrap_or(FIRST_CHUNK),
            pending: Writes::new(),
            spanned: number("spanned").unwrap_or(0),
            unsure: false,
            prune_step: PRUNE_STEP,
            oldest,
            latest,
            sealed,
            entries,
            view: None,
            kernel: hash("kernel"),
            genesis: hash("genesis"),
            stats: StoreStats {
                size_bytes,
                versions: if sealed { latest - oldest + 1 } else { 0 },
                nodes: number("held").unwrap_or(0),
                ..StoreStats::default()
            },
            #[cfg(any(test, feature = "fault-injection"))]
            fault: None,
        })
    }

    /// The first look at an open file: refuses one of another format before
    /// anything is written to it, then creates every table in a new one, so
    /// that reads can open them, and stamps its format; reads the metadata,
    /// nothing whose size grows with the chain, so that an open takes the
    /// same time at any height; and compacts a file whose freed pages
    /// outweigh its live bytes by [`COMPACTION_SLACK`] (pruning frees pages
    /// the database reuses; when far more is free than live, the file gives
    /// the space back).
    fn prepare(database: &mut Database) -> Result<BTreeMap<String, Vec<u8>>, StoreError> {
        if let Some(format) = Self::format_of(database)?
            && format != FORMAT
        {
            return Err(StoreError::Format(format));
        }
        let txn = ok(database.begin_write())?;
        ok(txn.open_table(STATE))?;
        ok(txn.open_table(GONE))?;
        ok(txn.open_table(PAST))?;
        ok(txn.open_table(CHUNKS))?;
        ok(txn.open_table(STALE))?;
        ok(txn.open_table(DEAD))?;
        ok(txn.open_table(VERSIONS))?;
        let mut meta = BTreeMap::new();
        {
            let mut table = ok(txn.open_table(META))?;
            ok(table.insert("format", FORMAT.to_le_bytes().as_slice()))?;
            for row in ok(table.iter())? {
                let (name, value) = ok(row)?;
                meta.insert(name.value().to_owned(), value.value().to_vec());
            }
        }
        let stats = ok(txn.stats())?;
        ok(txn.commit())?;
        if stats.fragmented_bytes() > stats.stored_bytes() + COMPACTION_SLACK {
            ok(database.compact())?;
        }
        Ok(meta)
    }

    /// The format a file is stamped with, 0 for a database that names none;
    /// `None` for a new file, which holds no table.
    fn format_of(database: &Database) -> Result<Option<u32>, StoreError> {
        let txn = ok(database.begin_read())?;
        let tables: Vec<String> = ok(txn.list_tables())?
            .map(|table| table.name().to_owned())
            .collect();
        if tables.is_empty() {
            return Ok(None);
        }
        if !tables.iter().any(|name| name == META.name()) {
            return Ok(Some(0));
        }
        let stamp = ok(ok(txn.open_table(META))?.get("format"))?;
        let stamp = stamp.and_then(|b| b.value().try_into().ok());
        Ok(Some(stamp.map_or(0, u32::from_le_bytes)))
    }

    /// Compacts the file now, giving freed pages back to the file system.
    /// Returns whether anything changed.
    ///
    /// # Errors
    /// When the database refuses.
    pub fn compact(&mut self) -> Result<bool, StoreError> {
        self.writable()?;
        // Compaction needs the database to itself: no transaction open.
        self.reader = None;
        self.nodes.renew(None);
        let compacted = ok(self.db.compact());
        self.reader = Some(Reader::open(&self.db, &self.nodes)?);
        self.stats.size_bytes = std::fs::metadata(&self.path).map_or(0, |m| m.len());
        compacted
    }

    fn reader(&self) -> &Reader {
        self.reader
            .as_ref()
            .expect("the reader is open between compactions")
    }

    /// The store file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether no version has been sealed yet: the genesis has not been
    /// applied, so the node must run `kernel_init`.
    #[must_use]
    pub fn is_fresh(&self) -> bool {
        !self.sealed
    }

    /// The latest sealed version: the executed height.
    #[must_use]
    pub fn head(&self) -> u64 {
        self.latest
    }

    /// The code hash of the kernel that last wrote the store.
    #[must_use]
    pub fn kernel(&self) -> Option<Hash> {
        self.kernel
    }

    /// Records the kernel that writes from now on; written with the next commit.
    pub fn set_kernel(&mut self, kernel: Hash) {
        self.kernel = Some(kernel);
    }

    /// The state commitment of the genesis state, once version 0 is sealed.
    #[must_use]
    pub fn genesis_root(&self) -> Option<Hash> {
        self.genesis
    }

    /// Injects `fault` into the next commit (tests of crash recovery).
    #[cfg(any(test, feature = "fault-injection"))]
    pub fn inject(&mut self, fault: Fault) {
        self.fault = Some(fault);
    }

    /// What the store has done.
    #[must_use]
    pub fn stats(&self) -> StoreStats {
        self.stats
    }

    /// The versions the store can read as, oldest and latest; `None` before
    /// the genesis is sealed.
    #[must_use]
    pub fn versions(&self) -> Option<(u64, u64)> {
        self.sealed.then_some((self.oldest, self.latest))
    }

    /// How many key writes the history holds (see
    /// [`orange_host::MemStorage::history_keys`]).
    #[must_use]
    pub fn history_keys(&self) -> usize {
        self.span_writes().map(|(_, n)| n).sum()
    }

    /// The key writes of each kept version's span above the oldest, latest
    /// first, from the version rows: read from the file as the window needs
    /// them, so that neither memory nor the time to open grows with the
    /// versions an archive node keeps.
    fn span_writes(&self) -> impl Iterator<Item = (u64, usize)> + '_ {
        read(self.reader().versions.range(self.oldest + 1..))
            .rev()
            .map(|row| {
                let (version, row) = read(row);
                let row = VersionRow::decode(row.value());
                (version.value(), row.map_or(0, |r| r.written as usize))
            })
    }

    /// The oldest version the store can still read as while holding at most
    /// `keys` key writes of history (see
    /// [`orange_host::MemStorage::oldest_within`]).
    #[must_use]
    pub fn oldest_within(&self, keys: usize) -> u64 {
        let mut held = 0usize;
        for (version, written) in self.span_writes() {
            held += written;
            if held > keys {
                return version;
            }
        }
        self.oldest
    }

    /// Makes reads see the committed entries as they were when `version`
    /// was sealed, or the current state for `None` (see
    /// [`orange_host::MemStorage::set_view`]).
    ///
    /// # Errors
    /// The versions the store can read as, when `version` is not among them.
    pub fn set_view(&mut self, version: Option<u64>) -> Result<(), Option<(u64, u64)>> {
        match version {
            Some(v) if !(self.sealed && (self.oldest..=self.latest).contains(&v)) => {
                Err(self.versions())
            }
            view => {
                self.view = view;
                Ok(())
            }
        }
    }

    /// The trie behind the header root of `version`, loading its nodes from
    /// the file as proofs need them; `None` for a version the store does not
    /// keep or kept no header root for.
    #[must_use]
    pub fn trie_at(&self, version: u64) -> Option<Trie> {
        let txn = self.db.begin_read().ok()?;
        let table = txn.open_table(VERSIONS).ok()?;
        let row = read(table.get(version))?;
        let row = VersionRow::decode(row.value())?;
        Some(Trie::from_root(
            row.root?,
            row.at,
            usize::try_from(row.entries).unwrap_or(usize::MAX),
            orange_trie::keccak256,
            self.nodes.clone(),
        ))
    }

    /// The value as it is, pending writes included, whatever the view.
    fn current_value(&self, key: &[u8]) -> Option<Vec<u8>> {
        match self.pending.get(key) {
            Some(value) => value.clone(),
            None => read(self.reader().state.get(key)).map(|v| v.value()[MARKS..].to_vec()),
        }
    }

    /// The store as it is now, frozen: a read transaction of its own over
    /// what is committed, that another thread walks while this store goes on
    /// executing, sealing and pruning. What is buffered belongs to no version
    /// yet, so it leaves it out. The engine keeps the pages it reads alive
    /// until it is dropped, so a long walk holds the file's freed space that
    /// long; a compaction waits until it is gone.
    ///
    /// # Errors
    /// When the database refuses a read transaction.
    pub fn frozen(&self) -> Result<Frozen, StoreError> {
        Ok(Frozen {
            reader: Reader::begin(&self.db)?,
            kept: self.versions(),
        })
    }

    /// Refuses to write after a commit whose outcome is not known.
    fn writable(&self) -> Result<(), StoreError> {
        if self.unsure {
            return Err(StoreError::Db(
                "a commit failed and may have reached the disk; open the store again".to_owned(),
            ));
        }
        Ok(())
    }

    /// Commits `txn`, synced to disk, and reopens the read side on it.
    /// Failing at either leaves the outcome open, and the store read-only.
    fn land(&mut self, txn: WriteTransaction) -> Result<(), StoreError> {
        #[cfg(any(test, feature = "fault-injection"))]
        let fault = self.fault.take();
        #[cfg(any(test, feature = "fault-injection"))]
        if fault == Some(Fault::DropNextCommit) {
            drop(txn);
            return Err(StoreError::Injected);
        }
        self.unsure = true;
        ok(txn.commit())?;
        #[cfg(any(test, feature = "fault-injection"))]
        if fault == Some(Fault::LoseNextCommit) {
            return Err(StoreError::Injected);
        }
        self.reader = Some(Reader::open(&self.db, &self.nodes)?);
        self.unsure = false;
        Ok(())
    }

    /// Seals `version`: writes the pending state, its history as
    /// `version`'s, the trie nodes the span created, and the version row
    /// with `committed`, the trie behind the block's header root, when the
    /// block has one. The genesis state is sealed as version 0 with the
    /// trie behind the genesis header's root, the genesis root, or without
    /// one, its root then being the state's.
    ///
    /// # Errors
    /// When the database refuses or a fault was injected. The buffer is kept
    /// for another try, which a store whose commit itself failed refuses:
    /// the block may be on disk then, whole, and only opening it again tells.
    pub fn seal(&mut self, version: u64, committed: Option<&Trie>) -> Result<(), StoreError> {
        self.commit(Some(version), committed)
    }

    /// Writes the pending state without sealing a version.
    ///
    /// # Errors
    /// As [`DiskStore::seal`].
    pub fn flush(&mut self) -> Result<(), StoreError> {
        self.commit(None, None)
    }

    fn commit(&mut self, version: Option<u64>, header: Option<&Trie>) -> Result<(), StoreError> {
        self.writable()?;
        let mut laid = Laid::out(header, &self.trie, self.chunk);
        let txn = ok(self.db.begin_write())?;
        let mut written = self.write_state(&txn, version.unwrap_or(self.latest + 1))?;
        written.bytes += self.write_nodes(&txn, version, header, &laid)?;
        let nodes = self.stats.nodes + laid.nodes.len() as u64;
        // The genesis's root is the state's own unless the genesis header
        // carries an earlier one.
        let root = match version {
            Some(_) if self.sealed => header,
            Some(_) => header.or(Some(&self.trie)),
            None => None,
        };
        {
            let mut meta = ok(txn.open_table(META))?;
            if let Some(v) = version {
                let row = VersionRow {
                    root: root.map(Trie::root),
                    at: root.map_or(0, Trie::root_at),
                    written: u32::try_from(written.spanned).unwrap_or(u32::MAX),
                    entries: written.entries,
                };
                ok(ok(txn.open_table(VERSIONS))?.insert(v, row.encode().as_slice()))?;
                written.spanned = 0;
                ok(meta.insert("latest", v.to_le_bytes().as_slice()))?;
                if !self.sealed {
                    ok(meta.insert("oldest", v.to_le_bytes().as_slice()))?;
                    let genesis = root.map_or(EMPTY, Trie::root);
                    ok(meta.insert("genesis", genesis.as_slice()))?;
                }
            }
            ok(meta.insert("current", self.trie.root().as_slice()))?;
            for (name, number) in [
                ("at", self.trie.root_at()),
                ("entries", written.entries),
                ("chunk", laid.free),
                ("held", nodes),
                ("spanned", written.spanned),
            ] {
                ok(meta.insert(name, number.to_le_bytes().as_slice()))?;
            }
            if let Some(kernel) = &self.kernel {
                ok(meta.insert("kernel", kernel.as_slice()))?;
            }
        }
        let genesis = root.map(Trie::root);
        self.land(txn)?;
        laid.landed = true;
        self.saved = self.trie.clone();
        self.chunk = laid.free;
        self.entries = written.entries;
        self.spanned = written.spanned;
        self.pending.clear();
        if let Some(v) = version {
            if !self.sealed {
                self.oldest = v;
                self.genesis = genesis;
            }
            self.sealed = true;
            self.latest = v;
        }
        self.stats.nodes_written += laid.nodes.len() as u64;
        self.stats.nodes = nodes;
        self.committed(written.bytes);
        Ok(())
    }

    /// Counts a commit that wrote `bytes`.
    fn committed(&mut self, bytes: u64) {
        self.stats.write_bytes += bytes;
        self.stats.last_commit_bytes = bytes;
        self.stats.commits += 1;
        self.stats.versions = self.latest - self.oldest + 1;
        self.stats.size_bytes = std::fs::metadata(&self.path).map_or(0, |m| m.len());
    }

    /// Writes the buffer into the flat state as part of `span`, with the
    /// history of the keys the span had not written before (spec 22 §3.4).
    /// The genesis keeps none: no version before it is ever read.
    fn write_state(&self, txn: &WriteTransaction, span: u64) -> Result<Written, StoreError> {
        let mut state: StateTable<'_> = ok(txn.open_table(STATE))?;
        let mut gone = ok(txn.open_table(GONE))?;
        let mut past = ok(txn.open_table(PAST))?;
        let mut runs = Runs::next(&past, span)?;
        let mut entries = self.entries;
        let mut bytes = 0;
        for (key, value) in &self.pending {
            let key = key.as_slice();
            bytes += key.len() as u64;
            let mut marks = Marks::default();
            if committed(key) {
                let row = ok(state.get(key))?.map(|row| row.value().to_vec());
                let buried = match &row {
                    Some(_) => None,
                    None => ok(gone.get(key))?.map(|marks| Marks::decode(marks.value())),
                };
                marks = row
                    .as_deref()
                    .map(Marks::decode)
                    .or(buried)
                    .unwrap_or_default();
                if self.sealed {
                    if !marks.has(span) {
                        let old = row.as_deref().map(|row| &row[MARKS..]);
                        runs.add(&mut past, &Record { key, old, marks })?;
                        marks = marks.with(span);
                    }
                    if value.is_none() {
                        ok(gone.insert(key, marks.encode().as_slice()))?;
                    } else if buried.is_some() {
                        ok(gone.remove(key))?;
                    }
                }
                entries += u64::from(value.is_some());
                entries -= u64::from(row.is_some());
            }
            if let Some(value) = value {
                let row = state_row(marks, value);
                bytes += row.len() as u64;
                ok(state.insert(key, row.as_slice()))?;
            } else {
                ok(state.remove(key))?;
            }
        }
        runs.close(&mut past)?;
        Ok(Written {
            entries,
            spanned: self.spanned + runs.count,
            bytes: bytes + runs.bytes,
        })
    }

    /// Writes the nodes laid out and lists the ones the commit leaves behind,
    /// each under the last version that reaches it (spec 22 §3.2); returns
    /// the bytes written.
    fn write_nodes(
        &self,
        txn: &WriteTransaction,
        version: Option<u64>,
        header: Option<&Trie>,
        laid: &Laid,
    ) -> Result<u64, StoreError> {
        let mut table = ok(txn.open_table(CHUNKS))?;
        let mut writer = Writer::from(self.chunk);
        for node in &laid.nodes {
            let stored = node.stored();
            chunks::check_children(&stored, laid.free)?;
            writer.put(&mut table, &stored)?;
        }
        for trie in header.into_iter().chain([&self.trie]) {
            chunks::check_placed(&trie.root(), trie.root_at(), laid.free)?;
        }
        let (_, mut bytes) = writer.finish(&mut table)?;
        let mut stale = ok(txn.open_table(STALE))?;
        let mut left = self.saved.gone_in(&self.trie);
        let before = version.map_or(self.latest, |v| v.saturating_sub(1));
        if let Some(header) = header {
            // What the block's own trie still has goes with the block, not
            // with the version before.
            let mut unheld = self.saved.gone_in(header);
            unheld.sort_unstable();
            left.retain(|at| unheld.binary_search(at).is_ok());
            let last = version.unwrap_or(self.latest);
            bytes += chunks::leave(&mut stale, last, header.gone_in(&self.trie))?;
        }
        bytes += chunks::leave(&mut stale, before, left)?;
        Ok(bytes)
    }

    /// Forgets what reading as a version below `oldest` needs: the history
    /// of the versions up to `oldest`, and the trie nodes that only versions
    /// below it reach (see [`orange_host::MemStorage::prune`]). A long way
    /// is gone in steps of [`PRUNE_STEP`] versions, a transaction each, so a
    /// crash or an error on the way leaves the store at one of them.
    ///
    /// # Errors
    /// When the database refuses.
    pub fn prune(&mut self, oldest: u64) -> Result<(), StoreError> {
        self.writable()?;
        let oldest = oldest.min(self.latest);
        while self.sealed && self.oldest < oldest {
            self.forget(oldest.min(self.oldest + self.prune_step))?;
        }
        Ok(())
    }

    /// One step of [`DiskStore::prune`].
    fn forget(&mut self, oldest: u64) -> Result<(), StoreError> {
        let txn = ok(self.db.begin_write())?;
        let nodes = {
            let mut past = ok(txn.open_table(PAST))?;
            past::forget(&mut past, &mut ok(txn.open_table(GONE))?, oldest)?;
            let mut versions = ok(txn.open_table(VERSIONS))?;
            for version in self.oldest..oldest {
                ok(versions.remove(version))?;
            }
            let places = chunks::take(&mut ok(txn.open_table(STALE))?, oldest)?;
            let mut table = ok(txn.open_table(CHUNKS))?;
            chunks::drop_nodes(&mut table, &mut ok(txn.open_table(DEAD))?, &places)?;
            let nodes = self.stats.nodes - places.len() as u64;
            let mut meta = ok(txn.open_table(META))?;
            ok(meta.insert("held", nodes.to_le_bytes().as_slice()))?;
            ok(meta.insert("oldest", oldest.to_le_bytes().as_slice()))?;
            nodes
        };
        self.land(txn)?;
        self.oldest = oldest;
        self.stats.nodes = nodes;
        self.stats.commits += 1;
        self.stats.versions = self.latest - self.oldest + 1;
        Ok(())
    }

    /// The committed entries as they were when `version` was sealed, in key
    /// order, without `local/` keys, collected: [`DiskStore::each_entry_at`]
    /// for a caller that wants them all at once.
    ///
    /// # Errors
    /// The versions the store can read as, when `version` is not among them.
    pub fn entries_at(&self, version: u64) -> Result<Entries, NotKept> {
        let mut entries = Vec::new();
        self.each_entry_at(version, |key, value| {
            entries.push((key.to_vec(), value.to_vec()));
            Ok::<(), NotKept>(())
        })?;
        Ok(entries)
    }

    /// Calls `f` with every committed entry as it was when `version` was
    /// sealed, in key order, without `local/` keys: what a snapshot of that
    /// version holds. The entries stream from the file: the state table and
    /// the deleted keys are walked side by side, each value taken from the
    /// history when a later version wrote the key, so the memory used does
    /// not grow with the state (spec 22 §7.1).
    ///
    /// # Errors
    /// [`NotKept`] when `version` is not among the versions the store can
    /// read as; the first error `f` returns, which ends the walk.
    pub fn each_entry_at<E: From<NotKept>>(
        &self,
        version: u64,
        f: impl FnMut(&[u8], &[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        self.reader().each_entry_at(self.versions(), version, f)
    }

    /// Replaces the state with `entries`, the whole committed state of
    /// version `version` in ascending path order (`keccak256` of the key),
    /// plus `local`, the node-local keys to set beside them: what importing
    /// a snapshot does. The store must hold the genesis alone (version 0
    /// sealed, nothing else), so that the genesis root is known; the
    /// genesis is replaced, leaving `version` as the oldest and latest
    /// version, with no header root.
    ///
    /// The entries stream through one transaction: each is written as it
    /// arrives and hashed into the trie with [`SortedRoot`], whose nodes
    /// are written as they complete, so the memory used is bounded by the
    /// trie's depth and the engine's page cache, not by the state (spec 22
    /// §7.3). The transaction commits only once every entry is in, they
    /// were in order and they hash to `root`; anything else leaves the
    /// store as it was.
    ///
    /// `writer` is shown every entry and gives the code hash of the kernel
    /// that wrote the state, from the entry that names it. The store names
    /// that kernel from the same transaction on, so that a node killed
    /// right after it opens with the kernel the state is of; it goes on
    /// naming the one that wrote the genesis when no entry names another.
    ///
    /// # Errors
    /// [`StoreError::Corrupt`] when the store holds more than the genesis,
    /// an entry is node-local, the entries are out of path order or do not
    /// hash to `root`; the first error the entries yield; otherwise when
    /// the database refuses.
    #[allow(clippy::too_many_lines)]
    pub fn load<E: From<StoreError>>(
        &mut self,
        version: u64,
        root: &Hash,
        entries: impl IntoIterator<Item = Result<(Vec<u8>, Vec<u8>), E>>,
        local: &[(Vec<u8>, Vec<u8>)],
        writer: fn(&[u8], &[u8]) -> Option<Hash>,
    ) -> Result<(), E> {
        if !self.sealed || self.latest != 0 || !self.pending.is_empty() || version == 0 {
            return Err(StoreError::Corrupt("a snapshot loads over the genesis alone").into());
        }
        self.writable()?;
        let txn = ok(self.db.begin_write())?;
        let mut kernel = self.kernel;
        // The genesis goes: its state, its history and its trie.
        ok(ok(txn.open_table(PAST))?.retain(|_, _| false))?;
        ok(ok(txn.open_table(GONE))?.retain(|_, _| false))?;
        ok(ok(txn.open_table(STALE))?.retain(|_, _| false))?;
        ok(ok(txn.open_table(DEAD))?.retain(|_, _| false))?;
        let (count, bytes, nodes, at, chunk) = {
            let mut state: StateTable<'_> = ok(txn.open_table(STATE))?;
            let mut table = ok(txn.open_table(CHUNKS))?;
            ok(state.retain(|_, _| false))?;
            ok(table.retain(|_, _| false))?;
            let mut loader = Loader::from(self.chunk);
            let mut builder = SortedRoot::new(orange_trie::keccak256);
            // The nodes one entry completes, at most one per bit of a path
            // and its leaf, written before the next entry.
            let mut done: Vec<(Hash, [u8; NODE_LEN])> = Vec::new();
            let mut nodes = 0u64;
            let mut bytes = 0u64;
            for entry in entries {
                let (key, value) = entry?;
                if !committed(&key) {
                    return Err(
                        StoreError::Corrupt("a snapshot holds committed entries only").into(),
                    );
                }
                kernel = writer(&key, &value).or(kernel);
                let row = state_row(Marks::default(), &value);
                bytes += (key.len() + row.len()) as u64;
                ok(state.insert(key.as_slice(), row.as_slice()))?;
                builder
                    .push(
                        orange_trie::keccak256(&key),
                        orange_trie::keccak256(&value),
                        &mut |hash, preimage| done.push((*hash, *preimage)),
                    )
                    .map_err(|_| {
                        StoreError::Corrupt("the snapshot's entries are not in path order")
                    })?;
                nodes += done.len() as u64;
                for (hash, preimage) in done.drain(..) {
                    loader.add(&mut table, hash, preimage)?;
                }
            }
            let count = builder.len();
            let built = builder.finish(&mut |hash, preimage| done.push((*hash, *preimage)));
            nodes += done.len() as u64;
            for (hash, preimage) in done {
                loader.add(&mut table, hash, preimage)?;
            }
            if built != *root {
                return Err(
                    StoreError::Corrupt("the snapshot's entries do not hash to its root").into(),
                );
            }
            for (key, value) in local {
                let row = state_row(Marks::default(), value);
                ok(state.insert(key.as_slice(), row.as_slice()))?;
            }
            let (at, chunk, node_bytes) = loader.finish(&mut table, root)?;
            (count, bytes + node_bytes, nodes, at, chunk)
        };
        {
            let row = VersionRow {
                root: None,
                at: 0,
                written: 0,
                entries: count,
            };
            let mut versions = ok(txn.open_table(VERSIONS))?;
            ok(versions.retain(|_, _| false))?;
            ok(versions.insert(version, row.encode().as_slice()))?;
            let mut meta = ok(txn.open_table(META))?;
            ok(meta.insert("current", root.as_slice()))?;
            for (name, number) in [
                ("latest", version),
                ("oldest", version),
                ("at", at),
                ("entries", count),
                ("chunk", chunk),
                ("held", nodes),
                // The writes a span over the genesis flushed went with it.
                ("spanned", 0),
            ] {
                ok(meta.insert(name, number.to_le_bytes().as_slice()))?;
            }
            if let Some(kernel) = &kernel {
                ok(meta.insert("kernel", kernel.as_slice()))?;
            }
        }
        self.land(txn)?;
        self.kernel = kernel;
        self.entries = count;
        self.chunk = chunk;
        self.spanned = 0;
        self.oldest = version;
        self.latest = version;
        // Later paths load from the file rather than keep the whole state.
        self.trie = Trie::from_root(
            *root,
            at,
            usize::try_from(count).unwrap_or(usize::MAX),
            orange_trie::keccak256,
            self.nodes.clone(),
        );
        self.saved = self.trie.clone();
        self.stats.nodes_written += nodes;
        self.stats.nodes = nodes;
        self.committed(bytes);
        Ok(())
    }
}

impl Drop for DiskStore {
    fn drop(&mut self) {
        // A trie that outlives the store must not keep a read transaction
        // on a database that is gone.
        self.reader = None;
        self.nodes.renew(None);
    }
}

impl Storage for DiskStore {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        match self.view {
            Some(at) if committed(key) => {
                let reader = self.reader();
                let row = read(reader.state.get(key));
                reader.as_of(key, at, row.as_ref().map(redb::AccessGuard::value))
            }
            _ => self.current_value(key),
        }
    }

    fn set(&mut self, key: &[u8], value: &[u8]) {
        self.pending.insert(key.to_vec(), Some(value.to_vec()));
        if committed(key) {
            self.trie.insert(key, value);
        }
    }

    fn delete(&mut self, key: &[u8]) -> bool {
        let existed = self.current_value(key).is_some();
        self.pending.insert(key.to_vec(), None);
        if committed(key) {
            self.trie.remove(key);
        }
        existed
    }

    fn scan(&self, prefix: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let reader = self.reader();
        // As of a version the committed keys are the file's; node-local ones
        // are as they are, whatever the view.
        let view = |key: &[u8]| self.view.filter(|_| committed(key));
        let mut merged: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        for row in read(reader.state.range::<&[u8]>(prefix..)) {
            let (key, row) = read(row);
            let key = key.value();
            if !key.starts_with(prefix) {
                break;
            }
            let value = match view(key) {
                Some(at) => reader.as_of(key, at, Some(row.value())),
                None => Some(row.value()[MARKS..].to_vec()),
            };
            merged.insert(key.to_vec(), value);
        }
        for (key, value) in self.pending.range(prefix.to_vec()..) {
            if !key.starts_with(prefix) {
                break;
            }
            if view(key).is_none() {
                merged.insert(key.clone(), value.clone());
            }
        }
        if let Some(at) = self.view {
            for row in read(reader.gone.range::<&[u8]>(prefix..)) {
                let key = read(row).0;
                let key = key.value();
                if !key.starts_with(prefix) {
                    break;
                }
                merged.insert(key.to_vec(), reader.as_of(key, at, None));
            }
        }
        merged
            .into_iter()
            .filter_map(|(k, v)| v.map(|v| (k, v)))
            .collect()
    }

    /// A copy-on-write clone of the maintained trie: O(1).
    fn state_trie(&self) -> Trie {
        self.trie.clone()
    }

    /// Buffers the writes and adopts `trie`, which already holds them.
    fn merge_layer(&mut self, writes: Writes, trie: Trie) {
        self.pending.extend(writes);
        self.trie = trie;
    }
}

#[cfg(test)]
mod crash;

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};

    use orange_host::Overlay;
    use orange_trie::{BRANCH_TAG, node_halves};
    use redb::ReadableTableMetadata;

    use super::*;

    pub(super) fn scratch(name: &str) -> PathBuf {
        orange_scratch::Scratch::new("chain-store", name).keep()
    }

    /// The root by definition: a fresh trie over the committed entries.
    pub(super) fn rebuilt(entries: &[(Vec<u8>, Vec<u8>)]) -> Hash {
        let mut t = Trie::new();
        for (k, v) in entries {
            if committed(k) {
                t.insert(k, v);
            }
        }
        t.root()
    }

    /// Every node the root `hash` kept at `at` reaches, each checked against
    /// its hash the first time it is seen, which `nodes` remembers.
    fn reached(
        s: &DiskStore,
        nodes: &mut HashMap<u64, (Hash, Stored)>,
        hash: Hash,
        at: u64,
    ) -> HashSet<u64> {
        let mut seen = HashSet::new();
        let mut stack = vec![(hash, at)];
        while let Some((hash, at)) = stack.pop() {
            if hash == EMPTY {
                continue;
            }
            assert!(seen.insert(at), "a node with two parents in one trie");
            assert!(chunks::chunk_of(at) < s.chunk);
            let (found, node) = nodes.entry(at).or_insert_with(|| {
                let node = s.nodes.node(&hash, at).expect("a reachable node is held");
                (orange_trie::keccak256(&node.preimage), node)
            });
            assert_eq!(*found, hash);
            if node.preimage[0] == BRANCH_TAG {
                let (left, right) = node_halves(&node.preimage);
                stack.extend([(left, node.children.0), (right, node.children.1)]);
            }
        }
        seen
    }

    /// Holds the file against what spec 22 §3 says of it: every kept root
    /// whole, every node either in the current trie or listed once under the
    /// last version that reaches it, no history but that of kept versions,
    /// and no marks that lead nowhere or that nothing needs.
    pub(super) fn audit(s: &DiskStore) {
        let txn = s.db.begin_read().unwrap();
        let mut held = HashSet::new();
        let mut in_rows = BTreeMap::new();
        for row in txn.open_table(CHUNKS).unwrap().iter().unwrap() {
            let (chunk, row) = row.unwrap();
            for at in (0..64).map(|slot| chunk.value() << 6 | slot) {
                if chunks::node_in(row.value(), at).is_some() {
                    held.insert(at);
                    *in_rows.entry(chunk.value()).or_insert(0u64) |= 1 << (at & 63);
                }
            }
        }
        for row in txn.open_table(DEAD).unwrap().iter().unwrap() {
            let (chunk, row) = row.unwrap();
            let (dropped, present) = row.value();
            assert_eq!(in_rows[&chunk.value()], present);
            assert_eq!(dropped & !present, 0);
            assert!(dropped.count_ones() * 2 < present.count_ones());
            held.retain(|at| at >> 6 != chunk.value() || dropped >> (at & 63) & 1 == 0);
        }
        assert_eq!(held.len() as u64, s.stats.nodes, "the count of nodes held");
        let mut listed = BTreeMap::new();
        for row in txn.open_table(STALE).unwrap().iter().unwrap() {
            let (last, row) = row.unwrap();
            assert!(last.value().0 >= s.oldest, "a list a prune left");
            for at in row.value().chunks_exact(8) {
                let at = u64::from_le_bytes(at.try_into().unwrap());
                assert!(held.contains(&at), "a listed node is held");
                assert!(listed.insert(at, last.value().0).is_none(), "listed twice");
            }
        }
        let mut nodes = HashMap::new();
        let current = reached(s, &mut nodes, s.saved.root(), s.saved.root_at());
        assert!(current.iter().all(|at| !listed.contains_key(at)));
        assert_eq!(current.len() + listed.len(), held.len(), "a node leaked");
        let mut writes = BTreeMap::new();
        for row in txn.open_table(VERSIONS).unwrap().iter().unwrap() {
            let (version, row) = row.unwrap();
            let (version, row) = (version.value(), VersionRow::decode(row.value()).unwrap());
            assert!((s.oldest..=s.latest).contains(&version));
            writes.insert(version, u64::from(row.written));
            for at in reached(s, &mut nodes, row.root.unwrap_or(EMPTY), row.at) {
                let last = listed.get(&at).copied().unwrap_or(u64::MAX);
                assert!(last >= version, "a node of {version} goes with {last}");
            }
        }
        writes.insert(s.latest + 1, s.spanned);
        writes.remove(&s.oldest);
        // The history: as many records as each span wrote keys, none older.
        let mut records = BTreeMap::new();
        for row in txn.open_table(PAST).unwrap().iter().unwrap() {
            let (at, run) = row.unwrap();
            for record in past::records(run.value()) {
                let new = records.insert((record.key.to_vec(), at.value().0), record.marks);
                assert!(new.is_none(), "a key twice in one span");
            }
        }
        for (_, version) in records.keys() {
            *writes.get_mut(version).expect("history of a kept version") -= 1;
        }
        assert!(writes.values().all(|left| *left == 0), "{writes:?}");
        // Marks lead to every record of their key, the last write first.
        let gone = txn.open_table(GONE).unwrap();
        for row in gone.iter().unwrap() {
            let (key, marks) = row.unwrap();
            assert!(read(s.reader().state.get(key.value())).is_none());
            assert!(
                Marks::decode(marks.value()).last() > s.oldest,
                "marks leaked"
            );
        }
        let marks_of = |key: &[u8]| match read(s.reader().state.get(key)) {
            Some(row) => Marks::decode(row.value()),
            None => Marks::decode(gone.get(key).unwrap().expect("marks").value()),
        };
        let mut later: Option<(Vec<u8>, Marks)> = None;
        for ((key, version), marks) in records.into_iter().rev() {
            let next = later.filter(|(k, _)| *k == key).map(|(_, marks)| marks);
            let next = next.unwrap_or_else(|| marks_of(&key));
            assert_eq!((next.has(version), next.last()), (true, version));
            assert_eq!(marks.with(version), next);
            later = Some((key, marks));
        }
    }

    /// Executes one "block" the way the node does: the writes in a layer,
    /// the committed trie captured before the bookkeeping writes, the layer
    /// merged, the version sealed. Returns the header root.
    fn block(
        o: &mut Overlay<DiskStore>,
        height: u64,
        writes: &[(&[u8], Option<&[u8]>)],
        bookkeeping: &[(&[u8], &[u8])],
    ) -> Hash {
        o.push();
        for (k, v) in writes {
            match v {
                Some(v) => o.set(k, v),
                None => {
                    o.delete(k);
                }
            }
        }
        let committed = o.state_trie();
        for (k, v) in bookkeeping {
            o.set(k, v);
        }
        o.commit();
        o.base_mut().seal(height, Some(&committed)).unwrap();
        committed.root()
    }

    #[test]
    fn the_page_cache_is_bounded() {
        // Spec 22 §8: the engine's default would let a node grow to 1 GiB.
        assert_eq!(CACHE_BYTES, 64 << 20);
    }

    #[test]
    fn a_fresh_store_round_trips_through_a_reopen() {
        let dir = scratch("roundtrip");
        let mut store = DiskStore::open(&dir).unwrap();
        assert!(store.is_fresh());
        assert_eq!(
            (store.head(), store.versions(), store.kernel()),
            (0, None, None)
        );
        assert_eq!(store.genesis_root(), None);
        assert!(store.path().ends_with(CHAIN_FILE));
        assert!(format!("{store:?}").contains("DiskStore"));
        // The genesis: direct writes, a deletion of an absent key, a local key.
        store.set(b"acct/1", b"one");
        store.set(b"acct/2", b"two");
        store.set(b"local/finalized", b"0");
        assert!(!store.delete(b"missing"));
        assert!(store.delete(b"acct/2"));
        assert_eq!(store.get(b"acct/2"), None);
        store.set_kernel([7; 32]);
        store.seal(0, None).unwrap();
        let genesis = store.state_trie().root();
        assert_eq!(store.genesis_root(), Some(genesis));
        assert_eq!(genesis, rebuilt(&[(b"acct/1".to_vec(), b"one".to_vec())]));
        assert_eq!(store.versions(), Some((0, 0)));
        assert!(!store.is_fresh());
        let stats = store.stats();
        assert!(stats.write_bytes > 0 && stats.commits == 1 && stats.nodes == 1);
        assert_eq!(stats.versions, 1);
        // Nothing is read as before the genesis, so it leaves no history,
        // which no prune would reach.
        assert_eq!(read(store.reader().past.iter()).count(), 0);
        drop(store);
        let again = DiskStore::open(&dir).unwrap();
        assert_eq!(again.head(), 0);
        assert_eq!(again.kernel(), Some([7; 32]));
        assert_eq!(again.genesis_root(), Some(genesis));
        assert_eq!(again.state_trie().root(), genesis);
        assert_eq!(again.get(b"acct/1"), Some(b"one".to_vec()));
        assert_eq!(again.get(b"local/finalized"), Some(b"0".to_vec()));
        assert_eq!(
            again.scan(b"acct/"),
            vec![(b"acct/1".to_vec(), b"one".to_vec())]
        );
        assert_eq!(again.stats().nodes, 1);
        assert_eq!(again.trie_at(0).unwrap().root(), genesis);
        // The genesis trie proves its entries after the reopen.
        let proof = again.trie_at(0).unwrap().prove(b"acct/1");
        assert_eq!(
            proof.verify(orange_trie::keccak256, &genesis, b"acct/1"),
            Ok(Some(orange_trie::keccak256(b"one")))
        );
    }

    #[test]
    #[allow(clippy::many_single_char_names, clippy::too_many_lines)]
    fn blocks_keep_history_tries_and_prune_them() {
        let dir = scratch("blocks");
        let mut o = Overlay::new(DiskStore::open(&dir).unwrap());
        o.set(b"a", b"0");
        o.set(b"local/x", b"0");
        o.base_mut().seal(0, None).unwrap();
        // Block 1 writes a (twice), b and a local key; block 2 deletes a
        // through a layer and rewrites b; block 3 writes nothing but a
        // bookkeeping key.
        let r1 = block(
            &mut o,
            1,
            &[
                (b"a", Some(b"1")),
                (b"a", Some(b"1b")),
                (b"b", Some(b"1")),
                (b"local/x", Some(b"1")),
            ],
            &[(b"block/1", b"h1"), (b"meta/height", b"1")],
        );
        let r2 = block(
            &mut o,
            2,
            &[(b"a", None), (b"b", Some(b"2"))],
            &[(b"block/2", b"h2"), (b"meta/height", b"2")],
        );
        let r3 = block(
            &mut o,
            3,
            &[],
            &[(b"block/3", b"h3"), (b"meta/height", b"3")],
        );
        assert_ne!(r1, r2);
        assert_eq!(
            r3,
            rebuilt(
                &o.scan(&[])
                    .into_iter()
                    .filter(|(k, _)| k != b"block/3" && k != b"meta/height")
                    .chain([(b"meta/height".to_vec(), b"2".to_vec())])
                    .collect::<Vec<_>>()
            )
        );
        let s = o.base_mut();
        s.set(b"c", b"later");
        assert_eq!(s.versions(), Some((0, 3)));
        assert_eq!(s.history_keys(), 4 + 4 + 2);
        // Reading every version: values, scans, local keys as they are.
        let read = |s: &mut DiskStore, v: u64| {
            s.set_view(Some(v)).unwrap();
            let out = (s.get(b"a"), s.get(b"b"), s.get(b"c"), s.scan(b""));
            s.set_view(None).unwrap();
            out
        };
        let (a, b, c, all) = read(s, 0);
        assert_eq!((a, b, c), (Some(b"0".to_vec()), None, None));
        assert_eq!(
            all,
            vec![
                (b"a".to_vec(), b"0".to_vec()),
                (b"local/x".to_vec(), b"1".to_vec())
            ]
        );
        let (a, b, c, all) = read(s, 1);
        assert_eq!((a, b, c), (Some(b"1b".to_vec()), Some(b"1".to_vec()), None));
        assert_eq!(all.len(), 5);
        let (a, b, _, _) = read(s, 2);
        assert_eq!((a, b), (None, Some(b"2".to_vec())));
        assert_eq!(read(s, 3).2, None);
        s.set_view(Some(1)).unwrap();
        assert_eq!(
            s.scan(b"b"),
            vec![
                (b"b".to_vec(), b"1".to_vec()),
                (b"block/1".to_vec(), b"h1".to_vec())
            ]
        );
        assert_eq!(
            s.scan(b"block/"),
            vec![(b"block/1".to_vec(), b"h1".to_vec())]
        );
        s.set_view(None).unwrap();
        assert_eq!(s.get(b"c"), Some(b"later".to_vec()));
        assert_eq!(s.set_view(Some(4)), Err(Some((0, 3))));
        // The tries of every version prove against their header roots.
        for (v, root, key, value) in [
            (1, r1, &b"a"[..], Some(&b"1b"[..])),
            (2, r2, b"a", None),
            (2, r2, b"b", Some(b"2")),
            (3, r3, b"block/2", Some(b"h2")),
        ] {
            let trie = s.trie_at(v).unwrap();
            assert_eq!(trie.root(), root);
            assert_eq!(
                trie.prove(key).verify(orange_trie::keccak256, &root, key),
                Ok(value.map(orange_trie::keccak256)),
                "{v} {key:?}"
            );
        }
        // Everything the same after a restart, pending write included once
        // it is sealed.
        s.seal(4, None).unwrap();
        let nodes_before = s.stats().nodes;
        let (oldest_within_2, keys) = (s.oldest_within(2), s.history_keys());
        drop(o);
        let mut s = DiskStore::open(&dir).unwrap();
        assert_eq!((s.versions(), s.history_keys()), (Some((0, 4)), keys));
        assert_eq!(s.oldest_within(2), oldest_within_2);
        assert_eq!(s.oldest_within(usize::MAX), 0);
        assert_eq!(s.oldest_within(0), 4);
        assert_eq!(read(&mut s, 1).0, Some(b"1b".to_vec()));
        assert_eq!(read(&mut s, 4).2, Some(b"later".to_vec()));
        assert_eq!(s.trie_at(2).unwrap().root(), r2);
        assert!(s.trie_at(4).is_none());
        assert!(s.trie_at(9).is_none());
        assert_eq!(s.stats().nodes, nodes_before);
        // Pruning below version 2 forgets what reading 0 and 1 needed and
        // releases their tries; what version 2 and later share stays.
        s.prune(2).unwrap();
        assert_eq!(s.versions(), Some((2, 4)));
        assert_eq!(s.set_view(Some(1)), Err(Some((2, 4))));
        assert_eq!(read(&mut s, 2).1, Some(b"2".to_vec()));
        assert!(s.trie_at(1).is_none());
        assert_eq!(s.trie_at(2).unwrap().root(), r2);
        assert!(s.stats().nodes < nodes_before);
        let proof = s.trie_at(3).unwrap().prove(b"b");
        assert_eq!(
            proof.verify(orange_trie::keccak256, &r3, b"b"),
            Ok(Some(orange_trie::keccak256(b"2")))
        );
        // Pruning at or below the oldest changes nothing; above the latest
        // prunes to it.
        s.prune(1).unwrap();
        assert_eq!(s.versions(), Some((2, 4)));
        s.prune(9).unwrap();
        assert_eq!(s.versions(), Some((4, 4)));
        assert_eq!(s.history_keys(), 0);
        assert_eq!(read(&mut s, 4).2, Some(b"later".to_vec()));
        // The current state's nodes all survive: every key still proves.
        // Nothing else does: the header tries of the pruned versions are
        // gone with them, and the file holds the current trie's nodes alone.
        let trie = s.state_trie();
        let mut fresh = Trie::new();
        for (k, v) in s.scan(&[]) {
            if committed(&k) {
                assert_eq!(trie.get(&k), Some(orange_trie::keccak256(&v)), "{k:?}");
                fresh.insert(&k, &v);
            }
        }
        assert_eq!(s.stats().nodes, fresh.fresh().len() as u64);
        audit(&s);
        drop(s);
        let s = DiskStore::open(&dir).unwrap();
        assert_eq!(s.versions(), Some((4, 4)));
        assert_eq!(s.get(b"b"), Some(b"2".to_vec()));
    }

    #[test]
    fn a_flush_between_seals_keeps_the_span_whole() {
        let dir = scratch("flush");
        let mut s = DiskStore::open(&dir).unwrap();
        s.set(b"k", b"genesis");
        s.seal(0, None).unwrap();
        // The span of version 1 writes k twice around a flush and a restart.
        s.set(b"k", b"first");
        s.set(b"local/finalized", b"1");
        s.flush().unwrap();
        assert_eq!(s.get(b"k"), Some(b"first".to_vec()));
        drop(s);
        let mut s = DiskStore::open(&dir).unwrap();
        assert_eq!(s.get(b"k"), Some(b"first".to_vec()));
        assert_eq!(s.versions(), Some((0, 0)));
        s.set(b"k", b"second");
        s.seal(1, None).unwrap();
        // Version 0 still reads the genesis value: the first write's old
        // value is the span's.
        s.set_view(Some(0)).unwrap();
        assert_eq!(s.get(b"k"), Some(b"genesis".to_vec()));
        assert_eq!(s.scan(b"k"), vec![(b"k".to_vec(), b"genesis".to_vec())]);
        s.set_view(None).unwrap();
        assert_eq!(s.get(b"k"), Some(b"second".to_vec()));
        // A write pending after the seal reads as the sealed value at the
        // latest version, and the entries of a version leave it out.
        s.set(b"k", b"third");
        s.set_view(Some(1)).unwrap();
        assert_eq!(s.get(b"k"), Some(b"second".to_vec()));
        s.set_view(None).unwrap();
        assert_eq!(
            s.entries_at(1).unwrap(),
            vec![(b"k".to_vec(), b"second".to_vec())]
        );
        assert_eq!(
            s.entries_at(0).unwrap(),
            vec![(b"k".to_vec(), b"genesis".to_vec())]
        );
        assert_eq!(s.entries_at(2), Err(NotKept(Some((0, 1)))));
        // A flush that only touches local keys seals nothing.
        s.flush().unwrap();
        assert_eq!(s.versions(), Some((0, 1)));
    }

    #[test]
    fn an_injected_fault_loses_only_the_block_in_flight() {
        let dir = scratch("fault");
        let mut s = DiskStore::open(&dir).unwrap();
        s.set(b"k", b"0");
        s.seal(0, None).unwrap();
        s.set(b"k", b"1");
        s.inject(Fault::DropNextCommit);
        assert_eq!(s.seal(1, None), Err(StoreError::Injected));
        assert_eq!(s.stats().commits, 1);
        // The buffer is kept: a second try lands it.
        assert_eq!(s.get(b"k"), Some(b"1".to_vec()));
        drop(s);
        let mut s = DiskStore::open(&dir).unwrap();
        assert_eq!((s.get(b"k"), s.head()), (Some(b"0".to_vec()), 0));
        s.set(b"k", b"1");
        s.seal(1, None).unwrap();
        assert_eq!((s.get(b"k"), s.head()), (Some(b"1".to_vec()), 1));
        assert_eq!(
            StoreError::Injected.to_string(),
            "chain store: injected fault"
        );
        assert!(StoreError::Db("x".into()).to_string().contains('x'));
        let newer = StoreError::Format(3).to_string();
        assert!(newer.contains("format 3") && !newer.contains("snapshot"));
        let older = StoreError::Format(1).to_string();
        assert!(older.contains("format 1") && older.contains("--sync-from-peers"));
        assert!(StoreError::Corrupt("why").to_string().contains("why"));
    }

    #[test]
    fn a_new_file_is_created_whole_or_not_at_all() {
        let dir = scratch("create");
        std::fs::create_dir_all(&dir).unwrap();
        // What a crash while laying out a new file leaves is not a database;
        // the next open lays it out again and puts it in place.
        std::fs::write(dir.join(CREATING_FILE), b"half a file").unwrap();
        let mut s = DiskStore::open(&dir).unwrap();
        assert!(s.is_fresh());
        assert!(!dir.join(CREATING_FILE).exists());
        s.set(b"k", b"v");
        s.seal(0, None).unwrap();
        drop(s);
        // A file in place is never laid out again.
        let s = DiskStore::open(&dir).unwrap();
        assert_eq!((s.head(), s.get(b"k")), (0, Some(b"v".to_vec())));
        // Where the new file cannot be put in place, nothing is opened.
        let blocked = scratch("create-blocked");
        std::fs::create_dir_all(blocked.join(CREATING_FILE)).unwrap();
        assert!(matches!(DiskStore::open(&blocked), Err(StoreError::Db(_))));
    }

    /// Entries as a store loads them, each one or the error in its place.
    type Streamed = Vec<Result<(Vec<u8>, Vec<u8>), StoreError>>;

    /// `entries` in path order, each as a loaded stream yields it.
    fn by_path(entries: &[(Vec<u8>, Vec<u8>)]) -> Streamed {
        let mut sorted = entries.to_vec();
        sorted.sort_by_key(|(k, _)| orange_trie::keccak256(k));
        sorted.into_iter().map(Ok).collect()
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn loading_a_snapshot_replaces_the_genesis() {
        let dir = scratch("load");
        let mut s = DiskStore::open(&dir).unwrap();
        s.set(b"acct/genesis", b"g");
        s.set(b"acct/1", b"one");
        s.set(b"local/finalized", b"0");
        let entries = vec![
            (b"acct/1".to_vec(), b"one".to_vec()),
            (b"acct/2".to_vec(), b"two".to_vec()),
            (b"meta/height".to_vec(), b"7".to_vec()),
        ];
        let root = rebuilt(&entries);
        let local = vec![(b"local/finalized".to_vec(), b"7".to_vec())];
        // The kernel that wrote the state is the one an entry names.
        let writer = |key: &[u8], _: &[u8]| (key == b"acct/2").then_some([2; 32]);
        s.set_kernel([1; 32]);
        let refused = |r: Result<(), StoreError>, why: &str| {
            assert!(
                matches!(&r, Err(StoreError::Corrupt(reason)) if reason.contains(why)),
                "{why}: {r:?}"
            );
        };
        // Only over the genesis alone.
        refused(
            s.load(7, &root, by_path(&entries), &local, writer),
            "genesis alone",
        );
        // The genesis header's trie, which a later write leaves behind.
        let header = s.state_trie();
        s.set(b"meta/height", b"0");
        let state = s.state_trie().root();
        s.seal(0, Some(&header)).unwrap();
        let genesis = s.genesis_root().unwrap();
        assert_eq!(genesis, header.root());
        assert_ne!(genesis, state);
        refused(
            s.load(0, &root, by_path(&entries), &local, writer),
            "genesis alone",
        );
        // Whatever fails leaves the genesis as it was: a wrong root, a
        // node-local entry, entries out of path order, an entry the stream
        // could not read.
        refused(
            s.load(7, &[1; 32], by_path(&entries), &local, writer),
            "do not hash",
        );
        refused(
            s.load(
                7,
                &root,
                vec![Ok((b"local/x".to_vec(), vec![]))],
                &local,
                writer,
            ),
            "committed entries only",
        );
        let mut reversed = by_path(&entries);
        reversed.reverse();
        refused(s.load(7, &root, reversed, &local, writer), "path order");
        let mut broken = by_path(&entries);
        broken.insert(1, Err(StoreError::Injected));
        assert_eq!(
            s.load(7, &root, broken, &local, writer),
            Err(StoreError::Injected)
        );
        assert_eq!(s.versions(), Some((0, 0)));
        assert_eq!(s.get(b"acct/genesis"), Some(b"g".to_vec()));
        assert_eq!(s.state_trie().root(), state);
        assert_eq!(s.kernel(), Some([1; 32]));
        s.load(7, &root, by_path(&entries), &local, writer).unwrap();
        audit(&s);
        assert_eq!(s.versions(), Some((7, 7)));
        assert_eq!(s.head(), 7);
        assert_eq!(s.genesis_root(), Some(genesis));
        assert_eq!(s.state_trie().root(), root);
        assert_eq!(s.get(b"acct/genesis"), None);
        assert_eq!(s.get(b"local/finalized"), Some(b"7".to_vec()));
        assert_eq!(s.entries_at(7).unwrap(), entries);
        assert!(s.trie_at(7).is_none());
        assert!(s.trie_at(0).is_none());
        assert_eq!(s.history_keys(), 0);
        // The file holds the snapshot's trie and nothing of the genesis's:
        // a node per leaf and branch.
        let mut trie = Trie::new();
        for (k, v) in &entries {
            trie.insert(k, v);
        }
        assert_eq!(s.stats().nodes, trie.fresh().len() as u64);
        assert_eq!(s.stats().versions, 1);
        assert!(s.stats().nodes_written >= s.stats().nodes);
        refused(
            s.load(8, &root, by_path(&entries), &local, writer),
            "genesis alone",
        );
        // A block on top proves against its own root after a restart.
        drop(s);
        let mut o = Overlay::new(DiskStore::open(&dir).unwrap());
        assert_eq!(o.base().kernel(), Some([2; 32]));
        assert_eq!(o.base().state_trie().root(), root);
        assert_eq!(o.base().versions(), Some((7, 7)));
        let r8 = block(
            &mut o,
            8,
            &[(b"acct/1", Some(b"uno"))],
            &[(b"meta/height", b"8")],
        );
        let proof = o.base().trie_at(8).unwrap().prove(b"acct/2");
        assert_eq!(
            proof.verify(orange_trie::keccak256, &r8, b"acct/2"),
            Ok(Some(orange_trie::keccak256(b"two")))
        );
        o.base_mut().set_view(Some(7)).unwrap();
        assert_eq!(o.base().get(b"acct/1"), Some(b"one".to_vec()));
        o.base_mut().set_view(None).unwrap();
        // Pruning the loaded version releases nothing the current state
        // needs: every key still proves.
        o.base_mut().prune(8).unwrap();
        audit(o.base());
        let current = o.base().state_trie();
        for key in [&b"acct/1"[..], b"acct/2", b"meta/height"] {
            assert!(current.get(key).is_some());
        }
        // An empty snapshot loads too, to the empty root.
        let mut empty = DiskStore::open(&scratch("load-empty")).unwrap();
        empty.set(b"acct/genesis", b"g");
        empty.seal(0, None).unwrap();
        empty
            .load::<StoreError>(3, &EMPTY, Vec::new(), &[], |_, _| None)
            .unwrap();
        assert_eq!(empty.state_trie().root(), EMPTY);
        assert_eq!(empty.stats().nodes, 0);
    }

    #[test]
    fn entries_stream_in_key_order_as_of_any_kept_version() {
        let dir = scratch("each");
        let mut o = Overlay::new(DiskStore::open(&dir).unwrap());
        o.base_mut().set(b"a", b"0");
        o.base_mut().set(b"c", b"0");
        o.base_mut().set(b"local/x", b"0");
        o.base_mut().seal(0, None).unwrap();
        block(&mut o, 1, &[(b"b", Some(b"1")), (b"c", None)], &[]);
        block(&mut o, 2, &[(b"a", Some(b"2")), (b"d", Some(b"2"))], &[]);
        // Pending, unsealed: a deletion, a new key and a rewrite.
        o.base_mut().delete(b"b");
        o.base_mut().set(b"e", b"3");
        o.base_mut().set(b"a", b"3");
        let s = o.base();
        let pairs = |v: &[(&[u8], &[u8])]| -> Entries {
            v.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect()
        };
        assert_eq!(
            s.entries_at(0).unwrap(),
            pairs(&[(b"a", b"0"), (b"c", b"0")])
        );
        assert_eq!(
            s.entries_at(1).unwrap(),
            pairs(&[(b"a", b"0"), (b"b", b"1")])
        );
        assert_eq!(
            s.entries_at(2).unwrap(),
            pairs(&[(b"a", b"2"), (b"b", b"1"), (b"d", b"2")])
        );
        assert_eq!(s.entries_at(3), Err(NotKept(Some((0, 2)))));
        // The walk stops at the first error its callback returns.
        let mut seen = 0;
        let stopped = s.each_entry_at(2, |_, _| {
            seen += 1;
            Err(NotKept(None))
        });
        assert_eq!((stopped, seen), (Err(NotKept(None)), 1));
        let fresh = DiskStore::open(&scratch("each-fresh")).unwrap();
        assert_eq!(fresh.entries_at(0), Err(NotKept(None)));
    }

    #[test]
    fn freed_space_is_given_back_by_compaction() {
        let dir = scratch("compact");
        let mut s = DiskStore::open(&dir).unwrap();
        s.seal(0, None).unwrap();
        let value = vec![0xABu8; 8192];
        for i in 0..2_000u32 {
            s.set(&i.to_be_bytes(), &value);
        }
        s.seal(1, None).unwrap();
        for i in 0..2_000u32 {
            s.delete(&i.to_be_bytes());
        }
        s.seal(2, None).unwrap();
        let full = s.stats().size_bytes;
        assert!(full > 16 << 20, "{full}");
        // The history still holds the values; pruning frees them, and the
        // file shrinks when compacted, now or at the next open.
        s.prune(2).unwrap();
        assert!(s.compact().unwrap());
        let shrunk = s.stats().size_bytes;
        assert!(shrunk < full / 4, "{shrunk} of {full}");
        assert!(!s.compact().unwrap());
        for i in 0..2_000u32 {
            s.set(&i.to_be_bytes(), &value);
        }
        s.seal(3, None).unwrap();
        for i in 0..2_000u32 {
            s.delete(&i.to_be_bytes());
        }
        s.seal(4, None).unwrap();
        s.prune(4).unwrap();
        let grown = s.stats().size_bytes;
        drop(s);
        let s = DiskStore::open(&dir).unwrap();
        let reopened = s.stats().size_bytes;
        assert!(reopened < grown / 4, "{reopened} of {grown}");
        assert_eq!(s.versions(), Some((4, 4)));
    }

    #[test]
    fn rows_that_do_not_decode_and_files_of_another_format_are_refused() {
        assert!(VersionRow::decode(&[0; 52]).is_none());
        let row = VersionRow {
            root: Some([5; 32]),
            at: 77,
            written: 3,
            entries: 9,
        };
        assert_eq!(VersionRow::decode(&row.encode()), Some(row));
        let dir = scratch("format");
        drop(DiskStore::open(&dir).unwrap());
        let set = |change: fn(&mut Table<'_, &'static str, &'static [u8]>)| {
            let db = Database::open(dir.join(CHAIN_FILE)).unwrap();
            let txn = db.begin_write().unwrap();
            change(&mut txn.open_table(META).unwrap());
            txn.commit().unwrap();
        };
        set(|meta| {
            drop(
                meta.insert("format", 9u32.to_le_bytes().as_slice())
                    .unwrap(),
            );
        });
        assert_eq!(DiskStore::open(&dir).err(), Some(StoreError::Format(9)));
        set(|meta| drop(meta.remove("format").unwrap()));
        assert_eq!(DiskStore::open(&dir).err(), Some(StoreError::Format(0)));
        // A file where the directory should be, and a store another process
        // (here: another handle) holds.
        let file = scratch("format-file");
        std::fs::write(&file, "x").unwrap();
        assert!(matches!(DiskStore::open(&file), Err(StoreError::Db(_))));
        let held = scratch("held");
        let _first = DiskStore::open(&held).unwrap();
        assert!(matches!(DiskStore::open(&held), Err(StoreError::Db(_))));
    }

    /// The rows of a database, by table: keys and values as bytes.
    type Tables = BTreeMap<String, Vec<(Vec<u8>, Vec<u8>)>>;

    fn tables(path: &Path) -> Tables {
        const NAMES: [&str; 2] = ["state", "nodes"];
        let db = Database::open(path).unwrap();
        let txn = db.begin_read().unwrap();
        let mut out = Tables::new();
        for table in txn.list_tables().unwrap() {
            out.insert(table.name().to_owned(), Vec::new());
        }
        for name in NAMES {
            let table = TableDefinition::<&[u8], &[u8]>::new(name);
            for row in txn.open_table(table).unwrap().iter().unwrap() {
                let (key, value) = row.unwrap();
                let row = (key.value().to_vec(), value.value().to_vec());
                out.get_mut(name).unwrap().push(row);
            }
        }
        let meta = txn.open_table(META).unwrap();
        for row in meta.iter().unwrap() {
            let (key, value) = row.unwrap();
            let row = (key.value().as_bytes().to_vec(), value.value().to_vec());
            out.get_mut("meta").unwrap().push(row);
        }
        out
    }

    #[test]
    fn a_file_of_the_first_format_is_refused_and_left_as_it_was() {
        // Its tables as they were.
        const NODES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("nodes");
        const HISTORY: TableDefinition<(&[u8], u64), &[u8]> = TableDefinition::new("history");
        let dir = scratch("format-1");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(CHAIN_FILE);
        let db = Database::create(&path).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut state = txn.open_table(STATE).unwrap();
            state.insert(&b"acct/1"[..], &b"one"[..]).unwrap();
            let mut nodes = txn.open_table(NODES).unwrap();
            nodes.insert(&[4; 32][..], &[1; 69][..]).unwrap();
            txn.open_table(HISTORY).unwrap();
            let mut meta = txn.open_table(META).unwrap();
            meta.insert("format", 1u32.to_le_bytes().as_slice())
                .unwrap();
            meta.insert("latest", 0u64.to_le_bytes().as_slice())
                .unwrap();
        }
        txn.commit().unwrap();
        drop(db);
        let before = tables(&path);
        assert_eq!(before.len(), 4);
        for _ in 0..2 {
            assert_eq!(DiskStore::open(&dir).err(), Some(StoreError::Format(1)));
        }
        assert_eq!(FORMAT, 2);
        assert_eq!(tables(&path), before);
        // A database that is no chain store is not taken for a new one.
        let other = scratch("format-other");
        std::fs::create_dir_all(&other).unwrap();
        let db = Database::create(other.join(CHAIN_FILE)).unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(STATE).unwrap();
        txn.commit().unwrap();
        drop(db);
        assert_eq!(DiskStore::open(&other).err(), Some(StoreError::Format(0)));
    }

    #[test]
    fn a_node_that_is_gone_or_another_is_corruption() {
        let dir = scratch("corrupt");
        let mut s = DiskStore::open(&dir).unwrap();
        s.set(b"a", b"1");
        s.set(b"b", b"2");
        s.seal(0, None).unwrap();
        s.set(b"a", b"3");
        s.seal(1, None).unwrap();
        drop(s);
        // The value hash of one leaf of the genesis's trie, one bit off.
        let db = Database::open(dir.join(CHAIN_FILE)).unwrap();
        let txn = db.begin_write().unwrap();
        {
            let mut table = txn.open_table(CHUNKS).unwrap();
            let mut row = table.get(FIRST_CHUNK).unwrap().unwrap().value().to_vec();
            *row.last_mut().unwrap() ^= 1;
            table.insert(FIRST_CHUNK, row.as_slice()).unwrap();
        }
        txn.commit().unwrap();
        drop(db);
        let mut s = DiskStore::open(&dir).unwrap();
        let trie = s.trie_at(0).unwrap();
        let prove = |key: &'static [u8]| {
            let trie = trie.clone();
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || trie.prove(key)))
        };
        let broken = [prove(b"a"), prove(b"b")];
        assert_eq!(broken.iter().filter(|proof| proof.is_err()).count(), 1);
        // A listed node whose chunk is gone.
        let txn = s.db.begin_write().unwrap();
        txn.open_table(CHUNKS)
            .unwrap()
            .retain(|_, _| false)
            .unwrap();
        txn.commit().unwrap();
        assert_eq!(
            s.prune(1),
            Err(StoreError::Corrupt("a stale node is gone already"))
        );
        assert_eq!(s.versions(), Some((0, 1)));
    }

    #[test]
    fn a_trie_that_names_a_node_without_a_place_is_not_written() {
        struct Nowhere(Stored);
        impl NodeSource for Nowhere {
            fn node(&self, _: &Hash, _: u64) -> Option<Stored> {
                Some(self.0)
            }
        }
        let unplaced = Err(StoreError::Corrupt(
            "a trie node was named before it was placed",
        ));
        let mut s = DiskStore::open(&scratch("unplaced")).unwrap();
        for i in 0..8u8 {
            s.set(&[i], &[i]);
        }
        let whole = s.state_trie();
        // The same root, loaded from a source that says no place for the
        // children, and one of its paths updated.
        let mut stored = whole.fresh()[0].stored();
        stored.children = (0, 0);
        let source = Arc::new(Nowhere(stored));
        let hasher = orange_trie::keccak256;
        let mut lost = Trie::from_root(whole.root(), 0, 8, hasher, source.clone());
        assert_eq!(s.seal(0, Some(&lost)), unplaced);
        lost = Trie::from_root(whole.root(), 64, 8, hasher, source);
        let found = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            lost.insert(&[0], b"new");
        }));
        assert!(found.is_err(), "the source holds one node");
        // A child past the chunks written, or in no chunk, is refused too.
        for children in [(0, 64), (64, 1 << 20)] {
            stored.children = children;
            assert_eq!(chunks::check_children(&stored, 2), unplaced);
        }
        // Nothing was written, no place is left behind, and it goes on.
        assert!(s.is_fresh());
        s.seal(0, Some(&whole)).unwrap();
        audit(&s);
        assert_eq!(s.trie_at(0).unwrap().get(&[3]), whole.get(&[3]));
    }

    #[test]
    fn a_scan_ends_with_its_prefix_in_the_buffer_and_among_the_deleted() {
        let mut s = DiskStore::open(&scratch("scan")).unwrap();
        let pair = |k: &[u8], v: &[u8]| (k.to_vec(), v.to_vec());
        for key in [b"a/1", b"a/2", b"b/1"] {
            s.set(key, b"0");
        }
        s.seal(0, None).unwrap();
        s.delete(b"a/2");
        s.delete(b"b/1");
        s.seal(1, None).unwrap();
        s.set(b"a/3", b"2");
        s.set(b"b/2", b"2");
        s.set(b"local/x", b"2");
        assert_eq!(s.scan(b"a/"), [pair(b"a/1", b"0"), pair(b"a/3", b"2")]);
        // As of a version what is buffered shows only where it is the node's.
        s.set_view(Some(0)).unwrap();
        assert_eq!(s.scan(b"a/"), [pair(b"a/1", b"0"), pair(b"a/2", b"0")]);
        assert_eq!(s.scan(b"local/"), [pair(b"local/x", b"2")]);
        s.set_view(Some(1)).unwrap();
        assert_eq!(s.scan(b"a/"), [pair(b"a/1", b"0")]);
    }

    #[test]
    fn a_key_deleted_in_the_span_that_wrote_it_leaves_no_marks() {
        // The write in one transaction, the deletion in the next: the span's
        // one record says nothing of the deletion.
        let mut s = DiskStore::open(&scratch("gone")).unwrap();
        s.set(b"a", b"0");
        s.set(b"k", b"0");
        s.seal(0, None).unwrap();
        s.set(b"k", b"1");
        s.flush().unwrap();
        s.delete(b"k");
        s.seal(1, None).unwrap();
        assert_eq!(s.entries_at(0).unwrap().len(), 2);
        let marks = |s: &DiskStore| read(s.reader().gone.len());
        assert_eq!(marks(&s), 1);
        s.set(b"a", b"2");
        s.seal(2, None).unwrap();
        s.prune(1).unwrap();
        assert_eq!(marks(&s), 0);
        audit(&s);
        // A key deleted, pruned past, written and deleted again.
        for (version, value) in [(3, Some(b"3")), (4, None), (5, Some(b"5")), (6, None)] {
            match value {
                Some(value) => s.set(b"k", value),
                None => assert!(s.delete(b"k")),
            }
            s.seal(version, None).unwrap();
        }
        s.set_view(Some(5)).unwrap();
        assert_eq!(s.get(b"k"), Some(b"5".to_vec()));
        s.set_view(Some(4)).unwrap();
        assert_eq!(s.get(b"k"), None);
        s.set_view(None).unwrap();
        s.prune(5).unwrap();
        assert_eq!(marks(&s), 1);
        audit(&s);
        s.prune(6).unwrap();
        assert_eq!(marks(&s), 0);
    }

    #[test]
    fn a_loaded_snapshot_starts_its_span_anew() {
        let dir = scratch("load-span");
        let mut s = DiskStore::open(&dir).unwrap();
        s.set(b"a", b"0");
        s.seal(0, None).unwrap();
        for i in 0..5u8 {
            s.set(&[b'z', i], b"x");
        }
        s.flush().unwrap();
        let entries = vec![(b"q".to_vec(), b"1".to_vec())];
        s.load(9, &rebuilt(&entries), by_path(&entries), &[], |_, _| None)
            .unwrap();
        drop(s);
        // The writes flushed over the genesis do not count for version 10.
        let mut s = DiskStore::open(&dir).unwrap();
        s.set(b"q", b"2");
        s.seal(10, None).unwrap();
        assert_eq!(s.history_keys(), 1);
        audit(&s);
    }

    #[test]
    fn a_commit_of_unknown_outcome_ends_the_writing() {
        let writes: [(&str, Step); 4] = [
            ("seal", |s| s.seal(3, None)),
            ("flush", DiskStore::flush),
            ("prune", |s| s.prune(1)),
            ("load", |s| s.load(9, &EMPTY, Vec::new(), &[], |_, _| None)),
        ];
        for (name, write) in writes {
            let dir = scratch(&format!("unsure-{name}"));
            let mut s = DiskStore::open(&dir).unwrap();
            s.set(b"k", b"0");
            s.seal(0, None).unwrap();
            if name != "load" {
                for v in 1..3u8 {
                    s.set(b"k", &[v]);
                    s.seal(v.into(), None).unwrap();
                }
                s.set(b"k", b"new");
            }
            let (versions, state) = (s.versions(), s.entries_at(s.head()));
            s.inject(Fault::LoseNextCommit);
            assert_eq!(write(&mut s), Err(StoreError::Injected), "{name}");
            // It reached the disk, which the store cannot know: a second try
            // would write over the chunks of the first.
            let refused = |r: Result<(), StoreError>| {
                assert!(matches!(&r, Err(StoreError::Db(why)) if why.contains("again")));
            };
            refused(write(&mut s));
            refused(s.flush());
            refused(s.prune(2));
            refused(s.compact().map(drop));
            assert_eq!((s.versions(), s.entries_at(s.head())), (versions, state));
            drop(s);
            let mut s = DiskStore::open(&dir).unwrap();
            audit(&s);
            assert_ne!(
                (s.versions(), s.get(b"k")),
                (versions, Some(vec![2])),
                "{name} landed"
            );
            let next = s.head() + 1;
            s.set(b"k", b"after");
            s.seal(next, None).unwrap();
            audit(&s);
        }
    }

    #[test]
    fn a_long_prune_goes_in_steps() {
        let mut s = DiskStore::open(&scratch("steps")).unwrap();
        s.set(b"k", b"0");
        s.seal(0, None).unwrap();
        for v in 1..=200u64 {
            s.set(b"k", &v.to_be_bytes());
            s.set(&v.to_be_bytes(), b"once");
            s.seal(v, None).unwrap();
        }
        audit(&s);
        let before = s.stats().commits;
        s.prune(200).unwrap();
        assert_eq!(s.stats().commits - before, 200u64.div_ceil(PRUNE_STEP));
        assert_eq!((s.versions(), s.history_keys()), (Some((200, 200)), 0));
        audit(&s);
    }

    #[test]
    fn a_key_every_block_writes_reads_back_at_every_version() {
        // Its marks cross three buckets, one of them skipped by a second key;
        // its value is a page and more, and it is absent now and then.
        let mut s = DiskStore::open(&scratch("hot")).unwrap();
        let value =
            |v: u64| (v % 9 != 4).then(|| [vec![7; 5_000], v.to_be_bytes().to_vec()].concat());
        s.set(b"hot", &value(0).unwrap());
        s.set(b"rare", b"0");
        s.seal(0, None).unwrap();
        for v in 1..=200u64 {
            if let Some(value) = value(v) {
                // Half of the spans in two transactions, the key in both.
                s.set(b"hot", b"first");
                if v % 2 == 0 {
                    s.flush().unwrap();
                }
                s.set(b"hot", &value);
            } else {
                assert!(s.delete(b"hot"));
            }
            if v == 3 || v == 190 {
                s.set(b"rare", &v.to_be_bytes());
            }
            s.seal(v, None).unwrap();
        }
        audit(&s);
        for v in 0..=200u64 {
            s.set_view(Some(v)).unwrap();
            assert_eq!(s.get(b"hot"), value(v), "{v}");
            let rare = match v {
                0..3 => b"0".to_vec(),
                3..190 => 3u64.to_be_bytes().to_vec(),
                _ => 190u64.to_be_bytes().to_vec(),
            };
            assert_eq!(s.get(b"rare"), Some(rare), "{v}");
        }
    }

    #[test]
    fn a_frozen_store_reads_on_while_its_versions_are_pruned() {
        let mut s = DiskStore::open(&scratch("frozen")).unwrap();
        for i in 0..300u16 {
            s.set(&i.to_be_bytes(), b"genesis");
        }
        s.seal(0, None).unwrap();
        s.delete(&7u16.to_be_bytes());
        s.set(b"new", b"1");
        s.seal(1, None).unwrap();
        // Buffered writes are no version's, so the frozen store has none.
        s.set(b"new", b"pending");
        let (first, second) = (s.entries_at(0).unwrap(), s.entries_at(1).unwrap());
        let frozen = s.frozen().unwrap();
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let reader = std::thread::spawn(move || {
            let read = |version| {
                let mut out = Entries::new();
                let walked = frozen.each_entry_at(version, |k, v| {
                    // The store writes on between any two entries.
                    let _ = wait.recv_timeout(std::time::Duration::from_millis(1));
                    out.push((k.to_vec(), v.to_vec()));
                    Ok::<(), NotKept>(())
                });
                walked.map(|()| out)
            };
            (read(0), read(1), read(2))
        });
        for v in 2..60u64 {
            for i in 0..40u16 {
                s.set(&(i * 7).to_be_bytes(), &v.to_be_bytes());
            }
            s.seal(v, None).unwrap();
            s.prune(v).unwrap();
            // The reader may be done with it by now.
            let _ = go.send(());
        }
        drop(go);
        let read = reader.join().unwrap();
        assert_eq!(read, (Ok(first), Ok(second), Err(NotKept(Some((0, 1))))));
        audit(&s);
    }

    #[test]
    fn random_histories_keep_every_version_and_leak_nothing() {
        orange_fuzz::run("store-histories", 12, |r| {
            let dir = scratch("random");
            let keys = *r.pick(&[6, 40, 300]);
            let window = *r.pick(&[1, 9, 70]);
            let mut o = Overlay::new(DiskStore::open(&dir).unwrap());
            o.base_mut().prune_step = 1 + r.below(5);
            for k in 0..keys / 2 {
                o.set(format!("k{k}").as_bytes(), b"g");
            }
            o.base_mut().seal(0, None).unwrap();
            let edit = |o: &mut Overlay<DiskStore>, r: &mut orange_fuzz::Rng, most: u64| {
                for _ in 0..r.below(most + 1) {
                    let key = format!("k{}", r.below(keys));
                    if r.chance(1, 3) {
                        o.delete(key.as_bytes());
                    } else {
                        o.set(key.as_bytes(), &[r.byte() % 3]);
                    }
                }
            };
            let mut kept = BTreeMap::from([(0, (o.scan(b""), Some(o.state_trie().root())))]);
            for v in 1..=40u64 {
                if r.chance(1, 6) {
                    edit(&mut o, r, 5);
                    o.base_mut().flush().unwrap();
                }
                o.push();
                edit(&mut o, r, 30);
                let header = o.state_trie();
                if r.chance(1, 10) {
                    o.discard();
                    o.push();
                }
                edit(&mut o, r, 6);
                o.commit();
                let header = r.chance(4, 5).then_some(header);
                if r.chance(1, 10) {
                    o.base_mut().inject(Fault::DropNextCommit);
                    assert!(o.base_mut().seal(v, header.as_ref()).is_err());
                }
                o.base_mut().seal(v, header.as_ref()).unwrap();
                kept.insert(v, (o.scan(b""), header.map(|h| h.root())));
                if r.chance(1, 3) {
                    o.base_mut()
                        .prune(v.saturating_sub(r.below(window)))
                        .unwrap();
                }
                audit(o.base());
                assert_eq!(o.state_trie().root(), rebuilt(&o.scan(b"")));
                if r.chance(1, 8) {
                    drop(o);
                    o = Overlay::new(DiskStore::open(&dir).unwrap());
                }
                if r.chance(1, 8) || v == 40 {
                    let (oldest, latest) = o.base().versions().unwrap();
                    assert_eq!(latest, v);
                    // Writes no version has yet.
                    o.set(b"k1", b"pending");
                    o.delete(b"k2");
                    for (at, (state, root)) in kept.range(oldest..) {
                        let trie = o.base().trie_at(*at);
                        assert_eq!(trie.map(|t| t.root()), *root);
                        assert_eq!(&o.base().entries_at(*at).unwrap(), state, "{v} {at}");
                        o.base_mut().set_view(Some(*at)).unwrap();
                        assert_eq!(&o.base().scan(b""), state);
                        for k in 0..6 {
                            let key = format!("k{k}").into_bytes();
                            let held = state.iter().find(|e| e.0 == key);
                            assert_eq!(o.base().get(&key), held.map(|e| e.1.clone()));
                        }
                        o.base_mut().set_view(None).unwrap();
                    }
                }
            }
            drop(o);
            std::fs::remove_dir_all(&dir).unwrap();
        });
    }

    /// A write of the store, as the crash tests repeat it.
    pub(super) type Step = fn(&mut DiskStore) -> Result<(), StoreError>;

    #[test]
    #[should_panic(expected = "a trie node its source holds")]
    fn a_trie_that_outlives_its_store_cannot_load() {
        let dir = scratch("outlive");
        let mut s = DiskStore::open(&dir).unwrap();
        for i in 0..8u8 {
            s.set(&[i], &[i]);
        }
        s.seal(0, None).unwrap();
        drop(s);
        let s = DiskStore::open(&dir).unwrap();
        let trie = s.state_trie();
        drop(s);
        let _ = trie.prove(&[1]);
    }
}
