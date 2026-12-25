//! What a completely full block costs (spec 08 §5, spec 14 §4), and how long
//! a very large genesis takes to open. Measurements, ignored by default:
//!
//! ```text
//! cargo test --release -p orange-node --test limits -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Four validators run in this process with the kernel on the native backend.
//! Three keep their chain state and their driver's tables on disk, as `orange
//! node` does; the last keeps both in memory, so that what the disk adds shows.
//! `TMPDIR` says which disk. The clock is virtual and messages arrive at once,
//! so the times are those of the work alone: no network, no sealing of frames.
//! Every call into a node is timed with the write of its driver store.
//!
//! - **build**: the leader's step from its proposal timer to a signed
//!   proposal ready to send, its own vote and stores included.
//! - **vote**: another validator's step from the proposal's arrival to its
//!   own vote ready to send. The driver does not execute before it votes.
//! - **validate**: all that validator does for the block: the vote, the
//!   others' votes, the finalization, the execution and the store writes.
//! - **in memory**: the same for the validator without a disk.
//! - **admit**: taking the block's transactions into the pool beforehand,
//!   on the same thread, spread over the slot rather than at its start.
//!
//! A young chain is a cheap one: its store is small, and forgets nothing until
//! the blocks it keeps the state of wrote more than the history budget (spec 20
//! §5.1), about a hundred full blocks. `ORANGE_LIMITS_AGE` makes that many full
//! blocks before the measured ones; with 150 a run takes many minutes.
//!
//! The assertions are about correctness only: every block is full, every
//! transaction succeeds and all validators hold the same header. Nothing
//! fails for being slow. What moves every figure is printed beside them: the
//! load averages, and two probes of the machine as it is at that moment, a
//! signature recovery on one thread and a 4 KiB page written to `TMPDIR`.

mod support;

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io::{Seek, SeekFrom, Write as _};
use std::time::{Duration, Instant};

use k256::ecdsa::{SigningKey, VerifyingKey};
use orange_abi::chain::{
    Allocation, BLOCK_GAS_LIMIT, BlockHeader, ConsensusMessage, GenesisParams, StorageSlot,
};
use orange_abi::codec::Seq;
use orange_abi::types::Genesis;
use orange_abi::{Decode, Encode};
use orange_host::Backend;
use orange_host::hash::keccak256;
use orange_node::{DriverStore, Node, NodeConfig, Outbound, Sim, StoreConfig, validator_id};
use orange_scratch::Scratch;
use support::{CHAIN_ID, ETHER, Wallet};

/// The block's transaction limit under measurement.
const MAX_TXS: u32 = 1000;
/// The slot the figures are held against, in milliseconds.
const SLOT_MS: u64 = 2_000;
const VALIDATORS: u8 = 4;
/// Distinct senders: enough that each sends one transaction a block.
const SENDERS: u32 = MAX_TXS;
/// The contract of [`writer_code`].
const WRITER: [u8; 20] = [0xC0; 20];
/// Slots the contract holds at genesis, for the calls that overwrite.
const HELD_SLOTS: u64 = 50_000;
/// Blocks between two looks at whether the figures are stable: one turn
/// each as leader.
const BATCH: usize = VALIDATORS as usize;
/// Batches at least and at most.
const BATCHES: std::ops::RangeInclusive<usize> = STABLE_BATCHES..=8;
/// After this long no further batch starts, once there are enough.
const PATIENCE: Duration = Duration::from_secs(40);
/// How far apart, in percent, the medians of the last [`STABLE_BATCHES`]
/// batches may be for a figure to count as stable. They are held against each
/// other and not against all blocks so far, whose median rises along with a
/// figure that keeps rising.
const STABLE_PERCENT: f64 = 10.0;
const STABLE_BATCHES: usize = 3;

/// Runtime code that takes `(from, count, value)` as three words and stores
/// `value` at `keccak256(i)` for each `i` in `from..from + count`: the slots
/// a mapping's entries would have. `count` is at least one.
fn writer_code() -> Vec<u8> {
    vec![
        0x5f, 0x35, // from
        0x80, 0x60, 0x20, 0x35, 0x01, // end = from + count
        0x5b, // loop (7): [i, end]
        0x81, 0x5f, 0x52, // mem[0] = i
        0x60, 0x40, 0x35, // value
        0x60, 0x20, 0x5f, 0x20, // keccak256(i)
        0x55, // sstore
        0x90, 0x60, 0x01, 0x01, 0x90, // i += 1
        0x81, 0x81, 0x11, // end > i
        0x60, 0x07, 0x57, // jump to loop
        0x00,
    ]
}

fn word(n: u64) -> [u8; 32] {
    let mut out = [0; 32];
    out[24..].copy_from_slice(&n.to_be_bytes());
    out
}

fn slot_of(i: u64) -> [u8; 32] {
    keccak256(&word(i))
}

/// The senders, with keys `1 << 64 | n`, away from the validators'.
fn senders() -> Vec<Wallet> {
    (0..SENDERS)
        .map(|n| {
            let mut secret = [0; 32];
            secret[23] = 1;
            secret[28..].copy_from_slice(&n.to_be_bytes());
            Wallet::from_key(SigningKey::from_slice(&secret).unwrap())
        })
        .collect()
}

/// A chain of `validators` with the senders funded and the writer holding
/// `slots` slots.
fn genesis(validators: &[SigningKey], senders: &[Wallet], slots: u64) -> Genesis {
    let writer = Allocation {
        address: WRITER,
        nonce: 1,
        code: writer_code(),
        storage: Seq((0..slots)
            .map(|i| StorageSlot {
                key: slot_of(i),
                value: word(u64::MAX),
            })
            .collect()),
        ..Allocation::default()
    };
    let funded = senders.iter().map(|w| Allocation {
        address: w.address,
        balance: ETHER,
        ..Allocation::default()
    });
    let params = GenesisParams {
        slot_ms: SLOT_MS,
        max_txs: MAX_TXS,
        allocations: Seq(funded.chain([writer]).collect()),
        ..GenesisParams::default()
    };
    Genesis {
        chain_id: CHAIN_ID,
        fee_schedule: vec![],
        modules: Seq(vec![]),
        params: params.to_bytes(),
        validators: Sim::validator_set(validators).to_bytes(),
    }
}

/// The state of the machine: the load averages of the last 1, 5 and 15
/// minutes, as `uptime` has them, and the two probes of the module's head.
fn load() -> String {
    let out = std::process::Command::new("uptime").output();
    let averages = out
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.rsplit(':').next().map(|l| l.trim().to_owned()))
        .unwrap_or_else(|| "unknown".to_owned());
    format!(
        "{averages} (recovery {:.0} us, page {:.0} us)",
        recovery_probe().as_secs_f64() * 1e6,
        page_probe().as_secs_f64() * 1e6
    )
}

/// What recovering one signer takes.
fn recovery_probe() -> Duration {
    const TIMES: u32 = 500;
    let key = &support::keys(1)[0];
    let digest = keccak256(b"probe");
    let (signature, id) = key.sign_prehash_recoverable(&digest).unwrap();
    let start = Instant::now();
    for _ in 0..TIMES {
        let signer = VerifyingKey::recover_from_prehash(&digest, &signature, id).unwrap();
        assert_eq!(&signer, key.verifying_key());
    }
    start.elapsed() / TIMES
}

/// What writing one page takes, over a commit's worth of scattered pages
/// with a sync at the end.
fn page_probe() -> Duration {
    const PAGES: u32 = 4_096;
    let path = Scratch::new("limits", "probe");
    let mut file = std::fs::File::create(&*path).unwrap();
    let start = Instant::now();
    for i in 0..PAGES {
        // An odd factor visits every page once, out of order.
        let page = u64::from(i * 1_597 % PAGES);
        file.seek(SeekFrom::Start(page * 4_096)).unwrap();
        file.write_all(&[0xA5; 4_096]).unwrap();
    }
    file.sync_data().unwrap();
    start.elapsed() / PAGES
}

/// Warns when the figures would be those of an unoptimized build.
fn header_line() {
    let build = if cfg!(debug_assertions) {
        "UNOPTIMIZED build, figures mean nothing"
    } else {
        "release build"
    };
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    eprintln!("{build}, {cores} cores, load {}", load());
}

/// What the validators spent on one block.
#[derive(Default)]
struct BlockTimes {
    build: Duration,
    /// Whether the leader keeps its state on disk.
    leader_on_disk: bool,
    /// The leader's build and everything else it did.
    leader: Duration,
    /// Of every validator but the leader.
    vote: Vec<Duration>,
    /// Of every validator on disk but the leader.
    validate: Vec<Duration>,
    /// Of the validator in memory, unless it leads.
    in_memory: Option<Duration>,
}

struct Network {
    nodes: Vec<Node>,
    ids: Vec<[u8; 32]>,
    now_ms: u64,
}

/// Runs `work` on `node` and writes its driver store, as the transport does
/// before it sends: what it took, and what the node wants sent.
fn timed(node: &mut Node, work: impl FnOnce(&mut Node)) -> (Duration, Vec<Outbound>) {
    let start = Instant::now();
    work(node);
    node.sync_store().unwrap();
    let took = start.elapsed();
    node.take_tx_gossip();
    (took, node.take_outbound())
}

impl Network {
    fn open(genesis: &Genesis, keys: &[SigningKey], dir: &Scratch) -> Network {
        let nodes = keys
            .iter()
            .enumerate()
            .map(|(i, key)| {
                let dir = dir.join(i.to_string());
                let on_disk = i + 1 != keys.len();
                let config = NodeConfig {
                    key: Some(key.clone()),
                    store: if on_disk {
                        StoreConfig::Disk(dir.clone())
                    } else {
                        StoreConfig::Memory
                    },
                    ..NodeConfig::default()
                };
                let mut node = Node::open(support::v1(), genesis, config).unwrap();
                node.set_backend(Backend::Native);
                if on_disk {
                    node.attach_store(DriverStore::open(&dir).unwrap());
                }
                node.start(None).unwrap();
                node.sync_store().unwrap();
                node
            })
            .collect();
        let mut net = Network {
            nodes,
            ids: keys.iter().map(validator_id).collect(),
            now_ms: 0,
        };
        // A validator without a signing record gives up the first view as it
        // starts (spec 08 §7b): the votes that say so go out first.
        let queue = (0..keys.len())
            .flat_map(|i| {
                let out = net.nodes[i].take_outbound();
                out.into_iter().map(move |m| (i, m)).collect::<Vec<_>>()
            })
            .collect();
        net.deliver(queue, &mut vec![Duration::ZERO; keys.len()]);
        net
    }

    /// Hands `txs` to every validator's pool; what each spent on it.
    fn admit(&mut self, txs: &[Vec<u8>]) -> Vec<Duration> {
        self.nodes
            .iter_mut()
            .map(|node| {
                let (took, _) = timed(node, |n| {
                    for raw in txs {
                        n.submit(raw).expect("admitted");
                    }
                });
                took
            })
            .collect()
    }

    /// Delivers `queue`, and all it leads to, at once and in order, adding
    /// what every validator spent to `spent`; what each spent on a proposal.
    fn deliver(
        &mut self,
        mut queue: VecDeque<(usize, Outbound)>,
        spent: &mut [Duration],
    ) -> Vec<Duration> {
        let mut votes = Vec::new();
        while let Some((from, message)) = queue.pop_front() {
            let proposal = is_proposal(&message);
            let (to, topic, payload) = match message {
                Outbound::Broadcast { topic, payload } => (None, topic, payload),
                Outbound::Send {
                    peer,
                    topic,
                    payload,
                } => (Some(peer), topic, payload),
                other => panic!("a healthy network asks for nothing: {other:?}"),
            };
            for (i, spent) in spent.iter_mut().enumerate() {
                if i == from || to.is_some_and(|peer| peer != self.ids[i]) {
                    continue;
                }
                let payload = payload.clone();
                let sender = self.ids[from];
                let (took, out) = timed(&mut self.nodes[i], |n| {
                    n.deliver(sender, topic, payload).unwrap();
                });
                *spent += took;
                if proposal {
                    assert!(out.iter().any(is_vote), "a vote for the proposal");
                    votes.push(took);
                }
                queue.extend(out.into_iter().map(|m| (i, m)));
            }
        }
        votes
    }

    /// One slot: the leader proposes, everything it leads to is delivered,
    /// and every validator has executed the block at the end.
    fn block(&mut self) -> (BlockTimes, BlockHeader) {
        let height = self.nodes[0].block_number().unwrap() + 1;
        self.now_ms += SLOT_MS;
        let now = self.now_ms;
        let mut spent = vec![Duration::ZERO; self.nodes.len()];
        let mut proposed = None;
        let mut queue = VecDeque::new();
        for (i, node) in self.nodes.iter_mut().enumerate() {
            let (took, out) = timed(node, |n| n.tick(now).unwrap());
            spent[i] += took;
            if out.iter().any(is_proposal) {
                assert!(proposed.is_none(), "one leader a view");
                proposed = Some((i, took));
            }
            queue.extend(out.into_iter().map(|m| (i, m)));
        }
        let (leader, build) = proposed.expect("a proposal at the slot's start");
        let vote = self.deliver(queue, &mut spent);
        assert_eq!(vote.len(), self.nodes.len() - 1);
        let header = self.header(0, height);
        for i in 1..self.nodes.len() {
            assert_eq!(self.header(i, height), header, "validator {i} agrees");
        }
        let last = spent.len() - 1;
        let others = |i: &usize| *i != leader;
        let times = BlockTimes {
            build,
            leader_on_disk: leader != last,
            leader: spent[leader],
            vote,
            validate: (0..last).filter(others).map(|i| spent[i]).collect(),
            in_memory: Some(last).filter(others).map(|i| spent[i]),
        };
        (times, header)
    }

    /// The trie nodes and the bytes the first validator's chain store was
    /// given to write so far; the pages the engine writes for them are more.
    fn written(&self) -> (u64, u64) {
        let store = self.nodes[0].chain_store().expect("state on disk");
        let stats = store.stats();
        (stats.nodes_written, stats.write_bytes)
    }

    fn header(&mut self, node: usize, height: u64) -> BlockHeader {
        assert_eq!(self.nodes[node].block_number().unwrap(), height);
        let header = self.nodes[node].block_by_number(height).unwrap();
        header.expect("the header reads back")
    }
}

/// The consensus message `m` broadcasts, if it does.
fn broadcast(m: &Outbound) -> Option<ConsensusMessage> {
    match m {
        Outbound::Broadcast { payload, .. } => ConsensusMessage::from_bytes(payload).ok(),
        _ => None,
    }
}

fn is_proposal(m: &Outbound) -> bool {
    matches!(broadcast(m), Some(ConsensusMessage::Propose { .. }))
}

fn is_vote(m: &Outbound) -> bool {
    matches!(broadcast(m), Some(ConsensusMessage::Vote { hash, .. }) if hash != [0; 32])
}

/// Samples of one figure.
#[derive(Default)]
struct Samples(Vec<Duration>);

impl Samples {
    /// The smallest sample that at least `percent` of them do not exceed.
    fn percentile(&self, percent: usize) -> Duration {
        let mut sorted = self.0.clone();
        sorted.sort_unstable();
        sorted[(sorted.len() * percent).div_ceil(100).max(1) - 1]
    }

    /// The median of each of `batches` equal batches, in milliseconds.
    fn medians(&self, batches: usize) -> Vec<f64> {
        let batches = self.0.chunks(self.0.len() / batches);
        batches
            .map(|batch| Samples(batch.to_vec()).percentile(50).as_secs_f64() * 1e3)
            .collect()
    }

    /// Whether the last of `batches` equal batches agree with each other.
    fn settled(&self, batches: usize) -> bool {
        let medians = self.medians(batches);
        let tail = &medians[medians.len().saturating_sub(STABLE_BATCHES)..];
        let least = tail.iter().copied().fold(f64::INFINITY, f64::min);
        let most = tail.iter().copied().fold(0.0, f64::max);
        most <= least * (1.0 + STABLE_PERCENT / 100.0)
    }

    /// Whether the figure settled, and its batches' medians: a trend shows
    /// here.
    fn trend(&self, batches: usize) -> String {
        let medians = self.medians(batches);
        let medians: Vec<_> = medians.iter().map(|ms| format!("{ms:.0}")).collect();
        format!(
            "{}, by batches of {BATCH} blocks: {} ms",
            if self.settled(batches) {
                "settled"
            } else {
                "did NOT settle"
            },
            medians.join(", ")
        )
    }

    fn worst(&self) -> Duration {
        self.percentile(100)
    }

    fn line(&self) -> String {
        let ms = |d: Duration| d.as_secs_f64() * 1e3;
        format!(
            "median {:7.1} ms, p95 {:7.1} ms, worst {:7.1} ms ({} samples)",
            ms(self.percentile(50)),
            ms(self.percentile(95)),
            ms(self.worst()),
            self.0.len()
        )
    }
}

#[test]
fn figures_that_keep_rising_are_not_settled() {
    let settled = |medians: &[u64]| {
        let batch = |ms: &u64| [Duration::from_millis(*ms); BATCH];
        Samples(medians.iter().flat_map(batch).collect()).settled(medians.len())
    };
    // Measured on a young chain: each batch dearer than the one before.
    assert!(!settled(&[336, 452, 485]));
    assert!(!settled(&[292, 364, 430, 466, 516]));
    assert!(settled(&[500, 520, 490]));
    // A slow start does not count against figures that have levelled off.
    assert!(settled(&[300, 500, 520, 490]));
}

/// A kind of full block.
struct Load {
    name: &'static str,
    /// Transactions a block holds, by count or by gas.
    txs: usize,
    /// Gas limit of each.
    gas: u64,
    /// Slots each call writes; none for a transfer.
    writes: u64,
    /// Whether the calls write slots that held nothing.
    fresh: bool,
}

/// Transactions of each kind, never the same twice.
struct Traffic {
    senders: Vec<Wallet>,
    nonces: Vec<u64>,
    /// Transactions made: names recipients and stored values.
    made: u64,
    /// The next slot to overwrite and the next one never written.
    held: u64,
    fresh: u64,
}

impl Traffic {
    /// One block's worth of `load`, each from the next sender in turn.
    fn make(&mut self, load: &Load) -> Vec<Vec<u8>> {
        (0..load.txs).map(|_| self.one(load)).collect()
    }

    fn one(&mut self, load: &Load) -> Vec<u8> {
        let sender = usize::try_from(self.made).unwrap() % self.senders.len();
        self.made += 1;
        let nonce = self.nonces[sender];
        self.nonces[sender] += 1;
        let wallet = &self.senders[sender];
        if load.writes == 0 {
            // To an account that does not exist yet, the dearest transfer.
            let to = keccak256(&word(self.made))[12..].try_into().unwrap();
            return wallet.tx(nonce, to, 1, load.gas, &[]);
        }
        let from = if load.fresh {
            self.fresh += load.writes;
            self.fresh - load.writes
        } else {
            if self.held + load.writes > HELD_SLOTS {
                self.held = 0;
            }
            self.held += load.writes;
            self.held - load.writes
        };
        let data = [word(from), word(load.writes), word(self.made)].concat();
        wallet.tx(nonce, WRITER, 0, load.gas, &data)
    }
}

/// Checks that the block of `header` is full of `load`: by count when the
/// transaction limit binds, by gas otherwise; that all of it succeeded; and
/// that the last call's writes are in the state.
fn check_full(node: &mut Node, load: &Load, header: &BlockHeader) {
    let hashes = &header.tx_hashes.0;
    assert_eq!(hashes.len(), load.txs, "{}: transactions", load.name);
    let declared = load.gas * load.txs as u64;
    assert!(declared <= BLOCK_GAS_LIMIT);
    assert!(
        load.txs == MAX_TXS as usize || declared + load.gas > BLOCK_GAS_LIMIT,
        "{}: neither limit leaves no room for another",
        load.name
    );
    if load.txs < MAX_TXS as usize {
        // Limits are what a block is budgeted by; the gas is really used too.
        assert!(
            header.gas_used * 100 >= BLOCK_GAS_LIMIT * 95,
            "{}: {} gas used",
            load.name,
            header.gas_used
        );
    }
    let mut gas = 0;
    for hash in hashes {
        let receipt = node.receipt(hash).unwrap().expect("a receipt");
        assert_eq!(receipt.status, 1, "{}: a transaction failed", load.name);
        assert_eq!(receipt.height, header.height);
        gas += receipt.gas_used;
    }
    assert_eq!(gas, header.gas_used);
    if load.writes != 0 {
        let raw = node.transaction(hashes.last().unwrap()).unwrap().unwrap();
        // The calldata, a string of three words in the transaction's RLP.
        let words = raw
            .windows(98)
            .find(|w| w[..2] == [0xb8, 96] && w[34..66] == word(load.writes))
            .expect("the call's data");
        let from = u64::from_be_bytes(words[26..34].try_into().unwrap());
        let value: [u8; 32] = words[66..].try_into().unwrap();
        for i in [from, from + load.writes - 1] {
            assert_eq!(node.storage(&WRITER, &slot_of(i)).unwrap(), value);
        }
    }
}

/// Makes the full blocks `ORANGE_LIMITS_AGE` asks for ahead of the measured
/// ones, and prints how validating them changes as the store grows.
fn grow_old(net: &mut Network, traffic: &mut Traffic, load: &Load) {
    let age = std::env::var("ORANGE_LIMITS_AGE")
        .map_or(0, |n| n.parse::<u32>().expect("a number of blocks"));
    let mut aging = Samples::default();
    for i in 1..=age {
        net.admit(&traffic.make(load));
        let (times, header) = net.block();
        check_full(&mut net.nodes[0], load, &header);
        aging.0.extend(times.validate);
        if i % 25 == 0 {
            let stats = net.nodes[0].chain_store().unwrap().stats();
            eprintln!(
                "full block {i}: {} versions in {} MiB; the last 25 validate  {}",
                stats.versions,
                stats.size_bytes >> 20,
                std::mem::take(&mut aging).line()
            );
        }
    }
}

/// Whether a store of `versions` at `height` has begun to forget old ones,
/// which makes every block dearer. The genesis is a version too.
fn forgetting(versions: u64, height: u64) -> &'static str {
    if versions > height {
        "has forgotten nothing yet: later full blocks cost more than these"
    } else {
        "forgets old versions with every block, as on a chain that stays full"
    }
}

/// Measures full blocks of `load` until the figures for building and
/// validating are stable or time is up, and prints what it found.
fn measure(net: &mut Network, traffic: &mut Traffic, load: &Load) {
    let before = self::load();
    let [
        mut build,
        mut vote,
        mut validate,
        mut in_memory,
        mut leader,
        mut admit,
    ] = <[Samples; 6]>::default();
    // One block's worth more than fits, so that the limit and not the supply
    // ends each block, and the pool has senders left to look at after it.
    net.admit(&traffic.make(load));
    grow_old(net, traffic, load);
    let written = net.written();
    let mut blocks = 0;
    let start = Instant::now();
    let mut batches = 0;
    let mut last = BlockHeader::default();
    let mut bytes = 0;
    loop {
        for _ in 0..BATCH {
            admit.0.extend(net.admit(&traffic.make(load)));
            let (times, header) = net.block();
            check_full(&mut net.nodes[0], load, &header);
            build.0.push(times.build);
            vote.0.extend(times.vote);
            validate.0.extend(times.validate);
            in_memory.0.extend(times.in_memory);
            if times.leader_on_disk {
                leader.0.push(times.leader);
            }
            blocks += 1;
            last = header;
        }
        batches += 1;
        let settled = [&build, &validate].iter().all(|s| s.settled(batches));
        let over = settled || start.elapsed() > PATIENCE;
        if batches >= *BATCHES.end() || (over && batches >= *BATCHES.start()) {
            break;
        }
    }
    let (nodes, node_bytes) = net.written();
    let stats = net.nodes[0].chain_store().unwrap().stats();
    let (nodes, store_bytes) = (
        (nodes - written.0) / blocks,
        (node_bytes - written.1) / blocks,
    );
    for hash in &last.tx_hashes.0 {
        bytes += net.nodes[0].transaction(hash).unwrap().unwrap().len();
    }
    // The next kind of block starts from an empty pool.
    let (_, rest) = net.block();
    check_full(&mut net.nodes[0], load, &rest);
    let half = Duration::from_millis(SLOT_MS / 2).as_secs_f64();
    let room = |s: &Samples| {
        format!(
            "{:.1}x by the median, {:.1}x by the worst",
            half / s.percentile(50).as_secs_f64(),
            half / s.worst().as_secs_f64()
        )
    };
    let mut out = String::new();
    let _ = write!(
        out,
        "\n{}: {} transactions, {} bytes, {} gas, {} slots written; \
         the store takes {nodes} trie nodes, {} KiB of entries a block, \
         and holds {} versions in {} MiB after {} blocks\n\
         \x20 build     {}\n  vote      {}\n  validate  {}\n  in memory {}\n  leader    {}\n  admit     {}\n\
         \x20 slower and still within half a slot: a validator {}; without its disk {}\n\
         \x20 validating and admitting a block together: {:.0} ms by the medians, of a slot of {SLOT_MS} ms\n\
         \x20 the store {}\n\
         \x20 build {}\n  validate {}\n\
         \x20 load {} before, {} after",
        load.name,
        last.tx_hashes.0.len(),
        bytes,
        last.gas_used,
        load.writes * load.txs as u64,
        store_bytes >> 10,
        stats.versions,
        stats.size_bytes >> 20,
        last.height,
        build.line(),
        vote.line(),
        validate.line(),
        in_memory.line(),
        leader.line(),
        admit.line(),
        room(&validate),
        room(&in_memory),
        (validate.percentile(50) + admit.percentile(50)).as_secs_f64() * 1e3,
        forgetting(stats.versions, last.height),
        build.trend(batches),
        validate.trend(batches),
        before,
        self::load(),
    );
    eprintln!("{out}");
}

/// Opens a network of its own, warms it up and measures full blocks of `load`.
fn run(load: &Load) {
    header_line();
    let dir = Scratch::dir("limits", &load.txs.to_string());
    let keys = support::keys(VALIDATORS);
    let mut traffic = Traffic {
        senders: senders(),
        nonces: vec![0; SENDERS as usize],
        made: 0,
        held: 0,
        fresh: HELD_SLOTS,
    };
    let genesis = genesis(&keys, &traffic.senders, HELD_SLOTS);
    let mut net = Network::open(&genesis, &keys, &dir);
    // Compiles the kernel to native code, which happens once a process, and
    // brings every validator through a turn as leader.
    let mut idle = <[Samples; 2]>::default();
    for i in 0..3 * VALIDATORS {
        let (times, header) = net.block();
        assert_eq!(header.tx_hashes.0.len(), 0);
        if i >= VALIDATORS {
            idle[0].0.extend(times.validate);
            idle[1].0.extend(times.in_memory);
        }
    }
    eprintln!(
        "\nempty block\n  validate  {}\n  in memory {}",
        idle[0].line(),
        idle[1].line()
    );
    measure(&mut net, &mut traffic, load);
}

#[test]
#[ignore = "timing; run explicitly in release mode"]
fn full_of_transfers() {
    run(&Load {
        name: "transfers to new accounts",
        txs: MAX_TXS as usize,
        gas: 21_000,
        writes: 0,
        fresh: false,
    });
}

#[test]
#[ignore = "timing; run explicitly in release mode"]
fn full_of_small_calls_that_overwrite() {
    run(&Load {
        name: "small calls, two held slots overwritten each",
        txs: 937,
        gas: 32_000,
        writes: 2,
        fresh: false,
    });
}

#[test]
#[ignore = "timing; run explicitly in release mode"]
fn full_of_small_calls_that_add() {
    run(&Load {
        name: "small calls, one new slot each",
        txs: 681,
        gas: 44_000,
        writes: 1,
        fresh: true,
    });
}

/// About the most storage writes that fit a block's gas: an access list
/// naming the slots would make room for a few percent more.
#[test]
#[ignore = "timing; run explicitly in release mode"]
fn full_of_large_calls_that_overwrite() {
    run(&Load {
        name: "large calls, held slots overwritten",
        txs: 2,
        gas: 15_000_000,
        writes: 2_850,
        fresh: false,
    });
}

/// Storage slots of the largest genesis worth planning for: 61 MiB encoded,
/// about half of what the kernel can take. `ORANGE_GENESIS_SLOTS` asks for
/// another number, to look for the real limit: on 2026-12-25, 2 000 000 slots
/// (122 MiB) opened and `kernel_init` trapped on 2 200 000 (134 MiB).
const GENESIS_SLOTS: u64 = 1_000_000;

/// The VM gas `kernel_init` used, as the node's metrics have it.
fn init_gas(node: &mut Node) -> u64 {
    let metrics = node.metrics_text();
    let name = "orange_kernel_gas_used_total{entrypoint=\"kernel_init\"} ";
    let gas = metrics.lines().find_map(|l| l.strip_prefix(name));
    gas.expect("the metric").parse().expect("a count")
}

#[test]
#[ignore = "timing; run explicitly in release mode"]
fn a_large_genesis() {
    header_line();
    let largest = std::env::var("ORANGE_GENESIS_SLOTS")
        .map_or(GENESIS_SLOTS, |n| n.parse().expect("a number of slots"));
    let keys = support::keys(1);
    for slots in [largest / 4, largest] {
        let dir = Scratch::dir("limits", &format!("genesis-{slots}"));
        let genesis = genesis(&keys, &[], slots);
        let config = || NodeConfig {
            key: Some(keys[0].clone()),
            store: StoreConfig::Disk(dir.to_path_buf()),
            ..NodeConfig::default()
        };
        let before = load();
        let start = Instant::now();
        let mut node = Node::open(support::v1(), &genesis, config()).unwrap();
        let opened = start.elapsed();
        let root = node.genesis_state_root();
        let gas = init_gas(&mut node);
        for i in [0, slots / 2, slots - 1] {
            let value = node.storage(&WRITER, &slot_of(i)).unwrap();
            assert_eq!(value, word(u64::MAX), "slot {i} is in the state");
        }
        assert_eq!(node.state_scan(b"slot/").len() as u64, slots);
        // The first block on top of it, then a restart over the same store.
        node.set_backend(Backend::Native);
        node.start(None).unwrap();
        node.tick(SLOT_MS).unwrap();
        assert_eq!(node.block_number().unwrap(), 1);
        let hash = node.genesis_hash();
        drop(node);
        let start = Instant::now();
        let mut node = Node::open(support::v1(), &genesis, config()).unwrap();
        let reopened = start.elapsed();
        assert_eq!(node.block_number().unwrap(), 1, "resumed, not opened anew");
        assert_eq!(node.genesis_hash(), hash);
        assert_ne!(root, [0; 32]);
        eprintln!(
            "genesis of {slots} slots, {} MiB encoded: opened in {:.1} s with {} million VM gas, reopened in {:.2} s; load {before} before, {} after",
            genesis.to_bytes().len() >> 20,
            opened.as_secs_f64(),
            gas / 1_000_000,
            reopened.as_secs_f64(),
            load()
        );
    }
}
