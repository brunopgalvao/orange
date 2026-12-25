//! The bulk lane between the node's pool and the kernel (spec 14 §3 to §5,
//! spec 06 §5.2): what an honest leader proposes runs, a lane that changes
//! under waiting uploads loses none, uploads never hold up transfers, and a
//! kernel that knows no lane has none.

mod support;

use std::collections::{BTreeMap, HashSet};

use k256::ecdsa::SigningKey;
use orange_abi::Encode;
use orange_abi::bulk::{BulkLane, LaneUse, MIN_BODY_BLOCKS, MIN_LANE_BYTES};
use orange_abi::chain::{Allocation, BlockHeader, GenesisParams};
use orange_abi::codec::Seq;
use orange_abi::governance::{Call, GOVERNANCE_ADDRESS};
use orange_abi::types::{Block, Effect, Genesis, Input};
use orange_fuzz::Rng;
use orange_host::Backend;
use orange_host::hash::keccak256;
use orange_node::{Node, NodeConfig, PoolError, PoolLimits, Sim, StoreConfig, SubmitError};
use orange_scratch::Scratch;
use support::{CHAIN_ID, ETHER, SLOT_MS, Wallet, governance, governed, keys as validator_keys, v1};

/// The lane's contract: an account without code, whose calls succeed.
const STORE: [u8; 20] = [0x51; 20];
const SELECTOR: [u8; 4] = [0xAA, 0xBB, 0xCC, 0xDD];
/// The kernel an older chain runs, which knows no lane; `upgrade.rs` says
/// when it may be replaced.
const RUNNING: &[u8] = include_bytes!("fixtures/kernel_running.orange");
const SENDERS: u16 = 60;

fn lane() -> BulkLane {
    BulkLane {
        to: STORE,
        selector: SELECTOR,
        max_bytes: 278_528,
        max_gas: 11_000_000,
        max_txs: 8,
        body_blocks: MIN_BODY_BLOCKS,
    }
}

/// Sender `i` of the funded ones.
fn wallet(i: u16) -> Wallet {
    let mut seed = [0x33; 32];
    seed[..2].copy_from_slice(&i.to_be_bytes());
    Wallet::from_key(SigningKey::from_slice(&seed).unwrap())
}

fn genesis(validators: &[SigningKey]) -> Genesis {
    let allocations = (0..SENDERS).map(wallet).chain([governance()]);
    let allocations = allocations.map(|w| Allocation {
        address: w.address,
        balance: 1_000 * ETHER,
        ..Allocation::default()
    });
    let params = GenesisParams {
        slot_ms: SLOT_MS,
        max_txs: 64,
        allocations: Seq(allocations.collect()),
        upgrades: governed(1, 0),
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

fn config() -> NodeConfig {
    NodeConfig {
        now_ms: 1_000,
        ..NodeConfig::default()
    }
}

/// An upload of `len` bytes at `price` per gas, with `spare` gas more than
/// the least it needs.
fn upload(w: &Wallet, nonce: u64, price: u128, len: usize, spare: u64) -> Vec<u8> {
    let mut data = SELECTOR.to_vec();
    data.resize(4 + len, 7);
    let gas = 21_000 + 40 * data.len() as u64 + spare;
    w.priced(nonce, price, STORE, gas, &data)
}

/// The governance key's transaction that sets `lane`, or removes it.
fn set_lane(nonce: u64, lane: &BulkLane) -> Vec<u8> {
    let call = Call::Submit {
        target: GOVERNANCE_ADDRESS,
        data: Call::SetBulkLane { lane: lane.clone() }.encode(),
    };
    governance().tx(nonce, GOVERNANCE_ADDRESS, 0, 200_000, &call.encode())
}

/// One node that is handed its blocks.
struct Chain {
    node: Node,
    gov_nonce: u64,
}

impl Chain {
    fn new(kernel: &[u8], config: NodeConfig) -> Chain {
        let mut node = Node::open(kernel, &genesis(&validator_keys(1)), config).unwrap();
        node.set_backend(Backend::Native);
        Chain { node, gov_nonce: 0 }
    }

    /// Executes the next block, of `txs`.
    fn block(&mut self, txs: &[Vec<u8>]) {
        let height = self.node.block_number().unwrap() + 1;
        let header = BlockHeader {
            height,
            timestamp_ms: 1_000 * height,
            ..BlockHeader::default()
        };
        let block = Block {
            header: header.to_bytes(),
            txs: Seq(txs.to_vec()),
            participation: vec![],
        };
        let done = self.node.apply_effect(Effect::ExecuteBlock { block });
        assert!(matches!(done.unwrap(), Some(Input::BlockExecuted { .. })));
    }

    /// A block that sets the lane, before which `with` run.
    fn set(&mut self, lane: &BulkLane, with: &[Vec<u8>]) {
        let mut txs = with.to_vec();
        txs.push(set_lane(self.gov_nonce, lane));
        self.gov_nonce += 1;
        self.block(&txs);
        assert_eq!(self.node.bulk_lane(), Some(lane).filter(|l| l.is_set()));
    }

    /// What a leader of the reference kernel proposes: the first 64
    /// transactions of what it takes from the pool.
    fn propose(&mut self, skip: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let take = Effect::MempoolTake {
            max_bytes: 1 << 20,
            max_gas: 30_000_000,
            skip: Seq(skip.to_vec()),
        };
        let Some(Input::MempoolContents { txs }) = self.node.apply_effect(take).unwrap() else {
            panic!("a take answers with transactions");
        };
        txs.0.into_iter().take(64).collect()
    }

    fn ran(&mut self, raw: &[u8]) -> bool {
        let receipt = self.node.receipt(&keccak256(raw)).unwrap();
        receipt.is_some_and(|r| r.gas_used > 0)
    }

    fn holds(&self, raw: &[u8]) -> bool {
        self.node.mempool().get(&keccak256(raw)).is_some()
    }

    fn nonce(&mut self, i: u16) -> u64 {
        self.node.account(&wallet(i).address).unwrap().nonce
    }
}

/// Over random pools and lanes: every transaction of an honest proposal
/// runs, on an executed parent and on one that is not, as long as the lane
/// is the one the leader knew; and when it is not, whatever the lane then
/// has no room for waits, with what is behind it, until all have run.
#[test]
fn what_an_honest_leader_proposes_runs() {
    orange_fuzz::run("lane_pool", 12, |rng: &mut Rng| {
        let mut c = Chain::new(v1(), config());
        let any_lane = |rng: &mut Rng| BulkLane {
            max_bytes: *rng.pick(&[MIN_LANE_BYTES, 200_000, 278_528, 524_288]),
            max_gas: *rng.pick(&[21_000, 200_000, 3_000_000, 11_000_000, 15_000_000]),
            max_txs: 1 + u32::try_from(rng.below(16)).unwrap(),
            ..lane()
        };
        let first = any_lane(rng);
        c.set(&first, &[]);
        let mut raws: BTreeMap<(u16, u64), Vec<u8>> = BTreeMap::new();
        for sender in 0..8 {
            for nonce in 0..rng.below(8) {
                let price = 1 + u128::from(rng.below(50));
                let spare = *rng.pick(&[0, 0, 50_000, 1_000_000]);
                let len = *rng.pick(&[1, 1, 300, 5_000, 40_000, 66_000]);
                let raw = if rng.chance(2, 3) {
                    upload(&wallet(sender), nonce, price, len, spare)
                } else {
                    wallet(sender).priced(nonce, price, [9; 20], 21_000 + spare, &[])
                };
                raws.insert((sender, nonce), raw);
            }
        }
        // Whatever the lane in force can never run is refused, and comes
        // again under a lane that can.
        let submit = |c: &mut Chain| {
            for ((sender, nonce), raw) in &raws {
                if *nonce >= c.nonce(*sender) {
                    let lane_refuses = c.node.bulk_lane().is_some_and(|lane| {
                        let tx = orange_eth::decode(raw).unwrap();
                        lane.takes(tx.to.as_ref(), &tx.input)
                            && LaneUse::default()
                                .with(lane, raw.len(), tx.gas_limit)
                                .is_none()
                    });
                    let answer = c.node.submit(raw);
                    let refused = matches!(
                        answer,
                        Err(SubmitError::Pool(
                            PoolError::LaneGas { .. } | PoolError::LaneBytes { .. }
                        ))
                    );
                    assert_eq!(refused, lane_refuses, "{answer:?}");
                    assert!(refused || answer.is_ok(), "{answer:?}");
                }
            }
        };
        submit(&mut c);
        for _ in 0..12 {
            let parent = c.propose(&[]);
            let child = c.propose(&parent);
            let known: HashSet<&Vec<u8>> = parent.iter().collect();
            assert!(child.iter().all(|raw| !known.contains(raw)));
            if rng.chance(1, 3) {
                // The lane changes in the parent, after the child was made.
                let next = if rng.chance(1, 4) {
                    BulkLane::default()
                } else {
                    any_lane(rng)
                };
                c.set(&next, &parent);
                c.block(&child);
                for raw in &child {
                    let tx = orange_eth::decode(raw).unwrap();
                    let never = next.takes(tx.to.as_ref(), &tx.input)
                        && LaneUse::default()
                            .with(&next, raw.len(), tx.gas_limit)
                            .is_none();
                    let ran = c.ran(raw);
                    assert_ne!(ran, c.holds(raw) || never);
                }
            } else {
                c.block(&parent);
                c.block(&child);
                for raw in &child {
                    assert!(c.ran(raw), "of the child");
                }
            }
            for raw in &parent {
                assert!(c.ran(raw), "of the parent");
            }
        }
        // Under a lane that takes them all, all have run in the end.
        let open = BulkLane {
            max_bytes: 524_288,
            max_gas: 15_000_000,
            max_txs: 16,
            ..lane()
        };
        c.set(&open, &[]);
        submit(&mut c);
        for _ in 0..40 {
            let next = c.propose(&[]);
            c.block(&next);
        }
        for ((sender, nonce), raw) in &raws {
            assert!(c.ran(raw), "{sender} {nonce}");
        }
        assert!(c.node.mempool().is_empty());
    });
}

/// A leader that knew no lane proposes more uploads than the lane, set in
/// the parent block, has room for. None of them is lost, nor is what their
/// senders sent after them, also when a later block carries only that.
#[test]
fn a_lane_set_changed_and_removed_leaves_waiting_uploads_in_the_pool() {
    let mut c = Chain::new(v1(), config());
    let mut raws = Vec::new();
    for i in 0..6 {
        let w = wallet(i);
        let more = if i == 0 { 100 } else { 50 };
        raws.push(upload(&w, 0, more, 40_000, 0));
        raws.push(w.priced(1, more, [9; 20], 21_000, &[]));
    }
    for raw in &raws {
        c.node.submit(raw).unwrap();
    }
    let proposed = c.propose(&[]);
    assert_eq!(
        proposed.len(),
        12,
        "without a lane they go by the block's limits"
    );
    let two = BulkLane {
        max_txs: 2,
        ..lane()
    };
    c.set(&two, &[]);
    c.block(&proposed);
    let ran: Vec<bool> = proposed.iter().map(|raw| c.ran(raw)).collect();
    assert_eq!(ran.iter().filter(|ran| **ran).count(), 4);
    let waiting: Vec<Vec<u8>> = proposed.into_iter().filter(|raw| !c.ran(raw)).collect();
    assert!(waiting.iter().all(|raw| c.holds(raw)));
    assert_eq!(c.node.mempool().len(), 8);
    // A transfer behind an upload that a leader still thought would run.
    let behind = waiting
        .iter()
        .find(|raw| raw.len() < 1_000)
        .unwrap()
        .clone();
    c.block(std::slice::from_ref(&behind));
    assert!(!c.ran(&behind) && c.holds(&behind));
    // The next take goes by the lane.
    let next = c.propose(&[]);
    assert_eq!(next.len(), 4);
    c.block(&next);
    assert!(next.iter().all(|raw| c.ran(raw)));
    // A lane that none of the two uploads left can use drops them; what is
    // behind them waits for their nonces.
    let narrow = BulkLane {
        max_gas: 1_000_000,
        ..two
    };
    c.set(&narrow, &[]);
    assert_eq!(c.node.mempool().status(), (0, 2));
    let refused = waiting
        .iter()
        .find(|raw| !c.ran(raw) && !c.holds(raw))
        .unwrap()
        .clone();
    let e = c.node.submit(&refused).unwrap_err();
    assert!(matches!(
        e,
        SubmitError::Pool(PoolError::LaneGas { max: 1_000_000, .. })
    ));
    // Without a lane they come back and run at once.
    c.set(&BulkLane::default(), &[]);
    for raw in waiting.iter().filter(|raw| raw.len() > 1_000) {
        if !c.ran(raw) {
            c.node.submit(raw).unwrap();
        }
    }
    let last = c.propose(&[]);
    assert_eq!(last.len(), 4);
    c.block(&last);
    assert!(raws.iter().all(|raw| c.ran(raw)));
    assert!(c.node.mempool().is_empty());
}

/// A repeated upload, and bytes that are no transaction, in a faulty
/// leader's block change nothing of what the pool keeps.
#[test]
fn a_faulty_leaders_block_costs_no_waiting_upload() {
    let mut c = Chain::new(v1(), config());
    c.set(
        &BulkLane {
            max_txs: 1,
            ..lane()
        },
        &[],
    );
    let uploads: Vec<Vec<u8>> = (0..3).map(|i| upload(&wallet(i), 0, 5, 10, 0)).collect();
    for raw in &uploads {
        c.node.submit(raw).unwrap();
    }
    // Ahead of its nonce: of the lane, and it uses nothing of it.
    let early = upload(&wallet(4), 7, 5, 10, 0);
    let [a, b, d] = [0, 1, 2].map(|i| uploads[i].clone());
    c.block(&[
        vec![1, 2],
        early,
        a.clone(),
        a.clone(),
        b.clone(),
        d.clone(),
        b.clone(),
    ]);
    assert!(c.ran(&a) && !c.holds(&a));
    assert!([&b, &d].iter().all(|raw| !c.ran(raw) && c.holds(raw)));
}

#[test]
fn a_restarted_node_knows_the_lane() {
    let dir = Scratch::dir("lane-pool", "restart");
    let on_disk = || NodeConfig {
        store: StoreConfig::Disk(dir.path().to_path_buf()),
        // What clients may ask for does not bound the node's own reads.
        query_gas: 1,
        ..config()
    };
    let mut c = Chain::new(
        v1(),
        NodeConfig {
            query_gas: 1 << 26,
            ..on_disk()
        },
    );
    assert_eq!(c.node.bulk_lane(), None);
    c.set(&lane(), &[]);
    drop(c);
    let c = Chain::new(v1(), on_disk());
    assert_eq!(c.node.bulk_lane(), Some(&lane()));
}

#[test]
fn a_kernel_from_before_the_lane_has_none() {
    let mut c = Chain::new(RUNNING, config());
    assert_eq!(c.node.bulk_lane(), None);
    let raws: Vec<Vec<u8>> = (0..12).map(|i| upload(&wallet(i), 0, 5, 20, 0)).collect();
    for raw in &raws {
        c.node.submit(raw).unwrap();
    }
    let proposed = c.propose(&[]);
    assert_eq!(proposed.len(), 12);
    c.block(&proposed);
    assert_eq!(c.node.bulk_lane(), None);
    assert!(raws.iter().all(|raw| c.ran(raw)) && c.node.mempool().is_empty());
}

/// Four validators, `waiting` uploads of `len` bytes at a high tip from fifty
/// senders in every pool, made up again after each block, and five transfers
/// at a lower tip sent after each: over `blocks` blocks every transfer is in
/// the next one, the uploads that run fill the lane and never pass it, and
/// no block carries one that does not run.
fn transfers_pass_waiting_uploads(waiting: usize, blocks: u64, len: usize, a_block: usize) {
    const UPLOADERS: u16 = 50;
    let keys = validator_keys(4);
    let mut sim = Sim::new(v1(), &genesis(&keys), &keys, 0, &config(), 10).unwrap();
    for node in &mut sim.nodes {
        node.set_backend(Backend::Native);
        // Room for all of them: what the lane's share of the pool keeps out
        // is not what this is about.
        node.set_mempool_limits(PoolLimits {
            max_bytes: 512 << 20,
            ..PoolLimits::default()
        });
    }
    let executed = |sim: &mut Sim, height: u64| {
        let all = |sim: &mut Sim| {
            let mut nodes = sim.nodes.iter_mut();
            nodes.all(|node| node.block_number().unwrap() >= height)
        };
        assert!(sim.run_until(20 * SLOT_MS, all).unwrap(), "block {height}");
    };
    sim.submit(0, &set_lane(0, &lane())).unwrap();
    executed(&mut sim, 1);
    while sim.nodes.iter().any(|node| node.bulk_lane().is_none()) {
        sim.advance(SLOT_MS).unwrap();
    }

    let wallets: Vec<Wallet> = (0..SENDERS).map(wallet).collect();
    let mut next = [0u64; SENDERS as usize];
    // The uploads sent, by hash: their sender, bytes and gas limit.
    let mut sent: BTreeMap<[u8; 32], (usize, usize, u64)> = BTreeMap::new();
    let mut add_one = |sim: &mut Sim, sent: &mut BTreeMap<_, _>, sender: usize| {
        let raw = upload(&wallets[sender], next[sender], 100, len, 0);
        next[sender] += 1;
        let gas = orange_eth::decode(&raw).unwrap().gas_limit;
        let hash = sim.submit(sender % 4, &raw).unwrap();
        sent.insert(hash, (sender, raw.len(), gas));
    };
    // Two blocks' worth more: the first two run before any is made up.
    for i in 0..waiting + 2 * a_block {
        add_one(&mut sim, &mut sent, i % usize::from(UPLOADERS));
    }
    let start = sim.nodes[0].block_number().unwrap();
    executed(&mut sim, start + 1);
    for round in 0..blocks {
        let height = sim.nodes[0].block_number().unwrap() + 1;
        let transfers: Vec<[u8; 32]> = (0..5)
            .map(|i| {
                let raw = wallet(UPLOADERS + i).priced(round, 1, [9; 20], 21_000, &[]);
                sim.submit(usize::from(i) % 4, &raw).unwrap()
            })
            .collect();
        executed(&mut sim, height);
        let node = &mut sim.nodes[0];
        assert!(node.mempool().len() >= waiting);
        let block = node.block_by_number(height).unwrap().unwrap();
        for hash in &transfers {
            assert!(
                block.tx_hashes.0.contains(hash),
                "a transfer missed {height}"
            );
        }
        let (mut bytes, mut gas, mut done) = (0, 0, Vec::new());
        for hash in &block.tx_hashes.0 {
            assert!(node.receipt(hash).unwrap().unwrap().gas_used > 0);
            if let Some((sender, len, limit)) = sent.get(hash) {
                bytes += len;
                gas += limit;
                done.push(*sender);
            }
        }
        let l = lane();
        assert!(bytes <= l.max_bytes as usize && gas <= l.max_gas);
        assert_eq!(done.len(), a_block, "the lane is full at {height}");
        for sender in done {
            add_one(&mut sim, &mut sent, sender);
        }
    }
}

#[test]
fn transfers_land_in_the_next_block_past_waiting_uploads() {
    transfers_pass_waiting_uploads(100, 8, 65_536, 4);
    transfers_pass_waiting_uploads(200, 8, 1, 8);
}

/// The long form: about a thousand uploads of a full chunk wait, for a
/// hundred blocks.
#[test]
#[ignore = "long; run with --ignored"]
fn transfers_land_in_the_next_block_past_a_thousand_chunks() {
    transfers_pass_waiting_uploads(1_000, 100, 65_536, 4);
}

/// The long form with a thousand uploads of one byte.
#[test]
#[ignore = "long; run with --ignored"]
fn transfers_land_in_the_next_block_past_a_thousand_single_bytes() {
    transfers_pass_waiting_uploads(1_000, 100, 1, 8);
}

/// Four validators so far apart that leaders build on blocks nobody has
/// executed yet, while governance sets, narrows, widens and removes the lane:
/// leaders guess wrong, blocks record uploads that cannot run, and in the end
/// every upload and every transfer behind one has run, once.
#[test]
fn leaders_that_guess_the_lane_wrong_lose_nothing() {
    let keys = validator_keys(4);
    let mut sim = Sim::new(v1(), &genesis(&keys), &keys, 0, &config(), 190).unwrap();
    for node in &mut sim.nodes {
        node.set_backend(Backend::Native);
    }
    let of = |max_txs| BulkLane { max_txs, ..lane() };
    let mut changes = 0;
    let mut change = |sim: &mut Sim, lane: &BulkLane| {
        sim.submit(0, &set_lane(changes, lane)).unwrap();
        changes += 1;
        let set = |sim: &mut Sim| {
            let mut nodes = sim.nodes.iter();
            nodes.all(|n| n.bulk_lane() == Some(lane).filter(|l| l.is_set()))
        };
        assert!(sim.run_until(30 * SLOT_MS, set).unwrap());
    };
    change(&mut sim, &of(8));
    let mut sent = Vec::new();
    for nonce in 0..24 {
        for i in 0..8 {
            let w = wallet(i);
            let raw = if nonce % 3 == 2 {
                w.priced(nonce, 5, [9; 20], 21_000, &[])
            } else {
                upload(&w, nonce, 5, 5_000, 0)
            };
            sent.push(sim.submit(usize::from(i) % 4, &raw).unwrap());
        }
    }
    for lane in [of(1), of(8), of(2), BulkLane::default(), of(1), of(9)] {
        change(&mut sim, &lane);
    }
    let all_ran = |sim: &mut Sim| {
        let node = &mut sim.nodes[3];
        sent.iter().all(|hash| {
            let receipt = node.receipt(hash).unwrap();
            receipt.is_some_and(|r| r.gas_used > 0)
        })
    };
    assert!(sim.run_until(400 * SLOT_MS, all_ran).unwrap());
    // Some were in more than one block: the lane had refused them.
    let node = &mut sim.nodes[3];
    let mut listed = Vec::new();
    for height in 1..=node.block_number().unwrap() {
        listed.extend(node.block_by_number(height).unwrap().unwrap().tx_hashes.0);
    }
    let times = |hash: &[u8; 32]| listed.iter().filter(|h| *h == hash).count();
    assert!(sent.iter().all(|hash| times(hash) >= 1));
    assert!(sent.iter().any(|hash| times(hash) > 1), "no wrong guess");
    assert!(sim.nodes.iter().all(|node| node.mempool().is_empty()));
}
