//! A chain that continues another (spec 20 §3.7): its genesis names an
//! ancestor, block N. The genesis block follows it in the header chain and
//! is number N + 1; `NUMBER` and `BLOCKHASH` count from there, across the
//! boundary; heights, on which consensus, epochs and the store run, still
//! count from 0. The chain keeps its base over a restart, a snapshot import,
//! a join from peers and a kernel upgrade. A genesis without an ancestor makes the chain it
//! always made.

mod support;

use orange_abi::chain::{
    Allocation, Ancestor, CallRequest, CallResult, GenesisParams, UpgradeParams, call_status, keys,
    query,
};
use orange_abi::types::Genesis;
use orange_abi::{Decode, Encode};
use orange_eth::header::block_hash;
use orange_host::hash::keccak256;
use orange_node::statesync::ServeLimits;
use orange_node::{Node, NodeConfig, NodeError, Sim, StoreConfig};
use orange_scratch::Scratch;
use orange_store::Trust;
use orange_upgrade::Action;
use support::{
    ETHER, SLOT_MS, Wallet, alice, genesis, governance, governed, include, run_until,
    stage_actions, v1, v2,
};

const PROBE_RUNTIME: &str = include_str!("fixtures/evm/Probe.runtime");
const PROBE: [u8; 20] = [0x52; 20];
/// Block N of the chain continued here.
const ANCESTOR: Ancestor = Ancestor {
    number: 5_000_000,
    hash: [0xA7; 32],
};
const BASE: u64 = ANCESTOR.number + 1;

/// Snapshots every four blocks, vouched for by the genesis set's votes.
fn epochs_of_four() -> UpgradeParams {
    UpgradeParams {
        governance: [0; 20],
        min_delay: 0,
        epoch_blocks: 4,
    }
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn with_params(mut genesis: Genesis, edit: impl FnOnce(&mut GenesisParams)) -> Genesis {
    let mut params = GenesisParams::from_bytes(&genesis.params).unwrap();
    edit(&mut params);
    genesis.params = params.to_bytes();
    genesis
}

/// A chain of `validators` with the probe contract, continuing `ancestor`.
fn chain(validators: u8, ancestor: Ancestor) -> Genesis {
    let genesis = genesis(&support::keys(validators), epochs_of_four(), 10);
    with_params(genesis, |p| {
        p.ancestor = ancestor;
        p.allocations.0.push(Allocation {
            address: PROBE,
            nonce: 1,
            code: unhex(PROBE_RUNTIME.trim()),
            ..Allocation::default()
        });
    })
}

fn config(store: StoreConfig) -> NodeConfig {
    NodeConfig {
        key: Some(support::keys(1)[0].clone()),
        now_ms: 1_000,
        store,
        ..NodeConfig::default()
    }
}

fn started(genesis: &Genesis, store: StoreConfig) -> Node {
    let mut node = Node::open(v1(), genesis, config(store)).unwrap();
    node.start(None).unwrap();
    node
}

fn word(n: u64) -> [u8; 32] {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

fn calldata(signature: &str, args: &[[u8; 32]]) -> Vec<u8> {
    [&keccak256(signature.as_bytes())[..4], &args.concat()].concat()
}

/// What the probe answers to a call at the head.
fn ask(node: &mut Node, data: Vec<u8>) -> Vec<u8> {
    let request = CallRequest {
        from: alice().address,
        to: Some(PROBE),
        data,
        gas: 100_000,
        ..CallRequest::default()
    };
    let answer = node.query(query::CALL, &request.to_bytes()).unwrap();
    let result = CallResult::from_bytes(&answer.body).unwrap();
    assert_eq!(result.status, call_status::SUCCESS);
    result.output
}

fn number(node: &mut Node) -> Vec<u8> {
    ask(node, calldata("current()", &[]))[..32].to_vec()
}

fn hash_of(node: &mut Node, number: u64) -> Vec<u8> {
    ask(node, calldata("hashOf(uint256)", &[word(number)]))
}

/// The hash of the block at `height`, as its header has it.
fn hash_at(node: &mut Node, height: u64) -> [u8; 32] {
    let base = node.base();
    block_hash(
        &node.block_by_number(height).unwrap().unwrap(),
        base,
        keccak256,
    )
}

/// Block `height` seen from a transaction of the probe's `record()`: the
/// number, and the hash of the block before.
fn recorded(node: &mut Node, nonce: u64) -> (u64, Vec<u8>, Vec<u8>) {
    let raw = alice().tx(nonce, PROBE, 0, 100_000, &calldata("record()", &[]));
    let receipt = include(node, &raw);
    let data = &receipt.logs.0[0].data;
    (receipt.height, data[..32].to_vec(), data[64..96].to_vec())
}

/// The genesis hash of a chain without an ancestor, as the kernel made it
/// before there was one.
#[test]
fn a_genesis_without_an_ancestor_is_the_block_it_was() {
    let genesis = genesis(&support::keys(1), epochs_of_four(), 10);
    let mut node = started(&genesis, StoreConfig::Memory);
    assert_eq!(node.base(), 0);
    assert_eq!(node.state_get(keys::ANCESTOR), None);
    let before = "82d19f521e6e959bfd46b9f5233194ceed8df9ac5a15fe3d85396d15574be016";
    assert_eq!(hash_at(&mut node, 0).to_vec(), unhex(before));
    let block = node.block_by_number(0).unwrap().unwrap();
    assert_eq!(block.parent_hash, [0; 32]);
}

#[test]
fn numbers_and_hashes_run_on_from_the_ancestor() {
    let genesis = chain(1, ANCESTOR);
    let mut node = started(&genesis, StoreConfig::Memory);
    assert_eq!(node.base(), BASE);
    assert_eq!(
        node.state_get(keys::ANCESTOR),
        Some(ANCESTOR.to_bytes()),
        "a record of its own"
    );
    // The stored parameters leave it out, as they do the allocations.
    assert_eq!(node.params().ancestor, Ancestor::default());
    let zero = node.block_by_number(0).unwrap().unwrap();
    assert_eq!((zero.height, zero.parent_hash), (0, ANCESTOR.hash));
    let genesis_hash = hash_at(&mut node, 0);
    assert_ne!(genesis_hash, block_hash(&zero, 0, keccak256));
    assert_eq!(node.block_by_hash(&genesis_hash).unwrap(), Some(zero));
    // At the genesis block, the block before it is the ancestor's.
    assert_eq!(number(&mut node), word(BASE));
    assert_eq!(hash_of(&mut node, BASE), [0; 32], "the head's own");
    assert_eq!(hash_of(&mut node, ANCESTOR.number), ANCESTOR.hash);
    assert_eq!(hash_of(&mut node, ANCESTOR.number - 1), [0; 32]);

    // A transaction in the first block, and in the next.
    let (height, seen, parent) = recorded(&mut node, 0);
    assert_eq!(seen, word(BASE + height));
    assert_eq!(parent, hash_at(&mut node, height - 1));
    let (next, seen, parent) = recorded(&mut node, 1);
    assert!(next > height && next < 100, "heights count from 0");
    assert_eq!(seen, word(BASE + next));
    assert_eq!(parent, hash_at(&mut node, next - 1));
    let first = node.block_by_number(1).unwrap().unwrap();
    assert_eq!((first.height, first.parent_hash), (1, genesis_hash));
    // Every hash in reach, and none beside: not the head's, not a later
    // block's, not one before the ancestor's, and not one of the numbers
    // that are heights here.
    let head = node.block_number().unwrap();
    for h in 0..head {
        assert_eq!(hash_of(&mut node, BASE + h), hash_at(&mut node, h));
        assert_eq!(hash_of(&mut node, h), [0; 32]);
    }
    assert_eq!(hash_of(&mut node, ANCESTOR.number), ANCESTOR.hash);
    for out in [BASE + head, BASE + head + 1, ANCESTOR.number - 1, u64::MAX] {
        assert_eq!(hash_of(&mut node, out), [0; 32], "{out}");
    }

    // The window is 256 blocks, across the boundary too.
    let mut now = node.now_ms();
    while node.block_number().unwrap() < 255 {
        now += SLOT_MS;
        node.tick(now).unwrap();
    }
    assert_eq!(node.block_number().unwrap(), 255);
    assert_eq!(hash_of(&mut node, ANCESTOR.number), ANCESTOR.hash);
    node.tick(now + SLOT_MS).unwrap();
    assert_eq!(node.block_number().unwrap(), 256);
    assert_eq!(hash_of(&mut node, ANCESTOR.number), [0; 32]);
    assert_eq!(hash_of(&mut node, BASE), genesis_hash);
    // Epochs of four blocks are counted in heights.
    let record = node.snapshot_record(Some(0)).unwrap().unwrap();
    assert_eq!(record.height, 4);
}

/// The smallest and the largest ancestor.
#[test]
fn an_ancestor_can_be_the_first_block_or_nearly_the_last() {
    for number in [0, (1 << 63) - 1] {
        let ancestor = Ancestor {
            number,
            hash: [1; 32],
        };
        let mut node = started(&chain(1, ancestor), StoreConfig::Memory);
        assert_eq!(node.base(), number + 1);
        let (height, seen, _) = recorded(&mut node, 0);
        assert_eq!(seen, word(number + 1 + height));
        assert_eq!(hash_of(&mut node, number), [1; 32]);
    }
}

#[test]
fn the_kernel_refuses_an_ancestor_out_of_range_or_without_a_hash() {
    let refused = |genesis: &Genesis| {
        let result = Node::open(v1(), genesis, config(StoreConfig::Memory)).map(|_| ());
        assert!(
            matches!(result, Err(NodeError::Kernel { .. })),
            "{result:?}"
        );
    };
    refused(&chain(
        1,
        Ancestor {
            number: 1 << 63,
            hash: [1; 32],
        },
    ));
    // The encoder leaves an ancestor without a hash out, so this one is
    // written by hand over one that has a hash.
    let mut genesis = chain(1, ANCESTOR);
    let at = genesis.params.len() - 32;
    genesis.params[at..].fill(0);
    refused(&genesis);
}

#[test]
fn a_restarted_node_knows_its_base() {
    let dir = Scratch::new("node-ancestor", "restart");
    let genesis = chain(1, ANCESTOR);
    let mut node = started(&genesis, StoreConfig::Disk(dir.to_path_buf()));
    let (height, ..) = recorded(&mut node, 0);
    let before = hash_at(&mut node, height);
    let resumed = NodeConfig {
        persisted: node.persisted(),
        now_ms: node.now_ms(),
        ..config(StoreConfig::Disk(dir.to_path_buf()))
    };
    let driver = node.persisted_driver_state.clone();
    drop(node);
    let mut node = Node::open(v1(), &genesis, resumed).unwrap();
    assert_eq!(node.base(), BASE);
    node.start(driver).unwrap();
    assert_eq!(hash_at(&mut node, height), before);
    assert_eq!(hash_of(&mut node, ANCESTOR.number), ANCESTOR.hash);
    let (next, seen, parent) = recorded(&mut node, 1);
    assert_eq!(seen, word(BASE + next));
    assert_eq!(parent, hash_at(&mut node, next - 1));
}

#[test]
fn a_snapshot_carries_the_ancestor() {
    let source = Scratch::new("node-ancestor", "source");
    let genesis = chain(1, ANCESTOR);
    let mut node = started(&genesis, StoreConfig::Disk(source.to_path_buf()));
    let nonces = 10;
    for nonce in 0..nonces {
        recorded(&mut node, nonce);
    }
    let file = source.join("epoch.snap");
    let snapshot = node.export_snapshot(None, &file).unwrap();
    let height = snapshot.header.height;
    assert!(height < 100, "a height: {height}");
    let before = hash_at(&mut node, height);
    let open = |name: &str, genesis: &Genesis| {
        let dir = Scratch::new("node-ancestor", name);
        let store = StoreConfig::Disk(dir.to_path_buf());
        (Node::open(v1(), genesis, config(store)).unwrap(), dir)
    };
    let (mut fresh, _dir) = open("target", &genesis);
    fresh.import_snapshot(&snapshot).unwrap();
    assert_eq!(fresh.base(), BASE);
    assert_eq!(fresh.block_number().unwrap(), height);
    assert_eq!(hash_at(&mut fresh, height), before);
    assert_eq!(number(&mut fresh), word(BASE + height));
    assert_eq!(hash_of(&mut fresh, ANCESTOR.number), ANCESTOR.hash);
    // To a node whose genesis names no ancestor, or another, it is a
    // snapshot of another chain.
    let other = Ancestor {
        number: ANCESTOR.number + 1,
        ..ANCESTOR
    };
    for (name, ancestor) in [("none", Ancestor::default()), ("other", other)] {
        let (mut node, _dir) = open(name, &chain(1, ancestor));
        let refused = node.import_snapshot(&snapshot).unwrap_err();
        assert!(refused.to_string().contains("genesis"), "{refused}");
    }
}

#[test]
fn a_validator_joins_a_network_that_continues_a_chain() {
    let genesis = chain(4, ANCESTOR);
    let validators = support::keys(4);
    let template = NodeConfig {
        now_ms: 10_000,
        ..NodeConfig::default()
    };
    let dir = Scratch::new("node-ancestor", "network");
    let stores = [StoreConfig::Disk(dir.to_path_buf())];
    let mut sim = Sim::with_stores(v1(), &genesis, &validators, 0, &template, 20, &stores).unwrap();
    sim.nodes[0]
        .serve_snapshots(ServeLimits::default())
        .unwrap();
    let bob = Wallet::new(0x52);
    sim.submit(0, &alice().tx(0, bob.address, ETHER, 21_000, &[]))
        .unwrap();
    sim.crash(3);
    let ran = sim.run_until(80 * SLOT_MS, |s| {
        s.nodes[0].finalized_height().unwrap() >= 12
    });
    assert!(ran.unwrap());
    let joined = Scratch::new("node-ancestor", "joined");
    let trust = Trust::Genesis(Sim::validator_set(&validators));
    sim.join_from_peers(3, v1(), &genesis, joined.to_path_buf(), trust)
        .unwrap();
    let target = sim.nodes[0].finalized_height().unwrap() + 4;
    let caught_up = sim.run_until(120 * SLOT_MS, |s| {
        s.joining().is_none() && s.finalized_heights().unwrap().iter().all(|h| *h >= target)
    });
    assert!(caught_up.unwrap(), "{:?}", sim.finalized_heights().unwrap());
    let at = sim.nodes[3].finalized_height().unwrap();
    assert_eq!(sim.nodes[3].base(), BASE);
    assert_eq!(
        hash_at(&mut sim.nodes[3], at),
        hash_at(&mut sim.nodes[0], at)
    );
    assert_eq!(sim.nodes[3].account(&bob.address).unwrap().balance, ETHER);
}

/// An upgrade activates at a height, and the kernel after it numbers blocks
/// as the one before did.
#[test]
fn an_upgraded_kernel_keeps_the_base() {
    let genesis = with_params(chain(1, ANCESTOR), |p| p.upgrades = governed(2, 0));
    let mut node = started(&genesis, StoreConfig::Memory);
    let (governance, code) = (governance(), v2());
    let mut nonce = 0;
    for action in stage_actions(code) {
        let receipt = include(&mut node, &governance.action(nonce, &action));
        assert_eq!(receipt.status, 1);
        nonce += 1;
    }
    let activation_height = node.block_number().unwrap() + 5;
    assert!(activation_height < ANCESTOR.number);
    let propose = Action::Propose {
        code_hash: keccak256(code),
        activation_height,
        required_gates: 0,
    };
    let receipt = include(&mut node, &governance.action(nonce, &propose));
    assert_eq!(receipt.status, 1);
    run_until(&mut node, 10, &mut |n| {
        n.block_number().unwrap() > activation_height
    });
    assert_eq!(node.kernel_version().unwrap(), 2);
    assert_eq!(node.base(), BASE);
    let (height, seen, parent) = recorded(&mut node, 0);
    assert_eq!(seen, word(BASE + height));
    assert_eq!(parent, hash_at(&mut node, height - 1));
    // The chain of headers holds over the switch.
    for h in activation_height - 1..height {
        let parent = node.block_by_number(h + 1).unwrap().unwrap().parent_hash;
        assert_eq!(parent, hash_at(&mut node, h));
    }
}
