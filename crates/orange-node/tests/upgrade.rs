//! Governed kernel upgrades end to end (spec 06 §7, spec 13): the reference
//! kernel uploads, proposes and cancels a new kernel through transactions to
//! the upgrade address; the host prepares it ahead of time and switches at
//! exactly the activation height, on one node and across four validators,
//! keeping chain state, finality and the driver's state; a validator that
//! crashes across the activation height catches up through it; a switch
//! that cannot complete halts the node; and a chain with history, started
//! on a kernel of an earlier source, moves to the current one.

mod support;

use orange_abi::bridge::{self, FinalityProof};
use orange_abi::chain::{BlockHeader, GenesisParams, Receipt, SimplexState, reason};
use orange_abi::codec::Seq;
use orange_abi::governance::{
    self as gov, Call, GOVERNANCE_ADDRESS, GovernanceParams, ProposalView, mode, status,
};
use orange_abi::rotation::{self, Handoff};
use orange_abi::staking::{
    self, Delegation, DelegationEntry, GWEI, KeySetRecord, STAKING_ADDRESS, StakingAction,
    StakingStatus, epoch_of,
};
use orange_abi::types::{Block, Effect, Genesis, MigrateArgs};
use orange_abi::{Decode, Encode};
use orange_host::hash::keccak256;
use orange_node::{Node, NodeConfig, NodeError, Sim, StoreConfig, SubmitError, Switch};
use orange_scratch::Scratch;
use orange_upgrade::action::{cancelled_log, proposed_log};
use orange_upgrade::{Action, EnactedUpgrade, UPGRADE_ADDRESS, gate, query};
use orange_vm::host::Capability;
use orange_vm::status::Termination;
use support::{
    CHAIN_ID, SLOT_MS, STAGE_GAS, Wallet, alice, genesis, governance, governed, include, keys,
    run_until, stage_actions, staking_genesis, tiny_kernel, v1, v2,
};

const ETHER: u128 = support::ETHER;

fn start(genesis: &Genesis) -> Node {
    let config = NodeConfig {
        now_ms: 1_000,
        key: Some(keys(1)[0].clone()),
        ..NodeConfig::default()
    };
    let mut node = Node::open(v1(), genesis, config).unwrap();
    node.start(None).unwrap();
    node
}

/// Stages `code` from the governance account starting at `nonce`; returns the next nonce.
fn upload(node: &mut Node, code: &[u8], mut nonce: u64) -> u64 {
    for action in stage_actions(code) {
        let receipt = include(node, &governance().action(nonce, &action));
        assert_eq!(receipt.status, 1, "chunk {nonce}");
        nonce += 1;
    }
    nonce
}

fn propose(code_hash: [u8; 32], activation_height: u64) -> Action {
    Action::Propose {
        code_hash,
        activation_height,
        required_gates: 0,
    }
}

fn driver_view(node: &Node) -> u64 {
    SimplexState::from_bytes(node.persisted_driver_state.as_ref().unwrap())
        .unwrap()
        .view
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_node_switches_kernels_at_the_activation_height() {
    let mut node = start(&genesis(&keys(1), governed(2, 0), 8));
    let (gov, alice, bob) = (governance(), alice(), Wallet::new(2));
    assert_eq!(node.kernel_version().unwrap(), 1);
    assert_eq!(node.kernel_hash(), keccak256(v1()));
    assert_eq!(node.upgrade_status().unwrap().version, 1);
    // State the upgrade must carry over.
    assert_eq!(
        include(&mut node, &alice.tx(0, bob.address, 5 * ETHER, 21_000, &[])).status,
        1
    );
    let code = v2();
    let code_hash = keccak256(code);
    let stages = stage_actions(code);
    assert!(stages.len() > 10);
    // Admission turns away a transaction to the upgrade address that cannot
    // run, before the nonce and balance checks; and one signed without a
    // chain id, which could have been replayed from another chain.
    let rejected = Err(SubmitError::Rejected(reason::SYSTEM_ACTION));
    for raw in [
        alice.action(1, &stages[0]),
        alice.action(7, &stages[0]),
        Wallet::new(9).action(0, &stages[0]),
        gov.unprotected_tx(0, UPGRADE_ADDRESS, STAGE_GAS, &stages[0].encode()),
        gov.tx(0, UPGRADE_ADDRESS, 1, STAGE_GAS, &stages[0].encode()),
        gov.tx(0, UPGRADE_ADDRESS, 0, STAGE_GAS, b"not an action"),
        gov.action(0, &Action::Signal { features: 1 }),
    ] {
        assert_eq!(node.submit(&raw), rejected);
    }
    let mut nonce = upload(&mut node, code, 0);
    // Too soon, no block after it, or code never staged: the proposal
    // reverts, gas and nonce spent.
    let next = node.block_number().unwrap() + 1;
    for action in [
        propose(code_hash, next + 1),
        propose(code_hash, u64::MAX),
        propose([9; 32], next + 50),
    ] {
        let receipt = include(&mut node, &gov.action(nonce, &action));
        assert_eq!((receipt.status, receipt.logs.0.len()), (0, 0));
        nonce += 1;
    }
    assert_eq!(node.upgrade_status().unwrap().pending, None);
    // A proposal the host validates and compiles at once.
    let h = node.block_number().unwrap() + 20;
    let receipt = include(&mut node, &gov.action(nonce, &propose(code_hash, h)));
    nonce += 1;
    assert_eq!(receipt.status, 1);
    assert_eq!(receipt.logs.0, vec![proposed_log(&code_hash, h, 0)]);
    let pending = node.upgrade_status().unwrap().pending.unwrap();
    assert_eq!(
        (
            pending.code_hash,
            pending.activation_height,
            pending.proposed_at
        ),
        (code_hash, h, receipt.height)
    );
    assert_eq!(
        (pending.size as usize, pending.chunks as usize),
        (code.len(), stages.len())
    );
    assert_eq!(node.upgrades().prepared, Some(code_hash));
    assert_eq!(node.upgrades().alert, None);
    // Its code is frozen, one upgrade is pending at a time, and only it can be cancelled.
    for action in [
        stages[0].clone(),
        propose(code_hash, h + 10),
        Action::Cancel { code_hash: [9; 32] },
    ] {
        assert_eq!(include(&mut node, &gov.action(nonce, &action)).status, 0);
        nonce += 1;
    }
    let receipt = include(&mut node, &gov.action(nonce, &Action::Cancel { code_hash }));
    nonce += 1;
    assert_eq!(receipt.status, 1);
    assert_eq!(receipt.logs.0, vec![cancelled_log(&code_hash)]);
    assert_eq!(node.upgrade_status().unwrap().pending, None);
    assert_eq!(node.upgrades().prepared, None);
    assert!(node.upgrades().switches.is_empty());
    // Proposed again from the chunks still staged, at the earliest height the delay allows.
    let h = node.block_number().unwrap() + 1 + 2;
    assert_eq!(
        include(&mut node, &gov.action(nonce, &propose(code_hash, h))).status,
        1
    );
    nonce += 1;
    run_until(&mut node, 20, &mut |n| n.block_number().unwrap() >= h + 2);
    // The old kernel executed and finalized `h`; the new one everything after.
    assert_eq!(
        node.upgrades().switches,
        vec![Switch {
            height: h,
            code_hash,
            from_version: 1,
            to_version: 2,
            held: 0
        }]
    );
    assert_eq!(node.kernel_hash(), code_hash);
    assert_eq!(node.kernel_version().unwrap(), 2);
    let version = node.query(query::KERNEL_VERSION, &[]).unwrap();
    assert_eq!(u32::from_bytes(&version.body), Ok(2));
    let status = node.upgrade_status().unwrap();
    assert_eq!((status.version, &status.pending), (2, &None));
    assert_eq!(
        status.enacted,
        Some(EnactedUpgrade {
            code_hash,
            height: h,
            from_version: 1,
            to_version: 2
        })
    );
    assert_eq!(node.upgrades().status.as_ref(), Some(&status));
    // The chain goes on from the same state, finalizing as before.
    let at_h = node.block_by_number(h).unwrap().unwrap();
    let after = node.block_by_number(h + 1).unwrap().unwrap();
    assert_eq!(
        after.parent_hash,
        orange_eth::header::block_hash(&at_h, 0, keccak256)
    );
    assert!(node.finalized.contains(&h) && node.finalized.contains(&(h + 2)));
    assert_eq!(
        node.finalized_height().unwrap(),
        node.block_number().unwrap()
    );
    assert_eq!(node.account(&bob.address).unwrap().balance, 5 * ETHER);
    // The new driver resumed the old one's state: its views continue past `h`.
    assert!(driver_view(&node) > h);
    let receipt: Receipt = include(&mut node, &alice.tx(1, bob.address, ETHER, 21_000, &[]));
    assert_eq!(receipt.status, 1);
    assert_eq!(node.account(&bob.address).unwrap().balance, 6 * ETHER);
    // The running kernel's code is frozen for good, and it cannot be proposed again.
    let restage = Action::Stage {
        code_hash,
        index: 0,
        chunk: vec![0xAA; 32],
    };
    let far = node.block_number().unwrap() + 50;
    for action in [
        restage,
        stages[stages.len() - 1].clone(),
        propose(code_hash, far),
    ] {
        assert_eq!(include(&mut node, &gov.action(nonce, &action)).status, 0);
        nonce += 1;
    }
    assert_eq!(node.upgrade_status().unwrap().pending, None);
    // The new kernel serves the staged code of itself, and nothing for an unknown hash.
    let code_query = node.query(query::CODE, &code_hash).unwrap();
    assert_eq!(Vec::<u8>::from_bytes(&code_query.body).unwrap(), code);
    assert_eq!(node.query(query::CODE, &[9; 32]).unwrap().status, 1);
    assert_eq!(node.query(query::CODE, &[9; 3]).unwrap().status, 2);
    assert_eq!(node.query("no_such_method", &[]).unwrap().status, 3);
    assert!(!node.resolves("secp256k1_verify", Capability::Privileged));
    assert_eq!(node.upgrades().held(), 0);
    assert_eq!(node.upgrades().halted(), None);
    // The switch's kernel calls are entrypoint calls like any other (spec 11 §4).
    let text = node.metrics_text();
    let count = |entrypoint: &str| {
        let line =
            format!("orange_kernel_call_duration_seconds_count{{entrypoint=\"{entrypoint}\"}} ");
        text.lines()
            .find_map(|l| l.strip_prefix(&line))
            .map_or(0, |n| n.parse::<u64>().unwrap())
    };
    assert_eq!(count("kernel_migrate"), 1, "{text}");
    // Preparing read both versions, the switch read them again, and so did this test.
    assert!(count("kernel_version") >= 4, "{text}");
    assert!(text.contains("\norange_upgrade_blocked 0\n"), "{text}");
}

/// Runs a fresh single-validator chain that stages `code` and proposes it,
/// until the node fails; returns the error, the activation height and the node.
fn halt_at_switch(code: &[u8]) -> (NodeError, u64, Node) {
    let mut node = start(&genesis(&keys(1), governed(1, 0), 8));
    let nonce = upload(&mut node, code, 0);
    let h = node.block_number().unwrap() + 3;
    let action = propose(keccak256(code), h);
    assert_eq!(
        include(&mut node, &governance().action(nonce, &action)).status,
        1
    );
    for _ in 0..10 {
        let t = node.now_ms() + SLOT_MS;
        if let Err(e) = node.tick(t) {
            return (e, h, node);
        }
    }
    panic!("the node did not halt");
}

#[test]
fn a_switch_that_cannot_complete_halts_the_node() {
    // A migrate that traps.
    let (err, h, mut node) = halt_at_switch(&tiny_kernel(&3u32.to_le_bytes(), true, None));
    assert_eq!(
        err,
        NodeError::Kernel {
            export: "kernel_migrate",
            status: Termination::Trap
        }
    );
    // The old kernel stopped at `h`, and the node stays halted.
    assert_eq!(node.block_number().unwrap(), h);
    assert_eq!(node.kernel_hash(), keccak256(v1()));
    assert_eq!(node.upgrades().halted(), Some(&err));
    assert!(node.upgrades().switches.is_empty());
    // The fault reaches the operator like any kernel fault (spec 11 §7).
    let text = node.metrics_text();
    assert!(
        text.contains(
            "orange_kernel_faults_total{entrypoint=\"kernel_migrate\",status=\"trap\"} 1\n"
        ),
        "{text}"
    );
    let t = node.now_ms() + 10 * SLOT_MS;
    assert_eq!(node.tick(t), Err(err.clone()));
    assert_eq!(node.start(None), Err(err));
    // A host that ran the superseded kernel past `h` anyway would halt there too.
    let parent = node.block_by_number(h).unwrap().unwrap();
    let header = BlockHeader {
        height: h + 1,
        parent_hash: orange_eth::header::block_hash(&parent, 0, keccak256),
        timestamp_ms: parent.timestamp_ms + SLOT_MS,
        ..BlockHeader::default()
    };
    let block = Block {
        header: header.to_bytes(),
        ..Block::default()
    };
    assert_eq!(
        node.apply_effect(Effect::ExecuteBlock { block }),
        Err(NodeError::Kernel {
            export: "kernel_stf_execute_block",
            status: Termination::Trap
        })
    );

    // A module this host cannot load: an alert from the moment it is proposed, then a halt.
    let (err, h, mut node) = halt_at_switch(b"not a module");
    let alert = node.upgrades().alert.clone().unwrap();
    assert!(alert.contains("cannot load"), "{alert}");
    // Reported to the operator through /metrics and /status (spec 13 §7.2).
    assert!(node.metrics_text().contains("\norange_upgrade_blocked 1\n"));
    assert_eq!(node.status().unwrap().upgrade_alert, Some(alert.clone()));
    assert_eq!(node.upgrades().prepared, None);
    let NodeError::Upgrade(why) = &err else {
        panic!("{err:?}")
    };
    assert!(
        why.contains(&format!("no runnable kernel at height {h}")),
        "{why}"
    );
    assert!(err.to_string().contains("kernel upgrade halted the node"));

    // A kernel whose version does not decode: an alert from the moment it is proposed, then a halt.
    let (err, h, node) = halt_at_switch(&tiny_kernel(&[3, 0], false, None));
    let alert = node.upgrades().alert.clone().unwrap();
    assert!(alert.contains("cannot read the version"), "{alert}");
    assert!(alert.contains("kernel_version"), "{alert}");
    assert_eq!(
        err,
        NodeError::Upgrade(format!("no runnable kernel at height {h}: {alert}"))
    );
}

#[test]
fn an_upgrade_that_does_not_supersede_the_running_kernel_alerts_then_halts() {
    // The running kernel itself, proposed again: its migrate would trap at
    // `h` on every node, so the host says so while governance can cancel.
    let (err, h, node) = halt_at_switch(v1());
    let alert = node.upgrades().alert.clone().unwrap();
    assert!(
        alert.contains("is version 1, which does not supersede the running version 1"),
        "{alert}"
    );
    assert_eq!(node.upgrades().prepared, None);
    assert_eq!(
        err,
        NodeError::Upgrade(format!("no runnable kernel at height {h}: {alert}"))
    );
    assert_eq!(node.kernel_hash(), keccak256(v1()));
}

#[test]
fn the_reference_migrate_accepts_only_its_predecessor_at_the_activation_height() {
    let mut node = start(&genesis(&keys(1), governed(1, 0), 8));
    let code = v2();
    let code_hash = keccak256(code);
    let nonce = upload(&mut node, code, 0);
    let h = node.block_number().unwrap() + 4;
    let receipt = include(
        &mut node,
        &governance().action(nonce, &propose(code_hash, h)),
    );
    assert_eq!(receipt.status, 1);
    run_until(&mut node, 10, &mut |n| n.block_number().unwrap() >= h - 1);
    assert_eq!(node.block_number().unwrap(), h - 1);
    assert_eq!(node.upgrades().prepared, Some(code_hash));
    let driver_state = node.driver_state().unwrap();
    let migrate = |from_version: u32| {
        MigrateArgs {
            from_version,
            driver_state: driver_state.clone(),
        }
        .to_bytes()
    };
    let trap = Err(NodeError::Kernel {
        export: "kernel_migrate",
        status: Termination::Trap,
    });
    // Before the activation height, even from its predecessor.
    assert_eq!(
        node.call_module(code_hash, "kernel_migrate", &migrate(1)),
        trap
    );
    // The old kernel executes block `h`, by hand so that no switch follows.
    let parent = node.block_by_number(h - 1).unwrap().unwrap();
    let header = BlockHeader {
        height: h,
        parent_hash: orange_eth::header::block_hash(&parent, 0, keccak256),
        timestamp_ms: parent.timestamp_ms + SLOT_MS,
        ..BlockHeader::default()
    };
    let block = Block {
        header: header.to_bytes(),
        ..Block::default()
    };
    node.apply_effect(Effect::ExecuteBlock { block }).unwrap();
    assert_eq!(node.block_number().unwrap(), h);
    // At `h`, any version but the one it supersedes traps, its own included.
    for from_version in [0, 2, 3, u32::MAX] {
        assert_eq!(
            node.call_module(code_hash, "kernel_migrate", &migrate(from_version)),
            trap,
            "from {from_version}"
        );
    }
    assert_eq!(node.upgrade_status().unwrap().enacted, None);
    assert_eq!(
        node.call_module(code_hash, "kernel_migrate", &migrate(1)),
        Ok(Vec::new())
    );
    let enacted = EnactedUpgrade {
        code_hash,
        height: h,
        from_version: 1,
        to_version: 2,
    };
    let status = node.upgrade_status().unwrap();
    assert_eq!((status.pending, status.enacted), (None, Some(enacted)));
}

#[test]
fn a_cancel_in_the_activation_block_stops_the_switch() {
    let mut node = start(&genesis(&keys(1), governed(1, 0), 8));
    let tiny = tiny_kernel(&2u32.to_le_bytes(), false, None);
    let code_hash = keccak256(&tiny);
    let nonce = upload(&mut node, &tiny, 0);
    let h = node.block_number().unwrap() + 4;
    let receipt = include(
        &mut node,
        &governance().action(nonce, &propose(code_hash, h)),
    );
    assert_eq!(receipt.status, 1);
    assert_eq!(node.upgrades().prepared, Some(code_hash));
    run_until(&mut node, 10, &mut |n| n.block_number().unwrap() >= h - 1);
    let cancel = governance().action(nonce + 1, &Action::Cancel { code_hash });
    let receipt = include(&mut node, &cancel);
    assert_eq!((receipt.status, receipt.height), (1, h));
    run_until(&mut node, 10, &mut |n| n.block_number().unwrap() >= h + 2);
    assert!(node.upgrades().switches.is_empty());
    assert_eq!(node.upgrade_status().unwrap().pending, None);
    assert_eq!(node.kernel_version().unwrap(), 1);
    assert_eq!(node.upgrades().halted(), None);
}

#[test]
fn an_upgrade_needing_a_gate_that_is_not_active_lapses() {
    let mut node = start(&genesis(&keys(1), governed(1, 0), 8));
    let tiny = tiny_kernel(&2u32.to_le_bytes(), false, Some("secp256k1_verify"));
    let nonce = upload(&mut node, &tiny, 0);
    let h = node.block_number().unwrap() + 3;
    let action = Action::Propose {
        code_hash: keccak256(&tiny),
        activation_height: h,
        required_gates: 1 << gate::SECP256K1_VERIFY,
    };
    assert_eq!(
        include(&mut node, &governance().action(nonce, &action)).status,
        1
    );
    // This host could not load it before its gate is active, and says so.
    assert!(
        node.upgrades()
            .alert
            .as_ref()
            .unwrap()
            .contains("cannot load")
    );
    run_until(&mut node, 10, &mut |n| n.block_number().unwrap() >= h + 2);
    // Gates are off on this chain, so the upgrade lapsed at `h` and the old kernel goes on.
    assert!(node.upgrades().switches.is_empty());
    assert_eq!(node.upgrade_status().unwrap().pending, None);
    assert_eq!(
        (
            node.upgrades().alert.clone(),
            node.kernel_version().unwrap()
        ),
        (None, 1)
    );
}

/// Submits `raw` to node `live[0]` (gossip takes it to the others) and runs
/// the network until every live node has executed it.
fn sim_include(sim: &mut Sim, live: &[usize], raw: &[u8]) -> Receipt {
    let hash = sim.submit(live[0], raw).unwrap();
    let mut seen = vec![usize::MAX; sim.nodes.len()];
    let mut done = vec![false; sim.nodes.len()];
    let reached = sim
        .run_until(40 * SLOT_MS, |s| {
            for &i in live {
                if s.nodes[i].executed.len() != seen[i] {
                    seen[i] = s.nodes[i].executed.len();
                    done[i] = s.nodes[i].receipt(&hash).unwrap().is_some();
                }
            }
            live.iter().all(|&i| done[i])
        })
        .unwrap();
    assert!(reached, "transaction not executed everywhere");
    sim.nodes[live[0]].receipt(&hash).unwrap().unwrap()
}

/// Every node in `live` executed the same blocks, prefix-wise.
fn assert_agreement(sim: &Sim, live: &[usize]) {
    let longest = live
        .iter()
        .map(|&i| sim.nodes[i].executed.clone())
        .max_by_key(Vec::len)
        .unwrap();
    for &i in live {
        let mine = &sim.nodes[i].executed;
        assert_eq!(&longest[..mine.len()], mine.as_slice(), "node {i} diverges");
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn four_validators_switch_together_and_a_crashed_one_catches_up() {
    let validators = keys(4);
    let genesis = genesis(&validators, governed(3, 4), 16);
    let template = NodeConfig {
        now_ms: 10_000,
        ..NodeConfig::default()
    };
    let mut sim = Sim::new(v1(), &genesis, &validators, 0, &template, 30).unwrap();
    let all = [0, 1, 2, 3];
    let gov = governance();
    let code = v2();
    let code_hash = keccak256(code);
    let mut nonce = 0;
    for action in stage_actions(code) {
        assert_eq!(
            sim_include(&mut sim, &all, &gov.action(nonce, &action)).status,
            1
        );
        nonce += 1;
    }
    // Every validator's host signalled the gates it supports, epoch after epoch: they locked in.
    let book = sim.nodes[0].upgrade_status().unwrap().gates;
    assert_eq!(
        book.locked_in(),
        orange_node::upgrade::SUPPORTED,
        "{book:?}"
    );
    let locked = book.record(gate::SECP256K1_VERIFY).cloned().unwrap();
    assert_eq!(locked.activation_height % 4, 1);
    // Activate at a height whose catch-up batch (16 blocks, spec 08) also carries the next blocks.
    let mut h = sim.nodes[0].block_number().unwrap() + 1 + 3 + 2;
    if h.is_multiple_of(16) {
        h += 1;
    }
    let receipt = sim_include(&mut sim, &all, &gov.action(nonce, &propose(code_hash, h)));
    assert_eq!(receipt.status, 1);
    for i in all {
        assert_eq!(
            sim.nodes[i].upgrades().prepared,
            Some(code_hash),
            "node {i}"
        );
    }
    // Validator 3 goes down before the activation height; the others switch without it.
    sim.crash(3);
    let live = [0, 1, 2];
    let reached = sim
        .run_until(60 * SLOT_MS, |s| {
            live.iter()
                .all(|&i| s.nodes[i].executed.last().is_some_and(|e| e.0 >= h + 3))
        })
        .unwrap();
    assert!(reached, "{:?}", sim.finalized_heights().unwrap());
    let switch = Switch {
        height: h,
        code_hash,
        from_version: 1,
        to_version: 2,
        held: 0,
    };
    for i in live {
        let node = &mut sim.nodes[i];
        assert_eq!(node.upgrades().switches.len(), 1, "node {i}");
        assert_eq!(
            Switch {
                held: 0,
                ..node.upgrades().switches[0].clone()
            },
            switch,
            "node {i}"
        );
        assert_eq!(node.kernel_version().unwrap(), 2);
        // Each new driver carried on from its node's old driver state.
        assert!(driver_view(node) > h, "node {i}");
    }
    assert_agreement(&sim, &live);
    // Restarted from genesis with the old kernel, it syncs through `h`, switches there and catches up.
    sim.revive(3, v1(), &genesis).unwrap();
    let target = sim.nodes[0].executed.last().unwrap().0;
    let reached = sim
        .run_until(120 * SLOT_MS, |s| {
            s.nodes[3].executed.last().is_some_and(|e| e.0 >= target)
        })
        .unwrap();
    assert!(reached, "{:?}", sim.finalized_heights().unwrap());
    let caught_up = &sim.nodes[3].upgrades().switches;
    assert_eq!(caught_up.len(), 1);
    assert_eq!(
        Switch {
            held: 0,
            ..caught_up[0].clone()
        },
        switch
    );
    // It had finalized blocks past `h` in the same catch-up batch: the new kernel executed them.
    assert!(caught_up[0].held > 0, "{caught_up:?}");
    assert_eq!(sim.nodes[3].kernel_hash(), code_hash);
    assert_agreement(&sim, &all);
    // The upgraded network keeps executing transactions and finalizing, every node alike.
    let bob = Wallet::new(2);
    let receipt = sim_include(
        &mut sim,
        &all,
        &alice().tx(0, bob.address, ETHER, 21_000, &[]),
    );
    assert_eq!(receipt.status, 1);
    assert!(receipt.height > h);
    for i in all {
        let node = &mut sim.nodes[i];
        assert_eq!(node.account(&bob.address).unwrap().balance, ETHER);
        // The gate, replayed by the restarted node too, is active everywhere at the same height.
        let gates = node.upgrade_status().unwrap().gates;
        assert_eq!(
            gates.record(gate::SECP256K1_VERIFY),
            Some(&locked),
            "node {i}"
        );
        assert!(
            node.resolves("secp256k1_verify", Capability::Privileged),
            "node {i}"
        );
    }
    assert_agreement(&sim, &all);
}

/// An upgrade this host cannot run, cancelled and proposed again, is an
/// alert again, though the host does not try it a second time (spec 13
/// §7.2). Before, the second proposal raised none, and the node halted at
/// the activation height with no reason.
#[test]
fn a_failed_upgrade_proposed_again_alerts_again() {
    let mut node = start(&genesis(&keys(1), governed(1, 0), 8));
    let code = b"not a module";
    let code_hash = keccak256(code);
    let mut nonce = upload(&mut node, code, 0);
    let h = node.block_number().unwrap() + 20;
    include(
        &mut node,
        &governance().action(nonce, &propose(code_hash, h)),
    );
    let alert = node.upgrades().alert.clone().expect("it cannot load");
    nonce += 1;
    let cancel = Action::Cancel { code_hash };
    include(&mut node, &governance().action(nonce, &cancel));
    assert_eq!(node.upgrades().alert, None);
    nonce += 1;
    let h = node.block_number().unwrap() + 4;
    include(
        &mut node,
        &governance().action(nonce, &propose(code_hash, h)),
    );
    assert_eq!(node.upgrades().alert, Some(alert.clone()));
    assert_eq!(node.status().unwrap().upgrade_alert, Some(alert.clone()));
    let halted = (0..10).find_map(|_| node.tick(node.now_ms() + SLOT_MS).err());
    assert_eq!(
        halted,
        Some(NodeError::Upgrade(format!(
            "no runnable kernel at height {h}: {alert}"
        )))
    );
}

/// The kernel a live chain runs: `kernel.elf` as committed in 84cb5c1, the
/// first whose proposal hash is today's (spec 08 §4), as the module such a
/// chain started from. `tools/build-guest.sh` never rebuilds it. That is
/// the point: a change to the kernel that a running chain cannot switch to
/// (a record it no longer reads, a message it no longer takes) fails
/// [`a_chain_moves_from_an_older_kernel_to_the_current_one`], and is to be
/// fixed, by reading the old form too or by a gate, not by a new fixture.
///
/// Only when a break is deliberate, because no chain is live, is the
/// fixture obsolete. Then, in the commit that breaks:
///
/// 1. build the guests, and replace it with the kernel that breaks:
///    `cargo run --release -p orange-recompile -- \
///    crates/orange-node/tests/fixtures/kernel.elf \
///    crates/orange-node/tests/fixtures/kernel_running.orange`;
/// 2. name here the commit it is built from and why the old one had to go.
///
/// Once a chain is live, this is the kernel that chain runs, and never one
/// it does not.
const RUNNING: &[u8] = include_bytes!("fixtures/kernel_running.orange");

const COUNTER: &str = include_str!("fixtures/Counter.bin");

fn unhex(s: &str) -> Vec<u8> {
    let digits = s.trim().as_bytes();
    digits
        .chunks(2)
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}

/// `selector(signature)` and one word.
fn calldata(signature: &str, value: u8) -> Vec<u8> {
    [
        &keccak256(signature.as_bytes())[..4],
        &gov::word(value.into()),
    ]
    .concat()
}

fn staking_status(node: &mut Node) -> StakingStatus {
    let r = node.query(staking::query::STAKING, &[]).unwrap();
    StakingStatus::from_bytes(&r.body).unwrap()
}

fn active_key(node: &mut Node) -> Option<KeySetRecord> {
    staking_status(node).active
}

fn proposal(node: &mut Node, id: u64) -> Option<ProposalView> {
    let r = node.query(gov::query::PROPOSAL, &id.to_bytes()).unwrap();
    (r.status == 0).then(|| ProposalView::from_bytes(&r.body).unwrap())
}

/// The delegation of `account`, which has one.
fn delegation(node: &mut Node, account: &[u8; 20]) -> Delegation {
    let r = node.query(staking::query::DELEGATIONS, account).unwrap();
    let entries = Seq::<DelegationEntry>::from_bytes(&r.body).unwrap();
    entries.0[0].delegation.clone()
}

/// The threshold certificate `node` stored for `height`, checked under the
/// group key of `keys` it names; its key set, or `None` without one.
fn certified_by(node: &mut Node, height: u64, keys: &[KeySetRecord]) -> Option<u64> {
    let r = node
        .query(bridge::query::FINALITY_PROOF, &height.to_bytes())
        .unwrap();
    let proof = (r.status == 0).then(|| FinalityProof::from_bytes(&r.body).unwrap())?;
    let cert = orange_bls::certificate::CertificateV2::from_bytes(&proof.certificate).unwrap();
    let key = keys.iter().find(|k| k.id == cert.key_id).unwrap();
    assert!(cert.verify(CHAIN_ID, &group_key(key)), "height {height}");
    Some(cert.key_id)
}

fn group_key(set: &KeySetRecord) -> orange_bls::PublicKey {
    orange_bls::PublicKey::from_bytes(set.key_set[..96].try_into().unwrap()).unwrap()
}

/// Every header up to the lowest head, the same on every node: the state
/// roots and, through the parents' hashes, everything else.
fn agreed_headers(sim: &mut Sim) -> Vec<BlockHeader> {
    let heads: Vec<u64> = sim
        .nodes
        .iter_mut()
        .map(|n| n.block_number().unwrap())
        .collect();
    let lowest = *heads.iter().min().unwrap();
    let mut chains = sim.nodes.iter_mut().map(|n| {
        (1..=lowest)
            .map(|h| n.block_by_number(h).unwrap().unwrap())
            .collect::<Vec<_>>()
    });
    let first = chains.next().unwrap();
    for (i, chain) in chains.enumerate() {
        assert_eq!(chain, first, "node {} disagrees with node 0", i + 1);
    }
    first
}

/// Runs the network until every node in `live` has finalized `height`.
fn sim_finalize(sim: &mut Sim, live: &[usize], height: u64) {
    let reached = sim
        .run_until(400 * SLOT_MS, |s| {
            live.iter()
                .all(|&i| s.nodes[i].finalized_height().unwrap() >= height)
        })
        .unwrap();
    assert!(reached, "{height}: {:?}", sim.finalized_heights().unwrap());
}

/// A chain with history and work under way, on the kernel [`RUNNING`], moves
/// to the current source: what the old kernel stored the new one reads and
/// carries on with, while one validator is down across the switch.
#[test]
#[allow(clippy::too_many_lines)]
fn a_chain_moves_from_an_older_kernel_to_the_current_one() {
    const EPOCH: u64 = 8;
    let validators = keys(4);
    let mut genesis = staking_genesis(&validators);
    let mut params = GenesisParams::from_bytes(&genesis.params).unwrap();
    params.staking.epoch_blocks = EPOCH;
    params.staking.dkg_phase_blocks = 2;
    params.upgrades = governed(2, 0);
    params.governance = GovernanceParams {
        mode: mode::KEY,
        voting_blocks: 40,
        timelock_blocks: 2,
        quorum_bps: 5_000,
        deposit: ETHER,
    };
    genesis.params = params.to_bytes();
    let template = NodeConfig {
        now_ms: 10_000,
        ..NodeConfig::default()
    };
    // Validators 0 and 3, which restart, keep their chain on disk; four
    // disks would spend most of the test's time on syncs.
    let dirs = ["older-0", "older-3"].map(|name| Scratch::new("node-upgrade", name));
    let disk = |i: usize| StoreConfig::Disk(dirs[i].to_path_buf());
    let memory = StoreConfig::default;
    let stores = [disk(0), memory(), memory(), disk(1)];
    let mut sim =
        Sim::with_stores(RUNNING, &genesis, &validators, 0, &template, 30, &stores).unwrap();
    let (all, live) = ([0, 1, 2, 3], [0, 1, 2]);
    let (key, alice, bob) = (governance(), alice(), Wallet::new(2));
    let val: Vec<Wallet> = validators
        .iter()
        .map(|k| Wallet::from_key(k.clone()))
        .collect();
    let governs = |w: &Wallet, nonce: u64, call: &Call| {
        w.tx(nonce, GOVERNANCE_ADDRESS, 0, STAGE_GAS, &call.encode())
    };
    let stakes = |w: &Wallet, nonce: u64, value: u128, action: &StakingAction| {
        w.tx(nonce, STAKING_ADDRESS, value, 200_000, &action.encode())
    };

    // History under the old kernel: a contract, a transfer, a transaction
    // longer than one storage value, a delegation, and the upload. The
    // delegation leaves validator 0 so much stake that any quorum with it
    // holds a threshold of the key's shares, rounded down as they are (spec
    // 15 §6.8), and no quorum forms without it.
    let init = [&unhex(COUNTER)[..], &gov::word(5)].concat();
    let behind = val[0].address;
    let mut old: Vec<Vec<u8>> = vec![
        alice.create(0, 3_000_000, &init),
        alice.tx(1, bob.address, ETHER, 21_000, &[]),
        alice.tx(2, bob.address, 1, 4_500_000, &vec![0; 100_000]),
        stakes(
            &alice,
            3,
            1_200 * GWEI,
            &StakingAction::Delegate { validator: behind },
        ),
    ];
    let code = v2();
    let code_hash = keccak256(code);
    for (nonce, action) in (0..).zip(stage_actions(code)) {
        old.push(key.action(nonce, &action));
    }
    for raw in &old {
        assert_eq!(sim_include(&mut sim, &all, raw).status, 1);
    }
    let contract = sim.nodes[0]
        .receipt(&keccak256(&old[0]))
        .unwrap()
        .unwrap()
        .contract
        .unwrap();
    old.push(alice.tx(4, contract, 0, 100_000, &calldata("increment(uint256)", 1)));
    let receipt = sim_include(&mut sim, &all, &old[old.len() - 1]);
    assert_eq!((receipt.status, receipt.logs.0.len()), (1, 1));
    let mut nonce = u64::try_from(stage_actions(code).len()).unwrap();

    // The upgrade activates inside a DKG run: two blocks after its first
    // phase, with messages of the run on the chain and none of its key.
    let mut h = sim.nodes[0].block_number().unwrap() + 14;
    while h % EPOCH != 3 {
        h += 1;
    }
    let mut send = |sim: &mut Sim, live: &[usize], raw: Vec<u8>| {
        let receipt = sim_include(sim, live, &raw);
        assert_eq!(receipt.status, 1, "at {}", receipt.height);
        old.push(raw);
        receipt
    };
    send(&mut sim, &all, key.action(nonce, &propose(code_hash, h)));
    nonce += 1;
    // The key hands governance to the stake, and a validator proposes a call.
    let switch = Call::Submit {
        target: GOVERNANCE_ADDRESS,
        data: Call::SetMode { mode: mode::STAKE }.encode(),
    };
    send(&mut sim, &all, governs(&key, nonce, &switch));
    let submit = Call::SubmitCall {
        target: contract,
        value: 0,
        gas: 100_000,
        data: calldata("increment(uint256)", 7),
    };
    let submitted = send(&mut sim, &all, governs(&val[0], 0, &submit)).height;
    // Validators 0 and 3 vote, and a delegator against its validator, 0; it
    // then takes back a third of its stake, which is unbonding across the
    // switch.
    let vote = |support: bool| Call::Vote { id: 1, support };
    send(&mut sim, &all, governs(&val[0], 1, &vote(false)));
    send(&mut sim, &all, governs(&val[3], 0, &vote(true)));
    send(&mut sim, &all, governs(&alice, 5, &vote(true)));
    let undelegate = StakingAction::Undelegate {
        validator: behind,
        amount: 400 * GWEI,
    };
    let undelegated = send(&mut sim, &all, stakes(&alice, 6, 0, &undelegate)).height;
    let unbonding = Delegation {
        stake: 800 * GWEI,
        unbonding: 400 * GWEI,
        release_epoch: epoch_of(undelegated, EPOCH) + 5,
    };
    assert_eq!(delegation(&mut sim.nodes[0], &alice.address), unbonding);
    let open = proposal(&mut sim.nodes[0], 1).unwrap();
    assert_eq!((open.yes, open.no, open.total), (1_800, 1_000, 4_800));
    assert_eq!((open.votes.0.len(), open.delegators.0.len()), (2, 1));
    assert_eq!(open.proposal.voting_end, submitted + 40);

    // Validator 3 goes down with the upgrade pending. What the others hold
    // now is what they must still serve afterwards.
    let before = agreed_headers(&mut sim);
    assert!((before.len() as u64) < h, "the switch came too soon");
    let receipts: Vec<Receipt> = old
        .iter()
        .map(|raw| sim.nodes[0].receipt(&keccak256(raw)).unwrap().unwrap())
        .collect();
    sim.crash(3);
    let reached = sim
        .run_until(100 * SLOT_MS, |s| s.nodes[0].kernel_hash() == code_hash)
        .unwrap();
    assert!(reached, "{:?}", sim.finalized_heights().unwrap());
    let old_key = active_key(&mut sim.nodes[0]).unwrap();
    assert!(old_key.id < epoch_of(h, EPOCH), "the run was over by {h}");
    let view = proposal(&mut sim.nodes[0], 1).unwrap();
    assert_eq!(view, open, "the new kernel reads the open proposal alike");

    // The others vote under the new kernel, and the delegator votes as it
    // did before, which changes nothing if its first vote is found.
    for raw in [
        governs(&val[1], 0, &vote(true)),
        governs(&val[2], 0, &vote(true)),
        governs(&alice, 7, &vote(true)),
    ] {
        let receipt = sim_include(&mut sim, &live, &raw);
        assert_eq!(receipt.status, 1);
        assert!(receipt.height > h);
    }
    // Validator 3 comes back from its disk with the old kernel, executes
    // through `h`, switches there and catches up.
    sim.revive(3, RUNNING, &genesis).unwrap();
    assert_ne!(sim.nodes[3].kernel_hash(), code_hash);
    let head = sim.nodes[0].finalized_height().unwrap();
    sim_finalize(&mut sim, &all, head + 2);
    for (i, node) in sim.nodes.iter_mut().enumerate() {
        let switches: Vec<Switch> = node
            .upgrades()
            .switches
            .iter()
            .map(|s| Switch {
                held: 0,
                ..s.clone()
            })
            .collect();
        let switch = Switch {
            height: h,
            code_hash,
            from_version: 1,
            to_version: 2,
            held: 0,
        };
        assert_eq!(switches, [switch], "node {i}");
        assert!([h - 1, h, h + 1].iter().all(|f| node.finalized.contains(f)));
        assert_eq!(node.kernel_version().unwrap(), 2, "node {i}");
    }
    agreed_headers(&mut sim);

    // The vote ends: every ballot counts, whichever kernel took it.
    sim_finalize(&mut sim, &all, open.proposal.executable_at - 1);
    for node in &mut sim.nodes {
        let p = proposal(node, 1).unwrap().proposal;
        assert_eq!(
            (p.status, p.yes, p.no, p.total),
            (status::PASSED, 3_800, 1_000, 4_800)
        );
    }
    let execute = governs(&bob, 0, &Call::Execute { id: 1 });
    let receipt = sim_include(&mut sim, &all, &execute);
    assert_eq!(
        (receipt.status, &receipt.logs.0[0]),
        (1, &gov::executed_log(1))
    );
    for node in &mut sim.nodes {
        assert_eq!(
            node.storage(&contract, &[0; 32]).unwrap(),
            gov::word(5 + 1 + 7)
        );
        assert_eq!(proposal(node, 1), None);
    }

    // The run that spans the switch makes its key, which the old kernel's
    // hands off to; so does a run all of the new kernel's, and blocks are
    // certified under its key.
    let rotated = sim
        .run_until(200 * SLOT_MS, |s| {
            s.nodes
                .iter_mut()
                .all(|n| active_key(n).unwrap().id > epoch_of(h, EPOCH))
        })
        .unwrap();
    assert!(rotated, "{:?}", sim.finalized_heights().unwrap());
    let r = sim.nodes[3]
        .query(rotation::query::HANDOFF, &old_key.id.to_bytes())
        .unwrap();
    assert_eq!(r.status, 0);
    let handoff = Handoff::from_bytes(&r.body).unwrap();
    assert!(handoff.height > h && handoff.to == epoch_of(h, EPOCH));
    let signature =
        orange_bls::Signature::from_bytes(&handoff.signature.clone().try_into().unwrap()).unwrap();
    assert!(group_key(&old_key).verify(&handoff.message(CHAIN_ID), &signature));
    let new_key = active_key(&mut sim.nodes[0]).unwrap();
    let next = sim.nodes[0].finalized_height().unwrap() + 2;
    let sets = [old_key.clone(), new_key.clone()];
    let certified = sim
        .run_until(40 * SLOT_MS, |s| {
            certified_by(&mut s.nodes[0], next, &sets) == Some(new_key.id)
        })
        .unwrap();
    assert!(certified, "block {next} under key set {}", new_key.id);
    for height in [h - 1, h] {
        let by = certified_by(&mut sim.nodes[0], height, &sets);
        assert_eq!(by, Some(old_key.id), "height {height}");
    }

    // Validators 0 and 3 stop, and with them the chain. Each restarts from
    // its disk, given the genesis kernel, and the chain goes on under the
    // new one.
    let heads = sim.finalized_heights().unwrap();
    let restarted = [0, 3];
    for i in restarted {
        sim.crash(i);
    }
    sim.advance(5 * SLOT_MS).unwrap();
    for i in restarted {
        sim.revive(i, RUNNING, &genesis).unwrap();
        assert_eq!(sim.nodes[i].kernel_hash(), code_hash, "node {i}");
        assert_eq!(sim.nodes[i].finalized_height().unwrap(), heads[i]);
    }
    sim_finalize(&mut sim, &all, heads.iter().max().unwrap() + 3);

    // The stake unbonded before the switch is released on time.
    assert_eq!(delegation(&mut sim.nodes[0], &alice.address), unbonding);
    sim_finalize(&mut sim, &all, unbonding.release_epoch * EPOCH + 1);
    let balance = sim.nodes[0].account(&alice.address).unwrap().balance;
    let receipt = sim_include(
        &mut sim,
        &all,
        &stakes(&alice, 8, 0, &StakingAction::Withdraw),
    );
    assert_eq!(receipt.status, 1);
    for node in &mut sim.nodes {
        assert_eq!(
            node.account(&alice.address).unwrap().balance,
            balance + 400 * GWEI
        );
    }

    // What the old kernel wrote reads back from every node as it was.
    let headers = agreed_headers(&mut sim);
    assert_eq!(headers[..before.len()], before);
    for (i, node) in sim.nodes.iter_mut().enumerate() {
        for (raw, receipt) in old.iter().zip(&receipts) {
            let hash = keccak256(raw);
            assert_eq!(
                node.receipt(&hash).unwrap().as_ref(),
                Some(receipt),
                "node {i}"
            );
            assert_eq!(
                node.transaction(&hash).unwrap().as_ref(),
                Some(raw),
                "node {i}"
            );
        }
        assert!(
            staking_status(node)
                .records
                .0
                .iter()
                .all(|r| !r.record.jailed)
        );
        assert!(node.evidence(0).unwrap().is_empty(), "node {i}");
    }
}
