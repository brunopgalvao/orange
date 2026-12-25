//! Validators that restart behind a peer while no quorum is alive (spec 08
//! §7a): the blocks between are finalized and that peer holds them with
//! their certificates, so the restarted nodes can take them from it alone.

mod support;

use orange_abi::chain::{GenesisParams, ValidatorSet};
use orange_abi::types::Genesis;
use orange_abi::{Decode, Encode};
use orange_node::{NodeConfig, Sim};
use support::{SLOT_MS, keys, staking_genesis, v1};

const EPOCH: u64 = 8;

/// Four validators of `weights`; the last two stop at `behind`, the first,
/// without which there is no quorum, at `ahead`, and the last two restart.
/// The peer's answers to sync requests take `answer_ms` from the restart on.
fn restarted(weights: [u64; 4], behind: u64, ahead: u64, answer_ms: u64) -> (Sim, Genesis) {
    let keys = keys(4);
    let mut genesis = staking_genesis(&keys);
    let mut params = GenesisParams::from_bytes(&genesis.params).unwrap();
    params.staking.epoch_blocks = EPOCH;
    genesis.params = params.to_bytes();
    let mut set = ValidatorSet::from_bytes(&genesis.validators).unwrap();
    for (v, w) in set.validators.0.iter_mut().zip(weights) {
        v.weight = w * 1_000;
    }
    genesis.validators = set.to_bytes();
    let config = NodeConfig {
        now_ms: 1_000_000,
        ..NodeConfig::default()
    };
    let mut sim = Sim::new(v1(), &genesis, &keys, 0, &config, 20).unwrap();
    let reach = |sim: &mut Sim, node: usize, height: u64| {
        let there = sim
            .run_until(400 * SLOT_MS, |s| {
                s.nodes[node].finalized_height().unwrap() >= height
            })
            .unwrap();
        assert!(there, "node {node} never reached {height}");
    };
    reach(&mut sim, 2, behind);
    sim.crash(2);
    sim.crash(3);
    reach(&mut sim, 1, ahead);
    sim.crash(0);
    sim.advance(10 * SLOT_MS).unwrap();
    sim.response_delay_ms = answer_ms;
    for i in [2, 3] {
        sim.revive(i, v1(), &genesis).unwrap();
    }
    (sim, genesis)
}

fn catches_up_without_a_quorum(behind: u64, ahead: u64) {
    let (mut sim, _) = restarted([5, 3, 1, 1], behind, ahead, 0);
    let caught = sim
        .run_until(600 * SLOT_MS, |s| {
            let h = s.finalized_heights().unwrap();
            h[2] >= h[1] && h[3] >= h[1]
        })
        .unwrap();
    assert!(
        caught,
        "restarted at {behind}: {:?}",
        sim.finalized_heights().unwrap()
    );
}

#[test]
fn restarted_in_the_epoch_before_its_peers() {
    catches_up_without_a_quorum(12, 20);
}

#[test]
fn restarted_at_an_epoch_end() {
    catches_up_without_a_quorum(16, 20);
}

#[test]
fn restarted_in_its_peers_epoch() {
    catches_up_without_a_quorum(18, 22);
}

/// The restarted validators are needed for the quorum that comes back.
#[test]
fn a_quorum_of_restarted_validators_goes_on() {
    let (mut sim, genesis) = restarted([4, 3, 2, 1], 12, 20, 0);
    sim.advance(100 * SLOT_MS).unwrap();
    sim.crash(1);
    sim.revive(0, v1(), &genesis).unwrap();
    let on = sim
        .run_until(400 * SLOT_MS, |s| {
            let h = s.finalized_heights().unwrap();
            [0, 2, 3].iter().all(|i| h[*i] >= 30)
        })
        .unwrap();
    assert!(on, "{:?}", sim.finalized_heights().unwrap());
}

/// The restarted validators have the peer's tip and not the blocks below it,
/// and the peer goes away before it answers: neither can serve the other, and
/// they ask each other about once a second (spec 09 §6a, step 2), not as fast
/// as the answers come back.
#[test]
fn blocks_nobody_holds_are_not_asked_for_without_end() {
    let (mut sim, genesis) = restarted([5, 3, 1, 1], 12, 20, 3_600_000);
    sim.advance(40 * SLOT_MS).unwrap();
    sim.crash(1);
    sim.response_delay_ms = 0;
    sim.advance(100 * SLOT_MS).unwrap();
    let before = sim.delivered;
    sim.advance(100 * SLOT_MS).unwrap();
    let messages = sim.delivered - before;
    assert!(messages < 400, "{messages} messages in 100 slots");
    let heights = sim.finalized_heights().unwrap();
    assert!(heights[2] < heights[1] && heights[3] < heights[1]);
    // The peer comes back, and they take the blocks from it.
    sim.revive(1, v1(), &genesis).unwrap();
    let caught = sim
        .run_until(200 * SLOT_MS, |s| {
            let h = s.finalized_heights().unwrap();
            h[2] >= h[1] && h[3] >= h[1]
        })
        .unwrap();
    assert!(caught, "{:?}", sim.finalized_heights().unwrap());
}
