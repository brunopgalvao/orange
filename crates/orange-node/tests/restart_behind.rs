//! Validators that restart behind a peer while no quorum is alive (spec 08
//! §7a): the blocks between are finalized and that peer holds them with
//! their certificates, so the restarted nodes can take them from it alone.

mod support;

use k256::ecdsa::SigningKey;
use orange_abi::chain::consensus::{KIND_VOTE, TOPIC, signing_preimage};
use orange_abi::chain::{
    Certificate, ConsensusMessage, GenesisParams, Proposal, Signature, SignedVote, ValidatorSet,
};
use orange_abi::codec::Seq;
use orange_abi::types::Genesis;
use orange_abi::{Decode, Encode};
use orange_host::hash::keccak256;
use orange_node::{Node, NodeConfig, Outbound, Sim, validator_id};
use support::{CHAIN_ID, SLOT_MS, keys, staking_genesis, v1};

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

/// The peer is one block ahead: the restarted validators get its tip with
/// its certificate and lack no proposal, so nothing but the finalize
/// certificate shows them that the tip is finalized (spec 08 §5a). They
/// stayed one block behind before, at 16 when the block after an epoch's
/// last one was the peer's last.
#[test]
fn restarted_one_block_behind() {
    catches_up_without_a_quorum(14, 15);
    catches_up_without_a_quorum(14, 17);
    catches_up_without_a_quorum(17, 18);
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

/// The peers sync requests went to since the last look, drained with the
/// rest of `node`'s outbound.
fn asked(node: &mut Node) -> Vec<[u8; 32]> {
    node.take_outbound()
        .into_iter()
        .filter_map(|m| match m {
            Outbound::Request { peer, .. } => Some(peer),
            _ => None,
        })
        .collect()
}

/// A timeout vote for `view` signed with `key`.
fn timeout_vote(key: &SigningKey, view: u64) -> Vec<u8> {
    let digest = keccak256(&signing_preimage(KIND_VOTE, CHAIN_ID, view, &[0; 32]));
    ConsensusMessage::Vote {
        view,
        hash: [0; 32],
        signature: Signature(orange_node::sign_recoverable(key, &digest).unwrap()),
    }
    .to_bytes()
}

/// Validator 1 of a chain of `height` blocks without epochs, started again
/// over its tables without those `lost` picks, and without its chain state;
/// what the driver asks for goes to the wire as it is.
fn restarted_over_tables(height: u64, lost: impl Fn(&[u8], &[u8]) -> bool) -> (Node, u64) {
    let keys = keys(4);
    let mut genesis = staking_genesis(&keys);
    let mut params = GenesisParams::from_bytes(&genesis.params).unwrap();
    params.staking = orange_abi::staking::StakingParams::default();
    genesis.params = params.to_bytes();
    let config = NodeConfig {
        now_ms: 1_000_000,
        ..NodeConfig::default()
    };
    let mut sim = Sim::new(v1(), &genesis, &keys, 0, &config, 20).unwrap();
    let there = sim
        .run_until(400 * SLOT_MS, |s| {
            s.nodes[1].finalized_height().unwrap() >= height
        })
        .unwrap();
    assert!(there);
    let mut tables = sim.nodes[1].persisted();
    let state = sim.nodes[1].simplex_state().unwrap();
    assert!(state.tip_height >= height);
    // As a node leaves it that walked down from its tip before it stopped.
    tables.insert(b"simplex/linked".to_vec(), state.tip_hash.to_vec());
    tables.retain(|k, v| !lost(k, v));
    let config = NodeConfig {
        now_ms: sim.now_ms,
        persisted: tables,
        key: Some(keys[1].clone()),
        ..NodeConfig::default()
    };
    let mut node = Node::open(v1(), &genesis, config).unwrap();
    node.set_catch_up(false);
    node.start(Some(state.to_bytes())).unwrap();
    asked(&mut node);
    (node, state.view)
}

/// Whether a table entry is the proposal at `height`.
fn is_proposal(key: &[u8], value: &[u8], height: u64) -> bool {
    key.starts_with(b"prop/") && Proposal::from_bytes(value).unwrap().height == height
}

/// A certificate nobody signed makes a node that is behind ask, since any
/// peer's certificates may be the only thing it hears, but any message a
/// validator did sign takes that request's place (spec 08 §7a): a peer that
/// sends such certificates and never answers does not hold catch-up up. The
/// node lost its chain state and one proposal, so a tip found to link
/// before the restart is walked down from again.
#[test]
fn a_verified_message_replaces_the_request_a_forged_certificate_drew() {
    let (mut node, view) = restarted_over_tables(8, |k, v| is_proposal(k, v, 4));
    assert_eq!(node.finalized_height().unwrap(), 3);
    let keys = keys(4);
    let (stranger, voter) = ([0xEE; 32], validator_id(&keys[0]));
    let forged = ConsensusMessage::Certificate {
        certificate: Certificate {
            kind: KIND_VOTE,
            view: view + 1,
            hash: [0; 32],
            votes: Seq((0..4)
                .map(|validator| SignedVote {
                    validator,
                    signature: Signature([7; 65]),
                })
                .collect()),
        },
        proposal: None,
    }
    .to_bytes();
    node.deliver(stranger, TOPIC, forged.clone()).unwrap();
    assert_eq!(asked(&mut node), vec![stranger]);
    node.deliver(stranger, TOPIC, forged.clone()).unwrap();
    assert!(asked(&mut node).is_empty(), "one request at a time");
    node.deliver(voter, TOPIC, timeout_vote(&keys[0], view))
        .unwrap();
    assert_eq!(asked(&mut node), vec![voter]);
    // The request to the validator stays, whoever sends what.
    node.deliver(stranger, TOPIC, forged).unwrap();
    node.deliver(
        validator_id(&keys[2]),
        TOPIC,
        timeout_vote(&keys[2], view + 1),
    )
    .unwrap();
    assert!(asked(&mut node).is_empty());
}

/// A tip more than 16 heights above the finalized head is not walked down
/// from (spec 08 §7a): the node asks although it holds every proposal. A
/// closer one that links draws no request.
#[test]
fn a_far_tip_is_asked_about_without_reading_the_chain() {
    let keys = keys(4);
    for (height, asks) in [(8, false), (20, true)] {
        // Without its certificate a block is not re-executed, so the node
        // stops below it with every proposal in its tables.
        let lost = |k: &[u8], _: &[u8]| k == [b"cert/".as_slice(), &2u64.to_le_bytes()].concat();
        let (mut node, view) = restarted_over_tables(height, lost);
        assert_eq!(node.finalized_height().unwrap(), 1);
        let voter = validator_id(&keys[0]);
        node.deliver(voter, TOPIC, timeout_vote(&keys[0], view))
            .unwrap();
        assert_eq!(asked(&mut node), vec![voter; usize::from(asks)], "{height}");
    }
}
