//! The validator lifecycle over the simulated network (spec 15, spec 08):
//! epochs that change the set as validators bond and unbond, quorums
//! weighed by stake, an equivocator slashed once and excluded, and the
//! threshold key: a DKG that completes and switches certificates to BLS,
//! a fresh key each epoch that the old key hands off to, a failed DKG that
//! keeps the active key, a DKG that survives a misbehaving dealer, a node
//! that syncs across a rotation on BLS certificates, and shareholders
//! slashed once for partial signatures no honest shareholder makes.

use k256::ecdsa::SigningKey;
use orange_abi::chain::consensus::{
    KIND_FINALIZE, KIND_PROPOSE, KIND_VOTE, MAX_VIEWS_AHEAD, TOPIC, leader, signing_preimage,
};
use orange_abi::chain::{
    Allocation, BlockHeader, Certificate, ConsensusMessage, Evidence, GenesisParams, Participation,
    Proposal, Signature, SyncResponse, Validator, ValidatorSet, proposal_hash, reason,
};
use orange_abi::codec::Seq;
use orange_abi::rotation::{
    self, Handoff, RotationCertificate, ThresholdEvidence,
    certificate_bytes as certificate_bytes_v2, certificate_message as certificate_message_v2,
    offence, rotation_message,
};
use orange_abi::staking::{
    DkgEnvelope, DkgProgress, DkgReply, DkgRequest, DkgRun, GWEI, KIND_DKG, KeySetRecord,
    KeySetVote, KeystoreRequest, PartialShare, STAKING_ADDRESS, StakingAction, StakingParams,
    StakingStatus, ValidatorKey, envelope, event, first_view, keys as skeys, query, selector,
    view_epoch,
};
use orange_abi::types::{Block, Effect, Genesis, Input};
use orange_abi::{Decode, Encode, pieces};
use orange_host::hash::keccak256;
use orange_node::keystore::{Keystore, encryption_key};
use orange_node::{Node, NodeConfig, NodeError, Sim, StoreConfig, SubmitError, validator_id};
use orange_rlp::{encode_bytes, encode_list, encode_uint};
use orange_scratch::Scratch;
use orange_vm::status::Termination;

const KERNEL: &[u8] = include_bytes!("fixtures/kernel.elf");
const CHAIN_ID: u64 = 1337;
const SLOT_MS: u64 = 200;
const ETHER: u128 = 1_000_000_000_000_000_000;
/// Stake of an equal-weight genesis validator, in gwei.
const STAKE: u64 = 1_000;

fn kernel_module() -> &'static [u8] {
    static MODULE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    MODULE.get_or_init(|| {
        orange_recompile::recompile(
            &orange_recompile::Input::load(KERNEL).unwrap(),
            &orange_recompile::Options::default(),
        )
        .unwrap()
    })
}

fn at(now_ms: u64) -> NodeConfig {
    NodeConfig {
        now_ms,
        ..NodeConfig::default()
    }
}

fn keys(n: u8) -> Vec<SigningKey> {
    (1..=n)
        .map(|i| SigningKey::from_slice(&[0x30 + i; 32]).unwrap())
        .collect()
}

fn address(key: &SigningKey) -> [u8; 20] {
    validator_id(key)[12..].try_into().unwrap()
}

/// A chain whose genesis set is `members` with `weights` (stake in gwei),
/// every key funded and registered with its encryption key at genesis.
fn genesis(
    keys: &[SigningKey],
    members: &[usize],
    weights: &[u64],
    staking: &StakingParams,
) -> Genesis {
    let allocations = keys
        .iter()
        .map(|k| Allocation {
            address: address(k),
            balance: 100 * ETHER,
            ..Allocation::default()
        })
        .collect();
    let set = ValidatorSet {
        validators: Seq(members
            .iter()
            .zip(weights)
            .map(|(&i, &weight)| Validator {
                id: validator_id(&keys[i]),
                weight,
            })
            .collect()),
    };
    let params = GenesisParams {
        slot_ms: SLOT_MS,
        max_txs: 8,
        allocations: Seq(allocations),
        staking: StakingParams {
            keys: Seq(keys
                .iter()
                .map(|k| ValidatorKey {
                    id: validator_id(k),
                    dkg_key: encryption_key(k).to_vec(),
                })
                .collect()),
            ..staking.clone()
        },
        ..GenesisParams::default()
    };
    Genesis {
        chain_id: CHAIN_ID,
        fee_schedule: vec![],
        modules: Seq(vec![]),
        params: params.to_bytes(),
        validators: set.to_bytes(),
    }
}

/// Staking in epochs of `epoch_blocks`; with threshold keys, a key age of 2
/// and the shortest unbonding period it allows (spec 15 §6.7).
fn staking(epoch_blocks: u64, dkg_phase_blocks: u64) -> StakingParams {
    StakingParams {
        epoch_blocks,
        unbonding_epochs: if dkg_phase_blocks == 0 { 0 } else { 4 },
        min_stake: 0,
        max_validators: 0,
        dkg_phase_blocks,
        max_key_age: 2,
        keys: Seq(vec![]),
    }
}

/// A legacy EIP-155 transaction from `key` to `to`.
fn tx(key: &SigningKey, nonce: u64, to: [u8; 20], value: u128, data: &[u8]) -> Vec<u8> {
    tx_with_gas(key, nonce, to, value, data, 200_000)
}

/// [`tx`] with gas limit `gas`.
fn tx_with_gas(
    key: &SigningKey,
    nonce: u64,
    to: [u8; 20],
    value: u128,
    data: &[u8],
    gas: u64,
) -> Vec<u8> {
    let fields = |out: &mut Vec<u8>| {
        encode_uint(u128::from(nonce), out);
        encode_uint(1_000_000_000, out);
        encode_uint(u128::from(gas), out);
        encode_bytes(&to, out);
        encode_uint(value, out);
        encode_bytes(data, out);
    };
    let mut unsigned = Vec::new();
    fields(&mut unsigned);
    encode_uint(u128::from(CHAIN_ID), &mut unsigned);
    encode_uint(0, &mut unsigned);
    encode_uint(0, &mut unsigned);
    let mut list = Vec::new();
    encode_list(&unsigned, &mut list);
    let (sig, rid) = key.sign_prehash_recoverable(&keccak256(&list)).unwrap();
    let v = CHAIN_ID * 2 + 35 + u64::from(rid.to_byte());
    let mut signed = Vec::new();
    fields(&mut signed);
    encode_uint(u128::from(v), &mut signed);
    let strip = |b: &[u8]| -> Vec<u8> {
        let skip = b.iter().take_while(|x| **x == 0).count();
        b[skip..].to_vec()
    };
    encode_bytes(&strip(&sig.r().to_bytes()), &mut signed);
    encode_bytes(&strip(&sig.s().to_bytes()), &mut signed);
    let mut out = Vec::new();
    encode_list(&signed, &mut out);
    out
}

fn action(key: &SigningKey, nonce: u64, value: u128, action: &StakingAction) -> Vec<u8> {
    tx(key, nonce, STAKING_ADDRESS, value, &action.encode())
}

fn status(node: &mut Node) -> StakingStatus {
    let r = node.query(query::STAKING, &[]).unwrap();
    assert_eq!(r.status, 0);
    StakingStatus::from_bytes(&r.body).unwrap()
}

fn set_of(node: &mut Node, epoch: u64) -> Option<Vec<[u8; 32]>> {
    let r = node.query(query::STAKING_SET, &epoch.to_bytes()).unwrap();
    (r.status == 0).then(|| {
        ValidatorSet::from_bytes(&r.body)
            .unwrap()
            .validators
            .0
            .iter()
            .map(|v| v.id)
            .collect()
    })
}

fn record_of(node: &mut Node, key: &SigningKey) -> orange_abi::staking::StakeRecord {
    let id = validator_id(key);
    status(node)
        .records
        .0
        .into_iter()
        .find(|e| e.id == id)
        .unwrap()
        .record
}

fn registered(node: &mut Node, key: &SigningKey) -> bool {
    let id = validator_id(key);
    status(node).records.0.iter().any(|e| e.id == id)
}

fn balance(node: &mut Node, address: [u8; 20]) -> u128 {
    node.account(&address).unwrap().balance
}

#[test]
fn selectors_and_events_are_the_solidity_ones() {
    let sel = |sig: &str| -> [u8; 4] { keccak256(sig.as_bytes())[..4].try_into().unwrap() };
    assert_eq!(sel("register(bytes)"), selector::REGISTER);
    assert_eq!(sel("bond()"), selector::BOND);
    assert_eq!(sel("unbond(uint256)"), selector::UNBOND);
    assert_eq!(sel("withdraw()"), selector::WITHDRAW);
    assert_eq!(keccak256(b"Registered(address,bytes32)"), event::REGISTERED);
    assert_eq!(keccak256(b"Bonded(address,uint256)"), event::BONDED);
    assert_eq!(
        keccak256(b"Unbonded(address,uint256,uint64)"),
        event::UNBONDED
    );
    assert_eq!(keccak256(b"Withdrawn(address,uint256)"), event::WITHDRAWN);
    assert_eq!(sel("report(bytes)"), selector::REPORT);
    assert_eq!(
        keccak256(b"Reported(address,uint8,uint64)"),
        event::REPORTED
    );
    // The certificate helpers of the ABI are the ones of orange-bls.
    let message = orange_abi::staking::certificate_message(CHAIN_ID, 3, &[7; 32]);
    assert_eq!(
        message,
        orange_bls::certificate::message(CHAIN_ID, 3, &[7; 32]).to_vec()
    );
    assert_eq!(
        orange_abi::staking::DST_SIGNATURE,
        orange_bls::sig::DST_SIGNATURE
    );
    // And so are the version-2 message and the rotation message.
    assert_eq!(
        certificate_message_v2(CHAIN_ID, 2, 3, &[7; 32]),
        orange_bls::certificate::message_v2(CHAIN_ID, 2, 3, &[7; 32]).to_vec()
    );
    let pk = orange_bls::SecretKey::generate(&[1; 32], b"")
        .unwrap()
        .public_key();
    assert_eq!(
        rotation_message(CHAIN_ID, 4, &pk.to_bytes()),
        orange_bls::certificate::rotation_message(CHAIN_ID, 4, &pk).to_vec()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn epochs_change_the_set_as_validators_bond_and_unbond() {
    let keys = keys(5);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(16, 0));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let joiner = &keys[4];
    let leaver = &keys[3];
    // Genesis registers the set's stake, held by the staking address.
    let s = status(&mut sim.nodes[0]);
    assert_eq!((s.epoch, s.params.epoch_blocks), (0, 16));
    assert_eq!(s.records.0.len(), 4);
    assert_eq!(
        balance(&mut sim.nodes[0], STAKING_ADDRESS),
        4 * u128::from(STAKE) * GWEI
    );
    assert_eq!(set_of(&mut sim.nodes[0], 1), None);
    // Nothing but a staking action can run at the staking address.
    let plain = tx(joiner, 0, STAKING_ADDRESS, 1, &[]);
    assert_eq!(
        sim.submit(4, &plain),
        Err(SubmitError::Rejected(reason::STAKING_ACTION))
    );
    for bad in [
        // Bonding before registering, unbonding stake it does not have, withdrawing nothing.
        action(joiner, 0, GWEI, &StakingAction::Bond),
        action(joiner, 0, 0, &StakingAction::Unbond { amount: GWEI }),
        action(joiner, 0, 0, &StakingAction::Withdraw),
        // A key that is not a point, and value sent along with a registration.
        action(
            joiner,
            0,
            0,
            &StakingAction::Register {
                dkg_key: vec![0x80; 48],
            },
        ),
        action(
            joiner,
            0,
            1,
            &StakingAction::Register {
                dkg_key: encryption_key(joiner).to_vec(),
            },
        ),
        // A first registration bonds at least the minimum stake (here one gwei), so
        // registration slots cost stake (spec 15 §3.3).
        action(
            joiner,
            0,
            0,
            &StakingAction::Register {
                dkg_key: encryption_key(joiner).to_vec(),
            },
        ),
    ] {
        assert_eq!(
            sim.submit(4, &bad),
            Err(SubmitError::Rejected(reason::STAKING_ACTION))
        );
    }
    // The joiner registers with the stake of a genesis validator and bonds as much again,
    // twice that in all; the leaver unbonds everything; a genesis validator bonds more.
    let stake = 2 * u128::from(STAKE) * GWEI;
    let register = StakingAction::Register {
        dkg_key: encryption_key(joiner).to_vec(),
    };
    let registration = action(joiner, 0, stake / 2, &register);
    sim.submit(4, &registration).unwrap();
    // Bonding is admitted once the registration has run.
    assert!(
        sim.run_until(20 * SLOT_MS, |s| registered(&mut s.nodes[4], joiner))
            .unwrap()
    );
    assert_eq!(record_of(&mut sim.nodes[4], joiner).stake, stake / 2);
    let topics: Vec<[u8; 32]> = sim.nodes[4]
        .receipt(&keccak256(&registration))
        .unwrap()
        .unwrap()
        .logs
        .0
        .iter()
        .map(|l| l.topics.0[0])
        .collect();
    assert_eq!(topics, [event::REGISTERED, event::BONDED]);
    // A registered validator replacing its key sends no value.
    assert_eq!(
        sim.submit(4, &action(joiner, 1, GWEI, &register)),
        Err(SubmitError::Rejected(reason::STAKING_ACTION))
    );
    sim.submit(4, &action(joiner, 1, stake / 2, &StakingAction::Bond))
        .unwrap();
    let unbond = StakingAction::Unbond {
        amount: u128::from(STAKE) * GWEI,
    };
    sim.submit(3, &action(leaver, 0, 0, &unbond)).unwrap();
    sim.submit(0, &action(&keys[0], 0, GWEI, &StakingAction::Bond))
        .unwrap();
    let staked = sim
        .run_until(20 * SLOT_MS, |s| {
            let r = record_of(&mut s.nodes[0], &keys[4]);
            r.stake == stake && record_of(&mut s.nodes[0], &keys[3]).unbonding > 0
        })
        .unwrap();
    assert!(staked);
    let leaving = record_of(&mut sim.nodes[0], leaver);
    assert_eq!((leaving.stake, leaving.release_epoch), (0, 1));
    assert_eq!(
        record_of(&mut sim.nodes[0], &keys[0]).stake,
        u128::from(STAKE) * GWEI + GWEI
    );
    // Withdrawing before the release epoch cannot run.
    assert_eq!(
        sim.submit(3, &action(leaver, 1, 0, &StakingAction::Withdraw)),
        Err(SubmitError::Rejected(reason::STAKING_ACTION))
    );
    // The staking address keeps all of it, and the logs say what happened.
    let receipt_logs =
        |node: &mut Node, raw: &[u8]| node.receipt(&keccak256(raw)).unwrap().unwrap().logs.0;
    let logs = receipt_logs(
        &mut sim.nodes[0],
        &action(joiner, 1, stake / 2, &StakingAction::Bond),
    );
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].address, STAKING_ADDRESS);
    assert_eq!(logs[0].topics.0[0], orange_abi::staking::event::BONDED);
    // At the end of epoch 0 the next set is decided: the joiner in, the leaver out.
    let decided = sim
        .run_until(40 * SLOT_MS, |s| set_of(&mut s.nodes[0], 1).is_some())
        .unwrap();
    assert!(decided);
    let next = set_of(&mut sim.nodes[0], 1).unwrap();
    let ids = |list: &[usize]| {
        list.iter()
            .map(|&i| validator_id(&keys[i]))
            .collect::<Vec<_>>()
    };
    assert_eq!(next, ids(&[0, 1, 2, 4]));
    // Epoch 1 runs in its own views, and the joiner votes in them: blocks of epoch 1 carry
    // certificates its finalize vote is part of.
    let voting = sim
        .run_until(40 * SLOT_MS, |s| {
            s.nodes[4]
                .simplex_state()
                .is_some_and(|st| st.view >= first_view(1) && st.me == Some(3))
                && s.nodes
                    .iter_mut()
                    .all(|n| n.finalized_height().unwrap() >= 20)
        })
        .unwrap();
    assert!(voting, "{:?}", sim.finalized_heights().unwrap());
    assert_eq!(sim.nodes[3].simplex_state().unwrap().me, None);
    let certified = (17..=20).any(|h| {
        let cert = finalize_certificate(&sim.nodes[0], h);
        cert.view >= first_view(1) && cert.votes.0.iter().any(|v| v.validator == 3)
    });
    assert!(certified);
    // The leaver withdraws once its stake is released.
    let before = balance(&mut sim.nodes[0], address(leaver));
    let withdraw = action(leaver, 1, 0, &StakingAction::Withdraw);
    sim.submit(3, &withdraw).unwrap();
    let paid = sim
        .run_until(40 * SLOT_MS, |s| {
            s.nodes[0].receipt(&keccak256(&withdraw)).unwrap().is_some()
        })
        .unwrap();
    assert!(paid);
    let fee = sim.nodes[0]
        .receipt(&keccak256(&withdraw))
        .unwrap()
        .unwrap()
        .gas_used
        * 1_000_000_000;
    assert_eq!(
        balance(&mut sim.nodes[0], address(leaver)),
        before + u128::from(STAKE) * GWEI - u128::from(fee)
    );
    // Holding nothing, the leaver gives up its registration slot at the next epoch end;
    // the others keep theirs.
    let freed = sim
        .run_until(60 * SLOT_MS, |s| !registered(&mut s.nodes[0], leaver))
        .unwrap();
    assert!(freed);
    assert_eq!(status(&mut sim.nodes[0]).records.0.len(), 4);
    assert_agreement(&sim);
}

/// The finalize certificate node `node` keeps for `height`.
fn finalize_certificate(node: &Node, height: u64) -> orange_abi::chain::Certificate {
    let mut k = b"cert/".to_vec();
    k.extend_from_slice(&height.to_le_bytes());
    orange_abi::chain::Certificate::from_bytes(&node.persisted()[&k]).unwrap()
}

fn assert_agreement(sim: &Sim) {
    let longest = sim
        .nodes
        .iter()
        .map(|n| n.executed.clone())
        .max_by_key(Vec::len)
        .unwrap();
    for (i, n) in sim.nodes.iter().enumerate() {
        assert_eq!(
            &longest[..n.executed.len()],
            n.executed.as_slice(),
            "node {i}"
        );
    }
}

#[test]
fn validators_restarted_from_their_tables_replay_their_own_chain() {
    // Epochs of 8 blocks with a threshold key, well into epoch 2: the views
    // carry an epoch that no fresh chain state knows (spec 08 §3a).
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[1, 1, 1, 1], &staking(8, 2));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let past = |s: &mut Sim| {
        s.nodes
            .iter_mut()
            .all(|n| n.finalized_height().unwrap() >= 18)
    };
    assert!(sim.run_until(300 * SLOT_MS, past).unwrap());
    let heights = sim.finalized_heights().unwrap();
    let executed: Vec<Vec<(u64, [u8; 32])>> =
        sim.nodes.iter().map(|n| n.executed.clone()).collect();
    let views: Vec<u64> = sim
        .nodes
        .iter()
        .map(|n| n.simplex_state().unwrap().view)
        .collect();
    // Every validator stops, so no peer holds the chain for any other; each
    // comes back with its tables, re-executes its own finalized chain at
    // once and is back in the view it left (spec 08 §7).
    for i in 0..4 {
        sim.crash(i);
    }
    sim.advance(5 * SLOT_MS).unwrap();
    for i in 0..4 {
        sim.revive(i, kernel, &genesis).unwrap();
        let node = &mut sim.nodes[i];
        assert_eq!(node.finalized_height().unwrap(), heights[i], "node {i}");
        assert_eq!(node.executed, executed[i], "node {i}");
        assert_eq!(node.simplex_state().unwrap().view, views[i], "node {i}");
    }
    // They go on finalizing together, nobody having voted twice.
    let target = heights.iter().max().unwrap() + 3;
    let resumed = sim
        .run_until(60 * SLOT_MS, |s| {
            s.finalized_heights().unwrap().iter().all(|h| *h >= target)
        })
        .unwrap();
    let after: Vec<(u64, u64, bool, bool, Option<u32>)> = sim
        .nodes
        .iter()
        .map(|n| {
            let s = n.simplex_state().unwrap();
            (s.view, s.tip_height, s.voted, s.timed_out, s.me)
        })
        .collect();
    assert!(
        resumed,
        "{:?} from {heights:?}, views {views:?}, now {after:?}",
        sim.finalized_heights().unwrap()
    );
    for node in &sim.nodes {
        assert!(
            !node
                .metrics
                .iter()
                .any(|(name, _)| name == b"equivocations"),
            "an equivocation was recorded"
        );
    }
    let shortest = sim.nodes.iter().map(|n| n.executed.len()).min().unwrap();
    for node in &sim.nodes[1..] {
        assert_eq!(node.executed[..shortest], sim.nodes[0].executed[..shortest]);
    }
}

/// The proposer of the block `node` finalized at `height`: the leader of
/// its proposal's view in the set of that view's epoch.
fn proposer_of(node: &mut Node, height: u64) -> [u8; 32] {
    let hash = finalized_hash(node, height);
    let proposal =
        Proposal::from_bytes(&node.persisted()[&[b"prop/".as_slice(), &hash].concat()]).unwrap();
    let set = set_of(node, view_epoch(proposal.view)).unwrap();
    set[leader(proposal.view, set.len())]
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_wiped_validator_replays_the_chain_without_signing_where_it_signed() {
    // Epochs of 8 blocks with a threshold key. Validator 0 leads the first view of every
    // epoch (spec 08 §2), so a copy of it that forgot what it signed would propose again
    // in each of them while it replays the chain, and once caught up it could sign in
    // the views it signed in just before it lost its data (spec 08 §7b).
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(8, 2));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let past = |s: &mut Sim| {
        s.nodes
            .iter_mut()
            .all(|n| n.finalized_height().unwrap() >= 26)
    };
    assert!(sim.run_until(300 * SLOT_MS, past).unwrap());
    let view = sim.nodes[0].simplex_state().unwrap().view;
    // Its data directory is wiped while it is down: it comes back with its key alone, at
    // genesis and in view 1, and catches up from its peers' blocks.
    sim.crash(0);
    sim.advance(2 * SLOT_MS).unwrap();
    sim.revive_from_scratch(0, kernel, &genesis).unwrap();
    assert_eq!(sim.nodes[0].finalized_height().unwrap(), 0);
    let fresh = sim.nodes[0].simplex_state().unwrap();
    assert!(
        fresh.view == 1 && fresh.timed_out && !fresh.voted,
        "{fresh:?}"
    );
    let head = sim.nodes[1].finalized_height().unwrap();
    let caught = sim
        .run_until(300 * SLOT_MS, |s| {
            s.nodes[0].finalized_height().unwrap() >= head
        })
        .unwrap();
    assert!(caught, "{:?}", sim.finalized_heights().unwrap());
    // Two epochs on, it has proposed blocks again in views past the ones it signed in.
    let target = sim.nodes[1].finalized_height().unwrap() + 16;
    let on = sim
        .run_until(300 * SLOT_MS, |s| {
            s.finalized_heights().unwrap().iter().all(|h| *h >= target)
        })
        .unwrap();
    assert!(on, "{:?}", sim.finalized_heights().unwrap());
    let me = validator_id(&keys[0]);
    let proposed: Vec<u64> = (head + 1..=target)
        .filter(|&h| proposer_of(&mut sim.nodes[1], h) == me)
        .collect();
    assert!(!proposed.is_empty());
    let first = &sim.nodes[1].persisted()[&[
        b"prop/".as_slice(),
        &finalized_hash(&sim.nodes[1], proposed[0]),
    ]
    .concat()];
    assert!(Proposal::from_bytes(first).unwrap().view > view);
    // Nobody saw it sign two things in one view, and it was never slashed.
    for (i, node) in sim.nodes.iter().enumerate() {
        assert!(
            !node
                .metrics
                .iter()
                .any(|(name, _)| name == b"equivocations"),
            "node {i} saw an equivocation"
        );
    }
    for i in 0..4 {
        assert!(sim.nodes[i].evidence(0).unwrap().is_empty(), "node {i}");
    }
    let record = record_of(&mut sim.nodes[1], &keys[0]);
    assert!(!record.jailed);
    assert_eq!(record.stake, u128::from(STAKE) * GWEI);
    assert_agreement(&sim);
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_validator_alone_in_an_earlier_set_comes_back_from_a_snapshot_guarded() {
    // A single-operator bootstrap: validator 0 holds more than two thirds of
    // the genesis stake, so alone it is a quorum of epoch 0. The other three
    // bond enough in epoch 0 that from epoch 1 on it no longer is.
    let keys = keys(4);
    let kernel = kernel_module();
    let weights = [8 * STAKE, STAKE, STAKE, STAKE];
    let genesis = genesis(&keys, &[0, 1, 2, 3], &weights, &staking(8, 0));
    let source = Scratch::new("node-staking", "alone-source");
    let target = Scratch::new("node-staking", "alone-target");
    let stores = [
        StoreConfig::default(),
        StoreConfig::Disk(source.to_path_buf()),
    ];
    let mut sim = Sim::with_stores(kernel, &genesis, &keys, 0, &at(10_000), 20, &stores).unwrap();
    for (i, key) in keys.iter().enumerate().skip(1) {
        sim.submit(
            i,
            &action(key, 0, u128::from(8 * STAKE) * GWEI, &StakingAction::Bond),
        )
        .unwrap();
    }
    let decided = sim
        .run_until(60 * SLOT_MS, |s| set_of(&mut s.nodes[1], 1).is_some())
        .unwrap();
    assert!(decided, "{:?}", sim.finalized_heights().unwrap());
    let r = sim.nodes[1]
        .query(query::STAKING_SET, &1u64.to_bytes())
        .unwrap();
    let weights: Vec<u64> = ValidatorSet::from_bytes(&r.body)
        .unwrap()
        .validators
        .0
        .iter()
        .map(|v| v.weight)
        .collect();
    assert_eq!(weights, [8 * STAKE, 9 * STAKE, 9 * STAKE, 9 * STAKE]);
    // The snapshot of epoch 0, at its last block, once a certificate covers it.
    let file = Scratch::new("node-staking", "alone.snap");
    let exported = sim
        .run_until(40 * SLOT_MS, |s| {
            s.nodes[1].export_snapshot(Some(0), &file).is_ok()
        })
        .unwrap();
    assert!(exported);
    let snapshot = sim.nodes[1].export_snapshot(Some(0), &file).unwrap();
    assert_eq!(snapshot.header.height, 8);
    // Well into epoch 1, where validator 0 led the first view and signed
    // in every view since, its data directory is lost; it comes back from
    // the snapshot of epoch 0.
    assert!(
        sim.run_until(80 * SLOT_MS, |s| s.nodes[1].finalized_height().unwrap()
            >= 14)
            .unwrap()
    );
    sim.crash(0);
    sim.advance(2 * SLOT_MS).unwrap();
    sim.revive_from_snapshot(0, kernel, &genesis, &snapshot, target.to_path_buf())
        .unwrap();
    // Past height 0 it starts under the signing guard (spec 08 §7b), though
    // its stake is a quorum of the set it was last finalized under.
    let guard = sim.nodes[0].persisted()[b"simplex/guard".as_slice()].clone();
    assert!(!guard.is_empty());
    // It catches up and signs again, never where it signed before.
    let head = sim.nodes[1].finalized_height().unwrap() + 8;
    let on = sim
        .run_until(300 * SLOT_MS, |s| {
            s.finalized_heights().unwrap().iter().all(|h| *h >= head)
        })
        .unwrap();
    assert!(on, "{:?}", sim.finalized_heights().unwrap());
    for (i, node) in sim.nodes.iter().enumerate() {
        assert!(
            !node
                .metrics
                .iter()
                .any(|(name, _)| name == b"equivocations"),
            "node {i} saw an equivocation"
        );
    }
    for i in 0..4 {
        assert!(sim.nodes[i].evidence(0).unwrap().is_empty(), "node {i}");
    }
    assert!(!record_of(&mut sim.nodes[1], &keys[0]).jailed);
    for h in 9..=head {
        assert_eq!(
            sim.nodes[0].block_by_number(h).unwrap(),
            sim.nodes[1].block_by_number(h).unwrap(),
            "height {h}"
        );
    }
}

#[test]
fn a_lone_validator_comes_back_from_its_tables_past_the_first_epoch() {
    // One validator in epochs of 8 blocks: nobody holds the chain but
    // itself, and past epoch 0 its view is in an epoch no fresh chain state
    // knows, so without its tables it could never propose again.
    let keys = keys(1);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0], &[STAKE], &staking(8, 0));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let past = |s: &mut Sim| s.nodes[0].finalized_height().unwrap() >= 10;
    assert!(sim.run_until(60 * SLOT_MS, past).unwrap());
    let height = sim.nodes[0].finalized_height().unwrap();
    let state = sim.nodes[0].simplex_state().unwrap();
    assert_eq!(view_epoch(state.view), 1);
    let tables = sim.nodes[0].persisted();
    let executed = sim.nodes[0].executed.clone();
    sim.crash(0);
    sim.advance(5 * SLOT_MS).unwrap();
    sim.revive(0, kernel, &genesis).unwrap();
    assert_eq!(sim.nodes[0].executed[..executed.len()], executed[..]);
    assert!(sim.nodes[0].simplex_state().unwrap().view >= state.view);
    // Back in its view's epoch it is the leader again and proposes at once,
    // not after the view timeout of three slots (spec 08 §3, §7).
    let resumed = sim
        .run_until(2 * SLOT_MS, |s| {
            s.nodes[0].finalized_height().unwrap() > height
        })
        .unwrap();
    assert!(resumed, "{:?}", sim.nodes[0].simplex_state());
    // A replay that a restart cut short goes on to where it was headed: a
    // state record behind its tables re-executes up to the target the
    // tables still hold; without the target, what the record says.
    let mut cut = state;
    cut.finalized_height = 3;
    let replayed = |tables: std::collections::BTreeMap<Vec<u8>, Vec<u8>>| {
        let config = NodeConfig {
            persisted: tables,
            ..at(1_000_000)
        };
        let mut node = Node::open(kernel, &genesis, config).unwrap();
        node.start(Some(cut.to_bytes())).unwrap();
        node.executed.len()
    };
    let mut headed = tables.clone();
    headed.insert(b"simplex/replay".to_vec(), height.to_bytes());
    assert_eq!(replayed(headed), usize::try_from(height).unwrap());
    assert_eq!(replayed(tables), 3);
}

#[test]
fn quorums_weigh_stake() {
    // Four validators with 40, 30, 20 and 10 percent of the stake; no epochs.
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(
        &keys,
        &[0, 1, 2, 3],
        &[40, 30, 20, 10],
        &StakingParams::default(),
    );
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    assert!(
        sim.run_until(20 * SLOT_MS, |s| s.nodes[0].finalized.len() >= 3)
            .unwrap()
    );
    // Without the largest validator, three of four (60%) cannot finalize: they time out
    // and stay in their view, which needs a timeout quorum they cannot form either.
    sim.crash(0);
    let stuck = |s: &mut Sim| (1..4).all(|i| s.nodes[i].simplex_state().unwrap().timed_out);
    assert!(sim.run_until(40 * SLOT_MS, stuck).unwrap());
    let heights = sim.finalized_heights().unwrap();
    let views: Vec<u64> = (1..4)
        .map(|i| sim.nodes[i].simplex_state().unwrap().view)
        .collect();
    sim.advance(20 * SLOT_MS).unwrap();
    assert_eq!(sim.finalized_heights().unwrap()[1..], heights[1..]);
    assert_eq!(
        (1..4)
            .map(|i| sim.nodes[i].simplex_state().unwrap().view)
            .collect::<Vec<_>>(),
        views
    );
    // The largest validator back, and the two smallest gone: two of four (70%) finalize.
    sim.revive(0, kernel, &genesis).unwrap();
    sim.crash(2);
    sim.crash(3);
    let target = heights[1] + 3;
    let resumed = sim
        .run_until(80 * SLOT_MS, |s| {
            [0, 1]
                .iter()
                .all(|&i| s.nodes[i].finalized_height().unwrap() >= target)
        })
        .unwrap();
    assert!(resumed, "{:?}", sim.finalized_heights().unwrap());
    // The largest alone (40%) cannot.
    sim.crash(1);
    assert!(
        sim.run_until(40 * SLOT_MS, |s| s.nodes[0]
            .simplex_state()
            .unwrap()
            .timed_out)
            .unwrap()
    );
    let alone = sim.nodes[0].finalized_height().unwrap();
    sim.advance(20 * SLOT_MS).unwrap();
    assert_eq!(sim.nodes[0].finalized_height().unwrap(), alone);
}

/// `kind(view, hash)` signed with `key`.
fn signed(key: &SigningKey, kind: u8, view: u64, hash: [u8; 32]) -> Signature {
    let digest = keccak256(&signing_preimage(kind, CHAIN_ID, view, &hash));
    Signature(orange_node::sign_recoverable(key, &digest).unwrap())
}

#[test]
#[allow(clippy::too_many_lines)]
fn an_equivocator_is_slashed_once_and_excluded() {
    // Five equal validators; the fifth has no node, and its key signs what the test wants.
    let keys = keys(5);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3, 4], &[STAKE; 5], &staking(16, 0));
    let mut sim = Sim::new(kernel, &genesis, &keys[..4], 0, &at(10_000), 20).unwrap();
    assert!(
        sim.run_until(20 * SLOT_MS, |s| s.nodes[0].finalized.len() >= 2)
            .unwrap()
    );
    let byzantine = validator_id(&keys[4]);
    // Validator 1's account delegates behind the offender-to-be (spec 15
    // §10.1): a delegation's stake is slashed with the validator's own. The
    // offender-to-be bonds 5 gwei more, so that both are an odd number of
    // gwei, whose tenth is not a whole gwei.
    let delegator = keys[1].clone();
    let delegated = 1_005 * GWEI;
    let own = (u128::from(STAKE) + 5) * GWEI;
    let delegation = action(
        &delegator,
        0,
        delegated,
        &StakingAction::Delegate {
            validator: address(&keys[4]),
        },
    );
    let hash = sim.submit(0, &delegation).unwrap();
    let bond = sim
        .submit(0, &action(&keys[4], 0, 5 * GWEI, &StakingAction::Bond))
        .unwrap();
    assert!(
        sim.run_until(40 * SLOT_MS, |s| [hash, bond]
            .iter()
            .all(|h| s.nodes[0].receipt(h).unwrap().is_some()))
            .unwrap()
    );
    assert_eq!(record_of(&mut sim.nodes[0], &keys[4]).delegated, delegated);
    assert_eq!(record_of(&mut sim.nodes[0], &keys[4]).stake, own);
    let ahead = sim.nodes[0].simplex_state().unwrap().view + 40;
    // Three offences: two block votes in each of two views, and two finalize votes.
    let offend = |sim: &mut Sim, (kind, view, hashes): (u8, u64, [[u8; 32]; 2])| {
        for hash in hashes {
            let signature = signed(&keys[4], kind, view, hash);
            let m = if kind == KIND_VOTE {
                ConsensusMessage::Vote {
                    view,
                    hash,
                    signature,
                }
            } else {
                ConsensusMessage::Finalize {
                    view,
                    hash,
                    signature,
                }
            };
            sim.nodes[0]
                .deliver(byzantine, TOPIC, m.to_bytes())
                .unwrap();
        }
    };
    let offences = [
        (KIND_VOTE, ahead, [[1; 32], [2; 32]]),
        (KIND_VOTE, ahead + 1, [[1; 32], [2; 32]]),
        (KIND_FINALIZE, ahead, [[3; 32], [4; 32]]),
    ];
    // While the first is pending the others add nothing: node 0 keeps one
    // record per offender (spec 08 §9).
    for offence in offences {
        offend(&mut sim, offence);
    }
    let pending = |node: &Node| {
        node.persisted()
            .get(b"simplex/evidence".as_slice())
            .map(|b| Seq::<Evidence>::from_bytes(b).unwrap().0)
            .unwrap_or_default()
    };
    assert_eq!(pending(&sim.nodes[0]).len(), 1);
    let zero_before = balance(&mut sim.nodes[0], [0; 20]);
    let recorded = sim
        .run_until(40 * SLOT_MS, |s| {
            (0..4).all(|i| s.nodes[i].evidence(0).unwrap().len() == 1)
        })
        .unwrap();
    assert!(recorded);
    // One slash: a tenth of the stake burned, the delegation's tenth with
    // it, and the validator jailed.
    let r = record_of(&mut sim.nodes[1], &keys[4]);
    assert!(r.jailed);
    assert_eq!(r.stake, own * 9 / 10);
    assert_eq!(r.delegated, delegated * 9 / 10);
    let delegations = {
        let r = sim.nodes[1]
            .query(query::DELEGATIONS, &address(&delegator))
            .unwrap();
        Seq::<orange_abi::staking::DelegationEntry>::from_bytes(&r.body)
            .unwrap()
            .0
    };
    assert_eq!(delegations.len(), 1);
    assert_eq!(delegations[0].delegation.stake, delegated * 9 / 10);
    // The staking address holds the stakes left and the reward pool, which
    // the delegation's priority fee filled (spec 15 §10.2).
    let pool = status(&mut sim.nodes[1]).pool;
    assert_eq!(
        balance(&mut sim.nodes[1], STAKING_ADDRESS),
        u128::from(STAKE) * GWEI * 4 + own * 9 / 10 + delegated * 9 / 10 + pool
    );
    assert!(balance(&mut sim.nodes[1], [0; 20]) >= zero_before + own / 10 + delegated / 10);
    // Still in epoch 0, whose end pays the pool out: everyone's balance now.
    assert!(sim.nodes[1].block_number().unwrap() < 16);
    assert!(pool > 0);
    let before: Vec<u128> = keys
        .iter()
        .map(|k| balance(&mut sim.nodes[1], address(k)))
        .collect();
    // A jailed validator can no longer bond or re-register, and the next set leaves it out.
    let rebond = action(&keys[4], 1, GWEI, &StakingAction::Bond);
    assert_eq!(
        sim.submit(0, &rebond),
        Err(SubmitError::Rejected(reason::STAKING_ACTION))
    );
    let reregister = action(
        &keys[4],
        1,
        0,
        &StakingAction::Register {
            dkg_key: encryption_key(&keys[4]).to_vec(),
        },
    );
    assert_eq!(
        sim.submit(0, &reregister),
        Err(SubmitError::Rejected(reason::STAKING_ACTION))
    );
    let decided = sim
        .run_until(60 * SLOT_MS, |s| set_of(&mut s.nodes[0], 1).is_some())
        .unwrap();
    assert!(decided);
    let next = set_of(&mut sim.nodes[0], 1).unwrap();
    assert_eq!(next.len(), 4);
    assert!(!next.contains(&byzantine));
    assert_eq!(record_of(&mut sim.nodes[0], &keys[4]).stake, r.stake);
    // The pool of epoch 0 went to the four members that were not jailed, a
    // quarter each, their weights being equal (spec 15 §10.2): the jailed
    // member and the delegation behind it got nothing, though it was in
    // the set of epoch 0 all along.
    let share = pool / 4;
    for (i, k) in keys.iter().enumerate().take(4) {
        assert_eq!(
            balance(&mut sim.nodes[1], address(k)),
            before[i] + share,
            "validator {i}"
        );
    }
    assert_eq!(balance(&mut sim.nodes[1], address(&keys[4])), before[4]);
    assert_eq!(status(&mut sim.nodes[1]).pool, pool - 4 * share);
    // Jailed, it can sign whatever it likes: nobody keeps a record that
    // could punish it no more, and the chain records nothing else.
    for (kind, view, _) in offences {
        offend(&mut sim, (kind, view, [[7; 32], [8; 32]]));
    }
    assert!(pending(&sim.nodes[0]).is_empty());
    let metrics = |node: &Node| {
        node.metrics
            .iter()
            .filter(|(name, _)| name == b"equivocations")
            .count()
    };
    assert_eq!(metrics(&sim.nodes[0]), 1);
    let height = sim.nodes[0].finalized_height().unwrap();
    assert!(
        sim.run_until(20 * SLOT_MS, |s| s.nodes[0].finalized_height().unwrap()
            >= height + 2)
            .unwrap()
    );
    assert_eq!(sim.nodes[0].evidence(0).unwrap().len(), 1);
    // A tenth rounded down left 904.5 gwei of each, which unbond and
    // undelegate take whole although it is not a whole gwei (spec 15 §5):
    // nothing stays bonded, and the delegation leaves the lists once its
    // stake is withdrawn.
    assert_eq!(r.stake % GWEI, GWEI / 2);
    let unbond = action(&keys[4], 1, 0, &StakingAction::Unbond { amount: r.stake });
    let undelegate = action(
        &delegator,
        1,
        0,
        &StakingAction::Undelegate {
            validator: address(&keys[4]),
            amount: delegated * 9 / 10,
        },
    );
    let hashes = [
        sim.submit(0, &unbond).unwrap(),
        sim.submit(0, &undelegate).unwrap(),
    ];
    assert!(
        sim.run_until(40 * SLOT_MS, |s| hashes
            .iter()
            .all(|h| s.nodes[0].receipt(h).unwrap().is_some()))
            .unwrap()
    );
    let after = record_of(&mut sim.nodes[0], &keys[4]);
    assert_eq!((after.stake, after.unbonding), (0, r.stake));
    assert_eq!(after.delegated, 0);
    let r = sim.nodes[0]
        .query(query::DELEGATIONS, &address(&delegator))
        .unwrap();
    let d = &Seq::<orange_abi::staking::DelegationEntry>::from_bytes(&r.body)
        .unwrap()
        .0[0]
        .delegation;
    assert_eq!((d.stake, d.unbonding), (0, delegated * 9 / 10));
}

/// Waits until every live node in `nodes` has adopted a key set with id `id`.
fn adopted(sim: &mut Sim, nodes: &[usize], id: u64) -> bool {
    nodes
        .iter()
        .all(|&i| status(&mut sim.nodes[i]).active.is_some_and(|k| k.id == id))
}

/// The certificates node `node` passed to `FinalizeBlock`, as the kernel recorded them,
/// read back through the driver's persisted tables.
fn bls_certificate(node: &Node, height: u64) -> Option<Vec<u8>> {
    let mut k = b"bcert/".to_vec();
    k.extend_from_slice(&height.to_le_bytes());
    node.persisted().get(&k).cloned()
}

/// The key set with id `id` that `node`'s chain adopted.
fn key_set(node: &Node, id: u64) -> Option<KeySetRecord> {
    let key = [skeys::KEY_SET, &id.to_be_bytes()].concat();
    pieces::read(&key, |k| node.state_get(k)).map(|b| KeySetRecord::from_bytes(&b).unwrap())
}

fn public_key(record: &KeySetRecord) -> orange_bls::PublicKey {
    orange_bls::PublicKey::from_bytes(record.key_set[..96].try_into().unwrap()).unwrap()
}

/// Whether `cert` is a version-2 certificate (97 bytes, spec 12 §7) that
/// verifies under the group key of the key set it names.
fn verifies(node: &Node, cert: &[u8]) -> bool {
    let c = orange_bls::certificate::CertificateV2::from_bytes(cert).unwrap();
    c.verify(CHAIN_ID, &public_key(&key_set(node, c.key_id).unwrap()))
}

/// The key set id a version-2 certificate names.
fn key_id_of(cert: &[u8]) -> u64 {
    orange_bls::certificate::CertificateV2::from_bytes(cert)
        .unwrap()
        .key_id
}

/// The handoff out of key set `from` that `node`'s chain recorded.
fn handoff(node: &mut Node, from: u64) -> Option<Handoff> {
    let r = node
        .query(rotation::query::HANDOFF, &from.to_bytes())
        .unwrap();
    (r.status == 0).then(|| Handoff::from_bytes(&r.body).unwrap())
}

/// A chain-state `u64` of key set `id` under `prefix`.
fn height_of(node: &Node, prefix: &[u8], id: u64) -> Option<u64> {
    node.state_get(&[prefix, &id.to_be_bytes()].concat())
        .map(|b| u64::from_bytes(&b).unwrap())
}

/// Validator `key`'s partial signature over `message` with its first share
/// of key set `id`, its keystore having replayed the run from `node`'s chain
/// state.
fn partial_of(node: &Node, key: &SigningKey, id: u64, message: &[u8]) -> PartialShare {
    partials_of(node, key, id, message).swap_remove(0)
}

/// Validator `key`'s partial signatures over `message` with every share it
/// holds of key set `id` (none when it holds none), its keystore having
/// replayed the run from `node`'s chain state.
fn partials_of(node: &Node, key: &SigningKey, id: u64, message: &[u8]) -> Vec<PartialShare> {
    let run = DkgRun::from_bytes(
        &node
            .state_get(&[skeys::RUN, &id.to_be_bytes()].concat())
            .unwrap(),
    )
    .unwrap();
    let senders = u32::try_from(run.recipients.0.len()).unwrap();
    let transcript: Vec<Vec<u8>> = (0..3)
        .flat_map(|phase| (1..=senders).filter_map(move |i| dkg_message(node, id, phase, i)))
        .collect();
    let Some(position) = run
        .recipients
        .0
        .iter()
        .position(|r| *r == validator_id(key))
    else {
        return Vec::new();
    };
    let mut store = Keystore::default();
    let replay = KeystoreRequest::WeightedDkg {
        request: DkgRequest {
            key_set: id,
            session: run.session,
            threshold: run.threshold,
            dealers: u32::try_from(run.dealers.0.len()).unwrap(),
            recipients: run.keys.clone(),
            recipient: u32::try_from(position + 1).unwrap(),
            transcript: Seq(transcript),
            upto: 3,
            ..DkgRequest::default()
        },
        shares: run.shares.clone(),
    };
    store.handle(Some(key), &replay.to_bytes()).unwrap();
    let sign = KeystoreRequest::SignAll {
        key_set: id,
        message: message.to_vec(),
    };
    Seq::<PartialShare>::from_bytes(&store.handle(Some(key), &sign.to_bytes()).unwrap())
        .unwrap()
        .0
}

/// Advances `sim` a slot at a time, after each slot waiting in real time for
/// every background keystore computation to end and be taken up, except
/// those of `held` nodes, until `done` holds or `max_ms` have passed. The
/// simulator's clock never waits for threads, so on a loaded machine a
/// computation could otherwise outlast any number of simulated blocks.
fn run_patiently(
    sim: &mut Sim,
    held: &[usize],
    max_ms: u64,
    mut done: impl FnMut(&mut Sim) -> bool,
) -> bool {
    let mut waited = 0;
    while waited < max_ms {
        if done(sim) {
            return true;
        }
        sim.advance(SLOT_MS).unwrap();
        waited += SLOT_MS;
        for _ in 0..60_000 {
            let mut busy = false;
            for (i, node) in sim.nodes.iter_mut().enumerate() {
                if !held.contains(&i) {
                    let now = node.now_ms();
                    node.tick(now).unwrap();
                    busy |= node.keystore_busy() > 0;
                }
            }
            if !busy {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
    done(sim)
}

/// A validator that runs its heavy work in the background goes on
/// finalizing blocks while its keystore computes a DKG answer (spec 15
/// §6.4): held from finishing, the computation leaves the node voting;
/// released, its answer reaches the chain in the same phase and the key
/// set is adopted as it would be without the background.
#[test]
fn a_validator_finalizes_while_its_keystore_computes() {
    let keys = keys(1);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0], &[STAKE], &staking(40, 8));
    let template = NodeConfig {
        background: true,
        ..at(10_000)
    };
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &template, 20).unwrap();
    sim.nodes[0].hold_keystore(true);
    let asked = sim
        .run_until(20 * SLOT_MS, |s| s.nodes[0].keystore_busy() > 0)
        .unwrap();
    assert!(asked);
    let before = sim.nodes[0].finalized_height().unwrap();
    sim.advance(5 * SLOT_MS).unwrap();
    // Five slots on, the computation is still running and the chain has
    // moved on by about as many blocks.
    assert_eq!(sim.nodes[0].keystore_busy(), 1);
    assert!(sim.nodes[0].finalized_height().unwrap() >= before + 3);
    sim.nodes[0].hold_keystore(false);
    let done = run_patiently(&mut sim, &[], 80 * SLOT_MS, |s| adopted(s, &[0], 0));
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
}

/// Where the run of `epoch` stands in `node`'s chain state (spec 15 §6.1).
fn progress(node: &Node, epoch: u64) -> DkgProgress {
    DkgProgress::from_bytes(
        &node
            .state_get(&[skeys::PROGRESS, &epoch.to_be_bytes()].concat())
            .unwrap(),
    )
    .unwrap()
}

/// The DKG message of sender `index` in `phase` of `epoch`'s run, as chain
/// state recorded it.
fn dkg_message(node: &Node, epoch: u64, phase: u8, index: u32) -> Option<Vec<u8>> {
    let key = [
        skeys::MESSAGE,
        &epoch.to_be_bytes(),
        &[phase],
        &index.to_be_bytes(),
    ]
    .concat();
    pieces::read(&key, |k| node.state_get(k))
}

/// A validator whose keystore is still computing when its peers have all
/// dealt lands its dealing all the same, and
/// then its confirmation (spec 15 §6.1, codex ADR 0048): the phase waits
/// for it, up to its deadline. Here the slow validator holds half the
/// stake, so without its dealing the dealers would weigh 6 shares against a
/// threshold of 11 and without its vote nothing would reach two thirds:
/// key set 1 exists only because the phase waited.
#[test]
fn a_slow_validator_still_lands_its_dealing_and_confirmation() {
    let keys = keys(4);
    let kernel = kernel_module();
    // Epochs of 40 blocks: span 10, so dealing may run to block 10,
    // complaints to 20, justifications to 30.
    let weights = [1_000, 1_000, 1_000, 3_000];
    let genesis = genesis(&keys, &[0, 1, 2, 3], &weights, &staking(40, 4));
    let template = NodeConfig {
        background: true,
        ..at(10_000)
    };
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &template, 20).unwrap();
    let first = run_patiently(&mut sim, &[], 120 * SLOT_MS, |s| {
        adopted(s, &[0, 1, 2, 3], 0) && s.nodes[0].finalized_height().unwrap() >= 35
    });
    assert!(first, "{:?}", sim.finalized_heights().unwrap());
    // Epoch 1's run starts at block 41; the fourth validator's keystore is
    // held before it is asked for its dealing.
    sim.nodes[3].hold_keystore(true);
    // Past the dealing phase's fourth block: three dealings are in, the
    // fourth validator's keystore still computes, and the run is still
    // dealing.
    let waited = run_patiently(&mut sim, &[3], 40 * SLOT_MS, |s| {
        s.nodes[0].finalized_height().unwrap() >= 47
    });
    assert!(waited, "{:?}", sim.finalized_heights().unwrap());
    let p = progress(&sim.nodes[0], 1);
    assert_eq!((p.phase, p.since, p.dealings), (0, 41, 3));
    assert!(dkg_message(&sim.nodes[0], 1, 0, 4).is_none());
    assert!(sim.nodes[3].keystore_busy() >= 1);
    // Released, its dealing lands within the deadline and the run goes on.
    sim.nodes[3].hold_keystore(false);
    let done = run_patiently(&mut sim, &[], 160 * SLOT_MS, |s| {
        key_set(&s.nodes[0], 1).is_some()
    });
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    assert!(dkg_message(&sim.nodes[0], 1, 0, 4).is_some());
    let p = progress(&sim.nodes[0], 1);
    assert_eq!((p.phase, p.dealings, p.complaints), (3, 4, 4));
    assert!(p.accused.0.is_empty());
    // Every recipient spoke, so complaints ended after the block that
    // completed them; nobody was accused, so justifications took no block,
    // and confirmations began within the complaints' deadline.
    assert!(p.since <= 61, "{p:?}");
    let vote = [
        skeys::VOTE,
        &1u64.to_be_bytes(),
        &validator_id(&keys[3])[..],
    ]
    .concat();
    assert!(sim.nodes[0].state_get(&vote).is_some());
    // The group key is the sum of all four dealers' constant terms: the slow
    // dealer qualified.
    let mut sum = orange_bls::curve::G2Projective::identity();
    for i in 1..=4 {
        let Ok(orange_bls::dkg::Message::Dealing(d)) =
            orange_bls::dkg::Message::from_bytes(&dkg_message(&sim.nodes[0], 1, 0, i).unwrap())
        else {
            panic!("a dealing");
        };
        sum += orange_bls::curve::G2Affine::from_compressed(&d.commitment[0]).unwrap();
    }
    let record = key_set(&sim.nodes[0], 1).unwrap();
    assert_eq!(
        orange_bls::curve::G2Affine::from(sum)
            .to_compressed()
            .to_vec(),
        record.key_set[..96].to_vec()
    );
    assert_eq!(record.shareholders.0.len(), 2 + 2 + 2 + 8);
}

/// Phases end after the block that completes them when every participant is
/// in time, whatever `P` (codex ADR 0058), and wait for an absent one only
/// up to their deadlines, after which the run goes on without it and still
/// makes a key (spec 15 §6.1).
#[test]
fn dkg_phases_wait_for_an_absent_validator_only_up_to_their_deadlines() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(40, 4));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    // Everyone in time: dealing in block 1, complaints in 2 and 3, and no
    // block of justifications, since nobody is accused.
    let p = progress(&sim.nodes[0], 0);
    assert_eq!((p.phase, p.since, p.dealings, p.complaints), (3, 4, 4, 4));
    // The fourth validator is down for all of epoch 1's run.
    let ready = sim
        .run_until(80 * SLOT_MS, |s| {
            s.nodes[0].finalized_height().unwrap() >= 38
        })
        .unwrap();
    assert!(ready);
    sim.crash(3);
    let made = sim
        .run_until(400 * SLOT_MS, |s| key_set(&s.nodes[0], 1).is_some())
        .unwrap();
    assert!(made, "{:?}", sim.finalized_heights().unwrap());
    // Dealing waits to its deadline (block 50), complaints to theirs (60);
    // nobody is accused, so justifications take no block.
    let p = progress(&sim.nodes[0], 1);
    assert_eq!((p.phase, p.since, p.dealings, p.complaints), (3, 61, 3, 3));
    assert_eq!(key_set(&sim.nodes[0], 1).unwrap().shareholders.0.len(), 16);
}

#[test]
#[allow(clippy::too_many_lines)]
fn threshold_keys_rotate_across_epochs() {
    // Four genesis validators, a fifth key that joins in epoch 1 while the fourth leaves,
    // and an observer that is offline until the end.
    let keys = keys(5);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(24, 4));
    let mut sim = Sim::new(kernel, &genesis, &keys, 1, &at(10_000), 20).unwrap();
    sim.crash(5);
    // Epoch 0's DKG: four dealers with equal stake, four shares each and a threshold of
    // 11 shares, that is three validators; the key is adopted in its confirmation phase
    // and active at once, as the first key needs no handoff.
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3, 4], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    let s = status(&mut sim.nodes[0]);
    let first = s.active.unwrap();
    assert_eq!((first.threshold(), first.shareholders.0.len()), (11, 16));
    assert_eq!(s.group_key, first.key_set[..96].to_vec());
    // Certificates switch to BLS: once the key is active every finalized block gets a
    // version-2 certificate (97 bytes, spec 12 §7) naming key set 0.
    let start = sim.nodes[0].finalized_height().unwrap() + 1;
    let switched = sim
        .run_until(40 * SLOT_MS, |s| {
            (0..4).all(|i| bls_certificate(&s.nodes[i], start + 1).is_some())
        })
        .unwrap();
    assert!(switched);
    for h in [start, start + 1] {
        let cert = bls_certificate(&sim.nodes[0], h).unwrap();
        assert_eq!((cert.len(), key_id_of(&cert)), (97, 0));
        assert!(verifies(&sim.nodes[0], &cert));
    }
    // A set change: the fifth key registers with its stake, the fourth unbonds.
    let register = StakingAction::Register {
        dkg_key: encryption_key(&keys[4]).to_vec(),
    };
    sim.submit(4, &action(&keys[4], 0, u128::from(STAKE) * GWEI, &register))
        .unwrap();
    sim.submit(
        3,
        &action(
            &keys[3],
            0,
            0,
            &StakingAction::Unbond {
                amount: u128::from(STAKE) * GWEI,
            },
        ),
    )
    .unwrap();
    // Epoch 1 generates a fresh key among the new set, and key 0 hands off to it.
    let rotated = sim
        .run_until(160 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3, 4], 1))
        .unwrap();
    assert!(rotated, "{:?}", sim.finalized_heights().unwrap());
    let s = status(&mut sim.nodes[4]);
    let second = s.active.unwrap();
    let ids: Vec<[u8; 32]> = [0, 1, 2, 4]
        .iter()
        .map(|&i| validator_id(&keys[i]))
        .collect();
    let holders: Vec<[u8; 32]> = ids
        .iter()
        .flat_map(|id| std::iter::repeat_n(*id, 4))
        .collect();
    assert_eq!(second.shareholders.0, holders);
    assert_ne!(second.key_set[..96], first.key_set[..96]);
    assert_eq!(s.group_key, second.key_set[..96].to_vec());
    let run = DkgRun::from_bytes(
        &sim.nodes[0]
            .state_get(&[skeys::RUN, &1u64.to_be_bytes()].concat())
            .unwrap(),
    )
    .unwrap();
    assert_eq!((run.previous, &run.dealers.0), (None, &ids));
    // The handoff is key 0's group signature over the rotation message to key set 1.
    let h = handoff(&mut sim.nodes[0], 0).unwrap();
    assert_eq!(
        (h.from, h.to, h.key.as_slice()),
        (0, 1, &second.key_set[..96])
    );
    let signature =
        orange_bls::Signature::from_bytes(&h.signature.clone().try_into().unwrap()).unwrap();
    assert!(public_key(&first).verify(&h.message(CHAIN_ID), &signature));
    assert_eq!(
        height_of(&sim.nodes[0], rotation::keys::REPLACED, 0),
        Some(h.height)
    );
    assert_eq!(
        height_of(&sim.nodes[0], rotation::keys::ACTIVATED, 1),
        Some(h.height)
    );
    assert!(handoff(&mut sim.nodes[0], 1).is_none());
    // Certificates now name key set 1 and verify under its key, not key 0's.
    let later = sim.nodes[4].finalized_height().unwrap() + 2;
    assert!(
        sim.run_until(40 * SLOT_MS, |s| bls_certificate(&s.nodes[4], later)
            .is_some())
            .unwrap()
    );
    let cert = bls_certificate(&sim.nodes[4], later).unwrap();
    assert_eq!(key_id_of(&cert), 1);
    assert!(verifies(&sim.nodes[4], &cert));
    let c = orange_bls::certificate::CertificateV2::from_bytes(&cert).unwrap();
    assert!(!c.verify(CHAIN_ID, &public_key(&first)));
    // The observer comes back with nothing, two sync batches after the handoff, and syncs
    // from genesis across the rotation: the threshold certificates it keeps verify under
    // the key set they name, key 0's before the handoff and key 1's after.
    let past = h.height + 34;
    assert!(
        sim.run_until(120 * SLOT_MS, |s| s.nodes[0].finalized_height().unwrap()
            >= past)
            .unwrap()
    );
    sim.revive_from_scratch(5, kernel, &genesis).unwrap();
    let head = sim.nodes[0].finalized_height().unwrap();
    let synced = sim
        .run_until(120 * SLOT_MS, |s| {
            s.nodes[5].finalized_height().unwrap() >= head
        })
        .unwrap();
    assert!(synced, "{:?}", sim.finalized_heights().unwrap());
    assert!(status(&mut sim.nodes[5]).epoch >= 1);
    let by_threshold: Vec<u64> = (1..=head)
        .filter(|&h| bls_certificate(&sim.nodes[5], h).is_some())
        .collect();
    assert!(!by_threshold.is_empty());
    let mut named = std::collections::BTreeSet::new();
    for height in by_threshold {
        let cert = bls_certificate(&sim.nodes[5], height).unwrap();
        assert!(verifies(&sim.nodes[5], &cert));
        named.insert(key_id_of(&cert));
    }
    assert!(named.contains(&0) && named.contains(&1), "{named:?}");
    assert_agreement(&sim);
    // Honest rotation produced no evidence and slashed no one.
    assert_eq!(evidence_count(&mut sim.nodes[0]), 0);
    assert!(!record_of(&mut sim.nodes[0], &keys[1]).jailed);
    // By now key 1 has handed off too. Partials of key 0, two key sets back, on a finalize
    // vote for a block after its handoff are dropped before any pairing and never kept
    // for a certificate (spec 08 §5, §6a).
    assert!(status(&mut sim.nodes[0]).active.unwrap().id > 1);
    let top = sim.nodes[0].finalized_height().unwrap();
    let block = finalized_hash(&sim.nodes[0], top);
    let tables = sim.nodes[0].persisted();
    let p = Proposal::from_bytes(&tables[&[b"prop/".as_slice(), &block].concat()]).unwrap();
    assert!(p.anchor_height >= h.height);
    let stale = partials_of(&sim.nodes[0], &keys[2], 0, &[0x55; 8]);
    assert!(!stale.is_empty());
    let share = ConsensusMessage::FinalizeShare {
        view: p.view,
        hash: block,
        signature: signed(&keys[2], KIND_FINALIZE, p.view, block),
        partials: Seq(stale),
    };
    sim.nodes[0]
        .deliver(validator_id(&keys[2]), TOPIC, share.to_bytes())
        .unwrap();
    let kept: Seq<PartialShare> = sim.nodes[0]
        .persisted()
        .get(&[b"part/".as_slice(), &p.view.to_le_bytes(), &block].concat())
        .map(|b| Seq::from_bytes(b).unwrap())
        .unwrap_or_default();
    assert!(!kept.0.is_empty());
    assert!(kept.0.iter().all(|k| k.key_set != 0), "{kept:?}");
    assert_eq!(evidence_count(&mut sim.nodes[0]), 0);
    // A valid partial of key 0 over a proposal anchored below the handoff is honest, so
    // it is no evidence of a stale key: key 0 was still in force at that anchor.
    let early = Proposal {
        height: h.height + 1,
        anchor_height: h.height - 1,
        anchor_root: sim.nodes[0]
            .block_by_number(h.height - 1)
            .unwrap()
            .unwrap()
            .state_root,
        ..Proposal::default()
    };
    let subject = early.hash_preimage(&keccak256).to_vec();
    let message = certificate_message_v2(CHAIN_ID, 0, early.height, &keccak256(&subject));
    let p = partial_of(&sim.nodes[0], &keys[1], 0, &message);
    assert!(share_verifies(
        &first.public_shares.0[p.index as usize - 1],
        &message,
        &p.signature
    ));
    let honest = ThresholdEvidence {
        kind: offence::STALE_KEY,
        key_set: 0,
        index: p.index,
        signature: p.signature,
        subject,
    };
    let refused = action(
        &keys[2],
        0,
        0,
        &StakingAction::Report {
            evidence: honest.to_bytes(),
        },
    );
    assert_eq!(
        sim.submit(2, &refused),
        Err(SubmitError::Rejected(reason::STAKING_ACTION))
    );
    // A partial of key 0 over a proposal anchored at or after the handoff is slashable:
    // its shareholders had all moved to key set 1 by then (spec 15 §5.1).
    let fake = Proposal {
        height: h.height + 2,
        anchor_height: h.height,
        anchor_root: sim.nodes[0]
            .block_by_number(h.height)
            .unwrap()
            .unwrap()
            .state_root,
        ..Proposal::default()
    };
    let subject = fake.hash_preimage(&keccak256).to_vec();
    let message = certificate_message_v2(CHAIN_ID, 0, fake.height, &keccak256(&subject));
    let p = partial_of(&sim.nodes[0], &keys[1], 0, &message);
    let evidence = ThresholdEvidence {
        kind: offence::STALE_KEY,
        key_set: 0,
        index: p.index,
        signature: p.signature,
        subject,
    };
    let report = action(
        &keys[2],
        0,
        0,
        &StakingAction::Report {
            evidence: evidence.to_bytes(),
        },
    );
    let hash = sim.submit(2, &report).unwrap();
    assert!(
        sim.run_until(40 * SLOT_MS, |s| s.nodes[0]
            .receipt(&hash)
            .unwrap()
            .is_some())
            .unwrap()
    );
    let receipt = sim.nodes[0].receipt(&hash).unwrap().unwrap();
    assert_eq!(receipt.status, 1);
    let log = &receipt.logs.0[0];
    assert_eq!(
        (log.topics.0[0], &log.topics.0[1][12..]),
        (event::REPORTED, &address(&keys[1])[..])
    );
    // `Reported(offender, kind, key_set)`: kind 2, key set 0.
    let mut kind = [0u8; 32];
    kind[31] = offence::STALE_KEY;
    assert_eq!(log.data, [kind, [0u8; 32]].concat());
    assert!(record_of(&mut sim.nodes[0], &keys[1]).jailed);
    assert_eq!(evidence_count(&mut sim.nodes[0]), 1);
}

#[test]
fn a_dkg_with_a_misbehaving_dealer_still_completes() {
    // Five validators; the fifth has no node: the test deals for it, badly, and never
    // answers the complaints.
    let keys = keys(5);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3, 4], &[STAKE; 5], &staking(24, 4));
    let mut sim = Sim::new(kernel, &genesis, &keys[..4], 0, &at(10_000), 20).unwrap();
    let run = DkgRun::from_bytes(
        &sim.nodes[0]
            .state_get(&[skeys::RUN, &0u64.to_be_bytes()].concat())
            .unwrap(),
    )
    .unwrap();
    assert_eq!((run.threshold, run.dealers.0.len()), (14, 5));
    assert_eq!(run.shares.0, [4; 5]);
    let recipients = run
        .keys
        .0
        .iter()
        .map(|k| {
            orange_bls::dkg::EncryptionKey::from_bytes(k.as_slice().try_into().unwrap()).unwrap()
        })
        .collect();
    let config = orange_bls::dkg::Config {
        session: run.session,
        threshold: run.threshold,
        dealers: 5,
        recipients,
        shares: run.shares.0.clone(),
        weights: run.shares.0.clone(),
        previous: None,
    };
    let dealer = orange_bls::dkg::Dealer {
        index: 5,
        seed: [9; 32],
        share: None,
    };
    let (_, dealing) = orange_bls::dkg::Dkg::new(config, Some(dealer), None).unwrap();
    let Some(orange_bls::dkg::Message::Dealing(mut dealing)) = dealing else {
        panic!("a dealing")
    };
    // Recipient 1's share is off by one.
    dealing.shares[0][31] ^= 1;
    let body = orange_bls::dkg::Message::Dealing(dealing).to_bytes();
    let body_hash = keccak256(&DkgEnvelope::signed_hash_preimage(envelope::MESSAGE, &body));
    let digest = keccak256(&signing_preimage(KIND_DKG, CHAIN_ID, 0, &body_hash));
    let env = DkgEnvelope {
        epoch: 0,
        kind: envelope::MESSAGE,
        body,
        signature: Signature(orange_node::sign_recoverable(&keys[4], &digest).unwrap()),
    };
    let m = ConsensusMessage::Dkg {
        envelope: env.to_bytes(),
    };
    for i in 0..4 {
        sim.nodes[i]
            .deliver(validator_id(&keys[4]), TOPIC, m.to_bytes())
            .unwrap();
    }
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    let message = |phase: u8, index: u32| {
        sim.nodes[0].state_get(
            &[
                skeys::MESSAGE,
                &0u64.to_be_bytes(),
                &[phase],
                &index.to_be_bytes(),
            ]
            .concat(),
        )
    };
    // The bad dealing went on chain, recipient 1 complained, nobody justified.
    assert!(message(0, 5).is_some());
    assert!(message(1, 1).is_some());
    assert!(message(2, 5).is_none());
    // The key the four honest dealers made signs: all four shareholders' partials combine.
    let start = sim.nodes[2].finalized_height().unwrap() + 1;
    assert!(
        sim.run_until(40 * SLOT_MS, |s| bls_certificate(&s.nodes[2], start)
            .is_some())
            .unwrap()
    );
    assert!(verifies(
        &sim.nodes[2],
        &bls_certificate(&sim.nodes[2], start).unwrap()
    ));
}

#[test]
fn a_genesis_listing_an_invalid_encryption_key_does_not_start() {
    // The second key is listed but not in the set: its key is checked all the same.
    let keys = keys(2);
    let good = genesis(&keys, &[0], &[STAKE], &staking(16, 0));
    assert!(Node::new(kernel_module(), &good, 0).is_ok());
    let mut params = GenesisParams::from_bytes(&good.params).unwrap();
    params.staking.keys.0[1].dkg_key = vec![0x80; 48];
    let bad = Genesis {
        params: params.to_bytes(),
        ..good
    };
    assert!(Node::new(kernel_module(), &bad, 0).is_err());
}

#[test]
fn a_genesis_listing_an_id_twice_does_not_start() {
    let keys = keys(3);
    // A validator listed twice would weigh twice, with staking or without,
    // whether its entries sit side by side or agree on the weight.
    for epoch_blocks in [0, 16] {
        let params = staking(epoch_blocks, 0);
        let good = genesis(&keys, &[0, 1, 2], &[STAKE; 3], &params);
        assert!(Node::new(kernel_module(), &good, 0).is_ok());
        for weights in [[STAKE; 3], [STAKE, 1, 2 * STAKE]] {
            let bad = genesis(&keys, &[0, 1, 0], &weights, &params);
            assert_eq!(
                Node::new(kernel_module(), &bad, 0).err(),
                Some(NodeError::Kernel {
                    export: "kernel_init",
                    status: Termination::Trap
                }),
                "{epoch_blocks} {weights:?}"
            );
        }
    }
    // An id with two encryption keys, each of them valid.
    let good = genesis(&keys, &[0, 1, 2], &[STAKE; 3], &staking(16, 0));
    let mut params = GenesisParams::from_bytes(&good.params).unwrap();
    params.staking.keys.0[2].id = validator_id(&keys[0]);
    let bad = Genesis {
        params: params.to_bytes(),
        ..good
    };
    assert_eq!(
        Node::new(kernel_module(), &bad, 0).err(),
        Some(NodeError::Kernel {
            export: "kernel_init",
            status: Termination::Trap
        })
    );
}

/// The validator ids of `keys`.
fn ids_of(keys: &[SigningKey]) -> Vec<[u8; 32]> {
    keys.iter().map(validator_id).collect()
}

/// A peer that is no node of the simulation.
const STRANGER: [u8; 32] = [0xAB; 32];

/// The entries of the driver table `key` of `node`, as the driver keeps them.
fn persisted_entries(node: &Node, key: &[u8]) -> Vec<Vec<u8>> {
    node.persisted()
        .get(key)
        .map(|raw| Seq::<Vec<u8>>::from_bytes(raw).unwrap().0)
        .unwrap_or_default()
}

#[test]
fn a_flood_of_dkg_envelopes_does_not_stop_the_dkg() {
    // Four validators and a funded outsider. Before any block, every validator gets 64
    // envelopes nobody signed, for an epoch far ahead, and 64 that the outsider signed,
    // each claiming dealer 1 of epoch 0's run.
    let keys = keys(5);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(24, 4));
    let mut sim = Sim::new(kernel, &genesis, &keys[..4], 0, &at(10_000), 20).unwrap();
    let run = DkgRun::from_bytes(
        &sim.nodes[0]
            .state_get(&[skeys::RUN, &0u64.to_be_bytes()].concat())
            .unwrap(),
    )
    .unwrap();
    let mut flood = Vec::new();
    for j in 0..64u64 {
        flood.push(DkgEnvelope {
            epoch: u64::MAX - j,
            kind: envelope::MESSAGE,
            body: vec![0; 40],
            signature: Signature([0; 65]),
        });
        let mut body = vec![0u8];
        body.extend_from_slice(&run.session);
        body.extend_from_slice(&1u32.to_le_bytes());
        body.extend_from_slice(&j.to_le_bytes());
        let body_hash = keccak256(&DkgEnvelope::signed_hash_preimage(envelope::MESSAGE, &body));
        let digest = keccak256(&signing_preimage(KIND_DKG, CHAIN_ID, 0, &body_hash));
        flood.push(DkgEnvelope {
            epoch: 0,
            kind: envelope::MESSAGE,
            body,
            signature: Signature(orange_node::sign_recoverable(&keys[4], &digest).unwrap()),
        });
    }
    for i in 0..4 {
        for env in &flood {
            let m = ConsensusMessage::Dkg {
                envelope: env.to_bytes(),
            };
            sim.nodes[i].deliver(STRANGER, TOPIC, m.to_bytes()).unwrap();
        }
    }
    // None of it is kept: whatever the pools hold, a participant of the run signed.
    let members = ids_of(&keys[..4]);
    for i in 0..4 {
        let pool = persisted_entries(&sim.nodes[i], b"dkg/pool");
        assert!(pool.len() <= 4);
        assert!(
            pool.iter()
                .all(|e| members.iter().any(|id| e[..32] == id[..]))
        );
    }
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
}

#[test]
fn a_flood_of_messages_for_later_epochs_neither_fills_the_buffer_nor_holds_up_sync() {
    // Four validators in epochs of 8 blocks, and a funded outsider.
    let keys = keys(5);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(8, 0));
    let mut sim = Sim::new(kernel, &genesis, &keys[..4], 0, &at(10_000), 20).unwrap();
    assert!(
        sim.run_until(20 * SLOT_MS, |s| s.nodes[0].finalized.len() >= 2)
            .unwrap()
    );
    // The first validator is down for two epochs.
    sim.crash(0);
    let ahead = sim
        .run_until(80 * SLOT_MS, |s| {
            (1..4).all(|i| s.nodes[i].finalized_height().unwrap() >= 20)
        })
        .unwrap();
    assert!(ahead, "{:?}", sim.finalized_heights().unwrap());
    // It comes back to a stranger's flood, which reaches it first: votes nobody signed
    // for views far ahead, and votes the outsider signed for the next epoch's views.
    sim.revive(0, kernel, &genesis).unwrap();
    for j in 0..64u64 {
        let junk = ConsensusMessage::Vote {
            view: u64::MAX - j,
            hash: [1; 32],
            signature: Signature([0; 65]),
        };
        let view = first_view(1) + j;
        let outsider = ConsensusMessage::Vote {
            view,
            hash: [1; 32],
            signature: signed(&keys[4], KIND_VOTE, view, [1; 32]),
        };
        for m in [junk, outsider] {
            sim.nodes[0].deliver(STRANGER, TOPIC, m.to_bytes()).unwrap();
        }
    }
    assert!(persisted_entries(&sim.nodes[0], b"simplex/future").is_empty());
    // It still catches up: messages the validators signed send its sync requests to them.
    let target = sim.nodes[1].finalized_height().unwrap();
    let caught_up = sim
        .run_until(120 * SLOT_MS, |s| {
            s.nodes[0].finalized_height().unwrap() >= target
        })
        .unwrap();
    assert!(caught_up, "{:?}", sim.finalized_heights().unwrap());
    let kept = persisted_entries(&sim.nodes[0], b"simplex/future");
    assert!(kept.iter().all(|e| e[..32] != STRANGER));
    assert_agreement(&sim);
}

/// What a validator signs for the next epoch is kept until a node enters it,
/// but no more bytes of it than a proposal that can get votes takes (spec 08
/// §3a). Before, four frames per signer were, and every step that touches
/// them, the one that enters the epoch included, reads them all at once.
#[test]
fn messages_for_the_next_epoch_are_kept_within_bytes_per_signer() {
    use orange_abi::chain::consensus::MAX_PROPOSAL_BYTES;
    let keys = keys(4);
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(8, 0));
    let mut sim = Sim::new(kernel_module(), &genesis, &keys, 0, &at(10_000), 20).unwrap();
    assert!(
        sim.run_until(20 * SLOT_MS, |s| s.nodes[0].finalized.len() >= 2)
            .unwrap()
    );
    let node = &mut sim.nodes[0];
    // Validator `by`'s proposal for the `n`th view of epoch 1 with a transaction of
    // `len` bytes; answers how many messages the node keeps.
    let mut hand = |by: usize, n: u64, len: usize| {
        let proposal = Proposal {
            view: first_view(1) + n,
            height: 9,
            txs: Seq(vec![vec![0xAA; len]]),
            ..Proposal::default()
        };
        let hash = proposal_hash(&keccak256, &proposal);
        let propose = ConsensusMessage::Propose {
            signature: signed(&keys[by], KIND_PROPOSE, proposal.view, hash),
            proposal,
        };
        node.deliver(validator_id(&keys[by]), TOPIC, propose.to_bytes())
            .unwrap();
        persisted_entries(node, b"simplex/future").len()
    };
    // Longer than any that gets votes: not kept. The longest that does: kept, and with
    // it a short one, but not a second long one.
    assert_eq!(hand(1, 0, 2 * MAX_PROPOSAL_BYTES), 0);
    assert_eq!(hand(1, 1, MAX_PROPOSAL_BYTES - 200), 1);
    assert_eq!(hand(1, 2, 1 << 17), 1);
    assert_eq!(hand(1, 3, 100), 2);
    // Another signer has its own room.
    assert_eq!(hand(2, 4, MAX_PROPOSAL_BYTES - 200), 3);
}

/// Messages kept for the next epoch that fault the driver in the step that
/// takes them up are dropped, and the node goes on (spec 06 §6): on the
/// epoch's last block, and at the start of a node that stopped there. Before,
/// they halted the node, and again at every start, since they are on disk.
#[test]
fn kept_messages_that_fault_the_driver_are_dropped() {
    let dir = Scratch::new("node-staking", "kept-messages");
    let keys = keys(1);
    let genesis = genesis(&keys, &[0], &[STAKE], &staking(8, 0));
    let config = NodeConfig {
        key: Some(keys[0].clone()),
        store: StoreConfig::Disk(dir.to_path_buf()),
        ..at(10_000)
    };
    let upto = |node: &mut Node, height: u64| {
        for _ in 0..40 {
            if node.block_number().unwrap() < height {
                node.tick(node.now_ms() + SLOT_MS).unwrap();
            }
        }
        assert_eq!(node.block_number().unwrap(), height);
    };
    let mut node = Node::open(kernel_module(), &genesis, config.clone()).unwrap();
    node.start(None).unwrap();
    upto(&mut node, 7);
    let state = node.persisted_driver_state.clone();
    let mut tables = node.persisted();
    upto(&mut node, 8);
    drop(node);
    // What the driver reads first when it enters the epoch, and traps on.
    let kept = b"simplex/future".to_vec();
    tables.insert(kept.clone(), vec![0xFF; 3]);
    let guard = tables.get(b"simplex/guard".as_slice()).cloned();
    // The chain state holds the epoch's last block, the driver's record not:
    // `Started` enters the epoch.
    let resumed = NodeConfig {
        persisted: tables.clone(),
        now_ms: 20_000,
        ..config
    };
    let mut node = Node::open(kernel_module(), &genesis, resumed).unwrap();
    node.start(state.clone()).unwrap();
    assert_eq!(node.upgrades().halted(), None);
    assert_eq!(node.persisted()[&kept], [0]);
    assert_eq!(
        node.persisted().get(b"simplex/guard".as_slice()).cloned(),
        guard
    );
    assert_eq!(view_epoch(node.simplex_state().unwrap().view), 1);
    upto(&mut node, 10);
    // Executing the epoch's last block enters it.
    let replaying = NodeConfig {
        persisted: tables,
        key: Some(keys[0].clone()),
        ..at(20_000)
    };
    let mut node = Node::open(kernel_module(), &genesis, replaying).unwrap();
    node.start(state).unwrap();
    upto(&mut node, 10);
    assert_eq!(node.persisted()[&kept], [0]);
}

/// Votes and finalize votes signed for views far past the end of an epoch
/// that is over leave nothing (spec 08 §9). Before, each left the first hash
/// its signer signed, for any of the epoch's `2^32` views.
#[test]
fn votes_past_the_end_of_an_old_epoch_leave_nothing() {
    let keys = keys(4);
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(8, 0));
    let mut sim = Sim::new(kernel_module(), &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let entered = |s: &mut Sim| view_epoch(s.nodes[0].simplex_state().unwrap().view) == 1;
    assert!(sim.run_until(80 * SLOT_MS, entered).unwrap());
    let node = &mut sim.nodes[0];
    let recorded = |node: &Node, kind: u8, view: u64| {
        let key = [
            b"sig/".as_slice(),
            &[kind],
            &view.to_le_bytes(),
            &3u32.to_le_bytes(),
        ]
        .concat();
        node.persisted().contains_key(&key)
    };
    let end = node.persisted()[&[b"cert/".as_slice(), &8u64.to_le_bytes()].concat()].clone();
    let end = Certificate::from_bytes(&end).unwrap().view;
    let last = end + MAX_VIEWS_AHEAD;
    let hash = [1; 32];
    for (view, kept) in [(last, true), (last + 1, false), (1 << 31, false)] {
        let vote = ConsensusMessage::Vote {
            view,
            hash,
            signature: signed(&keys[3], KIND_VOTE, view, hash),
        };
        let finalize = ConsensusMessage::Finalize {
            view,
            hash,
            signature: signed(&keys[3], KIND_FINALIZE, view, hash),
        };
        for m in [vote, finalize] {
            node.deliver(STRANGER, TOPIC, m.to_bytes()).unwrap();
        }
        assert_eq!(recorded(node, KIND_VOTE, view), kept, "{view}");
        assert_eq!(recorded(node, KIND_FINALIZE, view), kept, "{view}");
    }
}

/// A node that holds no certificate of an old epoch's last block, as one
/// started from a snapshot past it, remembers nothing signed in that epoch
/// (spec 08 §9): it cannot tell which of its `2^32` views anyone was in.
#[test]
fn votes_of_an_epoch_whose_end_is_unknown_leave_nothing() {
    let dir = Scratch::new("node-staking", "unknown-end");
    let keys = keys(1);
    let genesis = genesis(&keys, &[0], &[STAKE], &staking(8, 0));
    let config = NodeConfig {
        key: Some(keys[0].clone()),
        store: StoreConfig::Disk(dir.to_path_buf()),
        ..at(10_000)
    };
    let mut node = Node::open(kernel_module(), &genesis, config.clone()).unwrap();
    node.start(None).unwrap();
    for _ in 0..40 {
        if node.block_number().unwrap() < 10 {
            node.tick(node.now_ms() + SLOT_MS).unwrap();
        }
    }
    assert_eq!(view_epoch(node.simplex_state().unwrap().view), 1);
    let resumed = node.persisted_driver_state.clone();
    let mut persisted = node.persisted();
    drop(node);
    let end = [b"cert/".as_slice(), &8u64.to_le_bytes()].concat();
    assert!(persisted.remove(&end).is_some());
    let config = NodeConfig {
        persisted,
        ..config
    };
    let mut node = Node::open(kernel_module(), &genesis, config).unwrap();
    node.start(resumed).unwrap();
    let recorded = |node: &Node| {
        let first = |k: &&Vec<u8>| k.starts_with(b"sig/");
        node.persisted().keys().filter(first).count()
    };
    let before = recorded(&node);
    for view in [100, 1 << 31] {
        let finalize = ConsensusMessage::Finalize {
            view,
            hash: [1; 32],
            signature: signed(&keys[0], KIND_FINALIZE, view, [1; 32]),
        };
        node.deliver(STRANGER, TOPIC, finalize.to_bytes()).unwrap();
    }
    assert_eq!(recorded(&node), before);
}

#[test]
#[allow(clippy::too_many_lines)]
fn seats_without_two_thirds_of_the_stake_cannot_certify_and_sync_wants_votes() {
    // One validator holds 70% of the stake and three 10% each, and an observer follows.
    // The three small ones hold three of the four seats, the old threshold of three
    // shareholders, but 30% of the stake: shares follow stake (spec 15 §6.1), one each
    // of Q = 16, against a threshold of 11 that the large one alone reaches.
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(
        &keys,
        &[0, 1, 2, 3],
        &[7 * STAKE, STAKE, STAKE, STAKE],
        &staking(24, 4),
    );
    let mut sim = Sim::new(kernel, &genesis, &keys, 1, &at(10_000), 20).unwrap();
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3, 4], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    let s = status(&mut sim.nodes[4]);
    let record = s.active.unwrap();
    assert_eq!((record.threshold(), record.shareholders.0.len()), (11, 14));
    let holders: Vec<[u8; 32]> = [(0, 11), (1, 1), (2, 1), (3, 1)]
        .iter()
        .flat_map(|&(i, m)| std::iter::repeat_n(validator_id(&keys[i]), m))
        .collect();
    assert_eq!(record.shareholders.0, holders);
    // The observer stops, and the test speaks to it as a peer.
    sim.crash(4);
    let st = sim.nodes[4].simplex_state().unwrap();
    let fin = st.finalized_height;
    let fake = Proposal {
        view: st.view,
        height: fin + 1,
        parent: finalized_hash(&sim.nodes[4], fin),
        timestamp_ms: st.tip_timestamp_ms + 1,
        anchor_height: 0,
        anchor_root: [0; 32],
        txs: Seq(vec![]),
        evidence: Seq(vec![]),
        dkg: Seq(vec![]),
    };
    let hash = proposal_hash(&keccak256, &fake);
    // The three small ones replay the run from chain state in their own keystores and
    // sign the fake block: three partials, which combine into nothing.
    let message = certificate_message_v2(CHAIN_ID, 0, fake.height, &hash);
    let combine = |partials: Vec<PartialShare>| {
        let request = KeystoreRequest::Combine {
            key_set: record.key_set.clone(),
            message: message.clone(),
            partials: Seq(partials),
        };
        Keystore::default().handle(None, &request.to_bytes())
    };
    let small: Vec<PartialShare> = (1..4)
        .flat_map(|i| partials_of(&sim.nodes[4], &keys[i], 0, &message))
        .collect();
    assert_eq!(small.len(), 3);
    assert_eq!(combine(small.clone()), None);
    // The large one, with 70% of the stake, holds the threshold alone; with the small
    // ones' partials besides, the certificate is the same.
    let large = partials_of(&sim.nodes[4], &keys[0], 0, &message);
    assert_eq!(large.len(), 11);
    assert_eq!(combine(large[..10].to_vec()), None);
    let signature = combine(large.clone()).unwrap();
    assert_eq!(combine([small, large].concat()), Some(signature.clone()));
    let forged = certificate_bytes_v2(0, fake.height, &hash, &signature);
    assert!(verifies(&sim.nodes[4], &forged));
    // Even so, a full node syncs on votes, not on a threshold certificate (spec 08 §7a).
    // A proposal far above its tip, signed by the view's leader, makes the observer ask
    // the test for blocks.
    let set = set_of(&mut sim.nodes[4], view_epoch(st.view)).unwrap();
    let proposer = set[leader(st.view, set.len())];
    let proposer_key = keys.iter().find(|k| validator_id(k) == proposer).unwrap();
    let trigger = Proposal {
        height: st.tip_height + 5,
        parent: [1; 32],
        ..fake.clone()
    };
    let signature = signed(
        proposer_key,
        KIND_PROPOSE,
        st.view,
        proposal_hash(&keccak256, &trigger),
    );
    let m = ConsensusMessage::Propose {
        proposal: trigger,
        signature,
    };
    sim.nodes[4].deliver(STRANGER, TOPIC, m.to_bytes()).unwrap();
    let st = sim.nodes[4].simplex_state().unwrap();
    assert!(st.sync_pending);
    // The answer: the fake block, an empty vote list, and the forged certificate.
    let response = SyncResponse {
        finalized_height: fin + 1,
        proposals: Seq(vec![fake]),
        certificate: Some(Certificate {
            kind: KIND_FINALIZE,
            view: st.view,
            hash,
            votes: Seq(vec![]),
        }),
        threshold: forged,
    };
    let executed = sim.nodes[4].executed.len();
    sim.nodes[4]
        .step(Input::Response {
            request_id: st.sync_request_id,
            payload: response.to_bytes(),
        })
        .unwrap();
    // The observer finalizes nothing: a full node always checks the stake behind the votes.
    assert_eq!(sim.nodes[4].simplex_state().unwrap().finalized_height, fin);
    assert_eq!(sim.nodes[4].executed.len(), executed);
    let mut next_key = b"final/".to_vec();
    next_key.extend_from_slice(&(fin + 1).to_le_bytes());
    assert!(!sim.nodes[4].persisted().contains_key(&next_key));
}

/// The hash of the block node `node` finalized at `height`.
fn finalized_hash(node: &Node, height: u64) -> [u8; 32] {
    let mut k = b"final/".to_vec();
    k.extend_from_slice(&height.to_le_bytes());
    <[u8; 32]>::from_bytes(&node.persisted()[&k]).unwrap()
}

#[test]
#[allow(clippy::too_many_lines)]
fn an_epoch_end_finalized_by_a_suffix_and_a_restarted_shareholder() {
    // Four validators, three with nodes: every quorum, and every threshold certificate
    // (11 of 16 shares, three validators), needs all three.
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(24, 4));
    let mut sim = Sim::new(kernel, &genesis, &keys[..3], 0, &at(10_000), 20).unwrap();
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    // The last block of an epoch a few blocks on, proposed in a view whose next view
    // validator 3 leads, which has no node: the view after the block's times out.
    let mut end = (sim.nodes[0].finalized_height().unwrap() + 4).div_ceil(24) * 24;
    let view = loop {
        // The third node goes down right after its block vote for that block: the
        // others notarize it, but its finalize quorum never forms.
        let voted = sim
            .run_until(200 * SLOT_MS, |s| {
                s.nodes[2]
                    .simplex_state()
                    .is_some_and(|st| st.voted && st.tip_height + 1 == end)
            })
            .unwrap();
        assert!(voted, "{:?}", sim.finalized_heights().unwrap());
        let view = sim.nodes[2].simplex_state().unwrap().view;
        if leader(view + 1, 4) == 3 {
            break view;
        }
        end += 24;
    };
    sim.crash(2);
    let notarized = sim
        .run_until(20 * SLOT_MS, |s| {
            (0..2).all(|i| s.nodes[i].simplex_state().unwrap().view > view)
        })
        .unwrap();
    assert!(notarized);
    // Their finalize votes are lost on the way to it.
    sim.advance(5 * sim.latency_ms).unwrap();
    // It comes back with its chain state but an empty keystore. The block is finalized by
    // an empty suffix proposal of the old epoch, then the next epoch runs.
    sim.revive(2, kernel, &genesis).unwrap();
    let moved_on = sim
        .run_until(200 * SLOT_MS, |s| {
            (0..3).all(|i| s.nodes[i].finalized_height().unwrap() >= end + 3)
        })
        .unwrap();
    assert!(moved_on, "{:?}", sim.finalized_heights().unwrap());
    let epoch = view_epoch(view);
    for (i, node) in sim.nodes.iter().enumerate() {
        let block = finalized_hash(node, end);
        let cert = finalize_certificate(node, end);
        // Finalized by a quorum for another proposal of the old epoch: the suffix.
        assert_ne!(cert.hash, block, "node {i}");
        assert_eq!(view_epoch(cert.view), epoch, "node {i}");
        // The suffix was never executed: the next block extends the last one.
        assert_ne!(finalized_hash(node, end + 1), cert.hash, "node {i}");
        let heights: Vec<u64> = node.executed.iter().map(|e| e.0).collect();
        assert!(heights.windows(2).all(|w| w[1] == w[0] + 1), "node {i}");
        // A suffix-finalized block has the vote certificate, not a threshold one.
        assert!(bls_certificate(node, end).is_none(), "node {i}");
    }
    // Threshold certificates resume, and each needs the restarted node's partial: it
    // installed its share again from the run on chain.
    let resumed = sim
        .run_until(40 * SLOT_MS, |s| {
            (0..3).all(|i| bls_certificate(&s.nodes[i], end + 3).is_some())
        })
        .unwrap();
    assert!(resumed);
    assert!(verifies(
        &sim.nodes[2],
        &bls_certificate(&sim.nodes[0], end + 3).unwrap()
    ));
    assert_agreement(&sim);
}

#[test]
fn threshold_keys_need_an_unbonding_period_past_the_key_age() {
    // A key age of 2 epochs needs at least 4 epochs of unbonding: the age, one epoch of
    // handoff latency and one in which evidence about the last trusted anchor lands.
    let keys = keys(1);
    let ok = genesis(&keys, &[0], &[STAKE], &staking(16, 2));
    assert!(Node::new(kernel_module(), &ok, 0).is_ok());
    let with = |age: u64, unbonding: u64, phase: u64| {
        let mut params = GenesisParams::from_bytes(&ok.params).unwrap();
        params.staking.max_key_age = age;
        params.staking.unbonding_epochs = unbonding;
        params.staking.dkg_phase_blocks = phase;
        Genesis {
            params: params.to_bytes(),
            ..ok.clone()
        }
    };
    for (age, unbonding) in [(0, 4), (2, 3), (3, 4)] {
        assert!(
            Node::new(kernel_module(), &with(age, unbonding, 2), 0).is_err(),
            "{age} {unbonding}"
        );
    }
    assert!(Node::new(kernel_module(), &with(3, 5, 2), 0).is_ok());
    // Without threshold keys neither matters.
    assert!(Node::new(kernel_module(), &with(0, 0, 0), 0).is_ok());
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_failed_dkg_keeps_the_active_key() {
    // Two validators hold nearly all the stake and two very little; all four hold shares.
    let keys = keys(4);
    let kernel = kernel_module();
    // Weights 5 : 5 : 2 : 2 deal shares 5, 5, 2 and 2 of Q = 16 (W = 14, rounded down),
    // threshold 11: the two large ones hold 71% of the stake, enough to finalize, but
    // only 10 shares, the cost of rounding (spec 15 §6.8).
    let weights = [500_000, 500_000, 200_000, 200_000];
    let genesis = genesis(&keys, &[0, 1, 2, 3], &weights, &staking(24, 4));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    // The two small ones go down before epoch 1's dealings. The two large dealers weigh
    // 10, below the threshold of 11, so epoch 1's run makes no key, while the two large
    // ones keep finalizing.
    sim.crash(2);
    sim.crash(3);
    let dealt = sim
        .run_until(200 * SLOT_MS, |s| {
            (0..2).all(|i| s.nodes[i].finalized_height().unwrap() >= 30)
        })
        .unwrap();
    assert!(dealt, "{:?}", sim.finalized_heights().unwrap());
    let dealings = sim.nodes[0]
        .state_scan(&[skeys::MESSAGE, &1u64.to_be_bytes(), &[0]].concat())
        .len();
    assert_eq!(dealings, 2);
    // They come back; epoch 1 ends without a key set 1, and key 0 is still active.
    sim.revive(2, kernel, &genesis).unwrap();
    sim.revive(3, kernel, &genesis).unwrap();
    let ended = sim
        .run_until(200 * SLOT_MS, |s| {
            (0..4).all(|i| s.nodes[i].finalized_height().unwrap() >= 49)
        })
        .unwrap();
    assert!(ended, "{:?}", sim.finalized_heights().unwrap());
    assert!(key_set(&sim.nodes[0], 1).is_none());
    assert_eq!(status(&mut sim.nodes[0]).active.unwrap().id, 0);
    assert!(handoff(&mut sim.nodes[0], 0).is_none());
    // A later run makes a key, and key 0, still active, hands off to it.
    let handed = sim
        .run_until(400 * SLOT_MS, |s| handoff(&mut s.nodes[0], 0).is_some())
        .unwrap();
    assert!(handed, "{:?}", sim.finalized_heights().unwrap());
    let h = handoff(&mut sim.nodes[0], 0).unwrap();
    assert!(h.to >= 2, "{h:?}");
    assert!(key_set(&sim.nodes[0], 1).is_none());
    assert_eq!(status(&mut sim.nodes[0]).active.unwrap().id, h.to);
    assert_agreement(&sim);
}

/// `env` signed by `key` as a DKG envelope (spec 15 §6.2).
fn envelope_of(key: &SigningKey, epoch: u64, kind: u8, body: Vec<u8>) -> ConsensusMessage {
    let body_hash = keccak256(&DkgEnvelope::signed_hash_preimage(kind, &body));
    let digest = keccak256(&signing_preimage(KIND_DKG, CHAIN_ID, epoch, &body_hash));
    let env = DkgEnvelope {
        epoch,
        kind,
        body,
        signature: Signature(orange_node::sign_recoverable(key, &digest).unwrap()),
    };
    ConsensusMessage::Dkg {
        envelope: env.to_bytes(),
    }
}

/// Whether `signature` (48 bytes) verifies over `message` under the public
/// share `share` (96 bytes), as the kernel checks a partial.
fn share_verifies(share: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let key = orange_bls::PublicKey::from_bytes(share.try_into().unwrap()).unwrap();
    let signature = orange_bls::Signature::from_bytes(signature.try_into().unwrap()).unwrap();
    key.verify(message, &signature)
}

fn evidence_from(node: &mut Node, first: u64) -> Vec<ThresholdEvidence> {
    let r = node
        .query(rotation::query::THRESHOLD_EVIDENCE, &first.to_bytes())
        .unwrap();
    Seq::from_bytes(&r.body).unwrap().0
}

fn evidence_count(node: &mut Node) -> usize {
    evidence_from(node, 0).len()
}

#[test]
#[allow(clippy::too_many_lines)]
fn threshold_misbehaviour_is_slashed_once() {
    // Four validators with nodes and a funded outsider who reports.
    let keys = keys(5);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(24, 4));
    let mut sim = Sim::new(kernel, &genesis, &keys[..4], 0, &at(10_000), 20).unwrap();
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    // Validator 3's partial over a proposal whose anchor root is not the root the chain
    // executed at height 2.
    let fake = Proposal {
        height: 40,
        anchor_height: 2,
        anchor_root: [0x66; 32],
        ..Proposal::default()
    };
    let subject = fake.hash_preimage(&keccak256).to_vec();
    let message = certificate_message_v2(CHAIN_ID, 0, fake.height, &keccak256(&subject));
    let p = partial_of(&sim.nodes[0], &keys[3], 0, &message);
    let evidence = ThresholdEvidence {
        kind: offence::ANCHOR,
        key_set: 0,
        index: p.index,
        signature: p.signature,
        subject,
    };
    let before = record_of(&mut sim.nodes[0], &keys[3]);
    let pot = balance(&mut sim.nodes[0], STAKING_ADDRESS);
    let report = |nonce: u64, evidence: &ThresholdEvidence| {
        action(
            &keys[4],
            nonce,
            0,
            &StakingAction::Report {
                evidence: evidence.to_bytes(),
            },
        )
    };
    // The proposal itself, as subjects were before the hash took a preimage, is none.
    let whole = ThresholdEvidence {
        subject: fake.to_bytes(),
        ..evidence.clone()
    };
    assert_eq!(
        sim.submit(0, &report(0, &whole)),
        Err(SubmitError::Rejected(reason::STAKING_ACTION))
    );
    // Evidence that shows nothing cannot run: validator 3's partial, valid under its
    // share, over the same proposal with the root the chain executed.
    let mut proposal = fake.clone();
    proposal.anchor_root = sim.nodes[0].block_by_number(2).unwrap().unwrap().state_root;
    let subject = proposal.hash_preimage(&keccak256).to_vec();
    let message = certificate_message_v2(CHAIN_ID, 0, proposal.height, &keccak256(&subject));
    let valid = partial_of(&sim.nodes[0], &keys[3], 0, &message);
    let share = &key_set(&sim.nodes[0], 0).unwrap().public_shares.0[valid.index as usize - 1];
    assert!(share_verifies(share, &message, &valid.signature));
    let honest = ThresholdEvidence {
        kind: offence::ANCHOR,
        key_set: 0,
        index: valid.index,
        signature: valid.signature,
        subject,
    };
    assert_eq!(
        sim.submit(0, &report(0, &honest)),
        Err(SubmitError::Rejected(reason::STAKING_ACTION))
    );
    // Reported in a transaction to the staking address, it slashes and jails validator 3.
    let hash = sim.submit(0, &report(0, &evidence)).unwrap();
    assert!(
        sim.run_until(40 * SLOT_MS, |s| s.nodes[0]
            .receipt(&hash)
            .unwrap()
            .is_some())
            .unwrap()
    );
    let receipt = sim.nodes[0].receipt(&hash).unwrap().unwrap();
    assert_eq!(receipt.status, 1);
    assert!(receipt.gas_used > rotation::REPORT_GAS + 21_000);
    let log = &receipt.logs.0[0];
    assert_eq!(
        (log.address, log.topics.0[0], &log.topics.0[1][12..]),
        (STAKING_ADDRESS, event::REPORTED, &address(&keys[3])[..])
    );
    assert_eq!(log.data, [[0u8; 32], [0u8; 32]].concat());
    let after = record_of(&mut sim.nodes[0], &keys[3]);
    assert!(after.jailed);
    assert_eq!(after.stake, before.stake - before.stake / 10);
    // The staking address lost the burned tenth and gained the reward pool:
    // the report's priority fee, `REPORT_GAS` included (spec 15 §10.2).
    let pool = status(&mut sim.nodes[0]).pool;
    assert_eq!(pool, u128::from(receipt.gas_used) * 1_000_000_000);
    assert_eq!(
        balance(&mut sim.nodes[0], STAKING_ADDRESS),
        pot - before.stake / 10 + pool
    );
    assert_eq!(evidence_count(&mut sim.nodes[0]), 1);
    // Once: the same offence cannot be reported again.
    assert_eq!(
        sim.submit(0, &report(1, &evidence)),
        Err(SubmitError::Rejected(reason::STAKING_ACTION))
    );
    // Validator 2 signs a rotation to key set 0 with another group key than the one the
    // chain adopted, and sends it as a rotation share: the nodes see it is evidence,
    // put it in their proposals, and the chain slashes validator 2.
    let wrong = key_set(&sim.nodes[0], 0).unwrap().public_shares.0[0].clone();
    let p = partial_of(
        &sim.nodes[0],
        &keys[2],
        0,
        &rotation_message(CHAIN_ID, 0, &wrong),
    );
    let share = orange_abi::rotation::RotationShare {
        to: 0,
        key: wrong.clone(),
        partials: Seq(partials_of(
            &sim.nodes[0],
            &keys[2],
            0,
            &rotation_message(CHAIN_ID, 0, &wrong),
        )),
    };
    let m = envelope_of(&keys[2], 0, envelope::ROTATION_SHARE, share.to_bytes());
    for i in 0..4 {
        sim.nodes[i]
            .deliver(validator_id(&keys[2]), TOPIC, m.to_bytes())
            .unwrap();
    }
    let slashed = sim
        .run_until(40 * SLOT_MS, |s| {
            record_of(&mut s.nodes[0], &keys[2]).jailed
        })
        .unwrap();
    assert!(slashed);
    assert_eq!(evidence_count(&mut sim.nodes[0]), 2);
    // Neither offence is recorded or punished again, by transaction or in a proposal.
    let rotation_evidence = ThresholdEvidence {
        kind: offence::ROTATION,
        key_set: 0,
        index: p.index,
        signature: p.signature,
        subject: [&0u64.to_be_bytes()[..], &wrong].concat(),
    };
    assert_eq!(
        sim.submit(0, &report(1, &rotation_evidence)),
        Err(SubmitError::Rejected(reason::STAKING_ACTION))
    );
    let epoch = status(&mut sim.nodes[0]).epoch;
    let again = envelope_of(&keys[0], epoch, envelope::EVIDENCE, evidence.to_bytes());
    for i in 0..4 {
        sim.nodes[i]
            .deliver(validator_id(&keys[0]), TOPIC, again.to_bytes())
            .unwrap();
    }
    let height = sim.nodes[0].finalized_height().unwrap();
    assert!(
        sim.run_until(40 * SLOT_MS, |s| s.nodes[0].finalized_height().unwrap()
            >= height + 4)
            .unwrap()
    );
    assert_eq!(evidence_count(&mut sim.nodes[0]), 2);
    assert_eq!(record_of(&mut sim.nodes[0], &keys[3]).stake, after.stake);
    assert_agreement(&sim);
}

/// The gas node `node`'s driver steps have used so far.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn driver_gas(node: &Node) -> u64 {
    let value = node.telemetry().registry().value(
        &orange_metrics::node::KERNEL_GAS,
        &[orange_abi::types::exports::DRIVER_STEP],
    );
    // A sum of gas, held exactly by an f64 below 2^53.
    value.unwrap_or_default() as u64
}

#[test]
fn a_repeated_invalid_partial_costs_its_pairing_once() {
    // Four validators with key set 0 active. Validator 1 sends a finalize vote whose
    // partials, one per share it holds, do not verify, over a proposal node 0 holds whose
    // anchor root is false: each partial looks like evidence until its pairing says
    // otherwise (spec 08 §6a).
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(24, 4));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    // A view ahead of node 0's, in the current epoch, near enough that it keeps the
    // proposal (spec 08 §5), and that no validator reaches in this test.
    let state = sim.nodes[0].simplex_state().unwrap();
    let view = state.view + MAX_VIEWS_AHEAD;
    assert_eq!(view_epoch(view), view_epoch(state.view));
    let proposal = Proposal {
        view,
        height: state.tip_height + 1,
        parent: state.tip_hash,
        timestamp_ms: 1,
        anchor_height: 2,
        anchor_root: [0x66; 32],
        ..Proposal::default()
    };
    let hash = proposal_hash(&keccak256, &proposal);
    let proposer = leader(view, 4);
    let propose = ConsensusMessage::Propose {
        signature: signed(&keys[proposer], KIND_PROPOSE, view, hash),
        proposal: proposal.clone(),
    };
    let node = &mut sim.nodes[0];
    node.deliver(validator_id(&keys[proposer]), TOPIC, propose.to_bytes())
        .unwrap();
    let elsewhere = certificate_message_v2(CHAIN_ID, 0, proposal.height, &[0x77; 32]);
    let partials = partials_of(node, &keys[1], 0, &elsewhere);
    assert_eq!(partials.len(), 4);
    let vote = ConsensusMessage::FinalizeShare {
        view,
        hash,
        signature: signed(&keys[1], KIND_FINALIZE, view, hash),
        partials: Seq(partials),
    };
    let mut cost = || {
        let before = driver_gas(node);
        node.deliver(validator_id(&keys[1]), TOPIC, vote.to_bytes())
            .unwrap();
        driver_gas(node) - before
    };
    // The first copy pays a pairing per partial (100 000 gas each, spec 05
    // §4.3); a copy after it pays none of them.
    let (first, second, third) = (cost(), cost(), cost());
    assert!(first >= second + 4 * 100_000, "{first} {second}");
    assert_eq!(second, third);
    assert_eq!(evidence_count(&mut sim.nodes[0]), 0);
}

#[test]
fn a_finalize_vote_padded_with_partials_costs_no_state_reads_for_them() {
    // Four validators with key set 0 active. Validator 1 sends a finalize vote with its
    // four partials, then the same vote with a thousand partials repeating its own
    // shares: they are dropped before any state is read for them (spec 08 §6a).
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(24, 4));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    let node = &mut sim.nodes[0];
    let state = node.simplex_state().unwrap();
    let view = state.view + MAX_VIEWS_AHEAD;
    assert_eq!(view_epoch(view), view_epoch(state.view));
    let hash = [0x55; 32];
    let message = certificate_message_v2(CHAIN_ID, 0, state.tip_height + 1, &hash);
    let partials = partials_of(node, &keys[1], 0, &message);
    assert_eq!(partials.len(), 4);
    let vote = |partials: Vec<PartialShare>| ConsensusMessage::FinalizeShare {
        view,
        hash,
        signature: signed(&keys[1], KIND_FINALIZE, view, hash),
        partials: Seq(partials),
    };
    let honest = vote(partials.clone());
    let padded = vote(partials.iter().cycle().take(1_000).cloned().collect());
    let mut cost = |m: &ConsensusMessage| {
        let before = driver_gas(node);
        node.deliver(validator_id(&keys[1]), TOPIC, m.to_bytes())
            .unwrap();
        driver_gas(node) - before
    };
    cost(&honest);
    let (honest, padded) = (cost(&honest), cost(&padded));
    // What the padding adds is its decoding, about 1 250 gas a partial, not a key set's
    // record read and decoded per partial, which made it about 45 000.
    assert!(padded < honest + 1_000 * 2_500, "{honest} {padded}");
}

#[test]
fn partials_relayed_by_another_peer_do_not_keep_out_the_voters_own() {
    // Four validators with key set 0 active. Validator 2 relays validator 1's finalize
    // vote ahead of it, with partials that do not verify in place of validator 1's; the
    // vote's signature does not cover them (spec 08 §6a).
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(24, 4));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    let node = &mut sim.nodes[0];
    let state = node.simplex_state().unwrap();
    let view = state.view + MAX_VIEWS_AHEAD;
    assert_eq!(view_epoch(view), view_epoch(state.view));
    let hash = [0x55; 32];
    let height = state.tip_height + 1;
    let genuine = partials_of(
        node,
        &keys[1],
        0,
        &certificate_message_v2(CHAIN_ID, 0, height, &hash),
    );
    let garbage = partials_of(
        node,
        &keys[1],
        0,
        &certificate_message_v2(CHAIN_ID, 0, height, &[0x77; 32]),
    );
    assert_eq!(genuine.len(), 4);
    let vote = |partials: &[PartialShare]| ConsensusMessage::FinalizeShare {
        view,
        hash,
        signature: signed(&keys[1], KIND_FINALIZE, view, hash),
        partials: Seq(partials.to_vec()),
    };
    node.deliver(validator_id(&keys[2]), TOPIC, vote(&garbage).to_bytes())
        .unwrap();
    node.deliver(validator_id(&keys[1]), TOPIC, vote(&genuine).to_bytes())
        .unwrap();
    // The partials kept for the vote are validator 1's own.
    let key = [b"part/".as_slice(), &view.to_le_bytes(), &hash].concat();
    let kept = Seq::<PartialShare>::from_bytes(&node.persisted()[&key]).unwrap();
    assert_eq!(kept.0, genuine);
    // Nor does a voter make others keep what is no signature: validator 3's own
    // partials, the second of them 32 KiB long, are kept up to that one.
    let mut long = partials_of(
        node,
        &keys[3],
        0,
        &certificate_message_v2(CHAIN_ID, 0, height, &hash),
    );
    long[1].signature = vec![7; 1 << 15];
    let own = ConsensusMessage::FinalizeShare {
        view,
        hash,
        signature: signed(&keys[3], KIND_FINALIZE, view, hash),
        partials: Seq(long.clone()),
    };
    node.deliver(validator_id(&keys[3]), TOPIC, own.to_bytes())
        .unwrap();
    let kept = Seq::<PartialShare>::from_bytes(&node.persisted()[&key]).unwrap();
    assert!(kept.0 == [&genuine[..], &long[..1]].concat());
}

#[test]
fn a_repeated_rotation_share_with_many_invalid_partials_costs_one_pairing() {
    // Four validators with key set 0 active. Validator 1 sends a rotation share to a key
    // the chain did not adopt, so its partials look like evidence (spec 15 §6.6), with
    // many partials of its own shares that do not verify.
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(24, 4));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    let node = &mut sim.nodes[0];
    let wrong = key_set(node, 0).unwrap().public_shares.0[0].clone();
    let elsewhere = certificate_message_v2(CHAIN_ID, 0, 1, &[0x77; 32]);
    let partials = partials_of(node, &keys[1], 0, &elsewhere);
    let share = orange_abi::rotation::RotationShare {
        to: 0,
        key: wrong,
        partials: Seq(partials.iter().cycle().take(16).cloned().collect()),
    };
    let m = envelope_of(&keys[1], 0, envelope::ROTATION_SHARE, share.to_bytes());
    let mut cost = || {
        let before = driver_gas(node);
        node.deliver(validator_id(&keys[1]), TOPIC, m.to_bytes())
            .unwrap();
        driver_gas(node) - before
    };
    // The first copy pays one pairing (100 000 gas, spec 05 §4.3), for its first
    // partial; a copy after it pays none.
    let (first, second, third) = (cost(), cost(), cost());
    assert!(first >= second + 100_000, "{first} {second}");
    assert!(first < second + 2 * 100_000, "{first} {second}");
    assert_eq!(second, third);
    assert_eq!(evidence_count(&mut sim.nodes[0]), 0);
}

/// The kinds of the DKG envelopes `node` queued for its peers, drained with
/// the rest of its outbound.
fn dkg_sent(node: &mut Node) -> Vec<u8> {
    node.take_outbound()
        .into_iter()
        .filter_map(|m| match m {
            orange_node::Outbound::Broadcast {
                topic: TOPIC,
                payload,
            } => match ConsensusMessage::from_bytes(&payload).unwrap() {
                ConsensusMessage::Dkg { envelope } => {
                    Some(DkgEnvelope::from_bytes(&envelope).unwrap().kind)
                }
                _ => None,
            },
            _ => None,
        })
        .collect()
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_guarded_node_sends_no_handoff_or_evidence() {
    // Four validators in the blocks between the adoption of key set 1 and the handoff to
    // it. Validator 0 loses its driver's data there and comes back over its chain state,
    // under the signing guard: until it has witnessed a view it signs no DKG envelope, a
    // handoff it could combine and evidence it could report included (spec 08 §7b).
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(24, 4));
    let dir = Scratch::new("node-staking", "guarded-dkg");
    let stores = [StoreConfig::Disk(dir.to_path_buf())];
    let mut sim = Sim::with_stores(kernel, &genesis, &keys, 0, &at(10_000), 20, &stores).unwrap();
    let due = sim
        .run_until(200 * SLOT_MS, |s| key_set(&s.nodes[0], 1).is_some())
        .unwrap();
    assert!(due, "{:?}", sim.finalized_heights().unwrap());
    assert_eq!(status(&mut sim.nodes[0]).active.unwrap().id, 0);
    let now = sim.now_ms;
    drop(sim);
    let config = NodeConfig {
        key: Some(keys[0].clone()),
        store: StoreConfig::Disk(dir.to_path_buf()),
        ..at(now)
    };
    let mut node = Node::open(kernel, &genesis, config).unwrap();
    node.start(None).unwrap();
    let node = &mut node;
    assert!(!node.persisted()[b"simplex/guard".as_slice()].is_empty());
    assert_eq!(dkg_sent(node), Vec::<u8>::new());
    let epoch = status(node).epoch;
    let target = key_set(node, 1).unwrap().key_set[..96].to_vec();
    let share = |node: &Node, i: usize, key: &[u8]| {
        let share = orange_abi::rotation::RotationShare {
            to: 1,
            key: key.to_vec(),
            partials: Seq(partials_of(
                node,
                &keys[i],
                0,
                &rotation_message(CHAIN_ID, 1, key),
            )),
        };
        envelope_of(&keys[i], epoch, envelope::ROTATION_SHARE, share.to_bytes()).to_bytes()
    };
    // The others' rotation shares, enough for the handoff; one to a key the chain did not
    // adopt; and a finalize vote with partials over a false anchor.
    let honest: Vec<Vec<u8>> = (1..4).map(|i| share(node, i, &target)).collect();
    let wrong = key_set(node, 0).unwrap().public_shares.0[0].clone();
    let fraud = share(node, 2, &wrong);
    let state = node.simplex_state().unwrap();
    let view = state.view + 4;
    let proposal = Proposal {
        view,
        height: state.tip_height + 1,
        parent: state.tip_hash,
        timestamp_ms: 1,
        anchor_height: 2,
        anchor_root: [0x66; 32],
        ..Proposal::default()
    };
    let hash = proposal_hash(&keccak256, &proposal);
    let set = set_of(node, epoch).unwrap();
    let proposer = keys
        .iter()
        .find(|k| validator_id(k) == set[leader(view, 4)])
        .unwrap();
    let message = certificate_message_v2(CHAIN_ID, 0, proposal.height, &hash);
    let vote = ConsensusMessage::FinalizeShare {
        view,
        hash,
        signature: signed(&keys[1], KIND_FINALIZE, view, hash),
        partials: Seq(partials_of(node, &keys[1], 0, &message)),
    }
    .to_bytes();
    let propose = ConsensusMessage::Propose {
        signature: signed(proposer, KIND_PROPOSE, view, hash),
        proposal,
    };
    node.deliver(validator_id(proposer), TOPIC, propose.to_bytes())
        .unwrap();
    let hand = |node: &mut Node| {
        for (i, m) in (1..4).zip(&honest) {
            node.deliver(validator_id(&keys[i]), TOPIC, m.clone())
                .unwrap();
        }
        let handoffs = dkg_sent(node);
        for (i, m) in [(2, &fraud), (1, &vote)] {
            node.deliver(validator_id(&keys[i]), TOPIC, m.clone())
                .unwrap();
        }
        (handoffs, dkg_sent(node))
    };
    assert_eq!(hand(node), (vec![], vec![]));
    let tables = node.persisted();
    assert!(!tables.contains_key(b"dkg/evidence".as_slice()));
    assert!(!tables.keys().any(|k| k.starts_with(b"dkg/handoff/")));
    // The shares it was sent it keeps.
    let kept =
        Seq::<orange_abi::rotation::RotationShare>::from_bytes(&tables[b"dkg/shares2".as_slice()])
            .unwrap();
    assert_eq!(kept.0.len(), 12);
    // Once it has witnessed a view it signs all three.
    for key in &keys[1..] {
        let vote = ConsensusMessage::Vote {
            view: state.view,
            hash: [0; 32],
            signature: signed(key, KIND_VOTE, state.view, [0; 32]),
        };
        node.deliver(validator_id(key), TOPIC, vote.to_bytes())
            .unwrap();
    }
    dkg_sent(node);
    assert_eq!(
        hand(node),
        (
            vec![envelope::HANDOFF],
            vec![envelope::EVIDENCE, envelope::EVIDENCE]
        )
    );
}

#[test]
fn checks_that_need_a_pairing_spend_a_block_budget() {
    // A leader puts staking transactions that fail a pairing check into its proposal:
    // they use no gas, but each costs every node a pairing, so they draw on a budget of
    // the block gas limit (spec 15 §3.3). Here the check is register's key check.
    let keys = keys(2);
    let genesis = genesis(&keys, &[0], &[STAKE], &staking(16, 0));
    let mut node = Node::open(kernel_module(), &genesis, at(10_000)).unwrap();
    let bad = |variant: u8| {
        let register = StakingAction::Register {
            dkg_key: vec![0x80 | variant; 48],
        };
        tx_with_gas(
            &keys[1],
            0,
            STAKING_ADDRESS,
            0,
            &register.encode(),
            15_000_000,
        )
    };
    let rekey = |nonce: u64, to: &SigningKey| {
        let register = StakingAction::Register {
            dkg_key: encryption_key(to).to_vec(),
        };
        action(&keys[0], nonce, 0, &register)
    };
    let execute = |node: &mut Node, height: u64, txs: Vec<Vec<u8>>| {
        let header = BlockHeader {
            height,
            timestamp_ms: 10_000 + height * SLOT_MS,
            ..BlockHeader::default()
        };
        node.apply_effect(Effect::ExecuteBlock {
            block: Block {
                header: header.to_bytes(),
                txs: Seq(txs),
                participation: Vec::new(),
            },
        })
        .unwrap();
        // The running sum never reaches committed state.
        assert!(node.state_get(b"stake/pairing_gas").is_none());
    };
    let receipt = |node: &mut Node, raw: &[u8]| node.receipt(&keccak256(raw)).unwrap().unwrap();
    // Half the budget spent on a failing check leaves room for a valid one.
    let first = rekey(0, &keys[1]);
    execute(&mut node, 1, vec![bad(1), first.clone()]);
    assert_eq!(receipt(&mut node, &bad(1)).gas_used, 0);
    assert_eq!(receipt(&mut node, &first).status, 1);
    assert_eq!(
        record_of(&mut node, &keys[0]).dkg_key,
        encryption_key(&keys[1]).to_vec()
    );
    // The whole budget spent: the valid one after it cannot run, and nothing changes.
    let second = rekey(1, &keys[0]);
    execute(&mut node, 2, vec![bad(2), bad(3), second.clone()]);
    let r = receipt(&mut node, &second);
    assert_eq!((r.status, r.gas_used), (0, 0));
    assert_eq!(
        record_of(&mut node, &keys[0]).dkg_key,
        encryption_key(&keys[1]).to_vec()
    );
    // The budget is per block: alone in the next block it runs.
    execute(&mut node, 3, vec![second.clone()]);
    assert_eq!(receipt(&mut node, &second).status, 1);
    assert_eq!(
        record_of(&mut node, &keys[0]).dkg_key,
        encryption_key(&keys[0]).to_vec()
    );
}

/// The newest adopted key set's id in `node`'s chain state.
fn newest_adopted(node: &Node) -> u64 {
    u64::from_bytes(&node.state_get(rotation::keys::ADOPTED).unwrap()).unwrap()
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_key_hands_off_only_once_its_shareholders_sign_and_only_to_the_newest_key() {
    // Four genesis validators hold key 0. Two of them unbond and two newcomers take their
    // seats in epoch 1, then the two leavers stop their nodes.
    let keys = keys(6);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(24, 4));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3, 4, 5], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    for i in [4, 5] {
        let register = StakingAction::Register {
            dkg_key: encryption_key(&keys[i]).to_vec(),
        };
        sim.submit(i, &action(&keys[i], 0, u128::from(STAKE) * GWEI, &register))
            .unwrap();
    }
    for i in [2, 3] {
        let unbond = StakingAction::Unbond {
            amount: u128::from(STAKE) * GWEI,
        };
        sim.submit(i, &action(&keys[i], 0, 0, &unbond)).unwrap();
    }
    let next = sim
        .run_until(160 * SLOT_MS, |s| {
            s.nodes[0].finalized_height().unwrap() >= 25
        })
        .unwrap();
    assert!(next, "{:?}", sim.finalized_heights().unwrap());
    let mut set = set_of(&mut sim.nodes[0], 1).unwrap();
    set.sort_unstable();
    let mut newcomers = ids_of(&[
        keys[0].clone(),
        keys[1].clone(),
        keys[4].clone(),
        keys[5].clone(),
    ]);
    newcomers.sort_unstable();
    assert_eq!(set, newcomers);
    sim.crash(2);
    sim.crash(3);
    // Epochs 1 and 2 each adopt a fresh key among the new set, but only two of key 0's
    // four shareholders are left to sign a handoff, 8 shares below its threshold of 11: key 0
    // stays active, whichever newer key is the target.
    let stalled = sim
        .run_until(400 * SLOT_MS, |s| key_set(&s.nodes[0], 2).is_some())
        .unwrap();
    assert!(stalled, "{:?}", sim.finalized_heights().unwrap());
    let height = sim.nodes[0].finalized_height().unwrap();
    assert!(
        sim.run_until(40 * SLOT_MS, |s| s.nodes[0].finalized_height().unwrap()
            >= height + 4)
            .unwrap()
    );
    assert!(key_set(&sim.nodes[0], 1).is_some());
    assert_eq!(status(&mut sim.nodes[0]).active.unwrap().id, 0);
    assert!(handoff(&mut sim.nodes[0], 0).is_none());
    assert!(newest_adopted(&sim.nodes[0]) >= 2);
    // A handoff from key 0 to key set 1, validly signed by three of its shareholders, is
    // never recorded: key set 1 was superseded before its handoff, and the active key
    // only ever moves to the newest adopted key (spec 15 §6.6).
    let older = key_set(&sim.nodes[0], 1).unwrap();
    let message = rotation_message(CHAIN_ID, 1, &older.key_set[..96]);
    let partials = (0..3)
        .flat_map(|i| partials_of(&sim.nodes[0], &keys[i], 0, &message))
        .collect();
    let combine = KeystoreRequest::Combine {
        key_set: key_set(&sim.nodes[0], 0).unwrap().key_set,
        message: message.clone(),
        partials: Seq(partials),
    };
    let signature = Keystore::default()
        .handle(None, &combine.to_bytes())
        .unwrap();
    let first = key_set(&sim.nodes[0], 0).unwrap();
    let point = orange_bls::Signature::from_bytes(&signature.clone().try_into().unwrap()).unwrap();
    assert!(public_key(&first).verify(&message, &point));
    let certificate = RotationCertificate {
        from: 0,
        to: 1,
        signature,
    };
    let epoch = status(&mut sim.nodes[0]).epoch;
    let m = envelope_of(&keys[0], epoch, envelope::HANDOFF, certificate.to_bytes());
    for i in [0, 1, 4, 5] {
        sim.nodes[i]
            .deliver(validator_id(&keys[0]), TOPIC, m.to_bytes())
            .unwrap();
    }
    let height = sim.nodes[0].finalized_height().unwrap();
    assert!(
        sim.run_until(40 * SLOT_MS, |s| s.nodes[0].finalized_height().unwrap()
            >= height + 4)
            .unwrap()
    );
    assert!(handoff(&mut sim.nodes[0], 0).is_none());
    assert_eq!(status(&mut sim.nodes[0]).active.unwrap().id, 0);
    assert!(height_of(&sim.nodes[0], rotation::keys::ACTIVATED, 1).is_none());
    // The leavers come back and sign: key 0 hands off to the newest adopted key, and key
    // set 1 is never activated.
    sim.revive(2, kernel, &genesis).unwrap();
    sim.revive(3, kernel, &genesis).unwrap();
    let handed = sim
        .run_until(400 * SLOT_MS, |s| handoff(&mut s.nodes[0], 0).is_some())
        .unwrap();
    assert!(handed, "{:?}", sim.finalized_heights().unwrap());
    let h = handoff(&mut sim.nodes[0], 0).unwrap();
    assert!(h.to >= 2, "{h:?}");
    assert_eq!(
        height_of(&sim.nodes[0], rotation::keys::ACTIVATED, h.to),
        Some(h.height)
    );
    assert!(height_of(&sim.nodes[0], rotation::keys::ACTIVATED, 1).is_none());
    assert_eq!(status(&mut sim.nodes[0]).active.unwrap().id, h.to);
    assert_agreement(&sim);
}

/// The heights from `from` to `to` that `node` stored no threshold
/// certificate for.
fn uncertified(node: &Node, from: u64, to: u64) -> Vec<u64> {
    (from..=to)
        .filter(|h| bls_certificate(node, *h).is_none())
        .collect()
}

/// Shares round down (spec 15 §6.8): with stakes of 1.3, 1, 1 and 1 the
/// validators hold 4, 3, 3 and 3 of 13 shares against a threshold of 11, so
/// any three of them finalize a block and only all four certify it. The
/// partials of the fourth arrive once the block is final, and count all the
/// same (spec 08 §6a), at an epoch's last block too.
#[test]
fn partials_that_arrive_after_finalization_still_certify() {
    let keys = keys(4);
    let kernel = kernel_module();
    let weights = [13 * STAKE / 10, STAKE, STAKE, STAKE];
    let genesis = genesis(&keys, &[0, 1, 2, 3], &weights, &staking(24, 4));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    let record = key_set(&sim.nodes[0], 0).unwrap();
    assert_eq!((record.threshold(), record.shareholders.0.len()), (11, 13));
    let from = height_of(&sim.nodes[0], rotation::keys::ACTIVATED, 0).unwrap() + 2;
    let end = from.div_ceil(24) * 24;
    let past = sim
        .run_until(120 * SLOT_MS, |s| {
            s.nodes
                .iter_mut()
                .all(|n| n.finalized_height().unwrap() >= end + 4)
        })
        .unwrap();
    assert!(past, "{:?}", sim.finalized_heights().unwrap());
    // The last votes for the last of these blocks are in.
    sim.advance(5 * sim.latency_ms).unwrap();
    for (i, node) in sim.nodes.iter().enumerate() {
        assert_eq!(uncertified(node, from, end + 3), [0u64; 0], "node {i}");
        for h in from..=end + 3 {
            assert!(verifies(node, &bls_certificate(node, h).unwrap()), "{h}");
        }
    }
    assert_agreement(&sim);
}

/// A node that was down over a handoff and two epoch ends gets a threshold
/// certificate for every block it missed that its peers have one for (spec
/// 08 §7a): also below a batch's end that has none, and under a key set its
/// chain state makes active only within the batch.
#[test]
fn a_node_that_catches_up_gets_the_certificates_it_missed() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(24, 4));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    sim.crash(3);
    let from = sim.nodes[3].finalized_height().unwrap() + 1;
    let on = sim
        .run_until(400 * SLOT_MS, |s| {
            handoff(&mut s.nodes[0], 0).is_some()
                && s.nodes[0].finalized_height().unwrap() >= from + 56
        })
        .unwrap();
    assert!(on, "{:?}", sim.finalized_heights().unwrap());
    let to = sim.nodes[0].finalized_height().unwrap();
    // The first batch ends at a block no peer has a threshold certificate for.
    let top = from + 15;
    assert!(top < 24, "a batch ends at an epoch's last block");
    for i in 0..3 {
        sim.crash(i);
        let (mut tables, state) = (
            sim.nodes[i].persisted(),
            sim.nodes[i].persisted_driver_state.clone(),
        );
        let key = [b"bcert/".as_slice(), &top.to_le_bytes()].concat();
        assert!(tables.remove(&key).is_some());
        // Nor the partials to make it from again.
        tables.retain(|k, _| !k.starts_with(b"part/"));
        sim.revive_with_records(i, kernel, &genesis, tables, state)
            .unwrap();
    }
    sim.revive(3, kernel, &genesis).unwrap();
    let back = sim
        .run_until(80 * SLOT_MS, |s| {
            s.nodes[3].finalized_height().unwrap() >= to + 2
        })
        .unwrap();
    assert!(back, "{:?}", sim.finalized_heights().unwrap());
    let peers: Vec<Vec<u64>> = (0..3)
        .map(|i| uncertified(&sim.nodes[i], from, to))
        .collect();
    let handoff_at = height_of(&sim.nodes[0], rotation::keys::REPLACED, 0).unwrap();
    assert!((from..to).contains(&handoff_at));
    assert!(peers.iter().all(|p| *p == [top]), "{peers:?}");
    let missing = uncertified(&sim.nodes[3], from, to);
    let lost: Vec<u64> = missing
        .into_iter()
        .filter(|h| peers.iter().any(|p| !p.contains(h)))
        .collect();
    assert_eq!(
        lost, [0u64; 0],
        "handoff at {handoff_at}, peers lack {peers:?}"
    );
    for h in from..=to {
        let Some(certificate) = bls_certificate(&sim.nodes[3], h) else {
            continue;
        };
        assert!(verifies(&sim.nodes[3], &certificate));
        // Under the key set its peers' is under: a light client that has not
        // followed the handoff yet can use no other.
        if let Some(theirs) = bls_certificate(&sim.nodes[0], h) {
            assert_eq!(key_id_of(&certificate), key_id_of(&theirs), "block {h}");
        }
    }
    assert_agreement(&sim);
}

/// Validator `key`'s finalize vote for the block `node` finalized at
/// `height`, with `partials` or, without any given, its genuine ones.
fn late_vote(
    node: &Node,
    key: &SigningKey,
    height: u64,
    partials: Option<Vec<PartialShare>>,
) -> Vec<u8> {
    let hash = finalized_hash(node, height);
    let bytes = &node.persisted()[&[b"prop/".as_slice(), &hash].concat()];
    let view = Proposal::from_bytes(bytes).unwrap().view;
    let message = certificate_message_v2(CHAIN_ID, 0, height, &hash);
    ConsensusMessage::FinalizeShare {
        view,
        hash,
        signature: signed(key, KIND_FINALIZE, view, hash),
        partials: Seq(partials.unwrap_or_else(|| partials_of(node, key, 0, &message))),
    }
    .to_bytes()
}

/// Late partials count when their voter delivers them, and one attempt to
/// combine is all a voter can cause per block (spec 08 §6a).
#[test]
fn a_voter_has_its_late_partials_combined_once() {
    // Shares 4, 3, 3 and 3 against a threshold of 11; validator 3 stops once the key is
    // made, so no block gets a certificate until this test sends its votes.
    let keys = keys(4);
    let kernel = kernel_module();
    let weights = [13 * STAKE / 10, STAKE, STAKE, STAKE];
    let genesis = genesis(&keys, &[0, 1, 2, 3], &weights, &staking(24, 4));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    sim.crash(3);
    let past = sim
        .run_until(400 * SLOT_MS, |s| {
            s.nodes[0].finalized_height().unwrap() >= 26
        })
        .unwrap();
    assert!(past, "{:?}", sim.finalized_heights().unwrap());
    sim.advance(5 * sim.latency_ms).unwrap();
    let node = &mut sim.nodes[0];
    let from = height_of(node, rotation::keys::ACTIVATED, 0).unwrap() + 3;
    // Epoch 0's blocks that a quorum for the block itself finalized.
    let own: Vec<u64> = (from..=24)
        .filter(|h| finalize_certificate(node, *h).hash == finalized_hash(node, *h))
        .collect();
    let [relayed, piecemeal, whole] = own[own.len() - 3..] else {
        panic!("{own:?}")
    };
    for h in [relayed, piecemeal, whole] {
        assert_eq!(bls_certificate(node, h), None);
    }
    let (voter, other) = (validator_id(&keys[3]), validator_id(&keys[1]));
    // Epoch 0 is over: another peer's copy of the vote counts for nothing.
    let vote = late_vote(node, &keys[3], relayed, None);
    node.deliver(other, TOPIC, vote.clone()).unwrap();
    assert_eq!(bls_certificate(node, relayed), None);
    node.deliver(voter, TOPIC, vote).unwrap();
    assert!(verifies(node, &bls_certificate(node, relayed).unwrap()));
    // One invalid partial first, then the two genuine ones: with the ten there are
    // they would do, but the voter's attempt is spent.
    let hash = finalized_hash(node, piecemeal);
    let mut parts = partials_of(
        node,
        &keys[3],
        0,
        &certificate_message_v2(CHAIN_ID, 0, piecemeal, &hash),
    );
    assert_eq!(parts.len(), 3);
    let genuine = parts.split_off(1);
    parts[0].signature = genuine[0].signature.clone();
    for partials in [parts, genuine] {
        let vote = late_vote(node, &keys[3], piecemeal, Some(partials));
        node.deliver(voter, TOPIC, vote).unwrap();
        assert_eq!(bls_certificate(node, piecemeal), None);
    }
    // The genuine vote certifies the next block all the same.
    let vote = late_vote(node, &keys[3], whole, None);
    node.deliver(voter, TOPIC, vote).unwrap();
    let certificate = bls_certificate(node, whole).unwrap();
    assert!(verifies(node, &certificate));
    assert_eq!(certificate[17..49], finalized_hash(node, whole));
}

/// A node that got the votes for a block before the block combines their
/// partials once it has synced and executed it (spec 08 §6a).
#[test]
fn a_synced_block_is_certified_by_the_partials_already_held() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(24, 4));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    sim.crash(3);
    let missed = sim.nodes[3].finalized_height().unwrap() + 3;
    let on = sim
        .run_until(80 * SLOT_MS, |s| {
            s.nodes[0].finalized_height().unwrap() >= missed + 2
        })
        .unwrap();
    assert!(on, "{:?}", sim.finalized_heights().unwrap());
    let votes: Vec<Vec<u8>> = (0..3)
        .map(|i| late_vote(&sim.nodes[0], &keys[i], missed, None))
        .collect();
    let hash = finalized_hash(&sim.nodes[0], missed);
    sim.revive(3, kernel, &genesis).unwrap();
    for (i, vote) in votes.into_iter().enumerate() {
        sim.nodes[3]
            .deliver(validator_id(&keys[i]), TOPIC, vote)
            .unwrap();
    }
    assert!(sim.nodes[3].finalized_height().unwrap() < missed);
    // Its peers have no certificate at all for what it missed.
    for i in 0..3 {
        sim.crash(i);
        let mut tables = sim.nodes[i].persisted();
        let state = sim.nodes[i].persisted_driver_state.clone();
        tables.retain(|k, _| !k.starts_with(b"bcert/") && !k.starts_with(b"part/"));
        sim.revive_with_records(i, kernel, &genesis, tables, state)
            .unwrap();
    }
    let back = sim
        .run_until(80 * SLOT_MS, |s| {
            s.nodes[3].finalized_height().unwrap() >= missed
        })
        .unwrap();
    assert!(back, "{:?}", sim.finalized_heights().unwrap());
    let certificate = bls_certificate(&sim.nodes[3], missed).unwrap();
    assert!(verifies(&sim.nodes[3], &certificate));
    assert_eq!(certificate[17..49], hash);
}

#[test]
#[allow(clippy::too_many_lines)]
fn shares_follow_stake_across_an_epoch_transition() {
    // Four validators with equal stake; during epoch 0 validator 0 bonds six times its
    // stake more and validator 1 twice, so epoch 1 weighs 7 : 3 : 1 : 1.
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(24, 4));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    // Key set 0, equal stakes: four shares each of Q = 16, threshold 11, so any three
    // validators sign and no two do.
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    let first = key_set(&sim.nodes[0], 0).unwrap();
    assert_eq!((first.threshold(), first.shareholders.0.len()), (11, 16));
    let run = |node: &Node, id: u64| {
        DkgRun::from_bytes(
            &node
                .state_get(&[skeys::RUN, &id.to_be_bytes()].concat())
                .unwrap(),
        )
        .unwrap()
    };
    let first_run = run(&sim.nodes[0], 0);
    assert_eq!((first_run.threshold, first_run.shares.0), (11, vec![4; 4]));
    for (i, times) in [(0, 6), (1, 2)] {
        let value = u128::from(STAKE) * GWEI * times;
        sim.submit(i, &action(&keys[i], 0, value, &StakingAction::Bond))
            .unwrap();
    }
    // Epoch 1's run deals by the new weights, W = 12: 16·7/12, 16·3/12 and 16/12 rounded
    // down, 9, 4, 1 and 1 of the 15 shares, against the threshold of 11 for Q = 16.
    let rotated = sim
        .run_until(160 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3], 1))
        .unwrap();
    assert!(rotated, "{:?}", sim.finalized_heights().unwrap());
    let r = sim.nodes[0]
        .query(query::STAKING_SET, &1u64.to_bytes())
        .unwrap();
    let weights: Vec<u64> = ValidatorSet::from_bytes(&r.body)
        .unwrap()
        .validators
        .0
        .iter()
        .map(|v| v.weight)
        .collect();
    assert_eq!(weights, [7 * STAKE, 3 * STAKE, STAKE, STAKE]);
    let second_run = run(&sim.nodes[0], 1);
    assert_eq!(
        (second_run.threshold, second_run.shares.0.clone()),
        (11, vec![9, 4, 1, 1])
    );
    let second = key_set(&sim.nodes[0], 1).unwrap();
    let holders: Vec<[u8; 32]> = [(0, 9), (1, 4), (2, 1), (3, 1)]
        .iter()
        .flat_map(|&(i, m)| std::iter::repeat_n(validator_id(&keys[i]), m))
        .collect();
    assert_eq!(second.shareholders.0, holders);
    assert_eq!(second.public_shares.0.len(), 15);
    // Key 0, dealt equally, handed off to the skewed key 1, and certificates follow it.
    let h = handoff(&mut sim.nodes[0], 0).unwrap();
    assert_eq!((h.from, h.to), (0, 1));
    let later = sim.nodes[0].finalized_height().unwrap() + 2;
    assert!(
        sim.run_until(40 * SLOT_MS, |s| bls_certificate(&s.nodes[0], later)
            .is_some())
            .unwrap()
    );
    let cert = bls_certificate(&sim.nodes[0], later).unwrap();
    assert_eq!(key_id_of(&cert), 1);
    assert!(verifies(&sim.nodes[0], &cert));
    // Which validators can sign with key 1: exactly the sets with more than two thirds
    // of epoch 1's stake. Validators 0 and 2 hold exactly two thirds and fall short.
    let message = certificate_message_v2(CHAIN_ID, 1, 99, &[7; 32]);
    let partials: Vec<Vec<PartialShare>> = (0..4)
        .map(|i| partials_of(&sim.nodes[0], &keys[i], 1, &message))
        .collect();
    assert_eq!(
        partials.iter().map(Vec::len).collect::<Vec<_>>(),
        [9, 4, 1, 1]
    );
    for mask in 1u32..16 {
        let members: Vec<usize> = (0..4).filter(|i| mask & (1 << i) != 0).collect();
        let stake: u64 = members.iter().map(|&i| weights[i]).sum();
        let request = KeystoreRequest::Combine {
            key_set: second.key_set.clone(),
            message: message.clone(),
            partials: Seq(members.iter().flat_map(|&i| partials[i].clone()).collect()),
        };
        let signed = Keystore::default()
            .handle(None, &request.to_bytes())
            .is_some();
        assert_eq!(signed, 3 * stake > 2 * 12 * STAKE, "{members:?}");
    }
    // Validator 3, a twelfth of the stake, stops: blocks and certificates go on.
    sim.crash(3);
    let resumed = sim.nodes[0].finalized_height().unwrap() + 3;
    assert!(
        sim.run_until(60 * SLOT_MS, |s| bls_certificate(&s.nodes[0], resumed)
            .is_some())
            .unwrap()
    );
    assert_eq!(evidence_count(&mut sim.nodes[0]), 0);
}

/// Executes the block at `height` with `txs` and the DKG envelopes `dkg` on
/// `node`, which no consensus drives.
fn execute(node: &mut Node, height: u64, txs: Vec<Vec<u8>>, dkg: &[ConsensusMessage]) {
    let envelopes = dkg
        .iter()
        .map(|m| match m {
            ConsensusMessage::Dkg { envelope } => envelope.clone(),
            other => panic!("not an envelope: {other:?}"),
        })
        .collect();
    let header = BlockHeader {
        height,
        timestamp_ms: 10_000 + height * SLOT_MS,
        ..BlockHeader::default()
    };
    let participation = Participation {
        evidence: Seq(vec![]),
        dkg: Seq(envelopes),
    };
    node.apply_effect(Effect::ExecuteBlock {
        block: Block {
            header: header.to_bytes(),
            txs: Seq(txs),
            participation: participation.to_bytes(),
        },
    })
    .unwrap();
}

fn dkg_run(node: &Node, epoch: u64) -> DkgRun {
    let key = [skeys::RUN, &epoch.to_be_bytes()].concat();
    DkgRun::from_bytes(&node.state_get(&key).unwrap()).unwrap()
}

/// What `key`, dealer and recipient `index` of `epoch`'s run, sends once
/// `upto` phases have ended, from the messages `node`'s chain recorded.
fn duty_of(node: &Node, key: &SigningKey, epoch: u64, index: u32, upto: u8) -> Vec<u8> {
    let run = dkg_run(node, epoch);
    let n = u32::try_from(run.dealers.0.len()).unwrap();
    let transcript = (0..upto)
        .flat_map(|phase| (1..=n).filter_map(move |i| dkg_message(node, epoch, phase, i)))
        .collect();
    let as_dealer = upto == 0 || upto == 2;
    let request = KeystoreRequest::WeightedDkg {
        request: DkgRequest {
            key_set: epoch,
            session: run.session,
            threshold: run.threshold,
            dealers: n,
            recipients: run.keys.clone(),
            dealer: if as_dealer { index } else { 0 },
            recipient: if as_dealer { 0 } else { index },
            transcript: Seq(transcript),
            upto,
            ..DkgRequest::default()
        },
        shares: run.shares.clone(),
    };
    let reply = Keystore::default()
        .handle(Some(key), &request.to_bytes())
        .unwrap();
    match DkgReply::from_bytes(&reply).unwrap() {
        DkgReply::Message(m) => m,
        DkgReply::Finished(vote) => vote.to_bytes(),
        DkgReply::Idle => panic!("nothing to send"),
    }
}

/// A DKG message no honest participant sends, longer than the run gives
/// room for, is neither stored nor counted, however often a block carries
/// it, so no participant can end a phase before the others have spoken
/// (spec 15 §6.2); one of the honest shape is, once.
#[test]
#[allow(clippy::too_many_lines)]
fn dkg_messages_no_run_asks_for_are_neither_stored_nor_counted() {
    use orange_bls::dkg::{Complaints, Justification, Message, RevealedShare};
    let keys = keys(4);
    let genesis = genesis(&keys, &[0, 1, 2, 3], &[STAKE; 4], &staking(40, 4));
    let mut node = Node::open(kernel_module(), &genesis, at(10_000)).unwrap();
    let session = dkg_run(&node, 0).session;
    let message = |i: usize, body: Vec<u8>| envelope_of(&keys[i], 0, envelope::MESSAGE, body);
    // Dealer 1's own dealing, padded past what one storage value holds, and
    // padded by a byte.
    let dealing = duty_of(&node, &keys[0], 0, 1, 0);
    let mut long = dealing.clone();
    long.resize(70_000, 0);
    let mut padded = dealing.clone();
    padded.push(0);
    let long = message(0, long);
    let copies = vec![long.clone(), long.clone(), long, message(0, padded)];
    execute(&mut node, 1, vec![], &copies);
    let p = progress(&node, 0);
    assert_eq!((p.phase, p.dealings), (0, 0));
    assert!(dkg_message(&node, 0, 0, 1).is_none());
    // The four dealings, one of them twice.
    let mut dealings: Vec<ConsensusMessage> = (1..=4u32)
        .zip(&keys)
        .map(|(i, k)| duty_of(&node, k, 0, i, 0))
        .zip(0..)
        .map(|(body, i)| message(i, body))
        .collect();
    dealings.push(message(0, dealing.clone()));
    execute(&mut node, 2, vec![], &dealings[3..]);
    let p = progress(&node, 0);
    assert_eq!((p.phase, p.dealings), (0, 2));
    execute(&mut node, 3, vec![], &dealings);
    let p = progress(&node, 0);
    assert_eq!((p.phase, p.dealings), (1, 4));
    assert_eq!(dkg_message(&node, 0, 0, 1), Some(dealing));
    // Complaints that name more dealers than the run has.
    let complaints = |accuser: u32, dealers: Vec<u32>| {
        let body = Message::Complaints(Complaints {
            session,
            accuser,
            dealers,
        });
        message(accuser as usize - 1, body.to_bytes())
    };
    let long = complaints(1, vec![1; 20_000]);
    let copies = [long.clone(), long.clone(), long, complaints(1, vec![2; 5])];
    execute(&mut node, 4, vec![], &copies);
    let p = progress(&node, 0);
    assert_eq!((p.phase, p.complaints, p.accused.0.len()), (1, 0, 0));
    let honest = [
        complaints(1, vec![1, 2, 3, 4]),
        complaints(2, vec![]),
        complaints(3, vec![]),
        complaints(4, vec![]),
    ];
    execute(&mut node, 5, vec![], &honest);
    let p = progress(&node, 0);
    assert_eq!((p.phase, p.complaints), (2, 4));
    assert_eq!(p.accused.0, [1, 2, 3, 4]);
    // A justification that reveals more shares than the key has.
    let shares = |n: usize| {
        let body = Message::Justification(Justification {
            session,
            dealer: 1,
            shares: vec![
                RevealedShare {
                    index: 1,
                    share: [1; 32],
                };
                n
            ],
        });
        message(0, body.to_bytes())
    };
    execute(&mut node, 6, vec![], &[shares(17), shares(3_000)]);
    let p = progress(&node, 0);
    assert_eq!((p.phase, p.justified), (2, 0));
    let honest: Vec<ConsensusMessage> = (1..=4u32)
        .zip(&keys)
        .map(|(i, k)| duty_of(&node, k, 0, i, 2))
        .zip(0..)
        .map(|(body, i)| message(i, body))
        .collect();
    execute(&mut node, 7, vec![], &honest);
    assert_eq!(progress(&node, 0).phase, 3);
    // Confirmations without the run's shape: not one vote is recorded, so
    // each validator's own still counts.
    let vote = duty_of(&node, &keys[0], 0, 1, 3);
    let confirm = |i: usize, body: Vec<u8>| envelope_of(&keys[i], 0, envelope::CONFIRM, body);
    let decoded = KeySetVote::from_bytes(&vote).unwrap();
    let empty = KeySetVote::default();
    let mut swapped = decoded.clone();
    swapped.public_shares.0[0].pop();
    swapped.public_shares.0[1].push(0);
    assert_eq!(swapped.to_bytes().len(), vote.len());
    let junk: Vec<ConsensusMessage> = (0..4)
        .flat_map(|i| {
            [
                confirm(i, empty.to_bytes()),
                confirm(i, swapped.to_bytes()),
                confirm(i, vec![0xFF; vote.len()]),
            ]
        })
        .collect();
    execute(&mut node, 8, vec![], &junk);
    assert!(node.state_scan(skeys::VOTE).is_empty());
    assert!(key_set(&node, 0).is_none());
    let votes: Vec<ConsensusMessage> = (0..3).map(|i| confirm(i, vote.clone())).collect();
    execute(&mut node, 9, vec![], &votes);
    let record = key_set(&node, 0).unwrap();
    assert_eq!(record.key_set, decoded.key_set);
    assert_eq!(record.public_shares, decoded.public_shares);
}

/// The largest set the kernel registers, 256 members with an encryption key
/// each (spec 15 §2): its dealing, its confirmation and its key set are all
/// longer than one storage value (65 536 bytes), and are kept for proposals,
/// recorded and read back all the same (spec 15 §7.1). One
/// member, with three quarters of the stake, speaks; the others are absent,
/// so two phases last to their deadlines.
#[test]
fn a_set_of_256_members_makes_a_key() {
    let keys: Vec<SigningKey> = (0..256u32)
        .map(|i| SigningKey::from_slice(&keccak256(&i.to_be_bytes())).unwrap())
        .collect();
    let members: Vec<usize> = (0..256).collect();
    let mut weights = vec![10; 256];
    weights[0] = 7_690;
    let genesis = genesis(&keys, &members, &weights, &staking(16, 4));
    let mut node = Node::open(kernel_module(), &genesis, at(10_000)).unwrap();
    node.set_backend(orange_host::Backend::Native);
    node.start(None).unwrap();
    let run = dkg_run(&node, 0);
    assert_eq!((run.threshold, run.share_count()), (683, 1_024));
    let mut height = 0;
    for (phase, kind, len) in [
        (0, envelope::MESSAGE, 98_425),
        (1, envelope::MESSAGE, 38),
        (3, envelope::CONFIRM, 164_901),
    ] {
        let body = duty_of(&node, &keys[0], 0, 1, phase);
        assert_eq!(body.len(), len);
        if phase == 0 {
            let dealing = envelope_of(&keys[0], 0, kind, body.clone());
            node.deliver(validator_id(&keys[0]), TOPIC, dealing.to_bytes())
                .unwrap();
            assert_eq!(persisted_entries(&node, b"dkg/pool").len(), 1);
        }
        height += 1;
        let m = envelope_of(&keys[0], 0, kind, body.clone());
        execute(&mut node, height, vec![], &[m]);
        if kind == envelope::MESSAGE {
            assert_eq!(dkg_message(&node, 0, phase, 1), Some(body));
            while progress(&node, 0).phase == phase {
                height += 1;
                execute(&mut node, height, vec![], &[]);
            }
        }
    }
    let record = key_set(&node, 0).unwrap();
    assert!(record.to_bytes().len() > 3 * 65_536);
    assert_eq!(record.threshold(), 683);
    assert_eq!(record.public_shares.0.len(), 1_024);
    assert_eq!(record.shareholders.0.len(), 1_024);
    // The kernel reads it back as the active key set.
    assert_eq!(status(&mut node).active, Some(record));
    // Every entry is one the host takes.
    assert!(node.state_scan(b"").iter().all(|(_, v)| v.len() <= 65_536));
}

/// What the chain cannot record in the next block never enters the pool, so
/// a member of the set cannot take the room of a proposal with it (spec 15
/// §6.2): a confirmation before its phase or without the run's shape, a
/// message ahead of its phase, one longer than any honest one.
#[test]
fn the_pool_takes_only_envelopes_the_next_block_can_record() {
    let keys = keys(5);
    let kernel = kernel_module();
    // The fifth member has no node: the test speaks for it.
    let genesis = genesis(&keys, &[0, 1, 2, 3, 4], &[STAKE; 5], &staking(40, 4));
    let mut sim = Sim::new(kernel, &genesis, &keys[..4], 0, &at(10_000), 20).unwrap();
    let session = dkg_run(&sim.nodes[0], 0).session;
    let body = |phase: u8, len: usize| {
        let mut body = vec![phase];
        body.extend_from_slice(&session);
        body.extend_from_slice(&5u32.to_le_bytes());
        body.resize(len, 0);
        body
    };
    let offer = |sim: &mut Sim, kind: u8, body: Vec<u8>| {
        let m = envelope_of(&keys[4], 0, kind, body);
        for node in &mut sim.nodes {
            node.deliver(validator_id(&keys[4]), TOPIC, m.to_bytes())
                .unwrap();
        }
    };
    let held = |sim: &Sim| {
        let id = validator_id(&keys[4]);
        sim.nodes
            .iter()
            .flat_map(|n| persisted_entries(n, b"dkg/pool"))
            .filter(|e| e[..32] == id)
            .count()
    };
    offer(&mut sim, envelope::CONFIRM, vec![7; 1 << 20]);
    offer(
        &mut sim,
        envelope::CONFIRM,
        KeySetVote::default().to_bytes(),
    );
    offer(&mut sim, envelope::MESSAGE, body(1, 38));
    offer(&mut sim, envelope::MESSAGE, body(2, 38));
    offer(&mut sim, envelope::MESSAGE, body(0, 1 << 20));
    assert_eq!(held(&sim), 0);
    // A dealing it could have sent has its place.
    let dealing = duty_of(&sim.nodes[0], &keys[4], 0, 5, 0);
    offer(&mut sim, envelope::MESSAGE, dealing);
    assert_eq!(held(&sim), 4);
    // In the confirmation phase, a vote that is none has not.
    let confirming = sim
        .run_until(200 * SLOT_MS, |s| {
            progress(&s.nodes[0], 0).phase == 3 && held(s) == 0
        })
        .unwrap();
    assert!(confirming, "{:?}", sim.finalized_heights().unwrap());
    offer(&mut sim, envelope::CONFIRM, vec![7; 1 << 20]);
    offer(
        &mut sim,
        envelope::CONFIRM,
        KeySetVote::default().to_bytes(),
    );
    assert_eq!(held(&sim), 0);
    let done = sim
        .run_until(80 * SLOT_MS, |s| adopted(s, &[0, 1, 2, 3], 0))
        .unwrap();
    assert!(done, "{:?}", sim.finalized_heights().unwrap());
    assert_agreement(&sim);
}

/// A chain that adopted its first key set under a kernel that could not
/// store the record is left with an active key nobody can sign with: the
/// next key set adopted takes its place without a handoff (spec 15 §6.3).
#[test]
fn a_key_set_replaces_an_active_one_whose_record_was_lost() {
    use orange_host::Storage;
    let keys = keys(1);
    let dir = Scratch::new("node-staking", "lost-record");
    let genesis = genesis(&keys, &[0], &[STAKE], &staking(16, 4));
    let config = || NodeConfig {
        key: Some(keys[0].clone()),
        store: StoreConfig::Disk(dir.to_path_buf()),
        ..at(10_000)
    };
    let past = |node: &mut Node, height: u64| {
        while node.finalized_height().unwrap() < height {
            let now = node.now_ms() + SLOT_MS;
            node.tick(now).unwrap();
        }
    };
    let mut node = Node::open(kernel_module(), &genesis, config()).unwrap();
    node.start(None).unwrap();
    past(&mut node, 14);
    assert_eq!(status(&mut node).active.unwrap().id, 0);
    let driver = node.persisted();
    drop(node);
    let mut store = orange_store::DiskStore::open(&dir).unwrap();
    assert!(store.delete(&[skeys::KEY_SET, &0u64.to_be_bytes()].concat()));
    store.flush().unwrap();
    drop(store);
    let config = NodeConfig {
        persisted: driver,
        ..config()
    };
    let mut node = Node::open(kernel_module(), &genesis, config).unwrap();
    node.start(None).unwrap();
    assert!(status(&mut node).active.is_none());
    past(&mut node, 40);
    let active = status(&mut node).active.unwrap();
    assert!(active.id >= 1);
    assert!(handoff(&mut node, 0).is_none());
}

/// Every place among a validator's delegators costs a 64th of the minimum
/// stake for as long as it is taken (spec 15 §10.1).
#[test]
fn a_delegation_holds_at_least_a_place_s_worth_of_stake() {
    let keys = keys(2);
    let staking = StakingParams {
        min_stake: 6_400 * GWEI,
        unbonding_epochs: 1,
        ..staking(4, 0)
    };
    let genesis = genesis(&keys, &[0], &[10_000], &staking);
    let mut node = Node::open(kernel_module(), &genesis, at(10_000)).unwrap();
    let validator = address(&keys[0]);
    let delegate = |nonce: u64, gwei: u128| {
        action(
            &keys[1],
            nonce,
            gwei * GWEI,
            &StakingAction::Delegate { validator },
        )
    };
    let undelegate = |nonce: u64, gwei: u128| {
        action(
            &keys[1],
            nonce,
            0,
            &StakingAction::Undelegate {
                validator,
                amount: gwei * GWEI,
            },
        )
    };
    let refused = |node: &mut Node, raw: &[u8]| {
        assert_eq!(
            node.submit(raw),
            Err(SubmitError::Rejected(reason::STAKING_ACTION))
        );
    };
    let mut height = 0;
    let mut runs = |node: &mut Node, raw: Vec<u8>| {
        height += 1;
        execute(node, height, vec![raw.clone()], &[]);
        assert_eq!(node.receipt(&keccak256(&raw)).unwrap().unwrap().status, 1);
        height
    };
    refused(&mut node, &delegate(0, 1));
    refused(&mut node, &delegate(0, 99));
    runs(&mut node, delegate(0, 100));
    // Any more is welcome, and what is left is nothing or a place's worth.
    runs(&mut node, delegate(1, 1));
    refused(&mut node, &undelegate(2, 2));
    refused(&mut node, &undelegate(2, 102));
    runs(&mut node, undelegate(2, 1));
    let height = runs(&mut node, undelegate(3, 100));
    // While the rest unbonds, the place is not kept with a gwei.
    refused(&mut node, &delegate(4, 1));
    for h in height + 1..=12 {
        execute(&mut node, h, vec![], &[]);
    }
    let withdraw = action(&keys[1], 4, 0, &StakingAction::Withdraw);
    execute(&mut node, 13, vec![withdraw], &[]);
    let r = node.query(query::DELEGATIONS, &address(&keys[1])).unwrap();
    assert_eq!(r.body, [0]);
}

/// An unbonding period longer than there are epochs never ends: the release
/// epoch does not wrap to one already past (spec 15 §3.4).
#[test]
fn an_unbonding_period_past_the_last_epoch_never_ends() {
    let keys = keys(2);
    let staking = StakingParams {
        unbonding_epochs: u64::MAX,
        ..staking(4, 0)
    };
    let genesis = genesis(&keys, &[0], &[STAKE], &staking);
    let mut node = Node::open(kernel_module(), &genesis, at(10_000)).unwrap();
    let validator = address(&keys[0]);
    let delegate = action(
        &keys[1],
        0,
        2 * GWEI,
        &StakingAction::Delegate { validator },
    );
    let undelegate = StakingAction::Undelegate {
        validator,
        amount: GWEI,
    };
    let unbond = StakingAction::Unbond { amount: GWEI };
    let txs = vec![
        delegate,
        action(&keys[1], 1, 0, &undelegate),
        action(&keys[0], 0, 0, &unbond),
    ];
    execute(&mut node, 1, txs, &[]);
    let r = record_of(&mut node, &keys[0]);
    assert_eq!((r.unbonding, r.release_epoch), (GWEI, u64::MAX));
    for (key, nonce) in [(&keys[0], 1), (&keys[1], 2)] {
        assert_eq!(
            node.submit(&action(key, nonce, 0, &StakingAction::Withdraw)),
            Err(SubmitError::Rejected(reason::STAKING_ACTION))
        );
    }
}

/// What `key` makes against itself in `epoch`: a piece of evidence with
/// each share it holds of key set 0, for a partial over `fake`, whose anchor
/// root the chain never had.
fn evidence_against(
    node: &Node,
    key: &SigningKey,
    epoch: u64,
    fake: &Proposal,
) -> Vec<ConsensusMessage> {
    let subject = fake.hash_preimage(&keccak256).to_vec();
    let message = certificate_message_v2(CHAIN_ID, 0, fake.height, &keccak256(&subject));
    partials_of(node, key, 0, &message)
        .into_iter()
        .map(|p| {
            let evidence = ThresholdEvidence {
                kind: offence::ANCHOR,
                key_set: 0,
                index: p.index,
                signature: p.signature,
                subject: subject.clone(),
            };
            envelope_of(key, epoch, envelope::EVIDENCE, evidence.to_bytes())
        })
        .collect()
}

/// How many pieces of evidence `node`'s pool holds.
fn pooled_evidence(node: &Node) -> usize {
    persisted_entries(node, b"dkg/pool")
        .iter()
        .filter(|e| DkgEnvelope::from_bytes(&e[32..]).unwrap().kind == envelope::EVIDENCE)
        .count()
}

/// Evidence holds the hash preimage of the proposal its offender signed
/// (spec 15 §5.1), 192 bytes however long the proposal. A shareholder that
/// signs one of the longest with each of its shares holds up no run (§6.2),
/// though its pieces are as many as a proposal has places for: they take
/// those the run's messages leave.
#[test]
fn evidence_against_a_long_proposal_is_short_and_goes_last() {
    // Validator 0 is a quorum alone and holds every share.
    let keys = keys(5);
    let weights = [STAKE, 1, 1, 1, 1];
    let genesis = genesis(&keys, &[0, 1, 2, 3, 4], &weights, &staking(16, 4));
    let config = NodeConfig {
        key: Some(keys[0].clone()),
        ..at(10_000)
    };
    let mut node = Node::open(kernel_module(), &genesis, config).unwrap();
    node.start(None).unwrap();
    let past = |node: &mut Node, height: u64| {
        while node.block_number().unwrap() < height {
            let now = node.now_ms() + SLOT_MS;
            node.tick(now).unwrap();
        }
    };
    past(&mut node, 16);
    assert!(key_set(&node, 0).is_some());
    // As long as a proposal gets votes at.
    let mut fake = Proposal {
        height: 90,
        anchor_height: 2,
        anchor_root: [0x66; 32],
        ..Proposal::default()
    };
    let room = orange_abi::chain::consensus::MAX_PROPOSAL_BYTES - fake.to_bytes().len() - 3;
    fake.txs = Seq(vec![vec![7; room]]);
    let evidence = evidence_against(&node, &keys[0], 1, &fake);
    assert!(evidence.len() >= 16);
    assert!(evidence.iter().all(|m| m.to_bytes().len() < 400));
    for m in &evidence[..16] {
        node.deliver([9; 32], TOPIC, m.to_bytes()).unwrap();
    }
    assert_eq!(pooled_evidence(&node), 16);
    // The run's messages go out one phase a block all the same.
    past(&mut node, 19);
    assert!(key_set(&node, 1).is_some());
    assert_eq!(pooled_evidence(&node), 0);
    assert!(record_of(&mut node, &keys[0]).jailed);
    // Every record is kept, and one answer holds them all.
    let page = evidence_from(&mut node, 0);
    assert_eq!(page.len(), 16);
    for record in &page {
        assert_eq!(record.subject, fake.hash_preimage(&keccak256));
    }
    assert_eq!(evidence_from(&mut node, 1), page[1..]);
    assert!(evidence_from(&mut node, 16).is_empty());
}

/// The pool keeps at most 16 pieces of evidence, however many shares their
/// offender holds, so that the run's messages always find a place (spec 15
/// §6.2).
#[test]
fn evidence_takes_a_part_of_the_pool() {
    let keys = keys(5);
    let weights = [1_000, 1, 1, 1, 1];
    let genesis = genesis(&keys, &[0, 1, 2, 3, 4], &weights, &staking(40, 4));
    let mut node = Node::open(kernel_module(), &genesis, at(10_000)).unwrap();
    node.start(None).unwrap();
    // The one member with shares makes the key alone.
    assert_eq!(dkg_run(&node, 0).shares.0, [19]);
    for (height, phase) in [(1, 0), (2, 1), (3, 3)] {
        let body = duty_of(&node, &keys[0], 0, 1, phase);
        let kind = if phase == 3 {
            envelope::CONFIRM
        } else {
            envelope::MESSAGE
        };
        let m = envelope_of(&keys[0], 0, kind, body);
        execute(&mut node, height, vec![], &[m]);
    }
    assert!(key_set(&node, 0).is_some());
    let fake = Proposal {
        height: 90,
        anchor_height: 2,
        anchor_root: [0x66; 32],
        ..Proposal::default()
    };
    let evidence = evidence_against(&node, &keys[0], 0, &fake);
    assert_eq!(evidence.len(), 19);
    for m in &evidence {
        node.deliver([9; 32], TOPIC, m.to_bytes()).unwrap();
    }
    assert_eq!(pooled_evidence(&node), 16);
}

/// A finalized block longer than one storage value is in the block log like
/// any other (spec 22 §5): a node whose tables miss it, all of it or its
/// finalized head alone, takes it from there, and the log drops all its
/// pieces with it.
#[test]
fn a_long_block_is_logged_in_pieces() {
    let keys = keys(1);
    let dir = Scratch::new("node-staking", "long-block");
    let genesis = genesis(&keys, &[0], &[STAKE], &staking(0, 0));
    let config = || NodeConfig {
        key: Some(keys[0].clone()),
        store: StoreConfig::Disk(dir.to_path_buf()),
        ..at(10_000)
    };
    let past = |node: &mut Node, height: u64| {
        while node.finalized_height().unwrap() < height {
            let now = node.now_ms() + SLOT_MS;
            node.tick(now).unwrap();
        }
    };
    let mut node = Node::open(kernel_module(), &genesis, config()).unwrap();
    node.start(None).unwrap();
    past(&mut node, 3);
    let (state, tables) = (node.persisted_driver_state.clone(), node.persisted());
    let long = tx_with_gas(&keys[0], 0, [5; 20], 0, &vec![0; 100_000], 4_000_000);
    node.submit(&long).unwrap();
    while node.receipt(&keccak256(&long)).unwrap().is_none() {
        let now = node.now_ms() + SLOT_MS;
        node.tick(now).unwrap();
    }
    let height = node.block_number().unwrap();
    let logged = |node: &Node| node.state_scan(b"local/log/prop/").len() as u64;
    assert_eq!(logged(&node), height + 1);
    let at = |prefix: &[u8]| [prefix, &height.to_le_bytes()[..]].concat();
    let head = node.persisted()[&at(b"final/")].clone();
    let proposal = [b"prop/".as_slice(), &head].concat();
    let long_block = node.persisted()[&proposal].clone();
    assert!(long_block.len() > 65_536);
    // Its driver store lost the head the state names, or everything since
    // before the block.
    let mut headless = node.persisted();
    for key in [&proposal, &at(b"final/"), &at(b"cert/")] {
        assert!(headless.remove(key).is_some());
    }
    let lost = [
        (node.persisted_driver_state.clone(), headless),
        (state, tables),
    ];
    drop(node);
    for (state, persisted) in lost {
        let config = NodeConfig {
            persisted,
            ..config()
        };
        let mut node = Node::open(kernel_module(), &genesis, config).unwrap();
        node.start(state).unwrap();
        assert_eq!(node.persisted().get(&proposal), Some(&long_block));
        assert_eq!(node.persisted().get(&at(b"final/")), Some(&head));
    }
    let mut node = Node::open(kernel_module(), &genesis, config()).unwrap();
    node.start(None).unwrap();
    past(&mut node, height + 70);
    assert_eq!(logged(&node), 64);
}
