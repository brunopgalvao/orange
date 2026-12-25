//! Several validators running the Simplex driver over the simulated network:
//! agreement on finalized blocks, liveness through a crashed leader, an
//! observer that follows without a key, gossip of a transaction to the
//! leader that includes it, validators that drifted into different views
//! meeting again, and equivocation evidence from detection to chain state.

use k256::ecdsa::SigningKey;
use orange_abi::chain::consensus::{
    KIND_FETCH, KIND_FINALIZE, KIND_PROPOSE, KIND_VOTE, MAX_DRIFT_MS, MAX_EVIDENCE,
    MAX_PROPOSAL_BYTES, MAX_VIEWS_AHEAD, TOPIC, leader, quorum, signing_preimage,
};
use orange_abi::chain::{
    AheadSigned, Allocation, Certificate, ConsensusMessage, Evidence, GenesisParams, Proposal,
    Signature, SignedHash, SignedVote, SimplexState, SyncResponse, keys, proposal_hash,
};
use orange_abi::codec::Seq;
use orange_abi::types::Genesis;
use orange_abi::{Decode, Encode};
use orange_host::hash::keccak256;
use orange_node::{Node, Outbound, Sim, validator_id};
use orange_rlp::{encode_bytes, encode_list, encode_uint};

const KERNEL: &[u8] = include_bytes!("fixtures/kernel.elf");
const CHAIN_ID: u64 = 1337;
const SLOT_MS: u64 = 400;
const ETHER: u128 = 1_000_000_000_000_000_000;

/// The kernel module, recompiled once for every test in this file.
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

fn at(now_ms: u64) -> orange_node::NodeConfig {
    orange_node::NodeConfig {
        now_ms,
        ..orange_node::NodeConfig::default()
    }
}

fn keys(n: u8) -> Vec<SigningKey> {
    (1..=n)
        .map(|i| SigningKey::from_slice(&[0x10 + i; 32]).unwrap())
        .collect()
}

fn address(key: &SigningKey) -> [u8; 20] {
    let point = key.verifying_key().to_encoded_point(false);
    let digest = keccak256(&point.as_bytes()[1..]);
    let mut address = [0u8; 20];
    address.copy_from_slice(&digest[12..]);
    address
}

fn genesis(keys: &[SigningKey], funded: [u8; 20]) -> Genesis {
    let params = GenesisParams {
        slot_ms: SLOT_MS,
        max_txs: 8,
        allocations: Seq(vec![Allocation {
            address: funded,
            balance: 100 * ETHER,
            ..Allocation::default()
        }]),
        ..GenesisParams::default()
    };
    Genesis {
        chain_id: CHAIN_ID,
        fee_schedule: vec![],
        modules: Seq(vec![]),
        params: params.to_bytes(),
        validators: Sim::validator_set(keys).to_bytes(),
    }
}

fn transfer(key: &SigningKey, nonce: u64, to: [u8; 20], value: u128) -> Vec<u8> {
    let fields = |out: &mut Vec<u8>| {
        encode_uint(u128::from(nonce), out);
        encode_uint(1_000_000_000, out);
        encode_uint(21_000, out);
        encode_bytes(&to, out);
        encode_uint(value, out);
        encode_bytes(&[], out);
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

/// Every live node's executed block hashes agree prefix-wise.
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
fn four_validators_finalize_and_agree() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 1, &at(10_000), 30).unwrap();
    assert_eq!(quorum(4), 3);
    let reached = sim
        .run_until(20 * SLOT_MS, |s| {
            s.nodes.iter().all(|n| n.finalized.len() >= 5)
        })
        .unwrap();
    assert!(reached, "{:?}", sim.finalized_heights().unwrap());
    assert_agreement(&sim, &[0, 1, 2, 3, 4]);
    // Blocks arrive about one slot apart, each with a finalize certificate of at least a quorum.
    let observer = &mut sim.nodes[4];
    let h1 = observer.block_by_number(1).unwrap().unwrap();
    let h2 = observer.block_by_number(2).unwrap().unwrap();
    assert!(h2.timestamp_ms >= h1.timestamp_ms + SLOT_MS);
    assert!(h2.timestamp_ms < h1.timestamp_ms + 2 * SLOT_MS);
    assert!(observer.validator_id().is_none());
    assert_eq!(
        observer.finalized_height().unwrap(),
        observer.finalized.len() as u64
    );
    assert_eq!(
        sim.nodes[0].validator_id(),
        Some(orange_node::validator_id(&keys[0]))
    );
    assert!(sim.delivered > 0);
    // Leaders rotate: the first four blocks come from four different views in order.
    assert_eq!(leader(1, 4), 0);
    assert_eq!(leader(5, 4), 0);
    // A finalize certificate is attached to every finalized block.
    let state = sim.nodes[1].persisted();
    let cert_key = {
        let mut k = b"cert/".to_vec();
        k.extend_from_slice(&1u64.to_le_bytes());
        k
    };
    let cert = <Certificate as orange_abi::Decode>::from_bytes(&state[&cert_key]).unwrap();
    assert!(cert.votes.0.len() >= 3);
    assert_eq!(cert.kind, orange_abi::chain::consensus::KIND_FINALIZE);
}

#[test]
fn a_crashed_leader_is_skipped_by_timeout() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    // Let the chain start, then take down the leader of the upcoming views.
    assert!(
        sim.run_until(10 * SLOT_MS, |s| s.nodes[1].finalized.len() >= 2)
            .unwrap()
    );
    sim.crash(0);
    let before = sim.nodes[1].finalized.len();
    let reached = sim
        .run_until(40 * SLOT_MS, |s| {
            [1, 2, 3]
                .iter()
                .all(|&i| s.nodes[i].finalized.len() >= before + 6)
        })
        .unwrap();
    assert!(reached, "{:?}", sim.finalized_heights().unwrap());
    assert_agreement(&sim, &[1, 2, 3]);
    // Node 0 saw nothing while down.
    assert_eq!(
        sim.nodes[0].finalized.len(),
        before.min(sim.nodes[0].finalized.len())
    );
}

#[test]
fn gossiped_transaction_is_included() {
    let keys = keys(3);
    let kernel = kernel_module();
    let funded = SigningKey::from_slice(&[1u8; 32]).unwrap();
    let genesis = genesis(&keys, address(&funded));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(1_000), 25).unwrap();
    let to = address(&keys[2]);
    let raw = transfer(&funded, 0, to, ETHER);
    let hash = sim.submit(2, &raw).unwrap();
    let included = sim
        .run_until(12 * SLOT_MS, |s| {
            s.nodes
                .iter_mut()
                .all(|n| n.receipt(&hash).unwrap().is_some())
        })
        .unwrap();
    assert!(included, "{:?}", sim.finalized_heights().unwrap());
    for node in &mut sim.nodes {
        assert_eq!(node.account(&to).unwrap().balance, ETHER);
        assert!(node.mempool().is_empty());
    }
    assert_agreement(&sim, &[0, 1, 2]);
    // Gossip is idempotent: re-submitting the same transaction anywhere is rejected (nonce used).
    assert!(sim.submit(0, &raw).is_err());
}

#[test]
fn restarted_validator_rejoins() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    assert!(
        sim.run_until(10 * SLOT_MS, |s| s.nodes[3].finalized.len() >= 2)
            .unwrap()
    );
    sim.crash(3);
    assert!(
        sim.run_until(10 * SLOT_MS, |s| s.nodes[0].finalized.len() >= 5)
            .unwrap()
    );
    sim.revive(3, kernel, &genesis).unwrap();
    // The revived node syncs the blocks it missed and then follows the chain again.
    let before = sim.nodes[0].finalized.len();
    let caught_up = sim
        .run_until(20 * SLOT_MS, |s| {
            s.nodes[0].finalized.len() >= before + 4
                && s.nodes[3].finalized_height().unwrap() + 1
                    >= s.nodes[0].finalized_height().unwrap()
        })
        .unwrap();
    assert!(caught_up, "{:?}", sim.finalized_heights().unwrap());
    assert_agreement(&sim, &[0, 1, 2, 3]);
    assert!(sim.nodes[3].validator_id().is_some());
}

#[test]
fn simulator_delivery_rules() {
    use orange_abi::types::Effect;
    let keys = keys(4);
    let kernel = kernel_module();
    let funded = SigningKey::from_slice(&[1u8; 32]).unwrap();
    let genesis = genesis(&keys, address(&funded));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(1_000), 10).unwrap();
    // A node that cannot afford its first driver step fails to start.
    let starved = orange_node::NodeConfig {
        kernel_gas: 1,
        ..at(1_000)
    };
    assert!(matches!(
        Sim::new(kernel, &genesis, &keys, 0, &starved, 10),
        Err(orange_node::NodeError::Kernel {
            export: "kernel_driver_step",
            ..
        })
    ));
    // A predicate that never holds reports false once the time is up.
    assert!(!sim.run_until(50, |_| false).unwrap());
    assert_eq!(sim.finalized_heights().unwrap(), vec![0, 0, 0, 0]);
    // Point-to-point delivery reaches the named peer; other effects are not transported.
    let peer = sim.nodes[1].validator_id().unwrap();
    for effect in [
        Effect::Send {
            peer,
            topic: 99,
            payload: vec![1],
        },
        Effect::Send {
            peer: [0xCC; 32],
            topic: 99,
            payload: vec![2],
        },
        Effect::Disseminate {
            blob_id: [1; 32],
            payload: vec![],
        },
        Effect::Request {
            peer,
            request_id: 1,
            payload: vec![],
        },
        Effect::Respond {
            request_id: 1,
            payload: vec![],
        },
        Effect::PeerScore { peer, delta: 1 },
    ] {
        sim.nodes[0].apply_effect(effect).unwrap();
    }
    let delivered = sim.delivered;
    sim.advance(20).unwrap();
    assert_eq!(
        sim.delivered,
        delivered + 2,
        "the Send and the Request to a known peer"
    );
    // Gossip to a crashed node is dropped; the other three still include the transaction.
    sim.crash(3);
    let raw = transfer(&funded, 0, address(&keys[1]), ETHER);
    let hash = sim.submit(0, &raw).unwrap();
    assert!(
        sim.run_until(12 * SLOT_MS, |s| s.nodes[1]
            .receipt(&hash)
            .unwrap()
            .is_some())
            .unwrap()
    );
    assert!(sim.nodes[3].mempool().is_empty());
    assert_eq!(sim.nodes[3].finalized.len(), 0);
}

#[test]
fn simulator_surfaces_node_errors() {
    use orange_abi::types::Effect;
    use orange_node::NodeError;
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    // A kernel that does not load fails the network at open.
    assert!(matches!(
        Sim::new(b"not a module", &genesis, &keys, 0, &at(1_000), 10),
        Err(NodeError::Load(_))
    ));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(1_000), 10).unwrap();
    // Reviving with a bad kernel fails.
    sim.crash(3);
    assert!(matches!(
        sim.revive(3, b"not a module", &genesis),
        Err(NodeError::Load(_))
    ));
    sim.revive(3, kernel, &genesis).unwrap();
    let peer = sim.nodes[1].validator_id().unwrap();
    let send = || Effect::Send {
        peer,
        topic: 99,
        payload: vec![],
    };
    // A delivery the starved receiver cannot process.
    sim.nodes[0].apply_effect(send()).unwrap();
    sim.advance(10).unwrap();
    sim.nodes[1].kernel_gas = 0;
    assert!(matches!(sim.advance(20), Err(NodeError::Kernel { .. })));
    // A timer that comes due as a message arrives.
    sim.nodes[1].kernel_gas = orange_node::node::KERNEL_GAS;
    sim.nodes[0].apply_effect(send()).unwrap();
    sim.advance(10).unwrap();
    sim.nodes[1].kernel_gas = 0;
    let now = sim.now_ms;
    sim.nodes[1]
        .apply_effect(Effect::SetTimer {
            timer_id: 999,
            deadline_ms: now,
        })
        .unwrap();
    assert!(matches!(sim.advance(20), Err(NodeError::Kernel { .. })));
    // A starved node fails the per-step tick, and run_until reports it.
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(1_000), 10).unwrap();
    for node in &mut sim.nodes {
        node.kernel_gas = 0;
    }
    assert!(sim.run_until(10 * SLOT_MS, |_| false).is_err());
}

#[test]
fn a_node_offline_since_genesis_syncs_everything() {
    let keys = keys(4);
    let kernel = kernel_module();
    let funded = SigningKey::from_slice(&[1u8; 32]).unwrap();
    let genesis = genesis(&keys, address(&funded));
    let mut sim = Sim::new(kernel, &genesis, &keys, 1, &at(1_000), 10).unwrap();
    sim.crash(4);
    // A transfer lands while the observer is away, so syncing must replay state, not just headers.
    let to = address(&keys[3]);
    let hash = sim.submit(0, &transfer(&funded, 0, to, ETHER)).unwrap();
    assert!(
        sim.run_until(60 * SLOT_MS, |s| s.nodes[0].finalized.len() >= 40)
            .unwrap()
    );
    sim.revive(4, kernel, &genesis).unwrap();
    // More than one sync batch behind: the observer asks again until level.
    let synced = sim
        .run_until(20 * SLOT_MS, |s| {
            s.nodes[4].finalized_height().unwrap() + 1 >= s.nodes[0].finalized_height().unwrap()
        })
        .unwrap();
    assert!(synced, "{:?}", sim.finalized_heights().unwrap());
    assert_agreement(&sim, &[0, 1, 2, 3, 4]);
    let observer = &mut sim.nodes[4];
    assert!(observer.receipt(&hash).unwrap().is_some());
    assert_eq!(observer.account(&to).unwrap().balance, ETHER);
}

/// `kind(view, hash)` signed with `key`, as a validator would.
fn signed(key: &SigningKey, kind: u8, view: u64, hash: [u8; 32]) -> SignedHash {
    let digest = keccak256(&signing_preimage(kind, CHAIN_ID, view, &hash));
    SignedHash {
        hash,
        signature: Signature(orange_node::sign_recoverable(key, &digest).unwrap()),
    }
}

fn vote(key: &SigningKey, view: u64, hash: [u8; 32]) -> Vec<u8> {
    let signature = signed(key, KIND_VOTE, view, hash).signature;
    ConsensusMessage::Vote {
        view,
        hash,
        signature,
    }
    .to_bytes()
}

fn finalize(key: &SigningKey, view: u64, hash: [u8; 32]) -> Vec<u8> {
    let signature = signed(key, KIND_FINALIZE, view, hash).signature;
    ConsensusMessage::Finalize {
        view,
        hash,
        signature,
    }
    .to_bytes()
}

fn propose(key: &SigningKey, proposal: Proposal) -> Vec<u8> {
    let hash = proposal_hash(&keccak256, &proposal);
    let signature = signed(key, KIND_PROPOSE, proposal.view, hash).signature;
    ConsensusMessage::Propose {
        proposal,
        signature,
    }
    .to_bytes()
}

/// The driver state node `i` last persisted.
fn simplex(sim: &Sim, i: usize) -> SimplexState {
    sim.nodes[i].simplex_state().unwrap()
}

fn views(sim: &Sim) -> Vec<u64> {
    (0..sim.nodes.len()).map(|i| simplex(sim, i).view).collect()
}

/// Runs a new chain's validators past its first view: each starts without a
/// signing record and times view 1 out at once, and their timeout votes
/// move them all into view 2 with nothing signed but those, and with
/// nothing proposed yet (spec 08 §7b).
fn past_genesis(sim: &mut Sim) {
    assert!(
        sim.run_until(SLOT_MS / 2, |s| views(s).iter().all(|v| *v == 2))
            .unwrap()
    );
    for i in 0..sim.nodes.len() {
        let s = simplex(sim, i);
        assert!(
            (s.tip_height, s.voted, s.timed_out) == (0, false, false),
            "{s:?}"
        );
    }
}

/// Consensus messages `node` queued for `peer` alone, drained with the rest of its outbound.
fn sends(node: &mut Node, peer: &[u8; 32]) -> Vec<ConsensusMessage> {
    node.take_outbound()
        .into_iter()
        .filter_map(|m| match m {
            Outbound::Send {
                peer: to,
                topic: TOPIC,
                payload,
            } if to == *peer => Some(ConsensusMessage::from_bytes(&payload).unwrap()),
            _ => None,
        })
        .collect()
}

/// The proposal `node` holds as notarized in `view`, if any.
fn notarized_in(node: &Node, view: u64) -> Option<Proposal> {
    let persisted = node.persisted();
    let mut notar = b"notar/".to_vec();
    notar.extend_from_slice(&view.to_le_bytes());
    let mut prop = b"prop/".to_vec();
    prop.extend_from_slice(persisted.get(&notar)?);
    Some(Proposal::from_bytes(persisted.get(&prop)?).unwrap())
}

/// Whether `node` stores a proposal under `hash`.
fn holds_proposal(node: &Node, hash: &[u8; 32]) -> bool {
    let mut k = b"prop/".to_vec();
    k.extend_from_slice(hash);
    node.persisted().contains_key(&k)
}

/// The evidence `node` found that it still means to put in its proposals.
fn pending_evidence(node: &Node) -> Vec<Evidence> {
    node.persisted()
        .get(b"simplex/evidence".as_slice())
        .map(|b| Seq::<Evidence>::from_bytes(b).unwrap().0)
        .unwrap_or_default()
}

fn equivocations(node: &Node) -> usize {
    node.metrics
        .iter()
        .filter(|(name, value)| name == b"equivocations" && *value == 1)
        .count()
}

#[test]
fn validators_stuck_in_different_views_converge() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    // Validator 3 is down from the start and stays in view 1; the other three make progress.
    sim.crash(3);
    assert!(
        sim.run_until(40 * SLOT_MS, |s| s.nodes[0].finalized.len() >= 6)
            .unwrap()
    );
    // Validator 2 goes down too: 0 and 1 are no quorum and keep timing out alone.
    sim.crash(2);
    sim.advance(20 * SLOT_MS).unwrap();
    let stuck = simplex(&sim, 0).view;
    assert!(stuck >= 7, "{stuck}");
    assert_eq!(simplex(&sim, 1).view, stuck);
    assert!(simplex(&sim, 0).timed_out && simplex(&sim, 1).timed_out);
    // Validator 2 comes back reinstalled from scratch, 3 with what it had: both in view 1,
    // where no quorum will ever form again unless the views meet.
    sim.revive_from_scratch(2, kernel, &genesis).unwrap();
    sim.revive(3, kernel, &genesis).unwrap();
    assert_eq!((simplex(&sim, 2).view, simplex(&sim, 3).view), (1, 1));
    let height = sim.nodes[0].finalized_height().unwrap();
    let converged = sim
        .run_until(60 * SLOT_MS, |s| {
            s.finalized_heights()
                .unwrap()
                .iter()
                .all(|h| *h >= height + 3)
        })
        .unwrap();
    assert!(
        converged,
        "{:?} in views {:?}",
        sim.finalized_heights().unwrap(),
        views(&sim)
    );
    assert_agreement(&sim, &[0, 1, 2, 3]);
    let views = views(&sim);
    assert!(
        views.iter().max().unwrap() - views.iter().min().unwrap() <= 1,
        "{views:?}"
    );
    assert!(sim.nodes.iter().all(|n| equivocations(n) == 0));
}

#[test]
fn validators_started_at_different_times_converge() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    for i in 1..4 {
        sim.crash(i);
    }
    // Each validator comes up some slots after the previous one; the first has timed
    // out alone several times before a quorum exists, and every vote it sent is lost.
    for (i, slots) in [(1, 4), (2, 7), (3, 13)] {
        sim.advance(slots * SLOT_MS).unwrap();
        sim.revive(i, kernel, &genesis).unwrap();
    }
    let reached = sim
        .run_until(60 * SLOT_MS, |s| {
            s.finalized_heights().unwrap().iter().all(|h| *h >= 4)
        })
        .unwrap();
    assert!(
        reached,
        "{:?} in views {:?}",
        sim.finalized_heights().unwrap(),
        views(&sim)
    );
    assert_agreement(&sim, &[0, 1, 2, 3]);
}

#[test]
fn a_laggard_is_answered_once_per_view() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    // Run until validator 3 has led a view that node 0 notarized.
    let led_by_3 = |s: &Sim| {
        (1..simplex(s, 0).view)
            .find(|&w| leader(w, 4) == 3 && notarized_in(&s.nodes[0], w).is_some())
    };
    assert!(
        sim.run_until(20 * SLOT_MS, |s| s
            .nodes
            .iter()
            .all(|n| n.finalized.len() >= 3)
            && led_by_3(s).is_some())
            .unwrap()
    );
    let view = simplex(&sim, 0).view;
    // A timeout vote for view 1 says its sender is stuck there. Node 0 answers with the
    // certificate that brought it into its view: here the quorum of the previous view, with
    // the proposal. It has finalized that proposal, so it sends the finalize votes, which
    // the laggard may have missed too (spec 08 §5a).
    let laggard = validator_id(&keys[1]);
    let stale = vote(&keys[1], 1, [0; 32]);
    sim.nodes[0].deliver(laggard, TOPIC, stale.clone()).unwrap();
    let sent = sends(&mut sim.nodes[0], &laggard);
    assert_eq!(
        sent.len(),
        1,
        "the entry certificate is the tip's: {sent:?}"
    );
    let ConsensusMessage::Certificate {
        certificate,
        proposal,
    } = &sent[0]
    else {
        panic!("{sent:?}")
    };
    assert_eq!(
        (certificate.kind, certificate.view),
        (KIND_FINALIZE, view - 1)
    );
    assert_ne!(certificate.hash, [0; 32]);
    assert!(certificate.votes.0.len() >= quorum(4));
    assert_eq!(
        proposal_hash(&keccak256, proposal.as_ref().unwrap()),
        certificate.hash
    );
    // The same peer gets nothing more in this view, whatever stale message it sends.
    sim.nodes[0].deliver(laggard, TOPIC, stale).unwrap();
    sim.nodes[0]
        .deliver(laggard, TOPIC, vote(&keys[1], 2, [0; 32]))
        .unwrap();
    assert!(sends(&mut sim.nodes[0], &laggard).is_empty());
    // Another peer is answered on its own account.
    let other = validator_id(&keys[2]);
    sim.nodes[0]
        .deliver(other, TOPIC, vote(&keys[2], 1, [0; 32]))
        .unwrap();
    assert_eq!(sends(&mut sim.nodes[0], &other).len(), 1);
    // A stale vote that does not verify, and the routine late vote for the proposal node 0
    // just notarized, are not answered.
    let third = validator_id(&keys[3]);
    let forged = ConsensusMessage::Vote {
        view: 1,
        hash: [0; 32],
        signature: Signature([7; 65]),
    };
    sim.nodes[0]
        .deliver(third, TOPIC, forged.to_bytes())
        .unwrap();
    sim.nodes[0]
        .deliver(third, TOPIC, vote(&keys[3], view - 1, certificate.hash))
        .unwrap();
    assert!(sends(&mut sim.nodes[0], &third).is_empty());
    // A stale message is answered only when its signer delivers it: an old vote or
    // proposal replayed under other peer ids draws nothing, however many ids replay it.
    let led = led_by_3(&sim).unwrap();
    let late = notarized_in(&sim.nodes[0], led).unwrap();
    for sybil in 0..20u8 {
        let id = [0xA0 + sybil; 32];
        sim.nodes[0]
            .deliver(id, TOPIC, vote(&keys[1], 1, [0; 32]))
            .unwrap();
        sim.nodes[0]
            .deliver(id, TOPIC, propose(&keys[3], late.clone()))
            .unwrap();
        assert!(sends(&mut sim.nodes[0], &id).is_empty(), "sybil {sybil}");
    }
    sim.nodes[0]
        .deliver(third, TOPIC, vote(&keys[1], 1, [0; 32]))
        .unwrap();
    assert!(sends(&mut sim.nodes[0], &third).is_empty());
    // A late proposal from the leader that made it is a stale message like any other.
    sim.nodes[0]
        .deliver(third, TOPIC, propose(&keys[3], late))
        .unwrap();
    assert_eq!(sends(&mut sim.nodes[0], &third).len(), 1);
    assert_eq!(equivocations(&sim.nodes[0]), 0);
    // In a later view the first laggard is answered again.
    assert!(
        sim.run_until(10 * SLOT_MS, |s| simplex(s, 0).view > view)
            .unwrap()
    );
    sim.nodes[0]
        .deliver(laggard, TOPIC, vote(&keys[1], 1, [0; 32]))
        .unwrap();
    assert_eq!(sends(&mut sim.nodes[0], &laggard).len(), 1);
    assert_agreement(&sim, &[0, 1, 2, 3]);
}

#[test]
fn a_skipped_view_forwards_the_tip_with_the_timeout_certificate() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    // With validator 3 down, every fourth view times out; stop right after one did.
    sim.crash(3);
    assert!(
        sim.run_until(40 * SLOT_MS, |s| {
            let v = simplex(s, 0).view;
            v > 8 && leader(v - 1, 4) == 3 && !simplex(s, 0).timed_out
        })
        .unwrap()
    );
    let view = simplex(&sim, 0).view;
    let laggard = validator_id(&keys[3]);
    sim.nodes[0]
        .deliver(laggard, TOPIC, vote(&keys[3], 1, [0; 32]))
        .unwrap();
    let sent = sends(&mut sim.nodes[0], &laggard);
    // First the tip's certificate with its proposal, then the timeout certificate.
    assert_eq!(sent.len(), 2, "{sent:?}");
    let ConsensusMessage::Certificate {
        certificate: tip,
        proposal: Some(proposal),
    } = &sent[0]
    else {
        panic!("{sent:?}")
    };
    assert_eq!(tip.hash, simplex(&sim, 0).tip_hash);
    assert_eq!(proposal_hash(&keccak256, proposal), tip.hash);
    let ConsensusMessage::Certificate {
        certificate: skip,
        proposal: None,
    } = &sent[1]
    else {
        panic!("{sent:?}")
    };
    assert_eq!((skip.view, skip.hash), (view - 1, [0; 32]));
    assert!(skip.votes.0.len() >= quorum(4));
}

#[test]
#[allow(clippy::too_many_lines)]
fn forwarded_certificates_are_checked() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let peer = validator_id(&keys[1]);
    // Each vote is the validator index the certificate claims for it, and the vote.
    let certify =
        |votes: Vec<(u32, SignedHash)>, kind: u8, view: u64, proposal: Option<Proposal>| {
            let hash = votes.first().map_or([0; 32], |v| v.1.hash);
            ConsensusMessage::Certificate {
                certificate: Certificate {
                    kind,
                    view,
                    hash,
                    votes: Seq(votes
                        .into_iter()
                        .map(|(validator, v)| SignedVote {
                            validator,
                            signature: v.signature,
                        })
                        .collect()),
                },
                proposal,
            }
            .to_bytes()
        };
    let by = |kind: u8, view: u64, hash: [u8; 32], signers: &[usize]| -> Vec<(u32, SignedHash)> {
        signers
            .iter()
            .map(|&i| {
                (
                    u32::try_from(i).unwrap(),
                    signed(&keys[i], kind, view, hash),
                )
            })
            .collect()
    };
    let timeouts = |view: u64, signers: &[usize]| by(KIND_VOTE, view, [0; 32], signers);
    let now = sim.nodes[0].now_ms();
    let proposal = Proposal {
        view: 12,
        height: 1,
        timestamp_ms: now,
        ..Proposal::default()
    };
    let hash = proposal_hash(&keccak256, &proposal);
    let forged = Proposal {
        timestamp_ms: now + 1,
        ..proposal.clone()
    };
    // Too few signers, a signature that does not verify, a proposal with a timeout
    // certificate, and an unknown kind all leave node 0 in view 1.
    let mut bad = timeouts(5, &[0, 1, 2]);
    bad[2].1.signature = Signature([3; 65]);
    let other = Proposal {
        view: 5,
        height: 1,
        ..Proposal::default()
    };
    // So do certificates whose shape is wrong, checked before any signature: more votes
    // than validators, however many of them verify; a validator named twice; an index
    // outside the set; and votes signed by others than the validators they name.
    let mut swollen: Vec<(u32, SignedHash)> = timeouts(5, &[0, 1, 2])
        .iter()
        .cycle()
        .take(300)
        .cloned()
        .collect();
    swollen.extend(timeouts(5, &[3]));
    let mut twice = timeouts(5, &[0, 1, 2]);
    twice.push(twice[0].clone());
    let mut outside = timeouts(5, &[0, 1]);
    outside.push((7, signed(&keys[2], KIND_VOTE, 5, [0; 32])));
    let shifted: Vec<(u32, SignedHash)> = by(KIND_VOTE, 12, hash, &[1, 2, 3])
        .into_iter()
        .map(|(i, v)| (i - 1, v))
        .collect();
    for message in [
        certify(timeouts(5, &[0, 1]), KIND_VOTE, 5, None),
        certify(bad, KIND_VOTE, 5, None),
        certify(timeouts(5, &[0, 1, 2]), KIND_VOTE, 5, Some(other)),
        certify(timeouts(5, &[0, 1, 2]), KIND_PROPOSE, 5, None),
        certify(timeouts(5, &[0, 1, 2]), KIND_FINALIZE, 5, None),
        certify(swollen, KIND_VOTE, 5, None),
        certify(twice, KIND_VOTE, 5, None),
        certify(outside, KIND_VOTE, 5, None),
        certify(shifted, KIND_VOTE, 12, Some(proposal.clone())),
    ] {
        sim.nodes[0].deliver(peer, TOPIC, message).unwrap();
        assert_eq!(simplex(&sim, 0).view, 1);
    }
    // A genuine notarization of one proposal, carrying another, is dropped whole: the
    // carried proposal never becomes the tip, nor is it stored under the notarized hash.
    sim.nodes[0]
        .deliver(
            peer,
            TOPIC,
            certify(
                by(KIND_VOTE, 12, hash, &[1, 2, 3]),
                KIND_VOTE,
                12,
                Some(forged.clone()),
            ),
        )
        .unwrap();
    let state = simplex(&sim, 0);
    assert_eq!((state.view, state.tip_height), (1, 0));
    assert_ne!(state.tip_hash, hash);
    assert!(!holds_proposal(&sim.nodes[0], &hash));
    assert!(!holds_proposal(
        &sim.nodes[0],
        &proposal_hash(&keccak256, &forged)
    ));
    // A quorum of timeout votes for a later view moves node 0 straight past it.
    sim.nodes[0]
        .deliver(
            peer,
            TOPIC,
            certify(timeouts(5, &[0, 1, 2]), KIND_VOTE, 5, None),
        )
        .unwrap();
    assert_eq!(simplex(&sim, 0).view, 6);
    // Leaving a view by timeout doubles the next view's timeout.
    let timeout_of = |sim: &Sim, view: u64| {
        sim.nodes[0]
            .timers()
            .into_iter()
            .find(|(id, _)| *id == orange_abi::chain::consensus::timeout_timer(view))
            .map(|(_, deadline)| deadline - now)
    };
    assert_eq!(simplex(&sim, 0).backoff, 1);
    assert_eq!(timeout_of(&sim, 6), Some(2 * 3 * SLOT_MS));
    // A timeout certificate for a view it has left is ignored.
    sim.nodes[0]
        .deliver(
            peer,
            TOPIC,
            certify(timeouts(4, &[0, 1, 2]), KIND_VOTE, 4, None),
        )
        .unwrap();
    assert_eq!(simplex(&sim, 0).view, 6);
    // Timeout votes for a later view, arriving one by one, count the same way.
    for key in &keys[1..] {
        sim.nodes[0]
            .deliver(validator_id(key), TOPIC, vote(key, 9, [0; 32]))
            .unwrap();
    }
    assert_eq!(
        simplex(&sim, 0).view,
        10,
        "a quorum for any later view counts"
    );
    assert_eq!(timeout_of(&sim, 10), Some(4 * 3 * SLOT_MS));
    // A notarization for a later view, with its proposal, moves node 0 past it, makes the
    // proposal its tip, and shortens the timeout again.
    sim.nodes[0]
        .deliver(
            peer,
            TOPIC,
            certify(
                by(KIND_VOTE, 12, hash, &[1, 2, 3]),
                KIND_VOTE,
                12,
                Some(proposal),
            ),
        )
        .unwrap();
    let state = simplex(&sim, 0);
    assert_eq!(
        (state.view, state.tip_hash, state.tip_height, state.backoff),
        (13, hash, 1, 1)
    );
    assert_eq!(timeout_of(&sim, 13), Some(2 * 3 * SLOT_MS));
}

#[test]
fn equivocations_are_detected_and_recorded_on_chain() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    // Validator 3 is offline; its key signs whatever the test wants.
    sim.crash(3);
    assert!(
        sim.run_until(20 * SLOT_MS, |s| s.nodes[0].finalized.len() >= 2)
            .unwrap()
    );
    let byzantine = validator_id(&keys[3]);
    // A view far ahead: votes there are kept but never make a quorum.
    let ahead = simplex(&sim, 0).view + 40;
    // Two block votes for different hashes in one view. A timeout vote beside them is
    // allowed, and repeating a message is no offence.
    for hash in [[1; 32], [2; 32], [0; 32], [2; 32]] {
        sim.nodes[0]
            .deliver(byzantine, TOPIC, vote(&keys[3], ahead, hash))
            .unwrap();
    }
    // Two finalize votes for different hashes in one view, from validator 2.
    for hash in [[1; 32], [3; 32]] {
        sim.nodes[0]
            .deliver(byzantine, TOPIC, finalize(&keys[2], ahead, hash))
            .unwrap();
    }
    // A second offence of validator 3 while one is pending adds nothing: one
    // record is all its punishment needs (spec 08 §9).
    for hash in [[4; 32], [5; 32]] {
        sim.nodes[0]
            .deliver(byzantine, TOPIC, finalize(&keys[3], ahead, hash))
            .unwrap();
    }
    // Two proposals from the leader of one view, delivered to node 1.
    let led = (ahead / 4 + 1) * 4;
    assert_eq!(leader(led, 4), 3);
    for timestamp_ms in [1, 2] {
        let proposal = Proposal {
            view: led,
            height: 1,
            timestamp_ms,
            ..Proposal::default()
        };
        sim.nodes[1]
            .deliver(byzantine, TOPIC, propose(&keys[3], proposal))
            .unwrap();
    }
    assert_eq!(equivocations(&sim.nodes[0]), 2);
    assert_eq!(equivocations(&sim.nodes[1]), 1);
    // The peer that delivered them loses score.
    for i in [0, 1] {
        let penalties: Vec<Outbound> = sim.nodes[i]
            .take_outbound()
            .into_iter()
            .filter(|m| matches!(m, Outbound::PeerScore { .. }))
            .collect();
        assert!(
            penalties.iter().all(|m| *m
                == Outbound::PeerScore {
                    peer: byzantine,
                    delta: orange_abi::chain::consensus::EQUIVOCATION_PENALTY
                }),
            "{penalties:?}"
        );
        assert_eq!(penalties.len(), 2 - i);
    }
    // Both signed messages are kept node-locally, one record per offender.
    let stored = pending_evidence(&sim.nodes[0]);
    let offenders: Vec<(u8, u32)> = stored.iter().map(|e| (e.kind, e.validator)).collect();
    assert_eq!(offenders, vec![(KIND_VOTE, 3), (KIND_FINALIZE, 2)]);
    assert!(stored.iter().all(Evidence::well_formed));
    // Leaders put the evidence in their proposals, and executing them records it in chain
    // state, where every node can query it.
    let recorded = sim
        .run_until(40 * SLOT_MS, |s| {
            (0..3).all(|i| s.nodes[i].evidence(0).unwrap().len() == 3)
        })
        .unwrap();
    assert!(recorded, "{:?}", sim.nodes[0].evidence(0).unwrap());
    let on_chain = sim.nodes[2].evidence(0).unwrap();
    let mut kinds: Vec<u8> = on_chain.iter().map(|e| e.kind).collect();
    kinds.sort_unstable();
    assert_eq!(kinds, vec![KIND_PROPOSE, KIND_VOTE, KIND_FINALIZE]);
    assert!(
        on_chain
            .iter()
            .all(|e| e.validator == if e.kind == KIND_FINALIZE { 2 } else { 3 })
    );
    for e in &stored {
        assert!(on_chain.contains(e));
    }
    // Paging: from index 1, past the end, and a malformed start.
    assert_eq!(sim.nodes[2].evidence(1).unwrap(), on_chain[1..].to_vec());
    assert!(sim.nodes[2].evidence(u64::MAX).unwrap().is_empty());
    assert_eq!(sim.nodes[2].query("evidence", &[1]).unwrap().status, 2);
    // Recorded evidence leaves the leaders' pending lists, so blocks stop carrying it.
    let more = sim.nodes[0].finalized_height().unwrap() + 8;
    assert!(
        sim.run_until(40 * SLOT_MS, |s| s.nodes[0].finalized_height().unwrap()
            >= more)
            .unwrap()
    );
    assert_eq!(sim.nodes[0].evidence(0).unwrap().len(), 3);
    for i in [0, 1] {
        assert_eq!(pending_evidence(&sim.nodes[i]), Vec::new(), "node {i}");
    }
    assert_agreement(&sim, &[0, 1, 2]);
}

#[test]
fn equivocations_inside_certificates_are_detected() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let byzantine = validator_id(&keys[3]);
    let node = &mut sim.nodes[1];
    let finalizes = |view: u64, hash: [u8; 32], signers: &[usize]| -> Vec<SignedVote> {
        signers
            .iter()
            .map(|&i| SignedVote {
                validator: u32::try_from(i).unwrap(),
                signature: signed(&keys[i], KIND_FINALIZE, view, hash).signature,
            })
            .collect()
    };
    // Validator 3 finalizes one hash in view 7, then shows up in a certificate for
    // another. The certificate is dropped for a later bad signature, but the vote of
    // validator 3 verified before it, which is enough to convict.
    node.deliver(byzantine, TOPIC, finalize(&keys[3], 7, [1; 32]))
        .unwrap();
    let mut votes = finalizes(7, [2; 32], &[3, 0, 2]);
    votes[1].signature = Signature([3; 65]);
    let certificate = Certificate {
        kind: KIND_FINALIZE,
        view: 7,
        hash: [2; 32],
        votes: Seq(votes),
    };
    let message = ConsensusMessage::Certificate {
        certificate,
        proposal: None,
    };
    node.deliver(byzantine, TOPIC, message.to_bytes()).unwrap();
    assert_eq!(equivocations(node), 1);
    assert_eq!(node.simplex_state().unwrap().view, 1);
    // Validator 2 finalizes one hash in view 1, then signs the finalize certificate of
    // the block a sync response delivers.
    node.deliver(byzantine, TOPIC, finalize(&keys[2], 1, [9; 32]))
        .unwrap();
    let block = Proposal {
        view: 1,
        height: 1,
        timestamp_ms: 10_000 + SLOT_MS,
        ..Proposal::default()
    };
    let hash = proposal_hash(&keccak256, &block);
    // A proposal two heights ahead makes node 1 ask its sender for the blocks between.
    let ahead = Proposal {
        view: 1,
        height: 3,
        ..Proposal::default()
    };
    let leader_id = validator_id(&keys[0]);
    node.deliver(leader_id, TOPIC, propose(&keys[0], ahead))
        .unwrap();
    let request_id = node
        .take_outbound()
        .into_iter()
        .find_map(|m| match m {
            Outbound::Request {
                peer, request_id, ..
            } if peer == leader_id => Some(request_id),
            _ => None,
        })
        .expect("a sync request");
    let response = SyncResponse {
        finalized_height: 1,
        proposals: Seq(vec![block]),
        certificate: Some(Certificate {
            kind: KIND_FINALIZE,
            view: 1,
            hash,
            votes: Seq(finalizes(1, hash, &[0, 2, 3])),
        }),
        threshold: vec![],
    };
    node.response(leader_id, request_id, response.to_bytes())
        .unwrap();
    assert_eq!(equivocations(node), 2);
    assert_eq!(node.simplex_state().unwrap().finalized_height, 1);
    let mut kinds: Vec<(u8, u64, u32)> = pending_evidence(node)
        .iter()
        .map(|e| (e.kind, e.view, e.validator))
        .collect();
    kinds.sort_unstable();
    assert_eq!(kinds, vec![(KIND_FINALIZE, 1, 2), (KIND_FINALIZE, 7, 3)]);
}

/// A validator that signs conflicting votes for many views, relayed by a
/// peer that is not itself, so that no budget of spec 08 §5a applies, holds
/// one place in the pending evidence: the evidence against another
/// validator is not queued behind its flood, and the chain records both in
/// the next blocks (spec 08 §9).
#[test]
fn an_equivocation_flood_holds_one_place_per_offender() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    sim.crash(3);
    assert!(
        sim.run_until(20 * SLOT_MS, |s| s.nodes[0].finalized.len() >= 2)
            .unwrap()
    );
    let relay = validator_id(&keys[1]);
    let view = simplex(&sim, 0).view;
    // Validator 3 equivocates in every view up to the current one and in a
    // hundred views ahead.
    for v in (1..view).chain(view + 40..view + 140) {
        for hash in [[1; 32], [2; 32]] {
            sim.nodes[0]
                .deliver(relay, TOPIC, vote(&keys[3], v, hash))
                .unwrap();
        }
    }
    // Then validator 2 equivocates once.
    for hash in [[1; 32], [2; 32]] {
        sim.nodes[0]
            .deliver(relay, TOPIC, vote(&keys[2], view + 200, hash))
            .unwrap();
    }
    let pending = pending_evidence(&sim.nodes[0]);
    let offenders: Vec<u32> = pending.iter().map(|e| e.validator).collect();
    assert_eq!(offenders, vec![3, 2]);
    assert_eq!(equivocations(&sim.nodes[0]), 2);
    // Node 0's next proposal carries both, and the chain records them.
    let recorded = sim
        .run_until(40 * SLOT_MS, |s| s.nodes[0].evidence(0).unwrap().len() == 2)
        .unwrap();
    assert!(recorded, "{:?}", sim.nodes[0].evidence(0).unwrap());
    let mut on_chain: Vec<u32> = sim.nodes[1]
        .evidence(0)
        .unwrap()
        .iter()
        .map(|e| e.validator)
        .collect();
    on_chain.sort_unstable();
    assert_eq!(on_chain, vec![2, 3]);
    assert!(
        sim.run_until(20 * SLOT_MS, |s| pending_evidence(&s.nodes[0]).is_empty())
            .unwrap()
    );
    assert_agreement(&sim, &[0, 1, 2]);
}

/// Block `height` of `node` carries no transactions, yet its header's root covers the
/// evidence record `good` it kept (spec 06 §5): a proof against that header shows the
/// record and the count, a proof against the header before it shows neither.
fn assert_root_covers_evidence(node: &mut Node, height: u64, good: &Evidence) {
    let header = node.block_by_number(height).unwrap().unwrap();
    assert!(header.tx_hashes.0.is_empty());
    let before = node.block_by_number(height - 1).unwrap().unwrap();
    let proven = |node: &Node, at: u64, root: &[u8; 32], key: &[u8]| {
        node.state_proof_at(at, key)
            .unwrap()
            .verify(keccak256, root, key)
            .unwrap()
    };
    let first = [keys::EVIDENCE, &0u64.to_be_bytes()].concat();
    let count = keys::EVIDENCE_COUNT;
    assert_eq!(
        proven(node, height, &header.state_root, &first),
        Some(keccak256(&good.to_bytes()))
    );
    assert_eq!(
        proven(node, height, &header.state_root, count),
        Some(keccak256(&1u64.to_bytes()))
    );
    for key in [first.as_slice(), count] {
        assert_eq!(proven(node, height - 1, &before.state_root, key), None);
    }
}

#[test]
fn the_chain_keeps_only_evidence_that_verifies() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    // Validator 3 is the one the test speaks for: it leads every fourth view.
    sim.crash(3);
    let byzantine = validator_id(&keys[3]);
    let in_led_view = |s: &mut Sim| {
        let first = simplex(s, 0);
        first.view > 4
            && leader(first.view, 4) == 3
            && (1..3).all(|i| {
                let other = simplex(s, i);
                other.view == first.view && other.tip_hash == first.tip_hash
            })
    };
    assert!(sim.run_until(40 * SLOT_MS, in_led_view).unwrap());
    let state = simplex(&sim, 0);
    let good = Evidence::new(
        KIND_VOTE,
        2,
        3,
        signed(&keys[3], KIND_VOTE, 2, [1; 32]),
        signed(&keys[3], KIND_VOTE, 2, [2; 32]),
    );
    let wrong_signer = Evidence::new(
        KIND_VOTE,
        3,
        3,
        signed(&keys[2], KIND_VOTE, 3, [1; 32]),
        signed(&keys[3], KIND_VOTE, 3, [2; 32]),
    );
    let no_such_validator = Evidence {
        validator: 9,
        ..good.clone()
    };
    let allowed = Evidence::new(
        KIND_VOTE,
        4,
        3,
        signed(&keys[3], KIND_VOTE, 4, [0; 32]),
        signed(&keys[3], KIND_VOTE, 4, [2; 32]),
    );
    let proposal = Proposal {
        view: state.view,
        height: state.tip_height + 1,
        parent: state.tip_hash,
        timestamp_ms: sim.now_ms.max(state.tip_timestamp_ms + 1),
        anchor_height: 0,
        anchor_root: [0; 32],
        txs: Seq(vec![]),
        evidence: Seq(vec![
            wrong_signer,
            no_such_validator,
            allowed,
            good.clone(),
            good.clone(),
        ]),
        dkg: Seq(vec![]),
    };
    for i in 0..3 {
        sim.nodes[i]
            .deliver(byzantine, TOPIC, propose(&keys[3], proposal.clone()))
            .unwrap();
    }
    // The proposal is notarized and finalized like any other; the chain keeps one record.
    let height = state.tip_height + 1;
    assert!(
        sim.run_until(20 * SLOT_MS, |s| (0..3)
            .all(|i| s.nodes[i].finalized_height().unwrap() >= height))
            .unwrap()
    );
    for i in 0..3 {
        assert_eq!(sim.nodes[i].evidence(0).unwrap(), vec![good.clone()]);
    }
    // The block carries no transactions, yet its root covers the evidence it recorded.
    assert_root_covers_evidence(&mut sim.nodes[0], height, &good);
    // A proposal with more evidence than one block may carry gets no votes.
    assert!(sim.run_until(40 * SLOT_MS, in_led_view).unwrap());
    let state = simplex(&sim, 0);
    let bloated = Proposal {
        view: state.view,
        height: state.tip_height + 1,
        parent: state.tip_hash,
        timestamp_ms: sim.now_ms.max(state.tip_timestamp_ms + 1),
        anchor_height: 0,
        anchor_root: [0; 32],
        txs: Seq(vec![]),
        evidence: Seq(vec![good; MAX_EVIDENCE + 1]),
        dkg: Seq(vec![]),
    };
    for i in 0..3 {
        sim.nodes[i]
            .deliver(byzantine, TOPIC, propose(&keys[3], bloated.clone()))
            .unwrap();
        assert!(!simplex(&sim, i).voted);
    }
    assert_agreement(&sim, &[0, 1, 2]);
}

/// Validators vote only for timely proposals (spec 08 §5): a leader that
/// proposes a timestamp far past their clocks, or one not above its
/// parent's, gets no votes, and the chain goes on. Before the rule, honest
/// validators finalized a block `10^12` ms ahead, and every later leader
/// waited a slot past it and timed out: the chain halted.
#[test]
fn untimely_proposals_get_no_votes_and_the_chain_goes_on() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    // Validator 3 is the one the test speaks for: it leads every fourth view.
    sim.crash(3);
    let byzantine = validator_id(&keys[3]);
    // A view of its own per proposal: a node keeps only a leader's first in a
    // view (spec 08 §5).
    let used = std::cell::Cell::new(4);
    let in_led_view = |s: &mut Sim| {
        let first = simplex(s, 0);
        first.view > used.get()
            && leader(first.view, 4) == 3
            && (1..3).all(|i| {
                let other = simplex(s, i);
                other.view == first.view && other.tip_hash == first.tip_hash
            })
    };
    // Each proposal in a view led by validator 3, extending the tip, with the
    // timestamp `at` makes of the tip's timestamp and node 0's clock.
    let propose_at = |sim: &mut Sim, at: &dyn Fn(u64, u64) -> u64| {
        assert!(sim.run_until(80 * SLOT_MS, in_led_view).unwrap());
        let state = simplex(sim, 0);
        used.set(state.view);
        let proposal = Proposal {
            view: state.view,
            height: state.tip_height + 1,
            parent: state.tip_hash,
            timestamp_ms: at(state.tip_timestamp_ms, sim.nodes[0].now_ms()),
            ..Proposal::default()
        };
        for i in 0..3 {
            sim.nodes[i]
                .deliver(byzantine, TOPIC, propose(&keys[3], proposal.clone()))
                .unwrap();
        }
        (0..3).map(|i| simplex(sim, i).voted).collect::<Vec<bool>>()
    };
    // Far ahead, at the tip's timestamp, and below it: no votes.
    assert_eq!(
        propose_at(&mut sim, &|_, now| now + 1_000_000_000_000),
        [false; 3]
    );
    assert_eq!(propose_at(&mut sim, &|tip, _| tip), [false; 3]);
    assert_eq!(propose_at(&mut sim, &|tip, _| tip - 1), [false; 3]);
    // One millisecond past the drift: no votes; exactly at it, a leader
    // whose clock runs ahead of the voters', the proposal gets them.
    assert_eq!(
        propose_at(&mut sim, &|_, now| now + MAX_DRIFT_MS + 1),
        [false; 3]
    );
    let height = simplex(&sim, 0).tip_height;
    assert_eq!(
        propose_at(&mut sim, &|_, now| now + MAX_DRIFT_MS),
        [true; 3]
    );
    // The chain goes on, the early block among its blocks, with every
    // finalized timestamp above its parent's.
    let target = height + 4;
    assert!(
        sim.run_until(80 * SLOT_MS, |s| (0..3)
            .all(|i| s.nodes[i].finalized_height().unwrap() >= target))
            .unwrap()
    );
    assert_agreement(&sim, &[0, 1, 2]);
    let stamps: Vec<u64> = (0..=target)
        .map(|h| {
            sim.nodes[0]
                .block_by_number(h)
                .unwrap()
                .unwrap()
                .timestamp_ms
        })
        .collect();
    assert!(stamps.windows(2).all(|w| w[0] < w[1]), "{stamps:?}");
}

/// A finalize quorum for a proposal that does not extend the finalized
/// head finalizes nothing (spec 08 §5): the node asks for blocks instead of
/// executing it on the wrong parent. Only validators that sign conflicting
/// chains make such a quorum, and here the test holds every key.
#[test]
fn a_finalize_quorum_off_the_finalized_head_finalizes_nothing() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let config = orange_node::NodeConfig {
        key: Some(keys[0].clone()),
        ..at(10_000)
    };
    let mut node = Node::open(kernel, &genesis, config).unwrap();
    node.start(None).unwrap();
    let finalize_in = |node: &mut Node, view: u64, parent: [u8; 32]| {
        let proposal = Proposal {
            view,
            height: 1,
            parent,
            timestamp_ms: 10_000 + SLOT_MS,
            ..Proposal::default()
        };
        let hash = proposal_hash(&keccak256, &proposal);
        let proposer = leader(view, 4);
        node.deliver(
            validator_id(&keys[proposer]),
            TOPIC,
            propose(&keys[proposer], proposal),
        )
        .unwrap();
        for key in &keys[1..] {
            node.deliver(validator_id(key), TOPIC, finalize(key, view, hash))
                .unwrap();
        }
        node.finalized_height().unwrap()
    };
    // Height 1 on a parent that is not the genesis tip: not finalized.
    assert_eq!(finalize_in(&mut node, 2, [9; 32]), 0);
    assert!(node.executed.is_empty());
    // On the genesis tip, the same quorum finalizes it.
    assert_eq!(finalize_in(&mut node, 3, [0; 32]), 1);
    assert_eq!(node.executed.len(), 1);
}

/// Validators vote only for proposals within the size bounds (spec 08 §5):
/// at most `max_txs` transactions and `MAX_PROPOSAL_BYTES` encoded. Before
/// the bounds a faulty leader could fill its turns with a frame's worth of
/// junk, and every transaction's receipt and bytes stayed in chain state.
#[test]
fn oversized_proposals_get_no_votes() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    sim.crash(3);
    let byzantine = validator_id(&keys[3]);
    // A view of its own per proposal: a node keeps only a leader's first in a
    // view (spec 08 §5).
    let used = std::cell::Cell::new(4);
    let in_led_view = |s: &mut Sim| {
        let first = simplex(s, 0);
        first.view > used.get()
            && leader(first.view, 4) == 3
            && (1..3).all(|i| {
                let other = simplex(s, i);
                other.view == first.view && other.tip_hash == first.tip_hash
            })
    };
    let propose_with = |sim: &mut Sim, txs: Vec<Vec<u8>>| {
        assert!(sim.run_until(80 * SLOT_MS, in_led_view).unwrap());
        let state = simplex(sim, 0);
        used.set(state.view);
        let proposal = Proposal {
            view: state.view,
            height: state.tip_height + 1,
            parent: state.tip_hash,
            timestamp_ms: sim.now_ms.max(state.tip_timestamp_ms + 1),
            txs: Seq(txs),
            ..Proposal::default()
        };
        for i in 0..3 {
            sim.nodes[i]
                .deliver(byzantine, TOPIC, propose(&keys[3], proposal.clone()))
                .unwrap();
        }
        (0..3).map(|i| simplex(sim, i).voted).collect::<Vec<bool>>()
    };
    // One transaction more than `max_txs` (8): no votes.
    assert_eq!(propose_with(&mut sim, vec![vec![0xAA; 100]; 9]), [false; 3]);
    // Eight, one of them taking the proposal one byte past the cap: no votes.
    let fixed = Proposal::default().to_bytes().len();
    let big = MAX_PROPOSAL_BYTES - fixed - 7 * 101 - 2;
    let mut txs = vec![vec![0xAA; 100]; 7];
    txs.push(vec![0xBB; big]);
    let at_cap = |txs: &[Vec<u8>]| {
        Proposal {
            txs: Seq(txs.to_vec()),
            ..Proposal::default()
        }
        .to_bytes()
        .len()
    };
    assert_eq!(at_cap(&txs), MAX_PROPOSAL_BYTES + 1);
    assert_eq!(propose_with(&mut sim, txs.clone()), [false; 3]);
    // Exactly at the cap: the votes, and the chain goes on.
    txs[7].pop();
    assert_eq!(at_cap(&txs), MAX_PROPOSAL_BYTES);
    let height = simplex(&sim, 0).tip_height;
    assert_eq!(propose_with(&mut sim, txs), [true; 3]);
    assert!(
        sim.run_until(80 * SLOT_MS, |s| (0..3)
            .all(|i| s.nodes[i].finalized_height().unwrap() >= height + 3))
            .unwrap()
    );
    assert_agreement(&sim, &[0, 1, 2]);
}

/// A leader makes a node store one proposal within the size bounds per view
/// it leads, of the views near the node's own (spec 08 §5). Before, a node
/// kept every proposal a leader signed, up to a frame each, for any view of
/// the epoch and any number per view.
#[test]
fn a_leader_makes_a_node_store_one_bounded_proposal_per_near_view() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    past_genesis(&mut sim);
    let node = &mut sim.nodes[0];
    let from = |i: usize| validator_id(&keys[i]);
    // Hands node 0 a proposal of `view` by its leader: its hash, and whether
    // the node keeps it.
    let hand = |node: &mut Node, view: u64, height: u64, txs: Vec<Vec<u8>>| {
        let proposal = Proposal {
            view,
            height,
            parent: [9; 32],
            timestamp_ms: node.now_ms(),
            txs: Seq(txs),
            ..Proposal::default()
        };
        let hash = proposal_hash(&keccak256, &proposal);
        let by = leader(view, 4);
        node.deliver(from(by), TOPIC, propose(&keys[by], proposal))
            .unwrap();
        (hash, holds_proposal(node, &hash))
    };
    let view = node.simplex_state().unwrap().view;
    let last = view + MAX_VIEWS_AHEAD;
    // Too long, with too many transactions, or too far ahead: not kept.
    assert!(!hand(node, view + 1, 1, vec![vec![0xAA; MAX_PROPOSAL_BYTES]]).1);
    assert!(!hand(node, view + 2, 1, vec![vec![0xAA; 10]; 9]).1);
    assert!(!hand(node, last + 1, 1, vec![]).1);
    // One far ahead still says that the node is behind: it asks for blocks.
    node.take_outbound();
    assert!(!hand(node, u64::from(u32::MAX), u64::MAX, vec![]).1);
    assert!(
        node.take_outbound()
            .iter()
            .any(|m| matches!(m, Outbound::Request { .. }))
    );
    // The first of the last view within reach is kept; the ones its leader
    // signs after it are not.
    let (first, kept) = hand(node, last, 1, vec![]);
    assert!(kept);
    for n in 2..20u8 {
        assert!(!hand(node, last, 1, vec![vec![n; 10]]).1);
    }
    assert!(holds_proposal(node, &first));
    // A proposal refused as its leader's second is taken once a quorum has
    // voted for it.
    let proposal = |timestamp_ms: u64| Proposal {
        view,
        height: 1,
        timestamp_ms,
        ..Proposal::default()
    };
    let by = leader(view, 4);
    let now = node.now_ms();
    let (one, two) = (proposal(now), proposal(now + 1));
    let hash = proposal_hash(&keccak256, &two);
    for p in [one, two.clone()] {
        node.deliver(from(by), TOPIC, propose(&keys[by], p))
            .unwrap();
    }
    assert!(!holds_proposal(node, &hash));
    for key in &keys[1..] {
        node.deliver(validator_id(key), TOPIC, vote(key, view, hash))
            .unwrap();
    }
    let state = node.simplex_state().unwrap();
    assert_eq!((state.view, state.tip_height), (view + 1, 0));
    node.deliver(from(by), TOPIC, propose(&keys[by], two))
        .unwrap();
    let state = node.simplex_state().unwrap();
    assert_eq!((state.tip_hash, state.tip_height), (hash, 1));
}

/// A message longer than an honest one of its kind can be is dropped before
/// it is decoded (spec 08 §4). Before, a frame of empty transactions took the
/// driver two dozen times its length in memory, a fault each, and an oversized
/// proposal still drew a sync request.
#[test]
fn messages_too_long_for_their_kind_are_dropped_undecoded() {
    let keys = keys(4);
    let genesis = genesis(&keys, address(&keys[0]));
    let mut node = Node::open(kernel_module(), &genesis, at(10_000)).unwrap();
    node.start(None).unwrap();
    // Two views ahead and well above the tip: it asks for blocks, if read.
    let by = leader(3, 4);
    let mut hand = |txs: Vec<Vec<u8>>| {
        let proposal = Proposal {
            view: 3,
            height: 9,
            txs: Seq(txs),
            ..Proposal::default()
        };
        node.take_outbound();
        node.deliver(validator_id(&keys[by]), TOPIC, propose(&keys[by], proposal))
            .unwrap();
        node.take_outbound()
            .iter()
            .any(|m| matches!(m, Outbound::Request { .. }))
    };
    let room = MAX_PROPOSAL_BYTES - Proposal::default().to_bytes().len();
    assert!(!hand(vec![Vec::new(); 15 << 20]));
    assert!(!hand(vec![vec![0xAA; room - 2]]));
    assert!(hand(vec![vec![0xAA; room - 3]]));
    // No kind at all, and none there is.
    for payload in [vec![], vec![9; 40]] {
        node.deliver(validator_id(&keys[1]), TOPIC, payload)
            .unwrap();
    }
}

/// A node left many views behind meets the others again although it keeps
/// none of their proposals as they arrive: their votes move it to their
/// view, and catch-up and certificates bring the blocks (spec 08 §5, §5a).
#[test]
fn a_node_many_views_behind_catches_up_and_votes() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    let behind = |s: &Sim| simplex(s, 0).view.saturating_sub(simplex(s, 3).view);
    past_genesis(&mut sim);
    sim.crash(3);
    assert!(
        sim.run_until(200 * SLOT_MS, |s| behind(s) > 2 * MAX_VIEWS_AHEAD)
            .unwrap()
    );
    sim.revive(3, kernel, &genesis).unwrap();
    // The others now need it: with node 0 down they are no quorum without it.
    sim.crash(0);
    let height = sim.nodes[1].finalized_height().unwrap();
    let on = sim
        .run_until(100 * SLOT_MS, |s| {
            (1..4).all(|i| s.nodes[i].finalized_height().unwrap() >= height + 4)
        })
        .unwrap();
    assert!(
        on,
        "{:?} in views {:?}",
        sim.finalized_heights().unwrap(),
        views(&sim)
    );
    assert!(sim.nodes.iter().all(|n| equivocations(n) == 0));
    assert_agreement(&sim, &[1, 2, 3]);
}

/// A proposal a validator holds before it can vote for it gets its vote as
/// soon as it can: when the validator enters the proposal's view, and when
/// a notarization makes the proposal's parent its tip. Found by the fault
/// schedules of `consensus_fuzz.rs`: without it, a validator one message
/// behind the leader never voted in the leader's view, and with the network
/// healed and every validator honest, views whose quorum needed it timed
/// out one after another.
#[test]
fn a_held_proposal_gets_its_vote_once_it_can() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    past_genesis(&mut sim);
    // Node 0 leads none of views 2 to 4; the test hands it every message.
    let node = &mut sim.nodes[0];
    let from = |i: usize| validator_id(&keys[i]);
    let now = node.now_ms();
    let p1 = Proposal {
        view: 2,
        height: 1,
        timestamp_ms: now,
        ..Proposal::default()
    };
    let h1 = proposal_hash(&keccak256, &p1);
    let p2 = Proposal {
        view: 3,
        height: 2,
        parent: h1,
        timestamp_ms: now + 1,
        ..Proposal::default()
    };
    let h2 = proposal_hash(&keccak256, &p2);
    let p3 = Proposal {
        view: 4,
        height: 3,
        parent: h2,
        timestamp_ms: now + 2,
        ..Proposal::default()
    };
    let state = |node: &Node| node.simplex_state().unwrap();
    node.deliver(from(1), TOPIC, propose(&keys[1], p1)).unwrap();
    assert!(state(node).voted);
    // The proposal of view 3 arrives before the votes that end view 2.
    node.deliver(from(2), TOPIC, propose(&keys[2], p2.clone()))
        .unwrap();
    assert_eq!(state(node).view, 2);
    for i in [1, 2] {
        node.deliver(from(i), TOPIC, vote(&keys[i], 2, h1)).unwrap();
    }
    let s = state(node);
    assert_eq!((s.view, s.tip_height), (3, 1));
    assert!(s.voted, "entering view 3 votes for its held proposal");
    // View 3 times out here, so the tip stays at height 1, and the proposal
    // of view 4, on the proposal of view 3, does not extend it.
    for i in [1, 2, 3] {
        node.deliver(from(i), TOPIC, vote(&keys[i], 3, [0; 32]))
            .unwrap();
    }
    node.deliver(from(3), TOPIC, propose(&keys[3], p3)).unwrap();
    let s = state(node);
    assert_eq!((s.view, s.tip_height), (4, 1));
    assert!(!s.voted);
    // The notarization of view 3 arrives: its proposal becomes the tip, and
    // the held proposal of view 4 extends it.
    let certificate = ConsensusMessage::Certificate {
        certificate: Certificate {
            kind: KIND_VOTE,
            view: 3,
            hash: h2,
            votes: Seq([1usize, 2, 3]
                .iter()
                .map(|&i| SignedVote {
                    validator: u32::try_from(i).unwrap(),
                    signature: signed(&keys[i], KIND_VOTE, 3, h2).signature,
                })
                .collect()),
        },
        proposal: Some(p2),
    };
    node.deliver(from(1), TOPIC, certificate.to_bytes())
        .unwrap();
    let s = state(node);
    assert_eq!((s.view, s.tip_height), (4, 2));
    assert!(s.voted, "the new tip lets it vote for the held proposal");
}

/// A leader that proposes at or below a node's tip lacks that tip, and the
/// node sends it the tip's certificate with the proposal (spec 08 §5a).
/// Found by `staking_fuzz.rs`: after a partition a heavy validator never
/// saw the notarization of height 1, which was not finalized yet, so sync
/// could not bring it; it proposed height 1 again whenever it led, nobody
/// voted, and without it the others could neither notarize nor skip.
#[test]
fn a_leader_behind_the_tip_is_sent_the_tip() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    past_genesis(&mut sim);
    let node = &mut sim.nodes[3];
    let from = |i: usize| validator_id(&keys[i]);
    let now = node.now_ms();
    let p1 = Proposal {
        view: 2,
        height: 1,
        timestamp_ms: now,
        ..Proposal::default()
    };
    let h1 = proposal_hash(&keccak256, &p1);
    node.deliver(from(1), TOPIC, propose(&keys[1], p1.clone()))
        .unwrap();
    for i in [1, 2] {
        node.deliver(from(i), TOPIC, vote(&keys[i], 2, h1)).unwrap();
    }
    let s = node.simplex_state().unwrap();
    assert_eq!((s.view, s.tip_height), (3, 1));
    node.take_outbound();
    // The leader of view 3 proposes height 1 again, on the genesis.
    let behind = Proposal {
        view: 3,
        height: 1,
        timestamp_ms: now + 1,
        ..Proposal::default()
    };
    node.deliver(from(2), TOPIC, propose(&keys[2], behind))
        .unwrap();
    let sent = sends(node, &from(2));
    assert!(
        sent.iter().any(|m| matches!(
            m,
            ConsensusMessage::Certificate { certificate, proposal: Some(p) }
                if certificate.view == 2 && certificate.hash == h1 && *p == p1
        )),
        "{sent:?}"
    );
}

#[test]
fn a_restarted_leader_does_not_propose_twice_in_a_view() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    // Stop node 0 right after it proposed and voted in a view it leads.
    assert!(
        sim.run_until(20 * SLOT_MS, |s| {
            let state = simplex(s, 0);
            state.view > 4 && leader(state.view, 4) == 0 && state.voted
        })
        .unwrap()
    );
    let view = simplex(&sim, 0).view;
    sim.crash(0);
    sim.advance(10).unwrap();
    sim.revive(0, kernel, &genesis).unwrap();
    // It resumes the view remembering its vote, so it neither proposes nor votes again
    // (a proposal now would carry a later timestamp: an equivocation).
    let state = simplex(&sim, 0);
    assert_eq!((state.view, state.voted), (view, true));
    let before = sim.nodes[1].finalized.len();
    assert!(
        sim.run_until(20 * SLOT_MS, |s| s.nodes[1].finalized.len() >= before + 4)
            .unwrap()
    );
    assert!(sim.nodes.iter().all(|n| equivocations(n) == 0));
    assert_agreement(&sim, &[0, 1, 2, 3]);
}

/// A leader whose tip a late notarization moves to a timestamp past its own
/// clock's drift, after it armed its view and before it proposes, signs a
/// proposal it cannot vote for itself. It remembers it signed (spec 08
/// §5), so that restarted in the same view it does not sign a second one,
/// which its peers would record as an equivocation.
#[test]
fn a_leader_restarted_after_an_untimely_proposal_does_not_propose_again() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    // Run until node 0 has just taken a new tip, then leave it alone: the test speaks
    // for the others.
    assert!(
        sim.run_until(20 * SLOT_MS, |s| {
            let state = simplex(s, 0);
            state.tip_height >= 2
                && leader(state.view, 4) != 0
                && state.tip_timestamp_ms + SLOT_MS > s.nodes[0].now_ms() + SLOT_MS / 2
        })
        .unwrap()
    );
    for i in 1..4 {
        sim.crash(i);
    }
    let from = |i: usize| validator_id(&keys[i]);
    let state = simplex(&sim, 0);
    // Timeout votes for the view before one it leads move it there, its proposal due a
    // slot after its tip's time.
    let mut view = state.view + 2;
    while leader(view, 4) != 0 {
        view += 1;
    }
    for (i, key) in keys.iter().enumerate().skip(1) {
        sim.nodes[0]
            .deliver(from(i), TOPIC, vote(key, view - 1, [0; 32]))
            .unwrap();
    }
    let state = simplex(&sim, 0);
    assert_eq!((state.view, state.voted), (view, false));
    // A late notarization of the view before makes a block 1 500 ms ahead of its clock
    // its tip.
    let ahead = Proposal {
        view: view - 1,
        height: state.tip_height + 1,
        parent: state.tip_hash,
        timestamp_ms: sim.nodes[0].now_ms() + 1_500,
        ..Proposal::default()
    };
    let hash = proposal_hash(&keccak256, &ahead);
    let late = ConsensusMessage::Certificate {
        certificate: Certificate {
            kind: KIND_VOTE,
            view: view - 1,
            hash,
            votes: Seq((1..4)
                .map(|i| SignedVote {
                    validator: u32::try_from(i).unwrap(),
                    signature: signed(&keys[i], KIND_VOTE, view - 1, hash).signature,
                })
                .collect()),
        },
        proposal: Some(ahead),
    };
    sim.nodes[0]
        .deliver(from(1), TOPIC, late.to_bytes())
        .unwrap();
    let state = simplex(&sim, 0);
    assert_eq!((state.view, state.tip_hash), (view, hash));
    // Its proposal time comes: it proposes on the new tip, a timestamp it finds untimely.
    let proposals = |node: &Node| -> Vec<Proposal> {
        node.persisted()
            .iter()
            .filter(|(k, _)| k.starts_with(b"prop/"))
            .map(|(_, v)| Proposal::from_bytes(v).unwrap())
            .filter(|p| p.view == view)
            .collect()
    };
    assert!(
        sim.run_until(2 * SLOT_MS, |s| !proposals(&s.nodes[0]).is_empty())
            .unwrap()
    );
    let first = proposals(&sim.nodes[0]);
    assert!(first[0].timestamp_ms > sim.nodes[0].now_ms() + MAX_DRIFT_MS);
    // Restarted in the same view once that timestamp is past, it signs nothing new.
    sim.crash(0);
    sim.advance(2_000).unwrap();
    sim.revive(0, kernel, &genesis).unwrap();
    sim.advance(SLOT_MS).unwrap();
    assert_eq!(simplex(&sim, 0).view, view);
    assert_eq!(proposals(&sim.nodes[0]), first);
}

/// A leader that loses its data right after proposing, while the network
/// cannot leave its view, comes back with nothing and does not propose in
/// that view again (spec 08 §7b): the one validator it hears is no quorum
/// to witness, so it signs nothing but timeout votes; once the network
/// heals it witnesses the view and signs again two views later. Without
/// the guard it caught up into the view it led and proposed a second block
/// in it, which validator 1 recorded as an equivocation.
#[test]
fn a_wiped_leader_does_not_propose_again_in_its_view() {
    use std::cell::Cell;
    use std::rc::Rc;
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    // Validators 2 and 3 are cut off from everyone while the cut lasts.
    let cut = Rc::new(Cell::new(false));
    let on = cut.clone();
    sim.filter_links(Some(Box::new(move |from, to, _| {
        (!on.get() || (from < 2 && to < 2)).then_some(0)
    })));
    assert!(
        sim.run_until(20 * SLOT_MS, |s| {
            let state = simplex(s, 0);
            state.view > 4 && leader(state.view, 4) == 0 && !state.voted
        })
        .unwrap()
    );
    let view = simplex(&sim, 0).view;
    // It proposes in the view it leads; only validator 1 hears it and votes: no quorum.
    cut.set(true);
    assert!(
        sim.run_until(4 * SLOT_MS, |s| simplex(s, 0).voted && simplex(s, 1).voted)
            .unwrap()
    );
    // It loses its data, comes back with its key alone, and catches up from validator 1
    // into that view, which validator 1 keeps timing out.
    sim.crash(0);
    sim.advance(2 * SLOT_MS).unwrap();
    sim.revive_from_scratch(0, kernel, &genesis).unwrap();
    assert!(
        sim.run_until(20 * SLOT_MS, |s| simplex(s, 0).view == view)
            .unwrap(),
        "{:?}",
        views(&sim)
    );
    sim.advance(10 * SLOT_MS).unwrap();
    assert!(sim.nodes.iter().all(|n| equivocations(n) == 0));
    cut.set(false);
    let height = sim.nodes[1].finalized_height().unwrap();
    assert!(
        sim.run_until(60 * SLOT_MS, |s| s
            .finalized_heights()
            .unwrap()
            .iter()
            .all(|h| *h >= height + 6))
            .unwrap(),
        "{:?} in views {:?}",
        sim.finalized_heights().unwrap(),
        views(&sim)
    );
    assert!(sim.nodes.iter().all(|n| equivocations(n) == 0));
    assert!(sim.nodes[2].evidence(0).unwrap().is_empty());
    // It leads and proposes again in a later view.
    let mine = (height + 1..=height + 6).any(|h| {
        let mut k = b"final/".to_vec();
        k.extend_from_slice(&h.to_le_bytes());
        let hash = sim.nodes[2].persisted()[&k].clone();
        let p =
            Proposal::from_bytes(&sim.nodes[2].persisted()[&[b"prop/".as_slice(), &hash].concat()])
                .unwrap();
        p.view > view + 1 && leader(p.view, 4) == 0
    });
    assert!(mine);
    assert_agreement(&sim, &[0, 1, 2, 3]);
}

/// Validators of a new chain that start a little apart and connect only after
/// their first messages are lost, as processes on a real network do, make
/// their first block soon after they repeat what was lost: none of them is
/// left under the signing guard while the others go on (spec 08 §7b).
#[test]
fn a_new_chain_starts_soon_after_its_validators_connect() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    for apart in [0, 10, 50, 300] {
        let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 5).unwrap();
        let connected = 11_000;
        sim.filter_links(Some(Box::new(move |_, _, now| {
            (now >= connected).then_some(0)
        })));
        (0..4).for_each(|i| sim.crash(i));
        for i in 0..4 {
            sim.advance(10 + apart).unwrap();
            sim.revive_from_scratch(i, kernel, &genesis).unwrap();
        }
        let reached = sim
            .run_until(20_000, |s| s.nodes.iter().all(|n| !n.finalized.is_empty()))
            .unwrap();
        assert!(reached, "{apart} ms apart");
        let took = sim.now_ms - connected;
        assert!(took <= 4 * SLOT_MS, "{apart} ms apart: {took} ms");
    }
}

/// A guarded node whose process dies in the first sync of its driver store,
/// after the state file is replaced and before the journal is written,
/// starts again with a state and no tables. That state is one it made under
/// the guard, not the record it lost, so it starts guarded again (spec 08
/// §7b). Before, the state alone made it sign as if it remembered.
#[test]
fn a_crash_in_the_first_store_sync_leaves_the_signing_guard() {
    use orange_node::store::{DriverStore, JOURNAL_FILE};
    let dir = orange_scratch::Scratch::new("node-consensus", "first-sync");
    let keys = keys(4);
    let genesis = genesis(&keys, address(&keys[0]));
    let open = || {
        let mut store = DriverStore::open(&dir).unwrap();
        let (persisted, state) = store.take_loaded();
        let recorded = state.is_some();
        let config = orange_node::NodeConfig {
            key: Some(keys[0].clone()),
            persisted,
            ..at(10_000)
        };
        let mut node = Node::open(kernel_module(), &genesis, config).unwrap();
        node.attach_store(store);
        node.start(state).unwrap();
        (node, recorded)
    };
    let guarded = |node: &Node| {
        node.persisted()
            .get(b"simplex/guard".as_slice())
            .is_some_and(|g| !g.is_empty())
    };
    let (mut node, recorded) = open();
    assert!(!recorded && guarded(&node));
    node.sync_store().unwrap();
    drop(node);
    // The journal the crash kept from the disk.
    std::fs::write(dir.join(JOURNAL_FILE), []).unwrap();
    let (mut node, recorded) = open();
    assert!(recorded && guarded(&node));
    // Others' timeout votes, relayed in a certificate, take it past view 1
    // without showing it that they sign now. It votes for no proposal there.
    let timeouts = Certificate {
        kind: KIND_VOTE,
        view: 5,
        hash: [0; 32],
        votes: Seq((1..4u32)
            .map(|validator| SignedVote {
                validator,
                signature: signed(&keys[validator as usize], KIND_VOTE, 5, [0; 32]).signature,
            })
            .collect()),
    };
    let relay = validator_id(&keys[1]);
    let message = ConsensusMessage::Certificate {
        certificate: timeouts,
        proposal: None,
    };
    node.deliver(relay, TOPIC, message.to_bytes()).unwrap();
    assert_eq!((node.simplex_state().unwrap().view, leader(6, 4)), (6, 1));
    let proposal = Proposal {
        view: 6,
        height: 1,
        timestamp_ms: node.now_ms(),
        ..Proposal::default()
    };
    node.deliver(relay, TOPIC, propose(&keys[1], proposal))
        .unwrap();
    assert!(!node.simplex_state().unwrap().voted);
}

/// A leader whose tip the other validators lack is voted for within a few
/// message delays (spec 08 §5a, tip fetching). Votes for the proposal of
/// view 2, the first view after the genesis view, reach only validator 2,
/// the leader of view 3: it alone notarizes view 2 and proposes on it, and
/// the others hold neither the notarization nor a tip the proposal of view
/// 3 extends. Each asks validator 2 for its tip as the proposal arrives and
/// votes once the certificate is in. Before tip fetching they waited for
/// their view timeout (3 slots, more after backoff) to make their messages
/// stale and draw the certificate that way (measured when chains began
/// with view 1's proposal):
/// every node finalized 840 ms after the heal, against 440 ms with it, most
/// of which is the leader of view 2 waiting out its slot.
#[test]
fn a_leader_whose_tip_the_others_lack_is_voted_promptly() {
    use std::cell::Cell;
    use std::rc::Rc;
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    past_genesis(&mut sim);
    // Validator 1 proposes in view 2, and its proposal reaches everyone ...
    assert!(sim.run_until(4 * SLOT_MS, |s| simplex(s, 1).voted).unwrap());
    // ... but from then on only validator 2 hears anything, the votes included, until it
    // notarizes view 2.
    let cut = Rc::new(Cell::new(true));
    let open = cut.clone();
    sim.filter_links(Some(Box::new(move |_, to, _| {
        (to == 2 || !open.get()).then_some(0)
    })));
    assert!(sim.run_until(SLOT_MS, |s| simplex(s, 2).view == 3).unwrap());
    cut.set(false);
    for i in [0, 1, 3] {
        let s = simplex(&sim, i);
        assert_eq!((s.view, s.tip_height), (2, 0), "node {i} lacks the tip");
    }
    let healed = sim.now_ms;
    assert!(
        sim.run_until(20 * SLOT_MS, |s| s
            .nodes
            .iter()
            .all(|n| !n.finalized.is_empty()))
            .unwrap()
    );
    let took = sim.now_ms - healed;
    eprintln!("every node finalized {took} ms after the heal");
    assert!(took < 2 * SLOT_MS, "{took} ms");
    assert_agreement(&sim, &[0, 1, 2, 3]);
    // Nobody timed out on the way.
    assert!((0..4).all(|i| simplex(&sim, i).backoff == 0));
}

/// A validator whose vote for a proposal it held completes that view's
/// quorum notarizes the view at once (spec 08 §5: its own vote counts).
/// Found twice, by the fault schedules of `consensus_fuzz.rs` (base seed 1,
/// case 1542) and by `staking_fuzz.rs`: a validator that entered a view
/// holding its proposal and two votes for it voted, but did not count its
/// own vote, so it timed out in a view it held the notarization of; every
/// later certificate for that view then told it nothing new, and it never
/// took the proposal as its tip. When that validator led the next view and
/// the others lacked the stake to skip it, the chain stopped.
#[test]
fn a_held_vote_that_completes_a_quorum_notarizes() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    past_genesis(&mut sim);
    let node = &mut sim.nodes[3];
    let from = |i: usize| validator_id(&keys[i]);
    let now = node.now_ms();
    let p1 = Proposal {
        view: 2,
        height: 1,
        timestamp_ms: now,
        ..Proposal::default()
    };
    let h1 = proposal_hash(&keccak256, &p1);
    let p2 = Proposal {
        view: 3,
        height: 2,
        parent: h1,
        timestamp_ms: now + 1,
        ..Proposal::default()
    };
    let h2 = proposal_hash(&keccak256, &p2);
    node.deliver(from(1), TOPIC, propose(&keys[1], p1)).unwrap();
    // The proposal of view 3 and two votes for it arrive while node 3 is in view 2.
    node.deliver(from(2), TOPIC, propose(&keys[2], p2)).unwrap();
    for i in [1, 2] {
        node.deliver(from(i), TOPIC, vote(&keys[i], 3, h2)).unwrap();
    }
    // View 2 is notarized: node 3 enters view 3, votes for the held proposal, and its
    // vote is the third.
    for i in [1, 2] {
        node.deliver(from(i), TOPIC, vote(&keys[i], 2, h1)).unwrap();
    }
    let s = node.simplex_state().unwrap();
    assert_eq!((s.view, s.tip_view, s.tip_hash), (4, 3, h2));
}

/// The messages of tip fetching (spec 08 §5a): a validator that holds the
/// leader's proposal but not its parent's notarization asks the leader,
/// once per view; the leader answers a `Fetch` its delivering validator
/// signed with its tip certificate and tip, under the budget it shares with
/// stale messages, and nothing else.
#[test]
#[allow(clippy::too_many_lines)]
fn tip_fetching_messages_are_checked_and_bounded() {
    let keys = keys(4);
    let kernel = kernel_module();
    let genesis = genesis(&keys, address(&keys[0]));
    let mut sim = Sim::new(kernel, &genesis, &keys, 0, &at(10_000), 20).unwrap();
    // Run until node 0 is the leader of its current view and holds a notarized tip.
    assert!(
        sim.run_until(20 * SLOT_MS, |s| {
            let st = simplex(s, 0);
            st.tip_height >= 2 && leader(st.view, 4) == 0 && !st.voted
        })
        .unwrap()
    );
    for node in &mut sim.nodes {
        node.take_outbound();
    }
    let st = simplex(&sim, 0);
    let view = st.view;
    let fetch = |key: &SigningKey, view: u64| ConsensusMessage::Fetch {
        view,
        signature: signed(key, KIND_FETCH, view, [0; 32]).signature,
    };
    // A validator's Fetch, delivered by that validator, draws the tip certificate and the
    // tip; the entry certificate is the tip's, so that is all.
    let asker = validator_id(&keys[2]);
    sim.nodes[0]
        .deliver(asker, TOPIC, fetch(&keys[2], view).to_bytes())
        .unwrap();
    let sent = sends(&mut sim.nodes[0], &asker);
    assert_eq!(sent.len(), 1, "{sent:?}");
    let ConsensusMessage::Certificate {
        certificate,
        proposal: Some(tip),
    } = &sent[0]
    else {
        panic!("{sent:?}")
    };
    assert_eq!(certificate.hash, st.tip_hash);
    assert_eq!(proposal_hash(&keccak256, tip), st.tip_hash);
    // Once per peer per view: again, or after a stale vote, nothing more.
    sim.nodes[0]
        .deliver(asker, TOPIC, fetch(&keys[2], view).to_bytes())
        .unwrap();
    sim.nodes[0]
        .deliver(asker, TOPIC, vote(&keys[2], 1, [0; 32]))
        .unwrap();
    assert!(sends(&mut sim.nodes[0], &asker).is_empty());
    // A Fetch replayed by another peer, signed by a non-validator, or forged, draws nothing.
    let other = validator_id(&keys[3]);
    let stranger = SigningKey::from_slice(&[0x77; 32]).unwrap();
    for m in [
        fetch(&keys[2], view),
        fetch(&stranger, view),
        ConsensusMessage::Fetch {
            view,
            signature: Signature([3; 65]),
        },
    ] {
        sim.nodes[0].deliver(other, TOPIC, m.to_bytes()).unwrap();
    }
    assert!(sends(&mut sim.nodes[0], &other).is_empty());
    // The asking side: node 1 holds a proposal of node 0 in its view on a parent it has
    // never seen, and asks node 0, once.
    let node = &mut sim.nodes[1];
    let st1 = node.simplex_state().unwrap();
    let unknown = [0xAB; 32];
    let lacking = |view: u64, parent: [u8; 32], height: u64| Proposal {
        view,
        height,
        parent,
        timestamp_ms: st1.tip_timestamp_ms + 1,
        ..Proposal::default()
    };
    let leader_of = |v: u64| leader(v, 4);
    let mut v = st1.view;
    while leader_of(v) != 0 {
        v += 1;
    }
    assert_eq!(v, st1.view);
    let leader_id = validator_id(&keys[0]);
    // A proposal of a view far ahead asks for nothing, so that a leader cannot use one
    // up to suppress the node's fetches in every view up to it.
    node.deliver(
        leader_id,
        TOPIC,
        propose(&keys[0], lacking(v + 4_000, [0xAD; 32], st1.tip_height + 2)),
    )
    .unwrap();
    assert!(sends(node, &leader_id).is_empty());
    node.deliver(
        leader_id,
        TOPIC,
        propose(&keys[0], lacking(v, unknown, st1.tip_height + 2)),
    )
    .unwrap();
    let fetched = sends(node, &leader_id);
    assert_eq!(fetched.len(), 1, "{fetched:?}");
    let ConsensusMessage::Fetch {
        view: asked_view, ..
    } = fetched[0]
    else {
        panic!("{fetched:?}")
    };
    assert_eq!(asked_view, v);
    // Not twice in one view, not for a proposal on its own tip, nor when the leader is
    // the one behind (a parent it holds from a view at or below its tip's).
    node.deliver(
        leader_id,
        TOPIC,
        propose(&keys[0], lacking(v, [0xAC; 32], st1.tip_height + 2)),
    )
    .unwrap();
    let mut w = v + 1;
    while leader_of(w) != 0 {
        w += 1;
    }
    let tip = notarized_in(node, st1.tip_view).unwrap();
    node.deliver(
        leader_id,
        TOPIC,
        propose(&keys[0], lacking(w, tip.parent, tip.height)),
    )
    .unwrap();
    node.deliver(leader_id, TOPIC, propose(&keys[0], lacking(w, [0; 32], 1)))
        .unwrap();
    assert!(
        sends(node, &leader_id)
            .iter()
            .all(|m| !matches!(m, ConsensusMessage::Fetch { .. }))
    );
    assert!(holds_proposal(
        node,
        &proposal_hash(&keccak256, &lacking(v, unknown, st1.tip_height + 2))
    ));
}

/// Most bytes of proposals one sync answer carries (spec 08 §7a).
const SYNC_BYTES: usize = 8 << 20;

/// An observer that the test hands, signed by its validators, the
/// proposals of `heights` with about `bytes` of junk transactions each, in
/// the views after its current one, and the votes that notarize each;
/// with `together`, the finalize votes for the last alone, which finalize
/// them all under one certificate, and otherwise each its own.
fn finalize_big(
    node: &mut Node,
    keys: &[SigningKey],
    heights: std::ops::RangeInclusive<u64>,
    bytes: usize,
    together: bool,
) {
    let last = *heights.end();
    for height in heights {
        let state = node.simplex_state().unwrap();
        let view = state.view;
        let proposal = Proposal {
            view,
            height,
            parent: state.tip_hash,
            timestamp_ms: state.tip_timestamp_ms.max(node.now_ms()) + 1,
            txs: Seq(vec![vec![0xAB; bytes / 8]; 8]),
            ..Proposal::default()
        };
        let hash = proposal_hash(&keccak256, &proposal);
        let leader = &keys[leader(view, keys.len())];
        node.deliver(validator_id(leader), TOPIC, propose(leader, proposal))
            .unwrap();
        for key in &keys[..3] {
            node.deliver(validator_id(key), TOPIC, vote(key, view, hash))
                .unwrap();
        }
        if !together || height == last {
            for key in &keys[..3] {
                node.deliver(validator_id(key), TOPIC, finalize(key, view, hash))
                    .unwrap();
            }
        }
    }
    assert_eq!(node.finalized_height().unwrap(), last);
}

/// What `node` answers a peer's sync request from `from`.
fn sync_answer(node: &mut Node, from: u64) -> SyncResponse {
    use orange_abi::chain::SyncRequest;
    use orange_abi::types::Input;
    node.take_outbound();
    node.step(Input::Request {
        peer: [7; 32],
        request_id: 1,
        payload: SyncRequest { from_height: from }.to_bytes(),
    })
    .unwrap();
    node.take_outbound()
        .into_iter()
        .find_map(|m| match m {
            Outbound::Respond { payload, .. } => Some(SyncResponse::from_bytes(&payload).unwrap()),
            _ => None,
        })
        .unwrap()
}

/// The heights of an answer's proposals, its bytes of proposals, and
/// whether its certificate names its last proposal.
fn shape(answer: &SyncResponse) -> (Vec<u64>, usize, bool) {
    let proposals = &answer.proposals.0;
    let bytes = proposals.iter().map(|p| p.to_bytes().len()).sum();
    let certified = answer.certificate.as_ref().map(|c| c.hash)
        == proposals.last().map(|p| proposal_hash(&keccak256, p));
    (
        proposals.iter().map(|p| p.height).collect(),
        bytes,
        certified,
    )
}

/// A sync answer carries at most `SYNC_BYTES` of proposals, cut back to
/// end at the head of a lower height's certificate, unless the shortest
/// batch there is is longer, so that it always carries blocks (spec 08
/// §7a). Before, sixteen proposals near the 2 MiB cap made an answer longer
/// than a frame of spec 09 §2, which the asker closed the connection on,
/// and on the same answer every time it asked again.
#[test]
fn sync_answers_are_cut_back_to_fit_a_frame() {
    let keys = keys(4);
    let genesis = genesis(&keys, address(&keys[0]));
    let mut node = Node::open(kernel_module(), &genesis, at(10_000)).unwrap();
    node.start(None).unwrap();
    let mib = 1 << 20;
    // Six blocks of nearly 2 MiB, each finalized alone: four fit.
    finalize_big(&mut node, &keys, 1..=6, 2 * mib - 4_096, false);
    let (heights, bytes, certified) = shape(&sync_answer(&mut node, 1));
    assert_eq!(heights, vec![1, 2, 3, 4]);
    assert!(bytes <= SYNC_BYTES && certified, "{bytes}");
    // Three more under one certificate: from 5, only 5 and 6 end at a
    // certificate's head and fit; from 7, all three fit.
    finalize_big(&mut node, &keys, 7..=9, 2 * mib - 4_096, true);
    let (heights, _, certified) = shape(&sync_answer(&mut node, 5));
    assert_eq!(heights, vec![5, 6]);
    assert!(certified);
    let (heights, _, certified) = shape(&sync_answer(&mut node, 7));
    assert_eq!(heights, vec![7, 8, 9]);
    assert!(certified);
    // Five under one certificate are the shortest batch from 10, however long.
    finalize_big(&mut node, &keys, 10..=14, 2 * mib - 4_096, true);
    let (heights, bytes, certified) = shape(&sync_answer(&mut node, 10));
    assert_eq!(heights, vec![10, 11, 12, 13, 14]);
    assert!(bytes > SYNC_BYTES && certified, "{bytes}");
    // Small blocks are served sixteen at a time, as before.
    finalize_big(&mut node, &keys, 15..=40, 1_000, false);
    let (heights, _, certified) = shape(&sync_answer(&mut node, 15));
    assert_eq!(heights, (15..=30).collect::<Vec<_>>());
    assert!(certified);
}

/// Has `node` ask for blocks, by a proposal far above its tip, and answers it
/// with `payload`: its finalized height then.
fn take_answer(node: &mut Node, keys: &[SigningKey], payload: Vec<u8>) -> u64 {
    use orange_abi::types::Input;
    let state = node.simplex_state().unwrap();
    let leader = &keys[leader(state.view, keys.len())];
    let far = Proposal {
        view: state.view,
        height: state.tip_height + 50,
        ..Proposal::default()
    };
    node.deliver(validator_id(leader), TOPIC, propose(leader, far))
        .unwrap();
    let state = node.simplex_state().unwrap();
    assert!(state.sync_pending);
    let request_id = state.sync_request_id;
    node.step(Input::Response {
        request_id,
        payload,
    })
    .unwrap();
    assert!(!node.simplex_state().unwrap().sync_pending);
    node.finalized_height().unwrap()
}

/// A sync answer is decoded no further than it is what the votes finalized
/// (spec 08 §7a), and every honest one is taken, the longest included.
/// Before, any peer asked for blocks could answer with a frame of empty
/// transactions, which took the driver two dozen times its length in memory,
/// a fault each.
#[test]
fn sync_answers_are_decoded_only_as_far_as_the_votes_vouch() {
    let keys = keys(4);
    let genesis = genesis(&keys, address(&keys[0]));
    let open = || {
        let mut node = Node::open(kernel_module(), &genesis, at(10_000)).unwrap();
        node.start(None).unwrap();
        node
    };
    let mut ahead = open();
    // Five blocks of nearly 2 MiB under one certificate, longer than `SYNC_BYTES`.
    finalize_big(&mut ahead, &keys, 1..=5, (2 << 20) - 4_096, true);
    let honest = sync_answer(&mut ahead, 1);
    let (heights, bytes, _) = shape(&honest);
    assert!(heights == [1, 2, 3, 4, 5] && bytes > SYNC_BYTES);
    let mut node = open();
    let empty = |count: usize| Proposal {
        txs: Seq(vec![Vec::new(); count]),
        ..Proposal::default()
    };
    // A frame of empty transactions in one proposal, and in as many proposals
    // as fit, of the most transactions a proposal has, under the real votes
    // and over the real head.
    let mut one = honest.clone();
    one.proposals.0 = vec![empty(15 << 20)];
    assert_eq!(take_answer(&mut node, &keys, one.to_bytes()), 0);
    let mut many = honest.clone();
    let head = many.proposals.0.pop().unwrap();
    many.proposals.0 = vec![empty(8); (13 << 20) / empty(8).to_bytes().len()];
    many.proposals.0.push(head);
    // Decoding them all takes over twice this.
    let budget = std::mem::replace(&mut node.kernel_gas, 1 << 29);
    assert_eq!(take_answer(&mut node, &keys, many.to_bytes()), 0);
    node.kernel_gas = budget;
    // One block short at either end, or one that is not the parent the next names.
    let changes: [fn(&mut Vec<Proposal>); 4] = [
        |p| drop(p.remove(0)),
        |p| drop(p.pop()),
        |p| p[2].timestamp_ms += 1,
        |p| p[0] = p[1].clone(),
    ];
    for change in changes {
        let mut other = honest.clone();
        change(&mut other.proposals.0);
        assert_eq!(take_answer(&mut node, &keys, other.to_bytes()), 0);
    }
    assert_eq!(take_answer(&mut node, &keys, honest.to_bytes()), 5);
}

/// A node that dies part way through executing a batch finalized under one
/// certificate comes back at the last block it executed, with that block as
/// its tip, not the certificate's head under that block's height (spec 08
/// §7, spec 22 §5). Before, it proposed on a parent at the wrong height and
/// refused every honest proposal, and the head's own certificate did not
/// move it.
#[test]
fn a_restart_inside_a_batch_takes_the_executed_block_as_the_tip() {
    use orange_host::Storage;
    use orange_node::StoreConfig;
    let dir = orange_scratch::Scratch::new("node-consensus", "inside-batch");
    let keys = keys(4);
    let genesis = genesis(&keys, address(&keys[0]));
    let config = orange_node::NodeConfig {
        store: StoreConfig::Disk(dir.to_path_buf()),
        ..at(10_000)
    };
    let mut node = Node::open(kernel_module(), &genesis, config.clone()).unwrap();
    node.start(None).unwrap();
    finalize_big(&mut node, &keys, 1..=2, 80, false);
    // The driver's data as the crash leaves it, before the batch.
    let (persisted, resumed) = (node.persisted(), node.persisted_driver_state.clone());
    finalize_big(&mut node, &keys, 3..=3, 80, false);
    let third = node.simplex_state().unwrap();
    assert_eq!(third.tip_height, 3);
    drop(node);
    // The batch is blocks 3 and 4 under block 4's certificate, which is what
    // the block log holds for block 3; block 4 was not executed.
    let head = Proposal {
        view: third.view,
        height: 4,
        parent: third.tip_hash,
        timestamp_ms: third.tip_timestamp_ms + 1,
        ..Proposal::default()
    };
    let hash = proposal_hash(&keccak256, &head);
    let certificate = Certificate {
        kind: KIND_FINALIZE,
        view: head.view,
        hash,
        votes: Seq((0..3u32)
            .map(|validator| SignedVote {
                validator,
                signature: signed(&keys[validator as usize], KIND_FINALIZE, head.view, hash)
                    .signature,
            })
            .collect()),
    };
    let mut store = orange_store::DiskStore::open(&dir).unwrap();
    let log = [b"local/log/cert/".as_slice(), &3u64.to_le_bytes()].concat();
    assert!(store.get(&log).is_some());
    store.set(&log, &certificate.to_bytes());
    store.flush().unwrap();
    drop(store);
    let config = orange_node::NodeConfig {
        persisted,
        ..config
    };
    let mut node = Node::open(kernel_module(), &genesis, config).unwrap();
    node.start(resumed).unwrap();
    let state = node.simplex_state().unwrap();
    assert_eq!((state.finalized_height, state.tip_height), (3, 3));
    assert_eq!(
        (state.tip_hash, state.tip_timestamp_ms),
        (third.tip_hash, third.tip_timestamp_ms)
    );
    assert_eq!(state.view, head.view + 1);
    // The head's certificate, from a peer, makes the head the tip and final.
    let message = ConsensusMessage::Certificate {
        certificate,
        proposal: Some(head),
    };
    node.deliver(validator_id(&keys[1]), TOPIC, message.to_bytes())
        .unwrap();
    let state = node.simplex_state().unwrap();
    assert_eq!((state.tip_height, state.tip_hash), (4, hash));
    assert_eq!(node.finalized_height().unwrap(), 4);
    finalize_big(&mut node, &keys, 5..=5, 80, false);
}

/// The certificate of three validators' finalize votes for `(view, hash)`.
fn finalized_by_three(keys: &[SigningKey], view: u64, hash: [u8; 32]) -> Certificate {
    let vote = |validator: u32| SignedVote {
        validator,
        signature: signed(&keys[validator as usize], KIND_FINALIZE, view, hash).signature,
    };
    Certificate {
        kind: KIND_FINALIZE,
        view,
        hash,
        votes: Seq((0..3).map(vote).collect()),
    }
}

/// A node that takes an executed block from the block log keeps the newest
/// entry certificate it has seen (spec 08 §7): its own, when it timed out of
/// views after the block's, and the block's, when that names a view the node
/// has not left, though its tip is the block already. Before, the first lost
/// the certificate that brings a peer behind to its view, and the second
/// stayed in a view it had seen certified.
#[test]
fn a_restart_keeps_the_newest_entry_certificate() {
    use orange_host::Storage;
    use orange_node::StoreConfig;
    for skipped in [true, false] {
        let dir = orange_scratch::Scratch::new("node-consensus", "newest-entry");
        let keys = keys(4);
        let genesis = genesis(&keys, address(&keys[0]));
        let config = orange_node::NodeConfig {
            store: StoreConfig::Disk(dir.to_path_buf()),
            ..at(10_000)
        };
        let mut node = Node::open(kernel_module(), &genesis, config.clone()).unwrap();
        node.start(None).unwrap();
        finalize_big(&mut node, &keys, 1..=2, 80, false);
        let second = node.simplex_state().unwrap();
        let view = second.view;
        let third = Proposal {
            view,
            height: 3,
            parent: second.tip_hash,
            timestamp_ms: second.tip_timestamp_ms + 1,
            ..Proposal::default()
        };
        let hash = proposal_hash(&keccak256, &third);
        // It times out of three views before it hears of block 3, or notarizes it.
        let quorum_for = |node: &mut Node, view: u64, hash: [u8; 32]| {
            for key in &keys[..3] {
                node.deliver(validator_id(key), TOPIC, vote(key, view, hash))
                    .unwrap();
            }
        };
        if skipped {
            (view..view + 3).for_each(|w| quorum_for(&mut node, w, [0; 32]));
        } else {
            let by = &keys[leader(view, 4)];
            node.deliver(validator_id(by), TOPIC, propose(by, third.clone()))
                .unwrap();
            quorum_for(&mut node, view, hash);
        }
        let before = node.simplex_state().unwrap();
        assert_eq!(before.view, if skipped { view + 3 } else { view + 1 });
        assert_eq!(before.tip_height, if skipped { 2 } else { 3 });
        // The crash: block 3 is finalized and executed, the driver's data is not.
        let (persisted, resumed) = (node.persisted(), node.persisted_driver_state.clone());
        let message = ConsensusMessage::Certificate {
            certificate: finalized_by_three(&keys, view, hash),
            proposal: Some(third),
        };
        node.deliver(validator_id(&keys[1]), TOPIC, message.to_bytes())
            .unwrap();
        assert_eq!(node.finalized_height().unwrap(), 3);
        drop(node);
        if !skipped {
            // What finalized it was the certificate of a block on it, a view later.
            let mut store = orange_store::DiskStore::open(&dir).unwrap();
            let log = [b"local/log/cert/".as_slice(), &3u64.to_le_bytes()].concat();
            let above = finalized_by_three(&keys, view + 1, [7; 32]);
            store.set(&log, &above.to_bytes());
            store.flush().unwrap();
        }
        let config = orange_node::NodeConfig {
            persisted,
            ..config
        };
        let mut node = Node::open(kernel_module(), &genesis, config).unwrap();
        node.start(resumed).unwrap();
        let state = node.simplex_state().unwrap();
        assert_eq!((state.finalized_height, state.tip_hash), (3, hash));
        let entry = &node.persisted()[b"simplex/entry".as_slice()];
        let entry = Certificate::from_bytes(entry).unwrap();
        let newest = if skipped { view + 2 } else { view + 1 };
        assert_eq!((entry.view, state.view), (newest, newest + 1));
    }
}

/// How many entries of the tables of views `node` holds.
fn view_rows(node: &Node) -> usize {
    let tables: [&[u8]; 4] = [b"votes/", b"fin/", b"part/", b"sig/"];
    node.persisted()
        .keys()
        .filter(|k| tables.iter().any(|t| k.starts_with(t)))
        .count()
}

/// What `node` keeps of what validators signed for views far ahead.
fn ahead_of(node: &Node) -> Vec<AheadSigned> {
    Seq::from_bytes(&node.persisted()[b"simplex/ahead".as_slice()])
        .unwrap()
        .0
}

/// What a validator signs for views nobody is in takes a node a bounded
/// room, and what a node behind needs of it still moves the node (spec 08
/// §5). Before, every such vote stayed, for any of the epoch's `2^32` views
/// and any number of hashes in each.
#[test]
fn a_signer_holds_bounded_room_for_views_far_ahead() {
    let keys = keys(4);
    let genesis = genesis(&keys, address(&keys[0]));
    let mut node = Node::open(kernel_module(), &genesis, at(10_000)).unwrap();
    node.start(None).unwrap();
    let node = &mut node;
    let hand = |node: &mut Node, by: usize, payload: Vec<u8>| {
        node.deliver(validator_id(&keys[by]), TOPIC, payload)
            .unwrap();
    };
    let view_of = |node: &Node| node.simplex_state().unwrap().view;
    let zero = [0; 32];
    assert_eq!(view_of(node), 1);
    let rows = view_rows(node);
    for w in 100..140 {
        hand(node, 3, vote(&keys[3], w, [1; 32]));
        hand(node, 3, vote(&keys[3], w, zero));
        hand(node, 3, finalize(&keys[3], w, [1; 32]));
        if leader(w, 4) == 3 {
            let proposal = Proposal {
                view: w,
                height: 1,
                ..Proposal::default()
            };
            hand(node, 3, propose(&keys[3], proposal));
        }
    }
    // An old message replayed, and one held already, displace nothing.
    let ahead = ahead_of(node);
    hand(node, 3, vote(&keys[3], 100, zero));
    hand(node, 3, vote(&keys[3], 139, zero));
    assert_eq!(ahead_of(node), ahead);
    assert_eq!((ahead.len(), view_rows(node)), (16, rows));
    assert!(ahead.iter().all(|a| a.view >= 135), "{ahead:?}");
    // A certificate that fails leaves nothing of its votes that verify.
    let mut certificate = finalized_by_three(&keys, 200, [5; 32]);
    certificate.votes.0[2].signature = Signature([7; 65]);
    let message = ConsensusMessage::Certificate {
        certificate,
        proposal: None,
    };
    hand(node, 0, message.to_bytes());
    assert_eq!(view_rows(node), rows);
    // A second hash beside one kept is an equivocation.
    assert_eq!(equivocations(node), 0);
    hand(node, 3, vote(&keys[3], 139, [2; 32]));
    assert_eq!(equivocations(node), 1);
    // In a near view only a signer's first hash is kept.
    for n in 1..20 {
        hand(node, 2, vote(&keys[2], 5, [n; 32]));
        hand(node, 2, finalize(&keys[2], 5, [n; 32]));
    }
    // The first vote and its record, and the same of the finalize vote.
    assert_eq!(view_rows(node), rows + 4);
    // Two more timeout votes for a view the flood reached make a quorum there.
    for by in [0, 1] {
        assert_eq!(view_of(node), 1);
        hand(node, by, vote(&keys[by], 139, zero));
    }
    assert_eq!(view_of(node), 140);
    // A vote kept while its view was far ahead counts with those that come
    // once the node is near.
    hand(node, 0, vote(&keys[0], 160, zero));
    for (by, key) in keys.iter().enumerate().take(3) {
        hand(node, by, vote(key, 145, zero));
    }
    assert_eq!((view_of(node), ahead_of(node).len()), (146, 0));
    for by in [1, 2] {
        hand(node, by, vote(&keys[by], 160, zero));
    }
    assert_eq!(view_of(node), 161);
    // So do block votes and finalize votes, and a certificate does at once.
    for (by, key) in keys.iter().enumerate().take(3) {
        hand(node, by, vote(key, 200, [3; 32]));
    }
    assert_eq!(view_of(node), 201);
    for (by, key) in keys.iter().enumerate().take(3) {
        hand(node, by, finalize(key, 240, [4; 32]));
    }
    assert_eq!(view_of(node), 241);
    let message = ConsensusMessage::Certificate {
        certificate: finalized_by_three(&keys, 300, [6; 32]),
        proposal: None,
    };
    hand(node, 0, message.to_bytes());
    assert_eq!(view_of(node), 301);
}
