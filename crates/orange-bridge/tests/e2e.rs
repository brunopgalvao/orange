//! orange to Ethereum end to end (spec 17): four validators run the DKG of
//! spec 15 §6 until finalized blocks carry threshold certificates; a
//! contract on the orange chain sends two messages through the outbox; the relayer
//! library turns a stored certificate into a light-client submission and
//! the outbox slots into inbox proofs; on revm the light client accepts the
//! submission, the inbox the proofs, and the recipient contract observes the
//! payloads, the second only in the next rate-limit window. Along the way
//! the submission is refused with a forged signature, by a verifier of
//! another chain and when replayed, and the messages are refused with a
//! tampered proof, before their delay, while paused and when replayed.
//! A leader that puts a false anchor in its proposal gets the block
//! finalized but never certified: shareholders sign only anchors that match
//! their own execution, and the one that signs it anyway is slashed. Over
//! several epochs the group key rotates, and a version-2 light client
//! follows the handoffs the chain records and keeps verifying, while it
//! refuses what the shareholders of an old key sign and a key past its age.
//! A client that a valid rotation to a superseded key set strands is seen
//! by the relayer, which says so, and its owner recovers it from the
//! handoff out of its previous key set (spec 17 §5.4).

mod support;

use std::collections::BTreeMap;

use k256::ecdsa::SigningKey;
use orange_abi::bridge::{Message, anchor};
use orange_abi::bulk::{BulkLane, MIN_BODY_BLOCKS};
use orange_abi::chain::consensus::{
    KIND_PROPOSE, MAX_PROPOSAL_BYTES, TOPIC, leader, signing_preimage,
};
use orange_abi::chain::{
    ConsensusMessage, GenesisParams, Proposal, Receipt, Signature, proposal_hash,
};
use orange_abi::codec::Seq;
use orange_abi::governance::{Call, GOVERNANCE_ADDRESS};
use orange_abi::rotation::keys as rotation_keys;
use orange_abi::rotation::{
    ThresholdEvidence, certificate_bytes, certificate_message, rotation_message,
};
use orange_abi::staking::{
    DkgRequest, DkgRun, GWEI, KeySetRecord, KeystoreRequest, PartialShare, STAKING_ADDRESS,
    StakingAction, StakingParams, StakingStatus, keys as skeys, query as staking_query,
};
use orange_abi::{Decode, Encode};
use orange_bridge::abi::{self, Value};
use orange_bridge::{
    Error, InboxConfig, Skip, Submission, execute_calldata, finality_proof, group_key,
    light_client_v2_args, message_hash, recovery, rotation, rotations_from, sent_messages,
    slot_proof, stranded, submission_covering, submission_covering_key, verifier_v2_args,
};
use orange_node::keystore::{Keystore, encryption_key};
use orange_node::{HISTORY_KEYS_PER_BLOCK, Node, NodeConfig, Sim, validator_id};
use orange_rpc::Rpc;
use orange_trie::keccak256;
use serde_json::json;
use support::eth::{ETH_CHAIN_ID, Eth, init_code, word_u64};
use support::orange::{CHAIN_ID, address, create_address, genesis, kernel_module, key, tx};

const SLOT_MS: u64 = 200;
const DEPLOYER: [u8; 20] = [0xD0; 20];
const RELAYER: [u8; 20] = [0xEE; 20];
const OWNER: [u8; 20] = [0x0A; 20];
const GUARDIAN: [u8; 20] = [0x0B; 20];
const DELAY: u64 = 3_600;
const WINDOW: u64 = 86_400;
const MAX_KEY_AGE: u64 = 2;
/// The owner of the version-2 light client (spec 17 §5.4).
const LIGHT_CLIENT_OWNER: [u8; 20] = [0x0C; 20];

fn status(sim: &mut Sim, node: usize) -> StakingStatus {
    let r = sim.nodes[node].query(staking_query::STAKING, &[]).unwrap();
    StakingStatus::from_bytes(&r.body).unwrap()
}

/// Submits `raw` to node 0 and waits until it has a receipt there.
fn included(sim: &mut Sim, raw: &[u8]) -> Receipt {
    let hash = sim.submit(0, raw).unwrap();
    assert!(
        sim.run_until(40 * SLOT_MS, |s| s.nodes[0]
            .receipt(&hash)
            .unwrap()
            .is_some())
            .unwrap()
    );
    sim.nodes[0].receipt(&hash).unwrap().unwrap()
}

fn relay(
    alice: &SigningKey,
    nonce: u64,
    caller: [u8; 20],
    recipient: [u8; 20],
    payload: &[u8],
) -> Vec<u8> {
    let data = abi::call(
        "relay(uint64,address,bytes)",
        &[
            Value::uint(u128::from(ETH_CHAIN_ID)),
            Value::address(&recipient),
            Value::Bytes(payload.to_vec()),
        ],
    );
    tx(alice, nonce, Some(caller), 1_000, &data, 300_000)
}

/// Four validators with stake whose epoch-0 DKG has adopted a key set, and
/// `alice`, funded and the governance key.
fn certifying_chain(epoch_blocks: u64, alice: &SigningKey) -> (Sim, Vec<SigningKey>) {
    certifying_chain_with(epoch_blocks, alice, &NodeConfig::default())
}

/// [`certifying_chain`] with every node configured as `template`, its clock
/// aside.
fn certifying_chain_with(
    epoch_blocks: u64,
    alice: &SigningKey,
    template: &NodeConfig,
) -> (Sim, Vec<SigningKey>) {
    let validators: Vec<SigningKey> = (1..=4).map(|i| key(0x30 + i)).collect();
    let staking = StakingParams {
        epoch_blocks,
        unbonding_epochs: MAX_KEY_AGE + 2,
        min_stake: 0,
        max_validators: 0,
        dkg_phase_blocks: if epoch_blocks < 24 { 2 } else { 4 },
        max_key_age: MAX_KEY_AGE,
        ..StakingParams::default()
    };
    let mut genesis = genesis(&validators, &[address(alice)], SLOT_MS, Some(staking));
    let mut params = GenesisParams::from_bytes(&genesis.params).unwrap();
    params.upgrades.governance = address(alice);
    genesis.params = params.to_bytes();
    let config = NodeConfig {
        now_ms: 10_000,
        ..template.clone()
    };
    let mut sim = Sim::new(kernel_module(), &genesis, &validators, 0, &config, 20).unwrap();
    assert!(
        sim.run_until(80 * SLOT_MS, |s| (0..4)
            .all(|i| status(s, i).active.is_some()))
            .unwrap()
    );
    (sim, validators)
}

#[test]
#[allow(clippy::too_many_lines)]
fn messages_cross_from_orange_to_ethereum() {
    let alice = key(0x11);
    // The DKG of epoch 0 adopts key set 0; its first point is the group key. The epoch is
    // long enough that the key does not rotate in this test.
    let (mut sim, _) = certifying_chain(200, &alice);
    let compressed = status(&mut sim, 0).group_key;
    assert_eq!(compressed.len(), 96);
    // Before the key, finalized blocks have no threshold certificate.
    assert!(finality_proof(&mut sim.nodes[0], 1).unwrap().is_none());

    // The Ethereum side's addresses are known before anything is deployed there:
    // verifier, light client, inbox, recipient, in that order from the deployer.
    let recipient = create_address(&DEPLOYER, 3);

    // On the orange chain: deploy the caller contract and send two messages through it.
    let deployed = included(
        &mut sim,
        &tx(&alice, 0, None, 0, &init_code("OutboxCaller"), 1_000_000),
    );
    let caller = deployed.contract.unwrap();
    let first = included(
        &mut sim,
        &relay(&alice, 1, caller, recipient, b"to ethereum"),
    );
    let second = included(&mut sim, &relay(&alice, 2, caller, recipient, b"and again"));
    let messages: Vec<(Message, [u8; 32])> = [&first, &second]
        .iter()
        .flat_map(|r| sent_messages(CHAIN_ID, &r.logs.0))
        .collect();
    assert_eq!(messages.len(), 2);
    for (m, hash) in &messages {
        assert_eq!(message_hash(m), *hash);
        assert_eq!(
            (m.sender, m.recipient, m.value, m.dest_chain_id),
            (caller, recipient, 1_000, ETH_CHAIN_ID)
        );
    }
    let sent_at = second.height;

    // The relayer finds a certified proposal anchoring a height at or after both sends.
    let mut submission = None;
    for _ in 0..20 {
        let target = sim.nodes[0].finalized_height().unwrap() + 2;
        assert!(
            sim.run_until(40 * SLOT_MS, |s| s.nodes[0].finalized_height().unwrap()
                >= target)
                .unwrap()
        );
        submission = submission_covering(&mut sim.nodes[0], sent_at).unwrap();
        if submission.is_some() {
            break;
        }
    }
    let submission = submission.expect("a certificate anchors the sends");
    assert!(submission.anchor_height >= sent_at && submission.anchor_height < submission.height);
    assert_eq!(submission.key_id, Some(0));
    // The anchor is the state root the chain committed to at that height.
    let header = sim.nodes[0]
        .block_by_number(submission.anchor_height)
        .unwrap()
        .unwrap();
    assert_eq!(submission.anchor_root, header.state_root);
    for i in 1..4 {
        assert_eq!(
            sim.nodes[i]
                .block_by_number(submission.anchor_height)
                .unwrap()
                .unwrap()
                .state_root,
            header.state_root
        );
    }
    let proofs: Vec<_> = messages
        .iter()
        .map(|(m, _)| {
            slot_proof(&mut sim.nodes[0], m.nonce, submission.anchor_height)
                .unwrap()
                .unwrap()
        })
        .collect();
    for p in &proofs {
        assert_eq!(p.root(), header.state_root);
    }

    // On Ethereum: the version-2 verifier, the light client holding key set 0, the inbox
    // (one message per window) and the recipient.
    let mut eth = Eth::new();
    let key = group_key(&compressed).unwrap();
    let verifier = eth.deploy(
        DEPLOYER,
        &init_code("OrangeFinalityVerifierV2"),
        &verifier_v2_args(CHAIN_ID),
    );
    let client = eth.deploy(
        DEPLOYER,
        &init_code("OrangeLightClientV2"),
        &light_client_v2_args(&verifier, 0, &key, 200, MAX_KEY_AGE, &LIGHT_CLIENT_OWNER),
    );
    let config = InboxConfig {
        light_client: client,
        first_nonce: 1,
        owner: OWNER,
        guardian: GUARDIAN,
        delay: DELAY,
        window: WINDOW,
        max_messages: 1,
        max_value: 10_000,
    };
    let inbox = eth.deploy(
        DEPLOYER,
        &init_code("OrangeInbox"),
        &config.constructor_args(),
    );
    assert_eq!(
        eth.deploy(
            DEPLOYER,
            &init_code("MessageRecipient"),
            &abi::encode(&[Value::address(&inbox)])
        ),
        recipient
    );

    // A forged signature, and the right one for a verifier of another chain, are refused.
    let mut forged = submission.clone();
    forged.signature[100] ^= 1;
    assert!(!eth.call(RELAYER, client, &forged.calldata()).success);
    let other_verifier = eth.deploy(
        DEPLOYER,
        &init_code("OrangeFinalityVerifierV2"),
        &verifier_v2_args(CHAIN_ID + 1),
    );
    let other_client = eth.deploy(
        DEPLOYER,
        &init_code("OrangeLightClientV2"),
        &light_client_v2_args(
            &other_verifier,
            0,
            &key,
            200,
            MAX_KEY_AGE,
            &LIGHT_CLIENT_OWNER,
        ),
    );
    assert!(
        !eth.call(RELAYER, other_client, &submission.calldata())
            .success
    );
    // The certified submission is accepted, once.
    let accepted = eth.call(RELAYER, client, &submission.calldata());
    assert!(accepted.success, "{accepted:?}");
    let root = eth
        .view(
            RELAYER,
            client,
            &abi::call(
                "stateRoots(uint64)",
                &[Value::uint(u128::from(submission.anchor_height))],
            ),
        )
        .output;
    assert_eq!(root, header.state_root.to_vec());
    assert!(!eth.call(RELAYER, client, &submission.calldata()).success);
    // The relayer's view of the submission matches the stored proposal it came from.
    let stored = finality_proof(&mut sim.nodes[0], submission.height)
        .unwrap()
        .unwrap();
    assert_eq!(Submission::new(&stored).unwrap(), submission);
    assert_eq!(
        submission.proposal[anchor::ANCHOR_HEIGHT..anchor::ANCHOR_HEIGHT + 8],
        submission.anchor_height.to_le_bytes()
    );

    // A tampered proof is refused; the real ones are accepted.
    let (m1, m2) = (&messages[0].0, &messages[1].0);
    let mut tampered = proofs[0].clone();
    tampered.siblings[0][5] ^= 1;
    assert!(
        !eth.call(RELAYER, inbox, &tampered.prove_calldata(m1))
            .success
    );
    for (p, (m, _)) in proofs.iter().zip(&messages) {
        let proven = eth.call(RELAYER, inbox, &p.prove_calldata(m));
        assert!(proven.success, "{proven:?}");
    }
    assert!(
        !eth.call(RELAYER, inbox, &proofs[0].prove_calldata(m1))
            .success,
        "a replayed proof"
    );
    // Before the delay nothing executes; while paused neither.
    assert!(!eth.call(RELAYER, inbox, &execute_calldata(m1)).success);
    eth.advance(DELAY);
    assert!(
        eth.call(GUARDIAN, inbox, &abi::call("pause()", &[]))
            .success
    );
    assert!(!eth.call(RELAYER, inbox, &execute_calldata(m1)).success);
    assert!(eth.call(OWNER, inbox, &abi::call("unpause()", &[])).success);
    // The first message is delivered; the second waits for the next window.
    assert!(eth.call(RELAYER, inbox, &execute_calldata(m1)).success);
    let get = |eth: &mut Eth, signature: &str| {
        eth.view(RELAYER, recipient, &abi::call(signature, &[]))
            .output
    };
    assert_eq!(word_u64(&get(&mut eth, "received()")), 1);
    assert_eq!(word_u64(&get(&mut eth, "lastNonce()")), m1.nonce);
    assert_eq!(word_u64(&get(&mut eth, "lastSourceChainId()")), CHAIN_ID);
    assert_eq!(get(&mut eth, "lastSender()")[12..], caller);
    assert_eq!(&get(&mut eth, "lastPayload()")[64..64 + 11], b"to ethereum");
    assert!(
        !eth.call(RELAYER, inbox, &execute_calldata(m1)).success,
        "a replayed delivery"
    );
    assert!(
        !eth.call(RELAYER, inbox, &execute_calldata(m2)).success,
        "over the rate limit"
    );
    eth.advance(WINDOW);
    assert!(eth.call(RELAYER, inbox, &execute_calldata(m2)).success);
    assert_eq!(word_u64(&get(&mut eth, "received()")), 2);
    assert_eq!(&get(&mut eth, "lastPayload()")[64..64 + 9], b"and again");
    assert_eq!(word_u64(&get(&mut eth, "lastValue()")), 1_000);
}

#[test]
fn the_relayer_is_offered_anchors_the_node_still_proves_against() {
    // Every node keeps the state of its last three blocks (spec 20 §5.1).
    let alice = key(0x11);
    let template = NodeConfig {
        state_history: 3,
        ..NodeConfig::default()
    };
    let (mut sim, _) = certifying_chain_with(200, &alice, &template);
    let deployed = included(
        &mut sim,
        &tx(&alice, 0, None, 0, &init_code("OutboxCaller"), 1_000_000),
    );
    let caller = deployed.contract.unwrap();
    let sent = included(&mut sim, &relay(&alice, 1, caller, [0xAB; 20], b"kept"));
    let (message, _) = sent_messages(CHAIN_ID, &sent.logs.0).remove(0);
    let sent_at = sent.height;
    let covering = |sim: &mut Sim| submission_covering(&mut sim.nodes[0], sent_at).unwrap();
    // Whatever the relayer is offered anchors a state the node keeps, so the node proves
    // the message's slot against the anchored root.
    let provable = |sim: &mut Sim, s: &Submission| {
        let node = &mut sim.nodes[0];
        assert!(s.anchor_height >= node.oldest_state());
        let proof = slot_proof(node, message.nonce, s.anchor_height)
            .unwrap()
            .expect("the anchored state is kept");
        let header = node.block_by_number(s.anchor_height).unwrap().unwrap();
        assert_eq!(proof.root(), header.state_root);
        assert_eq!(s.anchor_root, header.state_root);
    };

    // Within the window by blocks, the newest certificates anchor heights the node keeps.
    assert!(
        sim.run_until(40 * SLOT_MS, |s| covering(s).is_some())
            .unwrap()
    );
    let within = covering(&mut sim).unwrap();
    provable(&mut sim, &within);

    // Node 0 now keeps one key write of history per block of its window, three in all:
    // every block writes more, so the node keeps the head's state only, fewer blocks than
    // `state_history` (spec 20 §5.1). Every certificate anchors below the head, a state
    // the node has pruned, so the relayer is offered none rather than one that the node
    // cannot prove against.
    sim.nodes[0].history_keys_per_block = 1;
    let shrunk = sim
        .run_until(40 * SLOT_MS, |s| {
            let node = &mut s.nodes[0];
            let head = node.block_number().unwrap();
            node.oldest_state() == head && node.finalized_height().unwrap() == head
        })
        .unwrap();
    assert!(shrunk);
    let node = &mut sim.nodes[0];
    let top = node.finalized_height().unwrap();
    let oldest = node.oldest_state();
    assert_eq!((oldest, node.state_history), (top, 3));
    let mut certified = 0;
    for h in sent_at + 1..=top {
        if let Some(s) = finality_proof(node, h)
            .unwrap()
            .and_then(|p| Submission::new(&p).ok())
        {
            assert!(s.anchor_height < oldest, "{h}");
            assert!(
                slot_proof(node, message.nonce, s.anchor_height)
                    .unwrap()
                    .is_none()
            );
            certified += 1;
        }
    }
    assert!(certified > 0);
    assert_eq!(covering(&mut sim), None);

    // With the default budget again the window grows back from the head, and the next
    // certificates anchor heights in it.
    sim.nodes[0].history_keys_per_block = HISTORY_KEYS_PER_BLOCK;
    assert!(
        sim.run_until(40 * SLOT_MS, |s| covering(s).is_some())
            .unwrap()
    );
    let again = covering(&mut sim).unwrap();
    assert!(again.anchor_height >= oldest);
    provable(&mut sim, &again);
}

#[test]
#[allow(clippy::too_many_lines)]
fn shareholders_do_not_certify_a_proposal_with_a_false_anchor() {
    let alice = key(0x11);
    let (mut sim, validators) = certifying_chain(200, &alice);
    // Validator 3, a shareholder, leaves; the test speaks for it in a view it leads.
    // The other three are exactly the threshold, so every certificate needs all of them.
    sim.crash(3);
    let byzantine = validator_id(&validators[3]);
    let in_led_view = |s: &mut Sim| {
        let first = s.nodes[0].simplex_state().unwrap();
        leader(first.view, 4) == 3
            && (1..3).all(|i| {
                let other = s.nodes[i].simplex_state().unwrap();
                other.view == first.view && other.tip_hash == first.tip_hash
            })
    };
    assert!(sim.run_until(60 * SLOT_MS, in_led_view).unwrap());
    let st = sim.nodes[0].simplex_state().unwrap();
    let executed = sim.nodes[0].block_number().unwrap();
    let forged = Proposal {
        view: st.view,
        height: st.tip_height + 1,
        parent: st.tip_hash,
        timestamp_ms: sim.now_ms.max(st.tip_timestamp_ms + 1),
        anchor_height: executed,
        anchor_root: [0x66; 32],
        txs: Seq(vec![tx(&alice, 0, Some([0x77; 20]), 1, &[], 21_000)]),
        ..Proposal::default()
    };
    let hash = proposal_hash(&keccak256, &forged);
    let digest = keccak256(&signing_preimage(
        KIND_PROPOSE,
        CHAIN_ID,
        forged.view,
        &hash,
    ));
    let (sig, rid) = validators[3].sign_prehash_recoverable(&digest).unwrap();
    let mut signature = [0u8; 65];
    signature[..64].copy_from_slice(&sig.to_bytes());
    signature[64] = rid.to_byte();
    let message = ConsensusMessage::Propose {
        proposal: forged.clone(),
        signature: Signature(signature),
    }
    .to_bytes();
    for i in 0..3 {
        sim.nodes[i]
            .deliver(byzantine, TOPIC, message.clone())
            .unwrap();
    }
    let h = forged.height;
    assert!(
        sim.run_until(40 * SLOT_MS, |s| (0..3)
            .all(|i| s.nodes[i].finalized_height().unwrap() >= h + 3))
            .unwrap()
    );
    // Consensus does not look at anchors: the forged proposal is the block at its height.
    let finalized = sim.nodes[0]
        .persisted()
        .get(&[b"final/".as_slice(), &h.to_le_bytes()].concat())
        .cloned()
        .unwrap();
    assert_eq!(finalized, hash.to_vec());
    // No certificate names it; the blocks after it are certified again.
    for height in h..=h + 3 {
        if let Some(proof) = finality_proof(&mut sim.nodes[0], height).unwrap() {
            assert_ne!(keccak256(&proof.proposal), hash);
        }
    }
    assert!(
        (h + 1..=h + 3).any(|height| finality_proof(&mut sim.nodes[0], height).unwrap().is_some())
    );
    // Validator 3 signs it all the same: its finalize vote carries a partial over the
    // forged proposal. The nodes see that the anchor is not what they executed, put the
    // evidence in a proposal, and the chain slashes validator 3 (spec 15 §5.1).
    let message = certificate_message(CHAIN_ID, 0, h, &hash);
    let partials = partials_of(&sim.nodes[0], &validators[3], 0, &message);
    let digest = keccak256(&signing_preimage(
        orange_abi::chain::consensus::KIND_FINALIZE,
        CHAIN_ID,
        forged.view,
        &hash,
    ));
    let (sig, rid) = validators[3].sign_prehash_recoverable(&digest).unwrap();
    let mut signature = [0u8; 65];
    signature[..64].copy_from_slice(&sig.to_bytes());
    signature[64] = rid.to_byte();
    let share = ConsensusMessage::FinalizeShare {
        view: forged.view,
        hash,
        signature: Signature(signature),
        partials: Seq(partials),
    }
    .to_bytes();
    for i in 0..3 {
        sim.nodes[i]
            .deliver(byzantine, TOPIC, share.clone())
            .unwrap();
    }
    let jailed = |s: &mut Sim| {
        status(s, 0)
            .records
            .0
            .iter()
            .any(|e| e.id == byzantine && e.record.jailed)
    };
    assert!(sim.run_until(40 * SLOT_MS, jailed).unwrap());
    // What is on record proves the offence by the proposal's hash preimage,
    // whatever the proposal carried.
    let records = sim.nodes[0]
        .query(
            orange_abi::rotation::query::THRESHOLD_EVIDENCE,
            &0u64.to_bytes(),
        )
        .unwrap();
    let records = Seq::<ThresholdEvidence>::from_bytes(&records.body)
        .unwrap()
        .0;
    assert!(!records.is_empty());
    for evidence in records {
        assert_eq!(evidence.kind, orange_abi::rotation::offence::ANCHOR);
        assert_eq!(evidence.subject, forged.hash_preimage(&keccak256));
        assert_eq!(
            evidence.message(CHAIN_ID, &keccak256).unwrap(),
            certificate_message(CHAIN_ID, 0, h, &hash)
        );
    }
}

/// A block longer than any transaction Ethereum's nodes accept (128 KiB) is
/// certified and submitted like any other (spec 17 §4): its finality proof
/// carries the 192 bytes its hash is made of, and the light client's code is
/// what it was when it took whole proposals.
#[test]
fn a_certified_block_over_128_kib_is_submitted_by_its_preimage() {
    let alice = key(0x11);
    let (mut sim, _) = certifying_chain(200, &alice);
    let compressed = status(&mut sim, 0).group_key;
    let raw: Vec<Vec<u8>> = (0..2)
        .map(|nonce| {
            tx(
                &alice,
                nonce,
                Some([0x77; 20]),
                0,
                &vec![0xAB; 100_000],
                4_200_000,
            )
        })
        .collect();
    let hashes: Vec<[u8; 32]> = raw.iter().map(|r| sim.submit(0, r).unwrap()).collect();
    assert!(
        sim.run_until(40 * SLOT_MS, |s| s.nodes[0]
            .receipt(&hashes[1])
            .unwrap()
            .is_some())
            .unwrap()
    );
    let height = sim.nodes[0].receipt(&hashes[0]).unwrap().unwrap().height;
    let certified = sim
        .run_until(40 * SLOT_MS, |s| {
            finality_proof(&mut s.nodes[0], height).unwrap().is_some()
        })
        .unwrap();
    assert!(certified);
    // Every node serves the same proof of the block both transactions are in.
    let proof = finality_proof(&mut sim.nodes[0], height).unwrap().unwrap();
    let tables = sim.nodes[0].persisted();
    let hash = &tables[&[b"final/".as_slice(), &height.to_le_bytes()].concat()];
    let whole = &tables[&[b"prop/".as_slice(), hash].concat()];
    let block = Proposal::from_bytes(whole).unwrap();
    assert_eq!(block.txs.0, raw);
    assert!(whole.len() > 128 << 10);
    assert_eq!(proof.proposal, block.hash_preimage(&keccak256));
    assert_eq!(proof.proposal.len(), 192);
    let submission = Submission::new(&proof).unwrap();
    assert_eq!(
        (submission.height, submission.block_hash.as_slice()),
        (height, hash.as_slice())
    );
    let mut eth = Eth::new();
    let verifier = eth.deploy(
        DEPLOYER,
        &init_code("OrangeFinalityVerifierV2"),
        &verifier_v2_args(CHAIN_ID),
    );
    let client = eth.deploy(
        DEPLOYER,
        &init_code("OrangeLightClientV2"),
        &light_client_v2_args(
            &verifier,
            0,
            &group_key(&compressed).unwrap(),
            200,
            MAX_KEY_AGE,
            &LIGHT_CLIENT_OWNER,
        ),
    );
    // The whole proposal is not what was signed.
    assert_eq!(
        eth.call(RELAYER, client, &submit_call(whole, &submission.signature))
            .output,
        support::eth::selector("InvalidCertificate()")
    );
    let accepted = eth.call(RELAYER, client, &submission.calldata());
    assert!(accepted.success, "{accepted:?}");
    let root = eth
        .view(
            RELAYER,
            client,
            &abi::call(
                "stateRoots(uint64)",
                &[Value::uint(u128::from(submission.anchor_height))],
            ),
        )
        .output;
    let header = sim.nodes[0]
        .block_by_number(submission.anchor_height)
        .unwrap()
        .unwrap();
    assert_eq!(root, header.state_root);
}

/// Uploads that fill the bulk lane (spec 06 §5.2) of 200 blocks, 256 KiB
/// each, keep no certificate from a light client: it is told of the chain's
/// progress every few blocks, all the way.
#[test]
fn a_light_client_advances_while_the_bulk_lane_is_full() {
    const FULL: u64 = 200;
    let alice = key(0x11);
    let (mut sim, _) = certifying_chain(1_000, &alice);
    for node in &mut sim.nodes {
        node.set_backend(orange_host::Backend::Native);
    }
    let compressed = status(&mut sim, 0).group_key;
    let mut eth = Eth::new();
    let verifier = eth.deploy(
        DEPLOYER,
        &init_code("OrangeFinalityVerifierV2"),
        &verifier_v2_args(CHAIN_ID),
    );
    let client = eth.deploy(
        DEPLOYER,
        &init_code("OrangeLightClientV2"),
        &light_client_v2_args(
            &verifier,
            0,
            &group_key(&compressed).unwrap(),
            1_000,
            MAX_KEY_AGE,
            &LIGHT_CLIENT_OWNER,
        ),
    );
    let mut data = vec![1, 2, 3, 4];
    data.resize(4 + 65_536, 0xAB);
    let upload = |nonce| tx(&alice, nonce, Some([0x77; 20]), 0, &data, 2_700_000);
    let lane = BulkLane {
        to: [0x77; 20],
        selector: [1, 2, 3, 4],
        // Of a nonce of two bytes; the first few are shorter.
        max_bytes: 4 * u32::try_from(upload(1_000).len()).unwrap(),
        max_gas: 4 * 2_700_000,
        max_txs: 4,
        body_blocks: MIN_BODY_BLOCKS,
    };
    let set = Call::Submit {
        target: GOVERNANCE_ADDRESS,
        data: Call::SetBulkLane { lane }.encode(),
    }
    .encode();
    let set = tx(&alice, 0, Some(GOVERNANCE_ADDRESS), 0, &set, 200_000);
    assert_eq!(included(&mut sim, &set).status, 1);

    let (mut nonce, mut full, mut told) = (1, 0, Vec::new());
    while full < FULL {
        let hashes: Vec<[u8; 32]> = (nonce..nonce + 4)
            .map(|nonce| sim.submit(0, &upload(nonce)).unwrap())
            .collect();
        nonce += 4;
        let done = sim.run_until(40 * SLOT_MS, |s| {
            s.nodes[0].receipt(&hashes[3]).unwrap().is_some()
        });
        assert!(done.unwrap());
        let receipts: Vec<Receipt> = hashes
            .iter()
            .map(|hash| sim.nodes[0].receipt(hash).unwrap().unwrap())
            .collect();
        assert!(receipts.iter().all(|r| r.status == 1));
        let height = receipts[3].height;
        full += u64::from(receipts.iter().all(|r| r.height == height));
        if full < 10 * (told.len() as u64 + 1) {
            continue;
        }
        let certified = sim.run_until(20 * SLOT_MS, |s| {
            finality_proof(&mut s.nodes[0], height).unwrap().is_some()
        });
        assert!(certified.unwrap(), "no certificate over block {height}");
        let proof = finality_proof(&mut sim.nodes[0], height).unwrap().unwrap();
        let submission = Submission::new(&proof).unwrap();
        let accepted = eth.call(RELAYER, client, &submission.calldata());
        assert!(accepted.success, "{accepted:?}");
        told.push(submission.anchor_height);
    }
    assert_eq!(told.len(), 20);
    assert!(told.windows(2).all(|w| w[0] < w[1]));
}

/// The kernel reads and hashes the whole proposal to answer with its
/// preimage, and that fits the gas of one query (spec 06 §6) for one of the
/// longest that gets votes, in ten times the transactions a block has gas
/// for: a proof that ran out of gas would keep the light client from every
/// certificate of a busy chain.
#[test]
fn the_finality_proof_of_the_longest_proposal_fits_a_query() {
    let genesis = genesis(&[key(0x31)], &[address(&key(0x11))], SLOT_MS, None);
    let block = Proposal {
        view: 1,
        height: 1,
        txs: Seq(vec![vec![0xAB; 120]; 17_300]),
        ..Proposal::default()
    };
    let room = MAX_PROPOSAL_BYTES - block.to_bytes().len();
    assert!(room < 4_096, "{room}");
    let hash = proposal_hash(&keccak256, &block);
    let config = NodeConfig {
        now_ms: 10_000,
        persisted: BTreeMap::from([
            ([b"prop/".as_slice(), &hash].concat(), block.to_bytes()),
            (
                [b"bcert/".as_slice(), &1u64.to_le_bytes()].concat(),
                certificate_bytes(0, 1, &hash, &[7; 48]),
            ),
        ]),
        ..NodeConfig::default()
    };
    let mut node = Node::open(kernel_module(), &genesis, config).unwrap();
    let proof = finality_proof(&mut node, 1).unwrap().unwrap();
    assert_eq!(proof.proposal, block.hash_preimage(&keccak256));
}

/// Validator `key`'s partial signatures over `message` with every share it
/// holds of key set `id`, its keystore having replayed the run from `node`'s
/// chain state.
fn partials_of(node: &Node, key: &SigningKey, id: u64, message: &[u8]) -> Vec<PartialShare> {
    let run = DkgRun::from_bytes(
        &node
            .state_get(&[skeys::RUN, &id.to_be_bytes()].concat())
            .unwrap(),
    )
    .unwrap();
    let transcript: Vec<Vec<u8>> = node
        .state_scan(&[skeys::MESSAGE, &id.to_be_bytes()].concat())
        .into_iter()
        .map(|(_, v)| v)
        .collect();
    let position = run
        .recipients
        .0
        .iter()
        .position(|r| *r == validator_id(key))
        .unwrap();
    let mut store = Keystore::default();
    let replay = KeystoreRequest::WeightedDkg {
        request: DkgRequest {
            key_set: id,
            session: run.session,
            threshold: run.threshold,
            dealers: u32::try_from(run.dealers.0.len()).unwrap(),
            recipients: run.keys.clone(),
            recipient: u32::try_from(position).unwrap() + 1,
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

/// The group signature, in EIP-2537 encoding, that the shareholders of key set
/// `id` among `signers` make over `message` by combining their partials.
/// Key set `id` as `node`'s chain adopted it.
fn key_set_record(node: &Node, id: u64) -> KeySetRecord {
    KeySetRecord::from_bytes(
        &node
            .state_get(&[skeys::KEY_SET, &id.to_be_bytes()].concat())
            .unwrap(),
    )
    .unwrap()
}

/// The threshold signature of `signers` with their shares of key set `id`
/// over `message`.
fn forged(node: &Node, signers: &[SigningKey], id: u64, message: &[u8]) -> orange_bls::Signature {
    let record = key_set_record(node, id);
    let partials = signers
        .iter()
        .flat_map(|k| partials_of(node, k, id, message))
        .collect();
    let combine = KeystoreRequest::Combine {
        key_set: record.key_set,
        message: message.to_vec(),
        partials: Seq(partials),
    };
    let signature = Keystore::default()
        .handle(None, &combine.to_bytes())
        .unwrap();
    orange_bls::Signature::from_bytes(&signature.try_into().unwrap()).unwrap()
}

/// Whether `signature` verifies over `message` under the group key of key
/// set `id`, checked off chain: the forgery is a real one.
fn verifies_under(node: &Node, id: u64, message: &[u8], signature: &orange_bls::Signature) -> bool {
    let record = key_set_record(node, id);
    orange_bls::PublicKey::from_bytes(record.key_set[..96].try_into().unwrap())
        .unwrap()
        .verify(message, signature)
}

/// [`forged`] in the EIP-2537 encoding the contracts take, after checking
/// that it verifies under key set `id`.
fn forged_signature(node: &Node, signers: &[SigningKey], id: u64, message: &[u8]) -> Vec<u8> {
    let signature = forged(node, signers, id, message);
    assert!(verifies_under(node, id, message, &signature));
    orange_bls::evm::encode_g1(signature.point()).to_vec()
}

fn submit_call(proposal: &[u8], signature: &[u8]) -> Vec<u8> {
    abi::call(
        "submit(bytes,bytes)",
        &[
            Value::Bytes(proposal.to_vec()),
            Value::Bytes(signature.to_vec()),
        ],
    )
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_light_client_follows_the_group_key_across_epochs() {
    let alice = key(0x11);
    // Epochs of 16 blocks: every epoch's DKG makes a fresh key and the old one hands off.
    let (mut sim, validators) = certifying_chain(16, &alice);
    let s = status(&mut sim, 0);
    assert_eq!(s.active.as_ref().unwrap().id, 0);
    let mut eth = Eth::new();
    let verifier = eth.deploy(
        DEPLOYER,
        &init_code("OrangeFinalityVerifierV2"),
        &verifier_v2_args(CHAIN_ID),
    );
    let deploy_client = |eth: &mut Eth| {
        eth.deploy(
            DEPLOYER,
            &init_code("OrangeLightClientV2"),
            &light_client_v2_args(
                &verifier,
                0,
                &group_key(&s.group_key).unwrap(),
                16,
                MAX_KEY_AGE,
                &LIGHT_CLIENT_OWNER,
            ),
        )
    };
    let client = deploy_client(&mut eth);
    // Three handoffs: from key set 0 to the key of a later epoch, and on.
    let rotated = sim
        .run_until(400 * SLOT_MS, |s| {
            rotations_from(&mut s.nodes[0], 0).unwrap().len() >= 3
        })
        .unwrap();
    assert!(rotated, "{:?}", sim.finalized_heights().unwrap());
    let rotations = rotations_from(&mut sim.nodes[0], 0).unwrap();
    // The relayer follows the chain: a certificate of the key the client holds, then the
    // handoff to the next key, and again; the client keeps verifying.
    let mut current = 0;
    let mut latest = 0;
    for r in &rotations {
        assert_eq!(r.from, current);
        let covering = submission_covering_key(&mut sim.nodes[0], latest + 1, current).unwrap();
        // The newer key sets' certificates, which the client does not take yet, are passed
        // over with the reason instead of sent to revert; at first the newest heights hold them.
        assert!(
            covering
                .skipped
                .iter()
                .all(|(_, skip)| matches!(skip, Skip::OtherKeySet(Some(id)) if *id > current)),
            "{:?}",
            covering.skipped
        );
        assert!(current != 0 || !covering.skipped.is_empty());
        let submission = covering
            .submission
            .expect("a certificate of the current key");
        let outcome = eth.call(RELAYER, client, &submission.calldata());
        assert!(outcome.success, "key set {current}: {outcome:?}");
        latest = submission.anchor_height;
        let outcome = eth.call(RELAYER, client, &r.calldata());
        assert!(
            outcome.success,
            "rotation {} -> {}: {outcome:?}",
            r.from, r.to
        );
        current = r.to;
    }
    let get_from = |eth: &mut Eth, at: [u8; 20], signature: &str| {
        eth.view(RELAYER, at, &abi::call(signature, &[])).output
    };
    let get = |eth: &mut Eth, signature: &str| get_from(eth, client, signature);
    assert_eq!(word_u64(&get(&mut eth, "keyId()")), current);
    let target = sim.nodes[0].finalized_height().unwrap() + 4;
    assert!(
        sim.run_until(40 * SLOT_MS, |s| s.nodes[0].finalized_height().unwrap()
            >= target)
            .unwrap()
    );
    let submission = submission_covering_key(&mut sim.nodes[0], latest + 1, current)
        .unwrap()
        .submission
        .expect("a certificate of the newest key");
    // A key set the chain never adopted has no group key to check against.
    assert!(matches!(
        submission_covering_key(&mut sim.nodes[0], latest + 1, 1_000),
        Err(Error::UnknownKeySet(1_000))
    ));
    assert!(eth.call(RELAYER, client, &submission.calldata()).success);
    let root = eth
        .view(
            RELAYER,
            client,
            &abi::call(
                "stateRoots(uint64)",
                &[Value::uint(u128::from(submission.anchor_height))],
            ),
        )
        .output;
    let header = sim.nodes[0]
        .block_by_number(submission.anchor_height)
        .unwrap()
        .unwrap();
    assert_eq!(root, header.state_root.to_vec());
    // The shareholders of key set 0, who left it epochs ago, sign a false root: the client
    // holds a newer key and refuses it, whichever key set the certificate claims.
    let node = &sim.nodes[0];
    let fake = Proposal {
        height: submission.anchor_height + 3,
        anchor_height: submission.anchor_height + 2,
        anchor_root: [0x66; 32],
        ..Proposal::default()
    }
    .hash_preimage(&keccak256);
    let fake_hash = keccak256(&fake);
    for claimed in [0, current] {
        let message =
            certificate_message(CHAIN_ID, claimed, submission.anchor_height + 3, &fake_hash);
        let signature = forged_signature(node, &validators[..3], 0, &message);
        let refused = eth.call(RELAYER, client, &submit_call(&fake, &signature));
        assert_eq!(
            refused.output,
            support::eth::selector("InvalidCertificate()"),
            "claimed key set {claimed}"
        );
    }
    // Nor can they hand the client off to a key of their own.
    let theirs = orange_bls::SecretKey::generate(&[0x77; 32], b"")
        .unwrap()
        .public_key();
    let message = rotation_message(CHAIN_ID, current + 1, &theirs.to_bytes());
    let signature = forged_signature(node, &validators[..3], 0, &message);
    let rotate = abi::call(
        "rotate(uint64,bytes,bytes)",
        &[
            Value::uint(u128::from(current + 1)),
            Value::Bytes(orange_bls::evm::encode_g2(theirs.point()).to_vec()),
            Value::Bytes(signature.clone()),
        ],
    );
    assert_eq!(
        eth.call(RELAYER, client, &rotate).output,
        support::eth::selector("InvalidCertificate()")
    );
    // A client still holding key set 0 accepts the same shareholders' false root while
    // the key is within its age: the forgery is real, and only the client having moved
    // on, or the key's age, stops it.
    let stale = deploy_client(&mut eth);
    let young = Proposal {
        height: 21,
        anchor_height: 20,
        anchor_root: [0x67; 32],
        ..Proposal::default()
    }
    .hash_preimage(&keccak256);
    let message = certificate_message(CHAIN_ID, 0, 21, &keccak256(&young));
    let signature = forged_signature(node, &validators[..3], 0, &message);
    assert!(
        eth.call(RELAYER, stale, &submit_call(&young, &signature))
            .success
    );
    // It refuses a certificate of key set 0 anchored three epochs on, past the key's age,
    // however well signed, and a handoff that far ahead.
    let old = Proposal {
        height: 51,
        anchor_height: 50,
        anchor_root: [0x67; 32],
        ..Proposal::default()
    }
    .hash_preimage(&keccak256);
    let message = certificate_message(CHAIN_ID, 0, 51, &keccak256(&old));
    let signature = forged_signature(node, &validators[..3], 0, &message);
    let refused = eth.call(RELAYER, stale, &submit_call(&old, &signature));
    assert_eq!(refused.output, support::eth::selector("KeyExpired()"));
    let r = rotations.iter().find(|r| r.to > MAX_KEY_AGE).unwrap();
    let message = rotation_message(CHAIN_ID, r.to, &r.key);
    let signature = forged_signature(node, &validators[..3], 0, &message);
    let data = abi::call(
        "rotate(uint64,bytes,bytes)",
        &[
            Value::uint(u128::from(r.to)),
            Value::Bytes(r.key_eip2537.to_vec()),
            Value::Bytes(signature),
        ],
    );
    assert_eq!(
        eth.call(RELAYER, stale, &data).output,
        support::eth::selector("KeyExpired()")
    );
    // Within the age, the same shareholders can hand that client off to a key of their
    // own, which is why a client must be kept current (spec 17 §10).
    let message = rotation_message(CHAIN_ID, MAX_KEY_AGE, &theirs.to_bytes());
    let signature = forged_signature(node, &validators[..3], 0, &message);
    let data = abi::call(
        "rotate(uint64,bytes,bytes)",
        &[
            Value::uint(u128::from(MAX_KEY_AGE)),
            Value::Bytes(orange_bls::evm::encode_g2(theirs.point()).to_vec()),
            Value::Bytes(signature),
        ],
    );
    assert!(eth.call(RELAYER, stale, &data).success);
    assert_eq!(word_u64(&get_from(&mut eth, stale, "keyId()")), MAX_KEY_AGE);
}

/// The submission a client holding key set `held` takes, found by reading
/// every certificate from the top, in epochs of 24 blocks.
fn one_by_one(node: &mut Node, height: u64, held: u64) -> Option<Submission> {
    let top = node.finalized_height().unwrap();
    let lowest = height.max(node.oldest_state());
    let mut best: Option<Submission> = None;
    for h in (1..=top).rev() {
        let found = finality_proof(node, h).unwrap();
        let Some(s) = found.and_then(|p| Submission::new(&p).ok()) else {
            continue;
        };
        let young = s.anchor_height.saturating_sub(1) / 24 <= held + MAX_KEY_AGE;
        let above = best.as_ref().map_or(0, |b| b.anchor_height);
        if s.key_id == Some(held) && young && s.anchor_height >= lowest && s.anchor_height > above {
            best = Some(s);
        }
    }
    best
}

/// The `u64` at `key` in `node`'s chain state.
fn state_u64(node: &Node, key: &[u8]) -> Option<u64> {
    node.state_get(key).map(|v| u64::from_bytes(&v).unwrap())
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_light_client_stranded_by_a_superseded_rotation_is_detected_and_recovered() {
    // Four genesis validators hold key 0. Two of them unbond and two newcomers take their
    // seats in epoch 1, then the two leavers stop their nodes: key sets 1 and 2 are adopted
    // among the new set while key 0, short of shareholders, cannot hand off (spec 15 §6.6).
    let validators: Vec<SigningKey> = (1..=6).map(|i| key(0x30 + i)).collect();
    let staking = StakingParams {
        epoch_blocks: 24,
        unbonding_epochs: MAX_KEY_AGE + 2,
        min_stake: 0,
        max_validators: 0,
        dkg_phase_blocks: 4,
        max_key_age: MAX_KEY_AGE,
        ..StakingParams::default()
    };
    let genesis = genesis(
        &validators[..4],
        &validators.iter().map(address).collect::<Vec<_>>(),
        SLOT_MS,
        Some(staking),
    );
    let config = NodeConfig {
        now_ms: 10_000,
        ..NodeConfig::default()
    };
    let kernel = kernel_module();
    let mut sim = Sim::new(kernel, &genesis, &validators, 0, &config, 20).unwrap();
    assert!(
        sim.run_until(80 * SLOT_MS, |s| (0..6)
            .all(|i| status(s, i).active.is_some()))
            .unwrap()
    );
    let stake = 1_000 * GWEI;
    for i in [4, 5] {
        let register = StakingAction::Register {
            dkg_key: encryption_key(&validators[i]).to_vec(),
        };
        let raw = tx(
            &validators[i],
            0,
            Some(STAKING_ADDRESS),
            stake,
            &register.encode(),
            200_000,
        );
        sim.submit(i, &raw).unwrap();
    }
    for i in [2, 3] {
        let unbond = StakingAction::Unbond { amount: stake };
        let raw = tx(
            &validators[i],
            0,
            Some(STAKING_ADDRESS),
            0,
            &unbond.encode(),
            200_000,
        );
        sim.submit(i, &raw).unwrap();
    }
    assert!(
        sim.run_until(160 * SLOT_MS, |s| s.nodes[0].finalized_height().unwrap()
            >= 25)
            .unwrap()
    );
    sim.crash(2);
    sim.crash(3);
    let key_set_at = |node: &Node, id: u64| {
        node.state_get(&[skeys::KEY_SET, &id.to_be_bytes()].concat())
            .is_some()
    };
    assert!(
        sim.run_until(400 * SLOT_MS, |s| key_set_at(&s.nodes[0], 2))
            .unwrap()
    );
    assert_eq!(status(&mut sim, 0).active.unwrap().id, 0);
    // A light client that holds key set 0, as the chain does.
    let mut eth = Eth::new();
    let verifier = eth.deploy(
        DEPLOYER,
        &init_code("OrangeFinalityVerifierV2"),
        &verifier_v2_args(CHAIN_ID),
    );
    let client = eth.deploy(
        DEPLOYER,
        &init_code("OrangeLightClientV2"),
        &light_client_v2_args(
            &verifier,
            0,
            &group_key(&key_set_record(&sim.nodes[0], 0).key_set[..96]).unwrap(),
            24,
            MAX_KEY_AGE,
            &LIGHT_CLIENT_OWNER,
        ),
    );
    // Three of key 0's shareholders signed the handoff to key set 1 while it was the
    // target; combined from their gossiped shares, the certificate is valid, and the
    // client takes it. The chain never records it: key set 1 was superseded.
    let older = key_set_record(&sim.nodes[0], 1);
    let message = rotation_message(CHAIN_ID, 1, &older.key_set[..96]);
    let signature = forged_signature(&sim.nodes[0], &validators[..3], 0, &message);
    let superseded = abi::call(
        "rotate(uint64,bytes,bytes)",
        &[
            Value::uint(1),
            Value::Bytes(group_key(&older.key_set[..96]).unwrap().to_vec()),
            Value::Bytes(signature),
        ],
    );
    assert!(eth.call(RELAYER, client, &superseded).success);
    let view = |eth: &mut Eth, signature: &str| {
        word_u64(&eth.view(RELAYER, client, &abi::call(signature, &[])).output)
    };
    assert_eq!(
        (view(&mut eth, "keyId()"), view(&mut eth, "previousKeyId()")),
        (1, 0)
    );
    // The leavers come back and sign: key 0 hands off to the newest adopted key set.
    sim.revive(2, kernel, &genesis).unwrap();
    sim.revive(3, kernel, &genesis).unwrap();
    assert!(
        sim.run_until(400 * SLOT_MS, |s| rotation(&mut s.nodes[0], 0)
            .unwrap()
            .is_some())
            .unwrap()
    );
    let handoff = rotation(&mut sim.nodes[0], 0).unwrap().unwrap();
    assert!(handoff.to >= 2, "{handoff:?}");
    let node = &mut sim.nodes[0];
    assert!(
        state_u64(
            node,
            &[rotation_keys::ACTIVATED, &1u64.to_be_bytes()].concat()
        )
        .is_none()
    );
    // The relayer sees that the client is stranded, and says so, instead of waiting for a
    // handoff out of key set 1 that never comes.
    assert!(stranded(node, 1));
    assert!(!stranded(node, 0));
    assert!(!stranded(node, handoff.to));
    let newest = state_u64(node, rotation_keys::ADOPTED).unwrap();
    assert!(!stranded(node, newest + 1));
    let error = rotations_from(node, 1).unwrap_err();
    assert!(matches!(error, Error::Stranded(1)), "{error}");
    assert!(!rotations_from(node, 0).unwrap().is_empty());
    // The recovery: the handoff out of the client's previous key set, which moves it past
    // the stranded one. None moves a client past the key set the handoff reaches, and a
    // key set the chain never adopted has no key to recover from.
    let recovery_call = recovery(node, 0, 1).unwrap().expect("the handoff out of 0");
    assert_eq!(recovery_call.rotation, handoff);
    assert_eq!(
        recovery_call.from_key,
        group_key(&key_set_record(node, 0).key_set[..96]).unwrap()
    );
    assert_eq!(recovery(node, 0, handoff.to).unwrap(), None);
    assert!(matches!(
        recovery(node, 1_000, 1),
        Err(Error::UnknownKeySet(1_000))
    ));
    // The owner pauses, recovers and unpauses; the client follows the chain again.
    let owner = |eth: &mut Eth, data: &[u8]| eth.call(LIGHT_CLIENT_OWNER, client, data);
    assert!(owner(&mut eth, &abi::call("pause()", &[])).success);
    let recovered = owner(&mut eth, &recovery_call.calldata());
    assert!(recovered.success, "{recovered:?}");
    assert!(owner(&mut eth, &abi::call("unpause()", &[])).success);
    assert_eq!(
        (view(&mut eth, "keyId()"), view(&mut eth, "previousKeyId()")),
        (handoff.to, 0)
    );
    let height = sim.nodes[0].finalized_height().unwrap();
    assert!(
        sim.run_until(80 * SLOT_MS, |s| {
            submission_covering_key(&mut s.nodes[0], height, handoff.to)
                .unwrap()
                .submission
                .is_some()
        })
        .unwrap()
    );
    let submission = submission_covering_key(&mut sim.nodes[0], height, handoff.to)
        .unwrap()
        .submission
        .unwrap();
    let outcome = eth.call(RELAYER, client, &submission.calldata());
    assert!(outcome.success, "{outcome:?}");
    for r in rotations_from(&mut sim.nodes[0], handoff.to).unwrap() {
        assert!(eth.call(RELAYER, client, &r.calldata()).success);
    }
    // For every key set a client may hold, the search finds what reading all
    // the certificates from the top finds.
    let node = &mut sim.nodes[0];
    let top = node.finalized_height().unwrap();
    let mut found = 0;
    for held in (0..=handoff.to).filter(|id| *id != 1) {
        for height in (0..top).step_by(7).chain([top - 1, top]) {
            let expected = one_by_one(node, height, held);
            let searched = submission_covering_key(node, height, held).unwrap();
            found += u32::from(expected.is_some());
            assert_eq!(searched.submission, expected, "{height} {held}");
        }
    }
    assert!(found > 0);
    // Over the JSON-RPC, as a relayer of a live chain asks.
    let mut rpc = Rpc::new(sim.nodes.remove(0));
    let mut ask = |held: u64, previous: u64| {
        let params = json!([format!("{held:#x}"), format!("{previous:#x}")]);
        rpc.handle(&json!({ "id": 1, "method": "orange_getRecovery", "params": params }))
    };
    let answer = ask(1, 0);
    assert_eq!(answer["result"]["stranded"], true, "{answer}");
    let to = format!("{:#x}", handoff.to);
    assert_eq!(answer["result"]["recovery"]["from"], "0x0");
    assert_eq!(answer["result"]["recovery"]["to"], json!(to));
    let calldata = orange_rpc::methods::data(&recovery_call.calldata());
    assert_eq!(answer["result"]["recovery"]["calldata"], json!(calldata));
    let fine = json!({ "stranded": false, "recovery": null });
    assert_eq!(ask(handoff.to, 0)["result"], fine);
    let unknown = ask(1, 1_000);
    let message = "the chain holds no key set 1000";
    assert_eq!(unknown["error"]["message"], message, "{unknown}");
}
