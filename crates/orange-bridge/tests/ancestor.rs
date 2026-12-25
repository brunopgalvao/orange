//! A storage proof from a chain that continues another (spec 20 §3.7), end
//! to end: four validators whose genesis names an ancestor certify their
//! blocks by height; a light client on revm accepts a certificate and holds
//! the root of that height; `eth_getProof`, asked over the JSON-RPC for the
//! block [`proof_block`] gives that height, answers with a proof the state
//! verifier accepts. Asked for the height itself, it names no block.

mod support;

use k256::ecdsa::SigningKey;
use orange_abi::chain::{Ancestor, GenesisParams};
use orange_abi::staking::{StakingParams, StakingStatus, query};
use orange_abi::{Decode, Encode};
use orange_bridge::abi::{self, Value};
use orange_bridge::{
    group_key, light_client_v2_args, proof_block, submission_covering, verifier_v2_args,
};
use orange_node::{NodeConfig, Sim};
use orange_rpc::Rpc;
use serde_json::json;
use support::eth::{Eth, decode_hex, init_code, word};
use support::orange::{CHAIN_ID, address, genesis, kernel_module, key, tx};

const SLOT_MS: u64 = 200;
const DEPLOYER: [u8; 20] = [0xD0; 20];
const OWNER: [u8; 20] = [0x0A; 20];
const GUARDIAN: [u8; 20] = [0x0B; 20];
const EPOCH_BLOCKS: u64 = 200;
const MAX_KEY_AGE: u64 = 2;
const ANCESTOR: Ancestor = Ancestor {
    number: 7_654_320,
    hash: [0xA7; 32],
};
/// Creation code that sets slot 0 to 42 and deploys nothing.
const SETS_SLOT_ZERO: &str = "602a60005560006000f3";

fn status(sim: &mut Sim) -> StakingStatus {
    let r = sim.nodes[0].query(query::STAKING, &[]).unwrap();
    StakingStatus::from_bytes(&r.body).unwrap()
}

/// Four validators on a chain with an ancestor whose first DKG has adopted a
/// key set.
fn certifying_chain(alice: &SigningKey) -> Sim {
    let validators: Vec<SigningKey> = (1..=4).map(|i| key(0x30 + i)).collect();
    let staking = StakingParams {
        epoch_blocks: EPOCH_BLOCKS,
        unbonding_epochs: MAX_KEY_AGE + 2,
        dkg_phase_blocks: 4,
        max_key_age: MAX_KEY_AGE,
        ..StakingParams::default()
    };
    let mut genesis = genesis(&validators, &[address(alice)], SLOT_MS, Some(staking));
    let mut params = GenesisParams::from_bytes(&genesis.params).unwrap();
    params.ancestor = ANCESTOR;
    genesis.params = params.to_bytes();
    let config = NodeConfig {
        now_ms: 10_000,
        ..NodeConfig::default()
    };
    let mut sim = Sim::new(kernel_module(), &genesis, &validators, 0, &config, 20).unwrap();
    assert!(
        sim.run_until(80 * SLOT_MS, |s| status(s).active.is_some())
            .unwrap()
    );
    sim
}

#[test]
fn a_certified_height_is_proven_at_its_ethereum_block() {
    let alice = key(0x11);
    let mut sim = certifying_chain(&alice);
    let raw = tx(&alice, 0, None, 0, &decode_hex(SETS_SLOT_ZERO), 200_000);
    let hash = sim.submit(0, &raw).unwrap();
    let mined = |s: &mut Sim| s.nodes[0].receipt(&hash).unwrap().is_some();
    assert!(sim.run_until(40 * SLOT_MS, mined).unwrap());
    let receipt = sim.nodes[0].receipt(&hash).unwrap().unwrap();
    assert_eq!(receipt.status, 1);
    let account = receipt.contract.unwrap();

    // The certificate and what it anchors are named by height.
    let mut submission = None;
    let found = sim
        .run_until(200 * SLOT_MS, |s| {
            submission = submission_covering(&mut s.nodes[0], receipt.height).unwrap();
            submission.is_some()
        })
        .unwrap();
    assert!(found, "a certificate anchors the deployment");
    let submission = submission.unwrap();
    let height = submission.anchor_height;
    assert!(height >= receipt.height && height < ANCESTOR.number);

    let compressed = status(&mut sim).group_key;
    let mut eth = Eth::new();
    let finality = eth.deploy(
        DEPLOYER,
        &init_code("OrangeFinalityVerifierV2"),
        &verifier_v2_args(CHAIN_ID),
    );
    let key = group_key(&compressed).unwrap();
    let client = eth.deploy(
        DEPLOYER,
        &init_code("OrangeLightClientV2"),
        &light_client_v2_args(&finality, 0, &key, EPOCH_BLOCKS, MAX_KEY_AGE, &OWNER),
    );
    let verifier = eth.deploy(
        DEPLOYER,
        &init_code("OrangeStateVerifier"),
        &abi::encode(&[
            Value::address(&client),
            Value::uint(0),
            Value::address(&OWNER),
            Value::address(&GUARDIAN),
        ]),
    );
    let accepted = eth.call(DEPLOYER, client, &submission.calldata());
    assert!(accepted.success, "{accepted:?}");

    // The relayer reads the base once and turns the height into a block.
    let mut rpc = Rpc::new(sim.nodes.remove(0));
    let mut ask = |method: &str, params: serde_json::Value| {
        rpc.handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }))
    };
    let status = ask("orange_status", json!([]));
    let base = status["result"]["base"].as_str().unwrap();
    let base = u64::from_str_radix(base.strip_prefix("0x").unwrap(), 16).unwrap();
    assert_eq!(base, ANCESTOR.number + 1);
    let hex = |bytes: &[u8]| -> String {
        bytes
            .iter()
            .fold(String::from("0x"), |s, b| s + &format!("{b:02x}"))
    };
    let of = hex(&account);
    let block = format!("{:#x}", proof_block(base, height));
    let answer = ask("eth_getProof", json!([of, ["0x0"], block]));
    let slot = &answer["result"]["storageProof"][0];
    assert_eq!(slot["value"], "0x2a", "{answer}");
    assert_eq!(answer["result"]["stateRoot"], hex(&submission.anchor_root));

    // Spec 26 §5: the sibling count goes back in front of the elements.
    let elements = slot["proof"].as_array().unwrap();
    let mut proof = u16::try_from(elements.len() - 1)
        .unwrap()
        .to_le_bytes()
        .to_vec();
    for element in elements {
        proof.extend(decode_hex(element.as_str().unwrap()));
    }
    let wrapped = abi::encode(&[Value::Word(word(42)), Value::Bytes(proof)]);
    let data = abi::call(
        "slotValue(uint64,address,bytes32,bytes)",
        &[
            Value::uint(u128::from(height)),
            Value::address(&account),
            Value::Word([0; 32]),
            Value::Bytes(wrapped),
        ],
    );
    let proven = eth.view(DEPLOYER, verifier, &data);
    assert!(proven.success, "{proven:?}");
    assert_eq!(proven.output, word(42));

    // The height alone is a block of the chain this one continues.
    let refused = ask("eth_getProof", json!([of, ["0x0"], format!("{height:#x}")]));
    assert_eq!(refused["error"]["code"], -32000);
    assert_eq!(
        refused["error"]["message"],
        format!("block {height} is before this chain's genesis, block {base}")
    );
}

#[test]
fn a_height_is_its_own_block_without_an_ancestor() {
    assert_eq!(proof_block(0, 9), 9);
    assert_eq!(proof_block(42, 9), 51);
    assert_eq!(proof_block(u64::MAX, 9), u64::MAX);
}
