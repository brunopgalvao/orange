//! Validator weights in the genesis JSON (spec 15 §2): files that list plain
//! ids keep their genesis hash, an entry may name its weight, a weight that
//! cannot work is refused, and a network of unequal weights leads its views
//! in turn, counts quorums by weight and keeps its supply.

use k256::ecdsa::SigningKey;
use orange_abi::chain::{Account, Certificate, Proposal, ValidatorSet, consensus::leader};
use orange_abi::staking::{GWEI, STAKING_ADDRESS, first_view, query};
use orange_abi::{Decode, Encode};
use orange_cli::{ceremony, load_kernel, parse_genesis};
use orange_node::{Node, NodeConfig, Sim, validator_id};
use orange_rpc::methods::data;
use serde_json::{Value, json};

const KERNEL: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../orange-node/tests/fixtures/kernel.elf"
);

fn kernel() -> &'static [u8] {
    static MODULE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    MODULE.get_or_init(|| load_kernel(KERNEL).unwrap())
}

/// A genesis of two validators, written as `one` and `two`, with `staking`
/// before the rest of its fields.
fn two(staking: &str, one: &str, two: &str) -> String {
    format!(
        r#"{{"chainId": 7777, {staking} "slotMs": 400, "maxTxs": 64,
            "alloc": {{"0x1111111111111111111111111111111111111111": "1000000000000000000"}},
            "validators": [{one}, {two}]}}"#
    )
}

const STAKING: &str = r#""staking": {"epochBlocks": 8},"#;
const ID_1: &str = r#""0x0101010101010101010101010101010101010101010101010101010101010101""#;
const ID_2: &str = r#""0x0202020202020202020202020202020202020202020202020202020202020202""#;

/// Hashes taken before a genesis could name weights: a file of plain ids, or
/// of no validators at all, describes the chain it always did. They do not
/// depend on the kernel's code, only on the state it writes at genesis.
#[test]
fn a_genesis_of_plain_ids_keeps_its_hash() {
    for (genesis, hash) in [
        (
            two("", ID_1, ID_2),
            "0x4a8aa620055cca9abc245786c4f4f42e035f4544d6260f7e4e288f36acdf0e38",
        ),
        (
            two(STAKING, ID_1, ID_2),
            "0x1f2e032e605c9618a66a86471729f6a9692eb84fe417bfe60ef408f5f2f9f6ea",
        ),
        (
            r#"{"chainId": 7777}"#.to_owned(),
            "0xec222fd8381bd14901befeb1989a7c45259b82cd78b202eaca4fa50cf5096d6f",
        ),
    ] {
        assert_eq!(
            data(&ceremony::genesis_hash(kernel(), &genesis).unwrap()),
            hash,
            "{genesis}"
        );
    }
}

/// An entry naming the weight a plain id has describes the same chain, in
/// every spelling of the number.
#[test]
fn a_named_weight_of_one_is_a_plain_id() {
    let hash =
        |one: &str, two_: &str| ceremony::genesis_hash(kernel(), &two(STAKING, one, two_)).unwrap();
    let plain = hash(ID_1, ID_2);
    for weight in [r#""1""#, "1", r#""0x1""#] {
        let named = format!(r#"{{"id": {ID_2}, "weight": {weight}}}"#);
        assert_eq!(hash(ID_1, &named), plain, "{weight}");
    }
    let heavier = format!(r#"{{"id": {ID_2}, "weight": "2"}}"#);
    assert_ne!(hash(ID_1, &heavier), plain);
}

#[test]
fn weights_are_read_exactly() {
    let weights = |one: &str, two_: &str| -> Vec<u64> {
        let genesis = parse_genesis(&two(STAKING, one, two_)).unwrap();
        let set = ValidatorSet::from_bytes(&genesis.validators).unwrap();
        assert_eq!(set.validators.0[0].id, [1; 32]);
        assert_eq!(set.validators.0[1].id, [2; 32]);
        set.validators.0.iter().map(|v| v.weight).collect()
    };
    let entry = |id: &str, weight: &str| format!(r#"{{"id": {id}, "weight": {weight}}}"#);
    assert_eq!(
        weights(&entry(ID_1, r#""50000000000000000""#), ID_2),
        [50_000_000_000_000_000, 1]
    );
    // A number past 2^53, which a reader of doubles would round.
    assert_eq!(
        weights(&entry(ID_1, "9007199254740993"), &entry(ID_2, r#""0x10""#)),
        [9_007_199_254_740_993, 16]
    );
    // The largest total there is.
    assert_eq!(
        weights(&entry(ID_1, r#""18446744073709551614""#), ID_2),
        [u64::MAX - 1, 1]
    );
}

#[test]
fn weights_that_cannot_work_are_refused() {
    let id = ID_1.trim_matches('"');
    let refused = |one: &str, two_: &str| parse_genesis(&two(STAKING, one, two_)).unwrap_err();
    let entry = |id: &str, weight: &str| format!(r#"{{"id": {id}, "weight": {weight}}}"#);
    for zero in ["0", r#""0""#, r#""0x0""#] {
        assert_eq!(
            refused(&entry(ID_1, zero), ID_2),
            format!(
                "genesis: validator {id} has weight 0; a weight is a stake in gwei, at least 1"
            )
        );
    }
    for wrong in [
        r#""18446744073709551616""#,
        "18446744073709551616",
        r#""0x10000000000000000""#,
        "-1",
        "1.5",
        "1e3",
        r#""""#,
        r#""+1""#,
        r#""1 gwei""#,
        "true",
        "null",
    ] {
        assert_eq!(
            refused(&entry(ID_1, wrong), ID_2),
            format!(
                "genesis: the weight of validator {id} must be a stake in whole gwei, a number or a decimal or 0x hex string, at most 18446744073709551615"
            ),
            "{wrong}"
        );
    }
    assert_eq!(
        refused(&format!(r#"{{"id": {ID_1}}}"#), ID_2),
        format!("genesis: validator {id} names no weight; list a plain id for a weight of 1")
    );
    assert_eq!(
        refused(r#"{"weight": 1}"#, ID_2),
        "genesis: validator ids must be strings"
    );
    assert_eq!(
        refused(
            &format!(r#"{{"id": {ID_1}, "weight": 1, "stake": 5}}"#),
            ID_2
        ),
        format!(
            "genesis: validator {id} has a field \"stake\"; an entry has \"id\" and \"weight\""
        )
    );
    // The same id twice, whatever the form and the spelling.
    let upper = "\"0xABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB\"";
    let lower = upper.to_lowercase();
    for (one, two_) in [
        (entry(upper, "5"), lower.clone()),
        (upper.to_owned(), entry(&lower, "5")),
        (entry(upper, "5"), entry(&lower, "6")),
    ] {
        assert_eq!(
            refused(&one, &two_),
            format!(
                "genesis: validators lists {} twice",
                lower.trim_matches('"')
            )
        );
    }
    // Each fits, their sum does not.
    let total = "genesis: the validators' weights add up to more than 18446744073709551615 gwei";
    assert_eq!(
        refused(&entry(ID_1, r#""18446744073709551615""#), ID_2),
        total
    );
    // The stake is credited to the staking address, on top of what the
    // genesis allocates to it.
    let max = u128::MAX - 5 * GWEI;
    let funded = |balance: u128, staking: Value| {
        let genesis = json!({
            "chainId": 7777, "staking": staking,
            "alloc": {data(&STAKING_ADDRESS): balance.to_string()},
            "validators": [{"id": id, "weight": 5}],
        });
        parse_genesis(&genesis.to_string()).map(|_| ())
    };
    assert_eq!(funded(max, json!({"epochBlocks": 8})), Ok(()));
    assert_eq!(
        funded(max + 1, json!({"epochBlocks": 8})),
        Err(format!(
            "genesis: the validators' stake of 5000000000 wei on top of the {} wei allocated to the staking address does not fit a balance",
            max + 1
        ))
    );
    // Without staking no stake is credited.
    assert_eq!(funded(max + 1, json!({"epochBlocks": 0})), Ok(()));
}

const SLOT_MS: u64 = 200;
const ALLOCATED: u128 = 3_000_000_000_000_000_000;
/// Ten in all: validators 0 and 1 are a quorum, 1, 2 and 3 are half.
const WEIGHTS: [u64; 4] = [
    250_000_000_000_000_000,
    150_000_000_000_000_000,
    50_000_000_000_000_000,
    50_000_000_000_000_000,
];

/// The keys and the genesis JSON of four validators of [`WEIGHTS`], with
/// epochs of `epoch_blocks`.
fn unequal(epoch_blocks: u64) -> (Vec<SigningKey>, String) {
    let keys: Vec<SigningKey> = (1..=4u8)
        .map(|i| SigningKey::from_slice(&[0x60 + i; 32]).unwrap())
        .collect();
    let validators: Vec<Value> = keys
        .iter()
        .zip(WEIGHTS)
        .map(|(k, w)| json!({"id": data(&validator_id(k)), "weight": w.to_string()}))
        .collect();
    let genesis = json!({
        "chainId": 7777, "slotMs": SLOT_MS,
        "staking": {"epochBlocks": epoch_blocks, "minStake": "50000000000000000000000000"},
        "alloc": {"0x1111111111111111111111111111111111111111": ALLOCATED.to_string()},
        "validators": validators,
    });
    (keys, genesis.to_string())
}

fn network(epoch_blocks: u64) -> Sim {
    let (keys, genesis) = unequal(epoch_blocks);
    let genesis = parse_genesis(&genesis).unwrap();
    let config = NodeConfig {
        now_ms: 10_000,
        ..NodeConfig::default()
    };
    Sim::new(kernel(), &genesis, &keys, 0, &config, 20).unwrap()
}

/// Every balance of the chain, added up.
fn supply(node: &Node) -> u128 {
    node.state_scan(b"acct/")
        .iter()
        .map(|(_, account)| Account::from_bytes(account).unwrap().balance)
        .sum()
}

/// The weights of the set of `epoch`.
fn set_of(node: &mut Node, epoch: u64) -> Vec<u64> {
    let set = node.query(query::STAKING_SET, &epoch.to_bytes()).unwrap();
    let set = ValidatorSet::from_bytes(&set.body).unwrap();
    set.validators.0.iter().map(|v| v.weight).collect()
}

/// The finalized proposal at `height` and its certificate, from the
/// driver's tables.
fn finalized(node: &Node, height: u64) -> (Proposal, Certificate) {
    let tables = node.persisted();
    let key = [b"cert/".as_slice(), &height.to_le_bytes()].concat();
    let certificate = Certificate::from_bytes(&tables[&key]).unwrap();
    let key = [b"prop/".as_slice(), &certificate.hash].concat();
    let proposal = Proposal::from_bytes(&tables[&key]).unwrap();
    (proposal, certificate)
}

fn weight_of(certificate: &Certificate) -> u64 {
    let voters = certificate.votes.0.iter();
    voters.map(|v| WEIGHTS[v.validator as usize]).sum()
}

fn reach(sim: &mut Sim, node: usize, height: u64, slots: u64) -> bool {
    sim.run_until(slots * SLOT_MS, |s| {
        s.nodes[node].finalized_height().unwrap() >= height
    })
    .unwrap()
}

/// The genesis stake is the weights in gwei, held by the staking address on
/// top of the allocations, and neither it nor the set moves as epochs pass.
#[test]
fn unequal_weights_keep_the_supply_and_the_set() {
    let mut sim = network(4);
    let stake = WEIGHTS.iter().map(|w| u128::from(*w)).sum::<u128>() * GWEI;
    let node = &mut sim.nodes[0];
    assert_eq!(node.account(&STAKING_ADDRESS).unwrap().balance, stake);
    assert_eq!(supply(node), ALLOCATED + stake);
    assert_eq!(set_of(node, 0), WEIGHTS);
    assert!(reach(&mut sim, 0, 9, 40));
    let node = &mut sim.nodes[0];
    assert_eq!(set_of(node, 1), WEIGHTS);
    assert_eq!(set_of(node, 2), WEIGHTS);
    assert_eq!(node.account(&STAKING_ADDRESS).unwrap().balance, stake);
    assert_eq!(supply(node), ALLOCATED + stake);
}

/// Leaders take turns in set order whatever they weigh (spec 08 §2): every
/// view makes a block, and with one validator down exactly the views of its
/// turns are lost, a quarter of them though it weighs a tenth.
#[test]
fn unequal_weights_lead_in_turn() {
    let total: u64 = WEIGHTS.iter().sum();
    let mut sim = network(8);
    assert!(reach(&mut sim, 0, 12, 60));
    let mut views = Vec::new();
    for height in 1..=12u64 {
        let (proposal, certificate) = finalized(&sim.nodes[0], height);
        assert_eq!(proposal.height, height);
        assert!(3 * u128::from(weight_of(&certificate)) > 2 * u128::from(total));
        views.push(proposal.view);
    }
    // Nodes without a record sign nothing in view 1 (spec 08 §7b), and epoch
    // 1 starts its views with the first validator again.
    let expected: Vec<u64> = (2..=9).chain(first_view(1)..first_view(1) + 4).collect();
    assert_eq!(views, expected);

    let mut sim = network(100);
    sim.crash(2);
    assert!(reach(&mut sim, 0, 9, 200));
    let views: Vec<u64> = (1..=9)
        .map(|height| finalized(&sim.nodes[0], height).0.view)
        .collect();
    let led: Vec<u64> = (2..).filter(|v| leader(*v, 4) != 2).take(9).collect();
    assert_eq!(views, led);
}

/// Quorums count weight, not heads (spec 08 §1): the two heaviest carry the
/// chain alone, and the three lightest, half the weight, do not.
#[test]
fn unequal_weights_decide_quorums() {
    let mut sim = network(100);
    assert!(reach(&mut sim, 0, 2, 20));
    sim.crash(2);
    sim.crash(3);
    let height = sim.nodes[0].finalized_height().unwrap();
    assert!(reach(&mut sim, 0, height + 6, 100));
    let (_, certificate) = finalized(&sim.nodes[0], height + 6);
    let mut voters: Vec<u32> = certificate.votes.0.iter().map(|v| v.validator).collect();
    voters.sort_unstable();
    assert_eq!(voters, [0, 1]);

    let mut sim = network(100);
    assert!(reach(&mut sim, 1, 2, 20));
    sim.crash(0);
    // What was in flight may still finalize; after that, nothing.
    sim.advance(5 * SLOT_MS).unwrap();
    let height = sim.nodes[1].finalized_height().unwrap();
    assert!(!reach(&mut sim, 1, height + 1, 100));
    let (_, genesis) = unequal(100);
    sim.revive(0, kernel(), &parse_genesis(&genesis).unwrap())
        .unwrap();
    assert!(reach(&mut sim, 1, height + 3, 200));
}
