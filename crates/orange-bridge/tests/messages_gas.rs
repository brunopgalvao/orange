//! What the dearest delivery between two orange chains costs beside its
//! recipient (spec 26 §8), and so how much gas a route may promise a
//! recipient: the longest payload, a proof of 256 siblings, which no state
//! has but the format allows, over a verifier with a delay, bringing an
//! asset the recipient never held.

mod support;

use orange_bridge::abi::{self, Value};
use orange_bridge::messages::{MAX_DST_GAS, MAX_PAYLOAD};
use orange_trie::{Proof, Terminal, bit, branch_hash, keccak256, leaf_hash};
use support::eth::{Outcome, word};
use support::messages::*;

/// The most gas one transaction may have (EIP-7825, spec 20 §2).
const MAX_TX_GAS: u64 = 1 << 24;
const HEIGHT: u64 = 9;
const SIBLINGS: usize = 256;

/// The proof of `value` in `slot` of `account` under `siblings` siblings,
/// and the root it leads to.
fn deep(
    account: &[u8; 20],
    slot: &[u8; 32],
    value: &[u8; 32],
    siblings: usize,
) -> (Vec<u8>, [u8; 32]) {
    let path = keccak256(&[b"slot/", &account[..], &slot[..]].concat());
    let value_hash = keccak256(value);
    let siblings: Vec<[u8; 32]> = (0..siblings).map(|i| keccak256(&i.to_be_bytes())).collect();
    let leaf = leaf_hash(keccak256, &path, &value_hash);
    let root = siblings.iter().enumerate().rev().fold(leaf, |h, (i, s)| {
        if bit(&path, i) {
            branch_hash(keccak256, s, &h)
        } else {
            branch_hash(keccak256, &h, s)
        }
    });
    let terminal = Terminal::Leaf { path, value_hash };
    let proof = Proof { siblings, terminal }.encode();
    let argument = abi::encode(&[Value::Word(*value), Value::Bytes(proof)]);
    (argument, root)
}

/// The dearest delivery to chain B that promises its recipient `dst_gas`,
/// run with a gas limit of `gas`; nothing is kept when it fails.
fn deliver(siblings: usize, payload: usize, dst_gas: u32, gas: u64) -> Outcome {
    let mut p = Pair::new(Kind::Orange(3_600), true);
    p.list(&Listing::new(CHAIN_A, NATIVE, 1_000_000));
    let m = Message {
        src: CHAIN_A,
        src_messenger: p.a.messenger,
        nonce: 1,
        sender: ALICE,
        dst: CHAIN_B,
        dst_messenger: p.b.messenger,
        recipient: p.b.app,
        deadline: p.b.now() + 7_200,
        dst_gas,
        callback_gas: 0,
        asset_chain: CHAIN_A,
        asset: NATIVE,
        amount: 1_000,
        payload: vec![0xAB; payload],
    };
    let (proof, root) = deep(&m.src_messenger, &slot(&m.id(), 0), &word(1), siblings);
    let set = abi::call("setRoot(uint64,bytes32)", &[num(HEIGHT), Value::Word(root)]);
    ok(&p.b.eth.call(RELAYER, p.b.client, &set));
    let observe = abi::call("observe(uint64)", &[num(HEIGHT)]);
    ok(&p.b.eth.call(RELAYER, p.b.verifier, &observe));
    p.b.eth.advance(3_600);
    let data = m.relay("deliver", HEIGHT, &proof);
    p.b.eth.call_gas(RELAYER, p.b.messenger, &data, gas)
}

/// The least gas limit with which the delivery goes through.
fn needed(siblings: usize, payload: usize, dst_gas: u32) -> u64 {
    let (mut lo, mut hi) = (21_000, MAX_TX_GAS);
    while lo + 1 < hi {
        let mid = lo.midpoint(hi);
        if deliver(siblings, payload, dst_gas, mid).success {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    hi
}

/// What a delivery needs beyond `dstGas × 64/63` with an empty payload and a
/// proof of 30 siblings, and at worst.
const OVERHEAD: [u64; 2] = [242_145, 472_071];

#[test]
fn the_dearest_delivery_fits_a_transaction() {
    let mut overhead = Vec::new();
    for (siblings, payload) in [(30, 1), (SIBLINGS, MAX_PAYLOAD)] {
        let gas = needed(siblings, payload, 8_000_000);
        overhead.push(gas - 8_000_000 * 64 / 63);
    }
    assert_eq!(overhead, OVERHEAD);
    // With what the spec lets a route promise, it fits, with room to spare.
    let used = u64::from(MAX_DST_GAS) * 64 / 63 + OVERHEAD[1];
    assert!(used < MAX_TX_GAS, "{used}");
    ok(&deliver(SIBLINGS, MAX_PAYLOAD, MAX_DST_GAS, MAX_TX_GAS));
    // Not much more would.
    ok(&deliver(SIBLINGS, MAX_PAYLOAD, 16_050_000, MAX_TX_GAS));
    let over = 16_051_000;
    let refused = deliver(SIBLINGS, MAX_PAYLOAD, over, MAX_TX_GAS);
    reverted(&refused, "InsufficientGas(uint32)", &[num(u64::from(over))]);
}
