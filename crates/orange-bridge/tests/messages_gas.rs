//! What the dearest delivery between two orange chains costs beside its
//! recipient (spec 26 §8), and so how much gas a route may promise a
//! recipient: the longest payload, a proof of 256 siblings, which no state
//! has but the format allows, over a verifier with a delay, bringing an
//! asset the recipient never held.

mod support;

use orange_bridge::abi::{self, Value};
use orange_bridge::messages::{MAX_DST_GAS, MAX_PAYLOAD, end_gas};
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

/// The root over both the value of `there` and the absence of `gone`, two
/// slots of `account`, each under `depth` siblings, and the two arguments.
fn deep_pair(
    account: &[u8; 20],
    (there, value): (&[u8; 32], &[u8; 32]),
    gone: &[u8; 32],
    depth: usize,
) -> ([Vec<u8>; 2], [u8; 32]) {
    let path = |slot: &[u8; 32]| keccak256(&[b"slot/", &account[..], &slot[..]].concat());
    let paths = [path(there), path(gone)];
    let fork = (0..256)
        .find(|i| bit(&paths[0], *i) != bit(&paths[1], *i))
        .unwrap();
    let value_hash = keccak256(value);
    let leaf = Terminal::Leaf {
        path: paths[0],
        value_hash,
    };
    let ends = [leaf_hash(keccak256, &paths[0], &value_hash), [0; 32]];
    let sibling = |i: usize| keccak256(&i.to_be_bytes());
    let up = |path: &[u8; 32], node: [u8; 32], i: usize, sibling: [u8; 32]| {
        if bit(path, i) {
            branch_hash(keccak256, &sibling, &node)
        } else {
            branch_hash(keccak256, &node, &sibling)
        }
    };
    let below = [0, 1].map(|k| {
        let levels = (fork + 1..depth).rev();
        levels.fold(ends[k], |node, i| up(&paths[k], node, i, sibling(i)))
    });
    let root = (0..=fork).rev().fold(below[0], |node, i| {
        let next = if i == fork { below[1] } else { sibling(i) };
        up(&paths[0], node, i, next)
    });
    let proofs = [(0, leaf, *value), (1, Terminal::Empty, [0; 32])].map(|(k, terminal, value)| {
        let mut siblings: Vec<_> = (0..depth).map(sibling).collect();
        siblings[fork] = below[1 - k];
        let proof = Proof { siblings, terminal }.encode();
        abi::encode(&[Value::Word(value), Value::Bytes(proof)])
    });
    (proofs, root)
}

/// How a message ends whose sender does its worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// The refund goes to a contract that burns what it is given.
    Burnt,
    /// It is more than the window lets in and is queued.
    Queued,
    /// The message was delivered.
    Confirmed,
}

/// That end of a message with `payload` bytes under proofs of `depth`
/// siblings, run with the gas `limit` gives for the call's length; the call
/// has a callback coming that asks for more than there is.
fn end(end: End, depth: usize, payload: usize, limit: &dyn Fn(usize) -> u64) -> (Outcome, usize) {
    let mut p = Pair::new(Kind::Orange(3_600), true);
    p.list(&Listing::new(CHAIN_A, NATIVE, 1_000_000));
    let mut s = p.app_message(At::A, &vec![0xAB; payload]);
    (s.amount, s.callback_gas) = (900_000, 10_000_000);
    let execute = [
        Value::address(&p.a.messenger),
        Value::uint(s.wei()),
        Value::Bytes(s.calldata()),
    ];
    let execute = abi::call("execute(address,uint256,bytes)", &execute);
    let app = p.a.app;
    p.a.eth.fund(ALICE, s.wei());
    let o = p.a.eth.call_value(ALICE, app, s.wei(), &execute);
    ok(&o);
    let m = sent(&o);
    if end == End::Queued {
        // What comes in first leaves too little of the window.
        let lower = [
            num(CHAIN_B),
            Value::address(&NATIVE),
            Value::uint(1_000_000),
            Value::uint(10),
            Value::uint(1_000_000),
        ];
        let call = "lowerLimits(uint64,address,uint128,uint128,uint128)";
        ok(&p.a.vault_call(OWNER, call, &lower));
    }
    p.a.app_mode(4);
    let received = slot(&m.id(), 1);
    let (proof, root) = if end == End::Confirmed {
        deep(&m.dst_messenger, &received, &word(p.b.now().into()), depth)
    } else {
        let clock = (&clock_slot(), &word(m.deadline.into()));
        let (proofs, root) = deep_pair(&m.dst_messenger, clock, &received, depth);
        (abi::encode(&proofs.map(Value::Bytes)), root)
    };
    let set = abi::call("setRoot(uint64,bytes32)", &[num(HEIGHT), Value::Word(root)]);
    ok(&p.a.eth.call(RELAYER, p.a.client, &set));
    let observe = abi::call("observe(uint64)", &[num(HEIGHT)]);
    ok(&p.a.eth.call(RELAYER, p.a.verifier, &observe));
    p.a.eth.advance(3_600);
    let function = if end == End::Confirmed {
        "confirm"
    } else {
        "timeOut"
    };
    let data = m.relay(function, HEIGHT, &proof);
    let gas = limit(data.len());
    let outcome = p.a.eth.call_gas(RELAYER, p.a.messenger, &data, gas);
    if outcome.success {
        assert!(logged(&outcome, "CallbackFailed(bytes32)"));
    }
    (outcome, data.len())
}

/// Gas, the length of the call, and what [`end_gas`] gives it.
type Need = (u64, usize, u64);

/// What each end needs with a payload of one byte and proofs of 30 siblings,
/// and at worst.
const ENDS: [(End, [Need; 2]); 3] = [
    (
        End::Burnt,
        [(347_722, 3_012, 535_540), (882_600, 21_540, 1_369_300)],
    ),
    (
        End::Queued,
        [(275_748, 3_012, 535_540), (882_600, 21_540, 1_369_300)],
    ),
    (
        End::Confirmed,
        [(134_835, 1_796, 480_820), (544_680, 13_092, 989_140)],
    ),
];

/// A refund needs no more than a relayer knows to give it, whatever its
/// sender does and whatever else the relayer is told to spend (spec 26 §8.2).
#[test]
fn every_end_goes_through_with_the_gas_set_aside_for_it() {
    let measured = ENDS.map(|(kind, _)| {
        let sizes = [(30, 1), (SIBLINGS, MAX_PAYLOAD)].map(|(depth, payload)| {
            let (outcome, length) = end(kind, depth, payload, &end_gas);
            ok(&outcome);
            // A transaction with less than this for its bytes is not taken
            // at all (EIP-7623); no byte costs more than a non-zero one.
            let floor = 21_000 + 40 * length as u64;
            let (mut lo, mut hi) = (floor, end_gas(length));
            if end(kind, depth, payload, &|_| floor).0.success {
                hi = floor;
            }
            while lo + 1 < hi {
                let mid = lo.midpoint(hi);
                if end(kind, depth, payload, &|_| mid).0.success {
                    hi = mid;
                } else {
                    lo = mid;
                }
            }
            (hi, length, end_gas(length))
        });
        (kind, sizes)
    });
    assert_eq!(measured, ENDS);
}
