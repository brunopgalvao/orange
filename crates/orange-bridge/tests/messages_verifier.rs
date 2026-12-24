//! `OrangeStateVerifier` and its proof library on revm (spec 26 §5): slots
//! proven present and absent against the roots of a light client, every proof
//! that shows neither refused, among them another leaf standing where the
//! slot's own would not; the waiting time of a root; and revocation, which has
//! a bound. A randomized run holds the contract against the verifier of
//! `orange-trie`: they accept exactly the same proofs.

mod support;

use orange_bridge::abi::{self, Value};
use orange_fuzz::Rng;
use orange_trie::{Proof, Terminal, Trie, branch_hash, keccak256, leaf_hash};
use support::eth::{Eth, Outcome, init_code, selector, word};

const REMOTE: u64 = 1337;
const DEPLOYER: [u8; 20] = [0xD0; 20];
const OWNER: [u8; 20] = [0x0A; 20];
const GUARDIAN: [u8; 20] = [0x0B; 20];
const STRANGER: [u8; 20] = [0x5A; 20];
const ACCOUNT: [u8; 20] = [0xAC; 20];
const DAY: u64 = 86_400;

fn slot_key(account: &[u8; 20], slot: &[u8; 32]) -> Vec<u8> {
    [b"slot/", &account[..], &slot[..]].concat()
}

fn u64_word(v: u64) -> Value {
    Value::uint(u128::from(v))
}

/// The proof `OrangeStateVerifier` takes.
fn wrap(value: &[u8; 32], proof: &[u8]) -> Vec<u8> {
    abi::encode(&[Value::Word(*value), Value::Bytes(proof.to_vec())])
}

fn reverted_with(outcome: &Outcome, error: &str, args: &[Value]) {
    assert!(!outcome.success, "{error}: {outcome:?}");
    assert_eq!(outcome.output, abi::call(error, args), "{error}");
}

fn bad(outcome: &Outcome) {
    reverted_with(outcome, "BadProof()", &[]);
}

struct World {
    eth: Eth,
    client: [u8; 20],
    verifier: [u8; 20],
}

impl World {
    fn new(delay: u64) -> World {
        let mut eth = Eth::new();
        let client = eth.deploy(
            DEPLOYER,
            &init_code("TestLightClient"),
            &abi::encode(&[u64_word(REMOTE)]),
        );
        let verifier = eth.deploy(
            DEPLOYER,
            &init_code("OrangeStateVerifier"),
            &arguments(&client, delay, &OWNER, &GUARDIAN),
        );
        World {
            eth,
            client,
            verifier,
        }
    }

    fn set_root(&mut self, height: u64, root: [u8; 32]) {
        let data = abi::call(
            "setRoot(uint64,bytes32)",
            &[u64_word(height), Value::Word(root)],
        );
        assert!(self.eth.call(STRANGER, self.client, &data).success);
    }

    /// `slotValue` of `ACCOUNT`'s `slot` with the wrapped proof `proof`.
    fn value(&mut self, height: u64, slot: &[u8; 32], proof: &[u8]) -> Outcome {
        let data = abi::call(
            "slotValue(uint64,address,bytes32,bytes)",
            &[
                u64_word(height),
                Value::address(&ACCOUNT),
                Value::Word(*slot),
                Value::Bytes(proof.to_vec()),
            ],
        );
        self.eth.view(STRANGER, self.verifier, &data)
    }

    fn call(&mut self, from: [u8; 20], signature: &str, args: &[Value]) -> Outcome {
        self.eth
            .call(from, self.verifier, &abi::call(signature, args))
    }

    fn get(&mut self, signature: &str, args: &[Value]) -> Vec<u8> {
        let o = self
            .eth
            .view(STRANGER, self.verifier, &abi::call(signature, args));
        assert!(o.success, "{o:?}");
        o.output
    }
}

fn arguments(client: &[u8; 20], delay: u64, owner: &[u8; 20], guardian: &[u8; 20]) -> Vec<u8> {
    abi::encode(&[
        Value::address(client),
        u64_word(delay),
        Value::address(owner),
        Value::address(guardian),
    ])
}

fn returns(outcome: &Outcome, value: &[u8; 32]) {
    assert!(outcome.success, "{outcome:?}");
    assert_eq!(outcome.output, value);
}

/// The root `siblings` lead to from `node` on `path`, however unlike a trie
/// that is.
fn climb(path: &[u8; 32], mut node: [u8; 32], siblings: &[[u8; 32]]) -> [u8; 32] {
    for (depth, sibling) in siblings.iter().enumerate().rev() {
        node = if orange_trie::bit(path, depth) {
            branch_hash(keccak256, sibling, &node)
        } else {
            branch_hash(keccak256, &node, sibling)
        };
    }
    node
}

#[test]
#[allow(clippy::too_many_lines)]
fn slots_are_proven_present_and_absent_and_nothing_else_is() {
    let mut w = World::new(0);
    assert_eq!(w.get("remoteChainId()", &[]), word(u128::from(REMOTE)));
    let mut trie = Trie::new();
    for i in 0..200u128 {
        trie.insert(&slot_key(&ACCOUNT, &word(i)), &word(i + 1));
    }
    trie.insert(b"meta/height", b"x");
    w.set_root(7, trie.root());

    let prove = |slot: &[u8; 32]| trie.prove(&slot_key(&ACCOUNT, slot)).encode();
    let present = prove(&word(5));
    returns(&w.value(7, &word(5), &wrap(&word(6), &present)), &word(6));
    // Of absent slots, some end in an empty subtree and some at another leaf.
    let (mut empty, mut foreign) = (None, None);
    for i in 1_000..1_100u128 {
        let proof = trie.prove(&slot_key(&ACCOUNT, &word(i)));
        returns(
            &w.value(7, &word(i), &wrap(&[0; 32], &proof.encode())),
            &[0; 32],
        );
        match proof.terminal {
            Terminal::Empty => empty = Some(i),
            Terminal::Leaf { .. } => foreign = Some(i),
        }
    }
    let (empty, foreign) = (word(empty.unwrap()), word(foreign.unwrap()));

    // A present slot is neither absent nor another value, and an absent one
    // has no value.
    bad(&w.value(7, &word(5), &wrap(&[0; 32], &present)));
    bad(&w.value(7, &word(5), &wrap(&word(7), &present)));
    for slot in [&empty, &foreign] {
        bad(&w.value(7, slot, &wrap(&word(1), &prove(slot))));
    }
    // A proof of another slot, of another account's slot, and of another root.
    bad(&w.value(7, &word(6), &wrap(&word(6), &present)));
    bad(&w.value(7, &empty, &wrap(&[0; 32], &prove(&foreign))));
    let elsewhere = trie.prove(&slot_key(&[0xAD; 20], &word(5))).encode();
    bad(&w.value(7, &word(5), &wrap(&[0; 32], &elsewhere)));
    w.set_root(8, [0x77; 32]);
    bad(&w.value(8, &word(5), &wrap(&word(6), &present)));
    // No root at all.
    reverted_with(
        &w.value(9, &word(5), &wrap(&word(6), &present)),
        "UnknownHeight(uint64)",
        &[u64_word(9)],
    );

    // Missing pieces: each cut, and a byte too many.
    for len in 0..present.len() {
        bad(&w.value(7, &word(5), &wrap(&word(6), &present[..len])));
        bad(&w.value(7, &word(5), &wrap(&[0; 32], &present[..len])));
    }
    let longer = [&present[..], &[0]].concat();
    bad(&w.value(7, &word(5), &wrap(&word(6), &longer)));
    // An unknown terminal, and the other terminal's length.
    let tag = present.len() - 65;
    let mut tagged = present.clone();
    tagged[tag] = 2;
    bad(&w.value(7, &word(5), &wrap(&word(6), &tagged)));
    tagged[tag] = 0;
    bad(&w.value(7, &word(5), &wrap(&[0; 32], &tagged)));
    let mut absent = prove(&empty);
    *absent.last_mut().unwrap() = 1;
    bad(&w.value(7, &empty, &wrap(&[0; 32], &absent)));

    // The wrapping: too short, another offset, a length past the end.
    let wrapped = wrap(&word(6), &present);
    bad(&w.value(7, &word(5), &[]));
    bad(&w.value(7, &word(5), &wrapped[..95]));
    let mut offset = wrapped.clone();
    offset[63] = 0x60;
    bad(&w.value(7, &word(5), &offset));
    let mut length = wrapped.clone();
    length[64] = 0xFF;
    bad(&w.value(7, &word(5), &length));
}

#[test]
fn another_leaf_proves_absence_only_where_the_slot_would_stand() {
    let mut w = World::new(0);
    let path = keccak256(&slot_key(&ACCOUNT, &word(1)));
    let siblings: Vec<[u8; 32]> = (0..256u128).map(|i| word(i + 9)).collect();
    // A leaf that differs from the slot's path in bit `differs`, with a root
    // made so that the hashes agree: only the prefix tells them apart.
    let mut height = 0;
    let mut check = |differs: usize, depth: usize| {
        height += 1;
        let mut other = path;
        other[differs / 8] ^= 0x80 >> (differs % 8);
        let value_hash = keccak256(b"other");
        let node = leaf_hash(keccak256, &other, &value_hash);
        w.set_root(height, climb(&path, node, &siblings[..depth]));
        let proof = Proof {
            siblings: siblings[..depth].to_vec(),
            terminal: Terminal::Leaf {
                path: other,
                value_hash,
            },
        };
        w.value(height, &word(1), &wrap(&[0; 32], &proof.encode()))
    };
    for (differs, depth) in [(0, 0), (1, 1), (7, 7), (8, 8), (31, 30), (255, 255)] {
        returns(&check(differs, depth), &[0; 32]);
    }
    for (differs, depth) in [
        (0, 1),
        (6, 7),
        (7, 8),
        (0, 30),
        (29, 30),
        (0, 256),
        (255, 256),
    ] {
        bad(&check(differs, depth));
    }

    // 256 siblings are as deep as a trie goes; 257 are refused, whatever the
    // root.
    w.set_root(1, climb(&path, [0; 32], &siblings));
    let mut proof = Proof {
        siblings,
        terminal: Terminal::Empty,
    };
    returns(
        &w.value(1, &word(1), &wrap(&[0; 32], &proof.encode())),
        &[0; 32],
    );
    proof.siblings.push([1; 32]);
    // Even one that such a proof would lead to, taking a bit past the path's
    // end for 0.
    let deepest = branch_hash(keccak256, &[0; 32], &[1; 32]);
    w.set_root(1, climb(&path, deepest, &proof.siblings[..256]));
    bad(&w.value(1, &word(1), &wrap(&[0; 32], &proof.encode())));

    // A slot that is present with 32 zero bytes, which no orange chain keeps,
    // is not absent.
    let zero = Proof {
        siblings: vec![],
        terminal: Terminal::Leaf {
            path,
            value_hash: keccak256(&[0; 32]),
        },
    };
    w.set_root(2, leaf_hash(keccak256, &path, &keccak256(&[0; 32])));
    bad(&w.value(2, &word(1), &wrap(&[0; 32], &zero.encode())));
}

#[test]
fn a_root_waits_and_can_be_revoked_a_bounded_number_of_times() {
    let mut w = World::new(600);
    let mut trie = Trie::new();
    trie.insert(&slot_key(&ACCOUNT, &word(1)), &word(2));
    let proof = wrap(
        &word(2),
        &trie.prove(&slot_key(&ACCOUNT, &word(1))).encode(),
    );
    for height in 1..=12 {
        w.set_root(height, trie.root());
    }
    let at = |h: u64| [u64_word(h)];
    // Nobody has observed it.
    reverted_with(
        &w.value(1, &word(1), &proof),
        "TooEarly(uint64)",
        &[u64_word(0)],
    );
    reverted_with(
        &w.call(STRANGER, "observe(uint64)", &at(99)),
        "UnknownHeight(uint64)",
        &at(99),
    );
    for height in 1..=12 {
        assert!(w.call(STRANGER, "observe(uint64)", &at(height)).success);
    }
    let usable = w.eth.timestamp() + 600;
    // A second observation does not restart the clock.
    w.eth.advance(599);
    reverted_with(
        &w.call(STRANGER, "observe(uint64)", &at(1)),
        "AlreadyObserved(uint64)",
        &at(1),
    );
    reverted_with(
        &w.value(1, &word(1), &proof),
        "TooEarly(uint64)",
        &[u64_word(usable)],
    );
    w.eth.advance(1);
    returns(&w.value(1, &word(1), &proof), &word(2));

    let revoke = "revokeRoot(uint64)";
    for who in [STRANGER, OWNER] {
        reverted_with(&w.call(who, revoke, &at(1)), "NotGuardian()", &[]);
    }
    reverted_with(
        &w.call(GUARDIAN, revoke, &at(99)),
        "UnknownHeight(uint64)",
        &at(99),
    );
    assert_eq!(w.get("revoked(uint64)", &at(1)), word(0));
    let first = w.eth.timestamp();
    for height in 1..=8 {
        assert!(w.call(GUARDIAN, revoke, &at(height)).success);
        w.eth.advance(DAY);
    }
    assert_eq!(w.get("revoked(uint64)", &at(1)), word(1));
    reverted_with(&w.value(1, &word(1), &proof), "Revoked(uint64)", &at(1));
    reverted_with(
        &w.call(STRANGER, "observe(uint64)", &at(1)),
        "Revoked(uint64)",
        &at(1),
    );
    // Not twice, and no ninth in 30 days.
    reverted_with(&w.call(GUARDIAN, revoke, &at(1)), "Revoked(uint64)", &at(1));
    let refused = |o: &Outcome, until: u64| {
        reverted_with(o, "TooManyRevocations(uint64)", &[u64_word(until)]);
    };
    refused(&w.call(GUARDIAN, revoke, &at(9)), first + 30 * DAY);
    w.eth.advance(22 * DAY - 1);
    refused(&w.call(GUARDIAN, revoke, &at(9)), first + 30 * DAY);
    returns(&w.value(9, &word(1), &proof), &word(2));
    w.eth.advance(1);
    assert!(w.call(GUARDIAN, revoke, &at(9)).success);
    refused(&w.call(GUARDIAN, revoke, &at(10)), first + 31 * DAY);
    w.eth.advance(DAY);
    assert!(w.call(GUARDIAN, revoke, &at(10)).success);
}

#[test]
fn the_owner_names_the_guardian_and_the_constructor_checks_its_arguments() {
    let mut w = World::new(0);
    let to = |a: &[u8; 20]| [Value::address(a)];
    for call in ["setGuardian(address)", "transferOwnership(address)"] {
        reverted_with(&w.call(STRANGER, call, &to(&STRANGER)), "NotOwner()", &[]);
        reverted_with(&w.call(OWNER, call, &to(&[0; 20])), "ZeroAddress()", &[]);
    }
    assert!(
        w.call(OWNER, "setGuardian(address)", &to(&STRANGER))
            .success
    );
    w.set_root(1, [1; 32]);
    let revoke = "revokeRoot(uint64)";
    reverted_with(
        &w.call(GUARDIAN, revoke, &[u64_word(1)]),
        "NotGuardian()",
        &[],
    );
    assert!(w.call(STRANGER, revoke, &[u64_word(1)]).success);
    assert!(
        w.call(OWNER, "transferOwnership(address)", &to(&STRANGER))
            .success
    );
    reverted_with(
        &w.call(OWNER, "setGuardian(address)", &to(&OWNER)),
        "NotOwner()",
        &[],
    );
    let client = w.client;
    let mut fails = |args: Vec<u8>, error: &str| {
        let (o, _) = w
            .eth
            .try_deploy(DEPLOYER, &init_code("OrangeStateVerifier"), &args);
        assert!(!o.success);
        assert_eq!(o.output, selector(error));
    };
    fails(arguments(&client, 0, &[0; 20], &GUARDIAN), "ZeroAddress()");
    fails(arguments(&client, 0, &OWNER, &[0; 20]), "ZeroAddress()");
    fails(
        arguments(&client, 7 * DAY + 1, &OWNER, &GUARDIAN),
        "DelayTooLong()",
    );
}

/// The contract accepts a proof exactly when `orange-trie` does.
#[test]
fn the_contract_and_the_trie_agree_on_every_proof() {
    let mut w = World::new(0);
    let mut height = 0;
    let (mut accepted, mut refused) = (0u32, 0u32);
    orange_fuzz::run("state_verifier", 1_500, |rng: &mut Rng| {
        height += 1;
        let mut trie = Trie::new();
        let entries = rng.below(40);
        for _ in 0..entries {
            let slot = word(u128::from(rng.below(60)));
            trie.insert(
                &slot_key(&ACCOUNT, &slot),
                &word(u128::from(rng.below(3)) + 1),
            );
        }
        w.set_root(height, trie.root());
        let slot = word(u128::from(rng.below(60)));
        let key = slot_key(&ACCOUNT, &slot);
        let mut proof = trie.prove(&key).encode();
        if rng.chance(1, 4) {
            let other = word(u128::from(rng.below(60)));
            proof = trie.prove(&slot_key(&ACCOUNT, &other)).encode();
        }
        if rng.chance(1, 2) {
            proof = rng.mutate(&proof);
        }
        let value = word(u128::from(rng.below(4)));
        let outcome = w.value(height, &slot, &wrap(&value, &proof));
        let shown = Proof::decode(&proof)
            .and_then(|p| p.verify(keccak256, &trie.root(), &key))
            .ok();
        let expected = match shown {
            // An empty trie has the zero root, which a client does not hold.
            _ if trie.is_empty() => false,
            Some(Some(hash)) => value != [0; 32] && hash == keccak256(&value),
            Some(None) => value == [0; 32],
            None => false,
        };
        assert_eq!(outcome.success, expected, "{outcome:?}");
        if expected {
            assert_eq!(outcome.output, value);
            accepted += 1;
        } else {
            refused += 1;
        }
    });
    assert!(accepted > 0 && refused > 0, "{accepted} {refused}");
}
