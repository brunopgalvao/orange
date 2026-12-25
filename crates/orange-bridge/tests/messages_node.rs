//! Messages between two orange chains, each a one-validator node running the
//! reference kernel (spec 26): the contracts deploy and run in the kernel's
//! EVM, and every step is proven with the proofs a node gives against the
//! state roots in its headers. The native currency goes over and is minted,
//! comes back in part, and a transfer nobody relays is refunded. The light
//! client here is `TestLightClient`, told the roots; `messages.rs` checks one
//! that verifies certificates.

mod support;

use k256::ecdsa::SigningKey;
use orange_abi::chain::Receipt;
use orange_bridge::abi::{self, Value};
use orange_node::{Node, NodeConfig};
use support::eth::{init_code, word, word_u64};
use support::messages::*;
use support::orange::{ETHER, address, create_address, genesis, kernel_module, key, tx_on};

const SLOT_MS: u64 = 400;
const START_MS: u64 = 1_700_000_000_000;
const GAS: u64 = 8_000_000;
const RECIPIENT: [u8; 20] = [0xAA; 20];

struct Chain {
    node: Node,
    id: u64,
    now_ms: u64,
    user: SigningKey,
    nonce: u64,
    client: [u8; 20],
    verifier: [u8; 20],
    messenger: [u8; 20],
    vault: [u8; 20],
}

impl Chain {
    /// A node of chain `chain` with the contracts deployed; the user is the
    /// owner and the guardian.
    fn new(chain: u64, remote: u64) -> Chain {
        let (validator, user) = (key(0x42), key(0x11));
        let mut g = genesis(
            std::slice::from_ref(&validator),
            &[address(&user)],
            SLOT_MS,
            None,
        );
        g.chain_id = chain;
        let config = NodeConfig {
            now_ms: START_MS,
            key: Some(validator),
            ..NodeConfig::default()
        };
        let mut node = Node::open(kernel_module(), &g, config).unwrap();
        node.start(None).unwrap();
        let mut c = Chain {
            node,
            id: chain,
            now_ms: START_MS,
            user,
            nonce: 0,
            client: [0; 20],
            verifier: [0; 20],
            messenger: [0; 20],
            vault: [0; 20],
        };
        let me = address(&c.user);
        c.client = c.deploy("TestLightClient", &[num(remote)]);
        let client = c.client;
        c.verifier = c.deploy(
            "OrangeStateVerifier",
            &[
                Value::address(&client),
                num(0),
                Value::address(&me),
                Value::address(&me),
            ],
        );
        c.vault = create_address(&me, c.nonce + 1);
        let vault = Value::address(&c.vault);
        c.messenger = c.deploy(
            "Messenger",
            &[vault, Value::address(&me), Value::address(&me)],
        );
        let messenger = Value::address(&c.messenger);
        assert_eq!(c.deploy("AssetVault", &[messenger]), c.vault);
        c
    }

    fn try_run(&mut self, to: Option<[u8; 20]>, value: u128, data: &[u8]) -> Receipt {
        let raw = tx_on(
            self.id,
            &self.user,
            self.nonce,
            to,
            value,
            data,
            GAS,
            1_000_000_000,
        );
        self.nonce += 1;
        let hash = self.node.submit(&raw).unwrap();
        self.now_ms += SLOT_MS;
        self.node.tick(self.now_ms).unwrap();
        self.node.receipt(&hash).unwrap().unwrap()
    }

    fn run(&mut self, to: [u8; 20], value: u128, data: &[u8]) -> Receipt {
        let receipt = self.try_run(Some(to), value, data);
        assert_eq!(receipt.status, 1, "{receipt:?}");
        receipt
    }

    fn deploy(&mut self, name: &str, args: &[Value]) -> [u8; 20] {
        let mut data = init_code(name);
        data.extend_from_slice(&abi::encode(args));
        let receipt = self.try_run(None, 0, &data);
        assert_eq!(receipt.status, 1, "{name}: {receipt:?}");
        receipt.contract.unwrap()
    }

    fn now(&self) -> u64 {
        self.now_ms / 1_000
    }

    /// Sends `s` and returns the message its receipt logs.
    fn send(&mut self, s: &Send) -> Message {
        let receipt = self.run(self.messenger, s.wei(), &s.calldata());
        let log = receipt
            .logs
            .0
            .iter()
            .find(|l| l.address == self.messenger)
            .unwrap();
        let m = Message::decode(&log.data);
        assert_eq!(log.topics.0[1], m.id());
        m
    }

    /// The proof `OrangeStateVerifier` takes of the messenger's `slot` after
    /// `height`, the finalized head.
    fn prove(&mut self, height: u64, slot: &[u8; 32]) -> Vec<u8> {
        let value = self.node.storage(&self.messenger, slot).unwrap();
        let key = [b"slot/", &self.messenger[..], &slot[..]].concat();
        let proof = self.node.state_proof_at(height, &key).unwrap();
        abi::encode(&[Value::Word(value), Value::Bytes(proof.encode())])
    }

    fn token_balance(&mut self, token: [u8; 20], who: &[u8; 20]) -> u64 {
        // `balanceOf` is `BridgedToken`'s sixth slot.
        let slot = orange_trie::keccak256(&[addr_word(who), word(5)].concat());
        word_u64(&self.node.storage(&token, &slot).unwrap())
    }
}

/// Gives `to` the root of `from`'s head and returns its height.
fn relay_root(from: &mut Chain, to: &mut Chain) -> u64 {
    let height = from.node.finalized_height().unwrap();
    let header = from.node.block_by_number(height).unwrap().unwrap();
    let data = abi::call(
        "setRoot(uint64,bytes32)",
        &[num(height), Value::Word(header.state_root)],
    );
    to.run(to.client, 0, &data);
    height
}

fn deliver(from: &mut Chain, to: &mut Chain, m: &Message) -> Receipt {
    let height = relay_root(from, to);
    let proof = from.prove(height, &slot(&m.id(), 0));
    to.try_run(Some(to.messenger), 0, &m.relay("deliver", height, &proof))
}

#[test]
fn two_orange_chains_deliver_confirm_and_time_out() {
    let mut a = Chain::new(CHAIN_A, CHAIN_B);
    let mut b = Chain::new(CHAIN_B, CHAIN_A);
    let listing = Listing::new(CHAIN_A, NATIVE, 1_000_000);
    let route = |c: &Chain, messenger: &[u8; 20]| {
        [
            num(CHAIN_A + CHAIN_B - c.id),
            route_config(messenger, &c.verifier),
        ]
    };
    let (to_b, to_a) = (route(&a, &b.messenger), route(&b, &a.messenger));
    for (c, config, call) in [
        (&mut a, &to_b, ANNOUNCE_ROUTE),
        (&mut b, &to_a, ANNOUNCE_ROUTE),
    ] {
        c.run(c.messenger, 0, &abi::call(call, config));
        c.run(c.vault, 0, &listing.announce(CHAIN_A + CHAIN_B - c.id));
        c.now_ms += 2 * DAY * 1_000;
    }
    for (c, config) in [(&mut a, &to_b), (&mut b, &to_a)] {
        c.run(c.messenger, 0, &abi::call(APPLY_ROUTE, config));
        c.run(c.vault, 0, &listing.apply(CHAIN_A + CHAIN_B - c.id));
    }
    let of_home = slot(&word(u128::from(CHAIN_A)), 1);
    let wrapped = b
        .node
        .storage(&b.vault, &keccak_nested(&NATIVE, &of_home))
        .unwrap();
    let wrapped: [u8; 20] = wrapped[12..].try_into().unwrap();
    assert_ne!(wrapped, NATIVE);

    let me = address(&a.user);
    let transfer = |c: &Chain, asset: [u8; 20], recipient, amount| Send {
        dst: CHAIN_A + CHAIN_B - c.id,
        recipient,
        deadline: c.now() + 3_600,
        dst_gas: 200_000,
        callback_gas: 0,
        asset,
        amount,
        payload: vec![],
        request: [0; 32],
    };
    let m = a.send(&transfer(&a, NATIVE, me, 5_000));
    assert_eq!(a.node.account(&a.vault).unwrap().balance, 5_000);
    assert_eq!(deliver(&mut a, &mut b, &m).status, 1);
    assert_eq!(b.token_balance(wrapped, &me), 5_000);
    // Not twice.
    assert_eq!(deliver(&mut a, &mut b, &m).status, 0);
    // Confirmed on the source.
    let height = relay_root(&mut b, &mut a);
    let proof = b.prove(height, &slot(&m.id(), 1));
    a.run(a.messenger, 0, &m.relay("confirm", height, &proof));
    let sent = slot(&m.id(), 0);
    assert_eq!(a.node.storage(&a.messenger, &sent).unwrap(), word(2));

    // Part of it back.
    let back = b.send(&transfer(&b, wrapped, RECIPIENT, 2_000));
    assert_eq!(deliver(&mut b, &mut a, &back).status, 1);
    assert_eq!(a.node.account(&RECIPIENT).unwrap().balance, 2_000);
    assert_eq!(a.node.account(&a.vault).unwrap().balance, 3_000);

    // One that nobody relays: too early while its time runs, then refunded.
    let lost = b.send(&transfer(&b, wrapped, RECIPIENT, 1_000));
    assert_eq!(b.token_balance(wrapped, &me), 2_000);
    let time_out = |a: &mut Chain, b: &mut Chain| {
        a.run(a.messenger, 0, &abi::call("poke()", &[]));
        let height = relay_root(a, b);
        let clock = a.prove(height, &clock_slot());
        let received = a.prove(height, &slot(&lost.id(), 1));
        let proof = abi::encode(&[Value::Bytes(clock), Value::Bytes(received)]);
        b.try_run(Some(b.messenger), 0, &lost.relay("timeOut", height, &proof))
    };
    assert_eq!(time_out(&mut a, &mut b).status, 0);
    a.now_ms += 3_700 * 1_000;
    assert_eq!(time_out(&mut a, &mut b).status, 1);
    assert_eq!(b.token_balance(wrapped, &me), 3_000);
    assert_eq!(deliver(&mut b, &mut a, &lost).status, 0);
    assert!(a.node.account(&me).unwrap().balance < 100 * ETHER);
}

/// The slot of the address `key` in a mapping at slot `base`.
fn keccak_nested(key: &[u8; 20], base: &[u8; 32]) -> [u8; 32] {
    orange_trie::keccak256(&[addr_word(key), *base].concat())
}
