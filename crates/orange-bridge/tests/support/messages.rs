//! Two chains, each with a `Messenger`, for the tests of spec 26: messages
//! and their ids, the slots the other chain proves, and relaying with real
//! proofs of spec 10 against roots, or with a mock's own proofs.

#![allow(dead_code)]

use std::collections::BTreeMap;

use orange_bridge::abi::{self, Value};
use orange_trie::{Trie, keccak256};

use super::eth::{Eth, Outcome, init_code, word, word_u64};
use super::orange::create_address;

pub const CHAIN_A: u64 = 1001;
pub const CHAIN_B: u64 = 2002;
pub const OWNER: [u8; 20] = [0x0A; 20];
pub const GUARDIAN: [u8; 20] = [0x0B; 20];
pub const RELAYER: [u8; 20] = [0xEE; 20];
pub const ALICE: [u8; 20] = [0xA1; 20];
pub const BOB: [u8; 20] = [0xB0; 20];
pub const NATIVE: [u8; 20] = [0; 20];
pub const DAY: u64 = 86_400;
pub const MIN_TTL: u32 = 60;
pub const MAX_TTL: u32 = 20 * 86_400;
pub const MAX_DST_GAS: u32 = 4_000_000;

const MESSAGE: &str = "(uint64,address,uint64,address,uint64,address,address,uint64,uint32,uint32,uint64,address,uint256,bytes)";
const SEND: &str = "(uint64,address,uint64,uint32,uint32,address,uint256,bytes,bytes32)";

pub fn num(v: u64) -> Value {
    Value::uint(u128::from(v))
}

pub fn addr_word(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0; 32];
    w[12..].copy_from_slice(a);
    w
}

pub fn ok(o: &Outcome) {
    assert!(o.success, "{o:?}");
}

pub fn reverted(o: &Outcome, error: &str, args: &[Value]) {
    assert!(!o.success, "{error}: {o:?}");
    assert_eq!(o.output, abi::call(error, args), "{error}");
}

/// Whether `o` logged the event `signature`.
pub fn logged(o: &Outcome, signature: &str) -> bool {
    let topic = keccak256(signature.as_bytes());
    o.logs.iter().any(|l| l.data.topics()[0].0 == topic)
}

/// The struct `Send`.
#[derive(Debug, Clone)]
pub struct Send {
    pub dst: u64,
    pub recipient: [u8; 20],
    pub deadline: u64,
    pub dst_gas: u32,
    pub callback_gas: u32,
    pub asset: [u8; 20],
    pub amount: u128,
    pub payload: Vec<u8>,
    pub request: [u8; 32],
}

impl Send {
    pub fn value(&self) -> Value {
        Value::Tuple(vec![
            num(self.dst),
            Value::address(&self.recipient),
            num(self.deadline),
            num(u64::from(self.dst_gas)),
            num(u64::from(self.callback_gas)),
            Value::address(&self.asset),
            Value::uint(self.amount),
            Value::Bytes(self.payload.clone()),
            Value::Word(self.request),
        ])
    }

    pub fn calldata(&self) -> Vec<u8> {
        abi::call(&format!("send({SEND})"), &[self.value()])
    }

    pub fn preview(&self, sender: &[u8; 20]) -> Vec<u8> {
        abi::call(
            &format!("previewSend(address,{SEND})"),
            &[Value::address(sender), self.value()],
        )
    }

    /// What goes with the call.
    pub fn wei(&self) -> u128 {
        if self.asset == NATIVE { self.amount } else { 0 }
    }
}

/// The struct `Message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub src: u64,
    pub src_messenger: [u8; 20],
    pub nonce: u64,
    pub sender: [u8; 20],
    pub dst: u64,
    pub dst_messenger: [u8; 20],
    pub recipient: [u8; 20],
    pub deadline: u64,
    pub dst_gas: u32,
    pub callback_gas: u32,
    pub asset_chain: u64,
    pub asset: [u8; 20],
    pub amount: u128,
    pub payload: Vec<u8>,
}

impl Message {
    pub fn value(&self) -> Value {
        Value::Tuple(vec![
            num(self.src),
            Value::address(&self.src_messenger),
            num(self.nonce),
            Value::address(&self.sender),
            num(self.dst),
            Value::address(&self.dst_messenger),
            Value::address(&self.recipient),
            num(self.deadline),
            num(u64::from(self.dst_gas)),
            num(u64::from(self.callback_gas)),
            num(self.asset_chain),
            Value::address(&self.asset),
            Value::uint(self.amount),
            Value::Bytes(self.payload.clone()),
        ])
    }

    /// Spec 26 §2.1.
    pub fn id(&self) -> [u8; 32] {
        keccak256(&abi::encode(&[num(1), self.value()]))
    }

    /// Reads `abi.encode(message)`.
    pub fn decode(data: &[u8]) -> Message {
        assert_eq!(data[..32], word(32));
        let data = &data[32..];
        let w = |i: usize| &data[32 * i..32 * i + 32];
        let a = |i: usize| -> [u8; 20] { w(i)[12..].try_into().unwrap() };
        let n = |i: usize| word_u64(w(i));
        let at = usize::try_from(n(13)).unwrap();
        let len = usize::try_from(word_u64(&data[at..at + 32])).unwrap();
        Message {
            src: n(0),
            src_messenger: a(1),
            nonce: n(2),
            sender: a(3),
            dst: n(4),
            dst_messenger: a(5),
            recipient: a(6),
            deadline: n(7),
            dst_gas: u32::try_from(n(8)).unwrap(),
            callback_gas: u32::try_from(n(9)).unwrap(),
            asset_chain: n(10),
            asset: a(11),
            amount: u128::from_be_bytes(w(12)[16..].try_into().unwrap()),
            payload: data[at + 32..at + 32 + len].to_vec(),
        }
    }

    /// The calldata of `deliver`, `timeOut` or `confirm`.
    pub fn relay(&self, function: &str, height: u64, proof: &[u8]) -> Vec<u8> {
        abi::call(
            &format!("{function}({MESSAGE},uint64,bytes)"),
            &[self.value(), num(height), Value::Bytes(proof.to_vec())],
        )
    }
}

/// The slot of `id` in the mapping at `base`: 0 is `sent`, 1 `received`.
pub fn slot(id: &[u8; 32], base: u8) -> [u8; 32] {
    let mut w = [0; 32];
    w[31] = base;
    keccak256(&[&id[..], &w].concat())
}

pub fn clock_slot() -> [u8; 32] {
    word(2)
}

/// Which `IStateVerifier` the two messengers use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `OrangeStateVerifier` with this delay over `TestLightClient`, and
    /// proofs of spec 10.
    Orange(u64),
    /// `TestStateVerifier` and its own proofs.
    Mock,
}

/// One of the two chains.
pub struct Side {
    pub eth: Eth,
    pub chain: u64,
    pub messenger: [u8; 20],
    /// Zero if the messengers carry no assets.
    pub vault: [u8; 20],
    /// This chain's light client of the other.
    pub client: [u8; 20],
    /// This chain's verifier of the other.
    pub verifier: [u8; 20],
    pub app: [u8; 20],
    /// The messenger's slots after each height sealed.
    pub heights: BTreeMap<u64, BTreeMap<[u8; 32], [u8; 32]>>,
}

impl Side {
    fn new(chain: u64, remote: u64, kind: Kind, vault: bool) -> Side {
        let deployer = [u8::try_from(chain % 251).unwrap(); 20];
        let mut eth = Eth::with_chain_id(chain);
        let (client, verifier) = deploy_verifier(&mut eth, deployer, remote, kind);
        let nonce = match kind {
            Kind::Orange(_) => 2,
            Kind::Mock => 1,
        };
        let vault_address = if vault {
            create_address(&deployer, nonce + 1)
        } else {
            [0; 20]
        };
        let messenger = eth.deploy(
            deployer,
            &init_code("Messenger"),
            &abi::encode(&[
                Value::address(&vault_address),
                Value::address(&OWNER),
                Value::address(&GUARDIAN),
            ]),
        );
        if vault {
            let at = eth.deploy(
                deployer,
                &init_code("AssetVault"),
                &abi::encode(&[Value::address(&messenger)]),
            );
            assert_eq!(at, vault_address);
        }
        let app = eth.deploy(
            deployer,
            &init_code("TestApp"),
            &abi::encode(&[Value::address(&messenger)]),
        );
        Side {
            eth,
            chain,
            messenger,
            vault: vault_address,
            client,
            verifier,
            app,
            heights: BTreeMap::new(),
        }
    }

    pub fn now(&self) -> u64 {
        self.eth.timestamp()
    }

    pub fn call(&mut self, from: [u8; 20], signature: &str, args: &[Value]) -> Outcome {
        self.eth
            .call(from, self.messenger, &abi::call(signature, args))
    }

    pub fn vault_call(&mut self, from: [u8; 20], signature: &str, args: &[Value]) -> Outcome {
        self.eth.call(from, self.vault, &abi::call(signature, args))
    }

    pub fn get(&mut self, at: [u8; 20], signature: &str, args: &[Value]) -> Vec<u8> {
        let o = self.eth.view(RELAYER, at, &abi::call(signature, args));
        ok(&o);
        o.output
    }

    pub fn status(&mut self, id: &[u8; 32]) -> (u64, u64) {
        let out = self.get(self.messenger, "statusOf(bytes32)", &[Value::Word(*id)]);
        (word_u64(&out[..32]), word_u64(&out[32..]))
    }

    /// Seals the messenger's state as the next height and returns it.
    pub fn seal(&mut self) -> u64 {
        let height = self.heights.keys().next_back().map_or(1, |h| h + 1);
        self.heights
            .insert(height, self.eth.storage(self.messenger));
        height
    }

    /// The trie of the state at `height`, among other entries.
    pub fn trie(&self, height: u64) -> Trie {
        let mut trie = Trie::new();
        trie.insert(b"meta/height", &height.to_be_bytes());
        for i in 0..20u8 {
            trie.insert(&[b"acct/", &[i; 20][..]].concat(), b"account");
        }
        for (slot, value) in &self.heights[&height] {
            trie.insert(
                &[b"slot/", &self.messenger[..], &slot[..]].concat(),
                &value[..],
            );
        }
        trie
    }

    /// Sends `s` from `from`, an account, and returns the message logged.
    pub fn send(&mut self, from: [u8; 20], s: &Send) -> Message {
        let o = self.try_send(from, s);
        ok(&o);
        sent(&o)
    }

    pub fn try_send(&mut self, from: [u8; 20], s: &Send) -> Outcome {
        let wei = s.wei();
        self.eth
            .call_value(from, self.messenger, wei, &s.calldata())
    }

    /// Sends `s` from this side's app.
    pub fn app_send(&mut self, s: &Send) -> Message {
        let messenger = self.messenger;
        let o = self.app_execute(messenger, s.wei(), &s.calldata());
        ok(&o);
        sent(&o)
    }

    /// Has the app call `target`, with `wei` of its own.
    pub fn app_execute(&mut self, target: [u8; 20], wei: u128, data: &[u8]) -> Outcome {
        let call = abi::call(
            "execute(address,uint256,bytes)",
            &[
                Value::address(&target),
                Value::uint(wei),
                Value::Bytes(data.to_vec()),
            ],
        );
        self.eth.call(ALICE, self.app, &call)
    }

    /// How the app behaves: 0 accepts, 1 reverts, 2 and 3 answer wrongly, 4
    /// burns its gas.
    pub fn app_mode(&mut self, mode: u64) {
        let data = abi::call("setMode(uint8)", &[num(mode)]);
        ok(&self.eth.call(ALICE, self.app, &data));
    }

    pub fn app_hook(&mut self, target: [u8; 20], data: &[u8]) {
        let data = abi::call(
            "setHook(address,bytes)",
            &[Value::address(&target), Value::Bytes(data.to_vec())],
        );
        ok(&self.eth.call(ALICE, self.app, &data));
    }

    pub fn app_get(&mut self, signature: &str, args: &[Value]) -> Vec<u8> {
        self.get(self.app, signature, args)
    }
}

/// The message `o` logged, checked against the id it logged.
pub fn sent(o: &Outcome) -> Message {
    let topic = keccak256(format!("MessageSent(bytes32,uint64,address,{MESSAGE})").as_bytes());
    let log = o
        .logs
        .iter()
        .find(|l| l.data.topics()[0].0 == topic)
        .unwrap();
    let m = Message::decode(&log.data.data);
    assert_eq!(log.data.topics()[1].0, m.id());
    m
}

/// The light client (zero for the mock) and the verifier of `remote`.
pub fn deploy_verifier(
    eth: &mut Eth,
    deployer: [u8; 20],
    remote: u64,
    kind: Kind,
) -> ([u8; 20], [u8; 20]) {
    let chain = abi::encode(&[num(remote)]);
    match kind {
        Kind::Orange(delay) => {
            let client = eth.deploy(deployer, &init_code("TestLightClient"), &chain);
            let verifier = eth.deploy(
                deployer,
                &init_code("OrangeStateVerifier"),
                &abi::encode(&[
                    Value::address(&client),
                    num(delay),
                    Value::address(&OWNER),
                    Value::address(&GUARDIAN),
                ]),
            );
            (client, verifier)
        }
        Kind::Mock => (
            [0; 20],
            eth.deploy(deployer, &init_code("TestStateVerifier"), &chain),
        ),
    }
}

/// The settings of a route, as `announceRoute` takes them.
pub fn route_config(messenger: &[u8; 20], verifier: &[u8; 20]) -> Value {
    Value::Tuple(vec![
        Value::address(messenger),
        Value::address(verifier),
        num(u64::from(MIN_TTL)),
        num(u64::from(MAX_TTL)),
        num(u64::from(MAX_DST_GAS)),
    ])
}

pub const ANNOUNCE_ROUTE: &str = "announceRoute(uint64,(address,address,uint32,uint32,uint32))";
pub const APPLY_ROUTE: &str = "applyRoute(uint64,(address,address,uint32,uint32,uint32))";

/// The two chains.
pub struct Pair {
    pub a: Side,
    pub b: Side,
    pub kind: Kind,
}

/// One of a pair's chains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum At {
    A,
    B,
}

impl At {
    pub fn other(self) -> At {
        match self {
            At::A => At::B,
            At::B => At::A,
        }
    }
}

impl Pair {
    /// Two messengers with an open route to each other.
    pub fn new(kind: Kind, vault: bool) -> Pair {
        let mut p = Pair {
            a: Side::new(CHAIN_A, CHAIN_B, kind, vault),
            b: Side::new(CHAIN_B, CHAIN_A, kind, vault),
            kind,
        };
        p.b.eth.advance(7);
        for at in [At::A, At::B] {
            let config = p.config(at);
            let side = p.side(at);
            let to = CHAIN_A + CHAIN_B - side.chain;
            ok(&side.call(OWNER, ANNOUNCE_ROUTE, &[num(to), config.clone()]));
            side.eth.advance(2 * DAY);
            ok(&side.call(OWNER, APPLY_ROUTE, &[num(to), config]));
        }
        p
    }

    /// The settings of the route from `at`.
    pub fn config(&mut self, at: At) -> Value {
        let remote = self.side(at.other()).messenger;
        let verifier = self.side(at).verifier;
        route_config(&remote, &verifier)
    }

    pub fn side(&mut self, at: At) -> &mut Side {
        match at {
            At::A => &mut self.a,
            At::B => &mut self.b,
        }
    }

    pub fn side_of(&mut self, chain: u64) -> At {
        if chain == self.a.chain { At::A } else { At::B }
    }

    pub fn advance(&mut self, seconds: u64) {
        self.a.eth.advance(seconds);
        self.b.eth.advance(seconds);
    }

    /// Seals the state of `at` and gives its root to the other chain, which
    /// observes it.
    pub fn seal(&mut self, at: At) -> u64 {
        let height = self.side(at).seal();
        if let Kind::Orange(delay) = self.kind {
            let root = self.side(at).trie(height).root();
            let other = self.side(at.other());
            let data = abi::call("setRoot(uint64,bytes32)", &[num(height), Value::Word(root)]);
            ok(&other.eth.call(RELAYER, other.client, &data));
            if delay != 0 {
                let data = abi::call("observe(uint64)", &[num(height)]);
                ok(&other.eth.call(RELAYER, other.verifier, &data));
            }
        }
        height
    }

    /// The proof, for the chain other than `at`, of `slot` of the messenger
    /// at `at` after `height`.
    pub fn prove(&mut self, at: At, height: u64, slot: &[u8; 32]) -> Vec<u8> {
        let kind = self.kind;
        let side = self.side(at);
        let messenger = side.messenger;
        let value = side.heights[&height].get(slot).copied().unwrap_or_default();
        if kind == Kind::Mock {
            let other = self.side(at.other());
            let data = abi::call(
                "set(uint64,address,bytes32,bytes32)",
                &[
                    num(height),
                    Value::address(&messenger),
                    Value::Word(*slot),
                    Value::Word(value),
                ],
            );
            ok(&other.eth.call(RELAYER, other.verifier, &data));
            return [b"mock", &value[..]].concat();
        }
        let key = [b"slot/", &messenger[..], &slot[..]].concat();
        let proof = side.trie(height).prove(&key).encode();
        abi::encode(&[Value::Word(value), Value::Bytes(proof)])
    }

    /// The calldata delivering `m` with the source's state at `height`.
    pub fn delivery(&mut self, m: &Message, height: u64) -> Vec<u8> {
        let from = self.side_of(m.src);
        let proof = self.prove(from, height, &slot(&m.id(), 0));
        m.relay("deliver", height, &proof)
    }

    pub fn timeout(&mut self, m: &Message, height: u64) -> Vec<u8> {
        let to = self.side_of(m.dst);
        let clock = self.prove(to, height, &clock_slot());
        let received = self.prove(to, height, &slot(&m.id(), 1));
        let proof = abi::encode(&[Value::Bytes(clock), Value::Bytes(received)]);
        m.relay("timeOut", height, &proof)
    }

    pub fn confirmation(&mut self, m: &Message, height: u64) -> Vec<u8> {
        let to = self.side_of(m.dst);
        let proof = self.prove(to, height, &slot(&m.id(), 1));
        m.relay("confirm", height, &proof)
    }

    /// Runs relaying calldata on `at`.
    pub fn relay(&mut self, at: At, data: &[u8]) -> Outcome {
        let side = self.side(at);
        side.eth.call(RELAYER, side.messenger, data)
    }

    /// Seals the source and delivers `m`.
    pub fn deliver(&mut self, m: &Message) -> Outcome {
        let from = self.side_of(m.src);
        let height = self.seal(from);
        let data = self.delivery(m, height);
        self.relay(from.other(), &data)
    }

    /// Seals the destination and times out `m`.
    pub fn time_out(&mut self, m: &Message) -> Outcome {
        let to = self.side_of(m.dst);
        let height = self.seal(to);
        let data = self.timeout(m, height);
        self.relay(to.other(), &data)
    }

    /// Seals the destination and confirms `m`.
    pub fn confirm(&mut self, m: &Message) -> Outcome {
        let to = self.side_of(m.dst);
        let height = self.seal(to);
        let data = self.confirmation(m, height);
        self.relay(to.other(), &data)
    }

    pub fn poke(&mut self, at: At) {
        ok(&self.side(at).call(RELAYER, "poke()", &[]));
    }

    /// A message from `at` to the app on the other chain, an hour to live,
    /// that carries nothing.
    pub fn app_message(&mut self, at: At, payload: &[u8]) -> Send {
        let recipient = self.side(at.other()).app;
        let dst = self.side(at.other()).chain;
        Send {
            dst,
            recipient,
            deadline: self.side(at).now() + 3_600,
            dst_gas: 500_000,
            callback_gas: 0,
            asset: NATIVE,
            amount: 0,
            payload: payload.to_vec(),
            request: [0; 32],
        }
    }
}

/// The struct `Listing` of `AssetVault`.
#[derive(Debug, Clone)]
pub struct Listing {
    pub home_chain: u64,
    pub home: [u8; 20],
    pub outgoing: u128,
    pub incoming: u128,
    pub max_exposure: u128,
    pub window: u32,
}

const LISTING: &str = "(uint64,address,uint128,uint128,uint128,uint32,string,string,uint8)";

impl Listing {
    pub fn new(home_chain: u64, home: [u8; 20], limit: u128) -> Listing {
        Listing {
            home_chain,
            home,
            outgoing: limit,
            incoming: limit,
            max_exposure: 10 * limit,
            window: 86_400,
        }
    }

    fn value(&self) -> Value {
        Value::Tuple(vec![
            num(self.home_chain),
            Value::address(&self.home),
            Value::uint(self.outgoing),
            Value::uint(self.incoming),
            Value::uint(self.max_exposure),
            num(u64::from(self.window)),
            Value::Bytes(b"Far Token".to_vec()),
            Value::Bytes(b"FAR".to_vec()),
            num(6),
        ])
    }

    pub fn announce(&self, chain: u64) -> Vec<u8> {
        abi::call(
            &format!("announceAsset(uint64,{LISTING})"),
            &[num(chain), self.value()],
        )
    }

    pub fn apply(&self, chain: u64) -> Vec<u8> {
        abi::call(
            &format!("applyAsset(uint64,{LISTING})"),
            &[num(chain), self.value()],
        )
    }
}

/// An asset on a route, as `assetOf` returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub max_exposure: u128,
    /// Locked at home, minted elsewhere.
    pub exposure: u128,
    pub out_cap: u128,
    pub in_cap: u128,
}

/// A queued refund, as `refundOf` returns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refund {
    pub to: [u8; 20],
    pub asset: [u8; 20],
    pub amount: u128,
    pub paid: u128,
    pub proven_at: u64,
    pub height: u64,
    pub version: u64,
}

pub fn amount_at(out: &[u8], i: usize) -> u128 {
    u128::from_be_bytes(out[32 * i + 16..32 * i + 32].try_into().unwrap())
}

impl Side {
    /// The chain at the other end of the route.
    pub fn remote(&self) -> u64 {
        CHAIN_A + CHAIN_B - self.chain
    }

    pub fn deploy_token(&mut self) -> [u8; 20] {
        self.eth.deploy(
            ALICE,
            &init_code("TestToken"),
            &abi::encode(&[
                Value::Bytes(b"Near Token".to_vec()),
                Value::Bytes(b"NEAR".to_vec()),
                num(6),
            ]),
        )
    }

    /// Gives `who` `amount` of the test token `token`, approved for the vault.
    pub fn stock(&mut self, token: [u8; 20], who: [u8; 20], amount: u128) {
        let mint = abi::call(
            "mint(address,uint256)",
            &[Value::address(&who), Value::uint(amount)],
        );
        ok(&self.eth.call(RELAYER, token, &mint));
        let approve = abi::call(
            "approve(address,uint256)",
            &[Value::address(&self.vault), Value::uint(amount)],
        );
        if who == self.app {
            ok(&self.app_execute(token, 0, &approve));
        } else {
            ok(&self.eth.call(who, token, &approve));
        }
    }

    /// What `who` has of `asset`.
    pub fn balance(&mut self, asset: [u8; 20], who: [u8; 20]) -> u128 {
        if asset == NATIVE {
            return self.eth.balance(who);
        }
        amount_at(
            &self.get(asset, "balanceOf(address)", &[Value::address(&who)]),
            0,
        )
    }

    /// `asset` on the route to `chain`.
    pub fn asset_on(&mut self, chain: u64, asset: [u8; 20]) -> Asset {
        let out = self.get(
            self.vault,
            "assetOf(uint64,address)",
            &[num(chain), Value::address(&asset)],
        );
        Asset {
            max_exposure: amount_at(&out, 4),
            exposure: amount_at(&out, 5),
            out_cap: amount_at(&out, 6),
            in_cap: amount_at(&out, 9),
        }
    }

    pub fn asset(&mut self, asset: [u8; 20]) -> Asset {
        self.asset_on(self.remote(), asset)
    }

    pub fn owed(&mut self, asset: [u8; 20], who: [u8; 20]) -> u128 {
        amount_at(
            &self.get(
                self.vault,
                "owed(address,address)",
                &[Value::address(&asset), Value::address(&who)],
            ),
            0,
        )
    }

    pub fn refund(&mut self, m: &Message) -> Refund {
        let out = self.get(self.messenger, "refundOf(bytes32)", &[Value::Word(m.id())]);
        Refund {
            to: out[12..32].try_into().unwrap(),
            asset: out[44..64].try_into().unwrap(),
            amount: amount_at(&out, 2),
            paid: amount_at(&out, 3),
            proven_at: word_u64(&out[128..160]),
            height: word_u64(&out[160..192]),
            version: word_u64(&out[192..224]),
        }
    }

    pub fn pay_refund(&mut self, m: &Message) -> Outcome {
        self.call(BOB, "payRefund(bytes32)", &[Value::Word(m.id())])
    }

    /// The owner lowers the limits of `asset`.
    pub fn lower(&mut self, asset: [u8; 20], outgoing: u128, incoming: u128, max: u128) -> Outcome {
        self.vault_call(
            OWNER,
            "lowerLimits(uint64,address,uint128,uint128,uint128)",
            &[
                num(self.remote()),
                Value::address(&asset),
                Value::uint(outgoing),
                Value::uint(incoming),
                Value::uint(max),
            ],
        )
    }
}

impl Pair {
    /// Lists the asset of `listing` on both chains, two days later, and
    /// returns its addresses on `a` and `b`.
    pub fn list(&mut self, listing: &Listing) -> ([u8; 20], [u8; 20]) {
        for at in [At::A, At::B] {
            let side = self.side(at);
            let data = listing.announce(side.remote());
            ok(&side.eth.call(OWNER, side.vault, &data));
        }
        self.advance(2 * DAY);
        let [a, b] = [At::A, At::B].map(|at| {
            let side = self.side(at);
            let data = listing.apply(side.remote());
            let o = side.eth.call(OWNER, side.vault, &data);
            ok(&o);
            o.output[12..].try_into().unwrap()
        });
        (a, b)
    }

    /// A transfer of `amount` of `asset`, as `at` knows it, to `recipient`
    /// on the other chain, without a message.
    pub fn transfer(&mut self, at: At, asset: [u8; 20], recipient: [u8; 20], amount: u128) -> Send {
        Send {
            recipient,
            asset,
            amount,
            ..self.app_message(at, b"")
        }
    }

    /// Lets `m`, sent from `at`, expire and proves its timeout.
    pub fn expire(&mut self, m: &Message) -> Outcome {
        let to = self.side_of(m.dst);
        let left = m.deadline.saturating_sub(self.side(to).now());
        self.advance(left);
        self.poke(to);
        self.time_out(m)
    }
}
