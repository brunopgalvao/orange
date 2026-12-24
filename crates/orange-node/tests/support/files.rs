//! A chain with file storage (spec 24): the module `file-store`, installed at
//! genesis for the address the proxy gets, and `FileStorage` behind its
//! `FileStorageProxy`, deployed by transactions. With it a client's side:
//! files with their proofs, calldata, and signed requests.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::OnceLock;

use k256::ecdsa::SigningKey;
use orange_abi::Encode;
use orange_abi::chain::{Allocation, CallRequest, CallResult, GenesisParams, Receipt, call_status};
use orange_abi::codec::Seq;
use orange_abi::files::{self, CHUNK_LEN};
use orange_abi::modules;
use orange_abi::types::{Genesis, ModuleInstall};
use orange_host::hash::keccak256;
use orange_node::{Node, NodeConfig, Sim};
use orange_rlp::{encode_bytes, encode_list, encode_uint};

use super::support::{CHAIN_ID, ETHER, SLOT_MS, Wallet, governed, keys, v1};

const STORE_ELF: &[u8] = include_bytes!("../fixtures/file-store.elf");
const CONTRACTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/build/");

/// The module `file-store`.
pub const STORE: [u8; 20] = [0x51; 20];
/// `TestAllowances`.
pub const LEDGER: [u8; 20] = [0x5A; 20];
/// `TestFileIds`.
pub const FILE_IDS: [u8; 20] = [0x5B; 20];
/// Receives the rent.
pub const BENEFICIARY: [u8; 20] = [0xBE; 20];
/// Sends no transactions: `eth_call`s that read.
pub const READER: [u8; 20] = [0xEE; 20];

pub const DAY: u64 = 86_400;
pub const PERIOD: u64 = 30 * DAY;
pub const NEVER: u64 = u64::MAX;
/// Wei for a billed byte and second.
pub const PRICE: u128 = 3;
pub const MAX_BYTES: u64 = 40 << 20;
pub const DEPOSIT_BASE: u128 = 1_000;
pub const DEPOSIT_PER_CHUNK: u128 = 10;
/// Gas limit of every transaction: also that of an upload (spec 24 §4).
pub const GAS: u64 = 6_000_000;
pub const T0: u64 = 1_800_000_000;

pub fn admin() -> Wallet {
    Wallet::new(0x70)
}

/// An owner of files.
pub fn alice() -> Wallet {
    Wallet::new(0xA1)
}

/// Another owner.
pub fn bob() -> Wallet {
    Wallet::new(0xB0)
}

/// A service, which sends and pays for others.
pub fn carol() -> Wallet {
    Wallet::new(0xCA)
}

/// May pause.
pub fn guardian() -> Wallet {
    Wallet::new(0x9A)
}

pub type Word = [u8; 32];

pub fn num(v: impl Into<u128>) -> Word {
    let mut w = [0; 32];
    w[16..].copy_from_slice(&v.into().to_be_bytes());
    w
}

pub fn flag(v: bool) -> Word {
    num(u128::from(v))
}

pub fn addr(a: [u8; 20]) -> Word {
    let mut w = [0; 32];
    w[12..].copy_from_slice(&a);
    w
}

/// Word `i` of `data` as a number.
pub fn at(data: &[u8], i: usize) -> u128 {
    let w = &data[32 * i..32 * (i + 1)];
    assert_eq!(w[..16], [0; 16], "word {i}");
    u128::from_be_bytes(w[16..].try_into().unwrap())
}

pub fn at64(data: &[u8], i: usize) -> u64 {
    u64::try_from(at(data, i)).unwrap()
}

/// A call or an error of static arguments.
pub fn abi(signature: &str, args: &[Word]) -> Vec<u8> {
    let mut out = keccak256(signature.as_bytes())[..4].to_vec();
    out.extend(args.iter().flatten());
    out
}

/// The same with `bytes` as the last argument.
pub fn abi_bytes(signature: &str, args: &[Word], last: &[u8]) -> Vec<u8> {
    let mut out = abi(signature, args);
    out.extend(num(32 * (args.len() as u128 + 1)));
    out.extend(&files::encode_bytes(last)[32..]);
    out
}

pub fn fixture(name: &str) -> Vec<u8> {
    let hex = std::fs::read_to_string(format!("{CONTRACTS}{name}")).unwrap();
    let hex = hex.trim();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn store_module() -> &'static [u8] {
    static MODULE: OnceLock<Vec<u8>> = OnceLock::new();
    MODULE.get_or_init(|| {
        orange_recompile::recompile(
            &orange_recompile::Input::load(STORE_ELF).unwrap(),
            &orange_recompile::Options::default(),
        )
        .unwrap()
    })
}

/// The address `CREATE` gives.
pub fn create_address(sender: [u8; 20], nonce: u64) -> [u8; 20] {
    let mut body = Vec::new();
    encode_bytes(&sender, &mut body);
    encode_uint(u128::from(nonce), &mut body);
    let mut list = Vec::new();
    encode_list(&body, &mut list);
    keccak256(&list)[12..].try_into().unwrap()
}

/// A file as its uploader has it.
#[derive(Clone)]
pub struct Blob {
    pub bytes: Vec<u8>,
    pub root: Word,
    pub id: Word,
    leaves: Vec<Word>,
}

impl Blob {
    pub fn new(bytes: Vec<u8>) -> Blob {
        let leaves = files::leaves(&bytes, &keccak256);
        let root = files::root(&leaves, &keccak256).unwrap();
        Blob {
            id: files::file_id(bytes.len() as u64, &root, &keccak256),
            bytes,
            root,
            leaves,
        }
    }

    /// `len` bytes that `seed` tells from others, none of them zero.
    pub fn of(seed: u8, len: usize) -> Blob {
        let mut bytes: Vec<u8> = (0..len)
            .map(|i| u8::try_from(i % 255 + 1).unwrap())
            .collect();
        bytes[0] = seed;
        Blob::new(bytes)
    }

    pub fn len(&self) -> u64 {
        self.bytes.len() as u64
    }

    pub fn billed(&self) -> u64 {
        self.len().next_multiple_of(4096)
    }

    pub fn chunks(&self) -> u16 {
        u16::try_from(self.leaves.len()).unwrap()
    }

    pub fn chunk(&self, index: u16) -> &[u8] {
        self.bytes
            .chunks(CHUNK_LEN)
            .nth(usize::from(index))
            .unwrap()
    }

    pub fn proof(&self, index: u16) -> Vec<Word> {
        files::proof(&self.leaves, index, &keccak256).unwrap()
    }

    /// The rent for `seconds` at `price`.
    pub fn rent_at(&self, seconds: u64, price: u128) -> u128 {
        u128::from(self.billed()) * u128::from(seconds) * price
    }

    pub fn rent(&self, periods: u64) -> u128 {
        self.rent_at(periods * PERIOD, PRICE)
    }

    pub fn deposit(&self) -> u128 {
        DEPOSIT_BASE + DEPOSIT_PER_CHUNK * u128::from(self.chunks())
    }

    pub fn put(&self, index: u16) -> Vec<u8> {
        put_call(self.id, index, self.chunk(index), &self.proof(index))
    }
}

pub fn put_call(id: Word, index: u16, data: &[u8], proof: &[Word]) -> Vec<u8> {
    let bytes = &files::encode_bytes(data)[32..];
    let mut out = abi(
        "put(bytes32,uint16,bytes,bytes32[])",
        &[id, num(index), num(128u8), num(128 + bytes.len() as u128)],
    );
    out.extend(bytes);
    out.extend(num(proof.len() as u128));
    out.extend(proof.iter().flatten());
    out
}

pub fn request_call(request: Word, blob: &Blob, periods: u32, auto_renew: bool) -> Vec<u8> {
    abi(
        "request(bytes32,uint64,bytes32,uint32,bool)",
        &[
            request,
            num(blob.len()),
            blob.root,
            num(periods),
            flag(auto_renew),
        ],
    )
}

/// `status` as the contract returns it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    pub length: u64,
    pub chunks: u64,
    pub received: Word,
    pub stored_at: u64,
    pub ends_at: u64,
    pub auto_renew: bool,
    pub allowance: Word,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    None,
    Requested,
    Stored,
    Ended,
}

/// The EIP-712 digest of a struct for the contract at `proxy` on `chain`.
pub fn digest(proxy: [u8; 20], chain: u64, kind: &str, fields: &[Word]) -> Word {
    let hash = |words: &[Word]| keccak256(&words.concat());
    let domain = hash(&[
        keccak256(
            b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
        ),
        keccak256(b"FileStorage"),
        keccak256(b"1"),
        num(chain),
        addr(proxy),
    ]);
    let body = hash(&[&[keccak256(kind.as_bytes())], fields].concat());
    keccak256(&[&[0x19, 0x01][..], &domain, &body].concat())
}

pub fn sign(key: &SigningKey, digest: &Word) -> Vec<u8> {
    let (sig, rid) = key.sign_prehash_recoverable(digest).unwrap();
    let mut out = sig.to_bytes().to_vec();
    out.push(27 + rid.to_byte());
    out
}

/// The struct `Request`.
#[derive(Clone)]
pub struct Request {
    pub owner: [u8; 20],
    /// `requestId`.
    pub nonce: Word,
    pub length: u64,
    pub root: Word,
    pub periods: u32,
    pub auto_renew: bool,
    pub allowance: Word,
    pub deadline: u64,
}

impl Request {
    pub fn fields(&self) -> Vec<Word> {
        vec![
            addr(self.owner),
            self.nonce,
            num(self.length),
            self.root,
            num(self.periods),
            flag(self.auto_renew),
            self.allowance,
            num(self.deadline),
        ]
    }

    pub fn digest(&self, proxy: [u8; 20], chain: u64) -> Word {
        digest(
            proxy,
            chain,
            "Request(address owner,bytes32 requestId,uint64 length,bytes32 root,uint32 periods,bool autoRenew,bytes32 allowanceId,uint64 deadline)",
            &self.fields(),
        )
    }

    pub fn call(&self, signature: &[u8]) -> Vec<u8> {
        abi_bytes(
            "requestFor((address,bytes32,uint64,bytes32,uint32,bool,bytes32,uint64),bytes)",
            &self.fields(),
            signature,
        )
    }
}

/// The struct `Action`, by its fields: owner, request id, act, file, value
/// and deadline.
pub type Action = [Word; 6];

pub fn action_digest(proxy: [u8; 20], action: &Action) -> Word {
    digest(
        proxy,
        CHAIN_ID,
        "Action(address owner,bytes32 requestId,uint8 act,bytes32 id,uint256 value,uint64 deadline)",
        action,
    )
}

pub fn act_call(action: &Action, signature: &[u8]) -> Vec<u8> {
    abi_bytes(
        "act((address,bytes32,uint8,bytes32,uint256,uint64),bytes)",
        action,
        signature,
    )
}

pub struct Chain {
    pub node: Node,
    pub proxy: [u8; 20],
    nonces: BTreeMap<[u8; 20], u64>,
    requests: u128,
}

impl Chain {
    pub fn new() -> Chain {
        Chain::with(vec![])
    }

    /// The chain, with more accounts at genesis.
    pub fn with(more: Vec<Allocation>) -> Chain {
        let proxy = create_address(admin().address, 1);
        let mut allocations: Vec<Allocation> = [admin(), alice(), bob(), carol(), guardian()]
            .map(|w| Allocation {
                address: w.address,
                balance: 1_000_000 * ETHER,
                ..Allocation::default()
            })
            .into();
        allocations.extend(
            [
                (STORE, store_module().to_vec()),
                (LEDGER, fixture("TestAllowances.bin-runtime")),
                (FILE_IDS, fixture("TestFileIds.bin-runtime")),
            ]
            .map(|(address, code)| Allocation {
                address,
                code,
                ..Allocation::default()
            }),
        );
        allocations.extend(more);
        let params = GenesisParams {
            slot_ms: SLOT_MS,
            max_txs: 64,
            allocations: Seq(allocations),
            upgrades: governed(1, 0),
            ..GenesisParams::default()
        };
        let genesis = Genesis {
            chain_id: CHAIN_ID,
            fee_schedule: vec![],
            modules: Seq(vec![ModuleInstall {
                address: STORE,
                code_hash: keccak256(store_module()),
                capabilities: 0,
                init: proxy.to_vec(),
            }]),
            params: params.to_bytes(),
            validators: Sim::validator_set(&keys(1)).to_bytes(),
        };
        let config = NodeConfig {
            now_ms: T0 * 1_000,
            key: Some(keys(1)[0].clone()),
            ..NodeConfig::default()
        };
        let mut node = Node::open(v1(), &genesis, config).unwrap();
        node.start(None).unwrap();
        let mut chain = Chain {
            node,
            proxy,
            nonces: BTreeMap::new(),
            requests: 0,
        };
        chain.block_at(T0 + 1);
        let code = chain.deploy(&deployed("FileStorage", &[addr(STORE), addr(LEDGER)]));
        let init = proxy_init(code, admin().address, &initialize());
        assert_eq!(chain.deploy(&init), chain.proxy);
        chain
    }

    /// The time of the last block, in seconds.
    pub fn now(&mut self) -> u64 {
        let height = self.node.block_number().unwrap();
        let block = self.node.block_by_number(height).unwrap().unwrap();
        block.timestamp_ms / 1_000
    }

    /// Makes a block at `time`, with what the pool holds.
    pub fn block_at(&mut self, time: u64) {
        self.node.tick(time * 1_000).unwrap();
        assert_eq!(self.now(), time);
    }

    /// Lets `seconds` pass and makes an empty block.
    pub fn wait(&mut self, seconds: u64) {
        let time = self.now() + seconds;
        self.block_at(time);
    }

    /// Puts a transaction of `from` in the pool: `None` creates.
    pub fn queue(
        &mut self,
        from: &Wallet,
        to: Option<[u8; 20]>,
        value: u128,
        data: &[u8],
    ) -> [u8; 32] {
        let nonce = self.nonces.entry(from.address).or_insert(0);
        let raw = match to {
            Some(to) => from.tx(*nonce, to, value, GAS, data),
            None => from.create(*nonce, GAS, data),
        };
        *nonce += 1;
        self.node.submit(&raw).expect("admitted")
    }

    pub fn receipt(&mut self, hash: &[u8; 32]) -> Receipt {
        self.node.receipt(hash).unwrap().expect("in the block")
    }

    /// Runs a transaction in a block of its own, one second after the last.
    pub fn send_to(
        &mut self,
        from: &Wallet,
        to: Option<[u8; 20]>,
        value: u128,
        data: &[u8],
    ) -> Receipt {
        let hash = self.queue(from, to, value, data);
        self.wait(1);
        self.receipt(&hash)
    }

    pub fn deploy(&mut self, init: &[u8]) -> [u8; 20] {
        let receipt = self.send_to(&admin(), None, 0, init);
        receipt.contract.expect("deployed")
    }

    /// A transaction to file storage that must succeed.
    pub fn ok(&mut self, from: &Wallet, value: u128, data: &[u8]) -> Receipt {
        let proxy = self.proxy;
        let receipt = self.send_to(from, Some(proxy), value, data);
        if receipt.status != 1 {
            let why = self.call(from.address, value, data);
            panic!("failed: {why:02x?}");
        }
        receipt
    }

    pub fn call_to(
        &mut self,
        from: [u8; 20],
        to: [u8; 20],
        value: u128,
        data: &[u8],
    ) -> CallResult {
        self.node
            .call(&CallRequest {
                from,
                to: Some(to),
                value,
                data: data.to_vec(),
                gas: GAS,
                ..CallRequest::default()
            })
            .unwrap()
    }

    /// An `eth_call` of file storage, at the time of the last block.
    pub fn call(&mut self, from: [u8; 20], value: u128, data: &[u8]) -> CallResult {
        let proxy = self.proxy;
        self.call_to(from, proxy, value, data)
    }

    /// The call must revert with `error`.
    #[track_caller]
    pub fn refused(&mut self, from: [u8; 20], value: u128, data: &[u8], error: &[u8]) {
        let r = self.call(from, value, data);
        assert_eq!(r.status, call_status::REVERT, "{:02x?}", r.output);
        assert_eq!(r.output, error);
    }

    #[track_caller]
    pub fn view(&mut self, data: &[u8]) -> Vec<u8> {
        let r = self.call(READER, 0, data);
        assert_eq!(r.status, call_status::SUCCESS, "{:02x?}", r.output);
        r.output
    }

    /// A request id nobody has used.
    pub fn fresh(&mut self) -> Word {
        self.requests += 1;
        num(self.requests)
    }

    /// Requests `blob` for `from`, who pays.
    pub fn request(&mut self, from: &Wallet, blob: &Blob, periods: u32, auto_renew: bool) {
        self.request_at(from, blob, periods, auto_renew, PRICE);
    }

    fn request_at(&mut self, from: &Wallet, blob: &Blob, periods: u32, auto: bool, price: u128) {
        let data = request_call(self.fresh(), blob, periods, auto);
        let rent = blob.rent_at(u64::from(periods) * PERIOD, price);
        self.ok(from, rent + blob.deposit(), &data);
    }

    pub fn upload(&mut self, blob: &Blob) {
        for index in 0..blob.chunks() {
            self.ok(&carol(), 0, &blob.put(index));
        }
    }

    pub fn confirm(&mut self, owner: [u8; 20], blob: &Blob) {
        self.ok(&carol(), 0, &confirm_call(owner, blob.id));
    }

    /// Requests, uploads and confirms; the time of the confirmation.
    pub fn store(&mut self, from: &Wallet, blob: &Blob, periods: u32, auto_renew: bool) -> u64 {
        self.store_at(from, blob, periods, auto_renew, PRICE)
    }

    /// The same at another price than the first.
    pub fn store_at(
        &mut self,
        from: &Wallet,
        blob: &Blob,
        periods: u32,
        auto_renew: bool,
        price: u128,
    ) -> u64 {
        self.request_at(from, blob, periods, auto_renew, price);
        self.upload(blob);
        self.confirm(from.address, blob);
        self.now()
    }

    pub fn fund(&mut self, from: &Wallet, owner: [u8; 20], value: u128) {
        let data = abi("fund(bytes32,address)", &[self.fresh(), addr(owner)]);
        self.ok(from, value, &data);
    }

    pub fn status(&mut self, owner: [u8; 20], id: Word) -> Status {
        let out = self.view(&abi("status(address,bytes32)", &[addr(owner), id]));
        let states = [State::None, State::Requested, State::Stored, State::Ended];
        Status {
            state: states[usize::try_from(at(&out, 0)).unwrap()],
            length: at64(&out, 1),
            chunks: at64(&out, 2),
            received: out[96..128].try_into().unwrap(),
            stored_at: at64(&out, 4),
            ends_at: at64(&out, 5),
            auto_renew: at(&out, 6) == 1,
            allowance: out[224..256].try_into().unwrap(),
        }
    }

    /// The balance, the bytes it pays for, and when it is empty.
    pub fn budget(&mut self, owner: [u8; 20]) -> (u128, u64, u64) {
        let out = self.view(&abi("budgetOf(address)", &[addr(owner)]));
        (at(&out, 0), at64(&out, 1), at64(&out, 2))
    }

    pub fn used(&mut self) -> u64 {
        at64(&self.view(&abi("capacity()", &[])), 0)
    }

    /// The rent booked as earned, not that of budgets since they were settled.
    pub fn earned(&mut self) -> u128 {
        at(&self.view(&abi("settings()", &[])), 8)
    }

    pub fn balance(&mut self, address: [u8; 20]) -> u128 {
        self.node.account(&address).unwrap().balance
    }

    /// Chunk `index` as the contract reads it.
    pub fn read(&mut self, id: Word, index: u16) -> Option<Vec<u8>> {
        let r = self.call(READER, 0, &abi("read(bytes32,uint16)", &[id, num(index)]));
        if r.status != call_status::SUCCESS {
            assert_eq!(r.output, abi("NotHeld(bytes32,uint16)", &[id, num(index)]));
            return None;
        }
        let len = usize::try_from(at(&r.output, 1)).unwrap();
        Some(r.output[64..64 + len].to_vec())
    }

    #[track_caller]
    pub fn reads_back(&mut self, blob: &Blob) {
        for index in 0..blob.chunks() {
            assert_eq!(self.read(blob.id, index).unwrap(), blob.chunk(index));
        }
    }

    /// How many chunks the module holds, of all files.
    pub fn held(&self) -> usize {
        let prefix = [&modules::namespace(&STORE)[..], b"c"].concat();
        self.node.state_scan(&prefix).len()
    }
}

pub fn confirm_call(owner: [u8; 20], id: Word) -> Vec<u8> {
    abi("confirm(address,bytes32)", &[addr(owner), id])
}

pub fn release_call(owner: [u8; 20], id: Word) -> Vec<u8> {
    abi("release(address,bytes32)", &[addr(owner), id])
}

pub fn deployed(name: &str, args: &[Word]) -> Vec<u8> {
    let mut init = fixture(&format!("{name}.bin"));
    init.extend(args.iter().flatten());
    init
}

pub fn initialize() -> Vec<u8> {
    abi(
        "initialize(address,address,uint256,(uint64,uint64,uint64,uint64))",
        &[
            addr(BENEFICIARY),
            addr(guardian().address),
            num(PRICE),
            num(0u8),
            num(MAX_BYTES),
            num(DEPOSIT_BASE),
            num(DEPOSIT_PER_CHUNK),
        ],
    )
}

pub fn proxy_init(code: [u8; 20], admin: [u8; 20], data: &[u8]) -> Vec<u8> {
    let mut init = deployed("FileStorageProxy", &[addr(code), addr(admin), num(96u8)]);
    init.extend(&files::encode_bytes(data)[32..]);
    init
}

/// Whether `receipt` logs the event `signature` with these indexed words.
pub fn logged(receipt: &Receipt, signature: &str, indexed: &[Word]) -> Option<Vec<u8>> {
    let topics = [&[keccak256(signature.as_bytes())], indexed].concat();
    receipt
        .logs
        .0
        .iter()
        .find(|l| l.topics.0 == topics)
        .map(|l| l.data.clone())
}
