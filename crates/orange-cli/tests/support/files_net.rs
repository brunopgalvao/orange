//! A network of validator processes with file storage as an operator sets it
//! up (spec 24): the governance key stages the module `file-store`, anyone
//! deploys `FileStorage` behind its proxy, and governance installs the
//! module for it and sets the bulk lane, the calldata of both taken from
//! `orange gov`.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use k256::ecdsa::SigningKey;
use orange_abi::files::{self, CHUNK_LEN};
use orange_abi::governance::GOVERNANCE_ADDRESS;
use orange_abi::modules::{Install, MODULE_ADDRESS};
use orange_cli::client::{self, address, legacy_tx, quantity};
use orange_cli::devnet::{Devnet, LIFELINE};
use orange_cli::file::put_call;
use orange_cli::parse_key;
use orange_host::hash::keccak256;
use orange_rlp::{encode_bytes, encode_list, encode_uint};
use orange_rpc::methods::{data, parse_hex};
use orange_upgrade::{Action, CHUNK_SIZE};
use serde_json::{Value, json};

pub const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../orange-node/tests/fixtures/"
);
const CONTRACTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/build/");
/// The account the module is installed at.
pub const STORE: [u8; 20] = [0x51; 20];
/// Wei for a billed byte and second.
pub const PRICE: u128 = 3;
pub const DEPOSIT: (u64, u64) = (1_000, 10);
pub const ETHER: u128 = 1_000_000_000_000_000_000;
/// The lane of the design: four full chunks a block, eight of any size.
pub const LANE: [&str; 4] = ["278528", "11000000", "8", "1024"];
pub const PUT: &str = "0xbc0ff2f6";
pub type Word = [u8; 32];

/// The binary under test: `ORANGE_BIN`, or the one cargo built.
pub fn orange_bin() -> PathBuf {
    std::env::var_os("ORANGE_BIN").map_or_else(|| env!("CARGO_BIN_EXE_orange").into(), Into::into)
}

/// Runs `orange`; whatever it starts goes down with this process.
pub fn orange(args: &[&str]) -> Output {
    Command::new(orange_bin())
        .env(LIFELINE, std::process::id().to_string())
        .args(args)
        .output()
        .unwrap()
}

#[track_caller]
pub fn ok(args: &[&str]) -> String {
    let out = orange(args);
    let text = String::from_utf8(out.stdout).unwrap();
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{args:?} failed: {text}{why}");
    text
}

pub fn num(v: impl Into<u128>) -> Word {
    let mut w = [0; 32];
    w[16..].copy_from_slice(&v.into().to_be_bytes());
    w
}

pub fn addr(a: [u8; 20]) -> Word {
    let mut w = [0; 32];
    w[12..].copy_from_slice(&a);
    w
}

pub fn at(out: &[u8], i: usize) -> u128 {
    u128::from_be_bytes(out[32 * i + 16..32 * (i + 1)].try_into().unwrap())
}

pub fn abi(signature: &str, args: &[Word]) -> Vec<u8> {
    [&keccak256(signature.as_bytes())[..4], args.as_flattened()].concat()
}

/// A test account; the same number, the same key.
pub fn key(i: u32) -> SigningKey {
    SigningKey::from_slice(&keccak256(format!("files live {i}").as_bytes())).unwrap()
}

/// `len` bytes that `seed` tells from others, without zeros, so that every
/// chunk costs what the dearest does.
pub fn content(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            u8::try_from(state % 255 + 1).unwrap()
        })
        .collect()
}

/// A file with its tree.
pub struct Blob {
    pub bytes: Vec<u8>,
    pub leaves: Vec<Word>,
    pub root: Word,
    pub id: Word,
}

impl Blob {
    pub fn new(bytes: Vec<u8>) -> Blob {
        let leaves = files::leaves(&bytes, &keccak256);
        let root = files::root(&leaves, &keccak256).unwrap();
        let id = files::file_id(bytes.len() as u64, &root, &keccak256);
        Blob {
            bytes,
            leaves,
            root,
            id,
        }
    }

    pub fn chunks(&self) -> u16 {
        u16::try_from(self.leaves.len()).unwrap()
    }

    pub fn put(&self, index: u16) -> Vec<u8> {
        let chunk = self.bytes.chunks(CHUNK_LEN).nth(index.into()).unwrap();
        let proof = files::proof(&self.leaves, index, &keccak256).unwrap();
        put_call(&self.id, index, chunk, &proof)
    }

    /// Rent for `periods` and the deposit.
    pub fn cost(&self, periods: u32) -> u128 {
        let billed = (self.bytes.len() as u128).next_multiple_of(4096);
        billed * PRICE * 2_592_000 * u128::from(periods)
            + u128::from(DEPOSIT.0)
            + u128::from(DEPOSIT.1) * u128::from(self.chunks())
    }

    pub fn request(&self, periods: u32, auto_renew: bool) -> Vec<u8> {
        let id = keccak256(&[&self.id[..], &unique()].concat());
        abi(
            "request(bytes32,uint64,bytes32,uint32,bool)",
            &[
                id,
                num(self.bytes.len() as u128),
                self.root,
                num(periods),
                num(auto_renew),
            ],
        )
    }
}

/// A node that is no validator, stopped when dropped.
pub struct Joined {
    pub rpc: String,
    child: Child,
}

impl Drop for Joined {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Bytes nobody has had yet.
pub fn unique() -> Word {
    static LAST: Mutex<u128> = Mutex::new(0);
    let mut last = LAST.lock().unwrap();
    *last += 1;
    num(*last)
}

pub struct Net {
    pub dir: PathBuf,
    pub devnet: Devnet,
    /// Each node's process, if it runs.
    pub nodes: Mutex<Vec<Option<Child>>>,
    pub chain: u64,
    /// The `FileStorage` proxy.
    pub storage: [u8; 20],
    /// `orange node` options of every validator.
    pub options: Vec<String>,
    /// The environment of every validator.
    pub env: Mutex<BTreeMap<String, String>>,
    nonces: Mutex<BTreeMap<[u8; 20], u64>>,
}

impl Drop for Net {
    fn drop(&mut self) {
        for i in 0..self.devnet.nodes.len() {
            self.kill(i);
        }
    }
}

impl Net {
    /// A network of four in `dir`, its nodes not started.
    pub fn init(dir: &Path, init: &[&str], options: &[&str]) -> Net {
        let kernel = format!("{FIXTURES}kernel.elf");
        let mut args = vec!["devnet", "init", "--dir", dir.to_str().unwrap()];
        args.extend(["--kernel", &kernel, "--p2p-port", "0", "--rpc-port", "0"]);
        args.extend(init);
        ok(&args);
        let devnet = Devnet::load(dir).unwrap();
        Net {
            dir: dir.into(),
            nodes: Mutex::new(devnet.nodes.iter().map(|_| None).collect()),
            chain: devnet.chain_id,
            devnet,
            storage: [0; 20],
            options: options.iter().map(ToString::to_string).collect(),
            env: Mutex::default(),
            nonces: Mutex::default(),
        }
    }

    /// A running network of four with file storage of `capacity` bytes and
    /// its lane.
    pub fn with_files(dir: &Path, init: &[&str], options: &[&str], capacity: u64) -> Net {
        let mut net = Net::init(dir, init, options);
        net.start_all();
        net.wait_height(1);
        net.install_files(capacity);
        net.set_lane(&LANE);
        net
    }

    pub fn rpc(&self, i: usize) -> &str {
        &self.devnet.nodes[i].rpc
    }

    pub fn count(&self) -> usize {
        self.devnet.nodes.len()
    }

    pub fn start(&self, i: usize) {
        let log = File::options()
            .create(true)
            .append(true)
            .open(self.devnet.node_dir(i).join("log"))
            .unwrap();
        let child = Command::new(orange_bin())
            .envs(&*self.env.lock().unwrap())
            .env(LIFELINE, std::process::id().to_string())
            .args(["devnet", "node", "--dir", self.dir.to_str().unwrap()])
            .args(["--index", &i.to_string()])
            .args(&self.options)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        self.nodes.lock().unwrap()[i] = Some(child);
    }

    pub fn start_all(&self) {
        (0..self.count()).for_each(|i| self.start(i));
        for i in 0..self.count() {
            wait_for(&format!("node {i} up"), 60, || self.status(i).is_some());
        }
    }

    /// `SIGKILL`.
    pub fn kill(&self, i: usize) {
        if let Some(mut child) = self.nodes.lock().unwrap()[i].take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Stops a node as an operator does.
    pub fn stop(&self, i: usize) {
        let _ = client::call(self.rpc(i), "orange_stop", &json!([]));
        if let Some(mut child) = self.nodes.lock().unwrap()[i].take() {
            child.wait().unwrap();
        }
    }

    /// The resident memory of every node, in MiB.
    pub fn memory(&self) -> Vec<u64> {
        let of = |child: &Option<Child>| {
            let pid = child.as_ref()?.id().to_string();
            let out = Command::new("ps")
                .args(["-o", "rss=", "-p", &pid])
                .output()
                .ok()?;
            String::from_utf8_lossy(&out.stdout)
                .trim()
                .parse::<u64>()
                .ok()
        };
        let nodes = self.nodes.lock().unwrap();
        nodes.iter().map(|c| of(c).unwrap_or(0) / 1024).collect()
    }

    pub fn log(&self, i: usize) -> String {
        std::fs::read_to_string(self.devnet.node_dir(i).join("log")).unwrap_or_default()
    }

    pub fn status(&self, i: usize) -> Option<orange_metrics::Status> {
        client::status(self.rpc(i)).ok()
    }

    pub fn height(&self, i: usize) -> u64 {
        self.status(i).map_or(0, |s| s.head)
    }

    /// Waits until every running node has executed block `height`.
    #[track_caller]
    pub fn wait_height(&self, height: u64) {
        let running: Vec<bool> = self
            .nodes
            .lock()
            .unwrap()
            .iter()
            .map(Option::is_some)
            .collect();
        for i in (0..running.len()).filter(|i| running[*i]) {
            wait_for(&format!("node {i} at {height}"), 900, || {
                self.height(i) >= height
            });
        }
    }

    /// Waits until every running node has executed what node `i` has now.
    pub fn level(&self, i: usize) {
        self.wait_height(self.height(i));
    }

    #[allow(clippy::needless_pass_by_value)] // every caller builds it
    pub fn call(&self, i: usize, method: &str, params: Value) -> Result<Value, String> {
        client::call(self.rpc(i), method, &params)
    }

    /// An `eth_call` of `to` on node `i`.
    pub fn view_of(&self, i: usize, to: [u8; 20], calldata: &[u8]) -> Result<Vec<u8>, String> {
        let request = json!({"to": data(&to), "data": data(calldata)});
        self.call(i, "eth_call", json!([request, "latest"]))
            .map(|v| parse_hex(v.as_str().unwrap()).unwrap())
    }

    pub fn view(&self, i: usize, calldata: &[u8]) -> Result<Vec<u8>, String> {
        self.view_of(i, self.storage, calldata)
    }

    /// State, received, end and automatic renewal of `owner`'s hold on `id`.
    pub fn hold(&self, i: usize, owner: [u8; 20], id: Word) -> (u128, Word, u128) {
        let out = self
            .view(i, &abi("status(address,bytes32)", &[addr(owner), id]))
            .unwrap();
        (at(&out, 0), out[96..128].try_into().unwrap(), at(&out, 5))
    }

    /// The bytes that count against the capacity, and it.
    pub fn capacity(&self, i: usize) -> (u128, u128) {
        let out = self.view(i, &abi("capacity()", &[])).unwrap();
        (at(&out, 0), at(&out, 1))
    }

    /// The nonce for the next transaction of `from`, counted here.
    fn next_nonce(&self, from: [u8; 20]) -> u64 {
        let mut nonces = self.nonces.lock().unwrap();
        let next = nonces.entry(from).or_insert_with(|| {
            let params = json!([data(&from), "latest"]);
            quantity(&self.call(0, "eth_getTransactionCount", params).unwrap()).unwrap()
        });
        *next += 1;
        *next - 1
    }

    /// Forgets the nonces counted, for accounts whose transactions were lost.
    pub fn recount(&self) {
        self.nonces.lock().unwrap().clear();
    }

    /// A transaction signed at `gwei`; `None` creates.
    pub fn sign(
        &self,
        from: &SigningKey,
        to: Option<[u8; 20]>,
        value: u128,
        gas: u64,
        gwei: u128,
        input: &[u8],
    ) -> Vec<u8> {
        let nonce = self.next_nonce(address(from));
        let price = gwei * 1_000_000_000;
        match to {
            Some(to) => legacy_tx(from, self.chain, nonce, price, gas, to, value, input),
            None => create_tx(from, self.chain, nonce, price, gas, input),
        }
    }

    pub fn submit(&self, i: usize, raw: &[u8]) -> Result<String, String> {
        self.call(i, "eth_sendRawTransaction", json!([data(raw)]))
            .map(|h| h.as_str().unwrap().to_owned())
    }

    #[track_caller]
    pub fn receipt(&self, i: usize, hash: &str) -> Value {
        let deadline = Instant::now() + Duration::from_mins(2);
        client::wait_receipt(self.rpc(i), hash, "a transaction", deadline).unwrap()
    }

    /// Sends a transaction through node 0 and waits; its receipt.
    #[track_caller]
    pub fn run(
        &self,
        from: &SigningKey,
        to: Option<[u8; 20]>,
        value: u128,
        gas: u64,
        input: &[u8],
    ) -> Value {
        let raw = self.sign(from, to, value, gas, 3, input);
        let hash = self.submit(0, &raw).unwrap();
        self.receipt(0, &hash)
    }

    /// The same, which must succeed.
    #[track_caller]
    pub fn done(
        &self,
        from: &SigningKey,
        to: Option<[u8; 20]>,
        value: u128,
        gas: u64,
        input: &[u8],
    ) -> Value {
        let receipt = self.run(from, to, value, gas, input);
        assert_eq!(receipt["status"], "0x1", "{receipt}");
        receipt
    }

    /// A call of file storage that must succeed.
    #[track_caller]
    pub fn storage_call(&self, from: &SigningKey, value: u128, input: &[u8]) -> Value {
        self.done(from, Some(self.storage), value, 3_000_000, input)
    }

    pub fn governance(&self) -> SigningKey {
        parse_key(&std::fs::read_to_string(self.devnet.governance_key()).unwrap()).unwrap()
    }

    /// The account the genesis funds.
    pub fn rich() -> SigningKey {
        SigningKey::from_slice(&[1; 32]).unwrap()
    }

    /// Gives each account a hundred ether.
    pub fn fund(&self, accounts: &[[u8; 20]]) {
        let rich = Net::rich();
        let hashes: Vec<String> = accounts
            .iter()
            .map(|a| {
                let raw = self.sign(&rich, Some(*a), 100 * ETHER, 21_000, 3, &[]);
                self.submit(0, &raw).unwrap()
            })
            .collect();
        for hash in hashes {
            assert_eq!(self.receipt(0, &hash)["status"], "0x1");
        }
    }

    /// Sends what `orange gov <words>` prints, with the governance key.
    #[track_caller]
    pub fn govern(&self, words: &[&str]) -> Value {
        let text = ok(&[&["gov"], words].concat());
        let field = |name: &str| {
            let line = text.lines().find(|l| l.starts_with(name)).unwrap();
            line.split_whitespace().nth(1).unwrap().to_owned()
        };
        let to = parse_hex(&field("to")).unwrap().try_into().unwrap();
        let gas: u64 = field("gas").parse().unwrap();
        let input = parse_hex(&field("calldata")).unwrap();
        // An install runs the module's `Init` besides.
        self.done(&self.governance(), Some(to), 0, gas + 2_000_000, &input)
    }

    /// The module and the contract, as an operator installs them.
    pub fn install_files(&mut self, capacity: u64) {
        let module = orange_recompile::recompile(
            &orange_recompile::Input::load(
                &std::fs::read(format!("{FIXTURES}file-store.elf")).unwrap(),
            )
            .unwrap(),
            &orange_recompile::Options::default(),
        )
        .unwrap();
        let code_hash = keccak256(&module);
        for (index, chunk) in module.chunks(CHUNK_SIZE).enumerate() {
            let action = Action::Stage {
                code_hash,
                index: u32::try_from(index).unwrap(),
                chunk: chunk.to_vec(),
            };
            let to = Some(orange_upgrade::UPGRADE_ADDRESS);
            self.done(&self.governance(), to, 0, 3_000_000, &action.encode());
        }
        let created = |r: &Value| -> [u8; 20] {
            let hex = r["contractAddress"].as_str().unwrap();
            parse_hex(hex).unwrap().try_into().unwrap()
        };
        let rich = Net::rich();
        let init = [bytecode("FileStorage"), addr(STORE).to_vec(), vec![0; 32]].concat();
        let code = created(&self.done(&rich, None, 0, 8_000_000, &init));
        let guardian = address(&self.governance());
        let initialize = abi(
            "initialize(address,address,uint256,(uint64,uint64,uint64,uint64))",
            &[
                addr([0xBE; 20]),
                addr(guardian),
                num(PRICE),
                num(0u8),
                num(capacity),
                num(DEPOSIT.0),
                num(DEPOSIT.1),
            ],
        );
        // Governance itself runs it, by governed calls (spec 24 §5.10).
        let mut init = bytecode("FileStorageProxy");
        init.extend(addr(code));
        init.extend(addr(GOVERNANCE_ADDRESS));
        init.extend(num(96u8));
        init.extend(&files::encode_bytes(&initialize)[32..]);
        self.storage = created(&self.done(&rich, None, 0, 3_000_000, &init));
        let install = Install {
            target: STORE,
            code_hash,
            capabilities: 0,
            init: self.storage.to_vec(),
        };
        let words = [&data(&MODULE_ADDRESS)[..], &data(&install.encode())];
        self.govern(&["submit", words[0], words[1]]);
    }

    /// Sets the lane for uploads: bytes, gas, transactions and body blocks.
    pub fn set_lane(&self, limits: &[&str; 4]) {
        let to = data(&self.storage);
        self.govern(&[&["set-bulk-lane", &to, PUT], &limits[..]].concat());
        self.level(0);
    }

    /// `orange file put` through node `i` as `owner`, whose key goes in a file.
    pub fn put(&self, i: usize, owner: &SigningKey, blob: &Blob, more: &[&str]) -> Output {
        let (path, secret) = self.put_files(owner, blob);
        let storage = data(&self.storage);
        let args = [
            "file",
            "put",
            "--file",
            &path,
            "--storage",
            &storage,
            "--key-file",
            &secret,
            "--rpc",
            self.rpc(i),
        ];
        let out = orange(&[&args[..], more].concat());
        // It counted nonces of its own.
        self.recount();
        out
    }

    /// The files `orange file put` reads: the content and the key.
    pub fn put_files(&self, owner: &SigningKey, blob: &Blob) -> (String, String) {
        let path = self.dir.join(&data(&blob.id)[2..18]);
        let secret = path.with_extension(&data(&address(owner))[2..10]);
        std::fs::write(&path, &blob.bytes).unwrap();
        std::fs::write(&secret, &data(&owner.to_bytes())[2..]).unwrap();
        (
            path.to_str().unwrap().to_owned(),
            secret.to_str().unwrap().to_owned(),
        )
    }

    /// Starts a node that has only the genesis and fetches the state from the
    /// validators, which serve snapshots.
    pub fn join(&self) -> Joined {
        let trusted = ok(&["snapshot", "trust-key", "--rpc", self.rpc(0)]);
        let home = self.dir.join("joined");
        std::fs::create_dir_all(&home).unwrap();
        let log = File::create(home.join("log")).unwrap();
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let rpc = free.local_addr().unwrap().to_string();
        drop(free);
        let mut command = Command::new(orange_bin());
        command
            .args(["node", "--sync-from-peers", "--listen", "127.0.0.1:0"])
            .args(["--trust-key", trusted.trim(), "--rpc", &rpc])
            .arg("--kernel")
            .arg(self.devnet.kernel())
            .arg("--genesis")
            .arg(self.devnet.genesis())
            .arg("--data-dir")
            .arg(home.join("data"));
        for node in &self.devnet.nodes {
            command.args(["--peer", &node.listen]);
        }
        let child = command
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        Joined { rpc, child }
    }

    /// The time of the last block of node 0, in seconds.
    pub fn now(&self) -> u64 {
        let b = self
            .call(0, "eth_getBlockByNumber", json!(["latest", false]))
            .unwrap();
        quantity(&b["timestamp"]).unwrap()
    }

    /// Stops every node and starts them with their clocks so far ahead.
    pub fn restart_ahead(&self, seconds: u64) {
        (0..self.count()).for_each(|i| self.stop(i));
        *self.env.lock().unwrap() = clock_ahead(&self.dir, seconds);
        self.start_all();
        let height = self.height(0);
        self.wait_height(height + 1);
    }

    /// Whether node `i` holds the file whole and serves it unchanged, by RPC.
    pub fn serves(&self, i: usize, blob: &Blob) -> Result<(), String> {
        let read = orange_cli::file::fetch(self.rpc(i), self.storage, &blob.id)?;
        if read == blob.bytes {
            Ok(())
        } else {
            Err("other bytes".to_owned())
        }
    }

    /// Reads the file from node `i` with `orange file get` and compares it.
    #[track_caller]
    pub fn reads_back(&self, i: usize, blob: &Blob) {
        let out = self.dir.join(format!("read-{i}"));
        let (id, storage) = (data(&blob.id), data(&self.storage));
        let path = out.to_str().unwrap();
        ok(&[
            "file",
            "get",
            "--id",
            &id,
            "--storage",
            &storage,
            "--out",
            path,
            "--rpc",
            self.rpc(i),
        ]);
        assert!(std::fs::read(&out).unwrap() == blob.bytes, "node {i}");
        std::fs::remove_file(&out).unwrap();
    }
}

fn bytecode(name: &str) -> Vec<u8> {
    let hex = std::fs::read_to_string(format!("{CONTRACTS}{name}.bin")).unwrap();
    parse_hex(&format!("0x{}", hex.trim())).unwrap()
}

/// A legacy transaction that creates a contract.
fn create_tx(
    key: &SigningKey,
    chain: u64,
    nonce: u64,
    price: u128,
    gas: u64,
    init: &[u8],
) -> Vec<u8> {
    let fields = orange_eth::legacy_unsigned(nonce, price, gas, None, 0, init);
    let list = |body: &[u8]| {
        let mut out = Vec::new();
        encode_list(body, &mut out);
        out
    };
    let mut unsigned = fields.clone();
    encode_uint(u128::from(chain), &mut unsigned);
    encode_uint(0, &mut unsigned);
    encode_uint(0, &mut unsigned);
    let sig = orange_node::sign_recoverable(key, &keccak256(&list(&unsigned))).unwrap();
    let mut signed = fields;
    encode_uint(
        u128::from(chain) * 2 + 35 + u128::from(sig[64]),
        &mut signed,
    );
    for half in [&sig[..32], &sig[32..64]] {
        encode_bytes(orange_eth::trim(half), &mut signed);
    }
    list(&signed)
}

/// The environment that moves a node's clock `seconds` ahead; the library
/// that does it is built in `dir`.
pub fn clock_ahead(dir: &Path, seconds: u64) -> BTreeMap<String, String> {
    let library = dir.join("clock.so");
    if !library.exists() {
        let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/support/clock.c");
        let built = Command::new("cc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&library)
            .arg(source)
            .status()
            .unwrap();
        assert!(built.success());
    }
    let library = library.to_str().unwrap().to_owned();
    BTreeMap::from([
        ("ORANGE_CLOCK_AHEAD".to_owned(), seconds.to_string()),
        ("DYLD_INSERT_LIBRARIES".to_owned(), library.clone()),
        ("LD_PRELOAD".to_owned(), library),
    ])
}

#[track_caller]
pub fn wait_for(what: &str, seconds: u64, mut check: impl FnMut() -> bool) {
    let start = Instant::now();
    while !check() {
        assert!(
            start.elapsed().as_secs() < seconds,
            "waited {seconds} s for {what}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}
