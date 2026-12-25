//! `orange relay` between two networks of separate processes, one of which
//! continues another chain (spec 26 §10). The short form, two networks of one
//! validator, runs with the other tests; the long one, four validators each,
//! blocks full of transactions, two relayers, and nodes that stop, runs with
//! `--ignored`.

#[path = "../../orange-bridge/tests/support/mod.rs"]
mod support;

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use k256::ecdsa::SigningKey;
use orange_bridge::abi::{self, Value as Abi};
use orange_bridge::group_key;
use orange_cli::client;
use orange_cli::devnet::{Devnet, LIFELINE};
use orange_cli::relay::{LEFT, OPERATOR};
use orange_rpc::methods::{data as hex, parse_hex};
use orange_scratch::Scratch;
use serde_json::{Value, json};
use support::deployed::{Deployed, deployed};
use support::eth::word_u64;
use support::messages::{CHAIN_B, Message, NATIVE, Send, num};
use support::orange::{ETHER, address, key, tx_on};

/// The command, or a copy of it.
static ORANGE: OnceLock<PathBuf> = OnceLock::new();
const KERNEL: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../orange-node/tests/fixtures/kernel.elf"
);
const GWEI: u128 = 1_000_000_000;
const EPOCH_BLOCKS: u64 = 24;
const RECIPIENT: [u8; 20] = [0xAA; 20];
/// The accounts that fill blocks in the long form.
const CROWD: u8 = 6;

fn command() -> Command {
    Command::new(ORANGE.get_or_init(|| env!("CARGO_BIN_EXE_orange").into()))
}

fn orange(args: &[&str]) -> std::process::Output {
    let mut command = command();
    command.env(LIFELINE, std::process::id().to_string());
    command.args(args).output().unwrap()
}

fn ok(args: &[&str]) {
    let out = orange(args);
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{args:?}: {text}");
}

fn owner() -> SigningKey {
    key(0x0A)
}

/// One of the two networks, its nodes stopped when it is dropped.
struct Net {
    dir: PathBuf,
    devnet: Devnet,
    contracts: Deployed,
}

impl Drop for Net {
    fn drop(&mut self) {
        for i in 0..self.devnet.nodes.len() {
            self.node("stop", i);
        }
    }
}

impl Net {
    fn new(dir: PathBuf, contracts: Deployed, validators: usize, funded: &[[u8; 20]]) -> Net {
        let path = dir.to_str().unwrap().to_owned();
        let (count, chain) = (validators.to_string(), contracts.chain.to_string());
        let epoch = EPOCH_BLOCKS.to_string();
        let mut args = vec!["devnet", "init", "--dir", &path, "--kernel", KERNEL];
        args.extend(["--validators", &count, "--chain-id", &chain]);
        args.extend(["--p2p-port", "0", "--rpc-port", "0", "--slot-ms", "400"]);
        args.extend(["--epoch-blocks", &epoch, "--dkg-phase-blocks", "4"]);
        ok(&args);
        let devnet = Devnet::load(&dir).unwrap();
        let text = std::fs::read_to_string(devnet.genesis()).unwrap();
        let mut genesis: Value = serde_json::from_str(&text).unwrap();
        // The gates that make pairings cheap for queries come sooner.
        genesis["epochBlocks"] = json!(6);
        for account in funded {
            genesis["alloc"][hex(account)] = json!((1_000 * ETHER).to_string());
        }
        for a in &contracts.accounts {
            let storage: serde_json::Map<String, Value> = a
                .storage
                .0
                .iter()
                .map(|s| (hex(&s.key), json!(hex(&s.value))))
                .collect();
            genesis["alloc"][hex(&a.address)] = json!({
                "balance": a.balance.to_string(),
                "nonce": format!("{:#x}", a.nonce),
                "code": hex(&a.code),
                "storage": storage,
            });
        }
        if contracts.chain == CHAIN_B {
            genesis["ancestor"] = json!({"number": "0x74cbb0", "hash": hex(&[0xA7; 32])});
        }
        std::fs::write(devnet.genesis(), genesis.to_string()).unwrap();
        let net = Net {
            dir,
            devnet,
            contracts,
        };
        (0..validators).for_each(|i| net.node("start", i));
        net
    }

    fn node(&self, what: &str, i: usize) {
        let dir = self.dir.to_str().unwrap();
        let out = orange(&["devnet", what, "--dir", dir, "--node", &i.to_string()]);
        let text = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() || std::thread::panicking(), "{text}");
    }

    /// Asks the last node that answers: none stops the last ones, while one
    /// that was down lags for minutes and shows an old state.
    fn ask(&self, method: &str, params: &Value) -> Result<Value, String> {
        let mut last = Err(String::new());
        for node in self.devnet.nodes.iter().rev() {
            last = client::call(&node.rpc, method, params);
            if last.is_ok() {
                break;
            }
        }
        last
    }

    fn quantity(&self, method: &str, params: &Value) -> Option<u64> {
        client::quantity(&self.ask(method, params).ok()?).ok()
    }

    /// The first word a call returns.
    fn view(&self, to: &[u8; 20], call: &str, args: &[Abi]) -> Option<u64> {
        let call = json!({"to": hex(to), "data": hex(&abi::call(call, args))});
        let out = self.ask("eth_call", &json!([call, "latest"])).ok()?;
        Some(word_u64(&parse_hex(out.as_str()?).ok()?[..32]))
    }

    fn balance(&self, account: &[u8; 20]) -> u64 {
        let params = json!([hex(account), "latest"]);
        self.quantity("eth_getBalance", &params).unwrap()
    }

    fn status(&self, m: &Message) -> u64 {
        let id = [Abi::Word(m.id())];
        let messenger = self.contracts.messenger;
        self.view(&messenger, "statusOf(bytes32)", &id).unwrap_or(0)
    }

    fn received(&self, m: &Message) -> bool {
        let id = [Abi::Word(m.id())];
        let messenger = self.contracts.messenger;
        self.view(&messenger, "received(bytes32)", &id).unwrap_or(0) != 0
    }

    /// Whether its light client holds `other`'s active key set.
    fn current(&self, other: &Net) -> bool {
        let active = other.active().map(|(id, _)| id);
        self.view(&self.contracts.client, "keyId()", &[]) == active
    }

    fn active(&self) -> Option<(u64, Vec<u8>)> {
        let answer = self.ask("orange_getGroupKey", &json!([])).ok()?;
        let id = client::quantity(&answer["keyId"]).ok()?;
        Some((id, parse_hex(answer["groupKey"].as_str()?).unwrap()))
    }

    /// Sends a transaction of `from`; its hash.
    fn submit(&self, from: &SigningKey, to: Option<[u8; 20]>, wei: u128, data: &[u8]) -> Value {
        let params = json!([hex(&address(from)), "pending"]);
        let nonce = self.quantity("eth_getTransactionCount", &params).unwrap();
        let chain = self.contracts.chain;
        let raw = tx_on(chain, from, nonce, to, wei, data, 6_000_000, 50 * GWEI);
        self.ask("eth_sendRawTransaction", &json!([hex(&raw)]))
            .unwrap()
    }

    /// The receipt of a transaction, which must have run.
    fn receipt(&self, hash: &Value) -> Value {
        let mut found = Value::Null;
        until(60, "a receipt", || {
            let receipt = self.ask("eth_getTransactionReceipt", &json!([hash]));
            found = receipt.unwrap_or_default();
            // Without gas it has not run, and may yet (spec 20 §3.2).
            found["gasUsed"].as_str().is_some_and(|gas| gas != "0x0")
        });
        assert_eq!(found["status"], "0x1", "{found}");
        found
    }

    fn run(&self, from: &SigningKey, to: [u8; 20], wei: u128, data: &[u8]) -> Value {
        self.receipt(&self.submit(from, Some(to), wei, data))
    }

    /// Sends a message, straight to the messenger or through the app.
    fn send(&self, from: &SigningKey, s: &Send, app: bool) -> Message {
        let messenger = self.contracts.messenger;
        let (to, call) = if app {
            let args = [
                Abi::address(&messenger),
                Abi::uint(s.wei()),
                Abi::Bytes(s.calldata()),
            ];
            let call = abi::call("execute(address,uint256,bytes)", &args);
            (self.contracts.app, call)
        } else {
            (messenger, s.calldata())
        };
        let receipt = self.run(from, to, s.wei(), &call);
        let logs = receipt["logs"].as_array().unwrap();
        let log = logs.iter().rfind(|l| l["address"] == hex(&messenger));
        Message::decode(&parse_hex(log.unwrap()["data"].as_str().unwrap()).unwrap())
    }

    /// A message to the other chain's app that lives `seconds`.
    fn draft(&self, seconds: u64) -> Send {
        Send {
            dst: self.contracts.remote,
            recipient: self.contracts.app,
            deadline: now() + seconds,
            dst_gas: 300_000,
            callback_gas: 0,
            asset: NATIVE,
            amount: 0,
            payload: b"over there".to_vec(),
            request: [0; 32],
        }
    }
}

fn now() -> u64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.unwrap().as_secs()
}

fn until(seconds: u64, what: &str, mut check: impl FnMut() -> bool) {
    let start = Instant::now();
    while !check() {
        assert!(start.elapsed() < Duration::from_secs(seconds), "{what}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Both networks, their light clients of each other deployed.
fn networks(dir: &Path, validators: usize) -> [Net; 2] {
    let mut funded = vec![address(&owner())];
    funded.extend((0..2).map(|n| address(&key(0x70 + n))));
    funded.extend((0..CROWD).map(|n| address(&key(0x80 + n))));
    let [a, b] = deployed(address(&owner()));
    let nets = [
        Net::new(dir.join("north"), a, validators, &funded),
        Net::new(dir.join("south"), b, validators, &funded),
    ];
    for (net, other) in [(&nets[0], &nets[1]), (&nets[1], &nets[0])] {
        until(120, "a key set and gate 2", || {
            let gated = |net: &Net| {
                let status = client::status(&net.devnet.nodes[0].rpc);
                status.is_ok_and(|s| s.active_gates >> 2 & 1 == 1)
            };
            gated(net) && gated(other) && other.active().is_some()
        });
        let (id, compressed) = other.active().unwrap();
        let trusted = group_key(&compressed).unwrap();
        let me = address(&owner());
        let creations = net
            .contracts
            .light_client(&me, (id, &trusted), (EPOCH_BLOCKS, 2), 0);
        let hashes: Vec<Value> = creations
            .iter()
            .map(|data| net.submit(&owner(), None, 0, data))
            .collect();
        for hash in hashes {
            net.receipt(&hash);
        }
    }
    nets
}

/// The configuration of relayer `n`.
fn config(dir: &Path, nets: &[Net; 2], n: u8) -> PathBuf {
    let secret = dir.join(format!("key-{n}"));
    write_key(&secret, &hex(&[0x70 + n; 32]));
    let chain = |net: &Net, name: &str| {
        let nodes = net.devnet.nodes.iter();
        let mut rpc: Vec<String> = nodes.map(|n| format!("http://{}", n.rpc)).collect();
        // Each relayer prefers another node.
        let first = usize::from(n) % rpc.len();
        rpc.rotate_left(first);
        json!({
            "name": name, "chainId": net.contracts.chain, "rpc": rpc,
            "messenger": hex(&net.contracts.messenger), "keyFile": secret,
            "dailyBudget": (50 * ETHER).to_string(),
            "maxFeePerGas": (200 * GWEI).to_string(),
        })
    };
    let path = dir.join(format!("relay-{n}.json"));
    let config = json!({
        "chains": [chain(&nets[0], "north"), chain(&nets[1], "south")],
        "pollMs": 500, "rootIntervalMs": 1_000, "resubmitMs": 4_000,
        "stateFile": format!("state-{n}"),
    });
    std::fs::write(&path, config.to_string()).unwrap();
    path
}

/// A relayer at work, killed when dropped. Each line of its log is written
/// down with the second it came in.
struct Relay(Child, PathBuf);

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Relay {
    fn start(config: &Path) -> Relay {
        let log = config.with_extension("log");
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .unwrap();
        let mut child = command()
            .args(["relay", "--config", config.to_str().unwrap()])
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        std::thread::spawn(move || {
            for line in lines.map_while(Result::ok) {
                writeln!(file, "{} {line}", now()).unwrap();
            }
        });
        Relay(child, log)
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.1).unwrap()
    }
}

fn once(config: &Path, timeout: &str) -> (Option<i32>, String) {
    let path = config.to_str().unwrap();
    let out = orange(&["relay", "--config", path, "--once", "--timeout", timeout]);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    (
        out.status.code(),
        text + &String::from_utf8_lossy(&out.stderr),
    )
}

/// Gives the user tokens on the second chain, and approves the vault.
fn stock(net: &Net) {
    let me = address(&owner());
    for (call, who) in [
        ("mint(address,uint256)", me),
        ("approve(address,uint256)", net.contracts.vault),
    ] {
        let args = [Abi::address(&who), Abi::uint(1_000_000)];
        net.run(&owner(), net.contracts.token, 0, &abi::call(call, &args));
    }
}

#[test]
fn a_relayer_joins_two_networks() {
    let dir = Scratch::new("relay", "short");
    std::fs::create_dir_all(&*dir).unwrap();
    let nets = networks(&dir, 1);
    let [north, south] = &nets;
    let config = config(&dir, &nets, 0);
    let me = address(&owner());
    let first = Relay::start(&config);
    stock(south);
    let refuse = abi::call("setMode(uint8)", &[num(1)]);
    south.run(&owner(), south.contracts.app, 0, &refuse);

    // Native currency, a token and a plain message; and one that is refused.
    let mut native = north.draft(600);
    (native.recipient, native.amount, native.payload) = (me, 5_000, vec![]);
    let native = north.send(&owner(), &native, false);
    let mut token = south.draft(600);
    (token.recipient, token.amount, token.payload) = (me, 700, vec![]);
    token.asset = south.contracts.token;
    let token = south.send(&owner(), &token, false);
    let mut plain = south.draft(600);
    plain.callback_gas = 100_000;
    let plain = south.send(&owner(), &plain, true);
    let app = north.contracts.app;
    let before = north.balance(&app);
    let mut lost = north.draft(12);
    (lost.amount, lost.callback_gas) = (3_333, 100_000);
    let lost = north.send(&owner(), &lost, true);

    until(60, "a delivery", || {
        south.received(&native) || north.received(&token)
    });
    // Killed in the middle of its work, and started again.
    drop(first);
    let second = Relay::start(&config);
    until(90, "every end", || {
        south.received(&native)
            && north.received(&token)
            && south.status(&plain) == 2
            && north.status(&lost) == 3
    });
    let of = |net: &Net, token| net.view(&token, "balanceOf(address)", &[Abi::address(&me)]);
    assert_eq!(of(south, south.contracts.far_native), Some(5_000));
    assert_eq!(of(north, north.contracts.far_token), Some(700));
    assert_eq!(north.balance(&app), before + 3_333, "refunded in full");

    // The keys have changed, and the light clients with them.
    until(60, "current keys", || {
        north.current(south) && south.current(north)
    });
    let log = second.log();
    assert!(log.contains("moved to key set"), "{log}");
    drop(second);

    // Nothing is left; then something nobody accepts is.
    let (code, text) = once(&config, "60");
    assert_eq!(code, Some(0), "{text}");
    let stuck = north.send(&owner(), &north.draft(600), false);
    let (code, text) = once(&config, "60");
    assert_eq!(code, Some(i32::from(LEFT)), "{text}");
    assert!(text.contains("put off: DeliveryFailed") && !south.received(&stuck));
    // Its key file is another's, whose account is empty.
    write_key(&dir.join("key-0"), &"11".repeat(32));
    std::fs::remove_file(dir.join("state-0")).unwrap();
    let accept = abi::call("setMode(uint8)", &[num(0)]);
    south.run(&owner(), south.contracts.app, 0, &accept);
    let (code, text) = once(&config, "60");
    assert_eq!(code, Some(i32::from(OPERATOR)), "{text}");
    assert!(text.contains("needs funds"), "{text}");
}

#[test]
fn a_relayer_that_cannot_start_says_why() {
    let dir = Scratch::new("relay", "start");
    std::fs::create_dir_all(&*dir).unwrap();
    let path = dir.join("relay.json");
    let fails = |args: &[&str], why: &str| {
        let out = orange(args);
        let text = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{text}");
        assert!(text.contains(why), "{text}");
    };
    fails(&["relay"], "--config is required");
    let args = ["relay", "--config", path.to_str().unwrap()];
    fails(&args, "relay.json");
    std::fs::write(&path, "{}").unwrap();
    fails(&args, "chains must be a list of two chains");
}

/// Fills the blocks of `net` until `stop`: every account of the crowd keeps
/// a few transactions of 100 000 bytes waiting, some four million gas each.
fn crowd(net: &Net, stop: &AtomicBool) {
    let blob = vec![0xC5; 100_000];
    let mut nonces = [0u64; CROWD as usize];
    while !stop.load(Ordering::Relaxed) {
        for (n, nonce) in (0..CROWD).zip(&mut nonces) {
            let from = key(0x80 + n);
            let params = json!([hex(&address(&from)), "latest"]);
            let Some(mined) = net.quantity("eth_getTransactionCount", &params) else {
                continue;
            };
            *nonce = mined.max(*nonce);
            while *nonce < mined + 4 {
                let to = Some(RECIPIENT);
                let chain = net.contracts.chain;
                let raw = tx_on(chain, &from, *nonce, to, 0, &blob, 4_100_000, 30 * GWEI);
                let sent = net.ask("eth_sendRawTransaction", &json!([hex(&raw)]));
                if sent.is_err() {
                    // The base fee is above what it offers, or a node is down.
                    *nonce = mined;
                    break;
                }
                *nonce += 1;
            }
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// The share of the gas limit that the last `count` blocks used, in percent,
/// and the last one's base fee in gwei.
fn fullness(net: &Net, count: u64) -> (u64, u64) {
    let head = net.quantity("eth_blockNumber", &json!([])).unwrap();
    let mut used = 0;
    let mut base = 0;
    for number in head - count + 1..=head {
        let params = json!([format!("{number:#x}"), false]);
        let block = net.ask("eth_getBlockByNumber", &params).unwrap();
        used += client::quantity(&block["gasUsed"]).unwrap();
        base = client::quantity(&block["baseFeePerGas"]).unwrap();
    }
    (used / (count * 300_000), base / 1_000_000_000)
}

/// A message sent in the long run, and whether it can be delivered.
struct Sent {
    from: usize,
    m: Message,
    lost: bool,
}

/// Sends one of each kind from net `from`.
fn wave(nets: &[Net; 2], from: usize, sent: &Mutex<Vec<Sent>>) {
    let net = &nets[from];
    let me = address(&owner());
    let add = |s: &Send, app, lost| {
        let m = net.send(&owner(), s, app);
        sent.lock().unwrap().push(Sent { from, m, lost });
    };
    let mut native = net.draft(1_800);
    (native.recipient, native.amount, native.payload) = (me, 1_000, vec![]);
    add(&native, false, false);
    if from == 1 {
        let mut token = native.clone();
        (token.asset, token.amount) = (net.contracts.token, 70);
        add(&token, false, false);
    }
    let mut plain = net.draft(1_800);
    plain.callback_gas = 100_000;
    add(&plain, true, false);
    // To an account without code, which takes no message.
    let mut lost = net.draft(45);
    (lost.recipient, lost.amount, lost.callback_gas) = (RECIPIENT, 333, 100_000);
    add(&lost, true, true);
}

/// Waits until every message has ended as it must.
fn finish(nets: &[Net; 2], sent: &Mutex<Vec<Sent>>) {
    let ended = |s: &&Sent| {
        if s.lost {
            nets[s.from].status(&s.m) == 3
        } else if s.m.callback_gas != 0 {
            nets[s.from].status(&s.m) == 2
        } else {
            nets[1 - s.from].received(&s.m)
        }
    };
    let start = Instant::now();
    loop {
        let sent = sent.lock().unwrap();
        let left: Vec<_> = sent.iter().filter(|s| !ended(s)).collect();
        if left.is_empty() {
            break;
        }
        if start.elapsed() > Duration::from_mins(10) {
            for s in &left {
                let id = hex(&s.m.id());
                let (from, status) = (s.from, nets[s.from].status(&s.m));
                let there = nets[1 - from].received(&s.m);
                eprintln!("{id} from {from}: status {status}, delivered {there}");
            }
            panic!("{} messages left", left.len());
        }
        drop(sent);
        std::thread::sleep(Duration::from_secs(1));
    }
    eprintln!("all ended {:?} after the last was sent", start.elapsed());
}

/// Prints what each relayer of the long run did.
fn summary(dir: &Path) {
    for n in 0..2 {
        let log = std::fs::read_to_string(dir.join(format!("relay-{n}.log"))).unwrap();
        let done = |line: &&str| !line.contains("reverted, not done");
        let count = |what: &str| {
            log.lines()
                .filter(done)
                .filter(|l| l.contains(what))
                .count()
        };
        eprintln!(
            "relayer {n}: {} roots, {} key sets, {} delivered, {} timed out, {} confirmed, {} reverted",
            count("submitted"),
            count("moved to key set"),
            count("delivered"),
            count("timed out"),
            count("confirmed"),
            log.matches("reverted, not done").count(),
        );
    }
}

/// Copies the logs of the long run to the folder that `RELAY_LONG_LOGS`
/// names, however it ends.
struct Keep<'a>(&'a Path);

impl Drop for Keep<'_> {
    fn drop(&mut self) {
        let Some(to) = std::env::var_os("RELAY_LONG_LOGS").map(PathBuf::from) else {
            return;
        };
        std::fs::create_dir_all(&to).unwrap();
        let mut names: Vec<String> = ["relay-0.log", "relay-1.log", "timeline"]
            .map(str::to_owned)
            .into();
        for net in ["north", "south"] {
            names.extend((0..4).map(|n| format!("{net}/node-{n}/log")));
        }
        for name in names {
            let _ = std::fs::copy(self.0.join(&name), to.join(name.replace('/', "-")));
        }
    }
}

/// Writes down every few seconds, until `stop`, how high each chain is, which
/// key set each light client holds and which is active, and of each message
/// its status, whether it was delivered, and the seconds to its deadline.
fn timeline(dir: &Path, nets: &[Net; 2], sent: &Mutex<Vec<Sent>>, stop: &AtomicBool) {
    let mut file = std::fs::File::create(dir.join("timeline")).unwrap();
    while !stop.load(Ordering::Relaxed) {
        let mut line = now().to_string();
        for (i, net) in nets.iter().enumerate() {
            let height = net.quantity("eth_blockNumber", &json!([]));
            let held = net.view(&net.contracts.client, "keyId()", &[]);
            let active = nets[1 - i].active().map(|a| a.0);
            write!(line, " | {height:?} keys {held:?} of {active:?}").unwrap();
        }
        for (n, s) in sent.lock().unwrap().iter().enumerate() {
            let (status, there) = (nets[s.from].status(&s.m), nets[1 - s.from].received(&s.m));
            let left = i128::from(s.m.deadline) - i128::from(now());
            write!(line, " | {n} {} {status}{} {left}", s.from, u8::from(there)).unwrap();
        }
        writeln!(file, "{line}").unwrap();
        std::thread::sleep(Duration::from_secs(5));
    }
}

/// The long form: about fourteen minutes in a debug build, whose nodes take
/// seconds for a full block.
#[test]
#[ignore = "runs eight nodes for minutes"]
fn two_relayers_through_full_blocks_and_restarts() {
    let dir = Scratch::new("relay", "long");
    std::fs::create_dir_all(&*dir).unwrap();
    // Another build in the same target directory must not replace the
    // command between two starts.
    let copy = ORANGE.get_or_init(|| dir.join("orange"));
    if copy.starts_with(&*dir) {
        std::fs::copy(env!("CARGO_BIN_EXE_orange"), copy).unwrap();
    }
    let nets = networks(&dir, 4);
    let configs = [0, 1].map(|n| config(&dir, &nets, n));
    stock(&nets[1]);
    let apps = nets.each_ref().map(|n| n.balance(&n.contracts.app));
    let mut relays = configs.each_ref().map(|c| Some(Relay::start(c)));
    let stop = AtomicBool::new(false);
    let sent = Mutex::new(Vec::new());
    let _keep = Keep(&dir);
    std::thread::scope(|scope| {
        // Whatever fails, the crowd goes home.
        let _guard = Raise(&stop);
        for net in &nets {
            scope.spawn(|| crowd(net, &stop));
        }
        scope.spawn(|| timeline(&dir, &nets, &sent, &stop));
        let mut filled = [0; 2];
        for round in 0..8 {
            let full = nets.each_ref().map(|n| fullness(n, 10));
            eprintln!("round {round}, percent full and base fee: {full:?}");
            // The crowd starts with the first round.
            if round != 0 {
                filled = [0, 1].map(|i| filled[i] + full[i].0);
            }
            wave(&nets, round % 2, &sent);
            match round {
                1 => nets[0].node("stop", 1),
                2 => relays[0] = None,
                3 => nets[1].node("stop", 0),
                4 => {
                    nets[0].node("start", 1);
                    relays[0] = Some(Relay::start(&configs[0]));
                }
                5 => relays[1] = None,
                6 => {
                    nets[1].node("start", 0);
                    relays[1] = Some(Relay::start(&configs[1]));
                }
                _ => {}
            }
        }
        // Over the whole run: a few blocks alone may come before the crowd,
        // which shares the machine with eight nodes, has sent more.
        let full = filled.map(|f| f / 7);
        assert!(
            full.iter().all(|f| *f > 50),
            "blocks were not full: {full:?}"
        );
        finish(&nets, &sent);
    });
    // Each may be handed on just now, but both are kept up.
    until(60, "current keys", || {
        nets[0].current(&nets[1]) && nets[1].current(&nets[0])
    });
    drop(relays);
    let me = address(&owner());
    let held = |i: usize, token| nets[i].view(&token, "balanceOf(address)", &[Abi::address(&me)]);
    // Four waves each way, each delivered once and each loss made good.
    assert_eq!(held(1, nets[1].contracts.far_native), Some(4_000));
    assert_eq!(held(0, nets[0].contracts.far_native), Some(4_000));
    assert_eq!(held(0, nets[0].contracts.far_token), Some(280));
    let refunded = nets.each_ref().map(|n| n.balance(&n.contracts.app));
    assert_eq!(refunded, apps.map(|before| before + 4 * 333));
    summary(&dir);
}

/// Writes a file that only its owner can read, as a key must be.
fn write_key(path: &Path, key: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(path, key).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

struct Raise<'a>(&'a AtomicBool);

impl Drop for Raise<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}
