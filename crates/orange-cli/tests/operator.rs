//! What an operator does to bring file storage up on a chain that runs:
//! `orange file deploy`, `orange gov install`, the lane, votes and
//! executions, and the checks a voter runs, each of them twice, against a
//! development node of each governance track. `files_live.rs` does the same
//! on a network of processes.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use k256::ecdsa::SigningKey;
use orange_abi::governance::GOVERNANCE_ADDRESS;
use orange_abi::modules::{Install, MODULE_ADDRESS};
use orange_cli::client::{Node, address, call, legacy_tx, quantity};
use orange_cli::dev_key;
use orange_cli::govern::{last_log, proposals};
use orange_cli::install::Module;
use orange_host::hash::keccak256;
use orange_rpc::methods::{data, parse_hex};
use orange_scratch::Scratch;
use serde_json::{Value, json};

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../orange-node/tests/fixtures/"
);
const CONTRACTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/build/");
const STORE: &str = "0x5151515151515151515151515151515151515151";
const PUT: &str = "0xbc0ff2f6";

/// The binary under test: `ORANGE_BIN`, or the one cargo built.
fn orange_bin() -> PathBuf {
    std::env::var_os("ORANGE_BIN").map_or_else(|| env!("CARGO_BIN_EXE_orange").into(), Into::into)
}

/// A development node with a folder of its own, stopped when dropped.
struct Chain {
    dir: Scratch,
    node: Child,
    rpc: String,
}

impl Drop for Chain {
    fn drop(&mut self) {
        let _ = self.node.kill();
        let _ = self.node.wait();
    }
}

fn key(i: u8) -> SigningKey {
    SigningKey::from_slice(&[i; 32]).unwrap()
}

impl Chain {
    /// A chain whose governance account is `key(1)`, with `more` in its
    /// genesis; the keys 1 to 4 and 6 and the validator's, 5, have ether, and
    /// key 7 has sent much before. A slot leaves a slow build time to make a
    /// block: a node that is behind makes one between any two blocks it
    /// searches for a log, and each search then doubles the chain.
    fn start(name: &str, more: &str) -> Chain {
        let dir = Scratch::dir("operator", name);
        let keys = [key(1), key(2), key(3), key(4), dev_key(), key(6), key(7)];
        for (i, k) in keys.iter().enumerate() {
            let hex = data(&k.to_bytes());
            std::fs::write(dir.join(format!("key{}", i + 1)), &hex[2..]).unwrap();
        }
        let rich = |k: &SigningKey| format!("\"{}\": \"{}\"", data(&address(k)), 10u128.pow(20));
        let genesis = format!(
            r#"{{"chainId": 1337, "slotMs": 250, "maxTxs": 64, "governance": "{}", {more} "alloc": {{{}, "{}": {{"balance": "1", "nonce": "0x3e9"}}}}}}"#,
            data(&address(&key(1))),
            keys[..6].iter().map(rich).collect::<Vec<_>>().join(", "),
            data(&address(&keys[6])),
        );
        std::fs::write(dir.join("genesis.json"), genesis).unwrap();
        let mut node = Command::new(orange_bin())
            .args(["dev", "--rpc", "127.0.0.1:0", "--kernel"])
            .arg(format!("{FIXTURES}kernel.elf"))
            .arg("--genesis")
            .arg(dir.join("genesis.json"))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut log = BufReader::new(node.stderr.take().unwrap());
        let mut line = String::new();
        log.read_line(&mut line).unwrap();
        let rpc = line.rsplit("http://").next().unwrap().trim().to_owned();
        // The node must not block on its log.
        std::thread::spawn(move || std::io::copy(&mut log, &mut std::io::sink()));
        Chain { dir, node, rpc }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Runs `orange <line>`, a word `@x` of it being the file `x` of the
    /// folder.
    fn orange(&self, line: &str) -> Output {
        let word = |w: &str| match w.strip_prefix('@') {
            Some(name) => self.path(name).to_str().unwrap().to_owned(),
            None => w.to_owned(),
        };
        Command::new(orange_bin())
            .args(line.split_whitespace().map(word))
            .args(["--rpc", &self.rpc, "--timeout", "60"])
            .output()
            .unwrap()
    }

    #[track_caller]
    fn ok(&self, line: &str) -> String {
        let out = self.orange(line);
        let why = String::from_utf8_lossy(&out.stderr);
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "{line}: {text}{why}");
        self.keeps_secrets(&format!("{text}{why}"));
        text
    }

    /// Runs a line that has to fail, and to say `why`.
    #[track_caller]
    fn refused(&self, line: &str, why: &str) -> String {
        let out = self.orange(line);
        let text = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success(), "{line}");
        assert!(text.contains(why), "{line}: {text}");
        self.keeps_secrets(&text);
        text
    }

    #[track_caller]
    fn keeps_secrets(&self, text: &str) {
        for i in 1..=7 {
            let secret = std::fs::read_to_string(self.path(&format!("key{i}"))).unwrap();
            assert!(!text.contains(&secret), "{text}");
        }
    }

    fn call(&self, method: &str, params: &Value) -> Value {
        call(&self.rpc, method, params).unwrap()
    }

    fn nonce(&self, key: &SigningKey) -> u64 {
        let params = json!([data(&address(key)), "pending"]);
        quantity(&self.call("eth_getTransactionCount", &params)).unwrap()
    }

    fn height(&self) -> u64 {
        quantity(&self.call("orange_status", &json!([]))["height"]).unwrap()
    }

    /// Sends a transaction of `key` by hand and waits; what it created, or
    /// zeros.
    #[track_caller]
    fn send(&self, key: &SigningKey, to: Option<[u8; 20]>, gas: u64, input: &[u8]) -> [u8; 20] {
        let price = u128::from(quantity(&self.call("eth_gasPrice", &json!([]))).unwrap());
        let raw = legacy_tx(key, 1337, self.nonce(key), 2 * price, gas, to, 0, input);
        let hash = self.call("eth_sendRawTransaction", &json!([data(&raw)]));
        loop {
            let receipt = self.call("eth_getTransactionReceipt", &json!([hash]));
            if !receipt.is_null() {
                assert_eq!(receipt["status"], "0x1", "{receipt}");
                let created = receipt["contractAddress"].as_str();
                return created.map_or([0; 20], |a| parse_hex(a).unwrap().try_into().unwrap());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Writes the settings, with the fields of `change` in place of theirs.
    fn settings(&self, name: &str, change: &Value) {
        let mut v = json!({
            "chainId": 1337,
            "module": STORE,
            "beneficiary": data(&[0xBE; 20]),
            "guardian": data(&address(&key(1))),
            "price": 3,
            "capacity": 1_048_576,
            "depositBase": 1_000,
            "depositPerChunk": 10,
            "lane": {"maxBytes": 278_528, "maxGas": 11_000_000, "maxTxs": 8, "bodyBlocks": 1_024},
        });
        for (field, value) in change.as_object().unwrap() {
            if value.is_null() {
                v.as_object_mut().unwrap().remove(field);
            } else {
                v[field] = value.clone();
            }
        }
        std::fs::write(self.path(name), v.to_string()).unwrap();
    }
}

/// The address after `name` in what a command printed.
fn field(text: &str, name: &str) -> String {
    let line = text.lines().find(|l| l.starts_with(name)).unwrap();
    let word = line.split_whitespace().nth(1).unwrap();
    word.trim_end_matches(',').to_owned()
}

/// A command that `file deploy` printed, with the module and the key for
/// its placeholders.
fn printed(text: &str, start: &str, module: &str, key: &str) -> String {
    let line = text.lines().find(|l| l.trim().starts_with(start)).unwrap();
    line.trim()
        .trim_start_matches("orange ")
        .replace("<module>", module)
        .replace("<key>", key)
        .replace("<settings>", "@files.json")
}

#[test]
fn file_storage_comes_up_under_the_key_track() {
    let chain = Chain::start("key", "");
    let module = format!("{FIXTURES}file-store.elf");
    chain.settings("files.json", &json!({}));
    let deploy = "file deploy --settings @files.json --key-file @key2";

    bad_settings(&chain);
    // Deployed; again, and nothing more is sent.
    let text = chain.ok(deploy);
    let storage = field(&text, "storage");
    assert!(text.contains(", 2 transactions sent now"), "{text}");
    let again = chain.ok(deploy);
    assert_eq!(field(&again, "storage"), storage);
    assert!(again.contains(", 0 transactions sent now"), "{again}");
    // A run that stopped between the two goes on with the first.
    let code = std::fs::read_to_string(format!("{CONTRACTS}FileStorage.bin")).unwrap();
    let (high, zero) = ("0".repeat(24), "0".repeat(64));
    let init = format!("0x{}{high}{}{zero}", code.trim(), &STORE[2..]);
    let init = parse_hex(&init).unwrap();
    let half = chain.send(&key(3), None, 8_000_000, &init);
    let rest = chain.ok("file deploy --settings @files.json --key-file @key3");
    assert!(rest.contains(", 1 transactions sent now"), "{rest}");
    assert_eq!(field(&rest, "ok       contract").len(), 8);
    assert!(rest.contains(&data(&half)), "{rest}");

    // What is left is governance's. An ELF gives the hash of its recompiled
    // module, which is used from here on for speed.
    let elf = printed(&text, "orange gov install", &module, "@key1");
    let code = orange_cli::load_kernel(&module).unwrap();
    std::fs::write(chain.path("module.orange"), &code).unwrap();
    let module = "@module.orange".to_owned();
    let check = printed(&text, "orange file check", &module, "");
    let missing = chain.refused(&check, "2 of these are missing or wrong");
    assert!(
        missing.contains("nothing is installed at 0x5151"),
        "{missing}"
    );
    assert!(
        missing.contains("lane         the chain has none"),
        "{missing}"
    );
    let install = printed(&text, "orange gov install", &module, "@key1");
    let stranger = printed(&text, "orange gov install", &module, "@key2");
    chain.refused(&stranger, "the governance account is 0x");
    let done = chain.ok(&install);
    assert!(done.contains("is in force, by transaction 0x"), "{done}");
    let nonce = chain.nonce(&key(1));
    let done = chain.ok(&install);
    assert!(done.contains("is in force, already"), "{done}");
    assert!(chain.ok(&elf).contains("is in force, already"));
    chain.refused(
        "file deploy --settings @files.json --key-file @key7",
        "the account has sent 1001 transactions, too many",
    );
    let lane = printed(&text, "orange gov set-bulk-lane", &module, "@key1");
    chain.refused(&check, "1 of these are missing or wrong");
    chain.ok(&lane);
    assert!(chain.ok(&lane).contains("already, nothing was sent"));
    assert_eq!(chain.nonce(&key(1)), nonce + 1);
    let all = chain.ok(&check);
    assert_eq!(all.lines().count(), all.matches("ok ").count(), "{all}");
    assert_eq!(all.lines().count(), 14, "{all}");

    // Another module address is taken now, and another hash is another module.
    chain.refused(
        "file deploy --settings @files.json --key-file @key4",
        "is taken, and a module obeys one proxy for good",
    );
    let hash = field(&all.replace("ok       ", ""), "module");
    chain.settings("named.json", &json!({"codeHash": hash}));
    chain.ok(&format!(
        "file check --settings @named.json --storage {storage}"
    ));
    let known = chain.ok("file deploy --settings @named.json --key-file @key2");
    assert!(known.contains(", 0 transactions sent now"), "{known}");
    assert!(known.contains(&format!(" --code-hash {hash} ")), "{known}");
    chain.settings("named.json", &json!({"codeHash": data(&[0xAB; 32])}));
    let named = format!("file check --settings @named.json --storage {storage}");
    chain.refused(&named, &format!("{hash}, not 0xabab"));
    chain.refused(&format!("{named} --code {module}"), "has the code hash 0x");
    chain.refused(
        &format!("file check --settings @files.json --storage {storage}"),
        "--code is required",
    );
    differences(&chain, &storage, &module);
    impostors(&chain, &module);
    announced(&chain, &module);
    other_modules(&chain, &module, &storage);
}

/// Nothing is sent to another chain, or for settings that make no sense.
fn bad_settings(chain: &Chain) {
    for (change, why) in [
        (
            json!({"chainId": 5}),
            "is on chain 1337, not 5: nothing was sent",
        ),
        (json!({"price": 0}), "price must be 1 or more"),
        (json!({"price": "3"}), "price must be a number below 2^64"),
        (json!({"beneficiary": null}), "beneficiary is missing"),
        (
            json!({"beneficiary": data(&[0; 20])}),
            "beneficiary must not be zero",
        ),
        (json!({"guardian": "0x12"}), "guardian must be 20 bytes"),
        (
            json!({"module": data(&[0; 20])}),
            "module must not be a system address",
        ),
        (json!({"owner": 1}), "the settings has no \"owner\""),
        (json!({"lane": 1}), "lane must be an object"),
        (
            json!({"lane": {"maxBytes": 1, "maxGas": 11_000_000, "maxTxs": 8, "bodyBlocks": 1_024}}),
            "lane: maxBytes must be",
        ),
        (
            json!({"ledger": data(&[7; 20])}),
            "no contract at the ledger",
        ),
    ] {
        chain.settings("bad.json", &change);
        chain.refused("file deploy --settings @bad.json --key-file @key2", why);
    }
    chain.refused("file deploy --settings @none --key-file @key2", "none: ");
    chain.refused("file deploy --settings @key2 --key-file @key2", "key2: ");
    chain.refused(
        "file deploy --settings @files.json",
        "--key-file is required",
    );
    chain.refused(
        &format!(
            "file deploy --settings @files.json --key {}",
            "2".repeat(64)
        ),
        "from --key-file alone",
    );
    assert_eq!(chain.nonce(&key(2)), 0);
}

/// The check names whatever differs from the settings.
fn differences(chain: &Chain, storage: &str, module: &str) {
    chain.settings(
        "other.json",
        &json!({
            "beneficiary": data(&[9; 20]), "guardian": data(&[9; 20]), "admin": data(&[9; 20]),
            "price": 4, "capacity": 5, "depositBase": 6, "depositPerChunk": 7,
            "lane": {"maxBytes": 278_528, "maxGas": 11_000_000, "maxTxs": 7, "bodyBlocks": 1_024},
        }),
    );
    let text = chain.refused(
        &format!("file check --settings @other.json --storage {storage} --code {module}"),
        "8 of these are missing or wrong",
    );
    for line in [
        "price        3, not 4",
        "capacity     1048576, not 5",
        "deposit      1000, not 6",
        "per chunk    10, not 7",
        "lane         the chain has another",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
    // Deployed otherwise by the same account: which one is meant?
    chain.refused(
        "file deploy --settings @other.json --key-file @key2",
        "the account has deployed another file storage at 0x",
    );
    // For another module it is another contract.
    chain.settings("moved.json", &json!({"module": data(&[0x52; 20])}));
    chain.refused(
        &format!("file check --settings @moved.json --storage {storage} --code {module}"),
        "is not FileStorage for the module 0x5252",
    );
}

/// What looks like file storage and is not.
fn impostors(chain: &Chain, module: &str) {
    let check =
        |at: &str| format!("file check --settings @files.json --storage {at} --code {module}");
    chain.refused(&check(&data(&[8; 20])), "no contract at 0x0808");
    chain.refused(&check(STORE), "its code is not that of FileStorageProxy");
    // A constructor that returns the proxy's code and leaves a slot of its
    // own behind: the implementation is the real one, set without `Upgraded`.
    let text = chain.ok("file deploy --settings @files.json --key-file @key2");
    let genuine = text.lines().find(|l| l.contains(" contract ")).unwrap();
    let genuine = genuine.split_whitespace().nth(2).unwrap();
    let runtime = std::fs::read_to_string(format!("{CONTRACTS}FileStorageProxy.bin-runtime"));
    let runtime = parse_hex(&format!("0x{}", runtime.unwrap().trim())).unwrap();
    let mut init = vec![0x73];
    init.extend(parse_hex(genuine.trim_end_matches(',')).unwrap());
    init.push(0x7F);
    init.extend(
        parse_hex("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc").unwrap(),
    );
    init.push(0x55);
    let quiet = init.clone();
    // The same with the event.
    init.extend([0x5F, 0x5F, 0x73]);
    init.extend(parse_hex(genuine.trim_end_matches(',')).unwrap());
    init.extend([0x90, 0x7F]);
    init.extend(keccak256(b"Upgraded(address)"));
    init.extend([0x5F, 0x5F, 0xA2, 0x50]);
    for (mut init, why) in [
        (quiet, "this node has no log of it"),
        (init, "is no plain creation of FileStorageProxy"),
    ] {
        let len = u16::try_from(runtime.len()).unwrap().to_be_bytes();
        let from = u16::try_from(init.len() + 15).unwrap().to_be_bytes();
        // codecopy(0, from, len) and return(0, len)
        init.extend([0x61, len[0], len[1], 0x80, 0x61, from[0], from[1]]);
        init.extend([0x5F, 0x39, 0x5F, 0xF3, 0, 0, 0, 0]);
        init.extend(&runtime);
        let at = chain.send(&key(4), None, 3_000_000, &init);
        chain.refused(&check(&data(&at)), why);
    }
}

/// An admin that is no governance announces other code and a higher price:
/// whoever checks sees both before they are in force. The module, sent to
/// the module address itself, is found as well.
fn announced(chain: &Chain, module: &str) {
    let at = [0x56; 20];
    let admin = data(&address(&key(1)));
    chain.settings("own.json", &json!({"module": data(&at), "admin": admin}));
    // Two at once, who find nothing, make one storage.
    let deploy = "file deploy --settings @own.json --key-file @key6";
    let (text, other) = std::thread::scope(|scope| {
        let other = scope.spawn(|| chain.ok(deploy));
        (chain.ok(deploy), other.join().unwrap())
    });
    assert_eq!(field(&text, "storage"), field(&other, "storage"));
    assert_eq!(chain.nonce(&key(6)), 2);
    let storage = field(&text, "storage");
    let to: [u8; 20] = parse_hex(&storage).unwrap().try_into().unwrap();
    let install = Install {
        target: at,
        code_hash: Module::load(&format!("{FIXTURES}file-store.elf"), None)
            .unwrap()
            .hash,
        capabilities: 0,
        init: to.to_vec(),
    };
    chain.send(&key(1), Some(MODULE_ADDRESS), 500_000, &install.encode());
    let check = format!("file check --settings @own.json --storage {storage} --code {module}");
    // The lane is the first storage's.
    chain.refused(&check, "\n1 of these are missing or wrong");
    let word = |v: &[u8]| [&vec![0; 32 - v.len()], v].concat();
    let call = |signature: &str, words: &[Vec<u8>]| {
        [&keccak256(signature.as_bytes())[..4], &words.concat()].concat()
    };
    let code = call(
        "announceCode(address,bytes)",
        &[word(&to), word(&[64]), word(&[])],
    );
    chain.send(&key(1), Some(to), 500_000, &code);
    let price = call("setPrice(uint256)", &[word(&[9])]);
    chain.send(&key(1), Some(to), 500_000, &price);
    let text = chain.refused(&check, "\n3 of these are missing or wrong");
    for line in [
        "WRONG    announced    other code, which the admin can use",
        "WRONG    price        others are in force from",
    ] {
        assert!(text.contains(line), "{text}");
    }
}

/// Modules that no chain, or not this one, can install.
fn other_modules(chain: &Chain, module: &str, storage: &str) {
    let at = data(&[0x53; 20]);
    let send = "--key-file @key1 --chain-id 1337";
    let nonce = chain.nonce(&key(1));
    let client = format!("{FIXTURES}eth-light-client.elf");
    chain.refused(
        &format!("gov install --code {client} --address {at} {send}"),
        "needs gate 1, and the chain's active gates are []",
    );
    let install = |more: &str| format!("gov install --code {module} {more}");
    for (line, why) in [
        (
            install(&format!("--address {STORE} --init 0x01 {send}")),
            "init ",
        ),
        (
            install(&format!("--address {STORE} --check")),
            "1 of these are",
        ),
        (
            install(&format!("--address {storage} {send}")),
            "choose another address",
        ),
        (
            install(&format!("--address {storage} --check")),
            "has code or a nonce",
        ),
        (
            install(&format!("--address {at} --check")),
            "nothing is installed",
        ),
        (
            install(&format!("--address {at} --key-file @key1")),
            "--chain-id is required",
        ),
        (
            install(&format!("--address {at} --key-file @key1 --chain-id 1")),
            "not 1: nothing",
        ),
        (
            install(&format!("--address {at} --init 0x0 {send}")),
            "--init must be 0x hex",
        ),
        (
            install(&format!(
                "--address {at} --init 0x{} {send}",
                "00".repeat(4_097)
            )),
            "--init is too long",
        ),
        (
            install("--address 0x0000000000000000000000000000000000000001"),
            "a system address",
        ),
        (
            install(&format!("--address {at} --code-hash 0x01")),
            "--code-hash must be 32",
        ),
        (
            install(&format!("--address {at} --int 0x01 {send}")),
            "gov install has no option --int",
        ),
        (
            install(&format!("--address {at} --key={}", "01".repeat(32))),
            "gov install has no option --key",
        ),
        (install(""), "--address is required"),
        (format!("gov install --address {at}"), "--code is required"),
        (
            format!("gov install --code {FIXTURES}kernel.elf --address {at}"),
            "a module has at most 65536 bytes",
        ),
        (
            format!("gov install --code {FIXTURES}counter.elf --address {STORE} {send}"),
            "has another module, 0x",
        ),
        // Not the calls that are not safe to repeat.
        (
            format!("gov set-mode stake {send}"),
            "set-mode takes no options",
        ),
        (
            format!("gov set-bulk-lane {storage} {PUT} 278528 11000000 17 1024 {send}"),
            "maxTxs 17 is above a quarter of the chain's, 16",
        ),
    ] {
        chain.refused(&line, why);
    }
    assert_eq!(chain.nonce(&key(1)), nonce);
    // The wallet's way, for a module that needs a gate too.
    let run = |line: String| {
        let words: Vec<_> = line.split_whitespace().map(str::to_owned).collect();
        orange_cli::run(&[vec!["orange".to_owned()], words].concat())
    };
    run(format!(
        "gov install --code {client} --address {at} --hooks"
    ))
    .unwrap();
}

/// A node that answers as `answer` says.
fn fake(answer: impl Fn(&str, &Value) -> Value + Send + 'static) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let rpc = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let (mut length, mut line) = (0, String::new());
            while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                if let Some(n) = line.strip_prefix("Content-Length: ") {
                    length = n.trim().parse().unwrap();
                }
                line.clear();
            }
            let mut body = Vec::new();
            reader.take(length).read_to_end(&mut body).unwrap();
            let request: Value = serde_json::from_slice(&body).unwrap();
            let result = answer(request["method"].as_str().unwrap(), &request["params"]);
            let reply = json!({"result": result});
            let _ = write!(stream, "HTTP/1.1 200 OK\r\n\r\n{reply}");
        }
    });
    rpc
}

/// A log is looked for back to the first block, in ranges a node answers;
/// and a governed call among the proposals reads as one.
#[test]
fn a_long_chain_is_searched_to_its_beginning() {
    let rpc = fake(|method, params| match method {
        "orange_status" => json!({"base": "0x64", "height": "0x61a8"}),
        "eth_getLogs" => {
            let at = |name: &str| quantity(&params[0][name]).unwrap();
            let (from, to) = (at("fromBlock"), at("toBlock"));
            assert!(from >= 100 && to <= 25_100 && to - from < 10_000);
            if (from..=to).contains(&101) {
                json!([{"data": "0x01"}, {"data": "0x02"}])
            } else {
                json!([])
            }
        }
        _ => json!([{
            "id": "0x3", "call": true, "target": data(&[7; 20]), "data": "0x01", "gas": "0x5208",
            "value": "0xde0b6b3a7640000000",
            "status": "voting", "votingEnd": "0x9", "executableAt": "0xa", "expiresAt": "0xb",
        }]),
    });
    let node = Node::new(&rpc, Instant::now() + Duration::from_secs(5));
    let log = last_log(&node, &[1; 20], &[[2; 32]]).unwrap();
    assert_eq!(log.unwrap()["data"], "0x02");
    let open = proposals(&node).unwrap();
    assert_eq!(
        orange_cli::gov::meaning(&open[0].action),
        format!(
            "call     of {} with 4096000000000000000000 wei and 21000 gas\n         0x01",
            data(&[7; 20])
        )
    );
    assert!(open[0].install().is_none());
    let execute = orange_abi::governance::Call::Execute { id: 1 };
    let calldata = data(&execute.encode());
    assert_eq!(orange_cli::gov::meaning(&execute), calldata);
}

/// A proxy of the right code before something else, and a node that does not
/// run a creation, are named.
#[test]
fn a_contract_that_does_not_answer_is_named() {
    let dir = Scratch::dir("operator", "silent");
    let settings = dir.join("files.json");
    let v = json!({
        "chainId": 1, "module": STORE, "beneficiary": STORE, "guardian": STORE,
        "codeHash": data(&[1; 32]),
        "price": 3, "capacity": 1, "depositBase": 1, "depositPerChunk": 1,
        "lane": {"maxBytes": 278_528, "maxGas": 11_000_000, "maxTxs": 8, "bodyBlocks": 1_024},
    });
    std::fs::write(&settings, v.to_string()).unwrap();
    let proxy = std::fs::read_to_string(format!("{CONTRACTS}FileStorageProxy.bin-runtime"));
    let proxy = format!("0x{}", proxy.unwrap().trim());
    for (view, why) in [
        ("0x", "does not answer as file storage does"),
        (
            &*data(&[0; 32]),
            "the node does not run the contract's creation",
        ),
    ] {
        let (view, proxy) = (view.to_owned(), proxy.clone());
        let rpc = fake(move |method, params| match method {
            "eth_getCode" => json!(proxy),
            "eth_call" if params[0]["to"].is_null() => json!("0x"),
            "eth_call" => json!(view),
            _ => json!("0x1"),
        });
        let command = format!(
            "orange file check --settings {} --storage {STORE} --rpc {rpc}",
            settings.display()
        );
        let words: Vec<String> = command.split_whitespace().map(str::to_owned).collect();
        let text = orange_cli::run(&words).unwrap_err();
        assert!(text.contains(why), "{text}");
    }
}

/// A transaction that ran and changed nothing is not sent for ever.
#[test]
fn an_effect_that_does_not_come_is_an_error() {
    let dir = Scratch::dir("operator", "fake");
    let path = dir.join("key");
    std::fs::write(&path, "11".repeat(32)).unwrap();
    let me = data(&address(&key(0x11)));
    let rpc = fake(move |method, _| match method {
        "orange_getBulkLane" | "eth_sendRawTransaction" => Value::Null,
        "orange_getProposals" => json!([]),
        "orange_getGovernance" => json!({"mode": "key", "key": me}),
        "orange_status" => json!({"maxTxs": "0x40"}),
        "eth_getTransactionReceipt" => json!({"status": "0x1", "transactionHash": "0xaa"}),
        _ => json!("0x1"),
    });
    let lane = format!("gov set-bulk-lane {STORE} {PUT} 278528 11000000 8 1024");
    let command = format!(
        "orange {lane} --key-file {} --chain-id 1 --rpc {rpc}",
        path.display()
    );
    let words: Vec<String> = command.split_whitespace().map(str::to_owned).collect();
    let why = orange_cli::run(&words).unwrap_err();
    assert!(
        why.contains("0xaa ran, but there is neither an effect nor"),
        "{why}"
    );
}

/// A proposal as a node shows it, with `change` in place of its fields.
fn shown(change: &Value) -> Value {
    let mut v = json!({
        "id": "0x3", "call": false, "target": STORE, "data": "0x01", "gas": "0x0", "value": "0x0",
        "status": "passed", "votingEnd": "0x0", "executableAt": "0x1", "expiresAt": "0x9",
        "votes": [], "delegators": [],
    });
    for (name, value) in change.as_object().unwrap() {
        v[name] = value.clone();
    }
    v
}

/// Whoever votes is shown what the node says, and never something in place
/// of what does not read.
#[test]
fn a_proposal_that_does_not_read_is_an_error() {
    for (change, name) in [
        (json!({"target": "0x12"}), "target"),
        (json!({"target": null}), "target"),
        (json!({"data": "0x1"}), "data"),
        (json!({"call": true, "value": 5}), "value"),
    ] {
        let rpc = fake(move |_, _| json!([shown(&change)]));
        let node = Node::new(&rpc, Instant::now() + Duration::from_secs(5));
        let why = proposals(&node).err().unwrap();
        assert!(
            why.contains(&format!("a proposal whose {name} is")),
            "{why}"
        );
    }
}

/// A vote, an execution and a creation that ran and do not show are errors
/// after the first; nothing is sent for ever.
#[test]
fn what_ran_and_does_not_show_is_sent_once() {
    let dir = Scratch::dir("operator", "once");
    let path = dir.join("key");
    std::fs::write(&path, "11".repeat(32)).unwrap();
    let settings = dir.join("files.json");
    let v = json!({
        "chainId": 1, "module": STORE, "beneficiary": STORE, "guardian": STORE,
        "price": 3, "capacity": 1, "depositBase": 1, "depositPerChunk": 1,
        "lane": {"maxBytes": 278_528, "maxGas": 11_000_000, "maxTxs": 8, "bodyBlocks": 1_024},
    });
    std::fs::write(&settings, v.to_string()).unwrap();
    let deploy = format!("file deploy --settings {}", settings.display());
    for (line, status, times, why) in [
        (
            "gov vote 3 yes --chain-id 1",
            "voting",
            1,
            "the vote on proposal 3 ran, but",
        ),
        (
            "gov execute 3 --chain-id 1",
            "passed",
            1,
            "the execution ran, but",
        ),
        (&deploy, "", 2, "both creations ran, but"),
    ] {
        let sent = Arc::new(AtomicU64::new(0));
        let count = Arc::clone(&sent);
        let rpc = fake(move |method, params| match method {
            "orange_getProposal" => shown(&json!({"status": status})),
            "orange_status" => json!({"base": "0x0", "height": "0x5"}),
            "eth_getCode" => json!("0x"),
            "eth_call" => json!("0x01"),
            "eth_getTransactionCount" if params[0] == STORE => json!("0x0"),
            "eth_sendRawTransaction" => json!(count.fetch_add(1, Ordering::Relaxed)),
            "eth_getTransactionReceipt" => json!({"status": "0x1"}),
            _ => json!("0x1"),
        });
        let command = format!(
            "orange {line} --key-file {} --rpc {rpc} --timeout 20",
            path.display()
        );
        let words: Vec<String> = command.split_whitespace().map(str::to_owned).collect();
        let text = orange_cli::run(&words).unwrap_err();
        assert!(text.contains(why), "{text}");
        assert_eq!(sent.load(Ordering::Relaxed), times, "{line}");
    }
}

/// A file that is no module for this kernel is named before any node is
/// asked.
#[test]
fn what_no_kernel_installs_is_refused_at_once() {
    let dir = Scratch::dir("operator", "modules");
    let path = dir.join("module.orange");
    let path = path.to_str().unwrap();
    let whole = orange_cli::load_kernel(&format!("{FIXTURES}file-store.elf")).unwrap();
    let load = |code: &[u8]| {
        std::fs::write(path, code).unwrap();
        Module::load(path, None).map(|m| m.hash)
    };
    assert_eq!(load(&whole), Ok(keccak256(&whole)));
    assert!(load(&whole[..whole.len() - 1]).is_err());
    // Another name of the same length in the same place.
    let renamed = |from: &str, to: &str| {
        let at = whole.windows(from.len()).position(|w| w == from.as_bytes());
        let mut code = whole.clone();
        code[at.unwrap()..][..to.len()].copy_from_slice(to.as_bytes());
        load(&code).unwrap_err()
    };
    let why = renamed("input_read", "input_rear");
    assert!(
        why.contains("it imports input_rear, which no module"),
        "{why}"
    );
    let why = renamed("main", "mein");
    assert!(why.contains("a module exports main"), "{why}");
}

#[test]
fn a_module_and_the_lane_go_through_a_vote() {
    let code = orange_cli::load_kernel(&format!("{FIXTURES}file-store.elf")).unwrap();
    let chain = Chain::start(
        "stake",
        &format!(
            r#""governanceMode": "stake", "votingBlocks": 40, "timelockBlocks": 10, "quorumBps": 5000,
            "modules": [{{"address": "0x{0}", "code": "{1}", "init": "0x{0}"}}],"#,
            "57".repeat(20),
            data(&code),
        ),
    );
    // Recompiled once for all commands, which race the vote.
    std::fs::write(chain.path("module.orange"), &code).unwrap();
    let module = "@module.orange";
    chain.settings("files.json", &json!({}));
    let text = chain.ok("file deploy --settings @files.json --key-file @key2");
    let check = printed(&text, "orange file check", module, "");
    let install = printed(&text, "orange gov install", module, "@key5");
    let lane = printed(&text, "orange gov set-bulk-lane", module, "@key5");
    chain.refused(
        &install.replace("key5", "key1"),
        "is no validator's account",
    );

    // Proposed, twice, and there is one proposal of each.
    let first = chain.ok(&install);
    assert!(
        first.contains("proposal 1 is voted on until height"),
        "{first}"
    );
    assert!(first.contains("opened by transaction 0x"), "{first}");
    let nonce = chain.nonce(&dev_key());
    let again = chain.ok(&install);
    assert!(
        again.contains("proposal 1 ") && again.contains("nothing was sent"),
        "{again}"
    );
    assert_eq!(chain.nonce(&dev_key()), nonce);
    // Its code is frozen, and its address spoken for.
    let elsewhere = install.replace(STORE, &data(&[0x54; 20]));
    chain.refused(
        &elsewhere,
        "wait for another install of this module or at this address",
    );
    let lane_text = chain.ok(&lane);
    assert!(lane_text.contains("proposal 2 is voted on"), "{lane_text}");

    // Whoever votes sees that both are as meant, or that one is not.
    let seen = chain.ok(&check);
    assert_eq!(seen.matches("waiting ").count(), 2, "{seen}");
    let wrong = install.replace("--key-file @key5", "--hooks --check");
    chain.refused(&wrong, "for another install:");
    let vote =
        |id: u64, side: &str| format!("gov vote {id} {side} --key-file @key5 --chain-id 1337");
    let execute = |id: u64| format!("gov execute {id} --key-file @key4 --chain-id 1337");
    chain.refused(&execute(1), "too early, the chain is at height");
    let said = chain.ok(&vote(1, "no"));
    assert!(said.starts_with("voted no;"), "{said}");
    chain.ok(&vote(1, "yes"));
    let nonce = chain.nonce(&dev_key());
    assert!(chain.ok(&vote(1, "yes")).starts_with("voted before: yes"));
    assert_eq!(chain.nonce(&dev_key()), nonce);
    chain.ok(&vote(2, "yes"));
    chain.refused(&vote(9, "yes"), "there is no proposal 9");

    // Passed, then executed once the timelock is over, by anyone.
    let end = |name: &str| {
        let all = chain.call("orange_getProposals", &json!([]));
        quantity(&all[1][name]).unwrap()
    };
    let (voting_end, executable) = (end("votingEnd"), end("executableAt"));
    while chain.height() <= voting_end {
        std::thread::sleep(Duration::from_millis(50));
    }
    chain.refused(&vote(1, "no"), "the vote is over: proposal 1 passed");
    chain.refused(&execute(2), "proposal 2 passed: anyone can execute it from");
    while chain.height() < executable {
        std::thread::sleep(Duration::from_millis(50));
    }
    for id in [1, 2] {
        assert!(chain.ok(&execute(id)).contains("by this command"));
        assert!(chain.ok(&execute(id)).contains("nothing was sent"));
        chain.refused(&vote(id, "yes"), "was executed at height");
    }
    let all = chain.ok(&check);
    assert_eq!(all.lines().count(), 14, "{all}");
    assert_eq!(all.lines().count(), all.matches("ok ").count(), "{all}");

    // A safety action runs at the end of the block of the last vote for it.
    let elsewhere = chain.ok(&elsewhere);
    assert!(elsewhere.contains("proposal 3 "), "{elsewhere}");
    chain.refused("gov reject 3 --key-file @key5", "reject takes no options");
    let reject = orange_cli::gov::parse(&["reject".to_owned(), "3".to_owned()]).unwrap();
    let to = Some(GOVERNANCE_ADDRESS);
    chain.send(&dev_key(), to, 200_000, &reject.encode());
    let said = chain.ok(&vote(4, "yes"));
    assert!(
        said.contains("voted yes; proposal 4 ran at height"),
        "{said}"
    );
    chain.refused(&vote(3, "yes"), "there is no proposal 3");

    // One of the genesis was made by no transaction.
    let of_genesis = format!(
        "gov install --code {module} --address 0x{} --check",
        "57".repeat(20)
    );
    chain.refused(&of_genesis, "this node cannot tell how it was made");
}
