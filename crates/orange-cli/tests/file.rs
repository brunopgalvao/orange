//! `orange file` against a node that answers as the test says: what the
//! command refuses, and how it goes on when the pool is full, forgets, or
//! the chain does not take a chunk. `files_live.rs` runs it on a network.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use k256::ecdsa::SigningKey;
use orange_abi::files::{self, CHUNK_LEN};
use orange_cli::client::{Account, MAX_RAISE, Node, Tx};
use orange_cli::file::{Upload, put_gas};
use orange_cli::run;
use orange_host::hash::keccak256;
use orange_rpc::methods::{data, parse_hex};
use orange_scratch::Scratch;
use serde_json::{Value, json};

const STORAGE: &str = "0x7777777777777777777777777777777777777777";

fn num(v: u128) -> [u8; 32] {
    let mut w = [0; 32];
    w[16..].copy_from_slice(&v.to_be_bytes());
    w
}

fn words(w: &[[u8; 32]]) -> Value {
    json!(data(w.as_flattened()))
}

/// A chain with one file on it, as its node tells it.
#[derive(Default)]
struct Chain {
    /// The hold's state, and which chunks are held.
    state: u128,
    received: u128,
    content: Vec<u8>,
    nonce: u64,
    /// Answers of `eth_getTransactionCount` at `pending` above `nonce`.
    pending: u64,
    /// Whether there is room, and the status of every receipt.
    full: bool,
    reverts: bool,
    /// Whether what the pool seemed to forget has run after all.
    late: bool,
    /// What becomes of the next transactions; [`Fate::Runs`] when empty.
    fates: Vec<Fate>,
    /// The time of the last block, and when the hold ends if not at 99.
    time: u64,
    ends: u128,
    /// The gas prices of the transactions sent.
    prices: Vec<u128>,
    /// The hashes of those the pool forgot.
    lost: Vec<String>,
    /// And of those that ran.
    ran: Vec<String>,
    /// How many of the next answers do not arrive, though the node did what
    /// it was asked.
    silent: u32,
    /// The price of a byte and second, and of any request; 3 if 0.
    price: u128,
    /// What the last transaction paid, and to do what.
    paid: (u128, Vec<u8>),
}

enum Fate {
    /// It runs at once.
    Runs,
    /// Refused with this message.
    Refused(&'static str),
    /// The pool takes it and forgets it.
    Lost,
    /// It runs and stores nothing.
    Fails,
}

impl Chain {
    fn status(&self) -> Value {
        let length = self.content.len();
        words(&[
            num(self.state),
            num(length as u128),
            num(length.div_ceil(CHUNK_LEN) as u128),
            num(self.received),
            num(0),
            num(if self.ends == 0 { 99 } else { self.ends }),
            num(0),
            num(0),
        ])
    }

    fn call(&self, input: &[u8]) -> Value {
        match input[..4] {
            [0xd6, 0xd7, 0x6e, 0xd5] => self.status(),
            [0x25, 0x3b, 0xdc, 0xda] => {
                let room = num(u128::from(!self.full));
                let rent = num(self.price.max(7));
                words(&[num(1), rent, num(3), num(0), num(0), num(0), room])
            }
            [0xa0, 0x35, 0xb1, 0xfe] => words(&[num(self.price.max(3)), num(0), num(0)]),
            _ => {
                let index = usize::from(input[67]);
                let chunk = self.content.chunks(CHUNK_LEN).nth(index).unwrap();
                json!(data(&files::encode_bytes(chunk)))
            }
        }
    }

    fn take(&mut self, raw: &[u8]) -> Result<Value, String> {
        let tx = orange_eth::decode(raw).unwrap();
        self.prices.push(tx.gas_price);
        let fate = if self.fates.is_empty() {
            Fate::Runs
        } else {
            self.fates.remove(0)
        };
        let runs = match fate {
            Fate::Refused(why) => return Err(why.to_owned()),
            Fate::Lost => {
                self.lost.push(data(&keccak256(raw)));
                return Ok(Value::Null);
            }
            Fate::Runs => true,
            Fate::Fails => false,
        };
        let hash = data(&keccak256(raw));
        if self.ran.contains(&hash) {
            return Err("nonce too low: used".to_owned());
        }
        self.ran.push(hash);
        self.nonce += 1;
        self.paid = (tx.value, tx.input.clone());
        if runs && !self.reverts {
            match tx.input[..4] {
                [0xcb, ..] => self.state = 1,
                [0xce, ..] => self.state = 2,
                [0x07, ..] => {
                    self.ends += 30 * DAY * u128::from(tx.input[131]);
                    self.time += 1;
                }
                [0x95 | 0xd7, ..] => self.state = 0,
                _ => self.received |= 1 << tx.input[67],
            }
        }
        Ok(Value::Null)
    }

    fn answer(&mut self, method: &str, params: &Value) -> Result<Value, String> {
        let hex = |v: &Value| parse_hex(v.as_str().unwrap()).unwrap();
        Ok(match method {
            "eth_chainId" => json!("0x539"),
            "eth_gasPrice" => json!("0x64"),
            "eth_getTransactionCount" if params[1] == "pending" => {
                json!(format!("{:#x}", self.nonce + self.pending))
            }
            "eth_getTransactionCount" => json!(format!("{:#x}", self.nonce)),
            "eth_call" => self.call(&hex(&params[0]["data"])),
            "eth_getBlockByNumber" => json!({"timestamp": format!("{:#x}", self.time)}),
            "eth_getTransactionReceipt"
                if !self.late && self.lost.iter().any(|h| params[0] == **h) =>
            {
                Value::Null
            }
            "eth_sendRawTransaction" => return self.take(&hex(&params[0])),
            _ => json!({"status": if self.reverts { "0x0" } else { "0x1" }}),
        })
    }
}

/// Serves `chain` on a free port.
fn serve(chain: Chain) -> (String, Arc<Mutex<Chain>>) {
    let chain = Arc::new(Mutex::new(chain));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rpc = listener.local_addr().unwrap().to_string();
    let shared = Arc::clone(&chain);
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
            let method = request["method"].as_str().unwrap();
            let mut chain = shared.lock().unwrap();
            let reply = match chain.answer(method, &request["params"]) {
                Ok(result) => json!({"result": result}),
                Err(message) => json!({"error": {"message": message}}),
            };
            if chain.silent > 0 && method == "eth_sendRawTransaction" {
                chain.silent -= 1;
                continue;
            }
            drop(chain);
            let _ = write!(stream, "HTTP/1.1 200 OK\r\n\r\n{reply}");
        }
    });
    (rpc, chain)
}

fn put(rpc: &str, content: &[u8], seconds: u64) -> Result<String, String> {
    Upload {
        rpc,
        storage: [0x77; 20],
        chain: None,
        key: &SigningKey::from_slice(&[5; 32]).unwrap(),
        content,
        periods: 1,
        auto_renew: false,
        window: 2,
        deadline: Instant::now() + Duration::from_secs(seconds),
        stall: Duration::from_millis(300),
    }
    .run()
}

fn fetch(rpc: &str, id: &[u8; 32]) -> Result<Vec<u8>, String> {
    let node = Node::new(rpc, Instant::now() + Duration::from_secs(1));
    orange_cli::file::fetch(&node, [0x77; 20], id)
}

/// Three chunks and what a chain without them looks like.
fn three() -> (Vec<u8>, Chain) {
    let content = vec![0xAB; 2 * CHUNK_LEN + 1];
    let chain = Chain {
        content: content.clone(),
        ..Chain::default()
    };
    (content, chain)
}

#[test]
fn a_file_goes_up_past_a_pool_that_is_full_and_forgets() {
    let (content, mut chain) = three();
    chain.fates = vec![
        Fate::Runs,
        Fate::Refused("txpool is full"),
        Fate::Lost,
        Fate::Lost,
        Fate::Refused("replacement transaction underpriced"),
    ];
    let (rpc, chain) = serve(chain);
    let report = put(&rpc, &content, 60).unwrap();
    assert!(report.contains("in 3 chunks"), "{report}");
    assert!(report.contains("unix time 99"), "{report}");
    let chain = chain.lock().unwrap();
    assert_eq!((chain.state, chain.received), (2, 0b111));
    // What the pool forgot is sent again for more.
    assert_eq!(chain.prices[0], 100);
    assert!(chain.prices.contains(&111), "{:?}", chain.prices);
}

/// What the account sent before is waited for while it runs, and replaced
/// when it does not.
#[test]
fn what_an_earlier_run_left_does_not_hold_the_next_up() {
    let (content, mut chain) = three();
    chain.pending = 1;
    chain.fates = vec![
        Fate::Refused("replacement transaction underpriced"),
        Fate::Lost,
        Fate::Runs,
        Fate::Refused("replacement transaction underpriced"),
    ];
    let (rpc, chain) = serve(chain);
    let moving = Arc::clone(&chain);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(250));
        moving.lock().unwrap().nonce += 1;
    });
    put(&rpc, &content, 60).unwrap();
    let chain = chain.lock().unwrap();
    assert_eq!((chain.state, chain.received), (2, 0b111));
    assert_eq!(chain.prices[..3], [100, 111, 123]);
}

/// Run again at a node that is behind the one before: the file's
/// confirmation, or a request, turns out to have run.
#[test]
fn a_nonce_that_is_used_is_a_reason_to_look_again() {
    let (content, mut chain) = three();
    let low = "nonce too low: address 0x01, tx: 0 state: 1";
    chain.fates = vec![
        Fate::Refused(low),
        // Sent, and by the next attempt it has run.
        Fate::Lost,
        Fate::Refused(low),
    ];
    let (rpc, chain) = serve(chain);
    let running = Arc::clone(&chain);
    std::thread::spawn(move || {
        while running.lock().unwrap().prices.len() < 3 {
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut chain = running.lock().unwrap();
        (chain.state, chain.nonce) = (1, chain.nonce + 1);
        chain.late = true;
    });
    put(&rpc, &content, 60).unwrap();
    let chain = chain.lock().unwrap();
    assert_eq!((chain.state, chain.received), (2, 0b111));
}

/// The node takes a transaction and goes away before it says so; back again,
/// it refuses the same as used, or shows its receipt.
#[test]
fn an_answer_that_gets_lost_costs_nothing() {
    let (content, mut chain) = three();
    chain.silent = 3;
    let (rpc, chain) = serve(chain);
    let report = put(&rpc, &content, 60).unwrap();
    assert!(report.contains("in 3 chunks"), "{report}");
    let chain = chain.lock().unwrap();
    assert_eq!((chain.state, chain.received), (2, 0b111));
    // The request, three chunks and the confirmation, each once.
    assert_eq!((chain.nonce, chain.silent), (5, 0));
}

const DAY: u128 = 86_400;

/// One of `renew`, `remove` and `release` for the file of `chain`.
fn change(rpc: &str, act: &str, more: &[&str]) -> Result<(), String> {
    static RUNS: AtomicU32 = AtomicU32::new(0);
    let run_number = RUNS.fetch_add(1, Ordering::Relaxed);
    let dir = Scratch::dir("file", &format!("change-{act}-{run_number}"));
    let key = dir.join("key");
    std::fs::write(&key, "11".repeat(32)).unwrap();
    let id = data(&[9; 32]);
    let line = [
        &["orange", "file", act, "--id", &id, "--storage", STORAGE][..],
        &["--rpc", rpc, "--key-file", key.to_str().unwrap()],
        more,
        &["--timeout", "60"],
    ];
    run(&line
        .concat()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>())
}

#[test]
fn a_file_is_renewed_removed_and_released_once() {
    let (_, chain) = three();
    let (rpc, chain) = serve(chain);
    let holds = |state, time| {
        let mut chain = chain.lock().unwrap();
        (chain.state, chain.time, chain.ends) = (state, time, 40 * DAY);
    };
    let sent = || chain.lock().unwrap().nonce;
    let why = |act: &str, more: &[&str]| change(&rpc, act, more).unwrap_err();

    // Ten days are left, and forty are asked for: one period.
    holds(2, 30 * 86_400);
    change(&rpc, "renew", &["--days", "10"]).unwrap();
    assert_eq!(sent(), 0);
    change(&rpc, "renew", &["--days", "40"]).unwrap();
    let (paid, input) = chain.lock().unwrap().paid.clone();
    // 131 073 bytes are billed as 33 blocks, at 3 wei.
    assert_eq!(paid, 33 * 4_096 * 3 * 30 * DAY);
    assert_eq!(input[..4], [0x07, 0xb9, 0x0f, 0x98]);
    assert_eq!(input[100..132], num(1));
    // The second it took to run costs no further period.
    assert_eq!(sent(), 1);
    change(&rpc, "renew", &["--days", "39"]).unwrap();
    assert_eq!(sent(), 1);
    // One that ended pays for the days since, too.
    holds(3, 45 * 86_400);
    change(&rpc, "renew", &["--days", "26"]).unwrap();
    assert_eq!(chain.lock().unwrap().paid.1[100..132], num(2));

    // Nobody else's hold goes before its week of grace is over.
    let owner = &["--owner", STORAGE][..];
    holds(3, 46 * 86_400);
    let text = why("release", owner);
    assert!(
        text.contains(&format!("from unix time {}", 47 * DAY)),
        "{text}"
    );
    holds(3, 47 * 86_400);
    change(&rpc, "release", owner).unwrap();
    assert_eq!(sent(), 3);
    assert_eq!(chain.lock().unwrap().state, 0);
    holds(1, 40 * 86_400);
    change(&rpc, "release", owner).unwrap();
    holds(1, 30 * 86_400);
    assert!(why("renew", &["--days", "1"]).contains("is not stored yet"));
    change(&rpc, "remove", &[]).unwrap();
    assert_eq!(sent(), 5);
    // What is gone is gone, and asked for again costs nothing.
    change(&rpc, "remove", &[]).unwrap();
    change(&rpc, "release", owner).unwrap();
    assert_eq!(sent(), 5);
    assert!(why("renew", &["--days", "1"]).contains("has no hold on"));
    for (act, more, message) in [
        ("renew", &[][..], "--days is required"),
        ("renew", &["--days", "336"], "--days must be 1 to 335"),
        ("release", &[], "--owner is required"),
        ("remove", &["--key", "11"], "from --key-file alone"),
        (
            "remove",
            &["--timeout", "18446744073709551615"],
            "--timeout",
        ),
    ] {
        let text = why(act, more);
        assert!(text.contains(message), "{act} {more:?}: {text}");
    }
}

/// What ran and does not show, at a node that is behind or lies, is neither
/// sent nor paid again.
#[test]
fn nothing_is_paid_twice_when_its_effect_does_not_show() {
    let (_, chain) = three();
    let (rpc, chain) = serve(chain);
    let mut sent = 0;
    for (act, more) in [
        ("renew", &["--days", "40"][..]),
        ("remove", &[]),
        ("release", &["--owner", STORAGE]),
    ] {
        {
            let mut chain = chain.lock().unwrap();
            (chain.state, chain.time, chain.ends) = (2, 60 * 86_400, 50 * DAY);
            chain.fates = vec![Fate::Fails];
        }
        let why = change(&rpc, act, more).unwrap_err();
        assert!(why.contains("does not show what it did"), "{why}");
        sent += 1;
        assert_eq!(chain.lock().unwrap().nonce, sent, "{act}");
    }
    // The request; and, after three chunks, the confirmation.
    for runs in [0, 4] {
        let (content, mut chain) = three();
        chain.fates = (0..runs).map(|_| Fate::Runs).collect();
        chain.fates.push(Fate::Fails);
        let (rpc, chain) = serve(chain);
        let why = put(&rpc, &content, 60).unwrap_err();
        assert!(why.contains("does not show what they did"), "{why}");
        assert_eq!(chain.lock().unwrap().nonce, runs + 1);
    }
}

/// What somebody else sends for the account while a command is about to send
/// is waited for, and then the command looks again instead.
#[test]
fn a_transaction_that_comes_between_is_a_reason_to_look_again() {
    let (_, mut chain) = three();
    chain.pending = 1;
    let (rpc, chain) = serve(chain);
    let node = Node::new(&rpc, Instant::now() + Duration::from_mins(1));
    let key = SigningKey::from_slice(&[5; 32]).unwrap();
    let account = Account::open(&node, &key, None, Duration::from_secs(20)).unwrap();
    let moving = Arc::clone(&chain);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(250));
        let mut chain = moving.lock().unwrap();
        (chain.nonce, chain.pending) = (1, 0);
    });
    let tx = Tx {
        to: None,
        value: 0,
        gas: 21_000,
        input: &[],
    };
    assert_eq!(account.send("it", &tx, 0), Ok(None));
    assert!(chain.lock().unwrap().prices.is_empty());
}

/// However long the chain stands still, what waits offers no fortune.
#[test]
fn the_price_offered_has_a_bound() {
    let (_, chain) = three();
    let (rpc, _) = serve(chain);
    let node = Node::new(&rpc, Instant::now() + Duration::from_mins(1));
    let key = SigningKey::from_slice(&[5; 32]).unwrap();
    let account = Account::open(&node, &key, None, Duration::from_secs(1)).unwrap();
    assert_eq!(account.raised(100), Ok(111));
    assert_eq!(account.raised(3), Ok(100));
    let mut price = 100;
    for _ in 0..180 {
        price = account.raised(price).unwrap();
    }
    assert_eq!(price, 101 * MAX_RAISE);
    // What was offered at a higher time is not taken back.
    assert_eq!(account.raised(5_000), Ok(5_000));
}

#[test]
fn an_upload_says_why_it_stops() {
    let stops = |change: &dyn Fn(&mut Chain)| {
        let (content, mut chain) = three();
        change(&mut chain);
        let (rpc, _) = serve(chain);
        put(&rpc, &content, 1).unwrap_err()
    };
    let why = stops(&|c| c.full = true);
    assert!(why.contains("no room for 131073 bytes"), "{why}");
    let why = stops(&|c| c.reverts = true);
    assert!(
        why.contains("the request 0x") && why.contains(" failed"),
        "{why}"
    );
    let why = stops(&|c| c.state = 3);
    assert!(why.contains("is over"), "{why}");
    // The day for the upload is over: no chunk is paid for in vain.
    let why = stops(&|c| (c.state, c.time) = (1, 99));
    assert!(why.contains("is over"), "{why}");
    let why = stops(&|c| c.fates = (0..9).map(|_| Fate::Lost).collect());
    assert!(why.contains("still waiting for the request"), "{why}");
    let why = stops(&|c| c.fates = vec![Fate::Refused("insufficient funds")]);
    assert!(why.contains("the request: "), "{why}");
    let why = stops(&|c| {
        c.state = 1;
        c.fates = vec![Fate::Refused("insufficient funds")];
    });
    assert!(why.contains("chunk 0: "), "{why}");
    assert!(why.contains("insufficient funds"), "{why}");
    let why = stops(&|c| {
        c.state = 1;
        c.fates = (0..9).map(|_| Fate::Fails).collect();
    });
    assert!(why.contains("not stored after 3 transactions"), "{why}");
    let why = put("127.0.0.1:1", &[], 1).unwrap_err();
    assert!(why.contains("1 to 16777216 bytes, not 0"), "{why}");
}

#[test]
fn what_is_read_is_checked() {
    let (content, mut chain) = three();
    let id = files::id_of(&content, &keccak256).unwrap();
    chain.received = 0b101;
    let (rpc, chain) = serve(chain);
    let get = || fetch(&rpc, &id);
    let why = get().unwrap_err();
    assert!(why.contains("1 of its 3 chunks are not uploaded"), "{why}");
    chain.lock().unwrap().received = 0b111;
    assert!(get().unwrap() == content);
    // Another byte, and it is not that file.
    chain.lock().unwrap().content[7] ^= 1;
    let why = get().unwrap_err();
    assert!(why.contains("131073 bytes that are not the file"), "{why}");

    // The command writes a file whole or not at all.
    let out = Scratch::new("file", "out");
    let command = |out: &str| {
        let id = data(&id);
        let args = [
            "orange",
            "file",
            "get",
            "--id",
            &id,
            "--storage",
            STORAGE,
            "--rpc",
            &rpc,
            "--out",
            out,
        ];
        run(&args.map(str::to_owned))
    };
    assert!(command(out.to_str().unwrap()).is_err());
    assert!(!out.exists());
    chain.lock().unwrap().content[7] ^= 1;
    command(out.to_str().unwrap()).unwrap();
    assert!(std::fs::read(&out).unwrap() == content);
    let why = command("/nonexistent/out").unwrap_err();
    assert!(why.starts_with("/nonexistent/out: "), "{why}");
    chain.lock().unwrap().content.clear();
    let why = get().unwrap_err();
    assert!(why.contains("nobody stores"), "{why}");
}

/// Answers every request with one result.
fn always(result: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rpc = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 4096]);
            let _ = write!(stream, "HTTP/1.1 200 OK\r\n\r\n{{\"result\":\"{result}\"}}");
        }
    });
    rpc
}

#[test]
fn a_contract_that_is_no_file_storage_is_named() {
    let why = fetch(&always("0x"), &[1; 32]).unwrap_err();
    assert!(
        why.contains("0x7777777777777777777777777777777777777777 does not answer"),
        "{why}"
    );
    // Two words, the second a length past the end.
    let (_, mut chain) = three();
    chain.received = 0b111;
    let cut: &'static str = Box::leak(data([num(1); 8].as_flattened()).into_boxed_str());
    let why = fetch(&always(cut), &[1; 32]).unwrap_err();
    assert!(
        why.contains("not the file") || why.contains("cut short"),
        "{why}"
    );
    let long: &'static str = Box::leak(
        data(
            [
                num(1),
                num(1_000),
                num(1),
                num(1),
                num(0),
                num(0),
                num(0),
                num(0),
            ]
            .as_flattened(),
        )
        .into_boxed_str(),
    );
    let why = fetch(&always(long), &[1; 32]).unwrap_err();
    assert!(why.contains("chunk 0: cut short"), "{why}");
    // More chunks than a file has, or a length no file has; and a file of
    // another length than the one that goes up, or prices past any money.
    let huge = u128::MAX;
    for (length, chunks) in [(1, 300), (1 << 40, 1), (0, 1)] {
        let mut out = [num(1); 8];
        (out[1], out[2], out[5]) = (num(length), num(chunks), num(huge));
        let answer = Box::leak(data(out.as_flattened()).into_boxed_str());
        let why = fetch(&always(answer), &[1; 32]).unwrap_err();
        assert!(why.contains("does not answer as file storage"), "{why}");
    }
    let (_, mut chain) = three();
    (chain.state, chain.ends) = (1, 50);
    let (rpc, chain) = serve(chain);
    let why = put(&rpc, b"short", 60).unwrap_err();
    assert!(why.contains("does not answer as file storage"), "{why}");
    {
        let mut chain = chain.lock().unwrap();
        (chain.state, chain.price) = (0, huge);
    }
    let why = put(&rpc, b"short", 60).unwrap_err();
    assert!(why.contains("does not answer as file storage"), "{why}");
    chain.lock().unwrap().state = 2;
    let why = change(&rpc, "renew", &["--days", "1"]).unwrap_err();
    assert!(why.contains("does not answer as file storage"), "{why}");
    chain.lock().unwrap().ends = huge;
    let why = change(&rpc, "release", &["--owner", STORAGE]).unwrap_err();
    assert!(why.contains("can be released from unix time"), "{why}");
}

#[test]
fn mistakes_on_the_command_line_are_named() {
    let dir = Scratch::dir("file", "args");
    let path = |name: &str, bytes: &[u8]| {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let (file, empty) = (path("file", b"hello"), path("empty", b""));
    let key = path("key", &[b'1'; 64]);
    let secret = "1".repeat(64);
    let long = dir.join("long");
    std::fs::File::create(&long)
        .unwrap()
        .set_len((16 << 20) + 1)
        .unwrap();
    let long = long.to_str().unwrap();
    let words = |line: &[&str]| {
        let line: Vec<String> = [&["orange", "file"], line]
            .concat()
            .iter()
            .map(ToString::to_string)
            .collect();
        run(&line)
    };
    words(&["id", "--file", &file]).unwrap();
    let id = "0x1111111111111111111111111111111111111111111111111111111111111111";
    let cases: &[(&[&str], &str)] = &[
        (&[], "usage:"),
        (&["id"], "--file is required"),
        (&["id", "--file", "/nonexistent"], "/nonexistent: "),
        (&["id", "--file", &empty], "not 0;"),
        (&["id", "--file", long], "store more as several files"),
        (&["put", "--file", &file], "--key-file is required"),
        (&["put", "--key", &secret], "from --key-file alone"),
        (&["put", "--key-file", &key], "--storage is required"),
        (
            &["put", "--key-file", &key, "--storage", "0x12"],
            "--storage must be 20 bytes",
        ),
        (
            &[
                "put",
                "--key-file",
                &key,
                "--storage",
                STORAGE,
                "--file",
                &file,
                "--periods",
                "0",
            ],
            "--periods must be 1 or more",
        ),
        (
            &[
                "put",
                "--key-file",
                &key,
                "--storage",
                STORAGE,
                "--file",
                &file,
                "--window",
                "x",
            ],
            "--window",
        ),
        (&["get", "--id", id], "--out is required"),
        (&["get", "--id", "5"], "--id must be 32 bytes"),
    ];
    for (line, message) in cases {
        let why = words(line).unwrap_err();
        assert!(why.contains(message), "{line:?}: {why}");
        assert!(!why.contains(&secret), "{why}");
    }
}

/// A key that is used on two chains signs for the one that is meant.
#[test]
fn nothing_is_signed_for_another_chain() {
    let (content, mut chain) = three();
    (chain.state, chain.received) = (2, 0b111);
    let (rpc, chain) = serve(chain);
    let before = chain.lock().unwrap().nonce;
    let dir = Scratch::dir("file", "chain-id");
    let file = dir.join("file");
    std::fs::write(&file, &content).unwrap();
    let file = file.to_str().unwrap();
    let owner = format!("0x{}", "22".repeat(20));
    for (act, more) in [
        ("put", ["--file", file]),
        ("renew", ["--days", "335"]),
        ("remove", ["--days", "1"]),
        ("release", ["--owner", &owner]),
    ] {
        let why = change(&rpc, act, &[&more[..], &["--chain-id", "1"]].concat()).unwrap_err();
        assert!(why.contains("is on chain 1337, not 1"), "{act}: {why}");
        assert_eq!(chain.lock().unwrap().nonce, before, "{act}");
    }
    change(&rpc, "remove", &["--chain-id", "1337"]).unwrap();
    assert!(chain.lock().unwrap().nonce > before);
}

#[test]
fn the_command_puts_a_file() {
    let (content, chain) = three();
    let (rpc, chain) = serve(chain);
    let dir = Scratch::dir("file", "put");
    let (file, key) = (dir.join("file"), dir.join("key"));
    std::fs::write(&file, &content).unwrap();
    std::fs::write(&key, "11".repeat(32)).unwrap();
    let (file, key) = (file.to_str().unwrap(), key.to_str().unwrap());
    let line = [
        "orange",
        "file",
        "put",
        "--file",
        file,
        "--key-file",
        key,
        "--storage",
        STORAGE,
        "--rpc",
        &rpc,
        "--auto-renew",
    ];
    run(&line.map(str::to_owned)).unwrap();
    let chain = chain.lock().unwrap();
    assert_eq!((chain.state, chain.received), (2, 0b111));
}

#[test]
fn a_short_chunk_claims_little_of_the_lane() {
    assert_eq!((put_gas(1), put_gas(CHUNK_LEN)), (250_038, 2_750_000));
}
