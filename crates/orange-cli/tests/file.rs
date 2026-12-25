//! `orange file` against a node that answers as the test says: what the
//! command refuses, and how it goes on when the pool is full, forgets, or
//! the chain does not take a chunk. `files_live.rs` runs it on a network.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use k256::ecdsa::SigningKey;
use orange_abi::files::{self, CHUNK_LEN};
use orange_cli::file::{Upload, fetch, put_gas};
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
    /// The time of the last block; the hold ends at 99.
    time: u64,
    /// The gas prices of the transactions sent.
    prices: Vec<u128>,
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
            num(99),
            num(0),
            num(0),
        ])
    }

    fn call(&self, input: &[u8]) -> Value {
        match input[..4] {
            [0xd6, 0xd7, 0x6e, 0xd5] => self.status(),
            [0x25, 0x3b, 0xdc, 0xda] => {
                let room = num(u128::from(!self.full));
                words(&[num(1), num(7), num(3), num(0), num(0), num(0), room])
            }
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
            Fate::Lost => return Ok(json!("0x02")),
            Fate::Runs => true,
            Fate::Fails => false,
        };
        self.nonce += 1;
        if runs && !self.reverts {
            match tx.input[..4] {
                [0xcb, ..] => self.state = 1,
                [0xce, ..] => self.state = 2,
                _ => self.received |= 1 << tx.input[67],
            }
        }
        Ok(json!("0x01"))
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
            "eth_getTransactionReceipt" if params[0] == "0x02" && !self.late => Value::Null,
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
            let reply = match shared.lock().unwrap().answer(method, &request["params"]) {
                Ok(result) => json!({"result": result}),
                Err(message) => json!({"error": {"message": message}}),
            };
            let _ = write!(stream, "HTTP/1.1 200 OK\r\n\r\n{reply}");
        }
    });
    (rpc, chain)
}

fn put(rpc: &str, content: &[u8], seconds: u64) -> Result<String, String> {
    Upload {
        rpc,
        storage: [0x77; 20],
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
    assert!(why.contains("the request 0x01 failed"), "{why}");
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
    let get = || fetch(&rpc, [0x77; 20], &id);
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
    let why = fetch(&always("0x"), [0x77; 20], &[1; 32]).unwrap_err();
    assert!(
        why.contains("0x7777777777777777777777777777777777777777 does not answer"),
        "{why}"
    );
    // Two words, the second a length past the end.
    let (_, mut chain) = three();
    chain.received = 0b111;
    let cut: &'static str = Box::leak(data([num(1); 8].as_flattened()).into_boxed_str());
    let why = fetch(&always(cut), [0x77; 20], &[1; 32]).unwrap_err();
    assert!(
        why.contains("not the file") || why.contains("cut short"),
        "{why}"
    );
    let long: &'static str = Box::leak(
        data(
            [
                num(1),
                num(1 << 40),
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
    let why = fetch(&always(long), [0x77; 20], &[1; 32]).unwrap_err();
    assert!(why.contains("chunk 0: cut short"), "{why}");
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
