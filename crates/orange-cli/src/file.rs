//! `orange file`: puts a file in the chain's file storage and gets it back
//! (spec 24 §5.13).
//!
//! ```text
//! orange file id  --file <path>
//! orange file put --file <path> --storage <address> --key-file <path> [--rpc 127.0.0.1:8545]
//!               [--periods 1] [--auto-renew] [--window 32] [--timeout <s>]
//! orange file get --id <0x file id> --storage <address> --out <path> [--rpc 127.0.0.1:8545]
//! ```
//!
//! `--storage` is the address of the chain's `FileStorage` proxy. `put`
//! requests the file for the account of the key, sends the chunks the chain
//! does not hold yet, at most `--window` of them at a time, and confirms.
//! What is done and what is left it reads from the chain alone, so the same
//! command again, after a crash or with another node, goes on where the
//! last one stopped, and does nothing once the file is stored. It first
//! waits for what the account still has in the node's pool. Uploads wait for
//! the bulk lane (spec 06 §5.2), and whatever the account sends after them
//! waits behind them: use an account that sends nothing else. The key is
//! read from a file and appears in no message.
//!
//! `get` needs no trust in the node: the id of what it read has to be the id
//! asked for, or nothing is written. A file of the name given by `--out` is
//! replaced only by a whole one.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use k256::ecdsa::SigningKey;
use orange_abi::files::{self, CHUNK_LEN, MAX_FILE_LEN};
use orange_abi::types::Hash;
use orange_host::hash::keccak256;
use orange_rpc::methods::{data, parse_hex};
use serde_json::json;

use crate::client::{address, call, legacy_tx, quantity};
use crate::{DEFAULT_RPC, arg, key_argument, parse_number};

/// The selector of `FileStorage.put`, which the bulk lane goes by.
pub const PUT: [u8; 4] = [0xbc, 0x0f, 0xf2, 0xf6];
const REQUEST: [u8; 4] = [0xcb, 0x67, 0x48, 0x95];
const CONFIRM: [u8; 4] = [0xce, 0x15, 0x76, 0x08];
const QUOTE: [u8; 4] = [0x25, 0x3b, 0xdc, 0xda];
const STATUS: [u8; 4] = [0xd6, 0xd7, 0x6e, 0xd5];
const READ: [u8; 4] = [0x7b, 0x93, 0x8e, 0xcb];

/// Gas limit of a request and of a confirmation (spec 24 §5.11).
const CALL_GAS: u64 = 500_000;

/// Chunks sent and not yet run, unless `--window` says otherwise: a pool
/// takes 43 full ones of one account (spec 14 §4).
pub const WINDOW: u64 = 32;

/// How long nothing may happen before the waiting chunks are sent again, at
/// a higher price: the pool may have dropped them for others that pay more,
/// or the base fee may have passed what they offer.
pub const STALL: Duration = Duration::from_secs(20);

/// The pool's answer to a transaction in another's place for too little.
const UNDERPRICED: &str = "underpriced";

/// How often a chunk's transaction may run and leave the chunk missing.
const ATTEMPTS: u32 = 3;

/// The gas limit of the `put` of a chunk of `len` bytes: 2 750 000 for a
/// full one (spec 24 §5.11). The limits count against the lane's gas, so a
/// short chunk must not claim that of a full one.
#[must_use]
pub fn put_gas(len: usize) -> u64 {
    250_000 + 2_500_000 * len as u64 / CHUNK_LEN as u64
}

fn number(v: u128) -> [u8; 32] {
    let mut word = [0; 32];
    word[16..].copy_from_slice(&v.to_be_bytes());
    word
}

fn account(a: &[u8; 20]) -> [u8; 32] {
    let mut word = [0; 32];
    word[12..].copy_from_slice(a);
    word
}

fn encode(selector: [u8; 4], words: &[[u8; 32]]) -> Vec<u8> {
    [&selector[..], words.as_flattened()].concat()
}

/// The calldata of `FileStorage.put` for chunk `index` of the file `id`.
#[must_use]
pub fn put_call(id: &Hash, index: u16, chunk: &[u8], proof: &[Hash]) -> Vec<u8> {
    let bytes = &files::encode_bytes(chunk)[32..];
    let head = [
        *id,
        number(index.into()),
        number(128),
        number(128 + bytes.len() as u128),
    ];
    let mut out = encode(PUT, &head);
    out.extend_from_slice(bytes);
    out.extend_from_slice(&number(proof.len() as u128));
    out.extend_from_slice(proof.as_flattened());
    out
}

/// A `FileStorage` contract as a node shows it.
struct Storage<'a> {
    rpc: &'a str,
    address: [u8; 20],
}

/// What `status` says of a file and of one owner's hold on it.
struct Status {
    /// 0 none, 1 requested, 2 stored, 3 ended (spec 24 §5.1).
    state: u128,
    length: u64,
    chunks: u16,
    received: Hash,
    ends_at: u128,
}

impl Status {
    /// The chunks the chain does not hold.
    fn missing(&self) -> Vec<u16> {
        let held = |i: u16| self.received[31 - usize::from(i / 8)] >> (i % 8) & 1 == 1;
        (0..self.chunks).filter(|i| !held(*i)).collect()
    }
}

impl Storage<'_> {
    /// An `eth_call`, whose answer must have `words` words at least.
    fn view(&self, from: &[u8; 20], calldata: &[u8], words: usize) -> Result<Vec<u8>, String> {
        let request =
            json!({"from": data(from), "to": data(&self.address), "data": data(calldata)});
        let out = call(self.rpc, "eth_call", &json!([request, "latest"]))?;
        out.as_str()
            .and_then(|s| parse_hex(s).ok())
            .filter(|b| b.len() >= 32 * words)
            .ok_or_else(|| {
                format!(
                    "{} does not answer as file storage does",
                    data(&self.address)
                )
            })
    }

    fn status(&self, owner: &[u8; 20], id: &Hash) -> Result<Status, String> {
        let out = self.view(owner, &encode(STATUS, &[account(owner), *id]), 8)?;
        let length = word(&out, 1);
        Ok(Status {
            state: word(&out, 0),
            length: u64::try_from(length).unwrap_or(u64::MAX),
            chunks: u16::try_from(word(&out, 2)).unwrap_or(0),
            received: out[96..128].try_into().expect("32 bytes"),
            ends_at: word(&out, 5),
        })
    }

    /// Chunk `index` of the file `id`.
    fn read(&self, id: &Hash, index: u16) -> Result<Vec<u8>, String> {
        let out = self.view(&[0; 20], &encode(READ, &[*id, number(index.into())]), 2)?;
        let len = usize::try_from(word(&out, 1)).unwrap_or(usize::MAX);
        out[64..]
            .get(..len)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| format!("chunk {index}: cut short"))
    }
}

/// The low half of word `i`: no number the contract answers is longer.
fn word(out: &[u8], i: usize) -> u128 {
    u128::from_be_bytes(out[32 * i + 16..32 * (i + 1)].try_into().expect("16 bytes"))
}

/// What to store, for whom and how.
pub struct Upload<'a> {
    /// A node's JSON-RPC address.
    pub rpc: &'a str,
    /// The `FileStorage` proxy.
    pub storage: [u8; 20],
    /// The key of the owner, who pays.
    pub key: &'a SigningKey,
    /// The file.
    pub content: &'a [u8],
    /// Periods of 30 days to pay for.
    pub periods: u32,
    /// Whether the owner's budget renews the file.
    pub auto_renew: bool,
    /// Chunks under way at a time.
    pub window: usize,
    /// When to give up.
    pub deadline: Instant,
    /// See [`STALL`].
    pub stall: Duration,
}

/// A chunk's transaction under way.
struct Sent {
    index: u16,
    hash: String,
}

impl Upload<'_> {
    fn storage(&self) -> Storage<'_> {
        Storage {
            rpc: self.rpc,
            address: self.storage,
        }
    }

    fn nonce(&self, at: &str) -> Result<u64, String> {
        let params = json!([data(&address(self.key)), at]);
        quantity(&call(self.rpc, "eth_getTransactionCount", &params)?)
    }

    fn price(&self) -> Result<u128, String> {
        quantity(&call(self.rpc, "eth_gasPrice", &json!([]))?).map(u128::from)
    }

    fn submit(&self, raw: &[u8]) -> Result<String, String> {
        call(self.rpc, "eth_sendRawTransaction", &json!([data(raw)]))
            .map(|hash| hash.as_str().unwrap_or_default().to_owned())
    }

    /// What to offer after `price` had no effect: a tenth more at least, or
    /// the pool takes no transaction in another's place (spec 14 §2).
    fn raised(&self, price: u128) -> Result<u128, String> {
        Ok(self.price()?.max(price * 11 / 10 + 1))
    }

    /// Sends one call and waits until it ran, offering more while it does
    /// not. It returns too when the account's nonce turns out to be used, by
    /// what an earlier run sent through a node that was ahead of this one:
    /// the caller looks at the file again.
    fn send(&self, chain: u64, what: &str, value: u128, calldata: &[u8]) -> Result<(), String> {
        self.settle()?;
        let nonce = self.nonce("latest")?;
        let mut price = self.price()?;
        let mut hashes = Vec::new();
        loop {
            let to = self.storage;
            let raw = legacy_tx(self.key, chain, nonce, price, CALL_GAS, to, value, calldata);
            match self.submit(&raw) {
                Ok(hash) => hashes.push(hash),
                Err(e) if e.contains(UNDERPRICED) => {}
                Err(e) if e.contains("nonce too low") && hashes.is_empty() => {
                    return self.pause(what);
                }
                Err(e) if e.contains("nonce too low") => {}
                Err(e) => return Err(format!("{what}: {e}")),
            }
            let sent = Instant::now();
            while sent.elapsed() < self.stall {
                for hash in &hashes {
                    let receipt = call(self.rpc, "eth_getTransactionReceipt", &json!([hash]))?;
                    match receipt["status"].as_str() {
                        Some("0x1") => return Ok(()),
                        Some(_) => return Err(format!("{what} {hash} failed")),
                        None => {}
                    }
                }
                self.pause(what)?;
            }
            price = self.raised(price)?;
        }
    }

    /// Waits for what the account has in the node's pool that can run, such
    /// as what an earlier run of the command sent, as long as it runs: what
    /// stays is replaced.
    fn settle(&self) -> Result<(), String> {
        let (mut nonce, mut moved) = (self.nonce("latest")?, Instant::now());
        while moved.elapsed() < self.stall && self.nonce("pending")? > nonce {
            self.pause("the account's earlier transactions")?;
            let now = self.nonce("latest")?;
            if now > nonce {
                (nonce, moved) = (now, Instant::now());
            }
        }
        Ok(())
    }

    fn pause(&self, what: &str) -> Result<(), String> {
        if Instant::now() >= self.deadline {
            return Err(format!(
                "still waiting for {what} at the timeout; the same command goes on from here"
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
        Ok(())
    }

    /// Stores the file; what it did, in a few lines.
    ///
    /// # Errors
    /// A message naming the first problem. What reached the chain stays
    /// there, and the next run goes on from it.
    ///
    /// # Panics
    /// Never: a file of a length that was checked has a root.
    pub fn run(&self) -> Result<String, String> {
        check_length(self.content.len() as u64)?;
        let leaves = files::leaves(self.content, &keccak256);
        let root = files::root(&leaves, &keccak256).expect("a length that was checked");
        let length = self.content.len() as u64;
        let id = files::file_id(length, &root, &keccak256);
        let (storage, owner) = (self.storage(), address(self.key));
        let chain = quantity(&call(self.rpc, "eth_chainId", &json!([]))?)?;
        self.settle()?;
        let mut sent = 0;
        let ends_at = loop {
            let status = storage.status(&owner, &id)?;
            let block = call(self.rpc, "eth_getBlockByNumber", &json!(["latest", false]))?;
            let now = quantity(&block["timestamp"])?;
            match status.state {
                0 => self.request(chain, &id, &root)?,
                1 if status.ends_at > now.into() => {
                    sent += self.chunks(chain, &id, &leaves)?;
                    let confirm = encode(CONFIRM, &[account(&owner), id]);
                    self.send(chain, "the confirmation", 0, &confirm)?;
                }
                2 => break status.ends_at,
                _ => {
                    return Err(format!(
                        "the time of {} is over: renew or remove it (spec 24 §5.5), then put it again",
                        data(&id)
                    ));
                }
            }
        };
        Ok(format!(
            "id       {}\nroot     {}\nlength   {length} bytes in {} chunks, {sent} of them sent now\nstored   until unix time {ends_at}",
            data(&id),
            data(&root),
            leaves.len(),
        ))
    }

    /// Asks for the file to be stored, and pays.
    fn request(&self, chain: u64, id: &Hash, root: &Hash) -> Result<(), String> {
        let (storage, owner) = (self.storage(), address(self.key));
        let length = self.content.len() as u128;
        let periods = number(self.periods.into());
        let ask = [account(&owner), number(length), *root, periods];
        let quote = storage.view(&owner, &encode(QUOTE, &ask), 7)?;
        if word(&quote, 6) == 0 {
            return Err(format!(
                "file storage has no room for {length} bytes: its capacity is used"
            ));
        }
        // The nonce makes it an id of its own: a file whose hold ended can be
        // requested again.
        let nonce = number(self.nonce("latest")?.into());
        let request = [
            keccak256(&[&b"orange file put"[..], id, &nonce].concat()),
            number(length),
            *root,
            periods,
            number(self.auto_renew.into()),
        ];
        let cost = word(&quote, 1) + word(&quote, 2);
        self.send(chain, "the request", cost, &encode(REQUEST, &request))
    }

    /// Sends the chunks the chain does not hold until it holds them all; how
    /// many transactions that took.
    fn chunks(&self, chain: u64, id: &Hash, leaves: &[Hash]) -> Result<usize, String> {
        let (storage, owner) = (self.storage(), address(self.key));
        let chunks: Vec<&[u8]> = self.content.chunks(CHUNK_LEN).collect();
        let sign = |index: u16, nonce: u64, price: u128| {
            let chunk = chunks[usize::from(index)];
            let proof = files::proof(leaves, index, &keccak256).expect("a chunk of the file");
            let (gas, input) = (put_gas(chunk.len()), put_call(id, index, chunk, &proof));
            let to = self.storage;
            legacy_tx(self.key, chain, nonce, price, gas, to, 0, &input)
        };
        // By nonce, and how often each chunk's transaction left it missing.
        let mut waiting: BTreeMap<u64, Sent> = BTreeMap::new();
        let mut failed: BTreeMap<u16, u32> = BTreeMap::new();
        let (mut price, mut total, mut moved) = (self.price()?, 0, Instant::now());
        loop {
            // The nonce first: what it has passed, the status then shows.
            let nonce = self.nonce("latest")?;
            let missing = storage.status(&owner, id)?.missing();
            if missing.is_empty() {
                return Ok(total);
            }
            let rest = waiting.split_off(&nonce);
            let ran = std::mem::replace(&mut waiting, rest);
            if !ran.is_empty() {
                moved = Instant::now();
            }
            for tx in ran.values().filter(|tx| missing.contains(&tx.index)) {
                let times = failed.entry(tx.index).or_default();
                *times += 1;
                if *times == ATTEMPTS {
                    return Err(format!(
                        "chunk {} is not stored after {ATTEMPTS} transactions, the last {}",
                        tx.index, tx.hash
                    ));
                }
            }
            if moved.elapsed() >= self.stall {
                price = self.raised(price)?;
                for (nonce, tx) in &mut waiting {
                    // Refused, it is one the pool has or has run by now.
                    if let Ok(hash) = self.submit(&sign(tx.index, *nonce, price)) {
                        tx.hash = hash;
                    }
                }
                moved = Instant::now();
            }
            let mut next = nonce + waiting.len() as u64;
            for index in missing {
                if waiting.len() >= self.window {
                    break;
                }
                if waiting.values().any(|tx| tx.index == index) {
                    continue;
                }
                let hash = match self.submit(&sign(index, next, price)) {
                    Ok(hash) => hash,
                    // Another has the nonce: it runs, or is replaced.
                    Err(e) if e.contains(UNDERPRICED) => String::new(),
                    // Uploads hold their share of the pool: wait for room.
                    Err(e) if e.contains("txpool is full") => break,
                    Err(e) => return Err(format!("chunk {index}: {e}")),
                };
                waiting.insert(next, Sent { index, hash });
                (next, total) = (next + 1, total + 1);
            }
            self.pause("the chunks")?;
        }
    }
}

/// Reads the file `id` from the contract at `storage` and checks it.
///
/// # Errors
/// If the chain does not hold the whole file, or what the node answers is
/// not the file of that id.
pub fn fetch(rpc: &str, storage: [u8; 20], id: &Hash) -> Result<Vec<u8>, String> {
    let storage = Storage {
        rpc,
        address: storage,
    };
    let status = storage.status(&[0; 20], id)?;
    if status.length == 0 {
        return Err(format!("nobody stores a file {}", data(id)));
    }
    let missing = status.missing().len();
    if missing != 0 {
        return Err(format!(
            "{} is not whole: {missing} of its {} chunks are not uploaded",
            data(id),
            status.chunks
        ));
    }
    let mut content = Vec::new();
    for index in 0..status.chunks {
        content.extend(storage.read(id, index)?);
    }
    if files::id_of(&content, &keccak256) != Some(*id) {
        return Err(format!(
            "{rpc} answered {} bytes that are not the file {}",
            content.len(),
            data(id)
        ));
    }
    Ok(content)
}

fn check_length(length: u64) -> Result<(), String> {
    if files::chunk_count(length).is_some() {
        return Ok(());
    }
    Err(format!(
        "a file has 1 to {MAX_FILE_LEN} bytes, not {length}; store more as several files"
    ))
}

fn path_argument(args: &[String], name: &str) -> Result<String, String> {
    arg(args, name).ok_or_else(|| format!("{name} is required"))
}

fn content_argument(args: &[String]) -> Result<Vec<u8>, String> {
    let path = path_argument(args, "--file")?;
    let fail = |e: std::io::Error| format!("{path}: {e}");
    let check = |length: u64| check_length(length).map_err(|e| format!("{path}: {e}"));
    // Its length first: what is too long is not read. And after, since a
    // file may grow meanwhile.
    check(std::fs::metadata(&path).map_err(fail)?.len())?;
    let content = std::fs::read(&path).map_err(fail)?;
    check(content.len() as u64)?;
    Ok(content)
}

fn hex_argument<const N: usize>(args: &[String], name: &str) -> Result<[u8; N], String> {
    parse_hex(&path_argument(args, name)?)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| format!("{name} must be {N} bytes of 0x hex"))
}

/// Writes `content` to `path`, which has either all of it or what it had.
fn write_whole(path: &str, content: &[u8]) -> Result<(), String> {
    let part = format!("{path}.part");
    std::fs::write(&part, content)
        .and_then(|()| std::fs::rename(&part, Path::new(path)))
        .map_err(|e| format!("{path}: {e}"))
}

/// Runs `orange file`; returns the report to print.
///
/// # Errors
/// A message naming the first problem.
///
/// # Panics
/// Never: a file of a length that was checked has an id.
pub fn run(args: &[String]) -> Result<String, String> {
    let rpc = arg(args, "--rpc");
    let rpc = rpc.as_deref().unwrap_or(DEFAULT_RPC);
    match args.get(2).map_or("", String::as_str) {
        "id" => {
            let content = content_argument(args)?;
            let id = files::id_of(&content, &keccak256).expect("a length that was checked");
            Ok(data(&id))
        }
        "put" => {
            if arg(args, "--key").is_some() {
                return Err("orange file takes the key from --key-file alone".to_owned());
            }
            let key = key_argument(args)?.ok_or("--key-file is required")?;
            let small = |name: &str, default: u64| -> Result<u32, String> {
                let n = parse_number(args, name)?.unwrap_or(default);
                u32::try_from(n)
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| format!("{name} must be 1 or more"))
            };
            Upload {
                rpc,
                storage: hex_argument(args, "--storage")?,
                key: &key,
                content: &content_argument(args)?,
                periods: small("--periods", 1)?,
                auto_renew: args.iter().any(|a| a == "--auto-renew"),
                window: small("--window", WINDOW)? as usize,
                deadline: Instant::now()
                    + Duration::from_secs(parse_number(args, "--timeout")?.unwrap_or(3_600)),
                stall: STALL,
            }
            .run()
        }
        "get" => {
            let id = hex_argument(args, "--id")?;
            let out = path_argument(args, "--out")?;
            let content = fetch(rpc, hex_argument(args, "--storage")?, &id)?;
            write_whole(&out, &content)?;
            Ok(format!(
                "{out}: {} bytes, the file {}",
                content.len(),
                data(&id)
            ))
        }
        _ => Err(crate::USAGE.to_owned()),
    }
}
