//! `orange file`: puts a file in the chain's file storage and gets it back
//! (spec 24 §5.13).
//!
//! ```text
//! orange file id  --file <path>
//! orange file put --file <path> --storage <address> --key-file <path> [--rpc 127.0.0.1:8545]
//!               [--periods 1] [--auto-renew] [--window 32] [--timeout <s>]
//! orange file get --id <0x file id> --storage <address> --out <path> [--rpc 127.0.0.1:8545]
//! orange file renew   --id <0x file id> --days <n> --storage <address> --key-file <path>
//! orange file remove  --id <0x file id> --storage <address> --key-file <path>
//! orange file release --id <0x file id> --owner <address> --storage <address> --key-file <path>
//! ```
//!
//! An operator's `deploy` and `check` are in [`crate::file_setup`]. Every
//! command waits until `--timeout` for a node that answered before and went
//! away, and goes on when it is back.
//!
//! `put`, `renew`, `remove` and `release` take `--chain-id` too, and then
//! send nothing to another chain. Without it they sign for the chain the
//! node names, so use it with a node that is not yours.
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
//!
//! `renew` pays, at the price of the day, for as many periods of 30 days as
//! it takes for the account's file to stay `--days` from now, and for none
//! if it does already. `remove` gives the account's file up, and `release`
//! clears somebody's hold whose time is over; both pay the deposit to the
//! account.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use k256::ecdsa::SigningKey;
use orange_abi::files::{self, CHUNK_LEN, MAX_FILE_LEN};
use orange_abi::types::Hash;
use orange_host::hash::keccak256;
use orange_rpc::methods::{data, parse_hex};
use serde_json::json;

use crate::client::{Account, Node, STALL, Tx, UNDERPRICED, USED};
use crate::govern::deadline;
use crate::{DEFAULT_RPC, arg, key_argument, parse_number};

/// The selector of `FileStorage.put`, which the bulk lane goes by.
pub const PUT: [u8; 4] = [0xbc, 0x0f, 0xf2, 0xf6];
const REQUEST: [u8; 4] = [0xcb, 0x67, 0x48, 0x95];
const CONFIRM: [u8; 4] = [0xce, 0x15, 0x76, 0x08];
const QUOTE: [u8; 4] = [0x25, 0x3b, 0xdc, 0xda];
const STATUS: [u8; 4] = [0xd6, 0xd7, 0x6e, 0xd5];
const READ: [u8; 4] = [0x7b, 0x93, 0x8e, 0xcb];

const RENEW: [u8; 4] = [0x07, 0xb9, 0x0f, 0x98];
const REMOVE: [u8; 4] = [0x95, 0xbc, 0x26, 0x73];
const RELEASE: [u8; 4] = [0xd7, 0xc2, 0xee, 0xc7];
pub(crate) const PRICE: [u8; 4] = [0xa0, 0x35, 0xb1, 0xfe];

/// Gas limit of a request, a confirmation and a renewal (spec 24 §5.11).
const CALL_GAS: u64 = 500_000;

/// Gas limit of a removal and of a release: of 256 chunks it takes
/// 1 596 201 (spec 24 §5.11).
const DROP_GAS: u64 = 2_500_000;

/// Seconds of a period, the least time to buy, and of the grace after a
/// file's end (spec 24 §5.1).
const PERIOD: u128 = 30 * 86_400;
const GRACE: u128 = 7 * 86_400;

/// The most days `renew` buys up to: with whole periods, more could pass
/// the 365 days that can be paid ahead.
const MAX_DAYS: u64 = 335;

/// Chunks sent and not yet run, unless `--window` says otherwise: a pool
/// takes 43 full ones of one account (spec 14 §4).
pub const WINDOW: u64 = 32;

/// How often a chunk's transaction may run and leave the chunk missing.
const ATTEMPTS: u32 = 3;

/// The gas limit of the `put` of a chunk of `len` bytes: 2 750 000 for a
/// full one (spec 24 §5.11). The limits count against the lane's gas, so a
/// short chunk must not claim that of a full one.
#[must_use]
pub fn put_gas(len: usize) -> u64 {
    250_000 + 2_500_000 * len as u64 / CHUNK_LEN as u64
}

pub(crate) fn number(v: u128) -> [u8; 32] {
    let mut word = [0; 32];
    word[16..].copy_from_slice(&v.to_be_bytes());
    word
}

pub(crate) fn padded(a: &[u8; 20]) -> [u8; 32] {
    let mut word = [0; 32];
    word[12..].copy_from_slice(a);
    word
}

pub(crate) fn encode(selector: [u8; 4], words: &[[u8; 32]]) -> Vec<u8> {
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
    node: &'a Node<'a>,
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
        let out = self.node.call("eth_call", &json!([request, "latest"]))?;
        out.as_str()
            .and_then(|s| parse_hex(s).ok())
            .filter(|b| b.len() >= 32 * words)
            .ok_or_else(|| self.stranger())
    }

    fn stranger(&self) -> String {
        let at = data(&self.address);
        format!("{at} does not answer as file storage does")
    }

    fn status(&self, owner: &[u8; 20], id: &Hash) -> Result<Status, String> {
        let out = self.view(owner, &encode(STATUS, &[padded(owner), *id]), 8)?;
        let length = u64::try_from(word(&out, 1)).unwrap_or(u64::MAX);
        let chunks = files::chunk_count(length).unwrap_or(0);
        if (length != 0 && chunks == 0) || word(&out, 2) != chunks.into() {
            return Err(self.stranger());
        }
        Ok(Status {
            state: word(&out, 0),
            length,
            chunks,
            received: out[96..128].try_into().expect("32 bytes"),
            ends_at: word(&out, 5),
        })
    }

    /// Sends one call of `account` and waits until it ran; `false` if what it
    /// was meant to do may have been done by another: see [`Account::send`].
    fn send(
        &self,
        account: &Account<'_>,
        what: &str,
        value: u128,
        input: &[u8],
        seen: u64,
    ) -> Result<bool, String> {
        let tx = Tx {
            to: Some(self.address),
            value,
            gas: if input[..4] == REMOVE || input[..4] == RELEASE {
                DROP_GAS
            } else {
                CALL_GAS
            },
            input,
        };
        Ok(account.send(what, &tx, seen)?.is_some())
    }

    /// Buys `periods` more for the account's file `id`, whose hold was read
    /// after the account's nonce was `nonce`.
    fn renew(
        &self,
        account: &Account<'_>,
        id: &Hash,
        periods: u128,
        nonce: u64,
    ) -> Result<bool, String> {
        let owner = account.address();
        let price = word(&self.view(&owner, &encode(PRICE, &[]), 3)?, 0);
        let billed = self.status(&owner, id)?.length.next_multiple_of(4_096);
        let rent = (u128::from(billed) * PERIOD)
            .checked_mul(periods)
            .and_then(|time| time.checked_mul(price))
            .ok_or_else(|| self.stranger())?;
        // Its own for each renewal: the account's nonce tells them apart, and
        // makes two commands that found the same hold ask for the same one,
        // which the contract sells once.
        let word = number(nonce.into());
        let request = keccak256(&[&b"orange file renew"[..], id, &word].concat());
        let input = encode(RENEW, &[request, padded(&owner), *id, number(periods)]);
        self.send(account, "the renewal", rent, &input, nonce)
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
pub(crate) fn word(out: &[u8], i: usize) -> u128 {
    u128::from_be_bytes(out[32 * i + 16..32 * (i + 1)].try_into().expect("16 bytes"))
}

/// What to store, for whom and how.
pub struct Upload<'a> {
    /// A node's JSON-RPC address.
    pub rpc: &'a str,
    /// The `FileStorage` proxy.
    pub storage: [u8; 20],
    /// The chain it has to be, if given.
    pub chain: Option<u64>,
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
        let node = Node::new(self.rpc, self.deadline);
        let account = Account::open(&node, self.key, self.chain, self.stall)?;
        let owner = account.address();
        let storage = Storage {
            node: &node,
            address: self.storage,
        };
        account.settle()?;
        let mut sent = 0;
        let (mut requested, mut confirmed) = (false, false);
        let ends_at = loop {
            let seen = account.nonce("latest")?;
            let status = storage.status(&owner, &id)?;
            // Nothing that ran is paid for again because it does not show.
            if (status.state == 0 && requested) || (status.state == 1 && confirmed) {
                return Err(format!(
                    "the transactions for {} ran, but the node does not show what they did",
                    data(&id)
                ));
            }
            if status.state != 0 && status.length != length {
                return Err(storage.stranger());
            }
            match status.state {
                0 => requested = self.request(&account, &storage, &id, &root, seen)?,
                1 if status.ends_at > node.time()?.into() => {
                    sent += self.chunks(&account, &storage, &id, &leaves)?;
                    let confirm = encode(CONFIRM, &[padded(&owner), id]);
                    let seen = account.nonce("latest")?;
                    confirmed = storage.send(&account, "the confirmation", 0, &confirm, seen)?;
                }
                2 => break status.ends_at,
                _ => {
                    return Err(format!(
                        "the time of {} is over: `orange file renew` keeps it if it was stored, and after `orange file remove` it can be put again (spec 24 §5.5)",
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
    fn request(
        &self,
        account: &Account<'_>,
        storage: &Storage<'_>,
        id: &Hash,
        root: &Hash,
        seen: u64,
    ) -> Result<bool, String> {
        let owner = account.address();
        let length = self.content.len() as u128;
        let periods = number(self.periods.into());
        let ask = [padded(&owner), number(length), *root, periods];
        let quote = storage.view(&owner, &encode(QUOTE, &ask), 7)?;
        if word(&quote, 6) == 0 {
            return Err(format!(
                "file storage has no room for {length} bytes: its capacity is used"
            ));
        }
        // The nonce makes it an id of its own: a file whose hold ended can be
        // requested again.
        let nonce = number(seen.into());
        let request = [
            keccak256(&[&b"orange file put"[..], id, &nonce].concat()),
            number(length),
            *root,
            periods,
            number(self.auto_renew.into()),
        ];
        let cost = word(&quote, 1)
            .checked_add(word(&quote, 2))
            .ok_or_else(|| storage.stranger())?;
        storage.send(
            account,
            "the request",
            cost,
            &encode(REQUEST, &request),
            seen,
        )
    }

    /// Sends the chunks the chain does not hold until it holds them all; how
    /// many transactions that took.
    fn chunks(
        &self,
        account: &Account<'_>,
        storage: &Storage<'_>,
        id: &Hash,
        leaves: &[Hash],
    ) -> Result<usize, String> {
        let owner = account.address();
        let chunks: Vec<&[u8]> = self.content.chunks(CHUNK_LEN).collect();
        let sign = |index: u16, nonce: u64, price: u128| {
            let chunk = chunks[usize::from(index)];
            let proof = files::proof(leaves, index, &keccak256).expect("a chunk of the file");
            let tx = Tx {
                to: Some(storage.address),
                value: 0,
                gas: put_gas(chunk.len()),
                input: &put_call(id, index, chunk, &proof),
            };
            account.sign(nonce, price, &tx)
        };
        // By nonce, and how often each chunk's transaction left it missing.
        let mut waiting: BTreeMap<u64, Sent> = BTreeMap::new();
        let mut failed: BTreeMap<u16, u32> = BTreeMap::new();
        let (mut price, mut total, mut moved) = (account.price()?, 0, Instant::now());
        loop {
            // The nonce first: what it has passed, the status then shows.
            let nonce = account.nonce("latest")?;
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
                price = account.raised(price)?;
                for (nonce, tx) in &mut waiting {
                    // Refused, it is one the pool has or has run by now.
                    if let Ok(hash) = account.submit(&sign(tx.index, *nonce, price)) {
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
                let hash = match account.submit(&sign(index, next, price)) {
                    Ok(hash) => hash,
                    // Another has the nonce: it runs, or is replaced.
                    Err(e) if e.contains(UNDERPRICED) => String::new(),
                    // Uploads hold their share of the pool: wait for room.
                    Err(e) if e.contains("txpool is full") => break,
                    // The node has moved on meanwhile: look again.
                    Err(e) if e.contains(USED) => break,
                    Err(e) => return Err(format!("chunk {index}: {e}")),
                };
                waiting.insert(next, Sent { index, hash });
                (next, total) = (next + 1, total + 1);
            }
            account.node.pause("the chunks")?;
        }
    }
}

/// Reads the file `id` from the contract at `storage` and checks it.
///
/// # Errors
/// If the chain does not hold the whole file, or what the node answers is
/// not the file of that id.
pub fn fetch(node: &Node<'_>, storage: [u8; 20], id: &Hash) -> Result<Vec<u8>, String> {
    let storage = Storage {
        node,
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
            "{} answered {} bytes that are not the file {}",
            node.rpc(),
            content.len(),
            data(id)
        ));
    }
    Ok(content)
}

/// Runs `orange file renew`, `remove` or `release`: one call for one hold,
/// sent only if there is something left for it to do.
fn change(args: &[String]) -> Result<String, String> {
    let act = args[2].as_str();
    let id: Hash = hex_argument(args, "--id")?;
    let address = hex_argument(args, "--storage")?;
    let days = match (act, parse_number(args, "--days")?) {
        ("renew", None) => return Err("--days is required".to_owned()),
        ("renew", Some(n)) if !(1..=MAX_DAYS).contains(&n) => {
            return Err(format!("--days must be 1 to {MAX_DAYS}"));
        }
        (_, days) => days.unwrap_or(0),
    };
    let owner: Option<[u8; 20]> = match act {
        "release" => Some(hex_argument(args, "--owner")?),
        _ => None,
    };
    if arg(args, "--key").is_some() {
        return Err("orange file takes the key from --key-file alone".to_owned());
    }
    let key = key_argument(args)?.ok_or("--key-file is required")?;
    let rpc = arg(args, "--rpc");
    let node = Node::new(
        rpc.as_deref().unwrap_or(DEFAULT_RPC),
        deadline(args, 3_600)?,
    );
    let account = Account::open(&node, &key, parse_number(args, "--chain-id")?, STALL)?;
    let owner = owner.unwrap_or_else(|| account.address());
    let storage = Storage {
        node: &node,
        address,
    };
    let name = data(&id);
    let mut sent = false;
    // Of `renew`: until when, by the clock as it was first read, or a period
    // more would be due for the seconds the first one takes to be bought.
    let mut until = None;
    account.settle()?;
    loop {
        let nonce = account.nonce("latest")?;
        let hold = storage.status(&owner, &id)?;
        let now = u128::from(node.time()?);
        if hold.state == 0 {
            return match (act, sent) {
                ("renew", _) => Err(format!("{} has no hold on {name}", data(&owner))),
                (_, true) => Ok(format!("{name} is no longer held by {}", data(&owner))),
                (_, false) => Ok(format!(
                    "{} has no hold on {name}: nothing was sent",
                    data(&owner)
                )),
            };
        }
        let end = *until.get_or_insert(now + u128::from(days) * 86_400);
        if sent && !(act == "renew" && hold.ends_at >= end) {
            return Err(format!(
                "the transaction to {act} {name} ran, but the node does not show what it did"
            ));
        }
        sent = match act {
            "renew" => {
                if hold.state == 1 {
                    return Err(format!("{name} is not stored yet: `orange file put` it"));
                }
                if hold.ends_at >= end {
                    let how = if sent { "renewed" } else { "nothing was sent" };
                    return Ok(format!(
                        "{name} is stored until unix time {}: {how}",
                        hold.ends_at
                    ));
                }
                storage.renew(&account, &id, (end - hold.ends_at).div_ceil(PERIOD), nonce)?
            }
            "remove" => storage.send(&account, "the removal", 0, &encode(REMOVE, &[id]), nonce)?,
            _ => {
                let grace = if hold.state == 1 { 0 } else { GRACE };
                let from = hold.ends_at.saturating_add(grace);
                if now < from {
                    return Err(format!(
                        "{name} can be released from unix time {from}, and it is {now}"
                    ));
                }
                let input = encode(RELEASE, &[padded(&owner), id]);
                storage.send(&account, "the release", 0, &input, nonce)?
            }
        };
    }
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
                chain: parse_number(args, "--chain-id")?,
                key: &key,
                content: &content_argument(args)?,
                periods: small("--periods", 1)?,
                auto_renew: args.iter().any(|a| a == "--auto-renew"),
                window: small("--window", WINDOW)? as usize,
                deadline: deadline(args, 3_600)?,
                stall: STALL,
            }
            .run()
        }
        "get" => {
            let id = hex_argument(args, "--id")?;
            let out = path_argument(args, "--out")?;
            let node = Node::new(rpc, deadline(args, 3_600)?);
            let content = fetch(&node, hex_argument(args, "--storage")?, &id)?;
            write_whole(&out, &content)?;
            Ok(format!(
                "{out}: {} bytes, the file {}",
                content.len(),
                data(&id)
            ))
        }
        "renew" | "remove" | "release" => change(args),
        "deploy" => crate::file_setup::deploy(args),
        "check" => crate::file_setup::check(args),
        _ => Err(crate::USAGE.to_owned()),
    }
}
