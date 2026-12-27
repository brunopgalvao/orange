//! Reproduces another EVM chain's blocks on an in-process orange chain and
//! prints what each transaction did there.
//!
//! Standard input holds one JSON object per line: first the genesis,
//! `{"chainId", "time", "alloc": {"0x..": "<wei>"}}`, then one block a line,
//! in order, `{"number", "timestamp", "txs": [{"hash", "raw"}]}`. Every input
//! block becomes the orange block of the same number and timestamp with the
//! same signed transactions. Standard output gets one line per transaction.

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::time::Instant;

use k256::ecdsa::SigningKey;
use orange_abi::Encode;
use orange_abi::chain::{Allocation, GenesisParams, Receipt};
use orange_abi::codec::Seq;
use orange_abi::types::Genesis;
use orange_host::Backend;
use orange_host::hash::keccak256;
use orange_node::{Node, NodeConfig, Sim, StoreConfig};
use serde_json::{Value, json};

type Failure = Box<dyn std::error::Error>;

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::from("0x"), |s, b| s + &format!("{b:02x}"))
}

fn unhex(s: &str) -> Result<Vec<u8>, Failure> {
    let s = s.trim_start_matches("0x");
    (0..s.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(s.get(i..i + 2).ok_or("odd hex")?, 16)?))
        .collect()
}

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, Failure> {
    v[key]
        .as_str()
        .ok_or_else(|| format!("{key}: not a string").into())
}

fn number(v: &Value, key: &str) -> Result<u64, Failure> {
    v[key]
        .as_u64()
        .ok_or_else(|| format!("{key}: not a number").into())
}

fn open(genesis: &Value, kernel: &[u8], dir: Option<PathBuf>) -> Result<Node, Failure> {
    let key = SigningKey::from_slice(&[7; 32])?;
    let time = number(genesis, "time")?;
    let mut allocations = Vec::new();
    for (address, wei) in genesis["alloc"].as_object().ok_or("alloc: not an object")? {
        allocations.push(Allocation {
            address: unhex(address)?
                .try_into()
                .map_err(|_| "alloc: not an address")?,
            balance: wei.as_str().ok_or("alloc: not a string")?.parse()?,
            ..Allocation::default()
        });
    }
    let params = GenesisParams {
        // The input's timestamps set the pace; a slot only has to be shorter.
        slot_ms: 1,
        max_txs: 1024,
        allocations: Seq(allocations),
        genesis_time: time,
        ..GenesisParams::default()
    };
    let genesis = Genesis {
        chain_id: number(genesis, "chainId")?,
        fee_schedule: vec![],
        modules: Seq(vec![]),
        params: params.to_bytes(),
        validators: Sim::validator_set(std::slice::from_ref(&key)).to_bytes(),
    };
    let module = orange_recompile::recompile(
        &orange_recompile::Input::load(kernel).map_err(|e| format!("kernel: {e:?}"))?,
        &orange_recompile::Options::default(),
    )
    .map_err(|e| format!("kernel: {e:?}"))?;
    let mut node = Node::open(
        &module,
        &genesis,
        NodeConfig {
            now_ms: time * 1000,
            key: Some(key),
            store: dir.map_or(StoreConfig::Memory, StoreConfig::Disk),
            ..NodeConfig::default()
        },
    )?;
    // As `orange node` runs; the interpreter only with ORANGE_MIRROR_INTERPRET.
    if std::env::var_os("ORANGE_MIRROR_INTERPRET").is_none() {
        node.set_backend(Backend::Native);
    }
    node.start(None)?;
    Ok(node)
}

fn report(number: u64, hash: &str, micros: u128, receipt: Option<&Receipt>) -> Value {
    let Some(r) = receipt else {
        return json!({"block": number, "hash": hash, "ran": false});
    };
    let logs: Vec<Value> = r
        .logs
        .0
        .iter()
        .map(|l| {
            json!({
                "address": hex(&l.address),
                "topics": l.topics.0.iter().map(|t| hex(t)).collect::<Vec<_>>(),
                "data": hex(&l.data),
            })
        })
        .collect();
    json!({
        "block": number, "hash": hash, "ran": r.gas_used > 0, "status": r.status,
        "gasUsed": r.gas_used, "contract": r.contract.as_ref().map(|c| hex(c)),
        "logs": logs, "blockMicros": micros,
    })
}

fn run() -> Result<(), Failure> {
    let mut args = std::env::args().skip(1);
    let kernel = std::fs::read(
        args.next()
            .ok_or("usage: orange-mirror <kernel.elf> [data-dir]")?,
    )?;
    let mut lines = std::io::stdin().lock().lines();
    let genesis: Value = serde_json::from_str(&lines.next().ok_or("no genesis line")??)?;
    let mut node = open(&genesis, &kernel, args.next().map(PathBuf::from))?;
    let mut out = std::io::stdout().lock();
    for line in lines {
        let block: Value = serde_json::from_str(&line?)?;
        let height = number(&block, "number")?;
        let mut raws = Vec::new();
        let mut hashes = Vec::new();
        for tx in block["txs"].as_array().ok_or("txs: not a list")? {
            let raw = unhex(text(tx, "raw")?)?;
            let hash = keccak256(&raw);
            if hex(&hash) != text(tx, "hash")? {
                return Err(format!(
                    "block {height}: {} is not the hash of its bytes",
                    tx["hash"]
                )
                .into());
            }
            raws.push(raw);
            hashes.push(hash);
        }
        let started = Instant::now();
        node.mirror(number(&block, "timestamp")? * 1000, raws)?;
        let micros = started.elapsed().as_micros();
        let head = node.block_number()?;
        if head != height {
            return Err(format!("orange is at block {head}, the input at {height}").into());
        }
        for hash in &hashes {
            let receipt = node.receipt(hash)?;
            writeln!(
                out,
                "{}",
                report(height, &hex(hash), micros, receipt.as_ref())
            )?;
        }
        out.flush()?;
    }
    writeln!(
        out,
        "{}",
        json!({"head": node.block_number()?, "stateRoot": hex(&node.state_root())})
    )?;
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("orange-mirror: {e}");
        std::process::exit(1);
    }
}
