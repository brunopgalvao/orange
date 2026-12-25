//! Load and measures for a network with file storage: a stream of uploads
//! that keeps the lane as full as asked, transfers whose way into a block is
//! timed, and the blocks that came of it.

#![allow(dead_code)]

use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use k256::ecdsa::SigningKey;
use orange_cli::client::{address, quantity};
use orange_cli::file::put_gas;
use orange_rpc::methods::data;
use serde_json::{Value, json};

use super::files_net::*;

/// How many uploads are kept on their way.
#[derive(Clone, Copy, PartialEq)]
pub enum Pace {
    /// So many wait at any time.
    Backlog(u64),
    /// So many more with every block.
    PerBlock(u64),
}

/// Files whose space is paid for and whose chunks are still to come.
pub struct Uploads {
    pub owners: Vec<SigningKey>,
    pub blobs: Vec<Blob>,
    /// By owner: the file and chunk to send next.
    queues: Vec<VecDeque<(usize, u16)>>,
}

impl Uploads {
    /// `each` files of `len` bytes for each of the accounts, requested.
    /// `seed` tells the files from those of another call.
    pub fn request(
        net: &Net,
        owners: &[SigningKey],
        each: usize,
        len: usize,
        seed: u64,
    ) -> Uploads {
        let mut blobs = Vec::new();
        let mut queues = vec![VecDeque::new(); owners.len()];
        let mut hashes = Vec::new();
        for n in 0..each {
            for (i, owner) in owners.iter().enumerate() {
                let blob = Blob::new(content(
                    (seed << 32) + (n * owners.len() + i) as u64 + 1,
                    len,
                ));
                let call = blob.request(1, false);
                let raw = net.sign(owner, Some(net.storage), blob.cost(1), 400_000, 5, &call);
                hashes.push(net.submit(0, &raw).unwrap());
                queues[i].extend((0..blob.chunks()).map(|c| (blobs.len(), c)));
                blobs.push(blob);
            }
        }
        for hash in hashes {
            assert_eq!(net.receipt(0, &hash)["status"], "0x1", "a request");
        }
        net.level(0);
        Uploads {
            owners: owners.to_vec(),
            blobs,
            queues,
        }
    }

    pub fn left(&self) -> usize {
        self.queues.iter().map(VecDeque::len).sum()
    }

    /// The next `put` of the owner with the most left, signed, with the
    /// owner's place; none if all are sent.
    pub fn next(&mut self, net: &Net, gwei: u128) -> Option<(usize, Vec<u8>)> {
        let i = (0..self.queues.len()).max_by_key(|i| self.queues[*i].len())?;
        let (blob, index) = self.queues[i].pop_front()?;
        let blob = &self.blobs[blob];
        let len = (blob.bytes.len() - usize::from(index) * 65_536).min(65_536);
        let raw = net.sign(
            &self.owners[i],
            Some(net.storage),
            0,
            put_gas(len),
            gwei,
            &blob.put(index),
        );
        Some((i, raw))
    }

    /// Sends uploads at `pace` until `stop` or none is left; how many.
    pub fn stream(&mut self, net: &Net, pace: Pace, stop: &AtomicBool) -> u64 {
        let nonce = |owner: &SigningKey| {
            let params = json!([data(&address(owner)), "latest"]);
            net.call(0, "eth_getTransactionCount", params)
                .and_then(|n| quantity(&n))
        };
        let first: u64 = self.owners.iter().map(|o| nonce(o).unwrap()).sum();
        let (mut sent, mut seen) = (0, net.height(0));
        while !stop.load(Ordering::Relaxed) && self.left() > 0 {
            let room = match pace {
                Pace::Backlog(n) => {
                    let ran = self.owners.iter().map(&nonce).sum::<Result<u64, _>>();
                    ran.map_or(0, |ran| n.saturating_sub(sent - (ran - first)))
                }
                Pace::PerBlock(n) => {
                    let height = net.height(0);
                    let blocks = height.saturating_sub(seen);
                    seen = height.max(seen);
                    n * blocks
                }
            };
            for _ in 0..room {
                let Some((_, raw)) = self.next(net, 4) else {
                    break;
                };
                let node = usize::try_from(sent).unwrap() % net.count();
                let to = |i: usize| net.submit(i % net.count(), &raw);
                to(node).or_else(|_| to(node + 1)).unwrap();
                sent += 1;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        sent
    }

    /// Confirms every file, whose chunks must all be there.
    pub fn confirm(&self, net: &Net) {
        let mut hashes = Vec::new();
        for (n, blob) in self.blobs.iter().enumerate() {
            let owner = &self.owners[n % self.owners.len()];
            let call = confirm_call(address(owner), blob.id);
            let raw = net.sign(owner, Some(net.storage), 0, 500_000, 3, &call);
            hashes.push(net.submit(0, &raw).unwrap());
        }
        for hash in hashes {
            assert_eq!(net.receipt(0, &hash)["status"], "0x1", "a confirmation");
        }
    }
}

pub fn confirm_call(owner: [u8; 20], id: Word) -> Vec<u8> {
    abi("confirm(address,bytes32)", &[addr(owner), id])
}

/// What one block carried.
#[derive(Debug, Clone, Default)]
pub struct Block {
    pub height: u64,
    pub transactions: usize,
    pub puts: usize,
    pub put_bytes: u64,
    /// Lane transactions the block lists with no gas used: refused.
    pub refused: usize,
    pub gas: u64,
    pub base_fee: u64,
}

/// The blocks from `from` to `to` as node `i` shows them.
pub fn blocks(net: &Net, i: usize, from: u64, to: u64) -> Vec<Block> {
    let storage = data(&net.storage);
    (from..=to)
        .map(|height| {
            let at = json!([format!("{height:#x}"), true]);
            let b = net.call(i, "eth_getBlockByNumber", at).unwrap();
            let q = |v: &Value| quantity(v).unwrap();
            let mut block = Block {
                height,
                gas: q(&b["gasUsed"]),
                base_fee: q(&b["baseFeePerGas"]),
                ..Block::default()
            };
            for tx in b["transactions"].as_array().unwrap() {
                block.transactions += 1;
                let input = tx["input"].as_str().unwrap();
                if tx["to"].as_str() == Some(&storage) && input.starts_with(PUT) {
                    block.puts += 1;
                    block.put_bytes += match &tx["inputLength"] {
                        Value::Null => input.len() as u64 / 2 - 1,
                        length => q(length),
                    };
                }
            }
            block
        })
        .collect()
}

/// Times in milliseconds, or any numbers.
pub struct Sample(Vec<f64>);

impl Sample {
    pub fn new(mut values: Vec<f64>) -> Sample {
        values.sort_by(f64::total_cmp);
        Sample(values)
    }

    pub fn at(&self, share: f64) -> f64 {
        if self.0.is_empty() {
            return f64::NAN;
        }
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let i = ((self.0.len() - 1) as f64 * share).round() as usize;
        self.0[i]
    }
}

impl std::fmt::Display for Sample {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "p50 {:.0} p90 {:.0} p99 {:.0} max {:.0} (n {})",
            self.at(0.5),
            self.at(0.9),
            self.at(0.99),
            self.at(1.0),
            self.0.len()
        )
    }
}

/// What a measured stretch of the chain showed.
pub struct Measured {
    pub from: u64,
    pub to: u64,
    /// Between one block and the next, as node 0 executed them.
    pub intervals: Sample,
    /// From sending a transfer to its receipt on the node it was sent to.
    pub latency: Sample,
    /// Blocks from the head when it was sent to its own.
    pub waited: Vec<u64>,
}

/// Times blocks on node 0, and transfers of `sender` sent one after another
/// through node 1, until `stop`.
pub fn measure(net: &Net, sender: &SigningKey, stop: &AtomicBool) -> Measured {
    let done = AtomicBool::new(false);
    let head = AtomicU64::new(net.height(0));
    let from = head.load(Ordering::Relaxed) + 1;
    std::thread::scope(|scope| {
        let watch = scope.spawn(|| {
            let mut seen: BTreeMap<u64, Instant> = BTreeMap::new();
            while !done.load(Ordering::Relaxed) {
                if let Some(status) = net.status(0) {
                    head.store(status.head, Ordering::Relaxed);
                    seen.entry(status.head).or_insert_with(Instant::now);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            seen
        });
        let (mut latency, mut waited) = (Vec::new(), Vec::new());
        while !stop.load(Ordering::Relaxed) {
            let raw = net.sign(sender, Some([9; 20]), 1, 21_000, 3, &[]);
            let at = net.height(1);
            let sent = Instant::now();
            let hash = net.submit(1, &raw).unwrap();
            let receipt = loop {
                let r = net
                    .call(1, "eth_getTransactionReceipt", json!([hash]))
                    .unwrap();
                if !r.is_null() {
                    break r;
                }
                assert!(sent.elapsed().as_secs() < 60, "a transfer did not land");
                std::thread::sleep(Duration::from_millis(5));
            };
            latency.push(sent.elapsed().as_secs_f64() * 1e3);
            waited.push(quantity(&receipt["blockNumber"]).unwrap() - at);
            std::thread::sleep(Duration::from_millis(37));
        }
        done.store(true, Ordering::Relaxed);
        let seen: Vec<(u64, Instant)> = watch.join().unwrap().into_iter().collect();
        let intervals = seen
            .windows(2)
            .filter(|w| w[1].0 == w[0].0 + 1)
            .map(|w| (w[1].1 - w[0].1).as_secs_f64() * 1e3)
            .collect();
        Measured {
            from,
            to: seen.last().unwrap().0,
            intervals: Sample::new(intervals),
            latency: Sample::new(latency),
            waited,
        }
    })
}

impl Measured {
    /// Prints the stretch and what its blocks carried, and returns them.
    pub fn report(&self, net: &Net, what: &str) -> Vec<Block> {
        let blocks = blocks(net, 0, self.from, self.to);
        let n = blocks.len().max(1);
        let sum = |f: &dyn Fn(&Block) -> u64| blocks.iter().map(f).sum::<u64>();
        let soon = self.waited.iter().filter(|w| **w <= 1).count();
        println!("== {what}: blocks {} to {}", self.from, self.to);
        println!("   block interval ms  {}", self.intervals);
        println!("   transfer ms        {}", self.latency);
        println!(
            "   transfers in the next block: {soon} of {}, the longest wait {} blocks",
            self.waited.len(),
            self.waited.iter().max().unwrap_or(&0)
        );
        println!(
            "   a block: {:.1} uploads (most {}), {:.0} KiB of them, {:.1} other transactions, {:.1}M gas; base fee {} to {}",
            sum(&|b| b.puts as u64) as f64 / n as f64,
            blocks.iter().map(|b| b.puts).max().unwrap_or(0),
            sum(&|b| b.put_bytes) as f64 / 1024.0 / n as f64,
            sum(&|b| (b.transactions - b.puts) as u64) as f64 / n as f64,
            sum(&|b| b.gas) as f64 / 1e6 / n as f64,
            blocks.iter().map(|b| b.base_fee).min().unwrap_or(0),
            blocks.iter().map(|b| b.base_fee).max().unwrap_or(0),
        );
        println!(
            "   memory of the nodes MiB {:?}; load {}",
            net.memory(),
            load()
        );
        blocks
    }
}

/// The machine's load averages.
pub fn load() -> String {
    let out = std::process::Command::new("uptime").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.rsplit("load average")
        .next()
        .unwrap()
        .trim()
        .to_owned()
}

/// The bytes the files below `path` take on disk, by name of file.
pub fn disk(path: &Path) -> BTreeMap<String, u64> {
    use std::os::unix::fs::MetadataExt as _;
    let mut out = BTreeMap::new();
    let mut todo = vec![path.to_path_buf()];
    while let Some(dir) = todo.pop() {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() {
                todo.push(entry.path());
            } else {
                let name = entry
                    .path()
                    .strip_prefix(path)
                    .unwrap()
                    .display()
                    .to_string();
                out.insert(name, meta.blocks() * 512);
            }
        }
    }
    out
}

/// Runs `work` for `seconds` beside `measure`.
pub fn during<T: Send>(
    net: &Net,
    sender: &SigningKey,
    seconds: u64,
    work: impl FnOnce(&AtomicBool) -> T + Send,
) -> (Measured, T) {
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let work = scope.spawn(|| work(&stop));
        let timer = scope.spawn(|| {
            std::thread::sleep(Duration::from_secs(seconds));
            stop.store(true, Ordering::Relaxed);
        });
        let measured = measure(net, sender, &stop);
        timer.join().unwrap();
        (measured, work.join().unwrap())
    })
}
