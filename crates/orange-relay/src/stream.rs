//! The messages from one chain to the other that are not finished: found in
//! the source's logs, newest blocks first when the relayer starts, and kept
//! in few bytes each.

use std::collections::BTreeMap;

use orange_abi::types::Hash;
use orange_bridge::messages::{Message, sent_topic};
use orange_bridge::proof_block;
use serde_json::{Value, json};

use crate::chain::{Chain, Problem};
use crate::rpc::{RpcError, hex, quantity64, unhex, unhex_array};

/// Most messages remembered at a time.
pub const MAX_ENTRIES: usize = 100_000;
/// Most blocks one request reads (spec 20 §3.6).
const MAX_SPAN: u64 = 10_000;
/// Requests for logs in one round.
const REQUESTS: usize = 4;
/// Attempts at an old block whose logs the node refuses, and how long old
/// blocks are left alone after them.
const TRIES: u32 = 5;
const PAUSE_MS: u64 = 3_600_000;

/// What a message waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Its delivery.
    Deliver,
    /// Its timeout: the deadline passed without a delivery.
    TimeOut,
    /// Its confirmation.
    Confirm,
}

/// A message on its way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The source's block that logged it.
    pub block: u64,
    /// The destination's time from which it cannot be delivered.
    pub deadline: u64,
    /// The gas its sender asked for its callback.
    pub callback_gas: u32,
    /// Sent before this relayer began to follow the chain: looked at after
    /// the newer ones.
    pub old: bool,
    /// What it waits for.
    pub phase: Option<Phase>,
    /// When it was first seen to wait for that.
    pub since_ms: u64,
    /// When to look at it again.
    pub next_ms: u64,
    /// Attempts refused in a row.
    pub failures: u32,
    /// Transactions for it that reverted.
    pub paid: u32,
    /// Whether the last of them did, so that the next look tells whether
    /// another relayer was faster.
    pub raced: bool,
}

impl Entry {
    /// A message logged in `block`.
    #[must_use]
    pub fn new(block: u64, deadline: u64, callback_gas: u32) -> Entry {
        Entry {
            block,
            deadline,
            callback_gas,
            old: false,
            phase: None,
            since_ms: 0,
            next_ms: 0,
            failures: 0,
            paid: 0,
            raced: false,
        }
    }

    /// Notes at `now_ms` that it waits for `phase`.
    pub fn wait_for(&mut self, phase: Phase, now_ms: u64) {
        if self.phase == Some(phase) {
            return;
        }
        if self.phase.is_some() {
            // What failed was something else.
            (self.failures, self.paid) = (0, 0);
        }
        self.phase = Some(phase);
        self.since_ms = now_ms;
    }

    /// Puts it off after a refusal: 30 s, twice as long each time, at most
    /// an hour.
    pub fn back_off(&mut self, now_ms: u64) {
        self.next_ms = now_ms + (30_000 << self.failures.min(7)).min(3_600_000);
        self.failures += 1;
    }
}

/// The messages of one direction.
#[derive(Debug)]
pub struct Stream {
    /// By id.
    pub entries: BTreeMap<Hash, Entry>,
    /// The blocks read so far: from the first to before the second.
    pub read: Option<(u64, u64)>,
    span: u64,
    tries: u32,
    /// When old blocks are read again, after a node refused them.
    old_from_ms: u64,
}

impl Default for Stream {
    fn default() -> Stream {
        Stream {
            entries: BTreeMap::new(),
            read: None,
            span: MAX_SPAN,
            tries: 0,
            old_from_ms: 0,
        }
    }
}

impl Stream {
    /// Reads more of `src`'s logs: new blocks first, then older ones.
    ///
    /// # Errors
    /// What stops it for now.
    pub fn scan(
        &mut self,
        src: &mut Chain,
        dst: (u64, [u8; 20]),
        now_ms: u64,
    ) -> Result<(), Problem> {
        let first = src.config.from_block.max(src.base);
        let next = proof_block(src.base, src.height) + 1;
        let mut read = self.read.unwrap_or((next, next));

        for _ in 0..REQUESTS {
            if self.entries.len() >= MAX_ENTRIES && !self.evict() {
                let e = format!("{}: {MAX_ENTRIES} messages wait", src.config.name);
                return Err(e.into());
            }
            let newer = read.1 < next;
            let (from, to) = if newer {
                (read.1, next.min(read.1 + self.span))
            } else if read.0 > first && now_ms >= self.old_from_ms {
                (first.max(read.0.saturating_sub(self.span)), read.0)
            } else {
                break;
            };
            match logs(src, from, to - 1, dst.0, None)? {
                Ok(found) => {
                    self.span = (self.span * 2).min(MAX_SPAN);
                    self.tries = if newer { self.tries } else { 0 };
                    let mut oldest = false;
                    for (id, block, m) in found {
                        oldest |= m.nonce == 1;
                        if m.dst_messenger == dst.1 {
                            let mut entry = Entry::new(block, m.deadline, m.callback_gas);
                            entry.old = !newer;
                            self.entries.entry(id).or_insert(entry);
                        }
                    }
                    read = match newer {
                        true => (read.0, to),
                        // No message is older than the first.
                        false if oldest => (first, read.1),
                        false => (from, read.1),
                    };
                }
                Err(_) if self.span > 1 => self.span = (self.span / 8).max(1),
                Err(e) => {
                    // No block holds so many messages that a node refuses its
                    // logs: it may not keep them, or be asked too much. New
                    // blocks are not passed over; for old ones it is asked
                    // again later.
                    let name = src.config.name.clone();
                    let e = format!("{name}: the logs of block {from}: {}", e.message);
                    src.node.rotate();
                    self.tries += u32::from(!newer);
                    if self.tries >= TRIES {
                        self.tries = 0;
                        self.old_from_ms = now_ms + PAUSE_MS;
                    }
                    return Err(e.into());
                }
            }
            self.read = Some(read);
        }
        self.read = Some(read);
        Ok(())
    }

    /// Whether every block of `src` was read that its nodes let be read now.
    #[must_use]
    pub fn complete(&self, src: &Chain, now_ms: u64) -> bool {
        let first = src.config.from_block.max(src.base);
        self.read.is_some_and(|(from, to)| {
            (from <= first || now_ms < self.old_from_ms) && to > proof_block(src.base, src.height)
        })
    }

    /// Forgets the message that failed most often, if one did.
    fn evict(&mut self) -> bool {
        let worst = self.entries.iter().filter(|(_, e)| e.failures > 0);
        let worst = worst.max_by_key(|(_, e)| e.failures).map(|(id, _)| *id);
        worst.is_some_and(|id| self.entries.remove(&id).is_some())
    }
}

/// The messages to chain `dst` that `src` logged in `from..=to`, or only the
/// one with an id.
type Logs = Result<Vec<(Hash, u64, Message)>, RpcError>;

fn logs(src: &mut Chain, from: u64, to: u64, dst: u64, id: Option<&Hash>) -> Result<Logs, String> {
    let filter = json!({
        "address": hex(&src.config.messenger),
        "fromBlock": format!("{from:#x}"),
        "toBlock": format!("{to:#x}"),
        "topics": [hex(&sent_topic()), id.map(|id| hex(id)), format!("0x{dst:064x}")],
    });
    let answer = match src.node.call("eth_getLogs", json!([filter]))? {
        Ok(answer) => answer,
        Err(e) => return Ok(Err(e)),
    };
    let known = (src.config.chain_id, src.config.messenger);
    let message = |log: &Value| {
        let block = quantity64(&log["blockNumber"])?;
        let m = Message::from_log(&unhex(log["data"].as_str()?)?)?;
        let id: Hash = unhex_array(&log["topics"][1])?;
        let right = (from..=to).contains(&block)
            && (m.src_chain, m.src_messenger) == known
            && m.dst_chain == dst
            && m.id() == id;
        right.then_some((id, block, m))
    };
    let found = answer.as_array().into_iter().flatten();
    Ok(Ok(found.filter_map(message).collect()))
}

/// The message `id` that `src` logged in `block`.
///
/// # Errors
/// If the node does not answer; without the message if it does not have it.
pub fn message(
    src: &mut Chain,
    id: &Hash,
    block: u64,
    dst: u64,
) -> Result<Option<Message>, String> {
    let found = logs(src, block, block, dst, Some(id))?.unwrap_or_default();
    let found = found.into_iter().find(|(found, _, _)| found == id);
    if found.is_none() {
        src.node.rotate();
    }
    Ok(found.map(|(_, _, m)| m))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::testing::chain;

    #[test]
    fn beyond_the_limit_the_message_that_failed_most_is_forgotten() {
        let mut src = chain(|_| Err(json!({"message": "not asked"})));
        let id = |n: usize| {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&(n as u64).to_be_bytes());
            id
        };
        let mut s = Stream {
            read: Some((0, 1)),
            ..Stream::default()
        };
        let all = (0..MAX_ENTRIES).map(|n| (id(n), Entry::new(0, 9, 0)));
        s.entries.extend(all);
        // None failed: it reads no more until some are done.
        let e = s.scan(&mut src, (2, [4; 20]), 0).unwrap_err();
        assert!(e.text.contains("100000 messages wait"), "{}", e.text);
        for (n, failures) in [(7, 1), (8, 3), (9, 2)] {
            s.entries.get_mut(&id(n)).unwrap().failures = failures;
        }
        s.scan(&mut src, (2, [4; 20]), 0).unwrap();
        assert!(s.entries.len() < MAX_ENTRIES && !s.entries.contains_key(&id(8)));
        assert!(s.complete(&src, 0));
    }
}
