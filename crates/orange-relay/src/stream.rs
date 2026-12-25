//! The messages from one chain to the other that are not finished: found in
//! the source's logs, newest blocks first when the relayer starts, and kept
//! in few bytes each.

use std::collections::BTreeMap;
use std::fmt::Write;

use orange_abi::types::{Address, Hash};
use orange_bridge::messages::{Message, sent_topic};
use serde_json::{Value, json};

use crate::chain::{Chain, Problem};
use crate::rpc::{RpcError, hex, quantity64, unhex, unhex_array};

/// Most messages remembered at a time.
pub const MAX_ENTRIES: usize = 100_000;
/// Most blocks one request reads (spec 20 §3.6).
pub const MAX_SPAN: u64 = 10_000;
/// Requests for logs in one round.
const REQUESTS: usize = 4;
/// Attempts at blocks whose logs a node refuses or does not show in full, and
/// how long old ones are left alone after them.
const TRIES: u32 = 5;
const PAUSE_MS: u64 = 3_600_000;

/// The parts in which the cost of a reverted transaction is counted.
pub const WHOLE: u32 = 4;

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
    /// Its number among the messenger's.
    pub nonce: u64,
    /// Who sent it.
    pub sender: Address,
    /// Who is to get it.
    pub recipient: Address,
    /// The gas its sender promised the recipient.
    pub dst_gas: u32,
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
    /// What transactions for it that reverted have cost, in [`WHOLE`]ths of
    /// the most that one can.
    pub paid: u32,
    /// Whether the last of them did, so that the next look tells whether
    /// another relayer was faster.
    pub raced: bool,
}

impl Entry {
    /// Message `m`, logged in `block`.
    #[must_use]
    pub fn new(block: u64, m: &Message, old: bool) -> Entry {
        Entry {
            block,
            deadline: m.deadline,
            nonce: m.nonce,
            sender: m.sender,
            recipient: m.recipient,
            dst_gas: m.dst_gas,
            callback_gas: m.callback_gas,
            old,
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

    /// Puts it off after a transaction for it reverted although the node had
    /// said it would go through: two minutes, twice as long for each whole
    /// one it has cost, at most a day.
    pub fn wait_after_revert(&mut self, now_ms: u64) {
        let doubled = 120_000 << (self.paid.saturating_sub(1) / WHOLE).min(10);
        self.next_ms = now_ms + doubled.min(86_400_000);
    }

    /// Lets a delivery wait no longer than the `left` seconds to its
    /// deadline, and as long once those that reverted have cost `most`.
    pub fn wait_for_deadline(&mut self, now_ms: u64, left: u64, most: u32) {
        let end = now_ms.saturating_add(left.saturating_mul(1_000));
        self.next_ms = if self.paid >= most {
            end
        } else {
            self.next_ms.min(end)
        };
    }

    /// Puts it off after a refusal: 30 s, twice as long each time, at most
    /// an hour.
    pub fn back_off(&mut self, now_ms: u64) {
        self.next_ms = now_ms + (30_000 << self.failures.min(7)).min(3_600_000);
        self.failures = self.failures.saturating_add(1);
    }
}

/// The messages of one direction.
///
/// A messenger numbers all it sends from 1 on and tells how many there are,
/// so what a node leaves out of its logs shows: a range of blocks counts as
/// read only once every number in it was seen.
#[derive(Debug)]
pub struct Stream {
    /// By id.
    pub entries: BTreeMap<Hash, Entry>,
    /// The blocks read so far: from the first to before the second.
    pub read: Option<(u64, u64)>,
    /// The lowest number seen, and a block that all lower ones are before.
    pub low: (u64, u64),
    /// The highest number seen, and a block that no higher one is before.
    pub high: (u64, u64),
    /// When all is read again, because something was dropped or left out.
    pub again_ms: Option<u64>,
    span: u64,
    /// Attempts in a row that failed at new blocks, and at old ones.
    tries: [u32; 2],
    /// When old blocks are read again, after nodes refused them.
    old_from_ms: u64,
    /// Whether the last old blocks were passed over because they were refused.
    refused: bool,
}

impl Default for Stream {
    fn default() -> Stream {
        Stream {
            entries: BTreeMap::new(),
            read: None,
            low: (0, 0),
            high: (0, 0),
            again_ms: None,
            span: MAX_SPAN,
            tries: [0; 2],
            old_from_ms: 0,
            refused: false,
        }
    }
}

impl Stream {
    /// Begins at the head, block `next` being the first not made yet, when
    /// `sent` messages were sent. What is remembered stays.
    fn begin(&mut self, next: u64, sent: u64) {
        self.read = Some((next, next));
        self.low = (sent.saturating_add(1), next);
        self.high = (sent, next);
        (self.again_ms, self.tries) = (None, [0; 2]);
    }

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
        let next = src.head().saturating_add(1);
        // Asked for at this round's block, which a node that lags refuses.
        let sent = src.sent()?;
        let again = self.again_ms.is_some_and(|at| now_ms >= at);
        if self.read.is_none() || (again && self.entries.len() < MAX_ENTRIES / 2) {
            self.begin(next, sent);
        }
        if sent < self.high.0 {
            let e = format!("counts {sent} messages, fewer than were seen");
            return Err(self.failed(src, None, Some(&BTreeMap::new()), &e, now_ms));
        }
        for _ in 0..REQUESTS {
            let read = self.read.unwrap_or((next, next));
            let newer = read.1 < next;
            let (from, to) = if newer {
                if self.high.0 == sent {
                    self.read = Some((read.0, next));
                    continue;
                }
                (read.1, next.min(read.1.saturating_add(self.span)))
            } else if self.older(first) && now_ms >= self.old_from_ms && !self.full() {
                (first.max(read.0.saturating_sub(self.span)), read.0)
            } else {
                break;
            };
            let old = (!newer).then_some(from);
            let found = match logs(src, from, to - 1, None)? {
                Ok(found) => found,
                Err(_) if self.span > 1 => {
                    self.span = (self.span / 8).max(1);
                    continue;
                }
                // No block holds so many messages that a node refuses its
                // logs: it may not keep them, or be asked too much.
                Err(e) => return Err(self.failed(src, old, None, &e.message, now_ms)),
            };
            self.span = (self.span * 2).min(MAX_SPAN);
            let last = if to == next { Some(sent) } else { None };
            // The configuration vouches for what is before `fromBlock`.
            let end = from == first && first == src.base;
            let seen: BTreeMap<u64, u64> = found.iter().map(|(_, b, m)| (m.nonce, *b)).collect();
            for (id, block, m) in found {
                let known = m.nonce >= self.low.0 && m.nonce <= self.high.0;
                if !known && (m.dst_chain, m.dst_messenger) == dst {
                    let mut entry = Entry::new(block, &m, !newer);
                    entry.next_ms = now_ms;
                    // Where it is now said to be, if that was wrong.
                    self.entries.entry(id).or_insert(entry).block = block;
                }
            }
            if self.bound() {
                self.again_ms = Some(now_ms + PAUSE_MS);
            }
            let before = (self.low.0, self.high.0);
            let whole = if newer {
                self.rise(&seen, last)
            } else {
                self.fall(&seen, end)
            };
            if !whole {
                let why = "do not show every message";
                return Err(self.failed(src, old, Some(&seen), why, now_ms));
            }
            if before != (self.low.0, self.high.0) || to == next {
                self.tries[usize::from(!newer)] = 0;
            }
            self.refused &= newer;
            self.read = Some(if newer { (read.0, to) } else { (from, read.1) });
        }
        Ok(())
    }

    /// Takes the numbers of new blocks, each with its block: all from the
    /// highest known one on, up to `last` if that is known.
    fn rise(&mut self, seen: &BTreeMap<u64, u64>, last: Option<u64>) -> bool {
        let mut high = self.high;
        for (nonce, block) in seen.range(high.0.saturating_add(1)..) {
            if *nonce - 1 != high.0 {
                return false;
            }
            high = (*nonce, *block);
        }
        let whole = last.is_none_or(|last| last == high.0);
        if whole {
            self.high = high;
        }
        whole
    }

    /// Takes the numbers of old blocks: all from the lowest known one down,
    /// to 1 if there is no older block.
    fn fall(&mut self, seen: &BTreeMap<u64, u64>, end: bool) -> bool {
        let mut low = self.low;
        for (nonce, block) in seen.range(..low.0).rev() {
            if *nonce != low.0 - 1 {
                return false;
            }
            low = (*nonce, block.saturating_add(1));
        }
        let whole = !end || low.0 == 1;
        if whole {
            self.low = low;
        }
        whole
    }

    /// Blocks could not be read, the `old` ones from a block on or new ones:
    /// refused, or with some message missing among those `seen`. The next
    /// node is asked, for the latter from where the last message known leaves
    /// off. New blocks that keep failing are left to be read as old ones.
    /// Those are passed over, so that they do not hide what is older, and all
    /// is read again in an hour; but a node that refuses one after the other
    /// keeps none of them, and is left alone for as long.
    fn failed(
        &mut self,
        src: &mut Chain,
        old: Option<u64>,
        seen: Option<&BTreeMap<u64, u64>>,
        why: &str,
        now_ms: u64,
    ) -> Problem {
        let mut e = format!("{}: the logs of {} {why}", src.config.name, src.node.url());
        src.node.rotate();
        let read = self.read.unwrap_or_default();
        self.read = Some(match (seen, old) {
            (None, _) => read,
            (_, None) => (read.0, self.high.1.max(read.0).min(read.1)),
            (_, Some(_)) => (self.low.1.min(read.1).max(read.0), read.1),
        });
        let tries = &mut self.tries[usize::from(old.is_some())];
        *tries += 1;
        if *tries < TRIES {
            return e.into();
        }
        *tries = 0;
        let Some(from) = old else {
            // From the head, with the next answer.
            self.read = None;
            return e.into();
        };
        if seen.is_none() && self.refused {
            self.old_from_ms = now_ms + PAUSE_MS;
            return e.into();
        }
        self.refused = seen.is_none();
        let lowest = seen.and_then(|seen| seen.range(..self.low.0).next());
        // What is missing later on is looked for from here on, not in the
        // blocks passed over.
        self.low = (lowest.map_or(self.low.0, |(nonce, _)| *nonce), from);
        self.read = Some((from, read.1));
        self.again_ms.get_or_insert(now_ms + PAUSE_MS);
        let _ = write!(e, "; blocks from {from} on are passed over for an hour");
        e.into()
    }

    /// Has all read again in ten minutes: what a node said was wrong.
    pub fn distrust(&mut self, now_ms: u64) {
        self.again_ms.get_or_insert(now_ms + 600_000);
    }

    fn full(&self) -> bool {
        self.entries.len() >= MAX_ENTRIES
    }

    /// Whether there are messages before the blocks read.
    fn older(&self, first: u64) -> bool {
        self.low.0 > 1 && self.read.is_some_and(|(from, _)| from > first)
    }

    /// Whether some message sent before `src`'s head may not be known.
    #[must_use]
    pub fn unread(&self, src: &Chain) -> bool {
        let first = src.config.from_block.max(src.base);
        let new = self.read.is_none_or(|(_, to)| to <= src.head());
        new || self.older(first) || self.again_ms.is_some()
    }

    /// Whether more can be read now.
    #[must_use]
    pub fn reading(&self, src: &Chain, now_ms: u64) -> bool {
        let first = src.config.from_block.max(src.base);
        let new = self.read.is_none_or(|(_, to)| to <= src.head());
        new || (self.older(first) && now_ms >= self.old_from_ms && !self.full())
    }

    /// Drops messages beyond [`MAX_ENTRIES`]; whether there were any. First
    /// go those that failed most, then those of whoever has the most; and
    /// last those paid for in vain, of which it must be known how often.
    fn bound(&mut self) -> bool {
        let excess = self.entries.len().saturating_sub(MAX_ENTRIES);
        if excess == 0 {
            return false;
        }
        let mut of: BTreeMap<Address, usize> = BTreeMap::new();
        for e in self.entries.values() {
            *of.entry(e.sender).or_default() += 1;
        }
        let worth =
            |(id, e): (&Hash, &Entry)| (e.paid == 0, e.failures, of[&e.sender], e.nonce, *id);
        let mut all: Vec<_> = self.entries.iter().map(worth).collect();
        all.sort_unstable_by(|a, b| b.cmp(a));
        for (.., id) in &all[..excess] {
            self.entries.remove(id);
        }
        true
    }
}

/// Messages with their ids and blocks, or why there are none.
type Logs = Result<Vec<(Hash, u64, Message)>, RpcError>;

/// The messages that `src` logged in `from..=to`, to any chain, or only the
/// one with an id.
fn logs(src: &mut Chain, from: u64, to: u64, id: Option<&Hash>) -> Result<Logs, String> {
    let filter = json!({
        "address": hex(&src.config.messenger),
        "fromBlock": format!("{from:#x}"),
        "toBlock": format!("{to:#x}"),
        "topics": [hex(&sent_topic()), id.map(|id| hex(id))],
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
        let right =
            (from..=to).contains(&block) && (m.src_chain, m.src_messenger) == known && m.id() == id;
        right.then_some((id, block, m))
    };
    let found = answer.as_array().into_iter().flatten();
    Ok(Ok(found.filter_map(message).collect()))
}

/// The message `id` that `src` logged in `block`.
///
/// # Errors
/// If the node does not answer; without the message if it does not have it.
pub fn message(src: &mut Chain, id: &Hash, block: u64) -> Result<Option<Message>, String> {
    let found = logs(src, block, block, Some(id))?.unwrap_or_default();
    let found = found.into_iter().find(|(found, _, _)| found == id);
    if found.is_none() {
        src.node.rotate();
    }
    Ok(found.map(|(_, _, m)| m))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeSet;
    use std::rc::Rc;

    use orange_bridge::abi;

    use super::*;
    use crate::chain::testing::chain_of;
    use crate::rpc::Transport;

    /// A messenger as a node tells of it.
    struct Ledger {
        /// Its messages, each with its block.
        sent: Vec<(u64, Message)>,
        /// The numbers that the node's logs leave out.
        hidden: BTreeSet<u64>,
        /// Less than it says it sent.
        uncounted: u64,
        /// Requests for logs.
        asked: u32,
        /// Blocks whose logs it refuses.
        refused: std::ops::RangeInclusive<u64>,
    }

    impl Default for Ledger {
        fn default() -> Ledger {
            Ledger {
                sent: Vec::new(),
                hidden: BTreeSet::new(),
                uncounted: 0,
                asked: 0,
                refused: u64::MAX..=u64::MAX,
            }
        }
    }

    struct Node(Rc<RefCell<Ledger>>);

    impl Transport for Node {
        fn post(&mut self, _: &str, body: &str) -> Result<String, String> {
            let mut l = self.0.borrow_mut();
            let calls: Vec<Value> = serde_json::from_str(body).unwrap();
            let call = &calls[0];
            let result = if call["method"] == "eth_call" {
                let head = quantity64(&call["params"][1]).unwrap();
                let count = l.sent.iter().filter(|(b, _)| *b <= head).count() as u64;
                json!(format!("0x{:064x}", count - l.uncounted))
            } else {
                l.asked += 1;
                let at = |name: &str| quantity64(&call["params"][0][name]).unwrap();
                let range = at("fromBlock")..=at("toBlock");
                if range.start() <= l.refused.end() && l.refused.start() <= range.end() {
                    let error = json!({"message": "no"});
                    return Ok(json!([{"id": call["id"], "error": error}]).to_string());
                }
                let shown = l.sent.iter();
                let shown =
                    shown.filter(|(b, m)| range.contains(b) && !l.hidden.contains(&m.nonce));
                shown.map(|(b, m)| log(*b, m)).collect()
            };
            Ok(json!([{"id": call["id"], "result": result}]).to_string())
        }
    }

    fn log(block: u64, m: &Message) -> Value {
        let data = hex(&abi::encode(&[m.value()]));
        json!({"blockNumber": format!("{block:#x}"), "data": data, "topics": ["0x", hex(&m.id())]})
    }

    const DST: (u64, [u8; 20]) = (2, [4; 20]);

    fn numbered(nonce: u64) -> Message {
        Message {
            src_chain: 1,
            src_messenger: [3; 20],
            nonce,
            sender: [5; 20],
            // Every third goes elsewhere.
            dst_chain: 2 + u64::from(nonce.is_multiple_of(3)),
            dst_messenger: [4; 20],
            recipient: [6; 20],
            deadline: 9,
            dst_gas: 1,
            callback_gas: 0,
            asset_chain: 0,
            asset: [0; 20],
            amount: [0; 32],
            payload: Vec::new(),
        }
    }

    /// A chain that sent `count` messages, one every hundred blocks.
    fn sent(count: u64) -> (Rc<RefCell<Ledger>>, Chain) {
        let ledger = Rc::new(RefCell::new(Ledger::default()));
        ledger.borrow_mut().sent = (1..=count).map(|n| (n * 100, numbered(n))).collect();
        let mut src = chain_of(Box::new(Node(Rc::clone(&ledger))));
        src.height = count * 100;
        (ledger, src)
    }

    fn add(ledger: &RefCell<Ledger>, new: &[(u64, u64)]) {
        let new = new.iter().map(|(block, n)| (*block, numbered(*n)));
        ledger.borrow_mut().sent.extend(new);
    }

    fn nonces(s: &Stream) -> Vec<u64> {
        let mut all: Vec<_> = s.entries.values().map(|e| e.nonce).collect();
        all.sort_unstable();
        all
    }

    /// Those of `numbers` that go to the chain asked about.
    fn ours(numbers: std::ops::RangeInclusive<u64>) -> Vec<u64> {
        numbers.filter(|n| n % 3 != 0).collect()
    }

    #[test]
    fn a_message_that_a_node_leaves_out_is_missed_and_found() {
        let (ledger, mut src) = sent(500);
        let mut s = Stream::default();
        // An old one: what lies before it is read all the same.
        ledger.borrow_mut().hidden = [260].into();
        let failed = failures(&mut s, &mut src);
        assert_eq!(failed.len(), TRIES as usize);
        assert!(failed[4].contains("are passed over for an hour"));
        assert!(!failed[3].contains("passed over"));
        assert!(s.unread(&src) && !s.reading(&src, 0));
        let known: Vec<_> = ours(1..=500).into_iter().filter(|n| *n != 260).collect();
        assert_eq!(nonces(&s), known);
        // An hour later the node may have mended.
        ledger.borrow_mut().hidden.clear();
        for _ in 0..3 {
            s.scan(&mut src, DST, PAUSE_MS).unwrap();
        }
        assert_eq!(nonces(&s), ours(1..=500));
        assert!(!s.unread(&src) && !s.reading(&src, PAUSE_MS));
        // Nothing new: no logs are asked for.
        let asked = ledger.borrow().asked;
        src.height += 1_000;
        assert!(s.unread(&src));
        s.scan(&mut src, DST, PAUSE_MS).unwrap();
        assert!(ledger.borrow().asked == asked && !s.unread(&src));

        // New ones, the last of which, or one between, is not shown.
        for (first, gap) in [(501, 510), (511, 515)] {
            let new: Vec<_> = (first..first + 10).map(|n| (src.height + n, n)).collect();
            add(&ledger, &new);
            ledger.borrow_mut().hidden = [gap].into();
            src.height += 2_000;
            for _ in 1..TRIES {
                let e = s.scan(&mut src, DST, PAUSE_MS).unwrap_err();
                assert!(e.text.contains("do not show every message"), "{}", e.text);
                assert!(s.unread(&src));
            }
            assert!(nonces(&s).contains(&(first + 1)), "the others are served");
            ledger.borrow_mut().hidden.clear();
            s.scan(&mut src, DST, PAUSE_MS).unwrap();
            assert_eq!(nonces(&s), ours(1..=first + 9));
            assert!(!s.unread(&src));
        }
        // If it stays so, the relayer goes on with what comes after.
        let at = src.height;
        add(&ledger, &[(at + 1, 521), (at + 2, 522), (at + 3, 523)]);
        ledger.borrow_mut().hidden = [522].into();
        src.height += 10;
        for _ in 0..TRIES {
            assert!(s.scan(&mut src, DST, PAUSE_MS).is_err());
        }
        add(&ledger, &[(src.height + 5, 524)]);
        assert!(s.scan(&mut src, DST, PAUSE_MS).is_err());
        src.height += 10;
        let _ = s.scan(&mut src, DST, PAUSE_MS);
        assert!(nonces(&s).contains(&524) && s.unread(&src));
        // One that counts fewer than were seen lags or lies.
        ledger.borrow_mut().uncounted = 9;
        let e = s.scan(&mut src, DST, PAUSE_MS).unwrap_err();
        assert!(e.text.contains("fewer than were seen"), "{}", e.text);
    }

    /// Why scans failed in many rounds at one time.
    fn failures(s: &mut Stream, src: &mut Chain) -> Vec<String> {
        let rounds = 0..60;
        rounds
            .filter_map(|_| s.scan(src, DST, 0).err().map(|e| e.text))
            .collect()
    }

    #[test]
    fn a_log_that_is_nowhere_hides_nothing_older() {
        // More than one request before the missing one, and one after it; the
        // first message of all is missing too.
        let (ledger, mut src) = sent(400);
        ledger.borrow_mut().hidden = [1, 200].into();
        let mut s = Stream::default();
        assert_eq!(failures(&mut s, &mut src).len(), 2 * TRIES as usize);
        let known: Vec<_> = ours(2..=400).into_iter().filter(|n| *n != 200).collect();
        assert_eq!(nonces(&s), known);
        assert!(s.unread(&src) && !s.reading(&src, 0));
    }

    #[test]
    fn blocks_that_are_refused_are_passed_over_but_not_for_ever() {
        let (ledger, mut src) = sent(20);
        ledger.borrow_mut().refused = 1_200..=1_200;
        let mut s = Stream::default();
        // Refused, and then the number in it is missing.
        assert_eq!(failures(&mut s, &mut src).len(), 2 * TRIES as usize);
        let known: Vec<_> = ours(1..=20).into_iter().filter(|n| *n != 12).collect();
        assert_eq!(nonces(&s), known);
        assert!(s.unread(&src) && !s.reading(&src, 0));
        // Those before a height that no node keeps are left alone.
        ledger.borrow_mut().refused = 0..=1_200;
        let mut s = Stream::default();
        assert_eq!(failures(&mut s, &mut src).len(), 2 * TRIES as usize);
        assert_eq!(nonces(&s), ours(13..=20));
        assert!(s.unread(&src) && !s.reading(&src, 0));
        assert!(s.reading(&src, PAUSE_MS));
    }

    #[test]
    fn what_a_full_table_drops_is_found_again() {
        let (ledger, mut src) = sent(40);
        let mut s = Stream::default();
        s.scan(&mut src, DST, 0).unwrap();
        assert_eq!(nonces(&s), ours(1..=40));
        let find = |s: &Stream, n: u64| s.entries.iter().find(|e| e.1.nonce == n).map(|e| *e.0);
        let failed = find(&s, 20).unwrap();
        s.entries.get_mut(&failed).unwrap().failures = 3;
        // One that was paid for in vain more than once stays known.
        let paid = find(&s, 19).unwrap();
        let entry = s.entries.get_mut(&paid).unwrap();
        (entry.failures, entry.paid) = (9, 8);
        // A flood of one sender fills the table.
        let id = |n: usize| {
            let mut id = [0xFF; 32];
            id[..8].copy_from_slice(&(n as u64).to_be_bytes());
            id
        };
        let mut spam = Entry::new(0, &numbered(1), false);
        (spam.sender, spam.nonce) = ([7; 20], 0);
        for n in s.entries.len()..MAX_ENTRIES {
            s.entries.insert(id(n), spam.clone());
        }
        add(&ledger, &[(4_001, 41), (4_002, 42), (4_003, 43)]);
        src.height += 100;
        s.scan(&mut src, DST, 0).unwrap();
        // It takes the new ones for one that failed and one of the flood.
        assert_eq!(s.entries.len(), MAX_ENTRIES);
        assert_eq!(find(&s, 20), None);
        assert_eq!(s.entries[&paid].paid, 8);
        assert!(find(&s, 41).is_some() && find(&s, 43).is_some());
        assert_eq!(
            s.entries.values().filter(|e| e.nonce == 0).count(),
            MAX_ENTRIES - 28
        );
        assert!(s.unread(&src));
        // No room yet, then too early, then the time has come.
        s.scan(&mut src, DST, PAUSE_MS).unwrap();
        assert_eq!(find(&s, 20), None);
        s.entries.retain(|_, e| e.nonce != 0);
        s.scan(&mut src, DST, PAUSE_MS - 1).unwrap();
        assert_eq!(find(&s, 20), None);
        s.scan(&mut src, DST, PAUSE_MS).unwrap();
        assert_eq!(find(&s, 20), Some(failed));
        assert!(!s.unread(&src));
    }
}
