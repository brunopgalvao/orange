//! The rounds: what each message needs next, and who pays for it.

use std::collections::{BTreeMap, BTreeSet};

use orange_abi::types::{Address, Hash};
use orange_bridge::abi;
use orange_bridge::messages::{CLOCK_SLOT, end_gas, received_slot, sent_slot};

use crate::cache;
use crate::chain::{Chain, Job, Problem};
use crate::config::{ChainConfig, Config, Confirm, MAX_TX_GAS};
use crate::link::{Held, Link, Want, explain, refusal, retry_at};
use crate::rpc::{Endpoint, RpcError, Transport, hex};
use crate::stream::{Entry, Phase, Stream, WHOLE, message};
use crate::wallet::{Class, DAY_MS, End, Refused, Shares, Signer};

/// Most messages looked at in one round.
const LOOKS: usize = 512;
/// Most transactions of one key on their way before no more deliveries are
/// sent, and before no more ends of messages are.
const MAX_IN_FLIGHT: [usize; 2] = [16, 24];
/// What reverted transactions may have cost, in [`WHOLE`]ths of the most gas
/// a delivery can need, before it is not paid for again: a recipient that
/// burns all it is given gets three, while one that found a limit used up by
/// another transfer, which costs little, gets up to twelve.
const MAX_PAID: u32 = 3 * WHOLE;
/// What a delivery takes at most beside its recipient's share (spec 26 §8.1).
const DELIVERY_GAS: u64 = 500_000;
/// The part of what deliveries may cost in a day, and of what the ends of
/// messages may, that one sender's may once half of it is spent.
const SHARES: u128 = 10;
/// Seconds before its deadline from which a delivery is not tried: it would
/// be too late.
const MARGIN: u64 = 5;
/// How long a message may wait for a proof before it is a problem.
const UNPROVEN_MS: u64 = 180_000;
/// The longest a relayer gives way to others that were faster.
const MAX_HOLD_MS: u64 = 30_000;

/// What a round came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Whether something is on its way or can be done soon.
    pub busy: bool,
    /// Messages not finished.
    pub open: usize,
    /// Whether some messages may not be known, because no node showed them.
    pub unread: bool,
    /// What is in the way now.
    pub problems: Vec<Problem>,
    /// What to log: what was done, and problems as they come and go.
    pub lines: Vec<String>,
}

/// The relayer of two chains.
pub struct Relayer {
    config: Config,
    chains: [Chain; 2],
    /// What each chain knows of the other.
    links: [Link; 2],
    /// The messages each chain sent.
    streams: [Stream; 2],
    /// How long each chain's transactions wait for other relayers'.
    holds: [u64; 2],
    /// What each sender's messages have cost on each chain today.
    shares: [Shares; 2],
    poked_ms: [Option<u64>; 2],
    known: BTreeMap<String, bool>,
    lines: Vec<String>,
    problems: Vec<Problem>,
    saved_ms: Option<u64>,
    saved_spent: [[u128; 3]; 2],
}

/// The two of `both`, the one at `i` first.
fn split<T>(both: &mut [T; 2], i: usize) -> (&mut T, &mut T) {
    let [a, b] = both;
    if i == 0 { (a, b) } else { (b, a) }
}

/// A slot as an integer, `u64::MAX` if it is larger.
fn number(slot: &Hash) -> u64 {
    let low = u64::from_be_bytes(slot[24..].try_into().expect("8 bytes"));
    if slot[..24] == [0; 24] { low } else { u64::MAX }
}

fn short(id: &Hash) -> String {
    hex(&id[..8])
}

/// The most gas a delivery can need whose sender promised `dst_gas`.
fn promised(dst_gas: u32) -> u64 {
    u64::from(dst_gas) * 64 / 63 + DELIVERY_GAS
}

/// The gas limits to send with, the best first, given what the node estimated
/// for a call with `length` bytes of data, which is not believed any more once
/// it `failed`.
///
/// # Errors
/// Why it is not sent.
fn gas_limits(
    phase: Phase,
    (dst_gas, callback_gas): (u32, u32),
    length: usize,
    estimate: Result<u64, RpcError>,
    failed: bool,
    max: u64,
) -> Result<Vec<u64>, String> {
    let plenty = match &estimate {
        Ok(gas) => Some(gas.saturating_add(gas / 5)),
        // It computes more than the node does for a query. What the contract
        // asks for is known without it.
        Err(e) if e.gave_up() => None,
        Err(e) => return Err(explain(&e.data, &e.message)),
    };
    if phase == Phase::Deliver {
        let promised = promised(dst_gas);
        let needed = estimate.unwrap_or(promised);
        if needed > max {
            return Err(format!("needs {needed} gas, more than maxMessageGas"));
        }
        let gas = plenty.unwrap_or(promised);
        let gas = if failed { gas.max(promised) } else { gas };
        return Ok(vec![gas.min(max)]);
    }
    // An end must come about whatever `max` says. The callback is given what
    // its sender asked for, if that is within `max`; with less the contract
    // does not call, keeps it for `retryCallback` and goes on (spec 26 §4).
    let own = end_gas(length);
    let max = max.max(own).min(MAX_TX_GAS);
    if callback_gas == 0 {
        let gas = plenty.filter(|_| !failed).unwrap_or(own);
        return Ok(vec![gas.min(max)]);
    }
    let full = own + (u64::from(callback_gas) + 15_000) * 64 / 63;
    Ok(match (full <= max, phase) {
        (true, Phase::TimeOut) => vec![full, own],
        (true, _) => vec![full],
        (false, _) => vec![own],
    })
}

impl Relayer {
    /// A relayer with a transport and a key for each chain. What `config`'s
    /// state file holds is taken over if it fits.
    #[must_use]
    pub fn new(
        config: Config,
        transports: [Box<dyn Transport>; 2],
        signers: [Signer; 2],
    ) -> Relayer {
        let [north, south] = config.chains.clone();
        let ([to_north, to_south], [pays_north, pays_south]) = (transports, signers);
        let chain = |c: ChainConfig, transport, signer| {
            let node = Endpoint::new(transport, c.rpc.clone());
            Chain::new(c, node, signer, config.resubmit_ms)
        };
        let chains = [
            chain(north, to_north, pays_north),
            chain(south, to_south, pays_south),
        ];
        let mut relayer = Relayer {
            config,
            chains,
            links: Default::default(),
            streams: Default::default(),
            holds: [0; 2],
            shares: Default::default(),
            poked_ms: [None; 2],
            known: BTreeMap::new(),
            lines: Vec::new(),
            problems: Vec::new(),
            saved_ms: None,
            saved_spent: [[0; 3]; 2],
        };
        relayer.load();
        relayer
    }

    /// The account that pays on each chain.
    #[must_use]
    pub fn accounts(&self) -> [[u8; 20]; 2] {
        [0, 1].map(|i| self.chains[i].wallet.address())
    }

    /// Calls made to both chains' nodes so far.
    #[must_use]
    pub fn calls(&self) -> u64 {
        self.chains.iter().map(|c| c.node.calls).sum()
    }

    fn load(&mut self) {
        let Some(path) = self.config.state_file.clone() else {
            return;
        };
        match cache::read(&path, &self.config) {
            Ok(None) => {}
            Ok(Some(state)) => {
                for (i, side) in state.into_iter().enumerate() {
                    self.streams[i] = side.stream;
                    self.links[i].held = side.held;
                    let budget = &mut self.chains[i].wallet.budget;
                    (budget.day, budget.spent) = side.spent;
                    self.saved_spent[i] = budget.spent;
                    self.shares[i] = side.shares;
                }
            }
            Err(e) => self.lines.push(format!(
                "the state file is not used, all is read again: {e}"
            )),
        }
    }

    /// Writes the state file if the budget moved, or it is ten seconds old.
    fn save(&mut self, now_ms: u64) {
        let Some(path) = self.config.state_file.clone() else {
            return;
        };
        let spent = [0, 1].map(|i| self.chains[i].wallet.budget.spent);
        let old = self
            .saved_ms
            .is_none_or(|s| now_ms.saturating_sub(s) >= 10_000);
        if spent == self.saved_spent && !old {
            return;
        }

        let sides = [0, 1].map(|i| {
            let budget = self.chains[i].wallet.budget;
            (
                &self.streams[i],
                &self.links[i].held[..],
                (budget.day, budget.spent),
                &self.shares[i],
            )
        });
        match cache::write(&path, &self.config, sides) {
            Ok(()) => (self.saved_ms, self.saved_spent) = (Some(now_ms), spent),
            Err(e) => self
                .problems
                .push(format!("{}: {e}", path.display()).into()),
        }
    }

    fn check<T>(&mut self, outcome: Result<T, Problem>) -> Option<T> {
        outcome.map_err(|e| self.problems.push(e)).ok()
    }

    /// One round at `now_ms`, milliseconds since 1970: reads both chains and
    /// sends what they need.
    pub fn step(&mut self, now_ms: u64) -> Step {
        let mut fresh = [false; 2];
        for (i, fresh) in fresh.iter_mut().enumerate() {
            let chain = &mut self.chains[i];
            let synced = chain.wallet.sync(&mut chain.node, now_ms);
            for (job, end) in chain.wallet.ended() {
                self.ended(i, job, end, now_ms);
            }
            if self.check(synced.map_err(Problem::from)).is_none() {
                continue;
            }
            let outcome = self.chains[i].refresh(now_ms);
            *fresh = self.check(outcome).is_some();
            if *fresh {
                let other = &self.config.chains[1 - i];
                let dst = (other.chain_id, other.messenger);
                let outcome = self.streams[i].scan(&mut self.chains[i], dst, now_ms);
                self.check(outcome);
            }
        }
        let ready = fresh == [true; 2];
        let mut busy = !ready;
        if ready {
            for host in 0..2 {
                let (chain, remote) = split(&mut self.chains, host);
                let link = &mut self.links[host];
                let mut outcome = link.keep(chain, remote, now_ms);
                if outcome.is_ok() && !link.held.is_empty() {
                    outcome = link.check_held(chain, now_ms);
                }
                if let Err(e) = outcome {
                    self.problems.push(e);
                }
                let stopped = self.links[host].stopped.clone();
                self.problems.extend(stopped.map(Problem::from));
            }
            for source in 0..2 {
                let outcome = self.look(source, now_ms);
                let (wants, poked) = self.check(outcome).unwrap_or((Default::default(), true));
                busy |= poked;
                for (host, wants) in wants.into_iter().enumerate() {
                    busy |= self.serve(source, host, wants, now_ms);
                }
            }
            for host in 0..2 {
                let (chain, remote) = split(&mut self.chains, host);
                let patience_ms = self.holds[host];
                let outcome = self.links[host].follow_keys(chain, remote, now_ms, patience_ms);
                self.check(outcome);
                let streams = &self.streams;
                self.links[host].release(|id| streams.iter().any(|s| s.entries.contains_key(id)));
            }
        }
        for (i, fresh) in fresh.into_iter().enumerate() {
            busy |= self.links[i].rotating
                || self.chains[i].wallet.settling()
                || self.chains[i].wallet.in_flight().next().is_some()
                || self.streams[i].reading(&self.chains[i], now_ms);
            if fresh {
                // Another node is asked from the next round on.
                let stale = self.chains[i].stale(now_ms);
                self.problems.extend(stale);
            }
        }
        self.save(now_ms);
        self.report(busy)
    }

    /// Logs problems as they come and go.
    fn report(&mut self, busy: bool) -> Step {
        let problems = std::mem::take(&mut self.problems);
        let now: BTreeMap<String, bool> = problems
            .iter()
            .map(|p| (p.text.clone(), p.operator))
            .collect();
        for (text, operator) in &now {
            if !self.known.contains_key(text) {
                let kind = if *operator {
                    "NEEDS AN OPERATOR"
                } else {
                    "problem"
                };
                self.lines.push(format!("{kind}: {text}"));
            }
        }
        for text in self.known.keys().filter(|t| !now.contains_key(*t)) {
            self.lines.push(format!("over: {text}"));
        }
        self.known = now;
        Step {
            busy,
            open: self.streams.iter().map(|s| s.entries.len()).sum(),
            unread: [0, 1]
                .iter()
                .any(|i| self.streams[*i].unread(&self.chains[*i])),
            problems,
            lines: std::mem::take(&mut self.lines),
        }
    }

    /// Notes how a transaction on chain `i` ended.
    fn ended(&mut self, i: usize, job: Job, end: End, now_ms: u64) {
        let name = &self.config.chains[i].name;
        let (what, id) = match job {
            Job::Rotate(to) => (format!("light client moved to key set {to}"), None),
            Job::Root(height) => (format!("state root of height {height} submitted"), None),
            Job::Observe(height) => (format!("root of height {height} observed"), None),
            Job::Poke => ("clock brought up to date".to_owned(), None),
            Job::Deliver(id) => (format!("message {} delivered", short(&id)), Some(id)),
            Job::TimeOut(id) => (format!("message {} timed out", short(&id)), Some(id)),
            Job::Confirm(id) => (format!("message {} confirmed", short(&id)), Some(id)),
        };
        self.lines.push(match end {
            End::Done => format!("{name}: {what}"),
            End::Reverted(_) => format!("{name}: reverted, not done: {what}"),
            End::Replaced => format!("{name}: outcome unknown, looking again: {what}"),
        });
        match end {
            End::Done => self.holds[i] /= 2,
            // Roots and clocks collide only with other relayers'.
            End::Reverted(_) if id.is_none() => self.give_way(i),
            _ => {}
        }
        let mut entries = self.streams.iter_mut().map(|s| &mut s.entries);
        if let Some(entry) = id.and_then(|id| entries.find_map(|e| e.get_mut(&id))) {
            entry.next_ms = now_ms;
            if let End::Reverted(gas) = end {
                let parts = match job {
                    Job::Deliver(_) => {
                        let part = promised(entry.dst_gas).div_ceil(u64::from(WHOLE));
                        u32::try_from(gas.div_ceil(part)).unwrap_or(WHOLE)
                    }
                    _ => WHOLE,
                };
                entry.paid = entry.paid.saturating_add(parts.clamp(1, WHOLE));
                entry.raced = true;
            }
        }
    }

    /// Another relayer was faster on chain `i`: from now on this one acts
    /// later there, until its transactions go through again.
    fn give_way(&mut self, i: usize) {
        self.holds[i] = (2 * self.holds[i]).clamp(2_000, MAX_HOLD_MS);
    }

    /// The messages of chain `source` to look at now.
    fn due(&self, source: usize, now_ms: u64) -> Vec<Hash> {
        let flying: BTreeSet<Hash> = self
            .chains
            .iter()
            .flat_map(|c| c.wallet.in_flight())
            .filter_map(|job| match job {
                Job::Deliver(id) | Job::TimeOut(id) | Job::Confirm(id) => Some(*id),
                _ => None,
            })
            .collect();
        let entries = &self.streams[source].entries;
        let mut due: Vec<_> = entries
            .iter()
            .filter(|(id, e)| e.next_ms <= now_ms && !flying.contains(*id))
            // Whoever waits longest: none can be passed over for ever.
            .map(|(id, e)| (!self.first(e), e.next_ms, e.old, e.failures, e.block, *id))
            .collect();
        due.sort_unstable();
        due.truncate(LOOKS);
        due.into_iter().map(|d| d.5).collect()
    }

    /// Looks at the due messages of chain `source` and returns what they
    /// want on each chain, and whether some wait for the clock.
    fn look(&mut self, source: usize, now_ms: u64) -> Result<([Vec<Want>; 2], bool), Problem> {
        let ids = self.due(source, now_ms);
        let mut wants = [Vec::new(), Vec::new()];
        if ids.is_empty() {
            return Ok((wants, false));
        }
        let destination = 1 - source;
        let (src, dst) = split(&mut self.chains, source);
        let sent = src.slots(&ids.iter().map(sent_slot).collect::<Vec<_>>())?;
        let mut there: Vec<Hash> = ids.iter().map(received_slot).collect();
        there.push(CLOCK_SLOT);
        let mut received = dst.slots(&there)?;
        let clock = number(&received.pop().unwrap_or_default());
        let (time, source_base) = (dst.time, src.base);
        let mut poke = false;
        let mut lost = [false; 2];
        for (id, (sent, received)) in ids.iter().zip(sent.iter().zip(&received)) {
            let entries = &mut self.streams[source].entries;
            let entry = entries.get_mut(id).expect("the ids are of entries");
            entry.old = false;
            let (only, ends) = (&self.config.serve_only, [entry.sender, entry.recipient]);
            if !only.is_empty() && !ends.iter().any(|who| only.contains(who)) {
                entries.remove(id);
                continue;
            }
            let delivered = *received != [0; 32];
            let confirm = match self.config.confirm {
                Confirm::Never => false,
                Confirm::Requested => entry.callback_gas != 0,
                Confirm::Always => true,
            };
            let expired = time >= entry.deadline;
            let over = number(sent) != 1
                || (delivered && !confirm)
                || (!delivered && expired && !self.config.timeouts);
            let raced = std::mem::take(&mut entry.raced);
            if raced {
                match entry.phase {
                    Some(Phase::Deliver) if delivered => lost[destination] = true,
                    Some(_) if number(sent) != 1 => lost[source] = true,
                    _ => {}
                }
            }
            if over {
                entries.remove(id);
                if number(sent) == 0 {
                    // The node that told of it made it up, and may have left
                    // another out for it.
                    self.streams[source].distrust(now_ms);
                }
                continue;
            }
            // Seconds of the destination until the message changes hands.
            let left = entry.deadline.saturating_sub(time);
            let (host, phase, height) = if delivered {
                (source, Phase::Confirm, 0)
            } else if expired && clock < entry.deadline {
                poke = true;
                continue;
            } else if expired {
                (source, Phase::TimeOut, 0)
            } else {
                if left <= MARGIN || self.links[destination].closed {
                    entry.next_ms = now_ms + left.min(3_600) * 1_000;
                    continue;
                }
                (
                    destination,
                    Phase::Deliver,
                    entry.block.saturating_sub(source_base),
                )
            };
            entry.wait_for(phase, now_ms);
            if raced && entry.paid > 0 {
                // No other relayer did it: it costs, whatever the node says.
                entry.wait_after_revert(now_ms);
            }
            if phase == Phase::Deliver {
                entry.wait_for_deadline(now_ms, left, MAX_PAID);
            }
            if entry.next_ms > now_ms {
                continue;
            }
            wants[host].push(Want {
                id: *id,
                phase,
                height,
                deadline: entry.deadline,
                sender: entry.sender,
                since_ms: entry.since_ms,
            });
        }
        for i in [0, 1].into_iter().filter(|i| lost[*i]) {
            self.give_way(i);
        }
        if poke {
            let outcome = self.poke(destination, now_ms);
            self.check(outcome);
        }
        Ok((wants, poke))
    }

    /// Brings the clock of chain `i`'s messenger up to date, for timeouts.
    fn poke(&mut self, i: usize, now_ms: u64) -> Result<(), Problem> {
        let recent = |at: u64| now_ms.saturating_sub(at) < self.config.root_interval_ms;
        let chain = &mut self.chains[i];
        let flying: Vec<Job> = chain.wallet.in_flight().copied().collect();
        if self.poked_ms[i].is_some_and(recent) || flying.contains(&Job::Poke) {
            return Ok(());
        }
        let messenger = chain.config.messenger;
        let name = chain.config.name.clone();
        let data = abi::call("poke()", &[]);
        let gas = chain
            .estimate(&messenger, &data)?
            .map_err(|e| format!("{name}: poke would fail: {}", explain(&e.data, &e.message)))?;
        let gas = gas.saturating_add(gas / 5).min(MAX_TX_GAS);
        let call = (messenger, data, gas);
        let sent = chain
            .wallet
            .send(&mut chain.node, now_ms, call, Class::Ends, Job::Poke);
        self.poked_ms[i] = Some(now_ms);
        sent.map_err(|e| refusal(&name, e))
    }

    /// Gets proofs for `wants`, messages of `source` that wait on chain
    /// `host`, and sends what is ready. Whether something will be soon.
    fn serve(&mut self, source: usize, host: usize, mut wants: Vec<Want>, now_ms: u64) -> bool {
        if wants.is_empty() || self.links[host].stopped.is_some() || !self.links[host].live {
            return false;
        }
        self.order(source, host, &mut wants, now_ms);
        let patience_ms = self.holds[host];
        let (chain, remote) = split(&mut self.chains, host);
        let outcome =
            self.links[host].prove(chain, remote, &wants, &self.config, now_ms, patience_ms);
        let mut busy = outcome.as_ref().map_or_else(|e| !e.operator, |_| true);
        if let Some(cost) = self.check(outcome).filter(|cost| *cost != 0) {
            // Whoever sends little and often pays for the roots it takes.
            let senders: BTreeSet<_> = wants.iter().map(|w| w.sender).collect();
            for sender in &senders {
                let part = cost / senders.len() as u128;
                self.shares[host].add(now_ms / DAY_MS, *sender, part);
            }
        }
        let link = &self.links[host];
        let unproven = wants.iter().filter(|w| link.proof_for(w).is_none());
        let longest = unproven.map(|w| now_ms.saturating_sub(w.since_ms)).max();
        if longest.unwrap_or_default() > patience_ms + UNPROVEN_MS {
            let name = &self.config.chains[1 - host].name;
            let e = format!("{name}: no certificate and proof for some messages in minutes");
            self.problems.push(e.into());
        }
        // Deliveries that promise as much as one the budget refused.
        let mut too_dear = u32::MAX;
        for want in wants {
            let held = self.links[host].proof_for(&want).cloned();
            let usable = held.as_ref().and_then(|h| h.usable_ms);
            if let Some(at) = usable.filter(|at| *at > now_ms) {
                // It waits out the verifier's delay, and lets others pass.
                self.entry(source, &want.id, |e| e.next_ms = at);
                continue;
            }
            // Behind those not looked at yet.
            self.entry(source, &want.id, |e| e.next_ms = now_ms);
            let patient = now_ms.saturating_sub(want.since_ms) >= patience_ms;
            let flying = self.chains[host].wallet.in_flight().count();
            let most = MAX_IN_FLIGHT[usize::from(want.phase != Phase::Deliver)];
            let (Some(held), true) = (held, patient && flying < most) else {
                continue;
            };
            if held.usable_ms.is_none() {
                continue;
            }
            let entries = &self.streams[source].entries;
            let (dst_gas, paid) = (entries[&want.id].dst_gas, entries[&want.id].paid);
            // Of those that reverted, one at a time: what it takes of a limit
            // shows in the estimate of the next.
            let again = |j: &Job| matches!(j, Job::Deliver(id) if entries.get(id).is_some_and(|e| e.paid != 0));
            if want.phase == Phase::Deliver
                && paid != 0
                && self.chains[host].wallet.in_flight().any(again)
            {
                continue;
            }
            if want.phase == Phase::Deliver && dst_gas >= too_dear {
                continue;
            }
            match self.act(source, host, &want, &held, now_ms) {
                Ok(()) => {}
                Err(Refused::Budget) => {
                    busy = false;
                    let name = &self.config.chains[host].name;
                    self.problems.push(refusal(name, Refused::Budget));
                    if want.phase != Phase::Deliver {
                        // The others need as much.
                        break;
                    }
                    too_dear = too_dear.min(dst_gas);
                }
                Err(e) => {
                    let e = refusal(&self.config.chains[host].name, e);
                    busy &= !e.operator;
                    self.problems.push(e);
                    break;
                }
            }
        }
        busy
    }

    /// Puts `wants` in the order they are served in: those the operator
    /// names, then the cheapest of each sender, then each one's second, and
    /// so on, so that nobody's many or dear messages stand before another's
    /// few; confirmations, which move no value, last.
    fn order(&self, source: usize, host: usize, wants: &mut [Want], now_ms: u64) {
        let entries = &self.streams[source].entries;
        let day = now_ms / DAY_MS;
        let cost = |w: &Want| {
            let e = &entries[&w.id];
            let gas = if w.phase == Phase::Deliver {
                e.dst_gas
            } else {
                e.callback_gas
            };
            (w.phase == Phase::Confirm, gas, e.nonce)
        };
        wants.sort_by_cached_key(cost);
        let mut ranks: BTreeMap<Address, usize> = BTreeMap::new();
        let mut keys = BTreeMap::new();
        for w in wants.iter() {
            let rank = ranks.entry(w.sender).or_default();
            let spent = self.shares[host].spent(day, &w.sender);
            let first = self.first(&entries[&w.id]);
            keys.insert(w.id, (!first, *rank, spent != 0, cost(w)));
            *rank += 1;
        }
        wants.sort_by_cached_key(|w| keys[&w.id]);
    }

    /// Whether the operator wants a message served before others.
    fn first(&self, entry: &Entry) -> bool {
        let first = &self.config.serve_first;
        first.contains(&entry.sender) || first.contains(&entry.recipient)
    }

    /// Whether `cost` more on chain `host` leaves enough for others: half of
    /// what there is for `class` goes to whoever comes first, the rest only
    /// to those who had less than their share.
    fn fair(&mut self, host: usize, entry: &Entry, cost: u128, class: Class, now_ms: u64) -> bool {
        let budget = &mut self.chains[host].wallet.budget;
        let _ = budget.left(now_ms, class);
        let fifths = if class == Class::Work { 3 } else { 1 };
        let whole = budget.limit / 5 * fifths;
        let spent = budget.spent[class as usize].saturating_add(cost);
        let own = self.shares[host].spent(now_ms / DAY_MS, &entry.sender);
        self.first(entry) || spent <= whole / 2 || own.saturating_add(cost) <= whole / SHARES
    }

    fn entry(&mut self, source: usize, id: &Hash, change: impl FnOnce(&mut Entry)) {
        self.streams[source].entries.get_mut(id).map(change);
    }

    /// Sends the transaction that `want` waits for, with the proofs of
    /// `held`. What only this message suffers from puts it off; an error
    /// stops the others as well.
    fn act(
        &mut self,
        source: usize,
        host: usize,
        want: &Want,
        held: &Held,
        now_ms: u64,
    ) -> Result<(), Refused> {
        let entry = self.streams[source].entries[&want.id].clone();
        let found = message(&mut self.chains[source], &want.id, entry.block);
        let Some(m) = found.map_err(Refused::Node)? else {
            // Or it is in another block than a node said.
            self.streams[source].distrust(now_ms);
            self.put_off(source, want, now_ms, None, "the node does not have it");
            return Ok(());
        };
        let values: Vec<_> = want.slots().iter().map(|s| &held.slots[s]).collect();
        let (data, job) = match want.phase {
            Phase::Deliver => (m.deliver(held.height, values[0]), Job::Deliver(want.id)),
            Phase::TimeOut => (
                m.time_out(held.height, values[0], values[1]),
                Job::TimeOut(want.id),
            ),
            Phase::Confirm => (m.confirm(held.height, values[0]), Job::Confirm(want.id)),
        };
        let chain = &mut self.chains[host];
        let messenger = chain.config.messenger;
        let time = chain.time;
        let estimate = chain.estimate(&messenger, &data).map_err(Refused::Node)?;
        let room = estimate.as_ref().err().and_then(|e| retry_at(&e.data));
        let room = room.filter(|at| *at > time);
        let limits = gas_limits(
            want.phase,
            (m.dst_gas, m.callback_gas),
            data.len(),
            estimate,
            entry.paid != 0 || entry.failures != 0,
            self.config.max_message_gas,
        );
        let limits = match limits {
            Ok(limits) => limits,
            Err(why) => {
                let wait_ms = room.map(|at| (at - time).min(3_600) * 1_000);
                self.put_off(source, want, now_ms, wait_ms, &why);
                return Ok(());
            }
        };
        let price = self.chains[host].wallet.fee();
        // The sender's share bears what it asked for, not the end itself.
        let (class, free) = match want.phase {
            Phase::Deliver => (Class::Work, 0),
            _ => (Class::Ends, end_gas(data.len())),
        };
        let last = limits.len() - 1;
        for (i, gas) in limits.into_iter().enumerate() {
            let cost = u128::from(gas.saturating_sub(free)).saturating_mul(price);
            if cost != 0 && !self.fair(host, &entry, cost, class, now_ms) {
                continue;
            }
            let chain = &mut self.chains[host];
            let call = (messenger, data.clone(), gas);
            match chain.wallet.send(&mut chain.node, now_ms, call, class, job) {
                Ok(()) => {
                    self.shares[host].add(now_ms / DAY_MS, entry.sender, cost);
                    return Ok(());
                }
                // A refund can go without the callback.
                Err(Refused::Budget) if i < last => {}
                Err(Refused::Node(why)) => {
                    self.put_off(source, want, now_ms, None, &why);
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
        let why = "its sender's share of the day's budget is used up";
        self.put_off(source, want, now_ms, Some(3_600_000), why);
        Ok(())
    }

    /// Leaves the message of `want` alone for `wait_ms`, or for longer each
    /// time.
    fn put_off(
        &mut self,
        source: usize,
        want: &Want,
        now_ms: u64,
        wait_ms: Option<u64>,
        why: &str,
    ) {
        let mut first = false;
        let left = want.deadline.saturating_sub(self.chains[1 - source].time);
        self.entry(source, &want.id, |e| {
            first = e.failures == 0;
            e.back_off(now_ms);
            if let Some(ms) = wait_ms {
                e.next_ms = now_ms + ms;
            }
            if want.phase == Phase::Deliver {
                e.wait_for_deadline(now_ms, left, MAX_PAID);
            }
        });
        if first {
            let line = format!("message {} put off: {why}", short(&want.id));
            self.lines.push(line);
        }
    }
}
