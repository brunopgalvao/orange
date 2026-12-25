//! The rounds: what each message needs next, and who pays for it.

use std::collections::{BTreeMap, BTreeSet};

use orange_abi::types::Hash;
use orange_bridge::abi;
use orange_bridge::messages::{CLOCK_SLOT, received_slot, sent_slot};

use crate::cache;
use crate::chain::{Chain, Job, Problem};
use crate::config::{ChainConfig, Config, Confirm, MAX_TX_GAS};
use crate::link::{Link, Want, explain, refusal, retry_at};
use crate::rpc::{Endpoint, Transport, hex};
use crate::stream::{Phase, Stream, message};
use crate::wallet::{Class, End, Refused, Signer};

/// Most messages looked at in one round.
const LOOKS: usize = 512;
/// Most transactions of one key on their way.
const MAX_IN_FLIGHT: usize = 16;
/// Reverted transactions after which a message is paid for once an hour.
const MAX_PAID: u32 = 3;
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
    poked_ms: [Option<u64>; 2],
    known: BTreeMap<String, bool>,
    lines: Vec<String>,
    problems: Vec<Problem>,
    saved_ms: Option<u64>,
    saved_spent: [u128; 2],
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
            poked_ms: [None; 2],
            known: BTreeMap::new(),
            lines: Vec::new(),
            problems: Vec::new(),
            saved_ms: None,
            saved_spent: [0; 2],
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
        let mut ready = true;
        for i in 0..2 {
            let chain = &mut self.chains[i];
            let ended = chain.wallet.sync(&mut chain.node, now_ms);
            let (ended, synced) = match ended {
                Ok(ended) => (ended, true),
                Err(e) => {
                    self.problems.push(e.into());
                    (Vec::new(), false)
                }
            };
            for (job, end) in ended {
                self.ended(i, job, end, now_ms);
            }
            let fresh = synced && {
                let outcome = self.chains[i].refresh(now_ms);
                self.check(outcome).is_some()
            };
            ready &= fresh;
            if fresh {
                let stale = self.chains[i].stale(now_ms);
                self.problems.extend(stale);
                let other = &self.config.chains[1 - i];
                let dst = (other.chain_id, other.messenger);
                let outcome = self.streams[i].scan(&mut self.chains[i], dst, now_ms);
                self.check(outcome);
            }
        }
        let mut busy = !ready;
        if ready {
            for host in 0..2 {
                let (chain, remote) = split(&mut self.chains, host);
                let link = &mut self.links[host];
                let mut outcome = link.keep(chain, remote, now_ms, self.holds[host]);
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
                let streams = &self.streams;
                self.links[host].release(|id| streams.iter().any(|s| s.entries.contains_key(id)));
            }
        }
        for i in 0..2 {
            busy |= self.links[i].rotating
                || self.chains[i].wallet.settling()
                || self.chains[i].wallet.in_flight().next().is_some()
                || !self.streams[i].complete(&self.chains[i], now_ms);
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
            End::Reverted => format!("{name}: reverted, not done: {what}"),
            End::Replaced => format!("{name}: outcome unknown, looking again: {what}"),
        });
        match end {
            End::Done => self.holds[i] /= 2,
            // Roots and clocks collide only with other relayers'.
            End::Reverted if id.is_none() => self.give_way(i),
            _ => {}
        }
        let mut entries = self.streams.iter_mut().map(|s| &mut s.entries);
        if let Some(entry) = id.and_then(|id| entries.find_map(|e| e.get_mut(&id))) {
            entry.next_ms = now_ms;
            if end == End::Reverted {
                entry.paid += 1;
                entry.raced = true;
            }
        }
    }

    /// Another relayer was faster on chain `i`: from now on this one acts
    /// later there, until its transactions go through again.
    fn give_way(&mut self, i: usize) {
        self.holds[i] = (2 * self.holds[i]).clamp(2_000, MAX_HOLD_MS);
    }

    /// Looks at the due messages of chain `source` and returns what they
    /// want on each chain, and whether some wait for the clock.
    fn look(&mut self, source: usize, now_ms: u64) -> Result<([Vec<Want>; 2], bool), Problem> {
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
            .map(|(id, e)| (e.failures, e.old, e.next_ms, e.block, *id))
            .collect();
        due.sort_unstable();
        due.truncate(LOOKS);
        let ids: Vec<Hash> = due.into_iter().map(|d| d.4).collect();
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
            if std::mem::take(&mut entry.raced) {
                match entry.phase {
                    Some(Phase::Deliver) if delivered => lost[destination] = true,
                    Some(_) if number(sent) != 1 => lost[source] = true,
                    _ => {}
                }
            }
            if over {
                entries.remove(id);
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
            if entry.paid >= MAX_PAID {
                // The node said each time that it would go through. Once
                // more in an hour, or when the deadline changes what to do.
                entry.paid -= 1;
                let wait = if phase == Phase::Deliver { left } else { 3_600 };
                entry.next_ms = now_ms + wait.min(3_600) * 1_000;
                continue;
            }
            wants[host].push(Want {
                id: *id,
                phase,
                height,
                deadline: entry.deadline,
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
        if self.poked_ms[i].is_some_and(recent) || chain.wallet.in_flight().any(|j| *j == Job::Poke)
        {
            return Ok(());
        }
        let messenger = chain.config.messenger;
        let name = chain.config.name.clone();
        let data = abi::call("poke()", &[]);
        let gas = chain
            .estimate(&messenger, &data)?
            .map_err(|e| format!("{name}: poke would fail: {}", explain(&e.data, &e.message)))?;
        let call = (messenger, data, gas + gas / 5);
        let sent = chain
            .wallet
            .send(&mut chain.node, now_ms, call, Class::Work, Job::Poke);
        self.poked_ms[i] = Some(now_ms);
        sent.map_err(|e| refusal(&name, e))
    }

    /// Gets proofs for `wants`, messages of `source` that wait on chain
    /// `host`, and sends what is ready. Whether something will be soon.
    fn serve(&mut self, source: usize, host: usize, wants: Vec<Want>, now_ms: u64) -> bool {
        if wants.is_empty() || self.links[host].stopped.is_some() || !self.links[host].live {
            return false;
        }
        let patience_ms = self.holds[host];
        let (chain, remote) = split(&mut self.chains, host);
        let outcome =
            self.links[host].prove(chain, remote, &wants, &self.config, now_ms, patience_ms);
        let mut busy = outcome.as_ref().map_or_else(|e| !e.operator, |()| true);
        self.check(outcome);
        let link = &self.links[host];
        let unproven = wants.iter().filter(|w| link.proof_for(w).is_none());
        let longest = unproven.map(|w| now_ms.saturating_sub(w.since_ms)).max();
        if longest.unwrap_or_default() > patience_ms + UNPROVEN_MS {
            let name = &self.config.chains[1 - host].name;
            let e = format!("{name}: no certificate and proof for some messages in minutes");
            self.problems.push(e.into());
        }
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
            let (Some(held), true) = (held, patient && flying < MAX_IN_FLIGHT) else {
                continue;
            };
            if held.usable_ms.is_none() {
                continue;
            }
            match self.act(source, host, &want, &held, now_ms) {
                Ok(()) => {}
                Err(e) => {
                    busy &= !e.operator;
                    self.problems.push(e);
                    break;
                }
            }
        }
        busy
    }

    fn entry(&mut self, source: usize, id: &Hash, change: impl FnOnce(&mut crate::stream::Entry)) {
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
        held: &crate::link::Held,
        now_ms: u64,
    ) -> Result<(), Problem> {
        let block = self.streams[source].entries[&want.id].block;
        let to = self.config.chains[1 - source].chain_id;
        let Some(m) = message(&mut self.chains[source], &want.id, block, to)? else {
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
        let max = self.config.max_message_gas;
        let mut until = None;
        let refused = match chain.estimate(&messenger, &data)? {
            Err(e) => {
                until = retry_at(&e.data).filter(|at| *at > time);
                explain(&e.data, &e.message)
            }
            Ok(gas) if want.phase == Phase::Deliver && gas > max => {
                format!("needs {gas} gas, more than maxMessageGas")
            }
            Ok(gas) => {
                // A callback without enough gas fails quietly, so that no
                // estimate shows what it needs (spec 26 §4). One that asks
                // for too much does not get it: the refund matters more.
                let callback = match want.phase {
                    Phase::Deliver => 0,
                    _ => (u64::from(m.callback_gas) + 15_000) * 64 / 63 + 30_000,
                };
                let plenty = gas + gas / 5;
                let gas = plenty.max((plenty + callback).min(max)).min(MAX_TX_GAS);
                let call = (messenger, data, gas);
                let sent = chain
                    .wallet
                    .send(&mut chain.node, now_ms, call, Class::Work, job);
                match sent {
                    Ok(()) => return Ok(()),
                    Err(Refused::Node(why)) => why,
                    Err(e) => return Err(refusal(&chain.config.name, e)),
                }
            }
        };
        let wait_ms = until.map(|at| (at - time).min(3_600) * 1_000);
        self.put_off(source, want, now_ms, wait_ms, &refused);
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
        self.entry(source, &want.id, |e| {
            first = e.failures == 0;
            e.back_off(now_ms);

            if let Some(ms) = wait_ms {
                e.next_ms = now_ms + ms;
            }
        });
        if first {
            let line = format!("message {} put off: {why}", short(&want.id));
            self.lines.push(line);
        }
    }
}
