//! What one chain, the host, knows of the other, the remote: the route, the
//! light client behind its verifier, the key set the client holds, and the
//! state roots with the proofs taken against them.

use std::collections::{BTreeMap, BTreeSet};

use orange_abi::types::{Address, Hash};
use orange_bridge::abi::{self, Value as Abi};
use orange_bridge::messages::{CLOCK_SLOT, SlotValue, received_slot, sent_slot};
use serde_json::{Value, json};

use crate::chain::{Chain, Job, NoProof, Problem};
use crate::config::{Config, MAX_TX_GAS};
use crate::rpc::{hex, quantity64, unhex, unhex_array};
use crate::stream::Phase;
use crate::wallet::{Class, Refused};

/// Most roots whose proofs are kept, and most slots proven against one.
const MAX_HELD: usize = 64;
const MAX_SLOTS: usize = 512;
/// How a node says that a call ran past its query budget.
const PAST_BUDGET: &str = "execution aborted";
/// Enough for `submit` and `rotate`, which take 0.23 and 0.24 million (spec
/// 17 §8).
const VERIFY_GAS: u64 = 500_000;
/// How long to wait before a handoff is tried again.
const RETRY_MS: u64 = 30_000;
/// How long a root that was submitted may take to show.
const SETTLE_MS: u64 = 10_000;

/// A message that waits for a proof of the remote's state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Want {
    /// Its id.
    pub id: Hash,
    /// What it waits for.
    pub phase: Phase,
    /// The remote height from which on that is provable, 0 if only a proof
    /// tells.
    pub height: u64,
    /// Its deadline.
    pub deadline: u64,
    /// Since when it waits.
    pub since_ms: u64,
}

impl Want {
    /// The slots its proof shows.
    #[must_use]
    pub fn slots(&self) -> Vec<Hash> {
        match self.phase {
            Phase::Deliver => vec![sent_slot(&self.id)],
            Phase::TimeOut => vec![CLOCK_SLOT, received_slot(&self.id)],
            Phase::Confirm => vec![received_slot(&self.id)],
        }
    }

    /// Whether `held` shows what it needs.
    fn shown(&self, held: &Held) -> bool {
        let values: Option<Vec<u64>> = self
            .slots()
            .iter()
            .map(|s| held.slots.get(s).map(SlotValue::number))
            .collect();
        match (self.phase, values.as_deref()) {
            (Phase::Deliver, Some([sent])) => *sent == 1,
            (Phase::TimeOut, Some([clock, received])) => *clock >= self.deadline && *received == 0,
            (Phase::Confirm, Some([received])) => *received != 0,
            _ => false,
        }
    }
}

/// A root of the remote, and what was proven against it while the remote
/// still had its state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    /// The remote height.
    pub height: u64,
    /// Its state root.
    pub root: Hash,
    /// The messenger's slots.
    pub slots: BTreeMap<Hash, SlotValue>,
    /// The messages they were taken for.
    pub ids: BTreeSet<Hash>,
    /// When it was taken.
    pub at_ms: u64,
    /// When the verifier accepts it, if that is known.
    pub usable_ms: Option<u64>,
}

/// A host's view of the remote.
#[derive(Debug, Default)]
pub struct Link {
    /// The route's verifier.
    pub verifier: Address,
    /// The light client it reads.
    pub client: Address,
    /// Seconds a root waits.
    pub delay: u64,
    max_key_age: u64,
    key_id: u64,
    previous: u64,
    latest: u64,
    /// Whether the client takes roots.
    pub live: bool,
    /// Why the route takes no proofs now, if it does not.
    pub stopped: Option<String>,
    /// Whether the route is closed to deliveries.
    pub closed: bool,
    /// Whether a key handoff is on its way.
    pub rotating: bool,
    /// Roots, the oldest first.
    pub held: Vec<Held>,
    last_root_ms: Option<u64>,
    /// The key set to hand over, and when it was first seen.
    handoff: Option<(u64, u64)>,
    /// The last key set handed over, and when.
    rotated: Option<(u64, u64)>,
}

fn num(v: u64) -> Abi {
    Abi::uint(u128::from(v))
}

/// Word `i` of a call's answer as an integer, `u64::MAX` if it is larger.
fn word(out: &[u8], i: usize) -> Option<u64> {
    let word = out.get(32 * i..32 * i + 32)?;
    let low = u64::from_be_bytes(word[24..].try_into().ok()?);
    Some(if word[..24] == [0; 24] { low } else { u64::MAX })
}

fn address(out: &[u8], i: usize) -> Option<Address> {
    out.get(32 * i + 12..32 * i + 32)?.try_into().ok()
}

/// Sends a call to a contract that keeps the link going, if it goes through.
fn upkeep(
    host: &mut Chain,
    now_ms: u64,
    (to, data): (Address, Vec<u8>),
    class: Class,
    job: Job,
) -> Result<(), Problem> {
    let name = host.config.name.clone();
    let gas = match host.estimate(&to, &data)? {
        Ok(gas) => (gas + gas / 5).min(MAX_TX_GAS),
        // Verifying a certificate takes more than a node gives a query while
        // the chain computes pairings in its kernel (spec 19 §5).
        Err(e) if e.data.is_empty() && e.message.starts_with(PAST_BUDGET) => VERIFY_GAS,
        Err(e) => {
            let why = explain(&e.data, &e.message);
            if DONE.contains(&why.as_str()) {
                // Another relayer was faster by a block.
                return Ok(());
            }
            return Err(format!("{name}: {job:?} would fail: {why}").into());
        }
    };
    let sent = host
        .wallet
        .send(&mut host.node, now_ms, (to, data, gas), class, job);
    sent.map_err(|e| refusal(&name, e))
}

/// The problem that a refused transaction is.
#[must_use]
pub fn refusal(name: &str, refused: Refused) -> Problem {
    match refused {
        Refused::Later(why) => format!("{name}: {why}").into(),
        Refused::Node(why) => format!("{name}: transaction refused: {why}").into(),
        Refused::Budget => Problem::operator(format!("{name}: the day's budget is used up")),
        Refused::Funds => Problem::operator(format!("{name}: the relayer's account needs funds")),
    }
}

/// The errors that say that what was to be done is done.
const DONE: [&str; 3] = ["NotNewer", "NotMonotonic", "AlreadyObserved"];

/// The errors a relayer meets, by their signature.
const ERRORS: [&str; 25] = [
    "NotNewer()",
    "AlreadyDelivered(bytes32)",
    "NotProven(bytes32)",
    "Expired(uint64)",
    "NotExpired(uint64,uint64)",
    "WrongDestination()",
    "WrongSource()",
    "WrongStatus(bytes32,uint8)",
    "InsufficientGas(uint32)",
    "NoReceiver()",
    "DeliveryFailed(bytes)",
    "NoRoute(uint64)",
    "RoutePaused(uint64,uint64)",
    "RouteClosed(uint64)",
    "VerifierSuspended(uint64,uint64)",
    "OverLimit(address,uint256,uint64)",
    "UnknownHeight(uint64)",
    "TooEarly(uint64)",
    "Revoked(uint64)",
    "BadProof()",
    "AlreadyObserved(uint64)",
    "NotMonotonic()",
    "KeyExpired()",
    "InvalidCertificate()",
    "IsPaused()",
];

/// The name of the error `data` begins with, else the node's words.
#[must_use]
pub fn explain(data: &[u8], message: &str) -> String {
    let named = |e: &&&str| data.get(..4) == Some(&abi::call(e, &[])[..4]);
    let name = ERRORS.iter().find(named);
    name.map_or_else(
        || message.to_owned(),
        |e| e.split('(').next().unwrap_or_default().to_owned(),
    )
}

/// When the limit that `data` reports as exceeded has room again, in the
/// chain's seconds.
#[must_use]
pub fn retry_at(data: &[u8]) -> Option<u64> {
    let over = abi::call("OverLimit(address,uint256,uint64)", &[]);
    (data.get(..4)? == &over[..4]).then_some(())?;
    word(&data[4..], 2)
}

impl Link {
    /// Reads the route and the light client at `host`, and moves the client
    /// along the remote's key sets.
    ///
    /// # Errors
    /// What is wrong with the link.
    pub fn keep(
        &mut self,
        host: &mut Chain,
        remote: &mut Chain,
        now_ms: u64,
        patience_ms: u64,
    ) -> Result<(), Problem> {
        (self.live, self.rotating) = (false, false);
        self.read_route(host, remote)?;
        let calls = [
            "keyId()",
            "previousKeyId()",
            "latestHeight()",
            "paused()",
            "maxKeyAge()",
        ];
        let calls = calls.map(|c| (self.client, abi::call(c, &[])));
        let out = host.view(&calls)?;
        let fields: Option<Vec<u64>> = out.iter().map(|o| word(o, 0)).collect();
        let name = host.config.name.clone();
        let Some(&[key, previous, latest, paused, age]) = fields.as_deref() else {
            return Err(Problem::operator(format!(
                "{name}: {} is no light client",
                hex(&self.client)
            )));
        };
        (self.key_id, self.previous, self.latest) = (key, previous, latest);
        self.max_key_age = age;
        if paused != 0 {
            return Err(Problem::operator(format!(
                "{name}: the light client {} is paused by its owner",
                hex(&self.client)
            )));
        }
        self.live = true;
        self.follow_keys(host, remote, now_ms, patience_ms)
    }

    fn read_route(&mut self, host: &mut Chain, remote: &Chain) -> Result<(), Problem> {
        let name = host.config.name.clone();
        let id = remote.config.chain_id;
        let call = abi::call("routeOf(uint64)", &[num(id)]);
        let out = host.view(&[(host.config.messenger, call)])?.remove(0);
        let field = |i| word(&out, i).unwrap_or_default();
        if field(2) == 0 {
            let e = format!("{name}: the messenger has no route to chain {id}");
            return Err(Problem::operator(e));
        }
        if address(&out, 0) != Some(remote.config.messenger) {
            let e = format!("{name}: the route to chain {id} is to another messenger");
            return Err(Problem::operator(e));
        }
        let verifier = address(&out, 1).unwrap_or_default();
        if verifier != self.verifier || self.client == [0; 20] {
            let calls = ["lightClient()", "delay()"].map(|c| (verifier, abi::call(c, &[])));
            let out = host.view(&calls)?;
            let (Some(client), Some(delay)) = (address(&out[0], 0), word(&out[1], 0)) else {
                let e = format!("{name}: {} is no OrangeStateVerifier", hex(&verifier));
                return Err(Problem::operator(e));
            };
            if self.verifier != verifier && self.verifier != [0; 20] {
                self.held.clear();
            }
            (self.verifier, self.client, self.delay) = (verifier, client, delay);
        }
        self.closed = field(8) != 0;
        // A pause stops messages, never the client's upkeep.
        let stopped = [(field(6), "paused"), (field(7), "suspended")];
        let stopped = stopped.iter().find(|(until, _)| host.time < *until);
        self.stopped = stopped.map(|(until, what)| {
            format!("{name}: the route to chain {id} is {what} until {until}")
        });
        Ok(())
    }

    /// Hands the client every key set in turn (spec 17 §5): one that stays
    /// behind can be deceived by keys whose holders have left.
    fn follow_keys(
        &mut self,
        host: &mut Chain,
        remote: &mut Chain,
        now_ms: u64,
        patience_ms: u64,
    ) -> Result<(), Problem> {
        let active = remote.own("orange_getGroupKey", json!([]))?;
        // Before the first key set there is nothing to follow, and a node
        // that lags answers with an older one.
        let active = quantity64(&active["keyId"]).unwrap_or_default();
        if active <= self.key_id {
            return Ok(());
        }
        let name = host.config.name.clone();
        let held = format!("{:#x}", self.key_id);
        let found = remote.own("orange_getRotation", json!([held]))?;
        if found.is_null() {
            let previous = format!("{:#x}", self.previous);
            let state = remote.own("orange_getRecovery", json!([held, previous]))?;
            if state["stranded"] != json!(true) {
                return Ok(());
            }
            self.live = false;
            let call = state["recovery"]["calldata"].as_str();
            let how = call.map_or_else(
                || "the chain has no handoff that recovers it yet".to_owned(),
                |call| format!("its owner calls pause(), then {call}, then unpause()"),
            );
            return Err(Problem::operator(format!(
                "{name}: the light client {} is stranded on key set {} (spec 17 §5.4): {how}",
                hex(&self.client),
                self.key_id
            )));
        }
        let to = quantity64(&found["to"]).unwrap_or_default();
        if to > self.key_id.saturating_add(self.max_key_age) {
            self.live = false;
            return Err(Problem::operator(format!(
                "{name}: the light client {} holds key set {}, too old for the handoff to {to}: deploy another",
                hex(&self.client),
                self.key_id
            )));
        }
        self.rotating = true;
        let since = match self.handoff {
            Some((key, since)) if key == to => since,
            _ => now_ms,
        };
        self.handoff = Some((to, since));
        if now_ms.saturating_sub(since) < patience_ms {
            return Ok(());
        }
        let job = Job::Rotate(to);
        // What a node says of a handoff may be wrong, and not every node can
        // try it first: one attempt in a while.
        let tried = self
            .rotated
            .is_some_and(|(key, at)| key == to && now_ms.saturating_sub(at) < RETRY_MS);
        let flying = |j: &Job| matches!(j, Job::Rotate(_));
        if tried || host.wallet.in_flight().any(flying) {
            return Ok(());
        }
        let data = calldata(remote, &found, "rotate(uint64,bytes,bytes)")?;
        upkeep(host, now_ms, (self.client, data), Class::Keys, job)?;
        self.rotated = Some((to, now_ms));
        Ok(())
    }

    /// Looks at what became of the roots held: which the verifier accepts,
    /// which wait, and which never will be.
    ///
    /// # Errors
    /// If the host does not answer, or stores a root the remote never had.
    pub fn check_held(&mut self, host: &mut Chain, now_ms: u64) -> Result<(), Problem> {
        let ask = |h: &Held| {
            let height = [num(h.height)];
            [
                (self.client, abi::call("stateRoots(uint64)", &height)),
                (self.verifier, abi::call("revoked(uint64)", &height)),
                (self.verifier, abi::call("observedAt(uint64)", &height)),
            ]
        };
        let calls: Vec<_> = self.held.iter().flat_map(ask).collect();
        let out = host.view(&calls)?;
        let mut forged = None;
        let mut observe = None;
        let mut at = 0;
        let (latest, delay, time) = (self.latest, self.delay, host.time);
        let flying: Vec<Job> = host.wallet.in_flight().copied().collect();
        self.held.retain_mut(|h| {
            let [root, revoked, observed] = [&out[at], &out[at + 1], &out[at + 2]];
            at += 3;
            if root[..] == [0; 32] {
                // Not there yet, or another root took its place.
                let settling = now_ms.saturating_sub(h.at_ms) < SETTLE_MS;
                return flying.contains(&Job::Root(h.height)) || (latest < h.height && settling);
            }
            if root[..] != h.root {
                forged = Some(h.height);
                return false;
            }
            let seen = word(observed, 0).unwrap_or_default();
            h.usable_ms = match (delay, seen) {
                (0, _) => Some(now_ms),
                (_, 0) => {
                    observe = Some(h.height);
                    None
                }
                _ => {
                    let left = (seen.saturating_add(delay)).saturating_sub(time);
                    Some(now_ms.saturating_add(left.saturating_mul(1_000)))
                }
            };
            word(revoked, 0) == Some(0)
        });
        if let Some(height) = forged {
            self.live = false;
            return Err(Problem::operator(format!(
                "{}: the light client {} holds a root of height {height} that the chain never had: have the guardian suspend the verifier",
                host.config.name,
                hex(&self.client)
            )));
        }
        if let Some(height) = observe {
            let job = Job::Observe(height);
            if !flying.contains(&job) {
                let data = abi::call("observe(uint64)", &[num(height)]);
                upkeep(host, now_ms, (self.verifier, data), Class::Work, job)?;
            }
        }
        Ok(())
    }

    /// The root that shows what `want` needs: the one that serves it first.
    #[must_use]
    pub fn proof_for(&self, want: &Want) -> Option<&Held> {
        let shown = self.held.iter().filter(|h| want.shown(h));
        shown.min_by_key(|h| h.usable_ms.unwrap_or(u64::MAX))
    }

    /// Sees to it that the messages of `wants` get their proofs: against the
    /// client's newest root if it shows them, else against a new one, which
    /// is paid for only once the proofs are here.
    ///
    /// # Errors
    /// What is in the way.
    pub fn prove(
        &mut self,
        host: &mut Chain,
        remote: &mut Chain,
        wants: &[Want],
        config: &Config,
        now_ms: u64,
        patience_ms: u64,
    ) -> Result<(), Problem> {
        // Without a delay a root serves until the next: only the newest
        // stored one and those on their way are of use.
        if self.delay == 0 {
            let newest = self.held.iter().rposition(|h| h.usable_ms.is_some());
            self.held.drain(..newest.unwrap_or_default());
        }
        let mut open: Vec<&Want> = wants
            .iter()
            .filter(|w| self.proof_for(w).is_none())
            .collect();
        if open.is_empty() || !self.live {
            return Ok(());
        }
        let latest = self.latest;
        let newest = self.held.iter().find(|h| h.height == latest);
        let known =
            |w: &Want| newest.is_some_and(|h| w.slots().iter().all(|s| h.slots.contains_key(s)));
        // Those the client's newest root may show, as far as is known.
        let by_latest: Vec<&Want> = open
            .iter()
            .filter(|w| latest != 0 && w.height <= latest && !known(w))
            .copied()
            .collect();
        if !by_latest.is_empty() {
            let out = host.view(&[
                (self.client, abi::call("stateRoots(uint64)", &[num(latest)])),
                (self.verifier, abi::call("revoked(uint64)", &[num(latest)])),
            ])?;
            let root = out[0].clone().try_into().unwrap_or_default();
            if word(&out[1], 0) == Some(0) {
                // Without success the remote no longer keeps that state.
                self.take(remote, latest, root, &by_latest, now_ms)?;
            }
            open.retain(|w| self.proof_for(w).is_none());
        }
        let interval = config.root_interval_ms.max(self.delay * 1_000 / 32);
        let soon = self
            .last_root_ms
            .is_some_and(|last| now_ms.saturating_sub(last) < interval);
        let waiting = |w: &&&Want| now_ms.saturating_sub(w.since_ms) >= patience_ms;
        let on_the_way = host.wallet.in_flight().any(|j| matches!(j, Job::Root(_)));
        let lowest = open.iter().filter(waiting).map(|w| w.height).min();
        let Some(lowest) = lowest.map(|h| h.max(latest + 1)) else {
            return Ok(());
        };
        if soon || on_the_way || self.rotating || self.held.len() >= MAX_HELD {
            return Ok(());
        }
        let (height, key) = (format!("{lowest:#x}"), format!("{:#x}", self.key_id));
        let found = remote.own("orange_getCoveringProof", json!([height, key]))?;
        if found.is_null() {
            return Ok(());
        }
        let anchor = quantity64(&found["anchorHeight"]).unwrap_or_default();
        let root: Hash = unhex_array(&found["anchorRoot"]).unwrap_or_default();
        if anchor < lowest {
            return Ok(());
        }
        let data = calldata(remote, &found, "submit(bytes,bytes)")?;
        open.retain(|w| w.height <= anchor);
        if !self.take(remote, anchor, root, &open, now_ms)? {
            return Ok(());
        }
        if open.iter().all(|w| self.proof_for(w).is_none()) {
            // Nothing worth paying for yet.
            self.held.retain(|h| h.height != anchor);
            return Ok(());
        }
        let job = Job::Root(anchor);
        let sent = upkeep(host, now_ms, (self.client, data), Class::Work, job);
        match sent {
            Ok(()) => self.last_root_ms = Some(now_ms),
            Err(_) => self.held.retain(|h| h.height != anchor),
        }
        sent
    }

    /// Takes the proofs of `wants` against `root`, the remote's state root of
    /// `height`; false if the remote no longer has that state.
    fn take(
        &mut self,
        remote: &mut Chain,
        height: u64,
        root: Hash,
        wants: &[&Want],
        now_ms: u64,
    ) -> Result<bool, Problem> {
        let mut slots: Vec<Hash> = wants.iter().flat_map(|w| w.slots()).collect();
        slots.sort_unstable();
        slots.dedup();
        slots.truncate(MAX_SLOTS);
        let values = match remote.prove(height, &root, &slots) {
            Ok(values) => values,
            Err(NoProof::Refused(_)) => return Ok(false),
            Err(NoProof::Failed(e)) => return Err(e.into()),
        };
        let at = self.held.iter().position(|h| h.height == height);
        let at = at.unwrap_or_else(|| {
            self.held.push(Held {
                height,
                root,
                slots: BTreeMap::new(),
                ids: BTreeSet::new(),
                at_ms: now_ms,
                usable_ms: None,
            });
            self.held.len() - 1
        });
        let held = &mut self.held[at];
        if held.slots.len() + slots.len() > 2 * MAX_SLOTS {
            held.slots.clear();
            held.ids.clear();
        }
        held.ids.extend(wants.iter().map(|w| w.id));
        held.slots.extend(slots.into_iter().zip(values));
        if self.delay == 0 && height == self.latest {
            held.usable_ms = Some(now_ms);
        }
        Ok(true)
    }

    /// Lets go of roots that serve none of the messages that `waits` knows.
    pub fn release(&mut self, waits: impl Fn(&Hash) -> bool) {
        self.held.retain(|h| h.ids.iter().any(&waits));
    }
}

/// The calldata in a node's answer, if it is for `function`: the answer of a
/// lying node must not become another call.
fn calldata(remote: &mut Chain, answer: &Value, function: &str) -> Result<Vec<u8>, String> {
    let data = answer["calldata"].as_str().and_then(unhex);
    let selector = &abi::call(function, &[])[..4];
    data.filter(|d| d.starts_with(selector)).ok_or_else(|| {
        let e = format!("{}: no calldata of {function}", remote.node.url());
        remote.node.rotate();
        e
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::testing::chain;

    #[test]
    fn what_another_relayer_did_first_is_no_problem() {
        let mut host = chain(|_| {
            let data = hex(&abi::call("NotNewer()", &[]));
            Err(json!({"message": "execution reverted", "data": data}))
        });
        let call = ([1; 20], vec![]);
        let done = upkeep(&mut host, 0, call.clone(), Class::Keys, Job::Rotate(1));
        assert_eq!(done, Ok(()));
        let mut host = chain(|_| Err(json!({"message": "execution reverted"})));
        let failed = upkeep(&mut host, 0, call, Class::Keys, Job::Rotate(1));
        assert_eq!(
            failed.unwrap_err().text,
            "north: Rotate(1) would fail: execution reverted"
        );
    }

    #[test]
    fn a_root_holds_a_limited_number_of_proofs() {
        let mut remote = chain(|_| Err(json!({"message": "not asked"})));
        let mut link = Link::default();
        assert_eq!(link.take(&mut remote, 5, [1; 32], &[], 0), Ok(true));
        for n in 0..=2 * MAX_SLOTS {
            let mut slot = [0; 32];
            slot[..8].copy_from_slice(&(n as u64).to_be_bytes());
            let (value, proof) = ([0; 32], vec![]);
            let held = &mut link.held[0];
            held.slots.insert(slot, SlotValue { value, proof });
        }
        assert_eq!(link.take(&mut remote, 5, [1; 32], &[], 0), Ok(true));
        assert!(link.held.len() == 1 && link.held[0].slots.is_empty());
    }
}
