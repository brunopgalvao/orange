//! What one chain, the host, knows of the other, the remote: the route, the
//! light client behind its verifier, the key set the client holds, and the
//! state roots with the proofs taken against them.

use std::collections::{BTreeMap, BTreeSet};

use orange_abi::bridge::anchor;
use orange_abi::types::{Address, Hash};
use orange_bridge::abi::{self, Value as Abi};
use orange_bridge::messages::{CLOCK_SLOT, SlotValue, received_slot, sent_slot};
use orange_trie::keccak256;
use serde_json::{Value, json};

use crate::chain::{Chain, Job, NoProof, Problem, word};
use crate::config::{Config, MAX_TX_GAS};
use crate::rpc::{hex, quantity64, unhex, unhex_array};
use crate::stream::{MAX_SPAN, Phase};
use crate::wallet::{Class, Refused};

/// Most roots whose proofs are kept, and most slots proven against one.
const MAX_HELD: usize = 64;
const MAX_SLOTS: usize = 1_024;
/// Enough for `submit` and `rotate`, which take 0.23 and 0.24 million (spec
/// 17 §8).
const VERIFY_GAS: u64 = 500_000;
/// How long to wait before a handoff is tried again, twice as long each
/// time, and at most.
const RETRY_MS: u64 = 30_000;
const MAX_RETRY_MS: u64 = 3_600_000;
/// Rounds in which a root of the light client must look forged, and nodes of
/// each chain that must say so, before it is said to be.
const DOUBTS: usize = 3;
/// How long to look for so many nodes if others do not answer or lag.
const DOUBT_MS: u64 = 300_000;
/// How far two chains' clocks may be apart.
const SKEW_MS: u64 = 10_000;
/// Most roots compared with the remote's in one round.
const MAX_COMPARED: usize = 256;
/// Blocks looked at again for them, as the node asked may have lagged.
const MARGIN: u64 = 256;
/// How long a root that was submitted may take to show.
const SETTLE_MS: u64 = 10_000;

/// A root of the light client that some node speaks against.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Doubt {
    height: u64,
    since_ms: u64,
    /// Rounds in which a node did.
    rounds: usize,
    /// The nodes asked in them, of the client's chain and of the remote.
    nodes: [BTreeSet<usize>; 2],
}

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
    /// Who sent it.
    pub sender: Address,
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
    /// How many key sets one handoff may pass over; `None` if the light
    /// client could not be read this round, or is paused.
    max_key_age: Option<u64>,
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
    /// The key set from which only its owner can help the light client on.
    stuck: Option<u64>,
    /// Roots, the oldest first.
    pub held: Vec<Held>,
    last_root_ms: Option<u64>,
    /// The key set to hand on from, and when that was first due.
    handoff: Option<(u64, u64)>,
    /// The key set last handed on from, when, and how often.
    rotated: Option<(u64, u64, u32)>,
    /// The client's highest root that was compared with the remote's, and
    /// the host's block at which that was done.
    compared: (u64, u64),
    /// A height whose root in the client is not the remote's, and in how
    /// many rounds it was not.
    doubted: Option<Doubt>,
}

fn num(v: u64) -> Abi {
    Abi::uint(u128::from(v))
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
        Ok(gas) => gas.saturating_add(gas / 5).min(MAX_TX_GAS),
        // Verifying a certificate takes more than a node gives a query while
        // the chain computes pairings in its kernel (spec 19 §5).
        Err(e) if e.gave_up() => VERIFY_GAS,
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
    /// Reads the route and the light client at `host`, and compares what the
    /// client holds with the remote.
    ///
    /// # Errors
    /// What is wrong with the link.
    pub fn keep(
        &mut self,
        host: &mut Chain,
        remote: &mut Chain,
        now_ms: u64,
    ) -> Result<(), Problem> {
        (self.live, self.max_key_age) = (false, None);
        let rotating = std::mem::take(&mut self.rotating);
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
        if paused != 0 {
            return Err(Problem::operator(format!(
                "{name}: the light client {} is paused by its owner",
                hex(&self.client)
            )));
        }
        (self.max_key_age, self.rotating) = (Some(age), rotating);
        // What the client holds is looked at even while its keys cannot
        // follow, and the keys followed whatever it holds.
        self.live = self.stuck != Some(key);
        let honest = self.compare(host, remote, now_ms);
        if honest.as_ref().is_err_and(|e| e.operator) {
            self.live = false;
        }
        honest
    }

    /// Compares the roots that the client was given since the last time with
    /// the remote's own, whoever submitted them: one the remote never had
    /// means that its keys, or the client, are in wrong hands.
    fn compare(
        &mut self,
        host: &mut Chain,
        remote: &mut Chain,
        now_ms: u64,
    ) -> Result<(), Problem> {
        let (latest, block) = (self.latest, host.head());
        let doubted = self.doubted.as_ref().map(|d| d.height);
        if doubted.is_none() && (latest == self.compared.0 || latest == 0) {
            self.compared = (latest, block);
            return Ok(());
        }
        // Several may have come at once, the forged one not the last.
        let mut heights = BTreeSet::from([latest]);
        heights.extend(doubted);
        let from = self.compared.1.saturating_sub(MARGIN);
        let from = from.max(block.saturating_sub(MAX_SPAN)).max(host.base);
        let filter = json!({
            "address": hex(&self.client),
            "fromBlock": format!("{from:#x}"),
            "toBlock": format!("{block:#x}"),
            "topics": [hex(&keccak256(b"StateRootStored(uint64,bytes32,uint64,bytes32)"))],
        });
        let logs = host.node.call("eth_getLogs", json!([filter]))?;
        // The newest is compared even if the node refuses these.
        let logs = logs.unwrap_or_default();
        let height = |log: &Value| {
            let topic = unhex_array::<32>(&log["topics"][1])?;
            word(&topic, 0)
        };
        let given = logs.as_array().into_iter().flatten().rev();
        heights.extend(given.filter_map(height).take(MAX_COMPARED));
        let calls: Vec<_> = heights
            .iter()
            .flat_map(|h| {
                [
                    (self.client, abi::call("stateRoots(uint64)", &[num(*h)])),
                    (self.verifier, abi::call("revoked(uint64)", &[num(*h)])),
                ]
            })
            .collect();
        let held = host.view(&calls)?;
        let theirs = remote.roots(&heights.iter().copied().collect::<Vec<_>>())?;
        let mut wrong = None;
        for ((height, held), theirs) in heights.iter().zip(held.chunks(2)).zip(theirs) {
            let gone = held[0][..] == [0; 32] || word(&held[1], 0) != Some(0);
            let same = theirs.is_some_and(|root| held[0][..] == root);
            if !gone && !same {
                wrong = wrong.or(Some((*height, theirs.is_none())));
            }
        }
        let Some((height, ahead)) = wrong else {
            (self.compared, self.doubted) = ((latest, block), None);
            return Ok(());
        };
        let seen_ms = now_ms.max(host.time.saturating_mul(1_000));
        let mut doubt = self.doubted.take().filter(|d| d.height == height);
        let doubt = doubt.get_or_insert_with(|| Doubt {
            height,
            since_ms: seen_ms,
            rounds: 0,
            nodes: Default::default(),
        });
        // A root is of a block that was there when the client held it. A node
        // without that block says nothing until its own head is later.
        let later = remote.time.saturating_mul(1_000) >= doubt.since_ms.saturating_add(SKEW_MS);
        if ahead && (height <= remote.height || !later) {
            if height <= remote.height {
                // This node ought to have the header.
                remote.turn(now_ms);
            }
            self.doubted = Some(doubt.clone());
            return Ok(());
        }
        doubt.rounds += 1;
        let mut enough = true;
        for (nodes, chain) in doubt.nodes.iter_mut().zip([&mut *host, &mut *remote]) {
            let (at, all) = chain.node.place();
            nodes.insert(at);
            enough &= nodes.len() >= DOUBTS.min(all);
            chain.turn(now_ms);
        }
        enough |= now_ms.saturating_sub(doubt.since_ms) >= DOUBT_MS;
        let sure = doubt.rounds >= DOUBTS && enough;
        let (say, of) = (doubt.nodes[1].len(), remote.node.place().1);
        self.doubted = Some(doubt.clone());
        let e = format!(
            "{}: the light client {} holds a root of height {height} that the chain never had",
            host.config.name,
            hex(&self.client)
        );
        Err(if sure {
            Problem::operator(format!(
                "{e}: have the guardian suspend the verifier (so say {say} of {of} nodes of {})",
                remote.config.name
            ))
        } else {
            format!("{e}, as one node says: asking others").into()
        })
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
    ///
    /// The last thing in a round: the client takes roots only under the key
    /// set it holds, so that they go before the handoff. One that always has
    /// a handoff to take would else never get a root.
    ///
    /// # Errors
    /// What is wrong with the handoff.
    pub fn follow_keys(
        &mut self,
        host: &mut Chain,
        remote: &mut Chain,
        now_ms: u64,
        patience_ms: u64,
    ) -> Result<(), Problem> {
        let Some(max_key_age) = self.max_key_age else {
            return Ok(());
        };
        let active = remote.own("orange_getGroupKey", json!([]))?;
        // Before the first key set there is nothing to follow, and a node
        // that lags answers with an older one.
        let active = quantity64(&active["keyId"]).unwrap_or_default();
        (self.rotating, self.stuck) = (false, None);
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
            (self.live, self.stuck) = (false, Some(self.key_id));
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
        if to > self.key_id.saturating_add(max_key_age) {
            (self.live, self.stuck) = (false, Some(self.key_id));
            return Err(Problem::operator(format!(
                "{name}: the light client {} holds key set {}, too old for the handoff to {to}: deploy another",
                hex(&self.client),
                self.key_id
            )));
        }
        self.rotating = true;
        let since = match self.handoff {
            Some((held, since)) if held == self.key_id => since,
            _ => now_ms,
        };
        self.handoff = Some((self.key_id, since));
        if now_ms.saturating_sub(since) < patience_ms {
            return Ok(());
        }
        let job = Job::Rotate(to);
        // What a node says of a handoff may be wrong, and not every node can
        // try it first: one attempt in a while.
        let before = self.rotated.filter(|(held, ..)| *held == self.key_id);
        let tried = before.is_some_and(|(_, at, times)| {
            let wait = (RETRY_MS << times.saturating_sub(1).min(7)).min(MAX_RETRY_MS);
            now_ms.saturating_sub(at) < wait
        });
        let flying = |j: &Job| matches!(j, Job::Rotate(_));
        if tried || host.wallet.in_flight().any(flying) {
            return Ok(());
        }
        let (Some(key), Some(signature)) = (
            field(&found, "keyEip2537", 256),
            field(&found, "signature", 128),
        ) else {
            return Err(remote.nonsense("a handoff").into());
        };
        let parts = [num(to), Abi::Bytes(key), Abi::Bytes(signature)];
        let data = abi::call("rotate(uint64,bytes,bytes)", &parts);
        // If it fails, another node may know better.
        remote.node.rotate();
        upkeep(host, now_ms, (self.client, data), Class::Keys, job)?;
        self.rotated = Some((
            self.key_id,
            now_ms,
            before.map_or(0, |b| b.2).saturating_add(1),
        ));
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
                upkeep(host, now_ms, (self.verifier, data), Class::Ends, job)?;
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
    /// Returns what a new root cost for deliveries.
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
    ) -> Result<u128, Problem> {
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
            return Ok(0);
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
        let interval = config
            .root_interval_ms
            .max(self.delay.saturating_mul(1_000) / 32);
        let soon = self
            .last_root_ms
            .is_some_and(|last| now_ms.saturating_sub(last) < interval);
        let waiting = |w: &&&Want| now_ms.saturating_sub(w.since_ms) >= patience_ms;
        // One that comes after a handoff would be of the wrong key set.
        let in_the_way = |j: &Job| matches!(j, Job::Root(_) | Job::Rotate(_));
        let in_the_way = host.wallet.in_flight().any(in_the_way);
        let lowest = open.iter().filter(waiting).map(|w| w.height).min();
        let Some(lowest) = lowest.map(|h| h.max(latest.saturating_add(1))) else {
            return Ok(0);
        };
        // Before one there may be no other chance for this key set's.
        if (soon && !self.rotating) || in_the_way {
            return Ok(0);
        }
        if self.held.len() >= MAX_HELD {
            // The oldest that could be used served its turn.
            let usable = |h: &Held| h.usable_ms.is_some_and(|at| at <= now_ms);
            match self.held.iter().position(usable) {
                Some(at) => drop(self.held.remove(at)),
                None => return Ok(0),
            }
        }
        let (height, key) = (format!("{lowest:#x}"), format!("{:#x}", self.key_id));
        let found = remote.own("orange_getCoveringProof", json!([height, key]))?;
        if found.is_null() {
            return Ok(0);
        }
        // What the contract will read, not what the node says beside it.
        let (Some(proposal), Some(signature)) = (
            field(&found, "proposal", anchor::LENGTH),
            field(&found, "signature", 128),
        ) else {
            return Err(remote.nonsense("a certificate").into());
        };
        let anchor = proposal[anchor::ANCHOR_HEIGHT..][..8].try_into();
        let anchor = u64::from_le_bytes(anchor.unwrap_or_default());
        let root: Hash = proposal[anchor::ANCHOR_ROOT..][..32]
            .try_into()
            .unwrap_or_default();
        if anchor < lowest {
            return Ok(0);
        }
        let parts = [Abi::Bytes(proposal), Abi::Bytes(signature)];
        let data = abi::call("submit(bytes,bytes)", &parts);
        open.retain(|w| w.height <= anchor);
        if !self.take(remote, anchor, root, &open, now_ms)? {
            return Ok(0);
        }
        if open.iter().all(|w| self.proof_for(w).is_none()) {
            // Nothing worth paying for yet.
            self.held.retain(|h| h.height != anchor);
            return Ok(0);
        }
        // It counts as what the most important message it is for does.
        let ends = |w: &&Want| w.phase != Phase::Deliver && self.proof_for(w).is_some();
        let class = if open.iter().any(ends) {
            Class::Ends
        } else {
            Class::Work
        };
        let cost = host.wallet.budget.spent[Class::Work as usize];
        let job = Job::Root(anchor);
        if let Err(e) = upkeep(host, now_ms, (self.client, data), class, job) {
            self.held.retain(|h| h.height != anchor);
            return Err(e);
        }
        self.last_root_ms = Some(now_ms);
        Ok(host.wallet.budget.spent[Class::Work as usize].saturating_sub(cost))
    }

    /// Takes the proofs of `wants`, the first ones first, against `root`, the
    /// remote's state root of `height`; false if the remote no longer has
    /// that state. What does not fit waits for another root: proofs that
    /// were taken may not be had again.
    fn take(
        &mut self,
        remote: &mut Chain,
        height: u64,
        root: Hash,
        wants: &[&Want],
        now_ms: u64,
    ) -> Result<bool, Problem> {
        if self.delay == 0
            && let Some(held) = self.held.iter_mut().find(|h| h.height == height)
            && held.slots.len() >= MAX_SLOTS
        {
            // These serve at once, and can be had again.
            held.slots.clear();
            held.ids.clear();
        }
        let held = self.held.iter().find(|h| h.height == height);
        let has = |slot: &Hash| held.is_some_and(|h| h.slots.contains_key(slot));
        let mut left = MAX_SLOTS.saturating_sub(held.map_or(0, |h| h.slots.len()));
        let mut slots: Vec<Hash> = Vec::new();
        let mut taken = Vec::new();
        for want in wants {
            let mut new = want.slots();
            new.retain(|slot| !has(slot) && !slots.contains(slot));
            if new.len() > left {
                break;
            }
            left -= new.len();
            slots.extend(new);
            taken.push(want.id);
        }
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
        held.ids.extend(taken);
        held.slots.extend(slots.into_iter().zip(values));
        if self.delay == 0 && height == self.latest {
            held.usable_ms = Some(now_ms);
        }
        Ok(true)
    }

    /// Lets go of roots that serve none of the messages that `waits` knows.
    pub fn release(&mut self, waits: impl Fn(&Hash) -> bool) {
        for held in &mut self.held {
            let before = held.ids.len();
            held.ids.retain(&waits);
            if held.ids.len() != before {
                let ids = held.ids.iter();
                let mut of: BTreeSet<Hash> = ids
                    .flat_map(|id| [sent_slot(id), received_slot(id)])
                    .collect();
                of.insert(CLOCK_SLOT);
                held.slots.retain(|slot, _| of.contains(slot));
            }
        }
        self.held.retain(|h| !h.ids.is_empty());
    }
}

/// The bytes a node gives for `name`, if they are as many as there must be:
/// calls are put together from them here, so that the answer of a lying node
/// cannot become another call.
fn field(answer: &Value, name: &str, length: usize) -> Option<Vec<u8>> {
    let bytes = answer[name].as_str().and_then(unhex)?;
    (bytes.len() == length).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::testing::{Script, chain, chain_of};
    use crate::config::Confirm;
    use crate::rpc::{Endpoint, Transport};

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

    /// A node that has nothing of what it is asked for.
    #[allow(clippy::unnecessary_wraps)] // a script may also refuse
    fn nothing(_: &str) -> Result<Value, Value> {
        Ok(Value::Null)
    }

    fn want(n: u64) -> Want {
        let mut id = [0; 32];
        id[..8].copy_from_slice(&n.to_be_bytes());
        Want {
            id,
            phase: Phase::Deliver,
            height: 1,
            deadline: 0,
            sender: [0; 20],
            since_ms: 0,
        }
    }

    fn held(height: u64, usable_ms: Option<u64>) -> Held {
        Held {
            height,
            root: [1; 32],
            slots: BTreeMap::new(),
            ids: BTreeSet::new(),
            at_ms: 0,
            usable_ms,
        }
    }

    #[test]
    fn a_root_the_remote_never_had_ends_the_link() {
        let mut host = chain(|_| Ok(json!(hex(&[7; 32]))));
        let mut link = Link {
            live: true,
            ..Link::default()
        };
        link.held.push(held(5, None));
        let e = link.check_held(&mut host, 0).unwrap_err();
        assert!(e.operator && e.text.contains("height 5 that the chain never had"));
        assert!(link.held.is_empty() && !link.live);
    }

    /// Holds a root of nines for every height, none of them revoked.
    struct Client;

    impl Transport for Client {
        fn post(&mut self, _: &str, body: &str) -> Result<String, String> {
            let calls: Vec<Value> = serde_json::from_str(body).unwrap();
            let root = hex(&abi::call("stateRoots(uint64)", &[]));
            let answer = |call: &Value| {
                let data = call["params"][0]["data"].as_str();
                let result = match data {
                    None => json!([]),
                    Some(data) if data.starts_with(&root) => json!(hex(&[9; 32])),
                    Some(_) => json!(hex(&[0; 32])),
                };
                json!({"id": call["id"], "result": result})
            };
            Ok(Value::Array(calls.iter().map(answer).collect()).to_string())
        }
    }

    #[test]
    fn only_nodes_that_speak_against_a_root_are_counted() {
        let mut host = chain_of(Box::new(Client));
        let start = || Link {
            latest: 5,
            ..Link::default()
        };
        // Two nodes of the remote that answer with what `script` says.
        let remote = |script| {
            let mut remote = chain(script);
            let urls = ["http://one", "http://two"].map(str::to_owned);
            remote.node = Endpoint::new(Box::new(Script(script)), urls.to_vec());
            remote
        };
        // A head below the root that is no later than the root was seen: the
        // node has yet to get there, however far it is.
        let mut link = start();
        let mut behind = remote(nothing);
        (behind.time, behind.height) = (109, 1);
        for _ in 0..5 {
            let said = link.compare(&mut host, &mut behind, 100_000);
            assert_eq!((said, behind.node.place().0), (Ok(()), 0));
        }
        // A node whose head is above it ought to have it: another is asked.
        behind.height = 5;
        for other in [1, 0, 1] {
            let said = link.compare(&mut host, &mut behind, 109_000);
            assert_eq!((said, behind.node.place().0), (Ok(()), other));
        }
        // None of these rounds helps nodes that lie now, one after the other.
        let mut lying = remote(|_| Ok(json!({"stateRoot": hex(&[8; 32])})));
        (lying.time, lying.height) = (109, 5);
        for round in 1..=DOUBTS {
            let e = link.compare(&mut host, &mut lying, 109_000).unwrap_err();
            assert_eq!(e.operator, round == DOUBTS, "{round}: {}", e.text);
        }
        // One that shows the root clears it.
        let mut honest = remote(|_| Ok(json!({"stateRoot": hex(&[9; 32])})));
        assert_eq!(link.compare(&mut host, &mut honest, 109_000), Ok(()));
        assert_eq!((link.doubted, link.compared.0), (None, 5));

        // Later than the root was seen, and still without its block: no
        // such block was there.
        let mut link = start();
        let mut later = remote(nothing);
        later.time = 109;
        assert_eq!(link.compare(&mut host, &mut later, 100_000), Ok(()));
        later.time = 110;
        for round in 1..=DOUBTS {
            let e = link.compare(&mut host, &mut later, 111_000).unwrap_err();
            assert_eq!(e.operator, round == DOUBTS, "{round}: {}", e.text);
        }
        // The host's clock counts if it is ahead of this machine's.
        let mut link = start();
        host.time = 101;
        assert_eq!(link.compare(&mut host, &mut later, 0), Ok(()));
        assert_eq!(link.compare(&mut host, &mut later, 100_000), Ok(()));
        host.time = 0;

        // The same node again and again is one node, until no other has
        // answered for minutes.
        let mut link = start();
        for _ in 0..9 {
            let e = link.compare(&mut host, &mut lying, 109_000).unwrap_err();
            assert!(!e.operator);
            lying.node.rotate();
        }
        let e = link
            .compare(&mut host, &mut lying, 109_000 + DOUBT_MS)
            .unwrap_err();
        assert!(
            e.operator && e.text.contains("say 1 of 2 nodes of north"),
            "{}",
            e.text
        );
        // With an old head it is `stale` that asks another.
        assert_eq!(lying.node.place().0, 1);
        assert!(lying.stale(109_000 + DOUBT_MS).is_some());
        assert_eq!(lying.node.place().0, 0);
    }

    /// A messenger whose route leads to a verifier of sixes.
    struct Moved;

    impl Transport for Moved {
        fn post(&mut self, _: &str, body: &str) -> Result<String, String> {
            let calls: Vec<Value> = serde_json::from_str(body).unwrap();
            let answer = |call: &Value| {
                let to = &call["params"][0]["to"];
                let mut out = vec![0; 9 * 32];
                if *to == hex(&[3; 20]) {
                    out[12..32].fill(3);
                    out[44..64].fill(6);
                    out[95] = 1;
                } else {
                    // Its light client, and its delay.
                    assert_eq!(*to, hex(&[6; 20]));
                    out[12..32].fill(4);
                }
                json!({"id": call["id"], "result": hex(&out)})
            };
            Ok(Value::Array(calls.iter().map(answer).collect()).to_string())
        }
    }

    #[test]
    fn a_new_verifier_does_not_know_the_roots_of_the_old_one() {
        let mut host = chain_of(Box::new(Moved));
        let remote = chain(nothing);
        let start = |verifier| Link {
            verifier,
            held: vec![held(5, None)],
            ..Link::default()
        };
        // What the state file held is of the verifier found first.
        let mut link = start([0; 20]);
        assert_eq!(link.read_route(&mut host, &remote), Ok(()));
        assert_eq!((link.verifier, link.client), ([6; 20], [4; 20]));
        assert_eq!(link.held.len(), 1);
        let mut link = start([1; 20]);
        assert_eq!(link.read_route(&mut host, &remote), Ok(()));
        assert!(link.verifier == [6; 20] && link.held.is_empty());
    }

    #[test]
    fn only_so_many_roots_are_kept() {
        let c = chain(nothing).config;
        let config = Config {
            chains: [c.clone(), c],
            confirm: Confirm::Never,
            timeouts: true,
            poll_ms: 0,
            root_interval_ms: 0,
            resubmit_ms: 0,
            max_message_gas: 0,
            serve_first: Vec::new(),
            serve_only: Vec::new(),
            state_file: None,
        };
        // All wait out the delay: no more are asked for.
        let mut link = Link {
            live: true,
            delay: 9,
            ..Link::default()
        };
        link.held = (0..MAX_HELD as u64).map(|h| held(h, None)).collect();
        let mut host = chain(nothing);
        let prove = |link: &mut Link, host: &mut Chain, remote: &mut Chain| {
            link.prove(host, remote, &[want(1)], &config, 5, 0)
        };
        let mut remote = chain(|_| Err(json!({"message": "asked"})));
        assert_eq!(prove(&mut link, &mut host, &mut remote), Ok(0));
        // One that could be used makes room for another.
        link.held[3].usable_ms = Some(5);
        let e = prove(&mut link, &mut host, &mut remote).unwrap_err();
        assert!(e.text.contains("asked"), "{}", e.text);
        assert!(link.held.len() == MAX_HELD - 1 && link.held.iter().all(|h| h.height != 3));
        // Not a certificate that anchors less than what is needed.
        let mut remote = chain(|_| {
            let (proposal, signature) = ("00".repeat(192), "00".repeat(128));
            Ok(json!({"proposal": format!("0x{proposal}"), "signature": format!("0x{signature}")}))
        });
        assert_eq!(prove(&mut link, &mut host, &mut remote), Ok(0));
        assert_eq!(link.held.len(), MAX_HELD - 1);
    }

    #[test]
    fn a_root_holds_a_limited_number_of_proofs() {
        let full = |delay| {
            let mut link = Link {
                delay,
                ..Link::default()
            };
            let slot = |n| sent_slot(&want(n).id);
            let (value, proof) = ([0; 32], vec![]);
            let value = SlotValue { value, proof };
            let slots = (0..MAX_SLOTS as u64).map(|n| (slot(n), value.clone()));
            link.held.push(Held {
                slots: slots.collect(),
                ids: (0..MAX_SLOTS as u64).map(|n| want(n).id).collect(),
                ..held(5, None)
            });
            link
        };
        let mut remote = chain(|_| Err(json!({"message": "it is pruned"})));
        // Through a delay the proofs are kept: they may not be had again.
        let mut link = full(9);
        let one_more = want(MAX_SLOTS as u64);
        let taken = link.take(&mut remote, 5, [1; 32], &[&one_more], 0);
        assert_eq!((taken, link.held[0].slots.len()), (Ok(true), MAX_SLOTS));
        assert!(!link.held[0].ids.contains(&one_more.id));
        // There is room again once one of the messages is through.
        link.release(|id| *id != want(3).id);
        assert_eq!(link.held[0].slots.len(), MAX_SLOTS - 1);
        let taken = link.take(&mut remote, 5, [1; 32], &[&one_more], 0);
        assert_eq!(taken, Ok(false), "asked for");
        // Without one, what is held serves at once and makes room.
        let mut link = full(0);
        let taken = link.take(&mut remote, 5, [1; 32], &[&one_more], 0);
        assert_eq!((taken, link.held[0].slots.len()), (Ok(false), 0));
    }
}
