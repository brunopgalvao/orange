//! Sends the governance calls of `orange gov` that an operator repeats
//! without harm: an install, the bulk lane, a vote, an execution (spec 13
//! §9). Each looks at the chain first and sends nothing when what it is for
//! is done or under way, so the same command again, after a crash at any
//! step, goes on where the last one stopped.
//!
//! ```sh
//! orange gov install … | set-bulk-lane … | vote <id> yes|no | execute <id> \
//!     --key-file <path> --chain-id <id> [--rpc 127.0.0.1:8545] [--timeout 600]
//! ```
//!
//! Under the key track the key has to be the governance account, and what
//! it submits is in force at once. Under the stake track it has to be a
//! validator's, whose command opens a proposal. The other calls of `orange
//! gov` are printed only: sent twice, they could act twice.

use std::time::{Duration, Instant};

use orange_abi::chain::CallRequest;
use orange_abi::governance::{Call, GOVERNANCE_ADDRESS};
use orange_abi::modules::{Install, MODULE_ADDRESS};
use orange_rpc::methods::{MAX_LOG_RANGE, data, parse_hex};
use orange_rpc::views::bulk_lane;
use serde_json::{Value, json};

use crate::client::{Account, Node, STALL, Tx, quantity};
use crate::{DEFAULT_RPC, arg, gov, key_argument, parse_number};

/// Runs `act` with the account of `--key-file` on the node at `--rpc`,
/// which has to be on chain `chain`.
///
/// # Errors
/// If an option is missing, the node is on another chain, or `act` fails.
pub fn with_account(
    args: &[String],
    chain: u64,
    act: impl FnOnce(&Account<'_>) -> Result<String, String>,
) -> Result<String, String> {
    if arg(args, "--key").is_some() {
        return Err("this command takes the key from --key-file alone".to_owned());
    }
    let key = key_argument(args)?.ok_or("--key-file is required")?;
    with_node(args, Some(chain), |node| {
        act(&Account::open(node, &key, STALL)?)
    })
}

/// Runs `act` with the node at `--rpc`, which has to be on chain `chain` if
/// one is given, until `--timeout`.
///
/// # Errors
/// If the node does not answer or is on another chain, or `act` fails.
pub fn with_node(
    args: &[String],
    chain: Option<u64>,
    act: impl FnOnce(&Node<'_>) -> Result<String, String>,
) -> Result<String, String> {
    let rpc = arg(args, "--rpc");
    let rpc = rpc.as_deref().unwrap_or(DEFAULT_RPC);
    let node = Node::new(rpc, deadline(args, 600)?);
    let found = quantity(&node.call("eth_chainId", &json!([]))?)?;
    if let Some(meant) = chain.filter(|c| *c != found) {
        return Err(format!(
            "{rpc} is on chain {found}, not {meant}: nothing was sent"
        ));
    }
    act(&node)
}

/// When `--timeout`, `seconds` without it, is over.
///
/// # Errors
/// If it is no number, or too long.
pub fn deadline(args: &[String], seconds: u64) -> Result<Instant, String> {
    let seconds = parse_number(args, "--timeout")?.unwrap_or(seconds);
    Instant::now()
        .checked_add(Duration::from_secs(seconds))
        .ok_or_else(|| "--timeout is too long".to_owned())
}

/// The node's block numbers' lead over its heights, and the head's height.
fn heights(node: &Node<'_>) -> Result<(u64, u64), String> {
    let status = node.call("orange_status", &json!([]))?;
    Ok((quantity(&status["base"])?, quantity(&status["height"])?))
}

/// The newest log of `address` whose topics begin with `topics`, which the
/// node looks for backwards from its head.
///
/// # Errors
/// See [`Node::call`].
pub fn last_log(
    node: &Node<'_>,
    address: &[u8; 20],
    topics: &[[u8; 32]],
) -> Result<Option<Value>, String> {
    let (base, height) = heights(node)?;
    let topics: Vec<String> = topics.iter().map(|t| data(t)).collect();
    let mut to = base + height;
    loop {
        let from = to.saturating_sub(MAX_LOG_RANGE - 1).max(base);
        let filter = json!({
            "address": data(address),
            "topics": topics,
            "fromBlock": format!("{from:#x}"),
            "toBlock": format!("{to:#x}"),
        });
        let logs = node.call("eth_getLogs", &json!([filter]))?;
        if let Some(log) = logs.as_array().and_then(|all| all.last()) {
            return Ok(Some(log.clone()));
        }
        if from == base {
            return Ok(None);
        }
        to = from - 1;
    }
}

/// The calldata of the transaction `hash`, if the node has it.
///
/// # Errors
/// See [`Node::call`].
pub fn input_of(node: &Node<'_>, hash: &Value) -> Result<Option<Vec<u8>>, String> {
    let tx = node.call("eth_getTransactionByHash", &json!([hash]))?;
    Ok(tx["input"].as_str().and_then(|s| parse_hex(s).ok()))
}

/// An open proposal, as `orange_getProposals` shows it.
pub struct Open {
    /// Its number.
    pub id: u64,
    /// What it submits.
    pub action: Call,
    passed: bool,
    voting_end: u64,
    executable_at: u64,
    expires_at: u64,
    /// The gas of the governed call it carries, if any.
    gas: u64,
}

impl Open {
    fn read(v: &Value) -> Result<Open, String> {
        // Whoever votes goes by what is read here: nothing is made up.
        let bad = |name: &str| format!("a proposal whose {name} is {}", v[name]);
        let bytes = |name: &str| {
            let read = v[name].as_str().and_then(|s| parse_hex(s).ok());
            read.ok_or_else(|| bad(name))
        };
        let target = bytes("target")?.try_into().map_err(|_| bad("target"))?;
        let data = bytes("data")?;
        let gas = quantity(&v["gas"])?;
        let action = if v["call"] == true {
            let value = v["value"].as_str().and_then(|s| s.strip_prefix("0x"));
            let value = value.and_then(|s| u128::from_str_radix(s, 16).ok());
            Call::SubmitCall {
                target,
                value: value.ok_or_else(|| bad("value"))?,
                gas,
                data,
            }
        } else {
            Call::Submit { target, data }
        };
        Ok(Open {
            id: quantity(&v["id"])?,
            action,
            passed: v["status"] == "passed",
            voting_end: quantity(&v["votingEnd"])?,
            executable_at: quantity(&v["executableAt"])?,
            expires_at: quantity(&v["expiresAt"])?,
            gas,
        })
    }

    /// The install it proposes, if it does.
    #[must_use]
    pub fn install(&self) -> Option<Install> {
        match &self.action {
            Call::Submit { target, data } if *target == MODULE_ADDRESS => Install::decode(data),
            _ => None,
        }
    }

    /// Where it stands, in a line.
    #[must_use]
    pub fn stands(&self) -> String {
        let (id, end) = (self.id, self.voting_end);
        if self.passed {
            format!(
                "proposal {id} passed: anyone can execute it from height {} to {}",
                self.executable_at, self.expires_at
            )
        } else {
            format!("proposal {id} is voted on until height {end}")
        }
    }
}

/// The open proposals.
///
/// # Errors
/// See [`Node::call`].
pub fn proposals(node: &Node<'_>) -> Result<Vec<Open>, String> {
    let all = node.call("orange_getProposals", &json!([]))?;
    all.as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .map(Open::read)
        .collect()
}

/// Refuses an account that the kernel would refuse as a proposer, or under
/// the key track as the key.
fn authorized(account: &Account<'_>, governance: &Value) -> Result<(), String> {
    let sender = data(&account.address());
    if governance["mode"] == "key" {
        let key = governance["key"].as_str().unwrap_or("none");
        if key == sender {
            return Ok(());
        }
        return Err(format!(
            "the governance account is {key}, not this key's {sender}"
        ));
    }
    let status = account.node.call("orange_upgradeStatus", &json!([]))?;
    let validator = |v: &Value| {
        v["id"]
            .as_str()
            .is_some_and(|id| id.ends_with(&sender[2..]))
    };
    if status["validators"]
        .as_array()
        .is_some_and(|all| all.iter().any(validator))
    {
        return Ok(());
    }
    Err(format!(
        "{sender} is no validator's account: the chain's validators propose and vote"
    ))
}

/// Sends a governance call, with the gas it needs besides `more`; see
/// [`Account::send`] for `seen`.
fn send(
    account: &Account<'_>,
    what: &str,
    call: &Call,
    more: u64,
    seen: u64,
) -> Result<Option<Value>, String> {
    let input = call.encode();
    let request = CallRequest {
        to: Some(GOVERNANCE_ADDRESS),
        data: input.clone(),
        ..CallRequest::default()
    };
    let tx = Tx {
        to: request.to,
        value: 0,
        gas: orange_rpc::call::min_gas(&request) + more,
        input: &input,
    };
    account.send(what, &tx, seen)
}

/// How to vote on proposal `id`, and to execute it.
fn next(account: &Account<'_>, id: u64) -> String {
    let more = format!("--key-file <key> --chain-id {}", account.chain);
    format!("\nthen     orange gov vote {id} yes {more}\n         orange gov execute {id} {more}")
}

/// Submits `action` unless `done` says that it is in force or a proposal of
/// the same is open; `ready` runs before it is sent, and only then, and says
/// how many transactions it sent. What it did or found, and whether it is in force.
///
/// # Errors
/// If the account may not submit it, or it fails.
pub fn submit(
    account: &Account<'_>,
    what: &str,
    action: &Call,
    done: &dyn Fn() -> Result<bool, String>,
    ready: &dyn Fn(&[Open]) -> Result<u64, String>,
) -> Result<(String, bool), String> {
    account.settle()?;
    let mut sent = None;
    loop {
        let seen = account.nonce("latest")?;
        if done()? {
            let how = sent.map_or("already, nothing was sent".to_owned(), |hash| {
                format!("by transaction {hash}")
            });
            return Ok((format!("{what} is in force, {how}"), true));
        }
        let open = proposals(account.node)?;
        if let Some(p) = open.iter().find(|p| p.action == *action) {
            let how = sent.map_or("open already, nothing was sent".to_owned(), |hash| {
                format!("opened by transaction {hash}")
            });
            let next = next(account, p.id);
            return Ok((
                format!("{what}: {}\n         {how}{next}", p.stands()),
                false,
            ));
        }
        if let Some(hash) = sent {
            return Err(format!(
                "{what}: {hash} ran, but there is neither an effect nor a proposal any more"
            ));
        }
        let governance = account.node.call("orange_getGovernance", &json!([]))?;
        authorized(account, &governance)?;
        // What `ready` sends itself is the account's too.
        let staged = ready(&open)?;
        sent = send(account, what, action, 0, seen + staged)?.map(|receipt| {
            receipt["transactionHash"]
                .as_str()
                .unwrap_or("?")
                .to_owned()
        });
    }
}

/// The proposal `id`, or why there is none to vote on or execute.
enum Found {
    Open(Open, Value),
    Executed(u64),
}

fn proposal(node: &Node<'_>, id: u64) -> Result<Found, String> {
    let v = node.call("orange_getProposal", &json!([format!("{id:#x}")]))?;
    if v.is_null() {
        return Err(format!(
            "there is no proposal {id}: it was vetoed, failed or expired, or never submitted"
        ));
    }
    if v["status"] == "executed" {
        return quantity(&v["executedAt"]).map(Found::Executed);
    }
    Ok(Found::Open(Open::read(&v)?, v))
}

/// Votes on proposal `id`, unless the account has voted so.
fn vote(account: &Account<'_>, id: u64, support: bool) -> Result<String, String> {
    account.settle()?;
    let side = if support { "yes" } else { "no" };
    let me = data(&account.address());
    let mut sent = false;
    loop {
        let seen = account.nonce("latest")?;
        let (open, v) = match proposal(account.node, id) {
            Ok(Found::Open(open, v)) => (open, v),
            Ok(Found::Executed(at)) if sent => {
                return Ok(format!("voted {side}; proposal {id} ran at height {at}"));
            }
            Ok(Found::Executed(at)) => {
                return Err(format!("proposal {id} was executed at height {at}"));
            }
            Err(e) => return Err(e),
        };
        let cast = [("votes", "address"), ("delegators", "delegator")]
            .iter()
            .filter_map(|(list, name)| Some((v[*list].as_array()?, *name)))
            .find_map(|(list, name)| list.iter().find(|b| b[name] == *me))
            .map(|ballot| ballot["support"] == support);
        if cast == Some(true) {
            let how = if sent { "voted" } else { "voted before:" };
            return Ok(format!("{how} {side}; {}", open.stands()));
        }
        if open.passed {
            return Err(format!("the vote is over: {}", open.stands()));
        }
        // What is voted on, for whoever reads along.
        eprintln!("{}", gov::meaning(&open.action));
        if sent {
            return Err(format!(
                "the vote on proposal {id} ran, but the node does not show it: {}",
                open.stands()
            ));
        }
        let ballot = Call::Vote { id, support };
        sent = send(account, "the vote", &ballot, 0, seen)?.is_some();
    }
}

/// Executes proposal `id`, unless it was.
fn execute(account: &Account<'_>, id: u64) -> Result<String, String> {
    account.settle()?;
    let mut sent = false;
    loop {
        let seen = account.nonce("latest")?;
        let open = match proposal(account.node, id)? {
            Found::Open(open, _) => open,
            Found::Executed(at) => {
                let how = if sent {
                    "by this command"
                } else {
                    "already, nothing was sent"
                };
                return Ok(format!("proposal {id} was executed at height {at}, {how}"));
            }
        };
        if sent {
            return Err(format!(
                "the execution ran, but the node shows no effect: {}",
                open.stands()
            ));
        }
        let (_, height) = heights(account.node)?;
        if !open.passed || height + 1 < open.executable_at {
            return Err(format!(
                "too early, the chain is at height {height}: {}",
                open.stands()
            ));
        }
        // What is executed, for whoever reads along.
        eprintln!("{}", gov::meaning(&open.action));
        let call = Call::Execute { id };
        sent = send(account, "the execution", &call, open.gas, seen)?.is_some();
    }
}

/// Sets the bulk lane, or proposes to.
fn set_lane(account: &Account<'_>, action: &Call) -> Result<String, String> {
    let lane = gov::lane_of(action).unwrap_or_default();
    let meant = bulk_lane(lane.is_set().then_some(&lane));
    let done = || Ok(account.node.call("orange_getBulkLane", &json!([]))? == meant);
    let ready = |_: &[Open]| {
        let status = account.node.call("orange_status", &json!([]))?;
        let most = quantity(&status["maxTxs"])? / u64::from(orange_abi::bulk::LANE_TXS_DIVISOR);
        if u64::from(lane.max_txs) > most {
            return Err(format!(
                "maxTxs {} is above a quarter of the chain's, {most}: the kernel refuses such a lane",
                lane.max_txs
            ));
        }
        Ok(0)
    };
    submit(account, "the bulk lane", action, &done, &ready).map(|(text, _)| text)
}

/// Runs `orange gov`; returns what to print.
///
/// # Errors
/// A message naming the first problem.
pub fn run(args: &[String]) -> Result<String, String> {
    let words = args.get(2..).unwrap_or(&[]);
    if words.first().is_some_and(|w| w == "install") {
        return crate::install::run(args);
    }
    let options = words
        .iter()
        .position(|w| w.starts_with("--"))
        .unwrap_or(words.len());
    let call = gov::parse(&words[..options])?;
    if options == words.len() {
        return Ok(gov::describe(&call));
    }
    let lane = gov::lane_of(&call).is_some();
    if !lane && !matches!(call, Call::Vote { .. } | Call::Execute { .. }) {
        return Err(format!(
            "gov: {} takes no options: it prints the call, and any wallet sends it",
            words[0]
        ));
    }
    let chain = parse_number(args, "--chain-id")?.ok_or("--chain-id is required")?;
    with_account(args, chain, |account| match &call {
        Call::Vote { id, support } => vote(account, *id, *support),
        Call::Execute { id } => execute(account, *id),
        _ => set_lane(account, &call),
    })
}
