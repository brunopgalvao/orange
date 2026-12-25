//! `orange gov install`: installs a kernel module through governance (spec
//! 16 §4.2), and says whether the chain has what was meant.
//!
//! ```sh
//! orange gov install --code <module.elf|module.orange> --address <address> [--init 0x…] [--hooks] [--code-hash 0x…]
//!     # prints the call, for a wallet
//! orange gov install … --key-file <path> --chain-id <id> [--rpc 127.0.0.1:8545] [--timeout 600]
//!     # stages the code and installs it, or proposes to under the stake track
//! orange gov install … --check [--chain-id <id>] [--rpc …]
//!     # what the chain has, or an open proposal would do: for whoever votes
//! ```
//!
//! An ELF is recompiled first, so that everybody who has the same ELF and
//! the same release gets the same code hash; `--code-hash` refuses another.
//! Nothing is sent for a module that imports a host function behind a gate
//! that is not active, which every node would refuse, or to an address that
//! is taken. Chunks that are staged already are staged again after a crash:
//! no query shows them.

use orange_abi::chain::CallRequest;
use orange_abi::governance::{Call, GOVERNANCE_ADDRESS, event, is_system};
use orange_abi::modules::{
    INSTALLED_TOPIC, Install, MAX_MODULE_SIZE, MODULE_ADDRESS, capability, designated,
};
use orange_abi::types::Hash;
use orange_host::hash::keccak256;
use orange_rpc::methods::{data, parse_hex};
use orange_upgrade::{Action, CHUNK_SIZE, UPGRADE_ADDRESS};
use orange_vm::host::Capability;
use serde_json::{Value, json};

use crate::checks::Checks;
use crate::client::{Account, Node, Tx, quantity};
use crate::file::{number, padded};
use crate::govern::{self, Open, input_of, last_log, proposals};
use crate::{arg, gov, load_kernel, parse_number};

/// A module that a chain can install.
pub struct Module {
    code: Vec<u8>,
    /// Its code hash.
    pub hash: Hash,
    /// The gated host functions it imports, with their gates.
    gated: Vec<(String, u8)>,
}

impl Module {
    /// Reads the module at `path`, which has to have the code hash `meant`
    /// if one is given.
    ///
    /// # Errors
    /// If it is no module, or another one, or one the kernel does not take.
    pub fn load(path: &str, meant: Option<Hash>) -> Result<Module, String> {
        let code = load_kernel(path)?;
        let hash = keccak256(&code);
        if let Some(meant) = meant.filter(|m| *m != hash) {
            return Err(format!(
                "{path} has the code hash {}, not {}",
                data(&hash),
                data(&meant)
            ));
        }
        if code.len() > MAX_MODULE_SIZE {
            return Err(format!(
                "{path}: a module has at most {MAX_MODULE_SIZE} bytes, not {}",
                code.len()
            ));
        }
        let module = orange_vm::module::Module::parse(&code, &|_| true)
            .map_err(|e| format!("{path}: {e:?}"))?;
        if module.export("main").is_none() {
            return Err(format!("{path}: a module exports main, and this does not"));
        }
        let mut gated = Vec::new();
        for name in module.imports {
            if orange_host::abi::resolve_bool(&name, Capability::Sandboxed) {
                continue;
            }
            let gate = orange_node::upgrade::GATED
                .iter()
                .find(|f| f.name == name && f.sandboxed)
                .ok_or_else(|| {
                    format!("{path}: it imports {name}, which no module of this release gets")
                })?;
            gated.push((name, gate.gate));
        }
        Ok(Module { code, hash, gated })
    }

    /// Refuses a chain on which a gate it needs is not active.
    fn gates_active(&self, node: &Node<'_>) -> Result<(), String> {
        let status = node.call("orange_upgradeStatus", &json!([]))?;
        let active = &status["host"]["activeGates"];
        let has = |gate: u8| {
            let mut all = active.as_array().into_iter().flatten();
            all.any(|g| g.as_u64() == Some(gate.into()))
        };
        match self.gated.iter().find(|(_, gate)| !has(*gate)) {
            None => Ok(()),
            Some((name, gate)) => Err(format!(
                "the module imports {name}, which needs gate {gate}, and the chain's active gates are {active}: validators activate a gate by running a release that signals it (spec 13 §8)"
            )),
        }
    }

    /// Uploads its chunks as the account's own (spec 13 §3); how many.
    fn stage(&self, account: &Account<'_>) -> Result<u64, String> {
        let mut sent = 0;
        for (index, chunk) in (0u32..).zip(self.code.chunks(CHUNK_SIZE)) {
            let action = Action::Stage {
                code_hash: self.hash,
                index,
                chunk: chunk.to_vec(),
            };
            let input = action.encode();
            let request = CallRequest {
                to: Some(UPGRADE_ADDRESS),
                data: input.clone(),
                ..CallRequest::default()
            };
            let tx = Tx {
                to: request.to,
                value: 0,
                gas: orange_rpc::call::min_gas(&request),
                input: &input,
            };
            let what = format!("chunk {index}");
            while account
                .send(&what, &tx, account.nonce("latest")?)?
                .is_none()
            {}
            sent += 1;
        }
        Ok(sent)
    }
}

/// The submission that carries `install`.
fn action(install: &Install) -> Call {
    Call::Submit {
        target: MODULE_ADDRESS,
        data: install.encode(),
    }
}

/// What is at `address`: nothing, a module by its code hash, or something
/// else.
pub(crate) enum Taken {
    No,
    Module(Hash),
    Other,
}

pub(crate) fn taken(node: &Node<'_>, address: &[u8; 20]) -> Result<Taken, String> {
    let code = node.call("eth_getCode", &json!([data(address), "latest"]))?;
    let code = code.as_str().and_then(|s| parse_hex(s).ok());
    let code = code.ok_or("eth_getCode answered no code")?;
    if let Some(hash) = designated(&code) {
        return Ok(Taken::Module(hash));
    }
    let nonce = node.call("eth_getTransactionCount", &json!([data(address), "latest"]))?;
    Ok(if code.is_empty() && quantity(&nonce)? == 0 {
        Taken::No
    } else {
        Taken::Other
    })
}

/// The install that calldata submits, or carries to the module address
/// itself.
fn submitted(input: &[u8]) -> Option<Install> {
    match Call::decode(input) {
        Some(Call::Submit { target, data }) if target == MODULE_ADDRESS => Install::decode(&data),
        _ => Install::decode(input),
    }
}

/// The install that ended in `log`: that of its transaction or, if this
/// executed a proposal, the one that was proposed. `None` if the node has
/// not kept it.
fn carried(node: &Node<'_>, log: Option<Value>) -> Result<Option<Install>, String> {
    let input = |log: Option<Value>| match log {
        Some(log) => input_of(node, &log["transactionHash"]),
        None => Ok(None),
    };
    let mut sent = input(log)?.unwrap_or_default();
    if let Some(Call::Execute { id }) = Call::decode(&sent) {
        let topics = [event::SUBMITTED, number(id.into())];
        sent = input(last_log(node, &GOVERNANCE_ADDRESS, &topics)?)?.unwrap_or_default();
    }
    Ok(submitted(&sent))
}

/// Adds to `checks` whether the chain has `install`, or a proposal would do
/// it.
///
/// # Errors
/// If the node does not answer.
pub fn check(node: &Node<'_>, install: &Install, checks: &mut Checks) -> Result<(), String> {
    let (at, hash) = (data(&install.target), data(&install.code_hash));
    match taken(node, &install.target)? {
        Taken::Other => {
            checks.wrong("module", &format!("{at} has code or a nonce of its own"));
            return Ok(());
        }
        Taken::No => {
            let open = proposals(node)?;
            let here = |p: &&Open| p.install().is_some_and(|i| i.target == install.target);
            let mut any = false;
            for p in open.iter().filter(here) {
                any = true;
                if p.action == action(install) {
                    checks.waiting("module", &format!("{}, as meant", p.stands()));
                } else {
                    let other = gov::meaning(&p.action);
                    checks.wrong(
                        "module",
                        &format!("{}, for another install:\n{other}", p.stands()),
                    );
                }
            }
            if !any {
                checks.missing("module", &format!("nothing is installed at {at}"));
            }
            return Ok(());
        }
        Taken::Module(found) => checks.same("module", &data(&found), &hash),
    }
    let topics = [INSTALLED_TOPIC, padded(&install.target)];
    let log = last_log(node, &MODULE_ADDRESS, &topics)?;
    let Some(done) = carried(node, log)? else {
        checks.missing(
            "install",
            "this node cannot tell how it was made: it is of the genesis, or older than what the node keeps",
        );
        return Ok(());
    };
    checks.same(
        "capabilities",
        &done.capabilities.to_string(),
        &install.capabilities.to_string(),
    );
    checks.same("init", &data(&done.init), &data(&install.init));
    Ok(())
}

/// Installs the module, or proposes to, unless it is or somebody has.
fn install(account: &Account<'_>, module: &Module, meant: &Install) -> Result<String, String> {
    let at = data(&meant.target);
    let done = || match taken(account.node, &meant.target)? {
        Taken::No => Ok(false),
        Taken::Module(hash) if hash == meant.code_hash => Ok(true),
        Taken::Module(hash) => Err(format!(
            "{at} has another module, {}, and no module is replaced: choose another address",
            data(&hash)
        )),
        Taken::Other => Err(format!(
            "{at} has code or a nonce of its own: choose another address"
        )),
    };
    let ready = |open: &[Open]| {
        module.gates_active(account.node)?;
        for p in open {
            let Some(other) = p.install() else { continue };
            if other.target == meant.target || other.code_hash == meant.code_hash {
                return Err(format!(
                    "wait for another install of this module or at this address: {}\n{}",
                    p.stands(),
                    gov::meaning(&p.action)
                ));
            }
        }
        module.stage(account)
    };
    let what = format!("the module {} at {at}", data(&meant.code_hash));
    let (text, installed) = govern::submit(account, &what, &action(meant), &done, &ready)?;
    if !installed {
        return Ok(text);
    }
    let mut checks = Checks::default();
    check(account.node, meant, &mut checks)?;
    checks.finish().map(|lines| format!("{text}\n{lines}"))
}

/// A `0x` hex option of `N` bytes.
pub(crate) fn fixed<const N: usize>(
    args: &[String],
    name: &str,
) -> Result<Option<[u8; N]>, String> {
    arg(args, name)
        .map(|text| {
            parse_hex(&text)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or_else(|| format!("{name} must be {N} bytes of 0x hex"))
        })
        .transpose()
}

/// The options of `orange gov install`.
const OPTIONS: [&str; 11] = [
    "--code",
    "--address",
    "--init",
    "--hooks",
    "--code-hash",
    "--check",
    "--key",
    "--key-file",
    "--chain-id",
    "--rpc",
    "--timeout",
];

/// Runs `orange gov install`; returns what to print.
///
/// # Errors
/// A message naming the first problem.
pub fn run(args: &[String]) -> Result<String, String> {
    // A module is there for good: a slip in `--init` must not pass unseen.
    if let Some(word) = args
        .iter()
        .find(|a| a.starts_with("--") && !OPTIONS.contains(&a.as_str()))
    {
        // Up to a `=`: what follows may be a key.
        let name = word.split('=').next().unwrap_or_default();
        return Err(format!("gov install has no option {name}"));
    }
    let path = arg(args, "--code").ok_or("--code is required")?;
    let target = fixed(args, "--address")?.ok_or("--address is required")?;
    if is_system(&target) {
        return Err("--address must not be a system address".to_owned());
    }
    let init = arg(args, "--init").map_or(Ok(Vec::new()), |text| {
        parse_hex(&text).map_err(|_| "--init must be 0x hex".to_owned())
    })?;
    let module = Module::load(&path, fixed(args, "--code-hash")?)?;
    let has = |name: &str| args.iter().any(|a| a == name);
    let hooks = if has("--hooks") { capability::HOOKS } else { 0 };
    let meant = Install {
        target,
        code_hash: module.hash,
        capabilities: hooks,
        init,
    };
    if Install::decode(&meant.encode()).is_none() {
        return Err("--init is too long".to_owned());
    }
    let chain = parse_number(args, "--chain-id")?;
    if has("--check") {
        return govern::with_node(args, chain, |node| {
            let mut checks = Checks::default();
            check(node, &meant, &mut checks)?;
            checks.finish()
        });
    }
    if has("--key-file") || has("--key") {
        let chain = chain.ok_or("--chain-id is required")?;
        return govern::with_account(args, chain, |account| install(account, &module, &meant));
    }
    let gates: Vec<Value> = module.gated.iter().map(|(_, g)| json!(g)).collect();
    Ok(format!(
        "{}\n{}\ngates    {}\n         the sender stages the code first, which --key-file does",
        gov::describe(&action(&meant)),
        gov::meaning(&action(&meant)),
        json!(gates)
    ))
}
