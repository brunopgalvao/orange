//! `orange file deploy` and `orange file check`: the contracts of file
//! storage on a chain that runs, from one file of settings, and whether the
//! chain has what the settings say (spec 24 §5.14).
//!
//! ```sh
//! orange file deploy --settings files.json --key-file <path> [--rpc 127.0.0.1:8545] [--timeout 600]
//! orange file check  --settings files.json --storage <address> [--code <module>] [--rpc 127.0.0.1:8545]
//! ```
//!
//! ```json
//! {"chainId": 1337, "module": "0x5151…", "codeHash": "0x…",
//!  "beneficiary": "0x…", "guardian": "0x…", "admin": "0x…5010", "ledger": "0x00…",
//!  "price": 3, "capacity": 68719476736, "depositBase": 1000, "depositPerChunk": 10,
//!  "lane": {"maxBytes": 278528, "maxGas": 11000000, "maxTxs": 8, "bodyBlocks": 1024}}
//! ```
//!
//! `admin` is the governance address and `ledger` none unless named;
//! `codeHash`, the module's, can be left to `--code`. Amounts are wei.
//!
//! Any account can deploy: the contracts obey the settings, not whoever
//! pays for them. The command keeps no notes. Run again, it looks through
//! the contracts the account has created, takes those that are right and
//! creates what is left. The module and the lane are governance's, by the
//! commands it prints. `check` compares all of it and sends nothing, so
//! that whoever votes can run it first; it trusts only the node it asks.

use orange_abi::bulk::BulkLane;
use orange_abi::files;
use orange_abi::governance::{GOVERNANCE_ADDRESS, is_system};
use orange_abi::modules::Install;
use orange_abi::types::Hash;
use orange_host::hash::keccak256;
use orange_rpc::methods::{data, parse_hex};
use orange_rpc::views::{bulk_lane, created_address};
use serde_json::{Value, json};

use crate::checks::Checks;
use crate::client::{Account, Node, Tx};
use crate::file::{PRICE, PUT, encode, number, padded, word};
use crate::govern::{input_of, last_log, proposals, with_account, with_node};
use crate::install::{self, Module, Taken, fixed, taken};
use crate::{arg, gov};

/// What the contracts are compiled to (`tools/build-contracts.sh`).
const STORAGE_CODE: &str = include_str!("../../../contracts/build/FileStorage.bin");
const PROXY_CODE: &str = include_str!("../../../contracts/build/FileStorageProxy.bin");
const PROXY_RUNTIME: &str = include_str!("../../../contracts/build/FileStorageProxy.bin-runtime");

/// Gas limit of either creation; the larger takes 5.6 million.
const CREATE_GAS: u64 = 8_000_000;

/// The most transactions of an account whose creations are looked through.
const MAX_NONCE: u64 = 1_000;

fn code(hex: &str) -> Vec<u8> {
    parse_hex(&format!("0x{}", hex.trim())).unwrap_or_default()
}

fn selector(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

const INITIALIZE: &str = "initialize(address,address,uint256,(uint64,uint64,uint64,uint64))";

/// A file storage as it is meant to be.
struct Settings {
    chain: u64,
    module: [u8; 20],
    code_hash: Option<Hash>,
    beneficiary: [u8; 20],
    guardian: [u8; 20],
    admin: [u8; 20],
    ledger: [u8; 20],
    price: u64,
    capacity: u64,
    deposit_base: u64,
    deposit_per_chunk: u64,
    /// `maxBytes`, `maxGas`, `maxTxs` and `bodyBlocks`.
    lane: [u64; 4],
}

/// The fields of the object `v`, which may have those of `names` alone.
fn only<'a>(v: &'a Value, what: &str, names: &[&str]) -> Result<&'a Value, String> {
    let fields = v.as_object().ok_or(format!("{what} must be an object"))?;
    match fields.keys().find(|k| !names.contains(&k.as_str())) {
        Some(other) => Err(format!("{what} has no \"{other}\"")),
        None => Ok(v),
    }
}

fn amount(v: &Value, name: &str) -> Result<u64, String> {
    v[name]
        .as_u64()
        .ok_or_else(|| format!("{name} must be a number below 2^64"))
}

fn hex<const N: usize>(v: &Value, name: &str) -> Result<Option<[u8; N]>, String> {
    match v.get(name) {
        None => Ok(None),
        Some(text) => text
            .as_str()
            .and_then(|s| parse_hex(s).ok())
            .and_then(|b| b.try_into().ok())
            .map(Some)
            .ok_or_else(|| format!("{name} must be {N} bytes of 0x hex")),
    }
}

impl Settings {
    fn load(args: &[String]) -> Result<Settings, String> {
        let path = arg(args, "--settings").ok_or("--settings is required")?;
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
        let v = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
        Settings::parse(&v).map_err(|e| format!("{path}: {e}"))
    }

    fn parse(v: &Value) -> Result<Settings, String> {
        let names = [
            "chainId",
            "module",
            "codeHash",
            "beneficiary",
            "guardian",
            "admin",
            "ledger",
            "price",
            "capacity",
            "depositBase",
            "depositPerChunk",
            "lane",
        ];
        let v = only(v, "the settings", &names)?;
        let needed = |name: &str| hex(v, name)?.ok_or(format!("{name} is missing"));
        let limits = ["maxBytes", "maxGas", "maxTxs", "bodyBlocks"];
        let lane = only(&v["lane"], "lane", &limits)?;
        let settings = Settings {
            chain: amount(v, "chainId")?,
            module: needed("module")?,
            code_hash: hex(v, "codeHash")?,
            beneficiary: needed("beneficiary")?,
            guardian: needed("guardian")?,
            admin: hex(v, "admin")?.unwrap_or(GOVERNANCE_ADDRESS),
            ledger: hex(v, "ledger")?.unwrap_or_default(),
            price: amount(v, "price")?,
            capacity: amount(v, "capacity")?,
            deposit_base: amount(v, "depositBase")?,
            deposit_per_chunk: amount(v, "depositPerChunk")?,
            lane: [
                amount(lane, "maxBytes")?,
                amount(lane, "maxGas")?,
                amount(lane, "maxTxs")?,
                amount(lane, "bodyBlocks")?,
            ],
        };
        // What the contracts and the kernel refuse (spec 24 §5.9, 16 §4).
        if is_system(&settings.module) {
            return Err("module must not be a system address".to_owned());
        }
        if settings.price == 0 {
            return Err("price must be 1 or more".to_owned());
        }
        for (name, address) in [
            ("beneficiary", settings.beneficiary),
            ("admin", settings.admin),
        ] {
            if address == [0; 20] {
                return Err(format!("{name} must not be zero"));
            }
        }
        settings.lane(&settings.module)?;
        Ok(settings)
    }

    /// The words of `orange gov set-bulk-lane` for the proxy `storage`.
    fn lane_words(&self, storage: &[u8; 20]) -> Vec<String> {
        [data(storage), data(&PUT)]
            .into_iter()
            .chain(self.lane.iter().map(u64::to_string))
            .collect()
    }

    fn lane(&self, storage: &[u8; 20]) -> Result<BulkLane, String> {
        gov::parse_lane(&self.lane_words(storage)).map_err(|e| e.replace("gov: ", "lane: "))
    }

    /// The creation code of the contract behind the proxy.
    fn storage_code(&self) -> Vec<u8> {
        let mut input = code(STORAGE_CODE);
        input.extend(padded(&self.module));
        input.extend(padded(&self.ledger));
        input
    }

    /// The creation code of the proxy in front of `implementation`.
    fn proxy_code(&self, implementation: &[u8; 20]) -> Vec<u8> {
        let words = [
            padded(&self.beneficiary),
            padded(&self.guardian),
            number(self.price.into()),
            number(0),
            number(self.capacity.into()),
            number(self.deposit_base.into()),
            number(self.deposit_per_chunk.into()),
        ];
        let call = encode(selector(INITIALIZE), &words);
        proxy_code(implementation, &self.admin, &call)
    }

    /// The install of the module `code_hash` for the proxy `storage`.
    fn install(&self, code_hash: Hash, storage: &[u8; 20]) -> Install {
        Install {
            target: self.module,
            code_hash,
            capabilities: 0,
            init: storage.to_vec(),
        }
    }
}

fn proxy_code(implementation: &[u8; 20], admin: &[u8; 20], call: &[u8]) -> Vec<u8> {
    let mut input = code(PROXY_CODE);
    input.extend(padded(implementation));
    input.extend(padded(admin));
    input.extend(number(96));
    input.extend(&files::encode_bytes(call)[32..]);
    input
}

/// Whether `input` creates a proxy in front of `implementation` as the
/// contract is, whatever its settings were. Its address then holds nothing
/// but what `initialize` wrote; another constructor could have left itself
/// a way in and returned the same code.
fn plain_creation(input: &[u8], implementation: &[u8; 20]) -> bool {
    // The code, the admin, the offset and the length of the call.
    let parts = input
        .strip_prefix(&code(PROXY_CODE)[..])
        .and_then(|rest| Some((rest.get(44..64)?, rest.get(128..128 + 4 + 7 * 32)?)));
    let Some((admin, call)) = parts else {
        return false;
    };
    let admin: [u8; 20] = admin.try_into().unwrap_or_default();
    call[..4] == selector(INITIALIZE) && *input == proxy_code(implementation, &admin, call)
}

fn code_at(node: &Node<'_>, address: &[u8; 20]) -> Result<Vec<u8>, String> {
    let code = node.call("eth_getCode", &json!([data(address), "latest"]))?;
    Ok(bytes(&code))
}

fn bytes(v: &Value) -> Vec<u8> {
    v.as_str()
        .and_then(|s| parse_hex(s).ok())
        .unwrap_or_default()
}

/// The code the contract has once created: a creation that is only called
/// returns it, with the module's and the ledger's address in it.
fn storage_runtime(node: &Node<'_>, settings: &Settings) -> Result<Vec<u8>, String> {
    let request = json!({"data": data(&settings.storage_code())});
    let code = bytes(&node.call("eth_call", &json!([request, "latest"]))?);
    let ran = Some(code).filter(|code| !code.is_empty());
    ran.ok_or_else(|| "the node does not run the contract's creation".to_owned())
}

/// The answer of `signature`, a view of `at` without arguments, in at least
/// `words` words.
fn view(node: &Node<'_>, at: &[u8; 20], call: [u8; 4], words: usize) -> Result<Vec<u8>, String> {
    let request = json!({"to": data(at), "data": data(&call)});
    let out = bytes(&node.call("eth_call", &json!([request, "latest"]))?);
    let whole = Some(out).filter(|out| out.len() >= 32 * words);
    whole.ok_or_else(|| format!("{} does not answer as file storage does", data(at)))
}

fn address_in(out: &[u8], i: usize) -> [u8; 20] {
    out[32 * i + 12..32 * (i + 1)]
        .try_into()
        .unwrap_or_default()
}

/// Compares the contracts at `storage` with the settings.
fn check_contracts(
    node: &Node<'_>,
    settings: &Settings,
    storage: &[u8; 20],
    checks: &mut Checks,
) -> Result<(), String> {
    let found = code_at(node, storage)?;
    if found.is_empty() {
        checks.missing("proxy", &format!("no contract at {}", data(storage)));
        return Ok(());
    }
    if found != code(PROXY_RUNTIME) {
        checks.wrong("proxy", "its code is not that of FileStorageProxy");
        return Ok(());
    }
    checks.ok("proxy", &format!("the code {}", data(&keccak256(&found))));
    let ask = |signature: &str, words| view(node, storage, selector(signature), words);
    let implementation = address_in(&ask("implementation()", 1)?, 0);
    let runtime = storage_runtime(node, settings)?;
    if code_at(node, &implementation)? != runtime {
        checks.wrong(
            "contract",
            &format!(
                "{} is not FileStorage for the module {} and the ledger {}",
                data(&implementation),
                data(&settings.module),
                data(&settings.ledger)
            ),
        );
        return Ok(());
    }
    checks.ok(
        "contract",
        &format!("{}, for the module and the ledger", data(&implementation)),
    );
    if !check_creation(node, storage, &implementation, checks)? {
        // What it answers for itself is worth nothing then.
        return Ok(());
    }
    let admin = address_in(&ask("admin()", 1)?, 0);
    checks.same("admin", &data(&admin), &data(&settings.admin));
    let from = word(&ask("announcedCode()", 2)?, 1);
    if from != 0 {
        checks.wrong(
            "announced",
            &format!("other code, which the admin can use from unix time {from}"),
        );
    }
    let out = ask("settings()", 11)?;
    for (name, i, meant) in [
        ("beneficiary", 9, settings.beneficiary),
        ("guardian", 10, settings.guardian),
    ] {
        checks.same(name, &data(&address_in(&out, i)), &data(&meant));
    }
    let price = view(node, storage, PRICE, 3)?;
    let numbers = [
        ("price", word(&price, 0), settings.price),
        ("capacity", word(&out, 1), settings.capacity),
        ("deposit", word(&out, 2), settings.deposit_base),
        ("per chunk", word(&out, 3), settings.deposit_per_chunk),
    ];
    for (name, found, meant) in numbers {
        checks.same(name, &found.to_string(), &meant.to_string());
    }
    for (name, from) in [("price", word(&price, 2)), ("limits", word(&out, 4))] {
        if from != 0 {
            checks.wrong(name, &format!("others are in force from unix time {from}"));
        }
    }
    Ok(())
}

/// Checks that the proxy was created as the contract is, and that its code
/// was never changed since; whether it was.
fn check_creation(
    node: &Node<'_>,
    storage: &[u8; 20],
    implementation: &[u8; 20],
    checks: &mut Checks,
) -> Result<bool, String> {
    let topic = keccak256(b"Upgraded(address)");
    let Some(log) = last_log(node, storage, &[topic])? else {
        checks.missing(
            "creation",
            "this node has no log of it: ask one that has the whole chain",
        );
        return Ok(false);
    };
    let hash = &log["transactionHash"];
    let receipt = node.call("eth_getTransactionReceipt", &json!([hash]))?;
    let input = input_of(node, hash)?.unwrap_or_default();
    let name = hash.as_str().unwrap_or("?");
    let plain =
        receipt["contractAddress"] == data(storage) && plain_creation(&input, implementation);
    if plain {
        checks.ok("creation", name);
    } else {
        checks.wrong(
            "creation",
            &format!("{name} set its code, and is no plain creation of FileStorageProxy"),
        );
    }
    Ok(plain)
}

/// Compares the chain's bulk lane with the settings, or what is proposed.
fn check_lane(
    node: &Node<'_>,
    settings: &Settings,
    storage: &[u8; 20],
    checks: &mut Checks,
) -> Result<(), String> {
    let meant = settings.lane(storage)?;
    let found = node.call("orange_getBulkLane", &json!([]))?;
    if found == bulk_lane(Some(&meant)) {
        let limits = settings.lane_words(storage)[2..].join(" ");
        checks.ok("lane", &format!("uploads, {limits}"));
        return Ok(());
    }
    let open = proposals(node)?;
    if let Some(p) = open
        .iter()
        .find(|p| gov::lane_of(&p.action) == Some(meant.clone()))
    {
        checks.waiting("lane", &format!("{}, as meant", p.stands()));
    } else if found.is_null() {
        checks.missing("lane", "the chain has none");
    } else {
        checks.wrong("lane", &format!("the chain has another: {found}"));
    }
    Ok(())
}

/// The addresses of the contract and of the proxy, if there are.
type Created = (Option<[u8; 20]>, Option<[u8; 20]>);

/// The contracts of the account that are as meant: the implementation and
/// the proxy.
fn created(account: &Account<'_>, settings: &Settings, runtime: &[u8]) -> Result<Created, String> {
    let nonce = account.nonce("latest")?;
    if nonce > MAX_NONCE {
        return Err(format!(
            "the account has sent {nonce} transactions, too many to look through for what it created: use one that sends nothing else"
        ));
    }
    let mut implementation = None;
    for n in (0..nonce).rev() {
        let address = created_address(&account.address(), n);
        let found = code_at(account.node, &address)?;
        if found == runtime && implementation.is_none() {
            implementation = Some(address);
        }
        if found == code(PROXY_RUNTIME) {
            let mut checks = Checks::default();
            check_contracts(account.node, settings, &address, &mut checks)?;
            return match checks.finish() {
                Ok(_) => Ok((implementation, Some(address))),
                Err(lines) => Err(format!(
                    "the account has deployed another file storage at {}; to deploy a second one, use another account\n{lines}",
                    data(&address)
                )),
            };
        }
    }
    Ok((implementation, None))
}

/// Runs `orange file deploy`; returns the report to print.
///
/// # Errors
/// A message naming the first problem. What reached the chain stays there,
/// and the next run goes on from it.
pub fn deploy(args: &[String]) -> Result<String, String> {
    let settings = Settings::load(args)?;
    with_account(args, settings.chain, |account| {
        let node = account.node;
        if settings.ledger != [0; 20] && code_at(node, &settings.ledger)?.is_empty() {
            return Err(format!(
                "no contract at the ledger {}",
                data(&settings.ledger)
            ));
        }
        let runtime = storage_runtime(node, &settings)?;
        account.settle()?;
        let mut sent = 0;
        let storage = loop {
            let seen = account.nonce("latest")?;
            let input = match created(account, &settings, &runtime)? {
                (_, Some(storage)) => break storage,
                (Some(implementation), None) => settings.proxy_code(&implementation),
                (None, None) => settings.storage_code(),
            };
            if !matches!(taken(node, &settings.module)?, Taken::No) {
                return Err(format!(
                    "{} is taken, and a module obeys one proxy for good: choose another module address",
                    data(&settings.module)
                ));
            }
            if sent == 2 {
                return Err("both creations ran, but the node does not show them".to_owned());
            }
            let tx = Tx {
                to: None,
                value: 0,
                gas: CREATE_GAS,
                input: &input,
            };
            sent += usize::from(account.send("the creation", &tx, seen)?.is_some());
        };
        let mut checks = Checks::default();
        check_contracts(node, &settings, &storage, &mut checks)?;
        let lines = checks.finish()?;
        let (at, module) = (data(&storage), data(&settings.module));
        let hash = settings
            .code_hash
            .map_or(String::new(), |h| format!(" --code-hash {}", data(&h)));
        let key = format!("--key-file <key> --chain-id {}", settings.chain);
        Ok(format!(
            "storage  {at}, {sent} transactions sent now\n{lines}\nthen, by governance:\n  orange gov install --code <module> --address {module} --init {at}{hash} {key}\n  orange gov set-bulk-lane {} {key}\nand for everybody:\n  orange file check --settings <settings> --storage {at} --code <module>",
            settings.lane_words(&storage).join(" "),
        ))
    })
}

/// Runs `orange file check`; returns the lines to print.
///
/// # Errors
/// The lines, if something is missing or wrong; or the first problem.
pub fn check(args: &[String]) -> Result<String, String> {
    let settings = Settings::load(args)?;
    let storage = fixed(args, "--storage")?.ok_or("--storage is required")?;
    let hash = match arg(args, "--code") {
        Some(path) => Module::load(&path, settings.code_hash)?.hash,
        None => settings
            .code_hash
            .ok_or("--code is required: the settings name no codeHash")?,
    };
    with_node(args, Some(settings.chain), |node| {
        let mut checks = Checks::default();
        check_contracts(node, &settings, &storage, &mut checks)?;
        let install = settings.install(hash, &storage);
        install::check(node, &install, &mut checks)?;
        check_lane(node, &settings, &storage, &mut checks)?;
        checks.finish()
    })
}
