//! The relayer's configuration file.
//!
//! ```json
//! {
//!   "chains": [
//!     {"name": "north", "chainId": 1001, "rpc": ["http://127.0.0.1:8545"],
//!      "messenger": "0x…", "keyFile": "north.key",
//!      "dailyBudget": "50000000000000000", "maxFeePerGas": "100000000000"},
//!     {"name": "south", "chainId": 2002, "rpc": ["http://127.0.0.1:9545"],
//!      "messenger": "0x…", "keyFile": "south.key",
//!      "dailyBudget": "50000000000000000", "maxFeePerGas": "100000000000"}
//!   ],
//!   "stateFile": "relay.state"
//! }
//! ```
//!
//! Everything a relayer decides is here; what it knows of the chains, the
//! light clients, verifiers and messages, it reads from them.

use std::path::{Path, PathBuf};

use orange_abi::types::Address;
use serde_json::{Map, Value};

use crate::rpc::unhex_array;

/// Which deliveries are confirmed at the source (spec 26 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirm {
    /// None.
    Never,
    /// Those whose sender asked to hear of it, by `callbackGas`.
    Requested,
    /// All.
    Always,
}

/// One of the two chains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainConfig {
    /// What log lines call it.
    pub name: String,
    /// Its chain id, which every node asked must answer with.
    pub chain_id: u64,
    /// Its nodes, `http://host:port`, the first preferred.
    pub rpc: Vec<String>,
    /// Its `Messenger`.
    pub messenger: Address,
    /// The file with the key that pays gas there: 64 hex digits.
    pub key_file: PathBuf,
    /// The most wei transactions sent in one UTC day may cost there.
    pub daily_budget: u128,
    /// The most wei per gas ever offered there.
    pub max_fee: u128,
    /// The block number before which no message was sent: where the search
    /// for old messages ends.
    pub from_block: u64,
}

/// The whole file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The two chains.
    pub chains: [ChainConfig; 2],
    /// Which deliveries are confirmed.
    pub confirm: Confirm,
    /// Whether messages past their deadline are timed out.
    pub timeouts: bool,
    /// Milliseconds between two rounds.
    pub poll_ms: u64,
    /// The least time between two state roots submitted to one light client,
    /// and between two pokes of one messenger.
    pub root_interval_ms: u64,
    /// How long a transaction may stay out of a block before it is sent
    /// again, at a higher fee if the present one asks for it.
    pub resubmit_ms: u64,
    /// The most gas spent on one delivery or one callback.
    pub max_message_gas: u64,
    /// Senders and recipients whose messages go before all others and are
    /// not held to a sender's share of the day.
    pub serve_first: Vec<Address>,
    /// If any are named, the only senders and recipients served at all.
    pub serve_only: Vec<Address>,
    /// Where the relayer keeps what it would otherwise look up again.
    pub state_file: Option<PathBuf>,
}

/// Most gas of one transaction (EIP-7825, spec 20 §2).
pub const MAX_TX_GAS: u64 = 1 << 24;

struct Fields<'a> {
    of: &'a str,
    fields: &'a Map<String, Value>,
}

impl<'a> Fields<'a> {
    fn new(of: &'a str, value: &'a Value, known: &[&str]) -> Result<Fields<'a>, String> {
        let fields = value.as_object().ok_or(format!("{of} must be an object"))?;
        match fields.keys().find(|k| !known.contains(&k.as_str())) {
            Some(k) => Err(format!("{of} has no setting \"{k}\"")),
            None => Ok(Fields { of, fields }),
        }
    }

    fn wrong(&self, name: &str, what: &str) -> String {
        format!("{}: {name} must be {what}", self.of)
    }

    fn text(&self, name: &str) -> Result<&'a str, String> {
        let text = self.fields.get(name).and_then(Value::as_str);
        text.ok_or_else(|| self.wrong(name, "a string"))
    }

    fn number(&self, name: &str, default: Option<u64>) -> Result<u64, String> {
        match self.fields.get(name) {
            None => default.ok_or_else(|| self.wrong(name, "a number")),
            Some(v) => v.as_u64().ok_or_else(|| self.wrong(name, "a number")),
        }
    }

    /// An amount of wei: a decimal string, as JSON numbers lose digits.
    fn wei(&self, name: &str) -> Result<u128, String> {
        let wei = self.text(name).ok().and_then(|t| t.parse().ok());
        wei.ok_or_else(|| self.wrong(name, "an amount of wei, a decimal string"))
    }
}

fn chain(value: &Value, dir: &Path) -> Result<ChainConfig, String> {
    let f = Fields::new(
        "a chain",
        value,
        &[
            "name",
            "chainId",
            "rpc",
            "messenger",
            "keyFile",
            "dailyBudget",
            "maxFeePerGas",
            "fromBlock",
        ],
    )?;
    let name = f.text("name")?.to_owned();
    let f = Fields { of: &name, ..f };
    let what = "a list of http:// addresses";
    let urls = f.fields.get("rpc").and_then(Value::as_array);
    let rpc: Vec<String> = urls
        .into_iter()
        .flatten()
        .map(|u| u.as_str().filter(|u| u.starts_with("http://")))
        .map(|u| u.map(str::to_owned).ok_or_else(|| f.wrong("rpc", what)))
        .collect::<Result<_, _>>()?;
    if rpc.is_empty() {
        return Err(f.wrong("rpc", what));
    }
    let messenger = f.fields.get("messenger").and_then(unhex_array);
    Ok(ChainConfig {
        chain_id: f.number("chainId", None)?,
        rpc,
        messenger: messenger.ok_or_else(|| f.wrong("messenger", "a 0x address"))?,
        key_file: dir.join(f.text("keyFile")?),
        daily_budget: f.wei("dailyBudget")?,
        max_fee: f.wei("maxFeePerGas")?,
        from_block: f.number("fromBlock", Some(0))?,
        name,
    })
}

impl Config {
    /// Reads the text of a configuration file in the directory `dir`, to
    /// which the paths in it are relative.
    ///
    /// # Errors
    /// A message naming the first setting that is wrong.
    pub fn parse(text: &str, dir: &Path) -> Result<Config, String> {
        let value: Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
        let f = Fields::new(
            "the configuration",
            &value,
            &[
                "chains",
                "confirm",
                "timeouts",
                "pollMs",
                "rootIntervalMs",
                "resubmitMs",
                "maxMessageGas",
                "serveFirst",
                "serveOnly",
                "stateFile",
            ],
        )?;
        let chains = match f.fields.get("chains").and_then(Value::as_array) {
            Some(both) if both.len() == 2 => [chain(&both[0], dir)?, chain(&both[1], dir)?],
            _ => return Err(f.wrong("chains", "a list of two chains")),
        };
        if chains[0].chain_id == chains[1].chain_id || chains[0].name == chains[1].name {
            return Err("the two chains need different names and chain ids".to_owned());
        }
        let confirm = match f.fields.get("confirm").map(Value::as_str) {
            None | Some(Some("requested")) => Confirm::Requested,
            Some(Some("never")) => Confirm::Never,
            Some(Some("always")) => Confirm::Always,
            _ => return Err(f.wrong("confirm", "never, requested or always")),
        };
        let timeouts = match f.fields.get("timeouts") {
            None => true,
            Some(v) => v
                .as_bool()
                .ok_or_else(|| f.wrong("timeouts", "true or false"))?,
        };
        let list = |name: &str| -> Result<Vec<Address>, String> {
            let Some(v) = f.fields.get(name) else {
                return Ok(Vec::new());
            };
            let all = v.as_array().map(|a| a.iter().map(unhex_array).collect());
            all.unwrap_or(None)
                .ok_or_else(|| f.wrong(name, "a list of 0x addresses"))
        };
        let state_file = match f.fields.get("stateFile") {
            None => None,
            Some(_) => Some(dir.join(f.text("stateFile")?)),
        };
        Ok(Config {
            chains,
            confirm,
            timeouts,
            poll_ms: f.number("pollMs", Some(2_000))?.max(50),
            root_interval_ms: f.number("rootIntervalMs", Some(10_000))?,
            resubmit_ms: f.number("resubmitMs", Some(15_000))?.max(500),
            max_message_gas: f.number("maxMessageGas", Some(5_000_000))?.min(MAX_TX_GAS),
            serve_first: list("serveFirst")?,
            serve_only: list("serveOnly")?,
            state_file,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn example() -> Value {
        let chain = |name: &str, id: u64| {
            json!({
                "name": name, "chainId": id, "rpc": ["http://127.0.0.1:1"],
                "messenger": format!("0x{}", "ab".repeat(20)), "keyFile": "k",
                "dailyBudget": "100", "maxFeePerGas": "7",
            })
        };
        json!({ "chains": [chain("a", 1), chain("b", 2)] })
    }

    fn parse(v: &Value) -> Result<Config, String> {
        Config::parse(&v.to_string(), Path::new("/etc/relay"))
    }

    #[test]
    fn a_file_with_the_essentials_gets_the_defaults() {
        let c = parse(&example()).unwrap();
        assert_eq!(c.chains[1].chain_id, 2);
        assert_eq!(c.chains[0].messenger, [0xAB; 20]);
        assert_eq!(c.chains[0].key_file, Path::new("/etc/relay/k"));
        assert_eq!((c.chains[0].daily_budget, c.chains[0].max_fee), (100, 7));
        assert_eq!((c.confirm, c.timeouts), (Confirm::Requested, true));
        assert_eq!((c.poll_ms, c.max_message_gas), (2_000, 5_000_000));
        assert_eq!(c.state_file, None);
        assert!(c.serve_first.is_empty() && c.serve_only.is_empty());
        let mut v = example();
        v["stateFile"] = json!("s");
        v["timeouts"] = json!(false);
        v["serveOnly"] = json!([format!("0x{}", "cd".repeat(20))]);
        for (word, confirm) in [("never", Confirm::Never), ("always", Confirm::Always)] {
            v["confirm"] = json!(word);
            let c = parse(&v).unwrap();
            assert_eq!((c.confirm, c.timeouts), (confirm, false));
            assert_eq!(c.state_file, Some("/etc/relay/s".into()));
            assert_eq!(c.serve_only, [[0xCD; 20]]);
        }
    }

    #[test]
    fn mistakes_are_named() {
        assert!(
            Config::parse("{", Path::new(""))
                .unwrap_err()
                .starts_with("not JSON")
        );
        let of_chain: [(&str, Value, &str); 9] = [
            (
                "rpc",
                json!([]),
                "a: rpc must be a list of http:// addresses",
            ),
            (
                "rpc",
                json!(["https://x"]),
                "a: rpc must be a list of http:// addresses",
            ),
            (
                "messenger",
                json!("0x12"),
                "a: messenger must be a 0x address",
            ),
            ("keyFile", json!(1), "a: keyFile must be a string"),
            ("chainId", json!("1"), "a: chainId must be a number"),
            (
                "dailyBudget",
                json!(5),
                "a: dailyBudget must be an amount of wei, a decimal string",
            ),
            (
                "chainId",
                json!(2),
                "the two chains need different names and chain ids",
            ),
            ("key", json!("0x11"), "a chain has no setting \"key\""),
            ("name", json!(1), "a chain: name must be a string"),
        ];
        for (name, value, error) in of_chain {
            let mut v = example();
            v["chains"][0][name] = value;
            assert_eq!(parse(&v), Err(error.to_owned()));
        }
        let mut v = example();
        v["chains"][0].as_object_mut().unwrap().remove("chainId");
        assert_eq!(parse(&v), Err("a: chainId must be a number".to_owned()));
        for (name, value, what) in [
            ("chains", json!([1]), "a list of two chains"),
            ("confirm", json!("maybe"), "never, requested or always"),
            ("timeouts", json!(1), "true or false"),
            ("stateFile", json!(1), "a string"),
            ("serveFirst", json!(1), "a list of 0x addresses"),
            ("serveOnly", json!(["0x12"]), "a list of 0x addresses"),
        ] {
            let mut v = example();
            v[name] = value;
            let error = format!("the configuration: {name} must be {what}");
            assert_eq!(parse(&v), Err(error));
        }
        assert_eq!(
            parse(&json!(1)),
            Err("the configuration must be an object".to_owned())
        );
    }
}
