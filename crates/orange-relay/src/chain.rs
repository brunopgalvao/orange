//! One of the two chains, as its nodes show it at one block at a time.

use orange_abi::types::{Address, Hash};
use orange_bridge::abi;
use orange_bridge::messages::SlotValue;
use orange_bridge::proof_block;
use serde_json::{Value, json};

use crate::config::ChainConfig;
use crate::rpc::{Call, Endpoint, RpcError, clip, hex, quantity, quantity64, unhex, unhex_array};
use crate::wallet::{Budget, Signer, Wallet};

/// What a transaction is sent for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Job {
    /// Moves the light client to this key set.
    Rotate(u64),
    /// Submits the state root of this height.
    Root(u64),
    /// Starts the waiting time of this height's root.
    Observe(u64),
    /// Brings the messenger's clock up to date.
    Poke,
    /// Delivers this message.
    Deliver(Hash),
    /// Times this message out.
    TimeOut(Hash),
    /// Confirms this message's delivery.
    Confirm(Hash),
}

/// Something in the way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// Whether it lasts until an operator does something.
    pub operator: bool,
    /// What it is.
    pub text: String,
}

impl From<String> for Problem {
    fn from(text: String) -> Problem {
        Problem {
            operator: false,
            text,
        }
    }
}

impl Problem {
    /// One that an operator must solve.
    #[must_use]
    pub fn operator(text: String) -> Problem {
        Problem {
            operator: true,
            text,
        }
    }
}

/// Why there is no proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoProof {
    /// The node refused: it no longer keeps that state, or not yet.
    Refused(String),
    /// The node did not answer, or with a proof of something else.
    Failed(String),
}

/// Word `i` of a call's answer as an integer, `u64::MAX` if it is larger.
#[must_use]
pub fn word(out: &[u8], i: usize) -> Option<u64> {
    let word = out.get(32 * i..32 * i + 32)?;
    let low = u64::from_be_bytes(word[24..].try_into().ok()?);
    Some(if word[..24] == [0; 24] { low } else { u64::MAX })
}

/// How long a head below one seen before is not believed.
const MAX_LAG_MS: u64 = 300_000;
/// A head older than this is a chain that stands still, or a node that does.
const STALE_MS: u64 = 60_000;
/// Slots proven by one request.
const PROOF_SLOTS: usize = 32;

/// A chain, its nodes and the wallet that pays there.
pub struct Chain {
    /// Its settings.
    pub config: ChainConfig,
    /// Its nodes.
    pub node: Endpoint,
    /// Pays there.
    pub wallet: Wallet<Job>,
    /// What block numbers are ahead of heights (spec 20 §3.7).
    pub base: u64,
    /// The height every read of this round is made at.
    pub height: u64,
    /// That block's time, in seconds.
    pub time: u64,
    /// Whether this round has a head.
    pub ready: bool,
    lag_since: Option<u64>,
}

impl Chain {
    /// A chain not looked at yet.
    #[must_use]
    pub fn new(config: ChainConfig, node: Endpoint, signer: Signer, resubmit_ms: u64) -> Chain {
        let budget = Budget {
            limit: config.daily_budget,
            day: 0,
            spent: [0; 3],
        };
        let wallet = Wallet::new(signer, config.chain_id, config.max_fee, resubmit_ms, budget);
        Chain {
            config,
            node,
            wallet,
            base: 0,
            height: 0,
            time: 0,
            ready: false,
            lag_since: None,
        }
    }

    /// The number of the block at [`Chain::height`].
    #[must_use]
    pub fn head(&self) -> u64 {
        proof_block(self.base, self.height)
    }

    fn block(&self) -> Value {
        json!(format!("{:#x}", self.head()))
    }

    /// How many messages the messenger had sent by this round's block, to
    /// any chain.
    ///
    /// # Errors
    /// If the node does not answer, or does not have that block.
    pub fn sent(&mut self) -> Result<u64, String> {
        let call = (self.config.messenger, abi::call("uses()", &[]));
        let out = self.view(&[call])?.remove(0);
        word(&out, 0).ok_or_else(|| format!("{}: the messenger does not count", self.config.name))
    }

    /// Takes the head of the node asked now.
    ///
    /// # Errors
    /// If it does not answer, is of another chain, or behind what was seen.
    pub fn refresh(&mut self, now_ms: u64) -> Result<(), Problem> {
        self.ready = false;
        let answers = self.node.batch(&[
            ("eth_chainId", json!([])),
            ("orange_status", json!([])),
            ("eth_getBlockByNumber", json!(["latest", false])),
        ])?;
        let url = self.node.url().to_owned();
        let part = |i: usize| answers[i].as_ref().ok();
        let id = part(0).and_then(quantity64);
        if let Some(id) = id.filter(|id| *id != self.config.chain_id) {
            self.node.rotate();
            return Err(Problem::operator(format!(
                "{url}: is of chain {id}, not {}",
                self.config.chain_id
            )));
        }
        let status = |name: &str| part(1).and_then(|s| quantity64(&s[name]));
        let head = |name: &str| part(2).and_then(|b| quantity(&b[name]));
        let (Some(_), Some(base), Some(height), Some(time), Some(base_fee)) = (
            id,
            status("base"),
            status("height"),
            head("timestamp").and_then(|t| u64::try_from(t).ok()),
            head("baseFeePerGas"),
        ) else {
            self.node.rotate();
            return Err(format!("{url}: does not answer as a node of an orange chain").into());
        };
        if height < self.height {
            let since = *self.lag_since.get_or_insert(now_ms);
            if now_ms.saturating_sub(since) < MAX_LAG_MS {
                self.node.rotate();
                return Err(format!("{url}: is at height {height}, behind {}", self.height).into());
            }
        }
        self.lag_since = None;
        (self.base, self.height, self.time) = (base, height, time);
        self.wallet.set_head(base_fee, height);
        self.ready = true;
        Ok(())
    }

    fn is_stale(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.time.saturating_mul(1_000)) > STALE_MS
    }

    /// Asks another node from now on, unless [`Chain::stale`] will at the
    /// end of the round: both would pass over every second node.
    pub fn turn(&mut self, now_ms: u64) {
        if !self.is_stale(now_ms) {
            self.node.rotate();
        }
    }

    /// Says so if the head is old, and asks another node next time.
    pub fn stale(&mut self, now_ms: u64) -> Option<Problem> {
        self.is_stale(now_ms).then(|| {
            let url = self.node.url().to_owned();
            self.node.rotate();
            format!("{url}: its head is more than {} s old", STALE_MS / 1_000).into()
        })
    }

    /// Asks for every one of `calls`, an error of any being the node's.
    fn ask(&mut self, calls: &[Call]) -> Result<Vec<Value>, String> {
        let answers = self.node.batch(calls)?;
        let answers: Result<Vec<Value>, RpcError> = answers.into_iter().collect();
        answers.map_err(|e| {
            let e = format!("{}: {}", self.node.url(), e.message);
            self.node.rotate();
            e
        })
    }

    fn words(&mut self, calls: &[Call]) -> Result<Vec<Vec<u8>>, String> {
        let answers = self.ask(calls)?;
        let bytes: Option<Vec<Vec<u8>>> =
            answers.iter().map(|v| v.as_str().and_then(unhex)).collect();
        bytes.ok_or_else(|| format!("{}: answered no bytes", self.node.url()))
    }

    /// What `calls` return at this round's block.
    ///
    /// # Errors
    /// If the node does not answer or a call reverts.
    pub fn view(&mut self, calls: &[(Address, Vec<u8>)]) -> Result<Vec<Vec<u8>>, String> {
        let block = self.block();
        let calls: Vec<Call> = calls
            .iter()
            .map(|(to, data)| {
                let call = json!({"to": hex(to), "data": hex(data)});
                ("eth_call", json!([call, block]))
            })
            .collect();
        self.words(&calls)
    }

    /// The messenger's `slots` at this round's block.
    ///
    /// # Errors
    /// If the node does not answer.
    pub fn slots(&mut self, slots: &[Hash]) -> Result<Vec<Hash>, String> {
        let (block, messenger) = (self.block(), hex(&self.config.messenger));
        let calls: Vec<Call> = slots
            .iter()
            .map(|slot| ("eth_getStorageAt", json!([messenger, hex(slot), block])))
            .collect();
        let words = self.words(&calls)?;
        let words: Option<Vec<Hash>> = words.into_iter().map(|w| w.try_into().ok()).collect();
        words.ok_or_else(|| format!("{}: answered no words", self.node.url()))
    }

    /// The state roots of `heights` in this chain's headers, `None` for one
    /// it does not have.
    ///
    /// # Errors
    /// If the node does not answer.
    pub fn roots(&mut self, heights: &[u64]) -> Result<Vec<Option<Hash>>, String> {
        let calls: Vec<Call> = heights
            .iter()
            .map(|h| {
                let block = format!("{:#x}", proof_block(self.base, *h));
                ("eth_getBlockByNumber", json!([block, false]))
            })
            .collect();
        let blocks = self.ask(&calls)?;
        let root = |b: &Value| unhex_array(&b["stateRoot"]);
        Ok(blocks.iter().map(root).collect())
    }

    /// The node answered what cannot be, instead of `what`: the next is
    /// asked from now on.
    pub fn nonsense(&mut self, what: &str) -> String {
        let e = format!("{}: {what} it gave is none", self.node.url());
        self.node.rotate();
        e
    }

    /// One method of the node's own, `null` for nothing.
    ///
    /// # Errors
    /// If the node does not answer, or with an error.
    pub fn own(&mut self, method: &'static str, params: Value) -> Result<Value, String> {
        Ok(self.ask(&[(method, params)])?.remove(0))
    }

    /// The messenger's `slots` in the state of `height`, whose root is
    /// `root`, each with a proof that holds.
    ///
    /// # Errors
    /// Why there is none.
    pub fn prove(
        &mut self,
        height: u64,
        root: &Hash,
        slots: &[Hash],
    ) -> Result<Vec<SlotValue>, NoProof> {
        let messenger = self.config.messenger;
        let block = format!("{:#x}", proof_block(self.base, height));
        let mut out = Vec::with_capacity(slots.len());
        for part in slots.chunks(PROOF_SLOTS) {
            let keys: Vec<String> = part.iter().map(|s| hex(s)).collect();
            let params = json!([hex(&messenger), keys, block]);
            let answer = self
                .node
                .call("eth_getProof", params)
                .map_err(NoProof::Failed)?
                .map_err(|e| NoProof::Refused(e.message))?;
            for (i, slot) in part.iter().enumerate() {
                let value = slot_value(root, &messenger, slot, &answer["storageProof"][i]);
                let Some(value) = value else {
                    let url = self.node.url().to_owned();
                    self.node.rotate();
                    let e = format!("{url}: a proof at height {height} does not hold");
                    return Err(NoProof::Failed(e));
                };
                out.push(value);
            }
        }
        Ok(out)
    }

    /// The gas a call of `to` with `data` by the wallet needs now; what it
    /// reverts with inside.
    ///
    /// # Errors
    /// If the node does not answer.
    pub fn estimate(&mut self, to: &Address, data: &[u8]) -> Result<Result<u64, RpcError>, String> {
        let from = hex(&self.wallet.address());
        let call = json!({"from": from, "to": hex(to), "data": hex(data)});
        let answer = self.node.call("eth_estimateGas", json!([call]))?;
        Ok(answer.and_then(|v| {
            quantity64(&v).ok_or(RpcError {
                message: clip(&format!("not an amount of gas: {v}")),
                data: Vec::new(),
            })
        }))
    }
}

/// The entry of `storageProof` for `slot`, if it holds.
fn slot_value(root: &Hash, account: &Address, slot: &Hash, entry: &Value) -> Option<SlotValue> {
    // The value is a quantity: without leading zeros.
    let digits = entry["value"].as_str()?.strip_prefix("0x")?;
    let value = unhex_array(&json!(format!("0x{digits:0>64}")))?;
    let elements: Option<Vec<Vec<u8>>> = entry["proof"]
        .as_array()?
        .iter()
        .map(|e| e.as_str().and_then(unhex))
        .collect();
    SlotValue::new(root, account, slot, value, &elements?)
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use crate::rpc::Transport;

    /// Answers every call with what a function says.
    pub struct Script(pub fn(&str) -> Result<Value, Value>);

    impl Transport for Script {
        fn post(&mut self, _: &str, body: &str) -> Result<String, String> {
            let calls: Vec<Value> = serde_json::from_str(body).unwrap();
            let answer = |call: &Value| match (self.0)(call["method"].as_str().unwrap()) {
                Ok(result) => json!({"id": call["id"], "result": result}),
                Err(error) => json!({"id": call["id"], "error": error}),
            };
            Ok(Value::Array(calls.iter().map(answer).collect()).to_string())
        }
    }

    /// A chain at height 0 whose node answers as `script` says.
    pub fn chain(script: fn(&str) -> Result<Value, Value>) -> Chain {
        chain_of(Box::new(Script(script)))
    }

    /// A chain at height 0 behind `transport`.
    pub fn chain_of(transport: Box<dyn Transport>) -> Chain {
        let config = ChainConfig {
            name: "north".to_owned(),
            chain_id: 1,
            rpc: vec!["http://one".to_owned()],
            messenger: [3; 20],
            key_file: std::path::PathBuf::new(),
            daily_budget: 0,
            max_fee: 1,
            from_block: 0,
        };
        let node = Endpoint::new(transport, config.rpc.clone());
        Chain::new(config, node, Signer::new(&[7; 32]).unwrap(), 1)
    }

    #[test]
    fn an_estimate_that_is_no_number_is_a_refusal() {
        let mut c = chain(|_| Ok(json!("lots")));
        let e = c.estimate(&[1; 20], &[]).unwrap().unwrap_err();
        assert_eq!(e.message, "not an amount of gas: \"lots\"");
    }

    #[test]
    fn a_messenger_that_counts_nothing_is_an_error() {
        let mut c = chain(|_| Ok(json!("0x")));
        assert_eq!(c.sent(), Err("north: the messenger does not count".into()));
    }
}
