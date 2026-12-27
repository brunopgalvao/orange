//! Two live chains in this process, each one validator that makes threshold
//! certificates, behind the JSON-RPC a node serves, on a clock the test
//! moves. Every call of a relayer goes through a hook that can lose it,
//! answer it wrongly, or let it pass.

#![allow(dead_code)]

#[path = "../../../orange-bridge/tests/support/mod.rs"]
pub mod support;

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use k256::ecdsa::SigningKey;
use orange_abi::Encode;
use orange_abi::chain::{Ancestor, GenesisParams, Receipt};
use orange_abi::staking::StakingParams;
use orange_bridge::abi::{self, Value as Abi};
use orange_bridge::group_key;
use orange_node::{Node, NodeConfig};
use orange_relay::config::{ChainConfig, Confirm};
use orange_relay::rpc::Transport;
use orange_relay::wallet::Signer;
use orange_relay::{Config, Relayer, Step};
use orange_rpc::Rpc;
use serde_json::{Value, json};
pub use support::deployed::{Deployed, LIMIT, deployed};
pub use support::messages::{CHAIN_A, CHAIN_B, Message, NATIVE, Send, num};
use support::orange::{address, genesis, kernel_module, key, tx_on};

pub const SLOT_MS: u64 = 400;
pub const START_MS: u64 = 1_800_000_000_000;
pub const GWEI: u128 = 1_000_000_000;
pub const EPOCH_BLOCKS: u64 = 40;
pub const MAX_KEY_AGE: u64 = 2;
/// The chain that chain B continues.
pub const ANCESTOR: Ancestor = Ancestor {
    number: 7_654_320,
    hash: [0xA7; 32],
};

/// What a hook decides over: the chain, the node's URL, the call, and what
/// the node would answer, if it is asked.
pub type Hook = Box<dyn FnMut(usize, &str, &Value, &mut dyn FnMut() -> Value) -> Option<Value>>;

type Shared<T> = Rc<RefCell<T>>;

struct Direct {
    side: usize,
    rpc: Shared<Rpc>,
    hook: Shared<Option<Hook>>,
}

impl Transport for Direct {
    fn post(&mut self, url: &str, body: &str) -> Result<String, String> {
        let calls: Vec<Value> = serde_json::from_str(body).unwrap();
        let mut answers = Vec::new();
        for call in calls {
            let mut pass = || self.rpc.borrow_mut().handle(&call);
            let answer = match self.hook.borrow_mut().as_mut() {
                Some(hook) => hook(self.side, url, &call, &mut pass),
                None => Some(pass()),
            };
            answers.push(answer.ok_or("connection refused")?);
        }
        Ok(Value::Array(answers).to_string())
    }
}

/// The two chains.
pub struct World {
    pub rpcs: [Shared<Rpc>; 2],
    pub hook: Shared<Option<Hook>>,
    pub now_ms: u64,
    pub contracts: [Deployed; 2],
    /// Owns the contracts; the accounts of the relayers and users.
    owner: SigningKey,
    pub user: SigningKey,
}

fn node(own: &Deployed, funded: &[[u8; 20]], ancestor: Ancestor) -> Node {
    let validator = key(0x42);
    let staking = StakingParams {
        epoch_blocks: EPOCH_BLOCKS,
        dkg_phase_blocks: 3,
        max_key_age: MAX_KEY_AGE,
        unbonding_epochs: MAX_KEY_AGE + 2,
        ..StakingParams::default()
    };
    let validators = std::slice::from_ref(&validator);
    let mut g = genesis(validators, funded, SLOT_MS, Some(staking));
    g.chain_id = own.chain;
    let mut params: GenesisParams = orange_abi::Decode::from_bytes(&g.params).unwrap();
    params.allocations.0.extend(own.accounts.iter().cloned());
    params.ancestor = ancestor;
    // Gate 2, under which pairings cost a query little (spec 19), is active
    // after three epochs.
    params.upgrades.epoch_blocks = 4;
    g.params = params.to_bytes();
    let config = NodeConfig {
        now_ms: START_MS,
        key: Some(validator),
        ..NodeConfig::default()
    };
    let mut node = Node::open(kernel_module(), &g, config).unwrap();
    node.set_backend(orange_host::Backend::Native);
    node.start(None).unwrap();
    node
}

impl World {
    /// Both chains with their light clients of each other in place, behind
    /// state verifiers with `delay`.
    pub fn new(delay: u64) -> World {
        let (owner, user) = (key(0x0A), key(0x11));
        let contracts = deployed(address(&owner));
        let mut funded = vec![address(&owner), address(&user)];
        funded.extend((0..4).map(|i| address(&key(0x70 + i))));
        let ancestors = [Ancestor::default(), ANCESTOR];
        let rpcs = [0, 1].map(|i| {
            let node = node(&contracts[i], &funded, ancestors[i]);
            Rc::new(RefCell::new(Rpc::new(node)))
        });
        let mut world = World {
            rpcs,
            hook: Rc::default(),
            now_ms: START_MS,
            contracts,
            owner,
            user,
        };
        let gate = |w: &World, i: usize| w.rpcs[i].borrow().node().upgrades().active() >> 2 & 1;
        while [0, 1]
            .iter()
            .any(|i| world.active(*i).is_none() || gate(&world, *i) == 0)
        {
            world.tick(1);
        }
        for i in 0..2 {
            let (id, compressed) = world.active(1 - i).unwrap();
            let me = address(&world.owner);
            let eip2537 = group_key(&compressed).unwrap();
            let ages = (EPOCH_BLOCKS, MAX_KEY_AGE);
            let creations = world.contracts[i].light_client(&me, (id, &eip2537), ages, delay);
            for data in creations {
                let owner = world.owner.clone();
                let receipt = world.run(i, &owner, None, 0, &data);
                assert_eq!(receipt.status, 1, "{receipt:?}");
            }
        }
        world
    }

    /// The active key set of chain `i`.
    pub fn active(&self, i: usize) -> Option<(u64, Vec<u8>)> {
        let answer = self.ask(i, "orange_getGroupKey", json!([]));
        let id = orange_relay::rpc::quantity64(&answer["keyId"])?;
        Some((id, support::eth::decode_hex(answer["groupKey"].as_str()?)))
    }

    /// Moves both clocks by `blocks` slots.
    pub fn tick(&mut self, blocks: u64) {
        for _ in 0..blocks {
            self.now_ms += SLOT_MS;
            for rpc in &self.rpcs {
                rpc.borrow_mut().node_mut().tick(self.now_ms).unwrap();
            }
        }
    }

    /// Lets `seconds` pass with few blocks.
    pub fn pass(&mut self, seconds: u64) {
        self.now_ms += seconds * 1_000;
        self.tick(2);
    }

    pub fn now(&self) -> u64 {
        self.now_ms / 1_000
    }

    /// What chain `i` answers, past the hook.
    #[allow(clippy::needless_pass_by_value)]
    pub fn ask(&self, i: usize, method: &str, params: Value) -> Value {
        let call = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let mut answer = self.rpcs[i].borrow_mut().handle(&call);
        assert!(answer.get("error").is_none(), "{method}: {answer}");
        answer["result"].take()
    }

    /// Runs a transaction of `from` on chain `i` in a block of its own.
    pub fn run(
        &mut self,
        i: usize,
        from: &SigningKey,
        to: Option<[u8; 20]>,
        value: u128,
        data: &[u8],
    ) -> Receipt {
        let chain = self.contracts[i].chain;
        let hash = {
            let mut rpc = self.rpcs[i].borrow_mut();
            let node = rpc.node_mut();
            let nonce = node.pending_nonce(&address(from)).unwrap();
            let price = 200 * GWEI;
            let raw = tx_on(chain, from, nonce, to, value, data, 8_000_000, price);
            node.submit(&raw).unwrap()
        };
        self.tick(1);
        let mut rpc = self.rpcs[i].borrow_mut();
        rpc.node_mut().receipt(&hash).unwrap().unwrap()
    }

    /// Runs a call that must succeed.
    pub fn ok(&mut self, i: usize, from: &SigningKey, to: [u8; 20], data: &[u8]) -> Receipt {
        let receipt = self.run(i, from, Some(to), 0, data);
        assert_eq!(receipt.status, 1, "{receipt:?}");
        receipt
    }

    pub fn as_owner(&mut self, i: usize, to: [u8; 20], data: &[u8]) {
        let owner = self.owner.clone();
        self.ok(i, &owner, to, data);
    }

    /// A message from the user on chain `i` to the other chain's app.
    pub fn draft(&self, i: usize, payload: &[u8]) -> Send {
        Send {
            dst: self.contracts[i].remote,
            recipient: self.contracts[1 - i].app,
            deadline: self.now() + 600,
            dst_gas: 300_000,
            callback_gas: 0,
            asset: NATIVE,
            amount: 0,
            payload: payload.to_vec(),
            request: [0; 32],
        }
    }

    pub fn send(&mut self, i: usize, s: &Send) -> Message {
        let user = self.user.clone();
        let messenger = self.contracts[i].messenger;
        let receipt = self.run(i, &user, Some(messenger), s.wei(), &s.calldata());
        assert_eq!(receipt.status, 1, "{receipt:?}");
        let log = receipt.logs.0.iter().rfind(|l| l.address == messenger);
        Message::decode(&log.unwrap().data)
    }

    /// Has chain `i`'s app send `s`, so that it hears of the end.
    pub fn app_send(&mut self, i: usize, s: &Send) -> Message {
        let user = self.user.clone();
        let messenger = self.contracts[i].messenger;
        let args = [
            Abi::address(&messenger),
            Abi::uint(0),
            Abi::Bytes(s.calldata()),
        ];
        let data = abi::call("execute(address,uint256,bytes)", &args);
        let receipt = self.ok(i, &user, self.contracts[i].app, &data);
        let log = receipt.logs.0.iter().rfind(|l| l.address == messenger);
        Message::decode(&log.unwrap().data)
    }

    pub fn app_mode(&mut self, i: usize, mode: u64) {
        let user = self.user.clone();
        let data = abi::call("setMode(uint8)", &[num(mode)]);
        self.ok(i, &user, self.contracts[i].app, &data);
    }

    pub fn view(&self, i: usize, to: [u8; 20], call: &str, args: &[Abi]) -> Vec<u8> {
        let hex = orange_relay::rpc::hex;
        let call = json!({"to": hex(&to), "data": hex(&abi::call(call, args))});
        let answer = self.ask(i, "eth_call", json!([call, "latest"]));
        support::eth::decode_hex(answer.as_str().unwrap())
    }

    pub fn number(&self, i: usize, to: [u8; 20], call: &str, args: &[Abi]) -> u64 {
        support::eth::word_u64(&self.view(i, to, call, args)[..32])
    }

    /// 1 sent, 2 confirmed, 3 timed out.
    pub fn status(&self, m: &Message) -> u64 {
        let i = usize::from(m.src == CHAIN_B);
        let messenger = self.contracts[i].messenger;
        self.number(i, messenger, "statusOf(bytes32)", &[Abi::Word(m.id())])
    }

    pub fn delivered(&self, m: &Message) -> bool {
        let i = usize::from(m.dst == CHAIN_B);
        let messenger = self.contracts[i].messenger;
        self.number(i, messenger, "received(bytes32)", &[Abi::Word(m.id())]) != 0
    }

    pub fn balance(&self, i: usize, account: &[u8; 20]) -> u128 {
        let mut rpc = self.rpcs[i].borrow_mut();
        rpc.node_mut().account(account).unwrap().balance
    }

    pub fn nonce(&self, i: usize, account: &[u8; 20]) -> u64 {
        let mut rpc = self.rpcs[i].borrow_mut();
        rpc.node_mut().account(account).unwrap().nonce
    }

    pub fn config(&self) -> Config {
        let chain = |i: usize| ChainConfig {
            name: ["north", "south"][i].to_owned(),
            chain_id: self.contracts[i].chain,
            rpc: vec!["http://one".to_owned(), "http://two".to_owned()],
            messenger: self.contracts[i].messenger,
            key_file: PathBuf::new(),
            daily_budget: 10_000_000_000_000_000_000,
            max_fee: 100 * GWEI,
            from_block: 0,
        };
        Config {
            chains: [chain(0), chain(1)],
            confirm: Confirm::Requested,
            timeouts: true,
            poll_ms: 800,
            root_interval_ms: 1_000,
            resubmit_ms: 5_000,
            max_message_gas: 5_000_000,
            serve_first: Vec::new(),
            serve_only: Vec::new(),
            state_file: None,
        }
    }

    /// Relayer number `n`, with an account of its own.
    pub fn relayer(&self, n: u8, config: Config) -> Relayer {
        let transports = [0, 1].map(|side| {
            Box::new(Direct {
                side,
                rpc: Rc::clone(&self.rpcs[side]),
                hook: Rc::clone(&self.hook),
            }) as Box<dyn Transport>
        });
        let signers = [0, 1].map(|_| Signer::new(&[0x70 + n; 32]).unwrap());
        Relayer::new(config, transports, signers)
    }

    pub fn set_hook(&self, hook: Option<Hook>) {
        *self.hook.borrow_mut() = hook;
    }

    /// Lets `relayers` work for `rounds`, two blocks each; the last step of
    /// each and all lines.
    pub fn work(&mut self, relayers: &mut [&mut Relayer], rounds: u64) -> (Vec<Step>, String) {
        let mut lines = String::new();
        let mut steps = Vec::new();
        for _ in 0..rounds {
            self.tick(2);
            steps.clear();
            for r in relayers.iter_mut() {
                let step = r.step(self.now_ms);
                for line in &step.lines {
                    lines.push_str(line);
                    lines.push('\n');
                }
                steps.push(step);
            }
        }
        (steps, lines)
    }

    /// Lets one relayer work until nothing is left to do.
    pub fn settle(&mut self, relayer: &mut Relayer) -> (Step, String) {
        let mut all = String::new();
        for _ in 0..200 {
            let (mut steps, lines) = self.work(&mut [relayer], 1);
            all.push_str(&lines);
            if !steps[0].busy {
                return (steps.remove(0), all);
            }
        }
        panic!("still busy:\n{all}");
    }
}
