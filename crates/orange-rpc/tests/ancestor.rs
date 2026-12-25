//! Every method that takes or answers a block number, on a chain that
//! continues another (spec 20 §3.7): numbers run on from the ancestor's,
//! which is far ahead of the heights the node works with, and the numbers
//! before the genesis block belong to the chain before. The subscriptions
//! are in `ws.rs`, a proposal's system receipt in `governance.rs`.

mod common;

use common::{
    COUNTER_RUNTIME, ETHER, Fields, SLOT_MS, Wallet, calldata, counter_initcode, created_address,
    err, genesis_after, hex, kernel_module, node, node_after, node_key, ok,
};
use orange_abi::chain::Ancestor;
use orange_node::{Node, NodeConfig};
use orange_rpc::Rpc;
use orange_rpc::methods::{data, quantity};
use serde_json::{Value, json};

const ANCESTOR: Ancestor = Ancestor {
    number: 1_234_566,
    hash: [0xA7; 32],
};
const BASE: u64 = ANCESTOR.number + 1;
/// Creation code that returns `NUMBER`.
const NUMBER: &str = "0x4360005260206000f3";

/// The block number of `height`, as a parameter and as an answer.
fn at(height: u64) -> String {
    quantity(u128::from(BASE + height))
}

fn mine(rpc: &mut Rpc) {
    let height = rpc.node_mut().block_number().unwrap();
    rpc.node_mut().tick(1_000 + (height + 1) * SLOT_MS).unwrap();
}

fn send(rpc: &mut Rpc, raw: &[u8]) -> Value {
    ok(rpc, "eth_sendRawTransaction", json!([data(raw)]))
}

fn increment(alice: &Wallet, counter: [u8; 20], nonce: u64) -> Vec<u8> {
    alice.legacy(&Fields {
        nonce,
        to: Some(counter),
        value: 0,
        gas_limit: 100_000,
        data: &calldata("increment(uint256)", &[2]),
    })
}

/// A chain with the counter deployed in the block at height 1, incremented
/// in those at 2 and 3, and an empty one at 4. The transactions' hashes, by
/// height less one.
struct Walk {
    rpc: Rpc,
    alice: Wallet,
    counter: [u8; 20],
    hashes: Vec<Value>,
}

fn walk() -> Walk {
    let alice = Wallet::new(1);
    let mut rpc = Rpc::new(node_after(&alice, ANCESTOR));
    rpc.debug_allowed = true;
    let counter = created_address(&alice.address, 0);
    let deployment = alice.legacy(&Fields {
        nonce: 0,
        to: None,
        value: 0,
        gas_limit: 1_000_000,
        data: &counter_initcode(5),
    });
    let mut hashes = vec![];
    for raw in [
        deployment,
        increment(&alice, counter, 1),
        increment(&alice, counter, 2),
    ] {
        hashes.push(send(&mut rpc, &raw));
        mine(&mut rpc);
    }
    mine(&mut rpc);
    Walk {
        rpc,
        alice,
        counter,
        hashes,
    }
}

/// What a method that needs the block says of one before the genesis block.
fn before_genesis(number: u64) -> (i64, String) {
    (
        -32000,
        format!("block {number} is before this chain's genesis, block {BASE}"),
    )
}

#[test]
fn status_tells_heights_from_block_numbers() {
    let mut w = walk();
    assert_eq!(
        ok(&mut w.rpc, "orange_status", json!([])),
        json!({
            "base": quantity(u128::from(BASE)),
            "height": "0x4",
            "slotMs": quantity(u128::from(SLOT_MS)),
            "maxTxs": "0x8",
        })
    );
    assert_eq!(ok(&mut w.rpc, "eth_blockNumber", json!([])), at(4));
    let mut plain = Rpc::new(node(&w.alice));
    let status = ok(&mut plain, "orange_status", json!([]));
    assert_eq!(
        (&status["base"], &status["height"]),
        (&json!("0x0"), &json!("0x0"))
    );
}

#[test]
fn blocks_are_numbered_from_the_ancestor() {
    let rpc = &mut walk().rpc;
    let block = |rpc: &mut Rpc, tag: &str| ok(rpc, "eth_getBlockByNumber", json!([tag, false]));
    let mut parent = json!(data(&ANCESTOR.hash));
    for height in 0..=4 {
        let found = block(rpc, &at(height));
        assert_eq!(found["number"], at(height));
        assert_eq!(found["parentHash"], parent);
        parent = found["hash"].clone();
        assert_eq!(ok(rpc, "eth_getBlockByHash", json!([parent, false])), found);
    }
    let head = block(rpc, &at(4));
    for tag in ["latest", "pending", "safe", "finalized"] {
        assert_eq!(block(rpc, tag), head, "{tag}");
    }
    assert_eq!(block(rpc, "earliest"), block(rpc, &at(0)));
    // A number of the chain before, a height that is none here, one past the
    // head and the largest are no blocks.
    let largest = format!("{:#x}", u64::MAX);
    let ancestor = quantity(u128::from(ANCESTOR.number));
    for none in [ancestor.as_str(), "0x0", "0x2", &at(5), &largest] {
        assert_eq!(block(rpc, none), Value::Null, "{none}");
        for (method, params) in [
            ("eth_getBlockReceipts", json!([none])),
            ("eth_getBlockTransactionCountByNumber", json!([none])),
            ("eth_getUncleCountByBlockNumber", json!([none])),
            (
                "eth_getTransactionByBlockNumberAndIndex",
                json!([none, "0x0"]),
            ),
        ] {
            assert_eq!(ok(rpc, method, params), Value::Null, "{method} {none}");
        }
    }
}

#[test]
fn transactions_and_receipts_name_their_block() {
    let w = &mut walk();
    let rpc = &mut w.rpc;
    for (hash, height) in w.hashes.iter().zip(1..) {
        let block = ok(rpc, "eth_getBlockByNumber", json!([at(height), true]));
        let tx = ok(rpc, "eth_getTransactionByHash", json!([hash]));
        assert_eq!(tx["blockNumber"], at(height));
        assert_eq!(tx["blockHash"], block["hash"]);
        assert_eq!(block["transactions"], json!([tx]));
        let params = json!([at(height), "0x0"]);
        let indexed = ok(rpc, "eth_getTransactionByBlockNumberAndIndex", params);
        assert_eq!(indexed, tx);
        let count = json!([at(height)]);
        assert_eq!(
            ok(rpc, "eth_getBlockTransactionCountByNumber", count.clone()),
            "0x1"
        );
        let receipt = ok(rpc, "eth_getTransactionReceipt", json!([hash]));
        assert_eq!(receipt["blockNumber"], at(height));
        assert_eq!(receipt["blockHash"], block["hash"]);
        assert_eq!(ok(rpc, "eth_getBlockReceipts", count), json!([receipt]));
        for log in receipt["logs"].as_array().unwrap() {
            assert_eq!(log["blockNumber"], at(height));
        }
    }
    // One in the pool has no block yet.
    let waiting = send(rpc, &increment(&w.alice, w.counter, 3));
    let tx = ok(rpc, "eth_getTransactionByHash", json!([waiting]));
    assert_eq!(tx["blockNumber"], Value::Null);
}

#[test]
fn state_is_read_at_block_numbers() {
    let w = &mut walk();
    let rpc = &mut w.rpc;
    let (alice, counter) = (data(&w.alice.address), data(&w.counter));
    let nonces = ["0x0", "0x1", "0x2", "0x3", "0x3"];
    for (height, nonce) in (0..).zip(nonces) {
        let count = ok(rpc, "eth_getTransactionCount", json!([alice, at(height)]));
        assert_eq!(count, nonce);
        let hash = ok(rpc, "eth_getBlockByNumber", json!([at(height), false]))["hash"].clone();
        for block in [
            json!({ "blockNumber": at(height) }),
            json!({ "blockHash": hash }),
        ] {
            let count = ok(rpc, "eth_getTransactionCount", json!([alice, block]));
            assert_eq!(count, nonce);
        }
        let seen = ok(rpc, "eth_call", json!([{ "data": NUMBER }, at(height)]));
        assert_eq!(seen, format!("{:#066x}", BASE + height));
    }
    let earliest = ok(rpc, "eth_getTransactionCount", json!([alice, "earliest"]));
    assert_eq!(earliest, "0x0");
    let balance = ok(rpc, "eth_getBalance", json!([alice, at(0)]));
    assert_eq!(balance, quantity(100 * ETHER));
    let code = |rpc: &mut Rpc, height| ok(rpc, "eth_getCode", json!([counter, at(height)]));
    assert_eq!(code(rpc, 0), "0x");
    assert_eq!(code(rpc, 1), data(&hex(COUNTER_RUNTIME.trim())));
    // Every state method refuses the chain before and what does not exist.
    let call = json!({ "to": counter, "data": data(&calldata("count()", &[])) });
    let of = |block: &Value| {
        [
            ("eth_getBalance", json!([alice, block])),
            ("eth_getTransactionCount", json!([alice, block])),
            ("eth_getCode", json!([counter, block])),
            ("eth_getStorageAt", json!([counter, "0x0", block])),
            ("eth_getProof", json!([counter, ["0x0"], block])),
            ("eth_call", json!([call, block])),
            ("eth_estimateGas", json!([call, block])),
            (
                "debug_traceCall",
                json!([call, block, { "tracer": "callTracer" }]),
            ),
        ]
    };
    for number in [0, 2, ANCESTOR.number] {
        let hex = json!(quantity(u128::from(number)));
        for block in [hex.clone(), json!({ "blockNumber": hex })] {
            for (method, params) in of(&block) {
                assert_eq!(err(rpc, method, params), before_genesis(number), "{method}");
            }
        }
    }
    for (method, params) in of(&json!(at(5))) {
        let refused = err(rpc, method, params);
        assert_eq!(refused, (-32000, "header not found".to_owned()), "{method}");
    }
    for (method, params) in of(&json!(at(4))) {
        ok(rpc, method, params);
    }
}

#[test]
fn proofs_are_of_the_numbered_block() {
    let w = &mut walk();
    let rpc = &mut w.rpc;
    let mut values = vec![];
    for height in 0..=4 {
        let params = json!([data(&w.counter), ["0x0"], at(height)]);
        let proof = ok(rpc, "eth_getProof", params);
        let block = ok(rpc, "eth_getBlockByNumber", json!([at(height), false]));
        assert_eq!(proof["stateRoot"], block["stateRoot"]);
        values.push(proof["storageProof"][0]["value"].clone());
    }
    assert_eq!(values, ["0x0", "0x5", "0x7", "0x9", "0x9"]);
}

#[test]
fn logs_and_filters_range_over_block_numbers() {
    let w = &mut walk();
    let rpc = &mut w.rpc;
    let numbers = |logs: &Value| -> Vec<String> {
        let logs = logs.as_array().unwrap().iter();
        logs.map(|l| l["blockNumber"].as_str().unwrap().to_owned())
            .collect()
    };
    let of = |from: &str, to: &str| json!([{ "fromBlock": from, "toBlock": to }]);
    let logs = ok(rpc, "eth_getLogs", of("earliest", "latest"));
    assert!(numbers(&logs).ends_with(&[at(2), at(3)]));
    assert_eq!(ok(rpc, "eth_getLogs", of(&at(0), &at(4))), logs);
    let two = ok(rpc, "eth_getLogs", of(&at(2), &at(2)));
    assert_eq!(numbers(&two), [at(2)]);
    let by_hash = json!([{ "blockHash": two[0]["blockHash"] }]);
    assert_eq!(ok(rpc, "eth_getLogs", by_hash), two);
    // A range with an end on the chain before is refused, not cut short.
    let refused = err(rpc, "eth_getLogs", of("0x2", "latest"));
    assert_eq!(refused, before_genesis(2));
    let last = quantity(u128::from(ANCESTOR.number));
    let refused = err(rpc, "eth_getLogs", of(&last, &at(2)));
    assert_eq!(refused, before_genesis(ANCESTOR.number));

    // Filters report the blocks to come, within bounds that are numbers.
    let install = |rpc: &mut Rpc, filter: Value| ok(rpc, "eth_newFilter", json!([filter]));
    let all = install(rpc, json!({}));
    let old = install(rpc, json!({ "fromBlock": "0x1" }));
    let from_six = install(rpc, json!({ "fromBlock": at(6) }));
    let to_five = install(rpc, json!({ "fromBlock": at(1), "toBlock": at(5) }));
    let blocks = ok(rpc, "eth_newBlockFilter", json!([]));
    for nonce in [3, 4] {
        send(rpc, &increment(&w.alice, w.counter, nonce));
        mine(rpc);
    }
    for (filter, seen) in [
        (&all, vec![at(5), at(6)]),
        (&old, vec![at(5), at(6)]),
        (&from_six, vec![at(6)]),
        (&to_five, vec![at(5)]),
    ] {
        let changes = ok(rpc, "eth_getFilterChanges", json!([filter]));
        assert_eq!(numbers(&changes), seen);
        let again = ok(rpc, "eth_getFilterChanges", json!([filter]));
        assert_eq!(again, json!([]));
    }
    let hash =
        |rpc: &mut Rpc, h| ok(rpc, "eth_getBlockByNumber", json!([at(h), false]))["hash"].clone();
    let hashes = json!([hash(rpc, 5), hash(rpc, 6)]);
    assert_eq!(ok(rpc, "eth_getFilterChanges", json!([blocks])), hashes);
    let kept = ok(rpc, "eth_getFilterLogs", json!([to_five]));
    assert!(numbers(&kept).ends_with(&[at(2), at(3), at(5)]));
    let refused = err(rpc, "eth_getFilterLogs", json!([old]));
    assert_eq!(refused, before_genesis(1));
}

/// `earliest` is the genesis block, `base`, as a bound of a filter too: a
/// range from the genesis block to it holds that block, and one from it to
/// a block of the chain before is reversed.
#[test]
fn earliest_bounds_a_filter_at_the_genesis_block() {
    let w = &mut walk();
    let rpc = &mut w.rpc;
    let of = |from: &str, to: &str| json!([{ "fromBlock": from, "toBlock": to }]);
    let id = ok(rpc, "eth_newFilter", of(&at(0), "earliest"));
    assert_eq!(ok(rpc, "eth_getFilterLogs", json!([id])), json!([]));
    let last = quantity(u128::from(ANCESTOR.number));
    let reversed = (-32602, "invalid block range".to_owned());
    for (from, to) in [("earliest", last.as_str()), (&at(1), "earliest")] {
        assert_eq!(err(rpc, "eth_newFilter", of(from, to)), reversed);
    }
    // A filter whose whole range is before the genesis block, or past every
    // block, is one that never reports.
    let largest = format!("{:#x}", u64::MAX);
    let old = ok(rpc, "eth_newFilter", of("0x1", &last));
    let far = ok(rpc, "eth_newFilter", of(&largest, &largest));
    let all = ok(rpc, "eth_newFilter", of("earliest", &largest));
    send(rpc, &increment(&w.alice, w.counter, 3));
    mine(rpc);
    for never in [old, far] {
        let changes = ok(rpc, "eth_getFilterChanges", json!([never]));
        assert_eq!(changes, json!([]));
    }
    let changes = ok(rpc, "eth_getFilterChanges", json!([all]));
    assert_eq!(changes[0]["blockNumber"], at(5));
}

#[test]
fn fee_history_starts_at_a_block_number() {
    let rpc = &mut walk().rpc;
    let history = ok(rpc, "eth_feeHistory", json!(["0x2", at(3), []]));
    assert_eq!(history["oldestBlock"], at(2));
    assert_eq!(history["gasUsedRatio"].as_array().unwrap().len(), 2);
    // More blocks than there are end at the genesis block.
    let history = ok(rpc, "eth_feeHistory", json!(["0x64", "latest", []]));
    assert_eq!(history["oldestBlock"], at(0));
    assert_eq!(history["gasUsedRatio"].as_array().unwrap().len(), 5);
    let refused = err(rpc, "eth_feeHistory", json!(["0x1", at(5), []])).1;
    let (asked, head) = (BASE + 5, BASE + 4);
    assert_eq!(
        refused,
        format!("request beyond head block: requested {asked}, head {head}")
    );
    let refused = err(rpc, "eth_feeHistory", json!(["0x1", "0x3", []]));
    assert_eq!(refused, before_genesis(3));
}

#[test]
fn traces_are_of_the_numbered_block() {
    let w = &mut walk();
    let rpc = &mut w.rpc;
    let tracer = json!({ "tracer": "callTracer" });
    for (hash, height) in w.hashes.iter().zip(1..) {
        let params = json!([at(height), tracer]);
        let block_trace = ok(rpc, "debug_traceBlockByNumber", params);
        assert_eq!(block_trace[0]["txHash"], *hash);
        let alone = ok(rpc, "debug_traceTransaction", json!([hash, tracer]));
        assert_eq!(block_trace[0]["result"], alone);
        let block = ok(rpc, "eth_getBlockByNumber", json!([at(height), false]));
        let params = json!([block["hash"], tracer]);
        assert_eq!(ok(rpc, "debug_traceBlockByHash", params), block_trace);
        let params = json!([{ "data": NUMBER }, at(height), tracer]);
        let seen = ok(rpc, "debug_traceCall", params);
        assert_eq!(seen["output"], format!("{:#066x}", BASE + height));
    }
    let refused = err(rpc, "debug_traceBlockByNumber", json!(["0x2", tracer]));
    assert_eq!(refused, before_genesis(2));
    let refused = err(rpc, "debug_traceBlockByNumber", json!([at(5), tracer]));
    assert_eq!(refused.1, "block not found");
}

/// A node that keeps the state of its last blocks only names the others by
/// number, in the words of a pruned geth node.
#[test]
fn state_that_is_gone_is_named_by_block_number() {
    let alice = Wallet::new(1);
    let config = NodeConfig {
        now_ms: 1_000,
        key: Some(node_key()),
        state_history: 2,
        ..NodeConfig::default()
    };
    let genesis = genesis_after(&alice, ANCESTOR);
    let mut node = Node::open(&kernel_module(), &genesis, config).unwrap();
    node.start(None).unwrap();
    let mut rpc = Rpc::new(node);
    for _ in 0..5 {
        mine(&mut rpc);
    }
    let oldest = BASE + rpc.node().oldest_state();
    assert!(oldest > BASE + 1);
    let gone = err(
        &mut rpc,
        "eth_getBalance",
        json!([data(&alice.address), at(1)]),
    )
    .1;
    let says = format!(
        "state of block {} is not available, the node keeps the state from block {oldest}",
        BASE + 1
    );
    assert!(gone.ends_with(&says), "{gone}");
}
