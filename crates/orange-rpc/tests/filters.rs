//! The polled filters of spec 20 §8.1: `eth_newFilter`, `eth_newBlockFilter`,
//! `eth_newPendingTransactionFilter`, `eth_getFilterChanges`,
//! `eth_getFilterLogs` and `eth_uninstallFilter`, the methods ethers'
//! `contract.on` and viem's `watchContractEvent` and `createBlockFilter`
//! poll over HTTP.

mod common;

use std::time::Duration;

use common::{Fields, SLOT_MS, Wallet, calldata, counter_initcode, created_address, err, node, ok};
use orange_abi::Encode;
use orange_abi::chain::BlockHeader;
use orange_abi::codec::Seq;
use orange_abi::types::{Block, Effect};
use orange_host::hash::keccak256;
use orange_rpc::Rpc;
use orange_rpc::filters::{FILTER_TIMEOUT, MAX_FILTERS};
use orange_rpc::methods::data;
use serde_json::{Value, json};

fn mine(rpc: &mut Rpc) {
    let height = rpc.node_mut().block_number().unwrap();
    rpc.node_mut().tick(1_000 + (height + 1) * SLOT_MS).unwrap();
}

fn send(rpc: &mut Rpc, raw: &[u8]) -> String {
    ok(rpc, "eth_sendRawTransaction", json!([data(raw)]))
        .as_str()
        .unwrap()
        .to_owned()
}

/// `increment(delta)` on the counter from `alice` at `nonce`.
fn increment(alice: &Wallet, counter: [u8; 20], nonce: u64, delta: u64) -> Vec<u8> {
    let input = calldata("increment(uint256)", &[delta]);
    alice.legacy(&Fields {
        nonce,
        to: Some(counter),
        value: 0,
        gas_limit: 100_000,
        data: &input,
    })
}

/// A node with the counter deployed in block 1.
fn deployed(alice: &Wallet) -> (Rpc, [u8; 20]) {
    let mut rpc = Rpc::new(node(alice));
    let initcode = counter_initcode(5);
    send(
        &mut rpc,
        &alice.legacy(&Fields {
            nonce: 0,
            to: None,
            value: 0,
            gas_limit: 1_000_000,
            data: &initcode,
        }),
    );
    mine(&mut rpc);
    (rpc, created_address(&alice.address, 0))
}

fn changes(rpc: &mut Rpc, id: &Value) -> Value {
    ok(rpc, "eth_getFilterChanges", json!([id]))
}

fn block_hash(rpc: &mut Rpc, height: u64) -> Value {
    ok(
        rpc,
        "eth_getBlockByNumber",
        json!([format!("{height:#x}"), false]),
    )["hash"]
        .clone()
}

#[test]
fn defaults_follow_geth() {
    assert_eq!(FILTER_TIMEOUT, Duration::from_mins(5));
    assert_eq!(MAX_FILTERS, 1024);
    let alice = Wallet::new(1);
    let rpc = Rpc::new(node(&alice));
    assert_eq!(rpc.filter_timeout, FILTER_TIMEOUT);
    assert_eq!(rpc.max_filters, MAX_FILTERS);
}

#[test]
fn log_filters_report_new_logs_once() {
    let alice = Wallet::new(1);
    let (mut rpc, counter) = deployed(&alice);
    let c = data(&counter);
    let incremented = data(&keccak256(b"Incremented(address,uint256,uint256)"));

    let all = ok(&mut rpc, "eth_newFilter", json!([{ "address": c }]));
    let from_one = ok(
        &mut rpc,
        "eth_newFilter",
        json!([{ "address": c, "fromBlock": "0x1", "topics": [incremented] }]),
    );
    let other = ok(
        &mut rpc,
        "eth_newFilter",
        json!([{ "address": data(&[9; 20]) }]),
    );
    let id = all.as_str().unwrap();
    assert_eq!(id.len(), 34, "16 bytes, as geth's ids");
    assert_ne!(all, from_one);
    assert_eq!(
        changes(&mut rpc, &all),
        json!([]),
        "the deployment came before"
    );

    send(&mut rpc, &increment(&alice, counter, 1, 2));
    assert_eq!(changes(&mut rpc, &all), json!([]), "not mined yet");
    mine(&mut rpc);
    send(&mut rpc, &increment(&alice, counter, 2, 3));
    mine(&mut rpc);
    let logs = ok(&mut rpc, "eth_getLogs", json!([{ "fromBlock": "0x2" }]));
    assert_eq!(logs.as_array().unwrap().len(), 2);
    assert_eq!(changes(&mut rpc, &all), logs);
    assert_eq!(
        changes(&mut rpc, &all),
        json!([]),
        "each log is reported once"
    );
    assert_eq!(changes(&mut rpc, &from_one), logs);
    assert_eq!(changes(&mut rpc, &other), json!([]));

    // `eth_getFilterLogs` answers the whole range, as `eth_getLogs` would.
    assert_eq!(ok(&mut rpc, "eth_getFilterLogs", json!([from_one])), logs);
    assert_eq!(
        ok(&mut rpc, "eth_getFilterLogs", json!([all])),
        json!([logs[1]]),
        "no range is the latest block"
    );
}

#[test]
fn log_filters_keep_their_block_bounds() {
    let alice = Wallet::new(1);
    let (mut rpc, counter) = deployed(&alice);
    let c = data(&counter);
    // Bounded to blocks that come and go before the next poll, to blocks
    // not made yet, and to the past.
    let to_two = ok(
        &mut rpc,
        "eth_newFilter",
        json!([{ "address": c, "fromBlock": "earliest", "toBlock": "0x2" }]),
    );
    let from_three = ok(
        &mut rpc,
        "eth_newFilter",
        json!([{ "address": c, "fromBlock": "0x3", "toBlock": "pending" }]),
    );
    let past = ok(
        &mut rpc,
        "eth_newFilter",
        json!([{ "fromBlock": "0x1", "toBlock": "0x1" }]),
    );
    for nonce in 1..=3 {
        send(&mut rpc, &increment(&alice, counter, nonce, 1));
        mine(&mut rpc);
    }
    let in_block = |rpc: &mut Rpc, height: u64| {
        ok(
            rpc,
            "eth_getLogs",
            json!([{ "fromBlock": format!("{height:#x}"), "toBlock": format!("{height:#x}") }]),
        )
    };
    assert_eq!(changes(&mut rpc, &to_two), in_block(&mut rpc, 2));
    let three_on = ok(&mut rpc, "eth_getLogs", json!([{ "fromBlock": "0x3" }]));
    assert_eq!(changes(&mut rpc, &from_three), three_on);
    assert_eq!(changes(&mut rpc, &past), json!([]));

    // A filter on one block by hash has nothing new to report; its logs
    // are `eth_getFilterLogs`'.
    let hash = block_hash(&mut rpc, 2);
    let by_hash = ok(&mut rpc, "eth_newFilter", json!([{ "blockHash": hash }]));
    send(&mut rpc, &increment(&alice, counter, 4, 1));
    mine(&mut rpc);
    assert_eq!(changes(&mut rpc, &by_hash), json!([]));
    assert_eq!(
        ok(&mut rpc, "eth_getFilterLogs", json!([by_hash])),
        in_block(&mut rpc, 2)
    );

    assert_eq!(
        err(
            &mut rpc,
            "eth_newFilter",
            json!([{ "fromBlock": "0x5", "toBlock": "0x2" }])
        ),
        (-32602, "invalid block range".into())
    );
    assert_eq!(
        err(&mut rpc, "eth_newFilter", json!([{ "fromBlock": "0xzz" }])).0,
        -32602
    );
    assert_eq!(
        err(&mut rpc, "eth_newFilter", json!([{ "toBlock": "2" }])).0,
        -32602
    );
    assert_eq!(err(&mut rpc, "eth_newFilter", json!([])).0, -32602);
}

#[test]
fn block_filters_report_each_new_block() {
    let alice = Wallet::new(1);
    let mut rpc = Rpc::new(node(&alice));
    let blocks = ok(&mut rpc, "eth_newBlockFilter", json!([]));
    assert_eq!(changes(&mut rpc, &blocks), json!([]));
    mine(&mut rpc);
    mine(&mut rpc);
    let (one, two) = (block_hash(&mut rpc, 1), block_hash(&mut rpc, 2));
    assert_eq!(changes(&mut rpc, &blocks), json!([one, two]));
    assert_eq!(changes(&mut rpc, &blocks), json!([]));

    // A poll reports at most the log range; the next one the rest.
    rpc.max_log_range = 1;
    mine(&mut rpc);
    mine(&mut rpc);
    let (three, four) = (block_hash(&mut rpc, 3), block_hash(&mut rpc, 4));
    assert_eq!(changes(&mut rpc, &blocks), json!([three]));
    assert_eq!(changes(&mut rpc, &blocks), json!([four]));
    assert_eq!(changes(&mut rpc, &blocks), json!([]));
    rpc.max_log_range = 0;
    mine(&mut rpc);
    let five = block_hash(&mut rpc, 5);
    assert_eq!(changes(&mut rpc, &blocks), json!([five]));

    assert_eq!(
        err(&mut rpc, "eth_getFilterLogs", json!([blocks])),
        (-32000, "filter not found".into()),
        "only a log filter has logs"
    );
}

#[test]
fn pending_filters_report_each_transaction_once() {
    let alice = Wallet::new(1);
    let mut rpc = Rpc::new(node(&alice));
    let pending = ok(&mut rpc, "eth_newPendingTransactionFilter", json!([]));
    assert_eq!(changes(&mut rpc, &pending), json!([]));
    let bob = [2; 20];
    let first = send(&mut rpc, &alice.transfer(0, bob, 1, 21_000));
    assert_eq!(changes(&mut rpc, &pending), json!([first]), "from the pool");
    mine(&mut rpc);
    assert_eq!(
        changes(&mut rpc, &pending),
        json!([]),
        "mined, seen already"
    );
    // One that is mined before the next poll is still reported, from its
    // block.
    let second = send(&mut rpc, &alice.transfer(1, bob, 1, 21_000));
    mine(&mut rpc);
    let third = send(&mut rpc, &alice.transfer(2, bob, 1, 21_000));
    assert_eq!(changes(&mut rpc, &pending), json!([second, third]));
    assert_eq!(changes(&mut rpc, &pending), json!([]));
}

#[test]
fn filters_are_removed_expire_and_are_bounded() {
    let alice = Wallet::new(1);
    let mut rpc = Rpc::new(node(&alice));
    let blocks = ok(&mut rpc, "eth_newBlockFilter", json!([]));
    assert_eq!(ok(&mut rpc, "eth_uninstallFilter", json!([blocks])), true);
    assert_eq!(ok(&mut rpc, "eth_uninstallFilter", json!([blocks])), false);
    let not_found = (-32000, "filter not found".to_owned());
    assert_eq!(
        err(&mut rpc, "eth_getFilterChanges", json!([blocks])),
        not_found
    );
    assert_eq!(
        err(&mut rpc, "eth_getFilterLogs", json!([blocks])),
        not_found
    );
    for method in [
        "eth_getFilterChanges",
        "eth_getFilterLogs",
        "eth_uninstallFilter",
    ] {
        assert_eq!(err(&mut rpc, method, json!([])).0, -32602, "{method}");
    }

    rpc.max_filters = 1;
    let kept = ok(&mut rpc, "eth_newPendingTransactionFilter", json!([]));
    assert_eq!(
        err(&mut rpc, "eth_newBlockFilter", json!([])),
        (-32000, "too many filters installed, the limit is 1".into())
    );
    // A filter not polled within the timeout is gone, and makes room.
    rpc.filter_timeout = Duration::ZERO;
    assert_eq!(
        err(&mut rpc, "eth_getFilterChanges", json!([kept])),
        not_found
    );
    rpc.filter_timeout = FILTER_TIMEOUT;
    let log_filter = ok(&mut rpc, "eth_newFilter", json!([{}]));
    // Polling keeps a filter alive: changes and logs both count.
    assert_eq!(changes(&mut rpc, &log_filter), json!([]));
    assert_eq!(
        ok(&mut rpc, "eth_getFilterLogs", json!([log_filter])),
        json!([])
    );
    assert_eq!(
        ok(&mut rpc, "eth_uninstallFilter", json!([log_filter])),
        true
    );
}

/// `eth_getLogs` answers at most `max_logs` logs, and a poll of a log
/// filter stops after the block that takes it past them (spec 20 §8.6).
/// Before, a range within `max_log_range` answered every log it held.
#[test]
fn log_answers_are_bounded() {
    assert_eq!(orange_rpc::methods::MAX_LOGS, 10_000);
    let alice = Wallet::new(1);
    let (mut rpc, counter) = deployed(&alice);
    assert_eq!(rpc.max_logs, orange_rpc::methods::MAX_LOGS);
    let c = data(&counter);
    let filter = ok(
        &mut rpc,
        "eth_newFilter",
        json!([{ "address": c, "fromBlock": "0x2" }]),
    );
    // Blocks 2 and 3 log twice each.
    for block in 0..2 {
        for i in 0..2 {
            send(&mut rpc, &increment(&alice, counter, 1 + block * 2 + i, 1));
        }
        mine(&mut rpc);
    }
    let all = ok(&mut rpc, "eth_getLogs", json!([{ "fromBlock": "0x2" }]));
    assert_eq!(all.as_array().unwrap().len(), 4);
    rpc.max_logs = 3;
    let too_many = (-32005, "query returned more than 3 results".to_owned());
    assert_eq!(
        err(&mut rpc, "eth_getLogs", json!([{ "fromBlock": "0x2" }])),
        too_many
    );
    assert_eq!(
        err(&mut rpc, "eth_getFilterLogs", json!([filter])).0,
        -32005
    );
    rpc.max_logs = 4;
    assert_eq!(
        ok(&mut rpc, "eth_getLogs", json!([{ "fromBlock": "0x2" }])),
        all
    );
    // One log is passed by the first block: the poll reports it whole, and
    // the next poll the block after.
    rpc.max_logs = 1;
    let logs = all.as_array().unwrap();
    assert_eq!(changes(&mut rpc, &filter), json!(logs[..2]));
    assert_eq!(changes(&mut rpc, &filter), json!(logs[2..]));
    assert_eq!(changes(&mut rpc, &filter), json!([]));
}

/// `eth_getLogs`, `eth_getFilterLogs` and a poll of a log filter are
/// bounded in bytes of JSON as well as in logs: a query whose logs take more
/// than `max_response_bytes` is refused with -32003, and a poll stops after
/// the block that takes it past them (spec 20 §8.6). Before, only the count
/// of logs was bounded, so logs of large data made answers of gigabytes.
#[test]
fn log_answers_are_bounded_in_bytes() {
    let alice = Wallet::new(1);
    let (mut rpc, counter) = deployed(&alice);
    let c = data(&counter);
    let filter = ok(
        &mut rpc,
        "eth_newFilter",
        json!([{ "address": c, "fromBlock": "0x2" }]),
    );
    for block in 0..2 {
        for i in 0..2 {
            send(&mut rpc, &increment(&alice, counter, 1 + block * 2 + i, 1));
        }
        mine(&mut rpc);
    }
    let all = ok(&mut rpc, "eth_getLogs", json!([{ "fromBlock": "0x2" }]));
    let logs = all.as_array().unwrap();
    let length = all.to_string().len();
    rpc.max_response_bytes = length - 3;
    let too_large = (-32003, "response too large".to_owned());
    assert_eq!(
        err(&mut rpc, "eth_getLogs", json!([{ "fromBlock": "0x2" }])),
        too_large
    );
    assert_eq!(
        err(&mut rpc, "eth_getFilterLogs", json!([filter])),
        too_large
    );
    rpc.max_response_bytes = length;
    assert_eq!(
        ok(&mut rpc, "eth_getLogs", json!([{ "fromBlock": "0x2" }])),
        all
    );
    // The first block's first log passes the bound: the poll reports that
    // block whole, and the next poll the block after.
    rpc.max_response_bytes = 1;
    assert_eq!(changes(&mut rpc, &filter), json!(logs[..2]));
    assert_eq!(changes(&mut rpc, &filter), json!(logs[2..]));
    assert_eq!(changes(&mut rpc, &filter), json!([]));
}

/// Executes a block of `txs` at `height` directly, as a driver's
/// `ExecuteBlock` would.
fn execute(rpc: &mut Rpc, height: u64, txs: Vec<Vec<u8>>) {
    let header = BlockHeader {
        height,
        timestamp_ms: 1_000 + height * SLOT_MS,
        ..BlockHeader::default()
    };
    rpc.node_mut()
        .apply_effect(Effect::ExecuteBlock {
            block: Block {
                header: header.to_bytes(),
                txs: Seq(txs),
                participation: vec![],
            },
        })
        .unwrap();
}

/// A transaction a block records that could not run, and that a later
/// block ran, has its receipt replaced by the later block's (codex ADR
/// 0022); the first block still shows it with the failed receipt it gave
/// it, and its logs only under the block that ran it (spec 20 §3.2).
/// Before, the first block was read with the later receipt, so its logs
/// were answered twice and its receipts were the later block's.
#[test]
fn a_transaction_that_ran_later_shows_its_logs_once() {
    let alice = Wallet::new(1);
    let (mut rpc, counter) = deployed(&alice);
    // Nonce 2 before nonce 1: it cannot run in block 2, and runs in block 3.
    let late = increment(&alice, counter, 2, 1);
    let late_hash = data(&keccak256(&late));
    let first = increment(&alice, counter, 1, 1);
    let first_hash = data(&keccak256(&first));
    execute(&mut rpc, 2, vec![late.clone(), first]);
    execute(&mut rpc, 3, vec![late]);
    let receipt = ok(&mut rpc, "eth_getTransactionReceipt", json!([late_hash]));
    assert_eq!(
        (&receipt["blockNumber"], &receipt["status"]),
        (&json!("0x3"), &json!("0x1"))
    );
    // The log after it in block 2 is the block's first.
    let after = ok(&mut rpc, "eth_getTransactionReceipt", json!([first_hash]));
    assert_eq!(after["logs"][0]["logIndex"], "0x0");
    let logs = ok(
        &mut rpc,
        "eth_getLogs",
        json!([{ "fromBlock": "0x2", "toBlock": "0x3" }]),
    );
    assert_eq!(logs, json!([after["logs"][0], receipt["logs"][0]]));
    let receipts = ok(&mut rpc, "eth_getBlockReceipts", json!(["0x2"]));
    let failed = &receipts[0];
    assert_eq!(failed["transactionHash"], late_hash.as_str());
    assert_eq!(
        (
            &failed["blockNumber"],
            &failed["status"],
            &failed["gasUsed"]
        ),
        (&json!("0x2"), &json!("0x0"), &json!("0x0"))
    );
    assert_eq!(failed["logs"], json!([]));
    assert_eq!(failed["blockHash"], block_hash(&mut rpc, 2));
}

/// A poll that cannot read a block fails and moves nothing: once the block
/// can be read, the next poll reports every block since the last one that
/// succeeded (spec 20 §8.1). The query budget here answers the head's number
/// and no header.
#[test]
fn a_poll_that_fails_moves_nothing() {
    let alice = Wallet::new(1);
    let (mut rpc, counter) = deployed(&alice);
    let logs = ok(&mut rpc, "eth_newFilter", json!([{}]));
    let blocks = ok(&mut rpc, "eth_newBlockFilter", json!([]));
    let pending = ok(&mut rpc, "eth_newPendingTransactionFilter", json!([]));
    let first = send(&mut rpc, &increment(&alice, counter, 1, 2));
    mine(&mut rpc);
    let second = send(&mut rpc, &increment(&alice, counter, 2, 2));
    mine(&mut rpc);
    let budget = std::mem::replace(&mut rpc.node_mut().query_gas, 15_000);
    assert_eq!(ok(&mut rpc, "eth_blockNumber", json!([])), "0x3");
    for id in [&logs, &blocks, &pending] {
        let (code, message) = err(&mut rpc, "eth_getFilterChanges", json!([id]));
        assert_eq!(code, -32603, "{message}");
    }
    rpc.node_mut().query_gas = budget;
    let all = ok(&mut rpc, "eth_getLogs", json!([{ "fromBlock": "0x2" }]));
    assert_eq!(all.as_array().unwrap().len(), 2);
    assert_eq!(changes(&mut rpc, &logs), all);
    let hashes = json!([block_hash(&mut rpc, 2), block_hash(&mut rpc, 3)]);
    assert_eq!(changes(&mut rpc, &blocks), hashes);
    assert_eq!(changes(&mut rpc, &pending), json!([first, second]));
    for id in [&logs, &blocks, &pending] {
        assert_eq!(changes(&mut rpc, id), json!([]));
    }
}
