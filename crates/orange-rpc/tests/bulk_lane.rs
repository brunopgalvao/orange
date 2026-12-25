//! What Ethereum tools are told of transactions whose bodies the chain cut
//! (spec 06 §5.2, spec 20 §3.6): everything but the calldata, and that some
//! of it is gone; their receipts, their block and its traces are as before.
//! On a chain that continues another, whose bodies fall due by height.

mod common;

use common::{Fields, SLOT_MS, Wallet, genesis_after, kernel_module, node_key, ok};
use orange_abi::bulk::{BulkLane, MIN_BODY_BLOCKS};
use orange_abi::chain::{Ancestor, GenesisParams};
use orange_abi::governance::{Call, GOVERNANCE_ADDRESS};
use orange_abi::{Decode, Encode};
use orange_eth::stub::{STUB_TAG, cut};
use orange_host::hash::keccak256;
use orange_node::{ARCHIVE, Node, NodeConfig};
use orange_rpc::Rpc;
use orange_rpc::methods::{data, quantity};
use orange_rpc::views::Stored;
use serde_json::{Value, json};

const TARGET: [u8; 20] = [0x51; 20];

/// Every view of the block and its transactions, traces included.
fn views(rpc: &mut Rpc, block: &Value, txs: &[Value]) -> Vec<Value> {
    let tracer = json!({ "tracer": "callTracer" });
    let mut out = vec![
        ok(rpc, "eth_getBlockByHash", json!([block, false])),
        ok(rpc, "eth_getBlockReceipts", json!([block])),
        ok(rpc, "debug_traceBlockByHash", json!([block, tracer])),
        ok(rpc, "debug_traceTransaction", json!([txs[0], tracer])),
    ];
    for tx in txs {
        out.push(ok(rpc, "eth_getTransactionReceipt", json!([tx])));
    }
    out
}

#[test]
fn a_cut_transaction_shows_everything_but_its_calldata() {
    let alice = Wallet::new(1);
    let ancestor = Ancestor {
        number: 1_000_000,
        hash: [7; 32],
    };
    let mut genesis = genesis_after(&alice, ancestor);
    let mut params = GenesisParams::from_bytes(&genesis.params).unwrap();
    params.upgrades.governance = alice.address;
    genesis.params = params.to_bytes();
    // An archive node, which can still execute the block again.
    let config = NodeConfig {
        now_ms: 1_000,
        key: Some(node_key()),
        state_history: ARCHIVE,
        ..NodeConfig::default()
    };
    let mut node = Node::open(&kernel_module(), &genesis, config).unwrap();
    node.set_backend(orange_host::Backend::Native);
    node.start(None).unwrap();
    let mut rpc = Rpc::new(node);
    rpc.debug_allowed = true;
    let tick = |rpc: &mut Rpc| {
        let now = rpc.node_mut().now_ms() + SLOT_MS;
        rpc.node_mut().tick(now).unwrap();
    };
    let lane = BulkLane {
        to: TARGET,
        selector: [1, 2, 3, 4],
        max_bytes: 131_072,
        max_gas: 6_000_000,
        max_txs: 2,
        body_blocks: MIN_BODY_BLOCKS,
    };
    let fields = |nonce, to, gas_limit, data| Fields {
        nonce,
        to: Some(to),
        value: 0,
        gas_limit,
        data,
    };
    let set = Call::Submit {
        target: GOVERNANCE_ADDRESS,
        data: Call::SetBulkLane { lane }.encode(),
    }
    .encode();
    let set = alice.legacy(&fields(0, GOVERNANCE_ADDRESS, 200_000, &set));
    ok(&mut rpc, "eth_sendRawTransaction", json!([data(&set)]));
    tick(&mut rpc);
    // Two uploads of a chunk's size, of which the lane lets one run, and
    // one of the function's selector alone.
    let long: Vec<u8> = [1, 2, 3, 4]
        .into_iter()
        .chain((0..66_000).map(|i| u8::try_from(i % 251).unwrap()))
        .collect();
    let access = [(TARGET, vec![[9; 32]])];
    let raws = [
        alice.legacy(&fields(1, TARGET, 3_000_000, &long)),
        alice.dynamic(
            &fields(2, TARGET, 100_000, &long[..4]),
            1_000_000_000,
            1,
            &[],
        ),
        alice.access_list_tx(&fields(3, TARGET, 3_000_000, &long), &access),
    ];
    let txs: Vec<Value> = raws
        .iter()
        .map(|raw| ok(&mut rpc, "eth_sendRawTransaction", json!([data(raw)])))
        .collect();
    tick(&mut rpc);
    let receipt = ok(&mut rpc, "eth_getTransactionReceipt", json!([txs[0]]));
    assert_eq!(receipt["blockNumber"], quantity(1_000_003));
    let hash = receipt["blockHash"].clone();
    let before = views(&mut rpc, &hash, &txs);
    assert_eq!(before[0]["transactions"], json!(txs));
    let ran = |i: usize| before[2][i].get("result").is_some();
    assert_eq!([0, 1, 2].map(ran), [true, true, false]);
    let of = |rpc: &mut Rpc, tx: &Value| ok(rpc, "eth_getTransactionByHash", json!([tx]));
    let whole: Vec<Value> = txs.iter().map(|tx| of(&mut rpc, tx)).collect();
    assert_eq!(whole[0]["input"], data(&long));
    assert_eq!(whole[0].get("inputPruned"), None);

    while rpc.node_mut().block_number().unwrap() < 2 + u64::from(MIN_BODY_BLOCKS) {
        tick(&mut rpc);
    }
    assert_eq!(views(&mut rpc, &hash, &txs), before);
    let pruned = |view: &Value| {
        let mut view = view.clone();
        view["input"] = json!("0x01020304");
        view["inputPruned"] = json!(true);
        view["inputLength"] = json!(quantity(66_004));
        view
    };
    let expected = [pruned(&whole[0]), whole[1].clone(), pruned(&whole[2])];
    for (tx, view) in txs.iter().zip(&expected) {
        assert_eq!(&of(&mut rpc, tx), view);
    }
    let block = ok(&mut rpc, "eth_getBlockByHash", json!([hash, true]));
    assert_eq!(block["transactions"], json!(expected));
    assert_eq!(block["size"], before[0]["size"]);
}

#[test]
fn only_a_stub_is_read_as_one() {
    let alice = Wallet::new(1);
    let raw = alice.transfer_on(0, TARGET, 0, 100_000, common::CHAIN_ID, &[5; 100]);
    let hash = keccak256(&raw);
    let stub = cut(&raw).unwrap();
    let read = Stored::read(&hash, stub.clone());
    assert_eq!((read.cut, read.raw.len()), (Some(100), raw.len()));
    // Whole, or bytes a faulty leader had recorded under their own hash.
    for bytes in [raw, stub] {
        let read = Stored::read(&keccak256(&bytes), bytes.clone());
        assert_eq!((read.cut, read.raw), (None, bytes));
    }
    // A stub of nothing that decodes.
    let bad = vec![STUB_TAG, 1, 0, 0, 0, 0xC0];
    assert_eq!(Stored::read(&hash, bad.clone()).raw, bad);
}
