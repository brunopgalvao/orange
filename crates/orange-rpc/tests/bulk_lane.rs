//! What Ethereum tools are told of transactions whose bodies the chain cut
//! (spec 06 §5.2, spec 20 §3.6): everything but the calldata, and that some
//! of it is gone, unless the node still has the state in which they were
//! whole; their receipts, their block and its traces are as before.
//! On a chain that continues another, whose bodies fall due by height.

mod common;

use common::{Fields, SLOT_MS, Wallet, genesis_after, kernel_module, node_key, ok};
use orange_abi::bulk::{BulkLane, MIN_BODY_BLOCKS};
use orange_abi::chain::{Allocation, Ancestor, BlockHeader, GenesisParams};
use orange_abi::codec::Seq;
use orange_abi::governance::{Call, GOVERNANCE_ADDRESS};
use orange_abi::types::{Block, Effect};
use orange_abi::{Decode, Encode};
use orange_eth::stub::{STUB_TAG, cut};
use orange_host::hash::keccak256;
use orange_node::{ARCHIVE, Node, NodeConfig};
use orange_rpc::Rpc;
use orange_rpc::methods::{MAX_WHOLE_BODIES, data, quantity};
use orange_rpc::views::Stored;
use serde_json::{Value, json};

const TARGET: [u8; 20] = [0x51; 20];

/// Sends its whole balance away when called: four `PUSH0`, `SELFBALANCE`,
/// `PUSH2 0xdead`, `GAS CALL STOP`.
const DRAIN: [u8; 20] = [0x52; 20];
const DRAIN_CODE: [u8; 11] = [
    0x5f, 0x5f, 0x5f, 0x5f, 0x47, 0x61, 0xde, 0xad, 0x5a, 0xf1, 0x00,
];

/// A chain that continues another, in whose block 3 two uploads run and a
/// third cannot, and in whose block 4 [`CROWD`] small ones run.
struct Chain {
    rpc: Rpc,
    /// Block 3, the uploads in it, and what was told of them while whole.
    block: Value,
    txs: Vec<Value>,
    whole: Vec<Value>,
    /// Block 4.
    crowded: Value,
}

const CROWD: usize = MAX_WHOLE_BODIES + 20;

fn tick(rpc: &mut Rpc) {
    let now = rpc.node_mut().now_ms() + SLOT_MS;
    rpc.node_mut().tick(now).unwrap();
}

fn transaction(rpc: &mut Rpc, tx: &Value) -> Value {
    ok(rpc, "eth_getTransactionByHash", json!([tx]))
}

fn full(rpc: &mut Rpc, block: &Value) -> Value {
    ok(rpc, "eth_getBlockByHash", json!([block, true]))
}

/// What the block and its transactions look like besides their calldata.
fn views(rpc: &mut Rpc, block: &Value, txs: &[Value]) -> Vec<Value> {
    let mut out = vec![
        ok(rpc, "eth_getBlockByHash", json!([block, false])),
        ok(rpc, "eth_getBlockReceipts", json!([block])),
    ];
    for tx in txs {
        out.push(ok(rpc, "eth_getTransactionReceipt", json!([tx])));
    }
    out
}

fn traces(rpc: &mut Rpc, block: &Value, txs: &[Value]) -> [Value; 2] {
    let tracer = json!({ "tracer": "callTracer" });
    [
        ok(rpc, "debug_traceBlockByHash", json!([block, tracer])),
        ok(rpc, "debug_traceTransaction", json!([txs[0], tracer])),
    ]
}

fn fields(nonce: u64, to: [u8; 20], gas_limit: u64, data: &[u8]) -> Fields<'_> {
    Fields {
        nonce,
        to: Some(to),
        value: 0,
        gas_limit,
        data,
    }
}

impl Chain {
    #[allow(clippy::too_many_lines)]
    fn new(state_history: usize) -> Chain {
        let [alice, bob, carol] = [1, 2, 3].map(Wallet::new);
        let ancestor = Ancestor {
            number: 1_000_000,
            hash: [7; 32],
        };
        let mut genesis = genesis_after(&alice, ancestor);
        let mut params = GenesisParams::from_bytes(&genesis.params).unwrap();
        params.upgrades.governance = alice.address;
        params.max_txs = 4 * u32::try_from(CROWD).unwrap();
        let funded = params.allocations.0[0].clone();
        for wallet in [&bob, &carol] {
            params.allocations.0.push(Allocation {
                address: wallet.address,
                ..funded.clone()
            });
        }
        params.allocations.0.push(Allocation {
            address: DRAIN,
            code: DRAIN_CODE.to_vec(),
            ..Allocation::default()
        });
        genesis.params = params.to_bytes();
        let config = NodeConfig {
            now_ms: 1_000,
            key: Some(node_key()),
            state_history,
            ..NodeConfig::default()
        };
        let mut node = Node::open(&kernel_module(), &genesis, config).unwrap();
        node.set_backend(orange_host::Backend::Native);
        node.start(None).unwrap();
        let mut rpc = Rpc::new(node);
        rpc.debug_allowed = true;
        assert_eq!(ok(&mut rpc, "orange_getBulkLane", json!([])), Value::Null);
        let send =
            |rpc: &mut Rpc, raw: &[u8]| ok(rpc, "eth_sendRawTransaction", json!([data(raw)]));
        let lane = BulkLane {
            to: TARGET,
            selector: [1, 2, 3, 4],
            max_bytes: 262_144,
            max_gas: 9_000_000,
            max_txs: u32::try_from(CROWD).unwrap(),
            body_blocks: MIN_BODY_BLOCKS,
        };
        let set = Call::Submit {
            target: GOVERNANCE_ADDRESS,
            data: Call::SetBulkLane { lane }.encode(),
        }
        .encode();
        send(
            &mut rpc,
            &alice.legacy(&fields(0, GOVERNANCE_ADDRESS, 200_000, &set)),
        );
        // Bob's account runs the draining code from now on.
        let auth = bob.authorization(common::CHAIN_ID, DRAIN, 0);
        let delegate = carol.set_code(&fields(0, TARGET, 100_000, &[]), 1_000_000_000, 1, &[auth]);
        send(&mut rpc, &delegate);
        tick(&mut rpc);
        assert_eq!(
            ok(&mut rpc, "orange_getBulkLane", json!([])),
            json!({
                "to": data(&TARGET),
                "selector": "0x01020304",
                "maxBytes": "0x40000",
                "maxGas": "0x895440",
                "maxTxs": quantity(CROWD as u128),
                "bodyBlocks": "0x400",
            })
        );
        // An upload no block could run is refused, and says why.
        let heavy = alice.legacy(&fields(1, TARGET, 9_000_001, &[1, 2, 3, 4]));
        let refused = common::err(&mut rpc, "eth_sendRawTransaction", json!([data(&heavy)]));
        assert_eq!(
            refused.1,
            "transaction exceeds the bulk lane: gas limit 9000001, a block takes 9000000"
        );

        // An upload of a chunk's size, one of the function's selector alone,
        // and Bob's, whose balance is gone when its turn comes.
        let long: Vec<u8> = [1, 2, 3, 4]
            .into_iter()
            .chain((0..66_000).map(|i| u8::try_from(i % 251).unwrap()))
            .collect();
        let access = [(TARGET, vec![[9; 32]])];
        let raws = [
            alice.legacy(&fields(1, TARGET, 3_000_000, &long)),
            alice.legacy(&fields(2, TARGET, 100_000, &long[..4])),
            alice.legacy(&fields(3, bob.address, 100_000, &[])),
            bob.access_list_tx(&fields(1, TARGET, 3_000_000, &long), &access),
        ];
        let mut txs: Vec<Value> = raws.iter().map(|raw| send(&mut rpc, raw)).collect();
        txs.remove(2);
        tick(&mut rpc);
        let receipt = ok(&mut rpc, "eth_getTransactionReceipt", json!([txs[0]]));
        assert_eq!(receipt["blockNumber"], quantity(1_000_003));
        let block = receipt["blockHash"].clone();
        let whole: Vec<Value> = txs.iter().map(|tx| transaction(&mut rpc, tx)).collect();
        assert_eq!(whole[0]["input"], data(&long));
        assert_eq!(whole[0].get("inputPruned"), None);

        // A crowd of small ones, from two senders.
        let small: Vec<u8> = [1, 2, 3, 4].into_iter().chain([5; 60]).collect();
        for i in 0..CROWD as u64 {
            let (sender, first) = if i % 2 == 0 { (&alice, 4) } else { (&carol, 1) };
            send(
                &mut rpc,
                &sender.legacy(&fields(first + i / 2, TARGET, 24_000, &small)),
            );
        }
        tick(&mut rpc);
        let latest = ok(&mut rpc, "eth_getBlockByNumber", json!(["latest", false]));
        assert_eq!(latest["transactions"].as_array().unwrap().len(), CROWD);
        Chain {
            rpc,
            block,
            txs,
            whole,
            crowded: latest["hash"].clone(),
        }
    }

    /// Runs the chain to where the bodies of blocks 3 and 4 have been cut.
    fn run_past_the_cuts(&mut self) {
        while self.rpc.node_mut().block_number().unwrap() < 3 + u64::from(MIN_BODY_BLOCKS) {
            tick(&mut self.rpc);
        }
    }
}

/// `view` once its calldata, which was longer than a selector, is cut.
fn pruned(view: &Value) -> Value {
    let mut view = view.clone();
    let length = (view["input"].as_str().unwrap().len() - 2) / 2;
    view["input"] = json!("0x01020304");
    view["inputPruned"] = json!(true);
    view["inputLength"] = json!(quantity(length as u128));
    view
}

#[test]
fn a_cut_transaction_shows_everything_but_its_calldata() {
    // The default history ends just before the cut, so that no state that
    // had the bodies is left.
    let mut c = Chain::new(orange_node::STATE_HISTORY);
    let rpc = &mut c.rpc;
    let before = views(rpc, &c.block, &c.txs);
    let block_before = full(rpc, &c.block);
    let crowd_before = full(rpc, &c.crowded);
    c.run_past_the_cuts();
    let rpc = &mut c.rpc;
    assert_eq!(views(rpc, &c.block, &c.txs), before);
    let expected = [pruned(&c.whole[0]), c.whole[1].clone(), pruned(&c.whole[2])];
    for (tx, view) in c.txs.iter().zip(&expected) {
        assert_eq!(&transaction(rpc, tx), view);
    }
    let block = full(rpc, &c.block);
    assert_eq!(block["size"], block_before["size"]);
    let views = block["transactions"].as_array().unwrap();
    assert_eq!(
        [&views[0], &views[1], &views[3]],
        [0, 1, 2].map(|i| &expected[i])
    );
    let crowd = full(rpc, &c.crowded);
    let all = crowd_before["transactions"].as_array().unwrap();
    let all: Vec<Value> = all.iter().map(pruned).collect();
    assert_eq!(crowd["transactions"], json!(all));
}

#[test]
fn a_node_with_the_history_shows_cut_transactions_whole() {
    let mut c = Chain::new(ARCHIVE);
    let rpc = &mut c.rpc;
    let before = views(rpc, &c.block, &c.txs);
    let traced = traces(rpc, &c.block, &c.txs);
    let ran = |i: usize| traced[0][i].get("result").is_some();
    assert_eq!([0, 1, 2, 3].map(ran), [true, true, true, false]);
    let block_before = full(rpc, &c.block);
    let crowd_before = full(rpc, &c.crowded);
    c.run_past_the_cuts();
    let rpc = &mut c.rpc;
    // The latest state has the stub, and only that.
    let hash = c.txs[0].as_str().unwrap();
    let hash = orange_rpc::methods::parse_hash(hash).unwrap();
    let node = rpc.node_mut();
    assert_eq!(node.transaction(&hash).unwrap().unwrap()[0], STUB_TAG);
    assert_eq!(views(rpc, &c.block, &c.txs), before);
    assert_eq!(traces(rpc, &c.block, &c.txs), traced);
    for (tx, view) in c.txs.iter().zip(&c.whole) {
        assert_eq!(&transaction(rpc, tx), view);
    }
    assert_eq!(full(rpc, &c.block), block_before);
    // Of a block full of them, so many are read back; the others say that
    // they are not whole, and are when asked for alone.
    let crowd = full(rpc, &c.crowded);
    let (now, then) = (&crowd["transactions"], &crowd_before["transactions"]);
    for i in 0..CROWD {
        if i < MAX_WHOLE_BODIES {
            assert_eq!(now[i], then[i], "{i}");
        } else {
            assert_eq!(now[i], pruned(&then[i]), "{i}");
        }
    }
    let last = &then[CROWD - 1];
    assert_eq!(&transaction(rpc, &last["hash"]), last);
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

/// Executes the next block, of `txs`, as a faulty leader may propose it.
fn block_of(node: &mut Node, txs: &[Vec<u8>]) {
    let height = node.block_number().unwrap() + 1;
    let header = BlockHeader {
        height,
        timestamp_ms: 1_000 * height,
        ..BlockHeader::default()
    };
    let block = Block {
        header: header.to_bytes(),
        txs: Seq(txs.to_vec()),
        participation: vec![],
    };
    node.apply_effect(Effect::ExecuteBlock { block }).unwrap();
}

#[test]
fn an_upload_in_two_blocks_is_whole_in_both() {
    // The lane refuses it, its body is cut, and only then it runs, to be cut
    // once more: what a node has of it is in the state of its last receipt.
    let alice = Wallet::new(1);
    let ancestor = Ancestor {
        number: 1_000_000,
        hash: [7; 32],
    };
    let mut genesis = genesis_after(&alice, ancestor);
    let mut params = GenesisParams::from_bytes(&genesis.params).unwrap();
    params.upgrades.governance = alice.address;
    genesis.params = params.to_bytes();
    let config = NodeConfig {
        now_ms: 1_000,
        state_history: ARCHIVE,
        ..NodeConfig::default()
    };
    let mut node = Node::open(&kernel_module(), &genesis, config).unwrap();
    node.set_backend(orange_host::Backend::Native);
    let lane = BulkLane {
        to: TARGET,
        selector: [1, 2, 3, 4],
        max_bytes: 262_144,
        max_gas: 9_000_000,
        max_txs: 1,
        body_blocks: MIN_BODY_BLOCKS,
    };
    let set = Call::Submit {
        target: GOVERNANCE_ADDRESS,
        data: Call::SetBulkLane { lane }.encode(),
    };
    let set = alice.legacy(&fields(0, GOVERNANCE_ADDRESS, 200_000, &set.encode()));
    block_of(&mut node, &[set]);
    let input: Vec<u8> = [1, 2, 3, 4].into_iter().chain([5; 5_000]).collect();
    let [first, second] = [1, 2].map(|n| alice.legacy(&fields(n, TARGET, 300_000, &input)));
    node.submit(&second).unwrap();
    block_of(&mut node, &[first, second.clone()]);
    let hash = keccak256(&second);
    let stubbed = |node: &mut Node| node.transaction(&hash).unwrap().unwrap()[0] == STUB_TAG;
    for ran in [false, true] {
        let gas = node.receipt(&hash).unwrap().unwrap().gas_used;
        assert_eq!(gas > 0, ran);
        assert!(!stubbed(&mut node));
        for _ in 0..MIN_BODY_BLOCKS {
            block_of(&mut node, &[]);
        }
        assert!(stubbed(&mut node));
        if !ran {
            assert!(node.mempool().get(&hash).is_some());
            block_of(&mut node, std::slice::from_ref(&second));
        }
    }
    let mut rpc = Rpc::new(node);
    for (height, index) in [(2, 1), (3 + u64::from(MIN_BODY_BLOCKS), 0)] {
        let number = quantity(1_000_001 + u128::from(height));
        let block = ok(&mut rpc, "eth_getBlockByNumber", json!([number, true]));
        let shown = &block["transactions"][index];
        assert_eq!(shown["hash"], data(&hash));
        assert_eq!(shown["input"], data(&input));
        assert_eq!(shown.get("inputPruned"), None);
    }
    assert_eq!(
        transaction(&mut rpc, &json!(data(&hash)))["input"],
        data(&input)
    );
}
