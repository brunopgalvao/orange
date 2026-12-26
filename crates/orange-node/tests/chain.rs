//! A single node running the reference kernel end to end: genesis, signed
//! Ethereum legacy transfers through the mempool, blocks per slot,
//! receipts, queries, rejection reasons, and restart from persisted state.

use k256::ecdsa::SigningKey;
use orange_abi::chain::consensus::{propose_timer, timeout_timer};
use orange_abi::chain::{Allocation, GenesisParams, reason};
use orange_abi::codec::Seq;
use orange_abi::types::Genesis;
use orange_abi::{Decode, Encode};
use orange_host::hash::keccak256;
use orange_node::{DriverStore, Node, NodeConfig, NodeError, Sim, SubmitError};
use orange_recompile::{Input, Options, recompile};
use orange_rlp::{encode_bytes, encode_list, encode_uint};

const KERNEL: &[u8] = include_bytes!("fixtures/kernel.elf");
const CHAIN_ID: u64 = 1337;
const SLOT_MS: u64 = 400;
const ETHER: u128 = 1_000_000_000_000_000_000;

fn kernel_module() -> Vec<u8> {
    recompile(&Input::load(KERNEL).unwrap(), &Options::default()).unwrap()
}

struct Wallet {
    key: SigningKey,
    address: [u8; 20],
}

impl Wallet {
    fn new(seed: u8) -> Wallet {
        let key = SigningKey::from_slice(&[seed; 32]).unwrap();
        let point = key.verifying_key().to_encoded_point(false);
        let digest = keccak256(&point.as_bytes()[1..]);
        let mut address = [0u8; 20];
        address.copy_from_slice(&digest[12..]);
        Wallet { key, address }
    }

    /// An EIP-155 legacy transfer. `chain_id` of `None` signs pre-155 (v = 27/28).
    #[allow(clippy::too_many_arguments)]
    fn transfer(
        &self,
        nonce: u64,
        to: [u8; 20],
        value: u128,
        gas_price: u128,
        gas_limit: u64,
        chain_id: Option<u64>,
        data: &[u8],
    ) -> Vec<u8> {
        let fields = |out: &mut Vec<u8>| {
            encode_uint(u128::from(nonce), out);
            encode_uint(gas_price, out);
            encode_uint(u128::from(gas_limit), out);
            encode_bytes(&to, out);
            encode_uint(value, out);
            encode_bytes(data, out);
        };
        let mut unsigned = Vec::new();
        fields(&mut unsigned);
        if let Some(id) = chain_id {
            encode_uint(u128::from(id), &mut unsigned);
            encode_uint(0, &mut unsigned);
            encode_uint(0, &mut unsigned);
        }
        let mut list = Vec::new();
        encode_list(&unsigned, &mut list);
        let (sig, rid) = self
            .key
            .sign_prehash_recoverable(&keccak256(&list))
            .unwrap();
        let v = match chain_id {
            Some(id) => id * 2 + 35 + u64::from(rid.to_byte()),
            None => 27 + u64::from(rid.to_byte()),
        };
        let mut signed = Vec::new();
        fields(&mut signed);
        encode_uint(u128::from(v), &mut signed);
        let r = sig.r().to_bytes();
        let s = sig.s().to_bytes();
        encode_bytes(strip(&r), &mut signed);
        encode_bytes(strip(&s), &mut signed);
        let mut out = Vec::new();
        encode_list(&signed, &mut out);
        out
    }
}

fn strip(b: &[u8]) -> &[u8] {
    let skip = b.iter().take_while(|x| **x == 0).count();
    &b[skip..]
}

fn genesis(alice: &Wallet) -> Genesis {
    let params = GenesisParams {
        slot_ms: SLOT_MS,
        max_txs: 8,
        allocations: Seq(vec![Allocation {
            address: alice.address,
            balance: 100 * ETHER,
            ..Allocation::default()
        }]),
        ..GenesisParams::default()
    };
    Genesis {
        chain_id: CHAIN_ID,
        fee_schedule: vec![],
        modules: Seq(vec![]),
        params: params.to_bytes(),
        validators: Sim::validator_set(&[node_key()]).to_bytes(),
    }
}

/// The node's consensus key: the single validator of these chains.
fn node_key() -> SigningKey {
    SigningKey::from_slice(&[0x42; 32]).unwrap()
}

/// A validator node started at `now_ms`, resuming `state` if given.
fn node_at(alice: &Wallet, now_ms: u64, state: Option<Vec<u8>>) -> Node {
    let config = NodeConfig {
        now_ms,
        key: Some(node_key()),
        ..NodeConfig::default()
    };
    let mut node =
        Node::open(&kernel_module(), &genesis(alice), config).expect("kernel loads and inits");
    node.start(state).unwrap();
    node
}

fn node(alice: &Wallet) -> Node {
    node_at(alice, 1_000, None)
}

#[test]
fn genesis_state_and_queries() {
    let alice = Wallet::new(1);
    let mut node = node(&alice);
    assert_eq!(node.chain_id().unwrap(), CHAIN_ID);
    assert_eq!(node.block_number().unwrap(), 0);
    assert_eq!(node.finalized_height().unwrap(), 0);
    assert_eq!(node.account(&alice.address).unwrap().balance, 100 * ETHER);
    assert_eq!(node.account(&[9; 20]).unwrap().balance, 0);
    assert!(node.block_by_number(1).unwrap().is_none());
    assert!(node.block_by_hash(&[0; 32]).unwrap().is_none());
    assert!(node.receipt(&[0; 32]).unwrap().is_none());
    assert!(node.transaction(&[0; 32]).unwrap().is_none());
    assert_eq!(node.query("no_such_method", &[]).unwrap().status, 3);
    assert_eq!(node.query("account", &[1, 2]).unwrap().status, 2);
    // Started armed the view timeout and the leader's proposal time, one slot out.
    assert_eq!(
        node.timers(),
        vec![
            (timeout_timer(1), 1_000 + 3 * SLOT_MS),
            (propose_timer(1), 1_000 + SLOT_MS)
        ]
    );
    assert!(node.persisted_driver_state.is_some());
    assert!(node.mempool().is_empty());
    assert!(node.take_outbound().is_empty());
    assert_eq!(
        node.validator_id(),
        Some(orange_node::validator_id(&node_key()))
    );
    assert_eq!(node.now_ms(), 1_000);
    // No genesis time: the genesis block's timestamp is 0, as before there was one.
    assert_eq!(node.block_by_number(0).unwrap().unwrap().timestamp_ms, 0);
}

#[test]
fn a_genesis_time_dates_block_zero_and_holds_the_first_block_back() {
    let alice = Wallet::new(1);
    let mut g = genesis(&alice);
    let mut params = GenesisParams::from_bytes(&g.params).unwrap();
    params.genesis_time = 5;
    g.params = params.to_bytes();
    let config = NodeConfig {
        now_ms: 1_000,
        key: Some(node_key()),
        ..NodeConfig::default()
    };
    let mut node = Node::open(&kernel_module(), &g, config).unwrap();
    node.start(None).unwrap();
    let zero = node.block_by_number(0).unwrap().unwrap();
    assert_eq!(zero.timestamp_ms, 5_000);
    // A node started before the genesis time proposes one slot after it.
    assert_eq!(
        node.timers(),
        vec![
            (timeout_timer(1), 1_000 + 3 * SLOT_MS),
            (propose_timer(1), 5_000 + SLOT_MS)
        ]
    );
    let mut now = 1_000;
    while node.block_number().unwrap() == 0 {
        now += SLOT_MS;
        node.tick(now).unwrap();
    }
    let first = node.block_by_number(1).unwrap().unwrap();
    assert!(
        first.timestamp_ms >= 5_000 + SLOT_MS,
        "{}",
        first.timestamp_ms
    );
    // The genesis hash commits to the time: another time, another chain.
    let mut other = genesis(&alice);
    other.params = GenesisParams {
        genesis_time: 6,
        ..params
    }
    .to_bytes();
    let config = NodeConfig {
        now_ms: 1_000,
        key: Some(node_key()),
        ..NodeConfig::default()
    };
    let mut twin = Node::open(&kernel_module(), &other, config).unwrap();
    assert_ne!(
        twin.block_by_number(0).unwrap().unwrap().state_root,
        zero.state_root
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn transfers_make_blocks() {
    let alice = Wallet::new(1);
    let bob = Wallet::new(2);
    let mut node = node(&alice);
    let gas_price = 1_000_000_000u128;
    let raw = alice.transfer(
        0,
        bob.address,
        5 * ETHER,
        gas_price,
        21_000,
        Some(CHAIN_ID),
        &[],
    );
    let hash = node.submit(&raw).expect("admitted");
    assert_eq!(hash, keccak256(&raw));
    assert_eq!(node.mempool().len(), 1);
    assert_eq!(
        node.submit(&raw).unwrap(),
        hash,
        "resubmitting is idempotent"
    );
    assert_eq!(node.mempool().len(), 1);
    // Nothing happens before the slot timer.
    node.tick(1_200).unwrap();
    assert_eq!(node.block_number().unwrap(), 0);
    // The slot fires: take mempool, execute, finalize, re-arm.
    node.tick(1_000 + SLOT_MS).unwrap();
    assert_eq!(node.block_number().unwrap(), 1);
    assert_eq!(node.finalized_height().unwrap(), 1);
    assert_eq!(node.executed.len(), 1);
    assert_eq!(node.blocks_executed(), 1);
    assert_eq!(node.finalized, vec![1]);
    assert!(node.mempool().is_empty());
    assert_eq!(
        node.timers(),
        vec![
            (timeout_timer(2), 1_000 + 4 * SLOT_MS),
            (propose_timer(2), 1_000 + 2 * SLOT_MS)
        ]
    );
    assert_eq!(node.metrics, vec![(b"blocks".to_vec(), 1)]);
    // The single validator proposed, voted, and finalized on its own.
    let outbound = node.take_outbound();
    assert_eq!(outbound.len(), 3, "{outbound:?}");
    let fee = 21_000 * gas_price;
    assert_eq!(node.account(&bob.address).unwrap().balance, 5 * ETHER);
    let a = node.account(&alice.address).unwrap();
    assert_eq!(a.balance, 100 * ETHER - 5 * ETHER - fee);
    assert_eq!(a.nonce, 1);
    // The genesis block (spec 20 §3.1): a header of the genesis state, and
    // block 1's parent.
    let genesis = node.block_by_number(0).unwrap().expect("block 0");
    assert_eq!(
        (genesis.height, genesis.parent_hash, genesis.timestamp_ms),
        (0, [0; 32], 0)
    );
    assert_eq!(genesis.state_root, node.genesis_state_root());
    assert_eq!(genesis.gas_used, 0);
    assert!(genesis.tx_hashes.0.is_empty());
    let genesis_hash = orange_eth::header::block_hash(&genesis, 0, keccak256);
    assert_eq!(node.block_by_hash(&genesis_hash).unwrap(), Some(genesis));
    let header = node.block_by_number(1).unwrap().expect("block 1");
    assert_eq!(header.height, 1);
    assert_eq!(header.parent_hash, genesis_hash);
    assert_eq!(header.timestamp_ms, 1_000 + SLOT_MS);
    assert_eq!(header.tx_hashes.0, vec![hash]);
    assert_eq!(header.gas_used, 21_000);
    assert_ne!(header.state_root, [0; 32]);
    let block_hash = node.executed[0].1;
    // The block hash is that of the block's Ethereum header (spec 20 §3.1).
    assert_eq!(
        block_hash,
        orange_eth::header::block_hash(&header, 0, keccak256)
    );
    assert_ne!(block_hash, keccak256(&header.to_bytes()));
    assert_eq!(node.block_by_hash(&block_hash).unwrap(), Some(header));
    let receipt = node.receipt(&hash).unwrap().expect("receipt");
    assert_eq!(receipt.status, 1);
    assert_eq!(receipt.from, alice.address);
    assert_eq!(receipt.to, bob.address);
    assert_eq!(receipt.value, 5 * ETHER);
    assert_eq!((receipt.height, receipt.index), (1, 0));
    assert_eq!(node.transaction(&hash).unwrap(), Some(raw));
    // An empty slot still produces an empty block linked to the previous one.
    node.tick(1_000 + 2 * SLOT_MS).unwrap();
    let header2 = node.block_by_number(2).unwrap().unwrap();
    assert_eq!(header2.parent_hash, block_hash);
    assert!(header2.tx_hashes.0.is_empty());
    assert_eq!(node.block_number().unwrap(), 2);
    // Bob pays Alice back with a pre-EIP-155 signature and a higher gas limit; priority ordering holds.
    let raw2 = bob.transfer(0, alice.address, ETHER, gas_price, 50_000, None, &[]);
    let raw3 = alice.transfer(
        1,
        bob.address,
        ETHER,
        2 * gas_price,
        21_000,
        Some(CHAIN_ID),
        &[],
    );
    node.submit(&raw2).unwrap();
    node.submit(&raw3).unwrap();
    node.tick(1_000 + 3 * SLOT_MS).unwrap();
    let header3 = node.block_by_number(3).unwrap().unwrap();
    assert_eq!(
        header3.tx_hashes.0,
        vec![keccak256(&raw3), keccak256(&raw2)],
        "higher gas price first"
    );
    assert_eq!(
        node.account(&bob.address).unwrap().balance,
        5 * ETHER - ETHER - fee + ETHER
    );
    assert_eq!(node.account(&bob.address).unwrap().nonce, 1);
}

#[test]
#[allow(clippy::too_many_lines)]
fn rejections() {
    let alice = Wallet::new(1);
    let bob = Wallet::new(2);
    let poor = Wallet::new(3);
    let mut node = node(&alice);
    let gp = 1_000_000_000u128;
    let cases: Vec<(Vec<u8>, u32)> = vec![
        // A nonce ahead of the account waits in the pool, but no transaction
        // may carry the last nonce (EIP-2681).
        (
            alice.transfer(
                u64::MAX,
                bob.address,
                ETHER,
                gp,
                21_000,
                Some(CHAIN_ID),
                &[],
            ),
            reason::BAD_NONCE,
        ),
        (
            poor.transfer(0, bob.address, ETHER, gp, 21_000, Some(CHAIN_ID), &[]),
            reason::INSUFFICIENT_FUNDS,
        ),
        (
            alice.transfer(0, bob.address, ETHER, gp, 20_999, Some(CHAIN_ID), &[]),
            reason::GAS_TOO_LOW,
        ),
        (
            alice.transfer(0, bob.address, ETHER, gp, 21_000, Some(CHAIN_ID + 1), &[]),
            reason::WRONG_CHAIN,
        ),
        (
            alice.transfer(0, bob.address, ETHER, gp, 21_000, Some(CHAIN_ID), &[1]),
            reason::GAS_TOO_LOW,
        ),
        (
            alice.transfer(
                0,
                bob.address,
                1_000 * ETHER,
                gp,
                21_000,
                Some(CHAIN_ID),
                &[],
            ),
            reason::INSUFFICIENT_FUNDS,
        ),
        (vec![0xC0], reason::MALFORMED),
        // A first byte below 0x80 names a typed envelope (EIP-2718); 'g' is no known type.
        (b"garbage".to_vec(), reason::UNSUPPORTED),
        (vec![0xF8], reason::MALFORMED),
        // Blob transactions (type 3) are not executed by this kernel.
        (vec![0x03, 0xC0], reason::UNSUPPORTED),
        // Above the EIP-7825 per-transaction gas cap.
        (
            alice.transfer(0, bob.address, 1, 1, 1 << 25, Some(CHAIN_ID), &[]),
            reason::GAS_LIMIT_TOO_HIGH,
        ),
    ];
    for (raw, expected) in cases {
        assert_eq!(node.submit(&raw), Err(SubmitError::Rejected(expected)));
    }
    // A tampered signature fails recovery or recovers a stranger with no funds.
    let mut raw = alice.transfer(0, bob.address, ETHER, gp, 21_000, Some(CHAIN_ID), &[]);
    let n = raw.len();
    raw[n - 1] ^= 1;
    assert!(
        matches!(node.submit(&raw), Err(SubmitError::Rejected(r)) if r == reason::BAD_SIGNATURE || r == reason::INSUFFICIENT_FUNDS)
    );
    // A bad v value.
    let mut fields = Vec::new();
    for _ in 0..6 {
        encode_uint(0, &mut fields);
    }
    encode_uint(5, &mut fields);
    encode_bytes(&[1; 32], &mut fields);
    encode_bytes(&[1; 32], &mut fields);
    let mut list = Vec::new();
    encode_list(&fields, &mut list);
    assert_eq!(
        node.submit(&list),
        Err(SubmitError::Rejected(reason::BAD_SIGNATURE)),
        "v of 5 is neither 27/28 nor EIP-155"
    );
    assert!(node.mempool().is_empty());
    assert_eq!(node.block_number().unwrap(), 0);
    // A block containing a transaction that became invalid gets a failed receipt, not a halt:
    // two transfers that are each admissible alone but only one can pay.
    let whale = Wallet::new(4);
    let mut node2 = Node::new(
        &kernel_module(),
        &{
            let mut g = genesis(&alice);
            let params = GenesisParams {
                slot_ms: SLOT_MS,
                max_txs: 8,
                allocations: Seq(vec![Allocation {
                    address: whale.address,
                    balance: ETHER + 21_000 * gp,
                    ..Allocation::default()
                }]),
                ..GenesisParams::default()
            };
            g.params = params.to_bytes();
            g
        },
        1_000,
    )
    .unwrap();
    node2.start(None).unwrap();
    let t1 = whale.transfer(0, bob.address, ETHER, gp, 21_000, Some(CHAIN_ID), &[]);
    let t2 = whale.transfer(1, bob.address, ETHER, gp, 21_000, Some(CHAIN_ID), &[]);
    node2.submit(&t1).unwrap();
    assert_eq!(
        node2.submit(&t2),
        Err(SubmitError::Rejected(reason::INSUFFICIENT_FUNDS)),
        "the next nonce validates against the balance the first one leaves"
    );
}

#[test]
fn restart_resumes_from_persisted_state() {
    let alice = Wallet::new(1);
    let bob = Wallet::new(2);
    let mut node = node(&alice);
    node.submit(&alice.transfer(0, bob.address, ETHER, 1, 21_000, Some(CHAIN_ID), &[]))
        .unwrap();
    node.tick(1_000 + SLOT_MS).unwrap();
    assert_eq!(node.block_number().unwrap(), 1);
    let state = node.persisted_driver_state.clone().unwrap();
    assert_eq!(node.driver_state().unwrap(), state);
    // A fresh node over the same genesis keeps its node-local data but not its chain state
    // (that is in memory). It resumes the driver in view 2, proposes height 2 at once since its
    // slot is overdue, and finalizing it re-executes height 1 from its own stored proposal.
    let config = NodeConfig {
        now_ms: 5_000,
        key: Some(node_key()),
        persisted: node.persisted(),
        ..NodeConfig::default()
    };
    let mut fresh = Node::open(&kernel_module(), &genesis(&alice), config).unwrap();
    fresh.start(Some(state.clone())).unwrap();
    let heights: Vec<u64> = fresh.executed.iter().map(|e| e.0).collect();
    assert_eq!(heights, vec![1, 2], "rebuilds height 1, then continues");
    assert_eq!(fresh.executed[0], node.executed[0], "the same block 1");
    assert_eq!(fresh.account(&bob.address).unwrap().balance, ETHER);
    // Without its node-local data a lone validator cannot rebuild, so it does not move.
    let mut amnesiac = node_at(&alice, 5_000, Some(state));
    amnesiac.tick(5_000 + 10 * SLOT_MS).unwrap();
    assert!(amnesiac.executed.is_empty());
    assert_eq!(
        fresh.timers(),
        vec![
            (timeout_timer(3), 5_000 + 3 * SLOT_MS),
            (propose_timer(3), 5_000 + SLOT_MS)
        ]
    );
    fresh.tick(5_000 + SLOT_MS).unwrap();
    assert_eq!(fresh.executed.len(), 3);
    // Garbage persisted state is ignored and the driver starts from scratch.
    let mut again = node_at(&alice, 7_000, Some(vec![1, 2, 3]));
    again.tick(7_000 + SLOT_MS).unwrap();
    assert_eq!(again.executed[0].0, 1);
}

#[test]
fn node_errors() {
    let alice = Wallet::new(1);
    assert!(matches!(
        Node::new(b"not a module", &genesis(&alice), 0),
        Err(orange_node::NodeError::Load(_))
    ));
    // A genesis whose params do not decode makes kernel_init trap.
    let mut bad = genesis(&alice);
    bad.params = vec![0xFF];
    let err = Node::new(&kernel_module(), &bad, 0).err().unwrap();
    assert!(
        matches!(
            err,
            orange_node::NodeError::Kernel {
                export: "kernel_init",
                ..
            }
        ),
        "{err}"
    );
    assert!(err.to_string().contains("kernel_init"));
    // Starving kernel calls of gas turns every call into a kernel error.
    let mut node = node(&alice);
    node.kernel_gas = 0;
    assert!(matches!(
        node.block_number(),
        Err(orange_node::NodeError::Kernel {
            export: "kernel_query",
            ..
        })
    ));
    assert!(
        orange_node::NodeError::Decode("x")
            .to_string()
            .contains("undecodable")
    );
    assert!(
        orange_node::NodeError::Load(orange_host::LoadError::Invalid(
            orange_vm::module::ValidationError::BadMagic
        ))
        .to_string()
        .contains("load")
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn effects_injected_by_hand() {
    use orange_abi::types::Effect;
    let alice = Wallet::new(1);
    let bob = Wallet::new(2);
    let mut node = node(&alice);
    // Cancelling the view's timers stops block production until re-armed.
    for timer_id in [timeout_timer(1), propose_timer(1)] {
        assert_eq!(
            node.apply_effect(Effect::CancelTimer { timer_id }).unwrap(),
            None
        );
    }
    assert!(node.timers().is_empty());
    node.tick(10_000).unwrap();
    assert_eq!(node.block_number().unwrap(), 0);
    // Two transactions in the pool, nonces 0 and 1: a take that fits only one
    // hands out the first, whatever the second pays, and the pool keeps both
    // until a block includes them.
    let t1 = alice.transfer(0, bob.address, 1, 1, 21_000, Some(CHAIN_ID), &[]);
    let t2 = alice.transfer(1, bob.address, 2, 2, 21_000, Some(CHAIN_ID), &[]);
    let h1 = node.submit(&t1).unwrap();
    let h2 = node.submit(&t2).unwrap();
    assert_eq!(node.mempool().len(), 2);
    let taken = node
        .apply_effect(Effect::MempoolTake {
            max_bytes: u32::try_from(t1.len()).unwrap(),
            max_gas: u64::MAX,
            skip: Seq(vec![]),
        })
        .unwrap();
    assert_eq!(
        taken,
        Some(orange_abi::types::Input::MempoolContents {
            txs: Seq(vec![t1.clone()])
        }),
        "nonce order first"
    );
    // With the first carried by an unexecuted block, the same budget holds
    // the second.
    let behind = node
        .apply_effect(Effect::MempoolTake {
            max_bytes: u32::try_from(t2.len()).unwrap(),
            max_gas: 21_000,
            skip: Seq(vec![t1.clone()]),
        })
        .unwrap();
    assert_eq!(
        behind,
        Some(orange_abi::types::Input::MempoolContents {
            txs: Seq(vec![t2.clone()])
        })
    );
    assert_eq!(node.mempool().len(), 2);
    // An unknown hash is a no-op; rejection drops a pending transaction.
    assert_eq!(
        node.apply_effect(Effect::MempoolReject {
            tx_hash: [0xEE; 32],
            reason: 1
        })
        .unwrap(),
        None
    );
    assert_eq!(node.mempool().len(), 2);
    assert_eq!(
        node.apply_effect(Effect::MempoolReject {
            tx_hash: h2,
            reason: 1
        })
        .unwrap(),
        None
    );
    assert_eq!(
        node.apply_effect(Effect::MempoolReject {
            tx_hash: h1,
            reason: 1
        })
        .unwrap(),
        None
    );
    assert!(node.mempool().is_empty());
    // Network effects are queued for the transport.
    assert!(node.take_outbound().is_empty());
    for effect in [
        Effect::Send {
            peer: [1; 32],
            topic: 0,
            payload: vec![],
        },
        Effect::Broadcast {
            topic: 0,
            payload: vec![],
        },
        Effect::Disseminate {
            blob_id: [1; 32],
            payload: vec![],
        },
        Effect::Request {
            peer: [1; 32],
            request_id: 1,
            payload: vec![],
        },
        Effect::Respond {
            request_id: 1,
            payload: vec![],
        },
        Effect::PeerScore {
            peer: [1; 32],
            delta: 1,
        },
        Effect::MempoolAdmit { tx_hash: h1 },
    ] {
        assert_eq!(node.apply_effect(effect).unwrap(), None);
    }
    let queued = node.take_outbound();
    assert_eq!(queued.len(), 6, "{queued:?}");
    assert!(matches!(
        queued[0],
        orange_node::Outbound::Send { topic: 0, .. }
    ));
    assert!(matches!(
        queued[5],
        orange_node::Outbound::PeerScore { delta: 1, .. }
    ));
    // A block whose header does not decode is a node error, not a kernel call.
    let bad = Effect::ExecuteBlock {
        block: orange_abi::types::Block {
            header: vec![1],
            txs: Seq(vec![]),
            participation: vec![],
        },
    };
    assert!(matches!(
        node.apply_effect(bad),
        Err(orange_node::NodeError::Decode("block header"))
    ));
    // Metrics and timers can be injected too.
    assert_eq!(
        node.apply_effect(Effect::Metric {
            name: b"m".to_vec(),
            value: 3
        })
        .unwrap(),
        None
    );
    assert_eq!(node.metrics.last(), Some(&(b"m".to_vec(), 3)));
    // Only the latest emissions are kept: a node that kept them all grew
    // with every step for as long as it ran.
    let kept = orange_node::KEPT_RECORDS;
    let last = i64::try_from(3 * kept).unwrap() - 1;
    for value in 0..=last {
        node.apply_effect(Effect::Metric {
            name: b"n".to_vec(),
            value,
        })
        .unwrap();
        assert!(node.metrics.len() <= 2 * kept, "{}", node.metrics.len());
    }
    assert!(node.metrics.len() >= kept);
    assert_eq!(node.metrics.last(), Some(&(b"n".to_vec(), last)));
    assert_eq!(
        node.apply_effect(Effect::SetTimer {
            timer_id: propose_timer(1),
            deadline_ms: 20_000
        })
        .unwrap(),
        None
    );
    node.tick(20_000).unwrap();
    assert_eq!(
        node.block_number().unwrap(),
        1,
        "an empty block once re-armed"
    );
}

#[test]
fn a_store_keeps_the_driver_state_across_a_restart() {
    let dir = orange_scratch::Scratch::new("chain-store", "driver");
    let alice = Wallet::new(1);
    let bob = Wallet::new(2);
    let mut store = DriverStore::open(&dir).unwrap();
    let (tables, state) = store.take_loaded();
    assert!(tables.is_empty() && state.is_none());
    let config = NodeConfig {
        now_ms: 1_000,
        key: Some(node_key()),
        persisted: tables,
        ..NodeConfig::default()
    };
    let mut node = Node::open(&kernel_module(), &genesis(&alice), config).unwrap();
    node.attach_store(store);
    assert_eq!(node.store().map(DriverStore::dir), Some(dir.path()));
    node.start(state).unwrap();
    node.submit(&alice.transfer(0, bob.address, ETHER, 1, 21_000, Some(CHAIN_ID), &[]))
        .unwrap();
    node.tick(1_000 + SLOT_MS).unwrap();
    assert_eq!(node.block_number().unwrap(), 1);
    node.sync_store().unwrap();
    let view = node.simplex_state().unwrap().view;
    assert!(view >= 2, "{view}");
    assert_eq!(
        std::fs::read(dir.join(orange_node::store::STATE_FILE)).unwrap(),
        node.persisted_driver_state.clone().unwrap()
    );
    // The driver set the block's proposal when it made it and again when it
    // finalized it: the journal has it once (spec 22 §8.1).
    let journal = std::fs::read(dir.join(orange_node::store::JOURNAL_FILE)).unwrap();
    let proposals: Vec<_> = node.persisted().into_keys().collect();
    let proposals = proposals.iter().filter(|k| k.starts_with(b"prop/"));
    let times = |key: &[u8]| journal.windows(key.len()).filter(|w| *w == key).count();
    assert_eq!(proposals.map(|k| times(k)).collect::<Vec<_>>(), [1]);
    drop(node);
    // A fresh process over the same directory resumes in the view it left,
    // with its tables (its own proposals among them), and goes on.
    let mut store = DriverStore::open(&dir).unwrap();
    let (tables, state) = store.take_loaded();
    assert!(!tables.is_empty());
    let config = NodeConfig {
        now_ms: 5_000,
        key: Some(node_key()),
        persisted: tables,
        ..NodeConfig::default()
    };
    let mut fresh = Node::open(&kernel_module(), &genesis(&alice), config).unwrap();
    fresh.attach_store(store);
    fresh.start(state).unwrap();
    assert!(fresh.simplex_state().unwrap().view >= view);
    fresh.tick(5_000 + SLOT_MS).unwrap();
    assert!(fresh.block_number().unwrap() >= 1);
    assert_eq!(fresh.account(&bob.address).unwrap().balance, ETHER);
    fresh.sync_store().unwrap();
    // A disk that refuses is a node error; the next sync writes the same again.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fresh
            .apply_effect(orange_abi::types::Effect::PersistState {
                state: vec![1, 2, 3],
            })
            .unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let err = fresh.sync_store().unwrap_err();
        assert!(
            matches!(err, NodeError::Store(_)) && err.to_string().starts_with("driver store: "),
            "{err}"
        );
        // It shows, with what ends it, until the disk takes the write.
        let status = fresh.status().unwrap();
        let alert = status.write_alert.unwrap();
        assert!(alert.starts_with(&err.to_string()), "{alert}");
        assert!(alert.ends_with("the node goes on by itself"), "{alert}");
        assert!(status.disk_free.is_some_and(|free| free > 0));
        let text = fresh.metrics_text();
        assert!(text.contains("\norange_writes_blocked 1\n"), "{text}");
        assert!(text.contains("\norange_write_failures_total 1\n"), "{text}");
        assert!(text.contains("\norange_disk_free_bytes "), "{text}");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        fresh.sync_store().unwrap();
        assert_eq!(fresh.status().unwrap().write_alert, None);
        assert!(fresh.metrics_text().contains("\norange_writes_blocked 0\n"));
        assert_eq!(
            std::fs::read(dir.join(orange_node::store::STATE_FILE)).unwrap(),
            vec![1, 2, 3]
        );
    }
}

#[test]
fn a_small_query_cap_does_not_blind_the_host() {
    let alice = Wallet::new(1);
    let config = NodeConfig {
        now_ms: 1_000,
        key: Some(node_key()),
        query_gas: 1_000,
        ..NodeConfig::default()
    };
    let mut node = Node::open(&kernel_module(), &genesis(&alice), config).unwrap();
    // The host's own read of `upgrade_status` runs under the kernel budget,
    // at open and after every block; a client's query stays under the cap.
    assert_eq!(node.upgrades().status.as_ref().map(|s| s.version), Some(1));
    assert_eq!(node.upgrade_status().unwrap().version, 1);
    node.start(None).unwrap();
    node.tick(1_000 + SLOT_MS).unwrap();
    assert_eq!(node.executed.last().map(|e| e.0), Some(1));
    assert!(node.block_number().unwrap_err().is_out_of_gas());
    assert!(node.evidence(0).unwrap_err().is_out_of_gas());
    assert_eq!(node.query_gas, 1_000);
}

/// A step that fails part way sends nothing it queued: the driver's state
/// and tables for it, which come last, never reached the host, so a
/// restart could sign otherwise in a view whose vote a peer already held.
#[test]
fn a_step_that_fails_sends_nothing_it_queued() {
    use orange_abi::types::Effect;
    let alice = Wallet::new(1);
    let bob = Wallet::new(2);
    let mut node = node(&alice);
    node.take_outbound();
    // What earlier steps queued stays.
    node.apply_effect(Effect::Broadcast {
        topic: 99,
        payload: vec![1],
    })
    .unwrap();
    node.submit(&alice.transfer(0, bob.address, ETHER, 1, 21_000, Some(CHAIN_ID), &[]))
        .unwrap();
    // Enough gas for the driver to vote and ask for the block's execution,
    // not for the execution itself.
    node.kernel_gas = 450_000;
    let err = node.tick(1_000 + SLOT_MS).unwrap_err();
    assert!(
        matches!(
            err,
            NodeError::Kernel {
                export: "kernel_stf_execute_block",
                ..
            }
        ),
        "{err}"
    );
    let out = node.take_outbound();
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(matches!(
        &out[0],
        orange_node::Outbound::Broadcast { topic: 99, .. }
    ));
    // With the gas back, the node goes on.
    node.kernel_gas = orange_node::node::KERNEL_GAS;
    node.tick(1_000 + 2 * SLOT_MS).unwrap();
    assert!(node.block_number().unwrap() >= 1);
}

/// A node keeps the latest of its executed blocks, finalized heights and
/// driver metrics, not all of them: kept whole they grew for as long as the
/// node ran, about a hundred bytes a block. Between `kept` and twice as
/// many stay, the newest last.
#[test]
fn records_keep_the_latest_and_stay_bounded() {
    assert_eq!(orange_node::KEPT_RECORDS, 4096);
    let mut records = Vec::new();
    for i in 0..9u32 {
        orange_node::keep_latest(&mut records, i, 2);
        assert!((1..=4).contains(&records.len()), "{records:?}");
        assert_eq!(records.last(), Some(&i));
    }
    // The fifth drops them down to two, 3 and 4; 5 and 6 join them, the
    // eighth drops them to 6 and 7 again, and 8 joins.
    assert_eq!(records, vec![6, 7, 8]);
}
