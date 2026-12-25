//! The bulk lane (spec 06 §5.2): the share of a block that calls of one
//! function of one contract get, what becomes of a transaction past it, and
//! the removal of their bodies from state, on one node that is handed whole
//! blocks as a leader, honest or not, could propose them.

mod support;

use std::path::Path;

use orange_abi::bulk::{self, BulkLane, MIN_BODY_BLOCKS, MIN_LANE_BYTES};
use orange_abi::chain::{Allocation, BlockHeader, GenesisParams, Receipt, keys};
use orange_abi::codec::Seq;
use orange_abi::governance::{
    Call, GOVERNANCE_ADDRESS, GovernanceParams, bulk_lane_log, enacted_log, mode,
};
use orange_abi::types::{Block, BuildArgs, Effect, ExecContext, Genesis, Input, Limits};
use orange_abi::{Decode, Encode};
use orange_eth::stub::{Stub, cut};
use orange_host::hash::keccak256;
use orange_node::statesync::ServeLimits;
use orange_node::{ARCHIVE, Node, NodeConfig, Sim, StoreConfig};
use orange_rlp::{encode_bytes, encode_list, encode_uint};
use orange_scratch::Scratch;
use orange_store::Trust;
use orange_upgrade::Action;
use support::{
    CHAIN_ID, ETHER, SLOT_MS, Wallet, governance, governed, include, keys as validator_keys,
    run_until, stage_actions, v1, v2,
};

/// The lane's contract: stores 1 in the slot its second word names, and
/// reverts without one.
const STORE: [u8; 20] = [0x51; 20];
/// `PUSH1 4 CALLDATASIZE GT PUSH1 0x0b JUMPI PUSH0 PUSH0 REVERT STOP JUMPDEST
/// PUSH1 1 PUSH1 4 CALLDATALOAD SSTORE STOP`.
const STORE_CODE: [u8; 19] = [
    0x60, 0x04, 0x36, 0x11, 0x60, 0x0b, 0x57, 0x5f, 0x5f, 0xfd, 0x00, 0x5b, 0x60, 0x01, 0x60, 0x04,
    0x35, 0x55, 0x00,
];
/// Passes its calldata on to [`STORE`].
const FORWARDER: [u8; 20] = [0x52; 20];
const SELECTOR: [u8; 4] = [0xAA, 0xBB, 0xCC, 0xDD];

fn lane() -> BulkLane {
    BulkLane {
        to: STORE,
        selector: SELECTOR,
        max_bytes: 278_528,
        max_gas: 11_000_000,
        max_txs: 8,
        body_blocks: MIN_BODY_BLOCKS,
    }
}

/// Senders with a balance.
fn wallet(i: u8) -> Wallet {
    Wallet::new(0x20 + i)
}

fn genesis(max_txs: u32, governance: GovernanceParams, epoch_blocks: u64) -> Genesis {
    let forwarder = [
        &[0x36, 0x5f, 0x5f, 0x37, 0x5f, 0x5f, 0x36, 0x5f, 0x5f, 0x73][..],
        &STORE,
        &[0x5a, 0xf1, 0x00],
    ]
    .concat();
    let mut allocations: Vec<Allocation> = (0..24)
        .map(|i| wallet(i).address)
        .chain([support::governance().address])
        .map(|address| Allocation {
            address,
            balance: 100 * ETHER,
            ..Allocation::default()
        })
        .collect();
    allocations.extend([(STORE, STORE_CODE.to_vec()), (FORWARDER, forwarder)].map(
        |(address, code)| Allocation {
            address,
            nonce: 1,
            code,
            ..Allocation::default()
        },
    ));
    let params = GenesisParams {
        slot_ms: SLOT_MS,
        max_txs,
        allocations: Seq(allocations),
        upgrades: governed(1, epoch_blocks),
        governance,
        ..GenesisParams::default()
    };
    Genesis {
        chain_id: CHAIN_ID,
        fee_schedule: vec![],
        modules: Seq(vec![]),
        params: params.to_bytes(),
        validators: Sim::validator_set(&validator_keys(1)).to_bytes(),
    }
}

/// Calldata of the lane's function: the slot to store in, then `len` bytes.
fn upload(slot: u64, len: usize) -> Vec<u8> {
    let mut data = SELECTOR.to_vec();
    data.extend([0; 24]);
    data.extend(slot.to_be_bytes());
    data.extend((0..len).map(|i| u8::try_from(i % 251 + 1).unwrap()));
    data
}

/// A typed transaction of `sender` with gas price zero: an access list
/// (type 1), a dynamic fee (2) or, with `auths`, set-code (4).
fn typed(
    kind: u8,
    sender: &Wallet,
    nonce: u64,
    gas: u64,
    data: &[u8],
    access_list: &[u8],
    auths: &[u8],
) -> Vec<u8> {
    let mut fields = Vec::new();
    encode_uint(u128::from(CHAIN_ID), &mut fields);
    encode_uint(u128::from(nonce), &mut fields);
    for _ in 0..if kind == 1 { 1 } else { 2 } {
        encode_uint(0, &mut fields);
    }
    encode_uint(u128::from(gas), &mut fields);
    encode_bytes(&STORE, &mut fields);
    encode_uint(0, &mut fields);
    encode_bytes(data, &mut fields);
    encode_list(access_list, &mut fields);
    if kind == 4 {
        encode_list(auths, &mut fields);
    }
    let mut unsigned = vec![kind];
    encode_list(&fields, &mut unsigned);
    fields.extend(signature(sender, &keccak256(&unsigned)));
    let mut out = vec![kind];
    encode_list(&fields, &mut out);
    out
}

/// The y parity, `r` and `s` of `sender`'s signature of `hash`, encoded.
fn signature(sender: &Wallet, hash: &[u8; 32]) -> Vec<u8> {
    let (sig, rid) = sender.key.sign_prehash_recoverable(hash).unwrap();
    let mut out = Vec::new();
    encode_uint(u128::from(rid.to_byte()), &mut out);
    for part in [sig.r().to_bytes(), sig.s().to_bytes()] {
        let skip = part.iter().take_while(|b| **b == 0).count();
        encode_bytes(&part[skip..], &mut out);
    }
    out
}

/// One access-list entry of `keys` slots.
fn access_entry(keys: u64) -> Vec<u8> {
    let mut slots = Vec::new();
    for i in 0..keys {
        let mut slot = [1; 32];
        slot[..8].copy_from_slice(&i.to_be_bytes());
        encode_bytes(&slot, &mut slots);
    }
    let mut entry = Vec::new();
    encode_bytes(&STORE, &mut entry);
    encode_list(&slots, &mut entry);
    let mut out = Vec::new();
    encode_list(&entry, &mut out);
    out
}

/// `authority` delegates to [`STORE`].
fn authorization(authority: &Wallet, nonce: u64) -> Vec<u8> {
    let mut fields = Vec::new();
    encode_uint(u128::from(CHAIN_ID), &mut fields);
    encode_bytes(&STORE, &mut fields);
    encode_uint(u128::from(nonce), &mut fields);
    let mut message = vec![0x05];
    encode_list(&fields, &mut message);
    fields.extend(signature(authority, &keccak256(&message)));
    let mut out = Vec::new();
    encode_list(&fields, &mut out);
    out
}

fn hash_of(raw: &[u8]) -> [u8; 32] {
    keccak256(raw)
}

struct Chain {
    node: Node,
    height: u64,
    gov_nonce: u64,
}

impl Chain {
    fn new() -> Chain {
        Chain::open(&genesis(64, GovernanceParams::default(), 0), config())
    }

    fn open(genesis: &Genesis, config: NodeConfig) -> Chain {
        Chain {
            node: Node::open(v1(), genesis, config).unwrap(),
            height: 0,
            gov_nonce: 0,
        }
    }

    /// Executes the next block, of `txs`, and returns its stored header.
    fn block(&mut self, txs: &[&[u8]]) -> BlockHeader {
        self.height += 1;
        let header = BlockHeader {
            height: self.height,
            timestamp_ms: 1_000 * self.height,
            ..BlockHeader::default()
        };
        let block = Block {
            header: header.to_bytes(),
            txs: Seq(txs.iter().map(|raw| raw.to_vec()).collect()),
            participation: vec![],
        };
        let done = self.node.apply_effect(Effect::ExecuteBlock { block });
        assert!(matches!(done.unwrap(), Some(Input::BlockExecuted { .. })));
        self.node.block_by_number(self.height).unwrap().unwrap()
    }

    /// Empty blocks up to `height`.
    fn run_to(&mut self, height: u64) {
        while self.height < height {
            self.block(&[]);
        }
    }

    /// The governance key's transaction that has `action` done.
    fn act(&mut self, action: &Call) -> Vec<u8> {
        let call = Call::Submit {
            target: GOVERNANCE_ADDRESS,
            data: action.encode(),
        };
        self.gov_nonce += 1;
        let nonce = self.gov_nonce - 1;
        governance().tx(nonce, GOVERNANCE_ADDRESS, 0, 200_000, &call.encode())
    }

    /// A block in which governance sets the lane; its receipt.
    fn set(&mut self, lane: &BulkLane) -> Receipt {
        let raw = self.act(&Call::SetBulkLane { lane: lane.clone() });
        self.block(&[&raw]);
        self.receipt(&raw)
    }

    fn lane(&mut self) -> Option<BulkLane> {
        let r = self.node.query(bulk::query::BULK_LANE, &[]).unwrap();
        (r.status == 0).then(|| BulkLane::from_bytes(&r.body).unwrap())
    }

    fn receipt(&mut self, raw: &[u8]) -> Receipt {
        self.node.receipt(&hash_of(raw)).unwrap().unwrap()
    }

    fn ran(&mut self, raw: &[u8]) -> bool {
        self.receipt(raw).gas_used > 0
    }

    fn body(&mut self, raw: &[u8]) -> Option<Vec<u8>> {
        self.node.transaction(&hash_of(raw)).unwrap()
    }

    /// The lengths of the entries that hold the body of `raw`.
    fn pieces(&self, raw: &[u8]) -> Vec<usize> {
        let entries = self
            .node
            .state_scan(&[keys::TX_RAW, &hash_of(raw)[..]].concat());
        entries.iter().map(|(_, value)| value.len()).collect()
    }

    /// The heights at which bodies fall due, with those of which blocks and
    /// how many each listed.
    fn due(&self) -> Vec<(u64, Vec<(u64, usize)>)> {
        let entries = self.node.state_scan(bulk::keys::DUE);
        let due = entries.iter().map(|(key, value)| {
            let at = key[bulk::keys::DUE.len()..].try_into().unwrap();
            let blocks = Seq::<u64>::from_bytes(value).unwrap().0;
            let listed = blocks.iter().map(|h| (*h, self.listed(*h)));
            (u64::from_be_bytes(at), listed.collect())
        });
        due.collect()
    }

    /// How many transactions wait to be cut that the block at `height` listed.
    fn listed(&self, height: u64) -> usize {
        let record = self.node.state_get(&bulk::keys::listed(height)).unwrap();
        Seq::<[u8; 32]>::from_bytes(&record).unwrap().0.len()
    }

    /// The kernel gas of the next block, of `txs`.
    fn gas_of(&mut self, txs: &[Vec<u8>]) -> u64 {
        let raws: Vec<&[u8]> = txs.iter().map(Vec::as_slice).collect();
        let before = self.execute_gas();
        self.block(&raws);
        self.execute_gas() - before
    }

    /// The kernel gas of every block so far.
    fn execute_gas(&mut self) -> u64 {
        let metrics = self.node.metrics_text();
        let line = metrics.lines().find(|l| {
            l.starts_with("orange_kernel_gas_used_total") && l.contains("kernel_stf_execute_block")
        });
        line.map_or(0, |l| l.rsplit(' ').next().unwrap().parse().unwrap())
    }
}

fn config() -> NodeConfig {
    NodeConfig {
        now_ms: 1_000,
        key: Some(validator_keys(1)[0].clone()),
        ..NodeConfig::default()
    }
}

/// A chain whose lane is in force from block 2 on.
fn chain_with(lane: &BulkLane) -> Chain {
    let mut c = Chain::new();
    assert_eq!(c.set(lane).status, 1);
    c
}

/// A block of `txs`, all of them listed, and which of them ran. Whoever did
/// not keeps its nonce and balance and has the receipt of a transaction that
/// could not run.
fn ran(c: &mut Chain, txs: &[Vec<u8>]) -> Vec<bool> {
    let raws: Vec<&[u8]> = txs.iter().map(Vec::as_slice).collect();
    let header = c.block(&raws);
    let hashes: Vec<[u8; 32]> = txs.iter().map(|raw| hash_of(raw)).collect();
    assert_eq!(header.tx_hashes.0, hashes);
    let mut gas_used = 0;
    let mut out = Vec::new();
    for (index, raw) in (0..).zip(txs) {
        let r = c.receipt(raw);
        gas_used += r.gas_used;
        let ran = r.gas_used > 0;
        if !ran {
            let failed = Receipt {
                height: header.height,
                index,
                cumulative_gas_used: gas_used,
                ..Receipt::default()
            };
            assert_eq!(r, failed);
        }
        out.push(ran);
    }
    assert_eq!(header.gas_used, gas_used);
    out
}

#[test]
fn a_lane_transaction_runs_up_to_each_limit_and_not_past_it() {
    // Bytes: two transactions that fill the lane to the byte, and one more
    // byte in the second.
    let mut c = chain_with(&BulkLane {
        max_bytes: MIN_LANE_BYTES,
        ..lane()
    });
    let gas = 4_000_000;
    let sized = |w: u8, bytes: usize| {
        let data = (bytes - 300..bytes)
            .map(|len| wallet(w).tx(0, STORE, 0, gas, &upload(1, len)))
            .find(|raw| raw.len() == bytes);
        data.expect("a length of calldata for every length of transaction")
    };
    let half = MIN_LANE_BYTES as usize / 2;
    let small = wallet(2).tx(0, STORE, 0, 100_000, &upload(3, 0));
    let plain = wallet(3).tx(0, wallet(4).address, 1, 21_000, &[]);
    let txs = [sized(0, half), sized(1, half), small.clone(), plain];
    // The lane is full, and what is not of the lane goes on.
    assert_eq!(ran(&mut c, &txs), [true, true, false, true]);
    assert_eq!(c.node.account(&wallet(2).address).unwrap().nonce, 0);
    // A block later there is room, and the receipt is that block's.
    assert_eq!(ran(&mut c, &[small]), [true]);
    assert_eq!(c.node.account(&wallet(2).address).unwrap().nonce, 1);
    let mut c = chain_with(&BulkLane {
        max_bytes: MIN_LANE_BYTES,
        ..lane()
    });
    assert_eq!(
        ran(&mut c, &[sized(0, half), sized(1, half + 1)]),
        [true, false]
    );

    // Gas: the sum of the limits, whatever is used of them.
    let lane_gas = BulkLane {
        max_gas: 300_000,
        ..lane()
    };
    let of_gas = |w: u8, gas| wallet(w).tx(0, STORE, 0, gas, &upload(1, 0));
    let mut c = chain_with(&lane_gas);
    let txs = [of_gas(0, 200_000), of_gas(1, 100_001), of_gas(2, 100_000)];
    assert_eq!(ran(&mut c, &txs), [true, false, true]);
    let mut c = chain_with(&lane_gas);
    assert_eq!(ran(&mut c, &[of_gas(0, 300_001)]), [false]);

    // Number, of those that ran: one ahead of its nonce takes no place, one
    // that reverts does. The balance of who does not run stays.
    let mut c = chain_with(&BulkLane {
        max_txs: 2,
        ..lane()
    });
    let before = c.node.account(&wallet(3).address).unwrap();
    let txs = [
        wallet(0).tx(5, STORE, 0, 100_000, &upload(1, 0)),
        wallet(1).tx(0, STORE, 0, 100_000, &SELECTOR),
        of_gas(2, 100_000),
        wallet(3).tx(0, STORE, ETHER, 100_000, &upload(1, 0)),
    ];
    assert_eq!(ran(&mut c, &txs), [false, true, true, false]);
    assert_eq!(c.receipt(&txs[1]).status, 0);
    assert_eq!(c.node.account(&wallet(3).address).unwrap(), before);
}

#[test]
fn what_is_of_the_lane() {
    let mut c = chain_with(&BulkLane {
        max_txs: 1,
        ..lane()
    });
    let data = upload(7, 0);
    let mut other = data.clone();
    other[3] ^= 1;
    // One of each type is of the lane; the first takes its one place, and
    // the authorization of the set-code transaction that did not run is not
    // applied. A call from inside another transaction, another function,
    // half a selector and another contract are not of the lane.
    let auths = authorization(&wallet(9), 0);
    let txs = [
        wallet(0).tx(0, STORE, 0, 100_000, &data),
        typed(1, &wallet(1), 0, 100_000, &data, &access_entry(1), &[]),
        typed(2, &wallet(2), 0, 100_000, &data, &[], &[]),
        typed(4, &wallet(3), 0, 100_000, &data, &[], &auths),
        wallet(4).tx(0, FORWARDER, 0, 100_000, &data),
        wallet(5).tx(0, STORE, 0, 100_000, &other),
        wallet(6).tx(0, STORE, 0, 100_000, &SELECTOR[..3]),
        wallet(7).tx(0, wallet(8).address, 0, 100_000, &data),
        b"no transaction".to_vec(),
    ];
    let expected = [true, false, false, false, true, true, true, true, false];
    assert_eq!(ran(&mut c, &txs), expected);
    assert_eq!(c.node.account(&wallet(9).address).unwrap().nonce, 0);
    // The four of the lane fall due, run or not.
    assert_eq!(c.due(), [(2 + 1_024, vec![(2, 4)])]);
    assert_eq!(ran(&mut c, &txs[3..4]), [true]);
    let delegated = c.node.account(&wallet(9).address).unwrap();
    assert_eq!(delegated.nonce, 1);
    // A delegated account that calls the lane's contract is a sender like any.
    let own = wallet(9).tx(1, STORE, 0, 100_000, &data);
    assert_eq!(ran(&mut c, &[own]), [true]);
    // Listed twice in a block, a transaction is recorded once.
    let twice = wallet(0).tx(1, STORE, 0, 100_000, &data);
    let header = c.block(&[&twice, &twice]);
    assert_eq!(header.tx_hashes.0, [hash_of(&twice)]);
    let early = wallet(0).tx(9, STORE, 0, 100_000, &data);
    let header = c.block(&[&early, &early]);
    assert_eq!(header.tx_hashes.0, [hash_of(&early)]);
    assert_eq!(
        c.due()[1..],
        [3, 4, 5, 6].map(|h| (h + 1_024, vec![(h, 1)]))
    );
    // In a later block that cannot run it either, it is not recorded again.
    assert!(c.block(&[&twice, &early]).tx_hashes.0.is_empty());
    assert_eq!(c.due().len(), 5);
}

#[test]
fn governance_sets_and_removes_the_lane() {
    let mut c = Chain::new();
    assert_eq!(c.lane(), None);
    // Removing what is not there is logged and leaves no record.
    let none = BulkLane::default();
    let r = c.set(&BulkLane {
        max_txs: 3,
        ..none.clone()
    });
    assert_eq!(r.status, 1);
    assert_eq!(r.logs.0[1], bulk_lane_log(&none));
    assert!(c.node.state_scan(b"bulk/").is_empty());
    // Past a bound, or a system address: nothing changes.
    for bad in [
        BulkLane {
            max_txs: 17,
            ..lane()
        },
        BulkLane {
            to: GOVERNANCE_ADDRESS,
            ..lane()
        },
    ] {
        let r = c.set(&bad);
        assert_eq!((r.status, r.logs.0.len()), (0, 0));
        assert_eq!(c.lane(), None);
    }
    // Sent directly, not as an action, by the key itself, it is no call.
    let direct = Call::SetBulkLane { lane: lane() }.encode();
    let direct = governance().tx(c.gov_nonce, GOVERNANCE_ADDRESS, 0, 200_000, &direct);
    assert_eq!(ran(&mut c, &[direct]), [false]);
    // In force from the block after the one that sets it.
    let one = BulkLane {
        max_txs: 1,
        ..lane()
    };
    let action = Call::SetBulkLane { lane: one.clone() };
    let up = |w: u8, nonce| wallet(w).tx(nonce, STORE, 0, 100_000, &upload(1, 0));
    let set = c.act(&action);
    assert_eq!(ran(&mut c, &[set.clone(), up(0, 0), up(1, 0)]), [true; 3]);
    let by = governance().address;
    assert_eq!(
        c.receipt(&set).logs.0,
        [
            enacted_log(&by, &GOVERNANCE_ADDRESS, &action.encode()),
            bulk_lane_log(&one)
        ]
    );
    assert_eq!(c.lane(), Some(one));
    assert!(c.due().is_empty());
    assert_eq!(ran(&mut c, &[up(0, 1), up(1, 1)]), [true, false]);
    // Removed, in the same way.
    let remove = c.act(&Call::SetBulkLane { lane: none });
    let header = c.block(&[&remove, &up(0, 2), &up(1, 1)]);
    // What failed before and fails again is not recorded a second time.
    assert_eq!(header.tx_hashes.0, [hash_of(&remove), hash_of(&up(0, 2))]);
    assert_eq!(c.lane(), None);
    assert_eq!(ran(&mut c, &[up(0, 3), up(1, 1)]), [true, true]);
    assert_eq!(c.due().len(), 2);
}

#[test]
fn under_the_stake_track_the_lane_is_a_normal_proposal() {
    let rules = GovernanceParams {
        mode: mode::STAKE,
        voting_blocks: 2,
        timelock_blocks: 1,
        quorum_bps: 1,
        deposit: 0,
    };
    let mut c = Chain::open(&genesis(64, rules, 0), config());
    let validator = Wallet::from_key(validator_keys(1)[0].clone());
    let call =
        |nonce, call: &Call| validator.tx(nonce, GOVERNANCE_ADDRESS, 0, 200_000, &call.encode());
    let submit = Call::Submit {
        target: GOVERNANCE_ADDRESS,
        data: Call::SetBulkLane { lane: lane() }.encode(),
    };
    let vote = Call::Vote {
        id: 1,
        support: true,
    };
    assert_eq!(ran(&mut c, &[call(0, &submit)]), [true]);
    assert_eq!(ran(&mut c, &[call(1, &vote)]), [true]);
    // Passed by everybody, it still waits for its vote and timelock to end.
    let execute = call(2, &Call::Execute { id: 1 });
    while c.height < 4 {
        assert_eq!(c.lane(), None);
        c.block(&[]);
    }
    assert_eq!(ran(&mut c, &[execute]), [true]);
    assert_eq!(c.lane(), Some(lane()));
}

/// The transactions of [`life`], in the order it lists them.
struct Life {
    /// Block 2's, all of the lane: a whole chunk, one with an access list
    /// longer than one value, a dynamic-fee and a set-code transaction.
    long: Vec<Vec<u8>>,
    /// Block 2's too, whose bodies stay: a call through another contract,
    /// one of another function, and one with no calldata to cut.
    kept: Vec<Vec<u8>>,
    /// Ahead of its nonce in block 2; it runs in block 3.
    late: Vec<u8>,
    /// Ahead of its nonce in block 4; it runs in block 1 029, once cut.
    later: Vec<u8>,
}

/// Uploads whose bodies fall due, and blocks past the last of them, with
/// what is in state at each step; the header of every block.
fn life(c: &mut Chain, mut reopen: impl FnMut(&mut Chain)) -> (Life, Vec<BlockHeader>) {
    let mut headers = Vec::new();
    assert_eq!(c.set(&lane()).status, 1);
    let chunk = upload(1, 66_000);
    let small = upload(2, 0);
    let auths = authorization(&wallet(4), 0);
    let l = Life {
        long: vec![
            wallet(0).tx(0, STORE, 0, 2_750_000, &chunk),
            typed(
                1,
                &wallet(1),
                0,
                4_300_000,
                &small,
                &access_entry(2_100),
                &[],
            ),
            typed(2, &wallet(2), 0, 100_000, &small, &[], &[]),
            typed(4, &wallet(3), 0, 100_000, &small, &[], &auths),
        ],
        kept: vec![
            wallet(5).tx(0, FORWARDER, 0, 100_000, &small),
            wallet(6).tx(0, STORE, 0, 100_000, &[&[0; 4][..], &small].concat()),
            wallet(7).tx(0, STORE, 0, 100_000, &SELECTOR),
        ],
        late: wallet(8).tx(1, STORE, 0, 100_000, &small),
        later: wallet(9).tx(1, STORE, 0, 100_000, &small),
    };
    let mut all: Vec<&[u8]> = l.long.iter().chain(&l.kept).map(Vec::as_slice).collect();
    all.push(&l.late);
    headers.push(c.block(&all));
    let listed: Vec<Vec<u8>> = all.iter().map(|raw| raw.to_vec()).collect();
    let root = orange_eth::mpt::ordered_root(&listed, keccak256);
    assert_eq!(headers[0].transactions_root, root);
    let first = wallet(8).tx(0, STORE, 0, 21_000, &[]);
    headers.push(c.block(&[&first, &l.late]));
    headers.push(c.block(&[&l.later]));
    for raw in l.long.iter().chain(&l.kept).chain([&l.late]) {
        assert!(c.ran(raw));
        assert_eq!(c.body(raw).as_ref(), Some(raw));
    }
    assert!(!c.ran(&l.later));
    assert_eq!(c.pieces(&l.long[0])[0], 65_536);
    let due = [(2, 6), (3, 1), (4, 1)].map(|(h, n)| (h + 1_024, vec![(h, n)]));
    assert_eq!(c.due(), due);
    let receipts: Vec<Receipt> = all.iter().map(|raw| c.receipt(raw)).collect();

    // Whole for 1 023 blocks more, across a restart.
    while c.height < 600 {
        headers.push(c.block(&[]));
    }
    reopen(c);
    while c.height < 1_025 {
        headers.push(c.block(&[]));
    }
    for raw in l.long.iter().chain([&l.late]) {
        assert_eq!(c.body(raw).as_ref(), Some(raw));
    }
    // Then an otherwise empty block leaves their stubs alone in state.
    let before = c.node.state_root();
    headers.push(c.block(&[]));
    assert_ne!(c.node.state_root(), before);
    for raw in &l.long {
        let stub = cut(raw).unwrap();
        assert_eq!(c.pieces(raw).iter().sum::<usize>(), stub.len());
        assert_eq!(c.body(raw), Some(stub));
    }
    assert_eq!(c.pieces(&l.long[0]).len(), 1);
    assert_eq!(
        c.pieces(&l.long[1]).len(),
        2,
        "a stub longer than one value"
    );
    for raw in l.kept.iter().chain([&l.late]) {
        assert_eq!(c.body(raw).as_ref(), Some(raw));
    }
    // What failed in block 2 and ran in block 3 goes with block 3's.
    assert_eq!(c.due(), due[1..]);
    headers.push(c.block(&[]));
    assert_eq!(c.body(&l.late), cut(&l.late));
    headers.push(c.block(&[]));
    assert_eq!(c.body(&l.later), cut(&l.later));
    assert!(c.due().is_empty());
    // Nothing else about them changed.
    for (raw, receipt) in all.iter().zip(&receipts) {
        assert_eq!(&c.receipt(raw), receipt);
    }
    assert_eq!(c.node.block_by_number(2).unwrap().unwrap(), headers[0]);
    // Cut and listed again, by a block that can run it: whole again.
    let first = wallet(9).tx(0, STORE, 0, 21_000, &[]);
    headers.push(c.block(&[&first, &l.later]));
    assert!(c.ran(&l.later));
    assert_eq!(c.body(&l.later).as_ref(), Some(&l.later));
    assert_eq!(c.due(), [(1_029 + 1_024, vec![(1_029, 1)])]);
    (l, headers)
}

#[test]
fn bodies_leave_the_state_after_their_blocks_the_same_on_every_node() {
    // An archive node on the native backend.
    let genesis = genesis(64, GovernanceParams::default(), 0);
    let archive = NodeConfig {
        state_history: ARCHIVE,
        ..config()
    };
    let mut c = Chain::open(&genesis, archive);
    c.node.set_backend(orange_host::Backend::Native);
    let (l, headers) = life(&mut c, |_| ());
    // It still answers with the whole body for a height before the cut.
    let mut at = |raw: &[u8], height| {
        let query = orange_abi::chain::query::TRANSACTION;
        let r = c.node.query_at(query, &hash_of(raw), Some(height)).unwrap();
        Vec::<u8>::from_bytes(&r.body).unwrap()
    };
    for raw in &l.long {
        assert_eq!(&at(raw, 2), raw);
        assert_eq!(&at(raw, 1_025), raw);
        assert_eq!(at(raw, 1_026), cut(raw).unwrap());
    }
    // A stub has every field but the calldata, and the length of that.
    let stub = at(&l.long[0], 1_026);
    let stub = Stub::read(&stub).unwrap();
    let (short, whole) = (
        orange_eth::decode(stub.raw).unwrap(),
        orange_eth::decode(&l.long[0]).unwrap(),
    );
    assert_eq!(short.input, SELECTOR);
    assert_eq!(stub.input_len as usize, whole.input.len());
    assert_eq!((short.nonce, short.to), (whole.nonce, whole.to));
    assert_eq!((short.v, short.r, short.s), (whole.v, whole.r, whole.s));

    // A pruning node on the interpreter, its state on disk, restarted while
    // the bodies wait.
    let dir = Scratch::new("node-bulk-lane", "life");
    let config = |dir: &Path| NodeConfig {
        store: StoreConfig::Disk(dir.to_path_buf()),
        ..config()
    };
    let mut c = Chain::open(&genesis, config(&dir));
    let (_, again) = life(&mut c, |c| {
        let height = c.height;
        let blank = Node::open(v1(), &genesis, NodeConfig::default()).unwrap();
        drop(std::mem::replace(&mut c.node, blank));
        c.node = Node::open(v1(), &genesis, config(&dir)).unwrap();
        assert_eq!(c.node.block_number().unwrap(), height);
    });
    assert!(again == headers, "the two nodes disagree");
}

#[test]
fn a_shorter_wait_makes_blocks_fall_due_together() {
    let waits = |body_blocks| BulkLane {
        body_blocks,
        ..lane()
    };
    let mut c = chain_with(&waits(1_030));
    c.node.set_backend(orange_host::Backend::Native);
    let up = |nonce| wallet(0).tx(nonce, STORE, 0, 100_000, &upload(nonce, 40));
    let txs: Vec<Vec<u8>> = (0..6).map(up).collect();
    // Blocks 2, 4 and 6 upload under a wait two blocks shorter each time.
    c.block(&[&txs[0]]);
    c.set(&waits(1_028));
    c.block(&[&txs[1]]);
    c.set(&waits(1_026));
    c.block(&[&txs[2]]);
    assert_eq!(c.due(), [(1_032, vec![(2, 1), (4, 1), (6, 1)])]);
    // Block 7 still has the wait of block 6; block 8, the first under the
    // next one, falls due with it. That block also removes the lane.
    let change = c.act(&Call::SetBulkLane { lane: waits(1_025) });
    c.block(&[&change, &txs[3]]);
    let remove = c.act(&Call::SetBulkLane {
        lane: BulkLane::default(),
    });
    c.block(&[&remove, &txs[4]]);
    let both = (1_033, vec![(7, 1), (8, 1)]);
    assert_eq!(c.due()[1..], [both]);
    // An ordinary call now: its body stays.
    c.block(&[&txs[5]]);
    assert_eq!(c.lane(), None);
    let whole = |c: &mut Chain| -> Vec<bool> {
        txs.iter()
            .map(|raw| c.body(raw).as_ref() == Some(raw))
            .collect()
    };
    c.run_to(1_031);
    assert_eq!(whole(&mut c), [true; 6]);
    // Two blocks' at a time, the oldest first, without a lane to say so.
    c.run_to(1_032);
    assert_eq!(whole(&mut c), [false, false, true, true, true, true]);
    assert_eq!(c.due(), [(1_033, vec![(6, 1), (7, 1), (8, 1)])]);
    c.run_to(1_033);
    assert_eq!(whole(&mut c), [false, false, false, false, true, true]);
    c.run_to(1_034);
    assert_eq!(whole(&mut c), [false, false, false, false, false, true]);
    c.run_to(1_036);
    assert_eq!(whole(&mut c), [false, false, false, false, false, true]);
    // Nothing of the cuts is left but the record of the lane removed.
    assert_eq!(c.node.state_scan(b"bulk/").len(), 1);
}

/// A lane transaction nobody signed, so that it cannot run, as short as a
/// leader who wants a block full of them can make it.
fn junk(nonce: u64) -> Vec<u8> {
    let mut fields = Vec::new();
    for n in [nonce, 0, 0] {
        encode_uint(u128::from(n), &mut fields);
    }
    encode_bytes(&STORE, &mut fields);
    encode_uint(0, &mut fields);
    encode_bytes(&[&SELECTOR[..], &[1; 6]].concat(), &mut fields);
    // The signature `r = s = 1`, which some address made.
    for n in [27, 1, 1] {
        encode_uint(n, &mut fields);
    }
    let mut out = Vec::new();
    encode_list(&fields, &mut out);
    out
}

/// A wait lowered again and again can have any number of blocks fall due
/// together, each with as many transactions as a proposal holds. Before,
/// their hashes were all in one record, which every block that added to it
/// or moved its rest on read and wrote whole: with those of 200 full blocks
/// the kernel ran out of memory and the chain halted.
#[test]
fn blocks_that_fall_due_together_cost_the_next_one_nothing() {
    let genesis = genesis(4_096, GovernanceParams::default(), 0);
    let mut c = Chain::open(&genesis, config());
    c.node.set_backend(orange_host::Backend::Native);
    let mut listed = Vec::new();
    for wait in [1_040, 1_038, 1_036, 1_035] {
        c.set(&BulkLane {
            body_blocks: wait,
            ..lane()
        });
        if wait == 1_035 {
            break;
        }
        let from = 1_000 * u64::from(wait);
        let txs: Vec<Vec<u8>> = (from..from + 1_000).map(junk).collect();
        assert!(ran(&mut c, &txs).iter().all(|ran| !ran));
        listed.push(txs);
    }
    // Block 8 is alone at the height its body falls due at, and block 10
    // comes after three with 1 000 transactions each.
    let alone = c.gas_of(&[junk(1 << 20)]);
    c.set(&BulkLane {
        body_blocks: 1_032,
        ..lane()
    });
    let fourth = c.gas_of(&[junk((1 << 20) + 1)]);
    assert!(fourth < alone + 20_000, "{fourth} after {alone}");
    let together = vec![(2, 1_000), (4, 1_000), (6, 1_000), (10, 1)];
    assert_eq!(c.due(), [(1_042, together), (1_043, vec![(8, 1)])]);
    listed.extend([vec![junk((1 << 20) + 1)], vec![junk(1 << 20)]]);
    c.run_to(1_041);
    // Two blocks' at a time, whichever they are.
    for (height, cuts) in [(1_042, 2), (1_043, 4), (1_044, 5)] {
        c.run_to(height);
        for (i, txs) in listed.iter().enumerate() {
            for raw in [&txs[0], &txs[txs.len() - 1]] {
                let expected = if i < cuts {
                    cut(raw)
                } else {
                    Some(raw.clone())
                };
                assert_eq!(c.body(raw), expected, "{height} {i}");
            }
        }
    }
    assert_eq!(c.node.state_scan(b"bulk/").len(), 1);
}

#[test]
fn a_kernel_upgrade_leaves_pending_cuts_to_the_next_kernel() {
    // Driven by consensus, which is where a node switches kernels.
    let mut c = Chain::new();
    c.node.set_backend(orange_host::Backend::Native);
    c.node.start(None).unwrap();
    let set = c.act(&Call::SetBulkLane { lane: lane() });
    assert_eq!(include(&mut c.node, &set).status, 1);
    let up = |w: u8| wallet(w).tx(0, STORE, 0, 2_750_000, &upload(1, 66_000));
    let first = include(&mut c.node, &up(0)).height;
    let gov = governance();
    let send = |c: &mut Chain, action: &Action| {
        let raw = gov.action(c.gov_nonce, action);
        c.gov_nonce += 1;
        assert_eq!(include(&mut c.node, &raw).status, 1);
    };
    for action in stage_actions(v2()) {
        send(&mut c, &action);
    }
    let activation_height = c.node.block_number().unwrap() + 4;
    let propose = Action::Propose {
        code_hash: keccak256(v2()),
        activation_height,
        required_gates: 0,
    };
    send(&mut c, &propose);
    // The block at the activation height is the old kernel's last.
    let reach = |c: &mut Chain, height| {
        run_until(&mut c.node, 2_000, &mut |n| {
            n.block_number().unwrap() == height
        });
    };
    reach(&mut c, activation_height - 1);
    let last = include(&mut c.node, &up(1)).height;
    assert_eq!(last, activation_height);
    reach(&mut c, activation_height + 1);
    assert_eq!(c.node.kernel_version().unwrap(), 2);
    assert_eq!(c.lane(), Some(lane()));
    for (raw, listed) in [(up(0), first), (up(1), last)] {
        reach(&mut c, listed + 1_023);
        assert_eq!(c.body(&raw).as_ref(), Some(&raw));
        reach(&mut c, listed + 1_024);
        assert_eq!(c.body(&raw), cut(&raw));
        assert_eq!(c.pieces(&raw).len(), 1);
    }
}

/// How a new node gets a snapshot of the chain in the first directory, for
/// its own chain state in the second.
type Join = fn(&mut Sim, &Genesis, &[Scratch; 2]);

/// A node that joins between an upload and its cut, as `join` has it, has the
/// whole body, and makes the same cut in the same block.
fn joins_before_a_cut(name: &str, join: Join) {
    let genesis = genesis(64, GovernanceParams::default(), 8);
    let validators = validator_keys(1);
    let dirs = ["source", "target"].map(|of| Scratch::new(name, of));
    let stores = [StoreConfig::Disk(dirs[0].to_path_buf())];
    let template = NodeConfig {
        now_ms: 1_000,
        ..NodeConfig::default()
    };
    let mut sim = Sim::with_stores(v1(), &genesis, &validators, 1, &template, 20, &stores).unwrap();
    sim.nodes[0].set_backend(orange_host::Backend::Native);
    sim.nodes[0]
        .serve_snapshots(ServeLimits::default())
        .unwrap();
    sim.crash(1);
    let set = Call::Submit {
        target: GOVERNANCE_ADDRESS,
        data: Call::SetBulkLane { lane: lane() }.encode(),
    };
    let set = governance().tx(0, GOVERNANCE_ADDRESS, 0, 200_000, &set.encode());
    let raw = wallet(0).tx(0, STORE, 0, 2_750_000, &upload(1, 66_000));
    for raw in [&set, &raw] {
        let hash = sim.submit(0, raw).unwrap();
        let done = sim.run_until(20 * SLOT_MS, |s| {
            s.nodes[0].receipt(&hash).unwrap().is_some()
        });
        assert!(done.unwrap());
    }
    let hash = hash_of(&raw);
    let listed = sim.nodes[0].receipt(&hash).unwrap().unwrap().height;
    let reach = |sim: &mut Sim, height: u64| {
        let done = sim.run_until(3_000 * SLOT_MS, |s| {
            s.finalized_heights().unwrap().iter().all(|h| *h >= height)
        });
        assert!(done.unwrap(), "{:?}", sim.finalized_heights().unwrap());
    };
    let done = sim.run_until(60 * SLOT_MS, |s| {
        s.nodes[0].finalized_height().unwrap() >= 20
    });
    assert!(done.unwrap());
    join(&mut sim, &genesis, &dirs);
    // It did not execute the upload, so its body is the snapshot's.
    assert!(sim.nodes[1].executed.iter().all(|b| b.0 > listed));
    assert_eq!(sim.nodes[1].transaction(&hash).unwrap(), Some(raw.clone()));
    reach(&mut sim, 40);
    for node in &mut sim.nodes {
        assert_eq!(node.transaction(&hash).unwrap(), Some(raw.clone()));
        node.set_backend(orange_host::Backend::Native);
    }
    // Every header names the state root its node computed.
    reach(&mut sim, listed + 1_026);
    let header = sim.nodes[0].block_by_number(listed + 1_025).unwrap();
    for node in &mut sim.nodes {
        assert_eq!(node.transaction(&hash).unwrap(), cut(&raw));
        assert_eq!(node.block_by_number(listed + 1_025).unwrap(), header);
    }
}

#[test]
fn a_node_that_joins_from_a_file_before_a_cut_makes_it_too() {
    joins_before_a_cut("node-bulk-join", |sim, genesis, [source, target]| {
        let file = source.join("join.snap");
        let snapshot = sim.nodes[0].export_snapshot(None, &file).unwrap();
        sim.revive_from_snapshot(1, v1(), genesis, &snapshot, target.to_path_buf())
            .unwrap();
    });
}

/// From its peer's snapshots (spec 22 §7.4), which that peer serves only
/// once it was told to: without `serve_snapshots` the new node would ask for
/// offers for ever and stay at height 0.
#[test]
fn a_node_that_joins_from_a_peer_before_a_cut_makes_it_too() {
    joins_before_a_cut("node-bulk-peers", |sim, genesis, [_, target]| {
        let trust = Trust::Genesis(Sim::validator_set(&validator_keys(1)));
        sim.join_from_peers(1, v1(), genesis, target.to_path_buf(), trust)
            .unwrap();
        let joined = sim.run_until(60 * SLOT_MS, |s| s.joining().is_none());
        assert!(joined.unwrap(), "{:?}", sim.sync_events);
    });
}

#[test]
fn a_built_block_keeps_to_the_lane() {
    let mut c = chain_with(&BulkLane {
        max_txs: 2,
        ..lane()
    });
    let up = |w: u8| wallet(w).tx(0, STORE, 0, 100_000, &upload(1, 0));
    let plain = wallet(3).tx(0, STORE, 0, 21_000, &[]);
    // The kernel's own block builder, over a copy of the chain's state.
    let mut state = orange_node::ChainState::default();
    for (key, value) in c.node.state_scan(&[]) {
        orange_host::Storage::set(&mut state, &key, &value);
    }
    let mut exec = orange_host::Executor::new(orange_host::ModuleCache::default(), state);
    exec.set_extension(Box::new(orange_node::GatedExtension::new(
        orange_node::NodeExtension::new(std::rc::Rc::default()),
        std::rc::Rc::default(),
    )));
    let privileged = orange_vm::host::Capability::Privileged;
    let kernel = exec.load(v1(), privileged).unwrap();
    let args = BuildArgs {
        context: ExecContext::default(),
        limits: Limits {
            max_gas: 0,
            max_bytes: 0,
            max_txs: 64,
        },
        candidates: Seq(vec![up(0), up(1), up(2), plain.clone()]),
    };
    let r = exec.call_export(
        &kernel,
        orange_abi::types::exports::BUILD_BLOCK,
        [0; 32],
        &args.to_bytes(),
        orange_node::node::KERNEL_GAS,
        privileged,
        orange_host::Flags::default(),
    );
    let block = Block::from_bytes(&r.output).unwrap();
    assert_eq!(block.txs.0, [up(0), up(1), plain]);
    assert_eq!(ran(&mut c, &block.txs.0), [true; 3]);
}

/// The state root and block hash were measured with the last kernel that had
/// no lane. A change that moves them on purpose measures them anew.
#[test]
fn a_chain_without_a_lane_is_as_it_was_before_there_were_any() {
    let genesis = genesis(64, GovernanceParams::default(), 8);
    let mut c = Chain::open(&genesis, config());
    let data = upload(1, 66_000);
    let auths = authorization(&wallet(4), 0);
    c.block(&[
        &wallet(0).tx(0, STORE, 0, 2_750_000, &data),
        &typed(
            1,
            &wallet(1),
            0,
            100_000,
            &data[..36],
            &access_entry(2),
            &[],
        ),
        &typed(4, &wallet(3), 0, 100_000, &data[..36], &[], &auths),
        &wallet(5).tx(3, STORE, 0, 100_000, &data[..36]),
    ]);
    c.run_to(5);
    let header = c.node.block_by_number(5).unwrap().unwrap();
    let hash = orange_eth::header::block_hash(&header, 0, keccak256);
    assert_eq!(
        c.node.state_root(),
        [
            0x08, 0x95, 0xfd, 0xd2, 0x5b, 0x20, 0x23, 0x85, 0xc1, 0x39, 0xd0, 0x1f, 0xe3, 0x5b,
            0x76, 0xb2, 0x11, 0xdd, 0x87, 0xbd, 0x4f, 0x64, 0x49, 0xab, 0x93, 0x1a, 0x39, 0xa6,
            0x0b, 0x46, 0x2b, 0x50,
        ]
    );
    assert_eq!(
        hash,
        [
            0x27, 0x93, 0xed, 0x7d, 0xcb, 0xbc, 0x94, 0x92, 0x5f, 0xfc, 0x5f, 0x8f, 0xfa, 0x1e,
            0x6d, 0x40, 0xec, 0x6b, 0x8f, 0xdf, 0x6d, 0x15, 0x84, 0xb7, 0x55, 0x40, 0x10, 0x08,
            0x82, 0x89, 0xfe, 0xc0,
        ]
    );
    assert!(c.node.state_scan(b"bulk/").is_empty());
}
