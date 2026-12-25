//! The bulk lane in the pool (spec 14 §2 to §5): what of it a take hands
//! out, its share of the pool, what admission refuses, what becomes of
//! waiting transactions when the lane changes, and which of a block's
//! transactions stay.

use orange_rlp::{encode_list, encode_uint};

use super::*;

const TO: Address = [0x51; 20];
const SELECTOR: [u8; 4] = [1, 2, 3, 4];

fn lane(max_bytes: u32, max_gas: u64, max_txs: u32) -> BulkLane {
    BulkLane {
        to: TO,
        selector: SELECTOR,
        max_bytes,
        max_gas,
        max_txs,
        body_blocks: 1_024,
    }
}

/// A transaction as [`sized`] makes it, of the lane.
fn upload(sender: u8, nonce: u64, fee: u128, size: usize) -> PoolTx {
    PoolTx {
        to: Some(TO),
        selector: Some(SELECTOR),
        ..sized(sender, nonce, fee, size)
    }
}

fn take(pool: &Mempool, skip: &[Vec<u8>]) -> Vec<(u8, u64)> {
    nonces(pool, &pool.take(usize::MAX, u64::MAX, skip, 0))
}

/// A pool of four hundred bytes, so that the lane's share is a hundred.
fn small(lane: BulkLane) -> Mempool {
    let mut pool = Mempool::new(PoolLimits {
        max_bytes: 400,
        ..PoolLimits::default()
    });
    assert!(pool.set_lane(Some(lane)).is_empty());
    pool
}

#[test]
fn a_transaction_is_of_the_lane_by_recipient_and_selector() {
    let l = lane(1_000, 1_000_000, 8);
    assert!(upload(1, 0, 1, 0).is_of(&l));
    assert!(!tx(1, 0, 1).is_of(&l));
    let short = PoolTx {
        selector: None,
        ..upload(1, 0, 1, 0)
    };
    let elsewhere = PoolTx {
        to: Some([0x52; 20]),
        ..upload(1, 0, 1, 0)
    };
    assert!(!short.is_of(&l) && !elsewhere.is_of(&l));
}

#[test]
fn a_full_lane_holds_up_its_senders_and_nobody_else() {
    let mut pool = Mempool::default();
    // Sender 1 has a plain transaction behind its second upload; sender 2's
    // upload is dearer than the plain ones of sender 3.
    for t in [
        upload(1, 0, 90, 100),
        upload(1, 1, 80, 100),
        tx(1, 2, 80),
        upload(2, 0, 70, 101),
        upload(4, 0, 60, 100),
        tx(3, 0, 5),
        tx(3, 1, 4),
    ] {
        add(&mut pool, &t).unwrap();
    }
    let all = [(1, 0), (1, 1), (1, 2), (2, 0), (4, 0), (3, 0), (3, 1)];
    assert_eq!(take(&pool, &[]), all);
    // By each of the limits: bytes, of which the smaller one after a larger
    // one that does not fit still does, gas and number.
    pool.set_lane(Some(lane(200, u64::MAX, 8)));
    assert_eq!(
        take(&pool, &[]),
        [(1, 0), (1, 1), (1, 2), (3, 0), (3, 1)],
        "two uploads fill the bytes to the last"
    );
    pool.set_lane(Some(lane(201, u64::MAX, 8)));
    assert_eq!(take(&pool, &[]), [(1, 0), (1, 1), (1, 2), (3, 0), (3, 1)]);
    pool.set_lane(Some(lane(1_000, 2 * GAS - 1, 8)));
    assert_eq!(take(&pool, &[]), [(1, 0), (3, 0), (3, 1)]);
    pool.set_lane(Some(lane(1_000, u64::MAX, 1)));
    assert_eq!(take(&pool, &[]), [(1, 0), (3, 0), (3, 1)]);
    // What an unexecuted ancestor carries uses nothing of the lane.
    let first = upload(1, 0, 90, 100).raw;
    assert_eq!(
        take(&pool, std::slice::from_ref(&first)),
        [(1, 1), (1, 2), (3, 0), (3, 1)]
    );
    // Without a lane again, everything goes as before there was one.
    pool.set_lane(None);
    assert_eq!(take(&pool, &[]), all);
    assert_eq!((pool.lane(), pool.lane_bytes()), (None, 0));
}

#[test]
fn a_transaction_the_lane_can_never_run_is_refused() {
    let mut pool = Mempool::default();
    pool.set_lane(Some(lane(100, 2 * GAS, 8)));
    let long = upload(1, 0, 1, 101);
    let e = PoolError::LaneBytes {
        bytes: 101,
        max: 100,
    };
    assert_eq!(add(&mut pool, &long), Err(e));
    assert_eq!(
        e.to_string(),
        "transaction exceeds the bulk lane: 101 bytes, a block takes 100"
    );
    let heavy = PoolTx {
        gas: 2 * GAS + 1,
        ..upload(1, 0, 1, 100)
    };
    let e = PoolError::LaneGas {
        gas: 42_001,
        max: 42_000,
    };
    assert_eq!(add(&mut pool, &heavy), Err(e));
    assert_eq!(
        e.to_string(),
        "transaction exceeds the bulk lane: gas limit 42001, a block takes 42000"
    );
    // The limits are the lane's alone, and at them it enters.
    add(&mut pool, &sized(1, 0, 1, 101)).unwrap();
    let fits = PoolTx {
        gas: 2 * GAS,
        ..upload(2, 0, 1, 100)
    };
    add(&mut pool, &fits).unwrap();
    assert_eq!((pool.len(), pool.lane_bytes()), (2, 100));
}

#[test]
fn the_lane_holds_a_quarter_of_the_pool() {
    let mut pool = small(lane(100, u64::MAX, 8));
    let (a, b) = (upload(1, 0, 20, 50), upload(2, 0, 10, 50));
    add(&mut pool, &a).unwrap();
    add(&mut pool, &b).unwrap();
    // Others have the rest of the pool, and evict nothing of the lane's for it.
    let plain = sized(3, 0, 1, 50);
    add(&mut pool, &plain).unwrap();
    // At the share a newcomer outbids the cheapest of the lane, by the
    // pool's price bump, or stays out; cheaper plain ones are no help.
    let shy = upload(4, 0, 10, 50);
    assert_eq!(add(&mut pool, &shy), Err(PoolError::Full));
    let bold = upload(4, 0, 11, 50);
    let inserted = add(&mut pool, &bold).unwrap();
    assert_eq!(inserted.evicted, [b.hash]);
    assert_eq!((pool.len(), pool.lane_bytes()), (3, 100));
    // It is never its own sender's transactions that make room.
    assert_eq!(add(&mut pool, &upload(1, 1, 11, 50)), Err(PoolError::Full));
    // A replacement counts for what it adds; refused, the old one is back.
    let longer = upload(1, 0, 22, 51);
    let evicted = add(&mut pool, &longer).unwrap().evicted;
    assert_eq!(evicted, [bold.hash]);
    assert_eq!(pool.lane_bytes(), 51);
    add(&mut pool, &upload(5, 0, 90, 49)).unwrap();
    assert_eq!(add(&mut pool, &upload(1, 0, 50, 52)), Err(PoolError::Full));
    assert_eq!(pool.get(&longer.hash).map(|t| t.nonce), Some(0));
    assert_eq!(pool.lane_bytes(), 100);
}

#[test]
fn the_lanes_share_keeps_the_eviction_order() {
    // Queued before pending, whatever they pay; an evicted transaction takes
    // its sender's later ones along, of the lane or not.
    let mut pool = small(lane(100, u64::MAX, 8));
    let queued = upload(1, 1, 90, 30);
    let (low, behind) = (upload(2, 0, 5, 30), tx(2, 1, 80));
    let high = upload(3, 0, 50, 30);
    for t in [&queued, &low, &behind, &high] {
        add(&mut pool, t).unwrap();
    }
    // A queued newcomer evicts queued ones it outbids only.
    assert_eq!(add(&mut pool, &upload(4, 1, 91, 30)), Err(PoolError::Full));
    let evicted = |pool: &mut Mempool, t: &PoolTx| add(pool, t).unwrap().evicted;
    assert_eq!(evicted(&mut pool, &upload(4, 0, 6, 30)), [queued.hash]);
    assert_eq!(
        evicted(&mut pool, &upload(5, 0, 7, 30)),
        [low.hash, behind.hash]
    );
    assert_eq!(pool.lane_bytes(), 90);

    // When the pool itself is full too, the rest of the room comes from its
    // cheapest transactions, whichever they are.
    let mut pool = small(lane(100, u64::MAX, 8));
    let (cheap, dear) = (sized(1, 0, 1, 100), sized(2, 0, 9, 200));
    let old = upload(3, 0, 3, 60);
    for t in [&cheap, &dear, &old] {
        add(&mut pool, t).unwrap();
    }
    assert_eq!(evicted(&mut pool, &upload(4, 0, 5, 100)), [old.hash]);
    assert_eq!(pool.bytes(), 400);
    assert_eq!(
        evicted(&mut pool, &sized(5, 0, 2, 100)),
        [cheap.hash],
        "one that is not of the lane evicts as ever"
    );
    // Room in the share does not make room in the pool.
    let mut pool = small(lane(100, u64::MAX, 8));
    for t in [&cheap, &dear, &sized(6, 0, 9, 90)] {
        add(&mut pool, t).unwrap();
    }
    assert_eq!(evicted(&mut pool, &upload(4, 0, 5, 50)), [cheap.hash]);
}

#[test]
fn a_changed_lane_drops_what_can_never_run() {
    let mut pool = small(lane(100, 10 * GAS, 8));
    pool.set_lane(None);
    // Waiting before there is a lane, more than its share will be.
    let (long, after) = (upload(1, 0, 9, 90), tx(1, 1, 9));
    let heavy = PoolTx {
        gas: 5 * GAS,
        ..upload(2, 0, 9, 40)
    };
    let small_one = upload(3, 0, 9, 40);
    for t in [&long, &after, &heavy, &small_one] {
        add(&mut pool, t).unwrap();
    }
    assert!(pool.set_lane(Some(lane(100, 10 * GAS, 8))).is_empty());
    assert_eq!(pool.lane_bytes(), 170);
    assert!(pool.set_lane(Some(lane(100, 10 * GAS, 8))).is_empty());
    // Over the share, others enter as ever, and the next of the lane has to
    // bring the lane within it.
    add(&mut pool, &tx(4, 0, 1)).unwrap();
    assert_eq!(add(&mut pool, &upload(5, 0, 9, 30)), Err(PoolError::Full));
    assert_eq!(pool.lane_bytes(), 170);
    // A smaller lane: what it can never run goes, and what is behind it
    // waits for the gap to be filled.
    assert_eq!(pool.set_lane(Some(lane(80, 10 * GAS, 8))), [long.hash]);
    assert_eq!(pool.set_lane(Some(lane(80, 4 * GAS, 8))), [heavy.hash]);
    assert_eq!((pool.lane_bytes(), pool.status()), (40, (2, 1)));
    assert!(pool.get(&after.hash).is_some());
    // Another contract's lane: the old one's uploads are plain ones.
    let other = BulkLane {
        to: [0x52; 20],
        ..lane(80, GAS, 8)
    };
    assert!(pool.set_lane(Some(other)).is_empty());
    assert_eq!((pool.lane_bytes(), pool.len()), (0, 3));
    assert!(pool.set_lane(None).is_empty());
    assert_eq!(pool.len(), 3);
}

#[test]
fn what_the_lane_refused_stays_with_what_waits_behind_it() {
    let mut pool = Mempool::default();
    pool.set_lane(Some(lane(1_000, u64::MAX, 1)));
    let txs = [
        upload(1, 0, 9, 0),
        upload(1, 1, 9, 0),
        tx(1, 2, 9),
        upload(2, 0, 8, 0),
        tx(3, 0, 7),
        tx(3, 1, 7),
        upload(4, 1, 7, 0),
    ];
    for t in &txs {
        add(&mut pool, t).unwrap();
    }
    // The first ran; the lane had no room for its sender's second, so the
    // third could not run either, nor sender 2's. Sender 3's first did not
    // run for a reason of its own: it goes, and the one behind it waits.
    let hash = |i: usize| txs[i].hash;
    let carried: Vec<[u8; 32]> = [5, 2, 0, 1, 3, 4, 6].map(hash).to_vec();
    let refused = [1, 3].map(hash).into_iter().collect();
    let after = |sender: &Address| u64::from(sender[0] == 1);
    pool.remove_carried(&carried, &refused, &after);
    pool.reset(&[1; 20], rich(1));
    let left: Vec<[u8; 32]> = pool.iter().map(|t| t.hash).collect();
    assert_eq!(left, [1, 2, 3, 5, 6].map(hash));
    // The next block carries the third alone, which still could not run.
    pool.remove_carried(&[hash(2), [0; 32]], &HashSet::new(), &after);
    assert_eq!(pool.len(), 5);
    // Once the accounts have come to them, all a block carried goes.
    pool.remove_carried(&carried, &HashSet::new(), &|_| 3);
    assert!(pool.is_empty());
}

#[test]
fn a_blocks_lane_transactions_are_listed_when_the_pool_asks() {
    let mut pool = Mempool::default();
    let l = lane(1_000, u64::MAX, 8);
    let raw = |to: Address, data: &[u8]| {
        let mut fields = orange_eth::legacy_unsigned(0, 1, 50_000, Some(to), 0, data);
        for n in [27, 1, 1] {
            encode_uint(n, &mut fields);
        }
        let mut raw = Vec::new();
        encode_list(&fields, &mut raw);
        raw
    };
    let mine = raw(TO, &[1, 2, 3, 4, 5]);
    let txs = [
        vec![1],
        raw([9; 20], &SELECTOR),
        mine.clone(),
        raw(TO, &[1]),
    ];
    assert!(pool.listed(&l, &txs).is_empty(), "the pool holds none");
    let mut held = upload(1, 0, 1, 0);
    held.hash = keccak256(&mine);
    add(&mut pool, &held).unwrap();
    assert_eq!(pool.listed(&l, &txs), [(held.hash, mine.len(), 50_000)]);
}

/// The order spec 14 §3 describes, taken one transaction at a time.
fn model(pool: &Mempool, max_bytes: usize, max_gas: u64, base_fee: u128) -> Vec<[u8; 32]> {
    let mut next: BTreeMap<Address, u64> = pool
        .senders()
        .into_iter()
        .map(|s| (s, pool.account(&s).unwrap().nonce))
        .collect();
    let (mut bytes, mut gas) = (0, 0);
    let (mut lane_bytes, mut lane_gas, mut lane_txs) = (0u64, 0u64, 0u32);
    let mut out = Vec::new();
    loop {
        let best = pool
            .iter()
            .filter(|t| next.get(&t.sender) == Some(&t.nonce))
            .max_by_key(|t| (t.tip_at(base_fee), Reverse(t.arrival)));
        let Some(t) = best else { return out };
        let len = t.raw.len();
        let mut fits = t.fee_cap >= base_fee && bytes + len <= max_bytes && gas + t.gas <= max_gas;
        if let Some(lane) = pool.lane().filter(|l| t.is_of(l)) {
            fits &= lane_bytes + len as u64 <= u64::from(lane.max_bytes)
                && lane_gas + t.gas <= lane.max_gas
                && lane_txs < lane.max_txs;
            if fits {
                lane_bytes += len as u64;
                lane_gas += t.gas;
                lane_txs += 1;
            }
        }
        if fits {
            bytes += len;
            gas += t.gas;
            out.push(t.hash);
            next.insert(t.sender, t.nonce + 1);
        } else {
            next.remove(&t.sender);
        }
    }
}

#[derive(Debug, Clone)]
enum Op {
    Insert(u8, u64, u128, usize, u64, bool),
    Lane(Option<(u32, u64, u32)>),
    Block(usize, usize),
}

fn op() -> impl Strategy<Value = Op> {
    let limits = (40u32..200, 1u64..6, 1u32..5);
    prop_oneof![
        12 => (0u8..5, 0u64..5, 1u128..40, 25usize..120, 1u64..5, any::<bool>())
            .prop_map(|(s, n, fee, size, gas, up)| Op::Insert(s, n, fee, size, gas, up)),
        1 => prop::option::of(limits).prop_map(Op::Lane),
        1 => (0usize..8, 0usize..8).prop_map(|(ran, listed)| Op::Block(ran, listed)),
    ]
}

proptest! {
    /// Under random lanes, blocks and arrivals: the lane's bytes are counted
    /// right and within their share after each of its arrivals, nothing that
    /// can never run waits, and a take is what the model takes, with a lane
    /// and without.
    #[test]
    fn a_pool_with_a_lane_keeps_its_rules(
        ops in prop::collection::vec(op(), 1..80),
        max_bytes in 0usize..1_500,
        max_gas in 0u64..30,
        base_fee in 0u128..20,
    ) {
        let mut pool = Mempool::new(PoolLimits {
            max_bytes: 1_200,
            max_txs: 14,
            ..PoolLimits::default()
        });
        let mut account = [0u64; 5];
        for op in ops {
            match op {
                Op::Insert(s, n, fee, size, gas, up) => {
                    let n = account[usize::from(s)] + n;
                    let t = if up { upload(s, n, fee, size) } else { sized(s, n, fee, size) };
                    let (before, held) = (pool.lane_bytes(), pool.len());
                    let new = pool.get(&t.hash).is_none();
                    let added = pool.insert(PoolTx { gas, ..t.clone() }, rich(account[usize::from(s)]), 0);
                    if added.is_err() {
                        prop_assert_eq!((pool.lane_bytes(), pool.len()), (before, held));
                    } else if new && pool.in_lane(&t) {
                        prop_assert!(pool.lane_bytes() <= 300);
                    }
                }
                Op::Lane(limits) => {
                    pool.set_lane(limits.map(|(bytes, gas, txs)| lane(bytes, gas, txs)));
                }
                Op::Block(ran, listed) => {
                    // The first of a take ran, the rest it was refused.
                    let raws = pool.take(usize::MAX, u64::MAX, &[], 0);
                    let hashes: Vec<[u8; 32]> = raws.iter().map(|r| keccak256(r)).take(ran + listed).collect();
                    let refused = hashes.iter().skip(ran).copied().collect();
                    for h in hashes.iter().take(ran) {
                        let t = pool.get(h).unwrap();
                        account[usize::from(t.sender[0])] = t.nonce + 1;
                    }
                    pool.remove_carried(&hashes, &refused, &|s| account[usize::from(s[0])]);
                    for sender in pool.senders() {
                        pool.reset(&sender, rich(account[usize::from(sender[0])]));
                    }
                    for h in &refused {
                        prop_assert!(pool.get(h).is_some());
                    }
                }
            }
            check(&pool);
            let of_lane: Vec<&PoolTx> = pool.iter().filter(|t| pool.in_lane(t)).collect();
            prop_assert_eq!(of_lane.iter().map(|t| t.raw.len()).sum::<usize>(), pool.lane_bytes());
            prop_assert!(of_lane.iter().all(|t| pool.check_lane(t).is_ok()));
            let taken = pool.take(max_bytes, max_gas, &[], base_fee);
            let taken: Vec<[u8; 32]> = taken.iter().map(|raw| keccak256(raw)).collect();
            prop_assert_eq!(taken, model(&pool, max_bytes, max_gas, base_fee));
        }
    }
}
