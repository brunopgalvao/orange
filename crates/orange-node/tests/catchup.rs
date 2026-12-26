//! Block catch-up (spec 08 §7a, spec 09 §6a) against slow peers: an
//! observer that joins a fast chain whose blocks come back after its views
//! have moved on.

use k256::ecdsa::SigningKey;
use orange_abi::chain::consensus::MAX_PROPOSAL_BYTES;
use orange_abi::chain::{
    Certificate, Evidence, GenesisParams, Proposal, SyncRequest, SyncResponse,
};
use orange_abi::codec::Seq;
use orange_abi::types::{Genesis, Input};
use orange_abi::{Decode, Encode};
use orange_node::catchup::{
    CatchUp, FIRST_WAIT_MS, HOST_IDS, MAX_KEPT, MAX_PASSED, MAX_WAIT_MS, PEER_TTL_MS,
};
use orange_node::{NodeConfig, Outbound, Sim};

const KERNEL: &[u8] = include_bytes!("fixtures/kernel.elf");
const CHAIN_ID: u64 = 1337;
const SLOT_MS: u64 = 60;

fn kernel_module() -> &'static [u8] {
    static MODULE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    MODULE.get_or_init(|| {
        orange_recompile::recompile(
            &orange_recompile::Input::load(KERNEL).unwrap(),
            &orange_recompile::Options::default(),
        )
        .unwrap()
    })
}

fn genesis(keys: &[SigningKey]) -> Genesis {
    let params = GenesisParams {
        slot_ms: SLOT_MS,
        max_txs: 8,
        allocations: Seq(vec![]),
        ..GenesisParams::default()
    };
    Genesis {
        chain_id: CHAIN_ID,
        fee_schedule: vec![],
        modules: Seq(vec![]),
        params: params.to_bytes(),
        validators: Sim::validator_set(keys).to_bytes(),
    }
}

/// One validator at 60 ms slots and an observer that starts 120 blocks
/// behind it, with every answer to a sync request taking 200 ms: longer
/// than the observer stays in one view, which it leaves each time the
/// validator's next block is notarized.
fn slow_peer_sim(catch_up: bool) -> Sim {
    let keys = vec![SigningKey::from_slice(&[0x51; 32]).unwrap()];
    let genesis = genesis(&keys);
    let config = NodeConfig {
        now_ms: 1_000_000,
        ..NodeConfig::default()
    };
    let mut sim = Sim::new(kernel_module(), &genesis, &keys, 1, &config, 5).unwrap();
    sim.crash(1);
    let ahead = sim
        .run_until(60_000, |s| s.nodes[0].finalized.len() >= 120)
        .unwrap();
    assert!(ahead);
    sim.revive_from_scratch(1, kernel_module(), &genesis)
        .unwrap();
    sim.nodes[1].set_catch_up(catch_up);
    sim.response_delay_ms = 200;
    sim
}

#[test]
fn an_observer_catches_up_with_a_fast_chain_through_a_slow_peer() {
    let mut sim = slow_peer_sim(true);
    let start = sim.now_ms;
    let caught = sim
        .run_until(30_000, |s| {
            s.nodes[1].finalized.len() + 2 >= s.nodes[0].finalized.len()
        })
        .unwrap();
    assert!(
        caught,
        "observer at {}, validator at {}",
        sim.nodes[1].finalized.len(),
        sim.nodes[0].finalized.len()
    );
    // Batches asked ahead as answers come back (0.9 s when measured): one
    // 16-block batch per 210 ms answer would take 1.6 s for the first 120
    // blocks alone.
    assert!(sim.now_ms - start < 1_500, "{} ms", sim.now_ms - start);
    assert!(sim.nodes[1].catch_up_depth() > 1);
}

/// What the observer did before the host kept its requests across views:
/// the driver abandons its request on entering a view (spec 08 §3), every
/// answer arrives after that and is dropped, and the observer never moves.
#[test]
fn without_the_hosts_catch_up_the_observer_loops() {
    let mut sim = slow_peer_sim(false);
    sim.advance(10_000).unwrap();
    assert_eq!(sim.nodes[1].finalized.len(), 0);
    assert!(sim.nodes[0].finalized.len() > 200);
}

// The host's catch-up state machine alone, against scripted answers.

const A: [u8; 32] = [1; 32];
const B: [u8; 32] = [2; 32];

fn ask(from: u64) -> Vec<u8> {
    SyncRequest { from_height: from }.to_bytes()
}

/// An answer with blocks `first..=top` of a peer finalized at `fin`.
fn answer(first: u64, top: u64, fin: u64) -> Vec<u8> {
    SyncResponse {
        finalized_height: fin,
        proposals: Seq((first..=top)
            .map(|height| Proposal {
                height,
                ..Proposal::default()
            })
            .collect()),
        certificate: Some(Certificate::default()),
        threshold: Vec::new(),
    }
    .to_bytes()
}

/// The requests in `out`, as `(peer, id, from)`, drained.
fn sent(out: &mut Vec<Outbound>) -> Vec<([u8; 32], u64, u64)> {
    out.drain(..)
        .map(|m| match m {
            Outbound::Request {
                peer,
                request_id,
                payload,
            } => (
                peer,
                request_id,
                SyncRequest::from_bytes(&payload).map_or(u64::MAX, |r| r.from_height),
            ),
            other => panic!("{other:?}"),
        })
        .collect()
}

/// The id an input answers and the heights it hands the driver.
fn handed(input: Option<Input>) -> (u64, Vec<u64>) {
    match input {
        Some(Input::Response {
            request_id,
            payload,
        }) => (
            request_id,
            SyncResponse::from_bytes(&payload)
                .unwrap()
                .proposals
                .0
                .iter()
                .map(|p| p.height)
                .collect(),
        ),
        other => panic!("{other:?}"),
    }
}

#[test]
fn off_or_not_a_sync_request_passes_untouched() {
    let mut c = CatchUp::default();
    let mut out = Vec::new();
    assert!(c.on_request(A, 7, vec![1], 0, &mut out).is_none());
    assert_eq!(sent(&mut out), vec![(A, 7, u64::MAX)]);
    c.set(false);
    assert!(c.on_request(A, 8, ask(1), 0, &mut out).is_none());
    assert_eq!(sent(&mut out), vec![(A, 8, 1)]);
    assert!(matches!(
        c.on_response(A, 8, answer(1, 2, 2), 0, &mut out),
        Some(Input::Response { request_id: 8, .. })
    ));
    // An id of the host's that is no longer on the wire is dropped.
    assert_eq!(c.on_response(A, HOST_IDS + 5, vec![], 0, &mut out), None);
}

#[test]
fn an_answer_after_the_driver_asked_again_serves_the_new_request() {
    let mut c = CatchUp::default();
    let mut out = Vec::new();
    assert!(c.on_request(A, 1, ask(1), 0, &mut out).is_none());
    assert_eq!(sent(&mut out), vec![(A, HOST_IDS, 1)]);
    // The driver entered a view and asks again: nothing new goes out.
    assert!(c.on_request(A, 2, ask(1), 50, &mut out).is_none());
    assert!(out.is_empty());
    // The answer comes back quickly, hands blocks 1 to 16 to request 2,
    // widens the window and asks ahead for the rest.
    let input = c.on_response(A, HOST_IDS, answer(1, 16, 40), 100, &mut out);
    assert_eq!(handed(input), (2, (1..=16).collect()));
    assert_eq!(c.depth(), 2);
    assert_eq!(
        sent(&mut out),
        vec![(A, HOST_IDS + 1, 17), (A, HOST_IDS + 2, 33)]
    );
    // The driver finalized 1 to 16 and some of the next batch on its own:
    // the parked answer from 17 is trimmed to what it lacks.
    let input = c.on_response(A, HOST_IDS + 1, answer(17, 32, 40), 150, &mut out);
    assert_eq!(input, None);
    let next = c.on_request(A, 3, ask(20), 160, &mut out);
    assert_eq!(handed(next), (3, (20..=32).collect()));
    assert!(out.is_empty());
    // The driver took it: the answer is spent.
    c.settle(32);
    assert_eq!(c.parked(), 0);
    // An answer the driver has not asked for yet waits; it was slow, so
    // the window narrows.
    assert_eq!(
        c.on_response(A, HOST_IDS + 2, answer(33, 40, 40), 2_000, &mut out),
        None
    );
    assert_eq!((c.depth(), c.parked(), c.in_flight()), (1, 1, 0));
    assert_eq!(
        handed(c.on_request(A, 4, ask(33), 2_010, &mut out)).1.len(),
        8
    );
}

#[test]
fn a_refused_answer_is_dropped_and_asked_for_again() {
    let mut c = CatchUp::default();
    let mut out = Vec::new();
    c.heard(B, 0);
    c.on_request(A, 1, ask(5), 0, &mut out);
    sent(&mut out);
    // The answer goes to request 1, which the driver abandoned and drops;
    // the answer stays parked.
    let input = c.on_response(A, HOST_IDS, answer(5, 6, 6), 10, &mut out);
    assert_eq!(handed(input).0, 1);
    assert_eq!(handed(c.on_request(A, 2, ask(5), 20, &mut out)).0, 2);
    // The driver did not take it: it is dropped, and the next request goes
    // out again.
    c.settle(4);
    assert_eq!(c.parked(), 0);
    c.settle(4);
    assert!(c.on_request(A, 3, ask(5), 30, &mut out).is_none());
    assert_eq!(sent(&mut out), vec![(A, HOST_IDS + 1, 5)]);
}

/// A driver that refuses a parked answer and asks for the same blocks again
/// within the same step is not handed it a second time. Found by
/// `staking_fuzz.rs`: an observer catching up after a partition was handed
/// the same refused answer tens of thousands of times in one step, since
/// the refused answer was dropped only once the step ended, and the
/// simulated network never moved on.
#[test]
fn an_answer_refused_within_a_step_is_not_handed_again() {
    let mut c = CatchUp::default();
    let mut out = Vec::new();
    c.on_request(A, 1, ask(5), 0, &mut out);
    sent(&mut out);
    // The answer goes to request 1, which the driver may have abandoned;
    // in the step it starts, the driver asks again and is handed it.
    let input = c.on_response(A, HOST_IDS, answer(5, 9, 9), 10, &mut out);
    assert_eq!(handed(input).0, 1);
    assert_eq!(handed(c.on_request(A, 2, ask(5), 20, &mut out)).0, 2);
    // Still in the step, the driver asks again for block 5: the answer is
    // gone and the request goes out.
    assert!(c.on_request(A, 3, ask(5), 20, &mut out).is_none());
    assert_eq!(c.parked(), 0);
    assert_eq!(sent(&mut out), vec![(A, HOST_IDS + 1, 5)]);
    c.settle(4);
    assert_eq!(c.depth(), 1);
}

/// What is left of an answer the driver took is the suffix proposals after
/// an epoch's last block (spec 08 §3a), which the driver never takes: it is
/// dropped with the rest, and the next request goes to the wire. Found by
/// `staking_fuzz.rs`: a validator restarted after an epoch end was handed
/// the suffix left of its first answer at every request, from then on,
/// and never asked a peer again.
#[test]
fn an_answer_the_driver_took_is_spent() {
    let mut c = CatchUp::default();
    let mut out = Vec::new();
    c.on_request(A, 1, ask(34), 0, &mut out);
    sent(&mut out);
    // Blocks 34 to 48, the epoch's last, and a suffix proposal at 49.
    let input = c.on_response(A, HOST_IDS, answer(34, 49, 48), 10, &mut out);
    assert_eq!(handed(input).0, 1);
    // The step after finalized up to 48 without the driver asking.
    c.settle(48);
    assert_eq!(c.parked(), 1);
    // Asked from 49, the driver is handed the suffix once; it takes
    // nothing, and the answer is gone.
    assert_eq!(
        handed(c.on_request(A, 2, ask(49), 20, &mut out)).1,
        vec![49]
    );
    c.settle(48);
    assert_eq!(c.parked(), 0);
    assert!(c.on_request(A, 3, ask(49), 30, &mut out).is_none());
    assert_eq!(sent(&mut out), vec![(A, HOST_IDS + 1, 49)]);
}

/// An answer that serves nothing leaves the request to the next peer, which
/// a poll asks a wait later and not at once (spec 09 §6a, step 2). Before, a
/// node none of whose reachable peers held the blocks asked them in turn as
/// fast as they answered.
#[test]
fn useless_answers_leave_the_request_to_another_peer() {
    let mut c = CatchUp::default();
    let mut out = Vec::new();
    c.heard(B, 0);
    c.on_request(A, 1, ask(3), 0, &mut out);
    sent(&mut out);
    // No certificate, then no blocks: nothing is handed over, and the next
    // peer is asked once the wait is over.
    let no_certificate = SyncResponse::default().to_bytes();
    assert_eq!(
        c.on_response(A, HOST_IDS, no_certificate, 5, &mut out),
        None
    );
    c.poll(4 + FIRST_WAIT_MS, 2, &mut out);
    assert!(out.is_empty());
    let at = 5 + FIRST_WAIT_MS;
    c.poll(at, 2, &mut out);
    assert_eq!(sent(&mut out), vec![(B, HOST_IDS + 1, 3)]);
    let empty = SyncResponse {
        certificate: Some(Certificate::default()),
        ..SyncResponse::default()
    };
    assert_eq!(
        c.on_response(B, HOST_IDS + 1, empty.to_bytes(), at, &mut out),
        None
    );
    c.poll(at + FIRST_WAIT_MS, 2, &mut out);
    assert_eq!(sent(&mut out), vec![(A, HOST_IDS + 2, 3)]);
    // A poll with the request on the wire sends nothing.
    c.poll(at + FIRST_WAIT_MS + 10, 2, &mut out);
    assert!(out.is_empty());
    // A request the driver makes itself does not wait: the peer it names has
    // just shown that it is ahead.
    let now = at + FIRST_WAIT_MS + 20;
    c.on_response(A, HOST_IDS + 2, empty.to_bytes(), now, &mut out);
    assert!(c.on_request(B, 2, ask(3), now, &mut out).is_none());
    assert_eq!(sent(&mut out), vec![(B, HOST_IDS + 3, 3)]);
}

#[test]
fn a_silent_peer_is_replaced_and_waited_for_longer() {
    let mut c = CatchUp::default();
    let mut out = Vec::new();
    c.heard(B, 0);
    c.on_request(A, 1, ask(9), 0, &mut out);
    sent(&mut out);
    c.poll(FIRST_WAIT_MS - 1, 8, &mut out);
    assert!(out.is_empty());
    c.poll(FIRST_WAIT_MS, 8, &mut out);
    assert_eq!(sent(&mut out), vec![(B, HOST_IDS + 1, 9)]);
    c.poll(3 * FIRST_WAIT_MS, 8, &mut out);
    assert_eq!(sent(&mut out), vec![(A, HOST_IDS + 2, 9)]);
    // B goes unheard for longer than a peer counts as reachable: every
    // later try goes to A, each waiting twice as long, up to the cap.
    let mut at = 3 * FIRST_WAIT_MS + PEER_TTL_MS + 1;
    c.heard(A, at);
    c.poll(at, 8, &mut out);
    assert_eq!(sent(&mut out)[0].0, A);
    for wait in [8_000, MAX_WAIT_MS, MAX_WAIT_MS] {
        c.poll(at + wait - 1, 8, &mut out);
        assert!(out.is_empty());
        at += wait;
        c.poll(at, 8, &mut out);
        assert_eq!(sent(&mut out)[0].0, A);
    }
    // Once the driver finalized past it, nothing is asked again, and the
    // driver's request is answered with nothing, which frees it to ask
    // again. Found by `staking_fuzz.rs`: a validator that finalized past
    // its own request through consensus waited for that answer for good,
    // since its peers had moved on to the next epoch and it never entered
    // another view, which is what abandons a request.
    let moot = c.poll(at + MAX_WAIT_MS, 9, &mut out);
    assert_eq!(
        moot,
        Some(Input::Response {
            request_id: 1,
            payload: Vec::new()
        })
    );
    assert!(out.is_empty());
    assert_eq!(c.in_flight(), 0);
    assert_eq!(c.poll(at + 2 * MAX_WAIT_MS, 9, &mut out), None);
}

/// No blocks from a peer that has finalized the first one asked for: it
/// pruned them (spec 22 §8.1), and the host says why the node cannot catch
/// up (spec 09 §6a, step 6) until an answer brings blocks or the node
/// finalizes past the height by other means. Before, such a node sat at
/// its height without a word.
#[test]
fn a_peer_that_pruned_the_blocks_asked_for_raises_the_alert() {
    let mut c = CatchUp::default();
    let mut out = Vec::new();
    c.on_request(A, 1, ask(1), 0, &mut out);
    sent(&mut out);
    assert_eq!(c.alert(), None);
    let pruned = |fin: u64| {
        SyncResponse {
            finalized_height: fin,
            ..SyncResponse::default()
        }
        .to_bytes()
    };
    assert_eq!(c.on_response(A, HOST_IDS, pruned(2_000), 5, &mut out), None);
    assert_eq!(
        c.alert().as_deref(),
        Some(
            "block 1 is no longer kept by its peers (one has finalized 2000): this node is further behind than its peers keep blocks; restart it over an empty data directory with --sync-from-peers or --snapshot"
        )
    );
    // An answer with a certificate and no blocks says nothing new.
    let at = 5 + FIRST_WAIT_MS;
    c.poll(at, 0, &mut out);
    assert_eq!(sent(&mut out), vec![(A, HOST_IDS + 1, 1)]);
    let empty = SyncResponse {
        certificate: Some(Certificate::default()),
        ..SyncResponse::default()
    };
    c.on_response(A, HOST_IDS + 1, empty.to_bytes(), at, &mut out);
    assert!(c.alert().is_some());
    // One with blocks clears it.
    let at = at + FIRST_WAIT_MS;
    c.poll(at, 0, &mut out);
    assert_eq!(sent(&mut out), vec![(A, HOST_IDS + 2, 1)]);
    let (_, heights) = handed(c.on_response(A, HOST_IDS + 2, answer(1, 4, 2_000), at, &mut out));
    assert_eq!(heights, vec![1, 2, 3, 4]);
    assert_eq!(c.alert(), None);
    // Raised again further on, it clears once the node finalizes past it.
    // The host asked ahead for the blocks after them.
    c.settle(4);
    let ahead = sent(&mut out);
    c.on_request(A, 2, ask(5), at + 5, &mut out);
    assert!(out.is_empty());
    let (_, id, _) = *ahead.iter().find(|(_, _, from)| *from == 5).unwrap();
    c.on_response(A, id, pruned(2_000), at + 10, &mut out);
    assert!(c.alert().unwrap().starts_with("block 5 "));
    c.poll(at + 15, 4, &mut out);
    assert!(c.alert().is_some());
    c.poll(at + 20, 5, &mut out);
    assert_eq!(c.alert(), None);
    // A peer that has not finalized the height asked for is only behind.
    c.on_request(A, 3, ask(6), at + 25, &mut out);
    let (_, id, _) = sent(&mut out).pop().unwrap();
    c.on_response(A, id, pruned(5), at + 30, &mut out);
    assert_eq!(c.alert(), None);
}

/// An answer counts only from the peer that was asked (spec 09 §6a, step
/// 2). Request ids are sequential, so any peer can guess them; before, a
/// peer that answered someone else's request first had its answer taken
/// and the honest one dropped, and an empty answer of its own, claiming a
/// finalized height past the one asked for, raised the sync alert.
#[test]
fn an_answer_from_a_peer_not_asked_is_ignored() {
    let mut c = CatchUp::default();
    let mut out = Vec::new();
    c.on_request(A, 1, ask(1), 0, &mut out);
    assert_eq!(sent(&mut out), vec![(A, HOST_IDS, 1)]);
    let pruned = SyncResponse {
        finalized_height: 2_000,
        ..SyncResponse::default()
    };
    // B answers A's request, with blocks or with a claim that they are
    // gone: neither is taken, and the request stays on the wire.
    assert_eq!(
        c.on_response(B, HOST_IDS, answer(1, 4, 4), 5, &mut out),
        None
    );
    assert_eq!(
        c.on_response(B, HOST_IDS, pruned.to_bytes(), 5, &mut out),
        None
    );
    assert_eq!((c.in_flight(), c.parked(), c.alert()), (1, 0, None));
    assert!(out.is_empty());
    // A's own answer still lands.
    let (id, heights) = handed(c.on_response(A, HOST_IDS, answer(1, 4, 4), 10, &mut out));
    assert_eq!((id, heights), (1, vec![1, 2, 3, 4]));
    // With catch-up off, the driver's own requests are bound to their peers
    // too, and each is answered once.
    c.set(false);
    c.on_request(A, 8, ask(5), 20, &mut out);
    assert_eq!(sent(&mut out), vec![(A, 8, 5)]);
    assert_eq!(c.on_response(B, 8, answer(5, 6, 6), 25, &mut out), None);
    assert!(matches!(
        c.on_response(A, 8, answer(5, 6, 6), 30, &mut out),
        Some(Input::Response { request_id: 8, .. })
    ));
    assert_eq!(c.on_response(A, 8, answer(5, 6, 6), 35, &mut out), None);
    // An answer to an id the driver never sent is nobody's.
    assert_eq!(c.on_response(A, 9, answer(5, 6, 6), 40, &mut out), None);
    // The host remembers the last MAX_PASSED of them; an older one's answer
    // is dropped.
    for id in 10..11 + MAX_PASSED as u64 {
        c.on_request(A, id, ask(5), 50, &mut out);
    }
    out.clear();
    assert_eq!(c.on_response(A, 10, answer(5, 6, 6), 60, &mut out), None);
    assert!(
        c.on_response(A, 11, answer(5, 6, 6), 60, &mut out)
            .is_some()
    );
}

/// An answer's heights must run one by one from the height asked for
/// (spec 09 §6a, step 2); any other serves nothing and is not parked. The
/// heights are the sender's to choose: before, reversed heights underflowed
/// the stride (a panic in a debug build, a stride near 2^64 and a catch-up
/// that stalled for good in a release one), and heights near 2^64
/// overflowed the next batch's start.
#[test]
fn answers_whose_heights_do_not_run_from_the_height_asked_are_refused() {
    let with = |heights: &[u64]| {
        SyncResponse {
            finalized_height: 100,
            proposals: Seq(heights
                .iter()
                .map(|&height| Proposal {
                    height,
                    ..Proposal::default()
                })
                .collect()),
            certificate: Some(Certificate::default()),
            threshold: Vec::new(),
        }
        .to_bytes()
    };
    let mut c = CatchUp::default();
    let mut out = Vec::new();
    // Reversed, starting below, starting above, and with a gap.
    for (i, heights) in [&[6, 5][..], &[4, 5, 6], &[6, 7], &[5, 7]]
        .into_iter()
        .enumerate()
    {
        let at = FIRST_WAIT_MS * i as u64;
        c.poll(at, 4, &mut out);
        c.on_request(A, 1, ask(5), at, &mut out);
        let (_, id, from) = sent(&mut out).pop().unwrap();
        assert_eq!((id, from), (HOST_IDS + i as u64, 5));
        assert_eq!(c.on_response(A, id, with(heights), at, &mut out), None);
        assert_eq!((c.parked(), c.in_flight()), (0, 0));
        assert!(out.is_empty());
    }
    // In order they are taken.
    c.poll(4 * FIRST_WAIT_MS, 4, &mut out);
    let (_, id, _) = sent(&mut out).pop().unwrap();
    let at = 4 * FIRST_WAIT_MS + 1;
    let (_, heights) = handed(c.on_response(A, id, with(&[5, 6]), at, &mut out));
    assert_eq!(heights, vec![5, 6]);
    // At the top of the heights, nothing is asked past the last.
    let mut c = CatchUp::default();
    c.on_request(A, 1, ask(u64::MAX - 1), 0, &mut out);
    sent(&mut out);
    let top = SyncResponse {
        finalized_height: u64::MAX,
        ..SyncResponse::from_bytes(&with(&[u64::MAX - 1, u64::MAX])).unwrap()
    };
    let (_, heights) = handed(c.on_response(A, HOST_IDS, top.to_bytes(), 1, &mut out));
    assert_eq!(heights, vec![u64::MAX - 1, u64::MAX]);
    assert!(out.is_empty());
}

/// A peer that answers every request at once with blocks nothing vouches
/// for, and names a finalized height without end, is asked no further ahead
/// than [`MAX_KEPT`] batches (spec 09 §6a, step 3). Before, every answer
/// was kept and bought the next request, so one peer filled the node's
/// memory by up to a frame per round trip.
#[test]
fn a_peer_that_answers_without_end_is_not_asked_without_end() {
    let mut c = CatchUp::default();
    let mut out = Vec::new();
    c.on_request(A, 1, ask(1), 0, &mut out);
    let mut now = 0;
    for _ in 0..1_000 {
        now += 1;
        for (peer, id, from) in sent(&mut out) {
            c.on_response(peer, id, answer(from, from + 1, u64::MAX), now, &mut out);
        }
        assert!(c.parked() + c.in_flight() <= MAX_KEPT, "{}", c.parked());
        c.poll(now, 0, &mut out);
    }
    assert_eq!((c.parked(), c.in_flight()), (MAX_KEPT, 0));
    // Each answer the driver takes makes room for one more, asked at the
    // next poll: the window moves on without waiting to run dry.
    let (_, heights) = handed(c.on_request(A, 2, ask(1), now, &mut out));
    assert_eq!(heights, vec![1, 2]);
    c.settle(2);
    c.poll(now, 2, &mut out);
    let next = 2 * MAX_KEPT as u64 + 1;
    assert_eq!(
        sent(&mut out)
            .iter()
            .map(|(peer, _, from)| (*peer, *from))
            .collect::<Vec<_>>(),
        vec![(A, next)]
    );
}

/// An answer the driver refuses takes the others its peer sent with it:
/// they are no better, and each would cost the driver a step (spec 09
/// §6a, step 5). Another peer's stay.
#[test]
fn a_refusal_drops_everything_its_peer_sent() {
    for within_the_step in [false, true] {
        let mut c = CatchUp::default();
        let mut out = Vec::new();
        c.heard(B, 0);
        c.on_request(A, 1, ask(1), 0, &mut out);
        sent(&mut out);
        // A answers with 1 to 2 and is asked for the batches from 3 and 5;
        // the one from 5 times out and B answers it.
        c.on_response(A, HOST_IDS, answer(1, 2, 6), 1, &mut out);
        assert_eq!(
            sent(&mut out),
            vec![(A, HOST_IDS + 1, 3), (A, HOST_IDS + 2, 5)]
        );
        c.on_response(A, HOST_IDS + 1, answer(3, 4, 6), 2, &mut out);
        c.poll(1 + FIRST_WAIT_MS, 0, &mut out);
        assert_eq!(sent(&mut out), vec![(B, HOST_IDS + 3, 5)]);
        c.on_response(B, HOST_IDS + 3, answer(5, 6, 6), 1_002, &mut out);
        assert_eq!(c.parked(), 3);
        // The driver is handed A's first answer and takes nothing.
        handed(c.on_request(A, 2, ask(1), 1_003, &mut out));
        if within_the_step {
            assert_eq!(c.on_request(A, 3, ask(1), 1_003, &mut out), None);
        }
        c.settle(0);
        assert_eq!(c.parked(), 1);
        assert_eq!(
            handed(c.on_request(A, 4, ask(5), 1_004, &mut out)).1,
            [5, 6]
        );
    }
}

/// An answer the driver took whole, and asked past in the same step, was not
/// refused, though the host has yet to see its blocks finalized, as while it
/// holds them for a new kernel (spec 06 §7): what else its peer sent stays.
#[test]
fn an_answer_taken_before_the_host_finalizes_it_is_no_refusal() {
    let mut c = CatchUp::default();
    let mut out = Vec::new();
    c.on_request(A, 1, ask(1), 0, &mut out);
    c.on_response(A, HOST_IDS, answer(1, 2, 6), 1, &mut out);
    c.on_response(A, HOST_IDS + 2, answer(5, 6, 6), 2, &mut out);
    let depth = c.depth();
    handed(c.on_request(A, 2, ask(1), 3, &mut out));
    assert_eq!(c.on_request(A, 3, ask(3), 3, &mut out), None);
    c.settle(0);
    assert_eq!((c.parked(), c.depth()), (1, depth));
}

/// An answer to a batch asked ahead that serves nothing does not put off the
/// blocks the driver waits for: a peer that left a gap and answers every
/// request at once with nothing would otherwise keep the node on it for ever.
#[test]
fn useless_answers_to_batches_asked_ahead_do_not_delay_the_driver() {
    let mut c = CatchUp::default();
    let mut out = Vec::new();
    c.heard(B, 0);
    c.on_request(A, 1, ask(1), 0, &mut out);
    sent(&mut out);
    // A hands over 1 to 4, then one block at 5 and four at 9: 6 to 8 are missing.
    handed(c.on_response(A, HOST_IDS, answer(1, 4, 1_000), 1, &mut out));
    let ahead = sent(&mut out);
    assert_eq!(ahead, vec![(A, HOST_IDS + 1, 5), (A, HOST_IDS + 2, 9)]);
    c.on_response(A, HOST_IDS + 2, answer(9, 12, 1_000), 2, &mut out);
    c.on_response(A, HOST_IDS + 1, answer(5, 5, 1_000), 2, &mut out);
    let mut flights = sent(&mut out);
    c.settle(4);
    assert!(c.on_request(A, 2, ask(5), 3, &mut out).is_some());
    c.settle(5);
    assert!(c.on_request(A, 3, ask(6), 3, &mut out).is_none());
    flights.extend(sent(&mut out));
    assert!(flights.contains(&(A, flights.last().unwrap().1, 6)));
    // A answers whatever it is asked with nothing, at once.
    let empty = SyncResponse {
        certificate: Some(Certificate::default()),
        ..SyncResponse::default()
    }
    .to_bytes();
    let mut now = 3;
    let mut asked = None;
    while asked.is_none() && now < 10 * FIRST_WAIT_MS {
        for (peer, id, from) in std::mem::take(&mut flights) {
            if (peer, from) == (B, 6) {
                asked = Some(now);
            } else if peer == A {
                c.on_response(A, id, empty.clone(), now, &mut out);
            }
        }
        now += 20;
        c.heard(B, now);
        c.poll(now, 5, &mut out);
        flights.extend(sent(&mut out));
    }
    assert!(
        asked.is_some_and(|at| at <= 2 * FIRST_WAIT_MS),
        "asked B at {asked:?}"
    );
}

/// The host finds the blocks of an answer without decoding them: a list of
/// empty transactions takes 24 times its bytes in memory once decoded, and
/// before, one frame of them made a node take 700 MB. What it hands the
/// driver is what an encoder writes, and an answer with a block no validator
/// votes for by its size is no answer (spec 09 §6a, step 2).
#[test]
fn answers_are_cut_without_decoding_their_blocks() {
    let proposal = |height: u64, txs: usize| Proposal {
        height,
        view: height + 3,
        txs: Seq(vec![Vec::new(); txs]),
        evidence: Seq(vec![Evidence::default(); 2]),
        dkg: Seq(vec![vec![7; 40]]),
        ..Proposal::default()
    };
    let whole = SyncResponse {
        finalized_height: 9,
        proposals: Seq(vec![
            proposal(4, 0),
            proposal(5, 100_000),
            proposal(6, 1),
            proposal(7, 0),
        ]),
        certificate: Some(Certificate {
            view: 8,
            ..Certificate::default()
        }),
        threshold: vec![2; 97],
    };
    // Asked for from each height it holds, the parked answer is cut there.
    for from in 4..=7 {
        let mut c = CatchUp::default();
        let mut out = Vec::new();
        c.on_request(A, 1, ask(4), 0, &mut out);
        let handed = |request_id, answer: &SyncResponse| {
            Some(Input::Response {
                request_id,
                payload: answer.to_bytes(),
            })
        };
        assert_eq!(
            c.on_response(A, HOST_IDS, whole.to_bytes(), 5, &mut out),
            handed(1, &whole)
        );
        let mut expected = whole.clone();
        expected.proposals.0.retain(|p| p.height >= from);
        assert_eq!(
            c.on_request(A, 2, ask(from), 6, &mut out),
            handed(2, &expected)
        );
    }
    // One with a block longer than any that validators vote for, or a byte
    // too many, serves nothing and is not kept.
    let mut long = whole.clone();
    long.proposals.0[1] = proposal(5, MAX_PROPOSAL_BYTES);
    let trailing = [whole.to_bytes(), vec![0]].concat();
    for bad in [long.to_bytes(), trailing] {
        let mut c = CatchUp::default();
        let mut out = Vec::new();
        c.on_request(A, 1, ask(4), 0, &mut out);
        assert_eq!(c.on_response(A, HOST_IDS, bad, 5, &mut out), None);
        assert_eq!((c.parked(), c.in_flight()), (0, 0));
    }
}
