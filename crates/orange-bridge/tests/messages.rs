//! `Messenger` on revm, one on each of two chains with their own ids and
//! clocks (spec 26 §2–§4): messages reach an app once, with the sender
//! proven, over real proofs of spec 10 and over a mock with another proof
//! format; forged, altered, misdirected and repeated ones are refused; a
//! message not delivered times out with a proof, never early and never after
//! a delivery; callbacks that fail stop nothing; nothing re-enters; and
//! pauses, suspensions and new routes keep to their times. Messages here
//! carry no assets; `messages_assets.rs` is about those.

mod support;

use orange_abi::Encode;
use orange_abi::chain::Proposal;
use orange_bridge::abi::{self, Value};
use orange_bridge::{group_key, light_client_v2_args, verifier_v2_args};
use orange_trie::keccak256;
use support::eth::{Eth, Outcome, init_code, word, word_u64};
use support::messages::*;

fn id_of(m: &Message) -> Value {
    Value::Word(m.id())
}

#[test]
fn a_message_reaches_the_app_once_whatever_proves_it() {
    for kind in [Kind::Orange(0), Kind::Orange(600), Kind::Mock] {
        let mut p = Pair::new(kind, false);
        for from in [At::A, At::B] {
            let mut s = p.app_message(from, b"hello");
            s.callback_gas = 300_000;
            let app = p.side(from).app;
            let m = p.side(from).app_send(&s);
            let id = m.id();
            assert_eq!(
                m,
                Message {
                    src: p.side(from).chain,
                    src_messenger: p.side(from).messenger,
                    nonce: 1,
                    sender: app,
                    dst: s.dst,
                    dst_messenger: p.side(from.other()).messenger,
                    recipient: s.recipient,
                    deadline: s.deadline,
                    dst_gas: s.dst_gas,
                    callback_gas: s.callback_gas,
                    asset_chain: 0,
                    asset: NATIVE,
                    amount: 0,
                    payload: s.payload.clone(),
                }
            );
            assert_eq!(p.side(from).status(&id), (1, 0));

            let height = p.seal(from);
            let data = p.delivery(&m, height);
            if let Kind::Orange(delay @ 1..) = kind {
                let usable = p.side(from.other()).now() + delay;
                let early = p.relay(from.other(), &data);
                reverted(&early, "TooEarly(uint64)", &[num(usable)]);
                p.advance(delay);
            }
            let o = p.relay(from.other(), &data);
            ok(&o);
            assert!(logged(&o, "MessageDelivered(bytes32,uint64,address)"));
            let delivered_at = p.side(from.other()).now();
            let src = u128::from(m.src);
            let to = p.side(from.other());
            assert_eq!(to.app_get("messages()", &[]), word(1));
            assert_eq!(to.app_get("lastId()", &[]), id);
            assert_eq!(to.app_get("lastChainId()", &[]), word(src));
            assert_eq!(to.app_get("lastSender()", &[]), addr_word(&app));
            assert_eq!(to.app_get("lastPayload()", &[])[64..69], *b"hello");
            // Exactly the gas asked for, less what the app's entry takes.
            let gas = word_u64(&to.app_get("lastGas()", &[]));
            assert!((499_000..500_000).contains(&gas), "{gas}");
            // X1.T1: the same delivery again, and with a newer proof.
            reverted(
                &p.relay(from.other(), &data),
                "AlreadyDelivered(bytes32)",
                &[id_of(&m)],
            );
            reverted(&p.deliver(&m), "AlreadyDelivered(bytes32)", &[id_of(&m)]);

            let height = p.seal(from.other());
            let data = p.confirmation(&m, height);
            if let Kind::Orange(delay) = kind {
                p.advance(delay);
            }
            let o = p.relay(from, &data);
            ok(&o);
            assert!(logged(&o, "MessageConfirmed(bytes32,uint64)"));
            let side = p.side(from);
            assert_eq!(side.status(&id), (2, delivered_at));
            assert_eq!(
                side.app_get("confirmations(bytes32)", &[id_of(&m)]),
                word(1)
            );
            // Confirmed once, and never timed out.
            let done = [id_of(&m), num(2)];
            reverted(&p.relay(from, &data), "WrongStatus(bytes32,uint8)", &done);
            p.advance(3_600);
            p.poke(from.other());
            let height = p.seal(from.other());
            let data = p.timeout(&m, height);
            reverted(&p.relay(from, &data), "WrongStatus(bytes32,uint8)", &done);
        }
    }
}

#[test]
fn the_slots_the_other_chain_proves_are_fixed() {
    assert_eq!(slot(&[0x11; 32], 0)[..4], [0x5c, 0x75, 0xbb, 0x37], "sent");
    assert_eq!(slot(&[0x11; 32], 1)[..4], [0x7d, 0xeb, 0x3b, 0x60]);
    let mut p = Pair::new(Kind::Mock, false);
    let deployed = p.b.now();
    assert_eq!(
        p.b.eth.storage(p.b.messenger)[&clock_slot()][24..],
        (deployed - 2 * DAY - 7).to_be_bytes()
    );
    let s = p.app_message(At::A, b"");
    let m = p.a.send(ALICE, &s);
    assert_eq!(p.a.eth.storage(p.a.messenger)[&slot(&m.id(), 0)], word(1));
    ok(&p.deliver(&m));
    let storage = p.b.eth.storage(p.b.messenger);
    let now = word(u128::from(p.b.now()));
    assert_eq!(storage[&slot(&m.id(), 1)], now);
    assert_eq!(storage[&clock_slot()], now);
    ok(&p.confirm(&m));
    assert_eq!(p.a.eth.storage(p.a.messenger)[&slot(&m.id(), 0)], word(2));
    let m = p.a.send(ALICE, &s);
    p.advance(3_600);
    p.poke(At::B);
    ok(&p.time_out(&m));
    assert_eq!(p.a.eth.storage(p.a.messenger)[&slot(&m.id(), 0)], word(3));
}

#[test]
fn forged_altered_and_misdirected_messages_are_refused() {
    let mut p = Pair::new(Kind::Orange(0), false);
    let s = p.app_message(At::A, b"pay bob");
    let m = p.a.send(ALICE, &s);
    let other = p.a.send(ALICE, &s);
    let height = p.seal(At::A);
    let good = p.delivery(&m, height);
    let proof = p.prove(At::A, height, &slot(&m.id(), 0));

    // Every field is under the id, so every altered message is another one,
    // which the honest message's proof does not show.
    let alterations: [fn(&mut Message); 11] = [
        |m| m.nonce += 7,
        |m| m.sender = BOB,
        |m| m.recipient = BOB,
        |m| m.deadline += 1,
        |m| m.dst_gas += 1,
        |m| m.callback_gas += 1,
        |m| m.asset_chain = CHAIN_A,
        |m| m.asset = BOB,
        |m| m.amount = 1,
        |m| m.payload = b"pay eve".to_vec(),
        |m| m.payload.clear(),
    ];
    for alter in alterations {
        let mut forged = m.clone();
        alter(&mut forged);
        let o = p.relay(At::B, &forged.relay("deliver", height, &proof));
        reverted(&o, "BadProof()", &[]);
        // An honest proof says that it was never sent.
        let data = p.delivery(&forged, height);
        reverted(
            &p.relay(At::B, &data),
            "NotProven(bytes32)",
            &[id_of(&forged)],
        );
    }
    // Another chain's message, or another deployment's.
    for alter in [(|m| m.dst = CHAIN_A) as fn(&mut Message), |m| {
        m.dst_messenger = BOB;
    }] {
        let mut forged = m.clone();
        alter(&mut forged);
        let data = forged.relay("deliver", height, &proof);
        reverted(&p.relay(At::B, &data), "WrongDestination()", &[]);
    }
    let mut forged = m.clone();
    forged.src_messenger = BOB;
    let data = forged.relay("deliver", height, &proof);
    reverted(&p.relay(At::B, &data), "WrongSource()", &[]);
    let mut forged = m.clone();
    forged.src = 77;
    let data = forged.relay("deliver", height, &proof);
    reverted(&p.relay(At::B, &data), "NoRoute(uint64)", &[num(77)]);
    // The message delivered on the chain that sent it.
    reverted(&p.relay(At::A, &good), "WrongDestination()", &[]);

    // Another message's proof, another height's, and a height never seen.
    let wrong = p.prove(At::A, height, &slot(&other.id(), 0));
    let data = m.relay("deliver", height, &wrong);
    reverted(&p.relay(At::B, &data), "BadProof()", &[]);
    ok(&p.a.call(RELAYER, "poke()", &[]));
    let later = p.seal(At::A);
    let data = m.relay("deliver", later, &proof);
    reverted(&p.relay(At::B, &data), "BadProof()", &[]);
    let data = m.relay("deliver", later + 1, &proof);
    reverted(
        &p.relay(At::B, &data),
        "UnknownHeight(uint64)",
        &[num(later + 1)],
    );
    // The proof that it was received stands for no proof that it was sent.
    let received = p.prove(At::A, height, &slot(&m.id(), 1));
    let data = m.relay("deliver", height, &received);
    reverted(&p.relay(At::B, &data), "BadProof()", &[]);
    // The honest one still arrives: nothing forged took its place.
    ok(&p.relay(At::B, &good));

    // A message nobody sent is neither timed out nor confirmed.
    p.advance(3_600);
    p.poke(At::B);
    let height = p.seal(At::B);
    let mut forged = other.clone();
    forged.nonce = 99;
    for data in [p.timeout(&forged, height), p.confirmation(&forged, height)] {
        reverted(
            &p.relay(At::A, &data),
            "WrongStatus(bytes32,uint8)",
            &[id_of(&forged), num(0)],
        );
    }
}

#[test]
fn a_timeout_is_proven_neither_early_nor_after_a_delivery() {
    for kind in [Kind::Orange(0), Kind::Mock] {
        let mut p = Pair::new(kind, false);
        let mut s = p.app_message(At::A, b"x");
        s.callback_gas = 300_000;
        let m = p.a.app_send(&s);
        let sent_at = p.seal(At::A);
        let delivery = p.delivery(&m, sent_at);
        // A clock nobody has moved since long before proves nothing.
        let left = m.deadline - p.b.now();
        let stale = word_u64(&p.b.get(p.b.messenger, "clock()", &[]));
        reverted(
            &p.time_out(&m),
            "NotExpired(uint64,uint64)",
            &[num(stale), num(m.deadline)],
        );
        // One second early, however the clock on this side stands.
        p.b.eth.advance(left - 1);
        p.a.eth.advance(left + 1_000);
        p.poke(At::B);
        reverted(
            &p.time_out(&m),
            "NotExpired(uint64,uint64)",
            &[num(m.deadline - 1), num(m.deadline)],
        );
        // Exactly at the deadline a delivery is refused, and the timeout proven.
        p.b.eth.advance(1);
        reverted(
            &p.relay(At::B, &delivery),
            "Expired(uint64)",
            &[num(m.deadline)],
        );
        p.poke(At::B);
        let height = p.seal(At::B);
        let data = p.timeout(&m, height);
        // The two proofs are not interchangeable, and neither can be left out.
        let clock = p.prove(At::B, height, &clock_slot());
        let received = p.prove(At::B, height, &slot(&m.id(), 1));
        for (first, second) in [
            (&received, &clock),
            (&clock, &clock),
            (&clock, &vec![]),
            (&vec![], &received),
        ] {
            let proof = abi::encode(&[Value::Bytes(first.clone()), Value::Bytes(second.clone())]);
            let o = p.relay(At::A, &m.relay("timeOut", height, &proof));
            reverted(&o, "BadProof()", &[]);
        }
        let o = p.relay(At::A, &data);
        ok(&o);
        assert!(logged(
            &o,
            "MessageTimedOut(bytes32,address,address,uint256)"
        ));
        let now = p.a.now();
        assert_eq!(p.a.status(&m.id()), (3, now));
        assert_eq!(p.a.app_get("timeouts(bytes32)", &[id_of(&m)]), word(1));
        // It is final: no second timeout, no confirmation, and no delivery,
        // though an old state still shows the message as sent.
        let done = [id_of(&m), num(3)];
        reverted(&p.relay(At::A, &data), "WrongStatus(bytes32,uint8)", &done);
        reverted(&p.confirm(&m), "WrongStatus(bytes32,uint8)", &done);
        reverted(
            &p.relay(At::B, &delivery),
            "Expired(uint64)",
            &[num(m.deadline)],
        );
        reverted(&p.deliver(&m), "Expired(uint64)", &[num(m.deadline)]);

        // Delivered in the last second, a message cannot time out, however
        // late it is; a state from before the delivery has too old a clock.
        let s = p.app_message(At::B, b"y");
        let m = p.b.send(BOB, &s);
        reverted(&p.confirm(&m), "NotProven(bytes32)", &[id_of(&m)]);
        let left = m.deadline - p.a.now();
        let before = p.seal(At::A);
        p.a.eth.advance(left - 1);
        ok(&p.deliver(&m));
        p.advance(DAY);
        p.poke(At::A);
        reverted(&p.time_out(&m), "AlreadyDelivered(bytes32)", &[id_of(&m)]);
        let data = p.timeout(&m, before);
        let o = p.relay(At::B, &data);
        assert_eq!(o.output[..4], abi::selector("NotExpired(uint64,uint64)"));
        ok(&p.confirm(&m));
    }
}

#[test]
fn a_failed_delivery_can_be_tried_again_and_then_times_out() {
    let mut p = Pair::new(Kind::Mock, false);
    let s = p.app_message(At::A, b"x");
    let m = p.a.send(ALICE, &s);
    let failed = |o: &Outcome, reason: &[u8]| {
        reverted(o, "DeliveryFailed(bytes)", &[Value::Bytes(reason.to_vec())]);
    };
    let refused = abi::selector("Refused()");
    let mut wrong = [0; 32];
    wrong[..4].copy_from_slice(&abi::selector("onTimeout(bytes32)"));
    for (mode, reason) in [(1, &refused[..]), (2, &wrong), (4, &[])] {
        p.b.app_mode(mode);
        failed(&p.deliver(&m), reason);
        // Nothing stays of the attempt.
        assert_eq!(
            p.b.get(p.b.messenger, "received(bytes32)", &[id_of(&m)]),
            word(0)
        );
    }
    p.b.app_mode(3);
    let o = p.deliver(&m);
    assert_eq!(o.output[..4], abi::selector("DeliveryFailed(bytes)"));
    // A relayer that leaves too little gas for the recipient is told so.
    p.b.app_mode(0);
    let height = p.seal(At::A);
    let data = p.delivery(&m, height);
    let (from, messenger) = (RELAYER, p.b.messenger);
    let o = p.b.eth.call_gas(from, messenger, &data, 500_000);
    reverted(&o, "InsufficientGas(uint32)", &[num(500_000)]);
    ok(&p.b.eth.call_gas(from, messenger, &data, 700_000));

    // A recipient without code takes no message, and one that never accepts
    // leaves it to its timeout.
    let mut s = p.app_message(At::A, b"");
    s.recipient = BOB;
    let nobody = p.a.send(ALICE, &s);
    reverted(&p.deliver(&nobody), "NoReceiver()", &[]);
    p.advance(3_600);
    p.poke(At::B);
    ok(&p.time_out(&nobody));
}

#[test]
fn send_checks_what_it_is_given_and_the_preview_agrees() {
    let mut p = Pair::new(Kind::Mock, false);
    let now = p.a.now();
    let good = p.app_message(At::A, b"x");
    let refused = |p: &mut Pair, s: &Send, error: &str, args: &[Value]| {
        reverted(&p.a.try_send(ALICE, s), error, args);
        let messenger = p.a.messenger;
        let preview = p.a.eth.view(BOB, messenger, &s.preview(&ALICE));
        reverted(&preview, error, args);
    };
    let with = |change: fn(&mut Send)| {
        let mut s = good.clone();
        change(&mut s);
        s
    };
    refused(&mut p, &with(|s| s.dst = 5), "NoRoute(uint64)", &[num(5)]);
    let range = [num(now + u64::from(MIN_TTL)), num(now + u64::from(MAX_TTL))];
    for deadline in [
        0,
        now + u64::from(MIN_TTL) - 1,
        now + u64::from(MAX_TTL) + 1,
        u64::MAX,
    ] {
        let mut s = good.clone();
        s.deadline = deadline;
        refused(&mut p, &s, "BadDeadline(uint64,uint64)", &range);
    }
    refused(
        &mut p,
        &with(|s| s.dst_gas = MAX_DST_GAS + 1),
        "GasTooHigh(uint32)",
        &[num(u64::from(MAX_DST_GAS))],
    );
    refused(
        &mut p,
        &with(|s| s.payload = vec![1; 4_097]),
        "PayloadTooLong(uint256)",
        &[num(4_096)],
    );
    // Without a vault nothing of value goes, native or not.
    for asset in [NATIVE, BOB] {
        let mut s = good.clone();
        (s.asset, s.amount) = (asset, 5);
        p.a.eth.fund(ALICE, 1_000);
        refused(
            &mut p,
            &s,
            "NotRefundable(address,uint256)",
            &[Value::address(&asset), num(0)],
        );
    }
    let messenger = p.a.messenger;
    let o = p.a.eth.call_value(ALICE, messenger, 3, &good.calldata());
    reverted(&o, "WrongValue(uint256)", &[num(0)]);
    // Nor is value taken any other way.
    let o = p.a.eth.call_value(ALICE, messenger, 3, &[]);
    reverted(&o, "NotVault()", &[]);
    assert_eq!(p.a.get(messenger, "uses()", &[]), word(0));

    // The largest payload, at both ends of the deadline; what the preview
    // says is what is sent.
    let mut s = with(|s| {
        s.payload = vec![7; 4_096];
        s.dst_gas = MAX_DST_GAS;
    });
    for ttl in [MIN_TTL, MAX_TTL] {
        s.deadline = now + u64::from(ttl);
        let preview = p.a.eth.view(BOB, messenger, &s.preview(&ALICE));
        ok(&preview);
        let m = p.a.send(ALICE, &s);
        assert_eq!(preview.output[..32], m.id());
        // The message is the second value: its offset counts from the start.
        assert_eq!(preview.output[32..64], word(64));
        let tuple = [&word(32)[..], &preview.output[64..]].concat();
        assert_eq!(Message::decode(&tuple), m);
        ok(&p.deliver(&m));
    }
    assert_eq!(p.a.get(messenger, "uses()", &[]), word(2));

    // A request id makes one message for each sender.
    let s = with(|s| s.request = [9; 32]);
    let m = p.a.send(ALICE, &s);
    refused(&mut p, &s, "AlreadySent(bytes32)", &[id_of(&m)]);
    let of_bob = p.a.send(BOB, &s);
    assert_ne!(m.id(), of_bob.id());
    let mut again = s.clone();
    again.request = [10; 32];
    p.a.send(ALICE, &again);
    assert_eq!(p.a.get(messenger, "uses()", &[]), word(5));
    // Ids without a message, and refunds of a messenger without a vault.
    assert_eq!(p.a.status(&[1; 32]), (0, 0));
    let none = [Value::Word([1; 32])];
    reverted(
        &p.a.call(BOB, "payRefund(bytes32)", &none),
        "NoRefund(bytes32)",
        &none,
    );
    assert_eq!(
        p.a.get(messenger, "refundOf(bytes32)", &none),
        vec![0; 7 * 32]
    );
}

#[test]
fn a_callback_that_fails_stops_nothing_and_can_be_retried() {
    let mut p = Pair::new(Kind::Mock, false);
    let mut s = p.app_message(At::A, b"x");
    s.callback_gas = 300_000;
    let retry = |p: &mut Pair, m: &Message| p.a.call(BOB, "retryCallback(bytes32)", &[id_of(m)]);
    // Confirmed and timed out, with an app that reverts and one that burns
    // its gas.
    for (mode, delivered) in [(1, true), (4, false)] {
        s.deadline = p.a.now() + 3_600;
        let m = p.a.app_send(&s);
        p.a.app_mode(mode);
        let o = if delivered {
            ok(&p.deliver(&m));
            p.confirm(&m)
        } else {
            p.advance(3_600);
            p.poke(At::B);
            p.time_out(&m)
        };
        ok(&o);
        assert!(logged(&o, "CallbackFailed(bytes32)"));
        let ended = if delivered { 2 } else { 3 };
        assert_eq!(p.a.status(&m.id()).0, ended);
        reverted(
            &retry(&mut p, &m),
            "CallbackReverted(bytes32)",
            &[id_of(&m)],
        );
        p.a.app_mode(0);
        ok(&retry(&mut p, &m));
        let heard = if delivered {
            "confirmations(bytes32)"
        } else {
            "timeouts(bytes32)"
        };
        assert_eq!(p.a.app_get(heard, &[id_of(&m)]), word(1));
        reverted(&retry(&mut p, &m), "NoCallback(bytes32)", &[id_of(&m)]);
    }
    // A relayer that leaves too little gas only puts the callback off, and
    // the app is never called with less than it asked for.
    s.deadline = p.a.now() + 3_600;
    s.callback_gas = 1_000_000;
    let m = p.a.app_send(&s);
    ok(&p.deliver(&m));
    let height = p.seal(At::B);
    let data = p.confirmation(&m, height);
    let messenger = p.a.messenger;
    let o = p.a.eth.call_gas(RELAYER, messenger, &data, 900_000);
    ok(&o);
    assert!(logged(&o, "CallbackFailed(bytes32)"));
    let call = abi::call("retryCallback(bytes32)", &[id_of(&m)]);
    let o = p.a.eth.call_gas(BOB, messenger, &call, 900_000);
    reverted(&o, "InsufficientGas(uint32)", &[num(1_000_000)]);
    assert_eq!(p.a.app_get("confirmations(bytes32)", &[id_of(&m)]), word(0));
    ok(&retry(&mut p, &m));
    assert_eq!(p.a.app_get("confirmations(bytes32)", &[id_of(&m)]), word(1));
    // A sender without code that asked for a callback.
    s.deadline = p.a.now() + 3_600;
    let m = p.a.send(ALICE, &s);
    ok(&p.deliver(&m));
    let o = p.confirm(&m);
    ok(&o);
    assert!(!logged(&o, "CallbackFailed(bytes32)"));
}

#[test]
fn nothing_re_enters_the_messenger() {
    let mut p = Pair::new(Kind::Mock, false);
    p.b.eth.fund(p.b.app, 1_000);
    let s = p.app_message(At::A, b"x");
    let back = p.app_message(At::B, b"x");
    let first = p.a.send(ALICE, &s);
    let id = id_of(&first);
    let calls = [
        first.relay("deliver", 1, b""),
        first.relay("timeOut", 1, b""),
        first.relay("confirm", 1, b""),
        back.calldata(),
        abi::call("poke()", &[]),
        abi::call("retryCallback(bytes32)", std::slice::from_ref(&id)),
        abi::call("payRefund(bytes32)", &[id]),
        abi::call(
            "claimTo(address,address)",
            &[Value::address(&NATIVE), Value::address(&BOB)],
        ),
    ];
    let mut reentered = vec![0; 32];
    reentered[31] = 32;
    reentered.extend_from_slice(&word(4));
    reentered.extend_from_slice(&abi::selector("Reentered()"));
    reentered.resize(96, 0);
    let b = p.b.messenger;
    for call in &calls {
        let m = p.a.send(ALICE, &s);
        p.b.app_hook(b, call);
        ok(&p.deliver(&m));
        assert_eq!(p.b.app_get("hookSucceeded()", &[]), word(0));
        assert_eq!(p.b.app_get("hookResult()", &[]), reentered);
    }
    // From the callbacks as from the delivery.
    p.b.app_hook(NATIVE, b"");
    let mut s = p.app_message(At::B, b"x");
    s.callback_gas = 300_000;
    let (confirmed, lost) = (p.b.app_send(&s), p.b.app_send(&s));
    ok(&p.deliver(&confirmed));
    p.b.app_hook(b, &calls[4]);
    ok(&p.confirm(&confirmed));
    assert_eq!(p.b.app_get("hookResult()", &[]), reentered);
    p.advance(3_700);
    p.poke(At::A);
    let before = p.b.app_get("hookCalls()", &[]);
    ok(&p.time_out(&lost));
    assert_eq!(
        word_u64(&p.b.app_get("hookCalls()", &[])),
        word_u64(&before) + 1
    );
    assert_eq!(p.b.app_get("hookResult()", &[]), reentered);
    // The lock is open again.
    p.poke(At::B);
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_pause_ends_by_itself_and_is_not_soon_repeated() {
    let mut p = Pair::new(Kind::Mock, false);
    let mut s = p.app_message(At::A, b"x");
    s.deadline = p.a.now() + 5 * DAY;
    let (delivered, lost) = (p.a.send(ALICE, &s), p.a.send(ALICE, &s));
    ok(&p.deliver(&delivered));
    let back = p.app_message(At::B, b"x");
    let incoming = p.b.send(BOB, &back);
    let to = [num(CHAIN_B)];
    for who in [BOB, OWNER] {
        reverted(&p.a.call(who, "pause(uint64)", &to), "NotGuardian()", &[]);
    }
    reverted(
        &p.a.call(GUARDIAN, "pause(uint64)", &[num(9)]),
        "NoRoute(uint64)",
        &[num(9)],
    );
    ok(&p.a.call(GUARDIAN, "pause(uint64)", &to));
    let until = p.a.now() + 3 * DAY;
    let paused = [num(CHAIN_B), num(until)];
    let error = "RoutePaused(uint64,uint64)";
    let stopped = |p: &mut Pair| {
        reverted(&p.a.try_send(ALICE, &s), error, &paused);
        reverted(&p.deliver(&incoming), error, &paused);
        reverted(&p.confirm(&delivered), error, &paused);
        reverted(&p.time_out(&lost), error, &paused);
    };
    stopped(&mut p);
    let soon = |p: &mut Pair, allowed: u64| {
        reverted(
            &p.a.call(GUARDIAN, "pause(uint64)", &to),
            "PauseTooSoon(uint64)",
            &[num(allowed)],
        );
    };
    soon(&mut p, until + 7 * DAY);
    p.advance(3 * DAY - 1);
    stopped(&mut p);
    p.advance(1);
    ok(&p.confirm(&delivered));
    p.a.send(ALICE, &s);
    // Deadlines did not wait for the pause: what expired is timed out after.
    p.advance(2 * DAY);
    p.poke(At::B);
    ok(&p.time_out(&lost));
    p.advance(5 * DAY - 1);
    soon(&mut p, until + 7 * DAY);
    p.advance(1);
    ok(&p.a.call(GUARDIAN, "pause(uint64)", &to));
    // The owner ends it early, which does not bring the next one closer than
    // the gap, and cannot put it off by ending a pause there is not.
    p.advance(DAY);
    reverted(
        &p.a.call(GUARDIAN, "unpause(uint64)", &to),
        "NotOwner()",
        &[],
    );
    ok(&p.a.call(OWNER, "unpause(uint64)", &to));
    let ended = p.a.now();
    reverted(&p.a.call(OWNER, "unpause(uint64)", &to), "NotPaused()", &[]);
    s.deadline = p.a.now() + 3_600;
    p.a.send(ALICE, &s);
    soon(&mut p, ended + 7 * DAY);
    p.advance(7 * DAY);
    ok(&p.a.call(GUARDIAN, "pause(uint64)", &to));
}

/// `(remoteMessenger, verifier, version, minTtl, maxTtl, maxDstGas,
/// pausedUntil, suspendedUntil, closed)`.
fn route(side: &mut Side, chain: u64) -> Vec<u8> {
    side.get(side.messenger, "routeOf(uint64)", &[num(chain)])
}

#[test]
#[allow(clippy::too_many_lines)]
fn routes_change_after_a_delay_and_close_at_once() {
    let mut p = Pair::new(Kind::Mock, false);
    let closed = [num(CHAIN_B)];
    let good = p.config(At::A);
    let Value::Tuple(fields) = good.clone() else {
        unreachable!()
    };
    let out = route(&mut p.a, CHAIN_B);
    assert_eq!(out[..32], addr_word(&p.b.messenger));
    assert_eq!(out[32..64], addr_word(&p.a.verifier));
    assert_eq!(out[64..96], word(1));
    let announce = |p: &mut Pair, who, chain: u64, config: &Value| {
        p.a.call(who, ANNOUNCE_ROUTE, &[num(chain), config.clone()])
    };
    let apply = |p: &mut Pair, who, config: &Value| {
        p.a.call(who, APPLY_ROUTE, &[num(CHAIN_B), config.clone()])
    };
    reverted(
        &announce(&mut p, GUARDIAN, CHAIN_B, &good),
        "NotOwner()",
        &[],
    );
    reverted(&apply(&mut p, GUARDIAN, &good), "NotOwner()", &[]);
    // A route to this chain, to nobody, with bounds that cannot be, or with
    // the verifier of another chain.
    let with = |i: usize, v: Value| {
        let mut f = fields.clone();
        f[i] = v;
        Value::Tuple(f)
    };
    let bad = [
        (CHAIN_A, good.clone()),
        (CHAIN_B, with(0, num(0))),
        (CHAIN_B, with(2, num(u64::from(MAX_TTL) + 1))),
        (CHAIN_B, with(3, num(30 * DAY + 1))),
        (3003, good.clone()),
    ];
    for (chain, config) in &bad {
        reverted(&announce(&mut p, OWNER, *chain, config), "BadRoute()", &[]);
    }
    // Applied as announced, once, and not before its time.
    reverted(&apply(&mut p, OWNER, &good), "NotAnnounced()", &[]);
    let less_gas = with(4, num(300_000));
    ok(&announce(&mut p, OWNER, CHAIN_B, &less_gas));
    let ready = p.a.now() + 2 * DAY;
    reverted(&apply(&mut p, OWNER, &good), "NotAnnounced()", &[]);
    p.advance(2 * DAY - 1);
    reverted(
        &apply(&mut p, OWNER, &less_gas),
        "NotReady(uint64)",
        &[num(ready)],
    );
    p.advance(1);
    ok(&apply(&mut p, OWNER, &less_gas));
    reverted(&apply(&mut p, OWNER, &less_gas), "NotAnnounced()", &[]);
    assert_eq!(route(&mut p.a, CHAIN_B)[64..96], word(2));
    let mut s = p.app_message(At::A, b"x");
    reverted(
        &p.a.try_send(ALICE, &s),
        "GasTooHigh(uint32)",
        &[num(300_000)],
    );

    // Closed: no send and no delivery, but what is in flight ends.
    s.dst_gas = 300_000;
    let (reached, lost) = (p.a.send(ALICE, &s), p.a.send(ALICE, &s));
    ok(&p.deliver(&reached));
    let back = p.app_message(At::B, b"x");
    let incoming = p.b.send(BOB, &back);
    reverted(
        &p.a.call(GUARDIAN, "closeRoute(uint64)", &closed),
        "NotOwner()",
        &[],
    );
    reverted(
        &p.a.call(OWNER, "closeRoute(uint64)", &[num(9)]),
        "NoRoute(uint64)",
        &[num(9)],
    );
    ok(&p.a.call(OWNER, "closeRoute(uint64)", &closed));
    reverted(&p.a.try_send(ALICE, &s), "RouteClosed(uint64)", &closed);
    reverted(&p.deliver(&incoming), "RouteClosed(uint64)", &closed);
    ok(&p.confirm(&reached));
    p.advance(3_600);
    p.poke(At::B);
    ok(&p.time_out(&lost));

    // The next version opens it again, here to another messenger. What was
    // sent to the old one still ends by the old one's slots.
    ok(&p.a.call(RELAYER, "poke()", &[]));
    ok(&announce(&mut p, OWNER, CHAIN_B, &good));
    p.advance(2 * DAY);
    ok(&apply(&mut p, OWNER, &good));
    s.deadline = p.a.now() + 5 * DAY;
    let old = p.a.send(ALICE, &s);
    ok(&announce(
        &mut p,
        OWNER,
        CHAIN_B,
        &with(0, Value::address(&BOB)),
    ));
    p.advance(2 * DAY);
    ok(&apply(&mut p, OWNER, &with(0, Value::address(&BOB))));
    let new = p.a.send(ALICE, &s);
    assert_eq!(new.dst_messenger, BOB);
    let back = p.app_message(At::B, b"x");
    let incoming = p.b.send(BOB, &back);
    reverted(&p.deliver(&incoming), "WrongSource()", &[]);
    p.advance(3 * DAY);
    p.poke(At::B);
    ok(&p.time_out(&old));
}

#[test]
fn a_suspension_ends_by_itself_or_with_another_verifier() {
    let mut p = Pair::new(Kind::Mock, false);
    let to = [num(CHAIN_B)];
    let suspend = "suspendVerifier(uint64)";
    let mut s = p.app_message(At::A, b"x");
    let m = p.a.send(ALICE, &s);
    let reached = p.a.send(ALICE, &s);
    ok(&p.deliver(&reached));
    reverted(&p.a.call(OWNER, suspend, &to), "NotGuardian()", &[]);
    reverted(
        &p.a.call(GUARDIAN, suspend, &[num(9)]),
        "NoRoute(uint64)",
        &[num(9)],
    );
    ok(&p.a.call(GUARDIAN, suspend, &to));
    let until = p.a.now() + 14 * DAY;
    p.advance(14 * DAY - 1);
    p.poke(At::B);
    let error = "VerifierSuspended(uint64,uint64)";
    let suspended = [num(CHAIN_B), num(until)];
    s.deadline = p.a.now() + 3_600;
    reverted(&p.a.try_send(ALICE, &s), error, &suspended);
    reverted(&p.time_out(&m), error, &suspended);
    reverted(&p.confirm(&reached), error, &suspended);
    let back = p.app_message(At::B, b"x");
    let incoming = p.b.send(BOB, &back);
    reverted(&p.deliver(&incoming), error, &suspended);
    // The owner has done nothing, and all of it works again; but the
    // guardian has had its one suspension of this version.
    p.advance(1);
    ok(&p.time_out(&m));
    ok(&p.confirm(&reached));
    ok(&p.deliver(&incoming));
    reverted(&p.a.call(GUARDIAN, suspend, &to), "AlreadySuspended()", &[]);

    // A version with the same verifier does not lift the suspension of it.
    let same = p.config(At::A);
    let renew = |p: &mut Pair, config: &Value| {
        ok(&p
            .a
            .call(OWNER, ANNOUNCE_ROUTE, &[num(CHAIN_B), config.clone()]));
        p.advance(2 * DAY);
        ok(&p
            .a
            .call(OWNER, APPLY_ROUTE, &[num(CHAIN_B), config.clone()]));
    };
    renew(&mut p, &same);
    ok(&p.a.call(GUARDIAN, suspend, &to));
    let until = p.a.now() + 14 * DAY;
    renew(&mut p, &same);
    s.deadline = p.a.now() + 3_600;
    reverted(&p.a.try_send(ALICE, &s), error, &[num(CHAIN_B), num(until)]);
    // One with another verifier does.
    let (_, verifier) = deploy_verifier(&mut p.a.eth, BOB, CHAIN_B, Kind::Mock);
    p.a.verifier = verifier;
    let other = p.config(At::A);
    renew(&mut p, &other);
    s.deadline = p.a.now() + 3_600;
    let m = p.a.send(ALICE, &s);
    ok(&p.deliver(&m));
    ok(&p.confirm(&m));
}

#[test]
fn the_roles_change_hands_and_are_never_nobody() {
    let mut p = Pair::new(Kind::Mock, false);
    let to = |a: &[u8; 20]| [Value::address(a)];
    for call in ["setGuardian(address)", "transferOwnership(address)"] {
        reverted(&p.a.call(BOB, call, &to(&BOB)), "NotOwner()", &[]);
        reverted(&p.a.call(OWNER, call, &to(&[0; 20])), "ZeroAddress()", &[]);
        ok(&p.a.call(OWNER, call, &to(&BOB)));
    }
    ok(&p.a.call(BOB, "pause(uint64)", &[num(CHAIN_B)]));
    ok(&p.a.call(BOB, "unpause(uint64)", &[num(CHAIN_B)]));
    let pause = p.a.call(GUARDIAN, "pause(uint64)", &[num(CHAIN_B)]);
    reverted(&pause, "NotGuardian()", &[]);
    let mut eth = Eth::new();
    for (owner, guardian) in [([0; 20], BOB), (BOB, [0; 20])] {
        let args = [&[0; 20], &owner, &guardian].map(Value::address);
        let (o, _) = eth.try_deploy(ALICE, &init_code("Messenger"), &abi::encode(&args));
        reverted(&o, "ZeroAddress()", &[]);
    }
}

/// The whole chain of proof, with nothing standing in: a threshold
/// certificate over a proposal, `OrangeLightClientV2`, `OrangeStateVerifier`
/// and the messenger.
#[test]
fn a_message_is_delivered_on_a_threshold_certificate() {
    let mut p = Pair::new(Kind::Mock, false);
    let sk = orange_bls::SecretKey::generate(&[0x26; 32], b"").unwrap();
    let key = group_key(&sk.public_key().to_bytes()).unwrap();
    let eth = &mut p.b.eth;
    let verifier = eth.deploy(
        BOB,
        &init_code("OrangeFinalityVerifierV2"),
        &verifier_v2_args(CHAIN_A),
    );
    let client = eth.deploy(
        BOB,
        &init_code("OrangeLightClientV2"),
        &light_client_v2_args(&verifier, 0, &key, 16, 2, &OWNER),
    );
    let states = eth.deploy(
        BOB,
        &init_code("OrangeStateVerifier"),
        &abi::encode(&[
            Value::address(&client),
            num(0),
            Value::address(&OWNER),
            Value::address(&GUARDIAN),
        ]),
    );
    let config = route_config(&p.a.messenger, &states);
    ok(&p
        .b
        .call(OWNER, ANNOUNCE_ROUTE, &[num(CHAIN_A), config.clone()]));
    p.advance(2 * DAY);
    ok(&p.b.call(OWNER, APPLY_ROUTE, &[num(CHAIN_A), config]));

    let s = p.app_message(At::A, b"certified");
    let m = p.a.send(ALICE, &s);
    let height = p.a.seal();
    let trie = p.a.trie(height);
    let sent = slot(&m.id(), 0);
    let key = [b"slot/", &p.a.messenger[..], &sent[..]].concat();
    let proof = abi::encode(&[
        Value::Word(word(1)),
        Value::Bytes(trie.prove(&key).encode()),
    ]);
    let data = m.relay("deliver", height, &proof);
    reverted(
        &p.relay(At::B, &data),
        "UnknownHeight(uint64)",
        &[num(height)],
    );
    let submit = |root: [u8; 32], signer: &orange_bls::SecretKey| {
        let proposal = Proposal {
            height: height + 2,
            anchor_height: height,
            anchor_root: root,
            ..Proposal::default()
        }
        .hash_preimage(&keccak256)
        .to_vec();
        let message =
            orange_bls::certificate::message_v2(CHAIN_A, 0, height + 2, &keccak256(&proposal));
        let signature = orange_bls::evm::encode_g1(signer.sign(&message).point());
        abi::call(
            "submit(bytes,bytes)",
            &[Value::Bytes(proposal), Value::Bytes(signature.to_vec())],
        )
    };
    // A root that somebody else signed stays out, and the message with it.
    let forger = orange_bls::SecretKey::generate(&[0x66; 32], b"").unwrap();
    let o = p.b.eth.call(BOB, client, &submit(trie.root(), &forger));
    reverted(&o, "InvalidCertificate()", &[]);
    ok(&p.b.eth.call(BOB, client, &submit(trie.root(), &sk)));
    ok(&p.relay(At::B, &data));
    assert_eq!(p.b.app_get("messages()", &[]), word(1));
}
