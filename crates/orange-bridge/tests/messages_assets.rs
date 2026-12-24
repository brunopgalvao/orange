//! `AssetVault` on revm behind two messengers (spec 26 §6): the native
//! currency and tokens lock, mint, burn and release; a lost message gives
//! back exactly what it carried; limits hold each way and refill; a refund
//! that does not fit is queued and falls due over 30 days whatever the owner
//! or guardian does, stops when its proof loses its trust, and is never paid
//! twice; what cannot be received is owed; and forged states draw no more
//! than the limits of their own route. A randomized run checks after every
//! step that what is locked is what is minted, in flight or still to be
//! refunded, and that no message is both delivered and refunded.

mod support;

use orange_bridge::abi::{self, Value};
use orange_fuzz::Rng;
use support::eth::{Outcome, init_code, word, word_u64};
use support::messages::*;

const LIMIT: u128 = 1_000_000;
const RICH: u128 = 1 << 80;

fn id_of(m: &Message) -> Value {
    Value::Word(m.id())
}

fn over_limit(o: &Outcome, asset: &[u8; 20], available: u128, retry_at: u64) {
    reverted(
        o,
        "OverLimit(address,uint256,uint64)",
        &[Value::address(asset), Value::uint(available), num(retry_at)],
    );
}

/// Two messengers that carry A's native currency, with Alice rich there.
fn native_pair(kind: Kind) -> (Pair, [u8; 20]) {
    let mut p = Pair::new(kind, true);
    let (here, there) = p.list(&Listing::new(CHAIN_A, NATIVE, LIMIT));
    assert_eq!(here, NATIVE);
    p.a.eth.fund(ALICE, RICH);
    (p, there)
}

#[test]
fn assets_cross_and_come_back_and_lost_ones_are_returned_exactly() {
    let mut p = Pair::new(Kind::Orange(0), true);
    let token = p.a.deploy_token();
    p.a.eth.fund(ALICE, RICH);
    p.a.stock(token, ALICE, RICH);
    for home in [NATIVE, token] {
        let (here, there) = p.list(&Listing::new(CHAIN_A, home, LIMIT));
        assert_eq!(here, home);
        assert_ne!(there, home);
        let of_home = [num(CHAIN_A), Value::address(&home)];
        let vault = p.b.vault;
        assert_eq!(
            p.b.get(vault, "wrappedOf(uint64,address)", &of_home),
            addr_word(&there)
        );
        assert_eq!(p.b.get(there, "decimals()", &[]), word(6));
        assert_eq!(p.b.get(there, "origin()", &[]), addr_word(&home));

        // To an account without code, as a plain transfer.
        let s = p.transfer(At::A, home, BOB, 700);
        let m = p.a.send(ALICE, &s);
        assert_eq!((m.asset_chain, m.asset, m.amount), (CHAIN_A, home, 700));
        assert_eq!(p.a.balance(home, ALICE), RICH - 700);
        assert_eq!(p.a.balance(home, p.a.vault), 700);
        ok(&p.deliver(&m));
        assert_eq!(p.b.balance(there, BOB), 700);
        // With a message, to the app, which finds the token already there.
        let mut s = p.transfer(At::A, home, p.b.app, 300);
        s.payload = b"for you".to_vec();
        let m = p.a.send(ALICE, &s);
        ok(&p.deliver(&m));
        assert_eq!(p.b.balance(there, p.b.app), 300);
        assert_eq!(p.b.app_get("lastToken()", &[]), addr_word(&there));
        assert_eq!(p.b.app_get("lastAmount()", &[]), word(300));
        assert_eq!(p.b.app_get("lastValue()", &[]), word(0));
        assert_eq!(p.a.asset(home).exposure, 1_000);
        assert_eq!(p.b.asset(there).exposure, 1_000);

        // Back: burned there, released here, to the app with the message.
        let mut s = p.transfer(At::B, there, p.a.app, 200);
        s.payload = b"back".to_vec();
        let m = p.b.send(BOB, &s);
        assert_eq!((m.asset_chain, m.asset, m.amount), (CHAIN_A, home, 200));
        assert_eq!(p.b.balance(there, BOB), 500);
        ok(&p.deliver(&m));
        assert_eq!(p.a.balance(home, p.a.app), 200);
        assert_eq!(p.a.app_get("lastToken()", &[]), addr_word(&home));
        let value = if home == NATIVE { 200 } else { 0 };
        assert_eq!(p.a.app_get("lastValue()", &[]), word(value));
        let s = p.transfer(At::B, there, BOB, 100);
        let m = p.b.send(BOB, &s);
        ok(&p.deliver(&m));
        assert_eq!(p.a.balance(home, BOB), 100);
        assert_eq!(p.a.asset(home).exposure, 700);
        assert_eq!(p.b.asset(there).exposure, 700);

        // X1.T2: nobody relays, and exactly what was sent comes back, whether
        // it was locked or burned.
        let before = p.a.balance(home, ALICE);
        let s = p.transfer(At::A, home, BOB, 12_345);
        let m = p.a.send(ALICE, &s);
        assert_eq!(p.a.balance(home, ALICE), before - 12_345);
        let o = p.expire(&m);
        ok(&o);
        assert!(logged(&o, "RefundPaid(bytes32,address,uint256,uint256)"));
        assert!(!logged(&o, "RefundQueued(bytes32,uint256,uint64)"));
        assert_eq!(p.a.balance(home, ALICE), before);
        assert_eq!(p.a.refund(&m).amount, 0);
        reverted(&p.a.pay_refund(&m), "NoRefund(bytes32)", &[id_of(&m)]);
        let s = p.transfer(At::B, there, BOB, 77);
        let m = p.b.send(BOB, &s);
        assert_eq!(p.b.balance(there, BOB), 323);
        ok(&p.expire(&m));
        assert_eq!(p.b.balance(there, BOB), 400);
        assert_eq!(p.a.asset(home).exposure, 700);
        assert_eq!(p.b.asset(there).exposure, 700);
    }
}

#[test]
fn a_message_that_carries_value_is_checked_like_any_other() {
    let (mut p, there) = native_pair(Kind::Orange(0));
    let s = p.transfer(At::A, NATIVE, p.b.app, 500);
    let m = p.a.send(ALICE, &s);
    let height = p.seal(At::A);
    let proof = p.prove(At::A, height, &slot(&m.id(), 0));
    for alter in [
        (|m| m.amount = 5_000) as fn(&mut Message),
        |m| m.asset = BOB,
        |m| m.asset_chain = CHAIN_B,
        |m| m.recipient = BOB,
    ] {
        let mut forged = m.clone();
        alter(&mut forged);
        let data = forged.relay("deliver", height, &proof);
        reverted(&p.relay(At::B, &data), "BadProof()", &[]);
    }
    // A recipient that refuses undoes the mint, and gets it once it accepts.
    p.b.app_mode(1);
    assert!(!p.deliver(&m).success);
    assert_eq!(p.b.balance(there, p.b.app), 0);
    p.b.app_mode(0);
    ok(&p.deliver(&m));
    reverted(&p.deliver(&m), "AlreadyDelivered(bytes32)", &[id_of(&m)]);
    assert_eq!(p.b.balance(there, p.b.app), 500);
    reverted(&p.expire(&m), "AlreadyDelivered(bytes32)", &[id_of(&m)]);

    // What the message says is what goes with the call.
    let s = p.transfer(At::A, NATIVE, BOB, 500);
    let messenger = p.a.messenger;
    for wei in [0, 499, 501] {
        let o = p.a.eth.call_value(ALICE, messenger, wei, &s.calldata());
        reverted(&o, "WrongValue(uint256)", &[num(500)]);
    }
    let preview = p.a.eth.view(BOB, messenger, &s.preview(&ALICE));
    let m = p.a.send(ALICE, &s);
    assert_eq!(preview.output[..32], m.id());
    // The sender must have what it sends, and must have approved a token.
    let s = p.transfer(At::B, there, BOB, 1);
    let o = p.b.try_send(BOB, &s);
    reverted(&o, "InsufficientBalance()", &[]);
    // Native currency to an account that refuses it is not delivered.
    let s = p.transfer(At::B, there, p.a.app, 500);
    let m = p.b.app_send(&s);
    p.a.app_mode(1);
    assert!(!p.deliver(&m).success);
    assert_eq!(p.a.asset(NATIVE).exposure, 1_000);
}

#[test]
#[allow(clippy::too_many_lines)]
fn limits_hold_each_way_and_refill() {
    let mut p = Pair::new(Kind::Mock, true);
    p.a.eth.fund(ALICE, RICH);
    p.b.eth.fund(p.b.messenger, 0);
    // Not listed: nothing goes, and nothing comes.
    let mut s = p.transfer(At::A, NATIVE, BOB, 1);
    let refused = |o: &Outcome, asset: &[u8; 20], max: u128| {
        reverted(
            o,
            "NotRefundable(address,uint256)",
            &[Value::address(asset), Value::uint(max)],
        );
    };
    refused(&p.a.try_send(ALICE, &s), &NATIVE, 0);

    let listing = Listing {
        outgoing: 1_000,
        incoming: 600,
        max_exposure: 1_500,
        window: 3_600,
        ..Listing::new(CHAIN_A, NATIVE, 0)
    };
    let (_, there) = p.list(&listing);
    s.deadline = p.a.now() + 10 * DAY;
    // More than could be refunded at once.
    s.amount = 601;
    refused(&p.a.try_send(ALICE, &s), &NATIVE, 600);
    let messenger = p.a.messenger;
    refused(
        &p.a.eth.view(BOB, messenger, &s.preview(&ALICE)),
        &NATIVE,
        600,
    );
    // Out: 1 000 in an hour, and evenly more as time passes.
    s.amount = 600;
    let first = p.a.send(ALICE, &s);
    let now = p.a.now();
    over_limit(&p.a.try_send(ALICE, &s), &NATIVE, 400, now + 720);
    over_limit(
        &p.a.eth.view(BOB, messenger, &s.preview(&ALICE)),
        &NATIVE,
        400,
        now + 720,
    );
    p.advance(719);
    over_limit(&p.a.try_send(ALICE, &s), &NATIVE, 599, now + 720);
    p.advance(1);
    let second = p.a.send(ALICE, &s);
    // No more than the exposure, however long one waits.
    p.advance(DAY);
    over_limit(&p.a.try_send(ALICE, &s), &NATIVE, 300, 0);
    s.amount = 300;
    let third = p.a.send(ALICE, &s);
    let limits = [num(CHAIN_B), Value::address(&NATIVE)];
    let vault = p.a.vault;
    let out = p.a.get(vault, "available(uint64,address)", &limits);
    assert_eq!((amount_at(&out, 0), amount_at(&out, 1)), (700, 600));

    // In: 600 in an hour; a delivery that does not fit is tried again.
    ok(&p.deliver(&first));
    let now = p.b.now();
    over_limit(&p.deliver(&second), &there, 0, now + 3_600);
    p.advance(1_800);
    over_limit(&p.deliver(&second), &there, 300, now + 3_600);
    ok(&p.deliver(&third));
    p.advance(3_600);
    // The other side's exposure bounds what is minted.
    ok(&p.b.lower(there, 1_000, 600, 1_000));
    over_limit(&p.deliver(&second), &there, 100, 0);
    // What goes back makes room again.
    let back = p.transfer(At::B, there, BOB, 500);
    let back = p.b.send(BOB, &back);
    ok(&p.deliver(&second));
    ok(&p.deliver(&back));
    assert_eq!(p.a.balance(NATIVE, BOB), 500);
    assert_eq!(p.a.asset(NATIVE).exposure, 1_000);
    assert_eq!(p.b.asset(there).exposure, 1_000);

    // Lowering keeps what is used: lowered to less than that, nothing fits
    // until it has refilled.
    let s = p.transfer(At::B, there, BOB, 100);
    ok(&p.b.lower(there, 100, 600, 1_000));
    let now = p.b.now();
    let o = p.b.try_send(BOB, &s);
    assert_eq!(
        o.output[..4],
        abi::selector("OverLimit(address,uint256,uint64)")
    );
    let retry = word_u64(&o.output[68..100]);
    assert!(retry > now + 3_600, "{retry} {now}");
    p.advance(retry - now - 1);
    let mut s = s;
    s.deadline = p.b.now() + 3_600;
    over_limit(&p.b.try_send(BOB, &s), &there, 99, retry);
    p.advance(1);
    ok(&p.b.try_send(BOB, &s));

    // An asset of the other chain that is not listed is not this chain's
    // native currency, though both lack an address here.
    let mut forged = first.clone();
    forged.src = CHAIN_B;
    forged.src_messenger = p.b.messenger;
    forged.dst = CHAIN_A;
    forged.dst_messenger = p.a.messenger;
    forged.asset_chain = CHAIN_B;
    forged.asset = NATIVE;
    forged.amount = 100;
    forged.deadline = p.a.now() + 100;
    let o = forge(&mut p, &forged);
    over_limit(&o, &NATIVE, 0, 0);
    forged.asset_chain = 3_003;
    let o = forge(&mut p, &forged);
    over_limit(&o, &NATIVE, 0, 0);
}

/// Delivers `m` on its destination as if the mock's chain had sent it.
fn forge(p: &mut Pair, m: &Message) -> Outcome {
    let at = p.side_of(m.dst);
    let side = p.side(at);
    let data = abi::call(
        "set(uint64,address,bytes32,bytes32)",
        &[
            num(1_000_000),
            Value::address(&m.src_messenger),
            Value::Word(slot(&m.id(), 0)),
            Value::Word(word(1)),
        ],
    );
    ok(&side.eth.call(RELAYER, side.verifier, &data));
    let proof = [b"mock", &word(1)[..]].concat();
    p.relay(at, &m.relay("deliver", 1_000_000, &proof))
}

#[test]
fn a_refund_falls_due_within_thirty_days_whatever_the_owner_does() {
    let (mut p, _) = native_pair(Kind::Orange(0));
    let amount = 900_000;
    let s = p.transfer(At::A, NATIVE, BOB, amount);
    let m = p.a.send(ALICE, &s);
    let before = p.a.balance(NATIVE, ALICE);
    // Everything the owner and the guardian can do, but for the verifier.
    ok(&p.a.lower(NATIVE, 0, 0, 0));
    ok(&p.a.call(OWNER, "closeRoute(uint64)", &[num(CHAIN_B)]));
    let o = p.expire(&m);
    ok(&o);
    assert!(logged(&o, "RefundQueued(bytes32,uint256,uint64)"));
    ok(&p.a.call(GUARDIAN, "pause(uint64)", &[num(CHAIN_B)]));
    let start = p.a.now();
    let refund = p.a.refund(&m);
    assert_eq!(
        (
            refund.to,
            refund.asset,
            refund.amount,
            refund.paid,
            refund.proven_at,
            refund.version
        ),
        (ALICE, NATIVE, amount, 0, start, 1)
    );
    let nothing = |o: &Outcome| reverted(o, "NothingDue(bytes32)", &[id_of(&m)]);
    nothing(&p.a.pay_refund(&m));
    // Never more than has vested, at whatever moments it is asked for.
    let mut elapsed = 0;
    for wait in [60, 3_600, 5 * DAY, 7, 9 * DAY, 10 * DAY] {
        p.advance(wait);
        elapsed += wait;
        ok(&p.a.pay_refund(&m));
        let vested = amount * u128::from(elapsed) / u128::from(30 * DAY);
        assert_eq!(p.a.refund(&m).paid, vested);
        assert_eq!(p.a.balance(NATIVE, ALICE), before + vested);
        nothing(&p.a.pay_refund(&m));
    }
    p.advance(30 * DAY - elapsed);
    ok(&p.a.pay_refund(&m));
    assert_eq!(p.a.balance(NATIVE, ALICE), before + amount);
    assert_eq!(p.a.asset(NATIVE).exposure, 0);
    p.advance(DAY);
    nothing(&p.a.pay_refund(&m));
}

#[test]
fn a_queued_refund_is_paid_as_the_window_refills() {
    let (mut p, there) = native_pair(Kind::Orange(0));
    // Two refunds of the whole window: one is paid, one waits.
    let s = p.transfer(At::A, NATIVE, BOB, LIMIT);
    let first = p.a.send(ALICE, &s);
    p.advance(DAY);
    let mut s = p.transfer(At::A, NATIVE, BOB, LIMIT);
    s.callback_gas = 100_000;
    let second = p.a.send(ALICE, &s);
    let before = p.a.balance(NATIVE, ALICE);
    ok(&p.expire(&second));
    ok(&p.expire(&first));
    assert_eq!(p.a.balance(NATIVE, ALICE), before + LIMIT);
    assert_eq!(p.a.refund(&first).amount, LIMIT);
    // Half a day refills half; paid from the window, it uses it up.
    p.advance(DAY / 2);
    ok(&p.a.pay_refund(&first));
    assert_eq!(p.a.refund(&first).paid, LIMIT / 2);
    let limits = [num(CHAIN_B), Value::address(&NATIVE)];
    let vault = p.a.vault;
    let out = p.a.get(vault, "available(uint64,address)", &limits);
    assert_eq!(amount_at(&out, 1), 0);
    p.advance(DAY);
    ok(&p.a.pay_refund(&first));
    assert_eq!(p.a.balance(NATIVE, ALICE), before + 2 * LIMIT);
    // What was paid was no more than the rest, so half the window is left.
    let out = p.a.get(vault, "available(uint64,address)", &limits);
    assert_eq!(amount_at(&out, 1), LIMIT / 2);
    assert_eq!(p.a.asset(NATIVE).exposure, 0);

    // The larger of the two each time: what has vested, 30 000 a day here,
    // when that is more, and the window, 45 000 a day, when it is.
    p.advance(DAY);
    let s = p.transfer(At::A, NATIVE, BOB, 900_000);
    let m = p.a.send(ALICE, &s);
    ok(&p.a.lower(NATIVE, LIMIT, 45_000, LIMIT));
    ok(&p.expire(&m));
    for (wait, paid) in [(10 * DAY, 300_000), (DAY, 345_000), (DAY, 390_000)] {
        p.advance(wait);
        ok(&p.a.pay_refund(&m));
        assert_eq!(p.a.refund(&m).paid, paid);
    }
    p.advance(30 * DAY);
    ok(&p.a.pay_refund(&m));
    p.list(&Listing::new(CHAIN_A, NATIVE, LIMIT));
    p.advance(DAY);

    // A wrapped asset is minted again even past what may be minted, so a
    // full cap traps no refund.
    let s = p.transfer(At::A, NATIVE, BOB, LIMIT);
    let m = p.a.send(ALICE, &s);
    ok(&p.deliver(&m));
    let s = p.transfer(At::B, there, BOB, LIMIT);
    let back = p.b.send(BOB, &s);
    ok(&p.b.lower(there, 0, LIMIT, 0));
    p.advance(DAY);
    ok(&p.expire(&back));
    assert_eq!(p.b.balance(there, BOB), LIMIT);
    assert_eq!(p.b.asset(there).exposure, LIMIT);
}

/// Has A's verifier revoke B's state at `height`.
fn revoke(p: &mut Pair, height: u64) {
    let data = abi::call("revokeRoot(uint64)", &[num(height)]);
    ok(&p.a.eth.call(GUARDIAN, p.a.verifier, &data));
}

#[test]
fn a_refund_whose_proof_is_revoked_waits_for_another_and_is_paid_once() {
    let (mut p, _) = native_pair(Kind::Orange(0));
    let amount = 300_000;
    let mut s = p.transfer(At::A, NATIVE, BOB, amount);
    s.callback_gas = 100_000;
    let m = p.a.send(ALICE, &s);
    let before = p.a.balance(NATIVE, ALICE);
    ok(&p.a.lower(NATIVE, 0, 0, 0));
    ok(&p.expire(&m));
    let start = p.a.now();
    let status = p.a.status(&m.id());
    // With its proof in force, the timeout is not proven again.
    let again = |p: &mut Pair| p.time_out(&m);
    let done = [id_of(&m), num(3)];
    reverted(&again(&mut p), "WrongStatus(bytes32,uint8)", &done);
    p.advance(10 * DAY);
    ok(&p.a.pay_refund(&m));
    assert_eq!(p.a.refund(&m).paid, amount / 3);
    // Revoked half-way: payment stops, whatever has vested.
    let height = p.a.refund(&m).height;
    revoke(&mut p, height);
    p.advance(5 * DAY);
    reverted(&p.a.pay_refund(&m), "RefundUnproven(bytes32)", &[id_of(&m)]);
    // The revoked state does not prove it again; another does, with the time
    // and what was paid kept, and no second end of the message.
    let data = p.timeout(&m, height);
    reverted(&p.relay(At::A, &data), "Revoked(uint64)", &[num(height)]);
    let o = again(&mut p);
    ok(&o);
    assert!(logged(&o, "RefundProvenAgain(bytes32,uint64)"));
    assert!(!logged(
        &o,
        "MessageTimedOut(bytes32,address,address,uint256)"
    ));
    let refund = p.a.refund(&m);
    assert_eq!((refund.paid, refund.proven_at), (amount / 3, start));
    assert!(refund.height > height);
    assert_eq!(p.a.status(&m.id()), status);
    reverted(&again(&mut p), "WrongStatus(bytes32,uint8)", &done);
    ok(&p.a.pay_refund(&m));
    assert_eq!(p.a.balance(NATIVE, ALICE), before + amount / 2);
    // Revoking state after state holds nothing past the 30 days.
    for _ in 0..7 {
        let height = p.a.refund(&m).height;
        revoke(&mut p, height);
        p.advance(2 * DAY);
        ok(&again(&mut p));
    }
    p.advance(DAY);
    ok(&p.a.pay_refund(&m));
    assert_eq!(p.a.balance(NATIVE, ALICE), before + amount);
    // Paid in full, it needs no proof and takes none.
    p.advance(30 * DAY);
    let height = p.a.refund(&m).height;
    revoke(&mut p, height);
    reverted(&again(&mut p), "WrongStatus(bytes32,uint8)", &done);
    assert_eq!(p.a.asset(NATIVE).exposure, 0);
}

#[test]
fn a_suspended_verifier_stops_its_refunds_and_a_new_one_proves_them_again() {
    let to = [num(CHAIN_B)];
    let suspend = "suspendVerifier(uint64)";
    // The owner does nothing: after 14 days all of it goes on.
    let (mut p, _) = native_pair(Kind::Mock);
    let s = p.transfer(At::A, NATIVE, BOB, 300_000);
    let m = p.a.send(ALICE, &s);
    let before = p.a.balance(NATIVE, ALICE);
    ok(&p.a.lower(NATIVE, 0, 0, 0));
    ok(&p.expire(&m));
    ok(&p.a.call(GUARDIAN, suspend, &to));
    let until = p.a.now() + 14 * DAY;
    p.advance(14 * DAY - 1);
    let suspended = [num(CHAIN_B), num(until)];
    let error = "VerifierSuspended(uint64,uint64)";
    reverted(&p.a.pay_refund(&m), error, &suspended);
    p.advance(1);
    ok(&p.a.pay_refund(&m));
    assert_eq!(p.a.balance(NATIVE, ALICE), before + 140_000);

    // The owner replaces it meanwhile: what the suspect proved needs the
    // proof of the new one, and what was paid stays paid.
    let config = p.config(At::A);
    let renew = |p: &mut Pair, config: &Value| {
        ok(&p
            .a
            .call(OWNER, ANNOUNCE_ROUTE, &[num(CHAIN_B), config.clone()]));
        p.advance(2 * DAY);
        ok(&p
            .a
            .call(OWNER, APPLY_ROUTE, &[num(CHAIN_B), config.clone()]));
    };
    renew(&mut p, &config);
    // The refund is of the first version, whose verifier is still trusted.
    ok(&p.a.pay_refund(&m));
    assert_eq!(p.a.refund(&m).paid, 160_000);
    let old = p.a.verifier;
    // A verifier that does not say whether it revoked the state does not
    // vouch for it.
    let silent = |p: &mut Pair, value: u64| {
        let data = abi::call("setSilent(bool)", &[num(value)]);
        ok(&p.a.eth.call(BOB, old, &data));
    };
    p.advance(DAY);
    silent(&mut p, 1);
    let unproven = [id_of(&m)];
    reverted(&p.a.pay_refund(&m), "RefundUnproven(bytes32)", &unproven);
    ok(&p.time_out(&m));
    silent(&mut p, 0);
    assert_eq!(p.a.refund(&m).version, 2);
    ok(&p.a.call(GUARDIAN, suspend, &to));
    let (_, verifier) = deploy_verifier(&mut p.a.eth, BOB, CHAIN_B, Kind::Mock);
    p.a.verifier = verifier;
    let config = p.config(At::A);
    renew(&mut p, &config);
    reverted(&p.a.pay_refund(&m), "RefundUnproven(bytes32)", &unproven);
    ok(&p.time_out(&m));
    assert_eq!(p.a.refund(&m).version, 3);
    ok(&p.a.pay_refund(&m));
    assert_eq!(p.a.refund(&m).paid, 190_000);
    p.advance(11 * DAY);
    ok(&p.a.pay_refund(&m));
    assert_eq!(p.a.balance(NATIVE, ALICE), before + 300_000);
}

/// A verifier under suspicion is the contract, not the route version that
/// names it: a version that only changed the settings leaves nothing it
/// proved before out of the suspension, nor out of its replacement.
#[test]
fn a_suspicion_covers_what_the_verifier_proved_under_earlier_versions() {
    let to = [num(CHAIN_B)];
    let renew = |p: &mut Pair| {
        let config = p.config(At::A);
        ok(&p
            .a
            .call(OWNER, ANNOUNCE_ROUTE, &[num(CHAIN_B), config.clone()]));
        p.advance(2 * DAY);
        ok(&p.a.call(OWNER, APPLY_ROUTE, &[num(CHAIN_B), config]));
    };
    // The settings change before the suspension, or during it.
    for before in [true, false] {
        let (mut p, _) = native_pair(Kind::Mock);
        let s = p.transfer(At::A, NATIVE, BOB, 300_000);
        let m = p.a.send(ALICE, &s);
        let balance = p.a.balance(NATIVE, ALICE);
        ok(&p.a.lower(NATIVE, 0, 0, 0));
        ok(&p.expire(&m));
        if before {
            renew(&mut p);
        }
        ok(&p.a.call(GUARDIAN, "suspendVerifier(uint64)", &to));
        let until = p.a.now() + 14 * DAY;
        if !before {
            renew(&mut p);
        }
        p.advance(DAY);
        reverted(
            &p.a.pay_refund(&m),
            "VerifierSuspended(uint64,uint64)",
            &[num(CHAIN_B), num(until)],
        );
        // Replaced, and even named again later: what it proved while it was
        // suspected stays without a proof.
        let suspect = p.a.verifier;
        p.a.verifier = deploy_verifier(&mut p.a.eth, BOB, CHAIN_B, Kind::Mock).1;
        renew(&mut p);
        let unproven = [id_of(&m)];
        reverted(&p.a.pay_refund(&m), "RefundUnproven(bytes32)", &unproven);
        p.a.verifier = suspect;
        renew(&mut p);
        reverted(&p.a.pay_refund(&m), "RefundUnproven(bytes32)", &unproven);
        assert_eq!(p.a.balance(NATIVE, ALICE), balance);
        // The verifier the owner took back proves it anew.
        ok(&p.time_out(&m));
        assert_eq!(p.a.refund(&m).version, 4);
        p.advance(30 * DAY);
        ok(&p.a.pay_refund(&m));
        assert_eq!(p.a.balance(NATIVE, ALICE), balance + 300_000);
    }
}

/// A verifier replaced without suspicion goes on vouching for what it
/// proved, whatever is suspected of the one that followed it.
#[test]
fn a_replaced_verifier_nobody_suspected_still_vouches_for_its_refunds() {
    let (mut p, _) = native_pair(Kind::Mock);
    let s = p.transfer(At::A, NATIVE, BOB, 300_000);
    let m = p.a.send(ALICE, &s);
    let before = p.a.balance(NATIVE, ALICE);
    ok(&p.a.lower(NATIVE, 0, 0, 0));
    ok(&p.expire(&m));
    p.a.verifier = deploy_verifier(&mut p.a.eth, BOB, CHAIN_B, Kind::Mock).1;
    let config = p.config(At::A);
    ok(&p
        .a
        .call(OWNER, ANNOUNCE_ROUTE, &[num(CHAIN_B), config.clone()]));
    p.advance(2 * DAY);
    ok(&p.a.call(OWNER, APPLY_ROUTE, &[num(CHAIN_B), config]));
    ok(&p.a.pay_refund(&m));
    assert_eq!(p.a.balance(NATIVE, ALICE), before + 20_000);
    let to = [num(CHAIN_B)];
    ok(&p.a.call(GUARDIAN, "suspendVerifier(uint64)", &to));
    p.advance(DAY);
    ok(&p.a.pay_refund(&m));
    assert_eq!(p.a.balance(NATIVE, ALICE), before + 30_000);
}

/// At the least gas that a delivery succeeds with, the app still gets
/// all that was asked for it, the value transfer paid for.
#[test]
fn no_relayer_can_starve_a_recipient_at_the_edge_of_the_gas() {
    let (mut p, there) = native_pair(Kind::Mock);
    let s = p.transfer(At::A, NATIVE, BOB, 1_000);
    let m = p.a.send(ALICE, &s);
    ok(&p.deliver(&m));
    // From here on the app's slots hold something, and cost the same to write.
    let warm = p.app_message(At::B, b"x");
    let warm = p.b.send(BOB, &warm);
    ok(&p.deliver(&warm));
    let mut least = 0;
    for dst_gas in [200_000, 1_000_000] {
        let mut s = p.transfer(At::B, there, p.a.app, 5);
        s.dst_gas = dst_gas;
        let m = p.b.send(BOB, &s);
        let height = p.seal(At::B);
        let data = p.delivery(&m, height);
        let messenger = p.a.messenger;
        let mut gas = u64::from(dst_gas);
        while !p.a.eth.call_gas(RELAYER, messenger, &data, gas).success {
            gas += 250;
        }
        assert!(gas > u64::from(dst_gas) + 100_000, "{gas}");
        let got = word_u64(&p.a.app_get("lastGas()", &[]));
        // With the 2 300 that go with any value, less what the entry takes.
        assert!(got > u64::from(dst_gas) + 1_000, "{got} of {dst_gas}");
        assert!(gas > least);
        least = gas;
    }
}

#[test]
fn a_refund_that_cannot_be_received_is_owed() {
    let mut p = Pair::new(Kind::Mock, true);
    let token = p.a.deploy_token();
    let app = p.a.app;
    p.a.eth.fund(app, RICH);
    p.a.stock(token, app, RICH);
    let claim = |asset: &[u8; 20], to: &[u8; 20]| {
        abi::call(
            "claimTo(address,address)",
            &[Value::address(asset), Value::address(to)],
        )
    };
    let failing = |p: &mut Pair, value: u64| {
        let data = abi::call("setFailing(bool)", &[num(value)]);
        ok(&p.a.eth.call(BOB, token, &data));
    };
    let messenger = p.a.messenger;
    for asset in [NATIVE, token] {
        p.list(&Listing::new(CHAIN_A, asset, LIMIT));
        let mut s = p.transfer(At::A, asset, BOB, 500);
        s.callback_gas = 200_000;
        let m = p.a.app_send(&s);
        // The app refuses, or burns all it is given; the token fails.
        p.a.app_mode(if asset == NATIVE { 4 } else { 1 });
        failing(&mut p, 1);
        let o = p.expire(&m);
        ok(&o);
        assert!(logged(&o, "RefundOwed(address,address,uint256)"));
        assert!(logged(&o, "CallbackFailed(bytes32)"));
        assert_eq!(p.a.status(&m.id()).0, 3);
        assert_eq!(p.a.owed(asset, app), 500);
        // It is no longer the route's, and still in the vault.
        assert_eq!(p.a.asset(asset).exposure, 0);
        assert_eq!(p.a.balance(asset, p.a.vault), 500);
        p.a.app_mode(0);
        // Only the account owed can claim, to anybody but nobody.
        let o = p.a.eth.call(BOB, messenger, &claim(&asset, &BOB));
        reverted(&o, "NothingOwed()", &[]);
        let o = p.a.app_execute(messenger, 0, &claim(&asset, &[0; 20]));
        reverted(&o, "ZeroAddress()", &[]);
        if asset == token {
            let o = p.a.app_execute(messenger, 0, &claim(&asset, &BOB));
            reverted(&o, "TransferFailed(address)", &[Value::address(&asset)]);
            assert_eq!(p.a.owed(asset, app), 500);
        }
        failing(&mut p, 0);
        ok(&p.a.app_execute(messenger, 0, &claim(&asset, &BOB)));
        assert_eq!(p.a.balance(asset, BOB), 500);
        let o = p.a.app_execute(messenger, 0, &claim(&asset, &BOB));
        reverted(&o, "NothingOwed()", &[]);
        assert_eq!(p.a.balance(asset, p.a.vault), 0);

        // A relayer cannot make a refund fail by leaving it too little gas.
        let s = p.transfer(At::A, asset, BOB, 500);
        let m = p.a.app_send(&s);
        let left = m.deadline - p.b.now();
        p.advance(left);
        p.poke(At::B);
        let height = p.seal(At::B);
        let data = p.timeout(&m, height);
        let before = p.a.balance(asset, app);
        let mut told = false;
        for gas in (60_000..400_000).step_by(5_000) {
            let o = p.a.eth.call_gas(RELAYER, messenger, &data, gas);
            if o.success {
                break;
            }
            let error = abi::call("InsufficientGas(uint32)", &[num(150_000)]);
            told |= o.output == error;
        }
        assert!(told, "never told how much gas it takes");
        assert_eq!(p.a.balance(asset, app), before + 500);
        assert_eq!(p.a.owed(asset, app), 0);
    }
}

#[test]
fn tokens_that_do_not_move_what_they_say_are_refused_and_none_re_enters() {
    let mut p = Pair::new(Kind::Mock, true);
    let token = p.a.deploy_token();
    p.a.stock(token, ALICE, RICH);
    p.a.eth.fund(p.a.app, RICH);
    p.list(&Listing::new(CHAIN_A, token, LIMIT));
    let s = p.transfer(At::A, token, BOB, 10_000);
    let failed = |o: &Outcome| {
        reverted(o, "TransferFailed(address)", &[Value::address(&token)]);
    };
    let set = |p: &mut Pair, call: &str, args: &[Value]| {
        ok(&p.a.eth.call(BOB, token, &abi::call(call, args)));
    };
    set(&mut p, "setFee(uint256)", &[num(100)]);
    failed(&p.a.try_send(ALICE, &s));
    set(&mut p, "setFee(uint256)", &[num(0)]);
    set(&mut p, "setFailing(bool)", &[num(1)]);
    failed(&p.a.try_send(ALICE, &s));
    set(&mut p, "setFailing(bool)", &[num(0)]);
    // A sender that approved nothing.
    p.a.stock(token, BOB, 0);
    failed(&p.a.try_send(BOB, &s));
    // From inside `transferFrom`, neither the messenger nor the vault.
    let (messenger, vault) = (p.a.messenger, p.a.vault);
    let reentered = |out: &[u8], error: &str| {
        assert_eq!(out[64..68], abi::selector(error));
    };
    let hook = |target: &[u8; 20], data: Vec<u8>| [Value::address(target), Value::Bytes(data)];
    let poke = abi::call("poke()", &[]);
    set(&mut p, "setHook(address,bytes)", &hook(&messenger, poke));
    p.a.send(ALICE, &s);
    let out = p.a.get(token, "hookResult()", &[]);
    reentered(&out, "Reentered()");
    let take = abi::call(
        "take(uint64,address,address,uint256)",
        &[
            num(CHAIN_B),
            Value::address(&ALICE),
            Value::address(&token),
            num(1),
        ],
    );
    set(&mut p, "setHook(address,bytes)", &hook(&vault, take));
    p.a.send(ALICE, &s);
    let out = p.a.get(token, "hookResult()", &[]);
    reentered(&out, "NotMessenger()");
    // From inside the refund of the native currency. A message first has the
    // app write the slots it keeps the outcome in, which the gas of a refund
    // would not pay for.
    p.list(&Listing::new(CHAIN_A, NATIVE, LIMIT));
    p.a.app_hook(messenger, &abi::call("poke()", &[]));
    let warm = p.app_message(At::B, b"x");
    let warm = p.b.send(BOB, &warm);
    ok(&p.deliver(&warm));
    let native = p.transfer(At::A, NATIVE, BOB, 500);
    let native = p.a.app_send(&native);
    let before = p.a.eth.balance(p.a.app);
    ok(&p.expire(&native));
    assert_eq!(p.a.app_get("hookCalls()", &[]), word(2));
    assert_eq!(p.a.app_get("hookSucceeded()", &[]), word(0));
    reentered(&p.a.app_get("hookResult()", &[]), "Reentered()");
    assert_eq!(p.a.eth.balance(p.a.app), before + 500);
}

#[test]
fn forged_states_draw_no_more_than_their_own_route_holds() {
    let mut p = Pair::new(Kind::Mock, true);
    p.a.eth.fund(ALICE, RICH);
    // A second route from A, to a chain nobody runs, whose verifier says
    // what one likes.
    let third = 3_003;
    let (_, liar) = deploy_verifier(&mut p.a.eth, BOB, third, Kind::Mock);
    let config = route_config(&BOB, &liar);
    ok(&p
        .a
        .call(OWNER, ANNOUNCE_ROUTE, &[num(third), config.clone()]));
    let mut listing = Listing::new(CHAIN_A, NATIVE, LIMIT);
    listing.window = 3_600;
    let vault = p.a.vault;
    ok(&p.a.eth.call(OWNER, vault, &listing.announce(third)));
    p.list(&listing);
    ok(&p.a.call(OWNER, APPLY_ROUTE, &[num(third), config]));
    ok(&p.a.eth.call(OWNER, vault, &listing.apply(third)));

    let mut s = p.transfer(At::A, NATIVE, BOB, 400_000);
    let honest = p.a.send(ALICE, &s);
    s.dst = third;
    let victim = p.a.send(ALICE, &s);
    assert_eq!(p.a.balance(NATIVE, vault), 800_000);
    let mut forged = Message {
        src: third,
        src_messenger: BOB,
        dst: CHAIN_A,
        dst_messenger: p.a.messenger,
        recipient: RELAYER,
        amount: 400_001,
        ..victim.clone()
    };
    let lie = |p: &mut Pair, m: &Message| {
        let verifier = std::mem::replace(&mut p.a.verifier, liar);
        let o = forge(p, m);
        p.a.verifier = verifier;
        o
    };
    // All that is locked for the other route is out of reach.
    over_limit(&lie(&mut p, &forged), &NATIVE, 400_000, 0);
    forged.amount = 100_000;
    ok(&lie(&mut p, &forged));
    assert_eq!(p.a.asset(NATIVE).exposure, 400_000);
    assert_eq!(p.a.asset_on(third, NATIVE).exposure, 300_000);
    // The victim's refund is no longer covered: it gets what there is.
    p.advance(3_600);
    let set = |slot: [u8; 32], value: [u8; 32]| {
        abi::call(
            "set(uint64,address,bytes32,bytes32)",
            &[
                num(5),
                Value::address(&BOB),
                Value::Word(slot),
                Value::Word(value),
            ],
        )
    };
    let clock = word(u128::from(victim.deadline));
    let received = slot(&victim.id(), 1);
    for data in [set(clock_slot(), clock), set(received, [0; 32])] {
        ok(&p.a.eth.call(BOB, liar, &data));
    }
    let proof = abi::encode(&[
        Value::Bytes([b"mock", &clock[..]].concat()),
        Value::Bytes([b"mock", &[0; 32][..]].concat()),
    ]);
    ok(&p.relay(At::A, &victim.relay("timeOut", 5, &proof)));
    let before = p.a.balance(NATIVE, ALICE);
    ok(&p.a.pay_refund(&victim));
    assert_eq!(p.a.balance(NATIVE, ALICE), before + 300_000);
    reverted(
        &p.a.pay_refund(&victim),
        "NothingDue(bytes32)",
        &[id_of(&victim)],
    );
    // The honest route is whole.
    ok(&p.expire(&honest));
    assert_eq!(p.a.balance(NATIVE, ALICE), before + 700_000);
    assert_eq!(p.a.balance(NATIVE, vault), 0);
}

#[test]
#[allow(clippy::too_many_lines)]
fn only_the_messenger_moves_assets_and_only_its_owner_sets_limits() {
    let mut p = Pair::new(Kind::Mock, true);
    let zero = Value::address(&[0; 20]);
    let id = Value::Word([1; 32]);
    let calls: [(&str, Vec<Value>); 6] = [
        (
            "take(uint64,address,address,uint256)",
            vec![num(CHAIN_B), zero.clone(), zero.clone(), num(1)],
        ),
        (
            "give(uint64,uint64,address,address,uint256)",
            vec![
                num(CHAIN_B),
                num(CHAIN_A),
                zero.clone(),
                zero.clone(),
                num(1),
            ],
        ),
        (
            "refund(bytes32,uint64,uint64,address,address,uint256,uint64,uint32)",
            vec![
                id.clone(),
                num(CHAIN_B),
                num(CHAIN_A),
                zero.clone(),
                zero.clone(),
                num(1),
                num(1),
                num(1),
            ],
        ),
        (
            "reprove(bytes32,uint64,uint32)",
            vec![id.clone(), num(1), num(1)],
        ),
        ("payRefund(bytes32)", vec![id]),
        (
            "claim(address,address,address)",
            vec![zero.clone(), zero.clone(), zero],
        ),
    ];
    for (call, args) in &calls {
        for who in [OWNER, GUARDIAN, BOB] {
            reverted(&p.a.vault_call(who, call, args), "NotMessenger()", &[]);
        }
    }

    let token = p.a.deploy_token();
    let vault = p.a.vault;
    let good = Listing::new(CHAIN_A, token, LIMIT);
    let o = p.a.eth.call(GUARDIAN, vault, &good.announce(CHAIN_B));
    reverted(&o, "NotOwner()", &[]);
    let o = p.a.eth.call(GUARDIAN, vault, &good.apply(CHAIN_B));
    reverted(&o, "NotOwner()", &[]);
    // The wrapped token of B's native currency, to try to list as A's own.
    let (wrapped, _) = p.list(&Listing::new(CHAIN_B, NATIVE, LIMIT));
    let with = |change: fn(&mut Listing)| {
        let mut l = good.clone();
        change(&mut l);
        l
    };
    let mut twice = good.clone();
    twice.home = wrapped;
    let bad = [
        (CHAIN_A, good.clone()),
        (CHAIN_B, with(|l| l.window = 3_599)),
        (CHAIN_B, with(|l| l.window = 30 * 86_400 + 1)),
        (CHAIN_B, with(|l| l.home = BOB)),
        (CHAIN_B, with(|l| l.home_chain = 3_003)),
        (CHAIN_B, twice),
    ];
    for (chain, listing) in &bad {
        let o = p.a.eth.call(OWNER, vault, &listing.announce(*chain));
        reverted(&o, "BadListing()", &[]);
    }
    let lower = p.a.lower(token, 0, 0, 0);
    reverted(&lower, "NotListed()", &[]);
    let apply = |p: &mut Pair, l: &Listing| p.a.eth.call(OWNER, vault, &l.apply(CHAIN_B));
    reverted(&apply(&mut p, &good), "NotAnnounced()", &[]);
    ok(&p.a.eth.call(OWNER, vault, &good.announce(CHAIN_B)));
    let ready = p.a.now() + 2 * DAY;
    p.advance(2 * DAY - 1);
    let more = with(|l| l.incoming += 1);
    reverted(&apply(&mut p, &more), "NotAnnounced()", &[]);
    reverted(&apply(&mut p, &good), "NotReady(uint64)", &[num(ready)]);
    p.advance(1);
    ok(&apply(&mut p, &good));
    reverted(&apply(&mut p, &good), "NotAnnounced()", &[]);

    // Lowering is at once, and only lowering.
    let o = p.a.vault_call(
        GUARDIAN,
        "lowerLimits(uint64,address,uint128,uint128,uint128)",
        &[num(CHAIN_B), Value::address(&token), num(0), num(0), num(0)],
    );
    reverted(&o, "NotOwner()", &[]);
    let max = 10 * LIMIT;
    for (out, into, most) in [(LIMIT + 1, 0, 0), (0, LIMIT + 1, 0), (0, 0, max + 1)] {
        reverted(&p.a.lower(token, out, into, most), "NotLower()", &[]);
    }
    ok(&p.a.lower(token, LIMIT - 1, LIMIT - 2, max - 3));
    let listed = p.a.asset(token);
    assert_eq!(
        (listed.out_cap, listed.in_cap, listed.max_exposure),
        (LIMIT - 1, LIMIT - 2, max - 3)
    );

    // A raise with another window keeps what is used of the limits, and the
    // wrapped token there is.
    p.b.eth.fund(ALICE, RICH);
    let s = p.transfer(At::B, NATIVE, ALICE, LIMIT);
    let m = p.b.send(ALICE, &s);
    ok(&p.deliver(&m));
    let mut raised = Listing::new(CHAIN_B, NATIVE, LIMIT);
    raised.window = 7 * 86_400;
    raised.max_exposure *= 2;
    ok(&p.a.eth.call(OWNER, vault, &raised.announce(CHAIN_B)));
    p.advance(2 * DAY);
    let s = p.transfer(At::A, wrapped, ALICE, LIMIT);
    p.a.send(ALICE, &s);
    let o = apply(&mut p, &raised);
    ok(&o);
    assert_eq!(o.output, addr_word(&wrapped));
    let limits = [num(CHAIN_B), Value::address(&wrapped)];
    let available = |p: &mut Pair| {
        let out = p.a.get(vault, "available(uint64,address)", &limits);
        amount_at(&out, 0)
    };
    assert_eq!(available(&mut p), 0);
    p.advance(7 * DAY / 2);
    assert_eq!(available(&mut p), LIMIT / 2);

    // A vault belongs to the messenger that names it.
    let args = abi::encode(&[Value::address(&p.a.messenger)]);
    let (o, _) = p.a.eth.try_deploy(BOB, &init_code("AssetVault"), &args);
    reverted(&o, "NotVault()", &[]);
}

/// `send`, `send` with native currency, `deliver` of that to an account,
/// `timeOut` paid at once, `poke`, `timeOut` that queues, and `payRefund`.
const GAS: [u64; 7] = [70_985, 107_326, 132_184, 155_034, 25_825, 211_126, 110_859];

/// Gas of the calls spec 26 §8 lists, as transactions over the orange
/// verifier with a small state.
#[test]
fn gas_is_what_the_spec_says() {
    let (mut p, _) = native_pair(Kind::Orange(0));
    let mut gas = Vec::new();
    let mut spent = |o: &Outcome| {
        ok(o);
        gas.push(o.gas);
    };
    let s = p.app_message(At::A, b"");
    p.a.send(ALICE, &s);
    let plain = p.a.try_send(ALICE, &s);
    spent(&plain);
    let s = p.transfer(At::A, NATIVE, BOB, 100);
    p.a.send(ALICE, &s);
    let valued = p.a.try_send(ALICE, &s);
    spent(&valued);
    let first = p.a.send(ALICE, &s);
    ok(&p.deliver(&first));
    let valued = sent(&valued);
    spent(&p.deliver(&valued));
    let s = p.transfer(At::A, NATIVE, BOB, LIMIT / 4);
    let (lost, queued) = (p.a.send(ALICE, &s), p.a.send(ALICE, &s));
    ok(&p.a.lower(NATIVE, 0, LIMIT / 4, 0));
    p.advance(DAY);
    spent(&p.expire(&lost));
    spent(&p.b.call(BOB, "poke()", &[]));
    spent(&p.time_out(&queued));
    p.advance(DAY);
    spent(&p.a.pay_refund(&queued));
    assert_eq!(gas, GAS);
}

/// An asset of the random run: its home and its address on each chain.
struct Listed {
    home: At,
    on: [[u8; 20]; 2],
}

struct Run {
    p: Pair,
    assets: Vec<Listed>,
    sent: Vec<Message>,
    delivered: u64,
    refunded: u64,
    queued: u64,
}

fn index(at: At) -> usize {
    usize::from(at == At::B)
}

impl Run {
    fn new(kind: Kind) -> Run {
        let mut p = Pair::new(kind, true);
        let token = p.b.deploy_token();
        for who in [ALICE, p.a.app] {
            p.a.eth.fund(who, RICH);
        }
        for who in [ALICE, p.b.app] {
            p.b.stock(token, who, RICH);
        }
        let mut assets = Vec::new();
        for (home, chain, address) in [(At::A, CHAIN_A, NATIVE), (At::B, CHAIN_B, token)] {
            let mut listing = Listing::new(chain, address, 10_000);
            listing.window = 3 * 3_600;
            listing.max_exposure = 60_000;
            let (a, b) = p.list(&listing);
            assets.push(Listed { home, on: [a, b] });
        }
        Run {
            p,
            assets,
            sent: Vec::new(),
            delivered: 0,
            refunded: 0,
            queued: 0,
        }
    }

    fn step(&mut self, rng: &mut Rng) {
        let at = *rng.pick(&[At::A, At::B]);
        let p = &mut self.p;
        match rng.below(20) {
            0..=5 => {
                let asset = rng.pick(&self.assets).on[index(at)];
                let app = p.side(at).app;
                let there = p.side(at.other()).app;
                let recipient = *rng.pick(&[ALICE, there]);
                let most = 1 + p.side(at).balance(asset, ALICE).min(10_500);
                let amount = u128::from(rng.below(u64::try_from(most).unwrap()));
                let mut s = p.transfer(at, asset, recipient, amount);
                s.deadline = p.side(at).now() + 60 + rng.below(2 * 3_600);
                s.callback_gas = *rng.pick(&[0, 100_000]);
                if amount == 0 {
                    s.payload = b"m".to_vec();
                }
                let from_app = rng.chance(1, 3) && p.side(at).balance(asset, app) >= amount;
                let messenger = p.side(at).messenger;
                let o = if from_app {
                    let wei = s.wei();
                    p.side(at).app_execute(messenger, wei, &s.calldata())
                } else {
                    p.side(at).try_send(ALICE, &s)
                };
                if o.success {
                    self.sent.push(sent(&o));
                }
            }
            6..=14 if !self.sent.is_empty() => {
                // Any message with any state, however old: what is not
                // allowed has to fail.
                let m = rng.pick(&self.sent).clone();
                let (from, to) = (p.side_of(m.src), p.side_of(m.dst));
                let what = rng.below(5);
                let seen = if what < 3 { from } else { to };
                if what == 3 && rng.chance(1, 2) {
                    p.poke(to);
                }
                let newest = p.seal(seen);
                let height = if rng.chance(1, 4) {
                    1 + rng.below(newest)
                } else {
                    newest
                };
                match what {
                    0..=2 => {
                        let data = p.delivery(&m, height);
                        let gas = *rng.pick(&[300_000, 800_000, 5_000_000]);
                        let side = p.side(to);
                        let messenger = side.messenger;
                        let o = side.eth.call_gas(RELAYER, messenger, &data, gas);
                        self.delivered += u64::from(o.success);
                    }
                    3 => {
                        let data = p.timeout(&m, height);
                        let o = p.relay(from, &data);
                        self.refunded += u64::from(o.success);
                        let queued = logged(&o, "RefundQueued(bytes32,uint256,uint64)");
                        self.queued += u64::from(queued);
                    }
                    _ => {
                        let data = p.confirmation(&m, height);
                        p.relay(from, &data);
                    }
                }
            }
            15 => p.poke(at),
            16 => {
                let mode = *rng.pick(&[0, 0, 0, 1, 2, 4]);
                p.side(at).app_mode(mode);
            }
            17 if !self.sent.is_empty() => {
                let m = rng.pick(&self.sent).clone();
                let from = p.side_of(m.src);
                let height = p.side(from).refund(&m).height;
                if rng.chance(1, 6) && height != 0 {
                    let side = p.side(from);
                    let data = abi::call("revokeRoot(uint64)", &[num(height)]);
                    side.eth.call(GUARDIAN, side.verifier, &data);
                }
                p.side(from).pay_refund(&m);
            }
            _ => {
                let seconds = rng.below(3_600);
                p.advance(seconds);
            }
        }
    }

    fn check(&mut self) {
        let mut in_flight = vec![0u128; self.assets.len()];
        for m in &self.sent {
            let from = self.p.side_of(m.src);
            let id = m.id();
            let to = self.p.side(from.other());
            let messenger = to.messenger;
            let received = to.eth.storage(messenger).contains_key(&slot(&id, 1));
            let side = self.p.side(from);
            let status = side.eth.storage(side.messenger)[&slot(&id, 0)][31];
            assert!(!(received && status == 3), "delivered and refunded: {m:?}");
            assert!(received || status != 2, "confirmed, not delivered: {m:?}");
            if m.amount == 0 || received {
                continue;
            }
            let i = usize::from(m.asset_chain == CHAIN_B);
            in_flight[i] += if status == 1 {
                m.amount
            } else {
                let r = side.refund(m);
                r.amount - r.paid
            };
        }
        for (asset, in_flight) in self.assets.iter().zip(in_flight) {
            let (home, there) = (
                asset.on[index(asset.home)],
                asset.on[index(asset.home.other())],
            );
            let remote = self.p.side(asset.home.other());
            let minted = remote.asset(there).exposure;
            assert_eq!(
                amount_at(&remote.get(there, "totalSupply()", &[]), 0),
                minted
            );
            let side = self.p.side(asset.home);
            let locked = side.asset(home).exposure;
            assert_eq!(locked, minted + in_flight);
            let owed = side.owed(home, ALICE) + side.owed(home, side.app);
            assert_eq!(side.balance(home, side.vault), locked + owed);
            assert_eq!(side.balance(home, side.messenger), 0);
        }
    }
}

#[test]
fn what_is_locked_is_what_is_minted_in_flight_or_to_be_refunded() {
    let (mut delivered, mut refunded, mut queued) = (0, 0, 0);
    orange_fuzz::run("chain_messages", 8, |rng| {
        let mut run = Run::new(Kind::Orange(0));
        for step in 0..150 {
            if step == 60 && rng.chance(1, 2) {
                // Refunds of what is in flight no longer fit at once.
                for at in [At::A, At::B] {
                    for asset in [run.assets[0].on, run.assets[1].on] {
                        let cap = u128::from(rng.below(3_000));
                        let asset = asset[index(at)];
                        ok(&run.p.side(at).lower(asset, 10_000, cap, 60_000));
                    }
                }
            }
            run.step(rng);
            run.check();
        }
        // In the end every message is one of the two, and every refund paid.
        run.p.advance(DAY);
        for at in [At::A, At::B] {
            run.p.poke(at);
            run.p.side(at).app_mode(0);
        }
        for m in run.sent.clone() {
            let from = run.p.side_of(m.src);
            run.p.time_out(&m);
            run.p.confirm(&m);
            assert_ne!(run.p.side(from).status(&m.id()).0, 1);
        }
        run.p.advance(30 * DAY);
        for m in run.sent.clone() {
            let from = run.p.side_of(m.src);
            let r = run.p.side(from).refund(&m);
            if r.paid < r.amount {
                run.p.time_out(&m);
                ok(&run.p.side(from).pay_refund(&m));
            }
            let r = run.p.side(from).refund(&m);
            assert_eq!(r.paid, r.amount);
        }
        run.check();
        delivered += run.delivered;
        refunded += run.refunded;
        queued += run.queued;
    });
    assert!(
        delivered > 0 && refunded > 0 && queued > 0,
        "{delivered} {refunded} {queued}"
    );
}
