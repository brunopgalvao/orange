//! The relayer against two chains whose nodes run in this process: what it
//! brings about, and what it survives.

mod world;

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use orange_bridge::abi::{self, Value as Abi};
use orange_relay::Relayer;
use orange_relay::config::Confirm;
use orange_scratch::Scratch;
use serde_json::{Value, json};
use world::support::orange::{address, create_address};
use world::*;

const RECIPIENT: [u8; 20] = [0xAA; 20];

fn token_balance(w: &World, i: usize, token: [u8; 20], who: &[u8; 20]) -> u64 {
    w.number(i, token, "balanceOf(address)", &[Abi::address(who)])
}

/// `amount` of `asset` to an account on the other chain.
fn transfer(w: &World, i: usize, asset: [u8; 20], to: [u8; 20], amount: u128) -> Send {
    Send {
        recipient: to,
        asset,
        amount,
        ..w.draft(i, b"")
    }
}

#[test]
fn value_and_messages_go_both_ways_and_are_refunded_in_full() {
    let mut w = World::new(0);
    let me = address(&w.user);
    let (vault, token) = (w.contracts[1].vault, w.contracts[1].token);
    let args = |who: &[u8; 20]| [Abi::address(who), Abi::uint(1_000)];
    let user = w.user.clone();
    w.ok(
        1,
        &user,
        token,
        &abi::call("mint(address,uint256)", &args(&me)),
    );
    let approve = abi::call("approve(address,uint256)", &args(&vault));
    w.ok(1, &user, token, &approve);

    // Sent before the relayer starts, in both directions.
    let native = w.send(0, &transfer(&w, 0, NATIVE, me, 5_000));
    let tokens = w.send(1, &transfer(&w, 1, token, me, 700));
    let mut plain = w.draft(0, &[0xEE; 4_096]);
    (plain.dst_gas, plain.callback_gas) = (3_500_000, 100_000);
    let plain = w.app_send(0, &plain);
    let quiet = w.send(1, &w.draft(1, b""));
    let mut r = w.relayer(0, w.config());
    let (step, lines) = w.settle(&mut r);
    assert_eq!((step.open, step.problems), (0, vec![]), "{lines}");
    for m in [&native, &tokens, &plain, &quiet] {
        assert!(w.delivered(m), "{lines}");
    }
    let [far_native, far_token] = [w.contracts[1].far_native, w.contracts[0].far_token];
    assert_eq!(token_balance(&w, 1, far_native, &me), 5_000);
    assert_eq!(token_balance(&w, 0, far_token, &me), 700);
    // Confirmed for the one that asked to hear of it, and it heard.
    assert_eq!([w.status(&plain), w.status(&native)], [2, 1]);
    let app = w.contracts[0].app;
    let heard = |w: &World, call| w.number(0, app, call, &[Abi::Word(plain.id())]);
    assert_eq!(heard(&w, "confirmations(bytes32)"), 1);

    // Back home, and one whose recipient refuses it: refunded to the wei.
    let home = w.send(1, &transfer(&w, 1, far_native, RECIPIENT, 2_000));
    w.app_mode(1, 1);
    let mut lost = w.draft(0, b"nobody wants this");
    (lost.amount, lost.callback_gas) = (3_333, 100_000);
    let before = w.balance(0, &app);
    let locked = w.balance(0, &w.contracts[0].vault);
    let owner = w.user.clone();
    let args = [
        Abi::address(&w.contracts[0].messenger),
        Abi::uint(3_333),
        Abi::Bytes(lost.calldata()),
    ];
    let send = abi::call("execute(address,uint256,bytes)", &args);
    let receipt = w.run(0, &owner, Some(app), 3_333, &send);
    assert_eq!(receipt.status, 1);
    let log = receipt
        .logs
        .0
        .iter()
        .rfind(|l| l.address == w.contracts[0].messenger);
    let lost = Message::decode(&log.unwrap().data);
    let (step, lines) = w.settle(&mut r);
    assert!(lines.contains("put off: DeliveryFailed"), "{lines}");
    assert_eq!(step.open, 1);
    assert!(w.delivered(&home) && !w.delivered(&lost));
    assert_eq!(w.balance(0, &RECIPIENT), 2_000);
    assert_eq!(w.balance(0, &w.contracts[0].vault), locked - 2_000 + 3_333);
    w.pass(601);
    let (step, lines) = w.settle(&mut r);
    assert_eq!((step.open, w.status(&lost)), (0, 3), "{lines}");
    assert_eq!(w.balance(0, &app), before + 3_333);
    let timeouts = w.number(0, app, "timeouts(bytes32)", &[Abi::Word(lost.id())]);
    assert_eq!(timeouts, 1);

    // With nothing to do it asks little and pays nothing.
    let (calls, paid) = (r.calls(), r.accounts().map(|a| w.nonce(0, &a)));
    w.work(&mut [&mut r], 10);
    assert!(
        (r.calls() - calls) / 10 <= 40,
        "{}",
        (r.calls() - calls) / 10
    );
    assert_eq!(r.accounts().map(|a| w.nonce(0, &a)), paid);
}

/// The key set chain `host`'s light client holds.
fn keys(w: &World, host: usize) -> u64 {
    w.number(host, w.contracts[host].client, "keyId()", &[])
}

/// Whether that is the other chain's active one.
fn current(w: &World, host: usize) -> bool {
    keys(w, host) == w.active(1 - host).unwrap().0
}

#[test]
fn the_clients_follow_every_key_set() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    let first = [0, 1].map(|i| w.active(i).unwrap().0);
    let mut lines = String::new();
    // Three epochs with the relayer, then three without.
    for _ in 0..60 {
        lines += &w.work(&mut [&mut r], 1).1;
    }
    assert!(lines.contains("moved to key set"), "{lines}");
    assert!(current(&w, 0) && current(&w, 1), "{lines}");
    w.tick(3 * EPOCH_BLOCKS);
    assert!(!current(&w, 0) && !current(&w, 1));
    let m = w.send(0, &w.draft(0, b"after all those keys"));
    let (step, lines) = w.settle(&mut r);
    assert!(lines.matches("moved to key set").count() >= 4, "{lines}");
    assert!(w.delivered(&m) && step.open == 0, "{lines}");
    assert!(current(&w, 0) && current(&w, 1), "{lines}");
    let last = [0, 1].map(|i| w.active(i).unwrap().0);
    assert!(last[0] >= first[0] + 4 && last[1] >= first[1] + 4);
}

#[test]
fn a_client_that_never_catches_up_still_gets_roots() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    w.settle(&mut r);
    w.tick(3 * EPOCH_BLOCKS);
    let mut s = w.draft(0, b"");
    s.callback_gas = 100_000;
    let m = w.app_send(0, &s);
    // From now on a round takes as long as an epoch: the clients are always
    // some key sets behind, but not always behind the message.
    let mut lines = String::new();
    for _ in 0..16 {
        w.tick(EPOCH_BLOCKS - 2);
        lines += &w.work(&mut [&mut r], 1).1;
        assert!(!current(&w, 1), "{lines}");
    }
    assert_eq!(w.status(&m), 2, "{lines}");
    assert!(!lines.contains("reverted"), "{lines}");
}

/// The answers of a hook that passes every call but those it names.
fn hook(
    w: &World,
    mut change: impl FnMut(usize, &str, &str, &Value) -> Option<Option<Value>> + 'static,
) {
    w.set_hook(Some(Box::new(move |side, url, call, pass| {
        let method = call["method"].as_str().unwrap();
        match change(side, url, method, &call["params"]) {
            Some(answer) => {
                answer.map(|a| json!({"jsonrpc": "2.0", "id": call["id"], "result": a}))
            }
            None => Some(pass()),
        }
    })));
}

fn has(step: &orange_relay::Step, text: &str) -> bool {
    step.problems.iter().any(|p| p.text.contains(text))
}

#[test]
fn a_client_that_only_its_owner_can_help_is_reported() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    w.settle(&mut r);
    let stuck = w.send(1, &w.draft(1, b""));
    let recovery = Rc::new(RefCell::new(json!({"stranded": false, "recovery": null})));
    let rotation = Rc::new(RefCell::new(Value::Null));
    let (answer, handoff) = (Rc::clone(&recovery), Rc::clone(&rotation));
    hook(&w, move |side, _, method, _| match (side, method) {
        (1, "orange_getGroupKey") => Some(Some(json!({"keyId": "0x900"}))),
        (1, "orange_getRotation") => Some(Some(handoff.borrow().clone())),
        (1, "orange_getRecovery") => Some(Some(answer.borrow().clone())),
        _ => None,
    });
    let ask = |w: &mut World, r: &mut Relayer| w.work(&mut [r], 1).0.remove(0);
    // No handoff yet: the client's own key still serves.
    assert_eq!(ask(&mut w, &mut r).problems, vec![]);
    *recovery.borrow_mut() = json!({"stranded": true, "recovery": null});
    let step = ask(&mut w, &mut r);
    assert!(has(&step, "stranded") && has(&step, "no handoff that recovers it yet"));
    *recovery.borrow_mut() = json!({"stranded": true, "recovery": {"calldata": "0x1234"}});
    let step = ask(&mut w, &mut r);
    assert!(
        has(&step, "pause(), then 0x1234, then unpause()"),
        "{step:?}"
    );
    assert!(step.problems[0].operator);
    *rotation.borrow_mut() = json!({"to": "0x900"});
    let step = ask(&mut w, &mut r);
    assert!(has(&step, "too old for the handoff to 2304"), "{step:?}");
    // One node's word is not enough to pay for ever: it reverts, or is no
    // call of the light client at all.
    *rotation.borrow_mut() = json!({"to": "0x1", "keyEip2537": "0x00", "signature": "0x"});
    assert!(has(&ask(&mut w, &mut r), "a handoff it gave is none"));
    let (key, signature) = ("00".repeat(256), "00".repeat(128));
    *rotation.borrow_mut() = json!({
        "to": "0x1",
        "keyEip2537": format!("0x{key}"),
        "signature": format!("0x{signature}"),
        "calldata": "0xdeadbeef",
    });
    let step = ask(&mut w, &mut r);
    assert!(has(&step, "Rotate(1) would fail"), "{step:?}");
    // What the key set it holds can prove gets through all the same.
    assert!(w.delivered(&stuck));
    let stuck = w.send(1, &w.draft(1, b""));
    w.set_hook(None);

    // Paused by its owner, and let go again.
    let client = w.contracts[0].client;
    w.as_owner(0, client, &abi::call("pause()", &[]));
    assert!(has(&ask(&mut w, &mut r), "is paused by its owner"));
    w.as_owner(0, client, &abi::call("unpause()", &[]));
    let (step, lines) = w.settle(&mut r);
    assert!(lines.contains("over: "), "{lines}");
    assert!(w.delivered(&stuck) && step.open == 0, "{lines}");
}

#[test]
fn a_handoff_that_fails_is_tried_less_and_less() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    w.settle(&mut r);
    // The nodes of the second chain make handoffs up, another each time, and
    // those of the first cannot try them.
    let to = Cell::new(0);
    let held = keys(&w, 0);
    w.set_hook(Some(Box::new(move |side, _, call, pass| {
        let result = match (side, call["method"].as_str().unwrap()) {
            (1, "orange_getGroupKey") => json!({"keyId": "0x900"}),
            (1, "orange_getRotation") => {
                to.set(to.get() ^ 1);
                json!({
                    "to": format!("{:#x}", held + 1 + to.get()),
                    "keyEip2537": format!("0x{}", "00".repeat(256)),
                    "signature": format!("0x{}", "00".repeat(128)),
                })
            }
            (0, "eth_estimateGas") => {
                let why = "execution aborted: the message ran past the node's query budget";
                return Some(json!({"id": call["id"], "error": {"message": why}}));
            }
            _ => return Some(pass()),
        };
        Some(json!({"id": call["id"], "result": result}))
    })));
    let mut lines = String::new();
    for _ in 0..90 {
        w.pass(40);
        lines += &w.work(&mut [&mut r], 1).1;
    }
    let tries = lines.matches("reverted, not done: light client").count();
    assert!((3..=8).contains(&tries), "{tries}");
}

#[test]
fn a_restart_at_any_round_loses_nothing_and_pays_for_nothing_twice() {
    let mut w = World::new(0);
    let dir = Scratch::new("relay", "restart");
    std::fs::create_dir_all(&*dir).unwrap();
    for state_file in [None, Some(dir.join("state"))] {
        let mut config = w.config();
        config.confirm = Confirm::Always;
        config.state_file = state_file;
        let account = w.relayer(0, config.clone()).accounts()[0];
        let before = [w.nonce(0, &account), w.nonce(1, &account)];
        let held = [keys(&w, 0), keys(&w, 1)];
        let there = w.send(0, &w.draft(0, b"there"));
        let back = w.send(1, &w.draft(1, b"back"));
        w.app_mode(1, 1);
        let mut late = w.draft(0, b"late");
        late.deadline = w.now() + 70;
        let late = w.send(0, &late);
        w.tick(1);
        let mut lines = String::new();
        for round in 0..60 {
            // A new relayer every round, killed in the middle of anything.
            let mut r = w.relayer(0, config.clone());
            lines += &w.work(&mut [&mut r], 1).1;
            if round == 4 {
                w.app_mode(1, 0);
            }
            if round == 2 {
                w.pass(75);
            }
        }
        let ends = [&there, &back, &late].map(|m| w.status(m));
        assert!(
            ends[1] == 2 && (ends[0] == 2 || ends[0] == 3),
            "{ends:?} {lines}"
        );
        assert_eq!(ends[2], 3, "{lines}");
        // Two or three roots a chain, one transaction for each message on
        // each side, and the clock; key sets apart.
        for i in 0..2 {
            let paid = w.nonce(i, &account) - before[i];
            let rotated = keys(&w, i) - held[i];
            assert!(paid <= 7 + rotated, "{paid} {rotated} {lines}");
        }
    }
}

#[test]
fn nodes_that_fail_lag_or_belong_elsewhere_are_left() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    w.settle(&mut r);
    // The first node of each chain is gone: the second serves.
    hook(&w, |_, url, _, _| (url == "http://one").then_some(None));
    let m = w.send(0, &w.draft(0, b""));
    let (_, lines) = w.settle(&mut r);
    assert!(lines.contains("http://one: connection refused"), "{lines}");
    assert!(w.delivered(&m));
    // All are: it goes on trying, and says so once.
    hook(&w, |side, _, _, _| (side == 1).then_some(None));
    let m = w.send(0, &w.draft(0, b""));
    let (steps, lines) = w.work(&mut [&mut r], 6);
    assert!(
        steps[0].busy && lines.matches("problem: ").count() <= 6,
        "{lines}"
    );
    w.set_hook(None);
    let (_, lines) = w.settle(&mut r);
    assert!(lines.contains("over: "), "{lines}");
    assert!(w.delivered(&m));

    // One stands still at an old height: what it says is not used.
    let old = w.ask(0, "orange_status", json!([]));
    w.tick(5);
    r.step(w.now_ms);
    let still = old.clone();
    hook(&w, move |side, url, method, _| {
        (side == 0 && url == "http://one" && method == "orange_status").then(|| Some(still.clone()))
    });
    let m = w.send(0, &w.draft(0, b""));
    let mut lines = String::new();
    for _ in 0..12 {
        lines += &w.work(&mut [&mut r], 1).1;
        // Something sends it back to the first.
        w.tick(1);
    }
    w.settle(&mut r);
    assert!(w.delivered(&m), "{lines}");
    // If every node says so for long enough, it is so.
    hook(&w, move |side, _, method, _| {
        (side == 0 && method == "orange_status").then(|| Some(old.clone()))
    });
    let step = w.work(&mut [&mut r], 1).0.remove(0);
    assert!(has(&step, "behind"), "{step:?}");
    w.now_ms += 400_000;
    let step = w.work(&mut [&mut r], 1).0.remove(0);
    assert!(!has(&step, "behind"), "{step:?}");

    // Another chain's node, and something that is no node.
    hook(&w, |side, _, method, _| {
        (side == 1 && method == "eth_chainId").then(|| Some(json!("0x5")))
    });
    let step = w.work(&mut [&mut r], 1).0.remove(0);
    assert!(has(&step, "is of chain 5, not 2002") && step.problems[0].operator);
    hook(&w, |side, _, method, _| {
        (side == 1 && method == "eth_getBlockByNumber").then(|| Some(json!("no")))
    });
    let step = w.work(&mut [&mut r], 1).0.remove(0);
    assert!(has(&step, "does not answer as a node of an orange chain"));
    // A chain that stands still.
    w.set_hook(None);
    w.settle(&mut r);
    let step = r.step(w.now_ms + 70_000);
    assert!(has(&step, "its head is more than 60 s old"), "{step:?}");
}

#[test]
fn lost_transactions_are_sent_again_and_high_fees_waited_out() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    let m = w.send(0, &w.draft(0, b""));
    // The first five transactions are swallowed.
    let left = Rc::new(Cell::new(5));
    hook(&w, move |_, _, method, _| {
        (method == "eth_sendRawTransaction" && left.get() > 0).then(|| {
            left.set(left.get() - 1);
            Some(json!("0x00"))
        })
    });
    let (step, lines) = w.settle(&mut r);
    assert!(w.delivered(&m) && step.open == 0, "{lines}");

    // The base fee is beyond what the operator allows.
    let m = w.send(0, &w.draft(0, b""));
    let head = json!({"timestamp": format!("{:#x}", w.now()), "baseFeePerGas": "0x174876e801"});
    hook(&w, move |side, _, method, _| {
        (side == 1 && method == "eth_getBlockByNumber").then(|| Some(head.clone()))
    });
    let (steps, lines) = w.work(&mut [&mut r], 5);
    assert!(
        has(&steps[0], "the base fee is above maxFeePerGas"),
        "{lines}"
    );
    assert!(steps[0].busy && !w.delivered(&m));
    w.set_hook(None);
    w.settle(&mut r);
    assert!(w.delivered(&m));
}

#[test]
fn two_relayers_share_the_work_and_either_carries_on_alone() {
    let mut w = World::new(0);
    let mut a = w.relayer(0, w.config());
    let mut b = w.relayer(1, w.config());
    let mut sent = Vec::new();
    let mut lines = String::new();
    for i in 0..12 {
        sent.push(w.send(i % 2, &w.draft(i % 2, &[1])));
        lines += &w.work(&mut [&mut a, &mut b], 4).1;
    }
    lines += &w.work(&mut [&mut a, &mut b], 60).1;
    assert!(sent.iter().all(|m| w.delivered(m)), "{lines}");
    // They collide at first; then one gives way.
    let reverted = lines.matches("reverted").count();
    assert!(reverted <= 6, "{reverted}: {lines}");
    // Whichever is left does it all.
    for alone in [&mut a, &mut b] {
        let m = w.send(0, &w.draft(0, b"alone"));
        w.work(&mut [alone], 60);
        assert!(w.delivered(&m));
    }
}

#[test]
fn what_cannot_be_delivered_blocks_nobody() {
    let mut w = World::new(0);
    let mut config = w.config();
    config.max_message_gas = 2_000_000;
    let mut r = w.relayer(0, config);
    w.app_mode(1, 1);
    let stuck: Vec<_> = (0..20).map(|_| w.send(0, &w.draft(0, b"no"))).collect();

    let fine = w.send(0, &transfer(&w, 0, NATIVE, RECIPIENT, 7));
    let (step, lines) = w.settle(&mut r);
    assert!(w.delivered(&fine) && step.open >= 20, "{lines}");

    // They are left alone for longer and longer, and nothing is paid.
    let calls = r.calls();
    let (steps, lines) = w.work(&mut [&mut r], 40);
    assert!(
        (r.calls() - calls) / 40 < 60,
        "{}",
        (r.calls() - calls) / 40
    );
    assert!(!lines.contains("delivered"), "{lines}");
    assert_eq!(steps[0].open, step.open);
    // The recipient mends its ways, but one message promises it more than
    // this relayer pays.
    w.app_mode(1, 0);
    let mut dear = w.draft(0, b"");
    dear.dst_gas = 3_900_000;
    let dear = w.send(0, &dear);
    w.pass(120);
    let (_, lines) = w.settle(&mut r);
    assert!(stuck.iter().all(|m| w.delivered(m)), "{lines}");
    assert!(!w.delivered(&dear) && lines.contains("more than maxMessageGas"));
}

#[test]
fn a_callback_that_asks_for_too_much_does_not_hold_up_the_refund() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    w.app_mode(1, 1);
    let mut s = w.draft(0, b"");
    (s.callback_gas, s.deadline) = (u32::MAX, w.now() + 70);
    let m = w.app_send(0, &s);
    w.pass(75);
    let (step, lines) = w.settle(&mut r);
    assert_eq!((w.status(&m), step.open), (3, 0), "{lines}");
    let id = [Abi::Word(m.id())];
    let app = w.contracts[0].app;
    assert_eq!(w.number(0, app, "timeouts(bytes32)", &id), 0);
}

#[test]
fn transfers_that_wait_for_a_limit_together_all_arrive() {
    let mut w = World::new(0);
    let mut first = w.relayer(0, w.config());
    let mut second = w.relayer(1, w.config());
    // The window takes one of them at a time, and many a day.
    let vault = w.contracts[1].vault;
    let mut args = vec![num(CHAIN_A), Abi::address(&w.contracts[1].far_native)];
    args.extend([LIMIT, LIMIT / 10, 10 * LIMIT].map(Abi::uint));
    let lower = "lowerLimits(uint64,address,uint128,uint128,uint128)";
    w.as_owner(1, vault, &abi::call(lower, &args));
    let mut s = transfer(&w, 0, NATIVE, RECIPIENT, LIMIT * 9 / 100);
    s.deadline = w.now() + 19 * 86_400;
    let sent: Vec<_> = (0..5).map(|_| w.send(0, &s)).collect();
    let mut lines = String::new();
    let mut hours = 0;
    while !sent.iter().all(|m| w.delivered(m)) {
        assert!(hours < 18 * 24, "{lines}");
        lines += &w.work(&mut [&mut first, &mut second], 8).1;
        w.pass(3 * 3_600);
        hours += 3;
    }
    let reverted = lines.matches("reverted, not done: message").count();
    // All at first; after that at most one of each relayer at a time.
    assert!(reverted <= 2 * 4 + 5, "{reverted}: {lines}");
}

#[test]
fn a_node_that_goes_away_before_a_delivery_only_delays_it() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    w.settle(&mut r);
    let m = w.send(0, &w.draft(0, b""));
    // It fails when the one message is read again to be delivered.
    let failed = Rc::new(Cell::new(0));
    let count = Rc::clone(&failed);
    hook(&w, move |side, _, method, params| {
        let one = method == "eth_getLogs" && params[0]["topics"][1].is_string();
        (side == 0 && one && count.get() == 0).then(|| {
            count.set(1);
            None
        })
    });
    let (step, lines) = w.settle(&mut r);
    assert!(
        failed.get() == 1 && lines.contains("connection refused"),
        "{lines}"
    );
    assert!(w.delivered(&m) && step.open == 0, "{lines}");
    assert!(!lines.contains("reverted"), "{lines}");
}

#[test]
fn a_timeout_waits_for_a_root_that_shows_the_clock() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    w.settle(&mut r);
    w.app_mode(1, 1);
    let mut s = w.draft(0, b"");
    s.deadline = w.now() + 70;
    let m = w.send(0, &s);
    w.settle(&mut r);
    w.pass(75);
    // A node that lags has only a certificate from before the clock was
    // brought up to date: it proves no timeout, and is not paid for.
    let latest = w.number(0, w.contracts[0].client, "latestHeight()", &[]);
    let key = format!("{:#x}", keys(&w, 0));
    let old = json!([format!("{:#x}", latest + 1), key]);
    let old = w.ask(1, "orange_getCoveringProof", old);
    assert!(!old.is_null());
    let asked = Rc::new(Cell::new(0));
    let count = Rc::clone(&asked);
    hook(&w, move |side, _, method, _| {
        (side == 1 && method == "orange_getCoveringProof").then(|| {
            count.set(count.get() + 1);
            Some(old.clone())
        })
    });
    let mut lines = String::new();
    for _ in 0..6 {
        lines += &w.work(&mut [&mut r], 1).1;
        // Again before the next block: the clock is asked for once.
        r.step(w.now_ms);
    }
    assert_eq!(lines.matches("clock brought up").count(), 1, "{lines}");
    assert!(!lines.contains("reverted"), "{lines}");
    assert!(
        asked.get() > 1 && !lines.contains("north: state root"),
        "{lines}"
    );
    assert_eq!(w.status(&m), 1);
    w.set_hook(None);
    let (step, lines) = w.settle(&mut r);
    assert_eq!((w.status(&m), step.open), (3, 0), "{lines}");
}

#[test]
fn a_revoked_root_is_not_used_by_a_relayer_that_starts() {
    let mut w = World::new(0);
    w.app_mode(1, 1);
    let m = w.send(0, &w.draft(0, b""));
    let mut r = w.relayer(0, w.config());
    w.settle(&mut r);
    let client = w.contracts[1].client;
    let latest = w.number(1, client, "latestHeight()", &[]);
    assert!(latest > 0 && !w.delivered(&m));
    let verifier = w.contracts[1].verifier;
    w.as_owner(
        1,
        verifier,
        &abi::call("revokeRoot(uint64)", &[num(latest)]),
    );
    w.app_mode(1, 0);
    // It holds no proofs yet, and the client's newest root covers the
    // message, but is of no use.
    let mut r = w.relayer(1, w.config());
    let (step, lines) = w.settle(&mut r);
    assert!(w.delivered(&m) && step.open == 0, "{lines}");
    assert!(lines.contains("south: state root"), "{lines}");
    assert!(!lines.contains("reverted"), "{lines}");
    assert!(w.number(1, client, "latestHeight()", &[]) > latest);
}

#[test]
fn whoever_is_beaten_to_a_message_gives_way() {
    let mut w = World::new(0);
    let mut first = w.relayer(0, w.config());
    let mut second = w.relayer(1, w.config());
    w.work(&mut [&mut first, &mut second], 10);
    // The messengers' nodes try nothing for a while, so that both relayers
    // have their proofs before either can send.
    let refusing = Rc::new(Cell::new(true));
    let (on, messengers) = (
        Rc::clone(&refusing),
        [0, 1].map(|i| json!(orange_relay::rpc::hex(&w.contracts[i].messenger))),
    );
    w.set_hook(Some(Box::new(move |side, _, call, pass| {
        let to = &call["params"][0]["to"];
        if on.get() && call["method"] == "eth_estimateGas" && *to == messengers[side] {
            return Some(json!({"id": call["id"], "error": {"message": "not now"}}));
        }
        Some(pass())
    })));
    let mut s = w.draft(0, b"");
    s.callback_gas = 100_000;
    let m = w.app_send(0, &s);
    for (host, what) in [(1, "delivered"), (0, "confirmed")] {
        refusing.set(true);
        let (_, lines) = w.work(&mut [&mut first, &mut second], 40);
        assert!(!lines.contains(what), "{lines}");
        refusing.set(false);
        w.pass(60);
        // Both send in the same round; the second one's reverts.
        let accounts = [first.accounts()[host], second.accounts()[host]];
        let before = accounts.map(|account| w.nonce(host, &account));
        w.work(&mut [&mut first, &mut second], 1);
        refusing.set(true);
        let (steps, lines) = w.work(&mut [&mut first, &mut second], 1);
        assert_eq!(lines.matches(what).count(), 2, "{lines}");
        assert_eq!(lines.matches("reverted, not done").count(), 1, "{lines}");
        let paid = accounts.map(|account| w.nonce(host, &account));
        assert_eq!(paid, before.map(|n| n + 1), "{lines}");
        // It is no failure, and neither sends it again.
        assert!(steps.iter().all(|s| s.problems.is_empty()), "{steps:?}");
    }
    let (steps, _) = w.work(&mut [&mut first, &mut second], 2);
    assert!(w.status(&m) == 2 && steps.iter().all(|s| s.open == 0));
}

#[test]
fn proofs_are_taken_in_time_for_a_verifier_that_waits() {
    const DELAY: u64 = 1_200;
    let mut w = World::new(DELAY);
    let dir = Scratch::new("relay", "delay");
    std::fs::create_dir_all(&*dir).unwrap();
    let mut config = w.config();
    config.state_file = Some(dir.join("state"));
    let mut r = w.relayer(0, config.clone());
    let mut s = w.draft(0, b"patience");
    s.deadline = w.now() + 6_000;
    let m = w.send(0, &s);
    // Twice between two blocks: what is on its way is not sent again.
    let before = w.nonce(1, &r.accounts()[1]);
    let mut lines = String::new();
    for _ in 0..12 {
        lines += &w.work(&mut [&mut r], 1).1;
        r.step(w.now_ms);
    }
    let (step, more) = w.settle(&mut r);
    lines += &more;
    assert!(lines.contains("observed") && step.open == 1, "{lines}");
    assert!(!lines.contains("reverted"), "{lines}");
    let paid = w.nonce(1, &r.accounts()[1]) - before;
    assert_eq!(paid, lines.matches("south: ").count() as u64, "{lines}");
    // The source forgets the state long before the root may be used.
    let head = w.rpcs[0].borrow_mut().node_mut().block_number().unwrap();
    w.tick(1_100);
    assert!(w.rpcs[0].borrow().node().oldest_state() > head);
    let account = r.accounts()[1];
    let paid = w.nonce(1, &account);
    let mut r = w.relayer(0, config);
    let (step, lines) = w.settle(&mut r);
    assert!(step.open == 1 && !w.delivered(&m), "{lines}");
    // Keys go on meanwhile; the proofs taken then still serve.
    w.pass(DELAY);
    let (step, lines) = w.settle(&mut r);
    assert!(w.delivered(&m) && step.open == 0, "{lines}");
    let roots = lines.matches("state root").count();
    assert_eq!(roots, 0, "{lines}");
    assert!(w.nonce(1, &account) > paid);
}

#[test]
fn a_day_costs_no_more_than_its_budget() {
    let mut w = World::new(0);
    let mut config = w.config();
    // Enough for a root and little more.
    config.chains[1].daily_budget = 900_000 * 4 * GWEI;
    let mut r = w.relayer(0, config);
    let account = r.accounts()[1];
    let before = w.balance(1, &account);
    let mut sent = Vec::new();
    let mut last = None;
    for _ in 0..12 {
        let mut s = w.draft(0, b"");
        s.deadline = w.now() + 2 * 86_400;
        sent.push(w.send(0, &s));
        last = Some(w.work(&mut [&mut r], 6).0.remove(0));
    }
    let step = last.unwrap();
    assert!(has(&step, "south: the day's budget is used up"), "{step:?}");
    assert!(sent.iter().any(|m| w.delivered(m)) && !sent.iter().all(|m| w.delivered(m)));
    assert!(before - w.balance(1, &account) <= 900_000 * 4 * GWEI);
    // The next day it goes on.
    w.pass(86_400);
    let done = sent.iter().filter(|m| w.delivered(m)).count();
    w.work(&mut [&mut r], 20);
    assert!(sent.iter().filter(|m| w.delivered(m)).count() > done);
}

#[test]
fn an_empty_account_is_reported() {
    let mut w = World::new(0);
    let mut r = w.relayer(9, w.config());
    w.send(0, &w.draft(0, b""));
    let (steps, _) = w.work(&mut [&mut r], 4);
    assert!(has(&steps[0], "south: the relayer's account needs funds"));
    assert!(!steps[0].busy);
}

#[test]
fn lies_cost_nothing() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    let m = w.send(0, &w.draft(0, b""));
    // A proposal that anchors the height it should, but another root.
    w.tick(3);
    let covering = w.ask(
        0,
        "orange_getCoveringProof",
        json!(["0x1", format!("{:#x}", keys(&w, 1))]),
    );
    let mut another = covering["proposal"].as_str().unwrap().to_owned();
    another.replace_range(2 + 2 * 64..2 + 2 * 96, &format!("{:064x}", 1));
    // What one node says of a method's answer, at a place in it.
    let untruths = [
        (
            "eth_getProof",
            "/storageProof/0/value",
            json!("0x2"),
            "does not hold",
        ),
        (
            "eth_getProof",
            "/storageProof/0/proof",
            json!([]),
            "does not hold",
        ),
        ("eth_getProof", "/storageProof", json!({}), "does not hold"),
        ("eth_getProof", "", json!({}), "does not hold"),
        (
            "orange_getCoveringProof",
            "/proposal",
            json!("0x00"),
            "a certificate it gave is none",
        ),
        (
            "orange_getCoveringProof",
            "/proposal",
            json!(another),
            "does not hold",
        ),
        ("eth_getStorageAt", "", json!("0x1234"), "answered no words"),
        ("eth_call", "", json!("zero"), "answered no bytes"),
        ("eth_getLogs", "/0/data", json!("0x"), ""),
        ("eth_getLogs", "/0/blockNumber", json!("0x1"), ""),
        ("eth_getLogs", "", json!("none"), ""),
    ];
    for (method, place, value, complaint) in untruths {
        // One that has seen nothing yet, so that every step is taken anew.
        let mut r = w.relayer(0, w.config());
        w.set_hook(Some(Box::new(move |side, _, call, pass| {
            let mut answer = pass();
            let lies = side == 0 && call["method"] == method;
            let result = answer.get_mut("result").filter(|_| lies);
            if let Some(told) = result.and_then(|r| r.pointer_mut(place)) {
                *told = value.clone();
            }
            Some(answer)
        })));
        let (_, said) = w.work(&mut [&mut r], 6);
        assert!(said.contains(complaint), "{method} {place}: {said}");
        let paid = |l: &str| l.starts_with("south: ") && !l.contains("key set");
        // A root that shows a message is good for it wherever it is.
        let place_only = place == "/0/blockNumber";
        assert!(
            method == "eth_call" || place_only || !said.lines().any(paid),
            "{method} {place}: {said}"
        );
    }
    // A host that tells of a root the source never had: nothing rests on it.
    w.set_hook(None);
    w.settle(&mut r);
    assert!(w.delivered(&m));
    let selector = orange_relay::rpc::hex(&abi::call("stateRoots(uint64)", &[])[..4]);
    let forged = hook_forged(&w, selector);
    w.send(0, &w.draft(0, b""));
    let (steps, said) = w.work(&mut [&mut r], 12);
    assert!(forged.get(), "{said}");
    assert!(has(&steps[0], "that the chain never had"), "{said}");
}

/// Answers `stateRoots` on the second chain with another root once asked.
fn hook_forged(w: &World, selector: String) -> Rc<Cell<bool>> {
    let asked = Rc::new(Cell::new(false));
    let note = Rc::clone(&asked);
    w.set_hook(Some(Box::new(move |side, _, call, pass| {
        let mut answer = pass();
        let data = call["params"][0]["data"].as_str().unwrap_or_default();
        let empty = json!(format!("0x{:064x}", 0));
        if side == 1 && data.starts_with(&selector) && answer["result"] != empty {
            note.set(true);
            answer["result"] = json!(format!("0x{:064x}", 7));
        }
        Some(answer)
    })));
    asked
}

#[test]
fn a_route_that_is_stopped_is_waited_for() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    w.settle(&mut r);
    let messenger = w.contracts[1].messenger;
    let other = [num(CHAIN_A)];
    let mut s = w.draft(0, b"");
    s.deadline = w.now() + 86_400;
    // Paused, then let go; its keys are followed all the while.
    w.as_owner(1, messenger, &abi::call("pause(uint64)", &other));
    let m = w.send(0, &s);
    let (steps, lines) = w.work(&mut [&mut r], 40);
    assert!(has(&steps[0], "is paused until"), "{lines}");
    assert!(current(&w, 0) && current(&w, 1), "{lines}");
    w.as_owner(1, messenger, &abi::call("unpause(uint64)", &other));
    w.settle(&mut r);
    assert!(w.delivered(&m));
    // The root is revoked: another one serves.
    let latest = w.number(1, w.contracts[1].client, "latestHeight()", &[]);
    let verifier = w.contracts[1].verifier;
    let m = w.send(0, &s);
    w.as_owner(
        1,
        verifier,
        &abi::call("revokeRoot(uint64)", &[num(latest)]),
    );
    w.settle(&mut r);
    assert!(w.delivered(&m));
    // Closed: nothing is delivered, and the timeout still comes.
    s.deadline = w.now() + 100;
    let m = w.send(0, &s);
    w.as_owner(1, messenger, &abi::call("closeRoute(uint64)", &other));
    let (step, _) = w.settle(&mut r);
    assert!(step.open == 1 && !w.delivered(&m));
    w.pass(105);
    w.settle(&mut r);
    assert_eq!(w.status(&m), 3);
}

#[test]
fn a_limit_is_waited_out_until_the_time_it_names() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    let limits = [LIMIT, LIMIT / 2, 10 * LIMIT].map(Abi::uint);
    let mut args = vec![num(CHAIN_A), Abi::address(&w.contracts[1].far_native)];
    args.extend(limits);
    let lower = "lowerLimits(uint64,address,uint128,uint128,uint128)";
    w.as_owner(1, w.contracts[1].vault, &abi::call(lower, &args));
    // More comes than the window lets in.
    let mut s = transfer(&w, 0, NATIVE, RECIPIENT, LIMIT * 2 / 5);
    s.deadline = w.now() + 5 * 86_400;
    let sent = [w.send(0, &s), w.send(0, &s)];
    let small = w.send(0, &transfer(&w, 0, NATIVE, RECIPIENT, 5));
    let (step, lines) = w.settle(&mut r);
    // Each fits, but not both: one is paid for in vain, once.
    assert_eq!(lines.matches("reverted").count(), 1, "{lines}");
    assert!(step.open == 1 && w.delivered(&small), "{lines}");
    w.pass(125);
    let (_, lines) = w.settle(&mut r);
    assert!(!lines.contains("reverted"), "{lines}");
    // Not asked again before there is room.
    let calls = r.calls();
    w.pass(1_800);
    w.work(&mut [&mut r], 1);
    assert!(r.calls() - calls < 45, "{}", r.calls() - calls);
    for _ in 0..24 {
        w.pass(3_600);
        w.settle(&mut r);
    }
    assert!(sent.iter().all(|m| w.delivered(m)));
}

#[test]
fn a_messenger_without_the_route_is_reported() {
    let w = World::new(0);
    let mut config = w.config();
    config.chains[0].messenger = w.contracts[0].app;
    let mut wrong = w.relayer(0, config);
    let step = wrong.step(w.now_ms);
    assert!(has(&step, "is to another messenger"), "{step:?}");
    assert!(step.problems.iter().any(|p| p.operator), "{step:?}");
    let mut config = w.config();
    config.chains[0].chain_id = 77;
    let step = w.relayer(0, config).step(w.now_ms);
    assert!(has(&step, "is of chain 1001, not 77"), "{step:?}");
}

#[test]
fn a_state_file_is_only_ever_a_help() {
    let mut w = World::new(0);
    let dir = Scratch::new("relay", "state");
    std::fs::create_dir_all(&*dir).unwrap();
    let mut config = w.config();
    config.confirm = Confirm::Never;
    config.state_file = Some(dir.join("state"));
    w.app_mode(1, 1);
    let m = w.send(0, &w.draft(0, b""));
    let mut r = w.relayer(0, config.clone());
    w.settle(&mut r);
    // What was read stays read: a start after that asks for no logs, as
    // the messengers sent nothing since.
    let first = Rc::new(RefCell::new(Vec::new()));
    let seen = Rc::clone(&first);
    let messengers = [0, 1].map(|i| json!(orange_relay::rpc::hex(&w.contracts[i].messenger)));
    hook(&w, move |_, _, method, params| {
        let messenger = messengers.contains(&params[0]["address"]);
        if method == "eth_getLogs" && messenger && params[0]["topics"][1].is_null() {
            seen.borrow_mut().push(params[0]["fromBlock"].clone());
        }
        None
    });
    let mut again = w.relayer(0, config.clone());
    let step = w.work(&mut [&mut again], 1).0.remove(0);
    assert_eq!((step.open, first.borrow().len()), (1, 0), "{first:?}");
    // Damaged, or of others: all is read again.
    let path = dir.join("state");
    let good = std::fs::read_to_string(&path).unwrap();
    let other = good.replace("orange relay 2", "orange relay 1");
    for (text, why) in [
        ("{", "EOF"),
        (other.as_str(), "it belongs to another configuration"),
        (&good.replace("\"day\"", "\"d\""), "it is damaged"),
        (
            &good.replace("\"spent\":[\"", "\"spent\":[\"x"),
            "it is damaged",
        ),
    ] {
        std::fs::write(&path, text).unwrap();
        let mut r = w.relayer(0, config.clone());
        let (steps, lines) = w.work(&mut [&mut r], 1);
        assert!(
            lines.contains("the state file is not used") && lines.contains(why),
            "{lines}"
        );
        assert_eq!(steps[0].open, 1);
    }
    // Written before a chain could be read at all.
    std::fs::remove_file(&path).unwrap();
    hook(&w, |side, _, _, _| (side == 1).then_some(None));
    let mut r = w.relayer(0, config.clone());
    w.work(&mut [&mut r], 1);
    w.set_hook(None);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("\"read\":null"), "{text}");
    let mut r = w.relayer(0, config.clone());
    let (steps, lines) = w.work(&mut [&mut r], 1);
    assert!(!lines.contains("the state file is not used"), "{lines}");
    assert_eq!(steps[0].open, 1);
    // One that is a directory can be neither read nor replaced.
    std::fs::create_dir(dir.join("taken")).unwrap();
    let mut taken = config.clone();
    taken.state_file = Some(dir.join("taken"));
    let mut r = w.relayer(0, taken);
    let (steps, lines) = w.work(&mut [&mut r], 1);
    assert!(lines.contains("the state file is not used"), "{lines}");
    assert!(has(&steps[0], "directory"), "{:?}", steps[0]);
    // One that cannot be written is a problem, no more.
    config.state_file = Some(dir.join("none/state"));
    w.app_mode(1, 0);
    let mut r = w.relayer(0, config);
    let (step, lines) = w.settle(&mut r);
    assert!(has(&step, "none/state") && w.delivered(&m), "{lines}");
    assert_eq!(step.open, 0);
}

#[test]
fn logs_a_node_refuses_are_asked_for_in_parts_and_then_left() {
    let mut w = World::new(0);
    let m = w.send(0, &w.draft(0, b""));
    w.tick(20);
    // Refuses ranges, and one block altogether.
    let refused = Rc::new(Cell::new(0));
    let count = Rc::clone(&refused);
    let broken = w.ask(0, "eth_blockNumber", json!([]));
    let broken = orange_relay::rpc::quantity64(&broken).unwrap() - 8;
    w.set_hook(Some(Box::new(move |side, _, call, pass| {
        let at = |name: &str| orange_relay::rpc::quantity64(&call["params"][0][name]);
        let range = at("fromBlock").zip(at("toBlock"));
        let refuse = range.is_some_and(|(a, b)| b - a >= 8 || (a..=b).contains(&broken));
        if side == 0 && refuse {
            count.set(count.get() + 1);
            return Some(json!({"id": call["id"], "error": {"message": "too much"}}));
        }
        Some(pass())
    })));
    let mut r = w.relayer(0, w.config());
    let (_, lines) = w.settle(&mut r);
    assert!(refused.get() >= 5 && lines.contains("too much"), "{lines}");
    // What lies before a block that is refused is not hidden by it.
    assert!(w.delivered(&m), "{lines}");
    let new = w.send(0, &w.draft(0, b""));
    w.settle(&mut r);
    assert!(w.delivered(&new));
    // An hour later the node may have mended.
    w.set_hook(None);
    let mut s = w.draft(0, b"");
    s.deadline = w.now() + 7_200;
    let late = w.send(0, &s);
    w.pass(3_600);
    let (step, lines) = w.settle(&mut r);
    assert!(w.delivered(&late) && !step.unread, "{lines}");
}

/// Answers `method` on chain `side` with an error, for as long as told.
fn refuse(w: &World, side: usize, method: &'static str, why: &'static str) -> Rc<Cell<bool>> {
    let on = Rc::new(Cell::new(true));
    let refusing = Rc::clone(&on);
    w.set_hook(Some(Box::new(move |at, _, call, pass| {
        if refusing.get() && at == side && call["method"] == method {
            return Some(json!({"id": call["id"], "error": {"message": why}}));
        }
        Some(pass())
    })));
    on
}

#[test]
fn a_node_that_promises_too_much_is_paid_for_a_few_times() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    w.settle(&mut r);
    w.app_mode(1, 1);
    let mut s = w.draft(0, b"");
    s.deadline = w.now() + 3 * 3_600;
    let m = w.send(0, &s);
    let messengers = [0, 1].map(|i| json!(orange_relay::rpc::hex(&w.contracts[i].messenger)));
    hook(&w, move |side, _, method, params| {
        let lies = method == "eth_estimateGas" && params[0]["to"] == messengers[side];
        lies.then(|| Some(json!(["0x9000", "0x11170"][side])))
    });
    let reverted = |lines: &str| lines.matches("reverted, not done: message").count();
    // Each costs a part of what a delivery can: after two minutes at first,
    // then less and less often, and no more once they cost as much as three
    // whole ones.
    let mut minutes = Vec::new();
    for minute in 0..150 {
        let (step, lines) = w.settle(&mut r);
        assert_eq!(step.open, 1);
        if reverted(&lines) != 0 {
            minutes.push(minute);
        }
        w.pass(59);
    }
    let waits: Vec<_> = minutes.windows(2).map(|m| m[1] - m[0]).collect();
    assert!((4..=12).contains(&minutes.len()), "{minutes:?}");
    assert!(waits[0] <= 3 && waits[waits.len() - 1] >= 7, "{waits:?}");
    assert!(minutes[minutes.len() - 1] < 100, "{minutes:?}");
    // The refund must go out: after an attempt with too little it is given
    // what it needs, whatever the node says.
    w.pass(3_600);
    let (step, lines) = w.settle(&mut r);
    assert!(
        lines.contains("intrinsic gas too low") && step.open == 1,
        "{lines}"
    );
    w.pass(125);
    w.settle(&mut r);
    assert_eq!(w.status(&m), 3);
    // So it is with a delivery that only that node is wrong about.
    w.app_mode(1, 0);
    let m = w.send(0, &w.draft(0, b""));
    let (_, lines) = w.settle(&mut r);
    assert!(reverted(&lines) == 1 && !w.delivered(&m), "{lines}");
    w.pass(125);
    w.settle(&mut r);
    assert!(w.delivered(&m));
}

#[test]
fn what_a_node_refuses_is_asked_for_again() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    w.settle(&mut r);
    // The destination takes no transactions, tries none, has no receipts;
    // the source proves nothing, certifies nothing, or lost the message.
    for (side, method, why, complaint) in [
        (1, "eth_sendRawTransaction", "pool is full", "pool is full"),
        (1, "eth_estimateGas", "out of order", "out of order"),
        (0, "eth_getProof", "state is pruned", ""),
        (0, "orange_getCoveringProof", "not today", "not today"),
    ] {
        let m = w.send(0, &w.draft(0, b""));
        let on = refuse(&w, side, method, why);
        let (_, lines) = w.work(&mut [&mut r], 6);
        assert!(lines.contains(complaint), "{method}: {lines}");
        assert!(!w.delivered(&m), "{method}: {lines}");
        on.set(false);
        w.pass(60);
        w.settle(&mut r);
        assert!(w.delivered(&m), "{method}");
    }
    let m = w.send(0, &w.draft(0, b""));
    hook(&w, |_, _, method, params| {
        (method == "eth_getLogs" && !params[0]["topics"][1].is_null()).then(|| Some(json!([])))
    });
    let (_, lines) = w.work(&mut [&mut r], 12);
    assert!(lines.contains("the node does not have it"), "{lines}");
    hook(&w, |_, _, method, _| {
        (method == "eth_getTransactionReceipt").then_some(Some(Value::Null))
    });
    w.pass(60);
    let (_, lines) = w.settle(&mut r);
    assert!(lines.contains("outcome unknown"), "{lines}");
    assert!(w.delivered(&m));
}

#[test]
fn updates_too_dear_for_a_query_are_sent_untried() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    w.settle(&mut r);
    let m = w.send(0, &w.draft(0, b""));
    let clients = [0, 1].map(|i| json!(orange_relay::rpc::hex(&w.contracts[i].client)));
    w.set_hook(Some(Box::new(move |side, _, call, pass| {
        if call["method"] == "eth_estimateGas" && call["params"][0]["to"] == clients[side] {
            let why = "execution aborted: the message ran past the node's query budget";
            return Some(json!({"id": call["id"], "error": {"message": why}}));
        }
        Some(pass())
    })));
    let (_, lines) = w.settle(&mut r);
    assert!(w.delivered(&m) && !lines.contains("reverted"), "{lines}");
}

#[test]
fn a_message_without_a_proof_for_minutes_is_a_problem() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    w.settle(&mut r);
    w.send(0, &w.draft(0, b""));
    hook(&w, |_, _, method, _| {
        (method == "orange_getCoveringProof").then_some(Some(Value::Null))
    });
    w.work(&mut [&mut r], 2);
    w.pass(200);
    let (steps, lines) = w.work(&mut [&mut r], 1);
    assert!(has(&steps[0], "no certificate and proof"), "{lines}");
}

#[test]
fn contracts_that_are_not_what_the_route_says_are_reported() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    let say = |w: &World, signature: &str, answer: String| {
        let selector = orange_relay::rpc::hex(&abi::call(signature, &[])[..4]);
        hook(w, move |side, _, method, params| {
            let data = params[0]["data"].as_str().unwrap_or_default();
            let asked = side == 1 && method == "eth_call" && data.starts_with(&selector);
            asked.then(|| Some(json!(answer)))
        });
    };
    for (signature, answer, why) in [
        (
            "routeOf(uint64)",
            format!("0x{}", "0".repeat(640)),
            "has no route to chain 1001",
        ),
        ("delay()", "0x".to_owned(), "is no OrangeStateVerifier"),
        ("maxKeyAge()", "0x".to_owned(), "is no light client"),
    ] {
        say(&w, signature, answer);
        let step = w.work(&mut [&mut r], 1).0.remove(0);
        assert!(has(&step, why), "{why}: {step:?}");
        assert!(step.problems.iter().any(|p| p.operator));
    }
    // One whose clock cannot be moved.
    w.set_hook(None);
    w.app_mode(1, 1);
    let mut s = w.draft(0, b"");
    s.deadline = w.now() + 70;
    w.send(0, &s);
    w.settle(&mut r);
    let poke = orange_relay::rpc::hex(&abi::call("poke()", &[]));
    w.set_hook(Some(Box::new(move |_, _, call, pass| {
        if call["method"] == "eth_estimateGas" && call["params"][0]["data"] == json!(poke) {
            return Some(json!({"id": call["id"], "error": {"message": "not now"}}));
        }
        Some(pass())
    })));
    w.pass(75);
    let step = w.work(&mut [&mut r], 1).0.remove(0);
    assert!(has(&step, "poke would fail: not now"), "{step:?}");
    w.set_hook(Some(Box::new(|_, _, call, pass| {
        if call["method"] == "eth_sendRawTransaction" {
            return Some(json!({"id": call["id"], "error": {"message": "full"}}));
        }
        Some(pass())
    })));
    let step = w.work(&mut [&mut r], 1).0.remove(0);
    assert!(has(&step, "transaction refused: full"), "{step:?}");
}

/// The side, gas limit and data of a transaction.
type Sent = (usize, u64, Vec<u8>);

/// Every transaction sent from now on.
fn watch(w: &World) -> Rc<RefCell<Vec<Sent>>> {
    let sent = Rc::new(RefCell::new(Vec::new()));
    let note = Rc::clone(&sent);
    hook(w, move |side, _, method, params| {
        if method == "eth_sendRawTransaction" {
            let raw = orange_relay::rpc::unhex(params[0].as_str().unwrap()).unwrap();
            let tx = orange_eth::decode(&raw).unwrap();
            note.borrow_mut().push((side, tx.gas_limit, tx.input));
        }
        None
    });
    sent
}

/// Has the user of chain `i` deploy `code`.
fn deploy(w: &mut World, i: usize, code: &[u8]) -> [u8; 20] {
    let n = u8::try_from(code.len()).unwrap();
    let init = [
        &[0x60, n, 0x60, 0x0A, 0x5F, 0x39, 0x60, n, 0x5F, 0xF3],
        code,
    ]
    .concat();
    let user = w.user.clone();
    let at = create_address(&address(&user), w.nonce(i, &address(&user)));
    assert_eq!(w.run(i, &user, None, 0, &init).status, 1);
    at
}

/// A recipient that runs `code` and then accepts.
fn recipient(w: &mut World, code: &[u8]) -> [u8; 20] {
    let on_message = abi::call(
        "onMessage(bytes32,uint64,address,address,uint256,bytes)",
        &[],
    );
    let accept = [
        &[0x63],
        &on_message[..4],
        &[0x60, 0xE0, 0x1B, 0x5F, 0x52, 0x60, 0x20, 0x5F, 0xF3],
    ];
    deploy(w, 1, &[code, &accept.concat()].concat())
}

/// A recipient that computes until `keep` gas is left.
fn computing(w: &mut World, keep: u32) -> [u8; 20] {
    let [_, a, b, c] = keep.to_be_bytes();
    recipient(w, &[0x5B, 0x62, a, b, c, 0x5A, 0x11, 0x5F, 0x57])
}

#[test]
fn a_refund_goes_out_whatever_its_callback_does() {
    let mut w = World::new(0);
    // Less than a refund needs: it must not stop one.
    for (most, callback_gas, heard) in [
        (5_000_000, 4_000_000, true),
        (5_000_000, 16_000_000, false),
        (100_000, 0, false),
        (100_000, 200_000, false),
    ] {
        let mut config = w.config();
        config.max_message_gas = most;
        let mut r = w.relayer(0, config);
        // Nobody takes the message, and the callback burns all it gets.
        w.app_mode(1, 1);
        w.app_mode(0, 4);
        let mut s = w.draft(0, b"");
        (s.callback_gas, s.deadline) = (callback_gas, w.now() + 70);
        let m = w.app_send(0, &s);
        w.pass(75);
        let sent = watch(&w);
        let (step, lines) = w.settle(&mut r);
        assert_eq!((w.status(&m), step.open), (3, 0), "{callback_gas}: {lines}");
        assert!(!lines.contains("reverted"), "{lines}");
        let gas = sent
            .borrow()
            .iter()
            .filter(|t| t.0 == 0 && t.2.len() > 1_000)
            .map(|t| t.1)
            .max();
        let gas = gas.unwrap();
        assert!(gas <= most.max(600_000), "{gas}");
        assert_eq!(
            gas > u64::from(callback_gas) + 400_000 && callback_gas != 0,
            heard
        );
    }
}

#[test]
fn a_confirmation_costs_no_more_than_the_operator_allows() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    // Sends what it is given, and answers the messenger with INVALID.
    let messenger = w.contracts[0].messenger;
    let code = [
        &[0x33, 0x73],
        &messenger[..],
        &[
            0x14, 0x60, 0x3B, 0x57, 0x36, 0x5F, 0x5F, 0x37, 0x5F, 0x5F, 0x36, 0x5F, 0x5F, 0x73,
        ],
        &messenger[..],
        &[0x5A, 0xF1, 0x00, 0x5B, 0xFE],
    ];
    let bad = deploy(&mut w, 0, &code.concat());
    let mut s = w.draft(0, b"");
    s.callback_gas = 16_000_000;
    let user = w.user.clone();
    let receipt = w.ok(0, &user, bad, &s.calldata());
    let log = receipt.logs.0.iter().rfind(|l| l.address == messenger);
    let m = Message::decode(&log.unwrap().data);
    let sent = watch(&w);
    let before = w.balance(0, &r.accounts()[0]);
    let (step, lines) = w.settle(&mut r);
    assert_eq!((w.status(&m), step.open), (2, 0), "{lines}");
    assert!(sent.borrow().iter().all(|t| t.1 <= 5_000_000));
    // At 16 gwei it would have been more than ten times as much.
    let paid = before - w.balance(0, &r.accounts()[0]);
    assert!(paid < 1_500_000 * 3 * GWEI, "{paid}");
}

#[test]
fn a_recipient_may_compute_with_all_it_was_promised() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    let at = computing(&mut w, 100_000);
    let mut s = w.draft(0, b"");
    (s.recipient, s.dst_gas) = (at, 4_000_000);
    let m = w.send(0, &s);
    let (step, lines) = w.settle(&mut r);
    assert!(w.delivered(&m) && step.open == 0, "{lines}");
    assert!(!lines.contains("reverted"), "{lines}");
    // Not beyond what the operator pays for a message.
    let mut config = w.config();
    config.max_message_gas = 3_000_000;
    let mut r = w.relayer(0, config);
    let m = w.send(0, &s);
    let (_, lines) = w.settle(&mut r);
    assert!(
        !w.delivered(&m) && lines.contains("more than maxMessageGas"),
        "{lines}"
    );
}

#[test]
fn a_recipient_that_tells_estimates_apart_is_paid_for_three_times() {
    let mut w = World::new(0);
    // INVALID, unless the gas price is zero, as it is in an estimate.
    let bad = recipient(&mut w, &[0x3A, 0x15, 0x60, 0x06, 0x57, 0xFE, 0x5B]);
    let mut r = w.relayer(0, w.config());
    let mut s = w.draft(0, b"");
    (s.recipient, s.dst_gas) = (bad, 3_000_000);
    s.deadline = w.now() + 86_400;
    let m = w.send(0, &s);
    let mut reverted = 0;
    let mut turns = vec![130; 10];
    turns.extend([3_600; 25]);
    for seconds in turns {
        let (_, lines) = w.settle(&mut r);
        reverted += lines.matches("reverted, not done: message").count();
        w.pass(seconds);
    }
    assert_eq!((reverted, w.status(&m)), (3, 3));
}

/// Fourteen messages to a recipient that burns 4M gas, whose senders pay a
/// fraction of that, and a cheap one after them.
fn flood(w: &mut World) -> (Vec<Message>, Message) {
    let burn = computing(w, 50_000);
    let mut s = w.draft(0, b"");
    (s.recipient, s.dst_gas, s.deadline) = (burn, 4_000_000, w.now() + 1_200);
    let spam = (0..14).map(|_| w.send(0, &s)).collect();
    // Another sender, as the shares are of senders.
    let honest = w.draft(0, b"honest");
    (spam, w.app_send(0, &honest))
}

#[test]
fn dear_messages_do_not_use_up_the_day_for_cheap_ones() {
    let mut w = World::new(0);
    let mut config = w.config();
    for chain in &mut config.chains {
        chain.daily_budget = 50_000_000_000_000_000;
    }
    let mut r = w.relayer(0, config);
    let (spam, honest) = flood(&mut w);
    let (_, lines) = w.work(&mut [&mut r], 60);
    let through = spam.iter().filter(|m| w.delivered(m)).count();
    assert!(w.delivered(&honest) && through < 7, "{through} {lines}");
    // Later ones of others, while the spammer's still wait.
    for _ in 0..3 {
        let m = w.app_send(0, &w.draft(0, b"later"));
        let (_, lines) = w.work(&mut [&mut r], 20);
        assert!(w.delivered(&m), "{lines}");
    }
    // And all that were not delivered are refunded.
    w.pass(1_300);
    let (step, lines) = w.settle(&mut r);
    let ends = spam.iter().filter(|m| w.status(m) == 3).count();
    assert_eq!((ends, step.open), (14 - through, 0), "{lines}");
}

#[test]
fn refunds_have_a_part_of_the_budget_and_go_without_their_callbacks_if_need_be() {
    let mut w = World::new(0);
    w.app_mode(1, 1);
    let app = w.contracts[0].app;
    // Enough for a root and one refund, but not for its callback.
    let mut config = w.config();
    config.chains[0].daily_budget = 1_500_000 * GWEI;
    config.serve_first = vec![app];
    let mut r = w.relayer(0, config);
    let mut s = w.draft(0, b"");
    (s.callback_gas, s.deadline) = (3_000_000, w.now() + 70);
    let sent = [0, 1].map(|_| w.app_send(0, &s));
    let ended = |w: &World| sent.iter().filter(|m| w.status(m) == 3).count();
    w.pass(75);
    let (steps, lines) = w.work(&mut [&mut r], 12);
    assert_eq!(ended(&w), 1, "{lines}");
    assert!(
        has(&steps[0], "north: the day's budget is used up"),
        "{lines}"
    );
    w.pass(86_400);
    let (_, lines) = w.work(&mut [&mut r], 12);
    assert_eq!(ended(&w), 2, "{lines}");
}

#[test]
fn a_message_that_a_node_made_up_does_not_hide_the_real_one() {
    let mut w = World::new(0);
    let mut s = w.draft(0, b"");
    s.deadline = w.now() + 3_600;
    let m = w.send(0, &s);
    let mut r = w.relayer(0, w.config());
    w.set_hook(Some(Box::new(|side, _, call, pass| {
        let mut answer = pass();
        if side == 0
            && call["method"] == "eth_getLogs"
            && let Some(log) = answer.pointer_mut("/result/0")
        {
            let data = orange_relay::rpc::unhex(log["data"].as_str().unwrap()).unwrap();
            let mut other = orange_bridge::messages::Message::from_log(&data).unwrap();
            other.payload = vec![1];
            let data = abi::encode(&[other.value()]);
            log["data"] = json!(orange_relay::rpc::hex(&data));
            log["topics"][1] = json!(orange_relay::rpc::hex(&other.id()));
        }
        Some(answer)
    })));
    let (step, lines) = w.settle(&mut r);
    assert!(step.open == 0 && step.unread && !w.delivered(&m), "{lines}");
    w.set_hook(None);
    w.pass(700);
    let (step, lines) = w.settle(&mut r);
    assert!(w.delivered(&m) && !step.unread, "{lines}");
}

#[test]
fn an_operator_names_whom_to_serve_first_or_only() {
    let mut w = World::new(0);
    let (spam, honest) = flood(&mut w);
    let app = w.contracts[0].app;
    let mut config = w.config();
    // Enough for a root and three of the dear ones.
    config.chains[1].daily_budget = 40_000_000_000_000_000;
    config.serve_first = vec![spam[0].recipient];
    let mut r = w.relayer(0, config);
    let (_, lines) = w.work(&mut [&mut r], 60);
    let through = spam.iter().filter(|m| w.delivered(m)).count();
    // More than half of what deliveries may cost, the most without that.
    assert!(through >= 4, "{through} {lines}");
    let mut config = w.config();
    config.serve_only = vec![app];
    let mut r = w.relayer(1, config);
    let (step, lines) = w.settle(&mut r);
    assert!(w.delivered(&honest) && step.open == 0, "{lines}");
    assert_eq!(spam.iter().filter(|m| w.delivered(m)).count(), through);
}

#[test]
fn a_flood_does_not_take_the_proofs_that_others_wait_with() {
    const DELAY: u64 = 1_200;
    let mut w = World::new(DELAY);
    let mut s = w.draft(0, b"");
    s.deadline = w.now() + 2 * DELAY;
    let mut honest = vec![w.send(0, &s)];
    // Sends what it is given to the messenger seventy times.
    let messenger = w.contracts[0].messenger;
    let code = [
        &[0x36, 0x5F, 0x5F, 0x37, 0x60, 70, 0x5B][..],
        &[0x5F, 0x5F, 0x36, 0x5F, 0x5F, 0x73],
        &messenger,
        &[0x5A, 0xF1, 0x50, 0x60, 1, 0x90, 0x03, 0x80, 0x60, 6, 0x57],
    ];
    let many = deploy(&mut w, 0, &code.concat());
    let user = w.user.clone();
    let mut spam = w.draft(0, b"");
    spam.deadline = w.now() + 20 * DELAY;
    // More than one root holds the proofs of.
    for _ in 0..15 {
        let sent = w.ok(0, &user, many, &spam.calldata());
        assert_eq!(sent.logs.0.len(), 70);
    }
    honest.push(w.send(0, &s));
    let mut r = w.relayer(0, w.config());
    w.work(&mut [&mut r], 8);
    w.pass(DELAY / 32);
    w.work(&mut [&mut r], 8);
    // The source forgets those states before the delay is over.
    w.tick(1_100);
    w.pass(DELAY - 400);
    w.work(&mut [&mut r], 8);
    let through: Vec<_> = honest.iter().map(|m| w.delivered(m)).collect();
    assert_eq!(through, [true, true]);
}

/// Has the light client on the second chain hold a root of `height` that
/// the first chain never had, on `nodes`; and tell of `latest` as its newest.
fn forge(w: &World, height: u64, latest: Option<u64>, node: Option<&'static str>) {
    let hex = orange_relay::rpc::hex;
    let newest = hex(&abi::call("latestHeight()", &[]));
    let root = hex(&abi::call("stateRoots(uint64)", &[num(height)]));
    let client = json!(hex(&w.contracts[1].client));
    hook(w, move |side, url, method, params| {
        if side != 1 || node.is_some_and(|n| n != url) {
            return None;
        }
        if method == "eth_getLogs" && params[0]["address"] == client {
            let topics = json!(["0x", format!("0x{height:064x}"), "0x"]);
            return Some(Some(json!([{ "topics": topics }])));
        }
        let data = &params[0]["data"];
        if method == "eth_call" && *data == json!(newest) {
            return latest.map(|l| Some(json!(format!("0x{l:064x}"))));
        }
        (method == "eth_call" && *data == json!(root)).then(|| Some(json!(format!("0x{:064x}", 7))))
    });
}

#[test]
fn a_forged_root_is_reported_whether_messages_wait_or_not() {
    let forged = "that the chain never had: have the guardian suspend the verifier";
    for waits in [false, true] {
        let mut w = World::new(0);
        let mut r = w.relayer(0, w.config());
        w.settle(&mut r);
        w.tick(3);
        let head = w.ask(0, "orange_status", json!([]))["height"].clone();
        let head = orange_relay::rpc::quantity64(&head).unwrap();
        // At a height the chain has; one it has not yet; far above its head;
        // and one that an honest root has overtaken by now.
        for (at, latest) in [
            (head, Some(head)),
            (head + 9, Some(head + 9)),
            (1 << 40, Some(1 << 40)),
            (head - 1, Some(head + 1)),
        ] {
            let mut r = w.relayer(0, w.config());
            w.work(&mut [&mut r], 1);
            forge(&w, at, latest, None);
            let m = waits.then(|| w.send(0, &w.draft(0, b"")));
            // One above the head is known as forged once a later block is
            // there, ten seconds on.
            let (steps, lines) = w.work(&mut [&mut r], 20);
            assert!(has(&steps[0], forged), "{at} {latest:?}: {lines}");
            assert!(steps[0].problems.iter().any(|p| p.operator));
            assert!(m.is_none_or(|m| !w.delivered(&m)), "nothing rests on it");
            // Over once the client is what it should be.
            w.set_hook(None);
            let (step, lines) = w.settle(&mut r);
            assert!(!has(&step, "never had"), "{lines}");
        }
        // One node is enough if it is the only one.
        let mut config = w.config();
        for chain in &mut config.chains {
            chain.rpc.truncate(1);
        }
        let mut r = w.relayer(0, config);
        w.work(&mut [&mut r], 1);
        forge(&w, 1 << 40, Some(1 << 40), None);
        let (steps, lines) = w.work(&mut [&mut r], 20);
        assert!(has(&steps[0], forged), "{lines}");
        w.set_hook(None);
        // Of several, one alone is not believed.
        let mut r = w.relayer(0, w.config());
        w.work(&mut [&mut r], 1);
        forge(&w, head, Some(head), Some("http://one"));
        let (_, lines) = w.work(&mut [&mut r], 12);
        assert!(!lines.contains("have the guardian"), "{lines}");
    }
}

#[test]
fn nodes_that_catch_up_do_not_make_a_root_forged() {
    // Both of them, or the first alone.
    for alone in [false, true] {
        let mut w = World::new(0);
        let status = |w: &World| {
            let height = w.ask(0, "orange_status", json!([]))["height"].clone();
            orange_relay::rpc::quantity64(&height).unwrap()
        };
        let old = status(&w);
        w.tick(400);
        // Another relayer had the client take a root they do not know yet.
        let m = w.send(0, &w.draft(0, b""));
        let mut other = w.relayer(1, w.config());
        w.settle(&mut other);
        assert!(w.delivered(&m));
        // Their heads move on, but stay behind.
        let head = Rc::new(Cell::new(old));
        let at = Rc::clone(&head);
        let rpc = Rc::clone(&w.rpcs[0]);
        w.set_hook(Some(Box::new(move |side, url, call, pass| {
            if side != 0 || (alone && url != "http://one") {
                return Some(pass());
            }
            let asked = call["params"][0].as_str().unwrap_or_default().to_owned();
            let height = orange_relay::rpc::quantity64(&json!(asked));
            match call["method"].as_str().unwrap() {
                "orange_status" => {
                    let mut answer = pass();
                    answer["result"]["height"] = json!(format!("{:#x}", at.get()));
                    Some(answer)
                }
                "eth_getBlockByNumber" if asked == "latest" => {
                    let mut call = call.clone();
                    call["params"][0] = json!(format!("{:#x}", at.get()));
                    Some(rpc.borrow_mut().handle(&call))
                }
                "eth_getBlockByNumber" if height.is_some_and(|h| h > at.get()) => {
                    Some(json!({"id": call["id"], "result": null}))
                }
                _ => Some(pass()),
            }
        })));
        let mut r = w.relayer(0, w.config());
        let mut lines = String::new();
        for _ in 0..30 {
            lines += &w.work(&mut [&mut r], 1).1;
            head.set(head.get() + 10);
        }
        assert!(alone || head.get() + 60 < status(&w));
        assert!(alone || lines.contains("its head is more than"), "{lines}");
        assert!(!lines.contains("never had"), "{lines}");
        w.set_hook(None);
        let (step, lines) = w.settle(&mut r);
        assert_eq!((step.open, step.problems), (0, vec![]), "{lines}");
    }
}

#[test]
fn a_message_said_to_be_in_another_block_is_found() {
    let mut w = World::new(0);
    let mut s = w.draft(0, b"");
    s.deadline = w.now() + 3_600;
    let m = w.send(0, &s);
    let mut r = w.relayer(0, w.config());
    w.set_hook(Some(Box::new(|side, _, call, pass| {
        let mut answer = pass();
        if side == 0
            && call["method"] == "eth_getLogs"
            && let Some(block) = answer.pointer_mut("/result/0/blockNumber")
        {
            *block = json!("0x1");
        }
        Some(answer)
    })));
    let (step, lines) = w.settle(&mut r);
    assert!(
        lines.contains("the node does not have it") && step.unread,
        "{lines}"
    );
    w.set_hook(None);
    w.pass(700);
    let (step, lines) = w.settle(&mut r);
    assert!(w.delivered(&m) && !step.unread, "{lines}");
}

#[test]
fn a_message_that_a_lagging_node_does_not_show_is_found() {
    for stale in [true, false] {
        let mut w = World::new(0);
        let mut r = w.relayer(0, w.config());
        w.settle(&mut r);
        let lag = orange_relay::rpc::quantity64(&w.ask(0, "eth_blockNumber", json!([])));
        let mut s = w.draft(0, b"honest");
        s.deadline = w.now() + 300;
        let m = w.send(0, &s);
        w.set_hook(Some(Box::new(move |side, url, call, pass| {
            let mut answer = pass();
            let behind = side == 0 && (!stale || url == "http://two");
            if behind && call["method"] == "eth_getLogs" {
                let logs = answer["result"].as_array_mut().unwrap();
                logs.retain(|l| orange_relay::rpc::quantity64(&l["blockNumber"]) <= lag);
            }
            Some(answer)
        })));
        // Either both chains stood still for 70 s, and the relayer goes on
        // to the node that lags, or that is one of those behind a balancer.
        let step = r.step(w.now_ms + if stale { 70_000 } else { 0 });
        assert!(stale || has(&step, "do not show every message"), "{step:?}");
        w.set_hook(None);
        w.now_ms += 71_000;
        let (step, lines) = w.settle(&mut r);
        assert!(w.delivered(&m) && step.open == 0, "{stale}: {lines}");
        assert!(!step.unread);
    }
}
