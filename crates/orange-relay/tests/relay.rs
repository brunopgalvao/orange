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
use world::support::orange::address;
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
    *rotation.borrow_mut() = json!({"to": "0x1", "calldata": "0xdeadbeef"});
    assert!(has(&ask(&mut w, &mut r), "no calldata of rotate"));
    let nonsense = abi::call(
        "rotate(uint64,bytes,bytes)",
        &[num(1), Abi::Bytes(vec![1]), Abi::Bytes(vec![2])],
    );
    *rotation.borrow_mut() = json!({"to": "0x1", "calldata": orange_relay::rpc::hex(&nonsense)});
    let step = ask(&mut w, &mut r);
    assert!(has(&step, "Rotate(1) would fail"), "{step:?}");
    assert!(!w.delivered(&stuck));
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
    let (step, lines) = w.settle(&mut r);
    assert!(lines.contains("observed") && step.open == 1, "{lines}");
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
    let root = format!("0x{:064x}", 1);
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
            "/anchorRoot",
            json!(root),
            "does not hold",
        ),
        (
            "orange_getCoveringProof",
            "/calldata",
            json!("0x00"),
            "no calldata of submit",
        ),
        ("orange_getCoveringProof", "/anchorHeight", json!("0x1"), ""),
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
        assert!(
            method == "eth_call" || !said.lines().any(paid),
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
    assert!(
        said.contains("does not hold") || has(&steps[0], "never had"),
        "{said}"
    );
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
    assert!(lines.contains("put off: OverLimit"), "{lines}");
    assert!(step.open == 1 && w.delivered(&small), "{lines}");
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
    // What was read stays read: a start after that asks for few blocks.
    let first = Rc::new(RefCell::new(Vec::new()));
    let seen = Rc::clone(&first);
    hook(&w, move |_, _, method, params| {
        if method == "eth_getLogs" && params[0]["topics"][1].is_null() {
            seen.borrow_mut().push(params[0]["fromBlock"].clone());
        }
        None
    });
    let mut again = w.relayer(0, config.clone());
    let step = w.work(&mut [&mut again], 1).0.remove(0);
    assert_eq!((step.open, first.borrow().len()), (1, 2), "{first:?}");
    // Damaged, or of others: all is read again.
    let path = dir.join("state");
    let good = std::fs::read_to_string(&path).unwrap();
    let other = good.replace("orange relay 1", "orange relay 0");
    for (text, why) in [
        ("{", "EOF"),
        (other.as_str(), "it belongs to another configuration"),
        (&good.replace("\"day\"", "\"d\""), "it is damaged"),
        (
            &good.replace("\"spent\":\"", "\"spent\":\"x"),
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
    // What lies before a block that is refused is left for now.
    assert!(!w.delivered(&m), "{lines}");
    let new = w.send(0, &w.draft(0, b""));
    w.settle(&mut r);
    assert!(w.delivered(&new));
    // An hour later the node may have mended.
    w.set_hook(None);
    let mut s = w.draft(0, b"");
    s.deadline = w.now() + 7_200;
    let late = w.send(0, &s);
    w.pass(3_600);
    w.settle(&mut r);
    assert!(w.delivered(&late));
    assert_eq!(w.status(&m), 3);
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
fn a_node_that_promises_too_much_is_paid_for_three_times() {
    let mut w = World::new(0);
    let mut r = w.relayer(0, w.config());
    w.settle(&mut r);
    let mut s = w.draft(0, b"");
    s.deadline = w.now() + 3 * 3_600;
    let m = w.send(0, &s);
    let messengers = [0, 1].map(|i| json!(orange_relay::rpc::hex(&w.contracts[i].messenger)));
    hook(&w, move |side, _, method, params| {
        let lies = method == "eth_estimateGas" && params[0]["to"] == messengers[side];
        // For the timeout, less by what is added for a callback.
        lies.then(|| Some(json!(["0x9000", "0x11170"][side])))
    });
    let reverted = |lines: &str| lines.matches("reverted, not done: message").count();
    let (step, lines) = w.settle(&mut r);
    assert_eq!((reverted(&lines), step.open), (3, 1), "{lines}");
    let (_, lines) = w.work(&mut [&mut r], 40);
    assert_eq!(reverted(&lines), 0, "{lines}");
    // Once an hour from then on. Its timeout is no different.
    w.pass(3_600);
    let (_, lines) = w.settle(&mut r);
    assert_eq!(reverted(&lines), 1, "{lines}");
    w.pass(2 * 3_600);
    let (step, lines) = w.settle(&mut r);
    assert_eq!((reverted(&lines), step.open), (3, 1), "{lines}");
    w.set_hook(None);
    w.pass(3_600);
    w.settle(&mut r);
    assert_eq!(w.status(&m), 3);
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
}
