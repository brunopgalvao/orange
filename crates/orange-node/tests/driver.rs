//! What the host does with a consensus driver's calls (spec 06 §4, §6): the
//! network functions it calls directly mean what its effects mean; a call
//! that faults leaves nothing behind and is made again with the same input,
//! and halts the node when it goes on faulting, unless a peer chose the
//! input. Against a scripted driver, and the reference one.

mod support;

use orange_abi::Encode;
use orange_abi::chain::UpgradeParams;
use orange_abi::types::{Genesis, Input, exports};
use orange_metrics::node::{KERNEL_CALL_SECONDS, KERNEL_FAULTS, KERNEL_GAS};
use orange_node::extension::NET_REQUEST_IDS;
use orange_node::node::DRIVER_RESTARTS;
use orange_node::{Node, NodeConfig, NodeError, Outbound};
use orange_vm::builder::ModuleBuilder;
use orange_vm::isa::{Cond, Instruction, LoadWidth, Reg};
use orange_vm::status::Termination;

/// The peer the scripted driver asks, and what it sends.
const PEER: [u8; 32] = [0xAB; 32];
const PAYLOAD: [u8; 3] = [0xAB; 3];

/// Where the scripted driver persists a `Response`.
const KEY: [u8; 2] = [0xAB; 2];

/// `TxArrived` hashes start with what the scripted driver is to do: ask
/// [`PEER`] with `net_request`, use every host function that leaves
/// something behind and trap, or write to chain state and halt with an
/// output that is no list of effects.
const ASK: u8 = 1;
const TRAP: u8 = 2;
const GARBLE: u8 = 3;

fn li(rd: Reg, imm: i64) -> Instruction {
    Instruction::Li { rd, imm }
}

/// A kernel whose driver does what `TxArrived` tells it, and persists under
/// [`KEY`] the first four bytes of the input of a `Response`; an empty one
/// it broadcasts too.
fn scripted() -> Vec<u8> {
    const BUF: i64 = 0xFFFC_0000;
    // The peer id, then the answer to every query: status 1, nothing found.
    let mut rodata = PEER.to_vec();
    let answer = orange_abi::types::QueryResult {
        status: 1,
        body: Vec::new(),
    }
    .to_bytes();
    let answer_len = i64::try_from(answer.len()).unwrap();
    rodata.extend(answer);
    // The empty list of effects.
    rodata.push(0);
    let mut b = ModuleBuilder::new().rodata(&rodata);
    let ro = i64::from(b.layout.ro_base);
    let [read, output, persist, timer, broadcast, request, store] = [
        "input_read",
        "output_write",
        "persist_set",
        "timer_set",
        "net_broadcast",
        "net_request",
        "storage_set",
    ]
    .map(|name| b.import(name));
    let call = |import: u32, args: &[i64]| {
        let regs = [Reg::A0, Reg::A1, Reg::A2, Reg::A3];
        let mut code: Vec<Instruction> =
            regs.into_iter().zip(args).map(|(r, a)| li(r, *a)).collect();
        code.push(Instruction::Ecall { import });
        code
    };
    let byte = |off: i64| {
        [
            li(Reg::A4, BUF),
            Instruction::Load {
                width: LoadWidth::Bu,
                rd: Reg::A5,
                rs1: Reg::A4,
                off,
            },
        ]
    };
    let when = |value: u8, block: u32| {
        [
            li(Reg::A6, i64::from(value)),
            Instruction::Branch {
                cond: Cond::Eq,
                rs1: Reg::A5,
                rs2: Reg::A6,
                block,
            },
        ]
    };
    let halt = [Instruction::Halt];
    let nothing = [&call(output, &[ro + 32 + answer_len, 1])[..], &halt].concat();
    let ask = call(request, &[ro, ro, 3]);
    // 0, 1: `kernel_init`, and a query's answer.
    b.block(&halt);
    b.block(&[&call(output, &[ro + 32, answer_len])[..], &halt].concat());
    // 2 to 5: by the input's tag, then by what a `TxArrived` says; anything
    // else falls through to 6, which asks for nothing.
    b.block(&[&call(read, &[BUF, 0, 40])[..], &byte(0), &when(3, 7)].concat());
    b.block(&[&byte(1)[..], &when(ASK, 9)].concat());
    b.block(&when(TRAP, 10));
    b.block(&[&byte(1)[..], &when(GARBLE, 11)].concat());
    b.block(&nothing);
    // 7, 8: a `Response`, by the length of its payload.
    b.block(&[&call(persist, &[ro, 2, BUF, 4])[..], &byte(9), &when(1, 6)].concat());
    b.block(&[&call(broadcast, &[1, ro, 3])[..], &nothing].concat());
    // 9, 10, 11: `ASK`, `TRAP` and `GARBLE`.
    b.block(&[&ask[..], &nothing].concat());
    let trapping = [
        &call(persist, &[ro, 1, ro, 3])[..],
        &call(persist, &[ro, 2, ro, 3]),
        &call(timer, &[7, 5_000]),
        &call(broadcast, &[1, ro, 3]),
        &ask,
        &[Instruction::Trap],
    ];
    b.block(&trapping.concat());
    let garbled = [
        &call(store, &[ro, 2, ro, 3])[..],
        &call(output, &[ro, 1]),
        &halt,
    ];
    b.block(&garbled.concat());
    b.export(exports::INIT, 0)
        .export(exports::QUERY, 1)
        .export(exports::DRIVER_STEP, 2)
        .build()
}

fn run_script(node: &mut Node, op: u8) -> Result<(), NodeError> {
    let mut tx_hash = [0; 32];
    tx_hash[0] = op;
    node.step(Input::TxArrived { tx_hash, size: 0 })
}

fn scripted_node() -> Node {
    let mut node = Node::new(&scripted(), &Genesis::default(), 1_000).unwrap();
    node.start(None).unwrap();
    node
}

fn driver_calls(node: &Node) -> u64 {
    node.telemetry()
        .registry()
        .histogram(&KERNEL_CALL_SECONDS, &[exports::DRIVER_STEP])
        .unwrap()
        .0
}

/// A driver that asks with `net_request` gets the answer, from the peer it
/// asked and no other, as one that emits the `Request` effect does (spec 06
/// §4.2). Before, the request went out without the host noting whom it
/// went to, and every answer to it was dropped.
#[test]
fn a_request_through_the_host_function_is_answered() {
    let mut node = scripted_node();
    run_script(&mut node, ASK).unwrap();
    let request_id = NET_REQUEST_IDS + 1;
    assert_eq!(
        node.take_outbound(),
        [Outbound::Request {
            peer: PEER,
            request_id,
            payload: PAYLOAD.to_vec(),
        }]
    );
    node.response([1; 32], request_id, vec![1]).unwrap();
    assert!(node.persisted().is_empty());
    node.response(PEER, request_id, vec![1]).unwrap();
    assert_eq!(node.persisted()[&KEY[..]], [3, 1, 0, 0]);
}

/// A fault that comes back at every try halts the node, after a bounded
/// number of tries, and leaves nothing of what the faulted calls did (spec
/// 06 §6). Before, the input was dropped, what the
/// call had persisted, armed and sent stayed, and the node went on.
#[test]
fn a_driver_that_goes_on_faulting_halts_the_node() {
    let mut node = scripted_node();
    run_script(&mut node, ASK).unwrap();
    node.response(PEER, NET_REQUEST_IDS + 1, vec![1]).unwrap();
    node.take_outbound();
    let (persisted, before) = (node.persisted(), driver_calls(&node));
    let fault = run_script(&mut node, TRAP).unwrap_err();
    assert_eq!(
        fault,
        NodeError::Kernel {
            export: exports::DRIVER_STEP,
            status: Termination::Trap
        }
    );
    assert_eq!(node.persisted(), persisted);
    assert!(node.timers().is_empty());
    assert!(node.take_outbound().is_empty());
    // The input once, and again after each restart.
    let restarts = u64::from(DRIVER_RESTARTS);
    assert_eq!(driver_calls(&node) - before, 1 + restarts);
    let text = node.metrics_text();
    let faults = format!(
        "orange_kernel_faults_total{{entrypoint=\"kernel_driver_step\",status=\"trap\"}} {}\n",
        1 + restarts
    );
    assert!(text.contains(&faults), "{text}");
    // From then on it says why, and gives the driver nothing.
    assert_eq!(node.upgrades().halted(), Some(&fault));
    assert_eq!(run_script(&mut node, ASK), Err(fault));
    assert_eq!(driver_calls(&node) - before, 1 + restarts);
}

/// An answer that is no list of effects is a fault too, and the chain state
/// its call wrote goes with it (spec 06 §6), though the call halted.
#[test]
fn a_call_whose_answer_does_not_decode_leaves_no_chain_state() {
    let mut node = scripted_node();
    let fault = run_script(&mut node, GARBLE).unwrap_err();
    assert_eq!(fault, NodeError::Decode(exports::DRIVER_STEP));
    assert_eq!(node.upgrades().halted(), Some(&fault));
    assert_eq!(node.state_get(&KEY), None);
}

/// An input whose bytes a peer chose is dropped at its first fault and
/// halts nothing (spec 06 §6): a message of nine million empty transactions
/// has the reference driver run out of memory, and would otherwise stop
/// every validator it was sent to.
#[test]
fn a_peers_input_that_faults_is_dropped() {
    let mut node = Node::open(
        support::v1(),
        &support::genesis(&support::keys(1), UpgradeParams::default(), 10),
        NodeConfig {
            now_ms: 1_000,
            key: Some(support::keys(1)[0].clone()),
            ..NodeConfig::default()
        },
    )
    .unwrap();
    node.start(None).unwrap();
    let inputs = [
        Input::NetworkMessage {
            peer: PEER,
            topic: 1,
            payload: vec![1],
        },
        Input::Request {
            peer: PEER,
            request_id: 1,
            payload: vec![1],
        },
        Input::BlobReceived {
            blob_id: [1; 32],
            payload: vec![1],
        },
    ];
    for input in inputs {
        let before = driver_calls(&node);
        node.starve_driver(&[Some(1)]);
        let fault = node.step(input).unwrap_err();
        assert!(fault.is_out_of_gas());
        assert_eq!(driver_calls(&node) - before, 1);
        assert_eq!(node.upgrades().halted(), None);
        node.tick(node.now_ms() + support::SLOT_MS).unwrap();
    }
    assert_eq!(node.finalized, [1, 2, 3]);
}

/// The driver that faults on an answer gets an empty one in its place, so
/// that it does not wait for ever for what was dropped (spec 06 §6); what it
/// does then goes out, though the step reports the fault. A fault on the
/// empty one, which is the host's, halts the node.
#[test]
fn an_answer_that_faults_is_replaced_by_an_empty_one() {
    let mut node = scripted_node();
    let ask = |node: &mut Node| {
        run_script(node, ASK).unwrap();
        node.take_outbound();
    };
    ask(&mut node);
    let before = driver_calls(&node);
    node.starve_driver(&[Some(1)]);
    let fault = node
        .response(PEER, NET_REQUEST_IDS + 1, vec![1])
        .unwrap_err();
    assert!(fault.is_out_of_gas());
    assert_eq!(driver_calls(&node) - before, 2);
    assert_eq!(node.upgrades().halted(), None);
    assert_eq!(node.persisted()[&KEY[..]], [3, 1, 0, 0]);
    let sent = Outbound::Broadcast {
        topic: 1,
        payload: PAYLOAD.to_vec(),
    };
    assert_eq!(node.take_outbound(), [sent]);
    ask(&mut node);
    node.starve_driver(&[Some(1); 5]);
    let fault = node
        .response(PEER, NET_REQUEST_IDS + 2, vec![1])
        .unwrap_err();
    assert_eq!(node.upgrades().halted(), Some(&fault));
}

/// The reference driver goes on through a fault anywhere in a step: the
/// input that faulted and those behind it are kept, so every block that
/// executed is finalized, in order. Before, a fault in the step after a
/// block's execution lost its `BlockExecuted`, and the block was never
/// finalized.
#[test]
fn a_fault_that_passes_loses_no_input() {
    let mut node = Node::open(
        support::v1(),
        &support::genesis(&support::keys(1), UpgradeParams::default(), 10),
        NodeConfig {
            now_ms: 1_000,
            key: Some(support::keys(1)[0].clone()),
            ..NodeConfig::default()
        },
    )
    .unwrap();
    // The very first call may fault too.
    node.starve_driver(&[Some(1)]);
    node.start(None).unwrap();
    let tick = |node: &mut Node| node.tick(node.now_ms() + support::SLOT_MS).unwrap();
    (0..3).for_each(|_| tick(&mut node));
    let mut faults = 1.0;
    // At its first instruction, and part way: a slot of a lone validator
    // takes the driver three calls, the last on the block it executed.
    for gas in [1, 5_000, 20_000] {
        for ahead in 0..3 {
            // `ahead` calls run, the next one runs out of gas.
            let mut calls = vec![None; ahead];
            calls.push(Some(gas));
            node.starve_driver(&calls);
            tick(&mut node);
            faults += 1.0;
        }
    }
    let bob = support::Wallet::new(2);
    let raw = support::alice().tx(0, bob.address, 5, 21_000, &[]);
    assert_eq!(support::include(&mut node, &raw).status, 1);
    let head = node.block_number().unwrap();
    assert!(head > 9, "{head}");
    assert_eq!(node.finalized, (1..=head).collect::<Vec<_>>());
    let executed: Vec<u64> = node.executed.iter().map(|(h, _)| *h).collect();
    assert_eq!(executed, node.finalized);
    assert_eq!(
        node.telemetry()
            .registry()
            .value(&KERNEL_FAULTS, &[exports::DRIVER_STEP, "out_of_gas"]),
        Some(faults)
    );
}

/// A fault the driver's own state brings back at every slot halts the node
/// too. The input is given again to the driver as it was: started anew, the
/// reference driver would not know that it had asked for the transactions
/// the faulted call was on, take them for nobody's, and fault again at the
/// next slot, for good, with nothing but the fault counter to tell.
#[test]
fn a_fault_that_comes_back_every_slot_halts_the_node() {
    let mut node = Node::open(
        support::v1(),
        &support::genesis(&support::keys(1), UpgradeParams::default(), 10),
        NodeConfig {
            now_ms: 1_000,
            key: Some(support::keys(1)[0].clone()),
            ..NodeConfig::default()
        },
    )
    .unwrap();
    node.start(None).unwrap();
    // Enough to start with, not to propose a block with.
    let started = node
        .telemetry()
        .registry()
        .value(&KERNEL_GAS, &[exports::DRIVER_STEP])
        .unwrap();
    #[allow(clippy::cast_possible_truncation)]
    let started = started as i64;
    node.kernel_gas = started + started / 4;
    let fault = node.tick(node.now_ms() + support::SLOT_MS).unwrap_err();
    assert_eq!(node.upgrades().halted(), Some(&fault));
    assert_eq!(node.block_number().unwrap(), 0);
}
