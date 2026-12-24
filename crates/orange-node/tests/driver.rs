//! What the host does with a consensus driver's calls (spec 06 §4): the
//! network functions it calls directly mean what its effects mean. Against
//! a scripted driver.

use orange_abi::Encode;
use orange_abi::types::{Genesis, Input, exports};
use orange_node::extension::NET_REQUEST_IDS;
use orange_node::{Node, NodeError, Outbound};
use orange_vm::builder::ModuleBuilder;
use orange_vm::isa::{Cond, Instruction, LoadWidth, Reg};

/// The peer the scripted driver asks, and what it sends.
const PEER: [u8; 32] = [0xAB; 32];
const PAYLOAD: [u8; 3] = [0xAB; 3];

/// Where the scripted driver persists a `Response`.
const KEY: [u8; 2] = [0xAB; 2];

/// `TxArrived` hashes start with what the scripted driver is to do: ask
/// [`PEER`] with `net_request`, or use every host function that leaves
/// something behind and trap.
const ASK: u8 = 1;
const TRAP: u8 = 2;

fn li(rd: Reg, imm: i64) -> Instruction {
    Instruction::Li { rd, imm }
}

/// A kernel whose driver does what `TxArrived` tells it, and persists under
/// [`KEY`] the first four bytes of the input of a `Response`.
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
    let [read, output, persist, timer, broadcast, request] = [
        "input_read",
        "output_write",
        "persist_set",
        "timer_set",
        "net_broadcast",
        "net_request",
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
    // 2 to 4: by the input's tag, then by what a `TxArrived` says; anything
    // else falls through to 5, which asks for nothing.
    b.block(&[&call(read, &[BUF, 0, 40])[..], &byte(0), &when(3, 6)].concat());
    b.block(&[&byte(1)[..], &when(ASK, 7)].concat());
    b.block(&when(TRAP, 8));
    b.block(&nothing);
    // 6: a `Response`. 7, 8: `ASK` and `TRAP`.
    b.block(&[&call(persist, &[ro, 2, BUF, 4])[..], &nothing].concat());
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
