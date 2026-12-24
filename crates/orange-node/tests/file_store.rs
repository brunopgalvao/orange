//! The kernel module `file-store` end to end (spec 24 §3): chunks kept,
//! read and dropped through the reference kernel, every refusal and limit,
//! what a revert leaves, an install by governance, and the gas of a full
//! chunk's `put` and `get`.
//!
//! The module is `guest/modules/file-store` (fixture `file-store.elf`,
//! built by `tools/build-guest.sh`); its gateway here is
//! `fixtures/modules/FileGateway.sol`, which lets everyone through.

mod support;

use std::sync::OnceLock;

use orange_abi::chain::{
    Allocation, CallRequest, CallResult, GenesisParams, Receipt, StorageSlot, call_status,
};
use orange_abi::codec::Seq;
use orange_abi::files::{
    CHUNK_LEN, GATEWAY_KEY, MAX_CHUNKS, PUT_SELECTOR, StoreCall, chunk_key, encode_bytes, error,
};
use orange_abi::modules::{
    self, CallContext, Install, MODULE_ADDRESS, ModuleCall, ModuleOutput, ModuleQuery, Write,
    capability,
};
use orange_abi::types::{Genesis, ModuleInstall, QueryResult};
use orange_abi::{Decode, Encode};
use orange_host::code::code_key;
use orange_host::hash::keccak256;
use orange_host::{Executor, Flags, ModuleCache};
use orange_node::node::QUERY_GAS;
use orange_node::{ChainState, Node, NodeConfig, NodeError, Sim};
use orange_vm::host::Capability;
use support::{
    CHAIN_ID, ETHER, SLOT_MS, STAGE_GAS, alice, governance, governed, include, keys, run_until,
    stage_actions, v1,
};

const STORE_ELF: &[u8] = include_bytes!("fixtures/file-store.elf");
const GATEWAY_RUNTIME: &str = include_str!("fixtures/modules/FileGateway.runtime");

/// The module, installed for `GATEWAY`.
const STORE: [u8; 20] = [0x51; 20];
/// The Solidity gateway, with `STORE` in slot 0.
const GATEWAY: [u8; 20] = [0x52; 20];
/// The module by designator only: never initialized, so without a gateway.
const BARE: [u8; 20] = [0x53; 20];
/// The module installed for `GATEWAY` with hooks it does not have.
const HOOKED: [u8; 20] = [0x54; 20];

/// Gas limit of every call: above the calldata floor of a full chunk.
const GAS: u64 = 3_000_000;

fn store() -> &'static [u8] {
    static MODULE: OnceLock<Vec<u8>> = OnceLock::new();
    MODULE.get_or_init(|| {
        orange_recompile::recompile(
            &orange_recompile::Input::load(STORE_ELF).unwrap(),
            &orange_recompile::Options::default(),
        )
        .unwrap()
    })
}

fn account(address: [u8; 20], code: &[u8]) -> Allocation {
    Allocation {
        address,
        code: code.to_vec(),
        ..Allocation::default()
    }
}

fn install(address: [u8; 20], capabilities: u64, init: &[u8]) -> ModuleInstall {
    ModuleInstall {
        address,
        code_hash: keccak256(store()),
        capabilities,
        init: init.to_vec(),
    }
}

fn genesis(init: &[u8]) -> Genesis {
    let runtime = GATEWAY_RUNTIME.trim();
    let code: Vec<u8> = (0..runtime.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&runtime[i..i + 2], 16).unwrap())
        .collect();
    let rich = |address| Allocation {
        address,
        balance: 100 * ETHER,
        ..Allocation::default()
    };
    let params = GenesisParams {
        slot_ms: SLOT_MS,
        max_txs: 16,
        allocations: Seq(vec![
            rich(alice().address),
            account(STORE, store()),
            Allocation {
                balance: ETHER,
                storage: Seq(vec![StorageSlot {
                    key: [0; 32],
                    value: modules::namespace(&STORE),
                }]),
                ..account(GATEWAY, &code)
            },
            account(BARE, &modules::designator(&keccak256(store()))),
            account(HOOKED, store()),
        ]),
        upgrades: governed(1, 0),
        ..GenesisParams::default()
    };
    Genesis {
        chain_id: CHAIN_ID,
        fee_schedule: vec![],
        modules: Seq(vec![
            install(STORE, 0, init),
            install(HOOKED, capability::HOOKS, &GATEWAY),
        ]),
        params: params.to_bytes(),
        validators: Sim::validator_set(&keys(1)).to_bytes(),
    }
}

fn open(init: &[u8]) -> Result<Node, NodeError> {
    let config = NodeConfig {
        now_ms: 1_000,
        key: Some(keys(1)[0].clone()),
        ..NodeConfig::default()
    };
    let mut node = Node::open(v1(), &genesis(init), config)?;
    node.start(None)?;
    Ok(node)
}

fn start() -> Node {
    open(&GATEWAY).unwrap()
}

/// `eth_call` from any address, contracts included.
fn call(node: &mut Node, from: [u8; 20], to: [u8; 20], value: u128, data: &[u8]) -> CallResult {
    node.call(&CallRequest {
        from,
        to: Some(to),
        value,
        data: data.to_vec(),
        gas: GAS,
        ..CallRequest::default()
    })
    .unwrap()
}

/// `call` to a gateway function that takes the arguments of a store call.
fn through(signature: &str, call: StoreCall<'_>) -> Vec<u8> {
    let mut data = call.encode();
    data[..4].copy_from_slice(&keccak256(signature.as_bytes())[..4]);
    data
}

/// A transaction from Alice to the gateway.
fn send(node: &mut Node, data: &[u8]) -> Receipt {
    let wallet = alice();
    let nonce = node.account(&wallet.address).unwrap().nonce;
    include(node, &wallet.tx(nonce, GATEWAY, 0, GAS, data))
}

fn put(node: &mut Node, slot: u64, index: u16, data: &[u8]) {
    let receipt = send(node, &StoreCall::Put { slot, index, data }.encode());
    assert_eq!(receipt.status, 1, "{slot} {index} {}", data.len());
}

fn drop_chunks(node: &mut Node, slot: u64, count: u16) {
    assert_eq!(
        send(node, &StoreCall::Drop { slot, count }.encode()).status,
        1
    );
}

/// The chunk as the gateway reads it, or `None` if the store has none.
fn get(node: &mut Node, slot: u64, index: u16) -> Option<Vec<u8>> {
    let data = StoreCall::Get { slot, index }.encode();
    let r = call(node, alice().address, GATEWAY, 0, &data);
    if r.status == call_status::REVERT {
        assert_eq!(r.output, error::ABSENT);
        return None;
    }
    assert_eq!(r.status, call_status::SUCCESS);
    let len = u32::from_be_bytes(r.output[60..64].try_into().unwrap()) as usize;
    let chunk = r.output[64..64 + len].to_vec();
    assert_eq!(r.output, encode_bytes(&chunk));
    Some(chunk)
}

/// The full key of a chunk in chain state.
fn state_key(module: &[u8; 20], slot: u64, index: u16) -> Vec<u8> {
    [&modules::namespace(module)[..], &chunk_key(slot, index)].concat()
}

fn query(node: &mut Node, address: [u8; 20], data: &[u8]) -> QueryResult {
    let q = ModuleQuery {
        address,
        data: data.to_vec(),
    };
    node.query(modules::query::MODULE_QUERY, &q.to_bytes())
        .unwrap()
}

/// Bytes with no zero among them: the dearest calldata.
fn dense(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from(i % 255 + 1).unwrap())
        .collect()
}

#[test]
fn chunks_of_every_size_read_back() {
    let mut node = start();
    let full = dense(CHUNK_LEN);
    let sizes = [1, 31, 32, 33, CHUNK_LEN - 1, CHUNK_LEN];
    for (index, len) in (0u16..).zip(sizes) {
        put(&mut node, 7, index, &full[..len]);
    }
    for (index, len) in (0u16..).zip(sizes) {
        assert_eq!(
            get(&mut node, 7, index).as_deref(),
            Some(&full[..len]),
            "{len}"
        );
        assert_eq!(
            node.state_get(&state_key(&STORE, 7, index)).as_deref(),
            Some(&full[..len])
        );
    }
    // The ends of both ranges, and a chunk put again.
    for (slot, index) in [(0, 0), (0, MAX_CHUNKS - 1), (u64::MAX, MAX_CHUNKS - 1)] {
        assert_eq!(get(&mut node, slot, index), None);
        put(&mut node, slot, index, b"first");
        put(&mut node, slot, index, b"2nd");
        assert_eq!(get(&mut node, slot, index), Some(b"2nd".to_vec()));
    }
    assert_eq!(get(&mut node, 7, 6), None);
    assert_eq!(get(&mut node, 8, 0), None);
}

#[test]
fn only_the_gateway_is_served() {
    let mut node = start();
    put(&mut node, 1, 0, b"kept");
    let calls = [
        StoreCall::Put {
            slot: 1,
            index: 0,
            data: b"other",
        }
        .encode(),
        StoreCall::Get { slot: 1, index: 0 }.encode(),
        StoreCall::Drop { slot: 1, count: 1 }.encode(),
        b"junk".to_vec(),
        vec![],
    ];
    let wallet = alice();
    for (nonce, data) in (1..).zip(&calls) {
        for from in [wallet.address, [0; 20], STORE] {
            let r = call(&mut node, from, STORE, 0, data);
            assert_eq!(
                (r.status, &r.output[..]),
                (call_status::REVERT, &error::NOT_GATEWAY[..])
            );
        }
        // Without a gateway nobody is served, not even the zero address.
        for from in [GATEWAY, [0; 20]] {
            let r = call(&mut node, from, BARE, 0, data);
            assert_eq!(
                (r.status, &r.output[..]),
                (call_status::REVERT, &error::NOT_GATEWAY[..])
            );
        }
        let receipt = include(&mut node, &wallet.tx(nonce, STORE, 0, GAS, data));
        assert_eq!(receipt.status, 0);
    }
    // The caller is checked before the value.
    let r = call(&mut node, wallet.address, STORE, 1, &calls[0]);
    assert_eq!(
        (r.status, &r.output[..]),
        (call_status::REVERT, &error::NOT_GATEWAY[..])
    );
    assert_eq!(get(&mut node, 1, 0), Some(b"kept".to_vec()));
    // A module runs only as its own account.
    let data = through(
        "delegateGet(uint64,uint16)",
        StoreCall::Get { slot: 1, index: 0 },
    );
    let r = call(&mut node, wallet.address, GATEWAY, 0, &data);
    assert_eq!((r.status, r.output), (call_status::SUCCESS, vec![0; 32]));
}

#[test]
fn calls_outside_the_limits_are_refused() {
    let mut node = start();
    let long = dense(CHUNK_LEN + 1);
    let good = StoreCall::Put {
        slot: 1,
        index: 0,
        data: b"abc",
    }
    .encode();
    let changed = |at: usize, byte: u8| {
        let mut data = good.clone();
        data[at] = byte;
        data
    };
    let encoded = |slot, index, data| StoreCall::Put { slot, index, data }.encode();
    let refused = [
        ("an empty chunk", encoded(1, 0, &[])),
        ("a chunk too long", encoded(1, 0, &long)),
        ("chunk 256", encoded(1, MAX_CHUNKS, b"abc")),
        (
            "reading chunk 256",
            StoreCall::Get {
                slot: 1,
                index: MAX_CHUNKS,
            }
            .encode(),
        ),
        (
            "dropping 257 chunks",
            StoreCall::Drop {
                slot: 1,
                count: MAX_CHUNKS + 1,
            }
            .encode(),
        ),
        ("a slot above u64", changed(4 + 23, 1)),
        ("an index above u16", changed(4 + 32 + 29, 1)),
        ("another offset", changed(4 + 64 + 31, 128)),
        ("dirty padding", changed(good.len() - 1, 1)),
        ("a cut call", good[..good.len() - 1].to_vec()),
        ("bytes behind", [&good[..], &[0; 32]].concat()),
        ("a bare selector", PUT_SELECTOR.to_vec()),
        ("an unknown selector", changed(0, 0)),
        ("no calldata", vec![]),
    ];
    for (what, data) in &refused {
        let r = call(&mut node, GATEWAY, STORE, 0, data);
        assert_eq!(
            (r.status, &r.output[..]),
            (call_status::REVERT, &error::BAD_ARGUMENT[..]),
            "{what}"
        );
    }
    // The module would keep value for ever: it takes none.
    let r = call(&mut node, GATEWAY, STORE, 1, &good);
    assert_eq!(
        (r.status, &r.output[..]),
        (call_status::REVERT, &error::BAD_ARGUMENT[..])
    );
    let r = call(&mut node, GATEWAY, STORE, 0, &good);
    assert_eq!((r.status, r.output), (call_status::SUCCESS, vec![]));
    // The refusals reach through a gateway, and store nothing.
    for data in [
        encoded(1, 0, &[]),
        encoded(1, 0, &long),
        encoded(1, 256, b"abc"),
    ] {
        assert_eq!(send(&mut node, &data).status, 0);
    }
    assert_eq!(get(&mut node, 1, 0), None);
    assert_eq!(node.state_get(&state_key(&STORE, 1, 0)), None);
    assert_eq!(node.state_get(&state_key(&STORE, 1, MAX_CHUNKS)), None);
}

#[test]
fn a_reverted_put_leaves_nothing() {
    let mut node = start();
    let chunk = dense(CHUNK_LEN);
    let one = StoreCall::Put {
        slot: 3,
        index: 0,
        data: &chunk,
    };
    let receipt = send(
        &mut node,
        &through("putThenRevert(uint64,uint16,bytes)", one),
    );
    assert_eq!(receipt.status, 0);
    let receipt = send(
        &mut node,
        &through("putInRevertedFrame(uint64,uint16,bytes)", one),
    );
    assert_eq!(receipt.status, 1);
    // A static call may not write.
    let data = through("staticPut(uint64,uint16,bytes)", one);
    let r = call(&mut node, alice().address, GATEWAY, 0, &data);
    assert_eq!((r.status, r.output), (call_status::SUCCESS, vec![0; 32]));
    assert_eq!(get(&mut node, 3, 0), None);
    assert_eq!(node.state_get(&state_key(&STORE, 3, 0)), None);
    // Too little gas for the write: the call fails whole.
    let r = node
        .call(&CallRequest {
            from: GATEWAY,
            to: Some(STORE),
            data: StoreCall::Put {
                slot: 3,
                index: 0,
                data: &vec![0; CHUNK_LEN],
            }
            .encode(),
            gas: 1_000_000,
            ..CallRequest::default()
        })
        .unwrap();
    assert_eq!((r.status, r.gas_used), (call_status::HALT, 1_000_000));
}

#[test]
fn a_transaction_sees_its_own_chunks() {
    let mut node = start();
    let chunk = dense(1_000);
    // putTwoDropOne(uint64,bytes): the arguments of `put` without the index.
    let mut data = keccak256(b"putTwoDropOne(uint64,bytes)")[..4].to_vec();
    data.extend_from_slice(&modules::namespace(&[0; 20]));
    data[35] = 9;
    data.extend_from_slice(&[0; 32]);
    data[67] = 64;
    data.extend_from_slice(&encode_bytes(&chunk)[32..]);
    let r = call(&mut node, alice().address, GATEWAY, 0, &data);
    let mut both = [0; 64];
    (both[31], both[63]) = (1, 1);
    assert_eq!((r.status, r.output), (call_status::SUCCESS, both.to_vec()));
    assert_eq!(send(&mut node, &data).status, 1);
    assert_eq!(get(&mut node, 9, 0), None);
    assert_eq!(get(&mut node, 9, 1), Some(chunk));
}

#[test]
fn drop_removes_exactly_what_it_names() {
    let mut node = start();
    for (slot, index) in [(4, 0), (4, 1), (4, 2), (4, 255), (3, 0), (5, 0), (260, 0)] {
        put(&mut node, slot, index, b"x");
    }
    let held = |node: &mut Node| {
        [(4, 0), (4, 1), (4, 2), (4, 255), (3, 0), (5, 0), (260, 0)]
            .map(|(slot, index)| node.state_get(&state_key(&STORE, slot, index)).is_some())
    };
    drop_chunks(&mut node, 4, 0);
    assert_eq!(held(&mut node), [true; 7]);
    drop_chunks(&mut node, 4, 2);
    assert_eq!(
        held(&mut node),
        [false, false, true, true, true, true, true]
    );
    drop_chunks(&mut node, 4, MAX_CHUNKS);
    assert_eq!(
        held(&mut node),
        [false, false, false, false, true, true, true]
    );
    assert_eq!(get(&mut node, 4, 255), None);
    // Dropping what is not there does nothing, and the slot can be used again.
    drop_chunks(&mut node, 4, MAX_CHUNKS);
    put(&mut node, 4, 0, b"again");
    assert_eq!(get(&mut node, 4, 0), Some(b"again".to_vec()));
}

#[test]
fn queries_tell_the_gateway_and_nothing_else() {
    let mut node = start();
    put(&mut node, 1, 0, b"public, but not through here");
    for data in [
        StoreCall::Get { slot: 1, index: 0 }.encode(),
        chunk_key(1, 0).to_vec(),
        vec![],
    ] {
        let r = query(&mut node, STORE, &data);
        assert_eq!((r.status, r.body), (0, GATEWAY.to_vec()));
    }
    let r = query(&mut node, BARE, b"");
    assert_eq!((r.status, &r.body[..]), (4, &error::ABSENT[..]));
}

#[test]
fn the_gateway_is_an_address_of_20_bytes_fixed_at_install() {
    for init in [&[][..], &[0x52; 19], &[0x52; 21], &[0; 20]] {
        assert!(
            matches!(
                open(init).err(),
                Some(NodeError::Kernel {
                    export: "kernel_init",
                    ..
                })
            ),
            "{init:?}"
        );
    }
    // Hooks, granted by mistake, revert and change nothing.
    let mut node = start();
    run_until(&mut node, 20, &mut |n| n.block_number().unwrap() >= 3);
    for module in [STORE, HOOKED] {
        assert_eq!(query(&mut node, module, b"").body, GATEWAY);
        let key = [&modules::namespace(&module)[..], GATEWAY_KEY].concat();
        assert_eq!(node.state_get(&key), Some(GATEWAY.to_vec()));
    }
}

#[test]
fn governance_installs_the_module() {
    let mut node = start();
    let gov = governance();
    // The same program under a hash of its own, so not yet in state.
    let mut code = store().to_vec();
    code.extend_from_slice(&[0x7F, 1, 0x55]);
    let mut nonce = 0;
    for action in stage_actions(&code) {
        assert_eq!(include(&mut node, &gov.action(nonce, &action)).status, 1);
        nonce += 1;
    }
    let target = [0x55; 20];
    let mut send = |node: &mut Node, init: &[u8]| {
        let install = Install {
            target,
            code_hash: keccak256(&code),
            capabilities: 0,
            init: init.to_vec(),
        };
        nonce += 1;
        include(
            node,
            &gov.tx(nonce - 1, MODULE_ADDRESS, 0, STAGE_GAS, &install.encode()),
        )
        .status
    };
    assert_eq!(send(&mut node, b"no address"), 0);
    assert_eq!(send(&mut node, &GATEWAY), 1);
    assert_eq!(send(&mut node, &alice().address), 0, "fixed for good");
    assert_eq!(query(&mut node, target, b"").body, GATEWAY);
}

/// The VM gas the module uses for `data` from the gateway, run directly on
/// a host executor over `held`, the chunk 0 of slot 1. The call must succeed:
/// the gas of a refusal is no measurement.
fn module_vm_gas(data: &[u8], held: Option<&[u8]>) -> u64 {
    let mut exec = Executor::new(ModuleCache::default(), ChainState::default());
    let code_hash = keccak256(store());
    let ns = modules::namespace(&STORE);
    exec.state_mut().set(&code_key(&code_hash), store());
    exec.state_mut()
        .set(&[&ns[..], GATEWAY_KEY].concat(), &GATEWAY);
    if let Some(chunk) = held {
        exec.state_mut().set(&state_key(&STORE, 1, 0), chunk);
    }
    let input = ModuleCall::Call {
        context: CallContext {
            address: STORE,
            caller: GATEWAY,
            value: 0,
            height: 1,
            timestamp: 1,
            is_static: false,
        },
        data: data.to_vec(),
        pending: Seq(vec![]),
    };
    let result = exec.call(
        &code_hash,
        ns,
        &input.to_bytes(),
        1 << 30,
        Capability::Sandboxed,
        Flags {
            privileged: false,
            static_call: true,
        },
    );
    let output = ModuleOutput::from_bytes(&result.output).unwrap();
    assert_eq!(output.status, modules::status::RETURN);
    result.gas_used
}

/// The least query budget in which the gateway reads the full chunk 0 of slot 1.
fn read_budget(node: &mut Node) -> i64 {
    let request = CallRequest {
        from: alice().address,
        to: Some(GATEWAY),
        data: StoreCall::Get { slot: 1, index: 0 }.encode(),
        gas: GAS,
        ..CallRequest::default()
    };
    let (mut low, mut high) = (0, QUERY_GAS);
    while high - low > 1 {
        let middle = i64::midpoint(low, high);
        node.query_gas = middle;
        match node.call(&request) {
            Ok(r) if r.status == call_status::SUCCESS => high = middle,
            _ => low = middle,
        }
    }
    node.query_gas = QUERY_GAS;
    high
}

/// The numbers of spec 24 §4.
#[test]
fn a_full_chunk_s_gas_is_pinned() {
    let mut node = start();
    let chunk = dense(CHUNK_LEN);
    let data = StoreCall::Put {
        slot: 1,
        index: 0,
        data: &chunk,
    }
    .encode();
    let zeros = StoreCall::Put {
        slot: 1,
        index: 0,
        data: &vec![0; CHUNK_LEN],
    }
    .encode();
    let write = modules::write_gas(&[Write {
        key: chunk_key(1, 0).to_vec(),
        value: Some(chunk.clone()),
    }]);
    let put_vm = module_vm_gas(&data, None);
    // The execution measured below with zero bytes is that of any bytes.
    assert_eq!(module_vm_gas(&zeros, None), put_vm);
    let read = StoreCall::Get { slot: 1, index: 0 }.encode();
    let get_vm = module_vm_gas(&read, Some(&chunk));

    // Bytes that are all zero cost least as calldata, so what the
    // transaction pays is its execution, not the calldata floor.
    let priced = |data: &[u8], zero: u64, other: u64| -> u64 {
        let bytes = data.iter().map(|b| if *b == 0 { zero } else { other });
        21_000 + bytes.sum::<u64>()
    };
    let standard = |data: &[u8]| priced(data, 4, 16);
    let executed = send(&mut node, &zeros).gas_used - standard(&zeros);
    let receipt = send(&mut node, &data);
    assert_eq!(receipt.status, 1);
    let reading = call(&mut node, alice().address, GATEWAY, 0, &read);
    assert_eq!(reading.output, encode_bytes(&chunk));
    let budget = u64::try_from(read_budget(&mut node)).unwrap();
    let native = |vm: u64| modules::CALL_GAS + modules::evm_gas(vm);
    let drop_all = send(
        &mut node,
        &StoreCall::Drop {
            slot: 1,
            count: MAX_CHUNKS,
        }
        .encode(),
    );
    let measured = [
        ("module, put, VM gas", put_vm),
        ("native call, put", native(put_vm) + write),
        ("through a gateway, put, execution", executed),
        (
            "standard calldata and execution",
            standard(&data) + executed,
        ),
        ("transaction, put", receipt.gas_used),
        ("module, get, VM gas", get_vm),
        ("native call, get", native(get_vm)),
        ("eth_call, get", reading.gas_used),
        ("transaction, drop of 256", drop_all.gas_used),
    ];
    assert_eq!(write, 1_234_400);
    assert_eq!(
        measured,
        [
            ("module, put, VM gas", 524_916),
            ("native call, put", 1_260_746),
            ("through a gateway, put, execution", 1_287_214),
            ("standard calldata and execution", 2_357_402),
            ("transaction, put", 2_643_970),
            ("module, get, VM gas", 390_295),
            ("native call, get", 19_615),
            ("eth_call, get", 157_784),
            ("transaction, drop of 256", 1_515_558),
        ]
    );
    // The transaction pays the calldata floor (EIP-7623), not its execution.
    assert_eq!(receipt.gas_used, priced(&data, 10, 40));
    // Most of a read's query budget is the kernel's, whose code changes
    // with every version, so this is a bound: 2 168 656 on 2026-12-24.
    assert!(budget < 3_000_000, "{budget} of {QUERY_GAS}");
}
