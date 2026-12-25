//! Kernel modules (spec 16): installs at genesis and by governance, the
//! registry, block hooks, `module_query`, and invoking a module through the
//! host.

use alloc::vec;
use alloc::vec::Vec;

use orange_abi::chain::{GenesisParams, Log};
use orange_abi::codec::Seq;
use orange_abi::modules::{
    self, Install, ModuleCall, ModuleOutput, ModuleQuery, ModuleRecord, Write, capability, keys,
    status,
};
use orange_abi::types::{Address, Genesis, Hash, QueryResult};
use orange_abi::{Decode, Encode};
use orange_guest::host;

use crate::evm;
use crate::state;

/// What an invoke of a module produced.
pub struct Invoked {
    /// The module's output, if it halted with a well-formed one.
    pub output: Option<ModuleOutput>,
    /// VM gas the module used.
    pub gas_used: u64,
}

/// `invoke` flag bits (spec 05 §4.4).
const PRIVILEGED: u64 = 1;
const STATIC: u64 = 2;

/// The VM gas this kernel instance has left.
pub fn gas_remaining() -> u64 {
    // SAFETY: no arguments.
    unsafe { host::__orange_import_gas_remaining() }
}

/// Invokes the module `code_hash` static under `namespace`, with the
/// `Privileged` set if `privileged`. The output counts only if the module
/// halted and its output decodes with a known status and a valid write set.
pub fn invoke(
    code_hash: &Hash,
    namespace: &Hash,
    input: &[u8],
    gas_limit: u64,
    privileged: bool,
) -> Invoked {
    let flags = STATIC | if privileged { PRIVILEGED } else { 0 };
    // SAFETY: valid pointers into our own buffers of the stated sizes.
    let result = unsafe {
        host::__orange_import_invoke(
            code_hash.as_ptr(),
            namespace.as_ptr(),
            input.as_ptr(),
            input.len() as u32,
            gas_limit,
            flags,
        )
    };
    if result.a0 != 0 {
        return Invoked {
            output: None,
            gas_used: result.a1,
        };
    }
    // SAFETY: no arguments, then a buffer of the reported length.
    let bytes = unsafe {
        let len = host::__orange_import_invoke_output_len() as usize;
        let mut buf = vec![0u8; len];
        host::__orange_import_invoke_output_read(buf.as_mut_ptr(), 0, len as u32);
        buf
    };
    let output = ModuleOutput::from_bytes(&bytes).ok().filter(|o| {
        (o.status == status::RETURN || o.status == status::REVERT)
            && modules::writes_valid(&o.writes.0, !privileged)
    });
    Invoked {
        output,
        gas_used: result.a1,
    }
}

/// The stored key a write of the module with `ns` names: its namespace in
/// front for a sandboxed module, the key as is for a privileged one.
fn stored_key(ns: Option<&Hash>, key: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(32 + key.len());
    if let Some(ns) = ns {
        k.extend_from_slice(ns);
    }
    k.extend_from_slice(key);
    k
}

/// Applies a write set in order.
pub fn apply(ns: Option<&Hash>, writes: &[Write]) {
    for w in writes {
        let key = stored_key(ns, &w.key);
        match &w.value {
            Some(v) => state::set_raw(&key, v),
            None => state::delete(&key),
        }
    }
}

/// The addresses of installed modules, ascending. Nothing bounds their number
/// and none is ever removed, so the list is kept in pieces.
fn installed() -> Vec<Address> {
    state::get_long(keys::MODULES)
        .map(|b| {
            Seq::from_bytes(&b)
                .unwrap_or_else(|_| orange_guest::trap())
                .0
        })
        .unwrap_or_default()
}

/// The record of the module at `address`.
pub fn record(address: &Address) -> Option<ModuleRecord> {
    state::get(&keys::module(address))
}

/// Runs a kernel-invoked entry (`init` or a hook) of an installed module and
/// applies its writes; whether it returned.
fn run_entry(address: &Address, record: &ModuleRecord, call: &ModuleCall) -> bool {
    let privileged = record.capabilities & capability::PRIVILEGED != 0;
    let ns = modules::namespace(address);
    let invoked = invoke(
        &record.code_hash,
        &ns,
        &call.to_bytes(),
        modules::HOOK_GAS,
        privileged,
    );
    match invoked.output {
        Some(out) if out.status == status::RETURN => {
            apply((!privileged).then_some(&ns), &out.writes.0);
            true
        }
        _ => false,
    }
}

/// Addresses in the system range `0x0000…0000` to `0x0000…FFFF` hold the
/// precompiles and the system addresses; no module goes there.
fn system_address(address: &Address) -> bool {
    address[..18].iter().all(|b| *b == 0)
}

/// Installs the module `code_hash`, whose code is already at `code/` ‖ hash,
/// at `address`: runs its `init`, and only if that returns records it and
/// gives the account the designator as its code. Whether it was installed.
fn install(
    address: &Address,
    code_hash: &Hash,
    capabilities: u64,
    init: &[u8],
    height: u64,
) -> bool {
    let record = ModuleRecord {
        code_hash: *code_hash,
        capabilities,
        installed_at: height,
    };
    if !run_entry(address, &record, &ModuleCall::Init { arg: init.to_vec() }) {
        return false;
    }
    let designator = modules::designator(code_hash);
    let designator_hash = state::keccak256(&designator);
    state::set_raw(&state::code_key(&designator_hash), &designator);
    let mut account = state::account(address);
    account.code_hash = designator_hash;
    state::set_account(address, &account);
    state::set(&keys::module(address), &record);
    let mut list = installed();
    if let Err(at) = list.binary_search(address) {
        list.insert(at, *address);
    }
    state::set_long(keys::MODULES, &Seq(list).to_bytes());
    true
}

/// Installs the genesis modules (spec 16 §4.1), after the allocations: each
/// module's bytes arrived as the code of the allocation at its address.
/// Traps on anything that would leave the chain without the module, and on
/// EVM storage for a native contract: slot 0 of its storage tracks its
/// writes within a transaction (spec 16 §5.4) and must start at zero.
pub fn init(genesis: &Genesis) {
    let params =
        GenesisParams::from_bytes(&genesis.params).unwrap_or_else(|_| orange_guest::trap());
    for a in &params.allocations.0 {
        let native = modules::designated(&a.code).is_some()
            || genesis.modules.0.iter().any(|m| m.address == a.address);
        if native && a.storage.0.iter().any(|slot| slot.value != [0; 32]) {
            orange_guest::trap();
        }
    }
    for m in &genesis.modules.0 {
        let account = state::account(&m.address);
        let size = state::get_raw(&state::code_key(&m.code_hash)).map_or(0, |c| c.len());
        if m.capabilities & !capability::KNOWN != 0
            || system_address(&m.address)
            || account.code_hash != m.code_hash
            || size == 0
            || size > modules::MAX_MODULE_SIZE
        {
            orange_guest::trap();
        }
        if !install(&m.address, &m.code_hash, m.capabilities, &m.init, 0) {
            orange_guest::trap();
        }
    }
}

fn hooks(call: &ModuleCall) {
    for address in installed() {
        if let Some(record) = record(&address)
            && record.capabilities & capability::HOOKS != 0
        {
            // A hook that fails changes nothing; the block goes on.
            run_entry(&address, &record, call);
        }
    }
}

/// The `begin_block` hooks, before the block's first transaction.
pub fn begin_block(height: u64, timestamp_ms: u64) {
    hooks(&ModuleCall::BeginBlock {
        height,
        timestamp_ms,
    });
}

/// The `end_block` hooks, after the block's last transaction.
pub fn end_block(height: u64, timestamp_ms: u64) {
    hooks(&ModuleCall::EndBlock {
        height,
        timestamp_ms,
    });
}

/// `stager`'s upload of `code_hash` (spec 13 §3): chunks from 0 up to the
/// first missing one, concatenated.
fn staged(stager: &Address, code_hash: &Hash) -> Vec<u8> {
    let mut code = Vec::new();
    let mut index = 0;
    while let Some(chunk) = state::get_raw(&orange_upgrade::keys::chunk(stager, code_hash, index)) {
        code.extend_from_slice(&chunk);
        index += 1;
    }
    code
}

/// A governance install (spec 16 §4.2), authorized by `governance.rs`, of
/// code from `stager`'s upload unless the module is in state: the
/// `ModuleInstalled` log if it went through, `None` with nothing changed if
/// any of its checks failed.
pub fn install_action(action: &Install, stager: &Address, height: u64) -> Option<Log> {
    let target = &action.target;
    let account = state::account(target);
    if action.capabilities & !capability::HOOKS != 0
        || system_address(target)
        || account.code_hash != [0; 32]
        || account.nonce != 0
        || record(target).is_some()
    {
        return None;
    }
    let key = state::code_key(&action.code_hash);
    let present = state::get_raw(&key).is_some();
    if !present {
        let code = staged(stager, &action.code_hash);
        if code.is_empty()
            || code.len() > modules::MAX_MODULE_SIZE
            || state::keccak256(&code) != action.code_hash
        {
            return None;
        }
        state::set_raw(&key, &code);
    }
    if !install(
        target,
        &action.code_hash,
        action.capabilities,
        &action.init,
        height,
    ) {
        if !present {
            state::delete(&key);
        }
        return None;
    }
    let mut caps = [0u8; 32];
    caps[24..].copy_from_slice(&action.capabilities.to_be_bytes());
    Some(Log {
        address: modules::MODULE_ADDRESS,
        topics: Seq(vec![
            modules::INSTALLED_TOPIC,
            modules::namespace(target),
            action.code_hash,
        ]),
        data: caps.to_vec(),
    })
}

/// The module queries; `None` for any other method.
pub fn query(method: &str, params: &[u8]) -> Option<QueryResult> {
    let result = |status: u32, body: Vec<u8>| Some(QueryResult { status, body });
    match method {
        modules::query::MODULE => match Address::from_bytes(params) {
            Ok(address) => {
                record(&address).map_or_else(|| result(1, Vec::new()), |r| result(0, r.to_bytes()))
            }
            Err(_) => result(2, Vec::new()),
        },
        modules::query::MODULE_QUERY => {
            let Ok(q) = ModuleQuery::from_bytes(params) else {
                return result(2, Vec::new());
            };
            let Some(code_hash) = modules::designated(&evm::code(&q.address)) else {
                return result(1, Vec::new());
            };
            let call = ModuleCall::Query { data: q.data };
            let invoked = invoke(
                &code_hash,
                &modules::namespace(&q.address),
                &call.to_bytes(),
                gas_remaining() / 2,
                false,
            );
            match invoked.output {
                Some(out) if out.status == status::RETURN => result(0, out.data),
                Some(out) => result(4, out.data),
                None => result(5, Vec::new()),
            }
        }
        _ => None,
    }
}
