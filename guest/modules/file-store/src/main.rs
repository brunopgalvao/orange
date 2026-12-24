//! `file-store`: the kernel module that keeps the chunks of files (spec 24
//! §3), up to 64 KiB each. It holds no policy: payment, ownership, periods
//! and hash checks are the business of its gateway, the one contract it
//! answers, whose address the install's `init` fixes for good.
//!
//! ```solidity
//! interface IFileStore {
//!     function put(uint64 slot, uint16 index, bytes calldata data) external;        // 0x2232a6cb
//!     function get(uint64 slot, uint16 index) external view returns (bytes memory); // 0xf8511f95
//!     function drop(uint64 slot, uint16 count) external;                            // 0x45d32a65
//!     error NotGateway();  // 0xe7e601db
//!     error Absent();      // 0xb0c29e31
//!     error BadArgument(); // 0xf91460be
//! }
//! ```
//!
//! The `module_query` method answers the gateway's 20 bytes and nothing
//! else, whatever it is asked. The module has no hooks.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;

use orange_module::Store;
use orange_module::orange_abi::files::{GATEWAY_KEY, StoreCall, chunk_key, encode_bytes, error};
use orange_module::orange_abi::modules::ModuleCall;

fn handle(call: &ModuleCall, store: &mut Store) -> Result<Vec<u8>, Vec<u8>> {
    handled(call, store).map_err(|e| e.to_vec())
}

fn handled(call: &ModuleCall, store: &mut Store) -> Result<Vec<u8>, [u8; 4]> {
    match call {
        ModuleCall::Init { arg } => {
            if arg.len() != 20 || arg.iter().all(|b| *b == 0) {
                return Err(error::BAD_ARGUMENT);
            }
            store.set(GATEWAY_KEY, arg);
            Ok(Vec::new())
        }
        ModuleCall::Call { context, data, .. } => {
            if store.get(GATEWAY_KEY).as_deref() != Some(&context.caller[..]) {
                return Err(error::NOT_GATEWAY);
            }
            if context.value != 0 {
                return Err(error::BAD_ARGUMENT);
            }
            run(StoreCall::decode(data).ok_or(error::BAD_ARGUMENT)?, store)
        }
        ModuleCall::Query { .. } => store.get(GATEWAY_KEY).ok_or(error::ABSENT),
        ModuleCall::BeginBlock { .. } | ModuleCall::EndBlock { .. } => Err(error::BAD_ARGUMENT),
    }
}

fn run(call: StoreCall<'_>, store: &mut Store) -> Result<Vec<u8>, [u8; 4]> {
    match call {
        StoreCall::Put { slot, index, data } => store.set(&chunk_key(slot, index), data),
        StoreCall::Get { slot, index } => {
            return store
                .get(&chunk_key(slot, index))
                .map(|chunk| encode_bytes(&chunk))
                .ok_or(error::ABSENT);
        }
        StoreCall::Drop { slot, count } => {
            for index in 0..count {
                store.delete(&chunk_key(slot, index));
            }
        }
    }
    Ok(Vec::new())
}

orange_module::module!(handle);
