//! `orange_status` (spec 20 §3.7): what a tool that works with both heights
//! and Ethereum block numbers needs to know about the chain.

use orange_node::Node;
use serde_json::{Value, json};

use crate::hex::quantity;
use crate::methods::RpcError;

/// `orange_status()`: `base`, what block numbers are ahead of heights, 0 on
/// a chain without an ancestor; `height`, the head's; `slotMs` and `maxTxs`,
/// the genesis parameters. A certificate's height `h` is block `base + h` of
/// `eth_getProof`.
///
/// # Errors
/// A server error if the node fails.
pub fn status(node: &mut Node) -> Result<Value, RpcError> {
    let height = node.block_number()?;
    let params = node.params();
    Ok(json!({
        "base": quantity(u128::from(node.base())),
        "height": quantity(u128::from(height)),
        "slotMs": quantity(u128::from(params.slot_ms)),
        "maxTxs": quantity(u128::from(params.max_txs)),
    }))
}
