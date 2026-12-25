//! The bulk lane of the reference kernel (spec 06 §5.2): a hard share of
//! every block for calls of one function of one contract, such as the upload
//! of a file's chunk (spec 24), in bytes, gas and number of transactions,
//! and the removal of those transactions' bodies from state some blocks
//! later. A chain has no lane until governance sets one. Shared by the
//! kernel and the node, so that both count the same.

use alloc::vec::Vec;

use crate::codec::{Decode, DecodeError, Decoder, Encode, Encoder};
use crate::governance::is_system;
use crate::types::Address;

macro_rules! record {
    ($(#[$meta:meta])* $name:ident { $($(#[$fmeta:meta])* $field:ident : $ty:ty),* $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Default)]
        pub struct $name {
            $($(#[$fmeta])* pub $field: $ty,)*
        }
        impl Encode for $name {
            fn encode(&self, e: &mut Encoder) {
                $(self.$field.encode(e);)*
            }
        }
        impl Decode for $name {
            fn decode(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
                Ok($name { $($field: d.get()?,)* })
            }
        }
    };
}

/// The least `max_bytes`: one transaction of the longest a node's pool takes
/// (spec 14 §2).
pub const MIN_LANE_BYTES: u32 = 131_072;
/// The largest `max_bytes`: half of what a leader takes from its pool.
pub const MAX_LANE_BYTES: u32 = 524_288;
/// The least `max_gas`: below the gas every transaction needs, the lane
/// would let none run.
pub const MIN_LANE_GAS: u64 = 21_000;
/// The largest `max_gas`: half the block gas limit.
pub const MAX_LANE_GAS: u64 = 15_000_000;
/// The largest `max_txs` is this fraction of the chain's `max_txs`.
pub const LANE_TXS_DIVISOR: u32 = 4;
/// The least `body_blocks`: as long as nodes keep past states and the
/// driver's proposals by default.
pub const MIN_BODY_BLOCKS: u32 = 1_024;
/// How many blocks' bodies one block cuts at most (spec 06 §5.2): bodies of
/// more blocks fall due together only after `body_blocks` was lowered more
/// than once, and those past the bound wait for the next block.
pub const CUT_BLOCKS: usize = 2;

record! {
    /// The lane, as `setBulkLane` sets it (spec 13 §9.5). A transaction to
    /// `to` whose calldata starts with `selector` is a lane transaction.
    BulkLane {
        /// The contract; zero once governance removed the lane.
        to: Address,
        /// The function.
        selector: [u8; 4],
        /// Most bytes the lane transactions that run in one block have.
        max_bytes: u32,
        /// Most gas their gas limits sum to.
        max_gas: u64,
        /// Most of them that run in one block.
        max_txs: u32,
        /// Blocks after which their bodies leave the state.
        body_blocks: u32,
    }
}

impl BulkLane {
    /// Whether there is a lane, not the record of one removed.
    #[must_use]
    pub fn is_set(&self) -> bool {
        self.to != [0; 20]
    }

    /// Whether `setBulkLane` accepts the lane on a chain of at most
    /// `block_txs` transactions a block (spec 13 §9.5): every limit within
    /// its bounds, and no system address, whose transactions keep the chain
    /// governed and staked and must not wait for a share of a block.
    #[must_use]
    pub fn workable(&self, block_txs: u32) -> bool {
        !is_system(&self.to)
            && (MIN_LANE_BYTES..=MAX_LANE_BYTES).contains(&self.max_bytes)
            && (MIN_LANE_GAS..=MAX_LANE_GAS).contains(&self.max_gas)
            && (1..=block_txs / LANE_TXS_DIVISOR).contains(&self.max_txs)
            && self.body_blocks >= MIN_BODY_BLOCKS
    }

    /// Whether a transaction to `to` with calldata `input` is a lane
    /// transaction. What a contract calls while it runs never is.
    #[must_use]
    pub fn takes(&self, to: Option<&Address>, input: &[u8]) -> bool {
        self.is_set() && to == Some(&self.to) && input.starts_with(&self.selector)
    }
}

/// What the lane transactions of a block use of the lane so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LaneUse {
    /// Their bytes.
    pub bytes: u64,
    /// The sum of their gas limits.
    pub gas: u64,
    /// Their number.
    pub txs: u32,
}

impl LaneUse {
    /// This use with one more transaction of `bytes` bytes and the gas limit
    /// `gas`, or `None` if that would pass one of `lane`'s limits.
    #[must_use]
    pub fn with(&self, lane: &BulkLane, bytes: usize, gas: u64) -> Option<LaneUse> {
        let next = LaneUse {
            bytes: self.bytes.saturating_add(bytes as u64),
            gas: self.gas.saturating_add(gas),
            txs: self.txs + 1,
        };
        (next.bytes <= u64::from(lane.max_bytes)
            && next.gas <= lane.max_gas
            && next.txs <= lane.max_txs)
            .then_some(next)
    }
}

/// Query method names.
pub mod query {
    /// `() -> BulkLane`; status 1 without a lane.
    pub const BULK_LANE: &str = "bulk_lane";
}

/// Storage keys of the lane.
pub mod keys {
    use super::Vec;

    /// `bulk/lane` → [`BulkLane`](super::BulkLane), once `setBulkLane` ran:
    /// with a zero `to` after it removed the lane, since bodies may still
    /// fall due. A chain whose state does not hold it never had a lane.
    pub const LANE: &[u8] = b"bulk/lane";
    /// `bulk/due/` + height (big-endian u64) → `vec<u64>`, the heights of the
    /// blocks whose lane transactions' bodies the block at that height cuts,
    /// in [`pieces`](crate::pieces) when it is longer than one value.
    pub const DUE: &[u8] = b"bulk/due/";
    /// `bulk/listed/` + height (big-endian u64) → `vec<[32]>`, the hashes of
    /// the lane transactions the block at that height listed, in block order,
    /// until their bodies are cut; in pieces too.
    pub const LISTED: &[u8] = b"bulk/listed/";

    /// The key of what the block at `height` cuts.
    #[must_use]
    pub fn due(height: u64) -> Vec<u8> {
        [DUE, &height.to_be_bytes()[..]].concat()
    }

    /// The key of what the block at `height` listed.
    #[must_use]
    pub fn listed(height: u64) -> Vec<u8> {
        [LISTED, &height.to_be_bytes()[..]].concat()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lane() -> BulkLane {
        BulkLane {
            to: [0x51; 20],
            selector: [1, 2, 3, 4],
            max_bytes: 278_528,
            max_gas: 11_000_000,
            max_txs: 8,
            body_blocks: 1_024,
        }
    }

    #[test]
    fn records_roundtrip() {
        let l = lane();
        assert_eq!(BulkLane::from_bytes(&l.to_bytes()).unwrap(), l);
        assert_eq!(l.to_bytes().len(), 20 + 4 + 4 + 8 + 4 + 4);
        assert!(alloc::format!("{l:?}").contains("BulkLane"));
        assert_eq!(query::BULK_LANE, "bulk_lane");
        assert_eq!(keys::LANE, b"bulk/lane");
        assert_eq!(keys::due(258), b"bulk/due/\0\0\0\0\0\0\x01\x02");
        assert_eq!(keys::listed(258), b"bulk/listed/\0\0\0\0\0\0\x01\x02");
    }

    #[test]
    fn a_lane_is_workable_within_its_bounds() {
        let with = |f: &dyn Fn(&mut BulkLane)| {
            let mut l = lane();
            f(&mut l);
            l.workable(64)
        };
        assert!(with(&|_| ()));
        for (ok, bad) in [
            (MIN_LANE_BYTES, MIN_LANE_BYTES - 1),
            (MAX_LANE_BYTES, MAX_LANE_BYTES + 1),
        ] {
            assert!(with(&|l| l.max_bytes = ok));
            assert!(!with(&|l| l.max_bytes = bad));
        }
        for (ok, bad) in [
            (MIN_LANE_GAS, MIN_LANE_GAS - 1),
            (MAX_LANE_GAS, MAX_LANE_GAS + 1),
        ] {
            assert!(with(&|l| l.max_gas = ok));
            assert!(!with(&|l| l.max_gas = bad));
        }
        for (ok, bad) in [(1, 0), (16, 17)] {
            assert!(with(&|l| l.max_txs = ok));
            assert!(!with(&|l| l.max_txs = bad));
        }
        assert!(with(&|l| l.body_blocks = u32::MAX));
        assert!(!with(&|l| l.body_blocks = MIN_BODY_BLOCKS - 1));
        assert!(!with(&|l| l.to = [0; 20]));
        assert!(!with(&|l| l.to = crate::governance::GOVERNANCE_ADDRESS));
        assert!(!with(&|l| l.to = crate::staking::STAKING_ADDRESS));
        // A quarter of three transactions is none.
        assert!(
            !BulkLane {
                max_txs: 1,
                ..lane()
            }
            .workable(3)
        );
    }

    #[test]
    fn a_lane_takes_calls_of_its_function() {
        let l = lane();
        assert!(l.is_set());
        assert!(l.takes(Some(&l.to), &[1, 2, 3, 4]));
        assert!(l.takes(Some(&l.to), &[1, 2, 3, 4, 5]));
        assert!(!l.takes(Some(&l.to), &[1, 2, 3]));
        assert!(!l.takes(Some(&l.to), &[1, 2, 3, 5]));
        assert!(!l.takes(Some(&[0x52; 20]), &[1, 2, 3, 4]));
        assert!(!l.takes(None, &[1, 2, 3, 4]));
        let removed = BulkLane::default();
        assert!(!removed.is_set());
        assert!(!removed.takes(Some(&[0; 20]), &[0; 4]));
    }

    #[test]
    fn use_stops_at_each_limit() {
        let l = BulkLane {
            max_bytes: 100,
            max_gas: 1_000,
            max_txs: 2,
            ..lane()
        };
        let none = LaneUse::default();
        assert_eq!(none.with(&l, 101, 1), None);
        assert_eq!(none.with(&l, 1, 1_001), None);
        assert_eq!(none.with(&l, usize::MAX, u64::MAX), None);
        let one = none.with(&l, 60, 600).unwrap();
        assert_eq!(one.with(&l, 41, 1), None);
        assert_eq!(one.with(&l, 1, 401), None);
        let two = one.with(&l, 40, 400).unwrap();
        assert_eq!((two.bytes, two.gas, two.txs), (100, 1_000, 2));
        assert_eq!(two.with(&l, 0, 0), None);
    }
}
