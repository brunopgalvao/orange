//! The bulk lane (spec 06 §5.2): a hard share of every block for calls of
//! one function of one contract, and the removal of those transactions'
//! bodies from state. A chain without a lane pays one storage read a block
//! for it.

use alloc::vec::Vec;

use orange_abi::bulk::{BulkLane, CUT_BLOCKS, LaneUse, keys};
use orange_abi::codec::Seq;
use orange_abi::types::Hash;
use orange_abi::{Decode, Encode};
use orange_eth::stub;

use crate::state;
use crate::tx::Signed;

/// The record of the lane, if governance ever set one.
fn stored() -> Option<BulkLane> {
    state::get(keys::LANE)
}

/// The lane in force, if there is one.
pub fn lane() -> Option<BulkLane> {
    stored().filter(BulkLane::is_set)
}

/// Sets the lane from the next block on, or removes it when `lane` has a
/// zero `to`, and returns what is then in force; `None`, changing nothing,
/// for a lane outside its bounds. A removed lane leaves an empty record, so
/// that the bodies still to fall due do; a chain that never had one, none.
pub fn set_lane(lane: BulkLane) -> Option<BulkLane> {
    if !lane.is_set() {
        let none = BulkLane::default();
        if stored().is_some() {
            state::set(keys::LANE, &none);
        }
        return Some(none);
    }
    if !lane.workable(state::params().max_txs) {
        return None;
    }
    state::set(keys::LANE, &lane);
    Some(lane)
}

/// The lane during one block: as the block before left it, with what the
/// block's transactions have used of it.
pub struct Share {
    /// The record of the lane; none on a chain that never had one.
    lane: Option<BulkLane>,
    used: LaneUse,
    /// Whether the transaction being run is a lane transaction.
    current: bool,
    /// The lane transactions the block lists.
    listed: Vec<Hash>,
}

impl Share {
    /// The whole lane, for a new block.
    pub fn whole() -> Share {
        Share {
            lane: stored(),
            used: LaneUse::default(),
            current: false,
            listed: Vec::new(),
        }
    }

    /// Starts on the next transaction, which is none of the lane's as long
    /// as nobody [`Share::asks`].
    pub fn next(&mut self) {
        self.current = false;
    }

    /// What of the lane is used once `s`, of `bytes` bytes, has run; `None`
    /// if it is a lane transaction that would pass a limit, and so cannot run.
    pub fn asks(&mut self, s: &Signed, bytes: usize) -> Option<LaneUse> {
        match &self.lane {
            Some(lane) if lane.takes(s.tx.to.as_ref(), &s.tx.input) => {
                self.current = true;
                self.used.with(lane, bytes, s.tx.gas_limit)
            }
            _ => Some(self.used),
        }
    }

    /// The transaction that asked for it ran.
    pub fn ran(&mut self, used: LaneUse) {
        self.used = used;
    }

    /// The block lists the current transaction, under `hash`.
    pub fn list(&mut self, hash: &Hash) {
        if self.current {
            self.listed.push(*hash);
        }
    }

    /// The end of the block at `height`, before the state commitment: the
    /// bodies of what it listed fall due later, and those due now are cut.
    pub fn end_block(self, height: u64) {
        let Some(lane) = self.lane else {
            return;
        };
        if !self.listed.is_empty() {
            state::set_long(&keys::listed(height), &Seq(self.listed).to_bytes());
            let mut due = due_at(height.saturating_add(u64::from(lane.body_blocks)));
            due.1.push(height);
            due.store();
        }
        cut_due(height);
    }
}

/// The heights of the blocks whose bodies are due at a height. What those
/// blocks listed is in a record of each: a list that grows, or waits for
/// the next block, costs eight bytes a block and not all its hashes.
struct Due(u64, Vec<u64>);

impl Due {
    fn store(self) {
        state::set_long(&keys::due(self.0), &Seq(self.1).to_bytes());
    }
}

/// The list [`Due::store`] or [`Share::end_block`] left under `key`, if any.
fn list<T: Decode>(key: &[u8]) -> Vec<T> {
    state::get_long(key).map_or_else(Vec::new, |b| {
        Seq::from_bytes(&b)
            .unwrap_or_else(|_| orange_guest::trap())
            .0
    })
}

fn due_at(height: u64) -> Due {
    Due(height, list(&keys::due(height)))
}

/// Cuts the bodies due at `height`: of [`CUT_BLOCKS`] blocks at most, and
/// what is past that goes ahead of what is due at the next height, so that
/// the work of one block has a bound whatever governance did.
fn cut_due(height: u64) {
    let Due(_, mut blocks) = due_at(height);
    if blocks.is_empty() {
        return;
    }
    state::delete_long(&keys::due(height));
    let mut late = blocks.split_off(blocks.len().min(CUT_BLOCKS));
    for block in blocks {
        let hashes: Vec<Hash> = list(&keys::listed(block));
        state::delete_long(&keys::listed(block));
        for hash in hashes {
            // Listed again since, by a block that could run it: its body
            // falls due with that block, if at all.
            if state::receipt_height(&hash) == Some(block) {
                cut(&hash);
            }
        }
    }
    if !late.is_empty() {
        let Due(next, rest) = due_at(height + 1);
        late.extend(rest);
        Due(next, late).store();
    }
}

/// Puts the stub of the transaction `hash` in place of its body. Every piece
/// of the body goes first: a shorter record over a longer one would leave
/// its last pieces behind. The stub itself may need pieces, for a long
/// access list.
fn cut(hash: &Hash) {
    if let Some(stub) = state::transaction(hash).and_then(|raw| stub::cut(&raw)) {
        state::delete_transaction(hash);
        state::put_transaction(hash, &stub);
    }
}
