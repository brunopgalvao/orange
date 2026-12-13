//! The mempool (spec 14): per-sender queues ordered by nonce, the pending
//! (executable) and queued (gapped) split, replacement by price bump, limits
//! with eviction by the current tip, the block-ordered take, and geth's
//! rules for delegated accounts and EIP-7702 authorities.
//!
//! The pool is policy, not validity: the node admits a transaction only once
//! the kernel's `kernel_stf_validate_tx` accepts it against the sender's
//! account as it will be after what the pool holds ahead of it (spec 06
//! §5.1), and the kernel checks every transaction again when it executes a
//! block. This module holds no kernel; [`Node`](crate::Node) asks the kernel
//! and tells the pool.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::fmt;

use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use orange_abi::chain::{Account, reason};
use orange_abi::types::{Ahead, ValidateResult};
use orange_host::hash::keccak256;

/// An account address.
pub type Address = [u8; 20];

/// Most transactions the pool holds ([`PoolLimits::max_txs`]).
pub const MAX_TXS: usize = 8192;
/// Most queued (not yet executable) transactions ([`PoolLimits::max_queued`]).
pub const MAX_QUEUED: usize = 1024;
/// Most transactions of one sender ([`PoolLimits::per_sender`]).
pub const PER_SENDER: usize = 256;
/// Most queued transactions of one sender ([`PoolLimits::per_sender_queued`]):
/// geth's `AccountQueue`, so that no few senders hold every queued slot.
pub const PER_SENDER_QUEUED: usize = 64;
/// Most gas the transactions of one sender declare in all
/// ([`PoolLimits::per_sender_gas`]): four blocks of the reference kernel's
/// 30 000 000, since blocks are budgeted by gas limit (spec 14 §4).
pub const PER_SENDER_GAS: u64 = 120_000_000;
/// Most bytes of raw transactions the pool holds ([`PoolLimits::max_bytes`]).
pub const MAX_BYTES: usize = 64 << 20;
/// Most bytes of one raw transaction ([`PoolLimits::max_tx_bytes`]): geth's
/// `txMaxSize`, well under the reference driver's take of 1 MiB, so that
/// every pending transaction fits a block.
pub const MAX_TX_BYTES: usize = 128 << 10;
/// Most authorizations of a set-code transaction the pool reads (spec 14
/// §2): the pool recovers every authorization's signature before the kernel
/// sees the transaction, so the count bounds what a transaction of
/// [`MAX_TX_BYTES`], which could carry about 1 400 of them, costs to read.
pub const MAX_AUTHORIZATIONS: usize = 64;
/// The least increase, in percent, of both fee fields that lets a transaction
/// replace one with the same sender and nonce: geth's default price bump.
pub const PRICE_BUMP: u128 = 10;

/// The pool's capacity (spec 14 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolLimits {
    /// Most transactions in all.
    pub max_txs: usize,
    /// Most queued transactions.
    pub max_queued: usize,
    /// Most transactions of one sender.
    pub per_sender: usize,
    /// Most queued transactions of one sender.
    pub per_sender_queued: usize,
    /// Most gas the transactions of one sender declare in all.
    pub per_sender_gas: u64,
    /// Most bytes of raw transactions in all.
    pub max_bytes: usize,
    /// Most bytes of one raw transaction.
    pub max_tx_bytes: usize,
}

impl Default for PoolLimits {
    fn default() -> PoolLimits {
        PoolLimits {
            max_txs: MAX_TXS,
            max_queued: MAX_QUEUED,
            per_sender: PER_SENDER,
            per_sender_queued: PER_SENDER_QUEUED,
            per_sender_gas: PER_SENDER_GAS,
            max_bytes: MAX_BYTES,
            max_tx_bytes: MAX_TX_BYTES,
        }
    }
}

/// Why the pool refused a transaction the kernel accepted. The texts are
/// geth's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolError {
    /// The pool holds a transaction with the same sender and nonce, and this
    /// one does not raise both fee fields, by [`PRICE_BUMP`] percent.
    Underpriced,
    /// The pool is at a limit and no transaction the newcomer may evict
    /// can make room, or its sender is at a per-sender limit.
    Full,
    /// The raw transaction is longer than [`PoolLimits::max_tx_bytes`].
    Oversized,
    /// A replacement whose cost, with the sender's other pending
    /// transactions, exceeds the sender's balance.
    Overdraft,
    /// A delegated sender, or one that a pool transaction's authorization
    /// names, already has a transaction in the pool with another nonce.
    InflightLimit,
    /// A set-code transaction names an authority that has more than one
    /// transaction in the pool.
    AuthorityReserved,
    /// A set-code transaction carries more than [`MAX_AUTHORIZATIONS`]
    /// authorizations.
    TooManyAuthorizations,
}

impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PoolError::Underpriced => "replacement transaction underpriced",
            PoolError::Full => "txpool is full",
            PoolError::Oversized => "oversized data",
            PoolError::Overdraft => "insufficient funds for gas * price + value",
            PoolError::InflightLimit => {
                "in-flight transaction limit reached for delegated accounts"
            }
            PoolError::AuthorityReserved => "authority already reserved",
            PoolError::TooManyAuthorizations => "too many authorizations",
        })
    }
}

impl std::error::Error for PoolError {}

/// A transaction in the pool, with the fields the pool orders it by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolTx {
    /// `keccak256` of the raw bytes.
    pub hash: [u8; 32],
    /// Raw transaction.
    pub raw: Vec<u8>,
    /// Recovered sender.
    pub sender: Address,
    /// Nonce.
    pub nonce: u64,
    /// Most it pays per gas: the gas price, or the maximum fee per gas.
    pub fee_cap: u128,
    /// Most it tips per gas: the gas price, or the maximum priority fee.
    pub tip_cap: u128,
    /// Gas limit.
    pub gas: u64,
    /// Value plus the gas limit at the fee cap: the most it can cost.
    pub cost: u128,
    /// The authorities a set-code transaction's authorizations name, those
    /// whose signatures recover; empty for every other type.
    pub authorities: Vec<Address>,
    /// Ordering priority, as the kernel's validation reported it.
    pub priority: u64,
    /// Order of arrival, which breaks priority ties.
    arrival: u64,
    /// Whether it was handed out for gossip.
    announced: bool,
}

impl PoolTx {
    /// The pool's fields of a raw Ethereum transaction; `None` if it does not
    /// decode, its signature does not recover, or its cost overflows. The
    /// kernel says why such a transaction is invalid.
    #[must_use]
    pub fn parse(raw: &[u8]) -> Option<PoolTx> {
        PoolTx::recover(raw, &orange_eth::decode(raw).ok()?)
    }

    /// The pool's fields of `tx`, decoded from `raw`: its sender's and its
    /// authorizations' signatures recovered.
    fn recover(raw: &[u8], tx: &orange_eth::Tx) -> Option<PoolTx> {
        let sender = recover(&tx.signing_payload, &tx.signature())?;
        let authorities = tx.authorization_list.iter().filter_map(authority).collect();
        Some(PoolTx {
            hash: keccak256(raw),
            raw: raw.to_vec(),
            sender,
            authorities,
            nonce: tx.nonce,
            fee_cap: tx.gas_price,
            tip_cap: tx.priority_fee.unwrap_or(tx.gas_price),
            gas: tx.gas_limit,
            cost: tx.max_cost()?,
            priority: 0,
            arrival: 0,
            announced: false,
        })
    }

    /// What it tips per gas under `base_fee` (spec 23 §3.1): its tip cap,
    /// or what its fee cap leaves over the base fee when that is less;
    /// zero below the base fee.
    #[must_use]
    pub fn tip_at(&self, base_fee: u128) -> u128 {
        self.tip_cap.min(self.fee_cap.saturating_sub(base_fee))
    }

    /// Whether `self` may replace `old`: both fee fields higher, and at
    /// least [`PRICE_BUMP`] percent higher, rounding the threshold down as
    /// geth does. Below 10 wei the threshold rounds down to the fee itself,
    /// so without the first condition equal fees would replace each other.
    #[must_use]
    pub fn bumps(&self, old: &PoolTx) -> bool {
        self.fee_cap > old.fee_cap
            && self.tip_cap > old.tip_cap
            && self.fee_cap >= bumped(old.fee_cap)
            && self.tip_cap >= bumped(old.tip_cap)
    }

    /// Whether `self` may evict `old` from a full pool (spec 14 §4): its
    /// tip under `base_fee` above `old`'s and at least [`PRICE_BUMP`]
    /// percent higher.
    #[must_use]
    pub fn outbids(&self, old: &PoolTx, base_fee: u128) -> bool {
        let (tip, theirs) = (self.tip_at(base_fee), old.tip_at(base_fee));
        tip > theirs && tip >= bumped(theirs)
    }
}

/// `fee` raised by [`PRICE_BUMP`] percent, rounding the raise down as geth
/// does: fee × (100 + bump) / 100, without the overflow of the product.
fn bumped(fee: u128) -> u128 {
    fee.saturating_add(fee / 100 * PRICE_BUMP + fee % 100 * PRICE_BUMP / 100)
}

/// The authority an EIP-7702 authorization names: the signer of its
/// payload, `None` when its signature names none (spec 20 §2.2).
fn authority(auth: &orange_eth::Authorization) -> Option<Address> {
    recover(&auth.signing_payload(), &auth.signature()?)
}

/// The address whose key signed `keccak256(payload)` with `sig`
/// (`r ‖ s ‖ recovery id`).
fn recover(payload: &[u8], sig: &[u8; 65]) -> Option<Address> {
    let signature = Signature::from_slice(&sig[..64]).ok()?;
    let id = RecoveryId::from_byte(sig[64])?;
    let key = VerifyingKey::recover_from_prehash(&keccak256(payload), &signature, id).ok()?;
    let point = key.to_encoded_point(false);
    keccak256(&point.as_bytes()[1..])[12..].try_into().ok()
}

/// The reason code of a validation result the pool could not use: the
/// kernel's, or [`reason::MALFORMED`] for a transaction the kernel accepts but
/// the pool cannot read.
#[must_use]
pub fn rejection(result: &ValidateResult) -> u32 {
    match result {
        ValidateResult::Invalid { reason } => *reason,
        ValidateResult::Valid { .. } => reason::MALFORMED,
    }
}

/// What an insertion did besides adding the transaction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inserted {
    /// The transaction it replaced, with the same sender and nonce.
    pub replaced: Option<[u8; 32]>,
    /// Transactions evicted to make room, each with its sender's later
    /// ones.
    pub evicted: Vec<[u8; 32]>,
    /// The sender's transaction dropped because the newcomer, filling a gap,
    /// made it pending without the balance to cover it.
    pub unfunded: Option<[u8; 32]>,
}

/// One sender's transactions, by nonce, and its account as of the last block.
#[derive(Debug, Clone)]
struct Queue {
    account: Account,
    txs: BTreeMap<u64, PoolTx>,
}

impl Queue {
    /// The nonce after the run of transactions contiguous from the account's.
    fn pending_end(&self) -> u64 {
        let mut next = self.account.nonce;
        while self.txs.contains_key(&next) {
            next += 1;
        }
        next
    }

    fn pending_len(&self) -> usize {
        self.txs
            .range(self.account.nonce..self.pending_end())
            .count()
    }

    fn is_pending(&self, nonce: u64) -> bool {
        (self.account.nonce..self.pending_end()).contains(&nonce)
    }

    /// The pending transactions, in nonce order.
    fn pending(&self) -> impl Iterator<Item = &PoolTx> {
        self.txs
            .range(self.account.nonce..self.pending_end())
            .map(|(_, tx)| tx)
    }

    /// The first pending transaction whose cost, with those before it,
    /// exceeds the balance.
    fn first_unfunded(&self) -> Option<&PoolTx> {
        let mut spent = 0u128;
        self.pending().find(|tx| {
            spent = spent.saturating_add(tx.cost);
            spent > self.account.balance
        })
    }
}

/// The mempool.
#[derive(Debug, Clone, Default)]
pub struct Mempool {
    queues: BTreeMap<Address, Queue>,
    index: HashMap<[u8; 32], (Address, u64)>,
    /// For each authority a pool transaction's authorization names, how
    /// many pool transactions name it.
    authorities: HashMap<Address, usize>,
    bytes: usize,
    arrivals: u64,
    /// Capacity; see [`PoolLimits`].
    pub limits: PoolLimits,
}

impl Mempool {
    /// An empty pool with these limits.
    #[must_use]
    pub fn new(limits: PoolLimits) -> Mempool {
        Mempool {
            limits,
            ..Mempool::default()
        }
    }

    /// Transactions held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Whether the pool is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Bytes of raw transactions held.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// A transaction by hash.
    #[must_use]
    pub fn get(&self, hash: &[u8; 32]) -> Option<&PoolTx> {
        let (sender, nonce) = self.index.get(hash)?;
        self.queues.get(sender)?.txs.get(nonce)
    }

    /// Every transaction, by sender, then nonce.
    pub fn iter(&self) -> impl Iterator<Item = &PoolTx> {
        self.queues.values().flat_map(|q| q.txs.values())
    }

    /// Senders with transactions in the pool.
    #[must_use]
    pub fn senders(&self) -> Vec<Address> {
        self.queues.keys().copied().collect()
    }

    /// The account the pool holds for `sender`, as of the last block or its
    /// first transaction since.
    #[must_use]
    pub fn account(&self, sender: &Address) -> Option<&Account> {
        self.queues.get(sender).map(|q| &q.account)
    }

    /// The nonce `sender`'s next transaction would take once the pool's
    /// pending ones run; `None` without transactions in the pool.
    #[must_use]
    pub fn pending_nonce(&self, sender: &Address) -> Option<u64> {
        self.queues.get(sender).map(Queue::pending_end)
    }

    /// Whether `tx` is pending: its sender's transactions from the account
    /// nonce up to it are all in the pool.
    #[must_use]
    pub fn is_pending(&self, tx: &PoolTx) -> bool {
        self.queues
            .get(&tx.sender)
            .is_some_and(|q| q.is_pending(tx.nonce))
    }

    /// Pending and queued counts.
    #[must_use]
    pub fn status(&self) -> (usize, usize) {
        let pending = self.queues.values().map(Queue::pending_len).sum();
        (pending, self.len() - pending)
    }

    /// What the pool holds ahead of a transaction of `sender` with `nonce`,
    /// when the sender's account nonce is `state_nonce` (spec 06 §5.1): the
    /// nonces between, and the summed cost of the pool's transactions among
    /// them. Zero for a nonce at or below the account's.
    #[must_use]
    pub fn ahead(&self, sender: &Address, state_nonce: u64, nonce: u64) -> Ahead {
        if nonce <= state_nonce {
            return Ahead::default();
        }
        let reserved = self.queues.get(sender).map_or(0, |q| {
            q.txs
                .range(state_nonce..nonce)
                .fold(0u128, |sum, (_, tx)| sum.saturating_add(tx.cost))
        });
        Ahead {
            nonces: nonce - state_nonce,
            reserved,
        }
    }

    /// Reads a raw transaction for admission (spec 14 §2, check 2): one
    /// longer than [`PoolLimits::max_tx_bytes`], or a set-code transaction
    /// with more than [`MAX_AUTHORIZATIONS`] authorizations, is refused
    /// before any signature is recovered. `Ok(None)` is a transaction the
    /// pool cannot read, as for [`PoolTx::parse`].
    ///
    /// # Errors
    /// [`PoolError::Oversized`] or [`PoolError::TooManyAuthorizations`].
    pub fn read(&self, raw: &[u8]) -> Result<Option<PoolTx>, PoolError> {
        if raw.len() > self.limits.max_tx_bytes {
            return Err(PoolError::Oversized);
        }
        let Ok(tx) = orange_eth::decode(raw) else {
            return Ok(None);
        };
        if tx.authorization_list.len() > MAX_AUTHORIZATIONS {
            return Err(PoolError::TooManyAuthorizations);
        }
        Ok(PoolTx::recover(raw, &tx))
    }

    /// The checks of a newcomer that need no kernel (spec 14 §2): its size,
    /// geth's limits for delegated accounts and authorities, and for a
    /// replacement the price bump and that the sender's pending transactions
    /// stay funded with it in place of the one it replaces (geth's overdraft
    /// check).
    ///
    /// # Errors
    /// [`PoolError::Oversized`], [`PoolError::InflightLimit`],
    /// [`PoolError::AuthorityReserved`], [`PoolError::Underpriced`] or
    /// [`PoolError::Overdraft`].
    pub fn check(&self, tx: &PoolTx) -> Result<(), PoolError> {
        if tx.raw.len() > self.limits.max_tx_bytes {
            return Err(PoolError::Oversized);
        }
        let held = |address: &Address| self.queues.get(address).map_or(0, |q| q.txs.len());
        if tx.authorities.iter().any(|authority| held(authority) > 1) {
            return Err(PoolError::AuthorityReserved);
        }
        let Some(queue) = self.queues.get(&tx.sender) else {
            return Ok(());
        };
        // A delegated account's code can spend its balance outside its own
        // transactions, so the pool holds at most one of them at a time, as
        // geth does; a replacement of it is still allowed.
        let delegated =
            queue.account.code_hash != [0; 32] || self.authorities.contains_key(&tx.sender);
        if delegated && !queue.txs.contains_key(&tx.nonce) {
            return Err(PoolError::InflightLimit);
        }
        let Some(old) = queue.txs.get(&tx.nonce) else {
            return Ok(());
        };
        if !tx.bumps(old) {
            return Err(PoolError::Underpriced);
        }
        let others = queue
            .pending()
            .filter(|t| t.nonce != tx.nonce)
            .fold(0u128, |sum, t| sum.saturating_add(t.cost));
        let overdrawn = others.saturating_add(tx.cost) > queue.account.balance;
        if queue.is_pending(tx.nonce) && overdrawn {
            return Err(PoolError::Overdraft);
        }
        Ok(())
    }

    /// Adds a transaction the kernel accepted. `account` is its sender's
    /// account as the node read it, used when the pool holds nothing of that
    /// sender yet; `base_fee` is the next block's, which prices transactions
    /// for eviction. A transaction already held changes nothing.
    ///
    /// A newcomer that fills a gap makes the transactions behind it pending;
    /// the first of them its sender's balance cannot cover, with those
    /// before it, is dropped, and the rest are queued behind the new gap.
    ///
    /// # Errors
    /// See [`Mempool::check`]; [`PoolError::Full`] when the sender is at a
    /// per-sender limit (of queued transactions, for a queued newcomer), or the pool at another and evicting what the
    /// newcomer may evict cannot make room (spec 14 §4).
    pub fn insert(
        &mut self,
        mut tx: PoolTx,
        account: Account,
        base_fee: u128,
    ) -> Result<Inserted, PoolError> {
        if self.index.contains_key(&tx.hash) {
            return Ok(Inserted::default());
        }
        self.check(&tx)?;
        let (sender, nonce) = (tx.sender, tx.nonce);
        let queue = self.queues.get(&sender);
        let held = queue.map(|q| &q.txs);
        let replacing = held.is_some_and(|txs| txs.contains_key(&nonce));
        if !replacing && held.map_or(0, BTreeMap::len) >= self.limits.per_sender {
            return Err(PoolError::Full);
        }
        // A newcomer is queued when it does not extend its sender's pending run.
        let pending_end = queue.map_or(account.nonce, Queue::pending_end);
        let queued = queue.map_or(0, |q| q.txs.len() - q.pending_len());
        if !replacing && nonce != pending_end && queued >= self.limits.per_sender_queued {
            return Err(PoolError::Full);
        }
        let gas = held.into_iter().flat_map(BTreeMap::values);
        let gas = gas
            .filter(|t| t.nonce != nonce)
            .fold(tx.gas, |sum, t| sum.saturating_add(t.gas));
        if gas > self.limits.per_sender_gas {
            return Err(PoolError::Full);
        }
        tx.arrival = self.arrivals;
        self.arrivals += 1;
        self.queues.entry(sender).or_insert(Queue {
            account,
            txs: BTreeMap::new(),
        });
        let replaced = self.put(tx);
        if let Some(victims) = self.plan_eviction(&sender, nonce, base_fee) {
            for victim in &victims {
                self.remove(victim);
            }
            let unfunded = self.drop_unfunded_behind(&sender, nonce);
            return Ok(Inserted {
                replaced: replaced.map(|old| old.hash),
                evicted: victims,
                unfunded,
            });
        }
        match replaced {
            Some(old) => self.put(old),
            None => self.take_out(&sender, nonce),
        };
        Err(PoolError::Full)
    }

    /// Stores `tx` in its sender's queue, which exists, returning the one it
    /// displaced.
    fn put(&mut self, tx: PoolTx) -> Option<PoolTx> {
        let (sender, nonce, hash, len) = (tx.sender, tx.nonce, tx.hash, tx.raw.len());
        for authority in &tx.authorities {
            *self.authorities.entry(*authority).or_default() += 1;
        }
        let queue = self.queues.get_mut(&sender)?;
        let old = queue.txs.insert(nonce, tx);
        if let Some(old) = &old {
            self.index.remove(&old.hash);
            self.bytes -= old.raw.len();
            self.unname(&old.authorities);
        }
        self.index.insert(hash, (sender, nonce));
        self.bytes += len;
        old
    }

    /// Forgets that a transaction leaving the pool named `authorities`.
    fn unname(&mut self, authorities: &[Address]) {
        // Every authority of a pool transaction is counted; only the counts
        // it held are touched, not the whole map.
        for authority in authorities {
            if let Some(count) = self.authorities.get_mut(authority) {
                *count -= 1;
                if *count == 0 {
                    self.authorities.remove(authority);
                }
            }
        }
    }

    /// Removes the transaction of `sender` with `nonce`, and the sender's
    /// queue once empty.
    fn take_out(&mut self, sender: &Address, nonce: u64) -> Option<PoolTx> {
        let queue = self.queues.get_mut(sender)?;
        let tx = queue.txs.remove(&nonce)?;
        if queue.txs.is_empty() {
            self.queues.remove(sender);
        }
        self.index.remove(&tx.hash);
        self.bytes -= tx.raw.len();
        self.unname(&tx.authorities);
        Some(tx)
    }

    /// The transactions to evict so that the pool, holding the transaction
    /// of `sender` with `nonce` just put in, is within its limits (spec 14
    /// §4): of other senders, queued ones before pending ones, each the
    /// cheapest first by its tip under `base_fee`, the latest among equals,
    /// each with its sender's later transactions. A pending newcomer may
    /// evict any queued transaction and a pending one it outbids, a queued
    /// one only queued ones it outbids. `None` if no such set exists.
    fn plan_eviction(&self, sender: &Address, nonce: u64, base_fee: u128) -> Option<Vec<[u8; 32]>> {
        let limits = self.limits;
        let (_, mut queued) = self.status();
        let (mut count, mut bytes) = (self.len(), self.bytes);
        let over = |count: usize, bytes: usize, queued: usize| {
            count > limits.max_txs || bytes > limits.max_bytes || queued > limits.max_queued
        };
        if !over(count, bytes, queued) {
            return Some(Vec::new());
        }
        let queue = self.queues.get(sender)?;
        let (newcomer, newcomer_pending) = (queue.txs.get(&nonce)?, queue.is_pending(nonce));
        // Each queue's pending run, read once.
        let ends: HashMap<&Address, u64> = self
            .queues
            .iter()
            .map(|(address, q)| (address, q.pending_end()))
            .collect();
        let pending = |tx: &PoolTx| tx.nonce < ends[&tx.sender];
        let mut candidates: Vec<(bool, &PoolTx)> = self
            .queues
            .iter()
            .filter(|(address, _)| *address != sender)
            .flat_map(|(_, q)| q.txs.values().map(|tx| (pending(tx), tx)))
            .filter(|(pending, tx)| {
                let outbid = newcomer.outbids(tx, base_fee);
                if *pending {
                    newcomer_pending && outbid
                } else {
                    newcomer_pending || outbid
                }
            })
            .collect();
        candidates
            .sort_by_key(|(pending, tx)| (*pending, tx.tip_at(base_fee), Reverse(tx.arrival)));
        // The lowest nonce evicted so far of each sender: it and everything
        // above it are gone.
        let mut cut: HashMap<Address, u64> = HashMap::new();
        let mut victims = Vec::new();
        for (_, tx) in candidates {
            if !over(count, bytes, queued) {
                break;
            }
            let end = cut.get(&tx.sender).copied().unwrap_or(u64::MAX);
            if tx.nonce >= end {
                continue;
            }
            let tail = self.queues[&tx.sender].txs.range(tx.nonce..);
            for (_, gone) in tail.take_while(|(n, _)| **n < end) {
                count -= 1;
                bytes -= gone.raw.len();
                queued -= usize::from(!pending(gone));
                victims.push(gone.hash);
            }
            cut.insert(tx.sender, tx.nonce);
        }
        (!over(count, bytes, queued)).then_some(victims)
    }

    /// Drops `sender`'s first unfunded pending transaction if its nonce is
    /// above `nonce`, the newcomer's.
    fn drop_unfunded_behind(&mut self, sender: &Address, nonce: u64) -> Option<[u8; 32]> {
        let behind = self.queues.get(sender)?.first_unfunded()?.nonce;
        (behind > nonce)
            .then(|| self.take_out(sender, behind))
            .flatten()
            .map(|tx| tx.hash)
    }

    /// Removes a transaction by hash. Its sender's later transactions stay,
    /// queued behind the gap.
    pub fn remove(&mut self, hash: &[u8; 32]) -> Option<PoolTx> {
        let (sender, nonce) = *self.index.get(hash)?;
        self.take_out(&sender, nonce)
    }

    /// Brings `sender`'s queue up to its account after a block (spec 14 §5):
    /// drops the transactions whose nonce the account has passed, the first
    /// pending one whose cost, with those before it, exceeds the balance,
    /// and every queued one that alone exceeds it. A sender whose code
    /// changed keeps its transactions: an account that can send has no code
    /// or a delegation designator, which only EIP-7702 authorizations change,
    /// and a delegated account can still send. Returns the hashes dropped.
    pub fn reset(&mut self, sender: &Address, account: Account) -> Vec<[u8; 32]> {
        let Some(queue) = self.queues.get_mut(sender) else {
            return Vec::new();
        };
        if queue.account == account {
            return Vec::new();
        }
        queue.account = account;
        let pending_end = queue.pending_end();
        let mut spent = 0u128;
        let mut unfunded = false;
        let mut drop = Vec::new();
        let balance = queue.account.balance;
        for tx in queue.txs.values() {
            let stale = tx.nonce < queue.account.nonce;
            // Behind an unfunded transaction, the rest wait as queued ones do.
            let pending = !unfunded && !stale && tx.nonce < pending_end;
            spent = spent.saturating_add(if pending { tx.cost } else { 0 });
            let over = if pending { spent } else { tx.cost } > balance;
            unfunded |= pending && over;
            if stale || over {
                drop.push(tx.nonce);
            }
        }
        drop.iter()
            .filter_map(|nonce| self.take_out(sender, *nonce))
            .map(|tx| tx.hash)
            .collect()
    }

    /// `sender`'s pending transactions not yet handed out for gossip, marked
    /// as handed out: only executable transactions travel (spec 14 §6).
    pub fn announce(&mut self, sender: &Address) -> Vec<Vec<u8>> {
        let Some(queue) = self.queues.get_mut(sender) else {
            return Vec::new();
        };
        let end = queue.pending_end();
        queue
            .txs
            .range_mut(queue.account.nonce..end)
            .filter(|(_, tx)| !tx.announced)
            .map(|(_, tx)| {
                tx.announced = true;
                tx.raw.clone()
            })
            .collect()
    }

    /// Pending transactions in an order a block can execute, within
    /// `max_bytes` and `max_gas` (spec 14 §3): each sender's by nonce, the
    /// senders interleaved by the tip each next transaction pays under
    /// `base_fee` ([`PoolTx::tip_at`], computed now, not at admission, so
    /// that a base fee that moved since reorders them), then arrival. A sender whose next
    /// transaction does not fit, whose balance would not cover it after
    /// the ones before it, or whose fee cap is below `base_fee`, the next
    /// block's base fee (spec 23 §3), contributes nothing more. A
    /// transaction in `skip`, the raw transactions of the blocks the driver
    /// builds on but has not executed, counts as already taken: it is left
    /// out and uses none of the budget, but its cost counts against its
    /// sender's balance and the sender's later transactions may follow it.
    /// It takes its nonce whether or not the pool holds it, so a pool
    /// transaction of the same sender and nonce, which could not run after
    /// it, is left out too. A sender
    /// that an authorization of a transaction ahead of it names, one in
    /// `skip` or one taken before, contributes nothing more: the
    /// authorization can move its nonce when it runs. The pool keeps what
    /// it hands out until a block includes it.
    #[must_use]
    pub fn take(
        &self,
        max_bytes: usize,
        max_gas: u64,
        skip: &[Vec<u8>],
        base_fee: u128,
    ) -> Vec<Vec<u8>> {
        // What `skip` carries runs before anything taken now, whatever its
        // priority. One the pool does not hold (it never arrived here, or
        // another of the same sender and nonce replaced it) is read from its
        // bytes.
        let (mut held, mut read) = (Vec::new(), Vec::new());
        for raw in skip {
            match self.get(&keccak256(raw)) {
                Some(tx) => held.push(tx),
                None => read.extend(PoolTx::parse(raw)),
            }
        }
        let carried: HashMap<(Address, u64), &PoolTx> = held
            .into_iter()
            .chain(&read)
            .map(|tx| ((tx.sender, tx.nonce), tx))
            .collect();
        let mut named: HashSet<&Address> =
            carried.values().flat_map(|tx| &tx.authorities).collect();
        // Each sender's run from its account nonce, a carried transaction
        // in place of the pool's at its nonce; `true` marks the carried.
        let runs: Vec<(Vec<(&PoolTx, bool)>, u128)> = self
            .queues
            .iter()
            .map(|(sender, q)| {
                let run =
                    (q.account.nonce..).map_while(|nonce| match carried.get(&(*sender, nonce)) {
                        Some(tx) => Some((*tx, true)),
                        None => q.txs.get(&nonce).map(|tx| (tx, false)),
                    });
                (run.collect(), q.account.balance)
            })
            .collect();
        let mut heap = BinaryHeap::new();
        let push = |heap: &mut BinaryHeap<_>, run: usize, at: usize| {
            if let Some((tx, _)) = runs[run].0.get(at) {
                heap.push((tx.tip_at(base_fee), Reverse(tx.arrival), run, at));
            }
        };
        for run in 0..runs.len() {
            push(&mut heap, run, 0);
        }
        let mut spent = vec![0u128; runs.len()];
        let (mut bytes, mut gas) = (0usize, 0u64);
        let mut taken = Vec::new();
        while let Some((_, _, run, at)) = heap.pop() {
            let (tx, skipped) = runs[run].0[at];
            if named.contains(&tx.sender) {
                continue;
            }
            let cost = spent[run].saturating_add(tx.cost);
            let (len, used) = if skipped {
                (0, 0)
            } else {
                (tx.raw.len(), tx.gas)
            };
            let underpriced = !skipped && tx.fee_cap < base_fee;
            if bytes + len > max_bytes || gas + used > max_gas || cost > runs[run].1 || underpriced
            {
                continue;
            }
            bytes += len;
            gas += used;
            spent[run] = cost;
            if !skipped {
                taken.push(tx.raw.clone());
            }
            named.extend(&tx.authorities);
            push(&mut heap, run, at + 1);
        }
        taken
    }
}

#[cfg(test)]
mod tests;
