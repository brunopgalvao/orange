//! Records of the reference kernel: how it lays out accounts, blocks,
//! receipts and its genesis parameters. The host reads these to build
//! contexts and answer RPC; the kernel writes them.

use alloc::vec::Vec;

use crate::codec::{Decode, DecodeError, Decoder, Encode, Encoder, Seq};
use crate::files::Keccak;
use crate::types::{Address, Hash};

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

record! {
    /// An account.
    Account {
        /// Balance in wei.
        balance: u128,
        /// Next nonce.
        nonce: u64,
        /// `keccak256` of the contract code; zero for an account without code.
        code_hash: Hash,
    }
}

record! {
    /// A genesis account: a balance and, for a predeploy, a nonce, code and storage.
    Allocation {
        /// Account.
        address: Address,
        /// Balance in wei.
        balance: u128,
        /// Nonce.
        nonce: u64,
        /// Contract code; empty for an account without code.
        code: Vec<u8>,
        /// Storage slots; a zero value is the same as no entry. The reference
        /// kernel refuses non-zero storage on an account with neither code nor
        /// nonce, where a creation could land (it does not apply EIP-7610).
        storage: Seq<StorageSlot>,
    }
}

record! {
    /// A storage slot set at genesis.
    StorageSlot {
        /// Slot, big-endian.
        key: Hash,
        /// Value, big-endian.
        value: Hash,
    }
}

/// Kernel parameters carried in `Genesis::params`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GenesisParams {
    /// Slot length of the dev driver in milliseconds.
    pub slot_ms: u64,
    /// Maximum transactions per block.
    pub max_txs: u32,
    /// Initial accounts: balances and predeployed contracts.
    pub allocations: Seq<Allocation>,
    /// Governed kernel upgrades and host feature gates (spec 13).
    pub upgrades: UpgradeParams,
    /// Staking, epochs, slashing and threshold keys (spec 15).
    pub staking: crate::staking::StakingParams,
    /// The Ethereum-to-orange bridge (spec 18); disabled by default.
    pub bridge_in: crate::bridge_in::BridgeInParams,
    /// Two-track governance (spec 13 §9): the mode and the proposal rules.
    pub governance: crate::governance::GovernanceParams,
    /// The fee market (spec 23): off, with a zero base fee, by default.
    pub fees: crate::fees::FeeParams,
    /// The genesis time, Unix seconds: the genesis block's timestamp, and
    /// the earliest a first block is made (spec 20 §3.4, spec 08 §2).
    /// Encoded only when it is not zero, so parameters without a time
    /// encode, and hash, exactly as before it existed.
    pub genesis_time: u64,
    /// The chain's name (spec 20 §3.4), ASCII, empty for none: at most
    /// [`MAX_CHAIN_NAME`] bytes of lower-case letters, digits and `-`,
    /// starting with a letter ([`valid_chain_name`]). Encoded after the
    /// genesis time only when it is not empty, the time then encoded even
    /// when zero, so parameters without a name encode, and hash, exactly
    /// as before it existed.
    pub name: Vec<u8>,
    /// The contract that says which accounts may send transactions (spec 20
    /// §2.6); the zero address, the default, lets every account send.
    /// Encoded after the name only when it is not zero, the time and the
    /// name then encoded even when absent.
    pub admission: Address,
    /// The chain this one continues (spec 20 §3.7), none by default.
    /// Encoded after the admission contract only when its `hash` is not
    /// zero, the fields before it then encoded even when absent.
    pub ancestor: Ancestor,
}

record! {
    /// The last block of the chain a chain continues (spec 20 §3.7): what
    /// Ethereum tools and contracts see starts at the block after it.
    #[derive(Copy)]
    Ancestor {
        /// The block's number, below 2^63.
        number: u64,
        /// The block's hash; zero for no ancestor.
        hash: Hash,
    }
}

impl Ancestor {
    /// What a height is behind its Ethereum block number: `number + 1`, and
    /// 0 without an ancestor.
    #[must_use]
    pub fn base(&self) -> u64 {
        if self.hash == [0; 32] {
            0
        } else {
            self.number.saturating_add(1)
        }
    }

    /// Whether `kernel_init` accepts it: a number below 2^63, so that a
    /// block number never overflows, and not a number without a hash.
    #[must_use]
    pub fn valid(&self) -> bool {
        self.number < 1 << 63 && (self.number == 0 || self.hash != [0; 32])
    }
}

/// The longest chain name, in bytes.
pub const MAX_CHAIN_NAME: usize = 32;

/// Whether `name` is a chain name `kernel_init` accepts (spec 20 §3.4):
/// empty (no name), or at most [`MAX_CHAIN_NAME`] bytes matching
/// `[a-z][a-z0-9-]*`.
#[must_use]
pub fn valid_chain_name(name: &[u8]) -> bool {
    match name.split_first() {
        None => true,
        Some((first, rest)) => {
            name.len() <= MAX_CHAIN_NAME
                && first.is_ascii_lowercase()
                && rest
                    .iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        }
    }
}

impl Encode for GenesisParams {
    fn encode(&self, e: &mut Encoder) {
        self.slot_ms.encode(e);
        self.max_txs.encode(e);
        self.allocations.encode(e);
        self.upgrades.encode(e);
        self.staking.encode(e);
        self.bridge_in.encode(e);
        self.governance.encode(e);
        self.fees.encode(e);
        let ancestor = self.ancestor.hash != [0; 32];
        let admission = self.admission != [0; 20] || ancestor;
        if self.genesis_time != 0 || !self.name.is_empty() || admission {
            self.genesis_time.encode(e);
        }
        if !self.name.is_empty() || admission {
            self.name.encode(e);
        }
        if admission {
            self.admission.encode(e);
        }
        if ancestor {
            self.ancestor.encode(e);
        }
    }
}

impl Decode for GenesisParams {
    /// Parameters that end after `fees` have no genesis time, zero, and
    /// parameters that end after the time no name, parameters that end
    /// after the name no admission contract, and parameters that end after
    /// the admission contract no ancestor.
    fn decode(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let mut p = GenesisParams {
            slot_ms: d.get()?,
            max_txs: d.get()?,
            allocations: d.get()?,
            upgrades: d.get()?,
            staking: d.get()?,
            bridge_in: d.get()?,
            governance: d.get()?,
            fees: d.get()?,
            genesis_time: 0,
            name: Vec::new(),
            admission: [0; 20],
            ancestor: Ancestor::default(),
        };
        if d.remaining() != 0 {
            p.genesis_time = d.get()?;
        }
        if d.remaining() != 0 {
            p.name = d.get()?;
        }
        if d.remaining() != 0 {
            p.admission = d.get()?;
        }
        if d.remaining() != 0 {
            p.ancestor = d.get()?;
        }
        Ok(p)
    }
}

impl GenesisParams {
    /// The genesis time in milliseconds, the unit of block timestamps.
    #[must_use]
    pub fn genesis_time_ms(&self) -> u64 {
        self.genesis_time.saturating_mul(1_000)
    }
}

record! {
    /// Genesis parameters of governed kernel upgrades and host feature gates
    /// (spec 13), carried in `GenesisParams::upgrades`.
    UpgradeParams {
        /// The governance key (spec 13 §9.1): under the key track the
        /// account that stages, proposes and cancels kernel upgrades and
        /// executes every other governance action; under the stake track
        /// the guardian, unless a proposal named another. Zero: no key, so
        /// under the key track no upgrades and no governance at all.
        governance: Address,
        /// Fewest blocks between the block that proposes an upgrade and its
        /// activation height; a proposal is always at least one block ahead.
        min_delay: u64,
        /// Blocks per feature-gate epoch; zero disables feature-gate signalling.
        epoch_blocks: u64,
    }
}

record! {
    /// A block header as the kernel stores it. The block hash is not of this
    /// encoding but of the Ethereum header derived from it
    /// (`orange_eth::header`, spec 20 §3.1).
    BlockHeader {
        /// Height.
        height: u64,
        /// Parent block hash: block 1's is the genesis block's hash; the
        /// genesis block's is its ancestor's, zero without one (spec 20 §3.1).
        parent_hash: Hash,
        /// Timestamp in milliseconds.
        timestamp_ms: u64,
        /// State root after execution (spec 10).
        state_root: Hash,
        /// Root of the Merkle-Patricia trie of the block's receipts, each in
        /// its Ethereum encoding under `rlp(index)` (spec 20 §3.2).
        receipts_root: Hash,
        /// Hashes of the transactions the block records, in order: each has its
        /// receipt here. A transaction that cannot run and already has a
        /// receipt from an earlier inclusion is left out.
        tx_hashes: Seq<Hash>,
        /// Gas used.
        gas_used: u64,
        /// Root of the Merkle-Patricia trie of the recorded transactions, each
        /// as received under `rlp(index)` (spec 20 §3.2).
        transactions_root: Hash,
        /// Bloom of every log of the block: 256 bytes, empty in a template.
        logs_bloom: Vec<u8>,
        /// Block gas limit.
        gas_limit: u64,
        /// Base fee per gas (spec 23 §3).
        base_fee: u64,
        /// Fee recipient: the fee vault of spec 23 §4 on a chain with
        /// staking, the zero address otherwise.
        beneficiary: Address,
    }
}

record! {
    /// A transaction receipt.
    Receipt {
        /// 1 if execution succeeded, 0 if it reverted, halted, or could not run.
        status: u8,
        /// Gas used by this transaction.
        gas_used: u64,
        /// Sender.
        from: Address,
        /// Recipient; zero for a contract creation.
        to: Address,
        /// Value transferred.
        value: u128,
        /// Block height.
        height: u64,
        /// Index within the block.
        index: u32,
        /// Gas used by this and every earlier transaction in the block.
        cumulative_gas_used: u64,
        /// The created contract, for a successful creation.
        contract: Option<Address>,
        /// Logs emitted, in order.
        logs: Seq<Log>,
        /// Transaction type: 0 legacy, 1 access list, 2 dynamic fee.
        tx_type: u8,
        /// Price paid per gas.
        effective_gas_price: u128,
    }
}

/// What a block's system receipt hash is the `keccak256` of, after the
/// block hash (spec 20 §3.5).
pub const SYSTEM_RECEIPT_TAG: &[u8] = b"orange/system-receipt";

/// The preimage of the hash of the system receipt of the block whose hash
/// is `block_hash`: [`SYSTEM_RECEIPT_TAG`] ‖ the block hash. No
/// transaction hashes to it, and it names one block of one chain.
#[must_use]
pub fn system_receipt_preimage(block_hash: &Hash) -> Vec<u8> {
    [SYSTEM_RECEIPT_TAG, &block_hash[..]].concat()
}

record! {
    /// A log entry emitted by a contract.
    Log {
        /// Emitting contract.
        address: Address,
        /// Indexed topics.
        topics: Seq<Hash>,
        /// Data.
        data: Vec<u8>,
    }
}

record! {
    /// `query::STORAGE` parameters.
    StorageQuery {
        /// Contract.
        address: Address,
        /// Slot, big-endian.
        slot: Hash,
    }
}

record! {
    /// An EIP-2930 access list entry: an account and the storage keys of it
    /// that a message declares it will touch.
    AccessItem {
        /// Account.
        address: Address,
        /// Storage keys, big-endian.
        keys: Seq<Hash>,
    }
}

record! {
    /// `query::CALL` parameters: a message executed against the head state,
    /// with the head block's number and timestamp, and thrown away
    /// (`eth_call`, `eth_estimateGas`).
    CallRequest {
        /// Caller.
        from: Address,
        /// Callee; `None` runs `data` as initcode.
        to: Option<Address>,
        /// Value in wei.
        value: u128,
        /// Calldata or initcode.
        data: Vec<u8>,
        /// Gas limit.
        gas: u64,
        /// Access list: charged as intrinsic gas and warm from the start, as
        /// in an EIP-2930 transaction.
        access_list: Seq<AccessItem>,
        /// Authorization list: when not empty the message runs as an EIP-7702
        /// set-code transaction, its authorizations charged and applied.
        authorization_list: Seq<SignedAuthorization>,
    }
}

record! {
    /// An EIP-7702 authorization as signed: the authority, recovered from the
    /// signature, is to run `address`'s code from its nonce `nonce` on.
    SignedAuthorization {
        /// Chain id, big-endian; 0 for every chain.
        chain_id: Hash,
        /// The account whose code the authority delegates to.
        address: Address,
        /// The authority's nonce.
        nonce: u64,
        /// Signature y parity.
        y_parity: u8,
        /// Signature `r`, big-endian.
        r: Hash,
        /// Signature `s`, big-endian.
        s: Hash,
    }
}

record! {
    /// `query::CALL` result.
    CallResult {
        /// `call_status::*`.
        status: u8,
        /// Gas the message used.
        gas_used: u64,
        /// Return data, or revert data.
        output: Vec<u8>,
    }
}

/// `CallResult::status` values.
pub mod call_status {
    /// Execution succeeded.
    pub const SUCCESS: u8 = 0;
    /// Execution reverted; the output is the revert data.
    pub const REVERT: u8 = 1;
    /// Execution halted (out of gas, invalid opcode, ...).
    pub const HALT: u8 = 2;
    /// The message could not run (for example, the caller cannot pay the value).
    pub const INVALID: u8 = 3;
}

record! {
    /// Persisted dev-driver state.
    DriverState {
        /// Height of the next block to produce.
        next_height: u64,
        /// Hash of the last executed block.
        last_hash: Hash,
        /// Last observed time.
        last_now_ms: u64,
        /// Whether a block is being executed.
        pending: bool,
    }
}

/// Query method names served by the reference kernel.
pub mod query {
    /// `() -> u64`
    pub const CHAIN_ID: &str = "chain_id";
    /// `() -> u64` last executed height.
    pub const BLOCK_NUMBER: &str = "block_number";
    /// `() -> u64` last finalized height.
    pub const FINALIZED: &str = "finalized";
    /// `(Address) -> Account`
    pub const ACCOUNT: &str = "account";
    /// `(u64) -> BlockHeader`
    pub const BLOCK_BY_NUMBER: &str = "block_by_number";
    /// `(Hash) -> BlockHeader`
    pub const BLOCK_BY_HASH: &str = "block_by_hash";
    /// `(Hash) -> Receipt`
    pub const RECEIPT: &str = "receipt";
    /// `(Hash) -> bytes` raw transaction, or its stub (spec 06 §5.2).
    pub const TRANSACTION: &str = "transaction";
    /// `(Address) -> bytes` contract code.
    pub const CODE: &str = "code";
    /// `(StorageQuery) -> Hash` storage slot value.
    pub const STORAGE: &str = "storage";
    /// `(CallRequest) -> CallResult` a message against the head state, discarded.
    pub const CALL: &str = "call";
    /// `(u64 first) -> vec<Evidence>` equivocation evidence recorded on chain,
    /// in the order recorded, from index `first`, at most
    /// [`EVIDENCE_PAGE`](super::consensus::EVIDENCE_PAGE) records.
    pub const EVIDENCE: &str = "evidence";
    /// `(u64 epoch) -> SnapshotRecord`, or `() -> SnapshotRecord` for the
    /// latest: the snapshot record of a completed epoch (spec 22 §6).
    pub const SNAPSHOT: &str = "snapshot";
}

/// Validation failure reasons reported by the reference kernel.
pub mod reason {
    /// Malformed RLP or wrong field shapes.
    pub const MALFORMED: u32 = 1;
    /// Signature recovery failed.
    pub const BAD_SIGNATURE: u32 = 2;
    /// Chain id mismatch.
    pub const WRONG_CHAIN: u32 = 3;
    /// Nonce is not the account's next nonce, or that nonce is 2^64 − 1, which
    /// no transaction may carry (EIP-2681).
    pub const BAD_NONCE: u32 = 4;
    /// Balance below value plus the maximum fee.
    pub const INSUFFICIENT_FUNDS: u32 = 5;
    /// Gas limit below the intrinsic cost.
    pub const GAS_TOO_LOW: u32 = 6;
    /// A transaction type the kernel does not execute (blob, set-code).
    pub const UNSUPPORTED: u32 = 7;
    /// The maximum fee per gas (the gas price) is below the block's base fee.
    pub const FEE_TOO_LOW: u32 = 8;
    /// The gas limit is above the per-transaction cap (EIP-7825) or the block's.
    pub const GAS_LIMIT_TOO_HIGH: u32 = 9;
    /// Contract initcode above the EIP-3860 limit.
    pub const INITCODE_TOO_LARGE: u32 = 10;
    /// The sender has code other than an EIP-7702 delegation designator (EIP-3607).
    pub const SENDER_NOT_EOA: u32 = 11;
    /// A transaction to the governance (upgrade) system address that cannot
    /// run: value where none is allowed, calldata that is neither an action
    /// nor a governance call, or a sender the action or call does not
    /// authorize in the current governance mode (spec 13 §2, §9). Also a
    /// transaction to the module address that is not a module install that
    /// can run (spec 16 §4.2).
    pub const SYSTEM_ACTION: u32 = 12;
    /// A transaction to the staking address that cannot run: staking
    /// disabled, calldata that is not a staking action, or an action the
    /// sender's stake does not allow (spec 15 §3).
    pub const STAKING_ACTION: u32 = 13;
    /// A transaction to the outbox address whose calldata is not a `send`
    /// the outbox accepts (spec 17 §2.2).
    pub const OUTBOX_MESSAGE: u32 = 14;
    /// A transaction to the light-client or inbox address of spec 18 on a
    /// chain without the bridge, or carrying value, or, to the inbox,
    /// calldata that is not a canonical `deliver` call (spec 18 §7). Codes
    /// 15 to 19 are left to other system addresses.
    pub const BRIDGE_CALL: u32 = 20;
    /// A light-client update that does not decode or would not advance the
    /// light client (spec 18 §7).
    pub const BRIDGE_UPDATE: u32 = 21;
    /// An inbox delivery of a message already delivered (spec 18 §7).
    pub const MESSAGE_DELIVERED: u32 = 22;
    /// An inbox delivery while the inbox is paused (spec 18 §7).
    pub const INBOX_PAUSED: u32 = 23;
    /// The maximum priority fee per gas is above the maximum fee per gas.
    pub const TIP_ABOVE_FEE_CAP: u32 = 24;
    /// The chain admits only approved accounts, and the sender is not one
    /// (spec 20 §2.6).
    pub const SENDER_NOT_APPROVED: u32 = 25;
}

/// Storage key prefixes of the reference kernel.
pub mod keys {
    /// `meta/chain_id` → u64.
    pub const CHAIN_ID: &[u8] = b"meta/chain_id";
    /// `meta/ancestor` → [`Ancestor`](super::Ancestor), the chain this one
    /// continues (spec 20 §3.7); absent without one.
    pub const ANCESTOR: &[u8] = b"meta/ancestor";
    /// `meta/height` → u64, last executed height.
    pub const HEIGHT: &[u8] = b"meta/height";
    /// `local/finalized` → u64. Under [`LOCAL`], so outside the commitment:
    /// when a node learns of finality differs between nodes.
    pub const FINALIZED: &[u8] = b"local/finalized";
    /// Prefix of kernel keys the state commitment skips.
    pub const LOCAL: &[u8] = b"local/";
    /// `meta/last_hash` → Hash.
    pub const LAST_HASH: &[u8] = b"meta/last_hash";
    /// `acct/` + address → Account.
    pub const ACCOUNT: &[u8] = b"acct/";
    /// `block/` + height (big-endian u64) → `BlockHeader`.
    pub const BLOCK: &[u8] = b"block/";
    /// `bhash/` + hash → u64 height.
    pub const BLOCK_HASH: &[u8] = b"bhash/";
    /// `bnum/` + height (big-endian u64) → the block's 32-byte hash, which
    /// `BLOCKHASH` reads without decoding and hashing the header (spec 19 §4).
    pub const BLOCK_NUMBER: &[u8] = b"bnum/";
    /// `receipt/` + tx hash → Receipt, in [`pieces`](crate::pieces) when it is
    /// longer than one value.
    pub const RECEIPT: &[u8] = b"receipt/";
    /// `txraw/` + tx hash → raw transaction bytes, in
    /// [`pieces`](crate::pieces) when they are longer than one value; a stub
    /// once a lane transaction's body was cut (spec 06 §5.2).
    pub const TX_RAW: &[u8] = b"txraw/";
    /// `code/` + code hash → contract code.
    pub const CODE: &[u8] = b"code/";
    /// `slot/` + address + slot → 32-byte value; absent means zero.
    pub const SLOT: &[u8] = b"slot/";
    /// `evidence/` + index (big-endian u64) → `Evidence`, in the order recorded.
    pub const EVIDENCE: &[u8] = b"evidence/";
    /// `meta/evidence_count` → u64, number of evidence records.
    pub const EVIDENCE_COUNT: &[u8] = b"meta/evidence_count";
    /// `evseen/` + `Evidence::id` → u64 index: one record per offence.
    pub const EVIDENCE_SEEN: &[u8] = b"evseen/";
    /// `snap/` + epoch (big-endian u64) → [`SnapshotRecord`](super::SnapshotRecord):
    /// the state root at the end of that epoch (spec 22 §6).
    pub const SNAPSHOT: &[u8] = b"snap/";
    /// `meta/snapshot` → u64, the epoch of the latest snapshot record.
    pub const SNAPSHOT_LATEST: &[u8] = b"meta/snapshot";
}

/// Blocks between snapshot records on a chain with neither staking epochs
/// nor feature-gate epochs (spec 22 §6).
pub const SNAPSHOT_INTERVAL: u64 = 1024;

record! {
    /// What a snapshot of the chain is identified by (spec 22 §6): the
    /// state commitment of the whole state as it was after the last block
    /// of an epoch, as the kernel committed it at the start of the next
    /// block. Written under `snap/` + epoch, so that a certificate for any
    /// later proposal vouches for it through its anchor and a spec 10 proof.
    SnapshotRecord {
        /// The epoch's last block.
        height: u64,
        /// The state commitment of the state after that block.
        state_root: Hash,
    }
}

/// Where the encoding of a [`Receipt`] has its `height`: behind the status,
/// the gas used, the two addresses and the value, all of fixed length.
pub const RECEIPT_HEIGHT_AT: usize = 1 + 8 + 20 + 20 + 16;

/// Intrinsic gas of a value transfer.
pub const TRANSFER_GAS: u64 = 21_000;

/// Gas limit of every block.
pub const BLOCK_GAS_LIMIT: u64 = 30_000_000;

record! {
    /// A consensus validator. `id` is `keccak256` of the uncompressed
    /// secp256k1 public key (64 bytes), which is what signature recovery yields.
    Validator {
        /// Identity, also the peer id.
        id: Hash,
        /// Voting weight: the validator's stake in gwei (spec 15). Quorums
        /// are more than two thirds of the set's total weight (spec 08 §1).
        weight: u64,
    }
}

record! {
    /// The validator set carried in `Genesis::validators`.
    ValidatorSet {
        /// Validators in leader-rotation order.
        validators: Seq<Validator>,
    }
}

record! {
    /// What a leader proposes in a view. Its hash, [`proposal_hash`], is what
    /// votes name and what parents link to.
    Proposal {
        /// View the proposal was made in.
        view: u64,
        /// Height, one above the parent.
        height: u64,
        /// Hash of the parent proposal; zero for the first block.
        parent: Hash,
        /// Proposer's clock when it built the block.
        timestamp_ms: u64,
        /// Height of an executed block whose state root this proposal
        /// carries for light clients (spec 08 §5, spec 17 §4); 0 for none.
        anchor_height: u64,
        /// That block's state root; zero for none.
        anchor_root: Hash,
        /// Transactions, raw.
        txs: Seq<Vec<u8>>,
        /// Equivocation evidence for the chain to record, at most
        /// [`consensus::MAX_EVIDENCE`] records.
        evidence: Seq<Evidence>,
        /// Encoded DKG envelopes for the chain to record (spec 15 §6.2), at
        /// most [`crate::staking::MAX_DKG`].
        dkg: Seq<Vec<u8>>,
    }
}

/// Length of a proposal's hash preimage ([`Proposal::hash_preimage`]).
pub const PROPOSAL_PREIMAGE_LENGTH: usize = 192;

impl Proposal {
    /// What the proposal hash is the `keccak256` of (spec 08 §4): the fixed
    /// fields before `txs`, 96 bytes as encoded, then the `keccak256` of
    /// each encoded list, `txs`, `evidence` and `dkg`. Its length does not
    /// depend on what the proposal carries, so a light client is given these
    /// 192 bytes in place of the proposal (spec 17 §4).
    #[must_use]
    pub fn hash_preimage(&self, keccak: Keccak<'_>) -> [u8; PROPOSAL_PREIMAGE_LENGTH] {
        let mut e = Encoder::new();
        self.view.encode(&mut e);
        self.height.encode(&mut e);
        self.parent.encode(&mut e);
        self.timestamp_ms.encode(&mut e);
        self.anchor_height.encode(&mut e);
        self.anchor_root.encode(&mut e);
        e.put(&keccak(&self.txs.to_bytes()));
        e.put(&keccak(&self.evidence.to_bytes()));
        e.put(&keccak(&self.dkg.to_bytes()));
        let mut out = [0; PROPOSAL_PREIMAGE_LENGTH];
        out.copy_from_slice(&e.finish());
        out
    }
}

/// The hash of `proposal` (spec 08 §4): `keccak256` of
/// [`Proposal::hash_preimage`], and not of its encoding. Everything that
/// hashes a proposal calls this, or hashes the preimage where that is all
/// it holds.
#[must_use]
pub fn proposal_hash(keccak: Keccak<'_>, proposal: &Proposal) -> Hash {
    keccak(&proposal.hash_preimage(keccak))
}

/// A recoverable secp256k1 signature: `r || s || recovery id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signature(pub [u8; 65]);

impl Default for Signature {
    fn default() -> Signature {
        Signature([0; 65])
    }
}

impl Encode for Signature {
    fn encode(&self, e: &mut Encoder) {
        e.put(&self.0);
    }
}

impl Decode for Signature {
    fn decode(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Signature(d.get()?))
    }
}

record! {
    /// One validator's signature over a consensus message.
    SignedVote {
        /// Index in the validator set.
        validator: u32,
        /// The signature.
        signature: Signature,
    }
}

record! {
    /// A quorum of votes of one kind for one proposal in one view. This is
    /// the certificate `FinalizeBlock` carries until threshold BLS replaces it.
    Certificate {
        /// Kind: `consensus::KIND_*`.
        kind: u8,
        /// View.
        view: u64,
        /// Proposal hash; zero for a timeout certificate.
        hash: Hash,
        /// The votes.
        votes: Seq<SignedVote>,
    }
}

record! {
    /// A hash and a validator's signature over it: one consensus message
    /// whose kind and view are known from context.
    SignedHash {
        /// Proposal hash, or zero for a timeout vote.
        hash: Hash,
        /// The signature.
        signature: Signature,
    }
}

record! {
    /// Proof that a validator signed two different hashes of one kind in one
    /// view (spec 08 §9): two proposals, two block votes, or two finalize
    /// votes. Canonical when `first.hash < second.hash`.
    Evidence {
        /// Kind: `consensus::KIND_*`.
        kind: u8,
        /// View both messages name.
        view: u64,
        /// The offender's index in the validator set.
        validator: u32,
        /// The message with the lower hash.
        first: SignedHash,
        /// The message with the higher hash.
        second: SignedHash,
    }
}

impl Evidence {
    /// Canonical evidence from two messages of `validator`, in either order.
    #[must_use]
    pub fn new(kind: u8, view: u64, validator: u32, a: SignedHash, b: SignedHash) -> Evidence {
        let (first, second) = if a.hash <= b.hash { (a, b) } else { (b, a) };
        Evidence {
            kind,
            view,
            validator,
            first,
            second,
        }
    }

    /// Names the offence rather than the signatures: validator (big-endian
    /// u32), view (big-endian u64) and kind. One record per offence.
    #[must_use]
    pub fn id(&self) -> [u8; 13] {
        let mut out = [0u8; 13];
        out[..4].copy_from_slice(&self.validator.to_be_bytes());
        out[4..12].copy_from_slice(&self.view.to_be_bytes());
        out[12] = self.kind;
        out
    }

    /// The checks that need no signature recovery: a known kind, two
    /// different hashes in canonical order, and no timeout vote among them
    /// (a timeout vote and a block vote in one view are allowed).
    #[must_use]
    pub fn well_formed(&self) -> bool {
        self.kind <= consensus::KIND_FINALIZE
            && self.first.hash < self.second.hash
            && !(self.kind == consensus::KIND_VOTE && self.first.hash == [0; 32])
    }
}

record! {
    /// What the reference kernel puts in `Block::participation`: consensus
    /// facts about validators that executing the block records in chain state.
    Participation {
        /// Equivocation evidence, as the proposal carried it.
        evidence: Seq<Evidence>,
        /// DKG envelopes, as the proposal carried them (spec 15 §6.2).
        dkg: Seq<Vec<u8>>,
    }
}

record! {
    /// The reference driver's persisted state (`PersistState` and `kernel_driver_state`).
    SimplexState {
        /// Current view, starting at 1.
        view: u64,
        /// View of the notarized tip.
        tip_view: u64,
        /// Height of the notarized tip; zero before the first block.
        tip_height: u64,
        /// Proposal hash of the notarized tip.
        tip_hash: Hash,
        /// Timestamp of the notarized tip, for pacing.
        tip_timestamp_ms: u64,
        /// Highest finalized height.
        finalized_height: u64,
        /// Voted for a proposal in the current view.
        voted: bool,
        /// Voted for the timeout in the current view.
        timed_out: bool,
        /// Asked the host for mempool contents in the current view.
        proposing: bool,
        /// This node's validator index, if it is a validator.
        me: Option<u32>,
        /// Last clock reading.
        now_ms: u64,
        /// A sync request is outstanding.
        sync_pending: bool,
        /// Id of the outstanding sync request; ids increase per request.
        sync_request_id: u64,
        /// Peer the outstanding sync request went to.
        sync_peer: Hash,
        /// Peers sent this view's entry certificate since the view began or
        /// its timeout last fired (spec 08 §5a).
        answered: Seq<Hash>,
        /// Doublings of the view timeout: one more for each view left by a
        /// timeout certificate, one fewer for each view notarized within half
        /// the timeout, at most `consensus::MAX_BACKOFF` (spec 08 §5a).
        backoff: u8,
        /// When this node entered or resumed its current view.
        view_started_ms: u64,
    }
}

record! {
    /// A validator that signed in `view`, as an index into the set of the
    /// view's epoch: an entry of [`SigningGuard::live`].
    LiveSigner {
        /// The view the validator signed a proposal, a vote or a timeout vote in.
        view: u64,
        /// Its index in the set of the view's epoch.
        validator: u32,
    }
}

record! {
    /// A message a validator signed for a view far ahead of the node that
    /// keeps it, in its table `simplex/ahead` (spec 08 §5).
    AheadSigned {
        /// Kind: `consensus::KIND_PROPOSE`, `KIND_VOTE` or `KIND_FINALIZE`.
        kind: u8,
        /// The view it names.
        view: u64,
        /// The signer's index in the set of the view's epoch.
        validator: u32,
        /// The hash it names, and its signature.
        signed: SignedHash,
    }
}

record! {
    /// The signing guard of a node that started without a signing record
    /// (spec 08 §7b), persisted under `simplex/guard` while it lasts.
    SigningGuard {
        /// The first view in which this node saw signers holding more than two
        /// thirds of the stake sign, each delivering its message itself; zero
        /// until it has.
        witnessed: u64,
        /// The signers seen so far, while `witnessed` is zero.
        live: Seq<LiveSigner>,
    }
}

record! {
    /// Asks a peer for finalized blocks from `from_height` on (spec 08 §7).
    SyncRequest {
        /// First height wanted.
        from_height: u64,
    }
}

record! {
    /// A peer's finalized blocks: consecutive proposals from the requested
    /// height and the finalize certificate of the last one.
    SyncResponse {
        /// The responder's finalized height, so the requester knows if more remain.
        finalized_height: u64,
        /// Consecutive finalized proposals, lowest first; empty if none.
        proposals: Seq<Proposal>,
        /// Finalize certificate whose hash is the last proposal's.
        certificate: Option<Certificate>,
        /// The threshold certificate of spec 12 §7 for the highest of these
        /// blocks the responder holds one for; empty if there is none.
        threshold: Vec<u8>,
    }
}

/// A [`SyncResponse`] whose proposals are found but not decoded: a list of
/// empty transactions takes many times its bytes in memory once decoded, so
/// the requester decodes a proposal only when it knows its hash (spec 08 §7a).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncParts<'a> {
    /// The responder's finalized height.
    pub finalized_height: u64,
    /// The encoded proposals, lowest first.
    pub proposals: Vec<&'a [u8]>,
    /// Finalize certificate whose hash is the last proposal's.
    pub certificate: Option<Certificate>,
    /// The threshold certificate, or empty.
    pub threshold: Vec<u8>,
}

impl<'a> SyncParts<'a> {
    /// Reads an encoded [`SyncResponse`] whose every part is within what an
    /// honest peer sends: proposals that validators vote for on a chain of
    /// `max_txs` (spec 08 §5), and certificates of the longest there are.
    /// Their number has no bound, since one certificate can finalize any.
    ///
    /// # Errors
    /// `BadLength` for a part past its bound, else as [`SyncResponse`]'s
    /// decoding.
    pub fn read(bytes: &'a [u8], max_txs: usize) -> Result<SyncParts<'a>, DecodeError> {
        /// An option byte and a certificate, then a length and a threshold certificate.
        const CERTIFICATES: usize =
            1 + consensus::MAX_CERTIFICATE_BYTES + 1 + crate::rotation::CERTIFICATE_V2_LENGTH;
        let mut d = Decoder::new(bytes);
        let finalized_height = d.get()?;
        let mut proposals = Vec::new();
        for _ in 0..d.read_len()? {
            let from = bytes.len() - d.remaining();
            skip_proposal(&mut d, max_txs)?;
            let proposal = &bytes[from..bytes.len() - d.remaining()];
            if proposal.len() > consensus::MAX_PROPOSAL_BYTES {
                return Err(DecodeError::BadLength);
            }
            proposals.push(proposal);
        }
        if d.remaining() > CERTIFICATES {
            return Err(DecodeError::BadLength);
        }
        let (certificate, threshold) = (d.get()?, d.get()?);
        d.finish()?;
        Ok(SyncParts {
            finalized_height,
            proposals,
            certificate,
            threshold,
        })
    }
}

/// Moves `d` past an encoded [`Proposal`] with no more transactions,
/// evidence and envelopes than validators vote for.
fn skip_proposal(d: &mut Decoder<'_>, max_txs: usize) -> Result<(), DecodeError> {
    // View, height, parent, timestamp and anchor.
    d.raw(8 + 8 + 32 + 8 + 8 + 32)?;
    skip_byte_strings(d, max_txs)?;
    for _ in 0..read_count(d, consensus::MAX_EVIDENCE)? {
        d.get::<Evidence>()?;
    }
    skip_byte_strings(d, crate::staking::MAX_DKG)
}

/// Moves `d` past a list of at most `most` byte strings.
fn skip_byte_strings(d: &mut Decoder<'_>, most: usize) -> Result<(), DecodeError> {
    for _ in 0..read_count(d, most)? {
        let len = d.read_len()?;
        d.raw(len)?;
    }
    Ok(())
}

/// Reads the count of a list of at most `most` items.
fn read_count(d: &mut Decoder<'_>, most: usize) -> Result<usize, DecodeError> {
    let count = d.read_len()?;
    if count > most {
        return Err(DecodeError::BadLength);
    }
    Ok(count)
}

/// A consensus message on `consensus::TOPIC`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsensusMessage {
    /// A leader's proposal, signed over its hash.
    Propose {
        /// The proposal.
        proposal: Proposal,
        /// Leader's signature.
        signature: Signature,
    },
    /// A vote for a proposal, or for the timeout when `hash` is zero.
    Vote {
        /// View.
        view: u64,
        /// Proposal hash, or zero.
        hash: Hash,
        /// Signature.
        signature: Signature,
    },
    /// A finalize vote for the proposal notarized in `view`.
    Finalize {
        /// View.
        view: u64,
        /// Proposal hash.
        hash: Hash,
        /// Signature.
        signature: Signature,
    },
    /// A quorum certificate for a peer that lags (spec 08 §5a): timeout
    /// votes, block votes with the proposal they notarize, or finalize votes
    /// with the proposal they finalize.
    Certificate {
        /// The votes; `kind` is `KIND_VOTE` or `KIND_FINALIZE`.
        certificate: Certificate,
        /// The certified proposal, when the certificate names one the sender holds.
        proposal: Option<Proposal>,
    },
    /// A finalize vote with the voter's threshold partial signatures over
    /// the proposal's certificate message, one per share it holds (spec 08
    /// §4, spec 12 §7).
    FinalizeShare {
        /// View.
        view: u64,
        /// Proposal hash.
        hash: Hash,
        /// Signature of the finalize vote.
        signature: Signature,
        /// The partial signatures.
        partials: Seq<crate::staking::PartialShare>,
    },
    /// A DKG envelope for leaders to put in proposals (spec 15 §6.2).
    Dkg {
        /// The encoded `DkgEnvelope`.
        envelope: Vec<u8>,
    },
    /// Asks the leader of `view`, point to point, for the certificates of
    /// its tip, which the asker lacks and needs to vote for the leader's
    /// proposal (spec 08 §5a). Signed with `consensus::KIND_FETCH` over
    /// `view` and the zero hash.
    Fetch {
        /// The view of the proposal the asker cannot vote for yet.
        view: u64,
        /// The asker's signature.
        signature: Signature,
    },
}

impl Encode for ConsensusMessage {
    fn encode(&self, e: &mut Encoder) {
        match self {
            ConsensusMessage::Propose {
                proposal,
                signature,
            } => {
                e.raw(&[0]);
                e.put(proposal).put(signature);
            }
            ConsensusMessage::Vote {
                view,
                hash,
                signature,
            } => {
                e.raw(&[1]);
                e.put(view).put(hash).put(signature);
            }
            ConsensusMessage::Finalize {
                view,
                hash,
                signature,
            } => {
                e.raw(&[2]);
                e.put(view).put(hash).put(signature);
            }
            ConsensusMessage::Certificate {
                certificate,
                proposal,
            } => {
                e.raw(&[3]);
                e.put(certificate).put(proposal);
            }
            ConsensusMessage::FinalizeShare {
                view,
                hash,
                signature,
                partials,
            } => {
                e.raw(&[4]);
                e.put(view).put(hash).put(signature).put(partials);
            }
            ConsensusMessage::Dkg { envelope } => {
                e.raw(&[5]);
                e.put(envelope);
            }
            ConsensusMessage::Fetch { view, signature } => {
                e.raw(&[6]);
                e.put(view).put(signature);
            }
        }
    }
}

impl Decode for ConsensusMessage {
    fn decode(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(match d.raw(1)?[0] {
            0 => ConsensusMessage::Propose {
                proposal: d.get()?,
                signature: d.get()?,
            },
            1 => ConsensusMessage::Vote {
                view: d.get()?,
                hash: d.get()?,
                signature: d.get()?,
            },
            2 => ConsensusMessage::Finalize {
                view: d.get()?,
                hash: d.get()?,
                signature: d.get()?,
            },
            3 => ConsensusMessage::Certificate {
                certificate: d.get()?,
                proposal: d.get()?,
            },
            4 => ConsensusMessage::FinalizeShare {
                view: d.get()?,
                hash: d.get()?,
                signature: d.get()?,
                partials: d.get()?,
            },
            5 => ConsensusMessage::Dkg { envelope: d.get()? },
            6 => ConsensusMessage::Fetch {
                view: d.get()?,
                signature: d.get()?,
            },
            tag => return Err(DecodeError::BadTag(tag)),
        })
    }
}

/// Constants of the reference Simplex driver (spec 08).
pub mod consensus {
    use alloc::vec::Vec;

    use crate::types::Hash;

    /// Network topic of every consensus message.
    pub const TOPIC: u16 = 1;
    /// Signing domain of a proposal.
    pub const KIND_PROPOSE: u8 = 0;
    /// Signing domain of a vote (block or timeout).
    pub const KIND_VOTE: u8 = 1;
    /// Signing domain of a finalize vote.
    pub const KIND_FINALIZE: u8 = 2;
    /// Signing domain of a request for a leader's tip (spec 08 §5a); 3 is
    /// the DKG envelope's (`staking::KIND_DKG`).
    pub const KIND_FETCH: u8 = 4;
    /// Key role the driver signs with (`sign` host function).
    pub const KEY_ROLE: u64 = 0;
    /// The timeout of a view, in slots, before backoff. A node still in the
    /// view when it fires repeats its timeout vote and re-arms it.
    pub const TIMEOUT_SLOTS: u64 = 3;
    /// Most doublings of the view timeout after views that timed out.
    pub const MAX_BACKOFF: u8 = 4;
    /// Most evidence records one proposal carries; a proposal with more gets no votes.
    pub const MAX_EVIDENCE: usize = 8;
    /// Most bytes of one encoded proposal (spec 08 §5): twice what a leader
    /// takes from the mempool, so an honest proposal always fits; a longer
    /// one gets no votes.
    pub const MAX_PROPOSAL_BYTES: usize = 2 << 20;
    /// How many views past its current one a node keeps a leader's proposal
    /// in (spec 08 §5).
    pub const MAX_VIEWS_AHEAD: u64 = 16;
    /// How far past its own clock a voter accepts a proposal's timestamp
    /// (spec 08 §5): room for honest clocks that disagree, and the most one
    /// faulty leader can move the chain's time ahead of the network's.
    pub const MAX_DRIFT_MS: u64 = 1_000;
    /// Most evidence records one `query::EVIDENCE` answer holds.
    pub const EVIDENCE_PAGE: u64 = 64;
    /// Peer score change for the peer that delivered an equivocation.
    pub const EQUIVOCATION_PENALTY: i64 = -100;

    /// Most bytes of an encoded certificate: kind, view, hash, and an index
    /// and a signature per vote of a set of the most validators there can be.
    pub const MAX_CERTIFICATE_BYTES: usize =
        1 + 8 + 32 + 2 + crate::staking::MAX_REGISTERED * (4 + 65);

    /// The longest message a node decodes, by its first byte, the tag of its
    /// `ConsensusMessage` (spec 08 §4): the longest an honest node sends, in
    /// a set of the most validators there can be. Zero for an unknown tag.
    #[must_use]
    pub const fn max_message_bytes(tag: u8) -> usize {
        /// The tag, a view, a hash and a signature.
        const VOTE: usize = 1 + 8 + 32 + 65;
        /// Partial signatures: key set, index and a 48-byte signature each.
        #[allow(clippy::cast_possible_truncation)]
        const PARTIALS: usize = 2 + crate::staking::MAX_REGISTERED
            * crate::staking::SHARES_PER_MEMBER as usize
            * (8 + 4 + 1 + 48);
        /// The longest DKG envelope, a confirmation: the tag and the
        /// envelope's length, its epoch, kind and signature, and in its body
        /// the key set, a point per share of the threshold, and a public
        /// share per share, each list with its length.
        #[allow(clippy::cast_possible_truncation)]
        const CONFIRMATION: usize = {
            let shares =
                crate::staking::MAX_REGISTERED * crate::staking::SHARES_PER_MEMBER as usize;
            let threshold = shares * 2 / 3 + 1;
            let body = 3 + threshold * 96 + 2 + shares * (1 + 96);
            1 + 3 + 8 + 1 + 3 + body + 65
        };
        match tag {
            0 => 1 + MAX_PROPOSAL_BYTES + 65,
            1 | 2 => VOTE,
            3 => 1 + MAX_CERTIFICATE_BYTES + 1 + MAX_PROPOSAL_BYTES,
            4 => VOTE + PARTIALS,
            5 => CONFIRMATION,
            6 => 1 + 8 + 65,
            _ => 0,
        }
    }

    /// How long a node waits in a view before timing out, and between repeats
    /// of its timeout vote: `TIMEOUT_SLOTS` slots doubled `backoff` times
    /// (at most `MAX_BACKOFF`), saturating.
    #[must_use]
    pub const fn view_timeout_ms(slot_ms: u64, backoff: u8) -> u64 {
        let doublings = if backoff < MAX_BACKOFF {
            backoff
        } else {
            MAX_BACKOFF
        };
        TIMEOUT_SLOTS
            .saturating_mul(slot_ms)
            .saturating_mul(1 << doublings)
    }

    /// Timer id of the timeout of `view`.
    #[must_use]
    pub const fn timeout_timer(view: u64) -> u64 {
        view * 2
    }

    /// Timer id of the leader's proposal time in `view`.
    #[must_use]
    pub const fn propose_timer(view: u64) -> u64 {
        view * 2 + 1
    }

    /// The view a timer id belongs to.
    #[must_use]
    pub const fn timer_view(timer_id: u64) -> u64 {
        timer_id / 2
    }

    /// Votes needed among `n` validators: more than two thirds.
    #[must_use]
    pub const fn quorum(n: usize) -> usize {
        n * 2 / 3 + 1
    }

    /// Index of the leader of `view` among `n` validators.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub const fn leader(view: u64, n: usize) -> usize {
        // The remainder is below `n`, so it fits a `usize`.
        ((view - 1) % n as u64) as usize
    }

    /// The bytes a validator hashes and signs: kind, chain id, view, hash.
    #[must_use]
    pub fn signing_preimage(kind: u8, chain_id: u64, view: u64, hash: &Hash) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 8 + 8 + 32);
        out.push(kind);
        out.extend_from_slice(&chain_id.to_le_bytes());
        out.extend_from_slice(&view.to_le_bytes());
        out.extend_from_slice(hash);
        out
    }

    /// The domain-separated message of a vote on the genesis, used by a node
    /// to learn its own validator index from the `sign` host function.
    #[must_use]
    pub fn identity_preimage(chain_id: u64) -> Vec<u8> {
        signing_preimage(KIND_VOTE, chain_id, 0, &[0; 32])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn roundtrip<T: Encode + Decode + PartialEq + core::fmt::Debug>(v: &T) {
        assert_eq!(&T::from_bytes(&v.to_bytes()).unwrap(), v);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn records_roundtrip() {
        roundtrip(&Account {
            balance: 5,
            nonce: 1,
            code_hash: [9; 32],
        });
        roundtrip(&GenesisParams {
            slot_ms: 400,
            max_txs: 10,
            allocations: Seq(vec![Allocation {
                address: [1; 20],
                balance: 7,
                nonce: 1,
                code: vec![0x60, 0x00],
                storage: Seq(vec![StorageSlot {
                    key: [1; 32],
                    value: [2; 32],
                }]),
            }]),
            upgrades: UpgradeParams {
                governance: [2; 20],
                min_delay: 10,
                epoch_blocks: 100,
            },
            staking: crate::staking::StakingParams {
                epoch_blocks: 24,
                ..crate::staking::StakingParams::default()
            },
            bridge_in: crate::bridge_in::BridgeInParams {
                outbox: [5; 20],
                ..crate::bridge_in::BridgeInParams::default()
            },
            governance: crate::governance::GovernanceParams {
                mode: crate::governance::mode::STAKE,
                voting_blocks: 3,
                ..crate::governance::GovernanceParams::default()
            },
            fees: crate::fees::FeeParams::production(),
            genesis_time: 1_792_800_000,
            name: b"tangerine".to_vec(),
            admission: [6; 20],
            ancestor: Ancestor {
                number: 41,
                hash: [7; 32],
            },
        });
        // Without a time the parameters encode as before the field existed,
        // and such an encoding reads as no time.
        let timed = GenesisParams {
            slot_ms: 400,
            genesis_time: 7,
            ..GenesisParams::default()
        };
        let untimed = GenesisParams {
            genesis_time: 0,
            ..timed.clone()
        };
        assert_eq!(timed.to_bytes().len(), untimed.to_bytes().len() + 8);
        assert_eq!(
            GenesisParams::from_bytes(&untimed.to_bytes()),
            Ok(untimed.clone())
        );
        assert_eq!(timed.genesis_time_ms(), 7_000);
        assert_eq!(
            GenesisParams {
                genesis_time: u64::MAX,
                ..untimed.clone()
            }
            .genesis_time_ms(),
            u64::MAX
        );
        let bytes = timed.to_bytes();
        assert!(GenesisParams::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        // A name follows the time, which is then encoded even when zero;
        // parameters without one encode as before.
        let named = GenesisParams {
            name: b"tangerine".to_vec(),
            ..untimed.clone()
        };
        assert_eq!(named.to_bytes().len(), untimed.to_bytes().len() + 8 + 1 + 9);
        roundtrip(&named);
        roundtrip(&GenesisParams {
            name: b"tangerine".to_vec(),
            ..timed.clone()
        });
        // An ancestor comes last, everything optional before it then encoded
        // even when absent; parameters without one encode as before.
        let ancestor = Ancestor {
            number: 41,
            hash: [7; 32],
        };
        let continued = GenesisParams {
            ancestor,
            ..untimed.clone()
        };
        let bytes = continued.to_bytes();
        assert_eq!(bytes.len(), untimed.to_bytes().len() + 8 + 1 + 20 + 40);
        assert!(bytes.starts_with(&untimed.to_bytes()));
        assert!(bytes.ends_with(&ancestor.to_bytes()));
        roundtrip(&continued);
        assert!(GenesisParams::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let admitted = GenesisParams {
            admission: [6; 20],
            ..untimed.clone()
        };
        assert_eq!(
            admitted.to_bytes().len(),
            untimed.to_bytes().len() + 8 + 1 + 20
        );
        roundtrip(&admitted);
        // Heights are behind block numbers by the ancestor's number plus one.
        assert_eq!(ancestor.base(), 42);
        assert_eq!(Ancestor::default().base(), 0);
        let of = |number, hash| Ancestor { number, hash };
        assert_eq!(of(0, [7; 32]).base(), 1);
        assert_eq!(of(u64::MAX, [7; 32]).base(), u64::MAX);
        assert!(ancestor.valid() && of(0, [0; 32]).valid() && of(0, [7; 32]).valid());
        assert!(of((1 << 63) - 1, [7; 32]).valid());
        assert!(!of(1 << 63, [7; 32]).valid());
        assert!(!of(1, [0; 32]).valid());
        assert!(valid_chain_name(b""));
        assert!(valid_chain_name(b"tangerine"));
        assert!(valid_chain_name(b"t-2-x"));
        assert!(valid_chain_name(&[b'a'; MAX_CHAIN_NAME]));
        assert!(!valid_chain_name(&[b'a'; MAX_CHAIN_NAME + 1]));
        assert!(!valid_chain_name(b"Tangerine"));
        assert!(!valid_chain_name(b"1tangerine"));
        assert!(!valid_chain_name(b"-t"));
        assert!(!valid_chain_name(b"tan gerine"));
        assert!(!valid_chain_name(b"tang_erine"));
        roundtrip(&BlockHeader {
            height: 1,
            parent_hash: [2; 32],
            timestamp_ms: 3,
            state_root: [4; 32],
            receipts_root: [5; 32],
            tx_hashes: Seq(vec![[6; 32]]),
            gas_used: 21_000,
            transactions_root: [7; 32],
            logs_bloom: vec![8; 256],
            gas_limit: 30_000_000,
            base_fee: 9,
            beneficiary: [10; 20],
        });
        roundtrip(&Receipt {
            status: 1,
            gas_used: 21_000,
            from: [1; 20],
            to: [2; 20],
            value: 3,
            height: 4,
            index: 5,
            cumulative_gas_used: 42_000,
            contract: Some([3; 20]),
            logs: Seq(vec![Log {
                address: [4; 20],
                topics: Seq(vec![[5; 32]]),
                data: vec![6],
            }]),
            tx_type: 2,
            effective_gas_price: 7,
        });
        roundtrip(&StorageQuery {
            address: [1; 20],
            slot: [2; 32],
        });
        roundtrip(&CallRequest {
            from: [1; 20],
            to: None,
            value: 2,
            data: vec![3],
            gas: 4,
            access_list: Seq(vec![AccessItem {
                address: [5; 20],
                keys: Seq(vec![[6; 32], [7; 32]]),
            }]),
            authorization_list: Seq(vec![SignedAuthorization {
                chain_id: [8; 32],
                address: [9; 20],
                nonce: 10,
                y_parity: 1,
                r: [11; 32],
                s: [12; 32],
            }]),
        });
        roundtrip(&CallResult {
            status: call_status::REVERT,
            gas_used: 5,
            output: vec![6],
        });
        assert_eq!(
            (
                call_status::SUCCESS,
                call_status::HALT,
                call_status::INVALID,
                BLOCK_GAS_LIMIT,
            ),
            (0, 2, 3, 30_000_000)
        );
        roundtrip(&DriverState {
            next_height: 1,
            last_hash: [0; 32],
            last_now_ms: 9,
            pending: true,
        });
        assert_eq!(TRANSFER_GAS, 21_000);
        let receipt = Receipt {
            height: u64::MAX,
            ..Receipt::default()
        };
        let mut head = vec![0; RECEIPT_HEIGHT_AT];
        head.extend([0xFF; 8]);
        assert!(receipt.to_bytes().starts_with(&head));
        assert_eq!(query::ACCOUNT, "account");
        assert_eq!(
            (
                reason::BAD_NONCE,
                reason::SYSTEM_ACTION,
                reason::STAKING_ACTION,
                reason::FEE_TOO_LOW,
                reason::TIP_ABOVE_FEE_CAP
            ),
            (4, 12, 13, 8, 24)
        );
        assert_eq!(keys::ACCOUNT, b"acct/");
        assert!(alloc::format!("{:?}", Account::default()).contains("Account"));
        for name in [
            query::CHAIN_ID,
            query::BLOCK_NUMBER,
            query::FINALIZED,
            query::BLOCK_BY_NUMBER,
            query::BLOCK_BY_HASH,
            query::RECEIPT,
            query::TRANSACTION,
            query::EVIDENCE,
        ] {
            assert!(!name.is_empty());
        }
        for key in [
            keys::CHAIN_ID,
            keys::HEIGHT,
            keys::FINALIZED,
            keys::LAST_HASH,
            keys::ANCESTOR,
            keys::BLOCK,
            keys::BLOCK_HASH,
            keys::BLOCK_NUMBER,
            keys::RECEIPT,
            keys::TX_RAW,
            keys::EVIDENCE,
            keys::EVIDENCE_COUNT,
            keys::EVIDENCE_SEEN,
        ] {
            assert!(!key.is_empty());
        }
        let _ = (
            reason::MALFORMED,
            reason::BAD_SIGNATURE,
            reason::WRONG_CHAIN,
            reason::INSUFFICIENT_FUNDS,
            reason::GAS_TOO_LOW,
            reason::UNSUPPORTED,
        );
    }

    #[test]
    fn a_fetch_roundtrips() {
        let fetch = ConsensusMessage::Fetch {
            view: 9,
            signature: Signature([9; 65]),
        };
        roundtrip(&fetch);
        assert_eq!(fetch.to_bytes().len(), 74);
        assert_eq!(consensus::KIND_FETCH, 4);
    }

    #[test]
    fn the_signing_guard_roundtrips() {
        roundtrip(&SigningGuard::default());
        roundtrip(&SigningGuard {
            witnessed: 7,
            live: Seq(vec![LiveSigner {
                view: 3,
                validator: 1,
            }]),
        });
    }

    #[test]
    fn consensus_records_roundtrip() {
        let proposal = Proposal {
            view: 3,
            height: 2,
            parent: [1; 32],
            timestamp_ms: 9,
            anchor_height: 1,
            anchor_root: [5; 32],
            txs: Seq(vec![vec![1, 2], vec![]]),
            evidence: Seq(vec![Evidence::default()]),
            dkg: Seq(vec![vec![3]]),
        };
        roundtrip(&proposal);
        roundtrip(&Validator {
            id: [7; 32],
            weight: 1,
        });
        roundtrip(&ValidatorSet {
            validators: Seq(vec![Validator {
                id: [7; 32],
                weight: 1,
            }]),
        });
        let vote = SignedVote {
            validator: 2,
            signature: Signature([9; 65]),
        };
        roundtrip(&vote);
        roundtrip(&Certificate {
            kind: consensus::KIND_FINALIZE,
            view: 3,
            hash: [2; 32],
            votes: Seq(vec![vote.clone()]),
        });
        roundtrip(&SyncRequest { from_height: 4 });
        roundtrip(&SyncResponse {
            finalized_height: 9,
            proposals: Seq(vec![Proposal::default()]),
            certificate: Some(Certificate::default()),
            threshold: vec![1; 89],
        });
        roundtrip(&SimplexState {
            view: 4,
            me: Some(1),
            voted: true,
            answered: Seq(vec![[5; 32]]),
            backoff: 2,
            view_started_ms: 7,
            ..SimplexState::default()
        });
        assert_eq!(Signature::default(), Signature([0; 65]));
        assert_eq!(Signature([9; 65]).to_bytes(), vec![9; 65]);
        for message in [
            ConsensusMessage::Propose {
                proposal,
                signature: Signature([1; 65]),
            },
            ConsensusMessage::Vote {
                view: 1,
                hash: [0; 32],
                signature: Signature([2; 65]),
            },
            ConsensusMessage::Finalize {
                view: 1,
                hash: [3; 32],
                signature: Signature([3; 65]),
            },
            ConsensusMessage::Certificate {
                certificate: Certificate {
                    kind: consensus::KIND_VOTE,
                    view: 3,
                    hash: [0; 32],
                    votes: Seq(vec![vote.clone()]),
                },
                proposal: None,
            },
            ConsensusMessage::Certificate {
                certificate: Certificate::default(),
                proposal: Some(Proposal::default()),
            },
            ConsensusMessage::FinalizeShare {
                view: 2,
                hash: [4; 32],
                signature: Signature([5; 65]),
                partials: Seq(vec![crate::staking::PartialShare {
                    key_set: 1,
                    index: 2,
                    signature: vec![6; 48],
                }]),
            },
            ConsensusMessage::Dkg {
                envelope: vec![7, 8],
            },
        ] {
            roundtrip(&message);
            assert!(format!("{message:?}").len() > 10);
        }
        assert_eq!(
            ConsensusMessage::from_bytes(&[7]),
            Err(DecodeError::BadTag(7))
        );
    }

    #[test]
    fn evidence_is_canonical() {
        let low = SignedHash {
            hash: [1; 32],
            signature: Signature([7; 65]),
        };
        let high = SignedHash {
            hash: [2; 32],
            signature: Signature([8; 65]),
        };
        // Either arrival order gives the same record.
        let e = Evidence::new(consensus::KIND_VOTE, 9, 3, high.clone(), low.clone());
        assert_eq!(
            e,
            Evidence::new(consensus::KIND_VOTE, 9, 3, low.clone(), high.clone())
        );
        assert_eq!((e.first.hash, e.second.hash), ([1; 32], [2; 32]));
        roundtrip(&e);
        roundtrip(&low);
        roundtrip(&Participation {
            evidence: Seq(vec![e.clone()]),
            dkg: Seq(vec![vec![1]]),
        });
        // The id names validator, view and kind, big-endian, so records sort by offender.
        let mut id = vec![0, 0, 0, 3];
        id.extend_from_slice(&9u64.to_be_bytes());
        id.push(consensus::KIND_VOTE);
        assert_eq!(e.id().to_vec(), id);
        assert!(e.well_formed());
        let zero = SignedHash {
            hash: [0; 32],
            signature: Signature([9; 65]),
        };
        // A timeout vote beside a block vote is allowed; two proposals or finalize votes are not.
        assert!(
            !Evidence::new(consensus::KIND_VOTE, 9, 3, zero.clone(), high.clone()).well_formed()
        );
        assert!(
            Evidence::new(consensus::KIND_PROPOSE, 9, 3, zero.clone(), high.clone()).well_formed()
        );
        assert!(
            Evidence::new(consensus::KIND_FINALIZE, 9, 3, low.clone(), high.clone()).well_formed()
        );
        // The same hash twice, an unknown kind, or a non-canonical order is not evidence.
        assert!(!Evidence::new(consensus::KIND_VOTE, 9, 3, low.clone(), low.clone()).well_formed());
        assert!(!Evidence::new(3, 9, 3, low.clone(), high.clone()).well_formed());
        let swapped = Evidence {
            first: high,
            second: low,
            ..e
        };
        assert!(!swapped.well_formed());
    }

    #[test]
    fn consensus_constants() {
        use consensus::*;
        assert_eq!((timeout_timer(5), propose_timer(5)), (10, 11));
        assert_eq!((timer_view(10), timer_view(11)), (5, 5));
        assert_eq!((quorum(1), quorum(3), quorum(4), quorum(7)), (1, 3, 3, 5));
        assert_eq!((leader(1, 4), leader(4, 4), leader(5, 4)), (0, 3, 0));
        let preimage = signing_preimage(KIND_VOTE, 1337, 2, &[0xAA; 32]);
        assert_eq!(preimage.len(), 49);
        assert_eq!(preimage[0], KIND_VOTE);
        assert_eq!(&preimage[1..9], &1337u64.to_le_bytes());
        assert_eq!(&preimage[9..17], &2u64.to_le_bytes());
        assert_eq!(&preimage[17..], &[0xAA; 32]);
        assert_eq!(
            identity_preimage(1337),
            signing_preimage(KIND_VOTE, 1337, 0, &[0; 32])
        );
        assert_eq!((TOPIC, KEY_ROLE, TIMEOUT_SLOTS, MAX_BACKOFF), (1, 0, 3, 4));
        // The timeout doubles per step of backoff up to 16 times the base, and saturates.
        assert_eq!(
            [0, 1, 2, 4, 5, 255].map(|b| view_timeout_ms(400, b)),
            [1_200, 2_400, 4_800, 19_200, 19_200, 19_200]
        );
        assert_eq!(view_timeout_ms(u64::MAX / 2, 1), u64::MAX);
        assert_eq!(
            (MAX_EVIDENCE, EVIDENCE_PAGE, EQUIVOCATION_PENALTY),
            (8, 64, -100)
        );
        assert_eq!((KIND_PROPOSE, KIND_FINALIZE), (0, 2));
        assert_eq!((MAX_PROPOSAL_BYTES, MAX_VIEWS_AHEAD), (1 << 21, 16));
    }

    #[test]
    fn messages_kept_for_views_ahead_roundtrip() {
        roundtrip(&AheadSigned {
            kind: consensus::KIND_FINALIZE,
            view: 40,
            validator: 2,
            signed: SignedHash {
                hash: [3; 32],
                signature: Signature([9; 65]),
            },
        });
    }

    /// The hash covers the 96 bytes of fixed fields as encoded and each list
    /// by its own hash (spec 08 §4), so the preimage has one length, and no
    /// field can change without changing it.
    #[test]
    fn a_proposal_is_hashed_by_a_short_preimage() {
        // Not keccak256, but it tells inputs apart by content and length.
        let hash = |bytes: &[u8]| -> Hash {
            let mut out = [0u8; 32];
            out[..8].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
            for (i, b) in bytes.iter().enumerate() {
                let at = 8 + i % 24;
                out[at] = out[at].rotate_left(3) ^ b;
            }
            out
        };
        let proposal = Proposal {
            view: 1,
            height: 2,
            parent: [3; 32],
            timestamp_ms: 4,
            anchor_height: 5,
            anchor_root: [6; 32],
            txs: Seq(vec![vec![7; 300], vec![8]]),
            evidence: Seq(vec![Evidence::default()]),
            dkg: Seq(vec![vec![9; 200]]),
        };
        let preimage = proposal.hash_preimage(&hash);
        assert_eq!(preimage.len(), PROPOSAL_PREIMAGE_LENGTH);
        assert_eq!(preimage[..96], proposal.to_bytes()[..96]);
        assert_eq!(preimage[96..128], hash(&proposal.txs.to_bytes()));
        assert_eq!(preimage[128..160], hash(&proposal.evidence.to_bytes()));
        assert_eq!(preimage[160..], hash(&proposal.dkg.to_bytes()));
        assert_eq!(proposal_hash(&hash, &proposal), hash(&preimage));
        assert_ne!(proposal_hash(&hash, &proposal), hash(&proposal.to_bytes()));
        let changes: [fn(&mut Proposal); 9] = [
            |p| p.view += 1,
            |p| p.height += 1,
            |p| p.parent[0] ^= 1,
            |p| p.timestamp_ms += 1,
            |p| p.anchor_height += 1,
            |p| p.anchor_root[31] ^= 1,
            |p| p.txs.0.swap(0, 1),
            |p| p.evidence.0.clear(),
            |p| p.dkg.0.push(vec![]),
        ];
        for change in changes {
            let mut other = proposal.clone();
            change(&mut other);
            assert_ne!(other.hash_preimage(&hash), preimage);
        }
    }

    /// Every kind's bound is the length of its longest honest message (spec
    /// 08 §4), for an envelope a confirmation of the largest key set.
    #[test]
    fn message_bounds_fit_the_longest_honest_messages() {
        use crate::staking::{DkgEnvelope, KeySetVote, MAX_REGISTERED, PartialShare};
        use consensus::{MAX_PROPOSAL_BYTES, max_message_bytes};
        let (view, hash, signature) = (u64::MAX, [9; 32], Signature([9; 65]));
        let mut proposal = Proposal::default();
        let room = MAX_PROPOSAL_BYTES - proposal.to_bytes().len();
        proposal.txs = Seq(vec![vec![0; room - 3]]);
        assert_eq!(proposal.to_bytes().len(), MAX_PROPOSAL_BYTES);
        let votes = vec![
            SignedVote {
                validator: 0,
                signature,
            };
            MAX_REGISTERED
        ];
        let partials = vec![
            PartialShare {
                key_set: 0,
                index: 1,
                signature: vec![0; 48],
            };
            4 * MAX_REGISTERED
        ];
        let equal = [(1, true); MAX_REGISTERED];
        let (shares, threshold) = crate::staking::stake_shares(&equal);
        let vote = KeySetVote {
            key_set: vec![0; 96 * threshold as usize],
            public_shares: Seq(vec![vec![0; 96]; shares.iter().sum::<u32>() as usize]),
        };
        let longest = [
            ConsensusMessage::Propose {
                proposal: proposal.clone(),
                signature,
            },
            ConsensusMessage::Vote {
                view,
                hash,
                signature,
            },
            ConsensusMessage::Finalize {
                view,
                hash,
                signature,
            },
            ConsensusMessage::Certificate {
                certificate: Certificate {
                    kind: 2,
                    view,
                    hash,
                    votes: Seq(votes),
                },
                proposal: Some(proposal),
            },
            ConsensusMessage::FinalizeShare {
                view,
                hash,
                signature,
                partials: Seq(partials),
            },
            ConsensusMessage::Dkg {
                envelope: DkgEnvelope {
                    epoch: view,
                    kind: crate::staking::envelope::CONFIRM,
                    body: vote.to_bytes(),
                    signature,
                }
                .to_bytes(),
            },
            ConsensusMessage::Fetch { view, signature },
        ];
        for m in longest {
            let bytes = m.to_bytes();
            assert_eq!(bytes.len(), max_message_bytes(bytes[0]), "{}", bytes[0]);
        }
        assert_eq!(max_message_bytes(5), 164_982);
        assert_eq!(max_message_bytes(7), 0);
    }

    /// The parts of a sync response are those its decoding gives, each up to
    /// the longest an honest peer sends and none past it (spec 08 §7a).
    #[test]
    fn a_sync_response_is_read_in_bounded_parts() {
        use crate::rotation::CERTIFICATE_V2_LENGTH;
        use crate::staking::{MAX_DKG, MAX_REGISTERED};
        use consensus::{MAX_CERTIFICATE_BYTES, MAX_EVIDENCE, MAX_PROPOSAL_BYTES};
        const MAX_TXS: usize = 3;
        let full = Proposal {
            height: 7,
            txs: Seq(vec![vec![1; 200], vec![], vec![2]]),
            evidence: Seq(vec![Evidence::default(); MAX_EVIDENCE]),
            dkg: Seq(vec![vec![3; 9]; MAX_DKG]),
            ..Proposal::default()
        };
        let mut longest = Proposal::default();
        let room = MAX_PROPOSAL_BYTES - longest.to_bytes().len();
        longest.txs.0.push(vec![0; room - 3]);
        let vote = SignedVote {
            validator: 0,
            signature: Signature([9; 65]),
        };
        let honest = SyncResponse {
            finalized_height: 9,
            proposals: Seq(vec![full, longest, Proposal::default()]),
            certificate: Some(Certificate {
                votes: Seq(vec![vote.clone(); MAX_REGISTERED]),
                ..Certificate::default()
            }),
            threshold: vec![2; CERTIFICATE_V2_LENGTH],
        };
        let certificate = honest.certificate.as_ref().unwrap();
        assert_eq!(certificate.to_bytes().len(), MAX_CERTIFICATE_BYTES);
        let bytes = honest.to_bytes();
        let parts = SyncParts::read(&bytes, MAX_TXS).unwrap();
        assert_eq!(parts.finalized_height, 9);
        let decoded = parts.proposals.iter().map(|p| Proposal::from_bytes(p));
        assert_eq!(
            decoded.collect::<Result<Vec<_>, _>>().as_ref(),
            Ok(&honest.proposals.0)
        );
        assert_eq!(parts.certificate, honest.certificate);
        assert_eq!(parts.threshold, honest.threshold);
        let none = SyncResponse::default().to_bytes();
        let parts = SyncParts::read(&none, MAX_TXS).unwrap();
        assert_eq!((parts.proposals.len(), parts.certificate), (0, None));
        // One item or byte more than an honest peer sends, in each part.
        let past: [fn(&mut SyncResponse); 6] = [
            |r| r.proposals.0[0].txs.0.push(vec![]),
            |r| r.proposals.0[0].evidence.0.push(Evidence::default()),
            |r| r.proposals.0[0].dkg.0.push(vec![]),
            |r| r.proposals.0[1].txs.0[0].push(0),
            |r| {
                let votes = &mut r.certificate.as_mut().unwrap().votes.0;
                votes.push(votes[0].clone());
            },
            |r| r.threshold.push(0),
        ];
        for change in past {
            let mut response = honest.clone();
            change(&mut response);
            assert_eq!(
                SyncParts::read(&response.to_bytes(), MAX_TXS),
                Err(DecodeError::BadLength)
            );
        }
        // What does not decode is not read either.
        let short = SyncResponse {
            proposals: Seq(vec![honest.proposals.0[0].clone()]),
            certificate: None,
            ..honest
        }
        .to_bytes();
        assert!(SyncParts::read(&short, MAX_TXS).is_ok());
        for len in 0..short.len() {
            assert_eq!(
                SyncParts::read(&short[..len], MAX_TXS),
                Err(DecodeError::Truncated)
            );
        }
        let trailing = [&short[..], &[0]].concat();
        assert_eq!(
            SyncParts::read(&trailing, MAX_TXS),
            Err(DecodeError::Trailing)
        );
    }
}
