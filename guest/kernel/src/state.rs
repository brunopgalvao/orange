//! Storage access and the state layout (`orange_abi::chain::keys`).

use alloc::vec::Vec;

use orange_abi::chain::consensus::EVIDENCE_PAGE;
use orange_abi::chain::{
    Account, Ancestor, BlockHeader, Evidence, GenesisParams, RECEIPT_HEIGHT_AT, Receipt,
    ValidatorSet, keys,
};
use orange_abi::staking::MAX_REGISTERED;
use orange_abi::types::{Address, Genesis, Hash};
use orange_abi::{Decode, Encode, pieces};
use orange_guest::host;

/// Reads a raw value.
pub fn get_raw(key: &[u8]) -> Option<Vec<u8>> {
    let mut buf = alloc::vec![0u8; 4096];
    // SAFETY: valid pointers into our own buffers.
    let len = unsafe {
        host::__orange_import_storage_get(
            key.as_ptr(),
            key.len() as u32,
            buf.as_mut_ptr(),
            buf.len() as u32,
        )
    };
    if len == u64::from(u32::MAX) {
        return None;
    }
    let len = len as usize;
    if len > buf.len() {
        buf = alloc::vec![0u8; len];
        // SAFETY: as above, with a buffer large enough for the whole value.
        unsafe {
            host::__orange_import_storage_get(
                key.as_ptr(),
                key.len() as u32,
                buf.as_mut_ptr(),
                buf.len() as u32,
            )
        };
    }
    buf.truncate(len);
    Some(buf)
}

/// Writes a raw value of at most 65 536 bytes, the most the host stores (spec
/// 05 §4.2), and traps if the host refuses it: state without a record the
/// kernel counts on is worse than no block. A trap while a block executes
/// halts the chain, so nothing a transaction, a proposal or a peer can make
/// longer than that may come here: it is bounded before it is written, or
/// goes through [`set_long`] (spec 15 §7.1).
pub fn set_raw(key: &[u8], value: &[u8]) {
    // SAFETY: valid pointers into our own buffers.
    let status = unsafe {
        host::__orange_import_storage_set(
            key.as_ptr(),
            key.len() as u32,
            value.as_ptr(),
            value.len() as u32,
        )
    };
    if status != 0 {
        orange_guest::trap();
    }
}

/// Deletes a value.
pub fn delete(key: &[u8]) {
    remove(key);
}

/// Deletes a value; whether there was one.
fn remove(key: &[u8]) -> bool {
    // SAFETY: a valid pointer into our own buffer.
    unsafe { host::__orange_import_storage_delete(key.as_ptr(), key.len() as u32) == 0 }
}

/// Reads a decoded value, trapping on a corrupt encoding.
pub fn get<T: Decode>(key: &[u8]) -> Option<T> {
    get_raw(key).map(|b| T::from_bytes(&b).unwrap_or_else(|_| orange_guest::trap()))
}

/// Writes an encoded value.
pub fn set<T: Encode>(key: &[u8], value: &T) {
    set_raw(key, &value.to_bytes());
}

/// Writes a raw record of any length, in pieces when it is longer than one
/// value (spec 15 §7.1). For a record that nothing shorter ever replaces: a
/// shorter one written over it would leave its last pieces behind.
pub fn set_long(key: &[u8], value: &[u8]) {
    for (key, piece) in pieces::split(key, value) {
        set_raw(&key, piece);
    }
}

/// Reads a raw record that [`set_long`] wrote, or that was stored whole.
pub fn get_long(key: &[u8]) -> Option<Vec<u8>> {
    pieces::read(key, get_raw)
}

/// Deletes a record that [`set_long`] wrote, with all its pieces.
pub fn delete_long(key: &[u8]) {
    let mut index = 0;
    while remove(&pieces::piece_key(key, index)) {
        index += 1;
    }
}

fn concat(prefix: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(prefix.len() + suffix.len());
    k.extend_from_slice(prefix);
    k.extend_from_slice(suffix);
    k
}

/// Key of an account.
pub fn account_key(address: &Address) -> Vec<u8> {
    concat(keys::ACCOUNT, address)
}

/// Key of a block header by height.
pub fn block_key(height: u64) -> Vec<u8> {
    concat(keys::BLOCK, &height.to_be_bytes())
}

/// The account at `address`, empty if absent.
pub fn account(address: &Address) -> Account {
    get(&account_key(address)).unwrap_or_default()
}

/// Stores an account.
pub fn set_account(address: &Address, account: &Account) {
    set(&account_key(address), account);
}

/// Chain id.
pub fn chain_id() -> u64 {
    get(keys::CHAIN_ID).unwrap_or(0)
}

/// The chain this one continues (spec 20 §3.7), none by default. A block
/// reads it once and hands its base on in `evm::BlockFields`.
pub fn ancestor() -> Ancestor {
    get(keys::ANCESTOR).unwrap_or_default()
}

/// Last executed height, or `None` before the first block.
pub fn height() -> Option<u64> {
    get(keys::HEIGHT)
}

/// Hash of the last block: the genesis block's before the first executes
/// (zero on a chain whose genesis kernel stored no genesis block).
pub fn last_hash() -> Hash {
    get(keys::LAST_HASH).unwrap_or([0; 32])
}

/// Stores an executed block and its index entries, and makes it the head.
pub fn put_block(header: &BlockHeader, hash: &Hash) {
    put_header(header, hash);
    set(keys::HEIGHT, &header.height);
}

/// Stores a block's header and its index entries, and makes its hash the
/// next block's parent. The genesis block's alone leaves the executed
/// height unset: no block has executed yet (spec 20 §3.1). A header holds the
/// hash of every transaction, so past about two thousand of them it is longer
/// than one value.
pub fn put_header(header: &BlockHeader, hash: &Hash) {
    set_long(&block_key(header.height), &header.to_bytes());
    set_raw(
        &concat(keys::BLOCK_NUMBER, &header.height.to_be_bytes()),
        hash,
    );
    set(&concat(keys::BLOCK_HASH, hash), &header.height);
    set(keys::LAST_HASH, hash);
}

/// Block header by height.
pub fn block_by_number(height: u64) -> Option<BlockHeader> {
    get_long(&block_key(height))
        .map(|b| BlockHeader::from_bytes(&b).unwrap_or_else(|_| orange_guest::trap()))
}

/// The hash of the block at `height`, stored beside its header so that
/// `BLOCKHASH` costs one read of 32 bytes however large the header is
/// (spec 19 §4).
pub fn block_hash(height: u64) -> Option<Hash> {
    get_raw(&concat(keys::BLOCK_NUMBER, &height.to_be_bytes()))
        .and_then(|v| Hash::try_from(v.as_slice()).ok())
}

/// Block header by hash.
pub fn block_by_hash(hash: &Hash) -> Option<BlockHeader> {
    let height: u64 = get(&concat(keys::BLOCK_HASH, hash))?;
    block_by_number(height)
}

/// Stores a receipt under the hash that names it. Only the failed receipt of
/// a transaction that could not run is ever replaced, and it has no logs, so
/// it is one short value.
pub fn put_receipt(hash: &Hash, receipt: &Receipt) {
    set_long(&concat(keys::RECEIPT, hash), &receipt.to_bytes());
}

/// Stores a raw transaction, or the stub of one whose body was deleted. The
/// record under a hash is only ever replaced by itself, or a stub by the
/// whole transaction, which is longer.
pub fn put_transaction(tx_hash: &Hash, raw: &[u8]) {
    set_long(&concat(keys::TX_RAW, tx_hash), raw);
}

/// Deletes a raw transaction, with all its pieces.
pub fn delete_transaction(tx_hash: &Hash) {
    delete_long(&concat(keys::TX_RAW, tx_hash));
}

/// The encoded receipt stored under `tx_hash`. A receipt can hold two
/// megabytes of logs or tens of thousands of them: a query answers these
/// bytes as they are, since decoding them to encode them again can take more
/// than its gas.
pub fn receipt_bytes(tx_hash: &Hash) -> Option<Vec<u8>> {
    get_long(&concat(keys::RECEIPT, tx_hash))
}

/// Receipt by transaction hash.
pub fn receipt(tx_hash: &Hash) -> Option<Receipt> {
    receipt_bytes(tx_hash).map(|b| Receipt::from_bytes(&b).unwrap_or_else(|_| orange_guest::trap()))
}

/// Whether a receipt is stored under `tx_hash`. The first of its pieces
/// tells, so a block that repeats a transaction with a long receipt many
/// times does not read all of it each time.
pub fn has_receipt(tx_hash: &Hash) -> bool {
    get_raw(&concat(keys::RECEIPT, tx_hash)).is_some()
}

/// The height of the block the receipt under `tx_hash` is of, read without
/// the rest of the receipt, which can be megabytes of logs.
pub fn receipt_height(tx_hash: &Hash) -> Option<u64> {
    let key = concat(keys::RECEIPT, tx_hash);
    let mut head = [0u8; RECEIPT_HEIGHT_AT + 8];
    // SAFETY: valid pointers into our own buffers; the host writes at most
    // `head.len()` bytes.
    let len = unsafe {
        host::__orange_import_storage_get(
            key.as_ptr(),
            key.len() as u32,
            head.as_mut_ptr(),
            head.len() as u32,
        )
    };
    (len != u64::from(u32::MAX)).then(|| {
        u64::from_bytes(&head[RECEIPT_HEIGHT_AT..]).unwrap_or_else(|_| orange_guest::trap())
    })
}

/// Raw transaction by hash, or its stub once its body was cut (spec 06 §5.2).
pub fn transaction(tx_hash: &Hash) -> Option<Vec<u8>> {
    get_long(&concat(keys::TX_RAW, tx_hash))
}

/// Records `evidence` unless its offence is already on record; whether it did.
pub fn put_evidence(evidence: &Evidence) -> bool {
    let seen = concat(keys::EVIDENCE_SEEN, &evidence.id());
    if get_raw(&seen).is_some() {
        return false;
    }
    let index: u64 = get(keys::EVIDENCE_COUNT).unwrap_or(0);
    set(&concat(keys::EVIDENCE, &index.to_be_bytes()), evidence);
    set(&seen, &index);
    set(keys::EVIDENCE_COUNT, &(index + 1));
    true
}

/// Evidence records from index `first`, at most `EVIDENCE_PAGE` of them.
pub fn evidence_from(first: u64) -> Vec<Evidence> {
    let count: u64 = get(keys::EVIDENCE_COUNT).unwrap_or(0);
    (first..count.min(first.saturating_add(EVIDENCE_PAGE)))
        .filter_map(|i| get(&concat(keys::EVIDENCE, &i.to_be_bytes())))
        .collect()
}

/// Genesis parameters as stored.
pub fn params() -> GenesisParams {
    get(b"meta/params").unwrap_or_default()
}

/// Key of contract code by its hash.
pub fn code_key(code_hash: &Hash) -> Vec<u8> {
    concat(keys::CODE, code_hash)
}

/// Key of a storage slot.
pub fn slot_key(address: &Address, slot: &Hash) -> Vec<u8> {
    let mut k = Vec::with_capacity(keys::SLOT.len() + 20 + 32);
    k.extend_from_slice(keys::SLOT);
    k.extend_from_slice(address);
    k.extend_from_slice(slot);
    k
}

/// Whether any id is in `ids` more than once.
pub fn repeats(mut ids: Vec<Hash>) -> bool {
    ids.sort_unstable();
    ids.windows(2).any(|w| w[0] == w[1])
}

/// Applies genesis: chain id, parameters, and the allocated accounts with
/// their code and storage. The stored parameters leave the allocations, the
/// bridge and the ancestor out: the driver reads them on every step, the
/// accounts already hold the allocations, the bridge's namespace its state
/// (spec 18 §4.1), and the ancestor has a record of its own (spec 20 §3.7).
///
/// Traps on a name that is not a chain name (spec 20 §3.4), on an ancestor
/// whose number is 2^63 or more or comes without a hash (spec 20 §3.7), on a validator
/// set that lists an id twice or more than `MAX_REGISTERED` (spec 15 §2), on
/// code longer than one storage value, and on an account with storage but neither code nor nonce. revm leaves
/// out EIP-7610, so a CREATE could land on such an account and its slots would
/// show through the new contract; refusing it here keeps every account with
/// storage out of a creation's reach (see `evm::commit`).
pub fn init(genesis: &Genesis) {
    set(keys::CHAIN_ID, &genesis.chain_id);
    let mut params =
        GenesisParams::from_bytes(&genesis.params).unwrap_or_else(|_| orange_guest::trap());
    // A name, when there is one, is a chain name (spec 20 §3.4).
    if !orange_abi::chain::valid_chain_name(&params.name) {
        orange_guest::trap();
    }
    let ancestor = core::mem::take(&mut params.ancestor);
    if !ancestor.valid() {
        orange_guest::trap();
    }
    if ancestor != Ancestor::default() {
        set(keys::ANCESTOR, &ancestor);
    }
    let allocations = core::mem::take(&mut params.allocations.0);
    params.bridge_in = orange_abi::bridge_in::BridgeInParams::default();
    set(b"meta/params", &params);
    // A validator listed twice would weigh and vote twice, and the messages
    // and records of consensus are bounded for a set of `MAX_REGISTERED`
    // (spec 15 §2).
    if let Ok(set) = ValidatorSet::from_bytes(&genesis.validators)
        && (set.validators.0.len() > MAX_REGISTERED
            || repeats(set.validators.0.iter().map(|v| v.id).collect()))
    {
        orange_guest::trap();
    }
    set_raw(b"meta/validators", &genesis.validators);
    for allocation in &allocations {
        let has_storage = allocation
            .storage
            .0
            .iter()
            .any(|slot| slot.value != [0; 32]);
        if has_storage && allocation.code.is_empty() && allocation.nonce == 0 {
            orange_guest::trap();
        }
        let code_hash = if allocation.code.is_empty() {
            [0; 32]
        } else {
            let hash = keccak256(&allocation.code);
            set_raw(&code_key(&hash), &allocation.code);
            hash
        };
        set_account(
            &allocation.address,
            &Account {
                balance: allocation.balance,
                nonce: allocation.nonce,
                code_hash,
            },
        );
        for slot in &allocation.storage.0 {
            if slot.value != [0; 32] {
                set_raw(&slot_key(&allocation.address, &slot.key), &slot.value);
            }
        }
    }
    set(keys::FINALIZED, &0u64);
}

/// `keccak256` through the host.
pub fn keccak256(data: &[u8]) -> Hash {
    let mut out = [0u8; 32];
    // SAFETY: valid pointers into our own buffers.
    unsafe {
        host::__orange_import_hash_keccak256(data.as_ptr(), data.len() as u32, out.as_mut_ptr())
    };
    out
}

/// The state commitment through the host (privileged `storage_commit`).
pub fn commit() -> Hash {
    let mut out = [0u8; 32];
    // SAFETY: a 32-byte destination.
    unsafe { host::__orange_import_storage_commit(out.as_mut_ptr()) };
    out
}
