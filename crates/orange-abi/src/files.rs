//! File storage (spec 24): the id of a file and the proofs of its chunks,
//! and the calls of the kernel module `file-store`, which keeps the chunks.
//! Shared by the module, host tools and tests. Hashing is the caller's, so
//! that a guest hashes through its host.

use alloc::vec::Vec;

use crate::modules::MAX_VALUE_LEN;
use crate::types::Hash;

/// Bytes in every chunk of a file but its last: one storage value.
pub const CHUNK_LEN: usize = MAX_VALUE_LEN;

/// Most chunks in a file.
pub const MAX_CHUNKS: u16 = 256;

/// Most bytes in a file: 16 MiB.
pub const MAX_FILE_LEN: u64 = 16_777_216;

/// `keccak256("orange-file-v1")`, the version tag of a file id.
pub const ID_TAG: Hash = [
    0x21, 0x2e, 0x6f, 0xd3, 0x77, 0xc7, 0x8f, 0xb8, 0xd8, 0x25, 0x01, 0x94, 0xeb, 0x75, 0x10, 0x1c,
    0x35, 0x27, 0x42, 0x4d, 0x2c, 0x57, 0xc0, 0x17, 0x4d, 0xf2, 0xb5, 0x45, 0x65, 0xce, 0xdf, 0x8a,
];

/// The hash function the caller supplies: `keccak256`.
pub type Keccak<'a> = &'a dyn Fn(&[u8]) -> Hash;

/// The number of chunks of a file of `length` bytes, or `None` for a length
/// no file has.
#[must_use]
pub fn chunk_count(length: u64) -> Option<u16> {
    if length > MAX_FILE_LEN {
        return None;
    }
    u16::try_from(length.div_ceil(CHUNK_LEN as u64))
        .ok()
        .filter(|n| *n != 0)
}

/// The bytes in chunk `index` of a file of `length` bytes, or `None` if it
/// has no such chunk.
#[must_use]
pub fn chunk_len(length: u64, index: u16) -> Option<usize> {
    let count = chunk_count(length)?;
    let before = u64::from(index) * CHUNK_LEN as u64;
    (index < count)
        .then(|| usize::try_from(length - before).map_or(CHUNK_LEN, |n| n.min(CHUNK_LEN)))
}

/// The leaf of a chunk: `keccak256(0x00 ‖ chunk)`.
#[must_use]
pub fn leaf(chunk: &[u8], keccak: Keccak<'_>) -> Hash {
    let mut data = Vec::with_capacity(1 + chunk.len());
    data.push(0);
    data.extend_from_slice(chunk);
    keccak(&data)
}

/// The node over two others: `keccak256(0x01 ‖ left ‖ right)`.
#[must_use]
pub fn node(left: &Hash, right: &Hash, keccak: Keccak<'_>) -> Hash {
    let mut data = [1u8; 65];
    data[1..33].copy_from_slice(left);
    data[33..].copy_from_slice(right);
    keccak(&data)
}

/// The leaves of a file's content, in order.
#[must_use]
pub fn leaves(content: &[u8], keccak: Keccak<'_>) -> Vec<Hash> {
    content
        .chunks(CHUNK_LEN)
        .map(|chunk| leaf(chunk, keccak))
        .collect()
}

/// The row above `row`: pairs from the left, an odd last node unchanged.
fn above(row: &[Hash], keccak: Keccak<'_>) -> Vec<Hash> {
    row.chunks(2)
        .map(|pair| match pair {
            [left, right] => node(left, right, keccak),
            odd => odd[0],
        })
        .collect()
}

/// The root over `leaves`, or `None` without any.
#[must_use]
pub fn root(leaves: &[Hash], keccak: Keccak<'_>) -> Option<Hash> {
    let mut row = leaves.to_vec();
    while row.len() > 1 {
        row = above(&row, keccak);
    }
    row.first().copied()
}

/// The proof of leaf `index`: its siblings from the bottom up, or `None` if
/// there is no such leaf. A row where the node has no sibling adds nothing.
#[must_use]
pub fn proof(leaves: &[Hash], index: u16, keccak: Keccak<'_>) -> Option<Vec<Hash>> {
    let mut at = usize::from(index);
    let mut row = leaves.to_vec();
    row.get(at)?;
    let mut out = Vec::new();
    while row.len() > 1 {
        out.extend(row.get(at ^ 1));
        row = above(&row, keccak);
        at /= 2;
    }
    Some(out)
}

/// The root that `proof` gives for `leaf` at `index` among `count` leaves,
/// or `None` if `index` is not among them or the proof has another length
/// than that place in the tree needs.
#[must_use]
pub fn root_from_proof(
    count: u16,
    index: u16,
    leaf: Hash,
    proof: &[Hash],
    keccak: Keccak<'_>,
) -> Option<Hash> {
    if index >= count {
        return None;
    }
    let (mut width, mut at, mut hash) = (count, index, leaf);
    let mut siblings = proof.iter();
    while width > 1 {
        if at % 2 == 1 {
            hash = node(siblings.next()?, &hash, keccak);
        } else if at + 1 < width {
            hash = node(&hash, siblings.next()?, keccak);
        }
        at /= 2;
        width = width.div_ceil(2);
    }
    siblings.next().is_none().then_some(hash)
}

/// Whether `chunk` is chunk `index` of the file of `length` bytes whose
/// root is `root`.
#[must_use]
pub fn verify_chunk(
    length: u64,
    root: &Hash,
    index: u16,
    chunk: &[u8],
    proof: &[Hash],
    keccak: Keccak<'_>,
) -> bool {
    let count = chunk_count(length).unwrap_or(0);
    chunk_len(length, index) == Some(chunk.len())
        && root_from_proof(count, index, leaf(chunk, keccak), proof, keccak) == Some(*root)
}

/// The id of the file of `length` bytes whose root is `root`:
/// `keccak256(abi.encode(ID_TAG, uint256(length), root))`.
#[must_use]
pub fn file_id(length: u64, root: &Hash, keccak: Keccak<'_>) -> Hash {
    let mut data = [0u8; 96];
    data[..32].copy_from_slice(&ID_TAG);
    data[56..64].copy_from_slice(&length.to_be_bytes());
    data[64..].copy_from_slice(root);
    keccak(&data)
}

/// The id of the file holding `content`, or `None` if no file can: it is
/// empty or longer than [`MAX_FILE_LEN`].
#[must_use]
pub fn id_of(content: &[u8], keccak: Keccak<'_>) -> Option<Hash> {
    let length = content.len() as u64;
    chunk_count(length)?;
    Some(file_id(
        length,
        &root(&leaves(content, keccak), keccak)?,
        keccak,
    ))
}

/// Selector of `put(uint64,uint16,bytes)`.
pub const PUT_SELECTOR: [u8; 4] = [0x22, 0x32, 0xa6, 0xcb];
/// Selector of `get(uint64,uint16)`.
pub const GET_SELECTOR: [u8; 4] = [0xf8, 0x51, 0x1f, 0x95];
/// Selector of `drop(uint64,uint16)`.
pub const DROP_SELECTOR: [u8; 4] = [0x45, 0xd3, 0x2a, 0x65];

/// Revert data of the module's errors: each is a selector alone.
pub mod error {
    /// `NotGateway()`: the caller is not the address fixed at install.
    pub const NOT_GATEWAY: [u8; 4] = [0xe7, 0xe6, 0x01, 0xdb];
    /// `Absent()`: the module holds no such chunk.
    pub const ABSENT: [u8; 4] = [0xb0, 0xc2, 0x9e, 0x31];
    /// `BadArgument()`: anything the module does not accept.
    pub const BAD_ARGUMENT: [u8; 4] = [0xf9, 0x14, 0x60, 0xbe];
}

/// Key of the gateway's address in the module's storage.
pub const GATEWAY_KEY: &[u8] = b"g";

/// Key of chunk `index` of slot `slot` in the module's storage:
/// `"c" ‖ slot ‖ index`, both big-endian.
#[must_use]
pub fn chunk_key(slot: u64, index: u16) -> [u8; 11] {
    let mut key = [b'c'; 11];
    key[1..9].copy_from_slice(&slot.to_be_bytes());
    key[9..].copy_from_slice(&index.to_be_bytes());
    key
}

/// A call of `IFileStore` (spec 24 §3.2) within its limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreCall<'a> {
    /// Keeps `data` as chunk `index` of `slot`.
    Put {
        /// The file's slot.
        slot: u64,
        /// The chunk, below [`MAX_CHUNKS`].
        index: u16,
        /// 1 to [`CHUNK_LEN`] bytes.
        data: &'a [u8],
    },
    /// Returns chunk `index` of `slot`.
    Get {
        /// The file's slot.
        slot: u64,
        /// The chunk, below [`MAX_CHUNKS`].
        index: u16,
    },
    /// Deletes chunks 0 to `count` − 1 of `slot`.
    Drop {
        /// The file's slot.
        slot: u64,
        /// At most [`MAX_CHUNKS`].
        count: u16,
    },
}

fn word(value: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&value.to_be_bytes());
    w
}

/// Takes one ABI word holding an unsigned integer off the front of `data`.
fn take_uint(data: &mut &[u8]) -> Option<u64> {
    let (high, rest) = data.split_first_chunk::<24>()?;
    let (low, rest) = rest.split_first_chunk::<8>()?;
    *data = rest;
    (*high == [0; 24]).then(|| u64::from_be_bytes(*low))
}

fn push_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&word(data.len() as u64));
    out.extend_from_slice(data);
    out.resize(out.len() + data.len().next_multiple_of(32) - data.len(), 0);
}

/// The return data of `get`: the ABI encoding of one `bytes`.
#[must_use]
pub fn encode_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + data.len().next_multiple_of(32));
    out.extend_from_slice(&word(32));
    push_bytes(&mut out, data);
    out
}

impl<'a> StoreCall<'a> {
    /// The calldata of this call.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let head = |selector: [u8; 4], slot: u64, second: u16| {
            let mut out = selector.to_vec();
            out.extend_from_slice(&word(slot));
            out.extend_from_slice(&word(u64::from(second)));
            out
        };
        match *self {
            StoreCall::Put { slot, index, data } => {
                let mut out = head(PUT_SELECTOR, slot, index);
                out.reserve(64 + data.len().next_multiple_of(32));
                out.extend_from_slice(&word(96));
                push_bytes(&mut out, data);
                out
            }
            StoreCall::Get { slot, index } => head(GET_SELECTOR, slot, index),
            StoreCall::Drop { slot, count } => head(DROP_SELECTOR, slot, count),
        }
    }

    /// The call `calldata` encodes, if it is the canonical Solidity
    /// encoding of one within the limits of spec 24 §3.2.
    #[must_use]
    pub fn decode(calldata: &'a [u8]) -> Option<StoreCall<'a>> {
        let (selector, mut rest) = calldata.split_first_chunk::<4>()?;
        let slot = take_uint(&mut rest)?;
        let second = u16::try_from(take_uint(&mut rest)?).ok()?;
        let call = match *selector {
            PUT_SELECTOR => {
                if take_uint(&mut rest)? != 96 {
                    return None;
                }
                let len = usize::try_from(take_uint(&mut rest)?)
                    .ok()
                    .filter(|n| (1..=CHUNK_LEN).contains(n))?;
                let (data, padding) = rest.split_at_checked(len)?;
                if padding.len() != len.next_multiple_of(32) - len
                    || padding.iter().any(|b| *b != 0)
                {
                    return None;
                }
                rest = &[];
                StoreCall::Put {
                    slot,
                    index: second,
                    data,
                }
            }
            GET_SELECTOR => StoreCall::Get {
                slot,
                index: second,
            },
            DROP_SELECTOR => StoreCall::Drop {
                slot,
                count: second,
            },
            _ => return None,
        };
        let limit = match call {
            StoreCall::Drop { .. } => MAX_CHUNKS,
            _ => MAX_CHUNKS - 1,
        };
        (rest.is_empty() && second <= limit).then_some(call)
    }
}
