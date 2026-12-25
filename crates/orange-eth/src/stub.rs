//! What the chain keeps of a transaction once its body is cut (spec 06
//! §5.2): the stub `0x7F ‖ input length (u32, little-endian) ‖ the raw
//! transaction with its calldata cut to its first four bytes`. The kernel
//! writes it in place of the raw transaction, and the RPC reads it.

use alloc::vec::Vec;

use orange_rlp::{Item, decode as rlp_decode};

use crate::payload;

/// The first byte of a stub. No transaction starts with it: a typed one
/// starts with its type and a legacy one with an RLP list, 0xC0 or above.
/// Bytes that are no transaction can, when a faulty leader lists them, so a
/// reader also checks that what it holds under a transaction's hash does not
/// hash to it: a stub never does.
pub const STUB_TAG: u8 = 0x7F;
/// Bytes before the cut transaction: the tag and the input's length.
const HEAD: usize = 5;
/// Bytes of calldata a stub keeps: the function's selector.
pub const KEPT_INPUT: usize = 4;

/// `raw`, a transaction [`crate::decode`] accepts, with its calldata
/// replaced by what `f` makes of it; every other field, the signature
/// included, stays as it is.
fn with_input(raw: &[u8], f: impl FnOnce(&[u8]) -> Vec<u8>) -> Option<Vec<u8>> {
    // Where each type has its calldata.
    let (prefix, at) = match raw.first()? {
        1 => (Some(1), 6),
        t @ (2 | 4) => (Some(*t), 7),
        _ => (None, 5),
    };
    let item = rlp_decode(&raw[usize::from(prefix.is_some())..]).ok()?;
    let mut fields = item.list().ok()?.to_vec();
    let field = fields.get_mut(at)?;
    let input = f(field.bytes().ok()?);
    *field = Item::Bytes(&input);
    Some(payload(prefix, &fields, &[]))
}

/// The stub of the transaction `raw`, or `None` when it would be no shorter
/// than the transaction, which then stays whole, or `raw` is no transaction.
#[must_use]
pub fn cut(raw: &[u8]) -> Option<Vec<u8>> {
    let mut len = 0;
    let short = with_input(raw, |input| {
        len = u32::try_from(input.len()).unwrap_or(u32::MAX);
        input[..input.len().min(KEPT_INPUT)].to_vec()
    })?;
    let stub = [&[STUB_TAG][..], &len.to_le_bytes(), &short].concat();
    (stub.len() < raw.len()).then_some(stub)
}

/// A stub, read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stub<'a> {
    /// The transaction with its calldata cut: every field but the calldata
    /// is the transaction's, and neither its hash nor its signer is.
    pub raw: &'a [u8],
    /// The length of the whole calldata.
    pub input_len: u32,
}

impl<'a> Stub<'a> {
    /// The stub in `stored`, or `None` if it is not one.
    #[must_use]
    pub fn read(stored: &'a [u8]) -> Option<Stub<'a>> {
        let (head, raw) = stored.split_first_chunk::<HEAD>()?;
        let [STUB_TAG, len @ ..] = *head else {
            return None;
        };
        Some(Stub {
            raw,
            input_len: u32::from_le_bytes(len),
        })
    }

    /// The transaction with zeros where its calldata was cut: as long as the
    /// transaction itself, for whoever counts a block's bytes.
    #[must_use]
    pub fn padded(&self) -> Option<Vec<u8>> {
        with_input(self.raw, |kept| {
            let mut input = kept.to_vec();
            input.resize(usize::try_from(self.input_len).unwrap_or(usize::MAX), 0);
            input
        })
    }
}
