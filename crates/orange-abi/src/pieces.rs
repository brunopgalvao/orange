//! Records longer than one storage value (spec 15 §7.1): stored as pieces of
//! [`MAX_VALUE_LEN`] bytes, the first under the record's own key and each
//! further one under that key with the piece's index behind it. A record that
//! fits one value is stored exactly as any other, so a reader that follows
//! pieces reads what was stored before there were any.

use alloc::vec::Vec;

use crate::modules::MAX_VALUE_LEN;

/// The key of piece `index` of the record under `key`: `key` itself for the
/// first piece, `key` ‖ index (big-endian u32) for every further one.
#[must_use]
pub fn piece_key(key: &[u8], index: u32) -> Vec<u8> {
    let mut out = key.to_vec();
    if index != 0 {
        out.extend_from_slice(&index.to_be_bytes());
    }
    out
}

/// The entries that hold the record `value` under `key`, in order.
pub fn split<'a>(key: &'a [u8], value: &'a [u8]) -> impl Iterator<Item = (Vec<u8>, &'a [u8])> {
    let (first, rest) = value.split_at(value.len().min(MAX_VALUE_LEN));
    (0u32..)
        .zip(core::iter::once(first).chain(rest.chunks(MAX_VALUE_LEN)))
        .map(|(index, piece)| (piece_key(key, index), piece))
}

/// The record under `key` in the store `get` reads, if there is one. Only a
/// piece of full length can have another behind it, so a record of one
/// shorter value costs one read.
pub fn read(key: &[u8], mut get: impl FnMut(&[u8]) -> Option<Vec<u8>>) -> Option<Vec<u8>> {
    let mut out = get(key)?;
    let mut last = out.len();
    let mut index = 1;
    while last == MAX_VALUE_LEN
        && let Some(piece) = get(&piece_key(key, index))
    {
        last = piece.len();
        out.extend_from_slice(&piece);
        index += 1;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::vec;

    use super::*;

    #[test]
    fn a_record_of_any_length_reads_back() {
        for (len, entries) in [
            (0, 1),
            (1, 1),
            (MAX_VALUE_LEN - 1, 1),
            (MAX_VALUE_LEN, 1),
            (MAX_VALUE_LEN + 1, 2),
            (2 * MAX_VALUE_LEN, 2),
            (3 * MAX_VALUE_LEN + 7, 4),
        ] {
            let value: Vec<u8> = (0u8..251).cycle().take(len).collect();
            let store: BTreeMap<Vec<u8>, Vec<u8>> = split(b"k/1", &value)
                .map(|(k, v)| (k, v.to_vec()))
                .collect();
            assert_eq!(store.len(), entries, "{len}");
            assert!(store.values().all(|v| v.len() <= MAX_VALUE_LEN));
            assert_eq!(read(b"k/1", |k| store.get(k).cloned()), Some(value));
        }
        assert_eq!(read(b"k/1", |_| None), None);
    }

    #[test]
    fn a_value_stored_whole_reads_as_it_is() {
        // What a kernel that knew no pieces stored, the longest value included,
        // and what a host stored at once, which no length bounds (the head an
        // imported snapshot logs).
        for len in [3, MAX_VALUE_LEN, 3 * MAX_VALUE_LEN + 1] {
            let whole = vec![7; len];
            let get = |k: &[u8]| (k == b"k").then(|| whole.clone());
            assert_eq!(read(b"k", get), Some(whole.clone()));
        }
        assert_eq!(piece_key(b"k", 0), b"k");
        assert_eq!(piece_key(b"k", 258), b"k\0\0\x01\x02");
    }
}
