//! File ids, chunk proofs and the calls of the module `file-store` (spec
//! 24), against `vectors/files.json`, which `tools/file-vectors.py` writes
//! with an implementation of its own.

use orange_abi::files::{
    CHUNK_LEN, DROP_SELECTOR, GET_SELECTOR, ID_TAG, MAX_CHUNKS, MAX_FILE_LEN, PUT_SELECTOR,
    StoreCall, chunk_count, chunk_key, chunk_len, encode_bytes, error, file_id, id_of, leaf,
    leaves, node, proof, root, root_from_proof, verify_chunk,
};
use orange_abi::types::Hash;
use serde_json::Value;
use tiny_keccak::{Hasher, Keccak};

fn keccak(data: &[u8]) -> Hash {
    let mut out = [0; 32];
    let mut hasher = Keccak::v256();
    hasher.update(data);
    hasher.finalize(&mut out);
    out
}

fn hash(value: &Value) -> Hash {
    let hex = value.as_str().unwrap().strip_prefix("0x").unwrap();
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn content(length: u64) -> Vec<u8> {
    (0..length)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect()
}

fn chunk_of(content: &[u8], index: u16) -> &[u8] {
    content.chunks(CHUNK_LEN).nth(usize::from(index)).unwrap()
}

#[test]
fn ids_and_proofs_match_the_vectors() {
    let vectors: Value = serde_json::from_str(include_str!("vectors/files.json")).unwrap();
    assert_eq!(hash(&vectors["tag"]), ID_TAG);
    assert_eq!(keccak(b"orange-file-v1"), ID_TAG);
    let files = vectors["files"].as_array().unwrap();
    assert_eq!(files.len(), 8);
    for file in files {
        let length = file["length"].as_u64().unwrap();
        let bytes = content(length);
        let leaves = leaves(&bytes, &keccak);
        let expected = hash(&file["root"]);
        assert_eq!(leaves.len() as u64, file["chunks"].as_u64().unwrap());
        assert_eq!(chunk_count(length).map(usize::from), Some(leaves.len()));
        assert_eq!(root(&leaves, &keccak), Some(expected));
        assert_eq!(file_id(length, &expected, &keccak), hash(&file["id"]));
        assert_eq!(id_of(&bytes, &keccak), Some(hash(&file["id"])));
        for entry in file["proofs"].as_array().unwrap() {
            let index = u16::try_from(entry["index"].as_u64().unwrap()).unwrap();
            let siblings: Vec<Hash> = entry["proof"]
                .as_array()
                .unwrap()
                .iter()
                .map(hash)
                .collect();
            assert_eq!(leaves[usize::from(index)], hash(&entry["leaf"]));
            assert_eq!(proof(&leaves, index, &keccak), Some(siblings.clone()));
            let chunk = chunk_of(&bytes, index);
            assert!(verify_chunk(
                length, &expected, index, chunk, &siblings, &keccak
            ));
        }
    }
}

#[test]
fn a_file_has_1_to_256_chunks() {
    for (length, count) in [
        (0, None),
        (1, Some(1)),
        (65_535, Some(1)),
        (65_536, Some(1)),
        (65_537, Some(2)),
        (MAX_FILE_LEN - 65_536, Some(255)),
        (MAX_FILE_LEN, Some(MAX_CHUNKS)),
        (MAX_FILE_LEN + 1, None),
        (u64::MAX, None),
    ] {
        assert_eq!(chunk_count(length), count, "{length}");
    }
    assert_eq!(chunk_len(0, 0), None);
    assert_eq!(chunk_len(1, 0), Some(1));
    assert_eq!(chunk_len(65_536, 0), Some(65_536));
    assert_eq!(chunk_len(65_536, 1), None);
    assert_eq!(chunk_len(65_537, 0), Some(65_536));
    assert_eq!(chunk_len(65_537, 1), Some(1));
    assert_eq!(chunk_len(MAX_FILE_LEN, 255), Some(65_536));
    assert_eq!(chunk_len(MAX_FILE_LEN, 256), None);
    assert_eq!(id_of(&[], &keccak), None);
    assert_eq!(id_of(&vec![0; 16_777_217], &keccak), None);
    assert_eq!(root(&[], &keccak), None);
}

#[test]
fn every_place_in_every_tree_proves_itself_and_no_other() {
    for count in (1..=20).chain([129, 256]) {
        let leaves: Vec<Hash> = (0..count).map(|i: u16| keccak(&i.to_be_bytes())).collect();
        let expected = root(&leaves, &keccak).unwrap();
        for index in 0..count {
            let leaf = leaves[usize::from(index)];
            let siblings = proof(&leaves, index, &keccak).unwrap();
            let given = |index, proof: &[Hash]| root_from_proof(count, index, leaf, proof, &keccak);
            assert_eq!(given(index, &siblings), Some(expected));
            for other in (0..count).filter(|i| *i != index) {
                assert_ne!(
                    given(other, &siblings),
                    Some(expected),
                    "{count} {index} {other}"
                );
            }
            // One sibling more or one fewer is no proof.
            assert_eq!(given(index, &[&siblings[..], &[[0; 32]]].concat()), None);
            if let Some((_, fewer)) = siblings.split_last() {
                assert_eq!(given(index, fewer), None);
            }
        }
        assert_eq!(proof(&leaves, count, &keccak), None);
        assert_eq!(root_from_proof(count, count, leaves[0], &[], &keccak), None);
    }
}

#[test]
fn a_wrong_chunk_is_refused() {
    let length = 2 * 65_536 + 1;
    let bytes = content(length);
    let leaves = leaves(&bytes, &keccak);
    let expected = root(&leaves, &keccak).unwrap();
    let siblings = proof(&leaves, 0, &keccak).unwrap();
    let first = chunk_of(&bytes, 0);
    let holds = |length, index, chunk: &[u8], proof: &[Hash]| {
        verify_chunk(length, &expected, index, chunk, proof, &keccak)
    };
    assert!(holds(length, 0, first, &siblings));
    // The right chunk at the wrong index, changed, short or in a file of
    // another length.
    assert!(!holds(length, 1, first, &siblings));
    assert!(!holds(length, 3, first, &siblings));
    let mut changed = first.to_vec();
    changed[65_535] ^= 1;
    assert!(!holds(length, 0, &changed, &siblings));
    assert!(!holds(length, 0, &first[1..], &siblings));
    assert!(!holds(0, 0, first, &siblings));
    assert!(!holds(5 * 65_536, 0, first, &siblings));
    // A node offered as a chunk: a file of one chunk made of the two
    // children of the root would need the root to be a leaf.
    let children = [node(&leaves[0], &leaves[1], &keccak), leaves[2]].concat();
    assert_eq!(keccak(&[&[1], &children[..]].concat()), expected);
    assert_ne!(leaf(&children, &keccak), expected);
    assert!(!holds(64, 0, &children, &[]));
}

#[test]
fn selectors_and_errors_are_solidity_s() {
    for (signature, selector) in [
        ("put(uint64,uint16,bytes)", PUT_SELECTOR),
        ("get(uint64,uint16)", GET_SELECTOR),
        ("drop(uint64,uint16)", DROP_SELECTOR),
        ("NotGateway()", error::NOT_GATEWAY),
        ("Absent()", error::ABSENT),
        ("BadArgument()", error::BAD_ARGUMENT),
    ] {
        assert_eq!(keccak(signature.as_bytes())[..4], selector, "{signature}");
    }
    assert_eq!(chunk_key(0x0102, 0x0304), *b"c\0\0\0\0\0\0\x01\x02\x03\x04");
    let mut returned = [0u8; 96];
    returned[31] = 32;
    returned[63] = 3;
    returned[64..67].copy_from_slice(b"abc");
    assert_eq!(encode_bytes(b"abc"), returned);
    assert_eq!(encode_bytes(&[7; 32]).len(), 96);
}

#[test]
fn calls_encode_and_decode() {
    let full = vec![9; CHUNK_LEN];
    for data in [&full[..1], &full[..31], &full[..32], &full[..33], &full] {
        let call = StoreCall::Put {
            slot: u64::MAX,
            index: 255,
            data,
        };
        let encoded = call.encode();
        assert_eq!(encoded.len(), 4 + 128 + data.len().next_multiple_of(32));
        assert_eq!(StoreCall::decode(&encoded), Some(call));
    }
    for call in [
        StoreCall::Get { slot: 7, index: 0 },
        StoreCall::Get {
            slot: 7,
            index: 255,
        },
        StoreCall::Drop { slot: 7, count: 0 },
        StoreCall::Drop {
            slot: 7,
            count: 256,
        },
    ] {
        assert_eq!(StoreCall::decode(&call.encode()), Some(call));
    }
}

#[test]
fn calls_outside_the_limits_do_not_decode() {
    let long = vec![9; CHUNK_LEN + 1];
    for call in [
        StoreCall::Put {
            slot: 1,
            index: 256,
            data: b"x",
        },
        StoreCall::Put {
            slot: 1,
            index: 0,
            data: b"",
        },
        StoreCall::Put {
            slot: 1,
            index: 0,
            data: &long,
        },
        StoreCall::Get {
            slot: 1,
            index: 256,
        },
        StoreCall::Drop {
            slot: 1,
            count: 257,
        },
    ] {
        assert_eq!(StoreCall::decode(&call.encode()), None);
    }
}

#[test]
fn only_canonical_calldata_decodes() {
    let put = StoreCall::Put {
        slot: 1,
        index: 2,
        data: b"abc",
    }
    .encode();
    let get = StoreCall::Get { slot: 1, index: 2 }.encode();
    for call in [&put, &get] {
        // Any cut, and anything behind the call.
        for len in 0..call.len() {
            assert_eq!(StoreCall::decode(&call[..len]), None, "{len}");
        }
        for extra in [1, 32] {
            let longer = [&call[..], &vec![0; extra]].concat();
            assert_eq!(StoreCall::decode(&longer), None);
        }
    }
    // Whatever one changed byte still decodes to encodes back to itself:
    // no two calldatas are the same call.
    for call in [put, get] {
        for at in 0..call.len() {
            for bit in 0..8 {
                let mut changed = call.clone();
                changed[at] ^= 1 << bit;
                if let Some(other) = StoreCall::decode(&changed) {
                    assert_eq!(other.encode(), changed, "byte {at}");
                }
            }
        }
    }
}
