//! Stubs of cut transactions (spec 06 §5.2): every field but the calldata
//! survives, for every type; what is too short to gain by it, or is no
//! transaction, is not cut.

use orange_eth::stub::{KEPT_INPUT, STUB_TAG, Stub, cut};
use orange_eth::{Error, Tx, decode};
use orange_rlp::{encode_bytes, encode_list, encode_uint};

/// A transaction of type `kind` with calldata `input`; its signature is in
/// range and nobody's.
fn tx(kind: u8, input: &[u8]) -> Vec<u8> {
    let mut slots = Vec::new();
    encode_bytes(&[9; 32], &mut slots);
    let mut entry = Vec::new();
    encode_bytes(&[8; 20], &mut entry);
    encode_list(&slots, &mut entry);
    let mut access = Vec::new();
    encode_list(&entry, &mut access);
    let mut auth = Vec::new();
    encode_uint(5, &mut auth);
    encode_bytes(&[7; 20], &mut auth);
    for n in [6, 1, 11, 12] {
        encode_uint(n, &mut auth);
    }
    let mut auths = Vec::new();
    encode_list(&auth, &mut auths);

    let mut body = Vec::new();
    let numbers: &[u128] = match kind {
        0 => &[3, 30, 100_000],
        1 => &[1, 3, 30, 100_000],
        _ => &[1, 3, 2, 30, 100_000],
    };
    for n in numbers {
        encode_uint(*n, &mut body);
    }
    encode_bytes(&[0x44; 20], &mut body);
    encode_uint(77, &mut body);
    encode_bytes(input, &mut body);
    if kind != 0 {
        encode_list(&access, &mut body);
    }
    if kind == 4 {
        encode_list(&auths, &mut body);
    }
    for n in [if kind == 0 { 37 } else { 1 }, 21, 22] {
        encode_uint(n, &mut body);
    }
    let mut out = if kind == 0 { vec![] } else { vec![kind] };
    encode_list(&body, &mut out);
    out
}

#[test]
fn a_stub_keeps_every_field_but_the_calldata() {
    for kind in [0, 1, 2, 4] {
        for len in [10, 55, 56, 300, 70_000] {
            let input: Vec<u8> = (1..=250).cycle().take(len).collect();
            let raw = tx(kind, &input);
            let whole = decode(&raw).unwrap();
            assert_eq!((whole.tx_type, whole.input.len()), (kind, len));
            let bytes = cut(&raw).unwrap();
            assert!(bytes.len() < raw.len());
            assert_eq!(decode(&bytes), Err(Error::Unsupported));
            let stub = Stub::read(&bytes).unwrap();
            assert_eq!(stub.input_len as usize, len);
            let short = decode(stub.raw).unwrap();
            assert_eq!(short.input, input[..KEPT_INPUT]);
            let padded = decode(&stub.padded().unwrap()).unwrap();
            assert_eq!(padded.input[..KEPT_INPUT], input[..KEPT_INPUT]);
            assert!(padded.input[KEPT_INPUT..].iter().all(|b| *b == 0));
            assert_eq!(stub.padded().unwrap().len(), raw.len());
            for other in [short, padded] {
                let same = Tx {
                    input: input.clone(),
                    signing_payload: whole.signing_payload.clone(),
                    ..other
                };
                assert_eq!(same, whole);
            }
        }
        // A stub no shorter than the transaction is none.
        for len in 0..=9 {
            assert_eq!(cut(&tx(kind, &vec![1; len])), None, "{kind} {len}");
        }
    }
}

#[test]
fn what_is_no_transaction_has_no_stub() {
    let stringy = [0xC9, 0x80, 0x80, 0x80, 0x80, 0x80, 0xC0, 0x80, 0x80, 0x80];
    for bad in [
        &[][..],
        &[1],
        &[0x7F, 1, 2, 3, 4, 5, 6],
        &[0x83, 1, 2, 3],
        &[0xC2, 1, 2],
        &stringy,
    ] {
        assert_eq!(cut(bad), None);
    }
    assert_eq!(Stub::read(&[STUB_TAG, 0, 0, 0]), None);
    assert_eq!(Stub::read(&[2, 0, 0, 0, 0, 0xC0]), None);
    let bad = [STUB_TAG, 1, 0, 0, 0, 0xC0];
    assert_eq!(Stub::read(&bad).unwrap().padded(), None);
}
