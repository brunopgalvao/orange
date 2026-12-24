//! Validator weights in the genesis JSON (spec 15 §2.1): files that list plain
//! ids keep their genesis hash, and an entry may name its weight.

use orange_cli::{ceremony, load_kernel};
use orange_rpc::methods::data;

const KERNEL: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../orange-node/tests/fixtures/kernel.elf"
);

fn kernel() -> &'static [u8] {
    static MODULE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    MODULE.get_or_init(|| load_kernel(KERNEL).unwrap())
}

/// A genesis of two validators, written as `one` and `two`, with `staking`
/// before the rest of its fields.
fn two(staking: &str, one: &str, two: &str) -> String {
    format!(
        r#"{{"chainId": 7777, {staking} "slotMs": 400, "maxTxs": 64,
            "alloc": {{"0x1111111111111111111111111111111111111111": "1000000000000000000"}},
            "validators": [{one}, {two}]}}"#
    )
}

const STAKING: &str = r#""staking": {"epochBlocks": 8},"#;
const ID_1: &str = r#""0x0101010101010101010101010101010101010101010101010101010101010101""#;
const ID_2: &str = r#""0x0202020202020202020202020202020202020202020202020202020202020202""#;

/// Hashes taken before a genesis could name weights: a file of plain ids, or
/// of no validators at all, describes the chain it always did. They do not
/// depend on the kernel's code, only on the state it writes at genesis.
#[test]
fn a_genesis_of_plain_ids_keeps_its_hash() {
    for (genesis, hash) in [
        (
            two("", ID_1, ID_2),
            "0x4a8aa620055cca9abc245786c4f4f42e035f4544d6260f7e4e288f36acdf0e38",
        ),
        (
            two(STAKING, ID_1, ID_2),
            "0x1f2e032e605c9618a66a86471729f6a9692eb84fe417bfe60ef408f5f2f9f6ea",
        ),
        (
            r#"{"chainId": 7777}"#.to_owned(),
            "0xec222fd8381bd14901befeb1989a7c45259b82cd78b202eaca4fa50cf5096d6f",
        ),
    ] {
        assert_eq!(
            data(&ceremony::genesis_hash(kernel(), &genesis).unwrap()),
            hash,
            "{genesis}"
        );
    }
}
