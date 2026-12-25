//! File storage end to end (spec 24 §5): `FileStorage` behind its proxy, on
//! the reference kernel with the real module `file-store`. Files are stored
//! in two steps and read back; budgets, prepaid time and allowances pay for
//! them to the second; owners sign for others to send; a pause stops the
//! clock of uploads; and the gas of a full chunk is pinned. `FileIds` agrees
//! with the vectors of spec 24 §6.1. `file_storage_random.rs` compares random
//! runs with a model.

#[path = "support/files.rs"]
mod files;
mod support;

use files::*;
use orange_abi::chain::{Allocation, CallRequest, Receipt, call_status};
use orange_abi::files::{CHUNK_LEN, MAX_FILE_LEN};
use orange_abi::governance::{self as gov, Call, GOVERNANCE_ADDRESS};
use orange_host::hash::keccak256;
use support::{CHAIN_ID, ETHER, STAGE_GAS, Wallet, governance};

const UPLOAD_TIME: u64 = DAY;
const WEEK: u64 = 7 * DAY;
const ZERO: Word = [0; 32];

fn tag(what: &str) -> Word {
    keccak256(what.as_bytes())
}

/// An error without arguments.
fn bare(error: &str) -> Vec<u8> {
    abi(error, &[])
}

fn not_requested(owner: [u8; 20], id: Word) -> Vec<u8> {
    abi("NotRequested(address,bytes32)", &[addr(owner), id])
}

fn not_stored(owner: [u8; 20], id: Word) -> Vec<u8> {
    abi("NotStored(address,bytes32)", &[addr(owner), id])
}

fn wrong_payment(sent: u128, needed: u128) -> Vec<u8> {
    abi("WrongPayment(uint256,uint256)", &[num(sent), num(needed)])
}

fn wrong_chunk(id: Word, index: u16) -> Vec<u8> {
    abi("WrongChunk(bytes32,uint16)", &[id, num(index)])
}

fn one(error: &str, value: u64) -> Vec<u8> {
    abi(error, &[num(value)])
}

fn renew_call(request: Word, owner: [u8; 20], id: Word, periods: u32) -> Vec<u8> {
    abi(
        "renew(bytes32,address,bytes32,uint32)",
        &[request, addr(owner), id, num(periods)],
    )
}

fn withdraw_call(request: Word, amount: u128) -> Vec<u8> {
    abi("withdraw(bytes32,uint256)", &[request, num(amount)])
}

fn auto_call(id: Word, on: bool) -> Vec<u8> {
    abi("setAutoRenew(bytes32,bool)", &[id, flag(on)])
}

fn of_owner(signature: &str, owner: [u8; 20], id: Word) -> Vec<u8> {
    abi(signature, &[addr(owner), id])
}

fn warn_call(owner: [u8; 20], id: Word) -> Vec<u8> {
    of_owner("warn(address,bytes32)", owner, id)
}

fn renew_with_call(owner: [u8; 20], id: Word) -> Vec<u8> {
    of_owner("renewWith(address,bytes32)", owner, id)
}

/// What the balance of `who` grew by while `f` ran.
fn gained(c: &mut Chain, who: [u8; 20], f: impl FnOnce(&mut Chain)) -> i128 {
    let before = c.balance(who).cast_signed();
    f(c);
    c.balance(who).cast_signed() - before
}

fn verify_call(length: u64, root: Word, index: u64, chunk: &[u8], proof: &[Word]) -> Vec<u8> {
    let data = &orange_abi::files::encode_bytes(chunk)[32..];
    let mut out = abi(
        "verify(uint256,bytes32,uint256,bytes,bytes32[])",
        &[
            num(length),
            root,
            num(index),
            num(160u8),
            num(160 + data.len() as u128),
        ],
    );
    out.extend(data);
    out.extend(num(proof.len() as u128));
    out.extend(proof.iter().flatten());
    out
}

#[test]
fn the_library_agrees_with_the_vectors() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../orange-abi/tests/vectors/files.json")).unwrap();
    let hash = |v: &serde_json::Value| -> Word {
        let hex = &v.as_str().unwrap()[2..];
        std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
    };
    let mut c = Chain::new();
    let files = vectors["files"].as_array().unwrap();
    assert_eq!(files.len(), 8);
    let mut checked = 0;
    for file in files {
        let length = file["length"].as_u64().unwrap();
        let bytes: Vec<u8> = (0..length).map(|i| (i % 251).to_le_bytes()[0]).collect();
        let root = hash(&file["root"]);
        let call = |c: &mut Chain, data: &[u8]| {
            let r = c.call_to(READER, FILE_IDS, 0, data);
            assert_eq!(r.status, call_status::SUCCESS);
            r.output
        };
        assert_eq!(
            call(&mut c, &abi("chunks(uint256)", &[num(length)])),
            num(file["chunks"].as_u64().unwrap())
        );
        assert_eq!(
            call(&mut c, &abi("id(uint256,bytes32)", &[num(length), root])),
            hash(&file["id"])
        );
        for entry in file["proofs"].as_array().unwrap() {
            let index = entry["index"].as_u64().unwrap();
            let start = usize::try_from(index).unwrap() * CHUNK_LEN;
            let chunk = &bytes[start..bytes.len().min(start + CHUNK_LEN)];
            let proof: Vec<Word> = entry["proof"]
                .as_array()
                .unwrap()
                .iter()
                .map(hash)
                .collect();
            let mut verify = |length: u64, root: Word, index: u64, chunk: &[u8], proof: &[Word]| {
                call(&mut c, &verify_call(length, root, index, chunk, proof)) == num(1u8)
            };
            assert!(
                verify(length, root, index, chunk, &proof),
                "{length} {index}"
            );
            let mut other = chunk.to_vec();
            *other.last_mut().unwrap() ^= 1;
            assert!(!verify(length, root, index, &other, &proof));
            assert!(!verify(length, root, index, &chunk[1..], &proof));
            assert!(!verify(length, tag("another root"), index, chunk, &proof));
            assert!(!verify(length, root, index + 1, chunk, &proof));
            assert!(!verify(
                length,
                root,
                index,
                chunk,
                &[&proof[..], &[ZERO]].concat()
            ));
            if let Some((_, short)) = proof.split_last() {
                assert!(!verify(length, root, index, chunk, short));
            }
            checked += 1;
        }
    }
    assert!(checked > files.len());

    // A node is no chunk: neither the 65 bytes that hash to the root of two
    // chunks nor the 64 of its children pass as a file of one.
    let blob = Blob::of(1, CHUNK_LEN + 1);
    let node = [&[1][..], &blob.proof(1)[0], &blob.proof(0)[0]].concat();
    assert_eq!(keccak256(&node), blob.root);
    for forged in [&node[..], &node[1..]] {
        let data = verify_call(forged.len() as u64, blob.root, 0, forged, &[]);
        let r = c.call_to(READER, FILE_IDS, 0, &data);
        assert_eq!((r.status, r.output), (call_status::SUCCESS, ZERO.to_vec()));
        let own = Blob::new(forged.to_vec());
        let data = verify_call(own.len(), own.root, 0, forged, &[]);
        assert_eq!(c.call_to(READER, FILE_IDS, 0, &data).output, num(1u8));
    }
}

#[test]
#[allow(clippy::too_many_lines, clippy::many_single_char_names)]
fn a_file_is_requested_uploaded_and_confirmed() {
    let mut c = Chain::new();
    let owner = alice().address;
    let blob = Blob::of(1, 2 * CHUNK_LEN + 5_000);
    assert_eq!(c.status(owner, blob.id).state, State::None);

    let quote = |blob: &Blob| {
        abi(
            "quote(address,uint64,bytes32,uint32)",
            &[addr(owner), num(blob.len()), blob.root, num(2u8)],
        )
    };
    let q = c.view(&quote(&blob));
    assert_eq!(q[..32], blob.id);
    let billed_blocks = u128::from(blob.billed() / 4096);
    assert_eq!(billed_blocks, 34);
    assert_eq!(
        (1..7).map(|i| at(&q, i)).collect::<Vec<_>>(),
        [
            blob.rent(2),
            blob.deposit(),
            u128::from(2 * PERIOD),
            billed_blocks * 60,
            0, // not held
            1  // room for it
        ]
    );

    // Step 1.
    let request = request_call(tag("first"), &blob, 2, false);
    let price = blob.rent(2) + blob.deposit();
    let r = c.ok(&alice(), price, &request);
    let t = c.now();
    let data = logged(
        &r,
        "Requested(address,bytes32,uint64,uint64,bool)",
        &[addr(owner), blob.id],
    )
    .unwrap();
    assert_eq!((at64(&data, 0), at64(&data, 1)), (blob.len(), t + DAY));
    let s = c.status(owner, blob.id);
    assert_eq!(
        (s.state, s.length, s.chunks),
        (State::Requested, blob.len(), 3)
    );
    assert_eq!((s.received, s.stored_at, s.ends_at), (ZERO, 0, t + DAY));
    assert_eq!(c.used(), blob.billed());
    assert_eq!(c.earned(), 0);

    // The bytes, in any order, from anyone.
    c.refused(
        READER,
        0,
        &confirm_call(owner, blob.id),
        &one("ChunksMissing(uint256)", 0b111),
    );
    c.ok(&carol(), 0, &blob.put(2));
    c.ok(&bob(), 0, &blob.put(0));
    assert_eq!(c.status(owner, blob.id).received, num(0b101u8));
    c.refused(
        READER,
        0,
        &confirm_call(owner, blob.id),
        &one("ChunksMissing(uint256)", 0b010),
    );
    assert_eq!(c.read(blob.id, 1), None);
    // One that is there already changes nothing, whatever it brings.
    let again = put_call(blob.id, 0, b"other bytes", &[]);
    c.ok(&carol(), 0, &again);
    c.ok(&carol(), 0, &blob.put(1));

    // Step 2.
    let r = c.ok(&bob(), 0, &confirm_call(owner, blob.id));
    let t = c.now();
    let ends_at = t + 2 * PERIOD;
    assert_eq!(
        logged(
            &r,
            "Stored(address,bytes32,uint64)",
            &[addr(owner), blob.id]
        ),
        Some(num(ends_at).to_vec())
    );
    let stored = c.status(owner, blob.id);
    assert_eq!(
        (stored.state, stored.stored_at, stored.ends_at),
        (State::Stored, t, ends_at)
    );
    assert_eq!(c.earned(), blob.rent(2));
    assert_eq!(c.view(&abi("uses()", &[])), num(1u8));
    c.reads_back(&blob);
    assert_eq!(c.read(blob.id, 3), None);
    assert_eq!(c.read(blob.id, 256), None);
    // Again: no effect.
    c.ok(&bob(), 0, &confirm_call(owner, blob.id));
    assert_eq!(c.status(owner, blob.id), stored);
    assert_eq!(c.view(&abi("uses()", &[])), num(1u8));

    // It reads back until the end, and a week longer.
    c.block_at(ends_at - 1);
    assert_eq!(c.status(owner, blob.id), stored);
    c.block_at(ends_at);
    assert_eq!(c.status(owner, blob.id).state, State::Ended);
    c.reads_back(&blob);
    let release = release_call(owner, blob.id);
    c.block_at(ends_at + WEEK - 1);
    c.refused(
        READER,
        0,
        &release,
        &one("NotReleasable(uint64)", ends_at + WEEK),
    );
    assert_eq!(c.held(), 3);
    let deposit = blob.deposit().cast_signed();
    let gain = gained(&mut c, carol().address, |c| {
        let r = c.ok(&carol(), 0, &release);
        let released = "Released(address,bytes32,bool)";
        assert_eq!(
            logged(&r, released, &[addr(owner), blob.id]),
            Some(flag(true).to_vec())
        );
    });
    assert_eq!(gain, deposit);
    assert_eq!((c.held(), c.used()), (0, 0));
    assert_eq!(c.status(owner, blob.id).state, State::None);
    assert_eq!(c.status(owner, blob.id).length, 0);
    assert_eq!(c.read(blob.id, 0), None);
    c.refused(READER, 0, &release, &not_requested(owner, blob.id));

    // The rent goes to the beneficiary, and nothing stays behind.
    let gain = gained(&mut c, BENEFICIARY, |c| {
        c.ok(&bob(), 0, &abi("collect()", &[]));
        c.ok(&bob(), 0, &abi("collect()", &[]));
    });
    assert_eq!(gain, blob.rent(2).cast_signed());
    let proxy = c.proxy;
    assert_eq!(c.balance(proxy), 0);
}

#[test]
fn a_request_is_refused_with_its_reason_and_repeats_safely() {
    let mut c = Chain::new();
    let owner = alice().address;
    let blob = Blob::of(1, 10);
    let price = blob.rent(1) + blob.deposit();
    let request = |length: u64, periods: u32| {
        abi(
            "request(bytes32,uint64,bytes32,uint32,bool)",
            &[tag("r"), num(length), blob.root, num(periods), flag(false)],
        )
    };
    let bad_length = |length| {
        abi(
            "BadLength(uint64,uint64)",
            &[num(length), num(MAX_FILE_LEN)],
        )
    };
    let bad_periods = |periods: u32| abi("BadPeriods(uint32,uint32)", &[num(periods), num(12u8)]);
    for length in [0, MAX_FILE_LEN + 1, u64::MAX] {
        c.refused(owner, price, &request(length, 1), &bad_length(length));
    }
    for periods in [0, 13, u32::MAX] {
        c.refused(owner, price, &request(10, periods), &bad_periods(periods));
    }
    for sent in [0, price - 1, price + 1] {
        c.refused(owner, sent, &request(10, 1), &wrong_payment(sent, price));
    }

    // The first has an effect; the same again gives the money back.
    c.ok(&alice(), price, &request(10, 1));
    let before = c.status(owner, blob.id);
    let gain = gained(&mut c, owner, |c| {
        c.ok(&alice(), 777, &request(10, 1));
    });
    assert_eq!(gain, 0);
    let r = c.call(owner, 0, &request(10, 1));
    assert_eq!(
        (r.status, r.output),
        (call_status::SUCCESS, blob.id.to_vec())
    );
    assert_eq!(c.status(owner, blob.id), before);
    let reused = abi("RequestIdReused(bytes32)", &[tag("r")]);
    c.refused(owner, price, &request(10, 2), &reused);
    // Also for another function. Another account has ids of its own.
    c.refused(owner, 0, &withdraw_call(tag("r"), 0), &reused);
    c.ok(&bob(), price, &request(10, 1));

    // One hold for each owner and file.
    let exists = abi("HoldExists(address,bytes32)", &[addr(owner), blob.id]);
    let other = request_call(tag("another"), &blob, 1, false);
    c.refused(owner, price, &other, &exists);
    let quote = "quote(address,uint64,bytes32,uint32)";
    let quote = abi(quote, &[addr(owner), num(10u8), blob.root, num(1u8)]);
    c.refused(READER, 0, &quote, &exists);

    // What there is no room for is refused, down to the byte; what is held
    // already needs none.
    let free = MAX_BYTES - c.used();
    let big = Blob::new(vec![1; 16 << 20]);
    let mut left = free;
    for i in 0..2 {
        let part = Blob::of(i + 1, 16 << 20);
        c.request(&alice(), &part, 1, false);
        left -= part.billed();
    }
    let big_price = big.rent(1) + big.deposit();
    let full = |needed| abi("CapacityFull(uint64,uint64)", &[num(needed), num(left)]);
    let data = request_call(tag("big"), &big, 1, false);
    c.refused(owner, big_price, &data, &full(big.billed()));
    let fits = Blob::of(9, usize::try_from(left).unwrap());
    c.request(&alice(), &fits, 1, false);
    assert_eq!(c.used(), MAX_BYTES);
    c.request(&bob(), &fits, 1, false);
    let tiny = Blob::of(7, 1);
    let data = request_call(tag("tiny"), &tiny, 1, false);
    let none = abi("CapacityFull(uint64,uint64)", &[num(4096u32), num(0u8)]);
    c.refused(owner, tiny.rent(1) + tiny.deposit(), &data, &none);
}

#[test]
fn chunks_come_only_whole_right_in_time_and_directly() {
    // An account with the code of a contract by delegation (EIP-7702).
    let delegated = Wallet::new(0xDE);
    let mut c = Chain::with(vec![Allocation {
        address: delegated.address,
        code: [&[0xEF, 0x01, 0x00][..], &LEDGER].concat(),
        ..Allocation::default()
    }]);
    let owner = alice().address;
    let blob = Blob::of(1, 2 * CHUNK_LEN + 10);
    let id = blob.id;
    c.refused(READER, 0, &blob.put(0), &not_requested([0; 20], id));
    c.request(&alice(), &blob, 1, false);
    let requested = c.now();

    let by = c.deploy(&deployed("TestOwner", &[addr(owner)]));
    let proxy = c.proxy;
    let run = abi_bytes("run(address,bytes)", &[addr(proxy)], &blob.put(2));
    let r = c.call_to(owner, by, 0, &run);
    assert_eq!(
        (r.status, r.output),
        (call_status::REVERT, bare("DirectOnly()"))
    );
    // One that is being created has no code yet: it copies the call behind
    // its own 45 bytes, makes it, and reverts with the answer.
    let put = blob.put(2);
    let len = u16::try_from(put.len()).unwrap().to_be_bytes();
    let init = [
        &[0x61, len[0], len[1], 0x60, 45, 0x5F, 0x39][..],
        &[0x5F, 0x5F, 0x61, len[0], len[1], 0x5F, 0x5F, 0x73],
        &proxy,
        &[0x5A, 0xF1, 0x3D, 0x5F, 0x5F, 0x3E, 0x3D, 0x5F, 0xFD],
        &[0x00],
        &put,
    ]
    .concat();
    assert_eq!(init.len(), 45 + put.len());
    let r = c.node.call(&CallRequest {
        from: owner,
        to: None,
        data: init,
        gas: GAS,
        ..CallRequest::default()
    });
    let r = r.unwrap();
    assert_eq!(
        (r.status, r.output),
        (call_status::REVERT, bare("DirectOnly()"))
    );
    c.refused(delegated.address, 0, &blob.put(2), &bare("DirectOnly()"));
    let r = c.send_to(&delegated, Some(proxy), 0, &blob.put(2));
    assert_eq!(r.status, 0);

    let proof = blob.proof(0);
    let chunk = blob.chunk(0);
    let mut changed = chunk.to_vec();
    changed[77] ^= 1;
    let mut lied = proof.clone();
    lied[1][0] ^= 1;
    for (index, data, proof) in [
        (0, &changed[..], &proof[..]),
        (0, &chunk[1..], &proof),
        (0, chunk, &lied),
        (0, chunk, &proof[..1]),
        (0, chunk, &[&proof[..], &[ZERO]].concat()),
        (1, chunk, &proof),
        (2, chunk, &proof),
        (3, chunk, &proof),
        (256, chunk, &proof),
        (2, &[], &blob.proof(2)),
    ] {
        let data = put_call(id, index, data, proof);
        c.refused(READER, 0, &data, &wrong_chunk(id, index));
    }
    assert_eq!(c.held(), 0);

    let deadline = requested + UPLOAD_TIME;
    c.block_at(deadline - 2);
    c.ok(&carol(), 0, &blob.put(2));
    assert_eq!(c.now(), deadline - 1);
    c.wait(1);
    let late = one("UploadExpired(uint64)", deadline);
    c.refused(READER, 0, &blob.put(0), &late);
    c.refused(READER, 0, &confirm_call(owner, id), &late);
    c.refused(READER, 0, &confirm_call(bob().address, id), &{
        not_requested(bob().address, id)
    });
    // Another request opens the file again, with the chunk that is there.
    let quote = "quote(address,uint64,bytes32,uint32)";
    let bobs = [addr(bob().address), num(blob.len()), blob.root, num(1u8)];
    assert_eq!(at(&c.view(&abi(quote, &bobs)), 5), 0, "not all is held");
    c.request(&bob(), &blob, 1, false);
    c.ok(&carol(), 0, &blob.put(0));
    c.ok(&carol(), 0, &blob.put(1));
    c.refused(READER, 0, &confirm_call(owner, id), &late);
    c.confirm(bob().address, &blob);
    c.reads_back(&blob);
}

/// The root is what the owner says it is. Without a look at the size of a
/// chunk, 64 KiB could be kept at the price of one byte.
#[test]
fn a_file_is_no_larger_than_what_was_paid_for() {
    let mut c = Chain::new();
    let large = Blob::of(1, CHUNK_LEN);
    let mut lie = Blob::of(1, 1);
    lie.root = large.root;
    lie.id = orange_abi::files::file_id(1, &large.root, &keccak256);
    c.request(&alice(), &lie, 1, false);
    let data = put_call(lie.id, 0, large.chunk(0), &[]);
    c.refused(READER, 0, &data, &wrong_chunk(lie.id, 0));
}

#[test]
fn a_file_that_never_comes_costs_its_payer_a_tenth() {
    let mut c = Chain::new();
    let owner = alice().address;
    let blob = Blob::of(1, CHUNK_LEN + 1);
    c.request(&alice(), &blob, 2, true);
    c.ok(&carol(), 0, &blob.put(1));
    let deadline = c.status(owner, blob.id).ends_at;
    let release = release_call(owner, blob.id);
    c.block_at(deadline - 1);
    c.refused(READER, 0, &release, &one("NotReleasable(uint64)", deadline));
    let gain = gained(&mut c, bob().address, |c| {
        c.ok(&bob(), 0, &release);
    });
    assert_eq!(gain, blob.deposit().cast_signed());
    let back = blob.rent(2) * 9 / 10;
    assert_eq!(c.budget(owner), (back, 0, NEVER));
    assert_eq!(c.earned(), blob.rent(2) - back);
    assert_eq!((c.used(), c.held()), (0, 0));
    // The owner has it out.
    let gain = gained(&mut c, owner, |c| {
        c.ok(&alice(), 0, &withdraw_call(tag("w"), back));
    });
    assert_eq!(gain, back.cast_signed());

    // A file without a chunk goes the same way, and a new request starts anew.
    c.request(&alice(), &blob, 1, false);
    assert_eq!(c.status(owner, blob.id).received, ZERO);
    c.ok(&alice(), 0, &abi("remove(bytes32)", &[blob.id]));
    assert_eq!(c.status(owner, blob.id).state, State::None);
    assert_eq!(c.budget(owner).0, blob.rent(1) * 9 / 10);
    c.store(&alice(), &blob, 1, false);
    c.reads_back(&blob);
}

#[test]
fn owners_of_the_same_file_do_not_depend_on_each_other() {
    let mut c = Chain::new();
    let (a, b) = (alice().address, bob().address);
    let blob = Blob::of(1, CHUNK_LEN + 1);
    c.store(&alice(), &blob, 1, false);
    let quote = "quote(address,uint64,bytes32,uint32)";
    let quote = abi(quote, &[addr(b), num(blob.len()), blob.root, num(1u8)]);
    assert_eq!(at(&c.view(&quote), 5), 1, "already held");
    // Two steps, also without an upload.
    c.request(&bob(), &blob, 3, false);
    assert_eq!(c.status(b, blob.id).state, State::Requested);
    c.confirm(b, &blob);
    assert_eq!((c.used(), c.held()), (blob.billed(), 2));
    assert_eq!(c.earned(), blob.rent(4));

    // One removes it: what it paid stays paid.
    let gain = gained(&mut c, a, |c| {
        let r = c.ok(&alice(), 0, &abi("remove(bytes32)", &[blob.id]));
        let of = [addr(a), blob.id];
        assert!(logged(&r, "Removed(address,bytes32)", &of).is_some());
        let released = logged(&r, "Released(address,bytes32,bool)", &of);
        assert_eq!(released, Some(flag(false).to_vec()));
    });
    assert_eq!(gain, blob.deposit().cast_signed());
    assert_eq!(c.status(a, blob.id).state, State::None);
    assert_eq!(c.status(b, blob.id).state, State::Stored);
    c.reads_back(&blob);
    c.ok(&bob(), 0, &abi("remove(bytes32)", &[blob.id]));
    assert_eq!((c.used(), c.held()), (0, 0));
    let remove = abi("remove(bytes32)", &[blob.id]);
    c.refused(b, 0, &remove, &not_requested(b, blob.id));
}

#[test]
fn a_budget_keeps_a_file_with_nobody_online() {
    let mut c = Chain::new();
    let owner = alice().address;
    let blob = Blob::of(1, 10_000);
    let t = c.store(&alice(), &blob, 1, true);
    assert_eq!(c.budget(owner), (0, blob.billed(), t));
    assert_eq!(c.status(owner, blob.id).ends_at, t + PERIOD);
    // Three periods and half a second.
    let per_second = u128::from(blob.billed()) * PRICE;
    c.fund(&carol(), owner, blob.rent(3) + per_second / 2);
    let funded = c.now();
    let empty_at = funded + 3 * PERIOD;
    // The budget goes first, then what was paid. A second had passed.
    let ends_at = empty_at + PERIOD - (funded - t);
    assert_eq!(c.budget(owner).2, empty_at);
    assert_eq!(c.status(owner, blob.id).ends_at, ends_at);
    for time in [t + PERIOD + 1, empty_at, empty_at + 1, ends_at - 1] {
        c.block_at(time);
        let s = c.status(owner, blob.id);
        assert_eq!((s.state, s.ends_at), (State::Stored, ends_at));
        c.reads_back(&blob);
    }
    assert_eq!(c.budget(owner).0, 0);
    c.block_at(ends_at);
    let s = c.status(owner, blob.id);
    assert_eq!((s.state, s.ends_at), (State::Ended, ends_at));

    // In the days of grace the owner brings it back. The days since the end
    // are paid too, so ending again and again gives nobody free days.
    c.block_at(ends_at + 2 * DAY);
    let day = blob.rent_at(DAY, PRICE);
    c.fund(&alice(), owner, day);
    let s = c.status(owner, blob.id);
    assert_eq!((s.state, s.ends_at), (State::Ended, ends_at + DAY));
    c.fund(&alice(), owner, 3 * day);
    let s = c.status(owner, blob.id);
    assert_eq!((s.state, s.ends_at), (State::Stored, ends_at + 4 * DAY));
    c.block_at(ends_at + 4 * DAY);
    assert_eq!(c.status(owner, blob.id).state, State::Ended);
    // The budget has two days left, for the two that are still owed. Without
    // them the file ended earlier: switching the renewal gains nothing.
    assert_eq!(c.budget(owner).2, ends_at + 6 * DAY + 1);
    // The budget paid for the second between the second and the third.
    for (on, moved) in [
        (false, 2 * DAY),
        (true, 4 * DAY),
        (false, 2 * DAY + 1),
        (false, 2 * DAY + 1),
    ] {
        c.ok(&alice(), 0, &auto_call(blob.id, on));
        assert_eq!(c.status(owner, blob.id).ends_at, ends_at + moved);
    }
    c.ok(&alice(), 0, &auto_call(blob.id, true));
    c.block_at(ends_at + 11 * DAY);
    c.ok(&carol(), 0, &release_call(owner, blob.id));
    assert_eq!(c.budget(owner), (0, 0, NEVER));
    assert_eq!((c.used(), c.held()), (0, 0));
    // All that was paid was earned, the last half second's worth too.
    assert_eq!(c.earned(), blob.rent(4) + per_second / 2 + 4 * day);
}

#[test]
fn a_budget_is_shared_and_paid_time_is_not() {
    let mut c = Chain::new();
    let owner = alice().address;
    let (one_, two) = (Blob::of(1, 4096), Blob::of(2, 3 * 4096));
    c.fund(&alice(), owner, one_.rent(4));
    assert_eq!(c.budget(owner), (one_.rent(4), 0, NEVER));
    let t1 = c.store(&alice(), &one_, 1, true);
    assert_eq!(c.budget(owner).2, t1 + 4 * PERIOD);
    let t2 = c.store(&alice(), &two, 2, true);
    let (balance, renewing, empty_at) = c.budget(owner);
    assert_eq!(balance, one_.rent(4) - one_.rent_at(t2 - t1, PRICE));
    assert_eq!(renewing, 4 * 4096);
    // Four times the bytes, a quarter of the time, to the second below.
    assert_eq!(empty_at, t2 + (4 * PERIOD - (t2 - t1)) / 4);
    let ends = |c: &mut Chain| {
        let of = |c: &mut Chain, b: &Blob| c.status(owner, b.id).ends_at;
        (of(c, &one_), of(c, &two))
    };
    assert_eq!(ends(&mut c), (empty_at + PERIOD, empty_at + 2 * PERIOD));

    // Without renewal a file runs on what was paid for it, from now on.
    c.block_at(t2 + DAY);
    c.ok(&alice(), 0, &auto_call(two.id, false));
    let now = c.now();
    let (balance, renewing, empty_at) = c.budget(owner);
    assert_eq!(renewing, 4096);
    assert_eq!(
        u128::from(empty_at - now),
        balance / (4096 * PRICE),
        "all of the budget is for the other"
    );
    assert_eq!(ends(&mut c), (empty_at + PERIOD, now + 2 * PERIOD));

    // Withdrawing takes what is left, and not more.
    let request = withdraw_call(tag("w"), balance + 1);
    c.refused(
        owner,
        0,
        &request,
        &abi(
            "NotEnough(uint256,uint256)",
            &[num(balance), num(balance + 1)],
        ),
    );
    let second = one_.rent_at(1, PRICE);
    let take = balance - second;
    let data = withdraw_call(tag("w"), take);
    let gain = gained(&mut c, owner, |c| {
        let r = c.ok(&alice(), 0, &data);
        let changed = "BudgetChanged(address,uint256,uint64)";
        let changed = logged(&r, changed, &[addr(owner)]).unwrap();
        assert_eq!(at(&changed, 0), 0);
        // The same order again: nothing.
        c.ok(&alice(), 0, &data);
    });
    assert_eq!(gain, take.cast_signed());
    let now = c.now();
    assert_eq!(c.budget(owner), (0, 4096, now));
    assert_eq!(ends(&mut c).0, now - 1 + PERIOD);
}

/// The end of a file moves only with an event, so a service can warn in time.
#[test]
fn every_change_of_a_budget_is_logged() {
    let mut c = Chain::new();
    let owner = alice().address;
    let blob = Blob::of(1, 4096);
    let told = |c: &mut Chain, r: &Receipt, who: [u8; 20]| {
        let event = "BudgetChanged(address,uint256,uint64)";
        let data = logged(r, event, &[addr(who)]).expect("logged");
        let (balance, _, empty_at) = c.budget(who);
        assert_eq!((at(&data, 0), at64(&data, 1)), (balance, empty_at));
        empty_at
    };
    let fund = abi("fund(bytes32,address)", &[tag("f"), addr(owner)]);
    let r = c.ok(&bob(), blob.rent(1), &fund);
    assert_eq!(told(&mut c, &r, owner), NEVER);
    c.request(&alice(), &blob, 1, true);
    c.upload(&blob);
    let r = c.ok(&carol(), 0, &confirm_call(owner, blob.id));
    assert_eq!(told(&mut c, &r, owner), c.now() + PERIOD);
    let r = c.ok(&alice(), 0, &auto_call(blob.id, false));
    assert_eq!(told(&mut c, &r, owner), NEVER);
    let r = c.ok(&alice(), 0, &auto_call(blob.id, true));
    assert_ne!(told(&mut c, &r, owner), NEVER);
    let r = c.ok(
        &alice(),
        0,
        &withdraw_call(tag("w"), blob.rent_at(DAY, PRICE)),
    );
    assert_ne!(told(&mut c, &r, owner), NEVER);
    let remove = abi("remove(bytes32)", &[blob.id]);
    let r = c.ok(&alice(), 0, &remove);
    assert_eq!(told(&mut c, &r, owner), NEVER);
    // What comes back for a file that never came.
    c.request(&bob(), &blob, 1, true);
    let r = c.ok(&bob(), 0, &remove);
    told(&mut c, &r, bob().address);
    assert_eq!(c.budget(bob().address).0, blob.rent(1) * 9 / 10);
}

#[test]
fn anyone_buys_time_for_one_file() {
    let mut c = Chain::new();
    let owner = alice().address;
    let blob = Blob::of(1, 1);
    let call = |request, periods| renew_call(tag(request), owner, blob.id, periods);
    c.refused(READER, 0, &call("a", 1), &not_stored(owner, blob.id));
    c.request(&alice(), &blob, 1, false);
    c.refused(READER, 0, &call("a", 1), &not_stored(owner, blob.id));
    c.upload(&blob);
    c.confirm(owner, &blob);
    let t = c.now();
    let price = blob.rent(2);
    let payer = bob().address;
    c.refused(payer, 1, &call("a", 2), &wrong_payment(1, price));
    let gain = gained(&mut c, bob().address, |c| {
        let r = c.ok(&bob(), price, &call("a", 2));
        let of = [addr(owner), blob.id];
        let data = logged(&r, "Renewed(address,bytes32,address,uint64)", &of).unwrap();
        assert_eq!(data[..32], addr(bob().address));
        assert_eq!(at64(&data, 1), 2 * PERIOD);
        c.ok(&bob(), price, &call("a", 2));
    });
    assert_eq!(gain, -price.cast_signed(), "the second came back");
    assert_eq!(c.status(owner, blob.id).ends_at, t + 3 * PERIOD);

    // Never more than a year ahead.
    let bad =
        |periods: u32, most: u32| abi("BadPeriods(uint32,uint32)", &[num(periods), num(most)]);
    c.refused(READER, 0, &call("b", 0), &bad(0, 9));
    c.refused(payer, blob.rent(10), &call("b", 10), &bad(10, 9));
    c.ok(&bob(), blob.rent(9), &call("b", 9));
    let ends_at = t + 12 * PERIOD;
    assert_eq!(c.status(owner, blob.id).ends_at, ends_at);
    c.refused(payer, blob.rent(1), &call("c", 1), &bad(1, 0));

    // After the end it moves the end by what it buys; a payment that would
    // leave the file ended is refused.
    c.block_at(ends_at + PERIOD);
    c.refused(
        payer,
        blob.rent(1),
        &call("c", 1),
        &one("StillEnded(uint64)", ends_at + PERIOD),
    );
    c.ok(&bob(), blob.rent(2), &call("c", 2));
    let s = c.status(owner, blob.id);
    assert_eq!((s.state, s.ends_at), (State::Stored, ends_at + 2 * PERIOD));
}

#[test]
fn prices_rise_with_notice_and_fall_at_once() {
    let mut c = Chain::new();
    let owner = alice().address;
    let blob = Blob::of(1, 4096);
    let set = |price: u128| abi("setPrice(uint256)", &[num(price)]);
    let prices = |c: &mut Chain| {
        let out = c.view(&abi("price()", &[]));
        (at(&out, 0), at(&out, 1), at64(&out, 2))
    };
    c.refused(owner, 0, &set(5), &bare("NotAdmin()"));
    for price in [0, 1 << 64] {
        c.refused(admin().address, 0, &set(price), &bare("BadSetting()"));
    }
    c.refused(
        admin().address,
        0,
        &abi("cancelPrice()", &[]),
        &bare("NoPricePending()"),
    );

    let t = c.store(&alice(), &blob, 1, true);
    c.fund(&alice(), owner, blob.rent(3));
    assert_eq!(c.status(owner, blob.id).ends_at, t + 4 * PERIOD);
    c.block_at(t + PERIOD);
    let r = c.ok(&admin(), 0, &set(2 * PRICE));
    let rises = c.now() + PERIOD;
    assert_eq!(
        logged(&r, "PriceScheduled(uint256,uint64)", &[]),
        Some([num(2 * PRICE), num(rises)].concat())
    );
    assert_eq!(prices(&mut c), (PRICE, 2 * PRICE, rises));
    let pending = one("PricePending(uint64)", rises);
    c.refused(admin().address, 0, &set(1), &pending);
    // The end includes the announced price.
    let left = blob.rent(3) - blob.rent_at(rises - t - 1, PRICE);
    let empty_at = rises + u64::try_from(left / (4096 * 2 * PRICE)).unwrap();
    let ends_at = empty_at + PERIOD - 1;
    assert_eq!(c.status(owner, blob.id).ends_at, ends_at);
    // Withdrawn, and announced again.
    c.ok(&admin(), 0, &abi("cancelPrice()", &[]));
    assert_eq!(prices(&mut c), (PRICE, 0, 0));
    assert_eq!(c.status(owner, blob.id).ends_at, t + 4 * PERIOD);
    c.ok(&admin(), 0, &set(2 * PRICE));
    let rises = c.now() + PERIOD;
    let ends_at = c.status(owner, blob.id).ends_at;
    c.block_at(rises - 1);
    assert_eq!(prices(&mut c).0, PRICE);
    c.block_at(rises);
    assert_eq!(prices(&mut c), (2 * PRICE, 0, 0));
    // Prepaid time does not change, new time costs more.
    let data = renew_call(tag("n"), owner, blob.id, 1);
    c.refused(READER, 0, &data, &wrong_payment(0, 2 * blob.rent(1)));
    assert_eq!(c.status(owner, blob.id).ends_at, ends_at);

    // Lower: at once, but 30 days after the last one at the earliest.
    c.ok(&admin(), 0, &set(PRICE));
    assert_eq!(prices(&mut c), (2 * PRICE, PRICE, rises + PERIOD));
    let ends_at = c.status(owner, blob.id).ends_at;
    c.block_at(rises + 3 * PERIOD);
    assert_eq!(c.status(owner, blob.id).ends_at, ends_at);
    c.ok(&alice(), 0, &release_call(owner, blob.id));
    c.ok(&admin(), 0, &set(1));
    assert_eq!(prices(&mut c), (1, 0, 0));

    // A budget that outlasts the clock.
    let long = Blob::of(2, 1);
    c.store_at(&alice(), &long, 1, true, 1);
    c.fund(&alice(), owner, 100_000 * ETHER);
    assert_eq!(c.status(owner, long.id).ends_at, NEVER);
    assert_eq!(c.budget(owner).2, NEVER);
    let release = release_call(owner, long.id);
    c.refused(READER, 0, &release, &one("NotReleasable(uint64)", NEVER));
    let early = one("NotEnding(uint64)", NEVER);
    c.refused(READER, 0, &warn_call(owner, long.id), &early);
    c.wait(PERIOD);
    assert_eq!(c.status(owner, long.id).ends_at, NEVER);
}

#[test]
fn the_end_is_announced_once_in_the_last_week() {
    let mut c = Chain::new();
    let owner = alice().address;
    let blob = Blob::of(1, 1);
    let warn = warn_call(owner, blob.id);
    c.refused(READER, 0, &warn, &not_stored(owner, blob.id));
    let t = c.store(&alice(), &blob, 1, false);
    let mut ends_at = t + PERIOD;
    let ending = |c: &mut Chain| {
        let r = c.ok(&carol(), 0, &warn);
        logged(
            &r,
            "EndingSoon(address,bytes32,uint64)",
            &[addr(owner), blob.id],
        )
    };
    for _ in 0..2 {
        c.block_at(ends_at - WEEK - 1);
        c.refused(READER, 0, &warn, &one("NotEnding(uint64)", ends_at));
        assert_eq!(ending(&mut c), Some(num(ends_at).to_vec()));
        assert_eq!(ending(&mut c), None);
        // The end moves: a new warning.
        let data = renew_call(num(ends_at), owner, blob.id, 1);
        c.ok(&bob(), blob.rent(1), &data);
        ends_at += PERIOD;
    }
    c.block_at(ends_at);
    c.refused(READER, 0, &warn, &one("NotEnding(uint64)", ends_at));
}

fn signed_request(owner: [u8; 20], nonce: Word, blob: &Blob, deadline: u64) -> Request {
    Request {
        owner,
        nonce,
        length: blob.len(),
        root: blob.root,
        periods: 1,
        auto_renew: false,
        allowance: ZERO,
        deadline,
    }
}

#[test]
fn an_owner_without_money_signs_and_others_send() {
    let mut c = Chain::new();
    // A key that has never been used for anything.
    let owner = Wallet::new(0x33);
    let proxy = c.proxy;
    let blob = Blob::of(1, 100);
    let price = blob.rent(1) + blob.deposit();
    let deadline = c.now() + 1_000;
    let r = signed_request(owner.address, tag("s"), &blob, deadline);
    let good = sign(&owner.key, &r.digest(proxy, CHAIN_ID));
    let refused = |c: &mut Chain, r: &Request, signature: &[u8]| {
        c.refused(
            carol().address,
            price,
            &r.call(signature),
            &bare("BadSignature()"),
        );
    };
    refused(
        &mut c,
        &r,
        &sign(&owner.key, &r.digest(proxy, CHAIN_ID + 1)),
    );
    refused(&mut c, &r, &sign(&owner.key, &r.digest(LEDGER, CHAIN_ID)));
    refused(&mut c, &r, &sign(&alice().key, &r.digest(proxy, CHAIN_ID)));
    refused(&mut c, &r, &good[..64]);
    refused(&mut c, &r, &[&good[..], &[0]].concat());
    refused(&mut c, &r, &[&good[..64], &[29]].concat());
    refused(&mut c, &r, &malleated(&good));
    for change in 0..7 {
        let mut other = r.clone();
        match change {
            0 => other.owner = alice().address,
            1 => other.nonce = tag("t"),
            2 => other.length += 1,
            3 => other.root = tag("root"),
            4 => other.auto_renew = true,
            5 => other.deadline += 1,
            _ => other.owner = [0; 20],
        }
        c.refused(
            carol().address,
            price,
            &other.call(&good),
            &bare("BadSignature()"),
        );
    }

    // A signature that recovers to nobody is not that of address 0.
    let mut nobody = r.clone();
    nobody.owner = [0; 20];
    refused(&mut c, &nobody, &[&good[..64], &[29]].concat());

    // Two services send the same: one pays.
    let gain = gained(&mut c, carol().address, |c| {
        c.ok(&carol(), price, &r.call(&good));
    });
    assert_eq!(gain, -price.cast_signed());
    let gain = gained(&mut c, bob().address, |c| {
        c.ok(&bob(), price, &r.call(&good));
        // Late, or with another signature, it is the same request still.
        c.block_at(deadline + 1);
        c.ok(&bob(), price, &r.call(&[]));
    });
    assert_eq!(gain, 0);
    let late = signed_request(owner.address, tag("late"), &blob, deadline);
    let signature = sign(&owner.key, &late.digest(proxy, CHAIN_ID));
    c.refused(
        carol().address,
        price,
        &late.call(&signature),
        &one("SignatureExpired(uint64)", deadline),
    );
    assert_eq!(c.status(owner.address, blob.id).state, State::Requested);

    // The owner never uploads: what comes back goes to who paid.
    c.wait(DAY);
    c.ok(&alice(), 0, &release_call(owner.address, blob.id));
    assert_eq!(c.budget(owner.address).0, 0);
    assert_eq!(c.budget(carol().address).0, blob.rent(1) * 9 / 10);
}

/// The other signature that the curve accepts: `n - s` with the other parity.
fn malleated(signature: &[u8]) -> Vec<u8> {
    let sig = k256::ecdsa::Signature::from_slice(&signature[..64]).unwrap();
    let (r, s) = (sig.r(), sig.s());
    let high = k256::ecdsa::Signature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap();
    let mut out = high.to_bytes().to_vec();
    out.push(27 + 28 - signature[64]);
    out
}

#[test]
fn contracts_and_delegated_accounts_sign_too() {
    // Dave has a key and, by delegation, the code of a contract that accepts
    // no signature.
    let dave = Wallet::new(0xDA);
    let mut c = Chain::with(vec![Allocation {
        address: dave.address,
        code: [&[0xEF, 0x01, 0x00][..], &LEDGER].concat(),
        ..Allocation::default()
    }]);
    let proxy = c.proxy;
    let contract = c.deploy(&deployed("TestOwner", &[addr(alice().address)]));
    let blob = Blob::of(1, 100);
    let price = blob.rent(1) + blob.deposit();
    let deadline = c.now() + 1_000;
    for (owner, key) in [(contract, alice()), (dave.address, dave)] {
        let r = signed_request(owner, tag("r"), &blob, deadline);
        let digest = r.digest(proxy, CHAIN_ID);
        let wrong = r.call(&sign(&bob().key, &digest));
        c.refused(carol().address, price, &wrong, &bare("BadSignature()"));
        let signature = sign(&key.key, &digest);
        if owner == contract {
            // One that burns its gas or answers with half a word is refused,
            // and leaves the sender the gas it did not get.
            for mode in [1u8, 2] {
                c.send_to(
                    &bob(),
                    Some(contract),
                    0,
                    &abi("setMode(uint8)", &[num(mode)]),
                );
                let data = r.call(&signature);
                c.refused(carol().address, price, &data, &bare("BadSignature()"));
                assert!(c.call(carol().address, price, &data).gas_used < 200_000);
            }
            c.send_to(
                &bob(),
                Some(contract),
                0,
                &abi("setMode(uint8)", &[num(0u8)]),
            );
        }
        c.ok(&carol(), price, &r.call(&signature));
        assert_eq!(c.status(owner, blob.id).state, State::Requested);
        if owner == contract {
            // A key checked by a contract takes a small part of its 100 000 gas.
            let signature = sign(&key.key, &digest);
            let data = abi_bytes("isValidSignature(bytes32,bytes)", &[digest], &signature);
            let used = c.call_to(READER, contract, 0, &data).gas_used - standard(&data);
            assert!(used < 10_000, "{used}");
        }
    }

    // A contract that calls for itself, and one that takes no money.
    let own = Blob::of(2, 100);
    let run = |data: &[u8]| abi_bytes("run(address,bytes)", &[addr(proxy)], data);
    let data = run(&request_call(tag("own"), &own, 1, false));
    let r = c.send_to(&bob(), Some(contract), price, &data);
    assert_eq!(r.status, 1);
    c.upload(&own);
    c.confirm(contract, &own);
    c.fund(&bob(), contract, 500);
    c.send_to(
        &bob(),
        Some(contract),
        0,
        &abi("setMode(uint8)", &[num(3u8)]),
    );
    let r = c.call_to(
        bob().address,
        contract,
        0,
        &run(&withdraw_call(tag("w"), 500)),
    );
    assert_eq!(
        (r.status, r.output),
        (
            call_status::REVERT,
            abi("SendFailed(address)", &[addr(contract)])
        )
    );
    assert_eq!(c.budget(contract).0, 500);
}

#[test]
fn signed_orders_do_what_their_owner_could() {
    let mut c = Chain::new();
    let owner = Wallet::new(0x33);
    let proxy = c.proxy;
    let blob = Blob::of(1, 100);
    let deadline = c.now() + 10 * DAY;
    let price = blob.rent(1) + blob.deposit();
    let r = signed_request(owner.address, tag("s"), &blob, deadline);
    let signature = sign(&owner.key, &r.digest(proxy, CHAIN_ID));
    c.ok(&carol(), price, &r.call(&signature));
    c.upload(&blob);
    c.confirm(owner.address, &blob);
    c.fund(&bob(), owner.address, 1_000_000);
    let action = |n: u8, act: u8, value: Word| -> Action {
        [
            addr(owner.address),
            num(n),
            num(act),
            blob.id,
            value,
            num(deadline),
        ]
    };
    let send = |c: &mut Chain, action: &Action| {
        let signature = sign(&owner.key, &action_digest(proxy, action));
        c.ok(&carol(), 0, &act_call(action, &signature))
    };
    send(&mut c, &action(1, 0, flag(true)));
    assert!(c.status(owner.address, blob.id).auto_renew);
    send(&mut c, &action(2, 0, ZERO));
    assert!(!c.status(owner.address, blob.id).auto_renew);
    // The first again: it has had its effect.
    send(&mut c, &action(1, 0, flag(true)));
    assert!(!c.status(owner.address, blob.id).auto_renew);
    let r = send(&mut c, &action(3, 1, tag("allowance")));
    assert_eq!(c.status(owner.address, blob.id).allowance, tag("allowance"));
    let of = [addr(owner.address), blob.id];
    let set = logged(&r, "AllowanceSet(address,bytes32,bytes32)", &of);
    assert_eq!(set, Some(tag("allowance").to_vec()));
    let gain = gained(&mut c, owner.address, |c| {
        send(c, &action(4, 3, num(1_234u16)));
        send(c, &action(4, 3, num(1_234u16)));
    });
    assert_eq!(gain, 1_234);

    let remove = action(5, 2, ZERO);
    let other = sign(&bob().key, &action_digest(proxy, &remove));
    let bad = bare("BadSignature()");
    c.refused(carol().address, 0, &act_call(&remove, &other), &bad);
    let used = action(1, 2, ZERO);
    let signature = sign(&owner.key, &action_digest(proxy, &used));
    let reused = abi("RequestIdReused(bytes32)", &[num(1u8)]);
    c.refused(carol().address, 0, &act_call(&used, &signature), &reused);
    // Who removes it for the owner gets the deposit.
    let gain = gained(&mut c, carol().address, |c| {
        send(c, &remove);
    });
    assert_eq!(gain, blob.deposit().cast_signed());
    assert_eq!(c.status(owner.address, blob.id).state, State::None);
    // In its last second an order still counts.
    c.block_at(deadline - 1);
    send(&mut c, &action(7, 3, num(1u8)));
    assert_eq!(c.now(), deadline);
    c.wait(1);
    let late = action(6, 3, num(1u8));
    let signature = sign(&owner.key, &action_digest(proxy, &late));
    let expired = one("SignatureExpired(uint64)", deadline);
    c.refused(carol().address, 0, &act_call(&late, &signature), &expired);
}

fn pause_call(seconds: u64) -> Vec<u8> {
    abi("pause(uint64)", &[num(seconds)])
}

#[test]
fn a_pause_stops_uploads_and_their_clock() {
    let mut c = Chain::new();
    let owner = alice().address;
    let blob = Blob::of(1, 100);
    c.refused(owner, 0, &pause_call(DAY), &bare("NotAdmin()"));
    c.refused(owner, 0, &abi("unpause()", &[]), &bare("NotAdmin()"));
    for seconds in [0, WEEK + 1] {
        c.refused(
            guardian().address,
            0,
            &pause_call(seconds),
            &bare("BadSetting()"),
        );
    }
    let kept = Blob::of(9, 100);
    c.store(&alice(), &kept, 1, false);

    // Requested an hour before a pause of 7 days: 23 hours stay after it.
    c.request(&alice(), &blob, 1, false);
    let requested = c.now();
    c.block_at(requested + 3_600 - 1);
    c.ok(&guardian(), 0, &pause_call(WEEK));
    let until = c.now() + WEEK;
    let paused = one("Paused(uint64)", until);
    c.refused(READER, 0, &blob.put(0), &paused);
    let other = Blob::of(2, 100);
    let price = other.rent(1) + other.deposit();
    let request = request_call(tag("r"), &other, 1, false);
    c.refused(bob().address, price, &request, &paused);
    let r = signed_request(owner, tag("r"), &other, until);
    let proxy = c.proxy;
    let signature = sign(&alice().key, &r.digest(proxy, CHAIN_ID));
    c.refused(bob().address, price, &r.call(&signature), &paused);
    let with = requests_with(tag("a"), tag("r"), &other, false);
    c.refused(owner, 0, &with, &paused);
    // Everything else goes on.
    c.fund(&alice(), owner, 10);
    c.ok(&alice(), 0, &withdraw_call(tag("w"), 10));
    let renew = renew_call(tag("n"), owner, kept.id, 1);
    c.ok(&alice(), kept.rent(1), &renew);
    c.reads_back(&kept);

    let deadline = requested + DAY + WEEK;
    c.block_at(until - 1);
    assert_eq!(c.status(owner, blob.id).ends_at, deadline - 1);
    let release = release_call(owner, blob.id);
    c.refused(
        READER,
        0,
        &release,
        &one("NotReleasable(uint64)", deadline - 1),
    );
    // No other pause until a week after the end of this one.
    let soon = one("PauseTooSoon(uint64)", until + WEEK);
    c.refused(guardian().address, 0, &pause_call(1), &soon);
    c.block_at(until);
    c.refused(admin().address, 0, &pause_call(1), &soon);
    assert_eq!(c.status(owner, blob.id).ends_at, deadline);
    c.block_at(deadline - 2);
    c.ok(&carol(), 0, &blob.put(0));
    c.block_at(deadline);
    let expired = one("UploadExpired(uint64)", deadline);
    c.refused(READER, 0, &confirm_call(owner, blob.id), &expired);
    c.ok(&carol(), 0, &release);

    // A pause that is ended early counts for as long as it was. A request
    // that had expired before it does not come back.
    c.request(&alice(), &blob, 1, false);
    let first = c.now();
    assert!(first + DAY < until + WEEK);
    c.block_at(until + WEEK - 1);
    c.refused(guardian().address, 0, &pause_call(1), &soon);
    c.wait(1);
    c.request(&alice(), &other, 1, false);
    let second = c.now();
    c.ok(&admin(), 0, &pause_call(WEEK));
    c.wait(99);
    c.ok(&guardian(), 0, &abi("unpause()", &[]));
    c.ok(&guardian(), 0, &abi("unpause()", &[]));
    c.wait(DAY / 2);
    assert_eq!(c.status(owner, other.id).ends_at, second + DAY + 100);
    let expired = one("UploadExpired(uint64)", first + DAY + 100);
    c.refused(READER, 0, &blob.put(0), &expired);
    c.ok(&carol(), 0, &release_call(owner, blob.id));
    c.ok(&carol(), 0, &other.put(0));
    c.confirm(owner, &other);
}

fn requests_with(allowance: Word, request: Word, blob: &Blob, auto_renew: bool) -> Vec<u8> {
    abi(
        "requestWith(bytes32,bytes32,uint64,bytes32,bool)",
        &[
            allowance,
            request,
            num(blob.len()),
            blob.root,
            flag(auto_renew),
        ],
    )
}

fn allow(c: &mut Chain, id: Word, receiver: [u8; 20], units: u128, budget: u128) {
    let proxy = c.proxy;
    let mut service = ZERO;
    service[..7].copy_from_slice(b"storage");
    let data = abi(
        "allow(bytes32,address,address,bytes32,uint128)",
        &[id, addr(receiver), addr(proxy), service, num(units)],
    );
    assert_eq!(c.send_to(&bob(), Some(LEDGER), budget, &data).status, 1);
}

fn draws(c: &mut Chain) -> u128 {
    at(
        &c.call_to(READER, LEDGER, 0, &abi("draws()", &[])).output,
        0,
    )
}

#[test]
fn an_allowance_pays_a_period_at_a_time_and_never_twice() {
    let mut c = Chain::new();
    let owner = alice().address;
    let proxy = c.proxy;
    let blob = Blob::of(1, 5_000);
    let units = 2 * 30;
    let first = blob.rent(1) + blob.deposit();
    let a = tag("allowance");
    allow(&mut c, a, owner, 2 * units, first + blob.rent(1));
    let refused = |id| abi("Refused(bytes32)", &[id]);

    let none = abi("NoAllowance(address,bytes32)", &[addr(owner), blob.id]);
    c.refused(
        owner,
        0,
        &requests_with(ZERO, tag("r"), &blob, false),
        &none,
    );
    c.refused(
        bob().address,
        0,
        &requests_with(a, tag("r"), &blob, false),
        &refused(a),
    );
    let request = requests_with(a, tag("r"), &blob, false);
    for _ in 0..2 {
        c.ok(&alice(), 0, &request);
    }
    assert_eq!(draws(&mut c), 1);
    assert_eq!(c.balance(proxy), first);
    assert_eq!(c.status(owner, blob.id).allowance, a);
    c.upload(&blob);
    c.confirm(owner, &blob);
    let ends_at = c.now() + PERIOD;

    // One more, by anyone, in the last seven days: not a second earlier.
    let renew = renew_with_call(owner, blob.id);
    c.block_at(ends_at - WEEK - 1);
    c.refused(READER, 0, &renew, &one("NotEnding(uint64)", ends_at));
    let r = c.ok(&carol(), 0, &renew);
    assert_eq!(c.now(), ends_at - WEEK);
    let of = [addr(owner), blob.id];
    let data = logged(&r, "Renewed(address,bytes32,address,uint64)", &of).unwrap();
    assert_eq!(data[..32], addr(LEDGER));
    let ends_at = ends_at + PERIOD;
    c.refused(READER, 0, &renew, &one("NotEnding(uint64)", ends_at));
    assert_eq!(draws(&mut c), 2);
    assert_eq!(c.earned(), blob.rent(2));
    assert_eq!(c.budget(owner).0, 0, "nothing the owner could withdraw");

    // Used up. Another allowance serves, up to a week after the end.
    c.block_at(ends_at + WEEK - 2);
    c.refused(READER, 0, &renew, &refused(a));
    let b = tag("another");
    let set = |id| abi("setAllowance(bytes32,bytes32)", &[blob.id, id]);
    c.ok(&alice(), 0, &set(ZERO));
    c.refused(READER, 0, &renew, &none);
    c.wait(1);
    c.refused(READER, 0, &renew, &one("NotEnding(uint64)", ends_at));
    let data = renew_call(tag("late"), owner, blob.id, 1);
    c.ok(&alice(), blob.rent(1), &data);
    let ends_at = ends_at + PERIOD;
    allow(&mut c, b, owner, 10 * units, blob.rent(10));
    c.ok(&alice(), 0, &set(b));
    c.block_at(ends_at + WEEK - 2);
    c.ok(&carol(), 0, &renew);
    assert_eq!(c.status(owner, blob.id).ends_at, ends_at + PERIOD);

    // Taken back: refused in the same block.
    c.block_at(ends_at + PERIOD - 1);
    let take = c.queue(&bob(), Some(LEDGER), 0, &abi("withdraw(bytes32)", &[b]));
    c.wait(1);
    assert_eq!(c.receipt(&take).status, 1);
    c.refused(READER, 0, &renew, &refused(b));
    c.refused(
        bob().address,
        0,
        &set(b),
        &not_requested(bob().address, blob.id),
    );
    c.refused(
        READER,
        0,
        &renew_with_call(bob().address, blob.id),
        &not_stored(bob().address, blob.id),
    );
}

#[test]
fn what_an_allowance_paid_goes_to_nobody_else() {
    let mut c = Chain::new();
    let owner = alice().address;
    let proxy = c.proxy;
    let blob = Blob::of(1, 1);
    let first = blob.rent(1) + blob.deposit();
    let a = tag("allowance");
    allow(&mut c, a, owner, 300, 4 * first);

    // Named in a signed request, it pays one period and the sender nothing.
    let deadline = c.now() + 1_000;
    let mut r = signed_request(owner, tag("s"), &blob, deadline);
    r.allowance = a;
    let sign_it = |r: &Request| r.call(&sign(&alice().key, &r.digest(proxy, CHAIN_ID)));
    let call = sign_it(&r);
    c.refused(carol().address, 5, &call, &wrong_payment(5, 0));
    let mut two = r.clone();
    two.periods = 2;
    let bad = abi("BadPeriods(uint32,uint32)", &[num(2u8), num(1u8)]);
    c.refused(carol().address, 0, &sign_it(&two), &bad);
    // A ledger that hands over less than it charged is refused whole.
    let short = |v: u8| abi("setShort(uint256)", &[num(v)]);
    c.send_to(&bob(), Some(LEDGER), 0, &short(1));
    c.refused(carol().address, 0, &call, &wrong_payment(first - 1, first));
    c.send_to(&bob(), Some(LEDGER), 0, &short(0));
    c.ok(&carol(), 0, &call);
    assert_eq!(c.balance(proxy), first);

    // Never uploaded: the rent is kept, the deposit goes to the releaser.
    c.wait(DAY);
    let gain = gained(&mut c, carol().address, |c| {
        c.ok(&carol(), 0, &release_call(owner, blob.id));
    });
    assert_eq!(gain, blob.deposit().cast_signed());
    assert_eq!(c.budget(owner).0, 0);
    assert_eq!(c.earned(), blob.rent(1));

    // Money comes from the ledger alone, and only what was charged for a file:
    // another who has earned there cannot send it here, where nobody owns it.
    let mut service = ZERO;
    service[..7].copy_from_slice(b"storage");
    let give = abi(
        "allow(bytes32,address,address,bytes32,uint128)",
        &[
            tag("other"),
            addr(owner),
            addr(bob().address),
            service,
            num(1u8),
        ],
    );
    assert_eq!(c.send_to(&bob(), Some(LEDGER), 7, &give).status, 1);
    let draw = abi(
        "draw(bytes32,address,bytes32,uint128,uint128,bytes32)",
        &[tag("other"), addr(owner), service, num(1u8), num(7u8), ZERO],
    );
    assert_eq!(c.send_to(&bob(), Some(LEDGER), 0, &draw).status, 1);
    let before = c.balance(proxy);
    let to = |who| abi("collect(uint256,address)", &[num(7u8), addr(who)]);
    assert_eq!(c.send_to(&bob(), Some(LEDGER), 0, &to(proxy)).status, 0);
    assert_eq!(c.balance(proxy), before);
    assert_eq!(c.send_to(&bob(), Some(LEDGER), 0, &to([7; 20])).status, 1);
    let r = c.send_to(&bob(), Some(proxy), 1, &[]);
    assert_eq!(r.status, 0);
    c.refused(
        bob().address,
        1,
        &[],
        &abi("SendFailed(address)", &[addr(proxy)]),
    );
}

#[test]
fn a_chain_without_a_ledger_takes_no_allowances() {
    let mut c = Chain::new();
    let owner = alice().address;
    let code = c.deploy(&deployed("FileStorage", &[addr(STORE), ZERO]));
    let other = c.deploy(&proxy_init(code, admin().address, &initialize()));
    let blob = Blob::of(1, 1);
    let r = c.call_to(
        owner,
        other,
        0,
        &requests_with(num(1u8), tag("r"), &blob, false),
    );
    let none = abi("NoAllowance(address,bytes32)", &[addr(owner), blob.id]);
    assert_eq!((r.status, r.output), (call_status::REVERT, none));
    let view = |c: &mut Chain, signature| c.call_to(READER, other, 0, &abi(signature, &[])).output;
    assert_eq!(view(&mut c, "store()"), addr(STORE));
    assert_eq!(view(&mut c, "ledger()"), ZERO);
}

fn limits_call(max_bytes: u64, base: u64, per_chunk: u64) -> Vec<u8> {
    abi(
        "setLimits(uint64,uint64,uint64)",
        &[num(max_bytes), num(base), num(per_chunk)],
    )
}

#[test]
fn limits_rise_with_notice_and_fall_at_once() {
    let mut c = Chain::new();
    let owner = alice().address;
    let limits = |c: &mut Chain| {
        let out = c.view(&abi("settings()", &[]));
        assert_eq!(out[9 * 32..10 * 32], addr(BENEFICIARY));
        let four = |i: usize| [0usize, 1, 2, 3].map(|j| at64(&out, i + j));
        (four(0), four(4))
    };
    let none = [0; 4];
    assert_eq!(limits(&mut c), ([0, MAX_BYTES, 1_000, 10], none));
    for data in [
        limits_call(1, 1, 1),
        abi("setBeneficiary(address)", &[addr(owner)]),
        abi("setGuardian(address)", &[addr(owner)]),
        abi("cancelPrice()", &[]),
    ] {
        c.refused(guardian().address, 0, &data, &bare("NotAdmin()"));
    }

    c.ok(&admin(), 0, &limits_call(8_192, 900, 10));
    let t = c.now();
    assert_eq!(limits(&mut c), ([t, 8_192, 900, 10], none));
    // One value rises, whichever, so all wait; announcing again replaces it.
    c.ok(&admin(), 0, &limits_call(8_193, 1, 1));
    let next = [c.now() + PERIOD, 8_193, 1, 1];
    assert_eq!(limits(&mut c), ([t, 8_192, 900, 10], next));
    c.ok(&admin(), 0, &limits_call(1, 1, 11));
    c.ok(&admin(), 0, &limits_call(4_096, 901, 10));
    let from = c.now() + PERIOD;
    let next = [from, 4_096, 901, 10];
    assert_eq!(limits(&mut c), ([t, 8_192, 900, 10], next));
    let small = Blob::of(1, 8_192);
    let price = small.rent(1) + 910;
    let request = request_call(tag("r"), &small, 1, false);
    c.block_at(from - 2);
    c.ok(&alice(), price, &request);
    c.wait(1);
    assert_eq!(limits(&mut c), (next, none));
    // Less room than is used: nothing new, and what is there stays.
    let tiny = Blob::of(2, 1);
    let full = abi("CapacityFull(uint64,uint64)", &[num(4_096u16), num(0u8)]);
    let request = request_call(tag("t"), &tiny, 1, false);
    c.refused(owner, tiny.rent(1) + 911, &request, &full);
    c.upload(&small);
    c.confirm(owner, &small);
    // Lower at once, over limits that had come into force by themselves.
    c.ok(&admin(), 0, &limits_call(0, 0, 0));
    let t = c.now();
    assert_eq!(limits(&mut c), ([t, 0, 0, 0], none));
    // A deposit is what was paid.
    let gain = gained(&mut c, owner, |c| {
        c.ok(&alice(), 0, &abi("remove(bytes32)", &[small.id]));
    });
    assert_eq!(gain, 910);

    c.refused(
        admin().address,
        0,
        &abi("setBeneficiary(address)", &[ZERO]),
        &bare("BadSetting()"),
    );
    c.ok(
        &admin(),
        0,
        &abi("setBeneficiary(address)", &[addr([7; 20])]),
    );
    c.ok(&bob(), 0, &abi("collect()", &[]));
    assert_eq!(c.balance([7; 20]), small.rent(1));
    c.ok(&admin(), 0, &abi("setGuardian(address)", &[addr(owner)]));
    c.ok(&alice(), 0, &pause_call(1));
}

#[test]
fn a_second_initialization_is_refused() {
    let mut c = Chain::new();
    let code = {
        let out = c.view(&abi("implementation()", &[]));
        <[u8; 20]>::try_from(&out[12..32]).unwrap()
    };
    let proxy = c.proxy;
    for to in [proxy, code] {
        let r = c.call_to(admin().address, to, 0, &initialize());
        assert_eq!(
            (r.status, r.output),
            (call_status::REVERT, bare("AlreadyInitialized()"))
        );
    }
    let mut bad = initialize();
    bad[4 + 64..4 + 96].fill(0);
    let mut nobody = initialize();
    nobody[4..36].fill(0);
    for init in [bad, nobody] {
        let init = proxy_init(code, admin().address, &init);
        assert_eq!(c.send_to(&admin(), None, 0, &init).status, 0);
    }
}

/// The admin calls of the proxy.
fn code_call(what: &str, code: [u8; 20], data: &[u8]) -> Vec<u8> {
    abi_bytes(&format!("{what}(address,bytes)"), &[addr(code)], data)
}

#[test]
fn new_code_waits_and_keeps_the_address_and_the_files() {
    let mut c = Chain::new();
    let owner = alice().address;
    let blob = Blob::of(1, 100);
    c.store(&alice(), &blob, 12, false);
    let init = deployed("FileStorage", &[addr(STORE), ZERO]);
    let code = c.deploy(&init);
    let boss = admin().address;
    let announce = code_call("announceCode", code, &[]);
    let apply = code_call("applyCode", code, &[]);
    let cancel = abi("cancelCode()", &[]);
    let change = |to| abi("changeAdmin(address)", &[to]);
    for data in [&announce, &apply, &cancel, &change(addr(owner))] {
        c.refused(owner, 0, data, &bare("NotProxyAdmin()"));
    }
    let nothing = code_call("announceCode", [9; 20], &[]);
    let no_code = abi("NoCode(address)", &[addr([9; 20])]);
    c.refused(boss, 0, &nothing, &no_code);
    c.refused(boss, 0, &apply, &bare("NotAnnounced()"));
    c.ok(&admin(), 0, &announce);
    let ready = c.now() + 30 * DAY;
    let announced = c.view(&abi("announcedCode()", &[]));
    assert_eq!(at64(&announced, 1), ready);
    // The code at the address is part of what was announced.
    let hash = c.node.account(&code).unwrap().code_hash;
    let what = [addr(code), hash, num(96u8), ZERO].concat();
    assert_eq!(announced[..32], keccak256(&what));
    c.ok(&admin(), 0, &cancel);
    c.refused(boss, 0, &apply, &bare("NotAnnounced()"));
    c.ok(&admin(), 0, &announce);
    let ready = c.now() + 30 * DAY;
    c.block_at(ready - 1);
    c.refused(boss, 0, &apply, &one("NotReady(uint256)", ready));
    // Exactly what was announced.
    let other = code_call("applyCode", code, &abi("collect()", &[]));
    c.refused(boss, 0, &other, &bare("NotAnnounced()"));
    let before = c.status(owner, blob.id);
    c.wait(1);
    assert_eq!(c.view(&abi("ledger()", &[])), addr(LEDGER));
    let r = c.ok(&admin(), 0, &apply);
    assert!(logged(&r, "Upgraded(address)", &[addr(code)]).is_some());
    assert_eq!(c.view(&abi("ledger()", &[])), ZERO);
    assert_eq!(c.view(&abi("implementation()", &[])), addr(code));
    assert_eq!(c.status(owner, blob.id), before);
    c.reads_back(&blob);
    c.refused(boss, 0, &apply, &bare("NotAnnounced()"));

    // With a call, whose failure undoes the change.
    let collect = abi("collect()", &[]);
    let fails = initialize();
    for (data, works) in [(&fails, false), (&collect, true)] {
        c.ok(&admin(), 0, &code_call("announceCode", code, data));
        c.wait(30 * DAY);
        let apply = code_call("applyCode", code, data);
        if works {
            c.ok(&admin(), 0, &apply);
            assert_eq!(c.earned(), 0);
        } else {
            c.refused(boss, 0, &apply, &bare("AlreadyInitialized()"));
        }
    }

    // The admin of both.
    c.refused(boss, 0, &change(ZERO), &bare("ZeroAdmin()"));
    c.ok(&admin(), 0, &change(addr(owner)));
    assert_eq!(c.view(&abi("admin()", &[])), addr(owner));
    c.refused(boss, 0, &announce, &bare("NotProxyAdmin()"));
    c.refused(boss, 0, &limits_call(0, 0, 0), &bare("NotAdmin()"));
    c.ok(&alice(), 0, &limits_call(0, 0, 0));
}

fn executed(r: &Receipt) -> bool {
    let log = r
        .logs
        .0
        .iter()
        .find(|l| l.address == GOVERNANCE_ADDRESS && l.topics.0[0] == gov::event::CALL_EXECUTED)
        .expect("CallExecuted");
    log.data[31] == 1
}

#[test]
fn governance_runs_it_by_governed_calls() {
    let mut c = Chain::new();
    let proxy = c.proxy;
    c.ok(
        &admin(),
        0,
        &abi("changeAdmin(address)", &[addr(GOVERNANCE_ADDRESS)]),
    );
    let call = Call::SubmitCall {
        target: proxy,
        value: 0,
        gas: 200_000,
        data: pause_call(DAY),
    };
    let raw = governance().tx(0, GOVERNANCE_ADDRESS, 0, STAGE_GAS, &call.encode());
    let hash = c.node.submit(&raw).unwrap();
    c.wait(1);
    assert!(executed(&c.receipt(&hash)));
    let until = c.now() + DAY;
    let blob = Blob::of(1, 1);
    c.refused(
        alice().address,
        blob.rent(1) + blob.deposit(),
        &request_call(tag("r"), &blob, 1, false),
        &one("Paused(uint64)", until),
    );
}

/// The gas of a transaction with `data` before it runs: `zero` for each zero
/// byte and `other` for every other.
fn priced(data: &[u8], zero: u64, other: u64) -> u64 {
    let bytes = data.iter().map(|b| if *b == 0 { zero } else { other });
    21_000 + bytes.sum::<u64>()
}

fn standard(data: &[u8]) -> u64 {
    priced(data, 4, 16)
}

/// The functions in a contract's ABI with their selectors.
fn selectors(name: &str) -> Vec<(String, [u8; 4])> {
    fn kind(v: &serde_json::Value) -> String {
        let name = v["type"].as_str().unwrap();
        match name.strip_prefix("tuple") {
            Some(rest) => {
                let parts = v["components"].as_array().unwrap();
                let parts: Vec<String> = parts.iter().map(kind).collect();
                format!("({}){rest}", parts.join(","))
            }
            None => name.to_string(),
        }
    }
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../contracts/build/");
    let abi = std::fs::read_to_string(format!("{path}{name}.abi")).unwrap();
    let abi: serde_json::Value = serde_json::from_str(&abi).unwrap();
    let functions = abi.as_array().unwrap().iter();
    functions
        .filter(|f| f["type"] == "function")
        .map(|f| {
            let inputs: Vec<String> = f["inputs"].as_array().unwrap().iter().map(kind).collect();
            let signature = format!("{}({})", f["name"].as_str().unwrap(), inputs.join(","));
            let hash = keccak256(signature.as_bytes());
            (signature, hash[..4].try_into().unwrap())
        })
        .collect()
}

#[test]
fn the_selectors_are_the_documented_ones_and_the_proxy_hides_none() {
    let storage = selectors("FileStorage");
    let hex = |s: &[u8; 4]| format!("0x{:08x}", u32::from_be_bytes(*s));
    let spec = include_str!("../../../spec/24-file-storage.md");
    for name in ["IFileStorage", "IFileStorageAdmin"] {
        for (signature, selector) in selectors(name) {
            assert!(storage.contains(&(signature.clone(), selector)));
            assert!(
                spec.contains(&format!("`{}`", hex(&selector))),
                "{signature} {}",
                hex(&selector)
            );
        }
    }
    for (signature, selector) in selectors("FileStorageProxy") {
        assert!(
            storage.iter().all(|(_, s)| *s != selector),
            "{signature} is hidden behind the proxy"
        );
    }
}

/// The numbers of spec 24 §5.11.
#[test]
fn the_gas_of_every_call_is_pinned() {
    let mut c = Chain::new();
    let owner = alice().address;
    // 256 chunks, so that every proof has eight hashes. The bytes of the
    // first are the dearest calldata there is, those of the others the
    // cheapest: they pay for their execution, not the calldata floor.
    let mut bytes = vec![0; 256 * CHUNK_LEN];
    bytes[..CHUNK_LEN].fill(0xA5);
    // Half full, and still above the floor.
    bytes[254 * CHUNK_LEN..][..30_000].fill(0xA5);
    let blob = Blob::new(bytes);
    let mut measured = Vec::new();
    let price = blob.rent(1) + blob.deposit();
    let data = request_call(tag("r"), &blob, 1, true);
    measured.push(("request", c.ok(&alice(), price, &data).gas_used));

    let first = blob.put(255);
    let executed = c.ok(&carol(), 0, &first).gas_used - standard(&first);
    measured.push(("put, execution", executed));
    // What the bytes are makes no difference to the execution.
    let [half, empty] = [254, 253].map(|index| {
        let data = blob.put(index);
        let used = c.ok(&carol(), 0, &data).gas_used;
        assert!(used > priced(&data, 10, 40));
        used - standard(&data)
    });
    assert_eq!(half, empty);
    let dense = blob.put(0);
    assert_eq!(blob.proof(0).len(), 8);
    // The gas limit a client sets, for the dearest chunk.
    let r = c.node.call(&CallRequest {
        from: carol().address,
        to: Some(c.proxy),
        data: dense.clone(),
        gas: 2_750_000,
        ..CallRequest::default()
    });
    assert_eq!(r.unwrap().status, call_status::SUCCESS);
    let floor = priced(&dense, 10, 40);
    measured.push((
        "put, execution and standard calldata",
        executed + standard(&dense),
    ));
    measured.push((
        "put, what the transaction pays",
        c.ok(&carol(), 0, &dense).gas_used,
    ));
    assert_eq!(measured.last().unwrap().1, floor, "the calldata floor");
    measured.push((
        "put, left below the floor",
        floor - executed - standard(&dense),
    ));
    let held = c.ok(&carol(), 0, &dense).gas_used;
    assert_eq!(held, floor, "a chunk that came too late costs the same");

    // A drop costs the same whether the chunks are there or not.
    let remove = abi("remove(bytes32)", &[blob.id]);
    measured.push(("remove, 256 chunks", c.ok(&alice(), 0, &remove).gas_used));
    assert_eq!(c.held(), 0);

    let blob = Blob::of(1, CHUNK_LEN);
    c.fund(&alice(), owner, blob.rent(2));
    c.request(&alice(), &blob, 1, true);
    c.upload(&blob);
    let confirm = confirm_call(owner, blob.id);
    measured.push(("confirm", c.ok(&carol(), 0, &confirm).gas_used));
    let fund = abi("fund(bytes32,address)", &[tag("f"), addr(owner)]);
    measured.push(("fund", c.ok(&alice(), 5, &fund).gas_used));
    let withdraw = withdraw_call(tag("w"), 5);
    measured.push(("withdraw", c.ok(&alice(), 0, &withdraw).gas_used));
    let renew = renew_call(tag("n"), owner, blob.id, 1);
    measured.push(("renew", c.ok(&bob(), blob.rent(1), &renew).gas_used));
    let read = abi("read(bytes32,uint16)", &[blob.id, num(0u8)]);
    measured.push(("eth_call, read", c.call(READER, 0, &read).gas_used));
    let small = Blob::of(1, 100);
    let mut r = signed_request(owner, tag("s"), &small, c.now() + 100);
    allow(&mut c, tag("a"), owner, 1_000, price);
    r.allowance = tag("a");
    let signed = r.call(&sign(&alice().key, &r.digest(c.proxy, CHAIN_ID)));
    measured.push((
        "requestFor, by an allowance",
        c.ok(&bob(), 0, &signed).gas_used,
    ));
    assert_eq!(
        measured,
        [
            ("request", 206_446),
            ("put, execution", 1_396_686),
            ("put, execution and standard calldata", 2_471_622),
            ("put, what the transaction pays", 2_655_840),
            ("put, left below the floor", 184_218),
            ("remove, 256 chunks", 1_596_201),
            ("confirm", 100_412),
            ("fund", 73_773),
            ("withdraw", 80_611),
            ("renew", 83_226),
            ("eth_call, read", 185_829),
            ("requestFor, by an allowance", 277_260),
        ]
    );
}

/// A full chunk reads back within a small part of a node's query budget.
#[test]
fn a_read_fits_the_query_budget() {
    let mut c = Chain::new();
    let blob = Blob::of(1, CHUNK_LEN);
    c.store(&alice(), &blob, 1, false);
    c.node.query_gas = 5_000_000;
    c.reads_back(&blob);
}
