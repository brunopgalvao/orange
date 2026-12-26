//! File storage on real networks: four validator processes, the module and
//! the lane put there by governance, files stored and read by `orange file`
//! and by hand (spec 24, 06 §5.2). The long tests, all `--ignored`, print
//! what they measured; spec 24 §6.2 has a run of each.

// Counts and times to print, none near 2^52.
#![allow(clippy::cast_precision_loss)]
// Each long test is one story of a network.
#![allow(clippy::too_many_lines)]

#[path = "support/files_net.rs"]
mod files_net;

#[path = "support/files_load.rs"]
mod files_load;

use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use files_load::*;
use files_net::*;
use k256::ecdsa::SigningKey;
use orange_abi::files::CHUNK_LEN;
use orange_bls::certificate::{CertificateV2, rotation_message};
use orange_cli::client::{address, quantity};
use orange_host::hash::keccak256;
use orange_rpc::methods::{data, parse_hex};
use orange_scratch::Scratch;
use serde_json::{Value, json};

/// Files are stored through one node and read from every other; a validator
/// killed while a file goes up comes back and serves it; transfers pass the
/// uploads; and governance removes the lane with uploads still to come.
#[test]
fn files_are_stored_on_a_network_of_processes() {
    let started = Instant::now();
    let dir = Scratch::new("files", "live");
    let net = Net::with_files(&dir, &[], &[], 64 << 20);
    eprintln!("installed after {:?}", started.elapsed());
    let owner = key(0);
    net.fund(&[address(&owner), address(&key(1))]);

    // A full chunk and one of a byte.
    let blob = Blob::new(content(1, CHUNK_LEN + 1));
    let out = net.put(1, &owner, &blob, &[]);
    assert!(out.status.success(), "{out:?}");
    // Again, through another node: nothing is left to do.
    let again = net.put(2, &owner, &blob, &[]);
    let said = String::from_utf8_lossy(&again.stdout);
    assert!(said.contains(" 0 of them sent now"), "{again:?}");
    net.level(0);
    (0..4).for_each(|i| net.reads_back(i, &blob));
    eprintln!("read back after {:?}", started.elapsed());

    // Six chunks more, and a validator killed among them.
    let big = Blob::new(content(3, 6 * CHUNK_LEN));
    std::thread::scope(|scope| {
        let up = scope.spawn(|| net.put(0, &owner, &big, &["--window", "4", "--auto-renew"]));
        let held = || net.hold(0, address(&owner), big.id).1 != [0; 32];
        wait_for("the first chunk", 60, held);
        net.kill(3);
        let raw = net.sign(&key(1), Some([9; 20]), 1, 21_000, 3, &[]);
        let hash = net.submit(1, &raw).unwrap();
        assert_eq!(net.receipt(1, &hash)["status"], "0x1");
        net.govern(&["set-bulk-lane", "none"]);
        assert!(
            net.call(0, "orange_getBulkLane", json!([]))
                .unwrap()
                .is_null()
        );
        net.start(3);
        let out = up.join().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    });
    eprintln!("stored after {:?}", started.elapsed());
    wait_for("node 3 back", 60, || net.status(3).is_some());
    net.level(0);
    net.reads_back(3, &big);
    let number = net.call(3, "eth_blockNumber", json!([])).unwrap();
    assert!(quantity(&number).unwrap() > 0);
    the_validators_vote(&net);
    eprintln!("done after {:?}", started.elapsed());
}

/// The chain is handed to its validators, who put the lane back and install
/// a second module: one proposes, the others check what they vote on.
fn the_validators_vote(net: &Net) {
    let validators: Vec<_> = (0..4).map(|i| net.validator(i)).collect();
    net.fund(&validators.iter().map(address).collect::<Vec<_>>());
    // Long enough to recompile the module twice on a busy machine meanwhile.
    net.govern(&["set-params", "120", "3", "5000", "0"]);
    net.govern(&["set-mode", "stake"]);
    net.level(0);
    let gateway = data(&net.storage);
    let mut lane = vec!["set-bulk-lane", &gateway, PUT];
    lane.extend(LANE);
    let install = net.install_words(&data(&[0x52; 20]), &gateway);
    let install: Vec<&str> = install.iter().map(String::as_str).collect();
    let first = net.sends(0, &validators[0], &lane);
    assert!(first.contains("proposal 1 is voted on"), "{first}");
    net.sends(0, &validators[0], &install);
    net.level(0);
    let out = net.check(1);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{out:?}");
    assert!(text.contains("waiting  lane         proposal 1"), "{text}");
    std::thread::scope(|scope| {
        for (i, validator) in validators.iter().enumerate() {
            scope.spawn(move || {
                for id in ["1", "2"] {
                    net.sends(i, validator, &["vote", id, "yes"]);
                }
            });
        }
    });
    let ends = net.call(0, "orange_getProposal", json!(["0x2"])).unwrap();
    net.wait_height(quantity(&ends["executableAt"]).unwrap());
    for i in [0, 1] {
        for id in ["1", "2"] {
            let said = net.sends(i, &validators[i], &["execute", id]);
            assert_eq!(said.contains("nothing was sent"), i == 1, "{said}");
        }
        net.level(i);
    }
    let check = [&["gov"], &install[..], &["--check", "--rpc", net.rpc(3)]].concat();
    assert!(ok(&check).contains("ok       init"));
    let text = String::from_utf8(net.check(2).stdout).unwrap();
    assert!(text.contains("ok       lane"), "{text}");
}

/// The seconds each measured stretch takes.
const STRETCH: u64 = 60;

/// Block times and the way of a transfer into a block with the lane empty,
/// half full and full, and with the rest of the block full as well.
#[test]
#[ignore = "a measurement; run with --ignored --nocapture"]
fn transfers_keep_their_share_and_pace() {
    let dir = Scratch::new("files", "pace");
    // Of another slot: `SLOT_MS=2000`.
    let slot = std::env::var("SLOT_MS").unwrap_or("400".to_owned());
    let net = Net::with_files(&dir, &["--slot-ms", &slot], &[], 1 << 30);
    let owners: Vec<_> = (0..8).map(key).collect();
    let probe = key(100);
    let crowd: Vec<_> = (200..208).map(key).collect();
    let all = owners.iter().chain([&probe]).chain(&crowd).map(address);
    net.fund(&all.collect::<Vec<_>>());
    let mut uploads = Uploads::request(&net, &owners, 1, 9 << 20, 1);

    let (m, ()) = during(&net, &probe, STRETCH, |_| ());
    m.report(&net, "lane empty");
    let (m, sent) = during(&net, &probe, STRETCH, |stop| {
        uploads.stream(&net, Pace::PerBlock(2), stop)
    });
    let half = m.report(&net, "lane half full");
    println!("   uploads sent: {sent}");
    let (m, sent) = during(&net, &probe, STRETCH, |stop| {
        uploads.stream(&net, Pace::Backlog(64), stop)
    });
    let full = m.report(&net, "lane full");
    println!("   uploads sent: {sent}");
    assert!(half.iter().chain(&full).all(|b| b.puts <= 4));
    assert!(m.waited.iter().all(|w| *w <= 2), "{:?}", m.waited);
    // Everything a block has room for besides: transfers without end, from
    // four threads through four nodes.
    let flood = |stop: &AtomicBool| {
        std::thread::scope(|scope| {
            for i in 0..4 {
                let net = &net;
                let from = [&crowd[i], &crowd[i + 4]];
                scope.spawn(move || {
                    let ran = || -> u64 {
                        let nonce = |k: &_| {
                            let at = json!([data(&address(k)), "latest"]);
                            quantity(&net.call(i, "eth_getTransactionCount", at).unwrap()).unwrap()
                        };
                        from.iter().map(|k| nonce(k)).sum()
                    };
                    let (first, mut sent) = (ran(), 0);
                    while !stop.load(Ordering::Relaxed) {
                        for _ in 0..(ran() - first + 100).saturating_sub(sent) {
                            let k = from[usize::try_from(sent % 2).unwrap()];
                            let raw = net.sign(k, Some([8; 20]), 1, 21_000, 3, &[]);
                            net.submit(i, &raw).unwrap();
                            sent += 1;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                });
            }
        });
    };
    let (m, ()) = during(&net, &probe, STRETCH / 2, flood);
    m.report(&net, "lane empty, 400 transfers waiting");
    let (m, _) = during(&net, &probe, STRETCH / 2, |stop| {
        std::thread::scope(|scope| {
            scope.spawn(|| flood(stop));
            uploads.stream(&net, Pace::Backlog(64), stop)
        })
    });
    m.report(&net, "lane full, 400 transfers waiting");
}

/// Follows the chain as a light client does: from one trusted key, over its
/// handoffs, through certificates that each prove a newer state root.
struct Follower {
    key: (u64, orange_bls::PublicKey),
    anchor: u64,
    accepted: Vec<(u64, u64)>,
    rotations: u64,
}

impl Follower {
    fn new(net: &Net) -> Follower {
        let trusted = ok(&["snapshot", "trust-key", "--rpc", net.rpc(0)]);
        let (id, key) = trusted.trim().split_once(':').unwrap();
        Follower {
            key: (id.parse().unwrap(), public_key(key)),
            anchor: 0,
            accepted: vec![],
            rotations: 0,
        }
    }

    /// Takes the certificate of block `height` from node `i`, if it has one.
    fn step(&mut self, net: &Net, i: usize, height: u64) -> bool {
        let at = json!([format!("{height:#x}")]);
        let proof = net.call(i, "orange_getFinalityProof", at).unwrap();
        if proof.is_null() {
            return false;
        }
        let bytes = |name: &str| parse_hex(proof[name].as_str().unwrap()).unwrap();
        let certificate = CertificateV2::from_bytes(&bytes("certificate")).unwrap();
        while self.key.0 < certificate.key_id {
            let from = json!([format!("{:#x}", self.key.0)]);
            let r = net.call(i, "orange_getRotation", from).unwrap();
            let to = quantity(&r["to"]).unwrap();
            let key = public_key(r["key"].as_str().unwrap());
            let message = rotation_message(net.chain, to, &key);
            let point = parse_hex(r["signature"].as_str().unwrap()).unwrap();
            assert!(signed(&self.key.1, &message, &point), "handoff to {to}");
            self.key = (to, key);
            self.rotations += 1;
        }
        assert_eq!(
            (certificate.height, certificate.key_id),
            (height, self.key.0)
        );
        assert!(certificate.verify(net.chain, &self.key.1), "{height}");
        let preimage = bytes("proposal");
        assert_eq!(keccak256(&preimage), certificate.block_hash);
        let anchor = quantity(&proof["anchorHeight"]).unwrap();
        assert!(anchor >= self.anchor);
        self.anchor = anchor;
        self.accepted.push((height, anchor));
        true
    }
}

/// Whether `key` signed `message`, the signature given as Ethereum's
/// precompiles take it: of the two points with its x, one does.
fn signed(key: &orange_bls::PublicKey, message: &[u8], point: &[u8]) -> bool {
    [0x80, 0xA0].iter().any(|flags| {
        let mut x: [u8; 48] = point[16..64].try_into().unwrap();
        x[0] |= flags;
        orange_bls::Signature::from_bytes(&x).is_ok_and(|s| key.verify(message, &s))
    })
}

fn public_key(hex: &str) -> orange_bls::PublicKey {
    let bytes: [u8; 96] = parse_hex(hex).unwrap().try_into().unwrap();
    orange_bls::PublicKey::from_bytes(&bytes).unwrap()
}

/// A light client is told of the chain's progress while the lane is full.
#[test]
#[ignore = "long; run with --ignored --nocapture"]
fn a_light_client_follows_a_full_lane() {
    let dir = Scratch::new("files", "light");
    let net = Net::with_files(&dir, &[], &[], 1 << 30);
    let owners: Vec<_> = (0..4).map(key).collect();
    let probe = key(100);
    net.fund(
        &owners
            .iter()
            .chain([&probe])
            .map(address)
            .collect::<Vec<_>>(),
    );
    let mut uploads = Uploads::request(&net, &owners, 1, 12 << 20, 2);
    wait_for("a threshold key", 120, || {
        net.call(
            0,
            "orange_getFinalityProof",
            json!([format!("{:#x}", net.height(0) - 1)]),
        )
        .is_ok_and(|p| !p.is_null())
    });
    let mut follower = Follower::new(&net);
    let mut lag = Vec::new();
    let (m, first) = during(&net, &probe, STRETCH, |stop| {
        std::thread::scope(|scope| {
            scope.spawn(|| uploads.stream(&net, Pace::Backlog(48), stop));
            let first = net.height(2);
            let mut height = first;
            while !stop.load(Ordering::Relaxed) {
                if follower.step(&net, 2, height) {
                    lag.push((net.height(2) - height) as f64);
                    height += 1;
                } else {
                    std::thread::sleep(Duration::from_millis(20));
                    // One that finalized with its child has none of its own.
                    if net.height(2) > height + 8 {
                        height += 1;
                    }
                }
            }
            first
        })
    });
    m.report(&net, "lane full, a light client following");
    let n = follower.accepted.len();
    println!(
        "   certificates followed: {n} from block {first}, {} rotations, blocks behind the head: {}",
        follower.rotations,
        Sample::new(lag)
    );
    assert!(n as u64 * 10 >= (m.to - first) * 8, "{n}");
}

/// What owners do that is not one file after the other: thousands of one
/// byte, many accounts, chunks twice, out of order and with garbage, an
/// upload left half way, files past the capacity.
#[test]
#[ignore = "long; run with --ignored --nocapture"]
fn uploads_of_every_kind_leave_a_sound_state() {
    let dir = Scratch::new("files", "kinds");
    let net = Net::with_files(&dir, &[], &[], 16 << 20);
    let many: Vec<_> = (300..350).map(key).collect();
    let (probe, twin) = (key(100), key(101));
    let all = many.iter().chain([&probe, &twin]).map(address);
    net.fund(&all.collect::<Vec<_>>());

    // Every size at which something changes, read by the command from every
    // node; an empty file has no id, for the command or the contract.
    let owner = &many[1];
    let edges = [1, CHUNK_LEN - 1, CHUNK_LEN, CHUNK_LEN + 1, (3 << 20) + 5];
    for (i, len) in edges.into_iter().enumerate() {
        let blob = Blob::new(content(700 + i as u64, len));
        let out = net.put(i % 4, owner, &blob, &[]);
        let why = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{len}: {why}");
        net.level(i % 4);
        (0..4).for_each(|i| net.reads_back(i, &blob));
    }
    println!("== read back from 4 nodes: files of {edges:?} bytes");
    let empty = [unique(), num(0u8), [1; 32], num(1u8), num(0u8)];
    let empty = abi("request(bytes32,uint64,bytes32,uint32,bool)", &empty);
    let r = net.run(owner, Some(net.storage), 10_000, 500_000, &empty);
    assert_eq!(r["status"], "0x0");
    let request =
        json!({"from": data(&address(owner)), "to": data(&net.storage), "data": data(&empty)});
    let why = net.call(1, "eth_call", json!([request, "latest"]));
    println!("   an empty one: {}", why.unwrap_err());

    // Six hundred files of one byte or a few, from fifty accounts.
    let mut tiny = Uploads::request(&net, &many, 12, 5, 3);
    let from = net.height(0);
    let (m, sent) = during(&net, &probe, STRETCH, |stop| {
        tiny.stream(&net, Pace::Backlog(2_000), stop)
    });
    let blocks = m.report(&net, "six hundred files of five bytes");
    println!("   sent {sent} in {} blocks", net.height(0) - from);
    assert!(blocks.iter().all(|b| b.puts <= 8));
    assert!(m.waited.iter().all(|w| *w <= 2), "{:?}", m.waited);
    wait_for("the tiny files", 120, || {
        net.hold(0, address(&many[49]), tiny.blobs[599].id).1 != [0; 32]
    });
    tiny.confirm(&net);
    net.level(0);
    for i in 0..4 {
        for blob in &tiny.blobs[i * 100..i * 100 + 20] {
            net.serves(i, blob).unwrap();
        }
    }

    // One file, its chunks shuffled, each sent twice by two accounts through
    // two nodes, and once more as garbage.
    let owner = &many[0];
    let blob = Blob::new(content(4, 20 * CHUNK_LEN + 7));
    net.storage_call(owner, blob.cost(1), &blob.request(1, true));
    let mut hashes = Vec::new();
    for n in 0..blob.chunks() {
        let index = (n * 8 + 5) % blob.chunks();
        let good = blob.put(index);
        let mut bad = good.clone();
        bad[4 + 32 * 5 + 1] ^= 1;
        for (from, node, call) in [(&twin, 1, &bad), (owner, 2, &good), (&many[1], 3, &good)] {
            let raw = net.sign(from, Some(net.storage), 0, 2_750_000, 4, call);
            hashes.push((net.submit(node, &raw).unwrap(), *call == bad));
        }
    }
    let mut refused = 0;
    let mut gas = [0; 2];
    for (hash, bad) in &hashes {
        let r = net.receipt(0, hash);
        refused += u32::from(r["status"] == "0x0");
        assert!(*bad || r["status"] == "0x1", "{r}");
        gas[usize::from(*bad)] += quantity(&r["gasUsed"]).unwrap();
    }
    println!(
        "== twice and garbage: {refused} of {} refused; gas {gas:?}",
        hashes.len()
    );
    let out = net.put(1, owner, &blob, &[]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains(" 0 of them sent now"), "{text}");
    net.level(1);
    (0..4).for_each(|i| net.serves(i, &blob).unwrap());

    // Half a file; the client is killed, and the same command finishes it.
    let blob = Blob::new(content(5, 30 * CHUNK_LEN));
    let (path, secret) = net.put_files(owner, &blob);
    let storage = data(&net.storage);
    let mut client = Command::new(orange_bin())
        .args(["file", "put", "--file", &path, "--key-file", &secret])
        .args(["--storage", &storage, "--rpc", net.rpc(0), "--window", "6"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let held = || {
        let (_, received, _) = net.hold(0, address(owner), blob.id);
        received.iter().map(|b| b.count_ones()).sum::<u32>()
    };
    wait_for("a third of it", 60, || held() >= 10);
    client.kill().unwrap();
    client.wait().unwrap();
    let left = held();
    let out = net.put(3, owner, &blob, &[]);
    let text = String::from_utf8(out.stdout).unwrap();
    println!("== the client killed at {left} of 30 chunks, and again:\n{text}");
    assert!(out.status.success());
    net.level(3);
    (0..4).for_each(|i| net.serves(i, &blob).unwrap());

    // The capacity: what does not fit is refused before anything is paid,
    // and what is removed makes room at once.
    let (used, most) = net.capacity(0);
    let more = Blob::new(content(6, usize::try_from(most - used).unwrap() + 1));
    let out = net.put(0, owner, &more, &[]);
    let why = String::from_utf8(out.stderr).unwrap();
    println!(
        "== {used} of {most} bytes used, {} more: {why}",
        more.bytes.len()
    );
    assert!(why.contains("no room"), "{why}");
    net.storage_call(owner, 0, &abi("remove(bytes32)", &[blob.id]));
    assert!(net.put(0, owner, &more, &[]).status.success());
    net.level(0);
    (0..4).for_each(|i| net.serves(i, &more).unwrap());
    assert!(net.serves(1, &blob).unwrap_err().contains("nobody stores"));
}

/// Months pass, by the nodes' clocks: a file with a budget outlives its
/// first period with nobody online, one without ends to the second and is
/// cleaned up, an upload left half way makes room after a day, all while
/// other uploads fill the lane.
#[test]
#[ignore = "long; run with --ignored --nocapture"]
fn rent_runs_out_and_files_go_while_the_lane_is_full() {
    const DAY: u64 = 86_400;
    let dir = Scratch::new("files", "rent");
    let net = Net::with_files(&dir, &[], &[], 1 << 30);
    let owners: Vec<_> = (0..4).map(key).collect();
    let (keeper, short, gone, anyone) = (key(20), key(21), key(22), key(23));
    let all = owners.iter().chain([&keeper, &short, &gone, &anyone]);
    net.fund(&all.map(address).collect::<Vec<_>>());
    let kept = Blob::new(content(31, 3 * CHUNK_LEN + 9));
    let paid = Blob::new(content(32, 200 * CHUNK_LEN));
    let half = Blob::new(content(33, 40 * CHUNK_LEN));
    let put = |owner, blob, more: &[&str]| {
        let out = net.put(0, owner, blob, more);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    put(&keeper, &kept, &["--auto-renew"]);
    put(&short, &paid, &[]);
    // A budget for one period and a half.
    let budget = (kept.cost(1) - 1_040) * 3 / 2;
    let fund = abi("fund(bytes32,address)", &[unique(), addr(address(&keeper))]);
    net.storage_call(&anyone, budget, &fund);
    net.storage_call(&gone, half.cost(1), &half.request(1, false));
    for index in 0..20 {
        let raw = net.sign(&gone, Some(net.storage), 0, 2_750_000, 4, &half.put(index));
        net.submit(1, &raw).unwrap();
    }
    wait_for("half of it", 60, || {
        net.hold(0, address(&gone), half.id).1[29..] == [0x0F, 0xFF, 0xFF]
    });
    let release = |owner: &_, id| abi("release(address,bytes32)", &[addr(address(owner)), id]);
    let ends = |owner: &_, id| u64::try_from(net.hold(0, address(owner), id).2).unwrap();
    let (kept_ends, paid_ends) = (ends(&keeper, kept.id), ends(&short, paid.id));
    println!(
        "== ends foretold: {} and {} days from now",
        (kept_ends - net.now()) / DAY,
        (paid_ends - net.now()) / DAY
    );
    assert_eq!((kept_ends - net.now()) / DAY, 74);

    let stop = AtomicBool::new(false);
    let mut round = 0;
    // Under a full lane from here on: `work` runs beside it. The files are
    // new ones each time: a day to upload them has passed, and the pools
    // were lost with the restart.
    let mut under_load = |what: &str, work: &mut dyn FnMut()| {
        stop.store(false, Ordering::Relaxed);
        round += 1;
        net.recount();
        let mut uploads = Uploads::request(&net, &owners, 1, 16 << 20, 700 + round);
        std::thread::scope(|scope| {
            let up = scope.spawn(|| uploads.stream(&net, Pace::Backlog(48), &stop));
            let from = net.height(0);
            net.wait_height(from + 4);
            work();
            net.wait_height(net.height(0) + 2);
            stop.store(true, Ordering::Relaxed);
            let sent = up.join().unwrap();
            let run = blocks(&net, 0, from + 2, net.height(0));
            let full = run.iter().filter(|b| b.puts == 4).count();
            println!(
                "== {what}: {sent} uploads sent, {full} of {} blocks full",
                run.len()
            );
            assert!(2 * full > run.len());
        });
    };

    let too_soon = net.run(
        &anyone,
        Some(net.storage),
        0,
        3_000_000,
        &release(&gone, half.id),
    );
    assert_eq!(too_soon["status"], "0x0");
    net.restart_ahead(DAY + 3_600);
    // A day later the space of the upload left half way comes back.
    under_load("25 hours on", &mut || {
        let used = net.capacity(0).0;
        let r = net.storage_call(&anyone, 0, &release(&gone, half.id));
        println!(
            "   release of 20 chunks of 40: {} gas",
            quantity(&r["gasUsed"]).unwrap()
        );
        assert_eq!(net.capacity(0).0, used - half.bytes.len() as u128);
        assert!(net.serves(0, &half).unwrap_err().contains("nobody stores"));
        (0..4).for_each(|i| net.serves(i, &paid).unwrap());
    });

    // Three days before its end: the warning, once.
    net.restart_ahead(27 * DAY);
    under_load("27 days on", &mut || {
        let warn = abi("warn(address,bytes32)", &[addr(address(&short)), paid.id]);
        let r = net.storage_call(&anyone, 0, &warn);
        assert_eq!(r["logs"].as_array().unwrap().len(), 1);
        let r = net.storage_call(&anyone, 0, &warn);
        assert_eq!(r["logs"].as_array().unwrap().len(), 0);
        assert_eq!(net.hold(0, address(&short), paid.id).0, 2);
    });

    // Past the first period: the budget has kept one, the other has ended,
    // is read all the same, and comes back when somebody pays.
    net.restart_ahead(32 * DAY);
    under_load("32 days on", &mut || {
        assert_eq!(net.hold(0, address(&keeper), kept.id).0, 2);
        assert_eq!(ends(&keeper, kept.id), kept_ends);
        assert_eq!(net.hold(0, address(&short), paid.id).0, 3);
        (0..4).for_each(|i| net.serves(i, &paid).unwrap());
        (0..4).for_each(|i| net.serves(i, &kept).unwrap());
        let rent = paid.cost(1) - 1_000 - 10 * 200;
        let renew = abi(
            "renew(bytes32,address,bytes32,uint32)",
            &[unique(), addr(address(&short)), paid.id, num(1u8)],
        );
        net.storage_call(&anyone, rent, &renew);
        assert_eq!(net.hold(0, address(&short), paid.id).0, 2);
        assert_eq!(ends(&short, paid.id), paid_ends + 30 * DAY);
    });

    // Past its second end and the week of grace, anybody clears it away.
    net.restart_ahead(68 * DAY);
    under_load("68 days on", &mut || {
        let used = net.capacity(0).0;
        let r = net.storage_call(&anyone, 0, &release(&short, paid.id));
        println!(
            "   release of 200 chunks: {} gas",
            quantity(&r["gasUsed"]).unwrap()
        );
        assert_eq!(net.capacity(0).0, used - paid.bytes.len() as u128);
        net.level(0);
        (0..4).for_each(|i| assert!(net.serves(i, &paid).is_err()));
        (0..4).for_each(|i| net.serves(i, &kept).unwrap());
    });
    net.restart_ahead(76 * DAY);
    under_load("76 days on", &mut || {
        assert_eq!(net.hold(0, address(&keeper), kept.id).0, 3);
        assert_eq!(ends(&keeper, kept.id), kept_ends);
        (0..4).for_each(|i| net.serves(i, &kept).unwrap());
    });
}

/// Starts `orange file put` through node `i` and does not wait for it.
fn client(net: &Net, i: usize, owner: &SigningKey, blob: &Blob) -> Child {
    let (path, secret) = net.put_files(owner, blob);
    let storage = data(&net.storage);
    Command::new(orange_bin())
        .args(["file", "put", "--file", &path, "--key-file", &secret])
        .args(["--storage", &storage, "--rpc", net.rpc(i), "--window", "16"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Validators are killed and come back, governance narrows the lane, removes
/// it and sets it again, a node joins by state sync: all while clients
/// upload, whose files every node serves in the end, the new one too.
#[test]
#[ignore = "long; run with --ignored --nocapture"]
fn uploads_outlive_crashes_governance_and_a_join() {
    const FILES: u64 = 8;
    let dir = Scratch::new("files", "faults");
    let net = Net::with_files(&dir, &[], &["--serve-snapshots"], 1 << 30);
    let owners: Vec<_> = (0..8).map(key).collect();
    net.fund(&owners.iter().map(address).collect::<Vec<_>>());
    let blobs: Vec<Blob> = (0..FILES)
        .map(|n| Blob::new(content(40 + n, 6 << 20)))
        .collect();
    let done = AtomicBool::new(false);
    let from = net.height(0);
    std::thread::scope(|scope| {
        // Each client starts at a node of its own and, when that goes, is
        // run again at the next one, as its user would.
        let clients: Vec<_> = blobs
            .iter()
            .enumerate()
            .map(|(n, blob)| {
                let (net, owner) = (&net, &owners[n]);
                scope.spawn(move || {
                    let mut again = 0;
                    loop {
                        let out = client(net, (n + again) % 4, owner, blob)
                            .wait_with_output()
                            .unwrap();
                        if out.status.success() {
                            return again;
                        }
                        println!(
                            "   client {n}: {}",
                            String::from_utf8_lossy(&out.stderr).trim()
                        );
                        again += 1;
                        assert!(again < 30);
                        std::thread::sleep(Duration::from_millis(500));
                    }
                })
            })
            .collect();
        let pace = scope.spawn(|| {
            let (mut last, mut worst) = ((0, Instant::now()), Duration::ZERO);
            while !done.load(Ordering::Relaxed) {
                let height = (0..4).map(|i| net.height(i)).max().unwrap();
                if height > last.0 {
                    worst = worst.max(last.1.elapsed());
                    last = (height, Instant::now());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            worst
        });
        net.wait_height(from + 10);
        // Every validator in turn: each leads every fourth view.
        for i in [3, 2, 1, 0] {
            net.kill(i);
            let others = (i + 1) % 4;
            let at = net.height(others);
            std::thread::sleep(Duration::from_secs(5));
            println!(
                "== node {i} killed at {at}: {} blocks in 5 s without it",
                net.height(others) - at
            );
            net.start(i);
            let back = Instant::now();
            wait_for("it to catch up", 120, || {
                net.height(i) + 1 >= net.height(others) && net.height(i) > at
            });
            println!("   caught up after {:.1} s", back.elapsed().as_secs_f64());
        }
        for lane in [
            ["131072", "2750000", "1", "1024"],
            ["278528", "11000000", "8", "2048"],
            LANE,
        ] {
            net.set_lane(&lane);
            let at = net.height(0);
            net.wait_height(at + 8);
            let most = blocks(&net, 0, at + 2, at + 8).iter().map(|b| b.puts).max();
            println!(
                "== lane of {} bytes from {at}: at most {} uploads a block",
                lane[0],
                most.unwrap()
            );
        }
        net.govern(&["set-bulk-lane", "none"]);
        let at = net.height(0);
        net.wait_height(at + 8);
        let most = blocks(&net, 0, at + 2, at + 8).iter().map(|b| b.puts).max();
        println!(
            "== lane removed at {at}: at most {} uploads a block",
            most.unwrap()
        );
        net.set_lane(&LANE);
        for (n, c) in clients.into_iter().enumerate() {
            println!("   client {n} was run again {} times", c.join().unwrap());
        }
        done.store(true, Ordering::Relaxed);
        println!(
            "== the longest time without a block: {:?}",
            pace.join().unwrap()
        );
    });
    net.level(0);
    let start = Instant::now();
    for i in 0..4 {
        for blob in &blobs {
            net.serves(i, blob).unwrap();
        }
    }
    println!(
        "== 4 nodes served {FILES} files of 6 MiB in {:?}",
        start.elapsed()
    );

    // A node of nothing but the genesis, while four files more go up.
    let more: Vec<Blob> = (0..4)
        .map(|n| Blob::new(content(60 + n, 6 << 20)))
        .collect();
    let going: Vec<Child> = more
        .iter()
        .enumerate()
        .map(|(n, blob)| client(&net, n, &owners[n], blob))
        .collect();
    let joined = net.join();
    let start = Instant::now();
    wait_for("the new node", 300, || {
        client_height(&joined.rpc) + 1 >= net.height(0)
    });
    println!(
        "== a new node caught up after {:?}, at {}",
        start.elapsed(),
        client_height(&joined.rpc)
    );
    for child in going {
        assert!(child.wait_with_output().unwrap().status.success());
    }
    let head = net.height(0);
    wait_for("the new node", 60, || client_height(&joined.rpc) >= head);
    for blob in blobs.iter().chain(&more) {
        let read = fetch(&joined.rpc, net.storage, &blob.id).unwrap();
        assert!(read == blob.bytes);
    }
    // A new kernel, voted in by governance: files stay, and more are taken.
    let secret = net.devnet.governance_key();
    let upgraded = ok(&[
        "upgrade",
        "--rpc",
        net.rpc(0),
        "--key-file",
        secret.to_str().unwrap(),
        "--kernel",
        &format!("{FIXTURES}kernel_v2.elf"),
    ]);
    println!("== {}", upgraded.trim().lines().last().unwrap());
    wait_for("the new kernel", 120, || {
        (0..4).all(|i| net.status(i).is_some_and(|s| s.kernel_version == 2))
    });
    let after = Blob::new(content(65, 3 << 20));
    assert!(net.put(1, &owners[5], &after, &[]).status.success());
    net.level(1);
    for i in 0..4 {
        for blob in [&blobs[0], &more[3], &after] {
            net.serves(i, blob).unwrap();
        }
    }
    let log = std::fs::read_to_string(net.dir.join("joined/log")).unwrap();
    println!(
        "   {}",
        log.lines()
            .find(|l| l.contains("fetched from peers"))
            .unwrap()
    );
    let rpcs: Vec<&str> = (0..4).map(|i| net.rpc(i)).collect();
    println!(
        "   {}",
        ok(&[
            "devnet",
            "wait",
            "--rpc",
            &rpcs.join(","),
            "--no-equivocations"
        ])
    );
    println!("   disk of node 0: {:?}", disk(&net.devnet.node_dir(0)));
    println!("   memory of the nodes MiB {:?}", net.memory());
}

fn client_height(rpc: &str) -> u64 {
    orange_cli::client::status(rpc).map_or(0, |s| s.head)
}

/// What a stored MiB costs on disk, right away, once the uploads' bodies are
/// cut, and once the history has let go of them; what is given back.
#[test]
#[ignore = "a measurement of twenty minutes; run with --ignored --nocapture"]
fn the_disk_a_file_takes_and_gives_back() {
    const MIB: u64 = 32;
    let dir = Scratch::new("files", "disk");
    let net = Net::with_files(&dir, &["--slot-ms", "100"], &[], 1 << 30);
    let owner = key(0);
    net.fund(&[address(&owner)]);
    let start = Instant::now();
    let show = |what: &str| {
        let at = net.height(0);
        let all = disk(&net.devnet.node_dir(0));
        let mib = |name: &str| {
            all.get(name)
                .map_or(0.0, |b| *b as f64 / f64::from(1 << 20))
        };
        println!(
            "== {what}: block {at}, {:.0} s: chain {:.1} MiB, driver {:.1} MiB, memory {:?}",
            start.elapsed().as_secs_f64(),
            mib("chain.redb"),
            mib("persist.log"),
            net.memory()
        );
    };
    let later = |blocks: u64| net.wait_height(net.height(0) + blocks);
    let store = |seed: u64| {
        let blobs: Vec<Blob> = (0..MIB / 16)
            .map(|n| Blob::new(content(seed + n, 16 << 20)))
            .collect();
        for blob in &blobs {
            let out = net.put(0, &owner, blob, &[]);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        blobs
    };
    later(1_100);
    show("no files");
    let first = store(70);
    show("32 MiB stored");
    let (mut last_put, mut at) = (Value::Null, net.height(0));
    while last_put.is_null() {
        let block = net
            .call(0, "eth_getBlockByNumber", json!([format!("{at:#x}"), true]))
            .unwrap();
        let txs = block["transactions"].as_array().unwrap();
        let of = |t: &&Value| t["input"].as_str().unwrap().starts_with(PUT);
        last_put = txs
            .iter()
            .rfind(of)
            .map_or(Value::Null, |t| t["hash"].clone());
        at -= 1;
    }
    let put_at = at + 1;
    net.wait_height(put_at + 1_000);
    show("just before the last cut");
    let whole = net
        .call(1, "eth_getTransactionByHash", json!([last_put]))
        .unwrap();
    assert!(whole["inputPruned"].is_null() && whole["input"].as_str().unwrap().len() > 131_072);
    net.wait_height(put_at + 1_030);
    let cut = net
        .call(1, "eth_getTransactionByHash", json!([last_put]))
        .unwrap();
    assert_eq!(
        (&cut["inputPruned"], &cut["input"]),
        (&json!(true), &json!(PUT))
    );
    show("bodies cut from the state");
    (0..4).for_each(|i| first.iter().for_each(|b| net.serves(i, b).unwrap()));
    net.wait_height(put_at + 2_200);
    show("bodies gone from the history");
    let second = store(80);
    show("32 MiB more stored");
    net.stop(0);
    net.start(0);
    wait_for("node 0", 120, || net.height(0) > 0);
    later(4);
    show("node 0 started again");
    later(2_200);
    show("the second bodies gone too");
    for blob in first.iter().chain(&second) {
        net.storage_call(&owner, 0, &abi("remove(bytes32)", &[blob.id]));
    }
    later(1_200);
    show("every file removed");
    net.stop(0);
    net.start(0);
    wait_for("node 0", 120, || net.height(0) > 0);
    later(4);
    show("node 0 started again");
}

/// The disk of one validator, an image of its own, runs full under uploads:
/// the others go on, and with more room it comes back and serves every file.
#[test]
#[cfg(target_os = "macos")]
#[ignore = "mounts a disk image; run with --ignored --nocapture"]
fn a_validator_whose_disk_is_full_comes_back() {
    let dir = Scratch::new("files", "full");
    let image = Scratch::new("files", "full.sparseimage");
    let hdiutil = |args: &[&str]| {
        let out = Command::new("hdiutil").args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    // It mounts under /Volumes, where macOS lets any user put one, and the
    // node's directory is a link to it.
    let image_path = image.to_str().unwrap();
    let volume = format!("orange-files-{}", std::process::id());
    let volume_path = std::path::Path::new("/Volumes").join(&volume);
    hdiutil(&[
        "create", "-size", "120m", "-fs", "HFS+J", "-type", "SPARSE", "-volname", &volume,
        image_path,
    ]);
    let attach = || {
        hdiutil(&["attach", image_path, "-nobrowse"]);
        Mounted(volume_path.clone())
    };
    let mut net = Net::init(&dir, &[], &[]);
    let home = net.devnet.node_dir(3);
    let mounted = attach();
    std::fs::copy(home.join("key"), volume_path.join("key")).unwrap();
    std::fs::remove_dir_all(&home).unwrap();
    std::os::unix::fs::symlink(&volume_path, &home).unwrap();
    net.start_all();
    net.wait_height(1);
    net.install_files(1 << 30);
    net.set_lane(&LANE);
    let owners: Vec<_> = (0..2).map(key).collect();
    net.fund(&owners.iter().map(address).collect::<Vec<_>>());
    let blobs: Vec<Blob> = (0..10)
        .map(|n| Blob::new(content(90 + n, 6 << 20)))
        .collect();
    let gone = |net: &Net| {
        let mut nodes = net.nodes.lock().unwrap();
        nodes[3]
            .as_mut()
            .is_none_or(|c| c.try_wait().unwrap().is_some())
    };
    for (n, blob) in blobs.iter().enumerate() {
        let out = net.put(n % 3, &owners[n % 2], blob, &[]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let up = net.status(3);
        println!(
            "   file {n}: node 0 at {}, node 3 {} at {:?}, alert {:?}",
            net.height(0),
            if gone(&net) { "gone" } else { "running" },
            up.as_ref().map(|s| s.head),
            up.map(|s| s.sync_alert),
        );
    }
    let log = net.log(3);
    let mut said: Vec<&str> = log.lines().filter(|l| !l.starts_with("block ")).collect();
    println!(
        "== node 3 said {} lines besides its blocks, the last:",
        said.len()
    );
    said.dedup();
    said.iter().rev().take(6).for_each(|l| println!("   {l}"));
    let stuck = net.height(3);
    assert!(net.height(0) > stuck);
    // It says so where an operator looks, and its log is no flood.
    let alert = net.status(3).unwrap().write_alert.unwrap();
    println!("   alert: {alert}");
    let doctor = orange(&["doctor", "--rpc", net.rpc(3)]);
    let why = String::from_utf8_lossy(&doctor.stderr).into_owned();
    assert!(!doctor.status.success());
    assert!(
        why.contains(&format!("the node cannot write: {alert}")),
        "{why}"
    );
    assert!(why.contains(" MiB free on the disk"), "{why}");
    let errors = log.matches("node error: ").count();
    assert!((1..60).contains(&errors), "{errors}");
    net.kill(3);
    println!("== started again without more room");
    net.start(3);
    std::thread::sleep(Duration::from_secs(8));
    println!(
        "   {} at {}",
        if gone(&net) { "gone" } else { "running" },
        net.height(3)
    );
    net.log(3)
        .lines()
        .rev()
        .take(4)
        .for_each(|l| println!("   {l}"));
    net.kill(3);
    drop(mounted);
    hdiutil(&["resize", "-size", "1g", image_path]);
    let mounted = attach();
    net.start(3);
    let back = Instant::now();
    wait_for("node 3", 300, || net.height(3) + 1 >= net.height(0));
    println!("== with more room it caught up in {:?}", back.elapsed());
    assert_eq!(net.status(3).unwrap().write_alert, None);
    net.level(0);
    for blob in &blobs {
        net.serves(3, blob).unwrap();
    }
    let rpcs: Vec<&str> = (0..4).map(|i| net.rpc(i)).collect();
    ok(&[
        "devnet",
        "wait",
        "--rpc",
        &rpcs.join(","),
        "--no-equivocations",
    ]);
    drop(net);
    drop(mounted);
}

/// A mounted image, detached when dropped.
#[cfg(target_os = "macos")]
struct Mounted(std::path::PathBuf);

#[cfg(target_os = "macos")]
impl Drop for Mounted {
    fn drop(&mut self) {
        let _ = Command::new("hdiutil")
            .args(["detach", "-force"])
            .arg(&self.0)
            .output();
    }
}

/// One validator with the lane full for more blocks than its driver keeps:
/// its memory, its disk, and the longest it stops for anything.
#[test]
#[ignore = "a measurement of ten minutes; run with --ignored --nocapture"]
fn a_lane_full_for_longer_than_anything_is_kept() {
    let dir = Scratch::new("files", "steady");
    let init = ["--validators", "1", "--slot-ms", "100"];
    let net = Net::with_files(&dir, &init, &[], 1 << 30);
    let owners: Vec<_> = (0..8).map(key).collect();
    net.fund(&owners.iter().map(address).collect::<Vec<_>>());
    let from = net.height(0);
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            // Files are requested as they come: 640 MiB in all.
            for round in 0..5 {
                let mut uploads = Uploads::request(&net, &owners, 1, 16 << 20, 100 + round);
                uploads.stream(&net, Pace::Backlog(64), &stop);
            }
            stop.store(true, Ordering::Relaxed);
        });
        let (mut last, mut seen, mut worst) = (Instant::now(), from, vec![]);
        let mut shown = from;
        while !stop.load(Ordering::Relaxed) {
            let height = net.height(0);
            if height > seen {
                worst.push((last.elapsed().as_secs_f64() * 1e3, height));
                (last, seen) = (Instant::now(), height);
            }
            if seen >= shown + 200 {
                worst.sort_by(|a, b| b.0.total_cmp(&a.0));
                let all = disk(&net.devnet.node_dir(0));
                let mib = |name: &str| all.get(name).map_or(0, |b| b >> 20);
                println!(
                    "== block {seen}: chain {} MiB, driver {} MiB, memory {:?} MiB; since {shown} the longest gaps, ms: {:.0?}; load {}",
                    mib("chain.redb"),
                    mib("persist.log"),
                    net.memory(),
                    &worst[..3],
                    load(),
                );
                (shown, worst) = (seen, vec![]);
            }
            std::thread::sleep(Duration::from_millis(3));
        }
    });
}
