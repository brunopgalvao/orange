//! `orange doctor` against in-process nodes serving JSON-RPC, and against
//! servers that answer badly.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use orange_cli::doctor::{get, parse_status};
use orange_cli::{dev_key, load_kernel, parse_genesis, run};

const KERNEL: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../orange-node/tests/fixtures/kernel.elf"
);

const GENESIS: &str = r#"{"chainId": 1337, "slotMs": 60, "maxTxs": 4, "alloc": {}}"#;

/// Gas that lets the driver start (80 173) but not produce a block (276 500) with
/// this genesis, which has no genesis time, and the pinned kernel fixture, bisected
/// on 2026-10-24 in a debug host build; `dev.rs` pins the same budget against its
/// own genesis (80 228 and 276 548). It was 80 000 until the driver start passed it
/// on 2026-10-24.
const STARVED_GAS: i64 = 100_000;

/// Limits a healthy node meets even on an instrumented build under heavy load.
const TOLERANT: [&str; 4] = ["--max-call-ms", "600000", "--max-head-age", "600"];

/// A dev node serving JSON-RPC on its own thread until dropped.
struct Served {
    addr: String,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for Served {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}

fn serve(kernel_gas: i64) -> Served {
    let (tx, rx) = std::sync::mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let stopping = Arc::clone(&stop);
    let thread = std::thread::spawn(move || {
        let epoch = 1_000_000;
        let start = Instant::now();
        let mut node = orange_node::Node::open(
            &load_kernel(KERNEL).unwrap(),
            &parse_genesis(GENESIS).unwrap(),
            orange_node::NodeConfig {
                now_ms: epoch,
                key: Some(dev_key()),
                kernel_gas,
                ..orange_node::NodeConfig::default()
            },
        )
        .unwrap();
        node.start(None).unwrap();
        let mut rpc = orange_rpc::Rpc::new(node);
        rpc.set_background(Box::new(move |node| {
            let now = epoch + u64::try_from(start.elapsed().as_millis()).unwrap();
            // A starved kernel fails its slots; the faults are what the doctor reports.
            let _ = node.tick(now);
        }));
        let listener = orange_rpc::http::bind("127.0.0.1:0").unwrap();
        tx.send(listener.local_addr().unwrap().to_string()).unwrap();
        orange_rpc::http::serve(listener, &mut rpc, |_| !stopping.load(Ordering::SeqCst));
    });
    Served {
        addr: rx.recv().unwrap(),
        stop,
        thread: Some(thread),
    }
}

fn doctor(addr: &str, extra: &[&str]) -> Result<String, String> {
    let mut args = vec!["orange".to_owned(), "doctor".to_owned(), "--rpc".to_owned()];
    args.push(format!("http://{addr}/"));
    args.extend(extra.iter().map(|a| (*a).to_owned()));
    orange_cli::doctor::run(&args)
}

/// Waits until the node's status satisfies `ready`; fails the test at the deadline.
fn wait_for(addr: &str, ready: impl Fn(&orange_metrics::Status) -> bool) {
    // Generous: an instrumented build under a heavily loaded machine is slow.
    let deadline = Instant::now() + Duration::from_mins(2);
    loop {
        let status = parse_status(&get(addr, "/status").unwrap()).unwrap();
        if ready(&status) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "node never got ready: {status:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_producing_node_is_healthy_until_the_limits_say_otherwise() {
    let node = serve(orange_node::node::KERNEL_GAS);
    wait_for(&node.addr, |s| s.head >= 2);
    let report = doctor(&node.addr, &TOLERANT).unwrap();
    assert!(
        report.starts_with("orange 0.0.1: chain 1337, head "),
        "{report}"
    );
    assert!(report.contains("no p2p"), "{report}");
    assert!(report.ends_with("\nhealthy"), "{report}");
    // Every limit can be set; these are generous enough to stay healthy.
    let report = doctor(
        &node.addr,
        &[
            "--max-head-age",
            "600",
            "--max-finality-lag",
            "100",
            "--min-peers",
            "0",
            "--max-mempool",
            "10",
            "--max-call-ms",
            "60000",
        ],
    )
    .unwrap();
    assert!(report.ends_with("\nhealthy"), "{report}");
    // A head age limit of zero cannot be met.
    let report = doctor(&node.addr, &["--max-head-age", "0"]).unwrap_err();
    assert!(report.contains("\nunhealthy:\n  - head "), "{report}");
    assert!(report.contains("has not advanced for"), "{report}");
    assert_eq!(
        doctor(&node.addr, &["--max-mempool", "x"]).unwrap_err(),
        "--max-mempool must be a number"
    );
    // Through the command line: the verdict is printed and sets the exit status.
    let args = |extra: &[&str]| {
        let mut list: Vec<String> = ["orange", "doctor", "--rpc", node.addr.as_str()]
            .iter()
            .map(|a| (*a).to_owned())
            .collect();
        list.extend(extra.iter().map(|a| (*a).to_owned()));
        list
    };
    run(&args(&TOLERANT)).unwrap();
    assert!(run(&args(&["--max-head-age", "0"])).is_err());
    let out = Command::new(env!("CARGO_BIN_EXE_orange"))
        .args(&args(&TOLERANT)[1..])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).ends_with("healthy\n"));
    let out = Command::new(env!("CARGO_BIN_EXE_orange"))
        .args(&args(&["--max-head-age", "0"])[1..])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("unhealthy:"));
}

#[test]
fn a_faulting_kernel_is_unhealthy() {
    let node = serve(STARVED_GAS);
    // Wait for the first slot to fault: the status stays answerable, the head stays at zero.
    let deadline = Instant::now() + Duration::from_mins(2);
    let report = loop {
        let report = doctor(&node.addr, &[]).unwrap_err();
        if report.contains("faulted") {
            break report;
        }
        assert!(Instant::now() < deadline, "no fault reported: {report}");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(report.contains("kernel_driver_step faulted"), "{report}");
    assert!(
        report.contains("(out_of_gas) since the node started"),
        "{report}"
    );
    assert!(report.contains("head 0 ("), "{report}");
}

/// A server that answers each connection with the next canned response.
fn canned(responses: &[&'static str]) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let responses = responses.to_vec();
    let thread = std::thread::spawn(move || {
        for response in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap() > 2 {
                line.clear();
            }
            stream.write_all(response.as_bytes()).unwrap();
        }
    });
    (addr, thread)
}

const STATUS: &str = "HTTP/1.1 200 OK\r\n\r\n{\"version\":\"0.0.1\",\"chainId\":1,\"head\":1,\"headAgeSeconds\":0.5,\"finalized\":1,\"p2p\":true,\"peers\":2,\"mempool\":0,\"uptimeSeconds\":3}";

#[test]
fn bad_answers_are_reported() {
    let unreachable = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    assert!(
        get(&unreachable, "/status")
            .unwrap_err()
            .starts_with(&format!("{unreachable}: "))
    );
    assert_eq!(
        get("nope", "/status").unwrap_err(),
        "nope: not a host:port address"
    );
    let (addr, server) = canned(&[
        "garbage",
        "HTTP/1.1 404 Not Found\r\n\r\nno such page",
        "HTTP/1.1 200 OK\r\n\r\nnot json",
        "HTTP/1.1 200 OK\r\n\r\n{\"head\":1}",
        STATUS,
        "HTTP/1.1 200 OK\r\n\r\nx{",
        STATUS,
        "HTTP/1.1 200 OK\r\n\r\nethereum_peer_count 2\n",
    ]);
    assert_eq!(
        doctor(&addr, &[]).unwrap_err(),
        format!("{addr}/status: malformed HTTP response")
    );
    assert_eq!(
        doctor(&addr, &[]).unwrap_err(),
        format!("{addr}/status: HTTP/1.1 404 Not Found: no such page")
    );
    assert_eq!(
        doctor(&addr, &[]).unwrap_err(),
        "status: not a JSON document"
    );
    assert_eq!(
        doctor(&addr, &[]).unwrap_err(),
        "status: a field is missing or has the wrong type"
    );
    assert_eq!(
        doctor(&addr, &[]).unwrap_err(),
        format!("{addr}/metrics: line 1: expected label=\"value\"")
    );
    let report = doctor(&addr, &[]).unwrap();
    assert!(report.contains("2 peers"), "{report}");
    server.join().unwrap();
}

#[test]
fn the_status_carries_upgrade_alerts() {
    let body = STATUS.split_once("\r\n\r\n").unwrap().1;
    let with = |extra: &str| parse_status(&format!("{},{extra}}}", &body[..body.len() - 1]));
    // A node of an earlier release sends neither field: nothing to report.
    let plain = parse_status(body).unwrap();
    assert_eq!((plain.upgrade_alert, plain.missing_gates), (None, 0));
    assert_eq!(plain.chain_name, "");
    assert_eq!(
        with("\"chainName\":\"tangerine\"").unwrap().chain_name,
        "tangerine"
    );
    let clear = with("\"upgradeAlert\":null,\"missingGates\":[]").unwrap();
    assert_eq!((clear.upgrade_alert, clear.missing_gates), (None, 0));
    let blocked = with("\"upgradeAlert\":\"cannot load\",\"missingGates\":[0,2,63]").unwrap();
    assert_eq!(blocked.upgrade_alert.as_deref(), Some("cannot load"));
    assert_eq!(blocked.missing_gates, 0b101 | 1 << 63);
    let problems = orange_metrics::assess(&blocked, &[], &orange_metrics::Limits::default());
    assert_eq!(
        problems,
        vec![
            "the pending kernel upgrade cannot be enacted: cannot load",
            "the chain locked in feature gates this release does not support: 0, 2, 63",
        ]
    );
    // A node further behind than its peers keep blocks says why, and the
    // doctor names the remedy (spec 22 §8.1).
    assert_eq!(plain.sync_alert, None);
    assert_eq!(with("\"syncAlert\":null").unwrap().sync_alert, None);
    let behind = with("\"syncAlert\":\"block 1 is no longer kept by its peers (one has finalized 2000): this node is further behind than its peers keep blocks; restart it over an empty data directory with --sync-from-peers or --snapshot\"").unwrap();
    let problems = orange_metrics::assess(&behind, &[], &orange_metrics::Limits::default());
    assert_eq!(problems.len(), 1);
    assert!(
        problems[0].starts_with("the node cannot catch up from its peers' blocks: block 1")
            && problems[0].ends_with("--sync-from-peers or --snapshot"),
        "{problems:?}"
    );
    // One that cannot write says what ends it; a disk that fills is told of
    // before it is full.
    assert_eq!((plain.write_alert, plain.disk_free), (None, None));
    let clear = with("\"writeAlert\":null,\"diskFreeBytes\":null").unwrap();
    assert_eq!((clear.write_alert, clear.disk_free), (None, None));
    let full = with("\"writeAlert\":\"driver store: full\",\"diskFreeBytes\":1048576").unwrap();
    let problems = orange_metrics::assess(&full, &[], &orange_metrics::Limits::default());
    assert_eq!(problems[0], "the node cannot write: driver store: full");
    assert!(
        problems[1].starts_with("1 MiB free on the disk"),
        "{problems:?}"
    );
    for bad in [
        "\"writeAlert\":5",
        "\"diskFreeBytes\":\"x\"",
        "\"syncAlert\":5",
        "\"upgradeAlert\":5",
        "\"chainName\":5",
        "\"missingGates\":3",
        "\"missingGates\":[64]",
        "\"missingGates\":[\"0\"]",
    ] {
        assert!(with(bad).is_err(), "{bad}");
    }
}

/// A node process, stopped also when its test fails.
#[cfg(unix)]
struct Process(std::process::Child);

#[cfg(unix)]
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A node whose data directory takes no writes for a while: the doctor says
/// so and how it ends, the log says it once, not with every try, and all of
/// it is over when the directory takes writes again.
#[cfg(unix)]
#[test]
fn a_node_that_cannot_write_says_so_until_it_can() {
    use std::os::unix::fs::PermissionsExt;
    let dir = orange_scratch::Scratch::dir("doctor", "refused");
    let (data, log) = (dir.join("data"), dir.join("log"));
    std::fs::write(dir.join("genesis.json"), GENESIS).unwrap();
    let node = Command::new(env!("CARGO_BIN_EXE_orange"))
        .args(["dev", "--kernel", KERNEL, "--rpc", "127.0.0.1:0"])
        .arg("--genesis")
        .arg(dir.join("genesis.json"))
        .arg("--data-dir")
        .arg(&data)
        .stderr(std::fs::File::create(&log).unwrap())
        .spawn()
        .unwrap();
    let _node = Process(node);
    let said = || std::fs::read_to_string(&log).unwrap();
    let deadline = Instant::now() + Duration::from_mins(2);
    let wait = |what: &str, done: &dyn Fn() -> bool| {
        while !done() {
            assert!(Instant::now() < deadline, "{what}: {}", said());
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    wait("a block", &|| said().contains("\nblock 1 "));
    let line = said();
    let addr = line.split("JSON-RPC on http://").nth(1).unwrap();
    let addr = addr.lines().next().unwrap().to_owned();
    let refusals = || {
        let metrics = orange_metrics::parse(&get(&addr, "/metrics").unwrap()).unwrap();
        let of = |name: &str| metrics.iter().find(|s| s.name == name).unwrap().value;
        assert!(of("orange_disk_free_bytes") > 0.0);
        (
            of("orange_writes_blocked"),
            of("orange_write_failures_total"),
        )
    };
    let roomy = [&TOLERANT[..], &["--min-disk-free", "0"]].concat();
    assert!(doctor(&addr, &roomy).unwrap().ends_with("\nhealthy"));
    assert_eq!(refusals(), (0.0, 0.0));

    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o500)).unwrap();
    wait("ten refusals", &|| refusals().1 >= 10.0);
    assert!(refusals().0 > 0.0);
    let report = doctor(&addr, &roomy).unwrap_err();
    assert!(
        report.contains("\n  - the node cannot write: driver store: ")
            && report.contains("the node goes on by itself"),
        "{report}"
    );
    let errors = || said().matches("node error: driver store: ").count();
    assert_eq!(errors(), 1, "{}", said());

    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
    let again = "\nthe node writes to its disk again, after ";
    wait("a write", &|| said().contains(again));
    assert!(doctor(&addr, &roomy).unwrap().ends_with("\nhealthy"));
    assert!(refusals().0 < 1.0);
    assert_eq!(errors(), 1, "{}", said());
    let refused = doctor(&addr, &["--min-disk-free", "999999999999"]).unwrap_err();
    assert!(refused.contains(" MiB free on the disk"), "{refused}");
}
