//! `ops/testnet/orange-ops` and `orange-host` on hosts that are directories
//! of this machine, with a stand-in for the `orange` binary: what they do
//! when a step fails, is run again or finds something it did not leave.
//! `tools/rehearse-testnet.sh` runs the same scripts over real nodes.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use orange_scratch::Scratch;

const ORANGE_OPS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ops/testnet/orange-ops");

/// The genesis hash the stand-in binary computes for any genesis.
const HASH: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

/// The status `orange-host run` exits with when `check-config` fails.
const CONFIG_ERROR: i32 = 78;

/// A stand-in for `orange`: a node that says it is up and waits for a signal
/// (a minute at most, should a test fail to send one), and one answer per
/// command.
fn stand_in(version: &str) -> String {
    format!(
        "#!/bin/sh\n\
         # {version}\n\
         case \"$1\" in\n\
         node) echo node up; i=0; while [ $i -lt 600 ]; do sleep 0.1; i=$((i + 1)); done ;;\n\
         genesis) echo {HASH} ;;\n\
         snapshot) echo 1:0xaa ;;\n\
         esac\n"
    )
}

/// The hosts of an inventory, each a directory under `dir/hosts`.
struct Hosts {
    dir: Scratch,
}

impl Hosts {
    /// Hosts of `inventory` with the stand-in binary `v1` installed and
    /// configured.
    fn new(name: &str, inventory: &str) -> Hosts {
        let hosts = Hosts {
            dir: Scratch::dir("testnet-ops", name),
        };
        std::fs::write(hosts.dir.join("inventory"), inventory).unwrap();
        for (file, text) in [("genesis.json", "{}"), ("kernel.elf", "kernel")] {
            std::fs::create_dir_all(hosts.dir.join("network")).unwrap();
            std::fs::write(hosts.dir.join("network").join(file), text).unwrap();
        }
        hosts.publish(HASH);
        hosts.install("v1");
        let (ok, said) = hosts.configure();
        assert!(ok, "{said}");
        hosts
    }

    /// Writes the published genesis hash.
    fn publish(&self, hash: &str) {
        std::fs::write(self.dir.join("network/genesis.hash"), hash).unwrap();
    }

    fn configure(&self) -> (bool, String) {
        self.ops(&["configure", "--network", &self.path("network")])
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().to_owned()
    }

    /// Installs a stand-in binary of its own content for `version`.
    fn install(&self, version: &str) {
        let binary = self.path(version);
        std::fs::write(&binary, stand_in(version)).unwrap();
        let (ok, said) = self.ops(&["install", "--binary", &binary]);
        assert!(ok, "{said}");
    }

    fn host(&self, host: &str) -> PathBuf {
        self.dir.join("hosts").join(host)
    }

    /// `orange-ops` over the inventory: whether it succeeded, and what it
    /// said on stdout and stderr.
    fn ops(&self, args: &[&str]) -> (bool, String) {
        let mut command = Command::new(ORANGE_OPS);
        command
            .args(["--inventory", &self.path("inventory")])
            .args(args)
            .env("ORANGE_OPS_LOCAL", self.dir.join("hosts"))
            .env("ORANGE_OPS_TIMEOUT", "30");
        said(&mut command)
    }

    /// `orange-host` as `orange-ops` runs it on the local host `host`.
    fn on(&self, host: &str, args: &[&str]) -> (bool, String) {
        let root = self.host(host);
        let mut command = Command::new("bash");
        command
            .arg(root.join("opt/orange/bin/orange-host"))
            .args(args)
            .env("ORANGE_ROOT", &root)
            .env("ORANGE_SERVICE", "process");
        said(&mut command)
    }

    /// `orange-host run` on `host`, as systemd and the container start it:
    /// its exit status, and what it said.
    fn run(&self, host: &str) -> (Option<i32>, String) {
        let root = self.host(host);
        let out = Command::new("bash")
            .arg(root.join("opt/orange/bin/orange-host"))
            .arg("run")
            .env("ORANGE_ROOT", &root)
            .env("ORANGE_SERVICE", "process")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = [out.stdout, out.stderr].concat();
        (
            out.status.code(),
            String::from_utf8_lossy(&text).into_owned(),
        )
    }

    /// The binary `orange` names on `host`, by what it holds.
    fn runs(&self, host: &str, version: &str) -> bool {
        std::fs::read_to_string(self.host(host).join("opt/orange/bin/orange")).unwrap()
            == stand_in(version)
    }
}

fn said(command: &mut Command) -> (bool, String) {
    let out = command.stdin(Stdio::null()).output().unwrap();
    let text = [out.stdout, out.stderr].concat();
    (
        out.status.success(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

/// Until a first start has loaded its state, every start asks the peers for
/// a snapshot: the chain store alone, which the node lays out before it
/// asks, does not say that it got one.
#[test]
fn a_late_joiner_syncs_until_its_state_is_loaded() {
    let hosts = Hosts::new(
        "join",
        "late rpc local 127.0.0.1:1 127.0.0.1:2 join=sync trust=127.0.0.1:3\n",
    );
    let data = hosts.host("late").join("var/lib/orange");
    let args = || {
        let (ok, args) = hosts.on("late", &["args"]);
        assert!(ok, "{args}");
        args.contains("--sync-from-peers\n--trust-key\n1:0xaa\n")
    };
    assert!(args(), "the first start does not sync");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("chain.redb"), "").unwrap();
    std::fs::write(data.join("persist.log"), "").unwrap();
    assert!(args(), "a start after a failed sync does not sync again");
    std::fs::write(data.join("driver.state"), "x").unwrap();
    assert!(!args(), "a node that holds a chain asks for a snapshot");
}

/// A host that lost its chain store and kept its driver state, which says
/// what a validator has signed, joins again, until a start has loaded a
/// state: the driver state it kept says nothing about that.
#[test]
fn a_host_that_lost_its_chain_store_syncs_again() {
    let hosts = Hosts::new(
        "rejoin",
        "late rpc local 127.0.0.1:1 127.0.0.1:2 join=sync trust=127.0.0.1:3\n",
    );
    let data = hosts.host("late").join("var/lib/orange");
    let syncs = || {
        let (ok, args) = hosts.on("late", &["args"]);
        assert!(ok, "{args}");
        args.contains("--sync-from-peers\n")
    };
    let state = data.join("driver.state");
    let written = |seconds_from_now: i64| {
        std::fs::write(&state, "x").unwrap();
        let shift = std::time::Duration::from_secs(seconds_from_now.unsigned_abs());
        let now = std::time::SystemTime::now();
        let at = if seconds_from_now < 0 {
            now - shift
        } else {
            now + shift
        };
        let file = std::fs::File::options().write(true).open(&state).unwrap();
        file.set_modified(at).unwrap();
    };
    std::fs::create_dir_all(&data).unwrap();
    written(-60);
    assert!(syncs(), "a host without a chain store does not sync");
    // A node that lays its chain store out and stops at the sync.
    std::fs::write(
        hosts.host("late").join("opt/orange/bin/orange"),
        format!(
            "#!/bin/sh\n[ \"$1\" != genesis ] || {{ echo {HASH}; exit 0; }}\n\
             [ \"$1\" = node ] || {{ echo 1:0xaa; exit 0; }}\necho \"$@\"\n: >'{}'\nexit 1\n",
            data.join("chain.redb").display()
        ),
    )
    .unwrap();
    for _ in 0..2 {
        let (ok, said) = hosts.on("late", &["run"]);
        assert!(!ok && said.contains("--sync-from-peers"), "{said}");
        assert!(data.join("chain.redb").exists());
    }
    // One that loads a state writes its driver state after that.
    written(60);
    assert!(!syncs(), "a node that holds a chain asks for a snapshot");
}

/// A rollback that stopped at one host is run again: the hosts it reached
/// stay on the binary they went back to.
#[test]
fn a_rollback_run_again_changes_nothing() {
    let hosts = Hosts::new(
        "rollback",
        "a rpc local 127.0.0.1:1 127.0.0.1:2\nb rpc local 127.0.0.1:3 127.0.0.1:4\n",
    );
    hosts.install("v2");
    assert!(hosts.runs("a", "v2") && hosts.runs("b", "v2"));
    // Host b does not answer.
    let script = hosts.host("b").join("opt/orange/bin/orange-host");
    let away = hosts.path("away");
    std::fs::rename(&script, &away).unwrap();
    for _ in 0..2 {
        assert!(!hosts.ops(&["rollback"]).0);
        assert!(hosts.runs("a", "v1"), "the bad binary is back");
    }
    std::fs::rename(&away, &script).unwrap();
    for _ in 0..2 {
        let (ok, said) = hosts.on("b", &["rollback"]);
        assert!(ok && hosts.runs("b", "v1"), "{said}");
    }
    // The next release goes on top, and rolls back to the same binary.
    hosts.install("v3");
    assert!(hosts.runs("a", "v3"));
    assert!(hosts.on("a", &["rollback"]).0 && hosts.runs("a", "v1"));
}

/// A host that does not answer costs neither its earlier key backup nor the
/// other hosts' new ones.
#[test]
fn a_failed_key_backup_keeps_the_earlier_one() {
    let hosts = Hosts::new(
        "backup",
        "a rpc local 127.0.0.1:1 127.0.0.1:2\nb rpc local 127.0.0.1:3 127.0.0.1:4\n",
    );
    for host in ["a", "b"] {
        let keys = hosts.host(host).join("etc/orange/keys");
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::write(keys.join("node.key"), host).unwrap();
    }
    let out = hosts.path("backup");
    let (ok, text) = hosts.ops(&["backup-keys", &out]);
    assert!(ok, "{text}");
    let tar = |host: &str| std::fs::read(format!("{out}/{host}-keys.tar")).unwrap();
    let kept = tar("a");
    assert!(!kept.is_empty());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(format!("{out}/a-keys.tar")).unwrap();
        assert_eq!(mode.permissions().mode() & 0o777, 0o600);
    }
    // Host a dies; host b has a new key since.
    std::fs::remove_dir_all(hosts.host("a")).unwrap();
    std::fs::write(hosts.host("b").join("etc/orange/keys/node.key"), "new").unwrap();
    let before = tar("b");
    let (ok, text) = hosts.ops(&["backup-keys", &out]);
    assert!(!ok && text.contains("a: "), "{text}");
    assert_eq!(tar("a"), kept, "the earlier backup is gone");
    assert_ne!(tar("b"), before, "host b was not backed up");
    // An answer that is no archive of keys replaces nothing either.
    std::fs::create_dir_all(hosts.host("a").join("opt/orange/bin")).unwrap();
    std::fs::write(hosts.host("a").join("opt/orange/bin/orange-host"), "").unwrap();
    assert!(!hosts.ops(&["backup-keys", &out]).0);
    assert_eq!(tar("a"), kept);
    // Nor does the empty key directory of a host installed again.
    hosts.install("v1");
    let network = hosts.path("network");
    let (ok, text) = hosts.ops(&["--hosts", "a", "configure", "--network", &network]);
    assert!(ok, "{text}");
    let keys = hosts.host("a").join("etc/orange/keys");
    std::fs::create_dir_all(&keys).unwrap();
    let (ok, text) = hosts.ops(&["backup-keys", &out]);
    assert!(!ok && text.contains("a: no backup taken"), "{text}");
    assert_eq!(tar("a"), kept, "an empty backup replaced a key");
    // Without an earlier key it is what the host has, run again too.
    let other = hosts.path("other");
    for _ in 0..2 {
        let (ok, text) = hosts.ops(&["--hosts", "a", "backup-keys", &other]);
        assert!(ok, "{text}");
    }
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 2, "litter left");
}

/// A pid file that outlived its node, as after a crash or a reboot, may
/// name a process that has nothing to do with it.
#[test]
fn a_stale_pid_file_names_no_node() {
    let hosts = Hosts::new("pid", "a rpc local 127.0.0.1:1 127.0.0.1:2\n");
    let run = hosts.host("a").join("run/orange");
    std::fs::create_dir_all(&run).unwrap();
    let mut other = Command::new("sleep").arg("60").spawn().unwrap();
    let stale = || std::fs::write(run.join("node.pid"), other.id().to_string()).unwrap();
    stale();
    let stopped = hosts.on("a", &["stop"]);
    stale();
    let started = hosts.on("a", &["start"]);
    let status = hosts.on("a", &["status"]).1;
    let again = hosts.on("a", &["start"]);
    let ended = hosts.on("a", &["stop"]);
    let left = hosts.on("a", &["status"]).1;
    let alive = other.try_wait().unwrap().is_none();
    let _ = other.kill();
    other.wait().unwrap();
    assert!(alive, "stop ended a process that is not the node");
    assert!(stopped.0 && ended.0, "{stopped:?} {ended:?}");
    assert_eq!(started, (true, "a: started\n".to_owned()));
    assert!(status.starts_with("a: running"), "{status}");
    assert_eq!(again, (true, "a: already running\n".to_owned()));
    assert!(left.starts_with("a: stopped"), "{left}");
    assert!(!run.join("node.pid").exists());
}

/// A host or role that names nothing is a mistake, not nothing to do: an
/// operator stopping a compromised key must not read silence as success.
#[test]
fn a_selection_of_no_host_is_refused() {
    let hosts = Hosts::new(
        "select",
        "val-a rpc local 127.0.0.1:1 127.0.0.1:2\nval-b rpc local 127.0.0.1:3 127.0.0.1:4\n",
    );
    for (selection, message) in [
        (&["--hosts", "val_a"][..], "no host val_a in "),
        (&["--hosts", "val-a,val_b"], "no host val_b in "),
        (&["--hosts", ","], "select no host"),
        (&["--role", "validators"], "role validators is not"),
        (&["--role", "validator"], "select no host"),
        (
            &["--hosts", "val-a", "--role", "bootnode"],
            "select no host",
        ),
    ] {
        let (ok, text) = hosts.ops(&[selection, &["stop"]].concat());
        assert!(!ok && text.contains(message), "{selection:?}: {text}");
        assert!(!text.contains("stopped"), "{selection:?}: {text}");
    }
    // After the command they would select every host.
    for option in [
        &["--hosts", "val-a"][..],
        &["--role", "rpc"],
        &["--dry-run"],
    ] {
        let (ok, text) = hosts.ops(&[&["stop"], option].concat());
        let message = format!("{} goes before the command", option[0]);
        assert!(!ok && text.contains(&message), "{option:?}: {text}");
        assert!(!text.contains("stopped"), "{option:?}: {text}");
    }
    let (ok, text) = hosts.ops(&["--hosts", "val-b,val-a", "--role", "rpc", "stop"]);
    assert!(ok, "{text}");
    assert_eq!(text, "val-a: stopped\nval-b: stopped\n");
}

/// Without a published hash nothing says the genesis is the right one.
#[test]
fn a_genesis_without_a_published_hash_is_refused() {
    let hosts = Hosts::new("hash", "a rpc local 127.0.0.1:1 127.0.0.1:2\n");
    for hash in ["", "\n", "0x11", &HASH[2..], "0x<published hash>"] {
        hosts.publish(hash);
        let (ok, text) = hosts.configure();
        assert!(!ok && text.contains("genesis.hash: "), "{hash:?}: {text}");
        assert!(!text.contains("configuration ok"), "{hash:?}: {text}");
    }
    // The host refuses a node.env without one, wherever it came from.
    let env = hosts.host("a").join("etc/orange/node.env");
    let text = std::fs::read_to_string(&env).unwrap();
    std::fs::write(&env, text.replace(HASH, "")).unwrap();
    let (ok, text) = hosts.on("a", &["check-config"]);
    assert!(!ok && text.contains("ORANGE_GENESIS_HASH"), "{text}");
    hosts.publish(&format!("{HASH}\n"));
    assert!(hosts.configure().0);
}

/// Every way to start a node checks its configuration first: `run`, which
/// systemd and the container start and which says by its status that
/// starting again is no use, and `start`, which says it to the operator.
#[test]
fn no_start_skips_the_configuration_check() {
    let hosts = Hosts::new("start-check", "a rpc local 127.0.0.1:1 127.0.0.1:2\n");
    let etc = hosts.host("a").join("etc/orange");
    let env = std::fs::read_to_string(etc.join("node.env")).unwrap();
    let other = env.replace(HASH, &HASH.replace("0x1", "0x2"));
    for (text, message) in [
        (Some(other.as_str()), "is not the published"),
        (Some("ORANGE_ROLE=miner\n"), "ORANGE_ROLE must be"),
        (Some("no-such-command-here\n"), "no-such-command-here"),
        (None, "node.env: missing"),
    ] {
        std::fs::remove_file(etc.join("node.env")).unwrap();
        if let Some(text) = text {
            std::fs::write(etc.join("node.env"), text).unwrap();
        }
        let (status, said) = hosts.run("a");
        assert_eq!(status, Some(CONFIG_ERROR), "{said}");
        assert!(said.contains(message), "{said}");
        let (ok, said) = hosts.on("a", &["start"]);
        assert!(!ok && said.contains(message), "{said}");
        assert!(!said.contains("started"), "{said}");
        assert!(!hosts.host("a").join("run/orange/node.pid").exists());
        std::fs::write(etc.join("node.env"), &env).unwrap();
    }
    // A node's own failure keeps its status, and so does a check that was
    // killed: starting again may mend either.
    let binary = hosts.host("a").join("opt/orange/bin/orange");
    for (script, expected) in [
        (format!("[ \"$1\" != node ] || exit 2\necho {HASH}\n"), 2),
        ("kill -KILL $$\n".to_owned(), 137),
    ] {
        std::fs::write(&binary, format!("#!/bin/sh\n{script}")).unwrap();
        let (status, said) = hosts.run("a");
        assert_eq!(status, Some(expected), "{said}");
    }
}

/// A joining host whose trusted nodes give no key, as when they are not up
/// yet, starts no node: it says what failed, by a status systemd starts it
/// again after, whatever the status of the command that asked them. The node
/// here says its arguments and ends, so `run` has ended when it is judged.
#[test]
fn a_join_without_a_key_to_trust_starts_no_node() {
    let hosts = Hosts::new(
        "no-trust",
        "late rpc local 127.0.0.1:1 127.0.0.1:2 join=sync trust=127.0.0.1:3\n",
    );
    let host = hosts.host("late");
    let env_file = host.join("etc/orange/node.env");
    let env = std::fs::read_to_string(&env_file).unwrap();
    let env = format!("{env}\nORANGE_EXTRA_ARGS='--extra 1'\n");
    std::fs::write(&env_file, env).unwrap();
    let binary = |snapshot: &str| {
        let script = format!(
            "#!/bin/sh\ncase \"$1\" in\nnode) echo \"node up: $*\" ;;\n\
             genesis) echo {HASH} ;;\nsnapshot) {snapshot} ;;\nesac\n"
        );
        std::fs::write(host.join("opt/orange/bin/orange"), script).unwrap();
    };
    binary(&format!("echo no answer >&2; exit {CONFIG_ERROR}"));
    let reason = "no key to trust from ORANGE_TRUST_FROM=127.0.0.1:3";
    let (status, text) = hosts.run("late");
    assert_eq!(status, Some(1), "{text}");
    assert!(
        text.contains("no answer") && text.contains(reason),
        "{text}"
    );
    assert!(!text.contains("node up"), "{text}");
    let (ok, text) = hosts.on("late", &["args"]);
    assert!(!ok && text.contains(reason), "{text}");
    // Started again once they answer.
    binary("echo 1:0xaa");
    let (status, text) = hosts.run("late");
    assert_eq!(status, Some(0), "{text}");
    assert!(
        text.contains("--sync-from-peers --trust-key 1:0xaa --extra 1\n"),
        "{text}"
    );
}

/// A restart checks the configuration before it stops the node: one it
/// refuses leaves the running node alone, rather than stopped for good.
#[test]
fn a_restart_with_a_bad_configuration_leaves_the_node_running() {
    let hosts = Hosts::new("restart-check", "a rpc local 127.0.0.1:1 127.0.0.1:2\n");
    let (ok, text) = hosts.on("a", &["start"]);
    assert!(ok, "{text}");
    // `start` returns while `run` still checks the configuration itself: the
    // node must be past that before the file changes under it.
    let log = hosts.host("a").join("var/log/orange/node.log");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !std::fs::read_to_string(&log).unwrap().contains("node up") {
        assert!(Instant::now() < deadline, "the node did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    let env_file = hosts.host("a").join("etc/orange/node.env");
    let env = std::fs::read_to_string(&env_file).unwrap();
    std::fs::write(&env_file, env.replace(HASH, &HASH.replace("0x1", "0x2"))).unwrap();
    let (restarted, refusal) = hosts.on("a", &["restart"]);
    let (_, status) = hosts.on("a", &["status"]);
    let (stopped, text) = hosts.on("a", &["stop"]);
    assert!(stopped, "{text}");
    assert!(
        !restarted && refusal.contains("is not the published"),
        "{refusal}"
    );
    assert!(status.contains("a: running"), "{refusal}{status}");
}

/// The systemd unit starts a node again without limit, as a joining node
/// whose sync keeps failing needs, but not one whose configuration
/// `orange-host run` refused: that stays failed. systemd asks only the
/// status of `ExecStart=` about that, so the check is not an `ExecStartPre=`.
#[test]
fn the_unit_retries_a_node_but_not_its_configuration() {
    let unit = include_str!("../../../ops/testnet/orange-node.service");
    let values = |key: &str| -> Vec<&str> {
        let of_key = |line: &'static str| line.strip_prefix(key)?.strip_prefix('=');
        unit.lines().filter_map(of_key).collect()
    };
    assert_eq!(values("StartLimitIntervalSec"), ["0"]);
    assert_eq!(values("Restart"), ["on-failure"]);
    assert_eq!(values("RestartSec"), ["15"]);
    let refused = CONFIG_ERROR.to_string();
    assert_eq!(values("RestartPreventExitStatus"), [refused.as_str()]);
    assert_eq!(values("ExecStart"), ["/opt/orange/bin/orange-host run"]);
    assert!(values("ExecStartPre").is_empty());
    // Without the dash systemd itself fails a start without the file, and
    // tries again for ever.
    assert_eq!(values("EnvironmentFile"), ["-/etc/orange/node.env"]);
}

/// A node's JSON-RPC address: `metrics` at `/metrics`, block 5 to any call.
fn node_rpc(metrics: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = String::new();
            let _ = reader.read_line(&mut request);
            let (mut length, mut header) = (0, String::new());
            while reader.read_line(&mut header).is_ok_and(|n| n > 2) {
                if let Some(n) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = n.trim().parse().unwrap();
                }
                header.clear();
            }
            let _ = reader.take(length).read_to_end(&mut Vec::new());
            let body = if request.starts_with("GET /metrics") {
                metrics
            } else {
                r#"{"jsonrpc":"2.0","id":1,"result":{"number":"0x5","hash":"0xab"}}"#
            };
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    addr
}

/// A restart resets the count of equivocations a node has seen, so a
/// rolling restart says what each host had counted before it goes.
#[test]
fn a_rolling_restart_reports_the_equivocations_it_resets() {
    let none = node_rpc("orange_p2p_peers 3\n");
    let two = node_rpc(
        "orange_emitted_counter_total{origin=\"kernel\",name=\"equivocations\"} 7\n\
         orange_emitted_counter_total{origin=\"driver\",name=\"equivocations\"} 2\n",
    );
    let hosts = Hosts::new(
        "equivocations",
        &format!(
            "a rpc local 127.0.0.1:1 {none}\n\
             b rpc local 127.0.0.1:2 {two}\n\
             c rpc local 127.0.0.1:3 127.0.0.1:1\n"
        ),
    );
    let (ok, text) = hosts.ops(&["--hosts", "a,b", "rolling-restart"]);
    let stopped = hosts.ops(&["stop"]);
    assert!(ok && stopped.0, "{text}");
    assert!(
        text.contains("a: restarting, equivocations counted: 0\n"),
        "{text}"
    );
    assert!(
        text.contains("b: restarting, equivocations counted: 2\n"),
        "{text}"
    );
    // A node that does not answer has not counted none.
    let (ok, text) = hosts.on("c", &["equivocations"]);
    assert!(!ok && text.contains("does not answer"), "{text}");
}
