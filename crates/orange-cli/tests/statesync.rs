//! `orange node --sync-from-peers` stops with the reason when no peer can
//! serve it (spec 09 §6), instead of waiting for ever.

use orange_cli::snapshot::{stopped, sync_from_peers};
use orange_node::net::SYNC_PEER_WAIT_MS;
use orange_node::statesync::SyncConfig;
use std::cell::Cell;

#[test]
fn a_sync_without_peers_stops() {
    let dir = orange_scratch::Scratch::new("orange-cli", "lonely-sync");
    let config = SyncConfig {
        chain_id: 1337,
        trust: orange_store::Trust::Key([0; 96]),
        genesis_hash: None,
        dir: dir.to_path_buf(),
    };
    let key = orange_node::net::fresh_key().unwrap();
    let mut transport =
        orange_node::Transport::bind("127.0.0.1:0", key, 1337, [7; 32], vec![]).unwrap();
    // Every reading of the clock is a quarter of the wait later.
    let clock = Cell::new(0);
    let now = || {
        clock.set(clock.get() + SYNC_PEER_WAIT_MS / 4);
        clock.get()
    };
    assert_eq!(
        sync_from_peers(config, &mut transport, &now).unwrap_err(),
        "state sync: no peer to sync from in time"
    );
    // A sync's own failure comes first; a trust too old for what the peers
    // offered says so when they ran out (spec 22 §7.5).
    let old = &|| Some("too old".to_owned());
    assert_eq!(stopped(None, &|| None, old), None);
    assert_eq!(
        stopped(None, &|| Some("no peer to sync from in time"), old).as_deref(),
        Some("state sync: no peer to sync from in time: too old")
    );
    assert_eq!(
        stopped(Some("another genesis"), &|| None, old).as_deref(),
        Some("state sync: another genesis")
    );
}

/// A first start that stops at its state sync leaves a chain store at the
/// genesis but no driver state, by which `orange-host` knows to ask for a
/// snapshot again.
#[test]
fn a_failed_sync_leaves_no_driver_state() {
    let dir = orange_scratch::Scratch::dir("orange-cli", "failed-sync");
    let genesis = dir.join("genesis.json");
    std::fs::write(
        &genesis,
        r#"{"chainId": 1337, "staking": {"epochBlocks": 20}}"#,
    )
    .unwrap();
    let kernel = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../orange-node/tests/fixtures/kernel.elf"
    );
    let data = dir.join("data");
    let args = [
        "orange",
        "node",
        "--kernel",
        kernel,
        "--genesis",
        genesis.to_str().unwrap(),
        "--data-dir",
        data.to_str().unwrap(),
        "--listen",
        "127.0.0.1:0",
        "--rpc",
        "127.0.0.1:0",
        "--sync-from-peers",
    ]
    .map(str::to_owned);
    let why = orange_cli::run(&args).unwrap_err();
    assert!(why.contains("needs --trust-key"), "{why}");
    assert!(data.join("chain.redb").exists());
    assert!(!data.join("driver.state").exists());
}

/// A node too far behind to catch up from its peers' blocks says so once
/// when that starts, and once when it ends (spec 09 §6a, step 6).
#[test]
fn a_sync_alert_is_logged_when_it_changes() {
    use orange_cli::sync_alert_change as change;
    assert_eq!(change(None, None), None);
    assert_eq!(
        change(None, Some("block 1 is no longer kept")).as_deref(),
        Some("catch-up: block 1 is no longer kept")
    );
    assert_eq!(change(Some("a"), Some("b")), None);
    assert_eq!(
        change(Some("a"), None).as_deref(),
        Some("catch-up: peers serve the blocks this node needs again")
    );
    // The node loop logs each change once.
    let (mut seen, mut log) = (None, Vec::new());
    for now in [None, Some("far"), Some("far"), None, None] {
        orange_cli::report_sync_alert(now.map(str::to_owned), &mut seen, &mut log);
    }
    assert_eq!(
        String::from_utf8(log).unwrap(),
        "catch-up: far\ncatch-up: peers serve the blocks this node needs again\n"
    );
    assert_eq!(seen, None);
}
