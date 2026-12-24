//! Approved accounts (spec 20 §2.6): a chain whose genesis names an
//! admission contract takes transactions from the accounts it lists only.

mod support;

use orange_abi::Encode;
use orange_abi::chain::{Allocation, GenesisParams, StorageSlot, UpgradeParams, reason};
use orange_abi::codec::Seq;
use orange_abi::types::Genesis;
use orange_host::hash::keccak256;
use orange_node::{Node, NodeConfig, SubmitError};
use support::{ETHER, Wallet, alice, governance, governed, include, keys, stage_actions, v1};

const LIST: [u8; 20] = [0xAD; 20];
const LIST_CODE: &str = include_str!("../../../contracts/build/ApprovedAccounts.bin-runtime");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.trim().len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn word(address: &[u8; 20]) -> [u8; 32] {
    let mut w = [0; 32];
    w[12..].copy_from_slice(address);
    w
}

/// The slot of `address` in the mapping at slot 0.
fn entry(address: &[u8; 20]) -> [u8; 32] {
    keccak256(&[word(address), [0; 32]].concat())
}

fn node(admission: [u8; 20]) -> Node {
    let key = keys(1);
    let base = support::genesis(&key, governed(0, 0), 8);
    let mut one = [0; 32];
    one[31] = 1;
    let mut owner = [0; 32];
    owner[31] = 1;
    let funded = |address| Allocation {
        address,
        balance: 100 * ETHER,
        ..Allocation::default()
    };
    let params = GenesisParams {
        slot_ms: support::SLOT_MS,
        max_txs: 8,
        allocations: Seq(vec![
            funded(alice().address),
            funded(Wallet::new(9).address),
            funded(governance().address),
            Allocation {
                address: LIST,
                code: unhex(LIST_CODE),
                storage: Seq(vec![
                    StorageSlot {
                        key: entry(&alice().address),
                        value: one,
                    },
                    StorageSlot {
                        key: owner,
                        value: word(&alice().address),
                    },
                ]),
                ..Allocation::default()
            },
        ]),
        upgrades: UpgradeParams {
            governance: governance().address,
            ..governed(0, 0)
        },
        admission,
        ..GenesisParams::default()
    };
    let genesis = Genesis {
        params: params.to_bytes(),
        ..base
    };
    let mut node = Node::open(
        v1(),
        &genesis,
        NodeConfig {
            key: Some(key[0].clone()),
            ..NodeConfig::default()
        },
    )
    .unwrap();
    node.start(None).unwrap();
    node
}

/// Calldata of `approve(address[])` or `revoke(address[])` for one account.
fn list_call(signature: &str, account: &[u8; 20]) -> Vec<u8> {
    let mut data = keccak256(signature.as_bytes())[..4].to_vec();
    let mut n = [0; 32];
    n[31] = 32;
    data.extend(n);
    n[31] = 1;
    data.extend(n);
    data.extend(word(account));
    data
}

fn refused(node: &mut Node, raw: &[u8]) -> bool {
    matches!(
        node.submit(raw),
        Err(SubmitError::Rejected(reason::SENDER_NOT_APPROVED))
    )
}

#[test]
fn only_accounts_on_the_list_send_and_the_owner_changes_it() {
    let mut node = node(LIST);
    let bob = Wallet::new(9);
    assert!(refused(&mut node, &bob.tx(0, [7; 20], 1, 21_000, &[])));
    let approve = alice().tx(
        0,
        LIST,
        0,
        100_000,
        &list_call("approve(address[])", &bob.address),
    );
    assert_eq!(include(&mut node, &approve).status, 1);
    assert_eq!(
        include(&mut node, &bob.tx(0, [7; 20], 1, 21_000, &[])).status,
        1
    );
    // Being on the list gives no say over it.
    let coup = bob.tx(
        1,
        LIST,
        0,
        100_000,
        &list_call("revoke(address[])", &alice().address),
    );
    assert_eq!(include(&mut node, &coup).status, 0);
    let revoke = alice().tx(
        1,
        LIST,
        0,
        100_000,
        &list_call("revoke(address[])", &bob.address),
    );
    assert_eq!(include(&mut node, &revoke).status, 1);
    assert!(refused(&mut node, &bob.tx(2, [7; 20], 1, 21_000, &[])));
}

#[test]
fn a_transaction_admitted_before_its_sender_was_revoked_does_not_run() {
    let mut node = node(LIST);
    let bob = Wallet::new(9);
    let approve = alice().tx(
        0,
        LIST,
        0,
        100_000,
        &list_call("approve(address[])", &bob.address),
    );
    include(&mut node, &approve);
    let revoke = alice().tx(
        1,
        LIST,
        0,
        100_000,
        &list_call("revoke(address[])", &bob.address),
    );
    let late = bob.tx(0, [7; 20], 1, 21_000, &[]);
    node.submit(&revoke).unwrap();
    let late_hash = node.submit(&late).unwrap();
    include(&mut node, &revoke);
    support::run_until(&mut node, 3, &mut |n| n.block_number().unwrap() >= 4);
    let ran = node
        .receipt(&late_hash)
        .unwrap()
        .is_some_and(|r| r.gas_used > 0);
    assert!(!ran);
    assert_eq!(node.account(&bob.address).unwrap().nonce, 0);
}

#[test]
fn governance_acts_without_being_on_the_list() {
    let mut node = node(LIST);
    let key = governance();
    assert!(refused(&mut node, &key.tx(0, [7; 20], 1, 21_000, &[])));
    let stage = &stage_actions(&[1; 32])[0];
    assert_eq!(include(&mut node, &key.action(0, stage)).status, 1);
}

#[test]
fn a_chain_without_an_admission_contract_takes_every_sender() {
    let mut node = node([0; 20]);
    let sent = Wallet::new(9).tx(0, [7; 20], 1, 21_000, &[]);
    assert_eq!(include(&mut node, &sent).status, 1);
}
