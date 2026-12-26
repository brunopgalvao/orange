//! Finding the certificate that covers a height (spec 17 §7) on a chain whose
//! blocks are full: a node's tables hold finalized proposals of a megabyte
//! each, and the search must not read and hash every one of them.

mod support;

use std::collections::BTreeMap;
use std::time::Instant;

use orange_abi::Encode;
use orange_abi::chain::{Proposal, proposal_hash};
use orange_abi::codec::Seq;
use orange_abi::rotation::{certificate_bytes, certificate_message};
use orange_abi::types::Effect;
use orange_bridge::{
    MAX_SEARCH, Submission, finality_proof, slot_proof, submission_covering,
    submission_covering_key,
};
use orange_node::{Node, NodeConfig};
use orange_trie::keccak256;
use support::orange::{CHAIN_ID, address, genesis, kernel_module, key};

/// A node whose tables hold `heights` finalized proposals of `txs`
/// transactions of 1 000 bytes, each anchoring the height below it and
/// certified by key set 0, but for the heights `bare` names, which carry the
/// certificate of the height above, as when one certificate finalized both.
fn node(heights: u64, txs: usize, bare: &[u64]) -> Node {
    let sk = orange_bls::SecretKey::generate(&[9; 32], b"").unwrap();
    let mut persisted = BTreeMap::new();
    let mut certificates = BTreeMap::new();
    for height in 1..=heights {
        let block = Proposal {
            view: height,
            height,
            anchor_height: height - 1,
            anchor_root: [u8::from(height > 1); 32],
            txs: Seq(vec![vec![0xAB; 1_000]; txs]),
            ..Proposal::default()
        };
        let hash = proposal_hash(&keccak256, &block);
        let signature = sk.sign(&certificate_message(CHAIN_ID, 0, height, &hash));
        persisted.insert([b"prop/".as_slice(), &hash].concat(), block.to_bytes());
        certificates.insert(
            height,
            certificate_bytes(0, height, &hash, &signature.to_bytes()),
        );
    }
    for height in 1..=heights {
        let named = height + u64::from(bare.contains(&height));
        let key = [b"bcert/".as_slice(), &height.to_le_bytes()].concat();
        persisted.insert(key, certificates[&named].clone());
    }
    let genesis = genesis(&[key(0x31)], &[address(&key(0x11))], 200, None);
    let config = NodeConfig {
        now_ms: 10_000,
        persisted,
        ..NodeConfig::default()
    };
    let mut node = Node::open(kernel_module(), &genesis, config).unwrap();
    let finalize = Effect::FinalizeBlock {
        height: heights,
        certificate: Vec::new(),
    };
    node.apply_effect(finalize).unwrap();
    node
}

/// What the search answered before it read the tables: every height's proof,
/// from the top, the highest anchor at or after `height` winning.
fn one_by_one(node: &mut Node, height: u64) -> Option<Submission> {
    let top = node.finalized_height().unwrap();
    let mut best: Option<Submission> = None;
    for h in (height + 1..=top).rev() {
        let found = finality_proof(node, h).unwrap();
        let Some(s) = found.and_then(|p| Submission::new(&p).ok()) else {
            continue;
        };
        if s.anchor_height >= height
            && best
                .as_ref()
                .is_none_or(|b| b.anchor_height < s.anchor_height)
        {
            best = Some(s);
        }
    }
    best
}

#[test]
fn the_search_finds_what_reading_every_proposal_finds() {
    let mut node = node(12, 3, &[4, 11]);
    for height in 1..=12 {
        let expected = one_by_one(&mut node, height);
        assert_eq!(expected.is_some(), height < 12);
        assert_eq!(submission_covering(&mut node, height).unwrap(), expected);
    }
}

/// Anybody can ask a node for any height: none is dear, and none past the
/// end of the range stops it.
#[test]
fn no_height_makes_the_search_long() {
    let mut node = node(3, 1, &[]);
    for height in [3, 4, u64::MAX - 1, u64::MAX] {
        assert_eq!(submission_covering(&mut node, height).unwrap(), None);
        assert_eq!(orange_bridge::rotation(&mut node, height).unwrap(), None);
        let proof = orange_bridge::finality_proof(&mut node, height).unwrap();
        assert_eq!(proof.is_some(), height == 3);
        assert!(!orange_bridge::stranded(&node, height));
        assert!(orange_bridge::recovery(&mut node, height, height).is_err());
        assert!(submission_covering_key(&mut node, height, height).is_err());
        assert!(slot_proof(&mut node, height, u64::MAX).unwrap().is_none());
        assert!(slot_proof(&mut node, height, 0).is_err());
    }
    // A chain of ten million blocks without certificates: only the newest
    // are looked at, and there the certificate is found.
    let top = 10_000_000;
    let finalize = |node: &mut Node, height| {
        let certificate = Vec::new();
        let effect = Effect::FinalizeBlock {
            height,
            certificate,
        };
        node.apply_effect(effect).unwrap();
    };
    finalize(&mut node, 2 + MAX_SEARCH);
    let found = submission_covering(&mut node, 0).unwrap();
    assert_eq!(found.unwrap().anchor_height, 2);
    // One block further it is out of reach: no more heights are looked at.
    finalize(&mut node, 3 + MAX_SEARCH);
    assert_eq!(submission_covering(&mut node, 0).unwrap(), None);
    finalize(&mut node, top);
    assert_eq!(submission_covering(&mut node, 0).unwrap(), None);
}

/// The time of one search over a full window of full blocks. `cargo test
/// -p orange-bridge --test covering -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement: a gigabyte of proposals"]
fn the_time_of_a_search_over_full_blocks() {
    let heights = 1_024;
    let mut node = node(heights, 1_040, &[]);
    let started = Instant::now();
    let found = submission_covering(&mut node, 1).unwrap().unwrap();
    let search = started.elapsed();
    assert_eq!(found.anchor_height, heights - 1);
    let started = Instant::now();
    assert!(finality_proof(&mut node, heights).unwrap().is_some());
    println!(
        "search over {heights} heights: {search:?}; one proof: {:?}",
        started.elapsed()
    );
}
