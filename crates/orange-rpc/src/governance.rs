//! Governance read methods (spec 13 §9.8): the governance track in force,
//! the guardian and the proposal rules, and the open proposals with their
//! live tallies and votes, for explorers, voters and the `orange` command.

use orange_abi::chain::{Receipt, system_receipt_preimage};
use orange_abi::codec::Seq;
use orange_abi::governance::{
    Ballot, Call, DelegatorBallot, Execution, GOVERNANCE_ADDRESS, GovernanceStatus, Proposal,
    ProposalView, mode, query, status,
};
use orange_abi::{Decode, DecodeError, Decoder};
use orange_host::hash::keccak256;
use orange_node::Node;
use serde_json::{Value, json};

use crate::hex::{data, parse_quantity, quantity};
use crate::methods::{RpcError, param_str};

/// The mode's name; the kernel admits no third.
fn mode_text(m: u8) -> &'static str {
    if m == mode::STAKE { "stake" } else { "key" }
}

/// A status's name; the kernel keeps no third.
fn status_text(s: u8) -> &'static str {
    if s == status::PASSED {
        "passed"
    } else {
        "voting"
    }
}

/// The JSON view of an open proposal.
fn proposal_json(v: &ProposalView) -> Value {
    let p = &v.proposal;
    let votes: Vec<Value> = v
        .votes
        .0
        .iter()
        .map(|b| {
            json!({
                "validator": data(&b.validator),
                "address": data(&b.validator[12..]),
                "support": b.support,
                "weight": quantity(b.weight),
            })
        })
        .collect();
    let delegators: Vec<Value> = v
        .delegators
        .0
        .iter()
        .map(|b| {
            json!({
                "delegator": data(&b.delegator),
                "support": b.support,
                "weight": quantity(b.weight),
            })
        })
        .collect();
    json!({
        "id": quantity(u128::from(p.id)),
        "proposer": data(&p.proposer),
        "deposit": quantity(p.deposit),
        "target": data(&p.target),
        "data": data(&p.data),
        "call": p.is_call(),
        "value": quantity(p.value),
        "gas": quantity(u128::from(p.gas)),
        "submittedAt": quantity(u128::from(p.submitted_at)),
        "votingEnd": quantity(u128::from(p.voting_end)),
        "executableAt": quantity(u128::from(p.executable_at)),
        "expiresAt": quantity(u128::from(p.expires_at)),
        "fastTrack": p.fast_track,
        "status": status_text(p.status),
        "tally": {
            "yes": quantity(v.yes),
            "no": quantity(v.no),
            "total": quantity(v.total),
        },
        "votes": votes,
        "delegators": delegators,
    })
}

/// An open proposal as a kernel from before 2026-12-24 answers it, every
/// amount of its tallies in a `u64` (spec 13 §9.8).
struct Narrow(ProposalView);

/// An amount in a `u64`.
fn narrow(d: &mut Decoder<'_>) -> Result<u128, DecodeError> {
    d.get::<u64>().map(u128::from)
}

/// A vote whose weight is a `u64`.
struct NarrowBallot<const N: usize>([u8; N], bool, u128);

impl<const N: usize> Decode for NarrowBallot<N> {
    fn decode(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(NarrowBallot(d.get()?, d.get()?, narrow(d)?))
    }
}

impl Decode for Narrow {
    fn decode(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let proposal = Proposal {
            id: d.get()?,
            proposer: d.get()?,
            deposit: d.get()?,
            target: d.get()?,
            data: d.get()?,
            submitted_at: d.get()?,
            voting_end: d.get()?,
            executable_at: d.get()?,
            expires_at: d.get()?,
            fast_track: d.get()?,
            status: d.get()?,
            yes: narrow(d)?,
            no: narrow(d)?,
            total: narrow(d)?,
            value: d.get()?,
            gas: d.get()?,
        };
        let (yes, no, total) = (narrow(d)?, narrow(d)?, narrow(d)?);
        let votes: Seq<NarrowBallot<32>> = d.get()?;
        let delegators: Seq<NarrowBallot<20>> = d.get()?;
        let ballot = |NarrowBallot(validator, support, weight)| Ballot {
            validator,
            support,
            weight,
        };
        let delegated = |NarrowBallot(delegator, support, weight)| DelegatorBallot {
            delegator,
            support,
            weight,
        };
        Ok(Narrow(ProposalView {
            proposal,
            yes,
            no,
            total,
            votes: Seq(votes.0.into_iter().map(ballot).collect()),
            delegators: Seq(delegators.0.into_iter().map(delegated).collect()),
        }))
    }
}

/// The view the kernel in state answered: a node runs the kernel its chain
/// has, which can be one from before the tallies were `u128`s.
fn view_from(body: &[u8]) -> Result<ProposalView, DecodeError> {
    ProposalView::from_bytes(body).or_else(|_| Narrow::from_bytes(body).map(|v| v.0))
}

/// [`view_from`] for the status, which holds every open proposal's view.
fn status_from(body: &[u8]) -> Result<GovernanceStatus, DecodeError> {
    GovernanceStatus::from_bytes(body).or_else(|_| {
        let mut d = Decoder::new(body);
        let mut status = GovernanceStatus {
            mode: d.get()?,
            key: d.get()?,
            guardian: d.get()?,
            params: d.get()?,
            next_id: d.get()?,
            proposals: Seq::default(),
        };
        let proposals: Seq<Narrow> = d.get()?;
        d.finish()?;
        status.proposals = Seq(proposals.0.into_iter().map(|v| v.0).collect());
        Ok(status)
    })
}

/// The kernel's `governance` status; the default (the key track, nothing
/// open) from a kernel that does not serve the query.
fn status_of(node: &mut Node) -> Result<GovernanceStatus, RpcError> {
    let r = node.query(query::GOVERNANCE, &[])?;
    let status = (r.status == 0).then(|| status_from(&r.body));
    status
        .transpose()
        .map(Option::unwrap_or_default)
        .ok()
        .ok_or(RpcError::server(
            "the kernel's governance status does not decode",
        ))
}

/// `orange_getGovernance()`: the mode, the key, the guardian, the proposal
/// rules, the next proposal id and the open proposals.
///
/// # Errors
/// A server error if the node fails.
pub fn governance(node: &mut Node) -> Result<Value, RpcError> {
    let s = status_of(node)?;
    let proposals: Vec<Value> = s.proposals.0.iter().map(proposal_json).collect();
    Ok(json!({
        "mode": mode_text(s.mode),
        "key": data(&s.key),
        "guardian": data(&s.guardian),
        "params": {
            "votingBlocks": quantity(u128::from(s.params.voting_blocks)),
            "timelockBlocks": quantity(u128::from(s.params.timelock_blocks)),
            "quorumBps": quantity(u128::from(s.params.quorum_bps)),
            "deposit": quantity(s.params.deposit),
        },
        "nextId": quantity(u128::from(s.next_id)),
        "proposals": proposals,
    }))
}

/// `orange_getProposals()`: the open proposals, in id order, each with its
/// live tally over the current validator set and every vote.
///
/// # Errors
/// A server error if the node fails.
pub fn proposals(node: &mut Node) -> Result<Value, RpcError> {
    let s = status_of(node)?;
    Ok(Value::Array(
        s.proposals.0.iter().map(proposal_json).collect(),
    ))
}

/// Whether the transaction `raw`, whose receipt is `receipt`, is an
/// `execute(id)` that ran in block `height`. A transaction the block records
/// but could not run has the receipt of the later block that ran it, if one
/// did (spec 20 §3.2), which says nothing of this block.
fn executes(receipt: &Receipt, raw: &[u8], id: u64, height: u64) -> bool {
    receipt.height == height
        && receipt.gas_used > 0
        && orange_eth::decode(raw).is_ok_and(|tx| {
            tx.to == Some(GOVERNANCE_ADDRESS)
                && Call::decode(&tx.input) == Some(Call::Execute { id })
        })
}

/// The hash whose receipt carries what executing proposal `id` in block
/// `height` logged: the block's system receipt for an execution at its end,
/// else the first `execute(id)` of the block that ran (spec 13 §9.7).
fn execution_receipt(node: &mut Node, id: u64, e: &Execution) -> Result<Value, RpcError> {
    let header = node.block_by_number(e.height)?.unwrap_or_default();
    if e.system {
        let block_hash = orange_eth::header::block_hash(&header, node.base(), keccak256);
        return Ok(json!(data(&keccak256(&system_receipt_preimage(
            &block_hash
        )))));
    }
    let found = header.tx_hashes.0.iter().find(|hash| {
        let receipt = node.receipt(hash).ok().flatten().unwrap_or_default();
        let raw = node.transaction(hash).ok().flatten().unwrap_or_default();
        executes(&receipt, &raw, id, e.height)
    });
    // A block a node no longer keeps has no transactions to show.
    Ok(found.map_or(Value::Null, |hash| json!(data(hash))))
}

/// `orange_getProposal(id)`: one open proposal; once executed, where it ran
/// (`status` `executed`, `executedAt`, and `transactionHash`, whose receipt
/// carries what it logged: the `execute` transaction, or the block's system
/// receipt for a fast-track proposal executed at the end of a block);
/// `null` once vetoed, failed or expired.
///
/// # Errors
/// Invalid params, or a server error if the node fails.
pub fn proposal(node: &mut Node, params: &[Value]) -> Result<Value, RpcError> {
    let id = parse_quantity(param_str(params, 0)?)?;
    let r = node.query(query::PROPOSAL, &orange_abi::Encode::to_bytes(&id))?;
    if r.status != 0 {
        let r = node.query(query::EXECUTED, &orange_abi::Encode::to_bytes(&id))?;
        if r.status != 0 {
            return Ok(Value::Null);
        }
        let e = Execution::from_bytes(&r.body)
            .ok()
            .ok_or(RpcError::server("the kernel's execution does not decode"))?;
        let hash = execution_receipt(node, id, &e)?;
        return Ok(json!({
            "id": quantity(u128::from(id)),
            "status": "executed",
            "executedAt": quantity(u128::from(e.height)),
            "atEndOfBlock": e.system,
            "transactionHash": hash,
        }));
    }
    let view = view_from(&r.body)
        .ok()
        .ok_or(RpcError::server("the kernel's proposal does not decode"))?;
    Ok(proposal_json(&view))
}

#[cfg(test)]
mod tests {
    use orange_abi::{Encode, Encoder};
    use orange_rlp::{encode_bytes, encode_list, encode_uint};

    use super::*;

    #[test]
    fn a_view_shows_delegators_and_governed_calls() {
        let view = ProposalView {
            proposal: Proposal {
                target: [7; 20],
                value: 5,
                gas: 21_000,
                ..Proposal::default()
            },
            delegators: Seq(vec![DelegatorBallot {
                delegator: [9; 20],
                support: false,
                weight: 3 << 64,
            }]),
            yes: 1 << 64,
            no: 3 << 64,
            total: 5 << 64,
            ..ProposalView::default()
        };
        let json = proposal_json(&view);
        assert_eq!(
            (&json["call"], &json["value"], &json["gas"]),
            (&json!(true), &json!("0x5"), &json!("0x5208"))
        );
        assert_eq!(
            json["delegators"],
            json!([{"delegator": data(&[9; 20]), "support": false, "weight": "0x30000000000000000"}])
        );
        // Stake past 2^64 gwei is shown whole.
        assert_eq!(
            json["tally"],
            json!({
                "yes": "0x10000000000000000",
                "no": "0x30000000000000000",
                "total": "0x50000000000000000",
            })
        );
    }

    /// `v` as a kernel from before 2026-12-24 encodes it.
    fn put_narrow(e: &mut Encoder, v: &ProposalView) {
        let low = |x: u128| u64::try_from(x).unwrap();
        let p = &v.proposal;
        let head = p.to_bytes();
        // The record's tally, value and gas are its last 72 bytes.
        e.raw(&head[..head.len() - 72]);
        for amount in [p.yes, p.no, p.total] {
            e.put(&low(amount));
        }
        e.put(&p.value).put(&p.gas);
        for amount in [v.yes, v.no, v.total] {
            e.put(&low(amount));
        }
        e.write_len(v.votes.0.len());
        for b in &v.votes.0 {
            e.put(&b.validator).put(&b.support).put(&low(b.weight));
        }
        e.write_len(v.delegators.0.len());
        for b in &v.delegators.0 {
            e.put(&b.delegator).put(&b.support).put(&low(b.weight));
        }
    }

    #[test]
    fn answers_of_a_kernel_with_u64_tallies_read() {
        let voted = ProposalView {
            proposal: Proposal {
                id: 1,
                target: [7; 20],
                data: vec![1, 2, 3],
                status: status::PASSED,
                yes: 9,
                no: 2,
                total: 12,
                value: 5,
                gas: 21_000,
                ..Proposal::default()
            },
            yes: 8,
            no: 3,
            total: 11,
            votes: Seq(vec![Ballot {
                validator: [4; 32],
                support: true,
                weight: 8,
            }]),
            delegators: Seq(vec![DelegatorBallot {
                delegator: [9; 20],
                support: false,
                weight: 3,
            }]),
        };
        let unvoted = ProposalView {
            proposal: Proposal {
                id: 2,
                target: GOVERNANCE_ADDRESS,
                ..Proposal::default()
            },
            total: 11,
            ..ProposalView::default()
        };
        for view in [&voted, &unvoted] {
            let mut e = Encoder::new();
            put_narrow(&mut e, view);
            let old = e.finish();
            assert_eq!(view_from(&old).as_ref(), Ok(view));
            assert_eq!(view_from(&view.to_bytes()).as_ref(), Ok(view));
            assert!(view_from(&old[..old.len() - 1]).is_err());
        }
        // The status, with every proposal's view in it.
        let status = GovernanceStatus {
            mode: mode::STAKE,
            next_id: 3,
            proposals: Seq(vec![unvoted, voted]),
            ..GovernanceStatus::default()
        };
        let mut e = Encoder::new();
        e.put(&status.mode).put(&status.key).put(&status.guardian);
        e.put(&status.params).put(&status.next_id);
        e.write_len(2);
        for view in &status.proposals.0 {
            put_narrow(&mut e, view);
        }
        let old = e.finish();
        assert_eq!(status_from(&old).as_ref(), Ok(&status));
        assert_eq!(status_from(&status.to_bytes()).as_ref(), Ok(&status));
        assert!(status_from(&old[..old.len() - 1]).is_err());
    }

    #[test]
    fn an_execution_ran_in_the_block_of_its_receipt() {
        let mut fields = Vec::new();
        encode_uint(0, &mut fields);
        encode_uint(1, &mut fields);
        encode_uint(100_000, &mut fields);
        encode_bytes(&GOVERNANCE_ADDRESS, &mut fields);
        encode_uint(0, &mut fields);
        encode_bytes(&Call::Execute { id: 3 }.encode(), &mut fields);
        for signature in [37, 1, 1] {
            encode_uint(signature, &mut fields);
        }
        let mut raw = Vec::new();
        encode_list(&fields, &mut raw);
        let ran = Receipt {
            height: 8,
            gas_used: 90_000,
            ..Receipt::default()
        };
        assert!(executes(&ran, &raw, 3, 8));
        // Another proposal's, a transaction that did not run, one that a
        // later block ran, and bytes that are no transaction.
        assert!(!executes(&ran, &raw, 4, 8));
        let failed = Receipt {
            gas_used: 0,
            ..ran.clone()
        };
        assert!(!executes(&failed, &raw, 3, 8));
        assert!(!executes(&ran, &raw, 3, 7));
        assert!(!executes(&ran, &[], 3, 8));
    }
}
