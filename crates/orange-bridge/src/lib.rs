//! The relayer side of the orange-to-Ethereum bridge (spec 17).
//!
//! A relayer moves two things from an orange node to Ethereum:
//!
//! - **State roots.** [`Submission::new`] turns a stored threshold
//!   certificate and the hash preimage of the proposal it certifies
//!   ([`finality_proof`]) into the light client's
//!   `submit(proposal, signature)` call, with the signature decompressed
//!   into its EIP-2537 encoding. The proposal's anchor names the
//!   height whose state root the light client then stores.
//! - **Messages.** [`sent_messages`] reads the outbox's `MessageSent` logs
//!   from receipts; [`slot_proof`] proves the outbox slot of a message against
//!   the state root of a recent height, and [`SlotProof::prove_calldata`] and
//!   [`execute_calldata`] build the inbox's `prove` and `execute` calls.
//!
//! - **Key rotations.** The orange chain's group key rotates (spec 15 §6.6): [`rotation`]
//!   and [`rotations_from`] read the handoffs the chain recorded, and
//!   [`Rotation::calldata`] builds `OrangeLightClientV2.rotate`, which moves a
//!   light client from one key set to the next. A version-2 certificate
//!   names its key set, and [`submission_covering_key`] picks one that
//!   verifies under the key set a light client holds, passing over, with
//!   the reason, any that names another or does not verify.
//!
//! - **Tokens.** [`tokens`] holds what the canonical token bridge of spec 21
//!   adds on top of both channels: its messages, the addresses of wrapped
//!   tokens, and the calls of users, owners and relayers.
//!
//! - **Messages between orange chains.** [`messages`] holds the messages,
//!   slots, proofs and calls of spec 26, which `orange relay` carries.
//!
//! [`verifier_args`], [`light_client_args`], [`verifier_v2_args`],
//! [`light_client_v2_args`] and [`InboxConfig`] encode the constructor
//! arguments of the contracts in `contracts/`.

#![forbid(unsafe_code)]

pub mod abi;
pub mod messages;
pub mod tokens;

use std::fmt;

use orange_abi::bridge::{
    FinalityProof, Message, OUTBOX_ADDRESS, anchor, message_key, message_slot, query,
};
use orange_abi::chain::Log;
use orange_abi::rotation::{
    Handoff, keys as rotation_keys, query as rotation_query, threshold_certificate,
};
use orange_abi::staking::{KeySetRecord, keys as staking_keys};
use orange_abi::types::{Address, Hash};
use orange_abi::{Decode, Encode, pieces};
use orange_node::store::CertifiedAnchor;
use orange_node::{Node, NodeError};
use orange_trie::{Proof, Terminal, bit, branch_hash, keccak256, leaf_hash};

use crate::abi::Value;

/// Why a relayer step failed.
#[derive(Debug)]
pub enum Error {
    /// A certificate or group key that does not decode (spec 12 §2, §7).
    Bls(orange_bls::Error),
    /// A proposal that does not hash to the certificate's block hash, or
    /// names another height.
    ProposalMismatch,
    /// A proposal without an anchor: a light client would refuse it.
    NoAnchor,
    /// A state proof that does not show the outbox slot holding the
    /// message hash: the message is not in the state at that height.
    NotCommitted,
    /// The chain holds no key set of this id with a usable group key.
    UnknownKeySet(u64),
    /// The node's handoff out of this key set is not from it, or not to a
    /// newer key set.
    BadHandoff(u64),
    /// A light client holding this key set is stranded: the chain never
    /// activated it and adopted a newer one, so it never hands off from it
    /// (spec 17 §5.4). Its owner recovers it with [`recovery`].
    Stranded(u64),
    /// The node failed.
    Node(NodeError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Bls(e) => write!(f, "bad certificate or key: {e:?}"),
            Error::ProposalMismatch => {
                f.write_str("the proposal is not the one the certificate names")
            }
            Error::NoAnchor => f.write_str("the proposal carries no anchor"),
            Error::NotCommitted => f.write_str("the message is not committed at that height"),
            Error::UnknownKeySet(id) => write!(f, "the chain holds no key set {id}"),
            Error::BadHandoff(id) => write!(
                f,
                "the handoff recorded out of key set {id} does not move to a newer one"
            ),
            Error::Stranded(id) => write!(
                f,
                "key set {id} was superseded and never hands off: the light client is stranded \
                 and its owner must recover it"
            ),
            Error::Node(e) => write!(f, "node: {e}"),
        }
    }
}

impl std::error::Error for Error {}

fn le64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap_or_default())
}

/// What a relayer submits to the light client for one certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Submission {
    /// The key set a version-2 certificate names; `None` for version 1.
    pub key_id: Option<u64>,
    /// The certified proposal's height.
    pub height: u64,
    /// The certified proposal's hash, the certificate's block hash.
    pub block_hash: Hash,
    /// The height the proposal anchors.
    pub anchor_height: u64,
    /// The state root of that height.
    pub anchor_root: Hash,
    /// The proposal's 192-byte hash preimage (spec 08 §4), which the light
    /// client takes as the proposal.
    pub proposal: Vec<u8>,
    /// The certificate's signature in EIP-2537 encoding.
    pub signature: [u8; 128],
}

impl Submission {
    /// The submission of `proof`, checked as the light client checks it
    /// except for the signature, which it decompresses.
    ///
    /// # Errors
    /// [`Error::Bls`] for a certificate that does not decode,
    /// [`Error::ProposalMismatch`] for a proposal it does not certify, or
    /// for anything but a hash preimage,
    /// [`Error::NoAnchor`] for one without an anchor.
    pub fn new(proof: &FinalityProof) -> Result<Submission, Error> {
        let certificate = threshold_certificate(&proof.certificate)
            .ok_or(Error::Bls(orange_bls::Error::UnsupportedVersion))?;
        let signature = signature_point(certificate.signature)?;
        let p = &proof.proposal;
        if p.len() != anchor::LENGTH
            || keccak256(p) != certificate.block_hash
            || le64(p, anchor::HEIGHT) != certificate.height
        {
            return Err(Error::ProposalMismatch);
        }
        let anchor_height = le64(p, anchor::ANCHOR_HEIGHT);
        if anchor_height == 0 {
            return Err(Error::NoAnchor);
        }
        Ok(Submission {
            key_id: (certificate.version == 2).then_some(certificate.key_id),
            height: certificate.height,
            block_hash: certificate.block_hash,
            anchor_height,
            anchor_root: p[anchor::ANCHOR_ROOT..anchor::ANCHOR_ROOT + 32]
                .try_into()
                .unwrap_or_default(),
            proposal: p.clone(),
            signature: orange_bls::evm::encode_g1(signature.point()),
        })
    }

    /// The light client's `submit(bytes,bytes)` calldata.
    #[must_use]
    pub fn calldata(&self) -> Vec<u8> {
        abi::call(
            "submit(bytes,bytes)",
            &[
                Value::Bytes(self.proposal.clone()),
                Value::Bytes(self.signature.to_vec()),
            ],
        )
    }
}

/// A compressed signature (48 bytes) as a point.
fn signature_point(bytes: &[u8]) -> Result<orange_bls::Signature, Error> {
    let bytes: [u8; 48] = bytes
        .try_into()
        .ok()
        .ok_or(Error::Bls(orange_bls::Error::InvalidLength))?;
    orange_bls::Signature::from_bytes(&bytes).map_err(Error::Bls)
}

/// The EIP-2537 encoding of a chain's compressed 96-byte group key, as the
/// verifier's constructor takes it.
///
/// # Errors
/// [`Error::Bls`] for a key that is not 96 bytes or does not decode.
pub fn group_key(compressed: &[u8]) -> Result<[u8; 256], Error> {
    let bytes: [u8; 96] = compressed
        .try_into()
        .ok()
        .ok_or(Error::Bls(orange_bls::Error::InvalidLength))?;
    Ok(orange_bls::evm::encode_g2(
        orange_bls::PublicKey::from_bytes(&bytes)
            .map_err(Error::Bls)?
            .point(),
    ))
}

/// Constructor arguments of `OrangeFinalityVerifierV1(uint64 chainId, bytes groupKey)`.
#[must_use]
pub fn verifier_args(chain_id: u64, group_key: &[u8; 256]) -> Vec<u8> {
    abi::encode(&[
        Value::uint(u128::from(chain_id)),
        Value::Bytes(group_key.to_vec()),
    ])
}

/// Constructor arguments of `OrangeLightClient(address verifier)`.
#[must_use]
pub fn light_client_args(verifier: &Address) -> Vec<u8> {
    abi::encode(&[Value::address(verifier)])
}

/// Constructor arguments of `OrangeFinalityVerifierV2(uint64 chainId)`.
#[must_use]
pub fn verifier_v2_args(chain_id: u64) -> Vec<u8> {
    abi::encode(&[Value::uint(u128::from(chain_id))])
}

/// Constructor arguments of `OrangeLightClientV2(address verifier, uint64
/// keyId, bytes key, uint64 epochBlocks, uint64 maxKeyAge, address owner)`:
/// the trusted key set to start from, in EIP-2537 encoding, the chain's
/// epoch length and key age, and the owner who recovers a stranded client
/// (spec 17 §5.4).
#[must_use]
pub fn light_client_v2_args(
    verifier: &Address,
    key_id: u64,
    key: &[u8; 256],
    epoch_blocks: u64,
    max_key_age: u64,
    owner: &Address,
) -> Vec<u8> {
    abi::encode(&[
        Value::address(verifier),
        Value::uint(u128::from(key_id)),
        Value::Bytes(key.to_vec()),
        Value::uint(u128::from(epoch_blocks)),
        Value::uint(u128::from(max_key_age)),
        Value::address(owner),
    ])
}

/// A recorded handoff, ready for `OrangeLightClientV2.rotate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    /// The key set handed off from.
    pub from: u64,
    /// The key set handed off to.
    pub to: u64,
    /// Its group key, compressed.
    pub key: Vec<u8>,
    /// Its group key in EIP-2537 encoding.
    pub key_eip2537: [u8; 256],
    /// The group signature of `from` in EIP-2537 encoding.
    pub signature: [u8; 128],
    /// The orange height that recorded the handoff.
    pub height: u64,
}

impl Rotation {
    /// The rotation of a recorded handoff, with its key and signature
    /// decompressed.
    ///
    /// # Errors
    /// [`Error::Bls`] for a key or signature that does not decode.
    pub fn new(handoff: &Handoff) -> Result<Rotation, Error> {
        let signature = signature_point(&handoff.signature)?;
        Ok(Rotation {
            from: handoff.from,
            to: handoff.to,
            key: handoff.key.clone(),
            key_eip2537: group_key(&handoff.key)?,
            signature: orange_bls::evm::encode_g1(signature.point()),
            height: handoff.height,
        })
    }

    /// The light client's `rotate(uint64,bytes,bytes)` calldata.
    #[must_use]
    pub fn calldata(&self) -> Vec<u8> {
        abi::call(
            "rotate(uint64,bytes,bytes)",
            &[
                Value::uint(u128::from(self.to)),
                Value::Bytes(self.key_eip2537.to_vec()),
                Value::Bytes(self.signature.to_vec()),
            ],
        )
    }
}

/// The handoff out of key set `from` that `node`'s chain recorded; `None` if
/// none was.
///
/// # Errors
/// [`Error::Node`] if the query fails, [`Error::Bls`] for a record that
/// does not decode.
pub fn rotation(node: &mut Node, from: u64) -> Result<Option<Rotation>, Error> {
    let r = node
        .query(rotation_query::HANDOFF, &from.to_bytes())
        .map_err(Error::Node)?;
    if r.status != 0 {
        return Ok(None);
    }
    let handoff = Handoff::from_bytes(&r.body)
        .ok()
        .ok_or(Error::Node(NodeError::Decode(rotation_query::HANDOFF)))?;
    Rotation::new(&handoff).map(Some)
}

/// The most handoffs [`rotations_from`] reads in one call.
pub const MAX_ROTATIONS: usize = 256;

/// The handoffs from key set `from` on, in order, at most [`MAX_ROTATIONS`]
/// of them: what a light client holding `from` submits to reach the
/// chain's active key set, or to come closer to it, after which a relayer
/// asks again from where the last one ends.
///
/// # Errors
/// As [`rotation`], [`Error::BadHandoff`] for a record out of a key set
/// that is not from it or not to a newer one, which no chain records, and
/// [`Error::Stranded`] when no handoff out of `from` is recorded and none
/// ever will be ([`stranded`]).
pub fn rotations_from(node: &mut Node, from: u64) -> Result<Vec<Rotation>, Error> {
    let chain = chain_of(from, &mut |at| rotation(node, at))?;
    if chain.is_empty() && stranded(node, from) {
        return Err(Error::Stranded(from));
    }
    Ok(chain)
}

/// Whether a light client holding key set `key_id` is stranded (spec 17
/// §5.4): `node`'s chain never activated that key set and has adopted a
/// newer one, so the active key never hands off to it, and no handoff out
/// of it is ever recorded. A key set the chain will still hand off to, the
/// current target, is not stranded: a client that took its rotation early
/// waits for the chain to catch up.
#[must_use]
pub fn stranded(node: &Node, key_id: u64) -> bool {
    let activated = node
        .state_get(&[rotation_keys::ACTIVATED, &key_id.to_be_bytes()].concat())
        .is_some();
    let adopted = node
        .state_get(rotation_keys::ADOPTED)
        .and_then(|bytes| u64::from_bytes(&bytes).ok());
    !activated && adopted.is_some_and(|newest| newest > key_id)
}

/// The group key of key set `key_id` as `node`'s chain adopted it.
fn adopted_key(node: &Node, key_id: u64) -> Option<orange_bls::PublicKey> {
    let key = [staking_keys::KEY_SET, &key_id.to_be_bytes()].concat();
    let bytes = pieces::read(&key, |k| node.state_get(k))?;
    let record = KeySetRecord::from_bytes(&bytes).ok()?;
    let key: [u8; 96] = record.group_key()?.try_into().ok()?;
    orange_bls::PublicKey::from_bytes(&key).ok()
}

/// What the owner of a stranded light client submits to recover it (spec
/// 17 §5.4): the handoff the chain recorded out of the client's previous
/// key set, with that key set's group key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    /// The client's previous key set, which signed the handoff.
    pub from_key: [u8; 256],
    /// The handoff out of it.
    pub rotation: Rotation,
}

impl Recovery {
    /// The light client's `recover(uint64,bytes,uint64,bytes,bytes)` calldata.
    #[must_use]
    pub fn calldata(&self) -> Vec<u8> {
        abi::call(
            "recover(uint64,bytes,uint64,bytes,bytes)",
            &[
                Value::uint(u128::from(self.rotation.from)),
                Value::Bytes(self.from_key.to_vec()),
                Value::uint(u128::from(self.rotation.to)),
                Value::Bytes(self.rotation.key_eip2537.to_vec()),
                Value::Bytes(self.rotation.signature.to_vec()),
            ],
        )
    }
}

/// The recovery of a light client stranded on key set `held` whose
/// previous key set (`previousKeyId()`) is `previous`: the handoff `node`'s
/// chain recorded out of `previous`, which moves the client past `held`.
/// `None` while the chain has recorded none, or one that does not move
/// past `held`, which the client would refuse.
///
/// # Errors
/// [`Error::UnknownKeySet`] if the chain holds no key set `previous`, and
/// as [`rotation`].
pub fn recovery(node: &mut Node, previous: u64, held: u64) -> Result<Option<Recovery>, Error> {
    let key = adopted_key(node, previous).ok_or(Error::UnknownKeySet(previous))?;
    let from_key = group_key(&key.to_bytes())?;
    Ok(rotation(node, previous)?
        .filter(|r| r.to > held)
        .map(|rotation| Recovery { from_key, rotation }))
}

/// The chain of handoffs from `from` that `fetch` reads one at a time:
/// each must leave the key set the previous one reached for a newer one,
/// so the chain ends, and it stops after [`MAX_ROTATIONS`].
fn chain_of(
    from: u64,
    fetch: &mut dyn FnMut(u64) -> Result<Option<Rotation>, Error>,
) -> Result<Vec<Rotation>, Error> {
    let mut out = Vec::new();
    let mut at = from;
    while out.len() < MAX_ROTATIONS
        && let Some(r) = fetch(at)?
    {
        if r.from != at || r.to <= at {
            return Err(Error::BadHandoff(at));
        }
        at = r.to;
        out.push(r);
    }
    Ok(out)
}

/// The configuration an `OrangeInbox` is deployed with (spec 17 §6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboxConfig {
    /// The light client.
    pub light_client: Address,
    /// The lowest nonce the inbox accepts.
    pub first_nonce: u64,
    /// The owner.
    pub owner: Address,
    /// The guardian.
    pub guardian: Address,
    /// Seconds between proving and executing a message.
    pub delay: u64,
    /// Rate-limit window in seconds.
    pub window: u64,
    /// Most messages executed per window.
    pub max_messages: u64,
    /// Most value executed per window.
    pub max_value: u128,
}

impl InboxConfig {
    /// The constructor arguments.
    #[must_use]
    pub fn constructor_args(&self) -> Vec<u8> {
        abi::encode(&[
            Value::address(&self.light_client),
            Value::uint(u128::from(self.first_nonce)),
            Value::address(&self.owner),
            Value::address(&self.guardian),
            Value::uint(u128::from(self.delay)),
            Value::uint(u128::from(self.window)),
            Value::uint(u128::from(self.max_messages)),
            Value::uint(self.max_value),
        ])
    }
}

/// The message hash (spec 17 §3).
#[must_use]
pub fn message_hash(message: &Message) -> Hash {
    keccak256(&message.encode())
}

/// The inbox's `Message` tuple of `message`.
pub(crate) fn message_value(message: &Message) -> Value {
    Value::Tuple(vec![
        Value::uint(u128::from(message.nonce)),
        Value::address(&message.sender),
        Value::address(&message.recipient),
        Value::uint(message.value),
        Value::Bytes(message.payload.clone()),
    ])
}

/// The inbox's `execute(Message)` calldata.
#[must_use]
pub fn execute_calldata(message: &Message) -> Vec<u8> {
    abi::call(
        "execute((uint64,address,address,uint256,bytes))",
        &[message_value(message)],
    )
}

/// A proof that the outbox slot of message `nonce` holds `message_hash` in
/// the state of the block at `height`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotProof {
    /// The message's nonce.
    pub nonce: u64,
    /// The height whose state root the proof leads to.
    pub height: u64,
    /// The message hash the slot holds.
    pub message_hash: Hash,
    /// The sibling hashes, root first (spec 10 §5).
    pub siblings: Vec<Hash>,
}

impl SlotProof {
    /// The slot proof of a state proof of `message_key(nonce)`.
    ///
    /// # Errors
    /// [`Error::NotCommitted`] if `proof` does not end at the leaf of that
    /// key holding `message_hash`.
    pub fn new(
        nonce: u64,
        height: u64,
        message_hash: Hash,
        proof: &Proof,
    ) -> Result<SlotProof, Error> {
        let leaf = Terminal::Leaf {
            path: keccak256(&message_key(nonce)),
            value_hash: keccak256(&message_hash),
        };
        if proof.terminal != leaf {
            return Err(Error::NotCommitted);
        }
        Ok(SlotProof {
            nonce,
            height,
            message_hash,
            siblings: proof.siblings.clone(),
        })
    }

    /// The state root this proof leads to, computed as the inbox computes it.
    #[must_use]
    pub fn root(&self) -> Hash {
        let path = keccak256(&message_key(self.nonce));
        let mut h = leaf_hash(keccak256, &path, &keccak256(&self.message_hash));
        for (i, sibling) in self.siblings.iter().enumerate().rev() {
            h = if bit(&path, i) {
                branch_hash(keccak256, sibling, &h)
            } else {
                branch_hash(keccak256, &h, sibling)
            };
        }
        h
    }

    /// The inbox's `prove(uint64,Message,bytes32[])` calldata for `message`.
    #[must_use]
    pub fn prove_calldata(&self, message: &Message) -> Vec<u8> {
        abi::call(
            "prove(uint64,(uint64,address,address,uint256,bytes),bytes32[])",
            &[
                Value::uint(u128::from(self.height)),
                message_value(message),
                Value::Words(self.siblings.clone()),
            ],
        )
    }
}

/// The messages the outbox logged in `logs` of chain `chain_id`, each with
/// the hash its log states.
#[must_use]
pub fn sent_messages(chain_id: u64, logs: &[Log]) -> Vec<(Message, Hash)> {
    logs.iter()
        .filter(|l| l.address == OUTBOX_ADDRESS)
        .filter_map(|l| Message::from_log(chain_id, &l.topics.0, &l.data))
        .collect()
}

/// The threshold certificate `node` stored for `height` and the proposal it
/// certifies; `None` if it stored none.
///
/// # Errors
/// [`Error::Node`] if the query fails.
pub fn finality_proof(node: &mut Node, height: u64) -> Result<Option<FinalityProof>, Error> {
    let r = node
        .query(query::FINALITY_PROOF, &height.to_bytes())
        .map_err(Error::Node)?;
    Ok((r.status == 0)
        .then(|| orange_abi::Decode::from_bytes(&r.body).ok())
        .flatten())
}

/// The submission with the highest anchor at or after `height` among the
/// certified proposals of `node` whose anchor the node still proves state
/// against: an anchor at or after [`Node::oldest_state`], which is within
/// [`Node::state_history`] blocks of the head and nearer when the blocks of
/// the window wrote more keys than history keeps (spec 20 §5.1). `None` if
/// there is none, as when every certificate anchors a height the node has
/// pruned: the next certificates anchor later heights, so a relayer asks
/// again. Only the newest [`MAX_SEARCH`] heights are looked at, whatever is
/// asked for and however much history the node keeps. [`slot_proof`] against
/// the anchor returned is `None` only while the node has not executed the
/// anchored block.
///
/// # Errors
/// [`Error::Node`] if a query fails.
pub fn submission_covering(node: &mut Node, height: u64) -> Result<Option<Submission>, Error> {
    Ok(covering(node, height, None)?.submission)
}

/// Why [`submission_covering_key`] passed over a stored certificate that
/// it would otherwise have chosen: the light client would revert the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// It names another key set, or none (`None`, version 1).
    OtherKeySet(Option<u64>),
    /// It names the light client's key set, but its signature does not
    /// verify under that key set's group key on this chain.
    BadSignature,
    /// It names the light client's key set, but anchors an epoch more than
    /// `max_key_age` past that key set's id, which the light client no
    /// longer trusts the key set for (spec 17 §5.3).
    KeyExpired,
}

impl fmt::Display for Skip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Skip::OtherKeySet(Some(id)) => write!(f, "the certificate names key set {id}"),
            Skip::OtherKeySet(None) => f.write_str("the certificate names no key set"),
            Skip::BadSignature => {
                f.write_str("the certificate does not verify under the key set it names")
            }
            Skip::KeyExpired => {
                f.write_str("the certificate anchors a height past its key set's age")
            }
        }
    }
}

/// What [`submission_covering_key`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Covering {
    /// The submission, if a certificate qualifies.
    pub submission: Option<Submission>,
    /// The certificates passed over, by height, highest first, each with
    /// why: what a relayer logs instead of sending a call that reverts.
    pub skipped: Vec<(u64, Skip)>,
}

/// The key set a version-2 light client holds: what a certificate must
/// verify under for its `submit` to pass (spec 17 §5.3).
struct HeldKey {
    id: u64,
    chain_id: u64,
    key: orange_bls::PublicKey,
    /// The chain's epoch length `L` and `max_key_age` `K` (spec 15 §2),
    /// which the light client was deployed with.
    epoch_blocks: u64,
    max_key_age: u64,
}

impl HeldKey {
    /// Whether the light client holding this key set takes `certificate`,
    /// whose proposal anchors `anchor`: it names this key set, the anchor's epoch is at
    /// most `K` past the key set's id, and its signature verifies under the
    /// group key over `message_v2` of this chain, as the light client
    /// checks it.
    fn check(&self, certificate: &[u8], anchor: u64) -> Result<(), Skip> {
        let certificate = threshold_certificate(certificate);
        let named = certificate.filter(|c| c.version == 2).map(|c| c.key_id);
        if named != Some(self.id) {
            return Err(Skip::OtherKeySet(named));
        }
        let epoch = anchor.saturating_sub(1) / self.epoch_blocks.max(1);
        if epoch > self.id.saturating_add(self.max_key_age) {
            return Err(Skip::KeyExpired);
        }
        let verifies = certificate
            .and_then(|c| Some((c.message(self.chain_id), signature_point(c.signature).ok()?)))
            .is_some_and(|(message, signature)| self.key.verify(&message, &signature));
        if verifies {
            Ok(())
        } else {
            Err(Skip::BadSignature)
        }
    }
}

/// [`submission_covering`] among the version-2 certificates that a light
/// client holding key set `key_id` takes: each candidate must name that key
/// set, anchor an epoch at most the chain's `max_key_age` past `key_id`,
/// and verify under its group key, which the relayer checks off chain
/// against the key set `node`'s chain adopted, so that a mislabelled,
/// expired or badly signed certificate costs no reverted call and a lower
/// anchor the light client takes is offered instead. The certificates it
/// passes over for that are in [`Covering::skipped`].
///
/// # Errors
/// [`Error::UnknownKeySet`] if the chain holds no such key set,
/// [`Error::Node`] if a query fails.
pub fn submission_covering_key(
    node: &mut Node,
    height: u64,
    key_id: u64,
) -> Result<Covering, Error> {
    let key = adopted_key(node, key_id).ok_or(Error::UnknownKeySet(key_id))?;
    let staking = node
        .state_get(b"meta/params")
        .and_then(|b| orange_abi::chain::GenesisParams::from_bytes(&b).ok())
        .unwrap_or_default()
        .staking;
    let held = HeldKey {
        id: key_id,
        chain_id: node.chain_id().map_err(Error::Node)?,
        key,
        epoch_blocks: staking.epoch_blocks,
        max_key_age: staking.max_key_age,
    };
    covering(node, height, Some(&held))
}

/// Most heights, the newest ones, whose certificates one search looks at.
pub const MAX_SEARCH: u64 = 4_096;

fn covering(node: &mut Node, height: u64, held: Option<&HeldKey>) -> Result<Covering, Error> {
    let top = node.finalized_height().map_err(Error::Node)?;
    // An anchor below the oldest state the node keeps cannot be proven
    // against, and a proposal anchors a height below its own (spec 17 §4),
    // so the proposals at or below that floor anchor nothing of use.
    let oldest = height.max(node.oldest_state());
    let mut found = Covering {
        submission: None,
        skipped: Vec::new(),
    };
    // Not past what one call may cost, on a node that keeps every state.
    let first = oldest
        .saturating_add(1)
        .max(top.saturating_sub(MAX_SEARCH - 1));
    for h in (first..=top).rev() {
        // A proposal anchors a height below its own, and one above `h` was
        // looked at under its own height.
        if found.above() >= h {
            break;
        }
        // The anchor is read in place; only a certificate that will be the
        // submission has the kernel read and hash its whole proposal.
        if let Some(candidate) = node.certified_anchor(h)
            && found.wants(oldest, h, &candidate, held)
            && let Some(proof) = finality_proof(node, h)?
        {
            found.take(&proof);
        }
    }
    Ok(found)
}

impl Covering {
    /// The height the submission found so far anchors, 0 without one.
    fn above(&self) -> u64 {
        self.submission.as_ref().map_or(0, |b| b.anchor_height)
    }

    /// Whether the certificate stored for `h` is to be the submission: its
    /// proposal anchors a height at or after `oldest`, above the submission
    /// found so far, and, with `held`, the light client holding it takes
    /// it; recorded in `skipped` if only the last fails.
    fn wants(
        &mut self,
        oldest: u64,
        h: u64,
        candidate: &CertifiedAnchor,
        held: Option<&HeldKey>,
    ) -> bool {
        if candidate.height < oldest || candidate.height <= self.above() {
            return false;
        }
        // Checked last, as only a certificate that would be chosen is worth a pairing.
        match held.map_or(Ok(()), |k| {
            k.check(&candidate.certificate, candidate.height)
        }) {
            Ok(()) => true,
            Err(skip) => {
                self.skipped.push((h, skip));
                false
            }
        }
    }

    /// Takes `proof` as the submission, unless it makes none.
    fn take(&mut self, proof: &FinalityProof) {
        if let Ok(submission) = Submission::new(proof) {
            self.submission = Some(submission);
        }
    }
}

/// The block parameter of `eth_getProof` for the state at `height`, on a
/// chain whose `orange_status` answers `base` (spec 20 §3.7): certificates,
/// light clients, and everything else in this crate count heights, while
/// the Ethereum methods count block numbers, which are `base` ahead of them
/// on a chain with an ancestor. The one place a relayer turns one into the
/// other.
#[must_use]
pub fn proof_block(base: u64, height: u64) -> u64 {
    base.saturating_add(height)
}

/// The proof of message `nonce`'s outbox slot against the state root of
/// `height`; `None` if `node` does not hold that height's state: before
/// [`Node::oldest_state`], which is within [`Node::state_history`] blocks
/// of the head and nearer when the window's blocks wrote more keys than
/// history keeps (spec 20 §5.1), or not executed yet.
///
/// # Errors
/// [`Error::NotCommitted`] if the message is not in that state,
/// [`Error::Node`] if a query fails.
pub fn slot_proof(node: &mut Node, nonce: u64, height: u64) -> Result<Option<SlotProof>, Error> {
    let message_hash = node
        .storage(&OUTBOX_ADDRESS, &message_slot(nonce))
        .map_err(Error::Node)?;
    let Some(proof) = node.state_proof_at(height, &message_key(nonce)) else {
        return Ok(None);
    };
    SlotProof::new(nonce, height, message_hash, &proof).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_display() {
        for (e, text) in [
            (
                Error::Bls(orange_bls::Error::InvalidPoint),
                "bad certificate or key: InvalidPoint",
            ),
            (
                Error::ProposalMismatch,
                "the proposal is not the one the certificate names",
            ),
            (Error::NoAnchor, "the proposal carries no anchor"),
            (
                Error::NotCommitted,
                "the message is not committed at that height",
            ),
            (Error::UnknownKeySet(7), "the chain holds no key set 7"),
            (
                Error::BadHandoff(3),
                "the handoff recorded out of key set 3 does not move to a newer one",
            ),
            (
                Error::Stranded(4),
                "key set 4 was superseded and never hands off: the light client is stranded \
                 and its owner must recover it",
            ),
            (
                Error::Node(NodeError::Decode("x")),
                "node: x returned an undecodable result",
            ),
        ] {
            assert_eq!(e.to_string(), text);
        }
    }

    /// A rotation from `from` to `to`, with placeholder key and signature.
    fn hop(from: u64, to: u64) -> Rotation {
        Rotation {
            from,
            to,
            key: Vec::new(),
            key_eip2537: [0; 256],
            signature: [0; 128],
            height: 0,
        }
    }

    #[test]
    fn a_chain_of_handoffs_only_moves_forward() {
        // A faulty node that hands key set 2 back to 1 would keep a relayer
        // reading the same two records for ever.
        let mut cyclic = |at: u64| Ok(Some(hop(at, if at == 2 { 1 } else { at + 1 })));
        assert!(matches!(
            chain_of(1, &mut cyclic),
            Err(Error::BadHandoff(2))
        ));
        // One that names another key set than the one asked for.
        let mut elsewhere = |at: u64| Ok(Some(hop(at + 5, at + 6)));
        assert!(matches!(
            chain_of(1, &mut elsewhere),
            Err(Error::BadHandoff(1))
        ));
        // One that never ends is read only so far.
        let mut endless = |at: u64| Ok(Some(hop(at, at + 1)));
        let chain = chain_of(3, &mut endless).unwrap();
        assert_eq!(chain.len(), MAX_ROTATIONS);
        assert_eq!(chain.last().unwrap().to, 3 + MAX_ROTATIONS as u64);
        // An honest chain ends where the node records no more.
        let mut short = |at: u64| Ok((at < 4).then(|| hop(at, at + 2)));
        let tos: Vec<u64> = chain_of(0, &mut short)
            .unwrap()
            .iter()
            .map(|r| r.to)
            .collect();
        assert_eq!(tos, [2, 4]);
        let mut failing = |_| Err(Error::NoAnchor);
        assert!(matches!(chain_of(0, &mut failing), Err(Error::NoAnchor)));
    }

    #[test]
    fn group_keys_decode_or_fail() {
        assert!(matches!(
            group_key(&[0; 95]),
            Err(Error::Bls(orange_bls::Error::InvalidLength))
        ));
        assert!(matches!(group_key(&[0; 96]), Err(Error::Bls(_))));
        let key = orange_bls::SecretKey::generate(&[1; 32], b"")
            .unwrap()
            .public_key();
        assert_eq!(
            group_key(&key.to_bytes()).unwrap(),
            orange_bls::evm::encode_g2(key.point())
        );
    }

    #[test]
    fn submissions_check_the_proposal_and_its_anchor() {
        let sk = orange_bls::SecretKey::generate(&[2; 32], b"").unwrap();
        let mut proposal = vec![0u8; 192];
        proposal[8..16].copy_from_slice(&9u64.to_le_bytes());
        let certify = |proposal: &[u8], height: u64| {
            let hash = keccak256(proposal);
            let signature = sk.sign(&orange_bls::certificate::message(1, height, &hash));
            let certificate = orange_bls::Certificate {
                height,
                block_hash: hash,
                signature,
            };
            FinalityProof {
                certificate: certificate.to_bytes().to_vec(),
                proposal: proposal.to_vec(),
            }
        };
        assert!(matches!(
            Submission::new(&certify(&proposal, 9)),
            Err(Error::NoAnchor)
        ));
        assert!(matches!(
            Submission::new(&certify(&proposal, 8)),
            Err(Error::ProposalMismatch)
        ));
        // A longer one that hashes right is not a hash preimage.
        assert!(matches!(
            Submission::new(&certify(&[proposal.as_slice(), &[0]].concat(), 9)),
            Err(Error::ProposalMismatch)
        ));
        let mut wrong = certify(&proposal, 9);
        wrong.proposal[100] = 1;
        assert!(matches!(
            Submission::new(&wrong),
            Err(Error::ProposalMismatch)
        ));
        assert!(matches!(
            Submission::new(&FinalityProof {
                certificate: vec![2],
                proposal
            }),
            Err(Error::Bls(_))
        ));
    }

    /// A version-2 certificate of height 9, anchoring 8, labelled key set
    /// `labelled` and signed by `sk` as key set `signed` on chain 1.
    fn signed_v2(sk: &orange_bls::SecretKey, signed: u64, labelled: u64) -> FinalityProof {
        certified_at(sk, signed, labelled, 9, 8)
    }

    /// [`signed_v2`] of a proposal at `height` anchoring `anchor`.
    fn certified_at(
        sk: &orange_bls::SecretKey,
        signed: u64,
        labelled: u64,
        height: u64,
        anchor: u64,
    ) -> FinalityProof {
        let mut proposal = vec![0u8; 192];
        proposal[8..16].copy_from_slice(&height.to_le_bytes());
        proposal[56..64].copy_from_slice(&anchor.to_le_bytes());
        let hash = keccak256(&proposal);
        let certificate = orange_bls::certificate::CertificateV2 {
            key_id: labelled,
            height,
            block_hash: hash,
            signature: sk.sign(&orange_bls::certificate::message_v2(
                1, signed, height, &hash,
            )),
        };
        FinalityProof {
            certificate: certificate.to_bytes().to_vec(),
            proposal,
        }
    }

    #[test]
    fn relayers_check_certificates_against_the_held_key_set() {
        let sk = orange_bls::SecretKey::generate(&[3; 32], b"").unwrap();
        let proof = signed_v2(&sk, 4, 4);
        // A light client holding key set 4 takes it; one holding another key
        // set, or the same id under another key or chain, would revert.
        // Epochs of 2 blocks, so the anchor, 8, is in epoch 3; key sets are
        // trusted for 1 epoch past their own.
        let held = |id: u64, chain_id: u64, key: orange_bls::PublicKey| HeldKey {
            id,
            chain_id,
            key,
            epoch_blocks: 2,
            max_key_age: 1,
        };
        assert_eq!(
            held(4, 1, sk.public_key()).check(&proof.certificate, 8),
            Ok(())
        );
        assert_eq!(
            held(5, 1, sk.public_key()).check(&proof.certificate, 8),
            Err(Skip::OtherKeySet(Some(4)))
        );
        let other = orange_bls::SecretKey::generate(&[5; 32], b"").unwrap();
        assert_eq!(
            held(4, 1, other.public_key()).check(&proof.certificate, 8),
            Err(Skip::BadSignature)
        );
        assert_eq!(
            held(4, 2, sk.public_key()).check(&proof.certificate, 8),
            Err(Skip::BadSignature)
        );
        // Signed as key set 5 but labelled 4: mislabelled, refused.
        assert_eq!(
            held(4, 1, sk.public_key()).check(&signed_v2(&sk, 5, 4).certificate, 8),
            Err(Skip::BadSignature)
        );
        let hash = keccak256(&proof.proposal);
        let v1 = orange_bls::Certificate {
            height: 9,
            block_hash: hash,
            signature: sk.sign(&orange_bls::certificate::message(1, 9, &hash)),
        };
        let v1 = FinalityProof {
            certificate: v1.to_bytes().to_vec(),
            proposal: proof.proposal.clone(),
        };
        assert_eq!(
            held(4, 1, sk.public_key()).check(&v1.certificate, 8),
            Err(Skip::OtherKeySet(None))
        );
        // Key set 2 is trusted up to epoch 3, key set 1 only up to epoch 2:
        // the light client would revert `KeyExpired`, before any pairing.
        assert_eq!(
            held(2, 1, sk.public_key()).check(&signed_v2(&sk, 2, 2).certificate, 8),
            Ok(())
        );
        assert_eq!(
            held(1, 1, other.public_key()).check(&signed_v2(&sk, 1, 1).certificate, 8),
            Err(Skip::KeyExpired)
        );
        for (skip, text) in [
            (
                Skip::OtherKeySet(Some(3)),
                "the certificate names key set 3",
            ),
            (Skip::OtherKeySet(None), "the certificate names no key set"),
            (
                Skip::BadSignature,
                "the certificate does not verify under the key set it names",
            ),
            (
                Skip::KeyExpired,
                "the certificate anchors a height past its key set's age",
            ),
        ] {
            assert_eq!(skip.to_string(), text);
        }
    }

    #[test]
    fn relayers_pass_over_anchors_past_the_held_key_sets_age() {
        let sk = orange_bls::SecretKey::generate(&[3; 32], b"").unwrap();
        // Key set 1, still signing in epoch 3 while handoffs fail, is
        // trusted for anchors up to epoch 2, height 6, with epochs of 2
        // blocks and `max_key_age` 1.
        let held = HeldKey {
            id: 1,
            chain_id: 1,
            key: sk.public_key(),
            epoch_blocks: 2,
            max_key_age: 1,
        };
        let mut found = Covering {
            submission: None,
            skipped: Vec::new(),
        };
        // From the top down, as `covering` walks: the highest anchor would
        // revert `KeyExpired`, so the next one down is the submission.
        for (h, anchor) in [(9, 8), (7, 6), (6, 5)] {
            let proof = certified_at(&sk, 1, 1, h, anchor);
            let candidate = CertifiedAnchor {
                certificate: proof.certificate.clone(),
                height: anchor,
            };
            if found.wants(3, h, &candidate, Some(&held)) {
                found.take(&proof);
            }
        }
        // One whose proof the kernel hashes to something else changes nothing.
        let mut torn = certified_at(&sk, 1, 1, 7, 6);
        torn.proposal[100] = 1;
        found.take(&torn);
        assert_eq!(found.submission.map(|s| s.anchor_height), Some(6));
        assert_eq!(found.skipped, vec![(9, Skip::KeyExpired)]);
    }

    #[test]
    fn version_two_submissions_and_rotations() {
        let sk = orange_bls::SecretKey::generate(&[3; 32], b"").unwrap();
        let proof = signed_v2(&sk, 4, 4);
        let s = Submission::new(&proof).unwrap();
        assert_eq!((s.key_id, s.height, s.anchor_height), (Some(4), 9, 8));
        let mut bad = proof.clone();
        bad.certificate[49..].fill(0xFF);
        assert!(matches!(
            Submission::new(&bad),
            Err(Error::Bls(orange_bls::Error::InvalidPoint))
        ));
        let next = orange_bls::SecretKey::generate(&[4; 32], b"")
            .unwrap()
            .public_key();
        let handoff = Handoff {
            from: 4,
            to: 5,
            key: next.to_bytes().to_vec(),
            signature: sk
                .sign(&orange_bls::certificate::rotation_message(1, 5, &next))
                .to_bytes()
                .to_vec(),
            height: 30,
        };
        let r = Rotation::new(&handoff).unwrap();
        assert_eq!((r.from, r.to, r.height), (4, 5, 30));
        assert_eq!(r.key_eip2537, orange_bls::evm::encode_g2(next.point()));
        assert_eq!(
            &r.calldata()[..4],
            &keccak256(b"rotate(uint64,bytes,bytes)")[..4]
        );
        let short = Handoff {
            signature: vec![1; 47],
            ..handoff.clone()
        };
        assert!(matches!(
            Rotation::new(&short),
            Err(Error::Bls(orange_bls::Error::InvalidLength))
        ));
        let bad_key = Handoff {
            key: vec![0; 96],
            ..handoff
        };
        assert!(matches!(Rotation::new(&bad_key), Err(Error::Bls(_))));
        assert_eq!(verifier_v2_args(7), abi::encode(&[Value::uint(7)]));
        assert_eq!(
            light_client_v2_args(&[1; 20], 2, &[3; 256], 16, 2, &[4; 20]).len(),
            32 * 6 + 32 + 256
        );
    }

    #[test]
    fn slot_proofs_need_the_message_leaf() {
        let mut trie = orange_trie::Trie::new();
        trie.insert(&message_key(1), &[7; 32]);
        trie.insert(b"other", b"x");
        let proof = trie.prove(&message_key(1));
        let slot = SlotProof::new(1, 5, [7; 32], &proof).unwrap();
        assert_eq!(slot.root(), trie.root());
        assert!(matches!(
            SlotProof::new(1, 5, [8; 32], &proof),
            Err(Error::NotCommitted)
        ));
        assert!(matches!(
            SlotProof::new(2, 5, [7; 32], &trie.prove(&message_key(2))),
            Err(Error::NotCommitted)
        ));
    }
}
