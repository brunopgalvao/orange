//! The reference driver: Simplex consensus (spec 08). Views rotate through
//! the validator set; a leader proposes a block extending the notarized tip,
//! validators vote, a quorum of stake notarizes, a second quorum of finalize
//! votes finalizes the block and every ancestor. A quorum for any view at or
//! above the current one moves a node past it, and a node that hears from a
//! peer stuck in an older view sends it the certificates that let it catch
//! up, so validators that drifted apart converge. With staking, views belong
//! to epochs: the set of each epoch votes in its views, and a node enters
//! the next epoch's first view once it has executed the epoch's last block.
//! With one validator it degenerates into a paced single-node chain, which
//! is what `orange dev` runs.

use alloc::vec::Vec;

use orange_abi::bridge::FinalityProof;
use orange_abi::chain::consensus::{
    EQUIVOCATION_PENALTY, KEY_ROLE, KIND_FETCH, KIND_FINALIZE, KIND_PROPOSE, KIND_VOTE,
    MAX_BACKOFF, MAX_DRIFT_MS, MAX_EVIDENCE, MAX_PROPOSAL_BYTES, MAX_VIEWS_AHEAD, TOPIC,
    identity_preimage, leader, max_message_bytes, propose_timer, signing_preimage, timeout_timer,
    timer_view, view_timeout_ms,
};
use orange_abi::chain::{
    AheadSigned, BLOCK_GAS_LIMIT, BlockHeader, Certificate, ConsensusMessage, Evidence,
    GenesisParams, LiveSigner, Participation, Proposal, Signature, SignedHash, SignedVote,
    SigningGuard, SimplexState, SyncParts, SyncRequest, SyncResponse, keys, proposal_hash,
};
use orange_abi::codec::Seq;
use orange_abi::rotation::threshold_certificate;
use orange_abi::staking::{MAX_DKG, PartialShare, epoch_end, epoch_of, first_view, view_epoch};
use orange_abi::types::{Block, Effect, Hash, Input, MigrateArgs};
use orange_abi::{Decode, Encode};

use crate::{dkg, persist, rotation, staking, state, stf, tx};

const STATE_KEY: &[u8] = b"simplex/state";
/// The certificate that justified entering the current view.
const ENTRY_KEY: &[u8] = b"simplex/entry";
/// The certificate that made the current tip the tip.
const TIP_KEY: &[u8] = b"simplex/tip";
/// Evidence found here that can still punish its offender, at most one
/// record per offender (spec 08 §9).
const PENDING_EVIDENCE_KEY: &[u8] = b"simplex/evidence";
/// Messages for views of the epoch after this node's, each the delivering
/// peer and the signer followed by the payload.
const FUTURE_KEY: &[u8] = b"simplex/future";
/// Most messages kept for a later epoch.
const FUTURE_CAP: usize = 64;
/// Most messages kept for a later epoch from one signer.
const FUTURE_PER_SIGNER: usize = 4;
/// Most bytes of messages kept for a later epoch from one signer: a proposal
/// of the longest that gets votes, with its signature or a certificate.
const FUTURE_SIGNER_BYTES: usize = MAX_PROPOSAL_BYTES + (1 << 16);
/// Most bytes of messages kept for a later epoch: as many signers' as fill
/// `FUTURE_CAP`. A step reads and writes them all at once, and one that ran
/// out of memory on them would keep this node out of the epoch for good.
const FUTURE_BYTES: usize = FUTURE_CAP / FUTURE_PER_SIGNER * FUTURE_SIGNER_BYTES;
/// What validators signed for views more than `MAX_VIEWS_AHEAD` past this
/// node's (spec 08 §5), until the node comes near those views.
const AHEAD_KEY: &[u8] = b"simplex/ahead";
/// Most messages kept there from one signer, those of its highest views: an
/// honest one signs at most four in a view.
const AHEAD_PER_SIGNER: usize = 16;
/// Whether the outstanding sync request was sent for a message nobody
/// known signed, so any verified trigger may replace it.
const WEAK_SYNC_KEY: &[u8] = b"simplex/weak_sync";
/// The last tip found to link to the finalized head through proposals this
/// node holds (spec 08 §7a), so that a longer chain on it is not walked again.
const LINKED_KEY: &[u8] = b"simplex/linked";
/// The height a restarted node re-executes its own finalized blocks up to
/// (spec 08 §7), while it does; 0 or absent otherwise.
const REPLAY_KEY: &[u8] = b"simplex/replay";
/// The views at or above the current one that this node asked a leader for
/// its tip in (spec 08 §5a), so that it asks at most once per view. A list
/// rather than the highest view asked in, which one proposal of a view far
/// ahead could raise past every view this node would still ask in.
const FETCHED_KEY: &[u8] = b"simplex/fetched2";
/// How many views past its current one a node asks a leader for its tip in.
const FETCH_AHEAD: u64 = 1;
/// The block log (spec 22 §5): per finalized height, under `local/` in chain
/// state so that it reaches the disk with the block it names, the proposal,
/// its finalize certificate and its threshold certificate. A node whose
/// chain state is ahead of its tables takes the heights between from here.
const LOG_PROPOSAL: &[u8] = b"local/log/prop/";
const LOG_CERTIFICATE: &[u8] = b"local/log/cert/";
const LOG_THRESHOLD: &[u8] = b"local/log/bcert/";
/// Heights the block log keeps behind the finalized head.
const LOG_WINDOW: u64 = 64;
/// The signing guard of a node that started without a signing record
/// (spec 08 §7b), while it lasts; an empty value once it is over.
const GUARD_KEY: &[u8] = b"simplex/guard";
/// Most signers the signing guard counts at once.
const LIVE_CAP: usize = 256;
/// The threshold certificates of sync responses (spec 08 §7a), each until
/// the block it is for has executed: only then does chain state say which
/// key was in force for it.
const UNPROVEN_KEY: &[u8] = b"simplex/unproven";
const ZERO: Hash = [0; 32];

/// The hash of `p` (spec 08 §4), which votes sign and parents link to.
fn hash_of(p: &Proposal) -> Hash {
    proposal_hash(&state::keccak256, p)
}

/// The block the host executes for finalized proposal `p`.
fn block_of(p: Proposal) -> Block {
    let header = BlockHeader {
        height: p.height,
        parent_hash: p.parent,
        timestamp_ms: p.timestamp_ms,
        ..BlockHeader::default()
    };
    let participation = Participation {
        evidence: p.evidence,
        dkg: p.dkg,
    }
    .to_bytes();
    Block {
        header: header.to_bytes(),
        txs: p.txs,
        participation,
    }
}

/// The block this node finalized at `height`, exactly as the host was
/// asked to execute it, while the driver's tables keep its proposal (spec
/// 22 §8.1): what `trace_block` executes again (spec 20 §9).
pub fn finalized_block(height: u64) -> Option<Block> {
    Ctx::finalized_proposal(height).map(block_of)
}

/// The anchor a leader puts in its proposal (spec 08 §5): its executed
/// head and that block's state root, or none before the first block.
fn anchor() -> (u64, Hash) {
    state::height()
        .and_then(|h| state::block_by_number(h).map(|b| (h, b.state_root)))
        .unwrap_or((0, ZERO))
}

/// Whether a shareholder signs the certificate of `p` (spec 08 §6a): its
/// anchor is none, or names a block below it that this node has executed,
/// with that block's state root. A certificate therefore vouches for the
/// anchor as it does for the proposal (spec 17 §4).
fn anchored(p: &Proposal) -> bool {
    if p.anchor_height == 0 {
        return p.anchor_root == ZERO;
    }
    p.anchor_height < p.height
        && state::block_by_number(p.anchor_height).is_some_and(|b| b.state_root == p.anchor_root)
}

/// `query::FINALITY_PROOF` (spec 17 §5): the threshold certificate this
/// node stored for `height` and the hash preimage of the proposal it
/// certifies, all a light client needs of it.
pub fn finality_proof(height: u64) -> Option<FinalityProof> {
    let certificate = persist::get_raw(&key(b"bcert/", &[&height.to_le_bytes()]))?;
    let hash = threshold_certificate(&certificate)?.block_hash;
    let proposal = Ctx::proposal(&hash)?;
    Some(FinalityProof {
        certificate,
        proposal: proposal.hash_preimage(&state::keccak256).to_vec(),
    })
}

/// The persisted driver state.
pub fn load() -> SimplexState {
    persist::get(STATE_KEY).unwrap_or(SimplexState {
        view: 1,
        ..SimplexState::default()
    })
}

fn save(s: &SimplexState) {
    persist::set(STATE_KEY, s);
}

/// `kernel_migrate`: adopts the previous kernel's driver state when it decodes.
pub fn migrate(args: &MigrateArgs) {
    match SimplexState::from_bytes(&args.driver_state) {
        Ok(s) => save(&s),
        Err(_) => orange_guest::trap(),
    }
}

fn key(prefix: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut k = prefix.to_vec();
    for p in parts {
        k.extend_from_slice(p);
    }
    k
}

/// Most proposals one sync response carries, give or take one batch.
const SYNC_BATCH: u64 = 16;

/// Most bytes of encoded proposals one sync response carries, unless the
/// shortest batch it can carry is longer (spec 08 §7a): half a frame of
/// spec 09 §2, which leaves the rest for the certificates.
const SYNC_BYTES: usize = 8 << 20;

/// A validator set as ids and weights, in leader-rotation order.
type Set = Vec<(Hash, u64)>;

/// Whether `votes`, with distinct indices into `set`, weigh more than two
/// thirds of the set's total weight (spec 08 §1). Repeated or out-of-range
/// indices count nothing.
fn is_quorum(set: &Set, votes: &[SignedVote]) -> bool {
    weighs_quorum(set, votes.iter().map(|v| v.validator))
}

/// Whether the distinct validators of `indices` into `set` weigh more than
/// two thirds of its total weight.
fn weighs_quorum(set: &Set, indices: impl Iterator<Item = u32>) -> bool {
    let total: u128 = set.iter().map(|v| u128::from(v.1)).sum();
    let mut seen = alloc::vec![false; set.len()];
    let mut weight = 0u128;
    for validator in indices {
        let i = validator as usize;
        if let Some(slot) = seen.get_mut(i)
            && !*slot
        {
            *slot = true;
            weight += u128::from(set[i].1);
        }
    }
    weight * 3 > total * 2
}

/// The length of `n` in ULEB128, as the canonical encoding writes lengths.
fn uleb_len(n: usize) -> usize {
    let mut len = 1;
    let mut rest = n >> 7;
    while rest != 0 {
        len += 1;
        rest >>= 7;
    }
    len
}

/// The length of a `bytes` value of `len` bytes in the canonical encoding.
pub fn bytes_len(len: usize) -> usize {
    uleb_len(len) + len
}

/// The length of `p` encoded, without encoding it: its fixed fields, then
/// each list as its count followed by its items.
fn encoded_len(p: &Proposal) -> usize {
    let bytes = |items: &[Vec<u8>]| {
        uleb_len(items.len()) + items.iter().map(|b| bytes_len(b.len())).sum::<usize>()
    };
    let evidence: usize = p.evidence.0.iter().map(|e| e.to_bytes().len()).sum();
    96 + bytes(&p.txs.0) + uleb_len(p.evidence.0.len()) + evidence + bytes(&p.dkg.0)
}

/// One driver step's working set.
struct Ctx {
    s: SimplexState,
    chain_id: u64,
    params: GenesisParams,
    /// The epoch of the current view.
    epoch: u64,
    /// The validator set of `epoch`.
    set: Set,
    effects: Vec<Effect>,
    /// The peer the current input came from, if it came from one.
    peer: Option<Hash>,
}

impl Ctx {
    fn open() -> Ctx {
        let mut s = load();
        s.now_ms = persist::time_now();
        let params = state::params();
        let mut c = Ctx {
            s,
            chain_id: state::chain_id(),
            params,
            epoch: 0,
            set: Vec::new(),
            effects: Vec::new(),
            peer: None,
        };
        c.load_set();
        c
    }

    /// The epoch this node works in: its view's, unless chain state has not
    /// reached that epoch (a node that lost its chain state), then the epoch
    /// of the next block to execute, whose set it knows.
    fn load_set(&mut self) {
        let blocks = self.params.staking.epoch_blocks;
        self.epoch = if blocks == 0 {
            0
        } else {
            view_epoch(self.s.view).min(epoch_of(state::height().unwrap_or(0) + 1, blocks))
        };
        self.set = staking::set_entries_in(blocks, self.epoch).unwrap_or_default();
    }

    fn n(&self) -> usize {
        self.set.len()
    }

    /// The epoch of `view`: its high 32 bits with staking, always 0 without.
    fn view_epoch(&self, view: u64) -> u64 {
        if self.params.staking.epoch_blocks == 0 {
            0
        } else {
            view_epoch(view)
        }
    }

    /// The last height of `epoch`, with staking.
    fn epoch_end(&self, epoch: u64) -> Option<u64> {
        let blocks = self.params.staking.epoch_blocks;
        (blocks != 0).then(|| epoch_end(epoch, blocks))
    }

    /// Whether `p` extends its epoch's last block: a suffix proposal, which
    /// only finalizes that block and is never executed (spec 08 §3a).
    fn is_suffix(&self, p: &Proposal) -> bool {
        self.epoch_end(self.view_epoch(p.view))
            .is_some_and(|end| p.height > end)
    }

    /// The validator set of the epoch of `view`, if this node knows it.
    fn set_for(&self, view: u64) -> Option<Set> {
        let epoch = self.view_epoch(view);
        if epoch == self.epoch {
            Some(self.set.clone())
        } else {
            staking::set_entries_in(self.params.staking.epoch_blocks, epoch)
        }
    }

    fn quorum(&self, view: u64, votes: &[SignedVote]) -> bool {
        self.set_for(view).is_some_and(|set| is_quorum(&set, votes))
    }

    fn is_leader(&self, view: u64) -> bool {
        self.n() > 0
            && self.view_epoch(view) == self.epoch
            && self.s.me == Some(leader(view, self.n()) as u32)
    }

    fn message_hash(&self, kind: u8, view: u64, hash: &Hash) -> Hash {
        state::keccak256(&signing_preimage(kind, self.chain_id, view, hash))
    }

    fn signer(&self, kind: u8, view: u64, hash: &Hash, sig: &Signature) -> Option<Hash> {
        tx::recover_pubkey(&self.message_hash(kind, view, hash), &sig.0)
            .map(|pubkey| state::keccak256(&pubkey))
    }

    /// Who signed `kind(view, hash)`, as an index into the set of the view's epoch.
    fn verify(&self, kind: u8, view: u64, hash: &Hash, sig: &Signature) -> Option<u32> {
        let set = self.set_for(view)?;
        let id = self.signer(kind, view, hash, sig)?;
        set.iter().position(|v| v.0 == id).map(|i| i as u32)
    }

    /// Signs `kind(view, hash)` with the consensus key, unless the signing
    /// guard forbids it (spec 08 §7b): it never forbids a timeout vote, which
    /// conflicts with nothing.
    fn sign(&self, kind: u8, view: u64, hash: &Hash) -> Option<Signature> {
        if !(kind == KIND_VOTE && *hash == ZERO) && self.guarded(view) {
            return None;
        }
        persist::sign(KEY_ROLE, &self.message_hash(kind, view, hash))
    }

    /// The signing guard, while it lasts.
    fn guard() -> Option<SigningGuard> {
        persist::get_raw(GUARD_KEY)
            .filter(|b| !b.is_empty())
            .map(|b| SigningGuard::from_bytes(&b).unwrap_or_else(|_| orange_guest::trap()))
    }

    /// Whether the signing guard keeps this node from proposing, voting for
    /// a proposal or finalizing in `view` (spec 08 §7b): until it has
    /// witnessed a view `w`, in every view; then in the views up to `w + 1`
    /// and, with epochs, in the first view of the epoch after `w`'s, the
    /// views a record it lost can have covered.
    fn guarded(&self, view: u64) -> bool {
        Self::guard().is_some_and(|g| {
            g.witnessed == 0
                || view < g.witnessed + 2
                || (self.params.staking.epoch_blocks != 0
                    && view == first_view(view_epoch(g.witnessed) + 1))
        })
    }

    /// Ends the signing guard once the current view is past every view it
    /// covers (spec 08 §7b).
    fn expire_guard(&self) {
        let view = self.s.view;
        if Self::guard().is_some_and(|g| {
            g.witnessed != 0
                && view >= g.witnessed + 2
                && (self.params.staking.epoch_blocks == 0
                    || view > first_view(view_epoch(g.witnessed) + 1))
        }) {
            persist::set_raw(GUARD_KEY, &[]);
        }
    }

    /// Counts `validator`'s proposal, block vote or timeout vote of `view`
    /// toward the view the signing guard witnesses (spec 08 §7b): when the
    /// guard has witnessed none yet, `view` is the current view or a later
    /// one of the current epoch, and the message came from its signer itself
    /// (`own` for this node's own). Once the signers of one view weigh a
    /// quorum, that view is witnessed; when it is view 1 and nothing has been
    /// executed, the chain is new and the guard ends there.
    fn witness(&mut self, view: u64, validator: u32, own: bool) {
        let Some(mut g) = Self::guard() else { return };
        let delivered = own
            || self
                .peer
                .is_some_and(|p| self.set.get(validator as usize).is_some_and(|v| v.0 == p));
        if g.witnessed != 0
            || view < self.s.view
            || self.view_epoch(view) != self.epoch
            || !delivered
        {
            return;
        }
        let current = self.s.view;
        g.live.0.retain(|e| e.view >= current);
        if !g
            .live
            .0
            .iter()
            .any(|e| (e.view, e.validator) == (view, validator))
        {
            g.live.0.push(LiveSigner { view, validator });
            g.live.0.sort_by_key(|e| e.view);
            g.live.0.truncate(LIVE_CAP);
        }
        let signers = g
            .live
            .0
            .iter()
            .filter(|e| e.view == view)
            .map(|e| e.validator);
        if weighs_quorum(&self.set, signers) {
            if view == 1 && state::height().unwrap_or(0) == 0 {
                persist::set_raw(GUARD_KEY, &[]);
                return;
            }
            g.witnessed = view;
            g.live = Seq(Vec::new());
        }
        persist::set(GUARD_KEY, &g);
    }

    /// Learns this node's validator index by signing a fixed message; none
    /// while its view is in an epoch whose set it does not know yet.
    fn identify(&self) -> Option<u32> {
        if self.view_epoch(self.s.view) != self.epoch {
            return None;
        }
        let msg = state::keccak256(&identity_preimage(self.chain_id));
        let sig = persist::sign(KEY_ROLE, &msg)?;
        let pubkey = tx::recover_pubkey(&msg, &sig.0)?;
        let id = state::keccak256(&pubkey);
        self.set.iter().position(|v| v.0 == id).map(|i| i as u32)
    }

    fn broadcast(&mut self, m: &ConsensusMessage) {
        self.effects.push(Effect::Broadcast {
            topic: TOPIC,
            payload: m.to_bytes(),
        });
    }

    fn proposal(hash: &Hash) -> Option<Proposal> {
        persist::get(&key(b"prop/", &[hash]))
    }

    fn store_proposal(hash: &Hash, proposal: &Proposal) {
        persist::set(&key(b"prop/", &[hash]), proposal);
    }

    /// Records a vote under `prefix` for `(view, hash)`.
    fn add_vote(prefix: &[u8], view: u64, hash: &Hash, vote: SignedVote) {
        let k = key(prefix, &[&view.to_le_bytes(), hash]);
        let mut votes: Seq<SignedVote> = persist::get(&k).unwrap_or_default();
        if !votes.0.iter().any(|v| v.validator == vote.validator) {
            votes.0.push(vote);
            persist::set(&k, &votes);
        }
    }

    fn votes(prefix: &[u8], view: u64, hash: &Hash) -> Seq<SignedVote> {
        persist::get(&key(prefix, &[&view.to_le_bytes(), hash])).unwrap_or_default()
    }

    /// Keeps threshold partial signatures for `(view, hash)`, one per key
    /// set and shareholder. Answers whether any was new.
    fn add_partials(view: u64, hash: &Hash, new: Vec<PartialShare>) -> bool {
        if new.is_empty() {
            return false;
        }
        let k = key(b"part/", &[&view.to_le_bytes(), hash]);
        let mut partials: Seq<PartialShare> = persist::get(&k).unwrap_or_default();
        let before = partials.0.len();
        for partial in new {
            if !partials
                .0
                .iter()
                .any(|p| (p.key_set, p.index) == (partial.key_set, partial.index))
            {
                partials.0.push(partial);
            }
        }
        let grew = partials.0.len() != before;
        if grew {
            persist::set(&k, &partials);
        }
        grew
    }

    /// The threshold certificate this node stored for `height`.
    fn threshold_of(height: u64) -> Option<Vec<u8>> {
        persist::get_raw(&key(b"bcert/", &[&height.to_le_bytes()]))
    }

    /// The vote certificate that finalized `height`.
    fn certificate_of(height: u64) -> Option<Certificate> {
        persist::get(&key(b"cert/", &[&height.to_le_bytes()]))
    }

    /// Whether `hash` was finalized at `height` and has no threshold
    /// certificate yet.
    fn uncertified(height: u64, hash: &Hash) -> bool {
        persist::get::<Hash>(&key(b"final/", &[&height.to_le_bytes()])) == Some(*hash)
            && Self::threshold_of(height).is_none()
    }

    /// Stores `threshold`, the threshold certificate of the block finalized
    /// at `height`, for it and for the blocks below that the same vote
    /// certificate finalized, down to one that has its own or was there when
    /// the key was made active (spec 08 §6a).
    fn keep_threshold(height: u64, threshold: &[u8]) {
        let Some(by) = Self::certificate_of(height).map(|c| c.hash) else {
            return;
        };
        let Some(since) =
            threshold_certificate(threshold).and_then(|c| rotation::activated(c.key_id))
        else {
            return;
        };
        for h in (since + 1..=height).rev() {
            if Self::threshold_of(h).is_some()
                || Self::certificate_of(h).is_none_or(|c| c.hash != by)
            {
                break;
            }
            persist::set_raw(&key(b"bcert/", &[&h.to_le_bytes()]), threshold);
        }
    }

    /// Combines the partials kept for the block `hash` at `height`, which was
    /// finalized without a threshold certificate (spec 08 §6a): the first
    /// quorum of votes can carry too few of them, and where shares round down
    /// it always may (15 §6.8).
    fn certify_late(&self, view: u64, height: u64, hash: &Hash) {
        let partials = Self::partials(view, hash);
        if let Some(threshold) = dkg::certificate(self.chain_id, height, hash, &partials.0) {
            Self::keep_threshold(height, &threshold);
        }
    }

    /// The partials kept for `(view, hash)`.
    fn partials(view: u64, hash: &Hash) -> Seq<PartialShare> {
        persist::get(&key(b"part/", &[&view.to_le_bytes(), hash])).unwrap_or_default()
    }

    fn enter_view(&mut self, view: u64) {
        if view > self.s.view {
            // The old view's timers are stale; the host need not keep them.
            self.effects.push(Effect::CancelTimer {
                timer_id: timeout_timer(self.s.view),
            });
            self.effects.push(Effect::CancelTimer {
                timer_id: propose_timer(self.s.view),
            });
        }
        self.s.view = view;
        self.s.voted = false;
        self.s.timed_out = false;
        self.arm();
        self.vote_held();
    }

    /// Enters the first view of `epoch` once this node has executed the last
    /// block of the epoch before (spec 08 §3a): that block is the finalized
    /// head and becomes the tip, its finalize certificate the tip and entry
    /// certificate, and messages kept for the new epoch are taken up again.
    /// A node whose view is already past the first view keeps it.
    fn enter_epoch(&mut self, epoch: u64) {
        let Some(set) = staking::set_entries_in(self.params.staking.epoch_blocks, epoch) else {
            return;
        };
        self.epoch = epoch;
        self.set = set;
        let height = self.s.finalized_height;
        // A tip of an earlier epoch is the last block or a suffix proposal on it; a tip
        // of this epoch or a later one (a restarted node catching up) stays.
        if self.view_epoch(self.s.tip_view) < epoch
            && let Some(head) = persist::get::<Hash>(&key(b"final/", &[&height.to_le_bytes()]))
                .and_then(|h| Self::proposal(&h))
            && let Some(certificate) =
                persist::get::<Certificate>(&key(b"cert/", &[&height.to_le_bytes()]))
        {
            persist::set(TIP_KEY, &certificate);
            persist::set(ENTRY_KEY, &certificate);
            self.s.tip_view = head.view;
            self.s.tip_height = head.height;
            self.s.tip_hash = hash_of(&head);
            self.s.tip_timestamp_ms = head.timestamp_ms;
        }
        let view = first_view(epoch);
        if view > self.s.view {
            self.effects.push(Effect::CancelTimer {
                timer_id: timeout_timer(self.s.view),
            });
            self.effects.push(Effect::CancelTimer {
                timer_id: propose_timer(self.s.view),
            });
            self.s.view = view;
            self.s.me = self.identify();
            self.s.voted = false;
            self.s.timed_out = false;
            self.arm();
        } else {
            self.s.me = self.identify();
        }
        let future: Seq<Vec<u8>> = persist::get(FUTURE_KEY).unwrap_or_default();
        persist::set(FUTURE_KEY, &Seq::<Vec<u8>>(Vec::new()));
        let peer = self.peer;
        for entry in future.0.iter().filter(|e| e.len() > 64) {
            self.peer = Some(entry[..32].try_into().expect("32 bytes"));
            if let Ok(m) = ConsensusMessage::from_bytes(&entry[64..]) {
                self.on_message(m);
            }
        }
        self.peer = peer;
    }

    /// Enters the epoch of the next block to execute, if this node is still
    /// in an earlier one.
    fn catch_up_epoch(&mut self) {
        let blocks = self.params.staking.epoch_blocks;
        if blocks == 0 {
            return;
        }
        let epoch = epoch_of(state::height().unwrap_or(0) + 1, blocks);
        if epoch > self.epoch {
            self.enter_epoch(epoch);
        }
    }

    /// A message for an epoch this node has not entered, in a view of
    /// `epoch`. Its set is not known yet, so the most this node can check is
    /// that a registered validator that is not jailed signed it (for a
    /// certificate, its first vote). Such a message is kept when `epoch` is
    /// the next one, at most `FUTURE_PER_SIGNER` and `FUTURE_SIGNER_BYTES`
    /// per signer, and its peer is asked for the blocks that lead there. Any other one only asks,
    /// and never in place of a request a verified message sent (spec 08 §3a).
    fn keep_for_later(&mut self, m: &ConsensusMessage, epoch: u64) {
        let Some(peer) = self.peer else { return };
        let Some(signer) = self
            .future_signer(m)
            .filter(|id| staking::record(id).is_some_and(|r| !r.jailed))
        else {
            self.send_sync(true);
            return;
        };
        let mut future: Seq<Vec<u8>> = persist::get(FUTURE_KEY).unwrap_or_default();
        let entry = [&peer[..], &signer[..], &m.to_bytes()].concat();
        let (mut held, mut held_bytes, mut bytes) = (0, entry.len(), entry.len());
        for e in &future.0 {
            bytes += e.len();
            if e.get(32..64) == Some(&signer[..]) {
                held += 1;
                held_bytes += e.len();
            }
        }
        if epoch == self.epoch + 1
            && future.0.len() < FUTURE_CAP
            && held < FUTURE_PER_SIGNER
            && held_bytes <= FUTURE_SIGNER_BYTES
            && bytes <= FUTURE_BYTES
        {
            future.0.push(entry);
            persist::set(FUTURE_KEY, &future);
        }
        self.request_sync();
    }

    /// Who signed `m`: the proposer, the voter, or a certificate's first voter.
    fn future_signer(&self, m: &ConsensusMessage) -> Option<Hash> {
        match m {
            ConsensusMessage::Propose {
                proposal,
                signature,
            } => self.signer(KIND_PROPOSE, proposal.view, &hash_of(proposal), signature),
            ConsensusMessage::Vote {
                view,
                hash,
                signature,
            } => self.signer(KIND_VOTE, *view, hash, signature),
            ConsensusMessage::Finalize {
                view,
                hash,
                signature,
            }
            | ConsensusMessage::FinalizeShare {
                view,
                hash,
                signature,
                ..
            } => self.signer(KIND_FINALIZE, *view, hash, signature),
            ConsensusMessage::Certificate { certificate, .. } => {
                let first = certificate.votes.0.first()?;
                self.signer(
                    certificate.kind,
                    certificate.view,
                    &certificate.hash,
                    &first.signature,
                )
            }
            ConsensusMessage::Dkg { .. } | ConsensusMessage::Fetch { .. } => None,
        }
    }

    /// Arms the current view's timers: the timeout, and the leader's proposal
    /// time unless it already voted or timed out in this view. A restarted
    /// node arms its view without forgetting what it did there, so it never
    /// votes twice in one view.
    fn arm(&mut self) {
        let view = self.s.view;
        self.expire_guard();
        // A sync that never answered is retried on the next trigger.
        self.s.sync_pending = false;
        self.s.proposing = false;
        self.s.answered = Seq(Vec::new());
        self.s.view_started_ms = self.s.now_ms;
        let slot = self.params.slot_ms;
        self.effects.push(Effect::SetTimer {
            timer_id: timeout_timer(view),
            deadline_ms: self.s.now_ms + self.timeout_ms(),
        });
        if self.is_leader(view) && !self.s.voted && !self.s.timed_out && !self.guarded(view) {
            let at = self.s.tip_timestamp_ms + slot;
            if at <= self.s.now_ms {
                self.request_mempool();
            } else {
                self.effects.push(Effect::SetTimer {
                    timer_id: propose_timer(view),
                    deadline_ms: at,
                });
            }
        }
    }

    fn timeout_ms(&self) -> u64 {
        view_timeout_ms(self.params.slot_ms, self.s.backoff)
    }

    /// Whether this node timed out view 1 of a chain it has executed nothing
    /// of: on a new chain every validator does, and waits there until it has
    /// heard a quorum do the same (spec 08 §7b).
    fn starting(&self) -> bool {
        self.s.view == 1 && self.s.timed_out && state::height().unwrap_or(0) == 0
    }

    /// Sets the timer that repeats this view's timeout vote: after the view
    /// timeout, and after one slot while the chain is starting, when the
    /// first votes may have gone out before any peer was connected.
    fn repeat_timeout(&mut self) {
        let after = if self.starting() {
            self.params.slot_ms
        } else {
            self.timeout_ms()
        };
        self.effects.push(Effect::SetTimer {
            timer_id: timeout_timer(self.s.view),
            deadline_ms: self.s.now_ms + after,
        });
    }

    fn request_mempool(&mut self) {
        self.s.proposing = true;
        let skip = Seq(self.carried());
        self.effects.push(Effect::MempoolTake {
            max_bytes: 1 << 20,
            max_gas: BLOCK_GAS_LIMIT,
            skip,
        });
    }

    fn on_timer(&mut self, timer_id: u64, now_ms: u64) {
        self.s.now_ms = now_ms;
        let view = timer_view(timer_id);
        if view != self.s.view {
            return;
        }
        if timer_id == timeout_timer(view) {
            // The first firing times the view out; every later one repeats the
            // same timeout vote, which peers may have missed, and lets peers
            // that lag ask for certificates again.
            self.s.answered = Seq(Vec::new());
            self.s.timed_out = true;
            self.cast(KIND_VOTE, view, ZERO);
            self.check_timeout(view);
            if self.s.view == view {
                self.repeat_timeout();
            }
        } else if self.is_leader(view)
            && !self.s.proposing
            && !self.s.voted
            && !self.s.timed_out
            && !self.guarded(view)
        {
            self.request_mempool();
        }
    }

    fn on_mempool(&mut self, txs: &[Vec<u8>]) {
        let view = self.s.view;
        if !(self.s.proposing && self.is_leader(view) && !self.s.voted && !self.s.timed_out) {
            return;
        }
        self.s.proposing = false;
        let mut proposal = Proposal {
            view,
            height: self.s.tip_height + 1,
            parent: self.s.tip_hash,
            timestamp_ms: self.s.now_ms.max(self.s.tip_timestamp_ms + 1),
            anchor_height: 0,
            anchor_root: ZERO,
            txs: Seq(Vec::new()),
            evidence: Seq(Vec::new()),
            dkg: Seq(Vec::new()),
        };
        // A suffix proposal carries nothing: it only finalizes the epoch's last block.
        if !self.is_suffix(&proposal) {
            proposal.txs = Seq(self.select(txs));
            proposal.evidence = self.pending_evidence();
            (proposal.anchor_height, proposal.anchor_root) = anchor();
            // Within what voters accept (spec 08 §5): transactions the host
            // handed out past what was asked for go, and envelopes fill what
            // room is left.
            while encoded_len(&proposal) > MAX_PROPOSAL_BYTES {
                proposal.txs.0.pop();
            }
            proposal.dkg = dkg::for_proposal(MAX_PROPOSAL_BYTES - encoded_len(&proposal));
        }
        let hash = hash_of(&proposal);
        let Some(signature) = self.sign(KIND_PROPOSE, view, &hash) else {
            return;
        };
        self.broadcast(&ConsensusMessage::Propose {
            proposal: proposal.clone(),
            signature,
        });
        self.handle_proposal(proposal, hash);
        // Signed, the proposal is this view's whether or not this node could
        // vote for it: a late notarization may have moved its tip, since it
        // armed the view, to a timestamp its own clock finds untimely. Its
        // persisted `voted` keeps it from signing another here after a
        // restart, an equivocation (spec 08 §5).
        if self.s.view == view {
            self.s.voted = true;
        }
    }

    /// The transactions that the unexecuted ancestors of the tip carry. A
    /// leader can extend a block it has not executed yet (it executes on
    /// finalization, a message delay after notarization), and until then its
    /// mempool still holds that block's transactions; the take skips them so
    /// that they do not use up the next block's budget, and leaves out what
    /// its pool holds in their place, of the same sender and nonce.
    fn carried(&self) -> Vec<Vec<u8>> {
        let executed = state::height().unwrap_or(0);
        let mut carried = Vec::new();
        let mut cursor = (self.s.tip_height > executed).then_some(self.s.tip_hash);
        while let Some(hash) = cursor {
            let Some(p) = Self::proposal(&hash) else {
                break;
            };
            carried.extend(p.txs.0);
            cursor = (p.height > executed + 1).then_some(p.parent);
        }
        carried
    }

    /// The mempool transactions to propose, at most `max_txs`, leaving out any
    /// that an unexecuted ancestor of the tip carries (should the host have
    /// handed them out anyway) or that has already run.
    fn select(&self, txs: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let carried: Vec<[u8; 32]> = self
            .carried()
            .iter()
            .map(|raw| state::keccak256(raw))
            .collect();
        let mut selected = Vec::new();
        for raw in txs {
            if selected.len() >= self.params.max_txs as usize {
                break;
            }
            let hash = state::keccak256(raw);
            if !carried.contains(&hash) && !stf::has_run(&hash) {
                selected.push(raw.clone());
            }
        }
        selected
    }

    /// Evidence this node found that can still punish its offender, as much
    /// as one proposal carries.
    fn pending_evidence(&self) -> Seq<Evidence> {
        let mut pending: Seq<Evidence> = persist::get(PENDING_EVIDENCE_KEY).unwrap_or_default();
        let before = pending.0.len();
        pending
            .0
            .retain(|e| self.offender(e).is_some_and(|id| Self::punishes(e, &id)));
        if pending.0.len() != before {
            persist::set(PENDING_EVIDENCE_KEY, &pending);
        }
        pending.0.truncate(MAX_EVIDENCE);
        pending
    }

    /// The validator id `evidence` names, in the set of its view's epoch.
    fn offender(&self, evidence: &Evidence) -> Option<Hash> {
        self.set_for(evidence.view)?
            .get(evidence.validator as usize)
            .map(|v| v.0)
    }

    /// Whether recording `evidence` against `offender` would still punish
    /// it: chain state holds neither its offence nor the offender jailed.
    fn punishes(evidence: &Evidence, offender: &Hash) -> bool {
        state::get_raw(&key(keys::EVIDENCE_SEEN, &[&evidence.id()])).is_none()
            && !staking::record(offender).is_some_and(|r| r.jailed)
    }

    fn on_message(&mut self, m: ConsensusMessage) {
        let view = match &m {
            ConsensusMessage::Propose { proposal, .. } => Some(proposal.view),
            ConsensusMessage::Vote { view, .. }
            | ConsensusMessage::Finalize { view, .. }
            | ConsensusMessage::FinalizeShare { view, .. } => Some(*view),
            ConsensusMessage::Certificate { certificate, .. } => Some(certificate.view),
            // A request for this node's tip is answered in its own epoch only.
            ConsensusMessage::Dkg { .. } | ConsensusMessage::Fetch { .. } => None,
        };
        if let Some(epoch) = view.map(|v| self.view_epoch(v)).filter(|e| *e > self.epoch) {
            self.keep_for_later(&m, epoch);
            return;
        }
        match m {
            ConsensusMessage::Propose {
                proposal,
                signature,
            } => {
                let view = proposal.view;
                if self.n() == 0 || view == 0 {
                    return;
                }
                let Some(set) = self.set_for(view) else {
                    return;
                };
                let hash = hash_of(&proposal);
                let proposer = leader(view, set.len()) as u32;
                if self.verify(KIND_PROPOSE, view, &hash, &signature) != Some(proposer) {
                    return;
                }
                let signed = SignedHash { hash, signature };
                if self.far_ahead(view) {
                    self.keep_ahead(KIND_PROPOSE, view, proposer, signed);
                } else {
                    self.observe(KIND_PROPOSE, view, proposer, signed);
                }
                self.witness(view, proposer, false);
                if view < self.s.view {
                    self.forward_certificates(view, proposer);
                    if self.view_epoch(view) == self.epoch {
                        self.late_proposal(proposal, hash);
                    }
                } else {
                    // A leader proposing at or below this node's tip lacks
                    // the tip; nothing else would tell it (spec 08 §5a).
                    if proposal.height <= self.s.tip_height {
                        self.forward_certificates(view, proposer);
                    }
                    if proposal.height > self.s.tip_height + 1 {
                        self.request_sync();
                    }
                    if self.keeps(&proposal, &hash, proposer) {
                        self.handle_proposal(proposal, hash);
                    }
                }
            }
            ConsensusMessage::Vote {
                view,
                hash,
                signature,
            } => {
                if view < self.s.view {
                    self.late_vote(view, hash, signature);
                    return;
                }
                let Some(validator) = self.verify(KIND_VOTE, view, &hash, &signature) else {
                    return;
                };
                self.witness(view, validator, false);
                let signed = SignedHash { hash, signature };
                if self.far_ahead(view) {
                    self.keep_ahead(KIND_VOTE, view, validator, signed);
                } else {
                    self.count(KIND_VOTE, view, validator, signed);
                }
                self.sync_if_unlinked(false);
            }
            ConsensusMessage::Finalize {
                view,
                hash,
                signature,
            } => self.on_finalize(view, hash, signature, Vec::new()),
            ConsensusMessage::FinalizeShare {
                view,
                hash,
                signature,
                partials,
            } => self.on_finalize(view, hash, signature, partials.0),
            ConsensusMessage::Certificate {
                certificate,
                proposal,
            } => {
                let verified = self.on_certificate(certificate, proposal);
                self.sync_if_unlinked(!verified);
            }
            ConsensusMessage::Dkg { envelope } => {
                for envelope in dkg::receive(self.chain_id, envelope, self.sends_dkg()) {
                    self.broadcast(&ConsensusMessage::Dkg { envelope });
                }
            }
            ConsensusMessage::Fetch { view, signature } => self.on_fetch(view, signature),
        }
    }

    /// A validator asks for this node's tip: it holds this node's proposal
    /// of `view` and cannot vote for it, because it lacks the parent's
    /// notarization. It gets what a stale message from it would draw (spec
    /// 08 §5a), under the same checks and the same once-per-period budget,
    /// now rather than after its own view timeout.
    fn on_fetch(&mut self, view: u64, signature: Signature) {
        if self.view_epoch(view) != self.epoch
            || self.peer.is_none_or(|p| self.s.answered.0.contains(&p))
        {
            return;
        }
        if let Some(asker) = self.verify(KIND_FETCH, view, &ZERO, &signature) {
            self.forward_certificates(view, asker);
        }
    }

    /// Asks the leader that made `proposal`, a valid proposal of the
    /// current view or the next one whose parent is not this node's tip,
    /// for the certificates of that parent (spec 08 §5a). The leader built
    /// the proposal on its own tip, so it holds them; without them this
    /// node could vote only after its view timeout made its messages
    /// stale, possibly backed off. Not when the parent is a proposal this
    /// node holds from a view at or below its tip's (the leader is behind,
    /// not this node), nor when it has already voted or timed out in the
    /// view, and at most once per view.
    fn fetch_tip(&mut self, proposal: &Proposal) {
        let view = proposal.view;
        let n = self.n();
        let proposer = if n == 0 { 0 } else { leader(view, n) };
        let behind = proposal.parent == ZERO
            || Self::proposal(&proposal.parent).is_some_and(|p| p.view <= self.s.tip_view);
        let done = view == self.s.view && (self.s.voted || self.s.timed_out);
        let mut asked: Seq<u64> = persist::get(FETCHED_KEY).unwrap_or_default();
        asked.0.retain(|v| *v >= self.s.view);
        if proposal.parent == self.s.tip_hash
            || behind
            || done
            || view > self.s.view + FETCH_AHEAD
            || self.s.me.is_none_or(|me| me as usize == proposer)
            || self.view_epoch(view) != self.epoch
            || asked.0.contains(&view)
        {
            return;
        }
        let Some(signature) = self.sign(KIND_FETCH, view, &ZERO) else {
            return;
        };
        asked.0.push(view);
        persist::set(FETCHED_KEY, &asked);
        self.effects.push(Effect::Send {
            peer: self.set[proposer].0,
            topic: TOPIC,
            payload: ConsensusMessage::Fetch { view, signature }.to_bytes(),
        });
    }

    /// A finalize vote, with the voter's partial signatures when it holds
    /// shares, one per share. Finalize votes of an epoch this node has left
    /// only matter as evidence, and for the partials of a block that still
    /// has no threshold certificate, as an epoch's last block may.
    fn on_finalize(
        &mut self,
        view: u64,
        hash: Hash,
        signature: Signature,
        partials: Vec<PartialShare>,
    ) {
        let Some(validator) = self.verify(KIND_FINALIZE, view, &hash, &signature) else {
            return;
        };
        let signed = SignedHash { hash, signature };
        if self.far_ahead(view) {
            // Without its partials: a node this far behind gets the block's
            // threshold certificate by catch-up.
            self.keep_ahead(KIND_FINALIZE, view, validator, signed);
            return;
        }
        if !self.observe(KIND_FINALIZE, view, validator, signed) {
            return;
        }
        let Some(voter) = self
            .set_for(view)
            .and_then(|set| set.get(validator as usize).map(|v| v.0))
        else {
            return;
        };
        // The vote's signature does not cover its partials, so only the
        // voter's own delivery of them is kept: a peer relaying the vote could
        // have put garbage in their place, which, kept first, would keep out
        // the voter's own partials and with them the certificate (spec 08 §6a).
        let direct = self.peer == Some(voter);
        let over = self.view_epoch(view) < self.epoch;
        if over && !direct {
            return;
        }
        let proposal = if partials.is_empty() {
            None
        } else {
            Self::proposal(&hash)
        };
        // The height of the block voted for when it is final but still
        // without a threshold certificate.
        let late = proposal
            .as_ref()
            .map(|p| p.height)
            .filter(|h| Self::uncertified(*h, &hash));
        if over && late.is_none() {
            return;
        }
        let mut reported = false;
        // Only partials of the key sets a vote can still name are looked at,
        // before any pairing (spec 08 §6a).
        let keys = if partials.is_empty() {
            None
        } else {
            dkg::VoteKeys::now()
        };
        // An honest vote brings all its voter's partials at once, so only the
        // first a voter brings are worth combining again: one sent apart from
        // the others would cost an attempt each.
        let first = late.is_some() && !dkg::holds_from(&Self::partials(view, &hash).0, &voter);
        let sends = self.sends_dkg();
        let mut kept = Vec::new();
        for partial in keys
            .as_ref()
            .map(|k| dkg::own_partials(partials, &voter, k))
            .unwrap_or_default()
        {
            // A partial no honest shareholder signs is evidence (spec 15
            // §5.1); one piece per vote is enough.
            if sends
                && !reported
                && let Some(p) = &proposal
            {
                for envelope in dkg::inspect(self.chain_id, &partial, p, &hash) {
                    reported = true;
                    self.broadcast(&ConsensusMessage::Dkg { envelope });
                }
            }
            if direct && keys.as_ref().is_some_and(|k| k.kept(partial.key_set)) {
                kept.push(partial);
            }
        }
        if Self::add_partials(view, &hash, kept)
            && first
            && let Some(height) = late
        {
            self.certify_late(view, height, &hash);
        }
        if over {
            return;
        }
        Self::add_vote(
            b"fin/",
            view,
            &hash,
            SignedVote {
                validator,
                signature,
            },
        );
        self.check_finalization(view, &hash);
    }

    /// Whether `view` is too far past the current one for what a validator
    /// signs there to go in the tables of views (spec 08 §5).
    fn far_ahead(&self, view: u64) -> bool {
        view > self.s.view.saturating_add(MAX_VIEWS_AHEAD)
    }

    /// Whether `view` belongs to an epoch before the current view's and is
    /// more than `MAX_VIEWS_AHEAD` past the one that finalized that epoch's
    /// last block: no honest validator needed to sign there. A node that
    /// holds no such certificate, as one started from a snapshot does not for
    /// the epochs before it, cannot tell where the epoch ended, and takes
    /// every view of it as past the end: the sets of old epochs stay in chain
    /// state, so their members could sign for any number of views.
    fn past_end(&self, view: u64) -> bool {
        let epoch = self.view_epoch(view);
        epoch < self.view_epoch(self.s.view)
            && self
                .epoch_end(epoch)
                .and_then(|end| persist::get::<Certificate>(&key(b"cert/", &[&end.to_le_bytes()])))
                .is_none_or(|c| view > c.view.saturating_add(MAX_VIEWS_AHEAD))
    }

    /// Keeps what `validator` signed for a view far ahead (spec 08 §5), at
    /// most `AHEAD_PER_SIGNER` messages of its highest views, so that a
    /// signer of votes for any number of views holds no more here than an
    /// honest one. The highest are the ones a node behind needs: honest
    /// validators' views only increase, and a quorum forms where they are.
    /// Votes that complete a quorum are counted at once.
    fn keep_ahead(&mut self, kind: u8, view: u64, validator: u32, signed: SignedHash) {
        let mut ahead: Seq<AheadSigned> = persist::get(AHEAD_KEY).unwrap_or_default();
        // A timeout vote and a block vote of one view do not conflict.
        let held = ahead.0.iter().find(|a| {
            (a.kind, a.view, a.validator) == (kind, view, validator)
                && (kind != KIND_VOTE || (a.signed.hash == ZERO) == (signed.hash == ZERO))
        });
        if let Some(held) = held {
            if held.signed.hash != signed.hash {
                let first = held.signed.clone();
                self.conflict(Evidence::new(kind, view, validator, first, signed));
            }
            return;
        }
        let own = ahead.0.iter().filter(|a| a.validator == validator).count();
        if own >= AHEAD_PER_SIGNER {
            let lowest = ahead
                .0
                .iter()
                .enumerate()
                .filter(|(_, a)| a.validator == validator)
                .map(|(i, a)| (a.view, i))
                .min();
            match lowest {
                Some((low, i)) if low < view => {
                    ahead.0.remove(i);
                }
                _ => return,
            }
        }
        let hash = signed.hash;
        ahead.0.push(AheadSigned {
            kind,
            view,
            validator,
            signed,
        });
        let (same, rest): (Vec<_>, Vec<_>) = ahead
            .0
            .iter()
            .cloned()
            .partition(|a| (a.kind, a.view, a.signed.hash) == (kind, view, hash));
        let quorum = kind != KIND_PROPOSE
            && self
                .set_for(view)
                .is_some_and(|set| weighs_quorum(&set, same.iter().map(|a| a.validator)));
        if !quorum {
            persist::set(AHEAD_KEY, &ahead);
            return;
        }
        persist::set(AHEAD_KEY, &Seq(rest));
        for a in same {
            self.count(a.kind, a.view, a.validator, a.signed);
        }
    }

    /// Takes up what validators signed for views that were far ahead and,
    /// the current view having moved, no longer are; what that completes can
    /// move it again.
    fn take_ahead(&mut self) {
        loop {
            let ahead: Seq<AheadSigned> = persist::get(AHEAD_KEY).unwrap_or_default();
            let (far, near): (Vec<_>, Vec<_>) =
                ahead.0.into_iter().partition(|a| self.far_ahead(a.view));
            if near.is_empty() {
                return;
            }
            persist::set(AHEAD_KEY, &Seq(far));
            for a in near {
                self.count(a.kind, a.view, a.validator, a.signed);
            }
        }
    }

    /// Observes what `validator` signed and, when it is the first vote or
    /// finalize vote it signed in `view` and that view can still matter,
    /// stores it and acts on the quorum it may complete (spec 08 §5).
    fn count(&mut self, kind: u8, view: u64, validator: u32, signed: SignedHash) {
        if !self.observe(kind, view, validator, signed.clone())
            || kind == KIND_PROPOSE
            || self.view_epoch(view) < self.epoch
            || (kind == KIND_VOTE && view < self.s.view)
        {
            return;
        }
        let SignedHash { hash, signature } = signed;
        let vote = SignedVote {
            validator,
            signature,
        };
        if kind == KIND_FINALIZE {
            Self::add_vote(b"fin/", view, &hash, vote);
            self.check_finalization(view, &hash);
            return;
        }
        Self::add_vote(b"votes/", view, &hash, vote);
        if hash == ZERO {
            self.check_timeout(view);
        } else {
            self.check_notarization(view, &hash);
        }
    }

    /// Whether this node keeps `proposal`, signed by `proposer`, the leader
    /// of its view, which is the current view or a later one (spec 08 §5):
    /// it is within the size bounds, at most `MAX_VIEWS_AHEAD` views ahead,
    /// and the first one that leader signed for the view. What a leader can
    /// make this node store is then one proposal per view it leads, as an
    /// honest leader does. A proposal this refuses that a quorum votes for
    /// all the same comes with its certificate (§5a), by catch-up (§7a) or
    /// as a late proposal, all of which ask for the quorum first.
    fn keeps(&self, proposal: &Proposal, hash: &Hash, proposer: u32) -> bool {
        let view = proposal.view;
        let first = key(
            b"sig/",
            &[
                &[KIND_PROPOSE],
                &view.to_le_bytes(),
                &proposer.to_le_bytes(),
            ],
        );
        view <= self.s.view + MAX_VIEWS_AHEAD
            && self.bounded(proposal)
            && persist::get::<SignedHash>(&first).is_some_and(|s| s.hash == *hash)
    }

    /// Whether `proposal` is within the size bounds (spec 08 §5), and empty
    /// if it is a suffix proposal.
    fn bounded(&self, proposal: &Proposal) -> bool {
        let empty = proposal.txs.0.is_empty()
            && proposal.evidence.0.is_empty()
            && proposal.dkg.0.is_empty();
        proposal.txs.0.len() <= self.params.max_txs as usize
            && proposal.evidence.0.len() <= MAX_EVIDENCE
            && proposal.dkg.0.len() <= MAX_DKG
            && encoded_len(proposal) <= MAX_PROPOSAL_BYTES
            && (empty || !self.is_suffix(proposal))
    }

    fn handle_proposal(&mut self, proposal: Proposal, hash: Hash) {
        Self::store_proposal(&hash, &proposal);
        self.try_vote(&proposal, hash);
        self.fetch_tip(&proposal);
        self.check_notarization(proposal.view, &hash);
    }

    /// Votes for `proposal` if it is a valid proposal of the current view
    /// that extends the tip, with a timestamp above the tip's and at most
    /// `MAX_DRIFT_MS` past this node's clock, within the size bounds, and
    /// this node has neither voted nor timed out in the view (spec 08 §5).
    fn try_vote(&mut self, proposal: &Proposal, hash: Hash) {
        let extends_tip =
            proposal.parent == self.s.tip_hash && proposal.height == self.s.tip_height + 1;
        // The tip at height 0 stands for the genesis block, whose timestamp
        // is the genesis time (spec 20 §3.4); a node's own initial tip time,
        // its start, only paces its first proposal.
        let parent_ms = if self.s.tip_height == 0 {
            self.params.genesis_time_ms()
        } else {
            self.s.tip_timestamp_ms
        };
        let timely = proposal.timestamp_ms > parent_ms
            && proposal.timestamp_ms <= self.s.now_ms.saturating_add(MAX_DRIFT_MS);
        if proposal.view == self.s.view
            && extends_tip
            && timely
            && self.bounded(proposal)
            && !self.s.voted
            && !self.s.timed_out
            && !self.guarded(proposal.view)
        {
            self.s.voted = true;
            self.cast(KIND_VOTE, proposal.view, hash);
        }
    }

    /// Votes for the current view's proposal if this node already holds it:
    /// one that arrived before the node entered the view, or before the node
    /// held its parent as the tip. Without this a node that is a message
    /// behind the leader never votes in the leader's view, and a view whose
    /// quorum needs that node times out with every validator honest and
    /// the network healthy.
    fn vote_held(&mut self) {
        let view = self.s.view;
        // A leader votes for its own proposal as it makes it.
        if self.s.voted || self.s.timed_out || self.n() == 0 || self.is_leader(view) {
            return;
        }
        let proposer = (leader(view, self.n()) as u32).to_le_bytes();
        let first = key(b"sig/", &[&[KIND_PROPOSE], &view.to_le_bytes(), &proposer]);
        if let Some(signed) = persist::get::<SignedHash>(&first)
            && let Some(proposal) = Self::proposal(&signed.hash)
        {
            self.try_vote(&proposal, signed.hash);
            if self.s.voted {
                // Its own vote counts (spec 08 §5): the others' votes may all
                // be in already, and without this check the quorum they
                // complete would never notarize.
                self.check_notarization(view, &signed.hash);
            } else {
                self.fetch_tip(&proposal);
            }
        }
    }

    /// A proposal for a view this node has left matters only when this node
    /// holds a quorum for it and lacks the proposal itself.
    fn late_proposal(&mut self, proposal: Proposal, hash: Hash) {
        let view = proposal.view;
        let certified = self.quorum(view, &Self::votes(b"votes/", view, &hash).0)
            || self.quorum(view, &Self::votes(b"fin/", view, &hash).0);
        if !certified || Self::proposal(&hash).is_some() {
            return;
        }
        Self::store_proposal(&hash, &proposal);
        self.check_notarization(view, &hash);
        self.check_finalization(view, &hash);
    }

    /// A vote for a view this node has left: its sender may be stuck there.
    fn late_vote(&mut self, view: u64, hash: Hash, signature: Signature) {
        // A block vote for what this node notarized in the previous view is
        // routine: its sender is about to notarize the same proposal itself.
        let routine = hash != ZERO
            && view + 1 == self.s.view
            && persist::get::<Hash>(&key(b"notar/", &[&view.to_le_bytes()])) == Some(hash);
        if routine || self.peer.is_some_and(|p| self.s.answered.0.contains(&p)) {
            return;
        }
        let Some(validator) = self.verify(KIND_VOTE, view, &hash, &signature) else {
            return;
        };
        self.observe(KIND_VOTE, view, validator, SignedHash { hash, signature });
        self.forward_certificates(view, validator);
    }

    /// Sends the peer of the current input what it needs to reach this
    /// node's view: the certificate of the tip, with its proposal, and the
    /// certificate that justified entering the current view. Only when the
    /// stale message's `signer` (an index into the set of `view`'s epoch) is
    /// that peer itself, since an old signed message proves nothing about
    /// whoever replays it, and at most once per peer until the view changes
    /// or its timeout fires again. That bounds what stale messages can draw
    /// out of this node to two certificates and one proposal per validator
    /// per view and timeout period; it does not make the answer smaller than
    /// the message that asked for it.
    /// A tip this node finalized goes under its finalize certificate when the
    /// message is of a view this node left, or this node timed its view out:
    /// the peer may have missed the finalize votes too, and nothing would
    /// bring them back while no quorum is alive. Not otherwise, since a peer
    /// that is only a message behind is about to get those votes with their
    /// partial signatures, and a block finalized without them has no
    /// threshold certificate there.
    fn forward_certificates(&mut self, view: u64, signer: u32) {
        let Some(peer) = self.peer else { return };
        let signer_id = self
            .set_for(view)
            .and_then(|set| set.get(signer as usize).map(|v| v.0));
        if signer_id != Some(peer) || self.s.answered.0.contains(&peer) {
            return;
        }
        self.s.answered.0.push(peer);
        let tip = (view < self.s.view || self.s.timed_out)
            .then(|| self.tip_finality())
            .flatten()
            .or_else(|| persist::get::<Certificate>(TIP_KEY));
        let entry = persist::get::<Certificate>(ENTRY_KEY).filter(|e| {
            tip.as_ref()
                .is_none_or(|t| (e.view, e.hash) != (t.view, t.hash))
        });
        for certificate in tip.into_iter().chain(entry) {
            self.send_certificate(peer, certificate);
        }
    }

    /// The finalize certificate of the tip, when the tip is this node's
    /// finalized head and the certificate names it.
    fn tip_finality(&self) -> Option<Certificate> {
        (self.s.tip_height == self.s.finalized_height)
            .then(|| persist::get(&key(b"cert/", &[&self.s.tip_height.to_le_bytes()])))
            .flatten()
            .filter(|c: &Certificate| c.hash == self.s.tip_hash)
    }

    fn send_certificate(&mut self, peer: Hash, certificate: Certificate) {
        let proposal = if certificate.hash == ZERO {
            None
        } else {
            Self::proposal(&certificate.hash)
        };
        let m = ConsensusMessage::Certificate {
            certificate,
            proposal,
        };
        self.effects.push(Effect::Send {
            peer,
            topic: TOPIC,
            payload: m.to_bytes(),
        });
    }

    /// A certificate from a peer: it must pass [`Ctx::verified`], or it is
    /// dropped whole. Certificates of an epoch this node has left teach it
    /// nothing. Answers whether this one was checked and passed.
    fn on_certificate(&mut self, certificate: Certificate, proposal: Option<Proposal>) -> bool {
        let Certificate {
            kind,
            view,
            hash,
            votes,
        } = certificate;
        if self.view_epoch(view) < self.epoch {
            return false;
        }
        // Below the current view only a proposal this node lacks can still matter.
        if view < self.s.view && proposal.is_none() {
            return false;
        }
        let names_proposal = hash != ZERO;
        if !(kind == KIND_VOTE || (kind == KIND_FINALIZE && names_proposal)) {
            return false;
        }
        if let Some(p) = &proposal
            && (!names_proposal || p.view != view || hash_of(p) != hash)
        {
            return false;
        }
        let prefix: &[u8] = if kind == KIND_FINALIZE {
            b"fin/"
        } else {
            b"votes/"
        };
        // A quorum this node already holds, with its proposal, needs no
        // second check; it is counted again, in case this node held it
        // without acting on it (a node that did is unchanged by that).
        if self.quorum(view, &Self::votes(prefix, view, &hash).0)
            && (!names_proposal || Self::proposal(&hash).is_some())
        {
            if kind == KIND_VOTE && names_proposal && view > self.s.tip_view {
                self.check_notarization(view, &hash);
            }
            return false;
        }
        if !self.verified(kind, view, &hash, &votes.0) {
            return false;
        }
        if let Some(p) = &proposal {
            Self::store_proposal(&hash, p);
        }
        for vote in votes.0 {
            Self::add_vote(prefix, view, &hash, vote);
        }
        if kind == KIND_FINALIZE {
            self.check_finalization(view, &hash);
        } else if names_proposal {
            self.check_notarization(view, &hash);
        } else {
            self.check_timeout(view);
        }
        true
    }

    /// Whether `votes` certify `kind(view, hash)`: at most `n` votes, with
    /// distinct validator indices in range, weighing more than two thirds of
    /// the stake of the view's epoch, each signed by the validator it names.
    /// The shape is checked before any signature, so a certificate costs at
    /// most `n` recoveries however large its message. Every vote that
    /// verifies is observed (§9), even when the certificate as a whole fails,
    /// unless its view is far ahead: there only a quorum shows that the view
    /// is one honest validators signed in (§5).
    fn verified(&mut self, kind: u8, view: u64, hash: &Hash, votes: &[SignedVote]) -> bool {
        let Some(set) = self.set_for(view) else {
            return false;
        };
        let n = set.len();
        if votes.len() > n {
            return false;
        }
        let mut named = alloc::vec![false; n];
        for vote in votes {
            match named.get_mut(vote.validator as usize) {
                Some(seen) if !*seen => *seen = true,
                _ => return false,
            }
        }
        if !is_quorum(&set, votes) {
            return false;
        }
        let far = self.far_ahead(view);
        let signed = |vote: &SignedVote| SignedHash {
            hash: *hash,
            signature: vote.signature,
        };
        for vote in votes {
            if self.verify(kind, view, hash, &vote.signature) != Some(vote.validator) {
                return false;
            }
            if !far {
                self.observe(kind, view, vote.validator, signed(vote));
            }
        }
        if far {
            for vote in votes {
                self.observe(kind, view, vote.validator, signed(vote));
            }
        }
        true
    }

    /// Remembers the first hash `validator` signed of `kind` in `view`; a
    /// different one later is equivocation (spec 08 §9). Timeout votes are
    /// all alike and never conflict. Answers whether the message is one an
    /// honest validator can have signed beside those seen before, so whether
    /// to keep it: only a signer's first hash counts, or it could have this
    /// node store votes for any number of hashes. In an epoch that is over,
    /// a view far past its end is not remembered at all.
    fn observe(&mut self, kind: u8, view: u64, validator: u32, signed: SignedHash) -> bool {
        if kind == KIND_VOTE && signed.hash == ZERO {
            return true;
        }
        if self.past_end(view) {
            return false;
        }
        let k = key(
            b"sig/",
            &[&[kind], &view.to_le_bytes(), &validator.to_le_bytes()],
        );
        let Some(first) = persist::get::<SignedHash>(&k) else {
            persist::set(&k, &signed);
            return true;
        };
        if first.hash == signed.hash {
            return true;
        }
        self.conflict(Evidence::new(kind, view, validator, first, signed));
        false
    }

    /// Keeps `evidence` for this node's proposals, if it can still punish.
    fn conflict(&mut self, evidence: Evidence) {
        // One pending record per offender, and only while it can punish: an
        // offender is punished once, so a validator signing conflicting
        // messages for many views would otherwise queue them all ahead of
        // the evidence against others.
        let mut pending: Seq<Evidence> = persist::get(PENDING_EVIDENCE_KEY).unwrap_or_default();
        let Some(offender) = self.offender(&evidence) else {
            return;
        };
        if !Self::punishes(&evidence, &offender)
            || pending.0.iter().any(|e| self.offender(e) == Some(offender))
        {
            return;
        }
        pending.0.push(evidence);
        persist::set(PENDING_EVIDENCE_KEY, &pending);
        self.effects.push(Effect::Metric {
            name: b"equivocations".to_vec(),
            value: 1,
        });
        if let Some(peer) = self.peer {
            self.effects.push(Effect::PeerScore {
                peer,
                delta: EQUIVOCATION_PENALTY,
            });
        }
    }

    /// Signs and broadcasts a vote of `kind`, counting it locally. Signing is
    /// deterministic, so casting the same vote again repeats one message. A
    /// finalize vote carries this node's partial signatures when it holds
    /// shares of the active key set and the proposal is not a suffix.
    fn cast(&mut self, kind: u8, view: u64, hash: Hash) {
        let Some(me) = self.s.me else { return };
        let Some(signature) = self.sign(kind, view, &hash) else {
            return;
        };
        let vote = SignedVote {
            validator: me,
            signature,
        };
        if kind != KIND_FINALIZE {
            self.witness(view, me, true);
            self.broadcast(&ConsensusMessage::Vote {
                view,
                hash,
                signature,
            });
            Self::add_vote(b"votes/", view, &hash, vote);
            return;
        }
        let partials = Self::proposal(&hash)
            .filter(|p| !self.is_suffix(p) && anchored(p))
            .zip(dkg::my_id(self.chain_id))
            .map(|(p, id)| dkg::partials(self.chain_id, &id, p.height, &hash))
            .unwrap_or_default();
        if partials.is_empty() {
            self.broadcast(&ConsensusMessage::Finalize {
                view,
                hash,
                signature,
            });
        } else {
            Self::add_partials(view, &hash, partials.clone());
            self.broadcast(&ConsensusMessage::FinalizeShare {
                view,
                hash,
                signature,
                partials: Seq(partials),
            });
        }
        Self::add_vote(b"fin/", view, &hash, vote);
    }

    /// Records `certificate` as what justified leaving its view, and enters
    /// the next. Views that time out lengthen the next timeout, so a network
    /// or a node slower than the base timeout still gets views notarized;
    /// views notarized well within the timeout shorten it again.
    fn advance(&mut self, certificate: &Certificate) {
        // The peers whose votes this node leaves on may not have its own yet,
        // and a certificate witnesses nothing: they would stay under the
        // signing guard for two views more (spec 08 §7b).
        if self.starting() {
            self.cast(KIND_VOTE, self.s.view, ZERO);
        }
        persist::set(ENTRY_KEY, certificate);
        if certificate.hash == ZERO {
            self.s.backoff = (self.s.backoff + 1).min(MAX_BACKOFF);
        } else if self
            .s
            .now_ms
            .saturating_sub(self.s.view_started_ms)
            .saturating_mul(2)
            < self.timeout_ms()
        {
            self.s.backoff = self.s.backoff.saturating_sub(1);
        }
        self.enter_view(certificate.view + 1);
    }

    /// A quorum of timeout votes for this view or a later one skips past it,
    /// with the tip unchanged.
    fn check_timeout(&mut self, view: u64) {
        if view < self.s.view {
            return;
        }
        let votes = Self::votes(b"votes/", view, &ZERO);
        if self.quorum(view, &votes.0) {
            self.advance(&Certificate {
                kind: KIND_VOTE,
                view,
                hash: ZERO,
                votes,
            });
        }
    }

    fn check_notarization(&mut self, view: u64, hash: &Hash) {
        let votes = Self::votes(b"votes/", view, hash);
        if self.quorum(view, &votes.0) {
            self.notarized(&Certificate {
                kind: KIND_VOTE,
                view,
                hash: *hash,
                votes,
            });
        }
    }

    /// `certificate`, a quorum of block votes or of finalize votes, shows its
    /// proposal notarized. A known proposal from a view above the tip's
    /// becomes the tip. A certificate for this view or a later one moves the
    /// node past it, with a finalize vote when the node holds the proposal
    /// (so its tip is that proposal) and has not timed out in that view.
    /// Notarizations of an epoch this node has left change nothing.
    fn notarized(&mut self, certificate: &Certificate) {
        let (view, hash) = (certificate.view, certificate.hash);
        if self.view_epoch(view) < self.epoch {
            return;
        }
        let proposal = Self::proposal(&hash);
        if let Some(p) = &proposal {
            persist::set(&key(b"notar/", &[&view.to_le_bytes()]), &hash);
            if view > self.s.tip_view {
                self.set_tip(certificate, p);
            }
        }
        if view < self.s.view {
            // A tip moved up by an older notarization may now be the parent
            // of the current view's proposal.
            self.vote_held();
            return;
        }
        let finalize = proposal.is_some() && !(view == self.s.view && self.s.timed_out);
        self.advance(certificate);
        if finalize {
            self.cast(KIND_FINALIZE, view, hash);
            self.check_finalization(view, &hash);
        } else if proposal.is_none() {
            self.request_sync();
        }
    }

    fn set_tip(&mut self, certificate: &Certificate, proposal: &Proposal) {
        persist::set(TIP_KEY, certificate);
        self.s.tip_view = certificate.view;
        self.s.tip_height = proposal.height;
        self.s.tip_hash = certificate.hash;
        self.s.tip_timestamp_ms = proposal.timestamp_ms;
    }

    /// Finalizes the proposal notarized in `view` and every unexecuted
    /// ancestor, oldest first, once a quorum of finalize votes is in and they
    /// link to the finalized head. Such a
    /// quorum also implies the notarization, which moves a node that is
    /// behind past `view`. When the finalize votes carry enough partial
    /// signatures, the blocks also get a threshold certificate.
    fn check_finalization(&mut self, view: u64, hash: &Hash) {
        let votes = Self::votes(b"fin/", view, hash);
        if !self.quorum(view, &votes.0) {
            return;
        }
        let certificate = Certificate {
            kind: KIND_FINALIZE,
            view,
            hash: *hash,
            votes,
        };
        if view >= self.s.view || view > self.s.tip_view {
            self.notarized(&certificate);
        }
        let Some(head) = Self::proposal(hash) else {
            self.request_sync();
            return;
        };
        if head.height <= self.s.finalized_height {
            return;
        }
        let mut chain = Vec::new();
        let mut cursor = Some(head.clone());
        while let Some(p) = cursor {
            if p.height <= self.s.finalized_height {
                break;
            }
            cursor = if p.height == 1 {
                None
            } else {
                Self::proposal(&p.parent)
            };
            chain.push(p);
        }
        // The lowest must extend the finalized head, or the chain would
        // execute on a parent it never finalized.
        if chain.last().map(|p| (p.height, p.parent))
            != Some((self.s.finalized_height + 1, self.finalized_hash()))
        {
            self.request_sync();
            return;
        }
        let threshold = if self.is_suffix(&head) {
            None
        } else {
            let partials = Self::partials(view, hash);
            dkg::certificate(self.chain_id, head.height, hash, &partials.0)
        };
        self.adopt(
            chain.into_iter().rev().collect(),
            &certificate,
            threshold.as_deref(),
        );
    }

    /// Records `chain` (consecutive, lowest first, extending the finalized
    /// head) as finalized under `certificate`, and `threshold` if there is
    /// one, and asks the host to execute it. Suffix proposals are kept but
    /// never finalized as blocks.
    fn adopt(&mut self, chain: Vec<Proposal>, certificate: &Certificate, threshold: Option<&[u8]>) {
        for p in chain {
            let hash = hash_of(&p);
            Self::store_proposal(&hash, &p);
            if self.is_suffix(&p)
                || self
                    .epoch_end(self.view_epoch(certificate.view))
                    .is_some_and(|end| p.height > end)
            {
                continue;
            }
            persist::set(&key(b"final/", &[&p.height.to_le_bytes()]), &hash);
            persist::set(&key(b"cert/", &[&p.height.to_le_bytes()]), certificate);
            if let Some(bytes) = threshold {
                persist::set_raw(&key(b"bcert/", &[&p.height.to_le_bytes()]), bytes);
            }
            Self::log_block(&p, certificate, threshold);
            self.s.finalized_height = p.height;
            self.execute(p);
        }
    }

    /// Writes the block log entry of `p` (spec 22 §5) and drops the one
    /// `LOG_WINDOW` heights behind it. A proposal can be longer than one
    /// storage value, and is then logged in pieces.
    fn log_block(p: &Proposal, certificate: &Certificate, threshold: Option<&[u8]>) {
        let height = p.height.to_le_bytes();
        state::set_long(&key(LOG_PROPOSAL, &[&height]), &p.to_bytes());
        state::set(&key(LOG_CERTIFICATE, &[&height]), certificate);
        if let Some(bytes) = threshold {
            state::set_raw(&key(LOG_THRESHOLD, &[&height]), bytes);
        }
        if p.height > LOG_WINDOW {
            let old = (p.height - LOG_WINDOW).to_le_bytes();
            state::delete_long(&key(LOG_PROPOSAL, &[&old]));
            for prefix in [LOG_CERTIFICATE, LOG_THRESHOLD] {
                state::delete(&key(prefix, &[&old]));
            }
        }
    }

    /// Takes the heights `from` to `to` from the block log into the tables
    /// (spec 22 §5): chain state holds them executed, so they were
    /// finalized, whatever the tables remember. The last one becomes the
    /// tip when the tip is behind it. Its certificate can name a descendant,
    /// when one certificate finalized both and the host stopped between
    /// them, so the tip is taken from the block itself; its view is then
    /// below the certificate's, which can still make the descendant the tip.
    /// Whether or not the tip was behind, the certificate moves the node past
    /// its view, and is its entry certificate unless it holds a later one.
    fn recover_log(&mut self, from: u64, to: u64) {
        for height in from..=to {
            let h = height.to_le_bytes();
            let Some(p) = state::get_long(&key(LOG_PROPOSAL, &[&h]))
                .and_then(|bytes| Proposal::from_bytes(&bytes).ok())
            else {
                continue;
            };
            let hash = hash_of(&p);
            Self::store_proposal(&hash, &p);
            persist::set(&key(b"final/", &[&h]), &hash);
            let certificate = state::get::<Certificate>(&key(LOG_CERTIFICATE, &[&h]));
            if let Some(certificate) = &certificate {
                persist::set(&key(b"cert/", &[&h]), certificate);
            }
            if let Some(threshold) = state::get_raw(&key(LOG_THRESHOLD, &[&h])) {
                persist::set_raw(&key(b"bcert/", &[&h]), &threshold);
            }
            if height != to {
                continue;
            }
            let Some(certificate) = certificate else {
                continue;
            };
            if self.s.tip_height < height {
                persist::set(TIP_KEY, &certificate);
                self.s.tip_view = self.s.tip_view.max(p.view);
                self.s.tip_height = p.height;
                self.s.tip_hash = hash;
                self.s.tip_timestamp_ms = p.timestamp_ms;
            }
            // The entry certificate is the newest this node has seen: one of a
            // later view, which moved it past views it timed out in, stays, and
            // sent to a peer behind brings that peer here (spec 08 §5a).
            if persist::get::<Certificate>(ENTRY_KEY).is_none_or(|e| e.view < certificate.view) {
                persist::set(ENTRY_KEY, &certificate);
            }
            // Views only increase: a node behind the certificate's view
            // enters the one after it, as the certificate would have moved
            // it (§5a); a tip from a higher view would otherwise never move.
            if self.s.view <= certificate.view {
                self.s.view = certificate.view + 1;
                self.s.voted = false;
                self.s.timed_out = false;
            }
        }
    }

    /// Asks the host to execute finalized proposal `p`.
    fn execute(&mut self, p: Proposal) {
        self.effects
            .push(Effect::ExecuteBlock { block: block_of(p) });
    }

    /// Begins re-executing, from the proposals and certificates this node
    /// persisted, the blocks it had finalized up to `remembered` above the
    /// `executed` height its chain state holds: a node that lost its chain
    /// state but kept its tables needs no peer to come back (spec 08 §7).
    /// One block per step, so that no step outgrows its budget however long
    /// the chain; the target outlives a restart in the middle.
    fn start_replay(&mut self, executed: u64, remembered: u64) {
        if remembered > executed {
            persist::set(REPLAY_KEY, &remembered);
        }
        self.replay_next();
    }

    /// The next block of a replay, the one above the chain state (the truth
    /// about what was executed, whichever kernel did it), when it is within
    /// the target and the tables hold it; the target, or a gap, ends the
    /// replay, and what the tables lack the node syncs (spec 08 §7a).
    fn replay_next(&mut self) {
        let target: u64 = persist::get(REPLAY_KEY).unwrap_or(0);
        if target == 0 {
            return;
        }
        let next = state::height().unwrap_or(0) + 1;
        match Self::finalized_proposal(next).filter(|_| next <= target) {
            Some(p) => {
                self.s.finalized_height = self.s.finalized_height.max(next);
                self.execute(p);
            }
            None => persist::set(REPLAY_KEY, &0u64),
        }
    }

    /// The proposal this node finalized at `height`, when its tables hold
    /// it with the certificate the host finalizes it under.
    fn finalized_proposal(height: u64) -> Option<Proposal> {
        let hash: Hash = persist::get(&key(b"final/", &[&height.to_le_bytes()]))?;
        persist::get_raw(&key(b"cert/", &[&height.to_le_bytes()]))?;
        Self::proposal(&hash).filter(|p| p.height == height)
    }

    fn finalized_hash(&self) -> Hash {
        if self.s.finalized_height == 0 {
            return ZERO;
        }
        persist::get(&key(b"final/", &[&self.s.finalized_height.to_le_bytes()])).unwrap_or(ZERO)
    }

    /// Asks for finalized blocks when a proposal between the finalized head
    /// and the tip is missing here (spec 08 §7a). A peer's certificates can
    /// make its tip this node's without the blocks below it, and while no
    /// quorum is alive nothing else would ask for them. Checked at every
    /// vote, not only when the tip moves, because entering a view or an epoch
    /// abandons the request. A node re-executing its own blocks is not behind
    /// what it holds, and asks once that is over. `weak` as in
    /// [`Ctx::send_sync`]: a certificate this node did not verify can come from
    /// anyone. A tip more than `SYNC_BATCH` heights up is not walked down from:
    /// a node that lost its chain state can hold a thousand proposals below its
    /// tip, too many to read in one step.
    fn sync_if_unlinked(&mut self, weak: bool) {
        let next = self.s.finalized_height + 1;
        if self.s.tip_height <= next
            || self.sync_outstanding(weak)
            || persist::get::<u64>(REPLAY_KEY).unwrap_or(0) != 0
        {
            return;
        }
        if self.s.tip_height - next >= SYNC_BATCH {
            self.send_sync(weak);
            return;
        }
        let linked: Hash = persist::get(LINKED_KEY).unwrap_or(ZERO);
        if self.s.tip_hash == linked {
            return;
        }
        let mut hash = self.s.tip_hash;
        while hash != linked {
            let Some(p) = Self::proposal(&hash) else {
                self.send_sync(weak);
                return;
            };
            if p.height <= next {
                break;
            }
            hash = p.parent;
        }
        persist::set(LINKED_KEY, &self.s.tip_hash);
    }

    /// Whether a sync request is outstanding that a trigger, `weak` or not,
    /// does not replace.
    fn sync_outstanding(&self, weak: bool) -> bool {
        self.s.sync_pending && (weak || !persist::get::<bool>(WEAK_SYNC_KEY).unwrap_or(false))
    }

    /// Asks the peer of the current input for finalized blocks past ours.
    fn request_sync(&mut self) {
        self.send_sync(false);
    }

    /// [`Ctx::request_sync`] for a message this node could verify (`weak`
    /// false) or not. One request is outstanding at a time, but a verified
    /// trigger replaces a request a weak one sent, so a peer that sends
    /// unverifiable messages and never answers cannot hold up catch-up.
    fn send_sync(&mut self, weak: bool) {
        let Some(peer) = self.peer else { return };
        if self.sync_outstanding(weak) {
            return;
        }
        persist::set(WEAK_SYNC_KEY, &weak);
        self.s.sync_pending = true;
        self.s.sync_request_id += 1;
        self.s.sync_peer = peer;
        let payload = SyncRequest {
            from_height: self.s.finalized_height + 1,
        }
        .to_bytes();
        self.effects.push(Effect::Request {
            peer,
            request_id: self.s.sync_request_id,
            payload,
        });
    }

    /// Serves finalized proposals from the requested height, never past the
    /// last block of that height's epoch, so the requester knows the set
    /// that certified them; a batch ends at the head of its certificate,
    /// which can be a suffix proposal. A batch whose proposals pass
    /// `SYNC_BYTES` is cut back to the longest that ends at a lower
    /// height's certificate head and fits, or to the shortest there is, so
    /// that every answer carries blocks and fits a frame (spec 08 §7a).
    fn on_request(&mut self, request_id: u64, payload: &[u8]) {
        let Ok(request) = SyncRequest::from_bytes(payload) else {
            return;
        };
        let fin = self.s.finalized_height;
        let mut response = SyncResponse {
            finalized_height: fin,
            proposals: Seq(Vec::new()),
            certificate: None,
            threshold: Vec::new(),
        };
        let from = request.from_height;
        if from >= 1 && from <= fin {
            let mut top = (from + SYNC_BATCH - 1).min(fin);
            let blocks = self.params.staking.epoch_blocks;
            if blocks != 0 {
                top = top.min(epoch_end(epoch_of(from, blocks), blocks));
            }
            if let Some((top, certificate, proposals)) = Self::batch(from, Self::one_key(from, top))
            {
                response.proposals = Seq(proposals);
                response.certificate = Some(certificate);
                response.threshold = Self::batch_threshold(from, top);
            }
        }
        self.effects.push(Effect::Respond {
            request_id,
            payload: response.to_bytes(),
        });
    }

    /// The highest height up to `top` for a batch from `from` whose threshold
    /// certificates are all of one key set: the answer carries one, which says
    /// nothing useful about blocks a light client holds to another key.
    fn one_key(from: u64, top: u64) -> u64 {
        let mut last: Option<(u64, u64)> = None;
        for height in from..=top {
            let Some(id) = Self::threshold_of(height)
                .and_then(|bytes| threshold_certificate(&bytes).map(|c| c.key_id))
            else {
                continue;
            };
            match last {
                Some((key_set, at)) if key_set != id => return at,
                _ => last = Some((id, height)),
            }
        }
        top
    }

    /// The threshold certificate that goes with the blocks `from` to `top`:
    /// the highest height's that has one, or nothing (spec 08 §7a).
    fn batch_threshold(from: u64, top: u64) -> Vec<u8> {
        (from..=top)
            .rev()
            .find_map(Self::threshold_of)
            .unwrap_or_default()
    }

    /// The batch from `from` that the certificate stored for `top`
    /// finalizes, cut back within `SYNC_BYTES`: the height whose
    /// certificate ends it, that certificate and the proposals, lowest
    /// first; none when they do not link down to `from`.
    fn batch(from: u64, top: u64) -> Option<(u64, Certificate, Vec<Proposal>)> {
        let cert =
            |height: u64| persist::get::<Certificate>(&key(b"cert/", &[&height.to_le_bytes()]));
        let certificate = cert(top)?;
        let mut proposals = Vec::new();
        let mut cursor = Self::proposal(&certificate.hash);
        while let Some(p) = cursor {
            let height = p.height;
            cursor = if height > from {
                Self::proposal(&p.parent)
            } else {
                None
            };
            proposals.push(p);
            if height == from {
                break;
            }
        }
        if proposals.last().is_none_or(|p| p.height != from) {
            return None;
        }
        proposals.reverse();
        // How many proposals from `from` on fit; at least the first counts.
        let mut fits = 0u64;
        let mut bytes = 0;
        for p in &proposals {
            bytes += encoded_len(p);
            if bytes > SYNC_BYTES {
                break;
            }
            fits += 1;
        }
        if fits == proposals.len() as u64 {
            return Some((top, certificate, proposals));
        }
        // A batch must end at a certificate's head: the proposal whose
        // successor's parent the certificate names. The highest height whose
        // certificate ends a batch that fits gives the batch; failing that,
        // `from`'s gives the shortest there is.
        for height in (from..from + fits.max(1)).rev() {
            let Some(lower) = cert(height) else { continue };
            let Some(end) = proposals.iter().position(|p| p.parent == lower.hash) else {
                continue;
            };
            if end as u64 <= fits || height == from {
                proposals.truncate(end);
                return Some((height, lower, proposals));
            }
        }
        Some((top, certificate, proposals))
    }

    /// Verifies and adopts a sync response; asks for more if the peer is
    /// further ahead. The finalize votes must verify against the set of
    /// their view's epoch, always: a threshold certificate stands for the
    /// stake of its key set's epoch, which a key can outlive, so it never
    /// stands in for them (spec 08 §7a). One that also verifies under the group
    /// key once its block has executed is kept, for this node to pass on. Only
    /// votes of its current epoch move its tip and view.
    fn on_response(&mut self, request_id: u64, payload: &[u8]) {
        if !self.s.sync_pending || request_id != self.s.sync_request_id {
            return;
        }
        self.s.sync_pending = false;
        let Ok(response) = SyncParts::read(payload, self.params.max_txs as usize) else {
            return;
        };
        let Some(certificate) = response.certificate else {
            return;
        };
        let Some((last, below)) = response.proposals.split_last() else {
            return;
        };
        let Ok(head) = Proposal::from_bytes(last) else {
            return;
        };
        let last = &head;
        if certificate.kind != KIND_FINALIZE || hash_of(last) != certificate.hash {
            return;
        }
        if !self.verified(
            KIND_FINALIZE,
            certificate.view,
            &certificate.hash,
            &certificate.votes.0,
        ) {
            return;
        }
        let current = self.view_epoch(certificate.view) == self.epoch;
        // There is one proposal for each height from this node's head to the
        // batch's, and they are decoded from the top down, each only once the
        // one above it has the hash the votes vouch for: what they do not
        // finalize costs one proposal's decoding at most (spec 08 §7a).
        let height = head.height;
        if height.checked_sub(below.len() as u64 + 1) != Some(self.s.finalized_height) {
            return;
        }
        let mut proposals = alloc::vec![head.clone()];
        let mut above = (head.parent, height);
        for bytes in below.iter().rev() {
            let Ok(p) = Proposal::from_bytes(bytes) else {
                return;
            };
            if hash_of(&p) != above.0 || p.height + 1 != above.1 {
                return;
            }
            above = (p.parent, p.height);
            proposals.push(p);
        }
        if above.0 != self.finalized_hash() {
            return;
        }
        proposals.reverse();
        self.await_proof(response.threshold, &proposals);
        self.adopt(proposals, &certificate, None);
        // A finalized head from a later view than the tip's replaces it; a
        // tip from a later view already extends the head.
        if current {
            if certificate.view > self.s.tip_view {
                self.set_tip(&certificate, &head);
            }
            if self.s.view <= certificate.view {
                self.advance(&certificate);
            }
        }
        if response.finalized_height > height {
            self.peer = Some(self.s.sync_peer);
            self.request_sync();
        }
    }

    /// Keeps the threshold certificate `bytes` of a sync response, when it
    /// names one of `proposals` (consecutive, lowest first), until that block
    /// has executed ([`Ctx::prove`]): a handoff within the batch, or in one
    /// before it that has not executed, decides which key was in force for it
    /// (spec 08 §7a).
    fn await_proof(&self, bytes: Vec<u8>, proposals: &[Proposal]) {
        let named = threshold_certificate(&bytes).is_some_and(|c| {
            proposals
                .iter()
                .find(|p| p.height == c.height)
                .is_some_and(|p| !self.is_suffix(p) && hash_of(p) == c.block_hash)
        });
        if named {
            let mut waiting: Seq<Vec<u8>> = persist::get(UNPROVEN_KEY).unwrap_or_default();
            waiting.0.push(bytes);
            persist::set(UNPROVEN_KEY, &waiting);
        }
    }

    /// Gives the block at `height`, just executed, a threshold certificate
    /// if it has none: one that waited for it, if it verifies, or else what
    /// the partials this node holds make, which a synced block's votes can
    /// have brought before the block came.
    fn prove(&self, height: u64) {
        let waiting: Seq<Vec<u8>> = persist::get(UNPROVEN_KEY).unwrap_or_default();
        let (due, later): (Vec<_>, Vec<_>) = waiting
            .0
            .into_iter()
            .partition(|bytes| threshold_certificate(bytes).is_none_or(|c| c.height <= height));
        if !due.is_empty() {
            persist::set(UNPROVEN_KEY, &Seq(later));
        }
        // Without an active key set no certificate can hold, and the
        // proposal need not be read.
        if dkg::VoteKeys::now().is_none() || Self::threshold_of(height).is_some() {
            return;
        }
        let Some(p) = Self::finalized_proposal(height) else {
            return;
        };
        let hash = hash_of(&p);
        match due
            .iter()
            .find(|bytes| dkg::certifies(self.chain_id, bytes, &p, &hash))
        {
            Some(bytes) => Self::keep_threshold(height, bytes),
            None => self.certify_late(p.view, height, &hash),
        }
    }

    /// After executing `height`: the block's finalization effect, with its
    /// threshold certificate when it has one; this node's DKG duties and the
    /// envelopes it still holds; and, at the end of an epoch, the next one.
    fn on_executed(&mut self, height: u64) {
        self.prove(height);
        if let Some(certificate) =
            persist::get::<Certificate>(&key(b"cert/", &[&height.to_le_bytes()]))
        {
            let bytes = persist::get_raw(&key(b"bcert/", &[&height.to_le_bytes()]))
                .unwrap_or_else(|| certificate.to_bytes());
            self.effects.push(Effect::FinalizeBlock {
                height,
                certificate: bytes,
            });
            self.effects.push(Effect::Metric {
                name: b"blocks".to_vec(),
                value: 1,
            });
        }
        self.dkg_step(height);
        if self.epoch_end(self.epoch).is_some_and(|end| height >= end) {
            self.catch_up_epoch();
        }
        self.rejoin();
        self.replay_next();
    }

    /// A node whose chain state has just reached its view's epoch, by
    /// re-executing its own blocks or by syncing (spec 08 §3a, §7), learns
    /// its index in that epoch's set and arms its view again, so that as
    /// leader it proposes now rather than after a timeout; its flags still
    /// say what it did in the view. The epoch itself it took up at `open`
    /// ([`Ctx::load_set`]), its view being there already. A node outside
    /// the set finds no index.
    fn rejoin(&mut self) {
        if self.s.me.is_none() && self.view_epoch(self.s.view) == self.epoch {
            self.s.me = self.identify();
            if self.s.me.is_some() {
                self.arm();
            }
        }
    }

    /// Whether this node signs and sends DKG envelopes. Catching up is
    /// verification only (spec 08 §7b): none while chain state is behind the
    /// node's view, or while the signing guard has witnessed no view.
    fn sends_dkg(&self) -> bool {
        self.view_epoch(self.s.view) == self.epoch && Self::guard().is_none_or(|g| g.witnessed != 0)
    }

    /// Prunes the envelope pool and sends this node's DKG message for the
    /// phase after the block at `executed`, if it has one, and what it has
    /// for key rotation: its rotation share, a handoff, evidence.
    fn dkg_step(&mut self, executed: u64) {
        if self.params.staking.epoch_blocks == 0 || self.params.staking.dkg_phase_blocks == 0 {
            return;
        }
        dkg::pool_prune(executed);
        if !self.sends_dkg() {
            return;
        }
        let Some(me) = dkg::my_id(self.chain_id) else {
            return;
        };
        if let Some(envelope) = dkg::duties(self.chain_id, &me, executed) {
            dkg::pool_add(self.chain_id, envelope.clone());
            self.broadcast(&ConsensusMessage::Dkg { envelope });
        }
        for envelope in dkg::rotation_step(self.chain_id, &me) {
            self.broadcast(&ConsensusMessage::Dkg { envelope });
        }
    }
}

/// `kernel_driver_step`.
pub fn step(input: &Input) -> Seq<Effect> {
    let mut c = Ctx::open();
    match input {
        Input::Started {
            now_ms,
            resumed_state,
        } => {
            // The host's driver store writes the state before the tables, so a
            // crash in its first sync leaves a state made under a guard that is
            // lost: only a record in the tables, written after the guard, says
            // that this node knows what it signed (spec 08 §7b).
            let recorded = persist::get_raw(STATE_KEY).is_some();
            if let Some(bytes) = resumed_state
                && let Ok(restored) = SimplexState::from_bytes(bytes)
            {
                c.s = restored;
            }
            c.s.now_ms = *now_ms;
            // Chain state is the truth about what has been executed. A node that
            // lost it re-executes what it had finalized from its own tables and
            // syncs the rest, instead of executing on the wrong parent; a replay
            // a restart cut short goes on to where it was headed.
            let executed = state::height().unwrap_or(0);
            let remembered =
                c.s.finalized_height
                    .max(persist::get(REPLAY_KEY).unwrap_or(0));
            if remembered > executed {
                c.s.finalized_height = executed;
                // Found with a higher finalized head: what is between is not known.
                persist::set(LINKED_KEY, &ZERO);
            } else if executed > c.s.finalized_height {
                // Chain state is ahead of what the tables remember (a restart
                // between a block's write and the driver's, or a snapshot): the
                // blocks were finalized, and the block log says by what.
                c.recover_log(c.s.finalized_height + 1, executed);
                c.s.finalized_height = executed;
            }
            c.load_set();
            if c.s.tip_height == 0 {
                // Pace the first block one slot after start, like every later
                // one, and never before the genesis time, so that block
                // timestamps rise from the genesis block's (spec 08 §2, spec 20 §3.4).
                c.s.tip_timestamp_ms = (*now_ms).max(c.params.genesis_time_ms());
            }
            c.s.me = c.identify();
            // A node with no signing record in its tables (a fresh or wiped data
            // directory, or a snapshot) cannot know what it signed: it starts
            // under the signing guard, unless it is at height 0 and its own
            // stake is a quorum of the genesis set, when no quorum it could
            // witness need include anyone else. Past height 0 the set it is
            // judged by may not be the one it signs in (spec 08 §7b).
            let alone = executed == 0
                && c.s
                    .me
                    .is_some_and(|me| weighs_quorum(&c.set, core::iter::once(me)));
            let guarded = !recorded && !alone;
            if guarded {
                persist::set(GUARD_KEY, &SigningGuard::default());
            }
            c.catch_up_epoch();
            c.arm();
            if guarded && executed == 0 && c.s.me.is_some() {
                // At genesis it times its view out at once: what it signed
                // there, if this chain is older than its record, it cannot
                // know, and its peers learn that it is here (spec 08 §7b).
                c.s.timed_out = true;
                c.cast(KIND_VOTE, c.s.view, ZERO);
                c.repeat_timeout();
                c.check_timeout(c.s.view);
            }
            c.dkg_step(executed);
            c.start_replay(executed, remembered);
        }
        Input::TimerFired { timer_id, now_ms } => c.on_timer(*timer_id, *now_ms),
        Input::MempoolContents { txs } => c.on_mempool(&txs.0),
        Input::NetworkMessage {
            peer,
            topic,
            payload,
        } if *topic == TOPIC => {
            c.peer = Some(*peer);
            // Its length is checked first: decoded, a message can take many
            // times its bytes in memory (spec 08 §4).
            if payload
                .first()
                .is_some_and(|tag| payload.len() <= max_message_bytes(*tag))
                && let Ok(m) = ConsensusMessage::from_bytes(payload)
            {
                c.on_message(m);
            }
        }
        Input::Request {
            peer,
            request_id,
            payload,
        } => {
            c.peer = Some(*peer);
            c.on_request(*request_id, payload);
        }
        Input::Response {
            request_id,
            payload,
        } => c.on_response(*request_id, payload),
        Input::BlockExecuted { height, .. } => c.on_executed(*height),
        _ => {}
    }
    c.take_ahead();
    save(&c.s);
    c.effects.push(Effect::PersistState {
        state: c.s.to_bytes(),
    });
    Seq(c.effects)
}
