# 15 — Staking, epochs, slashing and the threshold key

## 1. Overview

This document specifies the validator lifecycle of the reference kernel: how validators bond and unbond stake through an Ethereum-callable system address and other accounts delegate stake behind them (§10), how the validator set of each epoch is decided at the end of the epoch before, how recorded equivocation evidence (08 §9) and evidence of threshold misbehaviour cut the offender's stake, how the priority fees of an epoch's blocks are paid out to its set with stake (§10), how the validators of each epoch generate a fresh threshold key whose certificates (12 §7) the driver produces (08 §6a), and how the active key hands off to the next. The decisions behind it are recorded in codex ADRs 0024, 0025, 0031, 0038 and 0040.

Everything here except the keystore (§6.4) is chain state, written by `kernel_stf_execute_block` and therefore identical on every node. The keystore is node-local and lives in the host, behind key role 2 of `sign` (05 §4.3).

Amounts are in wei unless stated otherwise. A validator's *weight*, the number consensus counts (08 §1), is its stake in gwei: `weight = min(stake / 10^9, 2^64 − 1)`.

## 2. Genesis parameters

`GenesisParams::staking` carries

```
struct StakingParams {
  epoch_blocks: u64,        // L; 0 disables everything in this document
  unbonding_epochs: u64,    // whole epochs unbonded stake waits
  min_stake: u128,          // least stake a validator needs to be selected
  max_validators: u32,      // most validators in a set; 0 means no limit
  dkg_phase_blocks: u64,    // P; 0 disables the threshold key
  max_key_age: u64,         // K; epochs past its own that light clients trust a key set (§6.7)
  keys: vec<ValidatorKey { id: [32], dkg_key: bytes }>,   // genesis encryption keys
}
```

Whatever `epoch_blocks` is, `kernel_init` traps, so the chain never starts, when `Genesis.validators` lists an id twice or has more than 256 members. A validator listed twice would weigh twice in every quorum, and with staking be registered twice over one record; the messages and records of consensus are bounded for a set of 256 (08 §4). The `orange` command refuses a repeated id by its name, wherever it reads one.

With `epoch_blocks = 0` the genesis validator set is the only set, its weights are the ones `Genesis.validators` gives, transactions to the staking address cannot run, and no threshold key exists. Quorums are still weighed (08 §1).

With `epoch_blocks = L > 0`, `kernel_init` registers every member of `Genesis.validators` as a validator (§3.4) with stake `weight × 10^9` wei, its account the last 20 bytes of its id, and its encryption key the `dkg_key` that `keys` lists for its id (none if absent). It credits the total genesis stake to the staking address's balance, stores the genesis set as the set of epoch 0, and, if `P > 0`, schedules epoch 0's DKG run (§6.1). `kernel_init` traps, so the chain never starts, when `4·P > L`, when any `dkg_key` that `keys` lists, for a member of the genesis set or not, is not a valid encryption key (§3.2), when `keys` lists an id twice, or, with `P > 0`, when `K = 0` or `unbonding_epochs ≤ K + HANDOFF_EPOCHS`, `HANDOFF_EPOCHS = 1` (§6.7).

The `orange` command reads the genesis set from the genesis JSON's `validators`, an array in set order, so in leader rotation (08 §2). An entry is a validator id (`0x` and 64 hex digits), whose weight is 1, or an object `{"id": "0x…", "weight": "50000000000000000"}`, whose `weight` is in gwei like every weight (§1): a decimal or `0x` hex string or a JSON integer, at least 1 and at most `2^64 − 1`. The two forms may be mixed, and an entry that names weight 1 is the same as the id alone. The command refuses an id listed twice in either form, an entry with any other field, weights whose sum is above `2^64 − 1`, where governance tallies saturate (13 §9.3), and, with staking, a total stake that does not fit a `u128` on top of what `alloc` gives the staking address.

The genesis stake is not taken from any allocation: with staking, the supply at genesis is the sum of the `alloc` balances plus `Σ weight · 10^9` wei, so a chain with a fixed supply allocates that much less. Without staking weights only weigh votes and nothing is credited. A genesis validator whose weight is below `max(min_stake, 1 gwei)` is in the set of epoch 0 and does not qualify for a later one until its own stake reaches that much (§4). When no genesis validator qualifies, their set carries over only until some validator does, and those that do are then the whole next set, so give the genesis validators at least `min_stake`.

## 3. The staking address

### 3.1 Interface

The *staking address* is `0x0000000000000000000000000000000000005354`. A transaction whose `to` is the staking address carries a *staking action* in its calldata, the Solidity ABI encoding of a call to

```solidity
interface IOrangeStaking {
    function register(bytes calldata dkgKey) external payable;   // 0x82fbdc9c
    function bond() external payable;                    // 0x64c9ec6f
    function unbond(uint256 amount) external;            // 0x27de9e32
    function withdraw() external;                        // 0x3ccfd60b
    function report(bytes calldata evidence) external;   // 0xb5767166
    function delegate(address validator) external payable;        // 0x5c19a95c (§10.1)
    function undelegate(address validator, uint256 amount) external; // 0x4d99dd16
    event Registered(address indexed validator, bytes32 id);
    event Bonded(address indexed validator, uint256 amount);
    event Unbonded(address indexed validator, uint256 amount, uint64 releaseEpoch);
    event Withdrawn(address indexed validator, uint256 amount);
    event Reported(address indexed validator, uint8 kind, uint64 keySet);
    event Delegated(address indexed delegator, address indexed validator, uint256 amount);
    event Undelegated(address indexed delegator, address indexed validator, uint256 amount, uint64 releaseEpoch);
}
```

so `cast send 0x0000000000000000000000000000000000005354 "bond()" --value 1000gwei` works as is. Calldata is an action only if it is exactly the canonical encoding: `register` is 132 bytes with offset word 32, length word 48, the 48-byte key and 16 zero bytes of padding; `bond` and `withdraw` are the bare selector; `unbond` is the selector and one word whose high 16 bytes are zero; `report` is the selector, offset word 32, a length word of at most `MAX_REPORT = 131 072` with its high 16 bytes zero, the evidence, zero padding to a multiple of 32 bytes, and nothing after; `delegate` is the selector and one address word whose high 12 bytes are zero; `undelegate` the selector, an address word and an amount word whose high 16 bytes are zero.

Only a transaction sent directly to the staking address acts. A message call that reaches it from a contract is a plain value transfer to an account without code.

### 3.2 Encryption keys

A *valid encryption key* is 48 bytes, a compressed G1 point (12 §2) in the prime-order subgroup and not the identity. The kernel checks it with `bls12381_pairing_check` on the pair (key, G2 identity), which holds exactly for a point that decodes and lies in the subgroup, after rejecting any encoding whose identity flag is set.

### 3.3 When an action can run

A transaction to the staking address *can run* in the block at height `h` (for admission, `h` is the executed height plus one) when staking is enabled, it is signed for this chain (a typed transaction or a legacy one with an EIP-155 chain id), its calldata is an action, and:

| Action | Condition |
|---|---|
| `register(key)` | the key is valid; the sender is not jailed; a registered sender sends no value; a sender not yet registered sends a value of at least `max(min_stake, 1 gwei)` that is a multiple of 1 gwei, and needs fewer than 256 registered validators |
| `bond()` | the sender is registered and not jailed; the value is non-zero and a multiple of 1 gwei |
| `unbond(amount)` | no value; the sender is registered; `amount` is non-zero, at most its stake, and a multiple of 1 gwei unless it is the whole stake, which after a slash need not be one (§5) |
| `withdraw()` | no value; the sender is registered with unbonding stake and `epoch(h) ≥ release_epoch`, or holds a delegation (§10.1) with unbonding stake and `epoch(h) ≥` its release epoch |
| `report(evidence)` | no value; the gas limit is at least the transaction's intrinsic gas (with the EIP-7623 floor) plus `REPORT_GAS = 150 000`; `evidence` decodes as `ThresholdEvidence`, its offence is not on record, and it shows an offence in the block at `h` (§5.1). Any sender may report, registered or not |
| `delegate(validator)` | `validator` is the account of a registered validator that is not jailed and is not the sender; the value is non-zero and a multiple of 1 gwei; the delegation's bonded stake after it is at least `MIN_DELEGATION = max(⌊min_stake / MAX_DELEGATORS⌋, 1 gwei)`; for the sender's first delegation behind it, the validator has fewer than `MAX_DELEGATORS = 64` delegators and the sender fewer than `MAX_DELEGATIONS = 16` delegations (§10.1) |
| `undelegate(validator, amount)` | no value; `validator` is the account of a registered validator the sender has a delegation behind; `amount` is the delegation's whole non-zero stake, which after a slash need not be a multiple of 1 gwei (§5), or a non-zero multiple of 1 gwei that leaves at least `MIN_DELEGATION` |

Admission (`kernel_stf_validate_tx`, and selection in `kernel_stf_build_block`) rejects one that cannot run with reason 13 (`STAKING_ACTION`), after the checks every transaction gets and before the checks against the sender's account. Execution of one that cannot run changes nothing, like any transaction that should not have been included.

Two of these checks need a pairing: the key check of `register` and the signature check of `report` (§5.1). A transaction that fails them uses no gas, so during execution they draw on a *pairing budget* of `BLOCK_GAS_LIMIT` per block instead. Before either check, execution adds the transaction's gas limit to the gas limits already charged in the block. For `register` this happens first; for `report` it happens after the value, gas, decoding and on-record checks. If the sum would pass `BLOCK_GAS_LIMIT`, the transaction cannot run and the pairing is skipped. Otherwise the sum is kept, whether the check then passes or fails. Admission and selection charge nothing. A block built by the rules keeps the sum of its gas limits within `BLOCK_GAS_LIMIT` and so never exhausts the budget. A leader who fills a proposal with transactions that fail these checks makes every node pay for at most a block's worth of them: about 170 `report` checks, at their least gas limit of about 175 000. The running sum lives under `stake/pairing_gas` and is deleted at the end of every block, so committed state never holds it. The kernel gas these pairings can add to a block is counted in the kernel gas of a block of 19 §5.1; they call `bls12381_pairing_check` and `bls12381_verify` directly, not the precompile path of spec 19, so the budget is the same before and after feature gate 2.

### 3.4 Execution

A transaction that can run executes first as a plain EVM call to the staking address (intrinsic gas, fees, the nonce, and for `bond` and a first `register` the value moving to the staking address's balance). If that call succeeds the action applies, and the receipt carries its events, emitted by the staking address with the sender as the indexed topic:

- `register`: a sender not yet registered becomes a validator: its id is `keccak256` of the public key that signed the transaction (the consensus key, 08 §2), its record is created with the value as its stake, and it is appended to the registration order. Events `Registered(sender, id)` and `Bonded(sender, value)`. A registered sender replaces its encryption key. Event `Registered(sender, id)`.
- `bond`: the stake grows by the value. Event `Bonded(sender, value)`.
- `unbond`: the stake shrinks by `amount`, the unbonding stake grows by it, and `release_epoch` becomes `epoch(h) + 1 + unbonding_epochs`, for all of the unbonding stake; the sum saturates at `2^64 − 1`, here and for `undelegate`, so an `unbonding_epochs` past the last epoch there is means never. Event `Unbonded(sender, amount, release_epoch)`.
- `withdraw`: every released amount, the sender's own unbonding stake if `epoch(h) ≥ release_epoch` and that of each of its delegations whose release epoch has come, moves from the staking address's balance to the sender's, in one sum. Event `Withdrawn(sender, amount)`.
- `report`: the evidence is recorded and its offender slashed (§5.2). The transaction's gas used is the plain call's plus `REPORT_GAS`, and the sender pays `REPORT_GAS` at its price on top of the plain call's fee, routed like every fee (23 §4). Event `Reported(offender, kind, key_set)`, with the offender's account as the indexed topic.
- `delegate`: the sender's delegation behind the validator (§10.1) grows by the value, and so does the validator's `delegated`; a first delegation adds the sender to the validator's delegators and the validator to the sender's delegations. Event `Delegated(sender, validator, value)`.
- `undelegate`: the delegation's stake shrinks by `amount`, its unbonding stake grows by it, its release epoch becomes `epoch(h) + 1 + unbonding_epochs` for all of its unbonding stake, and the validator's `delegated` shrinks by `amount`. Event `Undelegated(sender, validator, amount, release_epoch)`.

The staking address's balance is therefore always the sum of every validator's and every delegation's bonded and unbonding stake, plus the reward pool (§10.2).

### 3.5 Registration slots

At most 256 validators are registered at once, so the work at each epoch end (§4) stays bounded. A slot costs the stake a first registration bonds, and a validator that holds nothing gives it back: at the end of each epoch, after the next set is decided, every registered validator that is not jailed, has no stake and no unbonding stake, has no delegation behind it (§10.1), and is not in the next set is *pruned*: its record and its address entry are deleted and it leaves the registration order. It can register again later like any other sender. A jailed validator is never pruned, and a pruned one that is later found to have offended is jailed all the same (§5).

## 4. Epochs and validator sets

Epoch `e` holds the heights `e·L + 1` to `(e + 1)·L`, so `epoch(h) = (h − 1) / L` (height 0, the genesis, counts as epoch 0), `start(e) = e·L + 1` and `end(e) = (e + 1)·L`.

At the end of the block at `end(e)`, after its transactions and the upgrade bookkeeping of 13 §8.3 and before the state commitment, the kernel decides the set of epoch `e + 1`:

1. The candidates are the registered validators that are not jailed and whose own stake is at least `max(min_stake, 1 gwei)`: the minimum stake is a self-bond, delegated stake does not meet it.
2. They are ordered by *total stake*, own and delegated (§10.1), largest first, earlier registration first on a tie, and the first `max_validators` are kept (all of them when it is 0).
3. The kept validators, in registration order, each with its weight, its total stake in gwei, are the set of epoch `e + 1`. If no validator qualifies, the set of epoch `e` carries over.

The set is stored as the set of epoch `e + 1` and becomes `meta/validators`, the set feature-gate tallies weigh (13 §8.3). Its order is the leader rotation of epoch `e + 1`'s views (08 §2). If `P > 0`, epoch `e + 1`'s DKG run is scheduled (§6.1). A set never changes within its epoch; stake bonded, unbonded or slashed during epoch `e` counts from epoch `e + 1` on.

## 5. Slashing

Recording a new equivocation offence (08 §9) is the slashing hook. In the same state transition, the offender, the validator its record's index names in the set of the epoch of its view, is slashed unless it is already jailed:

- `SLASH_BPS = 1000`: a tenth of its bonded stake and a tenth of its unbonding stake, and a tenth of the bonded and of the unbonding stake of every delegation behind it (§10.1), each rounded down, are burned: they move from the staking address's balance to the zero address, where nobody can spend them, and the validator's `delegated` shrinks by what its delegations lost;
- it is jailed: it is never selected again (§4), cannot bond or register, and is never slashed again. It can still unbond and withdraw what remains, and its delegators undelegate and withdraw theirs: a tenth rounded down leaves stake that need not be a whole gwei, so unbonding and undelegating take the whole stake whatever it is (§3.3), and nothing stays bonded, nor any delegation's place in the lists, for good.

An offender whose record was pruned (§3.5) holds nothing to burn; its record is created again, jailed, empty and outside the registration order, with its address entry, so it can never register again.

An offence is recorded once (08 §9), so one offence is never punished twice, and a validator is punished for at most one offence whatever else it signs. Nodes therefore keep at most one pending equivocation record per offender, and none against a jailed one (08 §9). Slashing removes it from the next set, not from the current one. Unbonding stake is slashable until it is withdrawn, so unbonding does not escape an offence recorded before the withdrawal.

### 5.1 Threshold misbehaviour

A shareholder's partial signature verifies under its public key share (12 §4), so a partial over a message that no honest shareholder signs proves misbehaviour as surely as two conflicting votes. Evidence of it is

```
struct ThresholdEvidence { kind: u8, key_set: u64, index: u32, signature: bytes, subject: bytes }
```

the partial `signature` (48 bytes) of share `index` of key set `key_set` (12 §4), over the message its `subject` determines. Judged by the chain state before the block at height `h` that would record it, it *shows an offence* when key set `key_set` was adopted, `1 ≤ index ≤` its number of shares, the signature verifies with `bls12381_verify` under public share `index` over the message, and, for its kind:

| Kind | Subject | Message | Offence when |
|---|---|---|---|
| 0, false anchor | a proposal's hash preimage (08 §4), exactly 192 bytes | `message_v2` of `key_set`, the proposal's height and `keccak256(subject)` | its anchor height `a` is in `1..h−1`, and the block at `a` has a `state_root` other than the anchor root |
| 1, false rotation | target key set `to` (big-endian u64) ‖ a 96-byte key | `rotation_message` of `to` and the key (12 §7) | key set `to` was adopted with another group key, or it was never adopted and `epoch(h) > to` |
| 2, stale key | a proposal's hash preimage | as for kind 0 | its anchor height `a` is at least 1, and key set `key_set` was replaced by a handoff recorded at a height `r ≤ a` (§6.6) |

The subject of kinds 0 and 2 is the preimage, not the proposal, since the proposal hash changed on 2026-12-25 to one over 192 bytes (08 §4): `keccak256(subject)` is the proposal hash the offender signed, and the height and the anchor are at the offsets of the encoded proposal, bytes 8 and 56. A piece of evidence is therefore under 300 bytes however long the proposal, always fits a `report` (§3.3) and one storage value, and the proposal itself is no subject any more.

None of these is ever signed by an honest shareholder. It adds its partial to a finalize vote only for a proposal whose anchor it executed with exactly that root (08 §6a), so a partial over a false anchor (kind 0) is dishonest. It signs a rotation only to the key the chain adopted under that id (§6.6), so kind 1 is dishonest. It signs finality partials with the key set active in its own chain state, and only after executing the proposal's anchor: if the key set had been replaced at `r ≤ a`, its state after executing `a` already held the next key set, so kind 2 is dishonest; a proposal without an anchor (height 0) never counts, since honest shareholders sign those. The block header of every height stays in chain state for good (06 §5), so the executed root of any anchor stays available for as long as stake is slashable. An anchor ahead of the chain, or a rotation to a key set whose epoch is not over, is not judged yet: the same evidence shows the offence once the chain has executed that height or ended that epoch, while the offender's stake is still slashable (§6.7).

The *offence* is `(kind, key_set, index)`: one record per kind per share of a key set. A validator that holds several shares signs with all of them at once, so one dishonest message usually yields evidence for each; any one of them is enough, and the first recorded jails it.

### 5.2 Recording and slashing

Threshold evidence reaches the chain in two ways, and both record it identically:

- **In a transaction** to the staking address, as `report(evidence)` (§3.3, §3.4). Admission and execution check that it shows an offence not on record; one that does not cannot run.
- **As consensus participation**, in a DKG envelope of kind 4 (§6.2) that a leader puts in its proposal. A node that receives a finalize vote's partial (08 §6a; of the active key set, the target or the key set the active one replaced, each verified once) over a proposal it holds whose anchor contradicts its own execution (kind 0) or that its key set's handoff makes stale (kind 2), or a rotation share (§6.6) to a key the chain did not adopt (kind 1; only the share's first partial, whose signer chose them all, verified at most once in the same memory of 08 §6a, so that a share carrying many invalid partials, sent again and again, costs at most one pairing), checks it and, if it shows an offence, broadcasts the evidence in an envelope and keeps it in its pool until chain state records it. Executing a block records, among its envelopes, each kind-4 envelope whose evidence shows an offence not on record.

Recording stores the evidence under the next index of `tevidence/`, marks its offence in `tevseen/` and, in the same state transition, slashes the shareholder `shareholders[index − 1]` of the key set, the validator that holds share `index`, as §5 slashes an equivocator: a tenth of its bonded and of its unbonding stake burned, and jailed, unless it is jailed already. An offence on record is never recorded again, and a jailed validator is never slashed again, so whatever it signed and however many times it is reported, by transaction or in proposals, a validator is punished once. Evidence that does not show an offence is ignored and never makes a block invalid.

## 6. The threshold key

### 6.1 Runs

When `P > 0`, every epoch `e` has a DKG run of spec 12 §5 for a fresh key, scheduled when its set is decided (at `kernel_init` for epoch 0):

```
struct DkgRun { epoch: u64, session: [32], threshold: u32, dealers: vec<[32]>, recipients: vec<[32]>, keys: vec<bytes>, previous: option<u64>, shares: vec<u32> }
```

- **Shares follow stake.** With `n` the number of members of the set of `e`, `W` the sum of their weights and `Q = SHARES_PER_MEMBER · n`, `SHARES_PER_MEMBER = 4`, a member of weight `w` that has an encryption key gets the *share count* `⌊w · Q / W⌋`, computed exactly (the product is below `2^74`); a member without an encryption key gets none, and every member gets none when `W = 0`.
- The *recipients* are the members with a share count of at least 1, in set order; recipient `j` is `recipients[j − 1]`, with key `keys[j − 1]` and share count `shares[j − 1]`, and becomes the shareholder of the share indices `o_j + 1` to `o_j + shares[j − 1]` (12 §4). The key has `M = Σ shares` shares, at most `Q`, so at most 1 024 for a set of at most 256 members.
- The dealers are the recipients, dealer `j` weighing `shares[j − 1]` (12 §5), and `previous` is none: every run makes a fresh key among the epoch's own set, whatever key is active, never a resharing (12 §6). The active key hands off to it once it is adopted (§6.6).
- `threshold = ⌊2Q/3⌋ + 1`, a count of shares. §6.8 shows that any shares numbering `threshold` are held by more than two thirds of the epoch's stake.
- When `M` is below the threshold, no member with an encryption key included, there is no run.
- `session = keccak256("ORANGE-DKG-SESSION" ‖ chain_id ‖ e)`, integers big-endian.

A `DkgRun` that a kernel before codex ADR 0040 recorded ends after `previous`. It reads as one share per recipient, which is what that kernel dealt under its threshold of `⌊2N/3⌋ + 1` shares, so a run in progress when a kernel upgrade activates completes under the new kernel.

The run has four phases: dealings (0), complaints (1), justifications (2) and confirmations (3). A message is recorded only in its phase, the phase of the block that carries it. A phase ends as soon as nothing more can change its outcome, or late, up to a deadline, while a participant is still computing (codex ADR 0048, ADR 0058):

- Phase 0 begins at `start(e)`. With the *span* `S = ⌊L / 4⌋`, at least 1 since `4P ≤ L`, phase `i ≤ 2` ends after the block at `h < end(e)` when, with the messages of that block recorded, the phase is complete or `h + 1 ≥ start(e) + (i + 1) · S`, its *deadline*; phase `i + 1` then begins at `h + 1`, and ends after the same block when it too is complete or past its deadline already, and so on. The confirmation phase lasts from its first block to `end(e)`.
- Phase 0 is *complete* when every dealer has a recorded dealing; phase 1 when every recipient has recorded complaints, which an honest recipient sends empty when none of its shares fails (§6.3); phase 2 when every *accused* dealer, one that a recorded complaint names and that has a recorded dealing, has a recorded justification. Each is a count of records in chain state, so every node decides where a phase ends from chain state alone. The empty complaints are what makes phase 1 decidable: a recipient with nothing to complain about still says so, and the phase can tell it from one that has not spoken. Phase 2 needs no such message, since the dealers it waits for are named by phase 1's records; with nobody accused it is complete when it begins and takes no block, the confirmation phase beginning right after the block that completed phase 1.
- A complete phase records nothing more that changes the outcome: one message per sender and phase, and a justification from a dealer nobody accused changes nothing (12 §5). So the transcript the next phase computes from is final once a phase is complete, and ending the phase then cuts nobody short: every participant it waits for has spoken. The block after the one that completed it is in the next phase, and a node asks for its next duty as soon as it has executed that block (§6.3).
- When every participant is in time, each of the first two phases lasts as many blocks as its messages take to be computed and included, often one, and the justification phase as many as its accused dealers take, none when nobody is accused. A participant that is slow, or absent, holds its phase up to the deadline and no further, so phase `i` always ends by `start(e) + (i + 1) · S`, and the confirmation phase always has at least `L − 3S ≥ S` blocks, more when phases end early. A chain that wants slack for slow validators sets `L` larger.
- `P` sets no minimum length any more: a minimum would only delay a phase whose outcome is already fixed. A node that computes in the background (§6.4) needs no window either, since a phase waits for its computation until the deadline in any case. `P` still enables the threshold key (`P > 0`), `4P ≤ L` still bounds it at genesis, and it still fixes the schedule of a run scheduled by a kernel before codex ADR 0048 (below).

The kernel keeps a run's progress, written when the run is scheduled and updated when a message is recorded or a phase ends:

```
struct DkgProgress { phase: u8, since: u64, dealings: u32, complaints: u32, accused: vec<u32>, justified: u32 }
```

`phase` is the phase of the block after the executed head and `since` the height of its first block. `dealings` and `complaints` count recorded messages of phases 0 and 1, empty complaints included. `accused` lists the accused dealers in ascending order, from the complaints that decode as 12 §5's `Complaints`; a complaint that does not decode still counts, and accuses nobody. `justified` counts recorded justifications from accused dealers. Phases end after the block's DKG envelopes are recorded, at the end of `kernel_stf_execute_block` (§4); a run in progress when the kernel of codex ADR 0058 activates keeps its progress and ends its phases by the rule above from the next block on, so a phase that waited only for its `P` blocks under the kernel before ends after the first block the new kernel executes. A run that a kernel before codex ADR 0048 scheduled has no progress record and keeps that kernel's fixed schedule: the block at `h` is in phase `min((h − start(e)) / P, 3)`.

### 6.2 Envelopes

DKG messages travel inside signed envelopes:

```
struct DkgEnvelope { epoch: u64, kind: u8, body: bytes, signature: [65] }
```

`kind` 0 carries a DKG message of 12 §5 (`Dealing`, `Complaints` or `Justification`, its first byte the phase); `kind` 1 carries a `KeySetVote { key_set: bytes, public_shares: vec<bytes> }`; `kind` 2 a `RotationShare` and `kind` 3 a `RotationCertificate` (§6.6); `kind` 4 a `ThresholdEvidence` (§5.1). The signature is a recoverable secp256k1 signature by the sender's consensus key over the consensus message (08 §4) of kind 3, view `epoch` and hash `keccak256(kind ‖ body)`.

Senders broadcast envelopes as `ConsensusMessage::Dkg` (08 §4). Every node keeps the envelopes it receives in a pool (at most 64), each with its signer, but only those that could still be recorded in the block after its executed head: the envelope names that block's epoch, whose run exists, and its signature recovers to a signer; a `kind` 0 message is of the run's session and of that block's phase, has a length its phase admits (below), and is from the dealer or recipient its sender index names, with nothing recorded for that sender and phase; a `kind` 1 vote comes when that block is in the confirmation phase, has the run's shape (below), and is from a member of the epoch's set that has not confirmed, while no key set of the epoch is adopted; a `kind` 3 handoff is from the active key set to the target, the newest adopted key set, and its group signature verifies (§6.6); a `kind` 4 piece of evidence shows an offence not on record (§5.1). The pool keeps one envelope per sender and phase (for votes, per signer; for handoffs, per target; for evidence, per offence), the first it receives, and at most 16 pieces of evidence, so only the run's participants can fill it, each with one envelope of the current phase no longer than an honest one can be, beside handoffs and evidence whose signatures verify. An envelope that arrives before its phase is not kept: its sender repeats it after every block until it is recorded (§6.3). After every block the pool drops the envelopes that no longer pass these checks, without checking a length, a shape or a signature again; a leader puts up to `MAX_DKG = 16` of them into its proposal's `dkg` field (never into a suffix proposal, 08 §3a), evidence after all others: a shareholder can make a piece of evidence against itself with each of its shares, as many as the pool keeps and a proposal has places for, while the run's messages have deadlines. Execution passes them to the kernel in `Participation.dkg`. `kind` 2 shares never enter the pool or a proposal (§6.6).

**Bounds.** What a run's participants send has a size that follows from its threshold `t`, its number of dealers `D` and its number of shares `M` (§6.1), so nothing longer is ever recorded. With `len(n)` the bytes of the encoded length `n` (06 §2):

| Body | Admitted length in bytes |
|---|---|
| `Dealing` | exactly `37 + len(t) + 96·t + 48 + len(M) + 32·M` |
| `Complaints` | at most `37 + len(D) + 4·D` |
| `Justification` | at most `37 + len(M) + 36·M` |
| `KeySetVote` | the *run's shape*: it decodes to a key set of exactly `96·t` bytes and exactly `M` public key shares of 96 bytes each |

An honest message always fits: a dealing of any other length is one every keystore rejects (12 §5), complaints name each dealer at most once, and a justification reveals each share at most once. The largest run, `t = 683`, `D = 256` and `M = 1 024`, has dealings of 98 425 bytes, complaints of at most 1 063, justifications of at most 36 903 and votes of 164 901.

Executing a block at height `h` records, of its first 16 envelopes, each that decodes, names `epoch(h)`, whose run exists, and whose signature recovers to a signer:

- `kind` 0: when the message's phase is the phase of `h`, its session is the run's, and its sender index (dealer, accuser) names the signer in the run's dealers (for a dealing or a justification) or recipients (for complaints), and its length is one the phase admits, the message is stored as that sender's for that phase unless one is already stored, and only then counted in the run's progress (§6.1). The kernel reads only the message's first 37 bytes (phase, session, index), its length and the dealers a complaint names; the rest is checked by every node's keystore when it replays the transcript (§6.4).
- `kind` 1, in the confirmation phase: when no key set of `e` is adopted, the signer is a member of the set of `e` that has not confirmed in `e`, and the body has the run's shape, the vote is recorded and its weight added to the tally of `keccak256(body)`. When that tally exceeds two thirds of the set's total weight, the key set is adopted (§6.3).
- `kind` 3, in any phase, whoever signed it: the handoff is recorded when it is valid (§6.6).
- `kind` 4, in any phase, whoever signed it: the evidence is recorded when it shows an offence not on record (§5.2).

Nothing in `dkg` can make a block invalid.

### 6.3 Duties, confirmation and adoption

After executing each block `h` (and at start), a node with a consensus key looks at the run of `epoch(h + 1)` and the phase `h + 1` falls in, and sends, as long as chain state lacks it (and not while it catches up, 08 §7b: while its chain state is behind its view's epoch, or while its signing guard has witnessed no view; it sends nothing of rotation either then, §6.6):

| Phase | Who | What |
|---|---|---|
| dealing | a dealer | its dealing |
| complaints | a recipient | its complaints: the dealers with a share that fails the Feldman check, possibly none |
| justifications | a dealer | its justification, if it was accused |
| confirmation | a member of the set of the run's epoch | a `KeySetVote` of the run's outcome |

Each is computed once, by a keystore request (§6.4) over the messages chain state holds for the earlier phases, and repeated after every block until recorded. A node asks for a duty as soon as its inputs are final: after executing the block that completed the phase before it, or took that phase to its deadline, which is the last block before the duty's own phase begins (§6.1); it sends the duty from the first block of its phase, and a keystore computing in the background (§6.4) answers within the phase, which waits for it up to the deadline. The outcome of a finished run is the public key set and the public key share of every share index (12 §4); a node confirms it, and its keystore keeps its own shares. A run whose qualified dealers weigh less than the threshold has no outcome and no confirmation.

Every recorded vote has the run's shape (§6.2), so the one confirmed is adopted as it is. Adoption stores

```
struct KeySetRecord { id: u64, key_set: bytes, public_shares: vec<bytes>, shareholders: vec<[32]> }
```

with `id` the run's epoch and, as `shareholders`, one entry per share index, the recipient that holds it: `recipients[j − 1]` repeated `shares[j − 1]` times, in recipient order, so that share `x` is `shareholders[x − 1]`'s. It records `id` as the newest adopted key set. The first key set the chain ever adopts becomes *active* at once, in the block that adopts it: it needs no handoff, and a light client starts from it as the bootstrapped key it trusts (spec 17 §5.3). A key set adopted while the active one has no record becomes active the same way. That happens only on a chain whose kernel did not store records in pieces (§7.1) and lost the record of its first key set, one longer than 65 536 bytes: no validator can sign with a key set whose record is missing, so no certificate of it exists and no handoff out of it ever will. Every other later key set becomes active only through a handoff from the active one (§6.6). The chain's *group key* is the group key, the first point, of the active key set.

A run that is not adopted by the end of its epoch fails: the active key set stays active, its shareholders keep signing certificates and rotations with it, and the next epoch's run tries a fresh key again. A key set that stays active for more than `K` epochs past its own is no longer trusted by light clients (§6.7).

### 6.4 The keystore

Key role 2 of `sign` (05 §4.3) is the host's *threshold keystore*. Its request is an encoded

```
enum KeystoreRequest {
  0 EncryptionKey
  1 Dkg(DkgRequest { key_set: u64, session: [32], threshold: u32, dealers: u32, recipients: vec<bytes>,
                     previous: bytes, previous_id: u64, dealer: u32, recipient: u32,
                     transcript: vec<bytes>, upto: u8 })
  2 Sign    { key_set: u64, message: bytes }
  3 Combine { key_set: bytes, message: bytes, partials: vec<PartialShare { key_set: u64, index: u32, signature: bytes }> }
  4 WeightedDkg { request: DkgRequest, shares: vec<u32> }
  5 SignAll { key_set: u64, message: bytes }
}
```

- `EncryptionKey` answers the node's encryption key, `dk · g1` with `dk = KeyGen(consensus secret, "ORANGE-DKG-ENCRYPTION")` (12 §3), the consensus secret being the 32-byte secp256k1 scalar.
- `Dkg` replays the run for this node with its roles (`dealer`, `recipient`, 0 for none): a dealer's polynomial derives (12 §5) from `seed = expand_message_xmd(consensus secret ‖ session, "ORANGE-V01-DKG-SEED_XMD:SHA-256", 32)`, so it deals the same dealing however often it is asked; a resharing dealer deals its stored share of key set `previous_id`. Every recipient holds one share and every dealer weighs 1 (12 §5). The keystore feeds the transcript's messages of each phase before `upto`, ending each phase, and answers a `DkgReply`: `0 Idle`, `1 Message(bytes)` (the message this node broadcasts at that boundary: its dealing for `upto = 0`, its complaints for 1, empty when it is a recipient none of whose shares fails, its justification for 2), or `2 Finished(KeySetVote)` for `upto = 3`, when it also stores this node's share under `key_set`.
- `WeightedDkg` is `Dkg` with recipient `j` holding `shares[j − 1]` shares (12 §4), which needs one count per recipient, each at least 1; a fresh key's dealer `i` weighs `shares[i − 1]` and a resharing's dealers weigh 1. It answers the same `DkgReply`, whose `KeySetVote` has one public key share per share index, and a finished run stores every share this node holds. The reference kernel asks for every run with it, its `shares` the run's.
- `Sign` answers the partial signature (12 §4) of the stored share of `key_set` over `message`, the share with the lowest index when the node holds several.
- `SignAll` answers an encoded `vec<PartialShare>`: the partial signature over `message` of every share of `key_set` the node holds, in ascending order of index, each naming `key_set` and its index.
- `Combine` needs no key: it combines the partials of distinct indices, verifies the result under the key set's group key and, when that fails, finds the invalid partials with a batched check (12 §4.1, coefficients from fresh randomness of the host), drops them and combines again (12 §7), answering the 48-byte group signature.

The keystore answers nothing (0) when the request does not decode, needs a key the node lacks or a share it does not hold, or the run fails. Shares are kept in memory; a node whose keystore lost a share (a restart) installs it again by replaying the run that made it from chain state, which needs only its decryption key. Secrets never leave the host.

**In the background.** The share checks at the end of dealing and the public key shares of an outcome take seconds at the largest runs (12 §10), and a keystore that computes them inside the `sign` call holds up the node's step, and with it the node's votes, for that long. A node that runs its heavy work off the loop that steps its driver (`NodeConfig::background`; `orange node` and `orange dev` do) computes `Dkg` and `WeightedDkg` answers on threads of their own (codex ADR 0046). A request waits for its computation at most `QUICK_MS` (50 ms) inside the call; one that has not ended by then is answered nothing, like a request that cannot be served yet, and since every duty is asked again after every block until recorded (§6.3), the kernel gets the answer at its first request after the computation ends. The answer is the same bytes either way: it is a function of the request and the consensus secret alone. Answers are kept by the hash of their request, the latest `KEPT_ANSWERS` (64), so repeated requests and the install of a share the keystore already computed cost nothing; a finished run's shares are stored when the node takes up its answer, between steps or at its next request. A restart forgets the kept answers, and the kernel's next requests compute them again, as an inline keystore's replay does. An answer that comes after the block it was first asked in is still recorded in its phase: a phase waits for every participant until its deadline (§6.1), and the request starts as soon as the phase before has ended (§6.3). A computation misses its phase only when it outlasts the deadline, `S = ⌊L / 4⌋` blocks after the phase's nominal start, as on a node too slow to keep up; the run then goes on without that message, as without an absent participant. The confirmation, the most expensive answer, has from the start of the confirmation phase to the end of the epoch.

### 6.5 Key sets in force

At any height the chain has at most one *active* key set: the first one adopted, then the target of each recorded handoff in turn. Ids only grow along this chain of handoffs, since a handoff goes to the newest adopted key set, which is newer than the active one. A shareholder signs the version-2 certificate message (12 §7) of a proposal with every share it holds of the key set active in its own chain state, naming its id, as 08 §6a says; it combines partials of a key set only if that key set has been active. The kernel keeps, for every key set that became active, the height of the block that activated it, and for every one that was handed off, the height of the block whose handoff replaced it; together with the handoff records they let a verifier follow the chain of keys and check which key was in force for a proposal (08 §7a, spec 17 §5.3).

### 6.6 Handoffs

While a newer key set is adopted than the active one, a *handoff is due*, to the newest adopted key set, the *target*. After executing each block, a node that holds shares of the active key set signs with each of them, through its keystore (`SignAll`, §6.4), the rotation message of 12 §7 to the target's id and group key, read from chain state, and broadcasts the partials in one `kind` 2 envelope:

```
struct RotationShare { to: u64, key: bytes, partials: vec<PartialShare> }
```

once per target, repeated after every block until the handoff is recorded. Shareholders that have left the validator set still sign: their nodes must keep running until the handoff of the key they hold is recorded. Every node keeps the partials of the due handoff, one per share index, when the envelope names the target and the target's group key and the partial names the active key set and a share index whose shareholder is the envelope's signer, with a signature of 48 bytes; it drops them all once no handoff is due. When it holds the active key set's threshold of partials it asks its keystore to combine them (`Combine`, which verifies the result and falls back to verifying each partial, 12 §7) and broadcasts the result as a `kind` 3 envelope, once per target and epoch:

```
struct RotationCertificate { from: u64, to: u64, signature: bytes }
```

Executing a block at height `h` records a `kind` 3 envelope's handoff when `from` is the active key set, `to` is the target (the newest adopted key set, newer than the active one), and `signature` verifies with `bls12381_verify` under the active group key over the rotation message to `to` and its group key. Recording stores

```
struct Handoff { from: u64, to: u64, key: bytes, signature: bytes, height: u64 }
```

under `dkg/handoff/` + `from`, with the target's group key and `h`; stores `h` as the height that replaced `from` and activated `to`; and makes `to` the active key set and its first point the group key, from the next block on. The handoff record is the rotation certificate a relayer submits to a light client (spec 17 §7).

A newer key set adopted before the handoff to an older one is recorded becomes the target instead. The older key set is never activated: a handoff to it is refused even if it arrives later and verifies, so the active key only ever moves to the newest adopted key. Nodes key their own rotation shares by the active key set and the target together, so a share signed for one handoff is never sent for another. The older key set's rotation certificate may still exist off chain if enough shares of it were gossiped. It moves a light client to a key the chain never hands off from, which stops that client (spec 17 §10).

Every handoff, whatever its target, needs the active key set's threshold of shares. A newer target therefore helps only when the handoff failed for a reason that passes, such as shareholders offline for a while. It does not help when shareholders holding more than `M − t` of the active key's `M` shares stop for good, for example after they unbond and withdraw. Then no handoff can ever be recorded again. Newer key sets are adopted but never activated, the driver keeps producing certificates under the old key, and those certificates lose the stake behind them once its shareholders withdraw. Light clients refuse them after `K` epochs (§6.7). Only a kernel upgrade through governance (spec 13) gets such a chain out, for example by installing a newer adopted key set directly. This version has no path inside the kernel.

### 6.7 Key age and the unbonding period

The shareholders of key set `k` are members of the set of epoch `k`, chosen at the end of epoch `k − 1` by stake bonded then. Stake unbonded in epoch `k` or later is released at epoch `k + 1 + unbonding_epochs` at the earliest, so every shareholder of `k` holds that stake, bonded or unbonding and slashable, through epoch `k + unbonding_epochs`. A light client trusts key set `k` only for certificates whose anchor lies in an epoch at most `k + K`, and only accepts a handoff from `k` to a key set whose id is at most `k + K` (spec 17 §5.3). `kernel_init` requires `unbonding_epochs > K + HANDOFF_EPOCHS`, `HANDOFF_EPOCHS = 1`, so a false root that key set `k` certifies for a light client lies at a height the chain reaches by the end of epoch `k + K`, and evidence of it (§5.1) can be recorded for at least one more whole epoch, the handoff latency, and one after that, before any shareholder of `k` can withdraw: misbehaviour under a key that light clients still trust always has stake behind it. A node joining from its peers' snapshots under a key set it trusts bounds that trust by the same stake: it follows handoffs from key set `k` only to snapshots of epochs up to `k + unbonding_epochs − 1` (22 §7.5). With threshold keys a chain should hand off well within `K` epochs; runs that fail for `K` epochs in a row leave light clients behind, since the key that hands off is then past its age (spec 17 §10).

### 6.8 Stake behind a certificate

A group signature of key set `k`, a certificate or a rotation, needs the partials of `t = threshold` distinct shares of it; fewer determine nothing about it (12 §4). Write `w(A)` for the weight of a set `A` of members of the set of epoch `k`, `m(A)` for the shares of key set `k` its members hold, and `W`, `Q` and `m_v` as in §6.1.

**Claim.** If `m(A) ≥ t`, then `3 · w(A) > 2 · W`: the members of `A` hold strictly more than two thirds of the stake of epoch `k`.

**Proof.** `W > 0`, since the run exists and `M ≥ t ≥ 1` needs a nonzero share count. Every member `v` has `m_v = ⌊w_v · Q / W⌋ ≤ w_v · Q / W`, or `m_v = 0` without an encryption key, so `W · m_v ≤ Q · w_v`. Summed over `A`, `W · m(A) ≤ Q · w(A)`. And `t = ⌊2Q/3⌋ + 1 > 2Q/3`, so `3t > 2Q`. Hence `3 · Q · w(A) ≥ 3 · W · m(A) ≥ 3 · W · t > 2 · Q · W`, and dividing by `Q > 0` gives `3 · w(A) > 2 · W`. ∎

So every certificate and every rotation of key set `k` was signed with shares of validators holding more than two thirds of epoch `k`'s stake, exactly the bound a finalize quorum gives (08 §1); validators holding two thirds or less, however many of them, cannot sign one, and in particular hold fewer than `t` shares, which is the assumption the DKG needs of its faulty participants (12 §5, a dealer weighing its share count). Rounding down is what makes the bound exact: a share count never overstates a member's part of the stake, while rounding to the nearest or up would let small members gain up to a share each. The stake is epoch `k`'s, weighed when its set was decided; a key that stays active past its epoch keeps standing for that set, whose stake stays slashable for as long as light clients trust the key (§6.7). A verifier needs nothing but the group key: the bound lives in how the kernel dealt the shares, so the Ethereum contracts of spec 17 and the relayer check certificates exactly as before.

**What rounding costs.** Liveness only. A member with an encryption key loses less than one share, `m_v > w_v · Q / W − 1`, so a set `A` of members with encryption keys, `a` of whose share counts were rounded (`w_v · Q` not a multiple of `W`), holds `m(A) > Q · w(A) / W − a` shares when `a ≥ 1`, and exactly `Q · w(A) / W` when `a = 0`, so it can sign once `w(A) / W > 2/3 + a / Q`. With `Q = 4n` and `a ≤ n` the rounding error is at most a quarter of the stake, about half that when rounding loses half a share per member on average, and nothing for members whose weight is a multiple of `W / Q`: with equal weights every member holds four shares, and `t` shares are exactly `⌊2n/3⌋ + 1` members, the threshold of earlier versions. When every member has an encryption key, the whole set holds `M ≥ Q − n + 1 = 3n + 1 ≥ t` shares, so every run can be signed with once all of its set takes part. A member without an encryption key or weighing less than `W / Q` holds no share while its stake counts in `W`, so its absence costs liveness. Consensus never waits for a threshold certificate (08 §6a), so a block can be final on votes that carry fewer than `t` shares: with stakes of 1.3, 1, 1 and 1 the members hold 4, 3, 3 and 3 shares against `t = 11`, and any three of them finalize while only all four certify. The partials of votes that arrive later count too (08 §6a), so such a block gets its certificate as soon as members holding `t` shares have voted. While members whose absence leaves fewer than `t` shares are away, no block gets one: in that example, while any one of the four is down. What an absent share delays is then every certificate for light clients and the next handoff, until its holder is back or a later key set deals other shares.

**What it costs.** `M ≤ Q ≤ 1 024` and `t ≤ 683`: a dealing is at most 98 425 bytes (longer than one storage value, §7.1), a `KeySetVote` and the adopted record hold one 96-byte public key share and the record one 32-byte id per share index, a finalize vote carries one 48-byte partial per share of its voter, and the keystore computes `M` public key shares, together by forward differences (12 §4.2): about `t² / 2` small multiples in G2 and `M · t` additions, instead of `M · t` small multiples one by one. A recipient checks its shares from all dealers in a batch (12 §5): one aggregate of the `D` dealers' commitments, `t` multi-scalar multiplications with 64-bit coefficients, then one evaluation per share it holds, so a member holding many shares pays little more than one holding four, and the reference keystore spreads that work over every core, about 0.43 s for the largest run on 12 cores (12 §10).

## 7. State layout

| Key | Value |
|---|---|
| `stake/v/` + id | `StakeRecord { address: [20], stake: u128, unbonding: u128, release_epoch: u64, dkg_key: bytes, jailed: bool, delegated: u128 }` |
| `stake/a/` + address | id |
| `stake/ids` | `vec<[32]>`, registered ids in registration order |
| `stake/set/` + epoch (big-endian u64) | `ValidatorSet` of that epoch |
| `stake/d/` + id ‖ delegator address | `Delegation { stake: u128, unbonding: u128, release_epoch: u64 }` (§10.1) |
| `stake/dl/` + id | `vec<[20]>`, the validator's delegators, in the order they first delegated |
| `stake/dv/` + delegator address | `vec<[32]>`, the validators the account delegates to, in the order it first did |
| `stake/pool` | `u128`, the reward pool (§10.2); absent when empty |
| `dkg/run/` + epoch | `DkgRun` |
| `dkg/msg/` + epoch ‖ phase (u8) ‖ sender index (big-endian u32) | the DKG message |
| `dkg/vote/` + epoch ‖ id | hash of the `KeySetVote` the validator confirmed |
| `dkg/tally/` + epoch ‖ vote hash | `u128` weight behind it |
| `dkg/progress/` + epoch | `DkgProgress` of that epoch's run (§6.1); absent for a run an earlier kernel scheduled |
| `dkg/keyset/` + id (big-endian u64) | `KeySetRecord` |
| `dkg/active` | `u64`, the active key set's id |
| `dkg/group_key` | the 96-byte group key of the active key set |
| `dkg/adopted` | `u64`, the newest adopted key set's id |
| `dkg/activated/` + id (big-endian u64) | `u64`, the height of the block that made that key set active |
| `dkg/replaced/` + id | `u64`, the height of the block whose handoff replaced that key set |
| `dkg/handoff/` + id | `Handoff` out of that key set |
| `tevidence/` + index (big-endian u64) | `ThresholdEvidence`, indices from 0 in the order recorded |
| `meta/tevidence_count` | `u64`, the number of threshold evidence records |
| `tevseen/` + kind ‖ key set (big-endian u64) ‖ index (big-endian u32) | `u64` index of the record for that offence |

All of it is committed (10 §2).

### 7.1 Records longer than one value

A storage value holds at most 65 536 bytes (05 §4.2), and the host stores nothing of a longer one. The DKG messages, the `KeySetRecord`s and, of the records of other documents, the blocks of the block log (22 §5), the receipts, the raw transactions and the block headers (20 §3.6), the list of installed modules (16 §4) and the voters of a proposal (13 §9.7) can be longer, so they are stored in *pieces*: the first 65 536 bytes under the record's key, and each further piece, all of 65 536 bytes but the last, under the record's key ‖ its index (big-endian u32, from 1). A reader takes the value under the record's key and, for as long as the last piece it read is exactly 65 536 bytes long and the next index has a value, appends that. A record of at most 65 536 bytes is therefore one value under its own key, exactly as kernels before pieces stored it: a kernel upgrade changes no record, and every record written before it reads as it did. No shorter value ever replaces one of these records, so no piece of an earlier value is left behind a later one: they are written once, but for the failed receipt of a transaction that runs in a later block (20 §3.2), which has no logs and is one short value, and the two lists, which only grow until a proposal's is deleted with all its pieces.

Every other record the kernel stores is bounded below one value before it is written. A write the host refuses all the same traps: a record the kernel counts on must not be missing without a word. In `kernel_init` that means the chain never starts, as with an allocation whose code is longer than one value (16 §4.1); past genesis nothing a transaction, a proposal or a peer sends can make a record that long, since a trap in a block would halt the chain.

Whoever reads such a record from chain state directly, as the bridge relayer reads a `KeySetRecord` (spec 17) and a restarting host a logged proposal (22 §5), follows its pieces (`orange_abi::pieces::read`); a `dkg/msg/` or `dkg/keyset/` prefix scan sees pieces as entries of their own.

## 8. Queries

- `staking` takes nothing and returns `StakingStatus { epoch, params, validators, records: vec<StakeEntry { id, record }>, active: option<KeySetRecord>, group_key: bytes, pool: u128 }`: the epoch of the next block, the parameters without the genesis keys, the current set, every registered validator in registration order, the active key set, the group key (empty before the first), and the reward pool (§10.2).
- `staking_set` takes a `u64` epoch and returns that epoch's `ValidatorSet`, status 1 if it is not decided yet, status 2 for malformed parameters.
- `staking_delegations` takes an address and returns `vec<DelegationEntry { validator: [32], delegation: Delegation }>`, the account's delegations in the order it first made them; status 2 for malformed parameters.
- `handoff` takes a `u64` key set id and returns the `Handoff` out of it, status 1 if none is recorded, status 2 for malformed parameters.
- `threshold_evidence` takes a `u64` first index and returns `vec<ThresholdEvidence>`, the records from that index on, at most 64; a reader goes on from the index after the last it got; status 2 for malformed parameters.

## 9. Limits of this version

- Rewards are the priority fees alone (§10): there is no issuance, no commission, and no record of validator participation (codex ADR 0008), so a validator that misses its slots earns like one that does not. A validator has at most `MAX_DELEGATORS = 64` delegators, each place among them held with at least a 64th of the minimum stake (§10.1), and an account at most `MAX_DELEGATIONS = 16` delegations, which bounds the work of an epoch end and of a `withdraw`; a chain with more delegators than that needs an accounting that pays on demand, a later change. Rewards are paid to accounts at epoch ends and never compound into stake by themselves.
- A jailed validator stays jailed for good; it can only withdraw.
- Shares follow stake in steps of `W / Q`, rounded down (§6.1): the safety of certificates is exact (§6.8), but rounding can cost up to a quarter of the stake in liveness, and a member weighing less than `W / Q` holds no share at all. A finer step (a larger `SHARES_PER_MEMBER`) costs the DKG quadratically more. Full nodes still never rely on a threshold certificate: sync checks the vote certificate against the stake of the batch's own epoch (08 §7a), and a threshold certificate stands for the stake of its key set's epoch, an earlier one once the key outlives it. Light clients and verifiers on other chains trust that validators holding two thirds of a key set's epoch stake or less do not misbehave together while that key set is in force, and slashing (§5.1) makes misbehaviour cost a tenth of the stake of each validator caught.
- Shareholders who leave the set must keep their nodes running until the handoff of the key they hold is recorded. Nothing makes them: if those who sign hold fewer than the threshold of shares, no handoff to any target can be recorded, and the chain stays on that key until enough of them return or a governance kernel upgrade replaces the key (§6.6).
- Slashing is a fixed tenth of the stake and the offender is jailed, whatever the damage of the offence; the slashed stake is burned, not paid to the reporter, so nothing but the reporter's own interest pays for `REPORT_GAS`.
- Equivocation evidence of an epoch is checked against that epoch's set, which chain state keeps for good; there is no bound on how late evidence may arrive. Threshold evidence is likewise judged at any time, but it slashes only stake not yet withdrawn.
- Anyone can send handoff and evidence envelopes, and each costs its receiver one BLS verification before the pool refuses an invalid one; peer scoring for them is left for later.

## 10. Delegation and rewards

### 10.1 Delegation

Any account puts stake behind a registered validator with `delegate(validator)` (§3.3, §3.4) and takes it back with `undelegate(validator, amount)` and, once released, `withdraw()`. A *delegation* is the record `Delegation { stake, unbonding, release_epoch }` under `stake/d/` ‖ id ‖ delegator (§7), one per delegator and validator, deleted once both its stake and its unbonding stake are zero, when it also leaves both lists. After a `delegate` its bonded stake is at least `MIN_DELEGATION = max(⌊min_stake / MAX_DELEGATORS⌋, 1 gwei)`, and after an `undelegate` it is that or nothing (§3.3): a validator's places are few, so taking all of them ties up as much stake as registering a validator does, instead of 64 gwei. A delegation that holds less, made under an earlier kernel or cut by a slash, stays valid: it counts, earns, and can be undelegated whole at any time or raised to the minimum. A validator's `delegated` is the sum of the bonded stake of the delegations behind it; its *total stake* is `stake + delegated`.

Delegated stake counts: it orders the candidates of an epoch's set and weighs the validator's votes (§4), and it is slashed with the validator's own (§5). In governance (13 §9.3) a validator's vote carries the bonded stake of its delegations as they stand at the tally, and a delegator may vote itself, taking its delegations' bonded stake out of its validators' votes; every `delegate` and `undelegate` updates the running tallies of the open proposals its delegator voted on, at most 16 (13 §9.3). It does not meet the minimum stake, which is the validator's own bond, and it earns nothing while unbonding. A validator with a delegation behind it keeps its registration slot (§3.5) until the last delegation is withdrawn, so a delegator can always undelegate and withdraw, from a jailed validator too.

### 10.2 The reward pool

The priority fees of every block on a chain with staking reach the staking address at the end of the block (23 §4): the kernel moves the fee vault's balance there and adds it to the *reward pool*, `stake/pool`. At the end of the block at `end(e)`, before the set of `e + 1` is decided (§4), the pool `P` is paid out to the members of the set of epoch `e`, whose blocks filled it, that are not jailed at that moment:

1. With `W` the sum of the weights of those members, member `v` of weight `w` gets the share `s = ⌊P · w / W⌋`, computed exactly (`orange_abi::fees::mul_div`, a 256-bit product); a validator whose share is zero gets nothing. A member jailed during the epoch, as every slashed validator is (§5, §5.1), gets nothing, nor do the delegations behind it: the others share the whole pool, and with none left (`W = 0`) the pool waits for the next epoch end. The jailed member's delegators chose it and share its slashing (§10.1); they share its forfeited reward too.
2. With `T = stake + delegated` of `v`'s record at that moment, each delegator behind `v` with bonded stake `d` is credited `⌊s · d / T⌋`, and `v`'s account the rest of `s`: its own part and what the delegators' rounding left. With `T = 0` (a member that unbonded everything during the epoch) `v`'s account gets all of `s`. A member whose record is gone is credited at the address its id names.
3. The staking address is debited the sum of the shares, and the pool keeps the remainder `P − Σ s`, less than the number of validators in the set in wei, for the next epoch.

Credits go to account balances at once, not to stake. The sums are exact: after every block, `pool + Σ credits since genesis = Σ priority fees and coinbase transfers since genesis`, and the staking address's balance is at least the stakes plus the pool (§3.4): exactly that unless value reached it outside a staking transaction, by a contract's transfer or a self-destruct, which nothing pays out and which stays there (a treasury cannot be the staking address, 23 §2). With no stake among the members paid (`W = 0`) the pool waits for the next epoch end.

