# 06 — Driver interface and kernel entrypoints

## 1. Overview

The kernel is one module (03) with the `Privileged` capability set that exports a fixed set of entrypoints. Two groups exist. The *driver* group implements consensus as a pure state machine: the host delivers one input at a time and receives a list of effects. The *state transition* group implements validation, block building, execution, finalisation, and queries. Both are deterministic functions of their inputs; the host owns all IO, the clock, the keys, and the network.

This document fixes the entrypoint names, the encoding of inputs and effects, the determinism contract, and the switchover protocol between kernels. The *semantics* of any particular consensus protocol are the kernel's business and are specified with that kernel, not here.

## 2. Encoding

All structured data crossing the boundary uses the *orange canonical encoding*:

- Fixed-width integers little-endian: `u8`, `u16`, `u32`, `u64`, `u128`, `i64`.
- `bytes`: `u:n` length (canonical ULEB128) followed by the bytes.
- `vec<T>`: `u:n` count followed by the elements.
- `enum`: `u8` tag followed by the variant's fields in order.
- `option<T>`: `u8` 0, or `u8` 1 followed by `T`.
- No padding, no alignment, no field names. Two encodings of the same value are byte-identical.

Hashes and identifiers are 32-byte arrays written without a length prefix.

## 3. Entrypoints

Each entrypoint is an export (03 §5.2). The host places the encoded argument in the input blob (05 §4.1) and reads the encoded result from the output blob at `Halt`. Any termination other than `Halt` is a kernel fault (§6). Registers carry nothing except that `a0` on `Halt` is 0.

| Export | Group | Input | Output |
|---|---|---|---|
| `kernel_init` | both | `Genesis` | `()` |
| `kernel_driver_step` | driver | `Input` | `vec<Effect>` |
| `kernel_driver_state` | driver | `()` | `bytes` (opaque driver state for migration) |
| `kernel_migrate` | both | `MigrateArgs { from_version: u32, driver_state: bytes }` | `()` |
| `kernel_version` | both | `()` | `u32` (§7.1) |
| `kernel_stf_validate_tx` | stf | `ValidateArgs { tx: bytes, context: ExecContext, ahead: Ahead }` | `ValidateResult` |
| `kernel_stf_build_block` | stf | `BuildArgs { context: ExecContext, limits: Limits, candidates: vec<bytes> }` | `Block` |
| `kernel_stf_execute_block` | stf | `ExecuteArgs { block: Block, context: ExecContext }` | `ExecuteResult` |
| `kernel_stf_finalize_block` | stf | `FinalizeArgs { height: u64, certificate: bytes }` | `()` |
| `kernel_query` | stf | `QueryArgs { method: bytes, params: bytes, at: option<u64> }` | `QueryResult { status: u32, body: bytes }` |

Driver entrypoints may import the time and network functions of 05; state-transition entrypoints may not (05 §4.6). `kernel_init` may call `storage_commit` once, last before it stores the genesis block: the host keeps the trie behind the root it returned as the genesis state's (spec 20 §3.4, spec 22 §2), as it keeps the trie behind the root a block returns (§5); without the call the genesis state's trie is the state's own. A kernel exports all of the above; a module that exports only `main` is a contract or kernel module, not a kernel.

## 4. Driver inputs and effects

### 4.1 Inputs

```
enum Input {
  0  NetworkMessage { peer: [32], topic: u16, payload: bytes }
  1  BlobReceived   { blob_id: [32], payload: bytes }
  2  Request        { peer: [32], request_id: u64, payload: bytes }
  3  Response       { request_id: u64, payload: bytes }
  4  TimerFired     { timer_id: u64, now_ms: u64 }
  5  TxArrived      { tx_hash: [32], size: u32 }
  6  MempoolContents{ txs: vec<bytes> }                       // reply to Effect::MempoolTake
  7  BlockExecuted  { height: u64, block_hash: [32], state_root: [32], result: ExecuteSummary }
  8  Started        { now_ms: u64, resumed_state: option<bytes> }
  9  PeerConnected  { peer: [32] }
  10 PeerDisconnected { peer: [32] }
}
```

### 4.2 Effects

```
enum Effect {
  0  Send          { peer: [32], topic: u16, payload: bytes }
  1  Broadcast     { topic: u16, payload: bytes }
  2  Disseminate   { blob_id: [32], payload: bytes }
  3  Request       { peer: [32], request_id: u64, payload: bytes }
  4  Respond       { request_id: u64, payload: bytes }
  5  SetTimer      { timer_id: u64, deadline_ms: u64 }
  6  CancelTimer   { timer_id: u64 }
  7  ExecuteBlock  { block: Block }
  8  FinalizeBlock { height: u64, certificate: bytes }
  9  PersistState  { state: bytes }
  10 PeerScore     { peer: [32], delta: i64 }
  11 MempoolTake   { max_bytes: u32, max_gas: u64, skip: vec<bytes> }
  12 MempoolAdmit  { tx_hash: [32] }
  13 MempoolReject { tx_hash: [32], reason: u32 }
  14 Metric        { name: bytes, value: i64 }
}
```

The driver MAY also call the network, timer, and persistence host functions directly (05 §4.5–4.6) with identical meaning, and the host treats what they ask for as it treats the effects, the answer to a request included (09 §6a); the ids `net_request` returns are above `2^62`, and a driver gives its `Request` effects ids below that, so the two never meet. The effect list exists so that a driver can be written as a pure function with no host imports at all, which is the form the simulator and the conformance suite use. A kernel SHOULD use one style, not both.

Effects are applied by the host in list order after the entrypoint halts. `MempoolTake` is answered by `MempoolContents` with transactions in an order a block can execute, within `max_bytes` bytes and `max_gas` gas limits in all, treating the raw transactions `skip` lists as already taken: they are left out and use none of the budget, a pool transaction of the same sender and nonce as one of them is left out too, and the transactions after them may follow (14 §3). A driver lists there what the blocks it builds on but has not executed carry. `ExecuteBlock` causes the host to run `kernel_stf_execute_block` (asynchronously, in a separate instance) and to deliver `BlockExecuted` as a later input. `FinalizeBlock` causes `kernel_stf_finalize_block` and advances the finalized head. `PersistState` writes to node-local storage and is the state returned at `Started.resumed_state` after a restart.

### 4.3 Driver determinism

Given the same `Genesis`, the same sequence of `Input` values, and the same results from any host functions it calls, the driver produces the same sequence of effect lists and the same `kernel_driver_state`. The host appends every input to its write-ahead log before delivery, so a crashed node replays from `Started.resumed_state` plus the log. Signing is the one node-specific operation; its results are not consensus state and may differ between nodes.

## 5. State transition types

```
struct ExecContext { height: u64, slot: u64, timestamp_ms: u64, proposer: [32], parent_hash: [32], prev_randao: [32], fee_params: bytes, fork_schedule_id: u32, exec_lag_k: u32 }
struct Limits      { max_gas: u64, max_bytes: u32, max_txs: u32 }
struct Block       { header: bytes, txs: vec<bytes>, participation: bytes }
struct ExecuteSummary { gas_used: u64, tx_count: u32, receipts_root: [32], logs_bloom: bytes }
struct ExecuteResult  { state_root: [32], summary: ExecuteSummary, receipts: vec<bytes> }
struct Ahead       { nonces: u64, reserved: u128 }
enum   ValidateResult { 0 Valid { priority: u64, reserved_fee: u64 }, 1 Invalid { reason: u32 } }
struct Genesis     { chain_id: u64, fee_schedule: bytes, modules: vec<ModuleInstall>, params: bytes, validators: bytes }
struct ModuleInstall { address: [20], code_hash: [32], capabilities: u64, init: bytes }
```

`header`, `txs`, `receipts`, `participation`, `fee_params`, and `validators` are opaque to this document; the kernel defines them (for a Type 2 kernel, `txs` are RLP-encoded Ethereum transactions and `receipts` Ethereum receipts). `kernel_stf_validate_tx` implements the reserve-balance admission rule against the state as of `height − exec_lag_k`; `kernel_stf_execute_block` executes against the state produced by the previous executed block and returns the root the driver places in the header of block `height + exec_lag_k`; for the reference kernel that is the state commitment of 10, as `storage_commit` reports it during the block. The reference kernel asks for it after recording the evidence the block carries (08 §9) and writing the block's receipts, and before storing the header, its hash index, the height and the last hash, so the root covers the block's evidence records and transactions but not that bookkeeping, which the next block's root covers; a block with neither transactions, nor newly kept evidence, nor writes by kernel module hooks (16 §7), and at which no bodies fall due (§5.2), commits to the state the block before left. A proof against a header therefore comes from the state as it was when the kernel asked for the root, not the state after the block.

### 5.1 Validation ahead of the state

A mempool holds transactions that cannot run yet because others of the same sender must run first (14 §2). `ValidateArgs.ahead` tells the kernel what the host's mempool holds ahead of the transaction: `nonces`, how many of the sender's transactions run before it, and `reserved`, the most they can cost in the chain's balance unit. The kernel validates the transaction against the sender's account as it will be after them: its nonce plus `nonces`, its balance minus `reserved`. A nonce sum past `2^64 − 1` is a bad nonce and a `reserved` above the balance is insufficient funds; every other check is unchanged. `Ahead` with both fields zero validates against the state as it is.

The host computes `ahead` from its pool. For a transaction with nonce `n` from a sender whose account nonce is `s`: when `n > s`, `nonces = n − s` and `reserved` is the saturating sum of the costs of the pool's transactions of that sender with nonces in `[s, n)`; otherwise both are zero, and a transaction with `n < s` is rejected for its nonce.

The kernel cannot check what `ahead` claims and does not need to. Only admission reads it: `kernel_stf_execute_block` checks every transaction against the state the transactions before it in the block left, and the reference kernel's `kernel_stf_build_block` checks it against its sender's account as the transactions it selected before leave it, their nonces and worst-case costs. Neither that builder nor the reference driver, which proposes the host pool's order (14 §3), runs code, so neither foresees all that earlier transactions do to other accounts. An EIP-7702 authorization moves its authority's nonce: the pool's take leaves out the authority's transactions after it (14 §3), `kernel_stf_build_block` does not. A delegated account's code can spend its balance, or create a contract and so move its nonce, during another sender's transaction, which neither foresees. A transaction selected after such a change cannot run: the block records it with the failed receipt of codex ADR 0022, and nothing else changes. A host that reports `ahead` wrongly admits transactions that will not run, or refuses ones that would; it cannot make a block invalid or change what a valid block does. The reference kernel's `reason` codes for a rejection are those of `orange_abi::chain::reason`.

### 5.2 The bulk lane

The *bulk lane* is a hard share of every block for the calls of one function of one contract, such as the upload of a file's chunk (24 §5), and the removal of those transactions' calldata from state some blocks later. A chain has no lane until governance sets one (`setBulkLane`, 13 §9.5); until then every rule here is void and the kernel reads one absent key a block for it.

```
struct BulkLane { to: [20], selector: [4], max_bytes: u32, max_gas: u64, max_txs: u32, body_blocks: u32 }
```

| Key | Value |
|---|---|
| `bulk/lane` | `BulkLane`; absent on a chain that never had a lane, and with every field zero once the lane was removed |
| `bulk/due/` ‖ height (big-endian u64) | `vec<u64>`, the heights of the blocks whose lane transactions' bodies are cut at that height |
| `bulk/listed/` ‖ height (big-endian u64) | `vec<[32]>`, the hashes of the lane transactions the block at that height listed, in block order, until their bodies are cut |

All are committed keys (10 §2), the last two in pieces when longer than one storage value (15 §7.1), so a snapshot (22 §7) carries the cuts still to make, and a kernel upgrade leaves them to the next kernel.

**Lane transactions.** A transaction of any type is a *lane transaction* when its `to` is the lane's `to` and its calldata starts with the lane's `selector`. What a contract calls while a transaction runs is never one: a contract that must not be reached around the lane checks that its caller is the transaction's sender and has no code, as `FileStorage` does (24 §5).

**The limits.** The lane in force during a block is the one the block before left: a `setBulkLane` in block `h` counts from `h + 1`. Over the lane transactions of a block that *ran*, reverted ones included, the raw bytes sum to at most `max_bytes`, the gas limits to at most `max_gas`, and their number is at most `max_txs`. A lane transaction that would pass any of the three cannot run. It is treated as every other transaction that cannot (20 §3.2): no nonce, balance, authorization or fee changes; the block records it with a failed receipt, or not at all if it has a receipt already; and a later block may run it. It uses nothing of the lane, and neither does one that cannot run for another reason, so a smaller one after it may still fit. `kernel_stf_build_block` leaves out what would pass a limit.

Voters do not check the lane, as they check no other rule that needs the state: a leader that proposes more than fits wastes its own block, whose excess does not run.

**The cut.** At the end of the block at height `h`, after everything else the block does and before the state commitment:

1. the lane transactions the block recorded, run or not, are stored under `bulk/listed/` ‖ `h`, and `h` is added to the list at `h + body_blocks`, by the lane in force during the block;
2. the first `CUT_BLOCKS` = 2 entries of the list at `h` are cut, with the record of what each block listed deleted, and the list is deleted; entries past those two go, in order, in front of the list at `h + 1`.

Two blocks' bodies fall due together only when governance lowered `body_blocks`, and the bound keeps the cuts of a block to what two blocks could list, whatever it did. Any number of blocks can come to wait for one height if it lowers the wait again and again; each costs those that add to the list or move its rest on 8 bytes, since its hashes stay in their own record. To cut an entry is to replace, for each hash whose receipt has the entry's height, the raw transaction in state by its stub. A receipt of another height means a later block recorded the transaction again: its body falls due with that block, or stays if it was no lane transaction there. The cut deletes every piece of the body before it writes the stub, which goes in pieces itself where a long access list makes it longer than one value.

The cut of two blocks that each list 44 598 lane transactions about as short as a cut still shortens, all that a proposal holds of them (08 §5), took 2 303 480 985 VM gas, 7% of the block's kernel gas (19 §5.1) and less than listing one of them took (3 339 551 523); of two that each list 51 125 with no calldata to cut, 2 100 462 232; of two full of access lists of one key an address, 702 545 995, and of two full of authorizations, 489 468 579 (measured on 2026-12-25 on the native backend).

```
stub = 0x7F ‖ input_len (little-endian u32) ‖ the raw transaction with its calldata cut to the first 4 bytes
```

`input_len` is the length of the whole calldata, and the RLP lengths are those of the shortened transaction. The stub keeps every other field, the signature, the access list and the authorizations included. A transaction whose stub would not be shorter than itself stays whole. No transaction starts with `0x7F`, but a leader can have bytes recorded that are no transaction: what is stored is a stub only if it starts with `0x7F` and its `keccak256` is not the hash it is stored under.

The cut happens whatever became of the lane since: changing or removing it leaves the lists as they are. Receipts, headers, `transactionsRoot` and the block's list of hashes never change; a proof of the calldata against `transactionsRoot` stays valid for whoever kept the bytes. 20 §3.6 says what a node answers once a body is gone.

The query `bulk_lane` takes nothing and returns the `BulkLane` in force after the last block, with status 1 when there is none.

**Leaders and the lane.** The reference host's pool counts the lane when it answers a leader's take (14 §3), so an honest leader on an executed parent proposes no more than fits, and it keeps what a block's lane had no room for, for a later block (14 §5). The lane it goes by is the one its last executed block left. A leader that builds on blocks it has not executed does not see a `setBulkLane` in them: until it has executed that block, it may propose more than the new lane has room for, which wastes that space of the block and nothing else, or less than it could. A host that does not know the lane proposes too much whenever more uploads wait than fit, and one that drops from its pool whatever a block carried loses the excess, which its senders must then send again. Governance SHOULD NOT set a lane before the nodes of the chain take their pool's transactions by it.

## 6. Faults and resource limits

- Driver entrypoints run with a gas budget set by the host from the latency preset. Exhausting it, or any termination other than `Halt`, is a *driver fault*: the host records it, takes back what the faulted call did through host functions (its `persist_set` writes, its timers, the messages it sent), and gives the same input to a fresh driver instance, then those queued behind it. The inputs before it need no replay when, as in the reference host, every call runs in a fresh instance on what the calls before it persisted, so that the state the input finds is the one it found before; nor does the host send `Started`, which has a driver forget what it was waiting for, and could so hide a fault that comes back at the next slot. A host that keeps an instance between calls restarts it with `Started` and replays the log, the faulted input included. An output that does not decode as a list of effects is a driver fault too. What a call whose output does not decode wrote to chain state is taken back with the rest. The host restarts the driver at most `DRIVER_RESTARTS` (3) times for one input, and once more as said below when it keeps messages of peers; the next fault halts the node with an alert, as a switch that fails does (§7.5): it steps the driver no more, and goes on answering queries. An input whose bytes a peer chose (`NetworkMessage`, `Request`, `BlobReceived`, a `Response` that is not empty) is the exception: the host drops it at its first fault, counts and reports the fault like any other, so that the alert fires, and goes on with the inputs behind it; in place of a dropped `Response` it delivers an empty one under the same id, so that the driver does not wait for the answer. Nothing of the faulted call remains, so a dropped message is to the driver one the network lost, which consensus bears; were it to halt the node, one message that has the driver run out of memory would stop every validator, whoever sent it. A fault that is the driver's own comes back at its next timer and halts the node there. A peer's message can also reach the driver later than its own input: the reference driver keeps messages for its next epoch in its table `simplex/future` (08 §3a) and takes them up in the step that enters the epoch, a `BlockExecuted` or, after a restart, `Started`. One that faulted the driver there would halt the node, and halt it again at every start, since the table outlives a restart. So when the restarts of an input that is not a peer's are used up and that table is not empty, the host empties it, writes that to the driver store as any `persist_set`, and gives the input once more; only a fault after that halts the node. All of the kept messages go, since the host cannot tell which one faulted: they came from peers, and to the driver they are messages the network lost. The table never holds what the node itself signed, and the host touches no other: the driver's state record, its votes, the first hashes it saw signed and its signing guard stay as they are. Other repeated faults are never papered over, because a deterministic fault will recur on every node and is a kernel bug or a kernel upgrade waiting to happen.
- State-transition entrypoints run with the gas limit of the block or query. A fault in `kernel_stf_execute_block` makes the block invalid.
- The query gas limit is host policy and is separate from the block limits: a query's work is chosen by whoever asks (an `eth_call` runs arbitrary code), and a host that serves queries on the thread that drives consensus relies on this limit to bound how long one query holds it. A query that exhausts it ends with `OutOfGas` and changes nothing; the host reports the query as aborted, and counts it apart from the kernel faults (11 §4), since the asker chose it.
- A `kernel_query` never changes chain state, whatever it writes: the host runs it in a storage overlay layer (05 §4.2) that it discards when the call returns, halted or not. A kernel may therefore write during a query (the reference kernel installs the precompile module there once feature gate 2 is active, spec 19 §3.2), and neither the state nor the kernel gas of the next block depends on which queries a node served.
- `QueryArgs.at` names the height a query reads: absent, or the last executed height, is the current state; another height `h` is the committed state as it was right after the host executed block `h` (keys under `local/` read as they are). The host serves it from the state history it keeps and refuses, without calling the kernel, a height it does not keep; the kernel reads whatever state it is given and need not look at `at`. The reference host's retention and the reference kernel's use of it are spec 20 §5.
- An entrypoint that calls a host function outside its group terminates with `HostError(Unavailable)`.

## 7. Kernel switchover

A kernel is replaced at an *activation height* `H`: the old kernel executes and finalizes every block up to and including `H`, the new kernel every block after it. How a chain decides on a new kernel and `H` is the kernel's business; spec 13 specifies it for the reference kernel. This section fixes what every host and every kernel do around `H`.

### 7.1 Versions

Every kernel exports `kernel_version`. It takes an empty input and returns the kernel's version as a `u32`. The version is a constant of the module: every call, on every node, returns the same value, and the export reads no state. Along one chain's lineage of kernels the version increases with each switch. The reference kernel is version 1.

The version is an export, not a module section or a query: it needs no change to the module format (03), and query methods are a namespace each kernel defines for itself.

### 7.2 Enactment

A kernel announces a pending upgrade to the host: the code hash of the new module (03 §1) and the activation height `H`. The host reads it through the `upgrade_status` query and the module bytes through the `upgrade_code` query, both specified in spec 13 §6; a kernel that does not serve `upgrade_status` has no pending upgrade and no active feature gates. After every block it executes, the host reads the pending upgrade. When it first sees one, it *enacts* it:

1. It reads the module bytes and checks that their `keccak256` is the code hash.
2. It validates the module (03 §7) for the `Privileged` set, resolving imports against the host functions available for block `H + 1`. These include the gated functions whose feature gates the chain has activated, or scheduled to activate, by height `H + 1` (spec 13 §8).
3. It compiles the module and keeps it ready under its code hash.
4. It calls the new module's `kernel_version` and checks that it halts with a `u32` above the running kernel's version (§7.1). A module that is not a later version cannot migrate from the running kernel (§7.4).

A host that cannot enact a pending upgrade keeps running the old kernel and raises an alert (spec 13 §7.2). It tries again only when the pending upgrade or the set of gates it may count on changes. Unless the upgrade is cancelled or lapses before `H`, that host halts at `H` (§7.5).

### 7.3 Switch

1. The old kernel executes block `H`, and its `FinalizeBlock` effect for `H` is applied. The host executes no block above `H` with the old kernel: an `ExecuteBlock` effect for a height above `H` that arrives first is *held*, in order.
2. Once the `FinalizeBlock` effect for `H` and the rest of that step's effects are applied, the host calls the old kernel's `kernel_version`, which becomes `from_version`, and its `kernel_driver_state`, and holds the bytes.
3. The host calls the new kernel's `kernel_migrate { from_version, driver_state }`. From then on it calls the new kernel for every entrypoint. Chain state stays in the same storage; nothing is copied.
4. The host executes the held blocks with the new kernel, in order.
5. The host delivers `Started { resumed_state: none }` to the new driver, then the `BlockExecuted` inputs of the held blocks, then every input that was queued since step 2, and resumes the input loop. Inputs are queued, never dropped.
6. If the new driver's protocol differs, its first act is to emit the *genesis certificate* for height `H + 1`: a message signed under the new scheme by at least the activation threshold of stake, which the new driver requires before it will finalize anything.

A kernel that hands over to a different protocol MUST NOT finalize above its activation height, and its successor MUST use topics, or an envelope version, that the old driver ignores, so that nodes that have not switched ignore the new traffic. The versions of the reference kernel share one protocol and one driver-state format, so blocks the old driver finalized above `H` stay finalized and are executed by the new kernel (step 4).

### 7.4 Migration

A kernel's `kernel_migrate` MUST accept the driver state of the kernel version it supersedes and MUST fail (terminate with `Trap`) for any other version, so that a misconfigured host halts loudly rather than running with partial state. It returns `()`. It MAY write chain state, but only as a function of chain state and `from_version`: `driver_state` differs between nodes, and nothing derived from it may reach the state commitment. The reference kernel records the switch in chain state there (spec 13 §5).

### 7.5 Halting

The host halts if, at the switch, the pending upgrade was not enacted, if `kernel_version` of either kernel does not halt with a `u32`, or if `kernel_migrate` terminates with anything but `Halt`. It halts the same way when the driver goes on faulting (§6). A halted host delivers no further input and reports the same failure on every later attempt. Queries reach the kernel that was running when the failure occurred: the old kernel if the switch failed before `kernel_migrate` halted, the new kernel after that (a failure executing the held blocks, for instance), with the chain-state writes of `kernel_migrate` kept. A failure that is deterministic, such as a `kernel_migrate` that traps, halts every node at the same height, which is why §7.2 alerts long before `H`: the chain cannot pass `H` without operators.

### 7.6 Restarts

A node keeps its chain state across restarts in the chain store of spec 22, with the code hash of the kernel that last wrote it. Restarted over that store, it executes nothing again: it opens at the store's head, runs the kernel the store names (the genesis kernel, or an upgrade whose code chain state holds, 13 §6) with the gates active for the next block, reads the upgrade status as it does after every block, and switches at the activation height if the head is one (22 §5). It resumes the driver with the latest driver state it persisted, whichever kernel wrote it; the kernels of one lineage therefore keep their persisted driver state readable by their predecessors, as the reference kernel's versions do.

A restarted node whose chain state is gone (a node run without a data directory, or one reinstalled from scratch) replays the chain from genesis under the genesis kernel. The blocks it replays recreate the pending upgrades, so it enacts and switches at every activation height it passes. A node reinstalled from a snapshot (22 §7) starts at the snapshot's height with the kernel the chain had enacted by then and syncs forward.
