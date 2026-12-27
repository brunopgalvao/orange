# 26 — Messages between chains

## 1. Overview

This document specifies messages between two orange chains, with or without assets, that are delivered at most once and that time out with a proof when they are not delivered. The decisions behind it are recorded in codex ADR 0071.

One contract, `Messenger`, runs on each chain. It keeps what it sent and what it received in ordinary storage slots, and each chain proves the other's slots against finalized state:

- a **delivery** proves `sent[id] = 1` on the source;
- a **timeout** proves, in one state of the destination, `clock ≥ deadline` and `received[id] = 0`;
- a **confirmation** proves `received[id] ≠ 0` on the destination.

A timeout is a proof of absence and a proof of time. It needs no message back, so a sender depends on nobody at the destination to get its assets returned.

| Piece | Where | Section |
|---|---|---|
| `IMessenger`, `IMessageReceiver`, `IMessageSender`: what apps use | `contracts/messages/IMessenger.sol` | §3 |
| `IMessengerRelay`: what relayers use | `contracts/messages/IMessengerRelay.sol` | §4 |
| `Messenger` | `contracts/messages/Messenger.sol` | §2–§4, §7 |
| `IStateVerifier`: the proof seam | `contracts/messages/IStateVerifier.sol` | §5 |
| `OrangeStateVerifier`, `OrangeProof` | `contracts/messages/` | §5.2 |
| `AssetVault` | `contracts/messages/AssetVault.sol` | §6 |

They are plain contracts: they use no system address, no kernel module and no host function, and run on any Ethereum chain. The orange chain's own finality reaches the other chain through `OrangeLightClientV2` (spec 17 §5.3), unchanged. The bridge to Ethereum (specs 17, 18, 21) is separate and unchanged.

`height` always means the height of a block in the remote chain's certificates, and "the state at `height`" the state after that block.

## 2. Messages in state

### 2.1 The id

A message is the struct `Message` of `IMessenger`:

```
(uint64 srcChainId, address srcMessenger, uint64 nonce, address sender,
 uint64 dstChainId, address dstMessenger, address recipient,
 uint64 deadline, uint32 dstGas, uint32 callbackGas,
 uint64 assetChainId, address asset, uint256 amount, bytes payload)
```

and its id is `keccak256(abi.encode(uint8 1, message))`. `nonce` counts the source messenger's messages from 1. `assetChainId` and `asset` name the asset on its home chain (§6.1); a message that carries nothing has zero in `assetChainId`, `asset` and `amount`.

The id covers both chain ids and both messengers, so a message for another chain or another deployment is another message. Records are keyed by the whole content: a forged message has its own id and cannot take an honest one's place.

### 2.2 Slots

These slots of `Messenger` are part of the protocol:

| Slot | Content |
|---|---|
| 0 | `mapping(bytes32 id => uint256) sent`: 1 sent, 2 confirmed, 3 timed out |
| 1 | `mapping(bytes32 id => uint256) received`: `block.timestamp` of the delivery, never cleared |
| 2 | `uint256 clock`: `block.timestamp` of the last `deliver` or `poke`, or of the deployment |

so `sent[id]` is at `keccak256(id ‖ uint256 0)` and `received[id]` at `keccak256(id ‖ uint256 1)`. For `id = 0x1111…11` these begin `0x5c75bb37` and `0x7deb3b60`. All other storage is private to the contract.

## 3. Sending and receiving

### 3.1 `send`

`send(Send)` checks, in this order, and reverts with the error named:

1. there is a route to `dstChainId` (`NoRoute`), it is not paused (`RoutePaused`), its verifier is not suspended (`VerifierSuspended`), and it is not closed (`RouteClosed`);
2. `now + minTtl ≤ deadline ≤ now + maxTtl` of the route (`BadDeadline`). The deadline is read on the destination's clock;
3. `dstGas ≤ maxDstGas` of the route (`GasTooHigh`);
4. the payload has at most 4 096 bytes (`PayloadTooLong`);
5. the sender has not used `requestId`, unless that is 0 (`AlreadySent`, with the id of the first message);
6. if `amount` is not 0, the asset's limits (§6.2): `NotRefundable`, then `OverLimit`;
7. the value of the call is `amount` for the native currency, and 0 otherwise (`WrongValue`).

It then writes `sent[id] = 1`, takes the asset and logs `MessageSent` with the whole message. `previewSend(sender, Send)` makes checks 1 to 6 and returns the id and the message; the id holds only if no other message is sent first. `uses()` is the number of messages sent.

### 3.2 Receiving

A recipient with code is called with `onMessage(id, srcChainId, sender, token, amount, payload)` and exactly `dstGas`. The native currency comes as the value of that call, with `token` zero; a token has been credited before it. The call must return the selector of `onMessage`. If it reverts or returns anything else, the whole delivery is undone (`DeliveryFailed`), and may be tried again until the deadline.

A recipient without code is accepted only for an amount without a payload, a plain transfer (`NoReceiver`). An account with a delegation (EIP-7702) has code.

A recipient MUST check that its caller is the messenger, and decide by `srcChainId` and `sender` whom it obeys. Both are proven.

### 3.3 How a message ends

`statusOf(id)` is `Sent`, `Confirmed` with the time of the delivery on the destination, or `TimedOut` with the time of the timeout here. If `callbackGas` is not 0, the sender is called with exactly that gas: `onConfirmed(id)` or `onTimeout(id)`, the latter after its refund was paid or queued. A callback that reverts, or for which the relayer left too little gas, stops nothing: `CallbackFailed` is logged and anyone may `retryCallback(id)`, which again gives it no less than `callbackGas`.

### 3.4 Reentrancy

One lock covers `send`, `deliver`, `timeOut`, `confirm`, `retryCallback`, `poke`, `payRefund` and `claimTo` (`Reentered`). In particular a recipient cannot send from inside `onMessage`; it records what it wants to send and sends it in a call of its own.

## 4. Relaying

Anyone may call every function here. A relayer can delay a message, not alter one, and anyone else can relay in its place.

`deliver(message, height, proof)`:

1. the message is for this chain and this messenger (`WrongDestination`), the route from `srcChainId` is open as in §3.1 step 1, and the message is from the route's messenger (`WrongSource`);
2. `block.timestamp < deadline` (`Expired`) and `received[id] = 0` (`AlreadyDelivered`);
3. the route's verifier shows `sent[id] = 1` at `height` (`NotProven`);
4. it writes `received[id]` and `clock`, brings the asset (§6), and calls the recipient (§3.2). `InsufficientGas` if less is left than the recipient is due.

`timeOut(message, height, proof)`, with `proof = abi.encode(bytes clockProof, bytes receivedProof)`:

1. `sent[id] = 1` here (`WrongStatus`), or the message has a queued refund that needs a new proof (§6.4);
2. the route is neither paused nor suspended. It may be closed;
3. at `height`, the messenger that the message names as its destination has `clock ≥ deadline` (`NotExpired`) and `received[id] = 0` (`AlreadyDelivered`);
4. it writes `sent[id] = 3`, refunds the asset or queues the refund, and calls back.

`confirm(message, height, proof)`: as `timeOut`, but it shows `received[id] ≠ 0` (`NotProven`), writes `sent[id] = 2`, and moves no value. It is optional.

`poke()` writes `clock = block.timestamp`. A timeout needs one `deliver` or `poke` on the destination at or after the deadline.

**Why a timeout is sound.** `deliver` refuses once `block.timestamp ≥ deadline`. If `clock` holds `T ≥ deadline` at `height`, a block at or below `height` had time `T`, and no later block has an earlier one (spec 08 §4). So every delivery that can ever succeed is in the state at `height`, and that state shows none. An old state of the source that still shows `sent[id] = 1` does no harm for the same reason.

The proofs come from `eth_getProof(messenger, [slots], base + height)` (spec 20 §4): a verifier's `height` is a height of the chain, and `base`, from `orange_status`, is what its Ethereum block numbers are ahead of its heights, 0 unless it continues another chain (spec 20 §3.7). Its `proof` array leaves out the sibling count that the encoding of spec 10 §5.1 begins with: a relayer puts it back, the number of elements less one as two bytes, little-endian.

## 5. State verifiers

### 5.1 The interface

`IStateVerifier.slotValue(height, account, slot, proof)` returns what `slot` of `account` held at `height`, or 0 if the slot is proven absent. It is the only thing `Messenger` knows about how the other chain proves its state; `proof` is opaque to it.

**A verifier MUST NOT return 0 because something is missing from a proof.** A wrong zero pays a refund. Whatever is not proven reverts.

`revoked(height)` says whether the verifier has withdrawn its trust in a state it may have served before.

### 5.2 `OrangeStateVerifier`

Constructor `(lightClient, delay, owner, guardian)`; `delay` is at most 7 days (`DelayTooLong`). It reads `lightClient.stateRoots(height)`, zero meaning `UnknownHeight`.

If `delay` is not 0, a root is usable `delay` seconds after someone called `observe(height)`, once per root (`AlreadyObserved`); before, `TooEarly`, with 0 if nobody has.

`revokeRoot(height)` withdraws a root for good (`Revoked`). Only the guardian may call it, and at most 8 times in any 30 days (`TooManyRevocations`): without that bound, revoking would be a pause that never ends. The owner names the guardian and can do nothing else.

`proof` is `abi.encode(bytes32 value, bytes trieProof)`, `trieProof` as encoded in spec 10 §5.1. The key is `"slot/" ‖ account ‖ slot`. The verifier follows spec 10 §5.3 and returns `value` if

- `value ≠ 0` and the outcome is present with value hash `keccak256(value)`; or
- `value = 0` and the outcome is absent, by an empty subtree or by another leaf that shares the first `d` bits of the path.

Everything else is `BadProof`: more than 256 siblings, a length other than the encoding's, an unknown terminal, a leaf that stands elsewhere, a root that does not match, and a slot present with a zero value, which no orange chain keeps.

## 6. Assets

### 6.1 Homes

An asset's *home* is the chain it is native to and its address there, 0 for the native currency. On its home chain the vault locks it when it leaves and releases it when it returns. On the other chain the vault mints and burns a `BridgedToken` (spec 21 §4) that it creates, with `CREATE2` and salt `keccak256(abi.encode(uint64 homeChainId, address home))`, when the asset is first listed there. The name, symbol and decimals are fixed by that listing; messages carry none. An asset moves only between its home and the chain at the other end of the route.

`AssetVault` acts for its messenger alone (`NotMessenger`), which names it at deployment. A sender approves the *vault* for a token; a wrapped token is burned without approval. A token that credits the vault with another amount than was sent is refused (`TransferFailed`). A messenger deployed with vault 0 carries no assets.

For each route and asset the vault counts the **exposure**: what is locked at home, or minted elsewhere. A release cannot exceed what the same route locked, so a forged state of one chain cannot draw on another's. At every moment, for each route and asset,

```
locked at home = minted on the other chain + in flight, either way + refunds queued and not yet paid
```

and the vault holds what is locked, over all routes, and what it owes (§6.5).

### 6.2 Limits

Each route and asset has `outPerWindow`, `inPerWindow`, `window` (1 hour to 30 days) and `maxExposure`. **An asset without them cannot move.**

- `outPerWindow` bounds sending, `inPerWindow` deliveries and refunds. A limit refills evenly: with `cap` and `window`, `cap` can go at once and `cap / window` more each second, so at most twice `cap` in one window.
- `maxExposure` bounds what sending locks and what a delivery mints. It does not apply to refunds, so a full cap traps none.
- A message may carry at most `inPerWindow` (`NotRefundable`), so that it can be refunded at once under the limits it was sent with.

`OverLimit(asset, available, retryAt)` says what fits now and when the amount asked would; `retryAt` is 0 if waiting alone does not help. A delivery that does not fit can be tried again until the deadline.

### 6.3 Refunds

A timeout refunds to the message's sender. If the amount fits `inPerWindow` it is paid at once (`RefundPaid`); if not it is **queued, never refused** (`RefundQueued`). `payRefund(id)`, by anyone, pays of a queued refund the larger of

- what `inPerWindow` has room for, and
- what has *vested*, `amount × (now − provenAt) / 30 days`, less what was paid,

but no more than the rest (`NothingDue` if that is nothing). What is paid beyond the limit does not count against it. The 30 days are a constant.

If a forged delivery has taken from the route what a refund needs, the refund is paid as far as the route's exposure goes.

### 6.4 Refunds whose proof is no longer trusted

A queued refund remembers the height and the route version that proved it, and with the version the verifier. It needs a new proof if that verifier

- says the height is revoked, or does not answer; or
- was suspended when the owner replaced it with another (§7), in the version that proved the refund or a later one. Naming the same verifier again later does not bring the old proof back.

Then `payRefund` reverts `RefundUnproven`, and `timeOut` takes the same message again: it proves the same facts through the route's present verifier and replaces the height and version (`RefundProvenAgain`). What was paid stays paid and `provenAt` stays the first time. If the time began again, a guardian who revoked one root after another would hold the refund for ever.

### 6.5 Refunds that cannot be received

At home a refund is transferred with 100 000 gas. If that fails the amount is owed to the sender (`RefundOwed`), and the sender alone may send it anywhere with `claimTo(asset, to)`. A relayer that leaves too little gas for the transfer reverts (`InsufficientGas`), so it cannot turn a refund into a debt. A wrapped token is minted, which does not fail.

## 7. Owner and guardian

Both messenger and vault answer to the messenger's `owner` and `guardian`.

| Action | Who | When |
|---|---|---|
| `pause(chainId)` | guardian | at once, for 3 days; not again until 7 days after it ends (`PauseTooSoon`) |
| `suspendVerifier(chainId)` | guardian | at once, for 14 days; once per route version (`AlreadySuspended`) |
| `unpause`, `closeRoute`, `lowerLimits` | owner | at once |
| `announceRoute` then `applyRoute`: a new route, or any other setting of one | owner | applied 2 days or more after it was announced, exactly as announced |
| `announceAsset` then `applyAsset`: a new asset, or other limits | owner | the same |
| `setGuardian`, `transferOwnership` | owner | at once, never to zero |

- **A pause** stops `send`, `deliver`, `timeOut` and `confirm` on the route. Deadlines go on, and so does `payRefund`.
- **A closed route** stops `send` and `deliver` only. Applying a version opens it again.
- **A suspension** stops all of a pause and `payRefund` for every refund that the route's present verifier proved, under whichever version. It ends early only when a version with another verifier is applied.
- A route names a verifier of the chain it leads to, a `maxTtl` of at most 30 days, and never this chain (`BadRoute`).
- Applying a version with another remote messenger does not strand messages in flight: they end by the slots of the messenger they name.

So nothing the guardian does, and no limit, closure or pause by the owner, holds a refund without end. With every limit at zero a proven refund is paid within 30 days. The one exception is the verifier itself: the owner chooses it, and while a route's verifier refuses every proof, nothing on the route can be proven.

## 8. Gas

Measured on revm against `OrangeStateVerifier` with a small state; each sibling of a real proof adds about 1 100 (spec 17 §8). `crates/orange-bridge/tests/messages_assets.rs` pins the numbers.

| Transaction | Gas |
|---|---|
| `send`, no asset | 70 985 |
| `send` with the native currency | 107 326 |
| `deliver`, minting to an account without code | 132 184 |
| `timeOut`, native refund paid at once | 155 034 |
| `timeOut`, refund queued | 211 126 |
| `payRefund`, native | 110 859 |
| `poke` | 25 825 |

Every message leaves one permanent slot on each side, and one more for a `requestId`.

### 8.1 `maxDstGas`

A delivery must fit one transaction, at most 16 777 216 gas (spec 20 §2), and the messenger refuses one that leaves the recipient less than `dstGas` after the 63/64 rule. What `deliver` takes beside `dstGas × 64/63`, measured on revm (`crates/orange-bridge/tests/messages_gas.rs`, which pins the numbers):

| Delivery | Gas beside the recipient's |
|---|---|
| proof of 30 siblings, payload of 1 byte | 242 145 |
| proof of 256 siblings, payload of 4 096 bytes, a verifier with a delay, first mint of an asset | 472 071 |

In that worst case a `dstGas` of 16 050 000 still fits and 16 051 000 does not (`InsufficientGas`): such a message can only time out. A route's `maxDstGas` MUST NOT be above 16 050 000 and SHOULD NOT be above **15 000 000**, half a block's gas (`MAX_DST_GAS` in `crates/orange-bridge/src/messages.rs`), which leaves a million for changes of price. The contract does not check it, since a destination's limits are not known to it. A relayer pays the whole amount: one that will not spend that much on a stranger's message sets a limit of its own (§10.4), so senders should ask for what they need.

### 8.2 What an end needs

`timeOut` and `confirm` pay or queue the refund first and call the sender back last, so a transaction with too little gas for the callback still ends the message: it keeps the callback for `retryCallback` (§4). What they take without the callback, at worst (`crates/orange-bridge/tests/messages_gas.rs` pins the numbers):

| Transaction | 30 siblings, 1 byte | 256 siblings, 4 096 bytes |
|---|---|---|
| `timeOut`, the refund going to a contract that burns what it is given | 347 722 | 882 600 |
| `timeOut`, refund queued | 275 748 | 882 600 |
| `confirm` | 134 835 | 544 680 |

The large ones are the floor price of their calldata (EIP-7623). `400 000 + 45 × length`, with the length of the calldata in bytes, is always enough (`end_gas`), and a relayer that gives a timeout that much needs no estimate to know that the refund goes through.

## 9. Trust and failure

| Case | Result |
|---|---|
| Forged or altered message | another id, for which nothing proves `sent` |
| Repeated delivery | `AlreadyDelivered` |
| Delivery and timeout of one message | impossible with honest finality (§4) |
| The recipient always reverts, or a limit is full | tried until the deadline, then refunded |
| Relayers withhold a message | anyone else relays it, or its sender is refunded |
| The remote chain's finality is forged | for each asset, a loss of at most what `inPerWindow` lets through and, for queued refunds, a thirtieth a day of what is claimed; never more than the route has locked, or `maxExposure` minted by deliveries. The delay, revocation, pause and suspension give time to act. Messages without assets are not bounded by any limit: an app that obeys them needs limits of its own |
| The remote chain stops for good | no timeout can be proven and what is in flight or minted there stays locked. There is no refund by an administrator, who could pay twice |
| A chain restarts from another genesis with the same chain id | its record of deliveries is gone, and delivered messages could be refunded. A restarted chain MUST take a new chain id |
| Someone fills a route's limit with transfers of their own | others wait, or are refunded. Not prevented in this version |

Relayers MUST submit every handoff of the group key (spec 17 §5.3): a light client left behind past its key age can be deceived. `maxTtl` SHOULD be well below the key age, and `minTtl` above the verifier's delay, or a message can expire before its delivery is provable.

The size of a block does not matter here: `OrangeLightClientV2` is given the 192-byte preimage of a proposal's hash (08 §4, 17 §4), never its transactions.

## 10. The relayer

`orange relay` carries messages between two orange chains, in both directions, over their JSON-RPC. It holds no authority: every function it calls is open to anyone (§4), and what it says is proven to the contracts. The logic is the library `crates/orange-relay`; the command is a loop around it. Any number of relayers may serve one pair of chains.

### 10.1 What it does

Each round, on both chains:

1. **Keys.** It moves each chain's light client along every handoff the other chain recorded, in order (spec 17 §7), whether or not messages wait: one handoff a round, after the roots of that round, since the client takes roots only under the key set it holds. A client that is always a few key sets behind so still gets those it can. A client that is stranded (17 §5.4), or whose key set is too old for the next handoff, is reported with what its owner has to send: the relayer cannot do it.
2. **Messages.** It reads `MessageSent` logs, new blocks first, then older ones back to `fromBlock`, and asks both messengers what became of each message. A messenger numbers what it sends, to whatever chain, and tells how many there are (`uses()`): blocks count as read only when no number is missing from them. A node that lags, or one of several behind a balancer, answers with no logs for blocks it does not have; the gap shows it, and the blocks are read again from the next node.
3. **Roots.** For messages that wait it asks for the certificate that covers them (`orange_getCoveringProof`), takes and verifies the storage proofs against that root while the node still has the state, and only then pays for `submit`. A verifier with a delay is told of the root by `observe`, and the proofs are kept until it accepts it.
4. **Ends.** `deliver` before the deadline; after it `poke`, if the destination's clock is behind, and `timeOut`; `confirm` for deliveries whose sender asked for a callback, or for all or none as configured.

What waits is served in this order: the senders and recipients the operator names (`serveFirst`); then the cheapest message of each sender, the second cheapest of each, and so on; confirmations last.

It does not send `payRefund`, `claimTo` or `retryCallback` (§6.3, §6.5): their beneficiaries do.

### 10.2 What may go wrong

| Case | What it does |
|---|---|
| It is stopped at any point | everything is read from the chains again. The state file is only a cache, ignored if it is damaged or of another configuration; without it the day's spending starts at zero |
| A node is down, lags, stands still or is of another chain | it asks the next in the list. A head lower than one seen is not believed for five minutes |
| A transaction is dropped, or the base fee rises | sent again after `resubmitMs`, at an eighth more if the fee asks for it, up to `maxFeePerGas` |
| Another relayer is faster | it does not count as a failure; it gives way for 2 to 30 seconds, less after each success |
| A delivery reverts | found by `eth_estimateGas`, which costs nothing; tried again after 30 seconds, then twice as long each time, at most an hour. Others go on |
| A delivery reverts in a block although the estimate went through | it is tried again after two minutes, then less and less often, with the most gas it can need, and only one such delivery is on its way to a chain at a time: those that wait for the same limit would take it from each other. What the reverts cost is counted, each in quarters of the most gas the delivery can need (`dstGas × 64/63 + 500 000`), at least one; after three whole ones it is left to its timeout. One that found a limit used up costs little and is tried up to twelve times. A recipient can tell an estimate, whose gas price is zero, from a transaction (`GASPRICE`), so this can be done on purpose and costs the relayer three whole deliveries a message |
| A recipient or callback computes more than a node does for an estimate (`--query-gas`) | sent with the gas the message asks for (`dstGas × 64/63 + 500 000`, or §8.2 and the callback), within `maxMessageGas` |
| A callback asks for more than `maxMessageGas` allows | the message is ended without it: the sender is refunded and can use `retryCallback` |
| A timeout fails | it is tried again for ever, at most a day apart, with the gas of §8.2 whatever `maxMessageGas` is |
| A limit of the destination is full | tried when `OverLimit` says it has room |
| The state a proof needs is pruned | a newer root is submitted, against which the node still can prove |
| A node lies | proofs are verified before gas is paid for their root, and each transaction is tried first. What remains is bounded by `dailyBudget` |
| A node leaves messages out of its logs, or names a wrong block for one | found by the numbers, and read again: from another node at once. After five failures the blocks are passed over, so that they hide nothing older, and all is read again in an hour; a node that refuses one block after the other is left alone for that hour. `--once` does not call this finished |
| The light client holds a root the chain never had | every root the client stores is compared with the chain's own headers, whether messages wait or not. A node speaks against one if its header has another root, or if it has no such block although its head is ten seconds later than when the root was first seen: a node that is still catching up says nothing. If three nodes do, or all if there are fewer, in at least three rounds, it is reported; after five minutes those that could be asked are enough, and the report says how many they were. Then nothing is relayed to that chain: the guardian has to suspend the verifier. The keys are followed all the same |
| A handoff fails | tried again after 30 seconds, from the next node, then twice as long each time, at most an hour |
| The clock was ahead | the day's budget goes on from the day it is, with what was spent |

**The budget.** It counts each transaction at the most it can cost, not at what it did cost. A fifth of it is kept for key handoffs and another fifth for the ends of messages (`timeOut`, `confirm`, `poke`, and the roots they need), so that deliveries can use up neither what keeps the light clients safe nor the refunds. A transaction that holds up a more important one behind it is raised at the expense of that one's part.

A relayer pays for strangers. What a message costs it, up to `maxMessageGas`, is a multiple of what it costs its sender, so somebody can spend a relayer's day with a few messages to a recipient that burns its gas. Half of what is there for deliveries goes to whoever comes first, in the order of §10.1; from then on one sender's messages may cost a tenth of the whole at most, and cheap messages of others still go out. For ends the same holds of the callbacks; the refund itself is never refused for its sender's share. **This does not stop somebody with many addresses**: each new one has a share of its own, and some ten of them use up a day's deliveries. The messages of others then wait for the next day, or for another relayer, or are refunded after their deadline. An operator who must not be stopped that way names whom to serve (`serveFirst`, `serveOnly`), lowers `maxMessageGas`, or raises the budget. In the same way many messages that all time out can use up the part for ends for a day, at the price of sending them; refunds are then late, never lost.

Before feature gate 2 is active (spec 19), a certificate cannot be verified within a node's query budget, so the relayer cannot try `submit` and `rotate` first and sends them with 500 000 gas. Raise `--query-gas` on its nodes, or activate the gate.

### 10.3 Bounds

It remembers at most 100 000 unfinished messages. Beyond that it drops those that failed most often, then those of the sender with the most, and last those whose deliveries it paid for in vain, reads no older blocks until there is room, and once half are done reads all again for what it dropped. It looks at 512 messages a round, those that waited longest first; keeps 64 roots with 1 024 slots each; has 16 transactions in flight on each chain, or 24 with the ends of messages; and sends calls in batches of at most 100. A root that is full takes no more, and never loses a proof that a message waits with through a verifier's delay: the others get the next root, a thirty-second of the delay later. A flood of messages through a delayed verifier thus holds others up by one such interval for each thousand. An idle round takes at most 40 calls for both chains.

### 10.4 Configuration

`--config` names a JSON file. Paths in it are relative to its directory, amounts of wei are decimal strings, and an unknown setting is an error.

| Setting | Meaning | Default |
|---|---|---|
| `chains` | the two chains, each with the settings below | |
| `name`, `chainId`, `messenger` | what the log calls it, its chain id and its `Messenger` | |
| `rpc` | its nodes, `http://host:port`, the first preferred | |
| `keyFile` | a file with the key that pays there, 64 hex digits, that nobody else can read (mode 0600, or it is refused). No argument or log line ever holds a key | |
| `dailyBudget`, `maxFeePerGas` | the most wei a UTC day, and one gas, may cost | |
| `fromBlock` | the block from which messages are looked for; earlier ones are ignored | 0 |
| `confirm` | `never`, `requested` or `always` | `requested` |
| `timeouts` | whether to time messages out | `true` |
| `maxMessageGas` | the most gas for one delivery, or for one end with its callback (never less than §8.2 asks for) | 5 000 000 |
| `serveFirst`, `serveOnly` | lists of senders or recipients: whose messages go before all others and need no share; and, if any are named, the only ones served at all | none |
| `pollMs`, `rootIntervalMs`, `resubmitMs` | between rounds; the least between two roots of one client; until a transaction is sent again | 2 000, 10 000, 15 000 |
| `stateFile` | the cache | none |

A message whose delivery needs more than `maxMessageGas` is left to a relayer that allows more, or to its timeout.

### 10.5 `--once` and exit codes

With `--once` the relayer ends when it can do nothing more now, or after `--timeout` seconds (300): 0 if no message is left, 3 if some still wait or some blocks could not be read in full, 4 if something needs an operator (a key without funds, a used-up budget, a stranded or paused light client, a missing route). A configuration it cannot use ends it with 2, with or without `--once`. Without `--once` it logs such problems as `NEEDS AN OPERATOR` and goes on.

### 10.6 Registry

`ops/message-routes.json` lists the pairs of chains with open routes and the contracts at each end. It is empty until a network is launched.
