# 14 — Mempool

## 1. Scope

The mempool is the host's store of transactions waiting for a block. It is policy, not validity: the kernel decides whether a transaction is valid (06 §5.1) and checks every transaction again when it executes a block, so a host whose pool differs from this document stays in consensus. This document fixes the policy of the reference host (`orange-node`) so that wallets, scripts and other hosts can rely on its behaviour. It follows geth's transaction pool where the two can be compared.

A pool transaction carries its sender, nonce, fee cap (the gas price, or the maximum fee per gas), tip cap (the gas price, or the maximum priority fee per gas), gas limit and cost (value plus gas limit times fee cap), and for a set-code transaction the authorities its authorizations name (those whose signatures recover, spec 20 §2.2), read from the raw transaction, and the priority the kernel's validation returned. It carries its recipient and the first 4 bytes of its calldata too, by which the pool tells the transactions of the bulk lane (06 §5.2). The pool reads the lane from the kernel's `bulk_lane` query when the node opens and after every block, as it does the fee market; there is none while the kernel answers that there is none, or does not serve the query. Reading a transaction recovers its signature and every authorization's, so the host reads none that check 2 of §2 refuses. A transaction the host cannot read in this way is handed to the kernel with `Ahead` zero and refused for the reason the kernel gives; if the kernel accepts it anyway, it is refused as malformed.

## 2. Admission

Transactions are kept per sender, ordered by nonce. For each sender the pool holds the account (nonce, balance, code hash) read from the state when the sender's first transaction arrived, or after the last block (§5).

A transaction is *pending* when every nonce from its sender's account nonce up to its own is in the pool: it can run once those before it have. Any other transaction is *queued*: a nonce between is missing.

A submitted transaction:

1. is accepted with no change if the pool holds a transaction with the same hash;
2. is refused with `oversized data` if its raw bytes exceed 128 KiB (geth's `txMaxSize`). The cap keeps every pending transaction small enough for a take (§3): a host's cap MUST NOT exceed the `max_bytes` its kernel's driver asks for, or a transaction no block can carry would stay pending, holding pool capacity and blocking its sender's later nonces, without ever costing its sender anything; and with `too many authorizations` if it is a set-code transaction with more than `MAX_AUTHORIZATIONS` (64) authorizations. Both are checked before the transaction is read (§1), on its length and its decoded authorization list alone: a transaction of 128 KiB could carry about 1 400 authorizations, each a signature to recover before the kernel is asked, and a frame of a peer (09 §2) far more. A transaction of the bulk lane is refused with `transaction exceeds the bulk lane: <n> bytes, a block takes <max_bytes>` if it is longer than the lane's `max_bytes`, and with `transaction exceeds the bulk lane: gas limit <n>, a block takes <max_gas>` if its gas limit is above the lane's `max_gas`, whatever else the block holds: no block could run it;
3. is refused with `in-flight transaction limit reached for delegated accounts` if its sender's account holds code (a delegation designator, the only code a sender can have) or a pool transaction's authorization names the sender, the pool holds a transaction of the sender, none with the newcomer's nonce, and that nonce is not the account's; and with `authority already reserved` if it is a set-code transaction naming an authority that holds more than one transaction in the pool. These are geth's rules: a delegated account's code can spend its balance from other accounts' transactions, so it gets one transaction in flight (spec 20 §2.4). The account's own next nonce is always admitted: the pool can hold later ones from before the delegation, behind one that a block carried and that did not run (§5), and none of them, nor anything else of the account, could run until that nonce is filled;
4. is refused with `replacement transaction underpriced` if the pool holds a transaction of the same sender and nonce and the newcomer does not raise both its fee cap and its tip cap above `old` and to at least `old + ⌊old × 10 / 100⌋` (geth's price bump: below 10 wei the threshold rounds down to `old`, and without the strict rise a sender could replace its transaction without end at equal fees, each copy recovered, validated and relayed by every node, for nothing on a chain without fees);
5. if it replaces a pending transaction, is refused with `insufficient funds for gas * price + value` when the costs of the sender's pending transactions, with the newcomer's in place of the replaced one's, exceed the balance (geth's overdraft check). Otherwise a sender could replace its first transaction with one that spends the balance, leaving the pending ones behind it holding pool capacity without being able to run;
6. is validated by `kernel_stf_validate_tx` with `ahead` computed from the pool as 06 §5.1 says, and refused for the kernel's reason if invalid. A nonce below the account's is invalid (`nonce too low`); a nonce above it is valid when the sender can pay for it after what the pool holds before it;
7. is refused with `txpool is full` if a limit of §4 holds and no eviction can make room;
8. otherwise enters the pool, replacing the transaction with the same sender and nonce if any. A transaction that fills a gap promotes the queued transactions behind it to pending. Each of those was validated without the newcomer's cost reserved, so the pool walks the sender's pending transactions in nonce order adding up their costs and drops the first, behind the newcomer, whose running total exceeds the balance; the ones after it are queued behind the new gap.

Checks 2 to 5 need no kernel call and run before check 6.

## 3. Taking transactions for a block

`MempoolTake { max_bytes, max_gas, skip }` is answered with pending transactions only, in an order a block can execute: each sender's in nonce order, and across senders by the tip each sender's next transaction pays under the base fee of the next block, highest first, ties by order of arrival. The tip is `min(tip cap, fee cap − base fee)` (23 §3.1), computed when the take is made: the priority the kernel reported at admission was the tip under the base fee of that moment, and once the base fee moved, a legacy transaction's tip moves with it while a dynamic-fee transaction's stays at its tip cap, so an order fixed at admission would put behind one whose tip is now the larger. The answer's raw bytes total at most `max_bytes` and its gas limits at most `max_gas`. A sender whose next transaction does not fit, whose balance would not cover that transaction's cost after the ones before it, or whose next transaction's fee cap is below the base fee of the next block (23 §8), contributes nothing more to this answer; other senders continue. A transaction priced below the base fee stays in the pool, as geth keeps it, for a block whose base fee is lower.

`skip` lists the raw transactions to treat as already taken: those carried by the blocks the driver builds on but the host has not executed yet, which the pool usually still holds. A skipped transaction is not in the answer and uses none of `max_bytes` or `max_gas`, but its cost counts against its sender's balance and its sender's later transactions may follow it. Without this, a block built on an unexecuted parent would spend its budget on the parent's transactions, which the driver then leaves out, and under load every other block would be empty. A skipped transaction takes its nonce whether or not the pool holds it: the host reads one it does not hold from its bytes, and leaves out the pool transaction of the same sender and nonce, which replaced it or arrived here first. That transaction could not run after the skipped one, and would fail with no gas charged while using the answer's budget, so a sender could fill every block built on an unexecuted parent for free by sending different transactions of one nonce to different leaders. A skipped transaction also fills its nonce when the pool has a gap there: the sender's transactions the pool queues behind that nonce may follow it.

A sender that an authorization of a set-code transaction ahead of it names (spec 20 §2.4) contributes nothing more to the answer. Ahead means in `skip`, whose transactions run before the answer's whatever their priority, or taken earlier in the answer. The authorization can move the sender's nonce when it runs, and the sender's pending transaction could then no longer run.

**The bulk lane.** On a chain with a bulk lane, the lane's transactions in the answer are also counted by themselves, against the lane's `max_bytes`, `max_gas` and `max_txs`, with the arithmetic by which the kernel counts them in the block (`orange_abi::bulk::LaneUse`), so that all of them run. A sender whose next transaction is of the lane and would pass one of the three contributes nothing more to the answer; other senders continue, a later and smaller lane transaction included, and the order by tip is the same. A transaction in `skip` uses none of the lane: it is in a block of its own. Without a lane the answer is the one described above.

The lane is the one the last executed block left, which is the lane of the next block. A leader that builds on blocks not executed yet may have the wrong one, if one of them changes it; 06 §5.2 says what that costs, and §5 below why it loses no transaction.

An account's transactions run in nonce order, so one that sends other transactions after its uploads has them wait until the uploads before them have run, at the lane's pace and whatever they tip. A client SHOULD send uploads from an account that sends nothing else.

Taking does not remove anything: transactions stay until a block includes them or they become invalid, so a proposal that never finalizes loses nothing.

## 4. Limits and eviction

| Limit | Value | Applies to |
|---|---|---|
| Transactions in all | 8192 | every insertion |
| Queued transactions | 1024 | every insertion |
| Transactions of one sender | 256 | insertions that are not replacements |
| Queued transactions of one sender | 64 | queued insertions that are not replacements |
| Gas limits of one sender's transactions, summed | 120 000 000 | every insertion |
| Bytes of raw transactions | 64 MiB | every insertion |
| Transactions of the bulk lane | a quarter of the transactions in all, 2048 | insertions of a transaction of the bulk lane (06 §5.2) |
| Bytes of the bulk lane's transactions | a quarter of the bytes in all, 16 MiB | insertions of a transaction of the bulk lane (06 §5.2) |
| Bytes of one raw transaction | 128 KiB | every insertion (§2 check 2) |
| Authorizations of one set-code transaction | 64 | every insertion (§2 check 2) |

A newcomer that would put its sender over the per-sender limit, a queued newcomer whose sender already holds 64 queued transactions (geth's `AccountQueue`), or a newcomer that would put the gas limits of its sender's transactions, with the newcomer's in place of any it replaces, over 120 000 000, is refused. The gas bound exists because a block is budgeted by gas limits, not gas used (§3): a transaction that declares `MAX_TX_GAS` (16 777 216) gas and uses 21 000 fills more than half of a block's 30 000 000 and pays for 21 000, so blocks of such transactions carry one each, use too little gas to raise the base fee (23 §3), and cost their senders almost nothing. The bound is four blocks of gas: a sender's 256 transactions may average 468 750 gas, 256 transfers need 5 376 000, and a sender holding more than four blocks of gas could not have it all taken before the next blocks anyway, since a take carries each sender's transactions in nonce order. One sender then holds at most 7 transactions of `MAX_TX_GAS`.

A newcomer that would put the pool over any other limit evicts other senders' transactions until the pool is within every limit. Each transaction is priced by its tip under the base fee of the next block, `min(tip cap, fee cap − base fee)` as in §3, computed at the insertion, so that a base fee that moved since admission moves the price with it. The candidates are taken in this order: queued transactions, cheapest first, then pending transactions, cheapest first, the latest to arrive first among equals. A newcomer *outbids* a transaction of tip `t` when its own tip is above `t` and at least `t + ⌊t × 10 / 100⌋`, the price bump of §2 check 4, so that a newcomer cannot churn the pool one wei at a time. A pending newcomer evicts any queued transaction, whatever it pays, and a pending one it outbids; a queued newcomer evicts only queued transactions it outbids, never a pending one. Evicting a transaction drops its sender's transactions with higher nonces with it, counted against the limits too: they could no longer run, and kept as queued ones they would hold capacity that the eviction meant to free. The newcomer's own sender's transactions are not candidates: evicting one below the newcomer would leave it unable to run, and one above it can wait for the newcomer. If no such set of evictions brings the pool within its limits, the newcomer is refused and the pool is left as it was, including a transaction it would have replaced.

**The bulk lane's share.** Without a limit of their own, about a thousand uploads of 64 KiB at any tip would hold all of the pool's bytes, and 8192 of a few bytes all of its places, for as long as the lane takes to run them at a few a block, while blocks have room for others. A newcomer of the lane that puts the lane's transactions over their share, in bytes or in number, first evicts others of the lane, in the order and by the rules above, until they are within it: once every waiting upload is pending, it has to outbid the cheapest. Only then does it make room in the pool as a whole, if that is over a limit too, as any newcomer does. If the lane's transactions it may evict do not make the room, it is refused, however cheap the pool's other transactions are. Transactions that are not of the lane are not bound by the share, and evict as if there were none; dropped as the later transactions of an evicted upload's sender, they go like any others.

The pool does not tell transactions submitted over this node's RPC from those a peer sent (§6): both are admitted by §2 alike, so neither has priority in eviction.

Before 2026-11-06 the gas bound did not exist and pending transactions were never evicted. 32 accounts, each sending 256 transactions of consecutive nonces with a gas limit of `MAX_TX_GAS` at the base fee floor, held all 8192 slots with pending transactions; blocks carried about one each, the base fee never rose, and every other transaction, at any tip, was refused with `txpool is full` for as long as the accounts could pay the floor on 21 000 gas a block.

Before 2026-11-06 a sender could hold all 256 of its transactions as queued ones, which never run and so cost it nothing whatever tip they name, and four senders held every queued slot of the pool at tips no other queued transaction could outbid.

Removals can leave more queued transactions than the queued limit, as when a block leaves a gap; the limit binds the next insertion.

## 5. After a block

When a block executes, the pool removes every transaction it carries, whether or not it ran, but for those that can only have waited, and every transaction the kernel rejects through `MempoolReject`. Two kinds of a block's transactions stay:

- a transaction of the bulk lane that the lane had no room for (06 §5.2). The pool finds them by counting the block's lane transactions as the kernel did: in block order, by the lane in force during the block, each that ran (its receipt has the block's height and gas used) adding to what is used, each that would pass a limit being one the lane refused;
- a transaction whose nonce is above its sender's account nonce after the block. It could not run because one before it is missing from the block or did not run, such as an upload the lane refused, and it is pending or queued as before.

Both keep their failed receipts until a later block runs them, so `eth_getTransactionReceipt` can show an upload as failed, with no gas used, and later as run. Every node that held such a transaction keeps it, so it is not gossiped again. Before the bulk lane, the pool removed both kinds.

Next the pool takes up the bulk lane the block left, if it changed. Transactions that an empty lane has no room for (§2 check 2) are dropped, as no block could run them; the later transactions of their senders are queued behind the gap. Every other transaction stays, also where the new lane's transactions hold more than their share (§4), which binds the next one to arrive. After a removal of the lane its transactions are like any others.

Then, for every sender with transactions in the pool, it reads the account from the new state. If the account is unchanged nothing happens. Otherwise the pool:

1. drops the transactions whose nonce is below the account nonce;
2. walks the pending transactions in nonce order adding up their costs, and drops the first whose running total exceeds the balance; the ones after it are queued from then on;
3. drops every queued transaction whose own cost exceeds the balance;
A sender whose code hash changed keeps its transactions. An account that can send has no code or a delegation designator, which only EIP-7702 authorizations write or clear (spec 20 §2.2), and a delegated account still sends.

These checks are the account-dependent part of the kernel's validation, so the kernel is not called again for transactions it already accepted. Transactions that become pending are gossiped (§6).

## 6. Gossip

A transaction is sent to peers (09 §4) when it first becomes pending, at admission or when a block or a later transaction fills the gap before it. Queued transactions stay on the node that received them: a peer would hold them as queued too, and an attacker could otherwise fill every pool with transactions that never run. A transaction is sent once to each peer connected at that moment, and to a peer that connects later with the rest of the pending transactions (09 §4).

## 7. RPC

- `eth_getTransactionCount` at `pending` is the account nonce plus the sender's pending transactions: the nonce of the sender's next transaction. Every other tag gives the account nonce.
- `eth_sendRawTransaction` reports the refusals of §2 and §4 as JSON-RPC error `-32000` with geth's texts: `nonce too low: address …, tx: … state: …`, `nonce has max value: …`, `replacement transaction underpriced`, `insufficient funds for gas * price + value` (the overdraft of §2), `oversized data`, `too many authorizations`, `in-flight transaction limit reached for delegated accounts`, `authority already reserved`, `txpool is full`, the two of the bulk lane (§2 check 2, not geth's), `max fee per gas less than block base fee: address …, maxFeePerGas: …, baseFee: …` and `max priority fee per gas higher than max fee per gas: address …, maxPriorityFeePerGas: …, maxFeePerGas: …` (23 §7), and the kernel's other reasons as in `orange-rpc`.
- `eth_getTransactionByHash` finds pool transactions, with null block fields.
- `txpool_status` returns `{"pending": quantity, "queued": quantity}`.
- `txpool_content` returns `{"pending": {address: {nonce: transaction}}, "queued": {…}}`, keyed by the sender in EIP-55 mixed case and the nonce in decimal, as geth does; a content of more than 25 000 000 bytes of JSON is refused with -32003 `response too large` (20 §8.6).
