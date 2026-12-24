# 24 — File storage

## 1. Overview

A file is stored in chunks of up to 64 KiB in chain state and addressed only by the hash of its content. Two parts share the work: a contract, the *gateway*, which decides who may store what, for how long and at what price, and the kernel module `file-store`, which keeps the bytes and decides nothing.

This document specifies the id of a file and the proofs of its chunks (§2), the module (§3), what its calls cost (§4), and `FileStorage`, the gateway (§5). A chain may install the module for a gateway of its own. It does not specify a share of each block for uploads, which does not exist in this version. A chain SHOULD NOT open file storage to the public before it has one, because uploads could crowd out other transactions, and because the kernel never removes a transaction's raw bytes from state: where it stored them, an upload's calldata outlives the file. (This kernel version stores only raw transactions of up to 65 536 bytes, one storage value, so not those that carry a full chunk.)

The constants, the id functions and the module's calls are in `orange_abi::files`; the module is `guest/modules/file-store`; the gateway's contracts are in `contracts/files`.

## 2. File ids

### 2.1 Constants

| Name | Value |
|---|---|
| `CHUNK` | 65 536 bytes, the largest storage value (05 §4.2) |
| Chunks in a file | 1 to 256 |
| Length of a file | 1 to 16 777 216 bytes |
| Version tag | `keccak256("orange-file-v1")` = `0x212e6fd377c78fb8d8250194eb75101c3527424d2c57c0174df2b54565cedf8a` |

They are part of the id and never change. Another layout takes another version tag.

### 2.2 The id

```
n       = ⌈length / CHUNK⌉
chunk_i = bytes [i · CHUNK, min((i + 1) · CHUNK, length))        0 ≤ i < n
leaf_i  = keccak256(0x00 ‖ chunk_i)
node    = keccak256(0x01 ‖ left ‖ right)
root    = the one node left
id      = keccak256(abi.encode(bytes32 tag, uint256 length, bytes32 root))
```

Each row of the tree pairs its nodes from the left; an odd last node moves up to the next row unchanged. The root of a file of one chunk is its leaf. An empty file and one longer than the limit have no id.

The id depends on the content alone: not on the chain, the owner or the time. Whoever holds the bytes can compute it, and whoever reads a file can check it.

### 2.3 Chunk proofs

The proof of chunk `i` lists the siblings on the path from `leaf_i` to the root, bottom first. A row in which the node has no sibling adds nothing to it. Given `length`, `root`, `i`, a chunk and a proof, the chunk is chunk `i` of the file exactly when all of these hold:

- `length` is 1 to 16 777 216, and `i < n`;
- the chunk has the length §2.2 gives `chunk_i`: `CHUNK` bytes, or for the last chunk what is left;
- starting from `at = i`, `width = n` and `hash = leaf_i`, and while `width > 1`: if `at` is odd, `hash` becomes `node(next sibling, hash)`; otherwise, if `at + 1 < width`, it becomes `node(hash, next sibling)`; otherwise it stays; then `at` becomes `⌊at / 2⌋` and `width` becomes `⌈width / 2⌉`. The proof has a sibling for every step that takes one, none is left at the end, and `hash` equals `root`.

A proof has at most 8 hashes. Because `length` fixes the shape of the tree, a proof shows the position of a chunk as well as its bytes, and the first byte of each hashed value keeps a node from passing as a chunk.

## 3. The module `file-store`

### 3.1 Installation

The module is installed (16 §4) with capabilities 0 and an `init` argument of exactly 20 bytes, not all zero: the address of its gateway. Any other argument makes `Init` revert, so the install fails. Nothing changes the gateway afterwards, and a module cannot be replaced at its address (16 §5.7), so a gateway that may need new code SHOULD be a proxy.

### 3.2 Calls

```solidity
interface IFileStore {
    function put(uint64 slot, uint16 index, bytes calldata data) external;         // 0x2232a6cb
    function get(uint64 slot, uint16 index) external view returns (bytes memory);  // 0xf8511f95
    function drop(uint64 slot, uint16 count) external;                             // 0x45d32a65
    error NotGateway();   // 0xe7e601db
    error Absent();       // 0xb0c29e31
    error BadArgument();  // 0xf91460be
}
```

A *slot* is a number the gateway gives a file. The module attaches no meaning to it.

- `put` keeps `data` as chunk `index` of `slot`, in place of what was there. `index` is at most 255 and `data` 1 to 65 536 bytes.
- `get` returns chunk `index` of `slot`, `index` being at most 255, and reverts `Absent()` if there is none.
- `drop` deletes chunks 0 to `count` − 1 of `slot`, `count` being at most 256. Deleting a chunk that is not there is no error and costs the same.

The module checks in this order and reverts with the first that applies:

1. `NotGateway()` if `caller` (16 §2.1) is not the gateway, whatever the calldata, reads included. An account that holds the module's designator without an install (16 §4.1) has no gateway and serves nobody.
2. `BadArgument()` if the call carries value, since the module could never send it on.
3. `BadArgument()` if the calldata is not the canonical Solidity encoding of one of the three calls within the limits above. Canonical means: the high bytes of each integer's word are zero, the offset word of `data` is 96, `data` is padded with zero bytes to a multiple of 32, and nothing follows.

The rules of native calls hold as for any module: writes stand only if every enclosing frame succeeds (16 §5.4), a later call of the same transaction sees them, a static call cannot `put` or `drop`, and a delegate call never runs the module (16 §5.2).

### 3.3 Storage

Inside the module's namespace (16 §2.3):

| Key | Value |
|---|---|
| `"g"` | the gateway, 20 bytes |
| `"c"` ‖ slot (u64, big-endian) ‖ index (u16, big-endian) | the chunk, 1 to 65 536 bytes |

Chunks are ordinary chain state: committed to by the state root, carried by snapshots, and gone from the current state once dropped. A key of a sandboxed module has at most 32 bytes, so a file id and an index do not fit one; hence the slots.

### 3.4 Queries and hooks

`Query` (`module_query`, 16 §4.3) returns the gateway's 20 bytes whatever the query data is, and reverts `Absent()` without a gateway. It returns no chunk and does not tell whether one is held. This is not secrecy: chain state is public.

The module has no hooks. Installed with `HOOKS` by mistake, its `BeginBlock` and `EndBlock` revert and change nothing.

### 3.5 What the gateway must do

The module trusts its gateway completely. A gateway MUST check every chunk against the file's id (§2.3) before `put`, give every file a slot no other file has had, and drop all of a file's chunks when it ends. It SHOULD make at most one `put` of a full chunk per transaction: each later native call of a transaction receives all the earlier writes again (16 §2.1).

## 4. Gas

Calls are charged as native calls (16 §6). A full `put` writes one entry of 11 + 65 536 bytes, 1 234 400 gas; a `drop` costs 5 600 gas per chunk it names. Measured through the reference kernel on 2026-12-24 (`crates/orange-node/tests/file_store.rs`, which pins the numbers), for a chunk of 65 536 non-zero bytes and a gateway that only forwards:

| What | Gas |
|---|---|
| `put`, the module's run | 524 916 VM gas |
| `put`, the native call with its write | 1 260 746 |
| `put`, execution of the whole transaction | 1 287 214 |
| `put`, execution and standard calldata | 2 357 402 |
| **`put`, what the transaction pays** | **2 643 970** |
| `get`, the module's run | 390 295 VM gas |
| `get`, the native call | 19 615 |
| `get`, `eth_call` through the gateway | 157 784 |
| `drop` of 256 chunks, the transaction | 1 515 558 |

The transaction of a full `put` pays the calldata floor of EIP-7623 (40 gas per non-zero byte), which is 286 568 gas above its execution and standard calldata. A gateway's own work, such as checking a chunk's proof, adds nothing to the price until it passes that.

A full `get` as an `eth_call` succeeds within 2 168 656 VM gas, about 3% of the node's default query budget of 2^26. Reads therefore need no offset and length.

## 5. The gateway `FileStorage`

### 5.1 Overview

`FileStorage` (`contracts/files/FileStorage.sol`) decides who may store what, for how long and at what price. It is a plain contract behind a proxy (§5.10), and the only caller the module answers.

A file has any number of *owners*. Each has a *hold* on it, pays in full and cannot affect the others. The bytes are kept once, count once against the capacity, and go when the last hold is released. A hold is `None`, `Requested`, `Stored` or `Ended`:

| From | By | To |
|---|---|---|
| None | `request`, `requestWith`, `requestFor` (§5.3) | Requested |
| Requested | `confirm`, once every chunk is there (§5.4) | Stored |
| Requested | its upload time is over, then `release` (§5.6) | None |
| Stored | its time is over (§5.5) | Ended, without a transaction |
| Ended | a payment that moves the end past now | Stored |
| Ended | `release`, 7 days after the end | None |
| Requested, Stored, Ended | `remove`, by the owner | None |

No reply or event of the contract names the slot of a file, a block or a transaction.

| Constant | Value |
|---|---|
| Period | 30 days, 2 592 000 s |
| Periods in a request | 1 to 12 |
| Paid seconds outstanding on a hold | at most 365 days |
| Time to upload and confirm | 24 hours |
| Warning | the last 7 days |
| Grace | 7 days after the end |
| Billed size of a file | its length rounded up to a multiple of 4 096 |

All times are the block's timestamp in seconds. Prices, rents and deposits are in wei.

### 5.2 Request ids

`request`, `requestWith`, `requestFor`, `fund`, `withdraw`, `renew` and `act` take a `requestId`. It belongs to the account that sends the call or, for `requestFor` and `act`, that signed it, and has one effect ever:

- The first call records a hash of what was asked: of the calldata, or for a signed form the digest the owner signed.
- The same call again changes nothing, sends the value that came with it back to the sender, and returns the same file id. For a signed form it is recognized before the signature and its deadline are looked at.
- Another call with the same id reverts `RequestIdReused`.

A call that reverts uses no id. The calls without an id are safe to repeat as well: `put` of a chunk that is there, `confirm` of a stored hold, `warn` for the same end and a setting that is set already change nothing, `remove` and `release` find no hold, and `renewWith` finds more than 7 days left (§5.8).

### 5.3 Requesting

`quote(owner, length, root, periods)` returns the id, the rent `billed size × price × seconds`, the release deposit `depositBase + chunks × depositPerChunk`, the seconds bought, the units an allowance is charged (§5.8), whether all the chunks are there already, and whether there is room. It and the three requests check, in this order: `BadLength`, `BadPeriods`, and `HoldExists` if the owner has a hold on the file in any state. A request paid by an allowance is first checked to be for one period (`BadPeriods`).

A request then

1. reverts `CapacityFull` if nobody holds the file and its billed size does not fit the capacity;
2. takes exactly `rent + deposit` (`WrongPayment`);
3. reserves the space under a new slot if the file is new, and gives the hold 24 hours for its upload.

`requestFor` is sent by anyone with the owner's signature (§5.7); the sender pays. The owner needs no balance and no account on the chain.

### 5.4 Uploading and confirming

`put(id, index, data, proof)` reverts with the first of these that applies:

1. `DirectOnly` unless `msg.sender` is `tx.origin` and has no code. So an upload is always the outer call of a transaction to the proxy, which can be told from its recipient and selector alone. An account with a delegation (EIP-7702) could otherwise send to itself and call from there;
2. `NotRequested` (with owner 0) if nobody holds the file;
3. `WrongChunk` if the file has no chunk `index`;
4. if the chunk is there already, the call ends here and has no effect;
5. `Paused` (§5.9);
6. `UploadExpired` once the latest deadline of all the requests for the file is over;
7. `WrongChunk` unless `data` and `proof` are chunk `index` (§2.3).

Anyone may upload: it spends nobody's money and can only store what the hash already names.

`confirm(owner, id)`, by anyone, reverts `UploadExpired` from the hold's own deadline on and `ChunksMissing` with a bit for each missing chunk. Otherwise the paid time begins and the rent is earned. An owner of a file whose chunks are all there still has to confirm. `uses()` counts confirmations.

### 5.5 How long a file stays

Each hold has *paid seconds*, bought by its request and by `renew`. Each owner has one *budget*, which pays for all its stored holds with automatic renewal, `renewing` billed bytes together, at `renewing × price` a second. **The budget goes first**: the paid seconds of such a hold count down only while the budget is empty. The paid seconds of a hold without automatic renewal always count down. Nothing needs to be sent for any of this.

An account is settled when it is touched. With `at` the time of the last settlement, for each price in force between `at` and now, in order:

```
rate = renewing × price
if rate × seconds ≤ balance:  balance −= rate × seconds
else:                         dry += seconds − ⌊balance / rate⌋;  balance = 0;  later seconds all add to dry
```

`dry` counts all seconds in which there was something to renew and the budget was empty. A budget that cannot pay another whole second is empty, and what was left of it is spent. The clock of a hold is `dry` with automatic renewal and the block's time without, and

```
left   = the clock at which its time is up − the clock now          (below 0 once it is used up)
endsAt = with automatic renewal: when the budget will be empty, at the prices announced, + left
         without:                now + left
```

A hold is Ended from `endsAt` on. The result does not depend on when, or how often, an account is settled.

- **Whatever is paid moves the end by exactly the seconds it buys**, also after the end: the days since then are owed first, because the chain kept the bytes. So nobody gets the days of grace twice, by paying for one second in each week or by switching the renewal off and on. A payment through `renew` that would leave the file ended reverts `StillEnded`. A budget is not checked: `status` tells. What is owed belongs to the hold and goes with it: owners who take turns, one requesting the file in the last days of the other's grace, each get those days once per hold.
- `setAutoRenew` keeps the time left and changes the clock.
- `fund` adds to the budget of any account; only the owner can take it out, with `withdraw` (`NotEnough`). `renew` adds paid seconds to one hold, by anyone. Only the owner can put a hold on its own budget, or anyone could drain it.
- `NEVER`, the largest `uint64`, stands for an end or an empty budget beyond it, and for the budget of an owner with nothing to renew.

`warn(owner, id)`, by anyone, logs `EndingSoon` in the last 7 days, once for each end time. The chain itself pushes no warning: somebody has to send it.

### 5.6 Ending

`release(owner, id)`, by anyone, clears a hold from 7 days after its end, or from the deadline of a request that was not confirmed (`NotReleasable` before). `remove(id)` does the same for the owner at any time. Both pay the hold's deposit to the caller.

- A request that ends without a confirmation returns 90% of its rent, rounded down, to the *budget of whoever paid it*, not of the owner, who could otherwise turn a service's payment into its own money. The tenth is kept: reserving space costs something. If an allowance paid, all of it is kept (§5.8).
- What was paid for a stored file is not returned. A budget stops paying for it at once.
- With the last hold the space is free and the module drops the chunks. The slot is never used again.

### 5.7 Signed orders

An owner signs EIP-712 structs for others to send, under the domain `{name: "FileStorage", version: "1", chainId, verifyingContract: the proxy}`:

```
Request(address owner,bytes32 requestId,uint64 length,bytes32 root,uint32 periods,bool autoRenew,bytes32 allowanceId,uint64 deadline)
Action(address owner,bytes32 requestId,uint8 act,bytes32 id,uint256 value,uint64 deadline)
```

`act` is 0 `setAutoRenew` (`value` not 0 is on), 1 `setAllowance` (`value` is the allowance), 2 `remove`, or 3 `withdraw` (`value` is the amount, paid to the owner). `id` is ignored by a withdrawal.

After its `deadline` an order is `SignatureExpired`. A signature is accepted if it is 65 bytes `r ‖ s ‖ v`, `v` 27 or 28 and `s` in the lower half, and recovers to the owner. If not, the owner is asked: `isValidSignature(bytes32,bytes)` (ERC-1271), a static call with at most 100 000 gas, must return its selector as a whole word. Everything else is `BadSignature`. The key goes first because an account with a delegation has both.

### 5.8 Allowances

The contract may be deployed with a ledger of allowances, `IAllowanceLedger` (`contracts/files/IAllowanceLedger.sol`): a contract in which one account lets another use services at its expense, and which the services charge. Without one, 0, whatever names an allowance reverts `NoAllowance`.

- The service is `"storage"`, right-padded with zero bytes. A unit is 4 096 billed bytes kept for a day, so a period of a file costs `billed / 4 096 × 30` units.
- `requestWith`, or a signed `Request` with an `allowanceId`, buys exactly one period: `draw(allowanceId, owner, "storage", units, rent + deposit, id)`, then `collect` of the same amount to the contract, in the same transaction. The sender sends no value. If another amount arrives, all of it reverts (`WrongPayment`).
- The hold remembers the allowance; `setAllowance` chooses another, or none. `renewWith(owner, id)`, by anyone, draws one more period from it, from 7 days before the end until 7 days after it (`NotEnding`).
- **A ledger charges a repeated `draw` again.** What keeps a repeat from being charged is here: a request has its id, and a second `renewWith` finds at least 23 days left.
- The rent an allowance paid never enters a budget, so the receiver cannot withdraw it. The deposit is another matter: it goes to whoever releases the hold, and that can be the receiver, at once with `remove`. A receiver can thus turn as many deposits into money of its own as the allowance has units and wei for periods. A giver SHOULD count on it, and the deposit SHOULD be no more than makes a release worth its gas.

### 5.9 Running it

The *admin* is the proxy's. The *guardian* can only pause. The *beneficiary* receives the rent earned, which anyone sends to it with `collect`. Rent of a request is earned when it is confirmed or ends, that of a budget when the account is settled.

| Call | Who | When |
|---|---|---|
| `setPrice`, a higher price | admin | in force 30 days later |
| `setPrice`, a lower price | admin | at once |
| `setLimits`: capacity and deposits | admin | at once if none of the three rises, else all three 30 days later. Replaces limits that were announced |
| `cancelPrice` | admin | before the announced price is in force |
| `pause(seconds)` | admin or guardian | at once, at most 7 days, and not again until 7 days after the pause ended (`PauseTooSoon`) |
| `unpause` | admin or guardian | at once |
| `setBeneficiary`, `setGuardian` | admin | at once |

- A price is at least 1 and below 2^64 (`BadSetting`): if a budget cost nothing it would not be empty, and ends foretold would move by themselves. One price waits at a time (`PricePending`), and each comes into force at least 30 days after the one before, a lower one too. This bounds what it takes to settle an account that nobody touched for years.
- Time that is paid keeps its price; a budget pays the price of each second.
- Less capacity than is used stops new files only.
- **A pause** stops requests and `put`, nothing else. The deadline of every open upload moves by as long as the pause lasts, so an upload has 24 hours in which `put` works. A repeated request (§5.2) is still answered.

At every moment the contract holds exactly the budgets as last settled, the rent of requests not confirmed, the deposits, and the rent earned and not collected. It accepts value only with the calls that pay, and from the ledger only while it draws: whoever else has money there cannot send it here, where it would be nobody's.

### 5.10 The proxy

`FileStorageProxy(code, admin, data)` is the address the module is installed for (§3.1), so it is deployed, or its address computed, before the install. Its constructor calls `code` once with `data`, the call `initialize(beneficiary, guardian, weiPerByteSecond, limits)`. The module's address and the ledger's are fixed in the code: another module or ledger takes new code.

`announceCode(code, data)` announces new code and the call to make to it, `cancelCode()` withdraws it, and `applyCode(code, data)`, exactly as announced and with the same code hash, puts it in force 30 days later or more. `changeAdmin(admin)` acts at once. The admin SHOULD be the chain's governance address, which acts by governed calls (13 §9.2). The admin and the code are in the slots of ERC-1967. These functions, `admin()`, `implementation()`, `announcedCode()` and `CODE_DELAY()` are the proxy's own; every other call goes to the code.

### 5.11 Gas

Measured through the reference kernel on 2026-12-25 (`crates/orange-node/tests/file_storage.rs`, which pins the numbers). `put` is of a full chunk with a proof of eight hashes, the first of its file.

| What | Gas |
|---|---|
| `put`, execution of the whole transaction | 1 396 686 |
| `put`, execution and standard calldata, no zero byte in the chunk | 2 471 622 |
| **`put`, what that transaction pays**, the calldata floor | **2 655 840** |
| `put`, what is left below the floor | 184 218 |
| `request` | 206 446 |
| `requestFor`, paid by an allowance of the test ledger | 277 260 |
| `confirm`, with automatic renewal | 100 412 |
| `fund` | 73 773 |
| `withdraw` | 80 611 |
| `renew` | 83 226 |
| `remove` of a file of 256 chunks | 1 596 201 |
| `read` of a full chunk, `eth_call` | 185 829 |

The proof, the proxy and the contract's own slots cost about 109 000 gas more than a gateway that only forwards (§4), and the floor hides all of it for a chunk without many zero bytes. A gas limit of 2 750 000 is enough for any chunk.

### 5.12 Selectors

| `IFileStorage` | | | |
|---|---|---|---|
| `quote` | `0x253bdcda` | `request` | `0xcb674895` |
| `requestWith` | `0x30c13f94` | `requestFor` | `0xcb61ccfc` |
| `put` | `0xbc0ff2f6` | `confirm` | `0xce157608` |
| `fund` | `0x9a5a276f` | `withdraw` | `0x040cf020` |
| `renew` | `0x07b90f98` | `renewWith` | `0xc4101e5f` |
| `setAutoRenew` | `0x246146aa` | `setAllowance` | `0x6a93e971` |
| `act` | `0x26d7909f` | `remove` | `0x95bc2673` |
| `warn` | `0xa0d2c519` | `release` | `0xd7c2eec7` |
| `status` | `0xd6d76ed5` | `read` | `0x7b938ecb` |
| `budgetOf` | `0x7865e71f` | `price` | `0xa035b1fe` |
| `capacity` | `0x5cfc1a51` | `uses` | `0x642ed96e` |

| `IFileStorageAdmin` | | | |
|---|---|---|---|
| `setPrice` | `0x91b7f5ed` | `cancelPrice` | `0x254eafe6` |
| `setLimits` | `0x5ac8f7e2` | `settings` | `0xe06174e4` |
| `setBeneficiary` | `0x1c31f710` | `setGuardian` | `0x8a0dac4a` |
| `pause` | `0x0357e370` | `unpause` | `0x3f4ba83a` |
| `collect` | `0xe5225381` | | |

## 6. Test vectors

`crates/orange-abi/tests/vectors/files.json` holds, for files whose byte `i` is `i mod 251`, the length, number of chunks, root and id, and the leaves and proofs of the first, middle and last chunk: lengths 1, 65 535, 65 536, 65 537, 131 073, 327 680, 458 743 and 16 777 216. `tools/file-vectors.py` writes it with an implementation of its own, hash function included. Every implementation of §2, in any language, MUST agree with it.

`crates/orange-node/tests/file_storage.rs` checks `FileIds`, the library of the gateway, against them on the chain. `crates/orange-abi/tests/files.rs` also proves every place in trees of 1 to 20, 129 and 256 leaves, and refuses each such proof at every other place.

## 7. Rationale (non-normative)

- **A module for the bytes.** 64 KiB in contract storage is 2 048 slots at about 22 100 gas, 45 million, more than a block holds. Contract code costs 200 gas a byte and, since EIP-6780, cannot be deleted later. One write of a module costs about 19 gas a byte and can be deleted.
- **No policy in the module.** A module cannot be replaced at its address, so whatever is likely to change is in the gateway.
- **Reads through the gateway too.** One contract then answers for files, and nobody builds on slots, which show the order in which files arrived.
- **A tree rather than one hash.** With `keccak256(file)` a chunk could not be checked by itself, and a wrong upload would show only at the end.
- **Renewal without transactions.** A module has no way to call a contract, and nobody should have to be online for a file to stay. The end is computed from the budget, so there is nothing to run.
- **Overdue days are owed.** Paying from now on would be simpler to explain, but a second paid each week would then keep a file for nothing. Counting them needs no record: the end only ever moves by what is paid.
- **Release by anyone for a deposit.** Space comes back without a list of what has ended or a hook that walks it.
- **An upload is a transaction of its own.** A share of the block for uploads has to recognize them before it runs them, and a second full `put` in one transaction would cost it the copy of the first (16 §2.1).
