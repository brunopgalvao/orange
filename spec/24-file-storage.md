# 24 — File storage

## 1. Overview

A file is stored in chunks of up to 64 KiB in chain state and addressed only by the hash of its content. Two parts share the work: a contract, the *gateway*, which decides who may store what, for how long and at what price, and the kernel module `file-store`, which keeps the bytes and decides nothing.

This document specifies the id of a file and the proofs of its chunks (§2), the module (§3) and what its calls cost (§4). It does not specify the gateway or a share of each block for uploads: neither exists in this version. A chain SHOULD NOT install the module for public use before it has both, because the kernel never removes a transaction's raw bytes from state: where it stored them, an upload's calldata outlives the file. (This kernel version stores only raw transactions of up to 65 536 bytes, one storage value, so not those that carry a full chunk.)

The constants, the id functions and the module's calls are in `orange_abi::files`; the module is `guest/modules/file-store`.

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

## 5. Test vectors

`crates/orange-abi/tests/vectors/files.json` holds, for files whose byte `i` is `i mod 251`, the length, number of chunks, root and id, and the leaves and proofs of the first, middle and last chunk: lengths 1, 65 535, 65 536, 65 537, 131 073, 327 680, 458 743 and 16 777 216. `tools/file-vectors.py` writes it with an implementation of its own, hash function included. Every implementation of §2, in any language, MUST agree with it.

`crates/orange-abi/tests/files.rs` also proves every place in trees of 1 to 20, 129 and 256 leaves, and refuses each such proof at every other place.

## 6. Rationale (non-normative)

- **A module for the bytes.** 64 KiB in contract storage is 2 048 slots at about 22 100 gas, 45 million, more than a block holds. Contract code costs 200 gas a byte and, since EIP-6780, cannot be deleted later. One write of a module costs about 19 gas a byte and can be deleted.
- **No policy in the module.** A module cannot be replaced at its address, so whatever is likely to change is in the gateway.
- **Reads through the gateway too.** One contract then answers for files, and nobody builds on slots, which show the order in which files arrived.
- **A tree rather than one hash.** With `keccak256(file)` a chunk could not be checked by itself, and a wrong upload would show only at the end.
