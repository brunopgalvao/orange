# orange-mirror

Runs another EVM chain's blocks on orange and checks that they did the same thing. Block N of
the source becomes orange block N, with the same number, timestamp and signed transactions. It
exists to run orange beside Satsuma's current chain before any switch.

It only reads the source chain and needs no private key: each transaction keeps its original
signature and hash.

```bash
(cd guest && cargo build --release -p kernel --features mirror)
(cd tools/mirror && cargo build --release)
tools/mirror/source.py <rpc url> <funded account>[=<wei>],... --receipts receipts.json > blocks.jsonl
tools/mirror/target/release/orange-mirror guest/target/riscv64imac-unknown-none-elf/release/kernel < blocks.jsonl > orange.jsonl
tools/mirror/compare.py receipts.json orange.jsonl
```

`source.py --follow <seconds>` goes on with new blocks once it has reached the head.

## Staying in lock-step

```bash
tools/mirror/lockstep.py <rpc url> <funded account>[=<wei>],... <orange-mirror> <mirror kernel> <directory>
```

It runs every finalized block on orange as it appears and compares each transaction at once.
`<directory>/status.json` has the heights, the lag and the counts, and `mismatches.jsonl` every
transaction the chains disagree on. After a restart it replays the blocks it saved, then goes on.

Execution uses the native backend, as `orange node` does; `ORANGE_MIRROR_INTERPRET=1` runs the
interpreter instead, to compare the two.

## Timing

`bench.py` times the same blocks on orange and on a copy of a Polkadot SDK node's database
(`benchmark block`); its header says what each side's time covers.

## What differs from a real orange chain

- **Gas limits.** The source may meter gas in other units (pallet-revive: billions for a
  transfer). The `mirror` kernel cuts each gas limit to half a block, 15 000 000. Only this
  tool's kernel does; never run a chain with it.
- **Accounts funded outside Ethereum transactions.** Native transfers do not show in the
  blocks. Name such accounts with an amount, and they start with it.
- **Balances.** Transactions pay no fee here, so balances of the chain's own token drift from
  the source's. Contracts that read them can differ.
- **One validator, in process.** It checks execution, not consensus or networking.
- Only type 2 transactions are read so far.

This directory is a cargo workspace of its own, so the `mirror` feature of `orange-node` never
reaches a build of the `orange` command.
