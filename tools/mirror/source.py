#!/usr/bin/env python3
"""Reads an EVM chain over JSON-RPC and writes what orange-mirror takes.

usage: source.py <rpc url> <address[=wei],...> [--receipts <out.json>] [--follow <seconds>]

The addresses are the accounts orange starts with: at their balance in block
0, or at the wei given, for one funded later by something that is not an
Ethereum transaction and so is not in the blocks (a native transfer).

Writes the genesis line, then one line per block, to standard output. Only
reads the chain. The signed bytes of each transaction are rebuilt from its
fields; orange-mirror refuses one whose hash does not match. With --follow it
keeps on with new blocks for that many seconds after it reached the head.
"""
import argparse
import json
import sys
import time
import urllib.request

BATCH = 100


class Chain:
    def __init__(self, url):
        self.url = url

    def __call__(self, calls):
        body = json.dumps([{"jsonrpc": "2.0", "id": i, "method": m, "params": p} for i, (m, p) in enumerate(calls)])
        request = urllib.request.Request(self.url, body.encode(), {"content-type": "application/json"})
        answers = json.load(urllib.request.urlopen(request, timeout=60))
        return [a["result"] for a in sorted(answers, key=lambda a: a["id"])]


def big_endian(n):
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def header(short, n):
    if n < 56:
        return bytes([short + n])
    size = big_endian(n)
    return bytes([short + 55 + len(size)]) + size


def string(x):
    return x if len(x) == 1 and x[0] < 128 else header(0x80, len(x)) + x


def array(items):
    body = b"".join(items)
    return header(0xC0, len(body)) + body


def integer(x):
    return string(big_endian(int(x, 16)))


def data(x):
    return string(bytes.fromhex((x or "0x")[2:]))


def raw(t):
    """The signed bytes of a type 2 transaction."""
    if t["type"] != "0x2":
        raise SystemExit(f"{t['hash']}: transaction type {t['type']} is not supported yet")
    access = array([array([data(a["address"]), array([data(k) for k in a["storageKeys"]])]) for a in t["accessList"]])
    ints = [integer(t[k]) for k in ("chainId", "nonce", "maxPriorityFeePerGas", "maxFeePerGas", "gas")]
    tail = [integer(t[k]) for k in ("yParity", "r", "s")]
    return "0x02" + array([*ints, data(t["to"]), integer(t["value"]), data(t["input"]), access, *tail]).hex()


def genesis(chain, accounts):
    """The genesis line; `accounts` is "0x..[=wei],...", the source's balance without an amount."""
    given = dict((a.split("=") + [None])[:2] for a in accounts.split(","))
    funded = [a for a, wei in given.items() if wei is None]
    chain_id, first, *balances = chain(
        [("eth_chainId", []), ("eth_getBlockByNumber", ["0x1", False])]
        + [("eth_getBalance", [a, "0x0"]) for a in funded]
    )
    return {
        "chainId": int(chain_id, 16),
        "time": int(first["timestamp"], 16) - 1,
        "alloc": given | {a: str(int(b, 16)) for a, b in zip(funded, balances)},
    }


def blocks(chain, first, last):
    for b in chain([("eth_getBlockByNumber", [hex(n), True]) for n in range(first, last + 1)]):
        txs = sorted(b["transactions"], key=lambda t: int(t["transactionIndex"], 16))
        yield {"number": int(b["number"], 16), "timestamp": int(b["timestamp"], 16),
               "txs": [{"hash": t["hash"], "raw": raw(t)} for t in txs]}


def main():
    args = argparse.ArgumentParser()
    args.add_argument("url")
    args.add_argument("funded")
    args.add_argument("--receipts")
    args.add_argument("--follow", type=float, default=0)
    args = args.parse_args()
    chain = Chain(args.url)
    print(json.dumps(genesis(chain, args.funded)))
    height, hashes, last, end = 0, [], 0, None
    while True:
        head = int(chain([("eth_blockNumber", [])])[0], 16)
        while height < head:
            top = min(height + BATCH, head)
            for b in blocks(chain, height + 1, top):
                if b["timestamp"] <= last:
                    print(f"block {b['number']}: timestamp not after its parent's", file=sys.stderr)
                last = b["timestamp"]
                hashes += [t["hash"] for t in b["txs"]]
                print(json.dumps(b))
            height = top
        sys.stdout.flush()
        end = end or time.time() + args.follow
        if time.time() >= end:
            break
        time.sleep(0.5)
    if args.receipts:
        got = []
        for i in range(0, len(hashes), BATCH):
            got += chain([("eth_getTransactionReceipt", [h]) for h in hashes[i:i + BATCH]])
        json.dump(got, open(args.receipts, "w"))
    print(f"{height} blocks, {len(hashes)} transactions", file=sys.stderr)


if __name__ == "__main__":
    main()
