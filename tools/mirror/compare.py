#!/usr/bin/env python3
"""Compares what transactions did on the source chain and on orange.

usage: compare.py <source receipts .json> <orange-mirror output .jsonl>

The source file is a JSON list of eth_getTransactionReceipt results. A
transaction matches when both chains gave it the same status, created the
same contract and emitted the same events in the same order. Gas is reported,
not compared: the chains meter it in different units.
"""
import collections
import json
import statistics
import sys


def events(logs):
    return [(l["address"].lower(), [t.lower() for t in l["topics"]], l["data"].lower()) for l in logs]


def main(source, mirrored):
    want = {r["transactionHash"]: r for r in json.load(open(source))}
    got = {}
    for line in open(mirrored):
        r = json.loads(line)
        if "hash" in r:
            got[r["hash"]] = r
    kinds, shown = collections.Counter(), 0
    for tx, w in want.items():
        g = got.get(tx)
        if g is None:
            kind = "not replayed"
        elif not g["ran"]:
            kind = "refused by orange"
        elif g["status"] != int(w["status"], 16):
            kind = "different status"
        elif int(w["status"], 16) and (g["contract"] or None) != ((w.get("contractAddress") or "").lower() or None):
            kind = "different contract address"
        elif events(g["logs"]) != events(w["logs"]):
            kind = "different events"
        else:
            kind = "match"
        kinds[kind] += 1
        if kind not in ("match", "not replayed") and shown < 25:
            shown += 1
            print(f"block {int(w['blockNumber'], 16)} {tx} to {w['to']}: {kind}")
    compared = sum(kinds.values()) - kinds["not replayed"]
    print(dict(kinds))
    if compared:
        print(f"matched {kinds['match']} of {compared} ({100 * kinds['match'] / compared:.2f}%)")
        gas = [g["gasUsed"] for g in got.values()]
        ms = [g["blockMicros"] / 1000 for g in got.values() if "blockMicros" in g]
        print(f"orange gas per transaction: median {statistics.median(gas):.0f}, highest {max(gas)}")
        print(f"orange time per block with transactions: median {statistics.median(ms):.2f} ms, highest {max(ms):.2f} ms")
    return kinds["match"] != compared


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
