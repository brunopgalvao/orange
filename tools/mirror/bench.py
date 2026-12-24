#!/usr/bin/env python3
"""Times the same blocks on orange and on a Polkadot SDK node.

usage: bench.py <blocks.jsonl> <orange-mirror> <mirror kernel> <out.json> --ranges 31-344,... [--runs 5]
                --node <binary> <chain spec> <base path> [node flags after --]

The node's side is `benchmark block`: executing a stored block on the state
before it, repeated in process, on a copy of its database (never the live
one), with its trie cache on. The block before each range warms the node up
and is left out: the node compiles its runtime during it. Orange's side is a
replay from the first block, `--runs` times, the median of each block; its
time covers more than the node's: taking the transactions, building the
block, executing it, certifying it and storing it.
Only blocks with transactions are compared.
"""
import argparse
import json
import re
import statistics
import subprocess
import sys

LINE = re.compile(r"Block (\d+) with\s+(\d+) tx used .*?\(\s*([\d,]+) of")


def quantiles(xs):
    xs = sorted(xs)
    return {"median": round(statistics.median(xs), 3), "p90": round(xs[int(len(xs) * .9)], 3), "total": round(sum(xs), 1)}


def main():
    args = argparse.ArgumentParser()
    for name in ("blocks", "mirror", "kernel", "out"):
        args.add_argument(name)
    args.add_argument("--ranges", required=True)
    args.add_argument("--runs", type=int, default=5)
    args.add_argument("--node", nargs=3, required=True)
    args.add_argument("flags", nargs="*")
    args = args.parse_args()
    ranges = [tuple(map(int, r.split("-"))) for r in args.ranges.split(",")]
    last = max(hi for _, hi in ranges)
    with open(args.blocks) as f:
        feed = "".join(line for line, _ in zip(f, range(last + 1)))
    orange, gas = {}, {}
    for _ in range(args.runs):
        out = subprocess.run([args.mirror, args.kernel], input=feed, capture_output=True, text=True, check=True).stdout
        run, used = {}, {}
        for r in map(json.loads, out.splitlines()):
            if "blockMicros" in r:
                run[r["block"]] = r["blockMicros"] / 1000
                used[r["block"]] = used.get(r["block"], 0) + r["gasUsed"]
        gas = used
        for b, ms in run.items():
            orange.setdefault(b, []).append(ms)
    node = {}
    for lo, hi in ranges:
        run = subprocess.run([args.node[0], "benchmark", "block", "--chain", args.node[1], "--base-path", args.node[2],
                              "--from", str(lo - 1), "--to", str(hi), "--repeat", str(args.runs), "--enable-trie-cache", *args.flags],
                             capture_output=True, text=True)
        found = LINE.findall(run.stdout + run.stderr)
        if run.returncode or len(found) != hi - lo + 2:
            sys.exit(f"node: {len(found)} of {hi - lo + 2} blocks\n{run.stderr[-1500:]}")
        node |= {int(b): int(ns.replace(",", "")) / 1e6 for b, _, ns in found[1:]}
    rows = [{"block": b, "gas": gas[b], "orangeMs": statistics.median(orange[b]), "nodeMs": node[b]}
            for b in sorted(node) if b in orange]
    result = {
        "blocks": len(rows), "runs": args.runs,
        "orangeMs": quantiles([r["orangeMs"] for r in rows]), "nodeMs": quantiles([r["nodeMs"] for r in rows]),
        "medianRatio": round(statistics.median(r["nodeMs"] / r["orangeMs"] for r in rows), 2),
        "emptyNodeMs": quantiles([ms for b, ms in node.items() if b not in orange]) if len(node) > len(rows) else None,
        "rows": rows,
    }
    json.dump(result, open(args.out, "w"), indent=1)
    print(json.dumps({k: v for k, v in result.items() if k != "rows"}, indent=1))


if __name__ == "__main__":
    main()
