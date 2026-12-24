#!/usr/bin/env python3
"""Keeps an orange chain in lock-step with another EVM chain and compares them.

usage: lockstep.py <rpc url> <funded accounts> <orange-mirror> <mirror kernel> <directory> [--seconds <n>]

Runs every finalized block of the source on orange, from the first, then each
new one as it is finalized, and compares every transaction (compare.py). Only
reads the source. The directory keeps:

  blocks.jsonl     the source's genesis line and blocks, so that a restart
                   replays them from disk and fetches only what is missing
  results.jsonl    what each transaction did on orange, with the verdict
  mismatches.jsonl the transactions the chains disagree on, with both receipts
  status.json      heights, lag, counts and timings, rewritten as it goes

Without --seconds it runs until it is stopped. Exits with 1 when the chains
disagreed on a transaction.
"""
import argparse
import collections
import json
import os
import queue
import statistics
import subprocess
import sys
import threading
import time
import urllib.error

import compare
import source


def write(path, value):
    with open(path + ".new", "w") as f:
        json.dump(value, f, indent=1)
        f.write("\n")
    os.replace(path + ".new", path)


def saved(path):
    """The complete lines of a file of an earlier run; a torn last one is cut off."""
    if not os.path.exists(path):
        return []
    text = open(path).read()
    whole = text[:text.rfind("\n") + 1]
    if whole != text:
        with open(path, "w") as f:
            f.write(whole)
    return whole.splitlines()


class Lockstep:
    def __init__(self, args):
        self.chain = source.Chain(args.url)
        self.dir = args.directory
        self.kinds = collections.Counter()
        self.ms = collections.deque(maxlen=1000)
        self.sent = self.source_head = self.last_tx_block = 0
        self.answers = queue.Queue()
        os.makedirs(self.dir, exist_ok=True)
        self.lines = saved(self.path("blocks.jsonl"))
        self.log = open(self.path("blocks.jsonl"), "a")
        if not self.lines:
            self.lines = [json.dumps(source.genesis(self.chain, args.funded))]
            self.log.write(self.lines[0] + "\n")
        self.results = open(self.path("results.jsonl"), "w")
        self.mismatches = open(self.path("mismatches.jsonl"), "w")
        self.orange = subprocess.Popen([args.mirror, args.kernel], stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, text=True)
        threading.Thread(target=self.read, daemon=True).start()
        self.orange.stdin.write(self.lines.pop(0) + "\n")

    def path(self, name):
        return os.path.join(self.dir, name)

    def read(self):
        for line in self.orange.stdout:
            self.answers.put(json.loads(line))
        self.answers.put(None)

    def run(self, blocks):
        """Runs blocks on orange, then compares their transactions."""
        for b in blocks:
            if b["number"] != self.sent + 1:
                raise SystemExit(f"block {b['number']} after {self.sent}")
            self.orange.stdin.write(json.dumps(b) + "\n")
            self.sent = b["number"]
        self.orange.stdin.flush()
        hashes = [t["hash"] for b in blocks for t in b["txs"]]
        if not hashes:
            return
        receipts = self.retry(lambda: self.chain([("eth_getTransactionReceipt", [h]) for h in hashes]))
        for want in receipts:
            got = self.answers.get()
            if got is None:
                raise SystemExit("orange-mirror stopped")
            if got["hash"] != want["transactionHash"]:
                raise SystemExit(f"orange answered {got['hash']} for {want['transactionHash']}")
            got["verdict"] = compare.verdict(want, got)
            self.kinds[got["verdict"]] += 1
            self.last_tx_block = got["block"]
            if "blockMicros" in got:
                self.ms.append(got["blockMicros"] / 1000)
            self.results.write(json.dumps(got) + "\n")
            if got["verdict"] != "match":
                self.mismatches.write(json.dumps({"source": want, "orange": got}) + "\n")
                self.mismatches.flush()
                print(f"block {got['block']} {got['hash']}: {got['verdict']}", file=sys.stderr)

    def retry(self, ask):
        """The source may be restarting: asks until it answers."""
        while True:
            try:
                return ask()
            except (urllib.error.URLError, OSError, KeyError, json.JSONDecodeError) as e:
                print(f"source: {e!r}, trying again", file=sys.stderr)
                time.sleep(5)

    def status(self):
        write(self.path("status.json"), {
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "sourceFinalized": self.source_head,
            "orangeHead": self.sent,
            "behind": max(0, self.source_head - self.sent),
            "transactions": sum(self.kinds.values()),
            "verdicts": dict(self.kinds),
            "lastBlockWithTransactions": self.last_tx_block,
            "medianBlockMs": round(statistics.median(self.ms), 3) if self.ms else None,
        })
        self.results.flush()
        self.log.flush()

    def finalized(self):
        head = self.chain([("eth_getBlockByNumber", ["finalized", False])])[0]
        return int(head["number"], 16)

    def follow(self, seconds):
        for i in range(0, len(self.lines), source.BATCH):
            self.run([json.loads(line) for line in self.lines[i:i + source.BATCH]])
            self.status()
        self.lines, end = [], time.time() + seconds
        while time.time() < end:
            self.source_head = self.retry(self.finalized)
            while self.sent < self.source_head and time.time() < end:
                top = min(self.sent + source.BATCH, self.source_head)
                got = self.retry(lambda: list(source.blocks(self.chain, self.sent + 1, top)))
                self.run(got)
                self.log.writelines(json.dumps(b) + "\n" for b in got)
                self.status()
            self.status()
            time.sleep(1)


def main():
    args = argparse.ArgumentParser()
    for name in ("url", "funded", "mirror", "kernel", "directory"):
        args.add_argument(name)
    args.add_argument("--seconds", type=float, default=float("inf"))
    args = args.parse_args()
    lockstep = Lockstep(args)
    try:
        lockstep.follow(args.seconds)
    except KeyboardInterrupt:
        pass
    lockstep.status()
    print(open(lockstep.path("status.json")).read(), end="")
    return set(lockstep.kinds) - {"match"} != set()


if __name__ == "__main__":
    sys.exit(main())
