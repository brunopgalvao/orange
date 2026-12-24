#!/usr/bin/env python3
"""Writes the file-id vectors of spec 24 §2 to
crates/orange-abi/tests/vectors/files.json.

An implementation of its own, from the text of the spec and with its own
keccak256, so that the Rust code is checked against something it did not
produce. It hashes 16 MiB in plain Python and takes a few minutes.
"""

import json
import pathlib

CHUNK = 65_536
MASK = (1 << 64) - 1


def round_constants():
    out, lfsr = [], 1
    for _ in range(24):
        rc = 0
        for j in range(7):
            if lfsr & 1:
                rc |= 1 << ((1 << j) - 1)
            lfsr = (lfsr << 1) ^ (0x171 if lfsr & 0x80 else 0)
        out.append(rc)
    return out


def lanes():
    """The rho rotation and pi destination of each lane, in chain order."""
    out, x, y = [], 1, 0
    for t in range(24):
        x, y = y, (2 * x + 3 * y) % 5
        out.append((x + 5 * y, ((t + 1) * (t + 2) // 2) % 64))
    return out


RC, LANES = round_constants(), lanes()


def permute(a):
    for rc in RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        for x in range(5):
            r = c[(x + 1) % 5]
            d = c[x - 1] ^ (((r << 1) | (r >> 63)) & MASK)
            for y in range(0, 25, 5):
                a[x + y] ^= d
        carried = a[1]
        for lane, turn in LANES:
            moved = ((carried << turn) | (carried >> (64 - turn))) & MASK
            carried, a[lane] = a[lane], moved
        for y in range(0, 25, 5):
            row = a[y : y + 5]
            for x in range(5):
                a[x + y] = row[x] ^ (~row[(x + 1) % 5] & MASK & row[(x + 2) % 5])
        a[0] ^= rc


def keccak(data):
    rate = 136
    pad = rate - len(data) % rate
    data = data + (b"\x81" if pad == 1 else b"\x01" + bytes(pad - 2) + b"\x80")
    a = [0] * 25
    for at in range(0, len(data), rate):
        for i in range(17):
            a[i] ^= int.from_bytes(data[at + 8 * i : at + 8 * i + 8], "little")
        permute(a)
    return b"".join(w.to_bytes(8, "little") for w in a[:4])


assert keccak(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"


def levels(leaves):
    out = [leaves]
    while len(out[-1]) > 1:
        row = out[-1]
        up = [keccak(b"\x01" + row[i] + row[i + 1]) for i in range(0, len(row) - 1, 2)]
        out.append(up + row[len(row) & ~1 :])
    return out


def proof(tree, index):
    out = []
    for row in tree[:-1]:
        if index ^ 1 < len(row):
            out.append("0x" + row[index ^ 1].hex())
        index //= 2
    return out


def vector(length):
    content = (bytes(range(251)) * (length // 251 + 1))[:length]
    chunks = [content[i : i + CHUNK] for i in range(0, length, CHUNK)]
    tree = levels([keccak(b"\x00" + c) for c in chunks])
    root = tree[-1][0]
    file_id = keccak(keccak(b"orange-file-v1") + length.to_bytes(32, "big") + root)
    last = len(chunks) - 1
    return {
        "length": length,
        "chunks": len(chunks),
        "root": "0x" + root.hex(),
        "id": "0x" + file_id.hex(),
        "proofs": [
            {"index": i, "leaf": "0x" + tree[0][i].hex(), "proof": proof(tree, i)}
            for i in sorted({0, last // 2, last})
        ],
    }


def main():
    lengths = [1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK + 1, 5 * CHUNK, 7 * CHUNK - 9, 256 * CHUNK]
    vectors = {
        "content": "byte i of a file is i mod 251",
        "tag": "0x" + keccak(b"orange-file-v1").hex(),
        "files": [vector(n) for n in lengths],
    }
    out = pathlib.Path(__file__).parent.parent / "crates/orange-abi/tests/vectors/files.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(vectors, indent=2) + "\n")


if __name__ == "__main__":
    main()
