#!/usr/bin/env bash
# Regenerates Caller.bin (creation code) and, for each contract here, its
# .runtime (deployed code), all hex without 0x, from the Solidity sources.
# The modules themselves, counter.elf and file-store.elf, come from
# tools/build-guest.sh.
# Usage: build.sh <path to solc 0.8.28>
set -euo pipefail
cd "$(dirname "$0")"
SOLC=${1:?usage: build.sh <path to solc 0.8.28>}
"$SOLC" --version | grep -q "0\.8\.28" || { echo "need solc 0.8.28" >&2; exit 1; }
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
"$SOLC" --bin --bin-runtime --metadata-hash none -o "$OUT" --overwrite Caller.sol
"$SOLC" --bin-runtime --optimize --metadata-hash none -o "$OUT" --overwrite FileGateway.sol
tr -d '\n' < "$OUT/Caller.bin" > Caller.bin
for name in Caller FileGateway; do
    tr -d '\n' < "$OUT/$name.bin-runtime" > "$name.runtime"
done
echo "fixtures refreshed"
