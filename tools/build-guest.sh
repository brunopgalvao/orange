#!/usr/bin/env bash
# Builds every guest program for the orange target (hello, the kernel, the
# example module, the two bridge modules, the file store, the precompile
# module and the conformance guest), refreshes the test fixtures and prints
# the ELF paths.
# The precompile module (spec 19) is built first and recompiled with the
# host's orange-recompile into guest/kernel/precompiles.orange, which the kernel
# and the conformance guest embed. The kernel is built twice: as is, and with
# the `upgrade-test` feature, the next kernel version the upgrade tests switch to.
# The example module `counter` (spec 16) becomes the module tests' fixture,
# the bridge's two modules (spec 18) the bridge tests', and `file-store`
# (spec 24) the file tests'. `kernel_running.orange` is not built here: it is
# the older kernel the upgrade tests start a chain on, and stays as it is
# (crates/orange-node/tests/upgrade.rs says when to replace it). The kernel embeds
# contracts/build/EthereumInbox.bin-runtime: run tools/build-contracts.sh first
# when the contracts change.
#
# Reproducible: the fixtures do not depend on where the repository is
# checked out. Cargo hashes the absolute path of a path dependency outside
# the guest workspace (the host crates under crates/) into its crate
# metadata, which steers code generation, so a build in another checkout
# gave other binaries and other gas. The script therefore copies the
# sources to one fixed directory, $BUILD below, and builds there, with
# home-directory paths remapped; a rebuild from any checkout with the same
# toolchain leaves `git status` clean. Builds from several checkouts take
# turns on a lock. The staging directory, target included, is removed at
# the end unless ORANGE_GUEST_KEEP=1 keeps it for faster rebuilds. /tmp is
# shared, so the lock and the staging directory must be this user's own
# (mode 0700): another user's could hold the build forever, or change the
# sources and binaries that become the fixtures.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd -P)
BUILD=/tmp/orange-guest-build
LOCK=$BUILD.lock
until mkdir -m 0700 "$LOCK" 2>/dev/null; do
    if [ -L "$LOCK" ] || { [ -e "$LOCK" ] && [ ! -O "$LOCK" ]; }; then
        echo "$LOCK: not a directory of this user's; remove it" >&2
        exit 1
    fi
    echo "waiting for another guest build ($LOCK)" >&2
    sleep 5
done
trap 'rmdir "$LOCK"' EXIT
mkdir -m 0700 "$BUILD" 2>/dev/null || true
if [ -L "$BUILD" ] || [ ! -d "$BUILD" ] || [ ! -O "$BUILD" ]; then
    echo "$BUILD: not a directory of this user's; remove it" >&2
    exit 1
fi
chmod 0700 "$BUILD"
cleanup() {
    [ "${ORANGE_GUEST_KEEP:-0}" = 1 ] || rm -rf "$BUILD"
    rmdir "$LOCK"
}
trap cleanup EXIT
rsync -a --delete --exclude /.git --exclude /target --exclude /guest/target \
    --exclude /.downloads --exclude /.conformance --exclude /coverage --exclude /.claude \
    "$ROOT/" "$BUILD/"
cd "$BUILD/guest"
OBJCOPY=$(dirname "$(rustup which rustc)")/../lib/rustlib/$(rustc -vV | sed -n "s/host: //p")/bin/rust-objcopy
REMAP="target.riscv64imac-unknown-none-elf.rustflags=[\"--remap-path-prefix=$HOME=/home\"]"
OUT=target/riscv64imac-unknown-none-elf/release
FIX=$ROOT/crates
cargo build --config "$REMAP" --release -p precompiles "$@"
(cd "$BUILD" && cargo run --release -q -p orange-recompile -- "guest/$OUT/precompiles" guest/kernel/precompiles.orange)
cp kernel/precompiles.orange "$ROOT/guest/kernel/precompiles.orange"
cargo build --config "$REMAP" --release -p kernel --features upgrade-test "$@"
"$OBJCOPY" --strip-debug "$OUT/kernel" "$FIX/orange-node/tests/fixtures/kernel_v2.elf"
cargo build --config "$REMAP" --release "$@"
ls -1 "$OUT/hello" "$OUT/kernel" "$OUT/counter" "$OUT/eth-light-client" "$OUT/eth-message-verifier" "$OUT/file-store" "$OUT/precompiles" "$OUT/evm-conformance"
cp "$OUT/hello" "$FIX/orange-recompile/tests/fixtures/hello.elf"
"$OBJCOPY" --strip-debug "$OUT/kernel" "$FIX/orange-node/tests/fixtures/kernel.elf"
"$OBJCOPY" --strip-debug "$OUT/counter" "$FIX/orange-node/tests/fixtures/counter.elf"
"$OBJCOPY" --strip-debug "$OUT/eth-light-client" "$FIX/orange-node/tests/fixtures/eth-light-client.elf"
"$OBJCOPY" --strip-debug "$OUT/eth-message-verifier" "$FIX/orange-node/tests/fixtures/eth-message-verifier.elf"
"$OBJCOPY" --strip-debug "$OUT/file-store" "$FIX/orange-node/tests/fixtures/file-store.elf"
mkdir -p "$FIX/orange-conformance/tests/fixtures"
"$OBJCOPY" --strip-debug "$OUT/evm-conformance" "$FIX/orange-conformance/tests/fixtures/evm-conformance.elf"
echo "fixtures refreshed"
