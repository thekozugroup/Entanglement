#!/bin/sh
set -eu
umask 022
export HOME=/private/58e8db17-arm/home CARGO_HOME=/private/58e8db17-arm/cargo CARGO_TARGET_DIR=/private/58e8db17-arm/target
export CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true
export PATH=/private/58e8db17-arm/toolchain/bin:/usr/bin:/bin
export TARGET=aarch64-unknown-linux-gnu
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc
export CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc CXX_aarch64_unknown_linux_gnu=aarch64-linux-gnu-g++ AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER='/qemu-aarch64 -L /usr/aarch64-linux-gnu'
test "$(id -u)" -eq 65534
test "$(wc -l </proc/net/route)" -eq 1
test -d "$CARGO_TARGET_DIR"
mkdir -p "$HOME" "$CARGO_HOME/registry"
test "$(readlink "$CARGO_HOME/registry/cache")" = /inputs/followup-registry/cache
test "$(readlink "$CARGO_HOME/registry/index")" = /inputs/followup-registry/index
cd /inputs/58e8db17-arm/source
git config --global --add safe.directory /inputs/58e8db17-arm/source
git rev-parse HEAD
rustc -vV
cargo -V
rustc --print target-libdir --target "$TARGET"
sha256sum Cargo.lock
cargo clean --release --locked --offline --target "$TARGET" -p entangle-types -p entangle-manifest -p entangle-signing -p entangle-wit -p entangle-host -p entangle-broker -p entangle-ipc -p entangle-core -p entangle-runtime -p entangle-sdk -p entangle-cli -p entangle-bin -p entangle-mesh-local -p entangle-mesh-iroh -p entangle-mesh-tailscale -p entangle-oci -p cargo-entangle -p xtask -p entangle-atc-matrix -p entangle-rpc -p entangle-peers -p entangle-pairing -p entangle-biscuits -p entangle-scheduler -p entangle-observability -p entangle-agent-host -p entangle-bench
for executable in entangle entangled cargo-entangle xtask; do
    test ! -e "$CARGO_TARGET_DIR/$TARGET/release/$executable"
done
cargo build --message-format=json-render-diagnostics --release --workspace --bins --locked --target aarch64-unknown-linux-gnu --offline
