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
test ! -e "$CARGO_TARGET_DIR"
mkdir -p "$HOME" "$CARGO_HOME/registry"
ln -s /inputs/followup-registry/cache "$CARGO_HOME/registry/cache"
ln -s /inputs/followup-registry/index "$CARGO_HOME/registry/index"
cd /inputs/58e8db17-arm/source
git config --global --add safe.directory /inputs/58e8db17-arm/source
git rev-parse HEAD
rustc -vV
cargo -V
rustc --print target-libdir --target "$TARGET"
sha256sum Cargo.lock
cargo build --message-format=json-render-diagnostics --release --workspace --bins --locked --target aarch64-unknown-linux-gnu --offline
