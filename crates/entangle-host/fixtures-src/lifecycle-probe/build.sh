#!/usr/bin/env bash
# Build lifecycle-probe.wasm and place it under crates/entangle-host/tests/fixtures/.
#
# Uses `rustup run 1.91.1`, the release that rust-toolchain.toml pins, so that the
# rustup-managed toolchain is used (Homebrew rustc lacks the wasm32-wasip2 standard
# library).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"
rustup target add wasm32-wasip2 --toolchain 1.91.1 >/dev/null 2>&1 || true
rustup run 1.91.1 cargo build --locked --release --target wasm32-wasip2
TARGET="${CARGO_TARGET_DIR:-target}"
DEST="$HERE/../../tests/fixtures"
mkdir -p "$DEST"
cp "$TARGET/wasm32-wasip2/release/lifecycle_probe.wasm" "$DEST/lifecycle-probe.wasm"
ls -la "$DEST/lifecycle-probe.wasm"
echo "built $DEST/lifecycle-probe.wasm"
