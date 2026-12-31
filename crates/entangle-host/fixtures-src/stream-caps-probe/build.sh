#!/usr/bin/env bash
# Build stream-caps-probe.wasm and place it under crates/entangle-host/tests/fixtures/.
#
# Uses `rustup run 1.91.1`, the release that rust-toolchain.toml pins, so that the
# rustup-managed toolchain is used (Homebrew rustc lacks the wasm32-wasip2 standard
# library).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$HERE"
. "$HERE/../../../../scripts/fixture-env.sh"
rustup target add wasm32-wasip2 --toolchain 1.91.1 >/dev/null 2>&1 || true
# Passed to cargo, so that the file copied below is the one cargo just wrote.
TARGET="${CARGO_TARGET_DIR:-target}"
rustup run 1.91.1 cargo build --locked --release --target wasm32-wasip2 --target-dir "$TARGET"
DEST="$HERE/../../tests/fixtures"
mkdir -p "$DEST"
cp "$TARGET/wasm32-wasip2/release/stream_caps_probe.wasm" "$DEST/stream-caps-probe.wasm"
ls -la "$DEST/stream-caps-probe.wasm"
echo "built $DEST/stream-caps-probe.wasm"
