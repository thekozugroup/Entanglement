#!/usr/bin/env bash
# Rebuild image-dehaze.wasm from plugins/image-dehaze.
#
# The tests of `entangle image` run the real plugin. It is pre-built so that
# they do not need the wasm32-wasip2 target.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLUGIN="$HERE/../../../../plugins/image-dehaze"
. "$HERE/../../../../scripts/fixture-env.sh"
cd "$PLUGIN"
rustup target add wasm32-wasip2 --toolchain 1.91.1 >/dev/null 2>&1 || true
# Passed to cargo, so that the file copied below is the one cargo just wrote.
TARGET="${CARGO_TARGET_DIR:-target}"
rustup run 1.91.1 cargo build --locked --release --target wasm32-wasip2 --target-dir "$TARGET"
cp "$TARGET/wasm32-wasip2/release/entangle_image_dehaze.wasm" "$HERE/image-dehaze.wasm"
