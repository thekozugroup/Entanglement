#!/usr/bin/env bash
# Rebuild image-dehaze.wasm from plugins/image-dehaze.
#
# The tests of `entangle image` run the real plugin. It is pre-built so that
# they do not need the wasm32-wasip2 target.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLUGIN="$HERE/../../../../plugins/image-dehaze"
cd "$PLUGIN"
cargo build --locked --release --target wasm32-wasip2
cp "${CARGO_TARGET_DIR:-target}/wasm32-wasip2/release/entangle_image_dehaze.wasm" \
  "$HERE/image-dehaze.wasm"
