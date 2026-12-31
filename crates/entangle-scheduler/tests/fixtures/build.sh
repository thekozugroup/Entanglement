#!/usr/bin/env bash
# Rebuild the wasm fixtures from plugins/* and copy them here.
#
# The integrity tests (tests/integrity_atc.rs) run the *real* stdlib metric
# components, and the streaming tests (tests/stream_atc.rs) the real
# stream-lines plugin, pre-built so the test suite does not need the
# wasm32-wasip2 target. Re-run this after changing plugins/metric-bleu-4,
# plugins/metric-numerical-l2-relative, plugins/metric-embedding-cosine,
# plugins/metric-image-ssim, plugins/metric-logprob-kl or plugins/stream-lines.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$HERE/../../../.."
. "$ROOT/scripts/fixture-env.sh"
rustup target add wasm32-wasip2 --toolchain 1.91.1 >/dev/null 2>&1 || true
for name in metric-bleu-4 metric-numerical-l2-relative metric-embedding-cosine metric-image-ssim metric-logprob-kl stream-lines; do
  crate="entangle_${name//-/_}"
  # --target-dir makes the file copied below the one cargo just wrote.
  (cd "$ROOT/plugins/$name" &&
    target="${CARGO_TARGET_DIR:-target}" &&
    rustup run 1.91.1 cargo build --locked --release --target wasm32-wasip2 --target-dir "$target" &&
    cp "$target/wasm32-wasip2/release/$crate.wasm" "$HERE/$name.wasm")
  ls -la "$HERE/$name.wasm"
done
