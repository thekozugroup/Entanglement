#!/usr/bin/env bash
set -euo pipefail
cd /workspace/Entanglement
. /tmp/entangle-onboard-promotion-review-a727cv7e/scheduler-env.sh
D=/tmp/ent-independent-occupancy-comparison
deps=examples/hello-world/target/wasm32-wasip2/release/deps
nice -n 15 rustc --edition=2021 --crate-type cdylib --target wasm32-wasip2 -C opt-level=s -C strip=symbols -L dependency="$deps" -L dependency=examples/hello-world/target/release/deps --extern entangle_sdk="$deps/libentangle_sdk-2c7a5d131a467abe.rlib" "$D/histogram.rs" -o "$D/histogram.wasm"
