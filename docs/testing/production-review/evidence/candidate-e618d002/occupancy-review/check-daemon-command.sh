#!/usr/bin/env bash
set -u
cd /tmp/entangle-invocation-occupancy || exit 1
. /tmp/entangle-release-followup/env.sh
export CARGO_TARGET_DIR=/workspace/Entanglement/target CARGO_BUILD_JOBS=1
timeout --signal=INT --kill-after=10s 100s cargo check --offline --locked -j 1 -p entangle-bin --bin entangled
status=$?
printf 'daemon check exit %s\n' "$status"
exit "$status"
