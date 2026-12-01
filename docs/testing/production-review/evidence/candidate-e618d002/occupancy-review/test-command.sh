#!/usr/bin/env bash
set -u
cd /tmp/entangle-invocation-occupancy || exit 1
. /tmp/entangle-release-followup/env.sh
export CARGO_TARGET_DIR=/workspace/Entanglement/target CARGO_BUILD_JOBS=1
timeout --signal=INT --kill-after=10s 240s cargo test --offline --locked -j 1 -p entangle-scheduler --lib --test remote_dispatch --no-run
status=$?
printf 'compile exit %s\n' "$status"
exit "$status"
