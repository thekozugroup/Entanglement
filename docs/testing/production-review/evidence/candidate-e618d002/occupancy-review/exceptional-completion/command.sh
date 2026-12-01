#!/usr/bin/env bash
set -euo pipefail
cd /tmp/entangle-occupancy-source-review
source /tmp/entangle-release-followup/env.sh
export RUSTUP_TOOLCHAIN=1.91 CARGO_BUILD_JOBS=1
python3 link.py
./cancel_timeout /workspace/Entanglement/docs/testing/production-review/evidence/candidate-58e8db17/unary-worker-occupancy
