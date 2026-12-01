#!/usr/bin/env bash
set -e
cd /tmp/entangle-invocation-occupancy
unit=/workspace/Entanglement/target/debug/deps/entangle_scheduler-fd69d6c91e10c20f
net=/workspace/Entanglement/target/debug/deps/remote_dispatch-e3638ca69b8271bc
"$unit" occupancy_prefers_less_busy_workers_without_double_counting_or_expiring_inventory --nocapture
"$unit" admission_metadata_preserves_the_legacy_inventory_size_limit --nocapture
"$net" ordinary_invocation_occupancy_is_visible_to_another_coordinator --exact --nocapture
