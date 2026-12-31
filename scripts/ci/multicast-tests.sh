#!/usr/bin/env bash
# Runs the tests that need multicast, which `cargo test` skips. They run in a
# network namespace of their own: the network of the host does not change, and
# no other machine on the LAN takes part.
#
# Linux only. Needs cargo-nextest, ip (iproute2) and either root or unprivileged
# user namespaces. Exit status: 0 the tests passed, 3 the machine does not allow
# the namespace, anything else a failure.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

# The test programs with such tests, and how many of those there are at least.
# The count notices a test that was renamed away or lost its `#[ignore]`.
select=(
  --locked
  --package entangle-mesh-local --test discovery
  --package entangle-bin --test lan_announce
  --package entangle-pairing --test loopback_pairing
)
at_least=7

# Loopback, and one interface with an address and the default route, over which
# the multicast packets go. A transport on ::1 is announced over loopback, where
# Linux has no IPv6 multicast route, so the mDNS group gets a local route there.
network='set -e
ip link set lo up
ip link add v0 type veth peer name v1
ip addr add 10.77.0.1/24 dev v0
ip link set v0 up multicast on
ip link set v1 up
ip route add default dev v0
if [ -n "$(ip -6 addr show dev lo 2>/dev/null)" ]; then
  ip -6 route add local ff02::fb/128 dev lo table local
fi'

if [ "$(id -u)" = 0 ]; then
  namespace=(unshare --net)
else
  namespace=(unshare --user --map-root-user --net)
fi

# Tried before the build, so that a machine that cannot do it says so at once.
if ! why=$("${namespace[@]}" sh -c "$network" 2>&1); then
  echo "multicast-tests: no test ran, because this machine does not allow a private network namespace (root or unprivileged user namespaces): ${why%%$'\n'*}" >&2
  exit 3
fi

# The namespace reaches no registry, so everything is built before.
cargo nextest run --no-run "${select[@]}"

list=$(cargo nextest list "${select[@]}" --run-ignored only --message-format oneline)
found=$(grep -c . <<<"$list" || true)
if [ "$found" -lt "$at_least" ]; then
  echo "multicast-tests: found $found ignored tests, expected at least $at_least" >&2
  exit 1
fi

# One test at a time: they share the network. Without ::1 one test passes and
# leaves out its IPv6 case, which nextest does not show, so this says it.
"${namespace[@]}" sh -c "$network"'
if [ -z "$(ip -6 addr show dev lo 2>/dev/null)" ]; then
  echo "multicast-tests: no ::1 here, so manual_bound_transports_are_seen_at_their_addresses does not test IPv6" >&2
fi
exec "$@"' sh \
  cargo nextest run --offline "${select[@]}" --run-ignored only --test-threads 1 --no-fail-fast
