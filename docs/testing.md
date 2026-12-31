# Acceptance scripts

`cargo test` runs the daemon and the CLI on one machine, with addresses of that
machine and stand-ins for Docker and Tailscale. The scripts in
`scripts/acceptance` use separate networks, a tailnet of their own and a real
Docker daemon. They are too slow and need too many rights for every push:
`.github/workflows/acceptance.yml` runs them each week, and by hand from the
Actions tab.

| Script | What it checks | Needs | Time |
|--------|----------------|-------|------|
| `lan.py` | Discovery with mDNS, pairing with the code, tasks and streams between devices on one LAN, recovery from faults, what works behind NAT, and a relay between two devices behind NAT | Linux, root, `ip`, `iptables`; the example `relay` of `entangle-mesh-iroh` | 4 min |
| `tailnet.py` | Pairing, tasks and streams over `mesh.tailscale` and recovery from faults, with Headscale and two `tailscaled` containers | Linux, root, Docker, `/dev/net/tun`, `nsenter`, `openssl` | 2 min |
| `docker-plugin.py` | Every operation of `plugins/docker` and what its `docker.toml` refuses | Linux, Docker, cargo | 1 min, plus the build of the plugin |
| `release-archive.py` | Checksums, content and programs of a release archive, and the steps of [tutorial.md](tutorial.md) with these programs | Linux, `readelf`, cargo with the `wasm32-wasip2` target; `b3sum` for the BLAKE3 file | 1 min, plus the build of the plugin |

All need Python 3.11 or newer and nothing outside its standard library.

## Run

```bash
cargo build -p entangle-cli -p entangle-bin
cargo build -p entangle-mesh-iroh --example relay   # the relay server of lan.py
sudo scripts/acceptance/lan.py
sudo scripts/acceptance/tailnet.py
scripts/acceptance/docker-plugin.py
scripts/acceptance/release-archive.py --build-from target/debug
scripts/acceptance/release-archive.py entanglement-v0.1.0-x86_64-unknown-linux-gnu.tar.gz
```

`--bin-dir DIR` takes `entangle` and `entangled` from another directory than
`target/debug`. `--json FILE` writes the checks, the measured times and the
facts found to a file. `--keep` leaves the temporary directory with the homes
and logs of the nodes. `lan.py --part lan`, `--part nat` and `--part relay` run one part.
The exit status is 0 if every check passed.

The scripts use `DOCKER_HOST` if it is set. The Docker daemon must run on the
same machine: `tailnet.py` starts `entangled` in the network of a container, and
the plugin speaks only to a Unix socket. The containers, networks and namespaces
of a run have names that begin with `ent-acc-`. The script removes them at its
end, also after an error or Ctrl-C, together with the images it pulled. After
`kill -9` they stay; `docker ps --all --filter name=ent-acc-` and
`ip netns list` show them.

`release-archive.py --build-from` makes the archive with
`scripts/release/package.py` and accepts programs that need the glibc of this
machine. A given archive must start on the glibc that releases promise.

## Recovery times

`lan.py` and `tailnet.py` cause a fault and repeat a task until it succeeds
again. They fail if this takes longer than a limit, and print the reason for
each limit next to the measured time.

| After | LAN | Tailnet |
|-------|-----|---------|
| Restart of the worker's daemon | 1.3 s | 0.2 s |
| Restart of the submitter's daemon | 0.4 s | 0.2 s |
| SIGKILL of the worker's daemon during a task, and a new start | 1.4 s | 0.4 s |
| Restart of `tailscaled` | | 15.3 s |
| 20 s without network | 0.1 s | 17.1 s |
| `tailscale logout` and login of the worker | | 11.7 s |
| Another IP address of the worker | 1.9 s | |
| Restart of the relay (devices behind NAT) | 16.7 s | |

These are the longest times of at least three runs on a busy machine.

On a LAN the worker's daemon takes another port when it starts, unless
`[scheduler] bind` names one. A task that begins before the new address is
announced tries the old one and changes to the new one when it is announced.
The limit for this, 13 s, is below the 15 s after which an attempt to the old
address ends.

## Devices behind NAT

Entanglement does not traverse NAT without a relay. `lan.py` puts devices behind
routers with masquerading, sets `[scheduler] relay = false`, and finds:

| From | To | Works |
|------|----|-------|
| Device behind NAT | Public address | Yes, and the public device can use the same connection for its own tasks |
| Public address | Device behind NAT | No |
| Public address | Device behind NAT whose daemon has the public address in `[scheduler] peers` | Yes, while the router remembers the connection |
| Device behind NAT | Device behind another NAT | No |
| Device behind NAT | Device behind another NAT with a forwarded UDP port | Yes |

A daemon contacts the peers in its address book every 60 s to measure the round
trip. This opens its router for packets from their addresses and explains the
third line. Do not rely on it: routers differ in how long they remember a
connection. For two devices behind NAT, use a tailnet, forward a UDP port, or
use a relay: copy the address with its `?relay=` part from `entangle diag mesh`
([operations.md §20](operations.md#20-transport-selection-local-tailscale-iroh),
"Relays").

The relay part of `lan.py` does that for two devices, each behind a router, with
a relay server of its own at a public address: a task runs in each direction,
no task runs while the relay is stopped, and tasks run again after it has been
started. Not tested: the public relays, a relay with TLS, streams over a relay,
and whether the devices change to a direct path.

## Tests of the scripts

`python3 -m unittest discover -s scripts/tests` tests the shared functions in
`scripts/acceptance/lib.py` without a network or Docker.
