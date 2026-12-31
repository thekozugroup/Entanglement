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
| `vm.py` | Limits of native plugins and agent sessions by control groups, `packaging/entangled.service`, Ubuntu's restriction of user namespaces, and a kernel without Landlock, in a [virtual machine](#virtual-machine) | Linux on x86-64, root, `qemu-system-x86_64`, `mmdebstrap`, `mke2fs`, `rustc`; the test programs. KVM is used if it is there | 40 min without KVM |
| `release-archive.py` | Checksums, content and programs of a release archive, and the steps of [tutorial.md](tutorial.md) with these programs | Linux, `readelf`, cargo with the `wasm32-wasip2` target; `b3sum` for the BLAKE3 file | 1 min, plus the build of the plugin |

All need Python 3.11 or newer and nothing outside its standard library.

## Run

```bash
cargo build -p entangle-cli -p entangle-bin
cargo build -p entangle-mesh-iroh --example relay   # the relay server of lan.py
sudo scripts/acceptance/lan.py
sudo --preserve-env=DOCKER_HOST scripts/acceptance/tailnet.py
scripts/acceptance/docker-plugin.py
scripts/acceptance/release-archive.py --build-from target/debug
scripts/acceptance/release-archive.py entanglement-v0.1.0-x86_64-unknown-linux-gnu.tar.gz
```

`--bin-dir DIR` takes `entangle` and `entangled` from another directory than
`debug` in the target directory of cargo (`CARGO_TARGET_DIR`, or `target`).
`lan.py` looks for the relay server at `examples/relay` in the same directory;
`--relay FILE` names another one. `--json FILE` writes the checks, the measured
times and the facts found to a file. `--keep` leaves the temporary directory
with the homes and logs of the nodes. `lan.py --part lan`, `--part nat` and
`--part relay` run one part. `docker-plugin.py` and `release-archive.py` compile
a plugin; with `--plugin-binary FILE` they sign a built one and need no cargo.
The exit status is 0 if every check passed.

The scripts use `DOCKER_HOST` if it is set. With its default settings `sudo`
removes this variable and `CARGO_TARGET_DIR`, so name what you use in
`--preserve-env`. The Docker daemon must run on the same machine: `tailnet.py`
starts `entangled` in the network of a container, and the plugin speaks only to
a Unix socket.

At its end, also after an error or Ctrl-C, a script stops its processes and
removes what it created, and the images it pulled. It prints `clean-up failed`
with the command for what it could not remove. An image stays, for example, if
a second run still uses it.

After `kill -9` everything stays. These commands show it; run them with the
rights that the script had:

```bash
grep -lz '^HOME=/tmp/ent-acc-' /proc/[0-9]*/environ      # daemons and their children
pgrep -af examples/relay                                 # the relay server of lan.py
docker ps --all --filter name=ent-acc-                   # containers of the scripts
# Containers of the Docker plugin, with the home of the daemon that made them:
docker ps --all --filter label=dev.entanglement.plugin \
  --format '{{.Names}} {{.Label "dev.entanglement.installation"}}'
docker network ls --filter name=ent-acc-
docker images                                            # busybox, headscale, tailscale
ip netns list                                            # names with ent-acc-
ls -d /tmp/ent-acc-*                                     # homes and logs
```

The Docker plugin labels its containers for every daemon on this machine, also
for your own: remove only those with a home below `/tmp/ent-acc-`. If `TMPDIR` is
set, the directories are there and not in `/tmp`.

`release-archive.py --build-from` makes the archive with
`scripts/release/package.py` and accepts programs that need the glibc of this
machine. A given archive must start on the glibc that releases promise. If its
checksums are wrong or missing, the script ends before it unpacks the archive.
The BLAKE3 file is checked only if `b3sum` is installed.

## Recovery times

`lan.py` and `tailnet.py` cause a fault and repeat a task until it succeeds
again. They fail if this takes longer than a limit, and print the reason for
each limit next to the measured time.

| After | LAN | Tailnet |
|-------|-----|---------|
| Restart of the worker's daemon | 1.3 s | 0.2 s |
| Restart of the submitter's daemon | 0.8 s | 0.2 s |
| SIGKILL of the worker's daemon during a task, and a new start | 1.4 s | 0.4 s |
| Restart of `tailscaled` | | 15.3 s |
| 20 s without network | 0.1 s | 17.1 s |
| `tailscale logout` and login of the worker | | 11.7 s |
| Another IP address of the worker | 2.1 s | |
| Restart of the relay (devices behind NAT) | 16.7 s | |

These are the longest times of at least three runs on a busy machine.

On a LAN the worker's daemon takes another port when it starts, unless
`[scheduler] bind` names one. A task that begins before the new address is
announced tries the old one and changes to the new one when it is announced.
The limit for this, 13 s, is below the 15 s after which an attempt to the old
address ends.

On a tailnet a daemon repeats its round of probes every 10 s, for about a minute
after a change, while a node does not answer
([operations.md §10](operations.md#10-meshtailscale-tailnet-transport)). The
limit after a restart of a daemon and after the outage, 35 s, is below the 60 s
of the regular round. Without these early rounds the recovery takes a time
between 0 and 60 s, so a single run does not always notice their loss; the tests
of `entangle-bin` do. The limit after a restart of `tailscaled` and after a
login, 65 s, does not show it.

After the SIGKILL the submitter must report the failed task within 13 s. It
takes a worker for lost after a third of the task's timeout (at least 6 s, at
most 20 s) without a sign of life, here 8.3 s, or at once if the connection
breaks.

## Devices behind NAT

Entanglement does not traverse NAT without a relay. `lan.py` puts devices behind
routers with masquerading, sets `[scheduler] relay = false`, and finds:

| From | To | Works |
|------|----|-------|
| Device behind NAT | Public address | Yes |
| Public address | Device behind NAT | No |
| Public address, with the address and port of the other's router in `[scheduler] peers` | Device behind NAT whose daemon has the public address in `[scheduler] peers` | Yes, while the router remembers the connection and keeps the port |
| Device behind NAT | Device behind another NAT | No |
| Device behind NAT | Device behind another NAT with a forwarded UDP port | Yes |

Each task needs a connection that the submitter opens. A public device that does
not know the address of the router cannot send tasks to the device behind it,
also not while that device uses it.

The third line is an observation: the script prints what it finds, and does not
fail if this stops working. The other lines are checks.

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

## Virtual machine

The control groups of a systemd unit, the unit itself, and a kernel without
Landlock need a machine of their own. `vm.py` boots Ubuntu 24.04 in QEMU for each
part. No workflow runs it.

```bash
sudo apt-get install qemu-system-x86 mmdebstrap e2fsprogs
cargo build --locked -p entangle-cli -p entangle-bin
cargo test --locked --no-run -p entangle-sandbox
cargo test --locked --no-run -p entangle-runtime --test native_limits --test native_e2e
cargo test --locked --no-run -p entangle-bin --test control_groups
cargo test --locked --no-run -p entangle-cli --test agent_limits
cargo build --manifest-path examples/native-echo/Cargo.toml --target-dir target/native-examples
sudo env PATH="$PATH" scripts/acceptance/vm.py
```

| Part | What runs there |
|------|-----------------|
| `tests` | The test programs of the job `cgroup` in `.github/workflows/ci.yml`, as an ordinary user in a unit with `Delegate=pids memory`, with skipping forbidden; and once without delegation, where the tests must fail |
| `unit` | The commands of [install.md §4](install.md#4-systemd-bare-metal-linux) as they are written, then calls of native plugins at each limit, and a restart and a stop of the unit with plugins loaded and while a call runs |
| `ubuntu` | `entangle doctor`, a native plugin and an agent session with `kernel.apparmor_restrict_unprivileged_userns=1`, and with the profile of [operations.md §12](operations.md#12-native-tier-45-plugins-and-the-os-sandbox) |
| `no-landlock` | The tests of the sandbox, of native plugins and of agent sessions on a kernel started without Landlock, and what the unit does there |
| `newer-kernel` | `tests` on the newest kernel of Ubuntu 24.04 (only with `--part newer-kernel`). The standard kernel 6.8 has Landlock ABI 4; the CPU time of a whole agent session needs ABI 6 |

`--part` chooses parts and can be repeated; `--only native_limits` runs one test
program of a part. `--work-dir DIR` (default
`target/acceptance-vm`) holds the image, which is built once and takes 2 GB, the
log of each machine and, during a run, the disk with the programs. `--bin-dir`
names the `target/debug` of a checkout. The machine has 2 GB of memory and no
network, and its disks are thrown away after each part. The exit status is 2 if
a tool or a program is missing.

A test that fails is run three more times alone, because without KVM the machine
is 10 to 20 times slower than its host; one that then passes each time is named
in the report and is no failure. What a test skips is printed as a `NOTE`.

## Tests of the scripts

`python3 -m unittest discover -s scripts/tests` tests the shared functions in
`scripts/acceptance/lib.py` and those of `vm.py` without a network, Docker or a
machine.
