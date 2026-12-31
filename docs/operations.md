# Operations Runbook

A practical guide for operators running `entangled` (the daemon) in production —
install paths, the config schema, file/permission layout, health checks, error
codes, backup/restore, logging, and troubleshooting.

This is the *how do I run and diagnose it* document. For architecture and
rationale, see [`architecture.md`](architecture.md); for a guided walkthrough
of first-time setup, see [`tutorial.md`](tutorial.md); for the container
build itself, see [`../docker/README.md`](../docker/README.md).

---

## 1. Install paths

There are two supported ways to run `entangled` in production. Both resolve
the same on-disk layout under `~/.entangle/` (see §3) — there is no
config-directory command-line flag, so `$HOME` is the one setting that must be
right in either case.

### 1a. systemd (bare metal / VM)

Unit file: [`../packaging/entangled.service`](../packaging/entangled.service).
Install steps are in the unit's header comment:

```bash
sudo useradd --system --user-group --home /var/lib/entangle entangle
sudo install -m0755 entangled /usr/local/bin/entangled
sudo install -m0755 entangle  /usr/local/bin/entangle
sudo install -m0644 packaging/entangled.service /etc/systemd/system/
sudo install -d -m0700 -o entangle -g entangle /var/lib/entangle
sudo -u entangle env HOME=/var/lib/entangle entangle init --non-interactive
sudo systemctl daemon-reload && sudo systemctl enable --now entangled
```

`entangle init` comes before the first start, here and in a container: the daemon
reads `config.toml` when it starts, and without the file it has no transports. After a
later `init`, restart the daemon (§27).

What the unit sets up:

- **`User=entangle` / `Group=entangle`** — the daemon never runs as root.
- **`Environment=HOME=/var/lib/entangle`** — the daemon has no config-dir
  flag; it resolves its config, identity, keyring, and socket from
  `$HOME/.entangle` (§3).
- **`StateDirectory=entangle`, `StateDirectoryMode=0700`** — systemd creates
  and owns `/var/lib/entangle` for you, mode `0700`, and keeps it writable
  under `ProtectSystem=strict` below.
- **`Restart=on-failure`, `RestartSec=5`, `TimeoutStopSec=15`.**
- **Hardening:** `NoNewPrivileges=true`, `ProtectSystem=strict`,
  `ProtectHome=true`, `PrivateTmp=true`,
  `ProtectKernelTunables/Modules/Logs=true`,
  `ProtectClock=true`, `ProtectHostname=true`, `ProtectProc=invisible`,
  `RestrictSUIDSGID=true`, `RestrictRealtime=true`,
  `LockPersonality=true`, `SystemCallFilter=@system-service`,
  `SystemCallErrorNumber=EPERM`, `UMask=0077`.
- **What native plugins need (§12):** `RestrictNamespaces=user net`, so that each
  gets a user and a network namespace, and the three `landlock_*` system calls,
  which `@system-service` does not contain. Without them the daemon refuses
  native plugins with network access, or all of them.
- **Limits of native plugins (§12):** `Delegate=pids memory` and
  `DelegateSubgroup=daemon` give the daemon a control group below the unit, in
  which each call of a native plugin gets one of its own.
  `ProtectControlGroups=false` keeps that writable; the kernel's file permissions
  keep the daemon out of every other group. `OOMPolicy=continue`: with `stop`
  systemd would stop the daemon when the kernel ends one plugin at its memory
  limit. `MemoryMax=` and `TasksMax=` limit all calls together. This unit ran in a
  virtual machine with Ubuntu 24.04 and Linux 6.8: each call had a group with its
  limits, and nothing of a call was left after its end, a restart and a stop
  ([testing.md](testing.md#virtual-machine)).
- **GPUs:** `DevicePolicy=closed` with `DeviceAllow` for `char-drm`, `char-nvidia*`
  and `char-kfd`. For plugins with `compute.gpu` also set
  `SupplementaryGroups=video render`, or whatever groups own `/dev/dri` and
  `/dev/kfd`. The daemon warns when such a plugin is loaded and no device node is
  visible.
- **`CapabilityBoundingSet=` / `AmbientCapabilities=`** (both empty) — all
  capabilities dropped; the daemon only binds a Unix socket inside its own
  `StateDirectory` and needs none.
- **`RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`** — `AF_UNIX`
  for the RPC socket; `AF_INET`/`AF_INET6`/`AF_NETLINK` for `mesh.local` mDNS
  discovery and interface enumeration.
- **`MemoryDenyWriteExecute` is deliberately *not* set** — the daemon embeds a
  wasmtime JIT (Cranelift) that maps executable pages for compiled
  WebAssembly; W^X enforcement would break plugin execution.

The `entangle` CLI is a separate, per-user client — the unit runs only the
daemon.

### 1a'. launchd (macOS)

LaunchAgent: [`../packaging/io.github.thekozugroup.entangled.plist`](../packaging/io.github.thekozugroup.entangled.plist).
It runs `entangled run` as the logged-in user (the daemon reads
`$HOME/.entangle`, like the CLI), restarts it on a **non-zero** exit only
(`KeepAlive` → `SuccessfulExit = false`, the counterpart of systemd's
`Restart=on-failure`), at most every 5 s (`ThrottleInterval`), and writes the
JSON log lines to `~/Library/Logs/entangled.log`, which the daemon rotates
(§34). Install steps are in the plist's header comment:

```bash
sudo install -m0755 entangled /usr/local/bin/entangled
sudo install -m0755 entangle  /usr/local/bin/entangle
entangle init                              # before the first start, as in §1a
mkdir -p ~/Library/LaunchAgents ~/Library/Logs
sed "s#__HOME__#$HOME#g" packaging/io.github.thekozugroup.entangled.plist \
  > ~/Library/LaunchAgents/io.github.thekozugroup.entangled.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/io.github.thekozugroup.entangled.plist
```

(`brew services start entangle` uses the Homebrew formula's own service
definition instead, which restarts on every exit.) What a restart means for
in-flight work is in §22.

### 1b. Docker / docker-compose

See [`../docker/README.md`](../docker/README.md) for build/run commands and
the full hardening rundown (`read_only`, `cap_drop: ALL`,
`no-new-privileges`, `tmpfs` for `/tmp`). In short:

```bash
docker build -f docker/Dockerfile -t localhost/entangle:dev . &&
# New volume only, before the first start: writes identity, keyring and config.toml
docker run --rm --pull=never -v ent:/var/lib/entangle --entrypoint entangle localhost/entangle:dev init --non-interactive &&
docker run -d --name entangled --pull=never -v ent:/var/lib/entangle localhost/entangle:dev
```

The image sets `ENV HOME=/var/lib/entangle`, so the daemon's `~/.entangle`
resolves to `/var/lib/entangle/.entangle/` inside the container — all of it
persisted in the named volume, so config/identity/keyring/peers survive
container recreation. `network_mode: host` is required for `mesh.local` mDNS
discovery to reach the LAN, and — per the compose file's own comment — this
does **not** work through Docker Desktop on macOS (its "host" network is the
VM's, not the Mac's).

### 1c. Build from source

```bash
cargo install --path crates/entangle-cli   # `entangle` CLI
cargo install --path crates/entangle-bin   # `entangled` daemon
entangle init                              # generates identity + config
entangled run                              # foreground daemon (Phase 1: no daemonize)
```

`entangled run` is unconditionally foreground in Phase 1 — the `--foreground`
flag exists on `RunArgs` (defaulting to `true`) but the run loop doesn't
branch on it; foreground is the only mode there is. That's exactly what the
systemd unit's `Type=simple` and the Docker `ENTRYPOINT`/`CMD` rely on.

---

## 2. Config file schema

Path: `~/.entangle/config.toml` (TOML). Absent file → all defaults. Every
section uses **`deny_unknown_fields`** — a typo'd key is a loud startup/parse
error, not a silently-ignored setting (`crates/entangle-bin/src/config.rs`).

```toml
[node]
label = "alice-laptop"     # default: absent (the host name is used); see §27

[runtime]
bus_capacity = 1024        # default 1024

[runtime.inference]        # daemon-only; see §33
enabled = false            # default: false
endpoint = "http://127.0.0.1:8080"
models = []                # required when enabled

[mesh]
transports = ["local"]     # default: [] (empty)
multi_node = false         # default: false
# preferred = "tailscale"  # daemon-only; see §20
# [mesh.overrides]         # daemon-only; see §20

[security]
max_tier_allowed = 5       # default: 5 (Tier::Native — most permissive)
allow_unsandboxed_native = false   # default: false
deny_capabilities = []     # default: none denied; e.g. ["net.wan", "storage.share.*"]

[wrappers]
install = false            # written by `entangle wrapper enable|disable` (§15)

[plugins]
disabled = []              # written by a `max_tier_allowed` lowering (§16)

[compute]                  # daemon-only; see §11
refuse_metrics = []        # e.g. ["<publisher>/<name>"]
[compute.peers]
trusted = []               # peer ids of your own nodes
[compute.resources]        # custom resources, e.g. scanner = 1

[native]                   # limits of native plugins, see §12
memory_mb = 2048           # default: 2048
max_processes = 512        # default: 512
max_file_mb = 4096         # default: 4096

[agent]
allow_hosts = []           # e.g. ["registry.npmjs.org:443"]; see agents.md
# max_cpu_time_secs = 36000  # default: no limit; see agents.md
# max_processes = 2000       # default: no limit
cgroup = false             # default: false

[scheduler]                # daemon-only; see §11, §20
spot_check_probability = 0.01     # default 0.01 (spec §7.5: 1 %); 0 disables
spot_check_max_concurrent = 4     # default 4

[metrics]                  # daemon-only; see §14
enabled = false            # default: false
listen = "127.0.0.1:9464"  # default
allow_non_loopback = false # default: false

[telemetry.otlp]           # daemon-only; see §14
enabled = false            # default: false
endpoint = "http://localhost:4318"
service_name = "entangled"
```

| Section | Key | Type | Default | Meaning |
|---|---|---|---|---|
| `[node]` | `label` | string | absent | The human-readable device label (`entangle init` asks for it): shown to the other device when pairing (spec §6.3 step 2), advertised over mDNS and reported by `entangle diag mesh`. Absent: the host name. At most 64 bytes, not blank, no control characters. The spec's `[node] data_dir` and `identity` are **not supported** (every file lives under `~/.entangle`, §3) and fail the load with a message saying so. |
| `[runtime]` | `bus_capacity` | integer 1–1048576 | `1024` | Buffered-envelope capacity of the daemon's lifecycle event bus. Out-of-range values fail the load (`ENTANGLE-E0872`). Daemon-only tuning knob. |
| `[runtime]` | `aot_cache` | bool | `true` | Keep compiled wasm components in `~/.entangle/aot` so a later load (or a restart) skips compilation (§24). `false` compiles every load. Also honoured by the CLI's `--allow-local` kernel (which shares the directory). |
| `[runtime]` | `aot_cache_max_mb`, `aot_cache_max_unused_days` | integer, integer | `512`, `30` | AOT cache limits: the maintenance loop removes entries unused this many days, then the least recently used above the size cap (§24). Daemon-only. |
| `[runtime]` | `precompile_idle` | bool | `true` | Compile installed packages into the AOT cache while the daemon is idle (§34). No effect with `aot_cache = false`. Daemon-only. |
| `[runtime.inference]` | `enabled`, `endpoint`, `models` | bool, URL, array of strings | `false`, `http://127.0.0.1:8080`, `[]` | Daemon-only. An OpenAI-compatible inference server on this machine and the models to offer from it (§33). Only a loopback IP address is accepted (`ENTANGLE-E0580`, `E0581`), and at least one model must be named (`E0582`). Not checked while `enabled = false`. |
| `[runtime.inference]` | `max_concurrent`, `max_request_bytes`, `max_response_bytes`, `max_tokens`, `timeout_secs` | integers | `2`, `1048576`, `16777216`, `4096`, `600` | Daemon-only. Limits of one inference request and of how many run at once; ranges in §33 (`ENTANGLE-E0583`). |
| `[runtime.inference]` | `server_uid` | integer | absent | Daemon-only. User id that runs the inference server, if it is neither root nor the daemon's user. On Linux a server of another user gets no request (`ENTANGLE-E0594`, §33). |
| `[mesh]` | `transports` | array of strings | `[]` | Active mesh transports: `"local"` (peers on the LAN, found with mDNS on `_entangle._udp.local`), `"iroh"` (peers whose address is in `[scheduler] peers` or was sent while pairing, and relays), `"tailscale"` (also needs `[mesh.tailscale] enabled = true`, §10). See §20 for how a transport is chosen per peer. |
| `[mesh]` | `preferred` | string | absent | Daemon-only. `"local"`, `"tailscale"` or `"iroh"`: tried first for every peer; the others stay fallbacks in the order of `transports` (§20). Anything else fails the load (`ENTANGLE-E0434`). |
| `[mesh.overrides]` | `"<peer-id>"` | string or array of strings | none | Daemon-only. Per peer (32-hex peer id): one transport forces it, a list gives the exact order; no fallback outside it (§20). A bad id, an empty list or a repeated transport fails the load (`ENTANGLE-E0435`). |
| `[mesh]` | `multi_node` | bool | `false` | When `true`, the daemon requires at least one trusted peer in `peers.toml` **before it will start**. See §5 for the exact failure. |
| `[compute.peers]` | `trusted` | array of strings | `[]` | Daemon-only. Peer ids of the nodes whose results you trust, at most 256: a `trusted-executor` task that names no node uses them (§11, "Nodes trusted for correct results"). A value that is no peer id stops the daemon (`ENTANGLE-E0223`). |
| `[compute]` | `refuse_metrics` | array of strings | `[]` | Daemon-only. This node refuses the `semantic-equivalent` tasks of its peers that are compared with one of these metrics (`ENTANGLE-E0217`): `<publisher>/<name>` for every version or `<publisher>/<name>@<version>` for one, at most 256. |
| `[compute.resources]` | `<name>` | number of at least 0 | none | Daemon-only. How much of a custom resource this node offers to tasks (§11, "Which node runs a task"): at most 16 names of 1 to 64 characters of `a-z 0-9 . _ -`. A daemon of an earlier version refuses a file with a `[compute]` section. |
| `[scheduler]` | `port_mapping` | bool | `true` | Daemon-only. Ask the router of the local network (UPnP, PCP, NAT-PMP) to forward a public UDP port to the daemon's iroh endpoint (§20, *The router*). No effect without `"iroh"` in `[mesh] transports`. |
| `[scheduler]` | `spot_check_probability`, `spot_check_max_concurrent` | float in 0..=1, integer 1..=1024 | `0.01`, `4` | Daemon-only. Layer-2 spot-checks of accepted `deterministic` / `semantic-equivalent` tasks (§11): the share re-run on another executor, and how many may run at once. `0` disables them; out-of-range values fail the load. (`bind`, one address or a list of two, `peers`, `relay`, `relay_urls` and `port_mapping` configure the QUIC endpoint of `local` and `iroh`, §20.) |
| `[scheduler]` | `speculation`, `speculation_delay_ms`, `speculation_factor`, `speculation_min_samples`, `speculation_floor_ms` | `"off"`/`"fixed"`/`"median"`, integer ≥ 1, float > 1, integer, integer | `"off"`, `10000`, `3.0`, `5`, `1000` | Daemon-only (settable with `entangle config set scheduler.<key>`). Speculative backup copies of slow remote attempts (§11, *Failure handling*): `fixed` starts a backup once an attempt has run `speculation_delay_ms`; `median` once it has run `speculation_factor` × the median of that plugin's last 32 successful attempts on this node (after `speculation_min_samples`, never before `speculation_floor_ms`). **Off by default**: a backup is a second execution on another machine. |
| `[scheduler]` | `rtt_probe_interval_secs` | integer | `60` | Daemon-only. Seconds between rounds of round-trip-time probes to live workers (at most 16 per round, 4 at a time, 2 s each); placement uses the measured RTT for 10 minutes (a probe with no answer counts as the 2 s probe timeout, so a worker that stops answering ranks behind those that answer), else — for a worker not yet probed — the advertised constant (5 ms LAN, 20 ms tailnet). `0` disables the probes. |
| `[scheduler]` | `task_slots` | integer | `0` | Daemon-only. How many tasks this node wants to run at once, from 0 to 4096; `0` means one per whole CPU core. Peers are told, and a node without a free slot is chosen last. It is advice: a full node still runs what it is given. See §11, "Which node runs a task". A daemon of an earlier version refuses a file with this key or `cost`. |
| `[scheduler]` | `cost` | number | `1.0` | Daemon-only. From 0 to 1000. Peers are told, and a node with a higher cost is chosen later, for example a laptop on battery or a metered machine. |
| `[metrics]` | `enabled`, `listen`, `allow_non_loopback` | bool, `ip:port`, bool | `false`, `127.0.0.1:9464`, `false` | Prometheus scrape endpoint (§14). A non-loopback `listen` is refused (`ENTANGLE-E0656`) unless `allow_non_loopback = true`. |
| `[telemetry.otlp]` | `enabled`, `endpoint`, `service_name`, `include_plugin_output` | bool, URL, string, bool | `false`, `http://localhost:4318`, `entangled`, `false` | OTLP/HTTP trace export (§14). `endpoint` must be `http://`; `4318` is OTLP/HTTP (`4317` is gRPC, which is not spoken). `include_plugin_output` also sends what plugins print (§14b). |
| `[security]` | `max_tier_allowed` | integer 1–5 | `5` | Ceiling on the plugin tier the daemon will load (`Tier::Native` = 5 down to `Tier::Pure` = 1). A load above the ceiling is refused with `ENTANGLE-E0043` before anything is verified, granted or written. **`4` disables tier-5 native plugins globally; `3` disables every native plugin.** Out-of-range values (`0` or `>5`) fail to parse. |
| `[security]` | `allow_unsandboxed_native` | bool | `false` | Run native (tier 4–5) plugins where the host cannot isolate them as they need. Off: a plugin is refused on a host with **no** OS sandbox primitive (`ENTANGLE-E0700`), on one that cannot take the network away (`ENTANGLE-E0701`), and, if it has `net.lan` or `net.wan`, on one that cannot limit it to the granted destinations (`ENTANGLE-E0672`). The layers that the host has are engaged in any case. See §12. |
| `[security]` | `deny_capabilities` | array of strings | `[]` | Capabilities the broker never grants to any plugin, whatever its manifest declares (spec §4.5): exact keys (`"net.wan"`, `"storage.share.photos"`, `"custom.telemetry"`), family prefixes (`"net.*"`, `"storage.*"`, `"storage.share.*"`, `"compute.*"`, `"custom.*"`) or `"*"`. A plugin that declares a denied capability **still loads, without it**; see §18. An invalid pattern (e.g. `"net.wann"`) is a startup error, `ENTANGLE-E0126`. Omitted from the file the CLI writes when empty. |
| `[native]` | `memory_mb`, `max_processes`, `max_file_mb` | integer 16–1048576, 1–65536, 1–1048576 | `2048`, `512`, `4096` | Limits of each call of a native plugin: memory in MiB, processes and threads, size of each file it writes in MiB (§12, "Resource limits"). A manifest can only lower them. No value switches a limit off; one out of range is refused at the start (`ENTANGLE-E0990`). Read by the daemon when it starts and by the CLI's `--allow-local` kernel. A daemon older than this section refuses the file: remove the section before a downgrade. |
| `[wrappers]` | `install` | bool | `false` | Opt-in record for the shell shim. `entangle wrapper enable` sets `true`, `disable` sets `false`; setting `false` by hand silences an installed shim at once (it checks this key whenever an agent host is launched outside a session). The daemon ignores it. See §15. |
| `[agent]` | `allow_hosts` | array of `host[:port]` | `[]` | Hosts that every session of `entangle agent run` may reach besides the gateway and the API hosts of the agent; see [agents.md](agents.md#the-network-of-a-session). Read by the CLI when a session starts; the daemon ignores it. Omitted from the file the CLI writes when empty. A daemon older than this key refuses a file with an `[agent]` section: remove the section before a downgrade. |
| `[agent]` | `max_cpu_time_secs`, `max_processes`, `cgroup` | integer 1–31536000, integer 1–65536, bool | unset, unset, `false` | Limits of every session of `entangle agent run`, for the options `--sandbox-max-cpu-secs`, `--sandbox-max-processes` and `--sandbox-cgroup`, which win over the keys; see [agents.md](agents.md#limits-of-a-session). A value out of range stops the session (`ENTANGLE-E0990`), and so does a section or key of the file that is not known; the daemon ignores the keys. A daemon older than them refuses the file: remove them before a downgrade. |
| `[plugins]` | `disabled` | array of strings | `[]` | Plugin ids the kernel refuses to load (`ENTANGLE-E0759`): written by a tier-ceiling lowering (§16) and by `entangle plugins disable <id>`; `entangle plugins enable <id>` removes an id. Honoured by the daemon (re-read before every `plugins load`, no restart needed) and by the CLI's `--allow-local` kernel. |
| `[trust]` | `require_cosign`, `cosign_identity`, `cosign_issuer`, `cosign_program` | bool, regular expression, regular expression, name or absolute path | `false`, unset, unset, `cosign` | Refuse plugins without a cosign signature by that identity and issuer; see "Requiring cosign signatures on plugins" in §21 |
| `[trust]` | `require_capability_tokens` | bool | `true` | Daemon-only. Refuse remote requests that carry no capability token (`ENTANGLE-E0450`, §21). |
| `[logs]` | `lines_per_source`, `max_plugin_sources`, `capture_level` | integer, integer, `"trace"`/`"debug"`/`"info"`/`"warn"`/`"error"` | `1000`, `128`, `"info"` | Daemon-only. The in-memory buffers behind `entangle logs` (§14d). |
| `[telemetry.trace_store]` | `max_spans`, `max_traces` | integer, integer | `10000`, `2000` | Daemon-only. Bounds of the span store behind `entangle trace task` (§14e). |

Notes:

- Change any key with `entangle config set <key> <value>` (§26): it checks
  the value and the whole edited file the way the daemon loads it before
  writing anything, and says whether the change applies on `entangle config
  reload` or at the next daemon start. `entangle config get` lists every key
  with its current value.
- The `[node]`, `[security]` (including `deny_capabilities`), `[wrappers]`,
  `[plugins]`, `[agent]` and `[native]` sections and the `[mesh]` keys
  `transports` and `multi_node` are **shared** with the CLI's own config schema
  (`crates/entangle-cli/src/config.rs`). The CLI is what writes the file (via
  `entangle init`, `entangle config set|unset`, `entangle wrapper`, `entangle
  security` and `entangle plugins disable|enable`). A round-trip
  test in `entangle-bin` pins this compatibility — every section in one
  file, in both directions — so the two schemas cannot silently drift. The
  CLI's edits are format-preserving: they change only the key they set and
  keep `deny_capabilities`, comments and the daemon-only sections.
  - One asymmetry to know about: the CLI stores `max_tier_allowed` as a bare
    `u8` (default `5`), while the daemon deserializes it into the `Tier` enum,
    which gets range validation for free — the wire representation (an
    integer 1–5) is identical either way.
- `[runtime]`, `[compute]`, `[metrics]` and `[telemetry]` are daemon-only: the
  CLI's own schema does not contain them. `entangle config set|unset` writes their keys
  all the same, and the `--allow-local` kernel reads `[runtime] aot_cache`.
  Daemon-only as well are the `[mesh]`
  keys `preferred`, `[mesh.overrides]` and `[mesh.tailscale]`: the CLI's
  `[mesh]` models only `transports` and `multi_node`, ignores the rest when
  reading, and leaves them alone when editing. Two keys that *used to*
  live under `[runtime]` (`multi_node`, `max_tier`) were relocated to `[mesh]`
  and `[security]` respectively — the old locations are now hard parse errors
  thanks to `deny_unknown_fields`, not silently-ignored dead settings.
- There is no daemon `--config` flag. The path is always
  `<default_config_dir>/config.toml`, where the default config dir is
  `$HOME/.entangle` — see §3 for the exact resolution rules.

---

## 3. File / directory layout and required permissions

All daemon and CLI state lives under one directory, `$HOME/.entangle`. If `HOME`
is unset or empty, both use the user's home directory in the password database.
A `HOME` that is not an absolute path is an error, and so is a user without a
home directory: there is no other fallback, in particular none to a
world-writable path like `/tmp`. The socket path may have at most 107 bytes (103
on macOS), a limit of the operating system; `entangled run --socket <path>` can
use a shorter one.

| Path | Contents | Required mode | Enforced by |
|---|---|---|---|
| `~/.entangle/` | Everything below | `0700` | Created at `0700` by `entangle init`, by the daemon and by a command that is the first to write a file there. At each start the daemon removes group/other bits from an existing directory and logs a warning; if it may not (the directory belongs to another user), it logs that and goes on. `entangle doctor`'s `dir-perms` check warns if group/other bits are set. |
| `~/.entangle/identity.key` | PEM-encoded Ed25519 keypair — the node's cryptographic identity. `peer_id` is derived from its public key. | `0600` | Written to a private temp file that then gets its name (hard link): the file has mode `0600` and its whole content from the moment it exists, and it never replaces another key. `entangle doctor`'s `identity-perms` check warns otherwise. |
| `~/.entangle/config.toml` | Daemon/CLI config (§2). | no enforced mode | Absence is fine (defaults apply, and the daemon logs it). A file that cannot be read is not absent: a symlink whose target is missing, or something else than a regular file, stops the daemon and the commands that need the settings. A file the daemon would refuse fails `entangle doctor`'s `config` check and, in the daemon, fails startup outright. Only the owner of the file can change it with a command (`ENTANGLE-E0754`), as with the keyring below. |
| `~/.entangle/keyring.toml` | Trusted publisher public keys (for verifying signed plugin artifacts). | `0600` | Every change takes the lock `keyring.toml.lock`, then replaces the file atomically (temp file + rename) with mode `0600`, also when the old file had a looser mode. Do not edit the file while an `entangle` command changes it: an editor does not take the lock. `entangle restore` does not take it either, so run no other `entangle` command that changes a keyring while it runs. Only the owner of the file can change it: `entangle` refuses to replace the keyring of another user (`ENTANGLE-E0439`), also as root, because the owner's daemon could not read the new file. For a system service use `sudo -u entangle env HOME=/var/lib/entangle entangle keyring …`. |
| `~/.entangle/revoked-publishers.toml` | The publisher keys that are revoked on this node, as signed records, and the revocations that were lifted (`entangle trust`, §13). | `0600` | Every change takes the lock `revoked-publishers.toml.lock`, then replaces the file atomically with mode `0600`. A missing file means that no key is revoked; a file that cannot be used refuses every publisher key (`ENTANGLE-E0950`). |
| `~/.entangle/peers.toml` | Persistent trusted-peer allowlist (pairing results). | `0600` | Written atomically via a mode-`0600` sibling temp file + rename. Only the owner of the file can change it with a command (`ENTANGLE-E0290`), as with the keyring above; the same holds for `revoked-tokens.toml` (§21a). A running daemon follows the file. A missing file means no peers; a file that cannot be read or parsed denies every peer (`ENTANGLE-E0107`, §21a). |
| `~/.entangle/sock` | The daemon's Unix-domain RPC socket. | `0600` | The server **forces** mode `0600` after bind and **refuses to serve** if any group/other bit remains; every accepted connection is additionally checked against the socket owner's uid via `SO_PEERCRED` (defense-in-depth beyond the mode bit), and its first line must present the token from `~/.entangle/sock.token` (below) or it gets a `-32001` error and is closed before any method runs. |
| `~/.entangle/sock.token` | Connection token of the RPC socket (`<socket>.token` for a `--socket` elsewhere): 64 hex characters, new at each daemon start. `entangle` and `entangle_rpc::Client` read it and send `{"jsonrpc":"2.0","method":"auth","params":{"token":"…"}}` as the first line of each connection; a raw client (`nc -U`) must do the same. It keeps processes that can connect but cannot read `~/.entangle` — an agent confined by `entangle agent run`'s sandbox — out of the daemon. | `0600` | Written atomically (temp file + rename) before the socket is bound, and only by the daemon that holds `sock.lock`. |
| `~/.entangle/sock.lock` | File that a running daemon holds locked (`flock`) from before it reads any state until its process ends: one daemon per socket and per state directory (below). The daemon writes its process id and its socket path into it, for the message of a second daemon. It stays after the daemon has stopped; neither the file nor its content is a sign of a running daemon. | `0600` | Created by `entangled run`, or by a command that must not run beside a daemon (`uninstall --purge`, `security set-max-tier`, `config reload`, `plugins disable`) and holds it while it works. If root creates a lock file (this one or `<file>.lock` of another state file), it belongs to the owner of the directory. |
| `~/.entangle/tmp/` | Private copies of what `cosign` checks (`entangle release verify`, `[trust] require_cosign`), each in a directory of its own while the program runs. Not in `/tmp`, because a sandboxed agent may write there. | `0700` | Created that way when first needed, but not in the state directory of another user: run the command as its owner. The copies are compared with the checked bytes after `cosign` has ended, and removed. What a killed process left behind is removed by a later check, after an hour. |
| `~/.entangle/aot/` | AOT compilation cache: `cache.key` (32-byte per-node MAC key), `<key>.cwasm` (compiled component) + `<key>.meta` (sidecar with its keyed MAC). See §24. | `0700` directory, `0600` files | Created that way by the daemon; a directory or key file with group/other bits or another owner disables the cache (`ENTANGLE-E0786`); an entry file with them is refused and deleted. |
| `~/.entangle/plugins.state.toml` | Plugins loaded at shutdown, reloaded at the next start (§23). | `0600` | Written atomically (temp file + rename) with mode `0600` on every load, unload and reload. |
| `~/.entangle/reputation.toml` | What this node observed about the results of its peers (§11, "Reputation"). Not part of a backup; a missing file only means that nothing was observed yet. An older daemon ignores it. | `0600` | Written atomically (temp file + rename) with mode `0600`, 5 s after a change and when the daemon stops. |
| `~/.entangle/last-seen.toml` | When each paired peer last answered a request of this node (§29, `LAST SEEN`). Grants nothing. Not part of a backup; a missing or damaged file only means that no time is known. | `0600` | Written atomically (temp file + rename) with mode `0600`, by the daemon, at most once a minute. |
| `~/.entangle/publishers/` | Publisher keypairs from `entangle keys gen` (`<label>.key` PEM, `<label>.pub` hex), §31. | `0700` dir, `0600` keys | Created with the mode applied at creation; an existing key is never overwritten. |
| `~/.entangle/pairing-attempts.json` | The last 20 `entangle pair` attempts (what was tried, the outcome; no codes or tokens), read by `entangle diag pair` (§28). | `0600` | Written atomically by `entangle pair`. |
| `~/.entangle/agent-host/install-checksums.json` | SHA-256 of your own agent config files at `entangle install`, verified by `entangle uninstall` (§30). | `0600` | Written atomically by `entangle install`. |
| `~/.entangle/data/` | Plugin storage: `plugins/<publisher>/<name>/` (each plugin's private directory, wasm `/data` or native `$ENTANGLE_DATA_DIR`), `shared/`, `shares/<name>/`. See §18. | `0700` on every directory the daemon creates | Created on demand when a storage grant is realised, without following symbolic links. |

**One daemon per state directory.** `entangled run` first locks
`<socket>.lock`. With `--socket` it also locks `~/.entangle/sock.lock`, because
it uses the identity, plugins and trust files there whatever its socket is. If
another process holds a lock, or something accepts connections on the socket
(a daemon of an earlier version, which takes no lock), the new daemon exits
with status 1 and `ENTANGLE-E0868`. The message names the socket, the process
id of the running daemon, its socket if that is another one, and the way to
stop it. The process id is missing if the daemon runs in another container, is of
an earlier version, or if an `entangle` command holds the lock for a moment. The
running daemon keeps its socket and token. A socket that a killed daemon left behind refuses
connections and is replaced; a path that is not a socket is never replaced
(`ENTANGLE-E0870`). When a daemon exits, also with a core fault (§22), it
removes the socket and the token only if they are still the files it created.
To run two daemons on one machine, give each its own `HOME`.

The RPC socket serves at most 128 clients at once; further ones wait. A
connection counts only after it has presented the token. It has 10 seconds for
that, its first line must be the token, and of more than 128 connections without
the token the oldest is closed. So a process that can connect but cannot read the
token cannot keep `entangle` commands out by holding connections open. While it
opens new ones without pause, commands can still fail: they wait a few seconds
for a place in the queue of the socket, and their connection can be the oldest
one that is closed. Stop that process and repeat the command.

The lock needs a filesystem with `flock`. It does not protect a state
directory that two machines share over a network filesystem that has only
local locks.

`entangle doctor` (see §4) is the fastest way to audit all of the above at
once — its `identity-perms` and `dir-perms` checks specifically flag mode
deviations and suggest the `chmod` to fix them.

---

## 4. Checking health

Two independent tools answer "is it working," at different levels:

### `entangle doctor` — structured pre-flight / ongoing diagnostics

Runs the checks below and prints one `[ok] / [warn] / [fail] / [skip]` line each,
then a summary (`crates/entangle-cli/src/cmd/doctor.rs`):

1. `identity` — `identity.key` present and parses as a valid Ed25519 keypair.
2. `identity-perms` — mode is `0600` (unix only).
3. `config` — `config.toml` absent (warns; defaults apply), or the whole file as the daemon loads it: every section and key, the value checks and the start-up checks (§26). **Fails** with `ENTANGLE-E0882` when the daemon would refuse it, and with `ENTANGLE-E0990` or `ENTANGLE-E0674` when `entangle agent run` would refuse a limit or a host in `[agent]`. The multi-node rule is reported by `peers`, not here.
4. `keyring` — `keyring.toml` absent (ok) or usable, reporting trusted-publisher count. Fails with the reason when the file cannot be read or is damaged. `revoked-publishers` — the number of revoked publisher keys; **fails** if `revoked-publishers.toml` cannot be used, because every load is refused then and the daemon does not start (§13).
5. `peers` — the number of trusted, observer and revoked peers in `peers.toml`; **warns** if `multi_node = true` but the file is absent or holds no trusted peer (daemon will refuse to start — see §5); **fails** if the file cannot be read or parsed, because every peer is refused then (§21a). `revoked-tokens` — the same check of `revoked-tokens.toml`, without which every remote request is refused.
6. `dir-perms` — `~/.entangle/` is `0700` (unix only).
7. `rust-toolchain` — reports the compiler version used to build the binary.
8. `wasm32-wasip2` — whether the Wasm target is installed for the Rust release that `plugins new` would pin in the current directory (needed to build plugins, not to run the daemon). For rustup a release is another toolchain than an installed `stable`, with targets of its own.
9. `daemon-reachable` — connects to the RPC socket and calls `version`. **Only warns** (exit code stays 0) if the daemon is unreachable — it does not fail the overall check.
10. `daemon-version-match` — compares the daemon's reported version to the CLI's own; skipped if the daemon isn't reachable.
11. `OS sandbox` — the layers a tier-5 plugin without network access would run under on this host (e.g. `Landlock ABI 7 + seccomp + user/net namespace + Landlock TCP rules; network denied`), or why native plugins would be refused. Warns on reduced isolation. See §12.
12. `sandbox trial` — engages that sandbox for real on two trivial children: `true` must run, and `cat` of a file outside the profile must be denied. **Fails** if the child could read the file (sandbox not enforcing) or if engagement fails on a host that should support it.
13. `disk-space` — warns below 1 GiB free on the filesystem hosting `~/.entangle` (or `/tmp` if that dir doesn't exist yet).
14. `clock-skew` — compares the daemon's clock to the local clock via a `time` RPC; `warn` above 2s drift, **`fail`** above 30s (biscuit-auth tokens have only ±60s allowance, so severe drift breaks cross-node auth and pairing TOFU).

Further lines follow these: `plugin network` (after `OS sandbox`) reports
whether a native plugin with `net.lan` or `net.wan` is limited to the
destinations it was granted, and **warns** when it would be refused or could
reach more (§12). `agent sandbox` (after `sandbox trial`) reports
what `entangle agent run` would engage on an agent subprocess on this host —
the Landlock filesystem allowlist, the network namespace, the seccomp socket
filter and `no_new_privs` — and what limits its network. It
**warns** when the filesystem cannot be confined (no Landlock: agents can
then read and write every file you can) or when isolation is reduced
(Landlock below ABI 6 or below ABI 3, no seccomp, no network namespace). It names
what is not restricted: the agent sandbox is defence in depth, not a
containment boundary. See [agents.md](agents.md#the-os-sandbox).
`daemon-user` (after `daemon-version-match`) shows the user that owns the
daemon's socket and **warns** if it is root: the daemon does not drop
privileges, so run it as a user of its own. It is skipped when nothing listens
on the socket. If this user may not connect to the socket, or its path cannot be
looked up, the row **warns** that it is not known whether a daemon runs. It names
the owner of the socket if this user may see it, otherwise the reason. The daemon
logs the warning about root at start. The systemd unit and the container image set a user.
`trusted-executors` appears when `[compute.peers] trusted` has entries and
**warns** about those that do not count, with the reason (§11).

`daemon-transports` compares the transports that the daemon runs with to `[mesh]
transports` in `config.toml` and **warns** if they differ: the daemon reads them
only when it starts. It is skipped when the daemon is not reachable.
`tailscale` and `wrapper` are described in §10 and §15. `shell history` is
informational (always `[ok]` or `[skip]`): it reports how many of the last
500 entries of your shell history files (`$HISTFILE`, `~/.bash_history`,
`~/.zsh_history`, fish's `fish_history`) started an agent binary directly
instead of through `entangle agent run`, as counts per binary. The files
are opened read-only, only their last 256 KiB are read, and no command is
ever printed or stored. Set `ENTANGLE_DOCTOR_NO_HISTORY=1` to skip it; the
files are then not opened.

Exit code is `1` if any check is `fail`, else `0` — `warn` never fails the
command. Because check 9 (daemon reachability) only warns, **`entangle
doctor` is not a substitute for a liveness probe** — a hung daemon that still
holds its socket open long enough to fail the `version` RPC will still just
warn.

### `entangled status` — the actual liveness probe

```bash
entangled status                 # uses the default socket path
entangled status --socket /path/to/sock
```

Connects to the Unix socket and round-trips a `version` JSON-RPC request.
This is what the Docker `HEALTHCHECK` and the systemd deployment should use
for liveness: a hung, dead, or unreachable daemon causes the connection or
read to fail, and the process exits non-zero. It waits at most 5 seconds in
total; a daemon that accepts the connection but does not answer gives
`ENTANGLE-E0873`. One nuance: a **successful**
exit (0) only means the socket accepted a connection and one full response
line was read — it does not additionally inspect that line for a JSON-RPC
`error` object, so it prints the raw response for you to eyeball.

---

## 5. Multi-node startup requirement (`ENTANGLE-E0050`)

Setting `multi_node = true` in `[mesh]` tells the daemon to require at least
one trusted peer before it will start (spec §11 #16). Observers and revoked
peers do not count. This is
checked **before any mesh transport activates**
(`crates/entangle-bin/src/main.rs`, right after the peer store is opened):

```rust
let startup_policy = BrokerPolicy::new(cfg.security.max_tier_allowed, cfg.mesh.multi_node, &peer_store);
startup_policy.check_startup().context("startup policy check failed (spec §11 #16)")?;
```

If `multi_node = true` and `peers.toml` is absent or holds no trusted peer, `check_startup()`
returns:

```
ENTANGLE-E0050: daemon is in multi-node mode but peer allowlist is empty (it holds no trusted peer)
```

and the daemon **refuses to start** — it never reaches the point of binding
the RPC socket or activating mesh transports. `entangle doctor`'s `peers`
check catches this ahead of time (warns, doesn't fail, since it's read-only)
so you can fix it before restarting the daemon.

**Fix:** pair at least one device first —

```bash
entangle pair              # shows a code; enter it on the other device: `entangle pair <code>`
```

— which persists a trusted peer to `peers.toml`, then start (or restart) the
daemon. Single-node mode (`multi_node = false`, the default) never requires
peers.

---

## 6. Reading `ENTANGLE-Exxxx` error codes

Every structured error in the workspace carries a stable `ENTANGLE-Exxxx`
code in its `Display` output — grep your logs for the code, not the message
text, since the message wording can change while the code cannot (codes are
appended-only; retired codes are never reissued to a different meaning). The
canonical range table, maintained in
`crates/entangle-types/src/errors.rs`, is:

| Range | Domain |
|---|---|
| E0042–E0043 | Tier violations (plugin tier vs. capability requirement, or vs. daemon ceiling) |
| E0100–E0122 | Authentication / authorization (signature verification, publisher trust, capability grants) |
| E0123–E0127 | Capability broker: duplicate registration (E0123), operator `deny_capabilities` refusal (E0124), revoked capability (E0125), invalid `deny_capabilities` pattern (E0126), tier ceiling on a grant (E0127) — see §18 |
| E0128–E0140 | Bridge tokens and the content of capability tokens (`entangle_biscuits::bridge::BridgeError`, `entangle_biscuits::ContentError`; E0128–E0136 in use) |
| E0200–E0203 | Manifest / plugin id validation; malformed (E0202) or unknown (E0203) capability parameters |
| E0214–E0229 | What a task asks for and what a node offers (§11): the single codes are in the table below |
| E0230–E0239 | Cosign requirement for plugins (`[trust] require_cosign`, §21): the program is missing, cannot run or does not finish in 60 s (E0230); the plugin has no cosign signature (E0231); cosign refused it, or the identity or issuer does not match (E0232); the settings name no identity or issuer, or are not valid (E0233). Each refuses the plugin. E0234–E0239 are reserved |
| E0250–E0259 | The Docker plugin ([`plugins/docker`](../plugins/docker/README.md)): unusable `docker.toml` (E0250), malformed request (E0251), image not in the allowlist (E0252), container of another creator (E0253), mount refused (E0254), Docker unreachable (E0255), refused by Docker (E0256), unusable answer (E0257), too many containers (E0258), forbidden by the configuration (E0259) |
| E0290–E0293 | Changes of `peers.toml` and `revoked-tokens.toml`: the file cannot be locked or belongs to another user (E0290). A task for a plugin that is not loaded on this node, which cannot reach another one (E0293). E0291 and E0292 are reserved |
| E0300–E0301 | Task execution (output-size limit, timeout) |
| E0302–E0305 | Integrity policy enforcement (`entangle-runtime`) |
| E0306–E0349 | Integrity verification: metric trust and loading, policy envelope, semantic quorum, Layer-2 spot-check attestation failure (E0319) (`entangle-runtime::IntegrityError`; see §11) |
| E0320–E0327 | (inside the range above) `mesh.iroh` connections (`entangle_mesh_iroh::MeshIrohError`): the peer closed the connection right after the handshake without reading anything, because it does not trust this node or is at its connection limit (E0320; see §20) |
| E0328–E0334 | Remote one-shot tasks (`entangle-mesh-iroh`, `entangle-mesh-tailscale`, `entangle-scheduler`; see §11 "Failure handling"): the worker sent nothing for four times the interval of its "still running" messages (6 s to 20 s, by the task's timeout) and is taken for lost, over iroh or the LAN (E0328) or the tailnet (E0329), always inside an E0432; the peer speaks another scheduler wire version (E0330, run the same Entanglement version on both nodes); no answer before the task's deadline (E0331); the task was not sent, because this node already had as many open requests to that peer as it allows itself, until the task's deadline (E0332) |
| E0350–E0399 | Streaming tasks (`entangle_scheduler::stream::StreamError`; see §17): integrity policy not usable for a stream (E0350), invalid task field or limit (E0351), chunk signature or sequence rejected (E0352), `max_total_bytes` (E0353) or `max_chunk_bytes` (E0354) exceeded, credit violation (E0355), peer lost after missed heartbeats (E0356), submitter unresponsive (E0357), cancelled (E0358), protocol violation (E0359), unsupported stream wire version (E0360), the other end closed the stream and said why (E0361), bad end-of-stream frame (E0362), transport failure under the stream (E0363; carries an E0430–E0433 routing error; E0434/E0435 are config errors raised before any stream exists), wall-clock timeout (E0364), input over `max_input_bytes` (E0365), operation on a closed stream (E0366), executor observed another policy hash (E0367), executor outside the `TrustedExecutor` allowlist (E0368), plugin failure (E0369), policy envelope rejected (E0370), chunk-count allowance exceeded (E0371), peer no longer trusted while the stream runs (E0372), no chunk moved for the idle timeout (E0373) |
| E0470–E0489 | Scheduler failure handling and submit-time checks (see §11, §17): a `Deterministic` task for a plugin whose manifest declares non-determinism (E0470; also answered by an executor as `nondeterministic`), an unknown `--workload` (E0471), workload `a` without the executors to trust (E0472), a one-shot-only workload used for a stream (E0473), a stalled stream preempted by the scheduler (E0474), a supervised stream that ran out of attempts (E0475, carrying the last attempt's error) |
| E0430–E0435 | Scheduler transport selection (`entangle_scheduler::transport::RouteError`; see §20): no route to the peer on any usable transport (E0430), every candidate failed to connect (E0431), a transport failed after the request was sent, and the request was not sent again over another transport (E0432; whether the task was retried as a new request, see §11, is in its `attempts`), a frame over the transport cap (E0433), an unknown transport name in `[mesh] preferred` / `[mesh.overrides]` (E0434), an unusable `[mesh.overrides]` entry (E0435) |
| E0436–E0449 | Keyring files — `keyring.toml`, `release-keyring.toml`, `mirror-keys.toml` (`entangle_signing::KeyringError`, E0436–E0439) — and the files of a package directory (`entangle_signing::PackageFileError`, E0440–E0441) |
| E0500–E0506 | Wasm host errors (`entangle-host`) |
| E0507–E0519 | Host artifact checks — `E0507` runtime kind mismatch; realising capability grants — `E0508` storage grant without a data directory, `E0509` a storage directory could not be created or opened (e.g. it is a symbolic link), `E0510` a share name or plugin id that is not one safe path component; `E0511` an invocation or stream stopped because a network grant it relied on was revoked (or the plugin unloaded, or the tier ceiling lowered below it) while it ran (`entangle-host`) |
| E0560–E0579 | `entangle image` (see §32): unusable arguments or no photos (E0560), unusable output directory (E0561), unreadable image (E0562), image over the size limits (E0563), a file is in the way of the result (E0564), no RAW converter installed (E0565), the RAW converter failed or could not be sandboxed (E0566), plugin not loaded or ambiguous (E0567), no machine could process a tile (E0568), a machine answered with something else than the tile (E0569), another run uses the output directory (E0570), some photos were not processed (E0571), a file could not be read or written (E0572) |
| E0580–E0599 | Local inference server (`entangle_inference::InferenceError`; see §33): invalid `[runtime.inference]` settings (E0580–E0583), refused requests (E0584–E0587), no usable answer from the server (E0588–E0591), time limit (E0592), output not taken (E0593), server of another local user (E0594) |
| E0600–E0602, E0610–E0629 | Agent hosts: adapters and the MCP gateway (`entangle-agent-host`) |
| E0603–E0609 | The local RPC between `entangle` and `entangled` |
| E0630–E0639 | `mesh.iroh` transport (`entangle-mesh-iroh`) |
| E0640–E0649 | `mesh.tailscale` transport (`entangle-mesh-tailscale`) — see §10 |
| E0650–E0659 | OTLP trace export and the metrics endpoint — see §14 |
| E0660–E0671, E0679–E0699 | Agent sessions and `entangle agent run` — see [agents.md](agents.md) |
| E0672–E0678 | The network scope of native plugins and agents (`entangle-sandbox`) — see §12 and [agents.md](agents.md) |
| E0700–E0706, E0719 | OS-sandbox engagement (`entangle-sandbox`) — see §12 |
| E0707–E0718 | Pairing, once both devices proved that they know the code (`entangle_pairing::ConfirmError`; E0707–E0712 in use) — see §28 |
| E0720–E0739 | Native-plugin supervisor (`entangle-sandbox`) — see §12 |
| E0740–E0743 | Native-plugin staging / storage (`entangle-runtime::native`) |
| E0744–E0749 | Commands that print the request headers of a remote MCP server (`entangle-agent-host`) — see [agents.md](agents.md#headers-from-a-command) |
| E0750–E0779 | Operator safety UX: shell wrappers and `max_tier_allowed` lowering (`entangle-cli`, `entangle-bin`) — see §15, §16 |
| E0780–E0799 | Runtime lifecycle — see §22–§25: invalid manifest `[lifecycle]` (E0780); hot reload refused for consent (E0781, with the capability diff), as a downgrade (E0782), or because the new version's `migrate` hook failed (E0783); a plugin-state entry not restored at startup (E0784, logged); AOT cache entry refused (E0785, logged) or cache unusable (E0786, logged); a core fault that exits the daemon (E0787); a contained panic in a plugin call (E0788); a reload refused because another version of the plugin was loaded or unloaded meanwhile (E0789, retry); a load of a version that is still draining after being replaced or unloaded (E0790, retry once its calls and streams end); a recorded package that changed, refused at restore before anything of it is loaded (E0791, reported through E0784) |
| E0800–E0829 | Plugin distribution (`entangle-oci`) — see §13: registry access, package and listing verification (E0800–E0819); a signed mirror listing older than one already seen (E0820) and an unusable listing-state file (E0821); a download URL that is not acceptable (E0822); a missing, malformed or mismatching detached archive signature (E0823); a malformed `.entanglepack` (E0824); an invalid mirror URL (E0825) |
| E0868–E0873 | Daemon start and status (`entangle-bin`): the socket or the state directory is in use (E0868), its lock cannot be taken (E0869), the socket path holds something else (E0870), an existing socket cannot be checked (E0871) — see §3; invalid `[runtime] bus_capacity` (E0872, §2); `entangled status` got no answer in time (E0873, §4) |
| E0874–E0879 | Unloading and tier-ceiling changes — see §16 |
| E0880–E0899 | Operator CLI flows: `config set/get/unset`, the `init` wizard and Tailscale detection (E0891: the 1.62.0 Tailscale floor, E0893: a Tailscale version that cannot be read; both also enforced by the daemon), `keys gen`, pairing UX, `install` / `uninstall` / `agent host cleanup` — see §26–§31 |
| E0900 | I/O |
| E0920–E0939 | Operator log and trace stores (`entangle_observability::QueryError`, `entangle logs`, `entangle trace task`; see §14d, §14e): unknown log source (E0920), a plugin name matching several plugins (E0921), an invalid log query parameter (E0922), no spans recorded for a task or trace id (E0923), an id that is neither a task UUID nor a trace id (E0924) |
| `ENTANGLE-E0925`–`E0929` | Maintenance (§34): the log file is the daemon's output but not opened for appending, so it is not rotated (E0925); an installed package was not precompiled, with the reason (E0926); the keyring cannot be read, so nothing is precompiled (E0927); the daemon ended while it precompiled a package, which is not precompiled again (E0928); the disk was too full to archive the log file, so its older part was deleted (E0929). |
| E0940–E0949 | Plugin distribution, CLI side (`entangle-cli` `cmd::dist`, `cmd::pack`, `cmd::mirror`, `cmd::repro`) — see §13, §19: a pack holding packages from publishers not in the keyring (E0940); `entangle pack` cannot resolve or write what was asked (E0941); a floating WIT import in a plugin project (E0942); a missing, inexact, ambiguous or overridden toolchain pin, or a compiler wrapper (E0943); a damaged mirror setting (E0944); a package that is not what was asked for (E0945); a refused downgrade (E0946); an OCI publisher pin mismatch or a damaged pin file (E0947); a `--trust-pack-keys` list that is not the pack's unknown keys (E0948); an `--out` that exists and is not a package directory (E0949) |
| E0950–E0957 | Revoked publisher keys (`entangle_signing::RevocationError`, `entangle_signing::RevokedKey`, `entangle trust`) — see §13 |
| E0967–E0969, E0990–E0994 | Limits of plugins and agent sessions — see §12 and [agents.md](agents.md) |
| E0970–E0989 | Package builds (`entangle-cli` `cmd::repro`, `cmd::build_env`, `cmd::crate_ids`) — see §19: cargo configuration outside the project that changes the build (E0970); a source date epoch that is not usable (E0971); the crate-identity step around rustc failed (E0972); a directory whose `Cargo.toml` is not a package (E0973); `verify --clone` has no recorded commit to clone (E0974) |
| E9999 | Internal / unexpected |

A handful of other crates layer additional codes into gaps in that range for
domain-specific failures. The contract test
(`entangle-types/tests/error_codes.rs`) covers the error enums in its
`ERROR_SOURCES` list, but not yet every enum. Each code is stable and
grep-able:

| Code | Meaning |
|---|---|
| `ENTANGLE-E0050` | Multi-node mode with no trusted peer in `peers.toml` — daemon refuses to start (§5). |
| `ENTANGLE-E0107` | `peers.toml` or `revoked-tokens.toml` exists but cannot be read or parsed. Until it is fixed, every peer (or every remote request) is refused (§21a). |
| `ENTANGLE-E0108` | The peer may not run work for this node: it is not in `peers.toml`, is an observer, or is revoked (§21a). |
| `ENTANGLE-E0214` | The artifact that this node has loaded under the plugin's id is not the component that the task names. Nothing ran. Load the same build on both nodes, or do not name a component. |
| `ENTANGLE-E0215` | A peer that ran a task, or accepted a stream, reports another component than the one the task names. The output was discarded and the peer loses reputation. |
| `ENTANGLE-E0216` | The worker does not have a resource that the task asks for (`resources-unavailable`). Nothing ran; the task moves on to another node. The message names what is missing. |
| `ENTANGLE-E0217` | The operator of the worker refuses tasks that are verified with this metric (`metric-refused`). Nothing ran there. |
| `ENTANGLE-E0218` | A task or a node states its resources wrongly (a number that is negative or not finite, more than 16 custom resources, a name that is not 1 to 64 characters of `a-z 0-9 . _ -`), or a task names more than 64 preferred nodes. |
| `ENTANGLE-E0219` | A `trusted-executor` task names no node, and `[compute.peers] trusted` has no entry that counts. `entangle doctor` shows why entries do not count. |
| `ENTANGLE-E0220` | A `deterministic` task for a plugin whose component imports functions with results that can differ, such as a clock. Nothing was run. If the output does not depend on them, use `--assume-deterministic` (§11, "Submit-time determinism check"). |
| `ENTANGLE-E0221` | `--rerun-failed` for a task with several replicas. Use one replica, or leave the option out. |
| `ENTANGLE-E0222` | `--workload a-federated` without a metric. Install `metric-bleu-4`, or name one with `--metric`. |
| `ENTANGLE-E0223` | A value in the `[compute]` section of `config.toml` cannot be used. The message names the key. The daemon does not start. |
| `ENTANGLE-E0224` | The running daemon is older than the command and would ignore one of its options, so the task was not sent. Restart the daemon. |
| `ENTANGLE-E0290` | `peers.toml` or `revoked-tokens.toml` cannot be locked, or it belongs to another user (for root: also a new file in another user's directory). It was not changed, so nothing was paired, trusted, removed or revoked. If the message names another owner, run the command as that user (§3). |
| `ENTANGLE-E0293` | `compute/dispatch`: the plugin is not loaded on this node, and this node has no transport to another one that could run the task. Nothing was run. Load it with `entangle plugins load <directory>`. |
| `ENTANGLE-E0400` | The scheduler was set to require remote execution (`strict_remote`) and chose a peer, but has no mesh transport. `entangled` and `entangle` do not set this. |
| `ENTANGLE-E0401` | Task input exceeds the task's `max_input_bytes` (default 16 MiB). |
| `ENTANGLE-E0402` | The task did not reach the chosen peer, or no intelligible answer came back: the address is unknown, the connection failed, the deadline passed, or the answer was damaged. Another node is tried while attempts are left (§11). |
| `ENTANGLE-E0403` | The chosen peer answered and refused the task. The message names the peer's reason; on the daemon socket it is in `data.remote_code`. |
| `ENTANGLE-E0404` | No node can run the task. The message names each node and what it lacks. Nothing was run. (When an earlier attempt was sent and lost, the error is `ENTANGLE-E0402` with the reason of that attempt, because the task may have run; the nodes and what they lack are named at its end.) |
| `ENTANGLE-E0405` | No node is known that could run the task: no worker is in the pool, and this node was not considered. |
| `ENTANGLE-E0406` | `reputation.toml` cannot be used: it is damaged, too large, or of another version. The daemon starts without what it knew about the reputation of peers and replaces the file. It is not a trust file, so nothing is refused because of it (§11, "Reputation"). |
| `ENTANGLE-E0409` | `reputation.toml` cannot be written. The daemon goes on and tries again every minute; a restart in the meantime forgets the observations since the last write. |
| `ENTANGLE-E0407` | A peer sent a capability report that is not valid (damaged, too large, or with impossible values). It is ignored; the older one stays in use for 60 s. Both nodes should run the same version (§11, "Capability reports"). |
| `ENTANGLE-E0408` | A peer gives no capability report because it runs an older version. It is placed by its mDNS record, or as a node with one core (§11). |
| `ENTANGLE-E0410`–`E0413` | Biscuit-auth parse / mint / verify / malformed-claim failures. E0410 also covers a token that holds a key of another algorithm than Ed25519. |
| `ENTANGLE-E0436` | A keyring file exists but cannot be read, is not a regular file, or is larger than 4 MiB. Nothing is trusted until it is readable again; it is not treated as an empty keyring. |
| `ENTANGLE-E0437` | A keyring file is not valid TOML, or an entry lacks a field. The message gives the line. Fix the line, or restore the file from a backup. |
| `ENTANGLE-E0438` | A keyring entry's public key does not have the fingerprint recorded next to it, so the key would vouch for another publisher. Delete the entry and add the right key with `entangle keyring add`. |
| `ENTANGLE-E0439` | A keyring file cannot be locked or written, or it belongs to another user (for root: also a new file in another user's directory). It keeps its old content. If it names another owner, run the command as that user (§3). Also: root ran `entangle init` for another user's `~/.entangle`; nothing was written (§27). |
| `ENTANGLE-E0440` | A file of a package directory is a symbolic link, is not a regular file, or is larger than its limit (§13, "Size limits"). Nothing was loaded. Replace the link with the file itself. |
| `ENTANGLE-E0441` | `plugin.wasm.sig` or `plugin.bin.sig` is not a TOML signature bundle. Build or download the package again. |
| `ENTANGLE-E0450`–`E0463` | Remote-request capability tokens (`mesh.peer`, see §21): E0450 no token while `[trust] require_capability_tokens = true` (re-pair with `entangle pair`); E0451 not a biscuit, too large, or holding a key of another algorithm than Ed25519; E0452 does not verify under this node's identity key; E0453 issued to another peer than the presenter; E0454 does not grant `mesh.peer`; E0455 per-request expiry missing or more than 60 s (+30 s skew) ahead (a large frame's late-arrival grace extends acceptance past the per-request expiry, never this window); E0456 bound to another request; E0457 not exactly one nonce; E0458 replayed nonce; E0459 replay cache full (retry shortly); E0460 revoked on this node; E0461 a block holds content other than the accepted facts, or a third party signed it; E0462 a template restriction (`gpu_job`, `agent_session`) is not met; E0463 `revoked-tokens.toml` unreadable, so every token is refused. Expiry failures use `ENTANGLE-E0412`. |
| `ENTANGLE-E0420`–`E0425` | Bridge (cross-node relay) biscuit attenuation violations — missing fact, TTL/rate/byte-cap ceiling exceeded, or destination-pin mismatch (E0420–E0424); E0425 is a relay whose cumulative `total_bytes_cap` budget is exhausted. The ceilings are one hour, 1 MiB/s and 1 GiB. No network path uses bridge tokens yet. |
| `ENTANGLE-E0128`–`E0136` | Bridge tokens and token content: E0128 a bridge token used by another peer than the bridge it was issued to, or issued to nobody; E0129 bridge facts in the authority block instead of an appended block; E0130 a token holds something the verifier does not accept (unknown fact, rule, check over anything but `time` or with other operations than comparisons, third-party block, grant outside the authority block, a bridge token presented as a direct grant); E0131 a fact stated twice; E0132 a check in the token does not hold; E0133 more relayed bytes per second than the token allows; E0134 bridge token revoked on this node; E0135 the revocation set cannot be read, so every bridge token is refused; E0136 too many live bridge tokens to count bytes for. |
| `ENTANGLE-E0580`–`E0583` | `[runtime.inference]` at daemon start or `config set`: the endpoint is not `http://<loopback IP>:<port>` (E0580) or is on another machine (E0581), the list of models is empty or malformed (E0582), a limit is out of range (E0583). See §33. |
| `ENTANGLE-E0584`–`E0587` | Inference request refused before it reaches the server: model not named in the config (E0584), `max_concurrent` requests already running (E0585), request too large (E0586) or in another format (E0587). See §33. |
| `ENTANGLE-E0588`–`E0593` | Inference request failed: no answer from the server (E0588), an HTTP error status or a redirect (E0589), a response that is not a complete event stream (E0590) or is too large (E0591), the time limit passed (E0592), the receiver of the output went away (E0593). See §33. |
| `ENTANGLE-E0594` | Inference request not sent: another local user runs the server at the configured endpoint, or the kernel does not show who does. If it is the right server, set `server_uid` in `[runtime.inference]`. See §33. |
| `ENTANGLE-E0603` | The CLI got something that is not the response to its request (another JSON-RPC version or id, or both a result and an error). The CLI and the daemon are of different builds, or another program answers on the socket. |
| `ENTANGLE-E0604` | A request on the daemon socket is longer than its method accepts: `compute/dispatch` and `plugins/invoke` (the methods that carry task input) take 64 MiB plus 64 KiB, `security/apply-max-tier` (which lists the confirmed plugins) 1 MiB, every other method 64 KiB. The CLI refuses to send it; the daemon answers `-32600`. |
| `ENTANGLE-E0605` | A number that means nothing: `--cpu-cores` or `compute/dispatch`'s `cpu_cores` negative, infinite or not a number, or `--gpu-vram-min-mib` too large to express in bytes. Also a `--resource` that is not `<name>=<amount>` or is given twice, a `--component` that is no BLAKE3 digest, and a `--prefer` that is no peer id. |
| `ENTANGLE-E0606` | The daemon reads at most 4 requests over 64 KiB at the same time, and no place became free within 60 s. Nothing was started. Try again. |
| `ENTANGLE-E0620`–`E0624`, `E0660`–`E0671` | MCP gateway and agent sessions — see [agents.md](agents.md). E0620 is retired. |
| `ENTANGLE-E0672` | A native plugin was granted `net.lan` or `net.wan`, and this host cannot limit it to the granted destinations. The text names what is missing — see §12 |
| `ENTANGLE-E0673` | The egress proxy of a native plugin or agent, or its listener, could not be set up. Nothing was started |
| `ENTANGLE-E0674` | An entry of `--allow-host` or `[agent] allow_hosts` that cannot be used — see [agents.md](agents.md). `entangle config set agent.allow_hosts` refuses such a value; `entangle config validate` and `entangle doctor` report one that is in `config.toml` |
| `ENTANGLE-E0675` | Your own proxy (`HTTPS_PROXY`, `ALL_PROXY`, `HTTP_PROXY`) cannot be used for an agent session: only `http://` proxies are supported — see [agents.md](agents.md) |
| `ENTANGLE-E0676` | A native plugin or agent asked for a destination that it was not granted. The program gets this text with HTTP status 403, or SOCKS5 reply 2; for a plugin the daemon also logs it |
| `ENTANGLE-E0677` | The destination is allowed, but its name was not resolved or no connection was made (HTTP status 502, SOCKS5 reply 4) |
| `ENTANGLE-E0680`–`E0691` | Agent sessions, continued (range E0680–E0699) — see [agents.md](agents.md): `--require-sandbox` on a host that cannot engage every sandbox layer — Landlock ABI ≥ 3, seccomp, `no_new_privs`, a network namespace unless `--net open` (E0680), the agent sandbox could not be prepared (E0681), an unusable sandbox path (E0682), a sandboxed session whose project directory would expose the home directory, credentials or `~/.entangle` (E0683), a new or changed user-level MCP server, or an agent configuration that has become a symbolic link to another file, without consent — `--trust-new-servers` —, or a `--config` path in a directory that agents can write that is not a regular file (E0684), the daemon cannot be reached for `--entangle-tools` (E0685), no such plugin tool or bad tool arguments (E0686), the built-in server name `entangle` is already used by a configured server (E0687), a plugin invocation through the gateway failed (E0688), an agent whose adapter is deferred — Aider, Cline, Continue (E0689), the audit file of the session cannot be created (E0691). E0690 and E0692–E0699 are unassigned. |
| `ENTANGLE-E0744`–`E0747` | The headers helper of a remote MCP server, run by the gateway of an agent session: it could not be started (E0744), did not finish within 10 s (E0745), exited with an error (E0746), or printed something other than a JSON object of valid headers (E0747). The request fails and the server is not contacted without the headers. Run the command by hand to see what it reports. See [agents.md](agents.md#headers-from-a-command). |
| `ENTANGLE-E0630`, `E0640` | Retired `NotImplemented` codes for `mesh.iroh` and `mesh.tailscale`; both transports are implemented. |
| `ENTANGLE-E0651`–`E0654` | OTLP trace export: invalid `[telemetry.otlp]` endpoint (E0651; `https://` is not supported), empty `service_name` (E0652), an out-of-range exporter setting (E0653), the export thread could not start (E0654). `E0650` is retired. See §14. |
| `ENTANGLE-E0655`–`E0657` | Metrics endpoint: `[metrics] listen` is not an `ip:port` (E0655), a non-loopback `listen` without `allow_non_loopback = true` (E0656), the socket could not be bound (E0657). See §14. |
| `ENTANGLE-E0707` | Pairing: the other device speaks another version of the pairing protocol. Nothing was stored; install the same version on both (§28). |
| `ENTANGLE-E0708` | Pairing: the user of the other device said no. Nothing was stored. |
| `ENTANGLE-E0709` | Pairing: the two users did not both answer within 300 s. Nothing was stored. |
| `ENTANGLE-E0710` | Pairing: the other device went away, was stopped, gave up or sent an invalid message before the end. This device stored nothing, and its token, if it was sent, is revoked. |
| `ENTANGLE-E0711` | Pairing: this device could not record its token (then nothing was sent) or could not store the other device (then its token is revoked). The message says why. |
| `ENTANGLE-E0712` | Pairing: only on the device that showed the code. It stored the other device, which did not confirm the same. Pair the two again: until then each may refuse the requests of the other, also if they were paired before and `entangle peers list` shows them on both (§28). To give up instead, run `entangle peers remove <id>` here. |
| `ENTANGLE-E0750` | Daemon refused `security/apply-max-tier`: the new ceiling would unload plugins and the caller did not authorise unloading (§16). |
| `ENTANGLE-E0751` | A shell rc file has a damaged or duplicated wrapper block; run `entangle wrapper repair` (§15). |
| `ENTANGLE-E0752` | `max_tier_allowed` outside 1..=5 (argument or `config.toml`) (§16). |
| `ENTANGLE-E0753` | Lowering `max_tier_allowed` over loaded plugins refused: no terminal and no `--force-unload` (§16). |
| `ENTANGLE-E0754` | `config.toml` could not be edited (not valid TOML, a section has the wrong shape, or its lock file cannot be opened), or it belongs to another user (for root: also a new file in another user's directory). It was not changed. If the message names another owner, run the command as that user (§3). |
| `ENTANGLE-E0756` | A shell rc file could not be read or written (or `$HOME` is unset, or the file is not UTF-8) (§15). |
| `ENTANGLE-E0757` | `entangle wrapper repair` while wrappers are not enabled (§15). |
| `ENTANGLE-E0758` | Daemon refused `security/apply-max-tier`: a plugin above the new ceiling was not on the list the operator confirmed (loaded while the prompt waited); nothing changed, re-run to see the current list (§16). |
| `ENTANGLE-E0759` | A plugin id listed in `[plugins] disabled` was refused at load; run `entangle plugins enable <id>` (§16). |
| `ENTANGLE-E0760` | `entangle plugins enable` refused: the plugin's tier is above the current `max_tier_allowed`; raise the ceiling first (§16). |
| `ENTANGLE-E0762` | A plugin was named without its publisher or version and no loaded plugin matches (`plugins invoke`/`unload`, `compute dispatch`, `perms list`/`revoke`). `entangle plugins list` shows the loaded ones. |
| `ENTANGLE-E0763` | A plugin was named without its publisher or version and several loaded plugins match (they are from different publishers); the message lists them. |
| `ENTANGLE-E0764` | `entangle quickstart`: the chosen plugin has no `run` export (a metric component, a streaming plugin or a migration hook). Nothing was built; the message names the command for that kind of plugin. |
| `ENTANGLE-E0868` | `entangled run`: another process owns the socket or the state directory; the message names the socket, the process and the remedy. Nothing was changed (§3). |
| `ENTANGLE-E0869` | `entangled run`: `<socket>.lock` could not be created or locked (permissions, or a filesystem without `flock`) (§3). |
| `ENTANGLE-E0870` | `entangled run`: the socket path exists and is not a socket. It is never replaced; move it away or use `--socket` (§3). |
| `ENTANGLE-E0871` | `entangled run`: connecting to the existing socket failed for another reason than "refused" (for example, it belongs to another user), so it was left alone (§3). |
| `ENTANGLE-E0872` | `config.toml`: `[runtime] bus_capacity` is not from 1 to 1048576; the file does not load (§2). |
| `ENTANGLE-E0873` | `entangled status`: the daemon did not answer within 5 seconds (§4). |
| `ENTANGLE-E0874` | A call or stream was stopped: its plugin was unloaded, or was above a lowered tier ceiling, and the call was still running when the drain time was over (§16). The plugin was not at fault; what the call had already done is not undone. |
| `ENTANGLE-E0875` | The daemon refused to change the tier ceiling because the new ceiling could not be saved in `config.toml`; nothing was changed (§16). |
| `ENTANGLE-E0876` | The daemon refused to change the tier ceiling: a hot reload or another change of the ceiling did not finish within 10 s; nothing was changed, retry (§16). |
| `ENTANGLE-E0877` | `entangle security set-max-tier` / `config reload` refused: the running daemon does not save the ceiling itself (it is older than the CLI). Restart the daemon and run the command again; nothing was changed (§16). |
| `ENTANGLE-E0878` | The daemon is stopped and `plugins.state.toml` cannot be read, so the affected plugins are unknown; nothing was changed (§16). |
| `ENTANGLE-E0879` | `entangle security set-max-tier` / `config reload` / `plugins disable` refused: a daemon uses this state directory but does not serve `~/.entangle/sock` (it is starting, or was started with another `--socket`), so it has read `config.toml` already and would keep the old ceiling or load the plugin; nothing was changed (§16). |
| `ENTANGLE-E0880` | `entangle config set/get/unset`: unknown key (the message lists the keys of that section), or a key managed by another command (`wrappers.install`, `plugins.disabled`) (§26). |
| `ENTANGLE-E0881` | `entangle config set`: the value does not have the key's type (out of range, not a transport, not an address, ...); nothing was written (§26). |
| `ENTANGLE-E0882` | The daemon would refuse the `config.toml` (its parser, the start-up checks of `[logs]`, `[metrics]`, `[telemetry.otlp]`, `[native]` (`ENTANGLE-E0990`), `[mesh]` routing, the addresses in `[scheduler]` and `[mesh.tailscale]`, an enabled `[runtime.inference]`, or `multi_node = true` with no paired peer, `ENTANGLE-E0050`). `entangle config set/unset` and `security set-max-tier` write nothing (§26, §16), `config validate` fails, and `entangle doctor` fails its `config` check (§4). |
| `ENTANGLE-E0883` | `entangle init` / `install`: input ended before a question was answered; use `--headless` and flags (§27). |
| `ENTANGLE-E0884` | `entangle init`: a bad flag (unknown `--transport`, invalid `--label`), or the active Tailscale profile is not the one confirmed with `--tailscale-profile` / at the prompt (exit 64) (§27). |
| `ENTANGLE-E0885` | `entangle keys gen`: the label is not a safe file name, or a key with that label exists (never overwritten) (§31). |
| `ENTANGLE-E0886` | Pairing: the code expired; the message names the command that shows a new one (§28). |
| `ENTANGLE-E0887` | Pairing: fingerprint mismatch — a hard error; nothing is stored. See [Fingerprint mismatch](#fingerprint-mismatch). |
| `ENTANGLE-E0888` | Pairing: the other device could not be reached; the message lists each transport tried and why it failed, and suggests `entangle diag pair` (§28). |
| `ENTANGLE-E0889` | `entangle init`: the tailnet is not usable for `mesh.tailscale` — binary not found (exit 64), not logged in or stopped (65), running but offline (75) (§27). |
| `ENTANGLE-E0890` | `entangle uninstall --purge` refused: not confirmed, the daemon is running, or the directory does not look like Entanglement's (§30). |
| `ENTANGLE-E0891` | The host `tailscale` (the CLI or tailscaled) is older than 1.62.0: `entangle init` refuses to enable `mesh.tailscale` (exit 69) and the daemon does not start the transport (§10, §27). |
| `ENTANGLE-E0892` | `entangle uninstall`: the install checksum record is unreadable (§30). |
| `ENTANGLE-E0893` | Neither `tailscale version` nor tailscaled's status reports a version, so the 1.62.0 floor cannot be checked: `entangle init` refuses `mesh.tailscale` (exit 69) and the daemon does not start the transport (§10, §27). |
| `ENTANGLE-E0820` | `plugins tags`: the repository's signed listing is older than the newest one this machine has seen (rollback). Its digests are not used; reset with `--accept-older-listing` after checking with the mirror's operator (§13). |
| `ENTANGLE-E0821` | `~/.entangle/mirror-listing-state.toml` is unreadable or malformed; delete it to start the rollback record afresh (§13). |
| `ENTANGLE-E0822` | `plugins install <URL>`: the URL is not `https://` (or `http://` on loopback), or carries credentials or a fragment (§13). |
| `ENTANGLE-E0823` | `plugins install <URL>`: no `<url>.sig`, a malformed one, one that covers other bytes, or one by a different publisher than the package inside; nothing was written (§13). |
| `ENTANGLE-E0824` | A `.entanglepack` is malformed, of an unsupported version, or its index disagrees with its contents; nothing was installed (§13). |
| `ENTANGLE-E0825` | `entangle mirror set`: the URL is not a usable mirror address (§13). |
| `ENTANGLE-E0831` | `plugins verify`: the package has no `provenance.json`, or it is malformed or of a schema that this `entangle` cannot check (§19). |
| `ENTANGLE-E0832` | `plugins verify --rebuild`: the package could not be rebuilt, or the result differs from it (§19). |
| `ENTANGLE-E0840`–`E0844` | `release verify`: the Ed25519 signature of a release file has an unknown version (E0840), is malformed (E0841), covers other bytes than the file (E0842), is by a key that is not in the release keyring (E0843), or does not verify (E0844). Do not install the file (§19.2). |
| `ENTANGLE-E0850`–`E0855` | `release key split` and `combine`: the number of shares or the threshold is not valid (E0850), the secret is empty or too long (E0851), a share is damaged (E0852) or given twice (E0854), the shares belong to different splits (E0853), or there are fewer than the threshold (E0855). |
| `ENTANGLE-E0940` | `plugins install <pack>`: a package is signed by a publisher key that is not in your keyring. The message gives the fingerprint and the `entangle keyring add` command; `--trust-pack-keys <FP>[,<FP>...]` adds exactly those keys. Nothing was installed (§13). |
| `ENTANGLE-E0941` | `entangle pack`: an argument is not a package, matches no (or several) installed plugins, two packages have one plugin name, or the output file exists (`--force`) (§13). |
| `ENTANGLE-E0942` | `plugins build`: a WIT import (or `[build] wit_world`) does not name an exact `@x.y.z` version; the message lists each one. Nothing was built (§19). |
| `ENTANGLE-E0943` | `plugins build`: no `rust-toolchain.toml` in the project or its workspace root, a `channel` that is not an exact release, a pin that is not the compiler in use (or a pinned toolchain that is not installed), both `rust-toolchain` and `rust-toolchain.toml` in one directory, or a compiler wrapper / `rustc` override (`$RUSTC` included). Nothing was built (§19). For `plugins install NAME`, `quickstart` and `verify --rebuild` the same text is a warning. |
| `ENTANGLE-E0944` | `~/.entangle/mirror.toml` is unreadable or malformed; rewrite it with `entangle mirror set` or remove it with `entangle mirror unset` (§13). |
| `ENTANGLE-E0945` | `plugins install`: the validly signed package is not what was asked for: a URL whose file name is not the signed `<name>-<version>.tar.zst` (or that differs from `--expect`), an `oci://` repository/version tag that does not match the plugin, a floating tag with mirror keys configured but no verified listing, or a package not signed by `--publisher`. Nothing was written (§13). |
| `ENTANGLE-E0946` | `plugins install`: the package is an older version than the one installed for the same publisher; `--allow-downgrade` permits it (§13). |
| `ENTANGLE-E0948` | `plugins install <pack> --trust-pack-keys`: the fingerprints given are not exactly the pack's keys that your keyring lacks. Nothing was installed (§13). |
| `ENTANGLE-E0949` | `plugins install --out <DIR>`: `DIR` exists and is not a plugin package directory (nor empty); installing would replace it. Nothing was written (§13). |
| `ENTANGLE-E0947` | `plugins install oci://…`: the repository is pinned to another publisher (`~/.entangle/oci-publishers.toml`); `--publisher <FP>` re-pins it. Also: that file is unreadable or malformed (§13). |
| `ENTANGLE-E0950` | `~/.entangle/revoked-publishers.toml` exists but cannot be read, or is damaged, too large or of an unknown version. Nothing says which keys are revoked, so no publisher, release or mirror key is accepted until it is repaired. Deleting the file lifts every revocation (§13). |
| `ENTANGLE-E0951` | The publisher key is revoked on this node: a package, release, listing or metric it signed is refused, a call on its plugin was stopped, or a task for its plugin was not dispatched. `entangle trust revocations` shows by whom and why (§13). |
| `ENTANGLE-E0952` | `revoked-publishers.toml` cannot be locked or written, or it belongs to another user (for root: also a new file in another user's directory). It keeps its old content, so nothing was revoked or lifted. If the message names another owner, run the command as that user (§13). |
| `ENTANGLE-E0953` | A revocation record is malformed or its signature is wrong. Nothing was imported (§13). |
| `ENTANGLE-E0954` | A revocation was not issued by a node whose revocations are accepted here: the issuer is not a trusted peer or not the one given with `--from`, is this node itself, or has a key that is revoked here. Nothing was imported (§13). |
| `ENTANGLE-E0955` | `entangle trust revoke` / `lift`: the argument names no key or several publishers, is not written in lower-case hex digits, or (`lift`) the key was never revoked. Nothing was changed (§13). |
| `ENTANGLE-E0956` | `entangle trust`: the change is saved, but a running daemon did not apply it, or it is not known whether it did, for example because it serves another socket (`--socket`). The message says which and what to do; the exit code is 1 (§13). |
| `ENTANGLE-E0957` | A limit of the revocations is exceeded: the length of a reason, the records of a file or of one issuer, or the records of all other nodes together (§13). |
| `ENTANGLE-E0967` | The `[limits]` table of a plugin's manifest has an unknown key, a value of the wrong type or out of range, or belongs to a wasm plugin. Refused by `plugins build` and `verify`, at install and at load; see [plugin-authoring.md](plugin-authoring.md#native-tier-45-plugins). |
| `ENTANGLE-E0968` | All processes of one call of a native plugin together used up its CPU time, and were killed. The limit is the deadline of the call plus one second, or less if the manifest says so (§12). |
| `ENTANGLE-E0969` | The control group of one call of a native plugin could not be made or limited, so the call was not started; or its CPU time could not be read any more, so it was killed. The message names the step. A fault of this node, not of the plugin (§12). |
| `ENTANGLE-E0990` | A limit in `[native]` or `[agent]` of `config.toml` is out of range. The message names the key and the range. With one in `[native]` the daemon does not start and a local kernel is not made (§12); one in `[agent]` stops `entangle agent run`, and `entangle config validate` and the `config` check of `entangle doctor` fail. |
| `ENTANGLE-E0991` | All processes of one call of a native plugin together reached the memory limit (`[native] memory_mb`, or less if the manifest says so), and the kernel killed them (§12). Only with a control group that limits memory; otherwise the plugin itself sees a failed allocation. |
| `ENTANGLE-E0993` | An agent session was ended because the agent and everything it started used up their CPU time (exit status 137); see [agents.md](agents.md#limits-of-a-session). |
| `ENTANGLE-E0970` | `plugins build`: a cargo configuration file above the project's workspace root, or in `$CARGO_HOME`, has a setting that would change the package and that the build cannot override (`[profile.release]`, `[patch]`, `paths`, the wasm target's `linker`, also in a `[target.'cfg(…)']` table, `build.target` for a native plugin), or `paths` in the project's configuration names a directory that is not a package. The message lists file and setting. Move it into the project or remove it (§19). For `plugins install NAME`, `quickstart` and `verify --rebuild` a setting outside the project is only a warning; a directory in `paths` that is not a package is an error for them too. |
| `ENTANGLE-E0971` | `plugins build`: `SOURCE_DATE_EPOCH` or `--source-date-epoch` is not a number of seconds since 1970 (or is after the year 9999). Nothing was built (§19). |
| `ENTANGLE-E0972` | A package build could not run rustc with its own crate identities: the compiler could not be started, cargo passed its arguments in a file, or the identity scheme is unknown (§19). |
| `ENTANGLE-E0973` | `plugins build`: the `Cargo.toml` in the given directory is not a package (a workspace root without `[package]`). Name the plugin's own directory (§19). |
| `ENTANGLE-E0974` | `plugins verify --rebuild --clone`: the package records no git commit, or changes on top of it, or the repository holding `--source` does not have the commit on a branch or tag, or a directory above the clone (`~/.entangle` and its parents) has a cargo configuration or toolchain file. Fetch the commit, move the file away, or verify without `--clone` (§19). |
| `ENTANGLE-W0214` | **Warning (audit).** A plugin was unloaded and disabled because `max_tier_allowed` was lowered below its tier; one entry per plugin (§16). |
| `ENTANGLE-I0215` | **Info (audit).** Summary of a ceiling lowering (§16). |
| `ENTANGLE-I0216` | **Info (audit).** The operator cancelled a ceiling lowering; the previous ceiling stays (§16). |
| `ENTANGLE-I0217` | **Info (audit).** `max_tier_allowed` was raised (spec §9.4.1: raising is an audited operation) (§16). |
| `ENTANGLE-W0950` | **Warning (daemon log).** A plugin was unloaded because its publisher key was revoked; one line per plugin, with its id and the fingerprint of the key (§13). |
| `ENTANGLE-I0951` | **Info (daemon log).** The revoked keys in force changed: the keys that were added and lifted, and the number of plugins unloaded (§13). |

If you hit a code not listed above, the fastest way to find its exact meaning
and the crate that owns it is:

```bash
grep -rn "ENTANGLE-E<code>" crates/*/src/
```

On the daemon socket, an error object also carries `data.code`, the code the
message starts with (after prefixes such as `dispatch error:`), so a script
need not parse the message. When another node refused or failed a
`compute/dispatch`, `data.remote_code` holds that node's reason as a stable
label (`not-authorized`, `plugin-not-loaded`, `capability-rejected`, …).
Neither field is present for an error without a code.

---

## 7. Backup / restore

`identity.key` is the node's Ed25519 private key. **The daemon's `peer_id` —
and every existing pairing — is derived from its public key.** There is no
recovery path for a lost key:

> **WARNING:** losing `identity.key` (or overwriting it without a backup)
> permanently breaks every existing pairing. Every peer that trusted this
> node's old public key will reject the new one; you must re-pair from
> scratch on every peer with `entangle pair`.

### Backup

```bash
entangle backup --to /secure/offline/node.entangle-backup            # prompts twice
entangle backup --to node.bak --include-config --passphrase-file ~/.bk-pass
ENTANGLE_BACKUP_PASSPHRASE=... entangle backup --to node.bak          # automation
```

The archive holds `identity.key`, `keyring.toml`, `release-keyring.toml`,
`peers.toml` and `revoked-tokens.toml` (whichever exist) and, with
`--include-config`, `config.toml`.
It does **not** hold `revoked-publishers.toml` (§13): a revoked key whose entry
is in the archived keyring is trusted on the restored node. Copy the file with
the archive, or revoke the key again after the restore.
Plugin data under `~/.entangle/data` is **not** archived (a deviation from
architecture.md §9.6; back that directory up with your usual file backup). It
is encrypted with a passphrase: Argon2id (64 MiB, 3 passes, 1 lane; above the
OWASP minimum) derives a key for XChaCha20-Poly1305, and the format header
(magic, version, KDF parameters, salt, nonce) is authenticated as associated
data, so changing any byte of the file makes it unreadable. The passphrase
comes from `--passphrase-file <file>` (first line), else from
`ENTANGLE_BACKUP_PASSPHRASE` when it is set (even at a terminal; the command
says so on stderr), else from a TTY prompt (asked twice); at least 8
characters. It is never accepted on the command line. Without a TTY and without one of those
sources the command fails instead of hanging. The archive is written with mode
`0600`, atomically; an existing `--to` file is only replaced with `--force`.
A successful backup touches `~/.entangle/.identity_backed_up`, which silences
the maintenance loop's "identity has no backup" warning
(`crates/entangle-bin/src/maintenance.rs`, `warn_backup`). The loop also warns
once the key is older than `key_rotation_warn_days` (default 365 days),
counting from the older of the file's creation and modification times; the
archive records that time and `restore` puts it back as the restored file's
modification time, so a restored key keeps its age.

Keep the passphrase separate from the archive: without it the archive cannot
be opened, and there is no recovery.

### Restore (new device or disaster)

Stop the daemon, then restore. `restore` writes to `~/.entangle` of the user who
runs it, so for the systemd unit run it as the service user, who must be able to
read the archive:

```bash
systemctl stop entangled
sudo -u entangle env HOME=/var/lib/entangle \
  entangle restore --from /secure/offline/node.entangle-backup
systemctl start entangled
```

With Docker, stop the container and run `entangle restore` in another one that
mounts the same volume and the archive
([`../docker/README.md`](../docker/README.md) shows this for `entangle init`).

The passphrase is read like for `backup` (once). Decryption and validation
happen entirely before anything is written, so a wrong passphrase, a modified
or truncated archive, or an archive that is not a backup leaves the target
untouched. Restored files get mode `0600` (`~/.entangle/` `0700` if it had to
be created). The restored node has the same `peer_id`, the same keyring and
the same peer list (which holds each peer's `mesh.peer` token and the
revocation ids of the tokens this node issued), the same
`revoked-tokens.toml`, and every biscuit issued earlier stays valid, since
biscuits are bound to keys, not to the device; a token revoked before the
backup stays revoked after the restore.

If this device already has an identity, keyring or peer list that differs from
the archive, `restore` refuses (`ENTANGLE-E0864`). With `--force` it first
copies every file it is about to replace into
`~/.entangle/restore-backup-<unix_ts>/` (mode `0700`, files `0600`), then
writes the archive's files: each is first written to a temporary file
next to its target and only then renamed into place, so a write failure
(full disk, file-size limit) changes nothing, and if a rename fails the files
already replaced are put back; the error (`ENTANGLE-E0867`) says which
happened and where the copies are. Managed files the archive does not contain
(for example `peers.toml` when the source had no pairings) are moved to that
directory too, because they would be stale against the restored identity.
`config.toml` is touched only when the archive contains it.

| Code | Meaning |
|------|---------|
| `ENTANGLE-E0860` | No usable passphrase (no TTY and no file/env, empty, too short, prompts differ) |
| `ENTANGLE-E0861` | Not a backup, unsupported version, truncated, or KDF parameters out of range |
| `ENTANGLE-E0862` | Wrong passphrase, or the archive was modified |
| `ENTANGLE-E0863` | Decrypted payload is invalid (bad identity, unexpected file, malformed TOML) |
| `ENTANGLE-E0864` | Restore would overwrite existing state; pass `--force` |
| `ENTANGLE-E0865` | `backup --to` path exists; pass `--force` |
| `ENTANGLE-E0866` | No readable `identity.key` to back up |
| `ENTANGLE-E0867` | I/O error while writing |

`entangle init` can also import a bare PEM (option `i` in the wizard): if an
identity already exists and differs it requires confirmation, takes an
automatic `identity.key.bak-<unix_ts>` copy (mode `0600`) and offers to clear
`peers.toml`. `entangle restore` is the way to move a whole node.

---

## 8. Log configuration (`RUST_LOG`)

Both `entangle` and `entangled` initialize logging through
`crates/entangle-observability/src/lib.rs` (`init_with_filter` for the CLI,
`init_daemon` for the daemon), and each binary supplies its own default filter
string:

- **`entangled` (daemon) default:** `info,tokio=warn,wasmtime=warn`
  (set in `entangle-bin/src/main.rs`).
- **`entangle` (CLI) default:**
  `warn,entangle=info,entangle_scheduler=warn,entangle::audit=off,iroh::net_report=error`
  — quieter by default since it's an interactive, short-lived process (set
  directly in `entangle-cli/src/main.rs`; `pair`, `init` and `diag` print no
  lines of libraries). The audit events of `entangle agent run` are not
  printed to stderr; they go to the session's audit file, which
  `entangle logs gateway` reads. `entangle compute stream --json` names the
  transport in its final status; without `--json`,
  `RUST_LOG=entangle_scheduler=info` shows it. `RUST_LOG` replaces the whole
  default, so `RUST_LOG=info` or `RUST_LOG=entangle::audit=info` prints the
  audit events as well. Of the probes of iroh relay servers only errors are
  printed.
- **Override (either binary):** set the standard `RUST_LOG` environment
  variable (e.g. `RUST_LOG=debug`, `RUST_LOG=entangle_broker=trace,info`) —
  it takes precedence over whichever default the binary supplies, the moment
  it's set to anything parseable.
- **Format is auto-detected from the output stream:** a TTY stderr (running
  interactively) gets a compact human-readable format; a non-TTY stderr
  (systemd, Docker, or any log aggregator reading a pipe) gets
  newline-delimited JSON — no separate flag needed to switch between the two.

For systemd, `journalctl -u entangled -f` will show the JSON lines (stderr
isn't a TTY under systemd); set `Environment=RUST_LOG=debug` in the unit (or
an override file via `systemctl edit entangled`) to raise verbosity. For
Docker, `docker logs -f entangled` shows the same JSON stream; pass
`-e RUST_LOG=debug` on `docker run`, or add it under `environment:` in
`docker-compose.yml`.

---

## 9. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Daemon exits immediately with `ENTANGLE-E0050` in the log | `multi_node = true` in `config.toml` but `peers.toml` is absent or holds no trusted peer | Run `entangle pair` to add at least one trusted peer, then restart. See §5. |
| Daemon fails to start with a TOML parse error mentioning an unknown field | A typo'd config key, or a key left over from an old schema (e.g. `[runtime] multi_node` or `[runtime] max_tier`, which moved to `[mesh]`/`[security]`) | Fix or remove the offending key — `deny_unknown_fields` means every section rejects keys it doesn't recognize. Cross-check against the schema table in §2. |
| `entangled` or `entangle` ends with "cannot resolve the home directory" | `HOME` is not an absolute path, or it is unset and the password database has no home directory for this user (a container that runs under a numeric user id) | Set `HOME` explicitly (systemd: `Environment=HOME=...`; Docker: `ENV HOME=...`, already done in the shipped image). See §3. |
| Daemon fails to start: "the socket path … is … bytes long" | The path of `~/.entangle/sock` is longer than the operating system allows | Use a shorter `HOME`, or `entangled run --socket <path>` with a shorter path (`entangle` commands then do not find the daemon). See §3. |
| Daemon exits immediately with `ENTANGLE-E0868` | A daemon already runs on this socket or state directory, often one that a service manager started | Use the running daemon (`entangled status`), or stop it (`systemctl stop entangled`, `brew services stop entangle`, or `kill <pid>` with the process id from the message, if it shows one) and start again. See §3. |
| Daemon logs "socket … is group/world accessible; refusing to serve" | Something (or someone) loosened the permissions on an existing socket path before bind, or a very permissive umask affected the parent dir | Remove the stale socket / fix the parent directory to `0700`, then restart. The server will not serve on a socket it can't restrict to `0600`. |
| `entangle`/`entangled` fail identity checks with "PEM parse failed" / corrupt key | `identity.key` truncated, corrupted, or edited by hand | Restore from backup (§7, `entangle restore`); if none exists, move the damaged file away and run `entangle init`, which then generates a new identity — but every existing pairing must be redone via `entangle pair`. |
| `entangle doctor`'s `identity-perms` or `dir-perms` check warns | File/dir permissions loosened outside the tool (e.g. by a backup/restore process, or an `umask` override) | `chmod 600 ~/.entangle/identity.key` / `chmod 700 ~/.entangle` as suggested in the check's own output. |
| `entangled status` fails | Daemon not running, socket path mismatch, or daemon wedged (`ENTANGLE-E0873`) | Check `systemctl status entangled` / `docker ps`; confirm the socket path matches (`--socket` override vs. default `$HOME/.entangle/sock`); check logs for the last activity before it stopped responding. |
| Native plugin refused with `ENTANGLE-E0700` / `E0701` | No sandbox primitive on this host (E0700), or one exists but cannot take the network away (E0701). An installed bubblewrap may be unable to run, for example in the systemd unit; the message says so | Run `entangle doctor` (§12). Enable Landlock / install bubblewrap; or, knowingly, set `allow_unsandboxed_native = true`. |
| Native plugin with `net.lan` or `net.wan` refused with `ENTANGLE-E0672` | This host cannot limit the plugin to the granted destinations; the message names the missing layer | For "unprivileged user namespaces", allow them for the daemon (§12, AppArmor profile). Landlock and seccomp are needed too. Or, knowingly, set `allow_unsandboxed_native = true`. |
| Native plugin invocation fails with `ENTANGLE-E0726` | A sandbox step failed in the child before `exec` (fail-closed), e.g. user namespaces blocked by a container's seccomp profile after the probe | Check `entangle doctor`'s `sandbox trial` line; the error carries the OS errno. |
| Plugin load refused with `ENTANGLE-E0507` | The artifact is not what `runtime` declares (an executable shipped as `wasm`, a component shipped as `native`, or a binary for another OS) | Rebuild with `entangle plugins build`, which picks the artifact kind from the manifest. |
| Plugin load refused with `ENTANGLE-E0043` | Plugin's declared tier exceeds `[security] max_tier_allowed` in `config.toml` | Either raise `max_tier_allowed` (understand the tier's capability implications first — see spec §4.2) or use a lower-tier plugin build. |
| Plugin refused with `ENTANGLE-E0100`/`E0101` | The artifact's signature does not verify (E0100), or its publisher's key is not in the keyring (E0101) | E0100: get the package again from the publisher. E0101: add the key with `entangle keyring add` if you trust the publisher. |
| Remote request refused with `ENTANGLE-E0450`–`E0463` | The request carries no capability token (E0450), or the token was not accepted | Look the code up in §6. For E0450, pair the two devices again with `entangle pair`. |
| `clock-skew` check in `entangle doctor` reports `fail` | Local and daemon-host clocks have drifted >30s | Sync via NTP/chrony. Biscuit-auth tokens only tolerate ±60s, so severe drift breaks pairing TOFU and cross-node auth outright. |
| mDNS peer discovery doesn't work under Docker on macOS | Docker Desktop's `network_mode: host` is scoped to its internal Linux VM, not the Mac's real network | Use a Linux host/VM for mDNS-dependent testing, or run `entangled` natively on macOS for local dev. See [`../docker/README.md`](../docker/README.md). |

## 10. `mesh.tailscale` (tailnet transport)

Opt-in; the daemon never uses a tailnet it merely found running. It runs
only when **both** `[mesh.tailscale] enabled = true` and `"tailscale"` in
`[mesh] transports` are set; with only the first, the daemon logs a warning
at startup and `entangle doctor` shows the transport as inert.
`entangle config set mesh.tailscale.enabled true` sets both (and `false`
clears both); `entangle init --transport tailscale` does too, after checking
the tailnet (§27).

**Minimum Tailscale version: 1.62.0** (spec §11 #17). At boot the daemon runs
`tailscale version` and reads the `Version` tailscaled reports in `tailscale
status --json`, and does not start the transport when either is older
(`ENTANGLE-E0891` in the log; the rest of the daemon runs). When the CLI
cannot report its version, tailscaled's is used; when neither can be read the
transport is not started either (`ENTANGLE-E0893`). Only a `tailscale` binary
that is missing altogether does not block the start (the liveness state then
says `uninstalled` / `stopped`). Every liveness transition logs the
version `tailscaled` reports (`tailscale_version=...`) and warns when it is
below the floor.

```toml
[mesh]
transports = ["tailscale"]

[mesh.tailscale]
enabled = true
port = 41643                   # TCP, between tailnet IPs
acl-mode = "entangle-on-top"   # or "trust-tailnet" (alias "tailscale-only")
tailscale-cli = ""             # empty = `tailscale` on $PATH
# bind-ip = "100.101.102.103"  # omitted = all interfaces
```

* Only tailnet source addresses (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) are
  served: a connection from any other address (LAN, Docker bridge, the
  internet) is closed before a byte is read or sent, whatever `bind-ip` is.
  Discovery and outbound connections likewise never dial a non-tailnet
  address, even if `tailscale status` lists one.
* Inbound limits: at most 8 handshakes in flight per source address (64 in
  all), and at most 16 established connections per peer (256 in all). A
  connection over a handshake limit is closed without an answer. A peer over a
  connection limit is told so after the handshake (`connection limit`) and can
  retry once one of its connections closes.
* Outbound, the scheduler stays under those limits on its own: each task
  or stream to a peer holds one connection (until the answer, or for the
  stream's life). The node holds at most 12 of them per peer at a time and 2
  more for control frames, and sets up at most 5 at once. Work beyond that
  waits for a place instead of failing, a task until its own deadline (§11)
  and a stream for up to 30 s. The wait counts as connecting, so a peer also
  reachable another way may be served there meanwhile (§20).

* Traffic is TCP over WireGuard. A mutual Ed25519-signed X25519 handshake
  authenticates the remote `PeerId` and agrees session keys; every frame after
  it is sealed (ChaCha20-Poly1305), so a tailnet node that relays the
  connection can neither read nor inject. A `PeerId` that answers discovery
  from two tailnet nodes at once is skipped for that round (logged at warn).
  `entangle-on-top` drops any authenticated
  peer that is not in `peers.toml`, or is revoked there, before reading a request, and re-checks
  the allowlist for every request, so after `entangle peers remove` nothing
  more is served on that peer's open connections. A task that was already
  running is finished and answered (§21, "Revoking"). `trust-tailnet` also
  admits authenticated peers that are not in `peers.toml`. A peer that is
  revoked there is refused, and served nothing more on its open connections,
  as in the other mode; while `peers.toml` cannot be used, every peer is. A
  peer that was removed with `entangle peers remove` is unknown, so it may
  connect again; `entangle mesh revoke` keeps it out.
* Liveness (`active` / `stopped(reason)` / `uninstalled`) is polled every 5 s
  (5 min once uninstalled); a change must persist for two polls and leaving
  `active` needs 30 s of grace. One log line per transition, target
  `entangle::mesh::tailscale`.
* `entangle doctor` reports the current state in its `tailscale` row.
* Errors: `ENTANGLE-E0640`..`E0649`. Handshake failures are logged at debug.

**What the listener serves.** The scheduler protocols, exactly as the iroh
endpoint does: one-shot tasks (`entangle/scheduler/1`) and streaming tasks
(`entangle/stream/1`, §17), by the same task and stream servers (so the
in-flight tables and the 64-stream limit span both transports). A
connection names its protocol in its first sealed record after the
handshake, the tailnet's equivalent of an ALPN; the daemon answers
"served" or "not served" before anything else, and closes a connection
that sends anything else. Two gates apply, in order:

1. the transport's: the handshake authenticates the peer's `PeerId`, and in
   `entangle-on-top` the peer must be in `peers.toml` before it can even
   select a protocol, in `trust-tailnet` it must not be revoked there
   (both re-checked for every request and stream frame);
2. the scheduler's: the peer must be trusted in `peers.toml` (not an
   observer, not revoked; §21a) before any frame it sends is decoded, or it gets
   `not-authorized`.

`acl-mode = "trust-tailnet"` relaxes only the first gate (who may connect);
who may run work is always the peer store. Frames are capped at 16 MiB +
64 KiB, as on iroh (one maximal task input plus envelope).

Outbound, the tailnet is one of the transports remote dispatch chooses from
per peer (§20). It is used only while liveness is `active`: in `stopped` or
`uninstalled` the discovery candidates are dropped and the router skips the
transport, so peers also known over iroh or the LAN are re-routed there, and
peers known only over the tailnet fail fast with `ENTANGLE-E0430` instead of
dialling.

Discovery probes the nodes that `tailscale status` lists as online every 60 s,
and earlier when that list changes: a node that comes online is found within a
few seconds, or within about 15 s if a round has only just begun. When the list
has changed, or a peer that answered before does not, and some node does not
answer, up to six more rounds follow at intervals of 10 s. A node on which
`entangled` starts later than that is found by the next 60 s round. The output
of the `tailscale` command is limited to 32 MiB and 10 s; beyond either, the
poll fails with `ENTANGLE-E0649`.

The trusted peers that a discovery round finds are also workers a task can be
placed on, until they leave the tailnet or the tailnet stops being `active`
(§20, "Which peers are given work").

---

## 11. Replicated integrity: `Deterministic` and `SemanticEquivalent`

Spec §7.5. The node that **submits** a task verifies it; the workers only run
it. Both policies place their replicas on **distinct** trusted peers (in the
order of "Which node runs a task" below, skipping peers whose reputation for
that policy is below 0.80); replicas without a remote target run on the submitter's own
kernel. If this node cannot run the task (a resource or the plugin is missing),
those replicas fail and the others decide. A task is refused with `ENTANGLE-E0404`
before anything is sent when fewer replicas have a node than it needs to be
accepted: a majority for `deterministic`, enough for `--quorum` agreeing pairs
for `semantic-equivalent`.

* Without `--replicas` and without a workload that sets a number, both run 2
  replicas. `--quorum` of `semantic-equivalent` is by default a strict majority
  of the pairs.
* `--integrity deterministic --replicas N` — a hash quorum: a strict
  majority of the `N` outputs (`N/2 + 1`, e.g. 2 of 3) must be byte-identical
  (BLAKE3), so up to `(N-1)/2` faulty or unreachable workers are tolerated.
  Workers outside the majority lose reputation.
* `--integrity semantic-equivalent` — outputs are compared pairwise by a
  signed **metric component**; a pair agrees when its distance is
  `< --threshold`. The returned output is the replica that agrees with the
  most others (ties: most agreeing pairs among it and the replicas that agree
  with it, then smallest total distance, then smallest output BLAKE3), and the
  task is accepted when at least `--quorum` agreeing pairs back **that**
  output — agreeing pairs in an unrelated group of replicas do not count.

### Setting up a metric

Metrics are wasm components implementing `entangle:integrity/metric@0.1.0`.
The catalog's metrics are listed under "Stdlib metrics" below. Install one on
the submitter:

```bash
entangle plugins install metric-bleu-4      # builds, signs with your key, trusts it — never loaded
entangle compute dispatch <plugin-id> --input 'translate: bonjour' \
  --integrity semantic-equivalent --metric <your-fingerprint>/metric-bleu-4@0.1.0 \
  --replicas 3 --quorum 2 --threshold 0.15 --json
```

`--metric-dir` defaults to `~/.entangle/plugins/<metric name>`. The metric's
publisher key must be in the **submitter's** keyring (`entangle keyring list`);
anything else is refused with `ENTANGLE-E0307` before a single replica is
sent. The daemon reads `keyring.toml` again when it loads a metric, when it
accepts a task and before each comparison, so a key added or removed counts
without a restart. The same component signed by another publisher, or packaged
under another version, is a metric of its own and can be used beside the first.
The metric runs only on the submitter, at tier 2 (no filesystem, no network,
256 MiB memory, 10 s per comparison) — workers never load it.

### What the verifier refuses

| Code | Meaning | What to do |
|---|---|---|
| `ENTANGLE-E0300` | A replica returned more than `max_output_bytes`. Checked before any metric is loaded; logged as an `OutputSizeExceededWarning` event (target `entangle::telemetry`) and the peer's reputation drops. | Investigate the named peer; raise `max_output_bytes` only if the output really is that large. |
| `ENTANGLE-E0302` | Too few replicas produced output (unreachable peers). | Check `entangle mesh peers`; the first underlying failure is reported instead when there is one. |
| `ENTANGLE-E0304` | `Attested` policy — TEE attestation is not supported yet. | Use `trusted-executor` for your own hardware. |
| `ENTANGLE-E0305` | No strict majority of the `deterministic` replicas returned identical output. Nobody loses reputation (there is no majority to disagree with). | The workload is not deterministic, or several peers are faulty. |
| `ENTANGLE-E0306` | `SemanticEquivalent` sent straight to a kernel. | Submit through the daemon / `compute dispatch`. |
| `ENTANGLE-E0307` | Metric publisher not in your keyring. | `entangle keyring add` the publisher you actually trust, or use your own build. |
| `ENTANGLE-E0308`–`E0310` | Metric reference inconsistent, not loaded, or package rejected (bad signature, tier > 2, capabilities, not a metric component). | Rebuild/reinstall the metric; check `--metric-dir`. |
| `ENTANGLE-E0311`–`E0312` | The metric trapped / timed out / ran out of memory, or returned `NaN` or a negative distance, on **every** pair. When only some pairs fail, each failed pair counts as incomparable (a `MetricComparisonFailed` event at `entangle::telemetry`) and the task is still decided by the rest; a replica none of whose comparisons succeeded is reported `failed` with this error and loses reputation. | Fix the metric (a metric may return `+inf` for "incomparable"), or investigate the peer whose replica is reported `failed`. |
| `ENTANGLE-E0313` | Unusable policy: `replicas` outside 2..=16, `quorum` outside 1..=pairs, threshold not a finite number > 0. | Fix the flags. |
| `ENTANGLE-E0314` | Not enough agreeing replica pairs back any one output. When a strict majority of the replicas did agree, the remote replicas that agreed with none of them lose reputation. | The outputs genuinely differ, or the threshold is too strict for the metric. |
| `ENTANGLE-E0315` | A worker reported running under a different policy hash (INV-INT-1). The peer loses reputation. | Investigate the peer. |
| `ENTANGLE-E0316` | A control frame tried to change the policy of an in-flight task; the worker refused (the policy is immutable for a task's lifetime). | Submit a new task instead. |
| `ENTANGLE-E0318` | Two groups of replicas agree internally, equally well, but contradict each other, so there is no single answer to return. Nobody loses reputation. | Re-run with more replicas or a higher `--quorum`; if it recurs with the same peers, investigate them. |
| `ENTANGLE-E0319` | Not returned to the caller: logged (`SpotCheckAttestationFailure`) when a Layer-2 spot-check's re-run did not reproduce an output that was already accepted and returned (see below). The replicas behind that output lose reputation. | Treat results those peers returned as suspect; investigate them. Repeated failures exclude them from placement for that policy. |

Every successful dispatch reports the task's `policy_hash` (SHA-256 of the
canonical policy encoding) and, with `--json`, one record per replica: peer,
local/remote, status (`canonical`, `agreed`, `disagreed`, `failed`) and the
policy hash that replica observed.

### Spot-checks (Layer 2)

Replication only compares the replicas of one task with each other, so
replicas that collude — return the same wrong answer — win their vote. The
Layer-2 spot-check (spec §7.5) is the counterweight. After a
`deterministic` or `semantic-equivalent` task is **accepted** and its result
returned, the daemon re-runs it, with probability
`[scheduler] spot_check_probability` (default `0.01`, i.e. 1 %), on an
executor that ran none of its replicas: this node's own kernel if it has the
plugin loaded (the one executor it can trust), else a trusted peer whose
reputation for that policy is not excluded, **drawn at random** (else the
check is skipped). If this node's kernel ran a replica and the remote
majority outvoted it, that output is the re-run (nothing runs again). An
executor that cannot produce a comparable re-run (the plugin is not
installed there, it is unreachable, it breaks a guard) is followed by the
next one, up to four. The re-run is compared with the accepted output on
this node, as replicas are: byte-identical (BLAKE3) for `deterministic`,
metric distance `< --threshold` for `semantic-equivalent` (in acceptance's
pair order).

One re-run never outweighs the replicas on its own word. A re-run that does
not reproduce the accepted output is decisive only when it is a
`deterministic` re-run on this node's own kernel; otherwise (a remote
checker may lie; a `semantic-equivalent` re-run may be an honest outlier) the
next executor re-runs the task to break the tie.

* **Match** (counted as `confirmed`): the remote replicas behind the
  accepted output are credited — also when a tie-breaker reproduced the
  accepted output, in which case a remote checker that contradicted it loses
  standing (reason `spot-check-dissent`).
* **Mismatch** — an attestation failure, `ENTANGLE-E0319`: decisive, or
  corroborated by the tie-breaker. Every remote replica that produced or
  agreed with the accepted output loses reputation for that policy (reason
  `spot-check-mismatch`), a `SpotCheckAttestationFailure` warning is logged
  at target `entangle::telemetry` (task id, plugin, policy hash, checker,
  tie-breaker, both BLAKE3 digests, the metric distance, the penalised peers)
  and counted as `mismatch`.
* **Inconclusive**: no executor produced a comparable re-run (each failed,
  timed out, was oversized or echoed another policy hash), the metric could
  not compare it, or a contradiction could not be settled (no tie-breaker
  left, or it agreed with neither side). Nobody behind the accepted output is
  blamed (a remote executor that broke the size or policy-hash guard loses
  standing itself). With only remote checkers, blaming anyone needs two
  spare peers; a mesh with one spare peer and the plugin not loaded here
  can confirm results but not catch colluders.

It is **detective, not preventive**: the check starts after the caller has
its result and never changes it. A wrong answer that colluders got accepted
is not recalled; what changes is that they are caught at the sampling rate
and, after a few failures, excluded from placement for that policy (§11
reputation tiers). If a single task must not be wrong, ask for more replicas.

Not checked: `none`, `trusted-executor` (spec §7.5 exempts them) and tasks
whose accepted output this node's own kernel already produced or agreed with
(a local replica). At most `spot_check_max_concurrent` (default 4) run at
once; a sampled task that finds them all busy is skipped and counted
(`skipped_saturated`), never queued. `compute dispatch --json` reports the
decision as `spot_check`: `scheduled`, `not-sampled`, `skipped-saturated`,
`skipped-no-checker`, `exempt-policy`, `exempt-reproduced-locally` or
`disabled`; the verdict itself goes to the log and the
`entangle_integrity_spot_checks_total` metric (§14a), never back into the
result. Set `spot_check_probability = 0` to turn spot-checks off (every
spot-check is one more execution of the task on someone's machine).

Known limitations:

* **Colluders that outvote the local kernel.** When this node's own kernel
  ran a replica and was outvoted, its output counts as the spot-check re-run
  only if the task was sampled. With `spot_check_probability = 0` nothing is
  ever re-run, and at the default rate colluding peers that outvote the
  submitter's own kernel are penalised only on the sampled share of such
  tasks.
* **Executors can tell a spot-check from the policy.** The sealed policy shows
  `replicas: N` to every executor. A worker that is never best-ranked for a
  `Deterministic { replicas: 1 }` task can therefore tell that a frame it
  receives is a spot-check, and answer it honestly (for a lie it told as a
  replica) or make it inconclusive. A remote checker's contradiction needs an
  independent tie-breaker, which bounds framing, but this does not hide the
  check from a colluder. Nothing in the code changes this; mitigate with more
  replicas.

Scheduler wire version: v4 (a task names its component and carries its
resources, and its token is bound to them; v3 added the "still running" frames
of a worker, v2 the policy and its hash). Two nodes with different versions
refuse each other's tasks at once with `ENTANGLE-E0330` (`unsupported scheduler
wire version`); upgrade both ends. Nothing is sent again in an older format,
because an older worker could not check what the task asks for. If another
worker can run the task, it moves on to that one. The wire version of streams
is 2 (`ENTANGLE-E0360` between different versions).

---

### Which node runs a task

Spec §7.3. This node is a candidate for its own tasks like every trusted peer.
`entangle compute dispatch` therefore also runs a plugin that only a peer has
loaded. The replicas of a replicated task go to distinct workers first, in the
order below, and this node runs only those that no worker takes.

**Left out** is a node that

* has fewer cores, less memory, less of a custom resource, no such GPU or NPU
  than the task asks for, or whose memory is not known when the task asks for
  some. This holds for this
  node too, in every case: without a worker, without a transport, and for the
  replicas that no worker takes. Network bandwidth never excludes a node,
  because nothing measures it;
* does not have the plugin loaded, as far as is known, or has it as another
  component than the task names (`--component`). A peer whose plugin
  holds `host.docker-socket` counts as such a node, because it runs that plugin
  only for callers of its own (§21a);
* has a reputation for the integrity policy that is excluded, also when
  `--allow` names it;
* is not on the allowlist of a `trusted-executor` task;
* speaks another version of the scheduler protocol, or does not trust this
  node.

**Among the others** the first difference in this list decides:

1. a worker that did not answer the last question for its report comes last;
2. a node with a free task slot comes before a full one (`[scheduler]
   task_slots`, by default one per core);
3. the nodes that the task prefers (`--prefer`), in the order it names them;
4. a node that has the plugin comes before one of which this is not known;
5. among full nodes, the one with the lower load comes first;
6. the higher score: measured round trip, share of the slots that is taken, and
   `[scheduler] cost`;
7. this node comes first, because nothing has to be sent;
8. the lower peer id.

So a task whose plugin is loaded here runs here while the node is not busier
than the others, and spreads over the workers when it is. To force a task to
another node, name it: `--integrity trusted-executor` with its peer id. Each
task counts on its node from the moment it is placed, so tasks that start
together do not all go to the same one.

**What a task can ask for.** `compute dispatch` and `compute stream` have the
same flags:

| Flag | Meaning |
|---|---|
| `--cpu-cores <n>`, `--memory-bytes <n>` | At least this much of the machine, not of what is free. |
| `--gpu`, `--gpu-vram-min-mib <n>`, `--gpu-backend <b>` | A GPU, with this much memory, with this backend (`any`, `metal`, `cuda`, `vulkan` or `rocm`). Each of the three asks for a GPU. |
| `--npu <vendor>` | An NPU of this vendor, or `any`. |
| `--network-bps <n>` | Changes the score and excludes no node. It has no effect while no node reports a bandwidth. |
| `--resource <name>=<n>` | At least this much of a custom resource (below). May be repeated. |
| `--component <blake3>` | Exactly this build of the plugin. `Component:` in the output of an earlier task or stream shows the digest. |
| `--prefer <peer-id>` | `dispatch` only. This node before others that can run the task and have a free slot. Excludes no node; replicas and retries follow it too. The id of this node counts as well: without it, replicas go to other nodes first and here only if there are too few. May be repeated, up to 64. |

`compute stream` runs on its `--peer`; there the flags only let that peer refuse
the stream before it starts. Without a daemon, `--allow-local` compares the
flags with the hardware of this machine and with `[compute.resources]` of its
config file.

**A node that lost the plugin** since its report answers `plugin-not-loaded`.
In the same way a node that has the plugin as another component than the task
names answers `component-mismatch`, one that lacks a resource
`resources-unavailable`, and one that does not accept the metric of the task
`metric-refused`. Nothing ran there, so the task moves on at once and this uses
up none of its attempts. It asks each node once and stops after 8 moves, because each one
sends the input again. After `plugin-not-loaded` the node is not asked for this
plugin again for 60 s, unless a new report lists it. A replica of a replicated
task that no other node is left for runs on this node, if this node can run it.

**The worker decides by itself** whether it has what a task asks for: it
compares the resources in the request with its own hardware record, the same
one that it gives to its peers (`ENTANGLE-E0216`). This is a check before the
task runs. It limits no memory and gives a wasm plugin no GPU.

**Custom resources** are for what the hardware record does not know, such as a
scanner or a licence. The operator of a node declares them:
`entangle config set compute.resources.scanner 1`, then restart the daemon. A
task that asks for `scanner=1` runs only on nodes that declare at least 1.
Entanglement does not check the declaration, and the tasks that run do not
reduce the amount.

**When nobody is left** this node asks the workers for new reports, waits at
most 2 s and at most half of the task's `timeout_ms`, and then refuses the
task. The message names up to 16 nodes with everything that speaks against
each:

```text
ENTANGLE-E0404: no node can run 0f3c…/upscale@1.0.0: this node: plugin not
loaded; desk (4f12a0b3...): no GPU; attic (9a01c4d5...): 8.0 GiB memory, 16.0
GiB asked
```

A worker that gives no reports may have the plugin, so it is tried. The input
of a task with a mistyped plugin id can therefore reach such a peer; use
`trusted-executor` to say who may see an input.

### Reputation

Spec §7.5. For each peer and each integrity policy this node keeps a score from
0 to 1, which starts at 1. A result that is accepted raises it, a fault lowers
it: an output over `max_output_bytes`, a wrong policy hash, an output of
another component than the task names (`ENTANGLE-E0215`), disagreement with
the majority, an output that a spot-check did not reproduce, a broken stream
protocol. Below 0.80 the peer is excluded for that policy and gets no task, not
even a first try. Three faults in a row are enough.

* For `none` and `trusted-executor` an accepted result means only that the peer
  answered within the limits. A single `deterministic` run (`--replicas 1`)
  raises nothing, because nobody compared its output.
* An exclusion ends 24 h after the last observation. The peer is then on
  probation: one more fault excludes it again at once, and it needs several
  good results to get above that.
* The scores are kept in `~/.entangle/reputation.toml` over a restart. They
  hold what this node saw itself, are never sent to anybody, and grant nothing.
  At most 4096 are kept; the oldest go first, excluded ones last.
* To forget them, stop the daemon, delete the file and start the daemon again.
  Without the stop the daemon writes the file again.

### Capability reports

Spec §7.2. Every node asks its workers what they have and how busy they are:
CPU cores, memory, GPU, NPU, custom resources, cost, task slots, running tasks,
free places for streams, and the loaded plugins with their digest (at most 256 plugins and
48 KiB; the report says how many ids did not fit). Plugins that hold
`host.docker-socket` are left out, because they run for no peer (§21a). A worker is asked

* as soon as it is known, and then about every 20 s;
* again at once when it refuses a task because the plugin is not loaded there;
* only every 10 minutes when it refuses the question: it runs a version
  without reports (`ENTANGLE-E0408` in the log, once), speaks another scheduler
  protocol, or does not trust this node. The last two run no task of this node
  and are left out;
* after about 20 s when it did not answer. A peer at its connection limit
  (`ENTANGLE-E0320 ... it is at its connection limit`) counts as one that did
  not answer: it stays a candidate and comes last until the next report.

What a report changes:

* The hardware and the cost of the worker come from the report from then on,
  and not from mDNS, whose records are not authenticated. That stays so for as
  long as the peer is trusted and this daemon runs, also when the report is old
  and when the peer was gone for a while.
* The list of plugins and the number of running tasks count for 60 s. After
  that they are "not known", which excludes nobody.
* A report that is damaged or has impossible values is ignored as a whole
  (`ENTANGLE-E0407`, a warning, once).

Only a peer that is `trusted` here can ask, as for a task. The question carries
no capability token, so a trusted peer whose token is missing or revoked still
sees the hardware, the load and the plugin ids of this node, but cannot run
anything. A report is what the peer says about itself; it decides where work is
sent and nothing else. `entangle diag mesh` shows it (§14c).

### Failure handling: retries and speculative copies

Spec §7.6. Every remote replica of a task runs as a *slot* that can retry and
back up:

* **What is retried** — only a failure that says nothing about the task: the
  transport failed **after the request was sent and before any answer**
  (`ENTANGLE-E0432`: the worker crashed, the connection was lost, or the
  worker went silent, see below), or the
  worker **could not be reached** (`E0430`, `E0431`). The error text of an
  attempt does not say whether another one followed. For a task that succeeded
  that is in the `Attempt:` lines of `entangle compute dispatch` and in
  `attempts` of its `--json` output. For a task that failed there is no such
  list; the daemon logs `retrying a failed attempt` for each retry. An answer from the worker
  (a plugin error, a policy, capability-token or
  allowlist refusal), an integrity failure (oversized output, policy-hash
  mismatch) and a **timeout** (`E0331`: no answer within the task's own
  `timeout_ms` plus 10 s for the network) are final. A worker that does not
  have the plugin loaded any more is not a failure of the task either: it moves
  on to another node ("Which node runs a task" above).
  When a call fails on the worker, the submitter gets the code, the limit that
  was reached or what the plugin itself answered. What else the worker's error
  says, such as paths, the plugin's stderr or the state of its sandbox, is in
  the log of the worker only (`scheduler: remote task failed`).
* **How long a task may run** — as long as its `timeout_ms` says, on every
  transport; a worker runs no remote task for longer than 5 minutes. The
  transports' own request timeout (30 s) is for control traffic and does not
  apply to tasks.
* **How a lost worker is noticed** — a worker says at a regular interval that
  it still runs the task: a twelfth of the task's `timeout_ms`, at least
  1.5 s and at most 5 s. When nothing at all arrives for four intervals, the
  submitter takes the worker for lost (`E0328`, `E0329`), although the
  connection reports no error: the worker is frozen, or the network between
  the two drops everything. That is 10 s for the default timeout of 30 s, 6 s
  for 18 s or less and 20 s for a minute or more. After a large input the
  limit is up to 16 s longer. The rule is fixed, and a retry gets what is
  left of `timeout_ms`: a task with a timeout of 6 s or less has nothing left
  when a silent worker is noticed and is not retried after that, and one with
  a little more has little time left.
* **How many requests a node has open to one peer** — 12 tasks at a time over
  one transport (over the tailnet this includes streams), and 2 control
  frames (`Cancel`, the question for a capability report, the round-trip
  probe), which have places of their own and never wait behind tasks. A further task waits for a place until its own deadline. If
  none becomes free, it fails with `ENTANGLE-E0332`: this node's own limit was
  reached, the task was not sent, the worker is not treated as unreachable,
  and there is no retry.
* **A missed deadline stops the work** — the submitter closes the connection
  and sends the worker a `Cancel` control frame on a new one.
* **A submitter that is gone stops the work** — a worker stops a task when
  the submitter's connection closes; its `entangle_remote_serve_total` counts
  it as `abandoned`. When the network silently drops everything, the
  worker notices after about 30 s over iroh. Over the tailnet a worker on
  Linux notices when a frame it sent has not been acknowledged for 30 s; it
  sends one at least every 5 s, so after at most about 35 s. A worker on macOS relies on TCP
  keep-alive probes instead, set to about the same time; that was not
  measured. Until then the task runs on, at most to its own timeout.
* **The lost copy is cancelled first** — after a failure lost after send,
  the dispatcher sends that attempt's worker a `Cancel` control frame and
  waits for its answer (at most 2 s) before the retry starts: only the
  connection may have been lost, and the worker may still run the copy. After
  silence the `Cancel` is sent as well, but the retry starts at once: a
  worker that does not answer would only use up the time that is left.
* **Where** — another node that can run the task, in the order above, this
  node included; never one that holds a replica of the same task and never one
  this replica already tried. A single-replica task lost after send may go back to the
  same worker when there is no other (it may have restarted), or when the
  others refused the task because they do not have the plugin, and it is still
  eligible; an unreachable worker is never retried. The target is chosen
  when the backoff ends, so a worker excluded (reputation) or removed from
  the pool during the backoff is not used.
* **How often** — the task's retry policy (`--max-attempts`, default 3
  attempts in all, at most 8; waits of 200 ms doubling to 5 s) and its deadline: no
  retry starts after `timeout_ms` from the first attempt, and a retry gets
  the time that is left. A retry is a new request: a fresh task id and a
  fresh per-attempt capability token.
* **Speculative copies** (`[scheduler] speculation`, off by default) — a
  remote attempt still running past the threshold gets one backup copy on
  another eligible node (same rules) that has a free task slot. A task that
  runs on this node gets none. The first **valid** result (within
  `max_output_bytes`, echoing the dispatched policy hash) wins; the other copy
  is cancelled: its request is dropped and a `Cancel` control frame tells its
  worker, which stops the run at its next await point (for a computing wasm
  guest within about 50 ms) and frees its slot. For a
  replicated policy the backup only ever **replaces** the slow replica — the
  result still has exactly `N` replicas. If the plugin fails in one copy and
  the other one gives no valid result, that failure is the result and nothing
  is retried. `won` / `lost` are counted only
  when a backup was actually launched (with no other eligible worker, no
  backup starts and nothing is counted). A `median` threshold too large to
  represent (a huge `speculation_factor`) never fires.

Every attempt is in the result (`attempts` in `compute dispatch --json`, and
one `Attempt:` line each in text mode when there was more than one) and
counted in `entangle_scheduler_retries_total` /
`entangle_scheduler_speculative_total` (§14a).

In text mode `compute dispatch` prints its report lines and `Output:` on
stdout, the output in base64 when it is not text. To get the exact bytes use
`--raw` (the bytes alone on stdout) or `--output-file <PATH>`; both move the
report lines to stderr and cannot be combined with `--json`. `compute dispatch`
and `plugins invoke` refuse an `--output-file` that cannot be written before the
task runs. A disk that fills up, or a directory removed while the task runs,
still loses the output.

### Submit-time determinism check

A plugin declares non-determinism in its manifest:

```toml
[plugin]
pure = false                              # two runs on one input may differ
nondeterministic = ["clock", "entropy"]   # or "network", "gpu-float"
```

A `net.lan` / `net.wan`, `agent.invoke` (an agent or LLM call) or
`mesh.peer` (answers from other peers) capability counts too. A
`deterministic` task for such a plugin is refused **before anything is
placed** with `ENTANGLE-E0470`, which names the reasons and points at
`--integrity semantic-equivalent`. The submitter checks the manifest its own
kernel verified when it loaded the plugin (the declaration is read from the
verified bytes at load; editing or deleting `entangle.toml` afterwards
changes nothing until a reload); an executor checks its own copy again
before running a `deterministic` replica and answers `nondeterministic`
(with the same E0470 text) — so a submitter without the plugin is refused
too. A node checks what it has loaded directly before it runs the task, also
when it is the submitter itself, and runs exactly that build. A node that has
another component than the task names is not asked for its manifest: it answers
`component-mismatch`. Both keys are optional; without them nothing is assumed. A key of the
wrong type (`nondeterministic = "entropy"` instead of a list) does not stop
the plugin from loading, but fails closed: `deterministic` is refused with
E0470 naming the unreadable declaration.

The functions that the component of the plugin imports count too. A
`deterministic` task is refused with `ENTANGLE-E0220`, which names them, when
the component imports a function that is not on a fixed list: the functions of
`wasi:io`, `wasi:cli` and `wasi:filesystem`, `wasi:random/insecure-seed`,
`entangle:plugin/logging` and `entangle:plugin/stream`, and `fetch`, `release`
and `drop` of `entangle:plugin/capability`. So clocks, random numbers, sockets,
`entangle:plugin/host-info` and every function that is added later refuse the
policy. The submitter checks its own copy of the plugin, if it has one loaded.
The presets `b`, `b-federated` and `c` are `deterministic` and refuse such a
plugin too.

If the output of a plugin does not depend on such a function (it measures its
own speed, for example), run the task with `--assume-deterministic`. This
overrides the imports for one task. It does not override what the manifest
declares.

Not detected: differences that come through files in the plugin's storage or
their times, and a `capability.fetch` whose answer depends on the grants of the
node. A native plugin has no imports; only its manifest counts.

The hash maps of a plugin are not a source of differences: in a
`deterministic` task `wasi:random/insecure-seed` returns a number that is
computed from the input of the task, so a `HashMap` has the same order in
every replica. In every other task the number is random.

### Nodes trusted for correct results

`--integrity trusted-executor` accepts the output of the nodes you name, without
a comparison. To keep the list in one place, put your own nodes in the config
and restart the daemon:

```bash
entangle config set compute.peers.trusted <peer-id>,<peer-id>
```

A `trusted-executor` task that names no node then uses this list. Nodes that a
command names, with `--allow <peer-id>` or
`--integrity trusted-executor=<peer-id>,<peer-id>`, replace the list for one
task. The daemon reads the list for `compute dispatch`; `compute stream` and
`--allow-local` read the config file themselves.

An entry counts only while the peer is also paired as `trusted` in `peers.toml`,
because the list makes nobody trusted. An entry for a peer that is not paired,
an observer or a revoked peer is ignored; the daemon logs it and `entangle
doctor` shows it. Each task looks at `peers.toml` again, so a revoked peer gets
no further task. The id of this node counts as well; without it no such task
runs here. While `peers.toml` cannot be read no entry counts. If none is left
the task is refused with `ENTANGLE-E0219`.

### Workload presets

`--workload` applies the spec's reference workloads (§7.0) to `compute
dispatch` and `compute stream`; any explicit flag overrides the preset:

| Workload | `compute dispatch` | `compute stream` |
|---|---|---|
| `a` — LLM offload to your own machine | `trusted-executor` over the `--allow` ids, else the config list (`ENTANGLE-E0219` without both), `max_output_bytes` 1 MiB | `trusted-executor` over `--allow`, else the config list, else the `--peer`, `max_total_bytes` 64 MiB, credit window 32, partial output kept |
| `a-federated` — LLM work on machines that do not know each other | `semantic-equivalent`, 3 replicas, 2 agreeing pairs, distance below 0.15 under `metric-bleu-4` | refused (`E0473`) |
| `b` — batch on a trusted home mesh | `deterministic`, 1 replica | refused (`E0473`) |
| `b-federated` — batch on a federated mesh | `deterministic`, 3 replicas (quorum 2) | refused |
| `c` — test-suite runs | `deterministic`, 1 replica, 3 attempts, a failed test runs once more (see below) | refused |

`--replicas` alone overrides a preset's replica count (`--workload
b-federated --replicas 5` runs 5 replicas); it is ignored for workload `a`,
whose policy is `trusted-executor`.

Workload `a-federated` needs a metric: `--metric`, or the package in
`~/.entangle/plugins/metric-bleu-4` (`ENTANGLE-E0222` without either). Its
publisher must be in the keyring. `--threshold`, `--quorum`, `--replicas` and
`--metric` each replace one value of the preset. The threshold is a
**distance**: lower is stricter, and two outputs agree when their distance is
below it. 0.15 stands for the similarity 0.85 of the specification; outputs
with a BLEU score of exactly 0.85 do not agree. The quorum counts pairs that
agree, not replicas: if one replica of three differs from the others, one pair
is left and the task fails.

Workload `c`'s "3 attempts" is the ordinary retry policy (a worker that
crashes or is lost mid-task, §7.6 above), which is also the default.

**Flaky tests.** With workload `c`, or `--rerun-failed`, a task whose plugin
returns an error or traps runs once more, on another node that can run it if
there is one, else on the same one, and with the time that is left of its
`--timeout-ms`. If the other node refuses the task or cannot be reached, it runs
on the node where it failed. The side effects of the plugin then happen twice.

* If the second run succeeds, its output is the result, marked as flaky
  (`"flaky": true` in `--json`, `Result: flaky` in text mode). The exit code is
  0. Both runs are listed as attempts, the first one with its error.
* If it fails too, or runs out of time, the task fails with the second error,
  and the text has both.
* If there is no second result, because no node takes the task again, no time is
  left, or the connection is lost, the task fails with the first error. The text
  says why there is none.
* With `[scheduler] speculation`, a backup copy counts as the second run: the
  task is flaky if the plugin fails in one copy and succeeds in the other, and
  has failed twice if it fails in both.
* Timeouts, refusals and lost workers do not count as a failed test, and a
  failed test costs the worker no reputation.
* A test that reports its failure inside a successful output is not seen,
  because the scheduler does not read outputs.
* With several replicas the option is refused (`ENTANGLE-E0221`), because the
  replicas already show a difference. `--workload c --replicas N` with N > 1
  switches it off.

The library equivalent is `entangle_scheduler::Workload::apply_one_shot` /
`apply_stream`.

### The executed component

Every task records the BLAKE3 digest of the component that produced its output
(`executed_component` in `--json`, `Component:` in text mode; for `compute
stream` in the last JSON object, and on stderr in text mode): this node's own
loaded artifact when it ran the task, otherwise the digest the executor
reports. It is the executor's claim, attributable to it through the
authenticated transport, not independently verified: a dishonest executor can
report one component and run another. Replicas, spot-checks and
`trusted-executor` help against that, the digest does not.

If the task does not name a component and this node has the same plugin id
loaded as wasm, each replica says whether the worker ran the same build
(`component_match`), and another build is logged as a warning. It is not
refused: `entangle plugins install` builds a plugin on each machine, and two
builds of one version can differ.

With `--component <blake3>` a task names the component itself. A node that has
the plugin as another component refuses the task before it runs anything
(`ENTANGLE-E0214`), and the task moves on to another node. The output of an
executor that reports another digest than the named one is discarded
(`ENTANGLE-E0215`), and the executor loses reputation. A stream compares the
digest before the first chunk.

### `compute/dispatch` for other clients

The parameters `assume_deterministic`, `component`, `gpu_backend`, `npu_vendor`,
`network_bandwidth_bps`, `custom_resources`, `prefer` and `rerun_failed` are
optional. A daemon of an earlier version ignores them and runs the task as if
they were not there. A client that sends one of them therefore calls `version`
first and checks that `features` contains `dispatch-policy`; the CLI does this
and answers `ENTANGLE-E0224` otherwise, also for `--workload c`. An empty
`allowlist` of `trusted-executor` means the config list; an earlier daemon
refuses it.

`require_attested_inputs` (spec §7.5) is **not implemented**: it needs
attestation hardware.

### Stdlib metrics

| Metric | Package | Distance |
|---|---|---|
| BLEU-4 | `plugins/metric-bleu-4` | `1 − BLEU-4` over whitespace tokens |
| Relative L2 | `plugins/metric-numerical-l2-relative` | `‖a − b‖ / max(‖a‖, ‖b‖)` over numeric vectors |
| Embedding cosine | `plugins/metric-embedding-cosine` | `1 − cos` of a pinned feature-hashing embedding (words and character trigrams) for text, of the vectors themselves for outputs that are a JSON array of two or more numbers (a bare number or `[42]` is an answer, compared as text); a threshold around `0.3` accepts paraphrases. Not a neural sentence model (see its README). |
| Image SSIM | `plugins/metric-image-ssim` | `1 − SSIM` of two PNG or JPEG outputs of equal size; other inputs are incomparable (see its README). |
| Logprob KL | `plugins/metric-logprob-kl` | Mean symmetrised KL divergence of per-token logprobs, given as a JSON array of token-to-logprob objects (see its README). |

## 12. Native (tier 4–5) plugins and the OS sandbox

A native plugin is a host executable (`runtime = "native"`, packaged as
`plugin.bin`). It is signature-verified exactly like a wasm component, then
run as a **sandboxed subprocess**, one fresh process per invocation, spoken
to over length-prefixed frames on stdin/stdout (`crates/entangle-sandbox`).

**Disable them.** `[security] max_tier_allowed = 4` refuses every tier-5
plugin; `= 3` refuses every native plugin. Refusal happens before signature
work, capability grants, or any file write (`ENTANGLE-E0043`).

**What the sandbox is made of.** The capabilities the broker grants become
the profile; everything else is denied.

| Layer (Linux) | What it does |
|---|---|
| Landlock (ABI ≥ 1) | Filesystem allowlist: the staged binary (read+exec), system libraries and loader cache (read+exec), the package directory (read), the plugin's storage scopes (read+write, never exec), `/dev/null`. Scopes are resolved without following symbolic links (the daemon resolves its own data and package directories first), so a plugin that can write into a share cannot redirect another plugin's grant with a planted link. ABI ≥ 4: TCP bind denied, and TCP connect except to the port of the egress proxy. ABI ≥ 6: signals and abstract Unix sockets scoped to the sandbox (the plugin cannot signal the daemon). Below ABI 6 the plan is reported as *reduced*: the plugin runs under the daemon's uid with no PID namespace and can signal it. |
| user + network namespace | When unprivileged user namespaces work: the plugin sees only a loopback interface of its own. It is down without a network grant; with one, the egress proxy listens on it. |
| seccomp-bpf | `socket()` and `socketpair()` refused for every address family not granted (with a network grant only TCP sockets; `AF_UNIX` only with `host.docker-socket` — this is what keeps the daemon's RPC socket out of reach); creating or joining namespaces refused (`clone3` reports `ENOSYS`, libc falls back to `clone`); `prlimit`/`setpriority`/`sched_set*`/`ioprio_set` refused on any process but the plugin itself (it shares the daemon's uid); `keyctl`/`add_key`/`request_key` refused; `setsid`/`setpgid` refused (descendants stay in the group that is killed); `io_uring_setup`, x32 and foreign-arch syscalls refused. |
| process | no capabilities (ambient, bounding, effective, permitted and inheritable sets emptied — a daemon run as root does not hand root to its plugins), a fresh, empty session keyring (the daemon's or login session's keys are not reachable; with seccomp the key syscalls are refused outright), `no_new_privs`, `RLIMIT_CORE=0`, limits on address space (2 GiB), CPU time (the deadline of the call plus one second) and open files (256) of each process and on the size of each file it writes (4 GiB), at most 512 processes and threads where the kernel can count them for each namespace (Linux 5.14 or later; not for a daemon that runs as root, not where unprivileged user namespaces are refused, and not under bubblewrap), inherited fds closed at exec, empty environment, own process group (killed on timeout or when the invocation is dropped), killed if the spawning daemon/CLI dies (`PR_SET_PDEATHSIG`). |

Fallbacks: **bubblewrap** when Landlock is absent, and for a plugin without
network grant and without `host.docker-socket` when Landlock is below ABI 3 (kernel
older than 6.2), which does not restrict truncation. In both cases the daemon first runs `true` under `bwrap`
with the options for a plugin without network: a host can allow user and network namespaces and refuse the
others that `bwrap` needs, as `packaging/entangled.service` does. `bwrap` installs the
same seccomp filter. Without a `bwrap` that works a host with an older Landlock uses
Landlock, and the plan names what it leaves open; a host without Landlock refuses native
plugins with `ENTANGLE-E0700`, and every plugin with a network grant with `ENTANGLE-E0672`,
unless `allow_unsandboxed_native` is set. With that setting a plugin with a network grant
runs under an installed `bwrap`, and its calls fail if that `bwrap` does not work here. **Seatbelt** (`sandbox-exec
-p <generated profile>`) on macOS. `bwrap` is used only from `/usr/bin`, `/bin`,
`/usr/local/bin` or `/run/current-system/sw/bin`, and `sandbox-exec` only from
`/usr/bin`, never from `PATH`. On hosts that restrict unprivileged user
namespaces (Ubuntu ≥ 23.10 by default) network denial still holds via seccomp
and Landlock's TCP rules; if only Landlock TCP rules remain, the plan is
reported as *reduced* (UDP not isolated) rather than silently accepted.

**Capability → access.**

| Capability | Child gets |
|---|---|
| `storage.local { scope = "plugin" }` | `~/.entangle/data/plugins/<publisher>/<name>` = `$ENTANGLE_DATA_DIR` = `$HOME` = cwd; rw, or ro with `mode = "ro"` |
| `storage.local { scope = "shared" }` | `~/.entangle/data/shared` = `$ENTANGLE_SHARED_DIR`; rw, or ro with `mode = "ro"` |
| `storage.share.<n>` | `~/.entangle/data/shares/<n>` (ro / rw / rw-scoped per mode) = `$ENTANGLE_SHARE_<N>`; `<n>` must match `[a-z0-9][a-z0-9_-]*`, so a share can never name a path outside `shares/` (`ENTANGLE-E0743`) |
| `net.lan`, `net.wan` | TCP to the granted destinations through the egress proxy (below), nothing else; an operator denial of either refuses both to a native plugin |
| `compute.gpu` | read, write and ioctl on `/dev/dri`, `/dev/kfd`, `/dev/nvidia*` when present (ordinary scopes never get device ioctls) |
| `host.docker-socket` | rw `/var/run/docker.sock` (when it exists at the time of the call; a link is followed anew for each call) + `AF_UNIX` sockets; tasks of peers are refused (§21a) |

**Network grants.** A plugin with `net.lan` or `net.wan` runs in a network
namespace of its own. The daemon runs a small proxy for each call and passes
its address in `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` (and their lower-case
forms; `http://127.0.0.1:15128` inside the namespace). The proxy speaks HTTP
(`CONNECT` and requests with an absolute `http://` URI) and SOCKS5 (`CONNECT`).
It checks each destination before it resolves a name:

* `net.wan { hosts }` allows the listed names and addresses with their ports.
  Names are resolved by the daemon; a name that leads to a private address is
  refused unless `net.lan` is granted too. The addresses of a name stay the same
  during a call.
* `net.lan` allows addresses in private networks (RFC 1918, unique-local IPv6),
  no names.
* Loopback, link-local, cloud metadata and reserved addresses and the
  addresses of the host itself are always refused. This differs from wasm
  plugins, for which link-local addresses belong to `net.lan` (§18).

A refused destination is answered with `ENTANGLE-E0676` (HTTP status 403,
SOCKS5 reply 2) and logged under the target `entangle::egress`: once per
destination and call, at most 10, then one line with the total. An allowed
destination that is not reached gives `ENTANGLE-E0677` (502, reply 4). Names with
`_` are not accepted. A call has at most 32 connections, all native plugins of a
daemon together 256.

*Changed behaviour:* a program that ignores the proxy variables has no network,
and there is no UDP, so a plugin cannot send DNS queries itself.

*What it does not do:* the proxy does not look into TLS. A server behind a
shared address can be asked for another name than the one that was checked,
and a granted host can be used to carry data out.

This needs Landlock, seccomp and unprivileged user namespaces together. Where
one is missing the plugin is refused with `ENTANGLE-E0672`. Ubuntu 23.10 and later
restrict user namespaces with AppArmor. Allow them for the daemon alone with a
profile that contains `userns,` for its binary, for example in
`/etc/apparmor.d/entangled`:

```
abi <abi/4.0>,
include <tunables/global>
profile entangled /usr/local/bin/entangled flags=(unconfined) {
  userns,
}
```

Load it with `sudo apparmor_parser -r /etc/apparmor.d/entangled` and restart the
daemon. This was tried on Ubuntu 24.04 with the unit of `packaging/entangled.service`.

`sysctl kernel.apparmor_restrict_unprivileged_userns=0` allows them for every
program. With `[security] allow_unsandboxed_native = true` the plugin loads
all the same, with the layers there are; the log and `entangle doctor` name what
is not enforced. With Landlock ABI ≥ 4 and seccomp these are: the rules name
ports, not hosts, so a server anywhere that listens on the port number of the
proxy is reachable directly, and `listen()` without `bind()` still opens a
random port on all interfaces.

On macOS the Seatbelt profile allows connections to the proxy on the host's
loopback address only. There the proxy URL contains a password, because every
local user can connect to that address. The same holds on Linux with the opt-out
where there is no network namespace. A connection there counts towards the limits
above once it has given the password. At most 128 connections of a daemon wait
without it; a new one closes the oldest.

**Resource limits.** Each call of a native plugin has these limits. The first
three come from `[native]` in `config.toml` (§2).

| Limit | Default | Without a control group | With a control group |
|---|---|---|---|
| memory | 2048 MiB | address space of each process | the same, and memory of all processes together, without swap |
| processes and threads | 512 | only where the kernel counts them for each user namespace: Linux 5.14 or later, a daemon that does not run as root and may make user namespaces (Ubuntu 23.10 and later refuse that by default), and a plugin that does not run under bubblewrap | all of them, also for root |
| size of a file | 4096 MiB | each file | each file |
| CPU time | deadline of the call plus 1 s | each process; a child starts at zero | the same, and all processes together |
| end of the call | | the process group is killed | every process is killed, whatever it did to leave the process group |

The manifest of a plugin can lower the first four limits with a `[limits]` table, for
that plugin only ([plugin-authoring.md](plugin-authoring.md#native-tier-45-plugins));
it cannot raise them.

When a native plugin is loaded for the first time the daemon logs one line that begins
with `limits of native plugins:`. It says which of these hold here and why not
more, and is a warning unless a control group limits processes and memory. A
plugin whose processes are not limited at all has `number of processes NOT
limited` in its own line.

A control group is used where systemd gives the daemon one: the unit needs
`Delegate=pids memory` and `DelegateSubgroup=` (systemd 254 or later), as in
`packaging/entangled.service`. An older systemd ignores `DelegateSubgroup=` with a
warning, and then the first column holds. A unit file that is already installed is
not changed by an upgrade of the programs. The daemon looks for the group once,
when it starts, tries one, and removes those that a killed daemon left behind.
If a group cannot be made later, that call is refused (`ENTANGLE-E0969`); it does
not run with fewer limits. The CLI's `--allow-local` kernel uses no control group.

A plugin at its limits sees: a failed allocation, or the end by the kernel
(`ENTANGLE-E0991`); no more threads or processes (`EAGAIN`); the end by
`SIGXFSZ` when a file grows too large (`ENTANGLE-E0725` with that signal); the end
when the CPU time is used up (`ENTANGLE-E0968`, or without a control group
`ENTANGLE-E0725` with `SIGKILL`).

What these limits do not do:

* The size limit holds for each file. A plugin can fill the disk with many
  files. Put the data directory on a file system of its own, or use quotas.
* The limits hold for one call. Nothing limits how many calls run at the same
  time, so callers together can ask for much more than one call may use.
  `TasksMax=` and `MemoryMax=` in the unit bound the sum. When the unit reaches
  `TasksMax=`, the daemon cannot start threads either.
* CPU time is a total, not a share: a plugin can use every core until it is
  used up. The daemon looks at it four times a second, so the processes together
  can exceed it by a quarter of a second on each core.
* A process that somebody else starts on request, such as a container that the
  Docker daemon starts for a plugin with `host.docker-socket`, is not in the
  group.
* With `allow_unsandboxed_native` on a host without a file system sandbox, a
  plugin runs as the user that owns the group and can lift its limits. The log
  line of the plugin says so.
* On macOS only the CPU time and the file size are limited, for each process and file.
* The kernel keeps the record of a removed group until its last memory is
  reclaimed (`nr_dying_descendants` in `cgroup.stat` of the unit).

A plugin is not loaded when one of its directories is, contains or lies in a
cgroup file system, or when the list of mounts cannot be read (`ENTANGLE-E0704`).
The control group of the daemon belongs to the user that the plugins run as.
Before each call the daemon sets the permissions of this directory and of its
`cgroup.procs` back to those of its start, with a warning in the log if they had
changed. When memory runs out on the machine, the
kernel ends a plugin before the daemon (`oom_score_adj` 1000).

**Where things live.** Verified binaries are staged (never run from the
package directory) under `~/.entangle/native/entangle-native-<name>-<random>/`
(`0700`, binary `0500`), removed on unload. The process using a copy holds a
lock on it; copies left behind by a daemon that was killed (SIGKILL, OOM) are
removed when the next daemon or local (`--allow-local`) kernel starts, while
copies a running daemon still uses are kept. Plugin stderr is logged under the
`entangle::native` tracing target, bounded per invocation.

**No primitive at all.** Native plugins are refused with `ENTANGLE-E0700`
unless the operator sets `allow_unsandboxed_native = true`; in that case
they run with only the process layer (and seccomp/namespaces if available) —
`entangle doctor` then warns on every run.

**Check a host.** `entangle print-platform` prints the operating system and
architecture, the primitives the host offers, and the layers a tier-5 plugin
would get with and without network access. It reports what probing found and
runs nothing under the sandbox. `entangle doctor` shows the plan without
network access (check 11), the one with it (`plugin network`), and runs a real
trial under the first (check 12).

Known limits: on a host without seccomp and without a control group, descendants
that call `setsid()` escape the timeout kill (they stay sandboxed); Landlock (through ABI 7) does not cover
path-based Unix sockets, which is why the seccomp `AF_UNIX` rule matters — on a
host without seccomp that protection is absent, and the plan is reported as *reduced*.

---

## 13. OCI registries and mirrors

`entangle plugins install oci://registry[:port]/repo[:tag|@sha256:<hex>]`,
`entangle plugins publish`, `entangle plugins tags` and
`entangle plugins mirror-sign` use the `entangle-oci` client (OCI Distribution
v1.1). Error codes are `ENTANGLE-E0800`..`E0829`. This section also covers the
other ways a signed package reaches a machine: a mirror
(`entangle mirror set`), a plain HTTPS URL, and an offline `.entanglepack`.

**Trust model.** Your publisher keyring (`~/.entangle/keyring.toml`) decides
whether a pulled package installs; with `[trust] require_cosign` (§21) the
package also needs an accepted cosign signature. The registry's name, TLS identity,
your credentials for it, and any mirror listing are not inputs to that
decision (ATC-MIR-1): a package signed by an unknown key is rejected
(`ENTANGLE-E0814` wrapping `E0101`) even from a registry you operate. After
verification the install also enforces `security.max_tier_allowed`
(`ENTANGLE-E0043`) and the kernel's load-time checks; the daemon-less
fallback kernel applies the same `max_tier_allowed` ceiling.

**Adding and removing a publisher.** A running `entangled` reads
`keyring.toml` again for every plugin load, hot reload and metric load, so
`entangle keyring add` and `entangle keyring remove <fingerprint>` count from
the next load on, without a restart. What a removal does not do:

- Plugins of that publisher that are already loaded keep running, with their
  grants, and so do their running streams. Find them with `entangle plugins
  list` (the id starts with the publisher's fingerprint) and stop them with
  `entangle plugins unload <id>`. They cannot be loaded again, and a restart
  does not restore them (`ENTANGLE-E0784`).
- A load that has passed the signature check before the removal completes.
- Other nodes are not told. Remove the key on each node.
- The key is not remembered: `keyring add` trusts it again.

To stop a key that leaked, revoke it instead (below).

A metric is different: its publisher is checked again before each comparison,
so a loaded metric of a removed publisher is refused at once
(`ENTANGLE-E0307`).

A `keyring.toml` that exists but cannot be used (`ENTANGLE-E0436`, `E0437`,
`E0438`) refuses every load, also for publishers that were trusted before,
until it is fixed; the daemon logs the reason and does not start with such a
file, and `entangle doctor` reports it. Loaded plugins keep running. A missing
file means that no publisher is trusted.

### Revoking a publisher key: `entangle trust`

```bash
entangle trust revoke acme --reason "laptop stolen"   # name, fingerprint or ed25519:<hex>
entangle trust revocations                            # who revoked what, when and why (--json)
entangle trust lift <fingerprint>                     # end a revocation
```

Use it when a publisher key leaked or its owner is no longer trusted. The key
stays refused until you lift the revocation:

- Nothing signed with the key is accepted on this node any more, whatever
  keyring or option names it: packages from a file, a URL, a registry or a
  pack, metrics, releases and mirror listings (`ENTANGLE-E0951`). The date of
  a signature does not matter; older packages of the key are refused too.
- The key cannot be added to a keyring. An entry that exists stays and counts
  for nothing; `entangle keyring list` marks it `REVOKED`.
- A running daemon unloads all plugins of the key at once, one
  `ENTANGLE-W0950` in its log for each. New calls fail from then on. A new
  `entangle compute dispatch` of such a plugin fails too (`ENTANGLE-E0951`,
  or `ENTANGLE-E0293` when this node has no transport to a peer), also when
  a peer has the plugin loaded, and a task that was sent does not go on to
  another node. Calls and
  streams that are running have 10 seconds to finish, all at the same time;
  then they are stopped and fail with `ENTANGLE-E0951`, and the processes of a
  native plugin are killed. This includes versions that a hot reload replaced
  and that still finish their calls, plugins that `entangle plugins unload`
  still waits for, and a `migrate` hook. The command names those with running
  calls; `plugins unload` counts such a call as stopped.

The command does not ask, because it is urgent and `trust lift` undoes it.
After a lift the key is trusted again if it still has its keyring entry; the
command says so. It does not load the unloaded plugins again. Every revocation
is signed with `identity.key`, which is created if there is none.

**Run it as the user of the daemon.** The command changes the
`~/.entangle` of the user who runs it. For the packaged systemd service that
is `sudo -u entangle env HOME=/var/lib/entangle entangle trust revoke …`.
Without `sudo -u entangle` the command refuses to change the file of another user
(`ENTANGLE-E0952`), and the key is not revoked: the daemon could not read a file of
root, and would accept no plugin at all.

**What the exit code says.** `0`: the key is saved, and the daemon has applied
it or no daemon was found for this home (the output says which). `1` with
`ENTANGLE-E0956`: the key is saved and this home accepts nothing from it, but
a daemon that may be running did not confirm it. The message names the
reason and what to do: no answer within 30 seconds, a daemon with another
`--socket` or another home, one that is still starting, or an older version
that does not know revocations. Repeating the command tells the daemon again.
`1` without `ENTANGLE-E0956`: nothing new was saved. The message says whether
the key is **not** revoked, or was revoked before and stays revoked (then the
daemon is told again all the same). While a key is not revoked,
`entangle plugins unload` or stopping the daemon stops its plugins.

A daemon that was started with `entangled run --socket <PATH>` is told only if
the command gets the same `--socket <PATH>`; `trust lift` and
`trust import-revocations` have the option too. Without it the command ends
with `ENTANGLE-E0956`, also after a restart of that daemon. A restart puts the
saved revocations in force all the same.

A daemon of a version from before the lock `sock.lock` (§3) that serves another
`--socket` is not noticed: the command says that no daemon uses this home and
exits with `0`. Restart such a daemon with this version. With its
`--socket <PATH>` the command finds it and reports `ENTANGLE-E0956`.

**Other nodes** are not told: there is no gossip. Carry the revocations there
as a file:

```bash
entangle trust export-revocations > revocations.toml          # on this node
entangle trust import-revocations revocations.toml            # on the other node
entangle trust import-revocations revocations.toml --from <peer-id> --yes
```

The export holds the active revocations that this node issued, with their
reasons, but not the ones it imported. The other node accepts the file only if
this node is one of its peers with the trust level `trusted` (§21a), if this
node's own key is not revoked there as a publisher key, and if every signature
is right; one wrong record refuses the whole file. It shows the keys first
that have loaded plugins, then the other keys it knows. The last line counts
the keys with loaded plugins, in a keyring and of paired peers, and says
whether the key of this node itself is among them. Then it asks. Without a terminal it only
shows them and exits with 1; `--yes` imports without the question, and a
script that uses it gives the decision to its peers. A revocation that you
lifted does not come back with the same file, only with a new record of the
issuer, which the list marks. The imported records stay when the peer is
removed or revoked later; lift the ones you do not want. A peer that changed
its identity since the export has to export again.

**What it does not reach.**

- A task that a peer already runs for this node goes on there, and its result
  is accepted. The peer applies its own keyring and revocations.
- `entangle compute stream --local` checks the key when it loads the plugin,
  not while the stream runs.
- Host work that cannot be interrupted, such as compiling a component, runs to
  its end; its result is dropped.
- On a host with neither seccomp nor bubblewrap, a process that a native
  plugin started with `setsid()` survives, as after a timeout (§12).
- If the key is also the key of a paired peer, that peer can still connect
  until `entangle mesh revoke`, but revocations that it issues are refused here
  from then on (`ENTANGLE-E0954`). The command and the question of an import
  say so.
- A version of entangle that does not know revocations ignores the file.
  Before you go back to one, remove the revoked keys from all three files that
  name trusted keys: `keyring.toml` with `entangle keyring remove`, and
  `release-keyring.toml` and `mirror-keys.toml` with an editor.

**A damaged `revoked-publishers.toml`** (`ENTANGLE-E0950`) stops every load and
the start of the daemon, since nothing says any more which keys are revoked.
Restore the file from a copy, or repair it with an editor while no `entangle`
command and no daemon runs. If that is not possible, remove the revoked keys
from `keyring.toml`, `release-keyring.toml` and `mirror-keys.toml`, delete the
file, and revoke the keys again.

**Limits.** A reason has at most 200 bytes and no control characters. An import
file has at most 1 MiB and 1024 records. A node keeps at most 1024 records of
one other node and 4096 of all others (`ENTANGLE-E0957`); its own do not count.
Lifted records count, because they keep the same record from coming back. To
make room, revoke or remove the peer that issued them, then delete its
`[[records]]` in the file while no `entangle` command and no daemon runs.

**What is installed is what you asked for.** A valid signature proves who
signed the bytes, not that they are the plugin you named, so the install also
requires the package's plugin name to equal the last component of the
repository (`oci://r/acme/hello:1.0.0` must serve a plugin named `hello`) and,
when the tag is a full `MAJOR.MINOR.PATCH` version, the package's version to
equal it (`ENTANGLE-E0945`). A digest makes no version claim. A floating tag
(`latest`, `stable`) makes none either, unless mirror keys are configured
(`~/.entangle/mirror-keys.toml`): then it is resolved to a digest through
that source's signed listing, which must verify and must not be older than
the newest listing seen (see "Listing rollback protection"); a source whose
listing does not qualify cannot serve the tag (`ENTANGLE-E0945`) and the
next source is tried.

**Publisher pin.** The first install from a repository records the publisher
that signed it in `~/.entangle/oci-publishers.toml` (mode `0600`, replaced
atomically, read-modify-write under an advisory lock on
`oci-publishers.toml.lock`), keyed on the origin's `registry/repository`. A
later install from that repository signed by another publisher is refused
(`ENTANGLE-E0947`), even if that publisher is also in your keyring: two
trusted publishers can both ship a plugin called `tool`.
`--publisher <FINGERPRINT>` states which publisher you expect (a package by
anyone else is refused, `ENTANGLE-E0945`) and re-pins the repository to it;
that is also the way to accept a repository that changed hands, after
confirming the new fingerprint with its owner. Deleting the file forgets
every pin.

**No silent downgrade.** On every install path (OCI, URL, local archive,
pack) a package whose version is lower than the one installed for the same
publisher and name, in the destination directory or in
`~/.entangle/plugins/<name>`, is refused (`ENTANGLE-E0946`): an old release is
still validly signed, so a server could otherwise roll you back to a version
with a known flaw. `--allow-downgrade` permits it.

The package is staged in a sibling directory (a fresh, unpredictably named
one created in the destination's parent) and swapped into place, so a failed
install never leaves a half-written directory. An `--out` that already
exists must be empty or hold a plugin package (`entangle.toml`); anything
else (a home directory, a project, a file, a symlink) is refused with
`ENTANGLE-E0949` rather than replaced. Without `--out`, an
existing `~/.entangle/plugins/<name>` that holds another publisher's plugin is
not overwritten; pass `--out`. Catalog-only flags (`--catalog`, `--key`,
`--wasm`, `--target`) are refused for `oci://` references rather than ignored.

### Authentication

Resolved per registry (`host[:port]`, spelled as in the reference, ASCII case
ignored), first match wins; credentials are never logged or printed:

1. `ENTANGLE_OCI_TOKEN` - a bearer token sent directly, or
   `ENTANGLE_OCI_USERNAME` + `ENTANGLE_OCI_PASSWORD` - Basic credentials, also
   used against the registry's token endpoint (the standard Bearer flow:
   `WWW-Authenticate` realm/service/scope). Environment credentials apply
   **only** to the registry named by `ENTANGLE_OCI_REGISTRY=<host[:port]>`;
   every other registry is treated as if they were unset (it falls through to
   the file below, or anonymous). Setting them without `ENTANGLE_OCI_REGISTRY`
   is an error (`ENTANGLE-E0815`), so a CI token exported for one registry is
   never offered to another.
2. `~/.entangle/oci-auth.toml`, which must be mode `0600` on Unix:

   ```toml
   [registries."ghcr.io"]
   username = "you"
   password = "<personal access token>"

   [registries."registry.internal:5000"]
   token = "<bearer token>"
   ```

With none of these the client is anonymous and still follows the token flow
for public repositories. `Authorization` is only ever sent to the registry's
own `host:port`, plus, for Basic credentials, the token endpoint (`realm`) that
registry names in its Bearer challenge (standard token flow; that endpoint may
be on another host, e.g. a separate auth service): blob redirects to a CDN on
another host are followed without it. Redirects are capped at 5; only HTTP 429 and 5xx are retried (4 attempts,
exponential backoff, `Retry-After` honoured up to 8 s). A chunk upload
(`PATCH`) that fails that way is not resent blindly: the client asks the
registry how much of the upload it holds (`GET` on the upload URL, `Range`
header) and continues from there, since a proxy can answer 5xx after the
registry already stored the chunk. Chunks are at least the registry's
`OCI-Chunk-Min-Length`, when it advertises one.

### HTTPS and insecure registries

HTTPS is mandatory, using the bundled web roots plus the system trust store
(`SSL_CERT_FILE` is honoured, so a private CA works). A response received over
HTTPS is never followed to a plain-HTTP redirect target (`ENTANGLE-E0810`). Plain HTTP is allowed
only for loopback registries (`localhost`, `127.0.0.0/8`, `::1`; the resolved
peer must really be loopback) or when you pass `--insecure-registry`, which
makes the client speak plain HTTP to that registry (and to token endpoints and
redirect targets it names). Use it on trusted networks only; it does not
weaken artifact verification, but it exposes your registry credentials.

### Size limits

Blobs are capped at 512 MiB (checked from the descriptor before any bytes are
requested and enforced while streaming; a registry that sends more than the
descriptor says is cut off), manifests at 4 MiB, a decompressed package at
256 MiB. A blob whose SHA-256 differs from its descriptor is rejected
(`ENTANGLE-E0807`). Besides the 30 s idle timeout, reading any one response
body (blob, manifest, tag list) has an overall deadline of 15 minutes.

The files of a package **directory** have limits too, when a plugin or metric
is loaded and when a package is packed: `entangle.toml` 1 MiB, the signature
bundle 64 KiB, `plugin.wasm` 256 MiB, `plugin.bin` 1 GiB, `provenance.json`
1 MiB. Each must be a regular file: a symbolic link, FIFO, device or directory
in its place is refused (`ENTANGLE-E0440`). The package directory itself may
be reached through a symbolic link. A `plugin.bin` over 256 MiB can only be
loaded from a directory, because a packed one exceeds the limit for a
decompressed package.

### Mirror keys and signed listings

A mirror can publish a signed listing of a repository's tags (see
`docs/plugin-authoring.md` section 7). Configure the keys you accept for
listings in `~/.entangle/mirror-keys.toml`, same schema as `keyring.toml`:

```toml
[[entries]]
fingerprint = "<32 hex>"
public_key = "<64 hex>"
publisher_name = "example mirror"
added_at = 0
note = "listing key"
```

(`entangle plugins tags --mirror-keys <FILE>` uses another file.) Mirror keys
are a separate trust root: a mirror key can sign listings but never artifacts,
and publisher keys are not accepted for listings. `entangle plugins tags`
warns if one key is in both files. `plugins tags` prints the listing's recorded
verification status:

| Status | Meaning |
|--------|---------|
| `verified (mirror key <fp>)` | signed by a configured mirror key, for this repository, not expired; tag digests shown come from the signed listing |
| `unsigned` | no listing, or a listing without a signature; tags shown are the registry's own and carry no digests |
| `INVALID: <reason>` | unknown signer, bad signature (tampered), wrong repository, malformed, `generated_at` more than 300 s in the future, a lifetime (`expires_at - generated_at`) over 366 days, or a different listing with the same `generated_at` as one already seen (equivocation) |
| `EXPIRED` | correctly signed but past `expires_at`; treat as stale |
| `ROLLED BACK (ENTANGLE-E0820)` | correctly signed and not expired, but **older** than a listing this machine already saw for the repository; its tags and digests are not used |

`--require-verified` makes `tags` exit non-zero unless `verified`. Mirror
operators publish with `entangle plugins mirror-sign` (refuses a key that is
trusted as a publisher on that machine).

### Listing rollback protection

A signature and an expiry date show that a listing is genuine and still within
its lifetime, not that it is the latest one: a mirror, or anyone in front of
it, can keep serving last week's listing to hide a newer tag or a withdrawn
one. The client therefore remembers, per repository and signing key, the
`generated_at` and SHA-256 of the newest listing whose signature it verified,
in `~/.entangle/mirror-listing-state.toml` (mode `0600`, replaced atomically;
each read-modify-write holds an advisory lock on
`mirror-listing-state.toml.lock`):

```toml
version = 2

[repositories."acme/tool@<32 hex key fingerprint>"]
generated_at = 1800000000
key_fingerprint = "<32 hex>"
listing_sha256 = "<64 hex>"
recorded_at = 1800000100
```

**What the record covers.** It is consulted and moved by `plugins tags` and,
when mirror keys are configured, by `plugins install oci://…` resolving a
floating tag. It is keyed on what the listing signature binds, the
listing's `repository` and the mirror key that signed it, so the same signed
listing replayed through another mirror, the origin or a different
registry host is judged against the same record (a version 1 file from a
pre-release build, keyed on the serving host, is refused with
`ENTANGLE-E0821`; delete it). It covers listings only: an install by exact
version or digest does not consult it, and packages are protected from
rollback by the downgrade check instead (`ENTANGLE-E0946`). Listings signed
by different mirror keys have separate records.

A verified listing older than the recorded one is reported as `ROLLED BACK`
and treated like an invalid listing (the registry's own unauthenticated tag
names are shown, with no digests; `--require-verified` fails with
`ENTANGLE-E0820`). Only a listing that verified can move the record, so
nobody without a mirror key can raise or lower it. `generated_at` is inside
the signed bytes. A listing dated more than 300 s in the future is
`INVALID` and never recorded, so one bad clock (or a key compromise) cannot
make every later real listing look like a rollback; a listing that claims
a lifetime over 366 days is `INVALID` too (`plugins mirror-sign --ttl-days`
accepts 1 to 366). A different listing with the same `generated_at` as the
recorded one is `INVALID` (equivocation) and does not replace it.

**Resetting.** A mirror that was deliberately restored from an older snapshot
trips the check. After confirming that with the mirror's operator, accept the
older listing once:

```console
$ entangle plugins tags oci://registry.example.org/acme/tool --accept-older-listing
```

That records the listing offered as the new baseline. To drop every record,
delete `~/.entangle/mirror-listing-state.toml`; protection restarts from the
next listing seen. A state file that cannot be parsed is an error
(`ENTANGLE-E0821`), never treated as empty.

### Mirror: `entangle mirror set|get|unset`

A mirror is another OCI registry that holds the same repositories as the one
your references name. Configure one and it is asked **first**; the origin
registry is asked only for what the mirror cannot supply:

```console
$ entangle mirror set https://mirror.example.org/oci
$ entangle mirror get
https://mirror.example.org/oci
$ entangle plugins install oci://ghcr.io/acme/hello:1.0.0   # mirror, then ghcr.io
$ entangle mirror unset
```

- The setting is one URL in `~/.entangle/mirror.toml`, read each time the CLI
  pulls. It applies to the next command; the daemon does not pull from
  registries and needs no restart or reload.
- **No mirror is built in.** The architecture names a project-run fallback
  host; none is operated, so no host name is compiled into `entangle`. With
  no `mirror set`, the only source is the registry in the reference.
- The mirror serves repository `acme/hello` at
  `<mirror url>/v2/acme/hello/...`: the same repository path as the origin,
  without the origin's host name.
- The URL must be `https://` (plain `http://` only for a loopback host), with
  no credentials, query or fragment (`ENTANGLE-E0825`). Credentials for a
  private mirror go in `~/.entangle/oci-auth.toml` under the mirror's host;
  the origin's credentials are never sent to the mirror.
- For `plugins install oci://…` every check runs per source: a source is
  skipped, with a warning on stderr, when it is unreachable (including a TLS
  failure), does not have the artifact, serves bytes that do not verify
  against your keyring, or serves a validly signed package that fails a later
  check (policy, the name/version binding, a floating tag without a verified
  listing, the publisher pin, a downgrade). The next source (the origin) is
  then tried. If every source fails the error lists each attempt.
- What a mirror can still do. It cannot make an unsigned or tampered package
  install, and with the checks above it cannot substitute another plugin,
  another publisher's plugin (once the repository is pinned) or a version
  older than the one installed. It can withhold packages, and serve stale
  listings within the rollback rules. For a floating tag without mirror keys
  it chooses which validly signed version of the plugin you get, as long as
  it is not older than the installed one; pull an exact version, a digest,
  or configure mirror keys to rule that out.
- For `plugins tags` the first source that answers is used; the listing is
  verified against `mirror-keys.toml` and the rollback record whichever
  source served it. The output says `served by: mirror <url>` (JSON:
  `"source": "mirror"`).
- `plugins publish` and `plugins mirror-sign` always go to the registry in the
  reference.

### Plain HTTPS packages (`.tar.zst` + `.sig`)

A publisher without a registry can put two files on any HTTPS server: the
package archive and its detached signature, both written by
`entangle plugins build` into `dist/`:

```
https://example.org/releases/v0.1/hello-0.1.0.tar.zst
https://example.org/releases/v0.1/hello-0.1.0.tar.zst.sig
```

```console
$ entangle plugins install https://example.org/releases/v0.1/hello-0.1.0.tar.zst
$ entangle install https://example.org/releases/v0.1/hello-0.1.0.tar.zst   # the same
```

What happens, in order; nothing is written unless all of it passes:

1. `<url>.sig` is fetched (at most 16 KiB), then the archive (at most
   512 MiB; a larger `Content-Length` is refused before the body is read, and
   a body with no length is cut off at the cap, `ENTANGLE-E0808`).
2. The detached signature is checked against your publisher keyring **on the
   raw archive bytes**, before the archive is decompressed or parsed. Missing
   or malformed signature, one of format version 1, or one over different
   bytes: `ENTANGLE-E0823`. Unknown publisher: `ENTANGLE-E0101`, with the
   fingerprint the signature names. The signature (format version 2) covers
   the plugin id as well as the archive's SHA-256, so the installer knows
   which plugin and version the publisher vouched for before opening it.
3. That signed id is bound to what you asked for: the URL's last path
   segment must be exactly `<name>-<version>.tar.zst` (as `plugins build`
   names the archive) with the signed name and version, or, for any other
   URL, `--expect <publisher>/<name>@<version>` must equal the signed id
   (`ENTANGLE-E0945`). A web host cannot answer one URL with another plugin
   or an older release.
4. The package is verified as on every other path (the signature inside it
   binds artifact and manifest); its signer must be the publisher that
   signed the archive and its id the one the detached signature names
   (`ENTANGLE-E0823`).
5. `max_tier_allowed` (`ENTANGLE-E0043`), `[plugins] disabled`
   (`ENTANGLE-E0759`), the runtime-kind check (`ENTANGLE-E0507`), with
   `[trust] require_cosign` the cosign signature (`ENTANGLE-E0230` to `E0233`,
   §21), and the downgrade check (`ENTANGLE-E0946`, `--allow-downgrade`).
6. The package is staged and swapped into `~/.entangle/plugins/<name>` (or
   `--out`), then loaded unless `--no-load`.

Transport rules: the URL must be `https://`. `http://` is accepted only for a
loopback host. A URL with embedded credentials or a `#fragment` is refused
(`ENTANGLE-E0822`). Redirects are followed (at most 5) to **any**
`https://` host (release pages commonly redirect to a CDN; nothing is trusted
because of where the bytes came from, only because of the signatures), but
never to a different scheme (`ENTANGLE-E0810`), and no credentials are sent.
Each fetch has a 30 s connect/idle timeout and an overall deadline of 15
minutes, redirects and body included (`ENTANGLE-E0818`), so a server that
trickles bytes cannot hold an install open indefinitely. TLS uses
the same roots as registry access (bundled web roots plus the system store;
`SSL_CERT_FILE` names a private CA). There is no option that disables
certificate verification.

A package archive already on disk installs the same way, minus steps 1 to 3
(it carries no detached signature; the signature inside it is what is
checked): `entangle plugins install ./hello-0.1.0.tar.zst`.

### Offline installs: `entangle pack` and `.entanglepack`

For a machine with no route to a registry, bundle packages into one file, at
most 256 packages and 1 GiB:

```console
$ entangle pack hello-world ./my-plugin/dist ./tool-0.2.0.tar.zst -o site.entanglepack
```

Each argument is a package archive, a package directory (or a project with a
`dist/`), or a plugin installed under `~/.entangle/plugins`, by
`<publisher>/<name>@<version>`, `<name>@<version>` or `<name>`. Which one is
decided by spelling, not by what exists: an argument containing `/`,
starting with `.`, absolute, or ending in `.tar.zst` is a path; anything else
is an installed plugin (write `./hello-world` for a directory of that name).
Every package must verify against **your** keyring, and a pack holds at most
one package per plugin name (two versions of one plugin, or one name from
two publishers, is refused with `ENTANGLE-E0941`, since the installer writes
each plugin to a directory named after it); otherwise nothing is written. The same
set of packages always produces the same file, byte for byte (fixed entry
order, normalised tar headers, no timestamps or host names), so two people
can compare its sha256. Plugin manifests carry no plugin-to-plugin
dependencies, so a pack holds exactly the packages you name.

On the other machine:

```console
$ entangle plugins install ./site.entanglepack
```

Every package in the pack is verified offline against that machine's keyring
and put through the same tier, disabled, runtime-kind, cosign (`[trust]
require_cosign`, §21) and downgrade checks.
All of them are installed, or none: each package is first written to a
staging directory next to its destination, then all are swapped in, and the
keyring (when `--trust-pack-keys` adds keys) is saved last; if any step
fails, the packages already swapped in are removed, the previous contents put
back and the keyring left as it was. `--out <DIR>` for a pack is a parent
directory (each package goes to `<DIR>/<name>`); for every other source it is
the package directory itself.

**Keys inside a pack are never trusted automatically.** A pack carries the
public keys of the publishers that signed its packages, so you can see whose
signatures to expect. If one of them is not in your keyring the install stops
with `ENTANGLE-E0940` and prints, for each such key, its fingerprint, the
packages it signs, and the command that trusts it:

```
  fingerprint 4f3c…
    signs: 4f3c…/hello@0.1.0
    to trust it: entangle keyring add <64-hex public key> --name <NAME>
```

Check the fingerprint with the publisher through another channel, add the key,
and install again. Or name the keys you checked:
`--trust-pack-keys <FP>[,<FP>...]`. The list must be exactly the pack's keys
that your keyring lacks, the ones the refusal printed (`ENTANGLE-E0948`
otherwise, and nothing changes), so each key is agreed to by name and a key
you once removed is not quietly re-added. The keys are saved only when every
package has verified and been written. **A key you add this way is a
publisher key like any other**: it is trusted for that publisher's plugins
from every source (registries, URLs, other packs), not only for this pack.

Pack format (version 1): an uncompressed tar holding `entanglepack.json` (the
index: format, version, per package the plugin id, signer, file name, sha256
and size, and the signers' public keys) followed by
`packages/<sha256>.tar.zst`. The index digests detect damage and mix-ups
(`ENTANGLE-E0807`, `E0809`, `E0824`); they are not a signature, and no trust
decision reads them. A pack of a newer format version is refused with
`ENTANGLE-E0824`. A native plugin's package (`plugin.bin`) can be packed like
any other; it installs only where its tier is allowed and the host is the kind
it was built for (`ENTANGLE-E0507`).

---

## 14. Observability: metrics, tracing, logs, `entangle trace task`, `entangle diag mesh`

Everything here is **off by default** and costs nothing until enabled. The
daemon owns one metrics registry, which the kernel, broker, scheduler and
mesh code record into; the scrape endpoint and `entangle metrics` both render
it.

### 14a. Metrics

```toml
[metrics]
enabled = true
listen = "127.0.0.1:9464"
# allow_non_loopback = true   # only to expose it deliberately
```

`GET /metrics` returns the Prometheus text format 0.0.4
(`Content-Type: text/plain; version=0.0.4; charset=utf-8`). `HEAD /metrics` is
allowed, any other method on it is `405`, any other path is `404`.

The endpoint has **no authentication**. It therefore refuses to start on a
non-loopback address unless `allow_non_loopback = true`
(`ENTANGLE-E0656`); if you do open it, firewall it. It serves one request per
connection, gives clients 5 s to send their request head and 15 s in total,
and serves at most 32 connections at once (extras are closed).
`listen` must be an IP literal and port (`localhost` is not accepted).

`entangle metrics` prints the same text by asking the running daemon over the
RPC socket, so it works with `[metrics] enabled = false`. If the daemon is not
running it fails with `daemon not running at ~/.entangle/sock`.

Prometheus scrape job:

```yaml
scrape_configs:
  - job_name: entangled
    static_configs: [{ targets: ["127.0.0.1:9464"] }]
```

#### Metric catalogue

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `entangle_plugin_invocations_total` | counter | `plugin`, `outcome` (`ok`/`error`/`cancelled`) | Plugin invocations through the kernel. `cancelled`: the call was dropped before the plugin returned, for example because the submitter of a remote task cancelled it or is gone. Calls for an id that is not loaded count under `plugin="unknown"`. |
| `entangle_plugin_invocation_duration_seconds` | histogram | `plugin` | Wall-clock duration of each invocation. |
| `entangle_plugin_errors_total` | counter | `plugin`, `class` | Failed invocations (one-shot calls and streams) by error-code class: `E05xx` is `ENTANGLE-E05..`, `none` if the error carries no code. |
| `entangle_plugin_streams_total` | counter | `plugin`, `outcome` (`ok`/`error`/`cancelled`) | Stream-plugin invocations through the kernel, one per stream (§17). `cancelled`: the stream was torn down (cancel, peer lost, a size cap, the timeout) before the plugin returned. Streams are not counted in `entangle_plugin_invocations_total`. |
| `entangle_plugin_stream_duration_seconds` | histogram | `plugin` | Wall-clock duration of each stream; buckets reach the 1 h stream ceiling. |
| `entangle_plugins_loaded` | gauge | — | Plugins currently loaded. |
| `entangle_plugin_uptime_seconds` | gauge | `plugin` | Seconds since each loaded plugin was loaded (series vanish on unload). |
| `entangle_capability_grants_total` | counter | `capability` | Broker grants: one per declared capability when a plugin loads (its standing grant), plus one per successful plugin `capability.fetch`. |
| `entangle_capability_denials_total` | counter | `capability`, `reason` (`not_declared`, `operator_policy`, `tier_ceiling`, `revoked`, `biscuit_invalid`) | Broker denials, at load (`operator_policy`) and for every refused `capability.fetch`. |
| `entangle_biscuit_verification_seconds` | histogram | `outcome` (`ok`/`denied`) | Latency of cross-node biscuit verification. |
| `entangle_rpc_requests_total` | counter | `method`, `outcome` (`ok`/`error`) | RPC requests. |
| `entangle_rpc_request_duration_seconds` | histogram | `method` | RPC handling time. |
| `entangle_remote_dispatch_total` | counter | `outcome`, `transport` | Tasks this node sent to a peer: `ok`, `transport_error`, `output_too_large`, `component_mismatch`, `error`, or `rejected_<code>` for a peer's refusal (`rejected_not_authorized`, `rejected_plugin_not_loaded`, ...). `transport` is the one that carried it (or was being tried when it failed): `local`, `tailscale`, `iroh`, or `none` when no transport had a route. |
| `entangle_remote_serve_total` | counter | `outcome`, `transport` | Frames this node answered for peers: `ok`, `ack`, `report` (a capability report), or the refusal code (`not-authorized`, `plugin-not-loaded`, ...), and `abandoned` for a request whose sender was gone before it was answered. `transport` is the one the frame arrived on: `iroh` (which includes LAN dialling, `local` on the sender's side) or `tailscale`. |
| `entangle_remote_stream_opens_total` | counter | `outcome` (`ok`, `transport_error`, `no_route`), `transport` | Streams this node opened to peers through the transport router (§20). |
| `entangle_remote_capability_checks_total` | counter | `path` (`task`, `stream`), `outcome` (`ok`, `tokenless_accepted`, or the reason of a refusal such as `expired` or `replayed`) | Capability-token checks on requests from peers (§21). |
| `entangle_remote_stream_refusals_total` | counter | `reason` (`not-authorized`, `capability-required`, `plugin-not-loaded`, `busy`, ...), `transport` | Streams of peers that this node refused before the plugin ran. `transport` as for `entangle_remote_serve_total`. |
| `entangle_integrity_verdicts_total` | counter | `policy`, `outcome` | One per `compute/dispatch`: `policy` is `none`, `deterministic`, `semantic-equivalent`, `trusted-executor` or `attested`; `outcome` is `accepted`, `rejected` (integrity refusal), `output_size_exceeded` or `failed` (placement/transport/execution). |
| `entangle_integrity_spot_checks_total` | counter | `policy`, `outcome` (`confirmed`, `mismatch`, `inconclusive`, `skipped_saturated`, `skipped_no_checker`) | Layer-2 spot-checks (§11): finished re-runs by verdict (`mismatch` is an attestation failure, `ENTANGLE-E0319`), and sampled tasks that were not re-run. |
| `entangle_integrity_spot_checks_inflight` | gauge | — | Spot-checks running right now (at most `[scheduler] spot_check_max_concurrent`). |
| `entangle_integrity_output_size_exceeded_total` | counter | — | Replica outputs over `max_output_bytes` (the `OutputSizeExceededWarning` events, `ENTANGLE-E0300`). |
| `entangle_reputation_peers` | gauge | `policy`, `tier` (`trusted`/`good`/`probation`/`excluded`) | How many observed peers sit in each reputation tier. |
| `entangle_mesh_peers` | gauge | `state` (`trusted`, `observer`, `revoked`, `sighted`) | Peer-store (one per trust level) and mDNS counts. `sighted` is unauthenticated and exists only with `mesh.local`. |
| `entangle_scheduler_inflight_tasks` | gauge | — | Tasks inside the dispatcher right now. The dispatcher places and runs immediately and has **no queue**, so this is the saturation signal. |
| `entangle_scheduler_workers` | gauge | — | Live workers in the scheduler pool. |
| `entangle_scheduler_retries_total` | counter | `kind` (`one_shot`, `stream`), `cause` (`lost_after_send`, `unreachable`, `stalled`, `busy`, `refused`) | Attempts the scheduler retried (§11 *Failure handling*, §17): the transport failed after the request was sent (worker crash, lost connection), the worker could not be reached, a stalled stream was preempted to be reassigned, or the executor did no work because it had no free place (`busy`, streams only) or does not have the plugin (`refused`). |
| `entangle_scheduler_speculative_total` | counter | `event` (`launched`, `won`, `lost`, `cancelled`) | Speculative backup copies of slow attempts: started, whose result was used (`won`) or not (`lost`), and copies cancelled because the other copy answered first. |
| `entangle_scheduler_streams_stalled_total` | counter | `outcome` (`preempted`, `extended`, `reassigned`, `waited`) | Stalls of streams, by what the scheduler did (§17). The submitter of a stream counts what it did. The daemon that runs a stream counts each stall it declares as `waited`. Never labelled by peer. |
| `entangle_mesh_tailscale_state` | gauge | `state` (`active`, `stopped`, `uninstalled`, `unknown`) | One-hot: 1 for the tailnet state the liveness poller last confirmed (`unknown` until the first poll). **Absent unless `mesh.tailscale` is running.** |
| `entangle_build_info` | gauge | `version` | Always 1. |
| `entangle_daemon_uptime_seconds` | gauge | — | Seconds since the daemon started. |
| `entangle_telemetry_spans_dropped_total`, `..._spans_exported_total`, `..._export_failures_total` | counter | — | OTLP exporter health (§14b); present only with `[telemetry.otlp]` on. |
| `entangle_metrics_dropped_series_total` | counter | — | Appears only if a metric family hit its label-set cap (a bug indicator). |
| `entangle_aot_cache_hits_total`, `entangle_aot_cache_misses_total` | counter | — | Wasm component loads answered from the AOT cache, and loads that compiled (§24). |
| `entangle_aot_cache_rejections_total` | counter | `reason` (`permissions`, `header`, `version`, `mac`, `deserialize`, `io`) | AOT cache entries refused and deleted (`ENTANGLE-E0785`); the component was compiled instead. |
| `entangle_aot_cache_evictions_total` | counter | `reason` (`age`, `size`, `orphan`) | Entries removed by the maintenance loop's GC. |
| `entangle_aot_cache_bytes` | gauge | — | Bytes the AOT cache holds on disk (exact after each GC). |
| `entangle_plugin_restores_total` | counter | `outcome` (`restored`, `failed`, `disabled`) | Entries of the plugin-state file reloaded at daemon start (§23). |
| `entangle_plugin_reloads_total` | counter | `outcome` (`swapped`, `refused`, `migrate_failed`) | Hot reloads of a loaded plugin to another version (§25). |
| `entangle_plugin_idle_teardowns_total` | counter | `plugin` | Idle plugin instances dropped after their `idle-timeout-secs` (§25). |

#### Label cardinality

No label carries a peer id or free text. `capability` is the capability
*kind* (`compute.cpu`, `storage.share`, `custom`, ...), never a share or
custom name. `method` is normalised to the RPC methods the daemon implements
(everything else is `unknown`). `class`, `policy`, `tier`, `state` and
`outcome` (and `reason`) draw from the closed sets above, and `transport` from `local`,
`tailscale`, `iroh`, `none`. The one open-ended label is
`plugin`: each distinct plugin id gets its own series for the **first 64**
ids the daemon sees; later ids fold into `plugin="other"`. As a backstop every
family holds at most 512 label sets (excess samples are dropped and counted in
`entangle_metrics_dropped_series_total`). Counters for a plugin that has been
unloaded stay until the daemon restarts; its `plugin_uptime_seconds` series
disappears at once.

### 14b. Tracing (OTLP/HTTP)

```toml
[telemetry.otlp]
enabled = true
endpoint = "http://localhost:4318"   # spans go to <endpoint>/v1/traces
service_name = "entangled"
# include_plugin_output = true       # see "What is sent" below
```

The daemon exports `tracing` spans as OTLP/HTTP **JSON** (`POST
<endpoint>/v1/traces`, `Content-Type: application/json`; `resourceSpans` →
`scopeSpans` → `spans`, hex `traceId`/`spanId`/`parentSpanId`, unix-nanosecond
timestamps as strings). Point it at a local OpenTelemetry Collector or agent
with the OTLP **HTTP** receiver (port 4318; port 4317 is gRPC, which is not
spoken). The exporter has no TLS client, so `https://` endpoints are refused
at startup (`ENTANGLE-E0651`): terminate TLS in the collector/agent.

A collector fragment:

```yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:4318
```

Delivery: spans queue (2048) and ship in batches of up to 256 or every 5 s; a
full queue drops the new span and counts it (never blocks the daemon). Each
request has a 10 s timeout. `429`, `502`, `503`, `504` and connection
failures are retried with exponential backoff (250 ms doubling to 10 s,
`Retry-After` honoured, 3 retries); any other `4xx` or `5xx` is permanent and
the batch is dropped (the OTLP/HTTP retry rules). On shutdown
the queue is flushed, bounded: each remaining batch is sent once (no retries)
and the exporter gives up one request timeout (10 s) after the stop began,
counting what is still unsent as dropped, so an unreachable collector delays
the daemon's exit by at most about 11 s. Failures are visible as
`entangle_telemetry_*` metrics.

Spans (from `entangle*` targets, `INFO` and above, independent of
`RUST_LOG`): `rpc.request`, `task.dispatch`, `plugin.invoke` (one-shot calls
and streams alike, told apart by its `world` attribute: `plugin` or
`stream-plugin`),
`remote.dispatch` (client) and `remote.task.execute` (server); the last two
carry a `transport` attribute (`local`, `tailscale`, `iroh`, `none`). `WARN`/`ERROR`
events inside a span are attached to it; an `ERROR` marks the span failed.

**What is sent.** Each span is cut down before it is queued (spec §9.4:
telemetry never carries plugin payload). The log buffers, the console and the
span store behind `entangle trace task` keep everything.

* Span attributes are sent only if their name is one of `checker`,
  `checker_remote`, `input_bytes`, `method`, `peer`, `plugin`, `policy`,
  `task_id`, `transport`, `world`. Event attributes: `code`, `contained`,
  `event`, `exit_code`, `peer`, `peer_id`, `plugin`, `policy`, `task`,
  `task_id`, `transport`. Every other attribute is dropped.
* Lines a plugin printed (its `log` calls, stdout, stderr) are left out, and a
  failed span's status message is only its `ENTANGLE-` code (empty if the
  error has none), because the rest of an error message can quote the plugin:
  a returned error, a trap, the end of a native plugin's stderr.
* `include_plugin_output = true` in `[telemetry.otlp]` sends the plugin lines
  logged at `WARN` or `ERROR` (lower levels are never span events), the whole
  status message, and the event attributes `error` and `stream`. Secrets are
  still redacted by pattern (§14d), which cannot recognise private data in
  general: turn it on only if the collector may see what plugins print.

The message of an event the daemon itself logs is sent as it is.

**Across the mesh.** When a remote dispatch happens inside a recorded span,
the task frame carries a W3C `traceparent` (an optional trailing extension on
the scheduler wire task frame), over whichever transport carries it. The worker's `remote.task.execute` span
joins that trace, so one trace shows the submitter's `remote.dispatch` and the
worker's execution (and its `plugin.invoke`) as parent and child. The worker
treats the value as untrusted: it only chooses which trace the span belongs
to; authorization is decided before and independently from the transport-
authenticated peer id, and a malformed value is ignored. With export off no
extension is sent, so frames are byte-identical to before. A peer built before
this extension answers it `MalformedRequest`; the dispatcher then resends the
same task without it, on the same transport, and stops attaching it for that
peer until restart.

### 14c. `entangle diag mesh`

```text
$ entangle diag mesh --probe
Mesh diagnostics for laptop (3f9c…)

Transports
  configured: local, iroh, tailscale
  running:    local, iroh
  ! tailscale is configured but not running (see the daemon log for why)

Local endpoints
  iroh        3f9c…@192.168.1.20:41641

This node
    worker: 8 core(s), 16.0 GiB; 8 task slot(s), 0 running, 0 of them from this node; cost 1
      plugins: 0f3c…/thumbnail@1.2.0

Trusted peers (2)
  desk  7a21…  [trusted]
    reachability: local, iroh
    mdns       192.168.1.31:41641  sighted 4s ago (1 address; unauthenticated, passive)  rtt 1.1 ms
    iroh       192.168.1.31:41641  address book ([scheduler] peers or pairing)  rtt 3.2 ms
    route: local -> iroh  (last used: local, 12s ago)
      skipped tailscale: not running on this node
    worker: 16 core(s), 64.0 GiB, GPU cuda, 24.0 GiB; 16 task slot(s), 2 running, 1 of them from this node; cost 1; reported 8s ago
      plugins: 0f3c…/thumbnail@1.2.0
  ghost  c0de…  [trusted]
    no path: no transport currently knows how to reach this peer
    hint: is the peer on the same LAN with mDNS allowed?; add its address under [scheduler] peers, or pair with it again if both devices use relays; is it online in the tailnet and running entangled?

Probe: 1 of 2 trusted peer(s) answered
```

`--json` prints the daemon's structured report (the `diag/mesh` RPC result).
The report lists configured vs running transports, this node's endpoint
addresses, the tailnet state (state, reason, when it began, time in state,
candidate count; "began" is when the daemon confirmed the state, which for the
state found at its start is shortly after that start)
when `mesh.tailscale` runs, and for every paired peer (trusted or observer,
not revoked) each path a transport currently knows: an mDNS sighting, an iroh address-book entry
(`[scheduler] peers` or pairing), a tailscale candidate. Untrusted mDNS sightings are only
counted. When `peers.toml` cannot be used, the report says why
(`peer_store_error` in the JSON) and lists no peer.

A `reachability:` line says which transports are reachable, only configured or
not reachable, by the rule of `entangle mesh routes` (§29).

Each trusted peer also has a `route:` line: the transports remote dispatch
would try for it right now, in order (§20), the transports it would skip and
why (`tailscale: tailnet stopped (NeedsLogin)`, `iroh: not in the address
book ([scheduler] peers or pairing)`, `... [mesh.overrides]`), and the transport the
last successful dispatch or stream to it used (the peer record's chosen
transport). It is absent when this node dispatches nothing remotely.

The `worker:` lines say what placement knows about this node and each peer
that may run work (`local_worker` and `worker` in the JSON), and where it comes
from: the peer's own report with its age, its mDNS record, or nothing, in which
case one core is assumed. `report:` is the answer to the last question:
`current`, `unsupported` (an older version), `other-version`, `not-authorized`
(that peer does not trust this node), `failed` (no valid answer) or `none` (not
asked yet). `plugins:` lists what is reported to peers, for this node too, so a
plugin that holds `host.docker-socket` is missing from it. See §11, "Capability
reports".

`--probe` (with `--timeout-ms`, default 3000, at most 30000) measures a round
trip per path, through the daemon, concurrently, each over its own transport
regardless of the routing policy. Every probe is a scheduler control frame
about a task that does not exist: the peer authenticates us, checks its
allowlist and answers `unknown task` without running anything, so an answer
proves dial + handshake + authorization. A peer that answers `not authorized`
is shown as reached with that error: the network path is fine but *it* does
not trust this node. iroh paths are probed over the iroh endpoint, tailscale
paths over the tailnet session (`entangle/scheduler/1` selected on it), and an
mDNS sighting that advertises a key and mesh port over the LAN path; other
sightings are passive and have no round trip.

`sighted N s ago` is the time since the daemon last read the peer's record in
full. It does so when the record changes and otherwise every 5 minutes, so a
peer that is present shows up to about 5 minutes. A peer that stopped
announcing is not listed. The same holds for `last_seen_secs_ago` in
`mesh/peers`.

A line `another host on the LAN answers for this node's mDNS name`
(`mdns_name_contested` in the JSON) means that no peer finds this node over
`mesh.local` at the moment (§20, "What `mesh.local` accepts").

---

### 14d. `entangle logs`

```text
$ entangle logs scheduler --filter StalledEvent
2026-11-04T15:56:34.719Z WARN  entangle::scheduler::stream [StalledEvent] stream stalled: no credit from the submitter task=6f96… peer_id=3f9c… waited_ms=5001
$ entangle logs hello-world --follow
```

`entangle logs <source> [--follow] [--filter <text>] [--level <lvl>] [--since <dur>] [--tail N] [--json]`
reads the daemon's in-memory log buffers over the `logs/read` RPC (spec §9.6).
`<source>` is `scheduler`, `mesh`, `gateway` (see the end of this section),
`daemon`, or a plugin: its full
id (`<publisher>/<name>@<version>`) or its name when only one loaded plugin
has it (`ENTANGLE-E0921` lists the candidates otherwise; an unknown source is
`ENTANGLE-E0920`, which names the valid ones).

What is buffered: every event from an `entangle*` target at or above
`capture_level`, whatever `RUST_LOG` says (a quiet console does not blind the
buffers).

* **Per subsystem**, chosen from the event's target: `scheduler`
  (`entangle_scheduler*`, `entangle::scheduler*`, the daemon's remote serving),
  `mesh` (mesh transports, discovery, pairing, peers), `daemon` (everything else: kernel, host, broker, RPC).
* **Per plugin**: output the plugin printed, and events that name it. A wasm
  plugin's `log` import, its WASI stdout and its stderr are captured line by
  line (each instance: at most 1000 lines and 256 KiB, lines cut at 4 KiB, one
  truncation warning); a native plugin's stderr is forwarded as it runs.
  Plugin output is filed under that plugin only; the kernel's own events about
  the plugin (a capability it was denied, its sandbox) appear in both its log
  and `daemon`.

`--filter X` keeps a line when its event name equals `X` (the scheduler names
its events: `StalledEvent`, `SpotCheckSkipped`, `ReputationPenalty`,
`MetricComparisonFailed`) or its message, target or a field value contains
`X`, case-insensitively. `--level` is a minimum. `--since 10m` accepts `ms`,
`s`, `m`, `h`, `d`. Without `--follow` the newest `--tail` (default 100)
matching lines are printed oldest first. `--json` prints one JSON object per
line (`seq`, `unix_ms`, `level`, `target`, `event`, `message`, `fields`).

`--follow` long-polls: each `logs/read` call carries the previous page's
`next_cursor` and `wait_ms` (the daemon holds the request up to 25 s, never
more than 30 s, until a matching line arrives). Ctrl-C ends it with status 0.
If lines were evicted before they were read, a notice is printed on stderr.

When the reader of the output goes away (`entangle logs scheduler | head -1`),
`entangle logs` ends with status 0, and so do `--help` and `--version`. Other
`entangle` commands end without a message too, but with status 141, as a program
does that SIGPIPE ended.

Bounds and limits:

```toml
[logs]
lines_per_source = 1000   # per plugin and per subsystem; 16..=100000
max_plugin_sources = 128  # plugin buffers at once; the one written longest ago is dropped
capture_level = "info"    # trace | debug | info | warn | error
```

* Memory only: the buffers start empty at daemon start and are not written to
  disk. A plugin flooding its buffer evicts only its own lines.
* A response is at most 1000 lines and about 256 KiB.
* **Secrets are redacted before they are stored**: a field whose name says
  `token`, `secret`, `passphrase`, `password`, `authorization`, `bearer`,
  `api_key`, `cookie`, `credential`, `biscuit`, `private`, `seed` or a pairing
  code, or names a key (`key`, `signing_key`; not `public_key`, `pubkey`,
  `key_fingerprint`, `key_id`), has its whole value replaced by `[REDACTED]`;
  in text (messages, plugin output) `Bearer <x>`, `name=value` pairs for those
  names (the first word of the value, or the whole of a Debug/JSON-shaped
  value such as `Some("…")`, `Secret(…)` or `[10, 125, …]`), a hex run of 32
  or more digits right after one of those words (`gateway token 3f2a…`), URL
  userinfo, PEM private keys and long mixed-case base64url runs (the shape of
  a capability token) are replaced. Other hex digests are kept. A wasm
  plugin's output is redacted before it is emitted at all, so the daemon's
  console output (and the journal) gets the redacted line too. This is
  pattern-based: a plugin that prints a secret in some other shape prints it.
  Do not rely on it as the only control.
* Output of an invocation that failed before returning is still logged for a
  wasm plugin's `log` calls; stdout and stderr lines are logged as they are
  written.

`entangle logs gateway` is different. The MCP gateway of an agent session runs
inside `entangle agent run`, not in the daemon, and writes one audit file per
session (see [agents.md](agents.md#audit)). The command reads those files, of
all sessions together, oldest line first; it needs no daemon, works while a
session runs and after it, and takes the same options (`--follow` also shows
sessions that start later). `--filter sess-…` selects one session.

### 14e. `entangle trace task`

```text
$ entangle compute dispatch 3f…/hello@0.1.0 --input world
Chosen: …
Task: 6f9619ff-8b86-d011-b42d-00c04fc964ff  (entangle trace task 6f9619ff-…)
$ entangle trace task 6f9619ff-8b86-d011-b42d-00c04fc964ff
Trace 4bf92f3577b34da6a3ce929d0e0e4736  (4 spans)  for 6f9619ff-…
rpc.request  2.8ms  server  method=compute/dispatch
└─ task.dispatch  2.4ms  task_id=6f96…  plugin=3f…/hello@0.1.0  policy=none  input_bytes=5
   └─ remote.dispatch  2.2ms  client  task_id=6f96…  peer=7a21…  transport=iroh
      └─ remote.task.execute  1.1ms  server  task_id=6f96…  peer=3f9c…
note: spans for work on peer 7a21… are held by that node
```

The daemon keeps a bounded **in-memory span store** (no collector needed; it
is fed by the same span pipeline as the OTLP exporter, so both can run) indexed
by trace id and by task id. `trace/get` returns the spans of one task
(`task_id` is on `task.dispatch`, `remote.dispatch` and `remote.task.execute`)
or of one trace id; `entangle trace task <id> [--json]` prints the span tree
with duration, kind, status (`ERROR: …` for a failed span: `task.dispatch`,
`remote.dispatch`, `remote.task.execute` and `plugin.invoke` carry the error
their call ended with; warnings inside a span, including what a plugin printed
at `warn` or `error`, are listed under it but do not fail it) and the key
attributes. A task can have more than
one trace (its dispatch, and a Layer-2 spot-check re-run, which is a root of its
own and carries `task_id`); all are printed.

```toml
[telemetry.trace_store]
max_spans = 10000   # 64..=1000000
max_traces = 2000   # 1..=1000000
```

Limits: spans of `entangle*` targets at `INFO` and above only; at most
`max_traces` traces, `max_spans` spans in total and 512 per trace (more are
counted and reported). Beyond a bound whole traces are evicted: first the
oldest *finished* trace that names no task (every RPC call the daemon answers,
including each `logs/read` of `entangle logs --follow`, is such a one-span
`rpc.request` trace), and only when there is none the oldest trace of any
kind, so task traces are kept for the last `max_traces` tasks however often
the daemon is polled. Span attributes are redacted like log fields; the store
is memory only and starts empty at daemon start. Each node records only its own spans:
for work a peer executed you see this node's `remote.dispatch`, and the output
says that the peer's spans are held by that node (run `entangle trace task` on
the peer; the worker records the same task id and joins the same trace id
through the `traceparent`). A trace is shown as the store has it: a span that
has not finished yet is not in it. An id the store does not hold is
`ENTANGLE-E0923`; a string that is neither a UUID nor 32 hex digits is
`ENTANGLE-E0924`.

## 15. Shell wrappers: warning when an agent host runs outside Entanglement

Running `claude`, `codex` or `opencode` directly bypasses Entanglement (that is
by design, spec §8.3). The **wrapper** is an opt-in shell function that prints a
warning to stderr when you do that by accident, then runs the real binary with
the same arguments and exit status. It is a UX guardrail, **not a security
boundary**: `command claude` or `\claude` bypasses it.

`entangle install` asks whether to install it (spec §8.3 item 2; `--wrapper`
installs without asking, `--no-wrapper` records the opt-out) and respects a
choice already recorded in `[wrappers] install` (§30).

```bash
entangle wrapper enable     # install into ~/.bashrc, ~/.zshrc, ~/.config/fish/conf.d/entangle.fish
entangle wrapper status     # per rc file: installed / outdated / no block / damaged / 2 blocks
entangle wrapper repair     # rewrite a damaged or duplicated block into exactly one
entangle wrapper disable    # remove the blocks and record [wrappers] install = false
```

What it does and does not touch:

- One block per file between `# >>> entangle wrapper >>>` and
  `# <<< entangle wrapper <<<`, defining one function for every host that
  `entangle agent run` supports (`entangle agent list` shows the binary names;
  today `claude`, `codex`, `opencode`). A host added in a later release shows as
  "outdated" in `status`; `enable` refreshes it.
- Nothing outside the markers is changed. Enable is idempotent; `disable` after
  `enable` restores the file byte-for-byte. LF and CRLF files keep their line
  endings (a mostly-LF file with a few pasted CRLF lines gets an LF block,
  since the shell would reject `claude() {` followed by `\r`), file permissions are kept, a symlinked rc file (dotfile managers) is
  edited through the link, and every write is atomic (temp file + rename).
- bash and zsh get POSIX-function syntax (so `sh` can source it too); fish gets
  a fish `function`. An `alias claude=...` defined earlier in the rc file is
  set aside while the function is defined and restored right after it (bash
  and zsh would otherwise expand it inside the definition, a syntax error that
  also skips the rest of the file), so `alias claude='claude --flag'` keeps
  working and still goes through the shim; an alias that points elsewhere
  (`alias claude=claude-beta`) bypasses it, and doctor reports that. `~/.zshrc` and the fish snippet are written even if you do
  not use those shells. `XDG_CONFIG_HOME` is honoured for the fish path, and
  `ZDOTDIR` (absolute) for the zsh one: the block then goes to
  `$ZDOTDIR/.zshrc`, the file zsh actually reads.
- **Login shells.** bash reads `~/.bashrc` only in interactive non-login shells;
  on macOS Terminal (login shells) add `source ~/.bashrc` to `~/.bash_profile`.
- `enable`/`disable` record `[wrappers] install` in `config.toml` with a
  format-preserving editor: comments, key order and sections the CLI does not
  model (`[mesh.tailscale]`, `[metrics]`, `[telemetry]`) are left as they were.
  Disabling is never silent: it prints what it did and the choice persists.
- Inside an Entanglement session (`ENTANGLE_SESSION_ID` set) the shim is silent.
- Setting `[wrappers] install = false` in `config.toml` by hand (spec §8.3
  item 2) silences the shim too, without touching the rc files: each function
  checks the key (one `awk` over `config.toml`) when an agent host is launched
  outside a session. `status` then shows the remaining blocks as inactive;
  `entangle wrapper disable` removes them.

### `entangle doctor` and the wrapper

The `wrapper` row is skipped unless you opted in (`[wrappers] install = true`).
When opted in:

- block missing from an rc file, damaged, duplicated or outdated: **warning**
  naming `entangle wrapper enable` / `repair`;
- the name resolves to something other than the shim: **failure** (exit 1),
  e.g. `'claude' is shadowed by /usr/local/bin/claude (PATH ahead of shell
  function). Run 'entangle wrapper repair' or 'unalias claude'.` Other shadow
  sources reported: an alias, or a different shell function (with the defining
  file when zsh says).

Shadowing is detected the way your shell sees it: doctor runs `$SHELL -i -c`
(bash or zsh) with an empty stdin, loads your rc files, and asks `type <bin>`
and `typeset -f <bin>`, under a timeout (8 s, `ENTANGLE_DOCTOR_PROBE_TIMEOUT_MS`
to change). Limits:

- only bash and zsh are probed; with another `$SHELL` (fish, sh, unset) the
  check is skipped and says so;
- the probe shell runs in its own session without a controlling terminal (so
  it cannot stop `entangle doctor &` run as a background job), so an rc file
  that behaves differently without a tty is probed in that mode, and one that
  blocks or reads stdin is cut off by the timeout (reported as a warning, not
  a pass); one that `exec`s or exits before the probe runs (`exec tmux`) is
  reported as "could not run" too;
- only what an *interactive* shell loads is seen; shadowing introduced only by a
  login profile (`~/.bash_profile`, `~/.zprofile`) that the interactive shell
  does not re-read is not;
- it checks the shell you run doctor from, not every shell on the machine;
- the "shell history shows recent unwrapped invocations" note from the spec is
  a separate `shell history` line (§4): it counts direct invocations of agent
  binaries in recent history whether or not a session is active, never
  prints the commands, and `ENTANGLE_DOCTOR_NO_HISTORY=1` skips it.

**When the wrapper is installed.** Only by `entangle wrapper enable` or by
`entangle install` without a source: with `--wrapper`, with a yes (the default)
to its question, or when `[wrappers] install = true` is already recorded.
`entangle init` does not touch shell rc files. An absent `[wrappers] install`
key means "not enabled".

**Upgrade order.** `entangle wrapper enable` and the tier-ceiling workflow
write the `[wrappers]` and `[plugins]` sections. A daemon built before these
sections existed rejects unknown config keys and will not start on such a
file, so upgrade the daemon (`entangled`) together with, or before, the CLI;
after rolling a daemon back, remove those two sections from `config.toml`.

---

## 16. Changing the tier ceiling safely (`max_tier_allowed`)

`[security] max_tier_allowed` (1–5) caps the plugin tier the daemon will load
(§2). Raising it is a config edit. **Lowering it below the tier of a loaded
plugin is never silent**: the plugins that would stop are listed first.

```bash
entangle security set-max-tier 3                 # asks, at a terminal
entangle security set-max-tier 3 --force-unload  # non-interactive, loud
# or edit config.toml by hand, then:
entangle config reload                           # same prompt; cancel reverts your edit
entangle config validate                         # CI: exit 1 if the daemon or `agent run` would refuse the file, or it would orphan plugins
entangle plugins unload <id> --drain-timeout 60  # give running calls a minute instead of 10 s
```

At a terminal (stdin is a tty) you see:

```
Lowering [security] max_tier_allowed from 5 to 3 will affect 2 running plugins:

  - <fp>/agent-host@0.1.0   (tier 5, native subprocess, 1h17m uptime)
  - <fp>/cuda-runner@0.1.0  (tier 4, native subprocess, 22h uptime)

Choose action:
  [u] unload-and-disable  (default; plugins are stopped, marked disabled in config)
  [c] cancel              (config reload aborted; max_tier_allowed unchanged)

Decision [u/c]:
```

- **Unload-and-disable** (Enter or `u`): the daemon takes the delta set and
  sets the new ceiling in one step (a load still in flight is either in the
  delta set or refused with `ENTANGLE-E0043`), then drains the affected
  plugins together: new invocations are refused, and the ones already running
  may finish within the drain time. What still runs after it is stopped (see
  "Drain time" below). Then each plugin is unloaded, its broker grants are
  released, and it is audited. An active stream (§17) of an affected plugin
  is drained and stopped the same way. From the moment the ceiling is lowered, though, an affected
  plugin's capabilities stop as if revoked (§18): its `capability.fetch`
  calls are refused (`ENTANGLE-E0127`), new sockets and name lookups are
  refused, and an invocation or stream running on a `net.lan` / `net.wan`
  grant is stopped (`ENTANGLE-E0511`) rather than drained — no connection
  outlives the ceiling that forbids it. One without network keeps the
  directories it had open until it ends. Afterwards a load above the
  ceiling fails with `ENTANGLE-E0043`. The plugin ids are added to
  `[plugins] disabled` in `config.toml`.
- **Versions that are not loaded any more** but still run calls (a hot reload
  replaced them, §25, or they are being unloaded) are listed too if the new
  ceiling is below their tier, because the lowering stops these calls at the end
  of its drain time. They are confirmed like the others; there is nothing to
  disable for them.
- An answer at the prompt covers exactly the plugins listed. If another
  plugin above the new ceiling was loaded while the prompt waited, the daemon
  refuses with `ENTANGLE-E0758` and nothing changes; re-run to see the current
  list. (`--force-unload` consents in advance to whatever is above the ceiling
  when it is applied; each such plugin still gets its own `ENTANGLE-W0214`.)
- **Cancel** (`c`, or end of input): nothing is unloaded. For `config reload`
  your edit of `config.toml` is reverted to the daemon's ceiling; for
  `set-max-tier` the file was never changed. The command exits 1 so scripts
  cannot mistake it for success.
- **No terminal, no `--force-unload`**: refused with `ENTANGLE-E0753`, nothing
  changes.
- **`--force-unload`** (or, at a terminal only, `--yes`, which answers the
  prompt with its default; without a terminal `--yes` is refused like no flag):
  unloads and disables without asking, but the affected list goes to **stderr**
  and each plugin gets an `ENTANGLE-W0214` line. There is no flag that skips
  the audit trail.
- **Ordering.** The daemon writes the new ceiling and the disabled plugins to
  `config.toml` itself, under the file's lock (`config.toml.lock`), and only then
  applies them. If the file cannot be written, or the daemon would refuse to
  start with it, nothing changes (`ENTANGLE-E0875`). A crash in between leaves the
  new ceiling saved, and it applies at the next start. One rule of the start is
  not part of this check: with `[mesh] multi_node = true` and no trusted peer left,
  the ceiling is lowered all the same, but the next start is refused with
  `ENTANGLE-E0050` (`entangle config validate` tells). The lock is advisory: an
  editor does not take it.
- **`config reload`** first checks the whole file as the daemon does when it
  starts, including the multi-node rule (§5). A file the daemon would refuse is
  reported with `ENTANGLE-E0882` and nothing changes.
- **Raising** (or lowering past every loaded plugin's tier) never unloads
  anything. Every change of the ceiling is audited: a raise as
  `ENTANGLE-I0217`, a lowering as `ENTANGLE-I0215` — with `set-max-tier` also when
  the daemon is not running and only `config.toml` changes. A ceiling changed with
  an editor or `entangle config set` is audited when it takes effect: at
  `config reload`, or when a daemon starts with it.
- The daemon is told over RPC (`security/plan-max-tier`, `security/apply-max-tier`,
  `security/cancel-max-tier`); only the ceiling is applied at runtime, every
  other config change needs a daemon restart.
- **With the daemon stopped** the CLI writes `config.toml`, and the ceiling
  applies at the next start. The affected plugins are then the ones recorded in
  `plugins.state.toml` (§23) that the daemon would load again. `set-max-tier`
  lists, confirms, disables and audits them as above; `config validate` and
  `config reload` list them and exit 1. Entries that failed at the last start count,
  because the daemon tries them again; disabled ones do not. If the state file
  cannot be read, the commands stop with `ENTANGLE-E0878`. `set-max-tier` does not
  change a file that the daemon would refuse to start with (`ENTANGLE-E0882`).
- **A daemon that does not serve `~/.entangle/sock`** is not a stopped one. While
  another process holds `sock.lock` (§3), `set-max-tier`, `config reload` and
  `plugins disable` wait up to 5 seconds for the socket: a daemon that is starting
  is then asked as usual. After that they stop with `ENTANGLE-E0879` and change
  nothing. The usual cause is a daemon started with another `--socket`, which these
  commands cannot reach: stop it, run the command, start it again. `config
  validate` names such a daemon and checks `plugins.state.toml`. A socket that a
  killed daemon left behind counts as no daemon. While `set-max-tier` or `plugins
  disable` works without a daemon it holds the lock itself, `set-max-tier` also
  while its prompt waits. A daemon that starts in this time exits with
  `ENTANGLE-E0868`; its service manager starts it again.

**Drain time.** A lowering and `plugins unload` give running calls and streams
a drain time to finish, 10 seconds by default (`--drain-timeout <SECS>` on
`plugins unload`, `security set-max-tier` and `config reload`, 0 to 3600). One drain time covers
all plugins of a lowering. A call that still runs after it is stopped and fails
with `ENTANGLE-E0874` (or with `ENTANGLE-E0951` before that, if the publisher
is revoked meanwhile, §13): a native plugin's process group is killed; a wasm guest is
dropped, within about 50 ms if it computes without calling the host. The
operation then waits at most 5 more seconds for the stopped calls to go away.
Some code cannot be interrupted: the compilation of a lazily activated
component, one bulk memory instruction, a file operation that the host has
already started. If such code takes longer, the plugin is
unloaded all the same (it can start nothing new and has lost its grants), the call
is reported and logged as still running, it is dropped as soon as that code
returns, and a load of the same plugin version is refused with `ENTANGLE-E0790`
until then. `plugins unload` also ends the calls that still run on versions of the
plugin which a hot reload had replaced (§25). It accepts the id of a version that is
only waiting for its calls, too: with a shorter `--drain-timeout` it ends a drain
early. A later change of the ceiling does not: calls keep the drain time of the
lowering that first put their plugin above the ceiling. Two waits come before the
drain time: a lowering waits up to 10 s for a hot reload in progress and is then
refused, and an unload waits for a load or reload of the same plugin to end.

An unload is recorded in `plugins.state.toml` (§23) before its drain, so a daemon
that stops meanwhile does not load the plugin again.

**Audit trail.** Each outcome is written in two places: the daemon's in-memory
broker audit log, after the drain (`ENTANGLE-W0214` per unloaded plugin, `ENTANGLE-I0215`
summary, `ENTANGLE-I0216` on cancel, `ENTANGLE-I0217` for a raise — the same log that records grants and
releases, also emitted to the `entangle::audit` tracing target with the code in
a `code` field — W-codes at WARN level, so `grep ENTANGLE-W0214` on the daemon
log finds them), and the durable
operator trail `~/.entangle/audit.log` (JSON lines, mode 0600), which survives
daemon restarts and exists even when the daemon is down. The daemon writes the
trail itself, as soon as the new ceiling is saved and before it waits for running
calls; the CLI writes it only when no daemon runs, or when the daemon could not
(then the command fails if it cannot either). Calls stopped at the end of the drain
time follow as an `ENTANGLE-E0874` line per plugin. At its start the daemon compares
its ceiling with the last one in the trail, or with the built-in default (5) if
there is none, and records a difference.

**Disabled plugins.** `[plugins] disabled` is enforced: the kernel (the
daemon's and the `--allow-local` one) refuses to load a listed plugin id with
`ENTANGLE-E0759: plugin <id> is disabled ... run `entangle plugins enable <id>``,
before any signature work. A `SemanticEquivalent` metric package is a plugin
too: the daemon refuses to load a listed metric id (`ENTANGLE-E0310` wrapping
`ENTANGLE-E0759`) when a task names it with `--metric-dir`. The daemon
re-reads the list from `config.toml` before every `plugins load` and every
metric load, so the commands below take effect without a restart. A `plugins load`
reads it again before the plugin goes live, so a plugin that is disabled while it is
compiled is refused too; a hot reload whose `migrate` hook (§25) has started is not. An unreadable `config.toml` keeps the previous list (a broken edit
never re-enables a plugin) and is logged once per cause.

```bash
entangle plugins disable <id>   # add to [plugins] disabled (a loaded copy keeps running until `plugins unload`)
entangle plugins enable  <id>   # remove it again
```

Both edit `config.toml` in place, keeping comments and other sections.
`enable` is refused with `ENTANGLE-E0760` when the plugin's tier (read from its
installed manifest under `~/.entangle/plugins/`, or from the tier recorded in
`audit.log` when the lowering disabled it) is above the current
`max_tier_allowed`; raise the ceiling first. A plugin whose tier cannot be
found on disk is enabled, and the load re-checks the ceiling
(`ENTANGLE-E0043`). A plugin that a running daemon unloaded must be loaded again
explicitly. One that was disabled while the daemon was stopped is still recorded in
`plugins.state.toml`: once enabled, the next start loads it (§23). `disable` waits
up to 5 seconds for a daemon that is starting, because it has read the list already.
If a daemon uses this state directory but does not serve `~/.entangle/sock`,
`disable` changes nothing and fails with `ENTANGLE-E0879`.

The Wasm runtime is capped at tier 3, so in practice the plugins a lowering to
3 affects are native (tier 4–5) plugins; a lowering to 1 or 2 can also affect
Wasm plugins, stream plugins (§17) among them.

---

## 17. Streaming tasks (`entangle compute stream`)

Spec §7.1. A streaming task runs a `stream-plugin` component (export
`start-stream`, imports `yield-chunk` / `next-chunk`) on **one** executor and
sends its output back chunk by chunk as it is produced — an LLM's tokens, a
log tail. The submitter controls the pace: the executor may run at most
`credit_window` chunks ahead of what the submitter has consumed.

### Serving streams

A daemon with `"local"` or `"iroh"` in `[mesh] transports` serves streams on its
QUIC endpoint (§20): the same `[scheduler] bind` port answers both
`entangle/scheduler/1` (one-shot tasks) and `entangle/stream/1`, so a peer's
one long address covers both. With `mesh.tailscale` running (§10) the
tailnet listener serves both as well, by the same stream server. The gate is the same peer store: only peers
paired with `entangle mesh trust` (and not revoked) may open a stream, and an
unpaired peer is refused before anything it sent is decoded. Load the stream
plugin like any other (`entangle plugins load <dir>`); a one-shot plugin
cannot be streamed, and a stream plugin cannot be `invoke`d. Its declared
capabilities are decided and realised exactly as for a one-shot wasm plugin
(§18): the same `/data`, `/shared` and `/shares/<n>` preopens, socket rules
and pinned `net.wan` names, and `entangle perms list` / `revoke` apply — a
revoked network capability stops a running stream (`ENTANGLE-E0511`).
Unloading a stream plugin, or lowering the tier ceiling below its tier
(§16), waits for its active streams to end before releasing its grants,
exactly as for one-shot invocations; a lowering stops a stream that is
running on a network grant at once, as a revocation would.

Every limit a submitter asks for is clamped by the executor (and reported
back in the `Accepted` frame): stream timeout ≤ 1 h, input ≤ 16 MiB, chunk ≤
4 MiB, total ≤ 256 MiB for input chunks and output together, credit window ≤ 256, heartbeat between
1 s and 60 s, credit-exhaustion timeout between 1 s and 30 min. At most 64
streams run at once, and at most 16 of one peer; the next one is refused as
`busy`. (Over iroh one peer has at most 16 connections of this protocol, so a
17th connection fails to connect instead.)

### Running one

`compute stream` does not go through the daemon: it *is* the submitter. It
dials the executor itself with this node's identity (`~/.entangle/identity.key`,
so the executor's allowlist entry for this node covers it), grants credit as
stdout drains, and verifies every chunk's signature against the key the
transport authenticated for the executor (the QUIC handshake, or the
tailnet's signed key exchange).

It picks the transport exactly as the daemon's dispatcher does (§20), from
the same `config.toml`: the order of `[mesh] transports`, with
`[mesh] preferred` first and a `[mesh.overrides]` entry as the exact list
for that peer; a candidate that fails to connect or refuses this node falls back
to the next, and nothing is retried once the stream's `Open` frame may have reached the peer.

Over `local` and `iroh` a refusal arrives only after the connection is up, so the
command waits for it for two round trips, at least 10 ms and at most 500 ms. When
the refusal arrives later (a round trip above about 500 ms, or a lost packet), no
other transport is tried and the stream ends with `ENTANGLE-E0320` inside
`ENTANGLE-E0363`.

Being its own process, the command starts only what that order can use for the peer:

* `local` (`"local"` in `[mesh] transports`): it listens on mDNS for up to
  1.5 s for the peer's LAN sighting (which can be dialled only while the
  peer's daemon trusts somebody, see §20);
* `tailscale` (`[mesh.tailscale] enabled` and `"tailscale"` listed): one
  `tailscale status` and one discovery round on `[mesh.tailscale] port`
  (at most 8 s: a node that has not answered by then — say one whose port
  accepts and never answers — is skipped, and the answers already in are
  kept), from a client-only tailnet transport whose listener is bound to
  loopback and serves nothing;
* `iroh`: when the peer has a long address, whether or not `"iroh"` is listed.
  `--peer <key>@host:port` is used as it is. For a peer id the addresses are
  those of its `[scheduler] peers` entries and the one it sent while pairing
  (`address` in `peers.toml`, used only with relays, see §20), and all of them
  are tried. Relays are used only when it is listed, and only while no
  daemon runs with this state directory: the command dials with the key of the
  node, and a relay keeps one connection for a key. Beside a daemon it uses
  direct addresses only, and if the stream then cannot be opened the error says
  so. To stream over a relay, stop the daemon first.

`--peer` may therefore be a bare peer id that only the tailnet or the LAN
knows. With `--json` the final status object names the `transport` that
carried the stream. When nothing can reach the peer the command fails with
the router's `ENTANGLE-E0430` / `E0431` (inside `ENTANGLE-E0363`), followed by
why a wanted transport did not start (e.g. `tailscale status` failed).

A stream ends after `--timeout-ms` (one hour by default) and carries at most
`--max-total-bytes` (256 MiB by default) in each direction. The executor may send
`--credit-window` chunks (16 by default) ahead of the reader. `--workload a` sets
64 MiB, 32 chunks and `trusted-executor`.

```bash
# On a paired peer, by long address or by peer id ([scheduler] peers gives the address):
entangle compute stream <publisher>/stream-lines@0.1.0 --input $'one\ntwo\n' \
  --peer <peer-id> --integrity trusted-executor --allow <peer-id>

# In this process (no network), e.g. to try a plugin:
entangle --allow-local compute stream <plugin-id> --input 'hello' --plugin-dir ./pkg

# One JSON object per chunk (seq, bytes, text/base64, signature status), then a status line:
entangle compute stream <plugin-id> --peer <peer-id> --json
```

`--integrity` accepts only `none` and `trusted-executor`. The executor must be one
of the nodes that `--allow <peer-id>` (repeatable) or
`--integrity trusted-executor=<peer-id>` names, else one of `[compute.peers]
trusted` (§11). `--component` and the resource flags are those of §11.
`deterministic` (`ENTANGLE-E0350`) and `semantic-equivalent` (no error code)
are refused at submit time: there is one executor and no second stream to
compare against. `--partial keep`
(default) prints chunks as they arrive and, if the stream is interrupted,
keeps what arrived; `keep-signed` requires `--json` (the per-chunk signatures
are printed there; plain byte output carries none, so it is refused); `discard` holds all output back until the stream completes and
prints nothing if it does not. The exit status is non-zero for an
interrupted stream either way. Ctrl-C cancels the stream on the executor.

### What closes a stream

| Code | Reason | Meaning |
|---|---|---|
| `E0352` | `bad-chunk-signature` | A chunk did not verify against the executor's key, or arrived replayed / out of order. The stream aborts; the executor loses reputation. |
| `E0353` | `total-bytes-exceeded` | The chunks of the stream, input and output together, reached `max_total_bytes`. The initial input does not count (it has `max_input_bytes`). The executor stops itself; a submitter tears the stream down when the output alone exceeds the cap. |
| `E0354` | `chunk-size-exceeded` | One chunk over `max_chunk_bytes`. |
| `E0371` | `total-bytes-exceeded` | More chunks than `max_total_bytes` allows: every chunk counts as at least 128 bytes (with a floor of 1024 chunks), however small it is. |
| `E0356` | `peer-lost` | For three heartbeats in a row (15 s at the 5 s default) nothing showed that the other end is alive: no answer to a heartbeat, no chunk, no input and no credit. A heartbeat of the other end counts only while this end's own data is still on its way to it. |
| `E0357` | `submitter-unresponsive` | The executor had no credit for twice the credit-exhaustion timeout, or a stall lasted until the stream's wall-clock timeout. |
| `E0373` | `cancelled` | No chunk moved in either direction for the channel's `idle_timeout_ms`. The submitter cancels the stream. Off unless the task sets it; it does not run while the executor has no credit. |
| `E0372` | `not-authorized` | Trust in the other end ended while the stream ran (below). |
| `E0361` | (the peer's reason) | The other end closed the stream and said why. |

**Trust ends.** The executor asks before it starts the plugin, then at every
heartbeat and at least every 5 s, whether the submitter may still run work here
and whether its capability token is still unrevoked. `entangle peers remove`, a
lower trust level, and a peer or revocation file that cannot be read therefore
end a running stream within seconds. Output that is still queued is not sent.
The peer is told only `not-authorized`; the log of the executor names the
failed check. An expiry date that passes while the stream runs does not end it.
A submitter that opens its stream through a router with an allowlist checks the
executor in the same way and keeps the chunks that it had verified. `entangle
compute stream` checks its one peer when it starts, not again.

When the plugin has finished, the executor sends the rest of the output for as
long as it moves: it gives up when no frame was written for three heartbeats
(at least 2 s), and at the stream's wall-clock timeout at the latest. The slot
of the stream stays taken until then. Input that the submitter still sends when
the output ends is read and discarded.

On a slow link one complete frame has to arrive within three heartbeats, so use
smaller chunks or a longer heartbeat there: a chunk of 1 MiB at the 5 s default
needs about 70 KB/s. While the plugin runs, the link also has to carry 8 KiB/s
or more. Chunks that the transport has already taken into its buffer hold back
credit and the answers to heartbeats, and the executor allows them the time
that a link of this speed needs. A submitter whose heartbeats arrive but whose
answers do not is therefore noticed later while much output is on its way.

A consumer that stops reading stalls the executor: after the
credit-exhaustion timeout (30 min by default) the executor logs a
`StalledEvent` (`RUST_LOG=entangle::scheduler::stream=warn`; the event is
named `StalledEvent` in the log line) and waits as long again before giving
up. Reading again before then resumes the stream.

### Stalls: what the scheduler does about them

The submitter observes two kinds of stall (library: `SubmitterMachine`,
`StreamOptions::stall`):

* a **credit stall** — the executor has had no output credit for the
  credit-exhaustion timeout (this end is not consuming); the executor sees
  the same stall from its side;
* a **producer stall** — the executor holds credit and has sent nothing for
  `SubmitterOptions::stall_after` (off unless set), counted only once this
  end has finished its input and from that moment at the earliest. Before
  that, an executor that sends nothing may be waiting for the next input
  (a multi-turn stream on a bare `StreamHandle`); the submitter's own pace
  is never blamed on it. A supervised stream finishes its input when it
  opens, so this changes nothing there.

Each is logged (`StalledEvent` with `observed_by=submitter`) and handled by
the stream's `StallReaction`: `Wait` (the default: the executor's own timers
run, as before), `Preempt` (cancel it: `ENTANGLE-E0474`), `Extend { by,
times }` (an `Extend` control frame pushes the executor's
unresponsive-cancellation out, by at most 30 min per frame and 16 frames per
stream; the wall-clock timeout still holds; an executor that predates the
frame closes the stream as a protocol violation. While the stall lasts, the
next `Extend` is sent a quarter of `by` (at most 30 s) before the previous
one runs out, so each of the `times` extensions lands in time) or `PreemptAndReassign`
(cancel it and restart it on another executor, below). Each is counted in
`entangle_scheduler_streams_stalled_total{outcome}`. A daemon that runs the
stream counts the credit stalls it declares in its own metrics as `waited`.

**Stall blame.** A producer stall after at least half of the task's
`expected_output_bytes`, or an executor's second producer stall within an
hour, costs it reputation (`stalled-stream`). A credit stall never does, nor
does it count towards "second": it is the consumer's doing.

### Restarting a stream (`StreamingTask.retry`)

A `SupervisedStream` (library) runs a stream over candidate executors. When
an attempt is lost (transport failure, `peer-lost`), its executor cannot be
reached, has no free slot (`busy`) or does not have the plugin
(`plugin-not-loaded`), or a stall is preempted to be reassigned, the stream
restarts **from its initial input** on the next candidate — a new stream with a fresh task id
and capability token — within the task's retry policy and deadline. Anything
else (a plugin error, a refusal, a bad signature, a timeout, a plain cancel)
is final.

* An executor that was lost or busy is tried again when no other candidate is
  left. One without the plugin is not. Neither loses reputation for its answer.
* Before the consumer received any chunk, the restart is transparent.
* After chunks were delivered, the stream restarts only when the task opts in
  (`restart_after_delivery`); the restart produces the whole output again
  from sequence 0 under a new **epoch** (every chunk carries its epoch), so a
  consumer discards what it holds from the earlier epoch instead of appending
  duplicates. Without the opt-in the consumer keeps what it got and sees the
  failure.
* Output below the task's `minimum_useful_bytes` (default 0) counts as nothing:
  an interrupted stream keeps none of it, and it may restart without the
  opt-in, also under a new epoch.
* A supervised stream carries only its initial input (its input is finished
  when each attempt opens): a restart could not replay further input.
  `entangle compute stream` uses a single executor and does not restart.

---

## 18. Plugin capability grants

A plugin's manifest *declares* capabilities; the daemon's capability broker
*grants* them, and only grants have any effect. When a plugin is loaded the
kernel asks the broker to decide every declared capability once (spec §4.5).
Each is granted unless the operator's policy refuses it:

- `[security] max_tier_allowed` below the plugin's tier refuses the whole
  plugin (`ENTANGLE-E0043`, before anything is verified or granted);
- `[security] deny_capabilities` refuses individual capabilities. **The
  plugin still loads, without them**: the denial is audited, counted
  (`entangle_capability_denials_total{reason="operator_policy"}`), logged as
  a warning, and shown by `entangle perms list`. Inside the plugin a denied
  capability behaves exactly like one it never had — no directory, no
  network, `capability.fetch` answers `not-granted` with `ENTANGLE-E0124`.
  This follows §4.5, where the deny decision is made per capability request,
  and lets an operator run a plugin with less than it asked for; plugins are
  expected to degrade gracefully. For a native plugin denying either
  `net.lan` or `net.wan` denies both, because on a host with
  `allow_unsandboxed_native` either one can be the whole network —
  `deny_capabilities = ["net.wan"]` leaves a native plugin no network at all.

These load-time grants are what both runtimes build the sandbox from: the
OS-sandbox profile for native plugins (§12), the WASI context for wasm
plugins (below) — one-shot and stream plugins (§17) alike: each stream's
instance is built from the plugin's grants as they stand when the stream
starts, exactly as each one-shot invocation's is. The manifest is never read directly for this. Each
`capability.fetch` a plugin makes at run time is a further broker decision,
audited and counted the same way.

### What a wasm plugin's grants realise

| Grant | In the guest |
|---|---|
| `storage.local { scope = "plugin" }` | `/data` → `~/.entangle/data/plugins/<publisher>/<name>/`, read-write or read-only per `mode` |
| `storage.local { scope = "shared" }` | `/shared` → `~/.entangle/data/shared/` |
| `storage.share.<n>` | `/shares/<n>` → `~/.entangle/data/shares/<n>/` (`rw-scoped`: its `<publisher>/<name>/` subdirectory) |
| `net.lan` | TCP/UDP to RFC 1918, IPv6 link-local and unique-local addresses (not the host's own, not IPv4 link-local, not the ranges of cloud metadata services and Tailscale, see below); no name lookups |
| `net.wan { hosts }` | TCP/UDP to exactly the listed host:port pairs; lookups of the listed names only, answered from the pin |
| anything else (`compute.*`, `custom.*`, …) | nothing in WASI; `capability.fetch` returns a handle |
| no grant at all | no preopened directory, no TCP, no UDP, no DNS |

- **Where plugin data lives.** `~/.entangle/data/plugins/<publisher>/<name>/`,
  shared with native plugins (the same capability names the same directory in
  both runtimes) and keyed by publisher and name — not version, so an upgrade
  keeps its data. The daemon creates every directory `0700` without following
  symbolic links, and re-validates the publisher, name and share name as
  single path components (`ENTANGLE-E0510`). A grant whose directory is a
  symbolic link or not a directory fails the load (`ENTANGLE-E0509`), as does
  a storage grant on a kernel with no data directory (`ENTANGLE-E0508`).
  Inside the guest, wasmtime-wasi confines every path to its
  preopen: absolute paths elsewhere, `..` above it, and symbolic links that
  point out of it — whether the guest or anyone else created them — fail.
  Back up or delete a plugin's data by copying or removing its directory
  while it is not running.
- **Network rules.** The daemon's own host is reachable through no grant:
  neither loopback (`127.0.0.0/8`, `::1`) nor any address assigned to one of
  its interfaces (checked per connection by asking the kernel which source
  address it would use), so a plugin cannot reach the daemon or other local
  services even when they listen on every interface. The ranges in which
  clouds serve instance metadata are reachable through no grant either: all
  of IPv4 link-local (`169.254.0.0/16`), Azure's host agent
  (`168.63.129.16`), `fd00:ec2::/32` (AWS), `fd20:ce::/32` (Google),
  `fd00:42::/32` (Scaleway), `fd00:c1::/32` (Oracle),
  `fd00:a9fe:a9fe::/48` (Linode), and link-local IPv6 addresses that end in
  `a9fe:a9fe` (OpenStack). A plugin with `net.lan` therefore does not reach
  devices that have only an IPv4 link-local address. This list cannot be
  complete: check the documentation of your provider before you grant
  `net.lan` on a cloud machine. Tailscale's ranges (`100.64.0.0/10`,
  `fd7a:115c:a1e0::/48`) are not reachable, and neither are the rest of
  CGNAT, multicast, broadcast, documentation or other special-purpose ranges.
  IPv4-mapped and NAT64 (`64:ff9b::/96`) IPv6 forms are judged by the IPv4
  address they carry; 6to4, Teredo and NAT64 for local use
  (`64:ff9b:1::/48`) are not reachable. The daemon cannot recognise a NAT64
  prefix from your own global range: configure such a gateway to refuse
  private IPv4 addresses. Plugins never listen, and a plugin's UDP socket
  receives only datagrams from addresses its grants let it send to (anything else
  writing to its port is dropped). Without a network grant a plugin cannot
  open a socket at all; with one, an instance has at most 64 sockets open at a
  time, TCP and UDP together, and the next one fails with `new-socket-limit`
  until the plugin closes one. In the same way an instance has at most 256
  files and directories open at a time, the directories of its storage grants
  included; opening another one fails with `insufficient-memory`. A plugin that
  waits for a UDP reply is not told that the peer refused its datagram: it needs
  a timer of its own, or it waits
  until the invocation times out. `net.wan` host names are resolved by the
  daemon when an invocation starts — each distinct name once, all at the
  same time, bounded at 5 s and at half the invocation's timeout (a name
  that does not resolve in time is simply unreachable for that invocation,
  with a warning in the log, instead of the invocation timing out) — and the
  invocation may connect to exactly those addresses. This is
  done at instantiation rather than by checking the guest's own lookups at
  connect time because the socket check only ever sees an address, and the
  guest controls the name-to-address mapping it would present; pinning also
  makes DNS rebinding during an invocation useless. An allowlisted name that
  resolves to a LAN or loopback address is not reachable through `net.wan`.
  Wildcard `net.wan` entries are tier 4 and therefore never reach a wasm
  plugin (wasm is tier 1–3). The guest's own name lookups never reach the
  daemon's resolver: an allowlisted `net.wan` name resolves to exactly the
  addresses pinned for the invocation (so a round-robin or short-TTL name is
  still reachable), an IP literal to itself, and every other name — under
  any grant, `net.lan` included — does not resolve. A plugin therefore
  cannot use lookups of names like `<data>.attacker.example` to send data to
  outside name servers. Without a `net.*` grant nothing resolves.
- **Resource limits** (fuel/epoch deadline, memory) are unchanged by grants.
  One host call may take over at most 128 MiB of values from the guest, and one
  request for random bytes may ask for at most 64 MiB. An error message names
  the trap that ended a guest, but not the guest's call stack.
- **Wasm features.** A component whose core modules use shared memory, atomic
  instructions or `externref` is refused when it is loaded (`ENTANGLE-E0500`).

### Inspecting and revoking grants

```console
$ entangle perms list
aabbccddeeff00112233445566778899/fetcher@0.3.1 (tier 3)
  net.wan [hosts=api.example.com:443]              denied: operator policy (deny_capabilities = "net.wan")
  storage.local [scope=plugin mode=rw]             granted (grant 7 by load)

$ entangle perms revoke aabbccddeeff00112233445566778899/fetcher@0.3.1 storage.local
storage.local revoked from aabbccddeeff00112233445566778899/fetcher@0.3.1; withdrew grant(s) 7
It survives a daemon restart, but the plugin gets this capability back when it is
unloaded and loaded again, or reloaded to another version. To keep a capability away
for good, add it to [security] deny_capabilities.
```

`entangle perms list [<plugin>] --json` prints the `perms/list` RPC result:
per plugin, its effective tier and every declared capability with its
parameters, `state` (`granted` with the outstanding `grant_ids` — the load-time
grant plus any handle a running invocation holds; `denied` with the `reason`;
`revoked`; `not-granted`). `grants` lists the same grants with the `method` by
which each was given and its `scope`:

| Method | The grant was given |
|---|---|
| `load` | when the plugin was loaded, because its manifest declares the capability |
| `fetch` | to the running plugin, which asked for it with `capability.fetch` |
| `capability-token` | for a capability token that the caller presented |
| `host` | by the program that embeds the broker |

The scope is the capability's parameters (`scope=plugin mode=rw`,
`hosts=api.example.com:443`) and empty for a capability without parameters.
The text output shows it only where it differs from the declared parameters.
Both commands need the daemon. With a daemon that does not report the method,
`grants` is empty and the text shows the ids only.

A revocation takes effect at once for `capability.fetch` (`revoked`,
`ENTANGLE-E0125`) and for a wasm plugin's network access: new sockets and
name lookups re-confirm that the grant behind them is still live, and an
invocation (or stream) running with a `net.lan` / `net.wan` grant that is
revoked is stopped (`ENTANGLE-E0511`, within about 50 ms), which closes every
connection it had open — an established connection never outlives the
grant. Storage is revoked from the next invocation (an invocation already
running keeps its open directory until it ends). A native plugin's OS-sandbox profile is fixed when
it loads, so a native plugin with a revoked capability is refused outright
(`ENTANGLE-E0125`) from its next invocation. Lowering `max_tier_allowed`
below a loaded plugin's tier (§16) has the same effect on all of its grants
at once while it drains — the per-grant tier check (`ENTANGLE-E0127`)
always reads the ceiling in force — and its unload then releases them. A
revocation lasts until the plugin is unloaded and loaded again, or hot-reloaded
to another version (§25); the plugin-state file (§23) records it, so it is
applied again when a restarted daemon restores the plugin. To keep a
capability away from every plugin, use `deny_capabilities` instead.

Every grant, denial, release and revocation is recorded in the broker's
audit log with the plugin, the capability and its parameters, the reason and
the time. The record of a grant has the fields `method` and `scope` of its own.

---

## 19. Reproducible packages, release verification and governance checks

### 19.1 Building and verifying a reproducible package

`entangle plugins build <dir>` writes, next to `plugin.wasm`, `entangle.toml`,
`plugin.wasm.sig` and `provenance.json`, a deterministic archive
`<dir>/dist/<name>-<version>.tar.zst` with its detached signature
(`…tar.zst.sig`) and prints its SHA-256. Two builds of the same
source produce the same bytes, wherever the source and its path dependencies are: absolute paths are remapped out of the wasm
(`--remap-path-prefix` for the project, path dependencies, the cargo target directory,
`$CARGO_HOME`, `$RUSTUP_HOME`, the sysroot), rustc gets crate identities that do not contain a
path (below), the signature timestamp is `--source-date-epoch SECONDS`, else `SOURCE_DATE_EPOCH`,
else 2024-01-01T00:00:00Z (a value that is not a number is refused, `ENTANGLE-E0971`), the tar is
normalised and zstd uses fixed parameters.

* **Crate identities.** cargo hashes the absolute path of a path dependency outside the
  project's workspace (an SDK checkout, for example) into the `-C metadata` value of every
  crate that uses it, and the compiled component depends on that value. The build runs
  rustc through the `entangle` executable, which replaces the value by a hash of the package
  name and version, crate name, crate types, target and features. The same hash in the
  path of code that a build script generates (`OUT_DIR`) is remapped. `provenance.json` names the scheme (`"crate_ids": "entangle-crate-ids-1"`). The build
  uses `entangle-package/` in cargo's target directory, apart from ordinary builds, and marks
  it with a `CACHEDIR.TAG` as cargo does. Source digests leave directories with this file out.
  The build does not add the file to a target directory that already holds other files. If the
  target directory of a project in a subdirectory of its path dependency has no `CACHEDIR.TAG`,
  its contents count as source of that dependency: run `cargo clean` in the project once.
  Not covered: code that stores `env!("OUT_DIR")` or `env!("CARGO_MANIFEST_DIR")` as text
  contains that path, and packages that `Cargo.lock` lists with one name and version from
  two sources keep cargo's value.
* **Settings around the project.** `CARGO_PROFILE_*`, `CARGO_BUILD_TARGET`,
  `RUSTC_BOOTSTRAP` and the wasm target's linker variable are removed from the build's
  environment (a removed variable that would have changed the build is named), and a
  wrapper, compiler or `rustflags` in `~/.cargo/config.toml` has no effect. `[profile.release]`, `[patch]`, `paths` and the wasm target's `linker` in a cargo
  configuration file outside the project cannot be overridden and are refused
  (`ENTANGLE-E0970`). A `linker` in any `[target.'cfg(…)']` table is refused too, because the
  expression is not evaluated: put a linker for the host under its triple
  (`[target.x86_64-unknown-linux-gnu]`). Configuration files inside the project, up to its workspace root,
  apply. Other variables reach build scripts and macros, and so does an `[env]` table.
* **`provenance.json`** (schema 2) holds the digests of the project, of its path
  dependencies (including the directories that `[patch]` names) and, for a workspace member, of
  the workspace files that apply to it
  (`Cargo.toml`, `Cargo.lock`, toolchain and cargo configuration files); `other_inputs`, one
  digest of the files outside these that the build read (the WIT that the SDK reads from the
  crate next to it, the workspace manifest of a path dependency, a file behind a symbolic
  link); the git commit and
  `git_dirty`, which is `true` when those files were not exactly the ones of the commit
  (changed, untracked, ignored by git, in a submodule, converted by a filter or line-ending
  setting, or outside the repository; the build prints a warning);
  the toolchain, flags and epoch; and the zstd version and thread count of the archive.
  Not covered: files that a build script reads without `cargo::rerun-if-changed`, that a macro
  reads without telling the compiler, or that a registry crate reads. When a build script names
  a directory of the project, symbolic links in it and subdirectories that hold a
  `CACHEDIR.TAG` or a `plugin.*.sig` are not covered either: name such files one by one.
  `git_dirty` says nothing about all of these. A symbolic link that the build does not use is not a change. For a pre-built
  artifact (`--wasm`, `--bin`) nothing is compiled, so `other_inputs` covers manifests only.
* **`implied_tier`**, the tier that follows from the capabilities, is written into the signed
  `entangle.toml` and printed. A different value in the source manifest is replaced with a
  warning. A declared tier below it is refused (`ENTANGLE-E0042`).

* The project **must** have a committed `Cargo.lock`; otherwise the build stops with
  `ENTANGLE-E0830: Cargo.lock missing` before fetching or writing anything. `plugins new`
  generates one (skip with `--no-lockfile`). Builds run `cargo build --locked`.
* The project **must** pin its compiler: a `rust-toolchain.toml` in the project directory
  or its cargo workspace root (a file further up does not count) whose `channel` is an
  exact release such as `"1.91.1"`. `"stable"`, `"nightly"` and a bare `"1.91"` are
  refused, and so is a pin that is not the compiler actually in use (`RUSTUP_TOOLCHAIN`,
  `cargo +toolchain` or a toolchain not managed by rustup overriding the file), and so
  is a directory holding both `rust-toolchain` and `rust-toolchain.toml`:
  `ENTANGLE-E0943`, before anything is built or written (the compiler probe runs with
  `RUSTUP_AUTO_INSTALL=0`, so a missing pinned toolchain is reported, not downloaded).
  The search for the file stops at the cargo workspace root; when `package.workspace`
  names a root that is not an ancestor, only the project directory counts. This is a
  hard rule for `plugins build` only: `plugins install NAME`, `quickstart` and the
  rebuild of `plugins verify --rebuild` print the same message as a warning and go on
  (`verify --rebuild` still fails when the recorded toolchain differs from the local
  one). `plugins new` writes the file for the release in use. With rustup, an exact pin makes cargo use (and if necessary
  download) exactly that toolchain in the project directory; list the wasm target in the
  file (`targets = ["wasm32-wasip2"]`) so it is installed with it. A wrapper or
  another compiler is refused the same way (`ENTANGLE-E0943`): the
  `RUSTC` (other than `rustc`), `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `CARGO_BUILD_RUSTC`,
  `CARGO_BUILD_RUSTC_WRAPPER` and `CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER` variables, and
  `[build] rustc` / `rustc-wrapper` / `rustc-workspace-wrapper` in a
  `.cargo/config.toml` (or `.cargo/config`) between the project and its workspace root,
  since the toolchain recorded in provenance would otherwise not be what compiled the
  package.
* Packaging a pre-built artifact (`--wasm`, `--bin`) compiles nothing, so the lockfile,
  toolchain-pin, compiler-override and WIT-import rules do not apply (only `[build]
  wit_world` is checked); `provenance.json` then says `"prebuilt": true` and has no
  build recipe, and `verify --rebuild` reports that there is nothing to rebuild.
* WIT versions must be exact: `[build] wit_world` in `entangle.toml` and every
  `import` / `export` / `use` / `include` of another package's item in a `.wit` file of
  the project, of a path dependency, or named by `path:` in one of their
  `wit_bindgen::generate!` invocations (how the SDK reads `crates/entangle-wit/wit`) must
  name `@x.y.z` (`wasi:io/streams@0.2.0`; not `wasi:io/streams`, not `@0.2`; whitespace
  between the tokens does not hide a reference). Otherwise the build stops with
  `ENTANGLE-E0942`, listing each import as `file:line: reference`. WIT given inline to
  `generate!` (`inline: "…"`) is not scanned.
* The archive is compressed with zstd level 19 on one thread. `--threads N` uses N
  threads and prints a warning: the archive is then up to N independent zstd frames
  (the warning says how many) and is **not bit-stable across thread counts**, so its sha256 and detached signature differ
  from the default archive's (the contents are identical, except that `provenance.json` records the thread count). Publish the default archive
  where someone is expected to reproduce the digest. A package small enough to be one
  frame (under 64 KiB of tar) gives the default archive whatever N is, and the warning
  says so.
* Next to the archive the build writes its detached signature,
  `<name>-<version>.tar.zst.sig` (format version 2: Ed25519 by the publisher key over
  the plugin id and the archive's SHA-256; deterministic). Serving both files from one HTTPS location is all a plain
  HTTPS install needs (§13).
* Native plugins (`runtime = "native"`) follow the same rules and the same recipe (path
  remapping, `SOURCE_DATE_EPOCH`, `--locked`, the pinned toolchain) and get the same
  archive, with `plugin.bin` / `plugin.bin.sig` in place of the wasm files, a
  `provenance.json` that also records the build host triple, and a detached signature.
  Two builds on the **same kind of host** give identical bytes, and
  `plugins verify --rebuild` checks that (it fails with `host differs` elsewhere). There
  is no cross-host claim: a native executable depends on the system linker and C runtime.
* Flags from `CARGO_ENCODED_RUSTFLAGS` or `RUSTFLAGS` in the environment are kept and
  recorded; the build passes them, with the remap flags, as `CARGO_ENCODED_RUSTFLAGS`
  (so paths with spaces work), which replaces any `build.rustflags` in `.cargo/config.toml`.
* `entangle plugins verify --rebuild <package|dist-dir> [--source <dir>]` rebuilds in a
  scratch target dir, with the recorded `SOURCE_DATE_EPOCH`. It first checks the publisher
  signature against the keyring (`--keyring`, default
  `~/.entangle/keyring.toml`; an untrusted publisher is a failure), then compares source digest,
  git commit, toolchain, flags, manifest, plugin id, the other files that the build read, wasm and
  the signature bundle's hashes and `created_at`, then every other field of
  `provenance.json` and the bytes of the archive. It prints `PASS`
  (exit 0) or `FAIL: <first difference>` (non-zero). Without `--rebuild` it only checks
  the publisher signature, and that the signer is the publisher named in the plugin id and in the
  optional `[signature]` section (`ENTANGLE-E0105`), as an install does.
  With `--clone` the source is a fresh local clone of the git repository that holds
  `--source`, at the recorded commit; changes in the working directory do not matter then.
  The clone is made in `~/.entangle/.verify-clone-*` and removed afterwards. If the command
  is interrupted, the directory stays until the next run with `--clone`, which removes every
  clone whose `entangle` process has ended. It does not check whether a `cargo` that this
  process started still works there. A cargo configuration or
  toolchain file in a directory above it is refused (`ENTANGLE-E0974`), except the one in
  `$CARGO_HOME`.
  **A rebuild runs code**: the build scripts and macros of the source and of its dependencies,
  as your user. With `--clone` the package chooses the commit, and that statement is not
  signed. The commit must be on a branch or tag of the repository (or an ancestor of `HEAD`), so
  use a repository whose branches you all trust.
  The source may be at another commit than the recorded one, but its files must be those of
  the recorded commit, unless the record says `git_dirty`. A recorded commit that the
  repository does not have is a failure. Outside a repository, and in a shallow or partial clone
  without that commit, the check is not possible: a `NOT checked` note says so.
  The archive bytes are compared only if this `entangle` has the zstd version that
  the record names; otherwise a note says so.
  Packages of earlier versions (provenance schema 1) are rebuilt by the earlier rules, so
  they reproduce only with their path dependencies at the original path.
* Cross-host reproducibility (macOS 15, Ubuntu 22.04, Ubuntu 24.04) is checked only in CI:
  `.github/workflows/reproducibility.yml` (signing with the public test key
  `tests/fixtures/repro-ci-key.pem`).

### 19.2 Verifying a release

```text
entangle release key add <release-public-key-hex> --name release-2026   # release keyring
entangle release verify entanglement-v1.0.0-<target>.tar.gz          # tag read from the file name
entangle release verify download.tar.gz --tag v1.0.0               # or given explicitly
```

Needs `<artifact>.ed25519` (from `entangle release sign`) and the cosign bundle
`<artifact>.sigstore`, and verifies both; either failing fails the command. The release
keyring is `~/.entangle/release-keyring.toml`, separate from the publisher keyring
(`--release-key <hex>` trusts a single key instead). The bundle must carry a certificate,
as for plugins (§21). `cosign` must be on `PATH` (or
`--cosign <path>`); if it is missing the command fails with `ENTANGLE-E0845`. It must be
2.4.2 or newer: an older one cannot read the bundles of the releases, and the command then
reports the signature as rejected (`ENTANGLE-E0846`), as it does when cosign cannot reach
Sigstore. §21 names the versions to use.
The cosign certificate identity is pinned to **one release**: the release workflow of this
repository run on exactly `refs/tags/<tag>`, with `<tag>` from `--tag vX.Y.Z` or, when
omitted, from an `entanglement-<tag>-<target>.tar.gz` file name. If neither is available the
command refuses (`ENTANGLE-E0847`); a `--tag` that is not a `vX.Y.Z[-pre]` tag is refused
the same way, and one that contradicts a release-style file name is refused
(`ENTANGLE-E0848`). This is what stops a rollback: an older release (valid signatures and
all) renamed to a newer version was minted by the older tag's run and fails the newer
tag's identity (`ENTANGLE-E0846`). The identity is anchored and the tag's dots escaped, so
no other tag, branch, pull-request or dispatch run, workflow or repository matches.
`--certificate-identity-regexp` replaces the pinning outright (for forks with their own
release workflow; it excludes `--tag`), and `--certificate-oidc-issuer` defaults to GitHub
Actions. `.github/workflows/release.yml` signs only tag runs and leaves a draft;
`publish-release.yml` publishes it once the `.ed25519` files are there and this command accepts
every archive (`docs/release/publishing.md`). The key ceremony (2-of-3 Shamir split with
`entangle release key split|combine`) is in `docs/governance/key-ceremony.md`.

### 19.3 Governance checks

`cargo xtask bus-factor` fails when any role in `docs/maintainers/roles.toml` has fewer than
two active holders; the weekly workflow runs it and opens the P0 issue. A holder is active
when, in the last 60 days, they authored a merge commit on `HEAD`'s first-parent history that
changes a crate which `.github/CODEOWNERS` gives to the role and names them as owner. Squash
and rebase merges leave no merge commit and do not count. `bus-factor` and `commit-share`
refuse a shallow clone (`git fetch --unshallow`).

`cargo xtask rotation-note-check` fails when the newest `## YYYY-MM-DD` note in
`docs/governance/rotations.md` is older than 35 days or does not list two holders of every
role (`- <role>: @handle, @handle`); the release workflow runs it first
(`rotation_note_fresh`).

Two commands are for the monthly review and are not run by CI: `cargo xtask commit-share`
lists each crate's largest author over the last 60 days and flags more than 80 %, and
`cargo xtask maintainers-check` fails when a trust-footprint crate, `entangle-bin` or
`entangle-cli` does not name two maintainers in its `MAINTAINERS.md`.

---

## 20. Transport selection (`local`, `tailscale`, `iroh`)

Spec §6.1. A daemon can reach a peer over up to three transports at once,
and picks one **per request** (and per stream) from what it currently knows
about that peer.

### Where the candidates come from

| Transport | Running when | Candidate for a peer when |
|---|---|---|
| `local` | `"local"` in `[mesh] transports`, and at least one peer is trusted (or `"iroh"` is listed too) | its mDNS sighting advertises its key and mesh port (a daemon with `"iroh"` alone does not announce on the LAN, so it is never a `local` candidate) and it is trusted in `peers.toml`. Dialled only at addresses of the LAN or of a private range (see "What `mesh.local` accepts"). |
| `tailscale` | §10 (`[mesh.tailscale] enabled = true` and `"tailscale"` in `transports`) | the last discovery round found it on the tailnet **and** the tailnet is `active`. |
| `iroh` | `"iroh"` in `transports` | its long address is in `[scheduler] peers`, or it sent one while pairing (`address` in `peers.toml`, see "Relays" below), and it is trusted. Several entries with the same key, and the address from pairing, are several addresses of one peer; a dial tries all of them. |

Work is sent only to a peer that is trusted in `peers.toml` at that moment
(§21a). An entry of `[scheduler] peers` can therefore name a peer that is
paired later: it is used from then on, without a restart.

**Which peers are given work.** The scheduler places a task on a peer from
its worker pool. Three sources fill the pool, and the first one that knows a
peer describes it:

| Source | Hardware | Round trip until measured |
|---|---|---|
| an mDNS sighting that advertises hardware and an endpoint to dial | as advertised | 5 ms |
| the tailnet (last discovery round) | the default: one core, no memory, GPU or NPU | 20 ms |
| `[scheduler] peers`, or an address sent while pairing | the default | 50 ms |

This table holds until the peer has answered with a capability report (§11),
normally less than a second after it entered the pool. From then on its
hardware comes from the report. With the default, a peer fits tasks that state
no resources or at most one core; a task that states more
is not placed on it, and `ENTANGLE-E0404` says of it `hardware not known`. The
pool is refreshed every 3 s, so a peer stays in it although nothing about it
changes. A peer paired while the daemon runs enters at the next refresh; one
that loses its trust is not chosen from that moment on. A peer on the LAN that
trusts nobody (any more) has no open endpoint, so the LAN does not put it into
the pool. Peers in `[scheduler] peers` stay in the pool while they are switched
off: a task placed on one is retried on another worker, and fails with
`ENTANGLE-E0402` if there is none. Remove the entry of a peer that is off for
long. A peer that sent an address while pairing is treated the same, for as long
as it is trusted and relays are on.

**One endpoint for `local` and `iroh`.** Both use the same QUIC endpoint, on
the UDP port `[scheduler] bind` (default: a random port on every interface).

* With `"iroh"` in `transports` it runs all the time, because its address is
  what you copy to the other device.
* With `"local"` only (the default of `entangle init --headless`) it runs while at least one
  peer in `peers.toml` is `trusted`. A node that was never paired listens on
  no port. Pairing opens it and revoking the last peer closes it, each within
  a few seconds and without a restart. Closing it also ends the work that
  still runs on it, in both directions. A `peers.toml` that cannot be read or
  parsed does not close it (§21a). Relays are never used and the router is not
  asked for a port then, and `[scheduler] relay`, `relay_urls`, `port_mapping`
  and `peers` have no effect.

What each transport contacts:

| Transport | Contacts |
|---|---|
| `local` | nothing outside the local network: mDNS multicast, and the peers found with it |
| `tailscale` | the peers in the tailnet, and the local `tailscale` command. What Tailscale itself contacts is not changed |
| `iroh` | the addresses in `[scheduler] peers` and those that peers sent while pairing (`address` in `peers.toml`), relays (`[scheduler] relay`), and the router (`[scheduler] port_mapping`) |

**The router.** With `"iroh"` in `transports` and `[scheduler] port_mapping =
true` (the default), the daemon looks for a router that speaks UPnP, PCP or
NAT-PMP and asks it to forward a public UDP port to the endpoint. Devices on the
internet can then send packets to the endpoint; who may connect is still decided
by `peers.toml`. `entangle mesh status` shows `port_mapping: on` while the
daemon does this. Turn it off with `entangle config set scheduler.port_mapping
false` and a restart; the router may keep the forwarding for up to two hours
longer. With `port_mapping` and `relay` both `false` the endpoint contacts its
peers only. The commands `entangle pair` and `entangle compute stream` never ask the
router.

**Peer addresses.** An entry of `[scheduler] peers` is `<public key>@<host>:<port>`,
as `entangle diag mesh` prints it on the other device. The host is an IPv4
address, an IPv6 address in brackets (`[2001:db8::7]:41641`) or a host name
(`studio.example:41641`). A name is looked up each time the peer is dialled, so
the peer may change its address. Use a name with a fixed `[scheduler] bind`
port on the peer. The name decides only where the packets go: a device with
another key is refused. The names of a peer are looked up at the same time. When
one has no answer, the dial goes on after at most 1 s with the other addresses
of the peer and its relay.

**IPv4 and IPv6.** An address in `[scheduler] bind` serves its own family only:

| `bind` | The endpoint uses |
|---|---|
| not set | IPv4, and with `"iroh"` in `transports` also IPv6, on one random port and every address of the machine |
| `"0.0.0.0:41641"` | IPv4 |
| `"[::]:41641"` | IPv6 |
| `["0.0.0.0:41641", "[::]:41641"]` | both |

A list has at most one address of each family; `entangle config set
scheduler.bind '0.0.0.0:41641,[::]:41641'` writes it. With both, a machine
without IPv6 uses IPv4 and logs that once. A peer whose only address is of a
family for which the endpoint has no socket fails at once with `ENTANGLE-E0633`
and this reason. `entangle mesh status` shows the bound addresses. `entangle
compute stream` always uses both families, and so does `entangle pair` unless
`--bind` names an address.

**Relays.** Two devices behind different routers often have no address at which
one can reach the other. With `"iroh"` in `transports` and `[scheduler] relay =
true` (the default), the endpoint keeps a connection to one relay server, and
`entangle diag mesh` adds that relay to the addresses it prints:

```toml
[scheduler]
peers = ["<public key>@192.168.1.20:41641?relay=https://relay.example/"]
relay_urls = ["https://relay.example"]   # your own relay; empty: the public ones of n0
```

* A peer is reached over a relay only if its address has the `?relay=` part.
  The connection then starts over the relay and moves to a direct path if iroh
  finds one. An address without it is dialled directly only.
* The address names the relay the peer was connected to when you copied it.
  With several relays a device may choose another one later, for example after
  it moves. With one relay in `relay_urls` it cannot.
* Two devices that both use relays learn each other's address with the relay
  when they pair over the network (§28), and use it without an entry in
  `[scheduler] peers`. `peers.toml` keeps it (`address`). With an entry, the
  relay is added if the entry has none. If the peer moves to another relay
  later, pair again, or put its new address into `[scheduler] peers`.
* An address that a peer sent is used only if its relay is one that this node
  may use: one of `relay_urls`, compared as a whole URL, or without that setting
  one of the public relays of n0 that this version knows. It must name an IP
  address, not a host name. If the peer uses a relay of its own, add that relay
  to `relay_urls` here, with every other relay this node should use, or write
  the address of the peer into `[scheduler] peers`. An address in
  `[scheduler] peers` is used as it is.
* The mDNS announcement and the copy-paste channel of `entangle pair` do not
  pass the relay on: copy the address by hand.
* What the operator of a relay can see: the IP address and the public key of
  each device that is connected to it, which devices exchange data over it, and
  when and how much. The device is connected, and so visible, even while it
  relays nothing. The operator cannot read or change tasks and results: the
  connection is encrypted between the two devices. It can delay or drop them.
* By default the relays are the public servers of n0, the company behind iroh.
  Use your own with `relay_urls` ([`iroh-relay`](https://crates.io/crates/iroh-relay)),
  or none with `entangle config set scheduler.relay false`. These settings are
  for the daemon, `entangle compute stream` and `entangle pair` (§28).
* A relay needs only an outgoing HTTPS connection, so it also works on networks
  that block UDP.

The mDNS announcement carries the port and the key while the endpoint runs.
With a firewall on the machine, set a fixed port (*IPv4 and IPv6* above) and
allow that UDP port on the LAN interface.

**A transport that does not start** (the port is taken, the tailnet address
does not exist yet) does not stop the daemon. It is tried again after 2 s, then
after twice as long each time, at most 5 minutes, and is used as soon as it
runs. Until then `entangle diag mesh` shows the reason in the `skipped` line.
While no transport runs, tasks run on this node.

Every connection authenticates the peer's `PeerId` and pins it to the key
the candidate names (the QUIC handshake, or the tailnet's signed key
exchange), so a stale or spoofed address can only fail to connect, never
reach someone else.

### What `mesh.local` advertises

The daemon announces every socket the scheduler endpoint is bound to
(`[scheduler] bind`): the port, and

* for a concrete address (`bind = "192.168.1.10:0"`), that address alone, while
  an interface has it;
* for a wildcard (`0.0.0.0` or `[::]`), the addresses of all interfaces of
  that family. Each interface carries only the addresses of its
  own subnet, and the daemon follows interfaces and addresses that come and go
  (checked every 5 seconds). No default route is needed.

A record has one port. Of an endpoint with a socket for each family, the port
of the IPv4 socket is announced; a socket on another port is not, and a warning in
the log names it. If the mDNS library does not take a new record, the daemon
logs a warning and tries again after 2 s, then after twice as long each time, at
most 5 minutes.

While the endpoint does not run (`"local"` without `"iroh"`, and no trusted
peer), the daemon still announces itself, on the IPv4 interface addresses, with
nothing to dial. The pairing listener of `entangle pair` announces its bound
sockets by the same rules.

Not covered: point-to-point interfaces (most VPN tunnels) are not announced
on, so peers reachable only over such a tunnel need `mesh.tailscale` or a
`[scheduler] peers` address.

The record also carries the node's hardware, which the scheduler places work
by. On Linux the advertised memory is the host's total, or the lowest memory
limit of the daemon's cgroups if that is lower (a container limit, systemd
`MemoryMax=`); it is read once at start.

### What `mesh.local` accepts

A record is rejected, and the last good one for that peer kept, when its
instance name is not exactly its `peer_id`, its `public_key` is not the key of
that `peer_id`, or its `mesh_port` is not a port. The daemon logs one warning a
minute about rejected records, with their number.

Of the addresses in a record the daemon dials at most 16, and only

* addresses in a network of the interface the record came in on, which come
  first;
* other addresses in a private range (`10.0.0.0/8`, `172.16.0.0/12`,
  `192.168.0.0/16`, `169.254.0.0/16`, `fc00::/7`), for LANs that are joined by a
  router with an mDNS repeater;
* a loopback address that came in on the loopback interface, if the record has no
  other.

Unspecified, multicast, broadcast and IPv6 link-local addresses are never
dialled. A peer behind a repeater that has only public addresses needs an entry
in `[scheduler] peers`.

**How long a sighting lasts.** Every 5 minutes the daemon forgets what it heard
and asks the LAN again. A peer that does not answer within 20 s is removed, also
if its record claimed to be valid for longer. The daemon asks sooner, but at most
every 30 s, when a trusted peer or observer says goodbye, is announced at
entirely different addresses, or when a listed peer is announced without an
address that can be dialled.

**Unknown peers.** The daemon keeps the sightings of all peers in `peers.toml`
that are not revoked, and of at most 256 others. Further ones are left out, with
a warning in the log. A peer that was left out and is paired then is found within
about 30 s.

mDNS is not authenticated. A host on the LAN can still announce or withdraw a
record under another peer's id; the dial then fails on the key check. One such
packet hides a peer of `peers.toml` for at most about 30 s. Everything else it
claims lasts until the daemon asks the LAN again. A host that keeps sending such
packets has an effect for as long as it does.

An mDNS name belongs to one announcer. If another host answers for this node's
name when the node announces itself (a copied `~/.entangle` directory, or a host
that does so on purpose), the node withdraws its record, logs a warning and tries
again after 5 s, then after twice as long each time, at most 5 minutes. No peer
finds it over `mesh.local` until then. The attempts do not affect the record of
the other host. The name counts as taken back once the node has announced it for
3 s. `entangle pair --print-code` does the same for the device it announces; if
the other device does not find it, use the printed direct address.

### The order

1. A peer with a `[mesh.overrides]` entry: exactly the transports listed
   there, in that order. One transport forces it; nothing outside the list
   is ever tried for that peer.
2. Otherwise the order of the `[mesh] transports` list, with `[mesh]
   preferred` moved to the front if set. The questions of `entangle init`
   give a list with the cheapest first: `local`, `tailscale`, `iroh`. A list
   given with `--transport` keeps its order.

```toml
[mesh]
transports = ["local", "tailscale", "iroh"]
preferred = "tailscale"            # first for every peer without an override

[mesh.overrides]                   # keys: the peer id (`entangle mesh peers`)
"7a21c0de7a21c0de7a21c0de7a21c0de" = "iroh"                  # only iroh
"0b5e55ed0b5e55ed0b5e55ed0b5e55ed" = ["tailscale", "iroh"]   # these, in order
```

Both keys are validated when the file is loaded: an unknown transport name
is `ENTANGLE-E0434`, a bad peer id, an empty list or a repeated transport
`ENTANGLE-E0435`, and the daemon does not start. Naming a transport that is
not running is accepted (it may be enabled later) and logged at startup;
until then it simply has no candidates.

### Fallback, and what is never retried

The router tries the candidates in order. It moves on to the next one only
when **connecting** fails: dial refused or timed out, handshake or identity
failure, the peer's ACL refusing us on the tailnet, or the peer not serving
the protocol. Nothing was delivered in those cases.

A candidate with a fallback after it must connect within 5 s, or within an
even share of what is left of the request's budget when that is shorter
(e.g. a 2 s task with the 10 s overhead and three candidates: 4 s for the
first). A dial that has not connected by then — a LAN sighting left behind
when the peer moved, a spoofed one, a blackholed port — is abandoned
(nothing was sent) and the next candidate tried, so it cannot use up the
budget before the later transports get a turn. When this node learns another
address of the peer while it dials (the peer's daemon restarted on another
port, or it has a new IP address), it dials that address at once, at most three
times for one candidate, and the deadline does not start again. If the later
candidates fail too, a candidate it cut short (slow, not refused — e.g. a
relayed iroh dial) is tried once more without a deadline. The last candidate is
bound only by its transport's own timeouts and the request's budget. The
deadline covers connection setup only: a request already sent runs to its end.

A transport that failed to connect to a peer (refused, unreachable, or out
of its deadline) is then tried **after** that peer's other candidates for
30 s, so a dead route is not waited on by every request; `entangle diag
mesh` shows it at the end of the `route:` order meanwhile. It is demoted,
not dropped: it is still tried when the others fail, and the first success
over it restores its place. `--probe` attempts neither demote a transport
nor skip a demoted one.

Everything after the connection is up is final:

* an answer from the peer — success, or a refusal such as `not-authorized`
  or `plugin-not-loaded` — is the result, never resent elsewhere;
* a transport failure once the request may have reached the peer (a reset
  mid-response, a silent worker, an over-cap frame) fails the attempt with
  `ENTANGLE-E0432` / `E0433` instead of trying the peer's next transport,
  which would risk a second execution there. Whether another attempt follows
  is the task's retry policy (§11).

When no candidate exists the dispatch fails at once with `ENTANGLE-E0430`
(naming, per transport, why it had none); when every candidate failed to
connect, with `ENTANGLE-E0431` (naming each attempt). Both arrive inside
`ENTANGLE-E0402` (`compute/dispatch`) or `ENTANGLE-E0363` (streams).

`entangle compute stream` builds its router with the same code from the
same settings (§17), so a stream it opens follows these rules too. §17 says how
long a stream waits for a refusal before no other transport is tried.

The transport that carried the last successful request or stream to a peer
is recorded (in memory, per peer), logged at info when it changes
(`mesh: transport chosen for peer`), shown in `entangle diag mesh` (§14c) and
used as the `transport` label of `entangle_remote_dispatch_total` and
`entangle_remote_stream_opens_total` (§14a).

### Serving

Inbound, both transports serve the same thing — one task server and one
stream server behind `peers.toml` — so a peer may reach this node over
whichever transport it picks. The serving side's `transport` label is the
transport that carried the frame (`iroh` covers LAN dialling).

**What a connection to the iroh endpoint can hold.** A peer that is not in
`peers.toml`, or is revoked there, is closed right after the QUIC handshake, and
it takes none of the places for open connections. Until that decision the
endpoint holds at most 64 KiB of what the peer sent, and none of it is given to
the program. The daemon asks again for each request before it reads it, and
every 3 s while a connection is idle or a request is arriving: a peer that is
revoked or removed loses its open connections then. An observer may stay
connected, but a task or stream it submits is refused before it is read. The
numbers are fixed:

| Limit | Value | Past it |
|---|---|---|
| Open connections, for tasks and for streams separately | 256 in total, 16 per peer | the connection is closed as "busy"; the caller reports `ENTANGLE-E0320` and may use another transport |
| Handshakes in progress from sources that proved that they receive packets at their address | 64 in total, 8 per source (one IPv4 address, one IPv6 /64, or one key behind a relay) | the packet is refused |
| Handshakes in progress without this proof | 32 in total, 1 per source | the source is asked for the proof (a QUIC retry), which a peer gives by itself; the packet takes no place |
| Handshake | 10 s | dropped |
| Open streams on one connection | 4 | the peer waits before it opens another one |
| Data that a peer sent and nobody has read yet | 1.25 MB per stream, 5 MB per connection, also on connections that this node opened | the peer waits before it sends more |
| First request on a connection, and the header of every request | 10 s | the connection is closed |
| Body of a request | 10 s plus its size at 64 KiB/s | the connection is closed |
| Sending an answer | 30 s plus its size at 64 KiB/s | the answer is given up |
| Pause between requests on a connection (for streams: with no stream open) | 300 s | the connection is closed |

This node keeps under the peer's limits itself: over iroh it opens at most 12
connections for tasks, 2 for control frames and 12 for streams to one peer.
A further task waits for one of them until its own deadline (§11), a stream
for up to 30 s.

Not covered: a host that completes handshakes from many addresses can keep
the handshake places busy, which delays new connections of paired peers but
not the open ones. Limit who can reach the UDP port with a firewall if that
matters to you.

During a rolling upgrade, a node from before protocol selection that probes
the tailnet path (`entangle diag mesh --probe` sends a plain ping) gets a
fixed answer and still reports the path reachable; nothing it sends reaches
the task or stream server.

### Troubleshooting

| Symptom | Likely cause and fix |
|---|---|
| `ENTANGLE-E0430 ... tailscale: tailnet stopped (NeedsLogin)` | The tailnet is down and the peer is known only there. `tailscale up`, or give it a `[scheduler] peers` address. |
| `... tailscale: not a tailnet discovery candidate` | The peer is not online in the tailnet, does not run `entangled` with `mesh.tailscale`, or uses another `[mesh.tailscale] port`. Discovery runs every 60 s and when a node comes online; `entangle diag mesh` shows the candidate count. |
| `... local: no mDNS sighting with a dialable address` | The peer is not on the LAN, mDNS is blocked, or it trusts no peer yet and so does not listen (pairing must be complete on both devices). |
| `... local: not listening: ENTANGLE-E0107 ...` | `peers.toml` cannot be read or parsed (§21a). Fix the place that the message names. |
| `... local: not listening: no peer is trusted yet` | This node was not paired, or its last peer was revoked. Run `entangle pair`. |
| `... the endpoint failed to start: ...` | The reason is in the text, usually a `[scheduler] bind` port that another program uses. The daemon goes on trying. |
| `... iroh: ...` times out and the peer is behind another router | Its address needs a relay: copy it again from `entangle diag mesh` on the peer, with the `?relay=` part. |
| `... iroh: ... its address ... is IPv6, and this endpoint has no IPv6 socket ...` | `[scheduler] bind` names only an IPv4 address, or this machine has no IPv6. See *IPv4 and IPv6* above. |
| `... iroh: not in the address book ([scheduler] peers or pairing)` | Add the long address of the peer under `[scheduler] peers` (it must also be trusted). If both devices use relays, pairing again also stores the address. |
| `ENTANGLE-E0431 ... tailscale: ... rejected us (we are not in its allowlist)` | The peer runs `entangle-on-top` and has not trusted this node: pair the two (`entangle pair`) or `entangle mesh trust` this node on the peer. |
| `... does not serve entangle/scheduler/1 over mesh.tailscale` | The peer's tailnet listener predates this release (it answered without protocol selection). Upgrade it; until then the router falls back to the next transport. |
| Traffic uses a slower transport than expected | Check the `route:` line in `entangle diag mesh` (order, skips, last used) and `[mesh] preferred` / `[mesh.overrides]`. A connect failure on the first candidate (e.g. a stale tailnet address) silently falls back; `RUST_LOG=entangle_scheduler=debug` logs each failed attempt. |
| `ENTANGLE-E0320 ... it does not trust this node` | The peer was reached and closed the connection because this node is not in its `peers.toml` (or is revoked there). Pair the two (`entangle pair`). |
| `ENTANGLE-E0320 ... it is at its connection limit` | The peer already has 16 connections from this node, or 256 in all. Work in progress frees them. |
| `ENTANGLE-E0432` | The connection broke after the request was sent, or the worker went silent (`E0328`, `E0329` in the message). A one-shot task was retried as far as its retry policy allows (§11); it may have run on the peer. |
| `ENTANGLE-E0332` | This node already had 12 tasks open to that peer until the task's own deadline (§11). Nothing is wrong with the peer. Send fewer tasks at a time, give them a longer timeout, or pair more workers. |

---

## 21. Capability tokens for remote work (`mesh.peer`)

Being on the peer allowlist is not enough to make this node run anything
(spec §6.1.1): every remote task frame and every stream `Open` must also carry
a biscuit capability token (spec §6.6). Control frames (cancel, heartbeat)
carry none, since they never execute anything.

**Pairing mints them.** `entangle pair` (spec §6.3 step 4) exchanges a
`mesh.peer` token each way after both sides confirm (on the copy-paste channel
see §28): the peer holds a token
rooted at *this* node's identity key naming it as holder, and this node holds
one rooted at the peer's key. Both are stored in `~/.entangle/peers.toml`
(the token this node presents, and the revocation ids of the token it
issued). Per request the submitter attenuates its token: expiry at most 60 s
ahead, a fresh nonce, and a binding to everything in the request that the
worker acts on: the plugin, the component, the input, the policy, the
resources, the limits and the deadline. The worker checks
root, holder, `mesh.peer` grant, expiry, binding, nonce (replays are refused),
and the revocation set, and counts the outcome in
`entangle_remote_capability_checks_total{path,outcome}` (§14a; `path` is
`task` or `stream`, `outcome` a fixed set of labels, including
`tokenless_accepted` while the gate is off).

**GPU work.** A task or stream that asks for a GPU needs a token with the
restriction `compute.gpu-job`; without it the worker refuses the request
(`ENTANGLE-E0462`). The submitter adds the restriction to its `mesh.peer` token
by itself. It narrows the token and grants nothing: every trusted peer can ask
for GPU work. A token that already has it works for GPU requests and for
nothing else.

The log gets one warning for each peer and reason at the first refusal, and
then at most one a minute, whose `refusals` says how many it stands for. The
same holds for requests of a peer that may not run work here (§21a), task or
stream. Refusals after the last line of a peer are in the log only once this
peer is refused again. When more than 1024 pairs of peer and reason are refused
within a minute, the others get no line of their own, but one common line a
minute that says how many they are. Peers that may not run work here (unknown
ones, observers and revoked ones) are followed apart from those that may, so
they never take the lines of the latter.
The counters have every refusal at once: `entangle_remote_serve_total` those of
tasks and `entangle_remote_stream_refusals_total` those of streams, whatever
the reason, and `entangle_remote_capability_checks_total` those for the token.

**When the token is attenuated, and late arrival.** The submitter
attenuates its token per attempt, once that attempt's transport has
connected and immediately before the frame is written (a stream: once the
stream is open, in its `Open`). Time spent dialling — including falling
back from `local` to `tailscale` to `iroh`, and a second try of a candidate
the connect deadline cut short — never counts against the 60 s, and every
attempt carries a fresh nonce, so the worker's replay cache sees a resend
as a new request. A request whose frame was sent is still never retried on
another transport.

The worker sees the token only once the whole frame has arrived, so a large
frame on a slow link earns a late-arrival grace, measured on the bytes the
transport actually received (never a size the frame declares):

```text
grace = received frame bytes / 262144     (seconds; integer division, at most 600)
```

A frame under 256 KiB earns none; a 16 MiB input (the largest a task frame
carries) earns 64 s, which covers its delivery on any link of 2 Mbit/s or
faster. The per-request expiry counts as passed (`ENTANGLE-E0412`) only
once `now >= expires + grace`. The grace extends only that expiry — the
one in the block the submitter appended for this frame, next to its nonce.
An expiry on the pairing grant itself or on any other attenuation of it
stays strict, so a large frame never keeps a lapsed grant alive. How far
ahead a token may expire is unchanged (60 s + 30 s clock skew, else
`ENTANGLE-E0455`). The replay cache remembers each nonce until the token
stops being accepted (at most its per-request expiry plus that grace) plus
30 s, so a replay inside the grace window is still refused
(`ENTANGLE-E0458`). It holds at most 65 536 nonces, 16 384 per peer — a
nonce stays at most 120 s for a frame under 256 KiB, 184 s for a 16 MiB
one — and when full it refuses new
requests (`ENTANGLE-E0459`, retry shortly) rather than accepting them
unchecked. A refusal is logged with the frame's size and the grace it
earned.

The column `ISSUED` of `entangle peers list` shows whether the token that this
node issued to a peer is valid (`yes`) or `revoked`; `no` means that it issued
none. It shows `unknown` (`"issued_token_revoked": null` with `--json`) and a
warning when `revoked-tokens.toml` cannot be read; every remote request is
refused then (§21a).

**Upgrading.** A peer paired before this release has no token, and a
worker that requires tokens refuses its requests with `ENTANGLE-E0450`.
Re-run `entangle pair` with each such peer; `entangle peers list` shows which
peers hold no token. While you migrate, a worker can accept tokenless
requests from allowlisted peers:

```toml
[trust]
require_capability_tokens = false   # default: true. Allowlist-only; the daemon warns at startup
```

Set it back to `true` once every peer is re-paired.

**Requiring cosign signatures on plugins.** `[trust]` also holds an optional
second signature check for plugins (spec §3.6). It is off by default.

```toml
[trust]
require_cosign = true
cosign_identity = 'https://github\.com/alice/.*/release\.yml@refs/tags/v.*'
cosign_issuer = 'https://token\.actions\.githubusercontent\.com'
# cosign_program = "/usr/local/bin/cosign"   # default: `cosign` in the PATH
```

- Every plugin then needs a cosign signature in addition to its Ed25519
  publisher signature, which is required in every case.
- `plugins install`, `plugins verify`, every load (also the reload of plugins
  at daemon start) and metric packages apply the check. Plugins that are
  already loaded keep running until they are unloaded or the daemon restarts.
- Both patterns must match the whole value. Set them before `require_cosign`:
  `entangle config set` and the daemon refuse a file that requires cosign
  without them (`ENTANGLE-E0233`).
- A missing program (`ENTANGLE-E0230`), a missing signature (`E0231`) and a
  signature that is refused or by another identity (`E0232`) refuse the plugin.
- The bundle must be one that `cosign sign-blob --bundle` writes for a keyless
  signature, with a certificate: identity and issuer are read from it. A bundle
  with a public key, or with other fields, is refused (`E0232`) before cosign
  runs. Use a cosign 2 release from 2.6.5 on or a cosign 3 release from 3.1.3 on.
- An `.entanglepack` is installed only if every package in it passes.
- The CLI reads the settings at each command, the daemon when it starts. The
  daemon looks `cosign` up in its own `PATH`; a service often has a short one,
  so give the absolute path there. In `PATH`, directories that are not absolute
  are skipped, and a `cosign` is refused (`E0230`) when every user of the
  machine can write to it, to its directory, to the directory of a link that
  leads to it, or to a directory above one of these. A sticky directory above,
  such as `/tmp`, is accepted if what it holds on the way belongs to you or to
  root. Write access of a group is not checked, and an absolute path is not
  checked at all.
- cosign may need the network for the Sigstore trust root. A machine without
  one must have it cached, or every plugin is refused.
- One check may take 60 s. While the daemon starts it may take 10 s, and the
  first one that cannot be made (`E0230`) ends the checks of all recorded
  plugins, so that the RPC socket appears soon. The daemon tries those plugins
  again after 30 s, then at growing intervals of at most 10 minutes, until
  they are loaded or refused for another reason. A daemon that stops ends a
  running check.
- `[plugins] disabled` is read again when a check has ended. A plugin that was
  disabled in the meantime is not loaded (`E0759`), whether the operator or a
  later try of the daemon asked for it.
- `plugins install <NAME>` and `quickstart` build on this machine, without a
  cosign signature. They are refused (`E0231`) before anything is built or
  written, so an installed plugin stays as it is. Build the plugin with
  `entangle plugins build --cosign` and install the package that it writes.

**Revoking.** `entangle peers remove <peer-id>` (and `mesh untrust` /
`mesh revoke`) adds the revocation ids of the token this node issued to
`~/.entangle/revoked-tokens.toml` (mode 0600). Revocation is local; it is not
gossiped to other nodes. A later `entangle mesh trust` of the same peer puts it
back on the allowlist but does not revive the old token; re-pair to issue a
new one. New requests of the peer are refused at once. A task it submitted
before is not stopped, over either transport: it runs to its end, at most to
its own timeout (5 minutes at most), and the answer is sent to the peer. Over
iroh a large answer on a slow link can be cut off, and losing the last trusted
peer can end the task (§21a). To stop it earlier, restart the daemon. If the file exists but cannot be read, every
token is refused (`ENTANGLE-E0463`) until you fix it. `entangle backup` / `restore` carry the
file.

**Downgrades.** An older `entangle` binary reads `peers.toml` but drops the
token fields of every record whenever it rewrites the file (any
`mesh trust|untrust|revoke`). After running an old binary, re-pair the
affected peers; the tokens this node issued can no longer be revoked from
that file.

---

## 21a. Trust levels, and changes while the daemon runs

`peers.toml` gives every peer one of three trust levels:

| Level | May connect and be queried | May submit work here, and is given work |
|---|---|---|
| `trusted` | yes | yes |
| `observer` | yes | no (`not-authorized`; `ENTANGLE-E0108` in the CLI) |
| `revoked` | no | no |

A plugin that holds `host.docker-socket` never runs for a peer, whatever its
level: the task is refused with `not-authorized` and a warning in the log. Such
a plugin controls this host, and only callers on this node may use it. There is
no setting that changes this.

Pairing and `entangle mesh trust` write `trusted`; `entangle mesh revoke`
writes `revoked`. No command writes `observer` yet: set `trust = "observer"`
in the file.

The daemon follows the file. It checks on every request, and on every
placement decision, whether `peers.toml` changed and reads it again if so.
Pairing, `mesh trust`, `mesh revoke`, `peers remove` and a direct edit thus
take effect on the next request, without a restart. A task that is already
running when its submitter loses its trust runs to its end. Over iroh the
connection is closed about 3 s after that, so a large result on a slow link can
be cut off. A running stream ends within seconds (`ENTANGLE-E0372`, §17).
Exception: with `"local"` as the only entry of
`[mesh] transports` that uses the iroh endpoint, losing the **last** trusted
peer closes the endpoint and ends everything that runs on it (§20).
`revoked-tokens.toml` is followed in the same way.

An entry whose `public_key_hex` does not belong to its `peer_id` is damaged. It
admits nobody: the peers that its id and its key name are refused like revoked
ones, unless they have a correct entry of their own. The entry stays in the
file, also when a command changes another one, and the CLI and the daemon warn
about it, until you correct it, pair the peer again, or remove it with
`entangle peers remove <peer-id>`.

A missing `peers.toml` means that no peer is paired. A file that exists but
cannot be read or parsed denies **every** peer until it is fixed, and so does
a symbolic link to a file that is not there (for example on a volume that is
not mounted): the daemon keeps running and serves local work. Tasks of peers
that are already running go on, their streams end within seconds, and an iroh
endpoint that is open stays open, but no peer gets a new connection or a new
request through. The daemon logs
`ENTANGLE-E0107` once per change of the file, and `entangle doctor` (`peers`,
`revoked-tokens`) and `entangle diag mesh` show the reason: the line and column
and what is wrong there, not the text of the line, which may be a capability
token. A daemon that is started with such a file does not start.

---

## 22. Fault isolation and restarts

A bug in the daemon's own code must not leave a half-working daemon behind
(spec §2.1). `entangled` therefore turns every **core fault** into a clean
process exit with a distinct status, and lets the service manager restart it:

| Exit status | Meaning |
|---|---|
| `0` | Clean stop (SIGTERM / SIGINT). Not restarted by `Restart=on-failure` or the launchd plist. |
| `1` | Startup error: another daemon owns the socket or the state directory (`ENTANGLE-E0868`, §3), the socket path is not a socket (`ENTANGLE-E0870`), bad `config.toml`, unreadable keyring or identity, an unusable `revoked-publishers.toml` (`ENTANGLE-E0950`, §13), the multi-node peer check (§5), an unusable `[metrics]` section. Restarted, and fails again until fixed. |
| `70` | **Core fault** (`EX_SOFTWARE`): a panic outside a contained plugin call, or a supervised core task that ended while the daemon was running. Restarted. |

Before exiting with 70 the daemon writes **one** structured error line at
target `entangle::telemetry` with `code = "ENTANGLE-E0787"`, `exit_code`,
and either the panic's `location`, `thread` and message (`panic`), or the
`task` that ended:

```json
{"level":"ERROR","target":"entangle::telemetry","fields":{"code":"ENTANGLE-E0787","contained":false,"exit_code":70,"location":"crates/entangle-bin/src/maintenance.rs:113:9","thread":"tokio-rt-worker","panic":"...","message":"ENTANGLE-E0787: panic in core code; exiting so the service manager restarts the daemon"}}
```

**Which paths exit and which contain.**

| Where the panic happens | Outcome |
|---|---|
| RPC server (accept loop, request handling), maintenance loop, scheduler task and stream servers (`mesh.iroh`, `mesh.tailscale`), mDNS discovery, metrics endpoint, plugin load / unload / reload, any other daemon thread | Exit 70 (`ENTANGLE-E0787`). |
| Capability broker: granting or releasing a capability (`Broker::grant`, `grant_by_key`, `release`), even when reached from a plugin's `capability.fetch` inside a plugin call | Exit 70. These are critical sections: unwinding halfway could leave the grant table inconsistent, so they are never contained. |
| Host code reached from inside one plugin call — a wasm one-shot `run` or `start-stream` (instantiation, guest code, the host imports it calls on the polling thread), or a native plugin's supervised invocation — started through `Kernel::invoke` / `invoke_stream` (`plugins/invoke`, `compute/dispatch`, `compute stream`, work served to mesh peers) | **Contained**: logged once at `entangle::telemetry` with `code = "ENTANGLE-E0788"`, `contained = true`; that call fails with `ENTANGLE-E0788`; its store and instance are discarded; the plugin stays loaded; the daemon keeps serving. |
| Host work a plugin call hands to another thread (WASI filesystem operations run on tokio's blocking pool) or spawns as its own task | Exit 70: the containment marker is per thread and per poll. |
| Compiling an installed package while idle (§34) | **Contained** (`ENTANGLE-E0788`): the package is not precompiled (`ENTANGLE-E0926`). |
| Metric components run by the submitter's verifier (`SemanticEquivalent`) | Exit 70 (not a `Kernel::invoke` call). |
| Wasm traps, timeouts, resource-limit hits, a plugin returning an error | Not panics: the call returns its error as before. |

**Supervised core tasks.** The RPC server, the maintenance loop, the
`mesh.iroh` task and stream servers and the background loops run under a
supervisor: if one returns while the daemon is running (for example, the RPC
server cannot accept connections any more), the daemon logs `ENTANGLE-E0787`
with the task's name and exits 70. The background
loops are the worker feed (`worker-feed`), the questions for capability reports
(`worker-reports`), the round-trip probes (`rtt-prober`), the saving of
reputations (`reputation-saver`), the keeping of the times at which peers last
answered (`last-seen`), the mDNS browser and announcement
(`mdns-browser`, `mesh-announcer`), the metrics endpoint (`metrics-server`) and
the listener, discovery and liveness loops of the tailnet (`mesh-tailscale`). A
transport that does not start, a tailnet that goes down and an endpoint that
closes because no peer is trusted any more end none of them. The task that
publishes the tailnet state as a metric is not supervised.

**The tradeoff (spec §2.1).** A core fault restarts the whole daemon: calls
and streams in flight on this node are lost (their callers see the
connection close and may retry), mesh peers see this node disappear and
re-appear, and plugins come back as described in §23. State on disk —
identity, keyring, peers, plugin data, the AOT cache — is untouched. The
daemon is one process by design; this is the price of that simplicity.

**Fault injection (debug builds only).** Tests arm named fault points with
`ENTANGLE_FAULT_INJECT=<point>[,<point>…]`: `maintenance` (panic in the
maintenance loop), `<task>-return` for each background loop above, `maintenance-return` (it returns early), `mesh-task-server` and
`mesh-stream-server` (panic in that `mesh.iroh` server), the same two with `-return` (it returns early), `rpc` (panic
handling a request), `broker` (panic in `grant_by_key`), `host-call` (panic in
the `host-info` import), `precompile` (panic in a precompilation, which is
contained), `precompile-stall` (it takes ten minutes). The hook exists only when `debug_assertions` are on;
in a release build the variable has no effect.

---

## 23. Plugins after a restart (the plugin-state file)

A restarted daemon — after an upgrade, a reboot, or a core-fault exit (§22) —
loads the plugins that were loaded before it stopped (spec §2.1). The daemon
records them in `~/.entangle/plugins.state.toml` (mode `0600`, replaced
atomically) after every `plugins load` (including hot reloads, §25),
`plugins unload`, `perms revoke` and tier-ceiling change:

```toml
format = 1

[[plugin]]
id = "aabbccddeeff00112233445566778899/fetcher@0.3.1"
dir = "/home/op/plugins/fetcher" # the package's real absolute path (a relative
                                # `plugins load` directory is resolved by the CLI)
artifact_digest = "5f0c…"      # BLAKE3 of the verified plugin.wasm / plugin.bin
manifest_digest = "a91e…"      # BLAKE3 of the verified entangle.toml
tier = 3
granted = ["storage.local"]
denied = ["net.wan"]            # by [security] deny_capabilities
revoked = []                    # by `entangle perms revoke`
```

At startup, before the RPC socket opens, each entry is loaded again **through
the normal load path**: signature and keyring, the tier ceiling, `[plugins]
disabled`, the runtime-kind check and the capability policy all run as for
`entangle plugins load`. Then:

- **A package that changed** while the daemon was down (another id, artifact
  or manifest in that directory than the digests recorded) is refused before
  anything of it is loaded — nothing registered, granted, compiled or
  migrated, and no other version of a plugin restored earlier is replaced —
  and not restored: those bytes were never loaded by the operator. Load it
  explicitly with `entangle plugins load <dir>`.
- **Revocations** recorded in `revoked` are applied again as soon as the
  plugin's grants exist, before it can be called (a native plugin's sandbox
  is derived without them, so it restores usable).
- **An entry that cannot be restored** — its signature no longer verifies, its
  publisher left the keyring, it is above the ceiling, `[plugins] disabled`
  names it, its directory is gone — is skipped with one structured warning at
  target `entangle::telemetry` with `code = "ENTANGLE-E0784"`, the plugin id,
  the directory and the reason, and counted in
  `entangle_plugin_restores_total{outcome="failed"|"disabled"}`
  (`"restored"` for the others). It **stays in the file** with `failed =
  "<reason>"`, so it is visible and is retried at every start (fix the
  keyring, `entangle plugins enable` it, …). One whose cosign signature could
  not be checked is retried sooner (§21). `entangle plugins unload <id>`
  removes such an entry; loading the plugin again replaces it.

A plugin disabled with `entangle plugins disable` while the daemon is stopped
is therefore not reloaded, and comes back at the first start after it is
enabled again. An unreadable state file restores nothing (`ENTANGLE-E0784`)
and is rewritten on the next change. In-flight calls and streams are not
part of the state: they are lost with the old process (§22).

---

## 24. AOT compilation cache

Compiling a wasm component with Cranelift is the slow part of loading a
plugin. The daemon keeps each compiled component in `~/.entangle/aot`
(`[runtime] aot_cache = true`, the default), so loading the same package
again — after an unload, a hot reload back, or a daemon restart — skips
compilation.

**Key.** An entry is keyed by BLAKE3 of the component bytes, the Wasmtime
version, Wasmtime's engine compatibility hash (target triple, compiler flags,
tunables, enabled wasm features — everything about the engine configuration
that affects code generation) and the host architecture/OS. A new daemon
build with another Wasmtime version or engine configuration simply misses and
recompiles; GC removes the old entries later.

**Trust.** Loading a compiled artifact skips Wasmtime's validation, so the
daemon only loads entries it wrote itself:

- the directory must be owned by the daemon's user with mode `0700`, and the
  per-node key `cache.key` (32 random bytes) must be a `0600` regular file;
  otherwise the cache is not used at all and the daemon logs
  `ENTANGLE-E0786` and compiles everything (fix with `chmod 700
  ~/.entangle/aot && chmod 600 ~/.entangle/aot/cache.key`, or delete the
  directory);
- every entry has a sidecar `<key>.meta` with a keyed BLAKE3 MAC over its
  header and the artifact bytes under `cache.key`; the artifact is read into
  memory, checked, and only then handed to Wasmtime;
- an entry that is a symbolic link, has group/other bits or another owner, a
  malformed sidecar, another Wasmtime version, a MAC that does not verify, or
  that Wasmtime refuses is **deleted**, logged (`ENTANGLE-E0785`, with the
  reason), counted in `entangle_aot_cache_rejections_total{reason}` and the
  component compiled as if there were no cache. A bad entry never fails a
  load.

**GC.** The maintenance loop (at startup and every hour) removes entries not
used for `aot_cache_max_unused_days` (default 30; a hit refreshes an entry's
last use), then entries until the cache is under `aot_cache_max_mb` (default
512 MiB), and partial writes older than an hour. Over the size limit, entries
that were precompiled (§34) and never loaded go first, then the least recently
used ones. A precompiled entry that is never loaded is removed 30 days
(`aot_cache_max_unused_days`) after it was compiled.
Deleting `~/.entangle/aot` while the daemon is stopped is always safe; the
next start creates a new key and cache.

Metrics: `entangle_aot_cache_hits_total`, `..._misses_total`,
`..._rejections_total{reason}`, `..._evictions_total{reason}`,
`entangle_aot_cache_bytes` (§14a).

---

## 25. Plugin lifecycle: lazy activation, idle teardown, hot reload

### Naming a loaded plugin

The exact form is `<publisher>/<name>@<version>`. `plugins invoke`, `plugins
unload`, `compute dispatch`, `perms list` and `perms revoke` also take
`<publisher>/<name>`, `<name>@<version>` or `<name>` when exactly one loaded
plugin matches; with
none they fail with `ENTANGLE-E0762`, with several (one name from several
publishers) with `ENTANGLE-E0763` and the list. The match is made against the
daemon's loaded plugins. `compute stream` needs the exact form.

`plugins invoke` prints the output as it is, with a newline added when it does
not end in one. Output that is not UTF-8 is printed in base64, with a note on
stderr. `--raw` and `--output-file` give the exact bytes.

### `[lifecycle]` in `entangle.toml`

```toml
[lifecycle]
activation = "lazy"        # "eager" (default) | "lazy"
idle-timeout-secs = 300    # optional, 1..=604800
```

A loaded wasm plugin keeps an **instance** resident between calls: its
compiled component, pre-instantiated against the host's imports, with its
capability grants attached. (Every call and stream still runs in a fresh
Wasmtime store created from it, so no guest memory survives between calls
either way.)

- **`eager`** (the default, and how every plugin behaved before this table
  existed): the instance is created when the plugin loads.
- **`lazy`**: loading verifies everything — signature, ceiling, runtime kind,
  grants — and compiles the component once (which also fills the AOT cache,
  §24), but keeps no instance; the first call or stream creates it.
- **`idle-timeout-secs`**: when no call or stream has used the plugin for
  this long, its instance is dropped (the plugin stays loaded and listed);
  the next call creates it again, from the verified bytes kept in memory and
  normally from the AOT cache. A call or stream in progress keeps the plugin
  active: a long stream is never torn down under its plugin.

Native (tier 4–5) plugins start a fresh sandboxed process per call and have
no resident instance; a native manifest asking for `lazy` or an idle timeout
is refused (`ENTANGLE-E0780`), as is a timeout of 0 or above 7 days.

Lifecycle events (the kernel's bus, topic `runtime.plugin.lifecycle`):
`Loaded` when the plugin loads; `Instantiated` when an instance is created on
demand (first call of a lazy plugin, first call after a teardown), before that
call's `Activated`; `Activated` / `Idled` around every call and stream;
`TornDown` when an idle instance is dropped; `Migrated` and `Unloaded` around
a hot reload (below). Teardowns are counted in
`entangle_plugin_idle_teardowns_total{plugin}`.

### Hot reload

Loading a **new version** of a loaded plugin (same publisher and name, another
version) replaces it without stopping it:

```bash
entangle plugins load ./fetcher-0.4.0                      # same or fewer capabilities
entangle plugins load ./fetcher-0.4.0 --accept-new-capabilities
entangle plugins load ./fetcher-0.3.0 --allow-downgrade
```

1. The new version is verified completely while the old one keeps serving.
2. **Consent.** If it declares any capability the loaded version does not
   (with exactly the same parameters — widening `hosts` or `ro` → `rw`
   counts), or has a higher effective tier, the reload is refused with
   `ENTANGLE-E0781` and the diff, unless `--accept-new-capabilities` is given
   (spec §4.4.1 case B: every upgrade re-asks):

   ```
   ENTANGLE-E0781: reloading …/fetcher@0.3.1 as …/fetcher@0.4.0 needs consent: the new
   version declares more than the loaded one; re-run with --accept-new-capabilities to accept:
     + net.wan (hosts=api.example.com:443)
     - storage.share.photos (mode=ro)
     tier 2 -> 3
   ```

   Dropping capabilities or lowering the tier needs no flag. A **lower
   version** is refused with `ENTANGLE-E0782` unless `--allow-downgrade`.
3. **`migrate`.** If the new component exports the optional `migrate` hook
   (WIT world `migrate-hook`; `migratable-plugin` / `migratable-stream-plugin`
   are the plugin worlds with it), the daemon calls
   `migrate("<old version>")` in a fresh instance of the **new** version, with
   its grants (so it can convert its `/data` — both versions share the
   plugin's storage directory), bounded to 30 s. `err`, a trap or a timeout
   refuses the reload with `ENTANGLE-E0783`; the old version keeps running
   and nothing of the new one remains except what the hook already wrote
   before failing (a hook should leave the data usable by the old version
   when it fails). Without the hook the reload is a plain
   drain-and-swap.
4. **Swap.** In one step the new version takes over: every new call and
   stream — including ones addressed to the old version's id, so existing
   clients keep working — runs on the new version (`plugins list` shows only
   the new id). Calls and streams already running on the old version finish
   there.
5. **Drain.** The old version is unloaded once its last call or stream has
   ended. Unlike `plugins unload`, a reload sets no drain time: each call is
   bounded only by its own timeout, unless a tier ceiling below the old
   version, or an unload of the plugin or of the old id, stops it (§16). Then its
   grants are released and `Unloaded` is published for it. The
   `plugins load` reply does not wait for this.

Loads and unloads of the same plugin are serialised: a second
`plugins load` waits for the first to swap (or fail) and is then checked
against, and migrates from, the version the first installed (a lower one is
then refused as a downgrade, before its hook). A tier-ceiling lowering waits
up to 10 s for reloads under way. Every refusal therefore comes before the `migrate`
hook: a hook runs only for a version that then goes live, and `Migrated` is
published after the swap. `ENTANGLE-E0789` remains as a last line of defence
(retry it). The old version keeps serving while the hook runs, and its calls
and streams already running finish during the drain, writing in its own
format: a `migrate` hook must be idempotent and tolerate data the old
version writes meanwhile.

Loading the version that is already loaded is refused as before
(`plugin already loaded`); unload it first or bump the version. Loading a
version that was just replaced or unloaded (a rollback with
`--allow-downgrade`) while its calls or streams are still running waits up to
2 s for them, then is refused with `ENTANGLE-E0790` (`<id> is still
draining`): retry once they have ended. Unloading the
current version also ends the forwarding of the old ids. A capability revoked
on the old version is not carried over to the new one. Reloads are counted in
`entangle_plugin_reloads_total{outcome="swapped"|"refused"|"migrate_failed"}`
and recorded in the plugin-state file (§23). `entangle plugins install`
upgrades go through the same checks; when one is refused for consent, load
the installed directory with `--accept-new-capabilities`.

---

## 26. Changing settings: `entangle config set|get|unset`

```bash
entangle config get                                  # every key, its value, [*] = set in the file
entangle config get mesh.tailscale.port              # one value (strings bare, the rest as TOML)
entangle config set mesh.tailscale.enabled true      # both [mesh.tailscale] enabled and transports
entangle config set mesh.iroh.enabled true           # adds "iroh" to [mesh] transports
entangle config set mesh.local.enabled false         # removes "local"
entangle config set node.label alice-laptop
entangle config set mesh.transports local,iroh       # or a TOML array: '["local","iroh"]'
entangle config set mesh.overrides.<peer-id> tailscale,iroh
entangle config unset mesh.preferred                 # back to the default
```

Keys are dotted paths onto the schema of §2 (`mesh.tailscale.acl-mode` is
`[mesh.tailscale] acl-mode`). The spec's transport switches
`mesh.local.enabled`, `mesh.iroh.enabled` and `mesh.tailscale.enabled` are
keys too, although they are not tables in the file: the first two add or
remove the transport in `[mesh] transports`; the third also sets
`[mesh.tailscale] enabled`, since the daemon runs the transport only with
both.

Before anything is written, `config set` checks:

1. the key exists (`ENTANGLE-E0880` lists the keys of that section);
2. the value has the key's type: booleans are `true`/`false`, integers are
   range-checked (`mesh.tailscale.port` 0–65535, `security.max_tier_allowed`
   1–5), transports must be `local`, `iroh` or `tailscale` (`ENTANGLE-E0881`);
3. the whole edited file, exactly as the daemon loads it: its parser (every
   `deny_unknown_fields` section and field validator) and its start-up checks
   (`[telemetry.otlp]`, `[logs]`, an enabled `[metrics]` address, the `[native]`
   limits, an enabled `[runtime.inference]`, `[mesh] preferred` / `[mesh.overrides]`,
   `[scheduler] bind` and `peers`, `[mesh.tailscale]`), plus the multi-node rule: `[mesh]
   multi_node = true` needs a paired peer (`ENTANGLE-E0882`, naming
   `ENTANGLE-E0050`).

The write is atomic and format-preserving: comments, key order and every
other key stay as they were, and the file keeps its mode. Every command that
changes `config.toml` holds the lock `~/.entangle/config.toml.lock` from
reading the file to writing it, so changes made at the same time are all kept.
Your editor does not take this lock: do not run such a command while you have
unsaved changes in the file. `wrappers.install`
and `plugins.disabled` are refused: `entangle wrapper enable|disable` and
`entangle plugins disable|enable` keep the rest of their state in step.

**When a change takes effect.** `security.max_tier_allowed` applies to a
running daemon with `entangle config reload` (lowering it over loaded plugins
follows §16; `entangle security set-max-tier` does both steps). `node.label`
is used by `entangle pair` at once and by the daemon (mDNS name, `diag mesh`)
when it restarts. The same holds for `runtime.aot_cache`, the `native.*` limits
and the cosign keys of `[trust]`: `entangle` commands use them at once, the
daemon when it restarts. The `agent.*` keys are read by the next `entangle agent
run`. Every other key takes effect when the daemon restarts. `entangle config
get` shows this per key (`[reload]`, `[restart]`, `[now (cli) / restart
(daemon)]`, `[next agent run]`).

After a transport is enabled on a node with no paired device, `config set`
prints the pairing commands (§28).

---

## 27. First run: `entangle init`

`entangle init` sets up `~/.entangle`: the Ed25519 identity, `config.toml`,
an empty `peers.toml` and `keyring.toml` (spec §9.2). With all four present it
changes nothing. Run it before the first start of the daemon: when a daemon is
running and `init` changes `config.toml`, it says that the daemon must be
restarted.

When `config.toml` already exists (`entangle config set`, `entangle wrapper
enable` and `entangle security set-max-tier` create it), init keeps its
settings: the wizard does not ask about them, and only what `--label`,
`--transport` / `--single-node` and `--max-tier` set is written into it
(checked as the daemon loads it first; defaults are not). The firewall and
pairing notes describe the transports the file then holds. A `~/.entangle`
another command created with group or other permissions is tightened to 0700.

Root does not set up a `~/.entangle` that belongs to another user: `init`,
`install` and `quickstart` end with `ENTANGLE-E0439` before they ask or write
anything, because that user could not read the new files. Run the command as the
owner of the directory. If the directory does not exist yet, it is created and
belongs to the user who runs the command, whoever owns the home directory.

If one of the four files is a symbolic link to a file that is not there (for
example on a volume that is not mounted), init stops with an error before it
writes anything.

**Interactive** (the default) it asks, one plain line each (`question
[default]:`, Enter takes the default; no cursor movement or menus, so it works
the same under a screen reader, on `TERM=dumb` and with stdin piped):

1. the device label (default: host name), saved as `[node] label`;
2. whether this daemon will ever talk to another node — *no* is single-node,
   no transports;
3. transports: it runs `tailscale status --json` and offers `mesh.tailscale`
   (default yes when the tailnet is active), then `mesh.local` and
   `mesh.iroh`;
4. the tier ceiling (`[security] max_tier_allowed`);
5. generate a key or import a PEM file — or, when `identity.key` already
   exists, keep it (the default) or import a PEM file over it, which asks
   before replacing the key and backs the old one up first.

**Non-interactive**: `--headless` (or `--non-interactive`) asks nothing:

```bash
entangle init --headless --single-node --label ci-box          # no transports
entangle init --headless --transport tailscale,local --label lab
entangle init --headless --transport tailscale --tailscale-profile corp.ts.net
entangle init --headless                                        # transports = local (the old default)
```

`--transport` and `--single-node` work interactively too (they answer those
questions). `--max-tier <1-5>` sets the ceiling; `--identity-label` is an alias
of `--label`.

**Choosing `mesh.tailscale`** really enables it (`[mesh.tailscale] enabled =
true`, `"tailscale"` in `transports`, `acl-mode = "entangle-on-top"`), after
these checks, each with its message and exit code (spec §9.1.1):

| Condition | Exit |
|---|---|
| `tailscale` not found | 64 (`ENTANGLE-E0889`) |
| `tailscale version`, or the `Version` tailscaled reports, older than 1.62.0 | 69 (`ENTANGLE-E0891`) |
| neither version can be read | 69 (`ENTANGLE-E0893`) |
| `BackendState` `NeedsLogin`, or stopped | 65 (`ENTANGLE-E0889`): run `tailscale up` |
| running but this node offline | 75 (`ENTANGLE-E0889`): wait and retry |
| several login profiles (`tailscale switch --list`) | interactive: warns and asks to continue with the active one; headless: 64 unless `--tailscale-profile <tailnet|account|id>` names the active profile (a different one is 64 with the `tailscale switch` to run) |

Nothing is written when a check fails. On success it prints which binary it
trusts and its version (spec §11 #17), the shared-tailnet note with the
default `acl-mode`, how many accounts the tailnet has, and a sample Tailscale
ACL limiting the Entanglement port to tagged devices. MagicDNS is not checked:
the transport dials tailnet IPs and works without it.

**Firewall.** `init` never changes a firewall (a deviation from spec §1 and
§9.2 step 6). It prints what to allow instead: UDP 5353 for mDNS
(`mesh.local`), the `[scheduler] bind` UDP port for `mesh.local` and `mesh.iroh` (random by
default; fix it with `entangle config set scheduler.bind 0.0.0.0:41641`, or
with `'0.0.0.0:41641,[::]:41641'` to keep IPv6 with `mesh.iroh`),
nothing for `mesh.tailscale` (it arrives over the tailnet; restrict it with a
Tailscale ACL), and that the daemon asks the router for a public port with
`mesh.iroh` (§20), and the pairing port (random per run; `entangle pair
--print-code --bind 0.0.0.0:<port>` fixes it).

**Multi-node and the allowlist.** `init` never writes `[mesh] multi_node =
true` with an empty allowlist (the daemon would refuse to start,
`ENTANGLE-E0050`) and never puts the node's own key on it (a deviation from
spec §9.2 step 7, which seeds it). With transports chosen, the interactive
wizard offers to pair now (it shows a code, as `entangle pair --print-code`)
and sets `multi_node = true` once a device is paired; otherwise it prints:

```
entangle pair --print-code     # on this device
entangle pair <code>           # on the other device
entangle config set mesh.multi_node true   # afterwards, to require a paired peer at start
```

Colour (headings, `warning:`) is used only on a terminal, never with
`NO_COLOR` set or on `TERM=dumb`; `CLICOLOR_FORCE=1` forces it.

---

## 28. Pairing

```bash
entangle pair                    # this device shows a code and waits (also: --print-code, --responder)
entangle pair 734-291            # the other device enters it (finds the first over mDNS)
entangle pair --peer <address>   # by an address the first one prints, no mDNS; asks for the code
entangle pair --manual           # copy-paste blobs, no network at all
entangle diag pair [--json]      # what pairing can use on this host
```

The code screen shows the 6-digit code (canonical), the short fingerprint,
the full SHA-256 fingerprint (`SHA256:<64 hex>`), this device's label
(`[node] label`, else the host name; `--display-name` overrides it), a QR code
(Unicode half blocks, carrying `entangle:pair?code=…&sha256=…`; omitted on
`TERM=dumb` or with `--no-qr`, the hex line carries the same information) and
the direct addresses for `--peer`.

**Both users decide.** After the code was checked, each device shows the
other's name and its short and SHA-256 fingerprints and asks whether they match
the other screen. Only two yes answers pair the devices. `--yes` answers for
you; without it and without a terminal the command refuses at once, before it
shows a code or connects.

- If one user says no, the other device ends its question at once
  (`ENTANGLE-E0708`), and neither stores anything. The same holds if one
  command is stopped with Ctrl-C (`E0710`) or if not both answer within 300 s
  (`E0709`).
- After two yes answers each device makes the capability token for the other
  (§21), writes its revocation ids to `peers.toml`, and only then sends it. If
  anything fails after that, the token is revoked. If the command is killed at
  that moment, `entangle peers list` shows the device as `revoked`:
  `entangle peers remove <id>` revokes the token, and so does the next pairing
  with that device.
- The device that showed the code stores first. If the other one then cannot
  store, the first reports `ENTANGLE-E0712` and keeps its entry. Pair again in
  that case, also if the two were paired before: a device that stores a pairing
  revokes the token it had issued to the other one earlier, so each of the two
  may refuse the requests of the other until a pairing ends well. A pairing that
  ends before the first device has stored leaves an earlier one as it was.
- A code is used up by the first device that enters it, also if that pairing is
  then rejected. Show a new one with `entangle pair --print-code`.

On the copy-paste channel (`--manual`; the steps are in
[tutorial.md §11](tutorial.md#11-pair-a-second-device)) the device that enters
the code agrees by entering it, and the other one is asked (or needs `--yes`)
before it writes the FINALIZE blob. Tokens travel in the last two blobs,
FINALIZE and GRANT, under the same rules: Ctrl-C while the command waits for
the GRANT blob, or hands one out, revokes the token of this device too. If the
other device runs an older version that prints no GRANT blob, its token arrives
earlier and the pairing still works. An older version cannot read a GRANT blob:
it then holds no token of this device, which `entangle peers list` shows there;
upgrade it and pair again.

Over the network both devices need the same version of the pairing protocol.
With another one nothing is stored (`ENTANGLE-E0707`).

**On a tailnet.** With `mesh.tailscale` enabled on both devices (`entangle
config set mesh.tailscale.enabled true`) they find each other there as on the
LAN:

- The device that shows a code answers on TCP port 41644 at its tailnet
  addresses (all interfaces, or `[mesh.tailscale] bind-ip`; other sources are
  closed unread) with its name, version and pairing port, and its code screen
  has a direct address with the tailnet IP. The port is fixed. If it is taken,
  or `tailscale` is missing, older than 1.62.0 or logged out, a warning says so
  and pairing goes on without the search.
- The device that enters the code asks the online nodes of the tailnet and
  browses the LAN at the same time. In the list, `(tailnet)` marks a device
  that was found only there. With `--yes` such a device is not used unless
  `--peer` names it by address or peer id, because nobody compares the
  fingerprints then, and a tailnet may be shared with other people.
- The pairing itself runs over QUIC to the tailnet address. A Tailscale ACL
  must allow TCP 41644 and the UDP port of the pairing endpoint (random; fix it
  with `--bind 0.0.0.0:<port>`) on the device that shows the code.
- Every node that the ACL lets connect can learn that the device is waiting to
  pair, with its name and public key, as every host on the LAN can over mDNS.
  Neither the question nor the answer contains anything about the code.

Without `mesh.tailscale` no `tailscale` command is run.

**Across networks, and relays.** `entangle pair` uses the relays that the
daemon would use (§20), and prints which:

- With `"iroh"` in `[mesh] transports` and `[scheduler] relay = true` it
  connects to one relay: a public one of n0, or one of `relay_urls` if that is
  set. The code screen then has an address with a `?relay=<url>` part, which
  the other device can enter with `--peer` from any network. The other
  device must be allowed to use that relay by its own settings (a public relay
  of n0 without `relay_urls`, else one of those), otherwise it tries the direct
  address only and says so. If no relay answers within 5 s, the addresses are
  shown without one.
- With `relay = false`, or without `"iroh"` in `transports` (as on a fresh
  installation), no relay is contacted. Both devices then need a direct UDP
  path to each other: the same LAN, a forwarded port, or a tailnet. To use
  relays: `entangle config set mesh.iroh.enabled true`.
- After two yes answers a device that is connected to a relay sends the other
  one its address with that relay, so that the two daemons reach each other
  later from any network (§20). This also holds if they paired over a direct
  address. The device that enters the code waits for its relay if necessary, at
  most until 5 s after it began to connect. The port in the address is that of
  `[scheduler] bind` if that is fixed; if not, only the relay leads to the
  daemon. An address with a relay that this node may not use is not stored, and
  a note says so.
- While the daemon of this device runs, pairing uses the relay with a temporary
  key, and says so. A relay keeps one connection for a key, and the one for the
  key of the device belongs to the daemon. The code screen then has a line of
  its own, `Over a relay:`, with an address that is valid for this code only. It
  is served by a second endpoint on a random UDP port. The direct addresses, and
  what mDNS and the tailnet announce, keep the key of the device and `--bind`.
  Each device proves the key of its node inside the exchange, with a signature
  that covers the code and the keys of this connection, and that node key is
  what the fingerprints show and what is stored. The address that the other
  device gets for later is the daemon's own.
- If `config.toml` cannot be read, no relay is used, and a warning says so.
- Pairing never asks the router to forward a port.

The direct addresses are, in this order: the one this device uses towards the
internet, its tailnet address, those of its other interfaces that are up, and
`127.0.0.1` for a second home directory on the same device. In each of these
steps the IPv6 addresses follow the IPv4 ones, with `[::1]` at the end. At most
eight are shown for both families together, and no link-local ones. Take one
that is on a network the two devices share. A `tailscaled` with userspace networking has no interface: its address is
shown only with `mesh.tailscale` enabled, which also marks tailnet addresses with
`(tailnet)`. `--bind <address>:<port>` listens on, and shows, one address only.
`entangle diag pair` and `entangle diag mesh` list addresses by the same rule.

**Failure modes** (spec §6.3), each with a stable code:

- *Code expired* (`ENTANGLE-E0886`): the device that showed it says no device
  paired in time; the device that typed it says "code expired; ask <device> to
  run `entangle pair --print-code` again". Both name the command that makes a
  new code. The device that showed the code goes on answering for as long as
  the code was valid, at most 60 s, so that it can tell a late device; one that
  comes even later cannot reach it (`ENTANGLE-E0888`).
- *Fingerprint mismatch* (`ENTANGLE-E0887`): see below.
- *No reachability* (`ENTANGLE-E0888`): the error lists each transport tried —
  the mDNS browse (`mesh.local`), the QUIC dial (`mesh.iroh`, direct UDP and
  the relay in the address, if it may be used) with its addresses, and the
  search of the tailnet — and why each failed. It says what to do if the
  network blocks UDP (install Tailscale on both devices), if no relay may be
  used, and that the code may have expired, and suggests `entangle diag pair`.

The output holds the lines of `entangle` only. For the log lines of the network
libraries set `RUST_LOG`, for example `RUST_LOG=warn`.

Every attempt is recorded (`~/.entangle/pairing-attempts.json`, last 20, no
codes or tokens) with its outcome: `paired`, `failed`, `not-confirmed` (this
user said no), `rejected` (the other one did), `timed-out` or `not-finished`.
`entangle diag pair` needs no daemon; it checks, live:
mDNS browsing, a QUIC endpoint bound as `entangle pair` would (its addresses
and the relays it may use), the tailnet (state, version against the
1.62.0 floor, profiles), the transports in `config.toml` and the pairing port,
shows the last attempts with what each tried, and prints hints (`--no-mdns`
skips the browse, `--bind` the endpoint address, `--json` for scripts).

### Fingerprint mismatch

`ENTANGLE-E0887` means the identity at the other end of the pairing is not
the one it should be. It is raised when:

- the device that answered has another key than the one that was announced or
  dialled, or
- you answered *no* to "Do both fingerprints match the other device's
  screen?".

**What it means.** Pairing is trust on first use: the fingerprints are what
tells you that the device you are pairing with is the one in front of you. A
mismatch most likely means something between the two devices answered in the
other device's place — a man-in-the-middle on the rendezvous (another host on
the LAN answering the mDNS browse, or a hostile relay or tailnet node) — or
that you typed the code into a different device than the one showing it.
Nothing was stored on either device, and no capability token was sent: that
happens only after both users have said yes.

**What to do.**

1. Do not retry in a loop. On both devices run `entangle diag pair` and check
   that each one's fingerprint (and `SHA256:` line) is what the other device
   expects.
2. Pair over a path you control: `entangle pair --peer <pubkey-hex>@<ip>:<port>`
   with the address printed on the other device's screen (the key in it is
   pinned), or `entangle pair --manual` (copy-paste, no network).
3. If it keeps happening on one network, treat that network as hostile.

---

## 29. Reachability per peer: `entangle mesh routes`

```bash
entangle mesh routes            # table
entangle mesh routes --probe    # count only paths that answer a round trip
entangle mesh routes --json
```

For each trusted peer: the transports of this node that can carry work to it
— a known path (from the daemon's `diag/mesh` report: an mDNS sighting counts
as `local`, an address-book entry as `iroh`, a tailnet candidate as
`tailscale`) that the router would also use. A path the router would not use
is shown as `NOT REACHABLE (seen: ...)`: an mDNS sighting without an address
to dial (the peer trusts nobody yet), or a transport the peer's `[mesh.overrides]` entry leaves out (the row then
says `route set by [mesh.overrides]`, and the hint names `entangle config get`
/ `unset mesh.overrides.<peer-id>`). An observer gets no work, so the router
plans no route for it (the `skipped` lines say so). Its paths count when the
transport runs here and its route policy (`[mesh.overrides]`) allows it.

A path alone is not a connection. Without `--probe` a transport is reachable
only when a request to the peer was answered over it in the last 180 s (the
daemon asks a trusted peer for its capability report about every 20 s and
measures its round trip once a minute), or when the peer is a tailnet
candidate, which answered discovery. Otherwise an address-book entry or an
mDNS sighting is shown as `configured: iroh (no contact)` (`configured` in the
JSON). The daemon asks an observer nothing, so only `--probe` shows an
observer's address-book entry or sighting as reachable.

A try that got no answer counts against its own transport only. That
transport is left out of the reachable and configured lists and named in a
`last try failed:` line (`failed` in the JSON), until a request over it is
answered. A transport that was not tried keeps what is known about it. When the
last report question failed, no request was answered after it and the daemon
names no transport, all of them are left out. A task that ran out of its time
does not count, and probes are not counted. The record is not kept over a
restart of the daemon. A transport that stands behind one that answers is tried
again only when that one fails to connect, so its line can be old. A peer that
stops answering stays reachable until a try fails.

A plain `NOT REACHABLE` means that no path to the peer is known; `(seen: ...)`
is described above. Two more cases make a peer not reachable:

- `NOT REACHABLE (last try failed)`: the last try over every transport the
  router would use got no answer (no connection, or nothing came back after the
  request was sent).
- `NOT REACHABLE (that peer does not accept work from this node)` or
  `(that peer speaks another protocol version)`: the peer answered the report
  question that way (`refusal` in the JSON). The daemon asks such a peer again
  after 10 minutes; `--probe` asks at once, and with it `(that peer refused the
  request)` can also appear.

The table also shows the short fingerprint of this node and of each peer, marks
an observer with `(observer)` (nothing marks a device as a control surface),
and has a `LAST SEEN` column: how long ago the peer last answered a request or,
with `--probe`, the probe. The daemon writes the time of the last answered
request to `~/.entangle/last-seen.toml`, in steps of at least 5 minutes, so it
is still known after a restart and without a daemon. Probes are not stored, and
requests that the peer sends to this node are not counted. The daemon never
writes `peers.toml` for this; a `last_seen_at` in that file is read too. A time
that is ahead of the clock is ignored. When `last-seen.toml` cannot be written,
the daemon logs a warning once, and `LAST SEEN` is not kept over a restart.

Also: the transport the router tries
first and the order, the transport last used, and — when none can reach it —
a prescriptive hint: the
literal `entangle config set mesh.<transport>.enabled true` for each transport
this node lacks, a configured transport that is not running, a stopped
tailnet (`tailscale up`), the `[scheduler] peers` address `mesh.iroh` needs,
installing Tailscale on both devices if a network between them blocks UDP (when
`mesh.tailscale` does not run here), or asking the peer to enable one of this
node's transports.

Transport bridging is not supported (deferred; spec §6.4 "Opt-in bridging"):
a peer that shares no transport with this node cannot be reached through a
third node, and the output says so. Without a running daemon the peers come
from `peers.toml` and reachability is shown as unknown.

---

## 30. Install, uninstall and leftover agent sessions

```bash
entangle install [--wrapper | --no-wrapper] [--headless]
entangle agent host cleanup [--all] [--json]
entangle uninstall [--purge [--yes]]
```

**`entangle install`** is the first-run path (spec §8.3): it runs `entangle
init` when this device is not initialized (interactive, or `--headless`), asks
whether to install the shell wrappers (§15; `--wrapper` / `--no-wrapper`
win over a choice recorded in `[wrappers] install`, and `--no-wrapper` also
removes a shim installed earlier; without a flag the recorded choice is
respected, and with `--headless` nothing is installed), and records a SHA-256 checksum
of each agent config file Entanglement never modifies — your
`~/.claude/settings.json` (not `~/.claude.json`, which Claude Code rewrites
on every run), Codex's `config.toml`, and OpenCode's `opencode.json(c)` / `config.json`
outside projects — in
`~/.entangle/agent-host/install-checksums.json` (absent files are recorded as
absent). Re-running it keeps the first recording and adds files it did not
know.

**`entangle agent host cleanup`** removes per-session agent config
directories that were left behind: a session killed with SIGKILL cannot remove
its own. `entangle agent run` records its pid and the gateway's port in each session directory; a
directory whose owner is gone (or that has no owner record and is more than a
day old) is removed, a live one is kept. `--all` removes every session
directory, in use or not. It looks in the current sessions root
(`$ENTANGLE_SESSIONS_DIR`, else `$XDG_RUNTIME_DIR/entangle/sessions`, else
`~/.entangle/sessions`), in `~/.entangle/sessions`, and in every root that
`entangle agent run` recorded in `~/.entangle/agent-host/session-roots.json`.
Only `sess-*` directories directly under these roots are removed, never through a symbolic link; your own configs are never touched.

**`entangle uninstall`**:

1. removes the shell wrapper block from every rc file, and records the
   opt-out (`[wrappers] install = false`) when config.toml can be edited — a
   config.toml it cannot edit only gives a warning, the blocks are removed
   anyway; a block that cannot be removed makes the command exit 1;
2. runs `entangle agent host cleanup --all`;
3. compares each recorded agent config with its install checksum and reports
   it as unchanged, CHANGED, REMOVED or CREATED since install (Entanglement
   never writes them, so a change was made by you or something else; the
   files are reported, never restored);
4. keeps `~/.entangle` (identity, paired peers, keyrings, config, plugin data)
   unless `--purge`. `--purge` refuses while a daemon uses the directory (also
   one that serves another `--socket`), while any program listens on
   `~/.entangle/sock`, when neither can be found out, and when
   `~/.entangle` is a symbolic link (deleting it would remove only the link;
   the error names the real directory, to delete yourself) — both before
   anything else is changed. It reminds you to `entangle backup` first, and deletes the directory only when you type
   `purge` (a `y`, or `yes |`, is not enough) or pass `--yes`
   (`ENTANGLE-E0890` otherwise).

It does not remove the `entangle` / `entangled` binaries or a service unit;
see [install.md](install.md#uninstall).

---

## 31. Publisher keys: `entangle keys gen`

```bash
entangle keys gen --label alice            # ~/.entangle/publishers/alice.key + alice.pub
entangle keys gen --label ci --trust       # also trust it in this machine's keyring
```

A publisher key signs plugins; it is separate from the node identity, so it
can be kept offline or shared between build machines. It is an
`entangle-signing` Ed25519 keypair in the same PKCS#8 PEM form as
`identity.key`: sign with `entangle plugins build --key
~/.entangle/publishers/alice.key`. The private key is created with mode
`0600` (the directory `0700`); an existing key with that label is never
overwritten (`ENTANGLE-E0885`). The command prints the public key
(`ed25519:<hex>`) and the fingerprint `entangle keyring list` shows; on
another machine trust it with `entangle keyring add <hex> --name alice`.

---

## 32. Dehazing images on the mesh (`entangle image dehaze`)

Load the plugin on this machine and on every worker. Each worker must have the
publisher in its keyring and be paired with this machine (§28):

```bash
entangle plugins build plugins/image-dehaze
entangle plugins load plugins/image-dehaze/dist    # the same package on each worker
entangle image dehaze photo.jpg -o clear.png
entangle image dehaze --recursive ./photos --output-dir ./clear --resume
```

| Flag | Meaning |
|---|---|
| `-o, --output FILE` | result of a single photo; an existing file is not replaced |
| `--output-dir DIR` | results as `<name>.dehazed.png`, with the subdirectories of the input |
| `-r, --recursive` | process directories; symbolic links in them are not followed |
| `--resume` | keep results that are up to date, process the rest |
| `--allow PEER` | machines that may work (repeatable); this machine only if it is listed |
| `--replicas N` | process every tile on N different machines (2 to 16), accept it if most agree; a photo fails if fewer take part, and a machine that fails does not count |
| `--plugin ID` | which plugin, if several versions are loaded |
| `--jobs N`, `--tile-edge N`, `--timeout-ms N` | tiles at once, tile side in pixels, time per tile |
| `--raw-converter FILE` | path of `dcraw_emu` |
| `--plugin-dir DIR` | plugin package for `--allow-local` without a daemon |
| `--json` | one JSON object per photo, then a summary |

**Placement.** The command gives each tile to the machine with the fewest tiles
in hand. A tile that fails goes to the next machine. A machine that fails three
times in a row gets no tiles for 30 seconds, and then one as a trial; tiles that
are lost together count as one failure. Each trial that fails doubles the pause.
The job ends early when every machine has failed in a trial. Without `--allow` the
machines are this one and all trusted peers. A worker receives pixels, but no file
names and no metadata.

**Speed.** `python3 scripts/benchmark-image-dehaze.py --peer PEER photos/` compares
this machine alone with this machine and the given peers (`--peer` is repeatable)
on your photos. It uses the running daemons and gives no result if the runs differ
or a machine processed nothing.

**Files.** PNG and JPEG (grey or RGB) are read directly, up to 1 GiB, 64 million
pixels and 32,768 pixels a side. Results are PNG files with the bit depth,
transparency and colour profile of the source. A grey image becomes an RGB image,
or a grey one if it has a grey ICC profile. A profile for another kind of image
than its own is left out. An image with an ICC profile is treated as if the
profile had the sRGB tone curve. Pixels that are fully transparent have no effect
on the others, and their colour is not kept. EXIF data is not copied; the
orientation in it is applied. Animated, CMYK and HDR (cICP) images are refused.

A result has the permissions of its source, less what the umask takes away. It
never replaces a file that appears while the photo is processed, and a link there
is not followed. On a file system that has neither hard links nor a rename that
does not replace, an interrupted run can leave an incomplete result. A photo in a
directory is not read if it, or a directory above it, was replaced by a link after
the search.

**Resuming.** `.entangle-image/` in the output directory holds one record per
result: hashes of source and result, plugin, and tiles per machine. `--resume`
replaces a result only if the source or the plugin changed. It does not replace
a file that was edited or that it did not write, nor the result of another photo:
photos with the same name from different directories need different output
directories. A photo that was both moved and changed counts as another photo.

**Camera RAW.** RAW files are recognised by their extension and need LibRaw's
`dcraw_emu` on this machine (Debian and Ubuntu: `libraw-bin`, Homebrew:
`libraw`). It runs in the OS sandbox of §12: it can read a copy of the photo,
system libraries, and the programs and libraries of the package manager it came
from (Homebrew and `/usr/local`: `bin`, `lib`, `opt` and `Cellar`; Nix and Guix:
the whole store). It can write no files and use no network. Without a sandbox it
is not run. The copy is a private file in the temporary directory (`TMPDIR`); it is
removed after the photo, but a run that is killed can leave it. On macOS this has
not been tested.

---

## 33. Local inference server: `[runtime.inference]`

Workload A of spec §7.0 runs a language model on another machine of yours.
The daemon does not run models itself. It can use an OpenAI-compatible server
that already runs on the same machine, such as the llama.cpp server, Ollama
or vLLM.

**State of this feature.** The settings, their checks and the adapter that
talks to the server exist. The stream server does not use the adapter yet, so
paired peers cannot send requests to it. With `enabled = true` the daemon
checks the settings at startup and logs a warning that says so.

```toml
[runtime.inference]
enabled = true
endpoint = "http://127.0.0.1:11434"
models = ["llama3.3:70b", "qwen3:8b"]
```

With `entangle config set`, set `runtime.inference.models` before
`runtime.inference.enabled`: the section is checked once it is enabled. The
settings apply when the daemon restarts.

| Key | Default | Range | Meaning |
|---|---|---|---|
| `enabled` | `false` | | Use the server. |
| `endpoint` | `http://127.0.0.1:8080` | | `http://` and an IP address in 127.0.0.0/8 or `[::1]`, optionally a port (80 without one), and optionally `/v1`. `localhost` is not accepted, because a name can resolve to another machine. |
| `models` | none | 1–64 names of up to 256 bytes | The models to offer, as the server names them. A request cannot reach any other model. |
| `max_concurrent` | `2` | 1–64 | Requests at once. A further one is refused, not queued. |
| `max_request_bytes` | 1 MiB | 1 KiB–16 MiB | Size of one request. |
| `max_response_bytes` | 16 MiB | 1 KiB–256 MiB | Bytes read from the server for one request. A server sends a few hundred bytes for each token. |
| `max_tokens` | `4096` | 1–1000000 | Most tokens one request may ask for, and what a request that does not say gets. The server has to honour it. See below for models with a small context. |
| `timeout_secs` | `600` | 1–3600 | Longest time for one request, including the time the receiver needs to take the output. |
| `server_uid` | none | 0–4294967295 | User id that runs the server, if it is neither root nor the user of the daemon. |

**Who runs the server.** A loopback address alone does not say whose server
answers. On Linux the daemon therefore looks up the owner of the port in
`/proc/net/tcp` and `/proc/net/tcp6` for every connection, before it sends the
request. It accepts root, its own user and `server_uid`, and refuses any other
(`ENTANGLE-E0594`). A server that runs as a user of its own, such as `ollama`
with the Linux installer of Ollama, needs that user's id: `id -u ollama`. A
port that is forwarded by firewall rules, without a listening process in the
daemon's network namespace, is refused too. On macOS there is no such check:
enable the section only on a Mac where you trust every user.

**Token limit and context.** The adapter always sends `max_tokens`. Some
servers, vLLM among them, refuse a request if the tokens of the prompt and
`max_tokens` together exceed the context of the model; the request then fails
with `ENTANGLE-E0589` and status 400. Set `max_tokens` well below the context
of the smallest model you offer, so that a request that does not name a number
leaves room for its prompt.

A request is a JSON object with either `prompt` (a string) or `messages` (a
list of objects with `role`, one of `system`, `user` and `assistant`, and
`content`, a string). `max_tokens`, `temperature` (0–2) and `top_p` (0–1) are
optional. Any other key is refused, including `model`: the model is chosen
outside the request. The adapter sends it to `POST /v1/chat/completions` with
`stream: true` and passes on the generated text only.

Each request uses its own connection, which is closed when the request is
stopped. Most servers stop generating then; one that does not stays busy until
it is done.

An answer that reaches the token limit is cut off. It still counts as a result
and is marked: the log line has `finish="length"`. Reasoning text counts towards
the limit, so the answer of a reasoning model can be cut off before its first
character. `finish="stop"` is a whole answer, and `finish="other"` means that the
server gave another reason or none.

The daemon logs the model, sizes, duration and result of a request (log target
`entangle::inference`), never the prompt or the generated text. For the same
reason an error names only the HTTP status of the server, not its message:
look in the server's own log. That log may contain prompts; the daemon has no
influence on it.

Not supported: a server that needs an API key or HTTPS, tool calls, images,
and reasoning text that a server sends outside `content`, which is dropped.
There is no fallback to a wasm model on the CPU.

---

## 34. Maintenance

`entangled` runs a maintenance loop. Unless the table says otherwise, a task
runs once at startup and then every hour:

| Task | What it does |
|---|---|
| Log rotation | The daemon's log file, when its output is redirected to one (below). Checked every 60 s. |
| AOT cache GC | §24. |
| Precompilation | Compiles installed packages before they are first loaded (below), at most one every 60 s. |
| Key age | Warns when `identity.key` is older than 365 days. |
| Backup reminder | Warns until `~/.entangle/.identity_backed_up` exists (§7). |

Scheduler workers not heard from for 60 s are dropped on a timer of 60 s.

### Precompiling installed packages

A package under `~/.entangle/plugins/` (where `entangle plugins install` writes
by default) that is not loaded is compiled into the AOT cache (§24), so its
first load only reads the result. It is compiled, not loaded: nothing is
registered, granted or run. At most one package is given to the compiler per
minute, and none while a plugin call or stream is running.

Before compiling, the daemon makes the checks a load makes: `[plugins]
disabled`, the tier ceiling, the signature over artifact and manifest against
`keyring.toml` and `revoked-publishers.toml`, the publisher named in the
manifest, and with `[trust] require_cosign` the cosign signature. It reads
`[plugins] disabled`, the keyring and the revoked keys from disk each time.
A package that fails a signature check is not given to the compiler
(`ENTANGLE-E0926`); an unreadable keyring stops all of it (`ENTANGLE-E0927`).
When the cosign program cannot be used, nothing is compiled for 10 minutes.
Each package is looked at once per daemon run and again when its files or the
keyring change, so an entry the cache limits evict is not compiled again. A
package that is disabled, above the tier ceiling or loaded is asked about every
minute, so it is compiled soon after that has changed.

Nobody asked for this compilation, so it is bounded:

- Only components up to 8 MiB whose largest function has at most 256 KiB are
  compiled. Compiling the most expensive component tried within these limits
  took about 1 GB of memory and 45 s. Larger ones are compiled when they are
  loaded.
- It uses one thread, and does not hold up the other maintenance tasks or a
  stop of the daemon. It is not interrupted when a plugin call arrives.
- A result is stored only if it fits under `aot_cache_max_mb`. No entry is
  removed for it.
- A compiler panic fails that package (`ENTANGLE-E0926`) and not the daemon.
- If the daemon ends while it compiles a package (killed for memory, for
  example), `~/.entangle/aot/<key>.attempt` stays behind and that component is
  not precompiled again (`ENTANGLE-E0928`, once per daemon run). A daemon that
  was killed for another reason at that moment has the same effect. A load of
  the package removes the marker. Deleting the file has the same effect, and an
  update to another Wasmtime version changes the key.

Not covered: native plugins (there is nothing to compile), metrics (§11; the
submitter compiles them when it first needs them, without the cache), packages
installed with `--out` elsewhere, and load: "idle" means no plugin call in this
daemon, not an idle machine. Compiles are counted in the `entangle_aot_cache_*`
metrics. Turn it off with `entangle config set runtime.precompile_idle false`.

### Log rotation

The daemon logs to stderr. journald and Docker rotate that themselves. The
launchd plist and the Homebrew service redirect it to a file, which the daemon
rotates once it reaches 100 MiB: the content is compressed to
`entangled.log.<unix-millis>.gz` beside it (mode `0600`), the file is truncated
in place, and the newest 5 archives are kept. A line written between the end of
the copy and the truncation is lost. The size is checked every 60 s, so the file
can grow past 100 MiB by what is written in that time. The archives cover as
much time as 5 times 100 MiB of log does, which is short when a peer or a plugin
causes many lines.

If the disk or the quota is too full for the compressed copy, the file is cut to
its last 1 MiB, and the older part is lost (`ENTANGLE-E0929`). Otherwise the disk
would stay full until somebody deletes the log.

The files considered are `~/Library/Logs/entangled.log` (the plist) and the
one named by the environment variable `ENTANGLED_LOG_FILE` (set by the Homebrew
service). A file is touched only if it is the daemon's own stdout or stderr,
opened for appending (launchd and `brew services` open it so; a shell redirect
needs `>>`, otherwise the loop logs an error and leaves the file). The size and
the number of archives are not configurable. A redirect to any other path is
not rotated: name it in `ENTANGLED_LOG_FILE` or use the host's log rotation.

An existing launchd installation needs only the new binary. An existing
Homebrew service needs the formula that sets the variable, then
`brew services restart entangle`.

