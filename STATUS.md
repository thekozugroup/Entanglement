# Status

Snapshot of the code on `claude/pensive-darwin-8e8jd5` at commit `a90809e4`.
`main` is still at `43cdef5`, the commit this work started from. Nothing is
tagged or released.

## Build health

| Commit | Check | Result |
|---|---|---|
| `a90809e4` | formatting (`cargo fmt --check`) | clean |
| `a90809e4` | clippy, warnings are errors | clean |
| `a90809e4` | complete test suite (`cargo nextest`) | 3,668 passed, 0 failed, 7 skipped |
| `a90809e4` | the 7 skipped tests: they need multicast, and ran in a private network namespace | 7 passed |
| `a90809e4` | `scripts/acceptance/lan.py`: LAN, devices behind NAT, a relay | 27 of 27 checks passed |
| `a90809e4` | `scripts/acceptance/tailnet.py`: private tailnet | 17 of 17 checks passed |
| `a90809e4` | `scripts/acceptance/docker-plugin.py`: the Docker plugin with a real Docker daemon | 12 of 12 checks passed |
| `a90809e4` | `scripts/acceptance/release-archive.py`: programs from a release archive | 12 of 12 checks passed |
| `a90809e4` | doc tests | 5 passed, 0 failed, 4 ignored |
| `a90809e4` | rustdoc, warnings are errors | clean |
| `a90809e4` | clippy for macOS on ARM and Intel and for Linux on ARM (compiled on Linux, not run) | clean |
| `a90809e4` | `cargo deny` and `cargo vet` for the root `Cargo.lock` | passed |
| `43cdef5` | complete test suite, for comparison | 624 passed, 0 failed, 28 ignored |

What these numbers do not cover:

- All test results come from Linux on x86-64. For macOS and for Linux on ARM the code
  was only compiled. Continuous integration has not run on this branch.
- Independent reviewers have read all merged work, except the last small corrections and
  the last changes to documents and tests. Their findings are corrected, apart from some
  of low severity.
- No test ran on several physical machines. Tests with two nodes run two daemons
  or two endpoints on one machine. The scripts in `scripts/acceptance`
  ([`docs/testing.md`](docs/testing.md)) use separate networks, a private tailnet and
  a real Docker daemon on one machine.
- 7 tests are ignored by a plain `cargo nextest run`. All need a network with multicast
  (mDNS discovery and pairing). `scripts/ci/multicast-tests.sh` runs them, and a CI
  step that calls it has not run on GitHub yet.
- The machines that ran the complete test suite cannot put memory and process limits
  on a control group, so the tests of these limits pass there without testing them.
  They passed on earlier commits of the same day in an emulated virtual machine
  (Ubuntu 24.04, Linux 6.8 and 7.0), in which the systemd unit ran too
  ([`docs/testing.md`](docs/testing.md#virtual-machine)).

The trust footprint (`cargo xtask loc-budget`, CI job `trust-footprint`) is
24,189 lines of a budget of 25,000. The workspace, CI and the plugins pin Rust
1.91.1.

## Acceptance matrix (architecture.md §16)

- §16 defines 35 IDs. Each has at least one test that is not ignored and not a
  stub.
- `atc_matrix_full_coverage` in `crates/entangle-atc-matrix/tests/matrix.rs`
  enforces this as a normal test. It scans `crates/`, `plugins/` and `tools/`
  for functions named `atc_<group>_<n>_...`.
- The matrix counts tests. The CI job `acceptance-matrix` (`cargo xtask acceptance`) shows
  which ID passed on which platform; it has not run on GitHub yet. ATC-MAX-1 to ATC-MAX-3
  are tested on Linux only (`docs/acceptance.toml`).

For these IDs the local test checks less than the ID states:

| ID | Local test | The rest |
|---|---|---|
| ATC-PKG-2 | checks the workflow file | the build on three hosts runs only in `reproducibility.yml` |
| ATC-REL-1 | uses a fake `cosign` program | the real cosign runs only in workflows that have not run yet: `sigstore-attest` in `release.yml` signs and verifies, `verify` in `publish-release.yml` verifies |
| ATC-REL-2 | splits and combines a test key, and checks that `docs/governance/key-ceremony.md` has a template for the record | no rehearsal is recorded in that file yet |
| ATC-BUS-1 | checks that `cargo xtask bus-factor` reports a role with fewer than two active holders, and that `bus-factor.yml` opens an issue | each role has one holder; two are required |

## Crates

30 workspace members: 29 crates under `crates/` and `tools/xtask`.

| Crate | Purpose |
|-------|---------|
| `entangle-types` | Holds the types that the other crates share: tiers, plugin and peer ids, tasks, integrity policies, resources and error codes |
| `entangle-manifest` | Reads `entangle.toml` and checks its tier and capabilities |
| `entangle-fsutil` | Reads and writes the state files that the daemon and the CLI share, with atomic writes and locks |
| `entangle-signing` | Signs and verifies plugin packages, manages the keyring, calls cosign, and splits and combines keys (Shamir) |
| `entangle-wit` | Defines the plugin interfaces as WIT packages: `entangle:plugin@0.1.0` and `entangle:integrity@0.1.0` (the `metric` interface) |
| `entangle-sdk` | Helps plugin authors with guest-side functions and the `entangle_plugin!` macro |
| `entangle-host` | Runs wasm plugins with Wasmtime 36 (a release line with long-term support) and WASI 0.2, and gives them the storage and network access that was granted |
| `entangle-broker` | Decides which capabilities a plugin gets, records each decision, and revokes grants |
| `entangle-ipc` | Passes messages between parts of the daemon by topic |
| `entangle-core` | Turns a panic or an ended task in core code into a clean stop of the daemon |
| `entangle-aot` | Keeps compiled wasm components on disk so that they load faster. It is the only crate that loads precompiled code |
| `entangle-runtime` | Loads, runs and unloads plugins; it connects the manifest, signature, broker, wasm host and native sandbox |
| `entangle-sandbox` | Starts native plugins in a restricted process, on Linux with Landlock, seccomp and namespaces |
| `entangle-rpc` | Lets programs call the daemon over its socket (JSON-RPC 2.0) |
| `entangle-mesh-local` | Finds other nodes on the LAN over mDNS and detects the hardware that this node announces |
| `entangle-mesh-iroh` | QUIC transport based on iroh. Each connection is tied to the peer's key, and peers that are not paired are refused. The names for the control, agent, blobs and docs protocols are defined, but the daemon does not serve them |
| `entangle-mesh-tailscale` | Carries tasks and streams over a tailnet, with its own authentication and encryption of each connection |
| `entangle-oci` | Downloads and uploads plugin packages at OCI registries and reads signed mirror listings |
| `entangle-peers` | Stores the paired peers with their trust levels (`~/.entangle/peers.toml`) and the revoked tokens |
| `entangle-pairing` | Pairs two devices with a 6-digit code. Each side trusts the key that it sees at this first contact, after the user compared the fingerprints |
| `entangle-biscuits` | Issues and checks capability tokens. Remote tasks and streams use the template `mesh.peer`, and requests for a GPU also `compute.gpu-job`. Nothing uses the template `agent.session` or the bridge tokens with a byte budget (`E0425`) yet |
| `entangle-scheduler` | Chooses the nodes for tasks and streams, sends the work, retries it and compares replicated results |
| `entangle-agent-host` | Reads the MCP configuration of claude-code, codex and opencode and runs the gateway of an agent session |
| `entangle-inference` | Connects to an OpenAI-compatible inference server on the same machine (`[runtime.inference]`); the stream server does not use it yet |
| `entangle-observability` | Provides logs, metrics and OTLP traces |
| `entangle-atc-matrix` | Compares the IDs of §16 with the names of the tests (see above) |
| `entangle-cli` (`entangle`) | Is the command line tool |
| `entangle-bin` (`entangled`) | Is the daemon. It answers the CLI, serves work from peers over the LAN, iroh and Tailscale, and offers `/metrics` |
| `entangle-bench` | Measures speed with Criterion benchmarks |
| `tools/xtask` | Holds the development commands: `cargo xtask plugin build <DIR>`, `hello-world build`, `hash-it build`, `bus-factor`, `rotation-note-check`, `loc-budget`, `commit-share`, `maintainers-check`, `acceptance` |

Plugins in the repository:

| Directory | Tier | Plugins |
|---|---|---|
| `plugins/` | 1 | `compress`, `csv-stats`, `image-dehaze`, `image-resize`, `json-query`, `markdown-html`, `qr-encode`, `stream-lines` (streaming) |
| `plugins/` | 2 | integrity metrics: `metric-bleu-4`, `metric-embedding-cosine`, `metric-image-ssim`, `metric-logprob-kl`, `metric-numerical-l2-relative` |
| `plugins/` | 5 | `docker` (native) |
| `examples/` | 1, 2, 5 | `hello-world`, `hash-it`, `native-echo` |

## What works

Each item has tests in the workspace. Details are in
[`docs/operations.md`](docs/operations.md) and [`docs/agents.md`](docs/agents.md).

### Setup and configuration

- `entangle quickstart` creates an identity if there is none, trusts its key,
  builds and signs a catalog plugin, loads it and calls it.
- `entangle init` has a wizard and flags (`--non-interactive`, `--headless`,
  `--single-node`, `--transport`, `--label`, `--max-tier`). It never changes a
  firewall; it prints the ports.
- `entangle config set|get|unset` edits `config.toml` in place and checks the
  result as the daemon does. Concurrent edits of the configuration and of the
  keyring are not lost.
- `entangle install` and `uninstall` set up and remove the shell wrappers and
  compare the agent configurations with their checksums.
- `entangle backup` and `restore` write and read a passphrase-encrypted archive
  of the identity, both keyrings, the paired peers and the revoked tokens,
  optionally with `config.toml`.
- `entangle doctor` checks identity, configuration, keyring, peers, sandbox and the
  state of Tailscale. `entangle diag mesh` and `entangle mesh routes` report on the
  other transports.

### Daemon

- One daemon owns a socket and a state directory; a second one is refused
  (`ENTANGLE-E0868`), and so are commands that must not run beside a daemon they
  cannot ask (`ENTANGLE-E0879`). RPC clients need a token that the daemon writes at each
  start.
- A panic in core code, or a core task that ends, stops the daemon with status 70
  so that the service manager restarts it. A panic in one plugin call fails only
  that call.
- Units for systemd and launchd and a hardened container setup are in
  `packaging/` and `docker/`. They do not run `entangle init`. Without a
  `config.toml` the daemon runs no transport, so no other device can give it work
  until `entangle init` or `entangle config set mesh.local.enabled true` has run for
  the daemon's home directory and the daemon was restarted.

### Plugins

- Create, build, sign, verify, load, call and unload plugins; packages are signed
  `.tar.zst` archives. `plugins invoke`, `plugins unload`, `compute dispatch` and
  `perms` accept a plugin's name instead of its full id if only one plugin fits.
  `compute stream` needs the full id.
- Every load checks the Ed25519 signature against the keyring, which is read
  again each time. An operator can also require a cosign signature
  (`[trust] require_cosign`).
- `entangle trust revoke` stops a publisher key on this node: a running daemon
  unloads its plugins at once, running calls have 10 s to finish, and nothing signed
  with the key is accepted until `entangle trust lift`. A signed file carries the
  revocations to a paired node, whose operator confirms them.
- A plugin gets only the capabilities that its manifest declares. Loading it grants
  all of them without a question to you, except those that the tier ceiling or
  `[security] deny_capabilities` refuses. Read the manifest before you load a plugin.
- Capabilities give wasm plugins storage directories, LAN or WAN sockets and
  handles through `capability.fetch`.
- `entangle perms list` shows the grants of loaded plugins and `entangle perms
  revoke` withdraws one. When this takes effect is listed under
  [limits](#limits-of-what-exists), row "Revocation of a
  capability".
- Loading a new version of a loaded plugin that declares more capabilities or a
  higher tier is refused with a list of the differences (`ENTANGLE-E0781`) until you
  pass `--accept-new-capabilities`.
- Loaded plugins come back after a restart. A new version replaces a loaded one
  while running calls finish on the old one. Lazy activation, idle teardown and a
  cache of compiled components exist. While the daemon is idle it compiles installed
  packages ahead of their first load, within limits for their size.
- `entangle security set-max-tier` saves a new tier ceiling before it applies it.
  Lowering it unloads the plugins above it, after a question or with
  `--force-unload`. A call or stream of a wasm plugin that runs on a network grant is
  stopped at once (`ENTANGLE-E0511`). Other running calls get a drain time (10 s by
  default) and are then stopped. The unloaded plugins are added to
  `[plugins] disabled`. To use one again, raise the ceiling, run
  `entangle plugins enable` and load it.
- Native plugins run in a sandbox (`docs/operations.md` §12). On Linux it consists of
  Landlock, seccomp, user and network namespaces, `no_new_privs`, and limits on memory,
  processes, file size and CPU time. On macOS it is a Seatbelt profile, which was not
  tried on a Mac; CPU time and file size are limited there, memory and the number of
  processes are not. With `net.lan` or `net.wan` they reach
  only the destinations that were granted, through a proxy of the daemon. A host
  without a sandbox primitive refuses them (`ENTANGLE-E0700`), and a host that cannot
  enforce a network grant refuses the plugins that have one (`ENTANGLE-E0672`), unless
  the operator allows it.
- `plugins/docker` lets an agent list containers, read logs, and run, start, stop
  and remove its own containers from images that the operator named. Without a
  `docker.toml` that names images, no image runs. It reads the logs of its own
  containers; `logs = "all"` adds those of every container on the host. Only callers
  on the same node can use it: a task from a peer is refused.
- Installs work from the catalog, an OCI registry, a mirror, an `https://` URL, a
  file, or an offline pack (`entangle pack`). Downgrades need a flag.
- With the default build options, the same source and signing key give the same
  package bytes wherever the checkout is. With `plugins build --cosign` the bytes
  differ at every signing, and `--threads` above 1 can give other bytes than the
  default. Packages built on different hosts have not been compared yet.
  `plugins verify --rebuild [--clone]` compares a rebuild with the package.

### Pairing and trust

- Two devices pair with a 6-digit code over the network, or by copy and paste.
  Each side shows both fingerprints, and both users must agree; if one refuses,
  neither device stores anything. Each side issues the other a capability token.
- With `mesh.tailscale` enabled on both, devices also find each other on the tailnet
  to pair. Tests cover this with a stand-in for Tailscale and, in
  `scripts/acceptance`, with a private tailnet.
- A peer is `trusted`, `observer` (may connect, but neither submits nor gets work) or
  `revoked`. No command writes `observer`; it is set in `peers.toml`.
- Changes of `peers.toml`, `revoked-tokens.toml` and `keyring.toml` take effect
  without a restart. A file that exists but cannot be read denies everything it
  governs.
- Each remote request carries a copy of the token that is limited to this request
  and expires within 60 s. `peers remove`, `mesh untrust` and `mesh revoke` revoke
  the token.

### Transports

| Transport | Reaches | Listens |
|---|---|---|
| `local` | paired devices found over mDNS on the LAN, over QUIC | while at least one peer is trusted, or `iroh` is on too |
| `iroh` | paired devices whose address is in `[scheduler] peers`, or that sent an address with a relay when they were paired; directly or over a relay | always |
| `tailscale` | peers on the same tailnet, found by asking online nodes | always, also while the tailnet is down; connections from addresses outside the tailnet ranges are closed unread |

- The configuration that `entangle init --non-interactive` writes by default
  (`transports = ["local"]`) carries work between two paired nodes. A test with two
  daemons covers this. Without that option `init` asks, and the default answers turn on
  no transport. A daemon without `config.toml` runs no transport either.
- `tailscale` runs only with `[mesh.tailscale] enabled = true` and `"tailscale"` in
  `[mesh] transports`; `entangle config set mesh.tailscale.enabled true` sets both.
  It needs Tailscale 1.62.0 or newer, and listens on TCP port 41643 on all
  interfaces unless `port` or `bind-ip` is set. Discovery and outgoing work need an
  active tailnet.
- The scheduler tries the transports in the order of `[mesh] transports`.
  `[mesh] preferred` and `[mesh.overrides]` change it. It moves on only when
  connecting fails.
- With `iroh` on, the daemon also listens on IPv6 and asks the router (UPnP, PCP,
  NAT-PMP) to forward a UDP port to it. `[scheduler] port_mapping = false` turns the
  request to the router off.
- A transport that does not start is tried again. Unlisted peers are refused after
  the handshake, and the number of connections is limited. With `acl-mode =
  "trust-tailnet"` unlisted peers on the tailnet may connect, but they cannot run
  work.

### Remote work

- `entangle compute dispatch` runs a task on this node or on a paired one until the
  task's own deadline, at most 5 minutes on a paired one. The nodes report their
  hardware, load, cost and loaded plugins about every 20 s. A task goes to a node that
  has the plugin and what the task asks for, a free node before a busy one, and to this
  node if nothing else decides. If no node can run it, the error names what each one
  lacks (`ENTANGLE-E0404`).
- A worker that sends nothing for a third of the task's timeout (at least 6 s, at
  most 20 s) counts as lost, and the task is retried, at most 3 attempts in all by
  default (`--max-attempts`). A task that a worker answered
  with an error, or that ran into its timeout, is not retried. A missed deadline
  cancels the work.
- A peer listed in `[scheduler] peers` stays a candidate while it is switched off. A
  task placed on it is retried on another worker and fails with `ENTANGLE-E0402` if
  there is none.
- Slow tasks can get a backup copy (`[scheduler] speculation`, off by default).
- A task or stream can ask for cores, memory, a GPU backend, an NPU, custom resources
  that nodes declare, and one build of the plugin by its digest. Its token is bound to
  these, and the worker checks them before it runs anything.
- `--workload a|a-federated|b|b-federated|c` sets presets for `compute dispatch`;
  `compute stream` accepts only `a`. With `c`, a test whose plugin fails runs once more,
  and the result says if it was flaky.
- `entangle compute stream` runs a streaming plugin on one node, with flow control
  and signed chunks. A node runs at most 64 streams at once, 16 of one peer.
- `entangle image dehaze` spreads the tiles of a photo over this machine and the
  trusted peers and can resume a batch.
- Integrity policies: `Deterministic` (majority of equal hashes from distinct
  workers), `SemanticEquivalent` (a signed metric plugin compares the outputs) and
  `TrustedExecutor` (the nodes that the task names, or else the list in
  `[compute.peers] trusted`). A `Deterministic` task is refused if the plugin declares
  side effects or its component imports a clock or random numbers. A peer with several
  faults gets no task of that policy for 24 h; this reputation is kept over a restart.
- By default 1 % of the results accepted under the first two policies are selected to
  be checked again. These checks can lower a peer's reputation; they never change a
  result that was already returned. There is no check if this
  node's own plugin runtime produced the output or agreed with it, if no other
  executor is available, or if 4 checks run already (the default of
  `spot_check_max_concurrent`).

### Agents

- `entangle agent run claude-code|codex|opencode` starts the agent with its MCP
  servers behind a gateway for this session: bearer token, allow and deny rules,
  one audit file per session.
- The gateway covers the servers of every configuration file that these agents were
  found to read, except those named under limits.
- Servers from project files need consent. The first session of an agent and
  configuration file lists your own servers and records them as approved without
  asking; servers that are new or changed after that need consent.
- On Linux with Landlock and seccomp the agent runs in a sandbox that limits files,
  socket families, Unix sockets and namespaces. With network namespaces it reaches only
  the gateway, the API hosts of the agent and the hosts that you allow (`--allow-host`,
  `[agent] allow_hosts`); refused destinations are listed at the end of the session.
  `--net open` and `--no-sandbox` turn these limits off.
- The end of a session names the settings, hooks and servers of the agent that
  changed during it.
- A remote MCP server can get its request headers from a command that the gateway
  runs outside the sandbox, with the same consent as the server. This was tested with
  a mock server only.
- `--entangle-tools` offers the loaded plugins as tools.

### Observability

- Prometheus metrics (HTTP endpoint off by default; `entangle metrics` works
  without it), OTLP/HTTP traces without plugin output unless the operator turns
  that on, `entangle logs`, `entangle trace task`, `entangle diag mesh|pair`.
- `entangle logs gateway` reads the audit files of agent sessions and needs no
  daemon.

## Limits of what exists

| Area | Limit |
|---|---|
| Tested hosts | bubblewrap ran only in a virtual machine with a kernel without Landlock. Seatbelt and macOS log rotation have not run on a real host in this work. Hole punching between real home routers, and a real second machine, have not been tried |
| Wasm plugins | Tier 1 to 3 only. The interface functions `init`, `activate`, `idle` and `shutdown` are not implemented. After a hot reload, calls to the old version's id run the new version |
| Native plugins | A program that ignores the proxy variables has no network, and there is no UDP. The proxy does not look into TLS, and a granted host can be used to carry data out. Memory, CPU time and the number of processes are limited for a whole call only where systemd gives the daemon a control group. Elsewhere memory and CPU time are limited for each process, and the number of processes only on Linux 5.14 or later for a daemon that does not run as root. The size of each file is limited, the disk use of all files together is not. The control group limits for memory and processes have not run on a kernel yet. One-shot calls only |
| Installing plugins | There is no review of the capabilities when a plugin is loaded for the first time |
| Faults | A panic in work that a plugin call handed to another thread, or in the host while a metric plugin compares results, stops the daemon instead of failing the call. If a background loop of the daemon ends, the daemon ends too, with status 70 |
| Revocation | It is local: other nodes are not told; revoked publisher keys can be carried over as a signed file. `keyring remove` does not stop loaded plugins, `trust revoke` does. A task that runs when its submitter loses its trust runs to its end. A stream ends within seconds (`ENTANGLE-E0372`, or `ENTANGLE-E0648` over `tailscale`) |
| Revocation of a capability | For wasm plugins, `capability.fetch` is refused at once and a running call that has network access is stopped within about 50 ms. Storage is withdrawn from the next call on. A native plugin is refused from its next call on; a call that already runs keeps its access. The grant returns when the plugin is loaded again; `deny_capabilities` denies for good |
| Pairing | Over the network both devices need the same version of the pairing protocol. `--yes` accepts the fingerprints without a question. If the device that enters the code cannot store the pairing at the very end, the other one keeps its entry and says so; pair again then. `entangle pair` uses the relays that the daemon may use, and none without `iroh`; `entangle pair --manual` uses no network. Tokens from pairing have no expiry date |
| `iroh` | A peer is found by a configured address, or by the address with a relay that it sent when the two were paired over the network, not by its node id. If the peer moves to another relay later, pair again or configure its new address. Relay fallback was tested with a local relay. By default the daemon uses the public relays of n0, the company behind iroh, while `iroh` is on; `relay_urls` names others and `relay = false` turns relays off |
| Placement | Bandwidth is not measured, so `--network-bps` has no effect. A worker compares what a task asks for with its hardware; it does not reserve it and does not check the custom resources that its operator declares. `task_slots` is advice: a full node still runs what it is given. Until its first report, and for as long as it runs a version without reports, a peer counts with its mDNS advert or as one core without memory or accelerators. The plugin must already be loaded on the node |
| Version mix | Nodes with different wire versions of the scheduler (now 4) or of streams (now 2) refuse each other's work (`ENTANGLE-E0330`, `ENTANGLE-E0360`). Update all nodes of a mesh together |
| Streams | One node, started from the CLI and not through the daemon, without a retry by the CLI |
| Integrity | `Attested` and `require_attested_inputs` need TEE hardware; `Attested` returns `ENTANGLE-E0304`. Reputation is not shared with other nodes and not part of a backup. Limits of the checks: `docs/operations.md` §11 |
| Agent sandbox | An additional protection. Do not rely on it alone for an agent that you do not trust. MCP servers run outside it. Without Landlock there is no limit on files, and without network namespaces (Ubuntu 23.10 and later need an AppArmor profile) the limit on hosts is incomplete; the agent then starts with a warning, unless `--require-sandbox` is given. On macOS the agent is confined only with `--require-sandbox`, by a Seatbelt profile that it can go around and that was not tried on a Mac. The CPU time of a whole session is limited for certain only with `--sandbox-cgroup` on Linux 6.12 or later. The lists of API hosts for Codex and OpenCode were not checked against a running session. It was tried with test programs, not with a full interactive session |
| Agent gateway | It does not cover servers that Codex plugins bring or that `/etc/opencode` configures; the session names them. The MCP servers of Claude Code plugins and claude.ai connectors are turned off during a session. The gateway does not log in with OAuth, so servers that need this may refuse its requests. Aider, Cline and Continue are refused (`ENTANGLE-E0689`) |
| Image dehazing | The speed-up over several machines was not measured. Camera RAW needs LibRaw and was tested with a stand-in converter |
| Local inference server | `[runtime.inference]` and its client exist, are off by default and are not connected to streams, so peers cannot use a model. On Linux a server that runs as another user than the daemon or root must be named with `server_uid`; on macOS this is not checked |
| Cosign for plugins | Tested with a stand-in program only |
| Backup | Plugins, their data, the publisher keys made with `entangle keys gen` (`~/.entangle/publishers/`) and the revocations of publisher keys (`revoked-publishers.toml`) are not in the archive; copy that file too, or revoke the keys again after a restore. `config.toml` is only with `--include-config` |
| Logs and traces | The daemon's buffers are in memory and are empty after a restart |
| Reproducible packages | Native packages are compared only on the same kind of host. WIT written inline in Rust macros is not checked for exact versions |
| Changing settings | `config reload` applies only `max_tier_allowed`. `[plugins] disabled` is read again at each plugin load. Other daemon settings need a restart |
| Windows | WSL2 only, and no CI job runs there |

## Not built yet

Planned. If a part of an item exists already, the item says so.

**Plugins and installation**

- Revocations of publisher keys that reach paired nodes by themselves, as a proposal
  that their operator confirms. Today they are carried over as a file
- Review and consent before the first install of a plugin. For a new version of a
  loaded plugin, added capabilities need a flag already
- Keeping the old package until the new one has loaded; `entangle audit diff`, which
  compares two versions
- Grants that a plugin requests while it runs and the operator approves or denies
- The lifecycle functions of the plugin interface, tier-4 wasm plugins, one memory
  limit for all calls together, and `[limits]` in the manifest of wasm plugins
- A limit on the disk use of all files of a native plugin, and a share of the CPU
  time instead of a total
- A list of allowed Unix sockets for agents. Today `--allow-unix-sockets` opens every
  socket that has a path
- Streaming native plugins
- Plugins that send a task to a paired peer or call a tool of an agent session
- `entangle upgrade`, deb and rpm packages, a riscv64 build

**Mesh**

- Expiry and renewal of pairing tokens; measured membership
- Replacing the identity key of a node while keeping its pairings
- Dialling a peer by node id through a lookup service that the operator chooses
  (off by default, none preset)
- Relaying by a node that is on two transports (off by default). The token checks
  for it exist
- `mesh status`, `mesh routes` and `diag mesh` that show since when a peer is
  reachable

**Scheduler**

- Streams through the daemon with choice of the worker, retry and a transcript that
  can be verified
- Large inputs and components sent by digest between paired nodes
- Running a Rust test suite over the mesh
- A local inference server offered as a stream to trusted peers
- Agent sessions that use tools of a plugin on another node

**Operation and project**

- Backup of plugins and their data, and further checks in `restore`
- Clearer remedies in the messages of `init`, `wrapper` and `doctor`
- One stable code for every error, listed in one document
- Reviews of dependencies by this project. cargo-vet runs in CI with the audits of
  other organisations; for most dependencies `supply-chain/` records an exemption,
  which is not a review
- Corrections to the specification: it still describes parts of this list as if they
  existed

**No work is planned at present for:** `Attested` integrity (no TEE hardware to test on),
native Windows, shared reputation, adapters for Aider, Cline and Continue, a
plugin mirror run by the project.

## Release pipeline

No release exists. The release workflows have not run for a tag, no release key was
generated, and `install.sh` and Homebrew need a published release.

| Workflow | Purpose |
|---|---|
| `ci.yml` | fmt, clippy, tests (Ubuntu 24.04 on x86_64 and ARM, macOS 15 on ARM and Intel), wasm and fixture builds, tests and one call of every catalog plugin, docs and links, cargo-deny, trust footprint, container smoke test, release scripts. Runs for pushes to `main` and for pull requests |
| `release.yml` | for a `v*` tag: builds four targets, each on two machines, compares them, signs them with cosign and creates a draft |
| `publish-release.yml` | started by hand: checks that the commit is on `main`, its CI results, current advisories, the files and both signatures, then publishes the draft and the container image |
| `reproducibility.yml` | package reproducibility on one host and across macOS 15, Ubuntu 22.04 and 24.04 |
| `advisories.yml` | daily check of every lockfile against the RustSec database |
| `acceptance.yml` | weekly, on x86_64: the acceptance scripts of `docs/testing.md` |
| `bus-factor.yml` | weekly; fails by design while each role in `docs/maintainers/roles.toml` has one holder |

A release also needs a rotation note that is at most 35 days old and names two
holders for each role.

`tests/fixtures/biscuit6-dalek2` holds keys, signatures and tokens that an earlier
build of this repository made for tests. The tests of six crates check with them that
such files still work. The private keys there protect nothing; a secret scanner may
report them.

## Read next

- [`README.md`](README.md)
- [`docs/install.md`](docs/install.md)
- [`docs/tutorial.md`](docs/tutorial.md)
- [`docs/operations.md`](docs/operations.md)
- [`docs/architecture.md`](docs/architecture.md)
- [`CHANGELOG.md`](CHANGELOG.md)
