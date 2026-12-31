# Status

Snapshot of the code on `claude/pensive-darwin-8e8jd5` at commit `e730112`.
`main` is still at `43cdef5`, the commit this work started from. Nothing is
tagged or released.

## Build health

| Commit | Check | Result |
|---|---|---|
| `9e85c3b` | complete test suite (`cargo nextest`) | 2,510 passed, 0 failed, 9 skipped |
| `9e85c3b` | doc tests | 5 passed |
| `e730112` | clippy and rustdoc, warnings are errors | clean |
| `e730112` | tests of the 12 crates changed since `9e85c3b` | 1,987 passed, 0 failed |
| `43cdef5` | complete test suite, for comparison | 624 passed, 0 failed, 28 ignored |

What these numbers do not cover:

- The complete suite on `e730112` was still running when this file was written.
- All results come from Linux. Continuous integration on macOS and on ARM has
  not run on this branch.
- The work merged since `ee12512` is still being reviewed independently.
- No test ran on several physical machines. Tests with two nodes run two daemons
  or two endpoints on one machine.
- The ignored tests need two terminals or a network with real multicast (pairing
  and mDNS discovery).

The trust footprint (`cargo xtask loc-budget`, CI job `trust-footprint`) is
19,127 lines of a budget of 25,000. The workspace, CI and the plugins pin Rust
1.91.1.

## Acceptance matrix (architecture.md §16)

- §16 defines 35 IDs. Each has at least one test that is not ignored and not a
  stub.
- `atc_matrix_full_coverage` in `crates/entangle-atc-matrix/tests/matrix.rs`
  enforces this as a normal test. It scans `crates/`, `plugins/` and `tools/`
  for functions named `atc_<group>_<n>_...`.
- The matrix counts tests. It does not show that a CI job passed.

For two IDs the local test checks less than the ID states:

| ID | Local test | The rest |
|---|---|---|
| ATC-PKG-2 | checks the workflow file | the build on three hosts runs only in `reproducibility.yml` |
| ATC-REL-1 | uses a fake `cosign` program | real cosign runs only in the job `sigstore-attest` of `release.yml`, for a pushed `v*` tag; no tag exists |

## Crates

30 workspace members: 29 crates under `crates/` and `tools/xtask`.

| Crate | Purpose |
|-------|---------|
| `entangle-types` | Tier, PluginId, PeerId, Task, IntegrityPolicy, resource types, error codes |
| `entangle-manifest` | `entangle.toml` schema and tier/capability validation |
| `entangle-fsutil` | Atomic writes, advisory locks, change stamps and bounded reads for the state files that the daemon and the CLI share |
| `entangle-signing` | Ed25519 publisher signing, BLAKE3 hashing, keyring, cosign verification, Shamir split/combine |
| `entangle-wit` | WIT packages `entangle:plugin@0.1.0` and `entangle:integrity@0.1.0` (the `metric` interface) |
| `entangle-sdk` | Guest-side helpers and the `entangle_plugin!` macro |
| `entangle-host` | Wasmtime + WASI 0.2 host; `capability.fetch`, WASI preopens, socket rules with pinned DNS |
| `entangle-broker` | Capability broker: deny by default, audit log, grants and live revocation, `CrossNodePolicy` |
| `entangle-ipc` | In-process pub/sub bus (broadcast channels, topic globs) |
| `entangle-core` | Shared kernel utilities; fault isolation (panic hook, core-task supervisor) |
| `entangle-aot` | On-disk AOT compilation cache for wasm components (keyed MAC per entry, safe fallback to compiling, GC); the only crate that loads precompiled code, hence its own `unsafe` boundary |
| `entangle-runtime` | Kernel: manifest, signature, broker, host; integrity validation; metric loader; native plugin launch |
| `entangle-sandbox` | OS sandbox for tier-5 plugins: Landlock, user and net namespace, seccomp, `no_new_privs`, rlimits, process groups; bubblewrap and Seatbelt profile generation; subprocess supervisor |
| `entangle-rpc` | Typed JSON-RPC 2.0 client for the daemon socket |
| `entangle-mesh-local` | mDNS-SD discovery on `_entangle._udp.local`; hardware detection (memory, GPU backend and VRAM, NPU) for adverts |
| `entangle-mesh-iroh` | Iroh QUIC transport, identity-bound, with admission by peer key and optional relays. The daemon serves the scheduler and stream protocols; the names for control, agent, blobs and docs are defined but not served |
| `entangle-mesh-tailscale` | Tailscale transport: liveness polling, authenticated key exchange, sealed frames, source filter, connection caps, protocol multiplexing, framed streams |
| `entangle-oci` | OCI registry client (token and basic auth, digest and size checks), push and pull, signed mirror listings |
| `entangle-peers` | Persistent peer allowlist with trust levels (`~/.entangle/peers.toml`) and revoked tokens |
| `entangle-pairing` | 6-digit code and fingerprint mutual-TOFU state machine |
| `entangle-biscuits` | biscuit-auth wrapper; templates `mesh.peer`, `compute.gpu-job`, `agent.session`, and the per-request token verifier used by remote tasks and streams; bridge tokens with a byte budget (`E0425`), which no transport uses yet |
| `entangle-scheduler` | Worker pool, placement, dispatcher, multi-transport links, integrity validation and reputation, streaming task model |
| `entangle-agent-host` | MCP config adapters (claude-code, codex, opencode), per-session gateway HTTP server |
| `entangle-inference` | Client for an OpenAI-compatible inference server on the same machine (`[runtime.inference]`); the stream server does not use it yet |
| `entangle-observability` | Tracing bootstrap, metrics registry and catalogue, OTLP/HTTP JSON exporter, trace context |
| `entangle-atc-matrix` | Cross-check of §16 IDs against test names (see above) |
| `entangle-cli` (`entangle`) | Operator CLI |
| `entangle-bin` (`entangled`) | Daemon: UDS RPC, scheduler serving over the LAN, Iroh and Tailscale, `/metrics`, maintenance loop |
| `entangle-bench` | Criterion benchmarks |
| `tools/xtask` | `cargo xtask plugin build <DIR>`, `hello-world build`, `hash-it build`, `bus-factor`, `rotation-note-check`, `loc-budget`, `commit-share`, `maintainers-check` |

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
- `entangle doctor` checks identity, configuration, keyring, peers, sandbox and
  transports.

### Daemon

- One daemon owns a socket and a state directory; a second one is refused
  (`ENTANGLE-E0868`). RPC clients need a token that the daemon writes at each
  start.
- A panic in core code, or a core task that ends, stops the daemon with status 70
  so that the service manager restarts it. A panic in one plugin call fails only
  that call.
- Units for systemd and launchd and a hardened container setup are in
  `packaging/` and `docker/`.

### Plugins

- Create, build, sign, verify, load, call and unload plugins; packages are signed
  `.tar.zst` archives. `plugins invoke`, `plugins unload`, `compute dispatch` and
  `perms` accept a plugin's name instead of its full id if only one plugin fits.
- Every load checks the Ed25519 signature against the keyring, which is read
  again each time. An operator can also require a cosign signature
  (`[trust] require_cosign`).
- Capabilities are denied by default. Wasm plugins get brokered fetch, storage
  directories and LAN or WAN sockets. `entangle perms list|revoke` works on a
  running plugin; `deny_capabilities` denies for good.
- Loaded plugins come back after a restart. A new version replaces a loaded one
  while running calls finish on the old one. Lazy activation, idle teardown and a
  cache of compiled components exist.
- `entangle security set-max-tier` saves a new tier ceiling before it applies it.
  Affected plugins get a drain time (10 s by default) and are then stopped.
- Native plugins run in a Linux sandbox: Landlock, seccomp, user and network
  namespaces, `no_new_privs`, resource limits. A host without a sandbox primitive
  refuses them (`ENTANGLE-E0700`) unless the operator allows it.
- `plugins/docker` lets an agent list containers, read logs, and run, start, stop
  and remove its own containers from images that the operator named.
- Installs work from the catalog, an OCI registry, a mirror, an `https://` URL, a
  file, or an offline pack (`entangle pack`). Downgrades need a flag.
- The same source gives the same package bytes wherever the checkout is.
  `plugins verify --rebuild [--clone]` compares a rebuild with the package.

### Pairing and trust

- Two devices pair with a 6-digit code over the network, or by copy and paste.
  Each side shows both fingerprints. Each side issues the other a capability
  token.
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
| `iroh` | peers whose address is in `[scheduler] peers`, directly or over a relay | always |
| `tailscale` | peers on the same tailnet, found by asking online nodes | while the tailnet is active |

- The default configuration (`transports = ["local"]`) carries work between two
  paired nodes. A test with two daemons covers this.
- The scheduler tries the transports in the order of `[mesh] transports`.
  `[mesh] preferred` and `[mesh.overrides]` change it. It moves on only when
  connecting fails.
- A transport that does not start is tried again. Unlisted peers are refused after
  the handshake, and the number of connections is limited.

### Remote work

- `entangle compute dispatch` runs a task on a paired node until the task's own
  deadline, at most 5 minutes on the worker. A worker that sends nothing for 20 s
  counts as lost, and the task is retried on another one. A missed deadline cancels
  the work.
- Slow tasks can get a backup copy (`[scheduler] speculation`, off by default).
  `--workload a|b|c` sets presets.
- `entangle compute stream` runs a streaming plugin on one node, with flow control
  and signed chunks.
- `entangle image dehaze` spreads the tiles of a photo over this machine and the
  trusted peers and can resume a batch.
- Integrity policies: `Deterministic` (majority of equal hashes from distinct
  workers), `SemanticEquivalent` (a signed metric plugin compares the outputs) and
  `TrustedExecutor`. By default 1 % of the results accepted under the first
  two are checked again. These checks can lower a peer's reputation; they never
  change a result that was already returned.

### Agents

- `entangle agent run claude-code|codex|opencode` starts the agent with its MCP
  servers behind a gateway for this session: bearer token, allow and deny rules,
  one audit file per session.
- The gateway covers the servers of every configuration file that these agents were
  found to read, except those named under limits. New or changed servers need
  consent.
- On Linux the agent runs in a sandbox that limits files, socket families and
  namespaces.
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
| Tested hosts | bubblewrap, Seatbelt and macOS log rotation have not run on a real host in this work. Hole punching between real home routers, and a real second machine, have not been tried |
| Wasm plugins | Tier 1 to 3 only. The interface functions `init`, `activate`, `idle` and `shutdown` are not implemented. After a hot reload, calls to the old version's id run the new version |
| Native plugins | `net.lan` and `net.wan` open the network as a whole, without a list of hosts. No limits on the number of processes, file size or cgroup resources. One-shot calls only |
| Faults | A panic in work that a plugin call handed to another thread stops the daemon instead of failing the call. The `tailscale` accept loops are not supervised |
| Revocation | It is local: other nodes are not told. A revoked capability grant returns when the plugin is loaded again. Removing a publisher key does not stop its loaded plugins. A task or stream that runs when its submitter loses its trust runs to its end |
| Pairing | Tokens from pairing have no expiry date. The tailnet is not searched for devices to pair; its address can be given with `--peer` |
| `iroh` | A peer is found only by a configured address, not by its node id. The relay address is copied by hand. Relay fallback was tested with a local relay. By default the public relays of n0 are used while `iroh` is on; `relay_urls` names others and `relay = false` turns relays off |
| Placement | Load and cost of a peer are not measured. Peers known only from the tailnet or the configuration count as one core without memory or accelerators. The plugin must already be loaded on the worker |
| Version mix | Nodes with different scheduler wire versions refuse each other's tasks (`ENTANGLE-E0330`); update them together |
| Streams | One node, started from the CLI and not through the daemon, without a retry by the CLI |
| Integrity | `Attested` and `require_attested_inputs` need TEE hardware; `Attested` returns `ENTANGLE-E0304`. Reputation is kept in memory and not shared. Limits of the checks: `docs/operations.md` §11 |
| Agent sandbox | Defence in depth, not a containment boundary. It does not restrict network access or local Unix sockets, MCP servers run outside it, and there is none on macOS. It was tried with test programs, not with a full interactive session |
| Agent gateway | It does not cover servers that Codex plugins bring or that `/etc/opencode` configures; the session names them. It performs no OAuth login. Aider, Cline and Continue are refused (`ENTANGLE-E0689`) |
| Image dehazing | The speed-up over several machines was not measured. Camera RAW needs LibRaw and was tested with a stand-in converter |
| Local inference server | `[runtime.inference]` and its client exist, are off by default and are not connected to streams, so peers cannot use a model |
| Cosign for plugins | Tested with a stand-in program only |
| Backup | Plugins and their data are not in the archive |
| Logs and traces | The daemon's buffers are in memory and are empty after a restart |
| Reproducible packages | Native packages are compared only on the same kind of host. WIT written inline in Rust macros is not checked for exact versions |
| Tier ceiling | `config reload` applies only `max_tier_allowed`; other settings need a restart |
| Windows | WSL2 only, and no CI job runs there |

## Not built yet

Planned. Nothing in this list works today.

**Plugins and installation**

- A command that revokes a publisher key, stops its plugins and exports a signed
  revocation; later, paired nodes receive it as a proposal that their operator
  confirms
- Review and consent before an install or an upgrade; keeping the old package until
  the new one has loaded; `entangle audit diff`, which compares two versions
- Grants that a plugin requests while it runs and the operator approves or denies
- The lifecycle functions of the plugin interface, tier-4 wasm plugins, one memory
  limit for all calls together, and `[limits]` in the manifest
- Limits on processes, memory, CPU and disk for native plugins and agents
- A list of allowed hosts and sockets for native plugins and agents
- Streaming native plugins
- Plugins that send a task to a paired peer or call a tool of an agent session
- `entangle upgrade`, deb and rpm packages, a riscv64 build

**Mesh**

- Pairing that either side can reject; device search on the tailnet
- Expiry and renewal of pairing tokens; measured membership
- Replacing the identity key of a node while keeping its pairings
- Dialling a peer by node id through a lookup service that the operator chooses
  (off by default, none preset)
- Relaying by a node that is on two transports (off by default). The token checks
  for it exist
- `mesh status`, `mesh routes` and `diag mesh` that show since when a peer is
  reachable

**Scheduler**

- Placement by measured load, cost, reputation and installed plugins, with this
  node as a candidate; reputation that survives a restart
- Tasks that name the digest of the component they run; all policy options in the
  CLI and in RPC; a repeated run for flaky tests in workload preset C
- Streams through the daemon with choice of the worker, retry and a transcript that
  can be verified; streams that end when trust ends
- Large inputs and components sent by digest between paired nodes
- Running a Rust test suite over the mesh
- A local inference server offered as a stream to trusted peers
- Agent sessions that use tools of a plugin on another node

**Operation and project**

- Backup of plugins and their data, and further checks in `restore`
- Clearer remedies in the messages of `init`, `wrapper` and `doctor`
- Scripts that prove recovery after a network loss or a daemon restart, and that
  check a release archive
- One stable code for every error, listed in one document
- A visible review state for dependencies. `supply-chain/` holds the configuration
  of cargo-vet, but no certifications
- A last pass over the specification, which still describes parts of this list

**Not planned in detail:** `Attested` integrity (no TEE hardware to test on),
native Windows, shared reputation, adapters for Aider, Cline and Continue, a
plugin mirror run by the project.

## Release pipeline

No release exists. The release workflows have not run for a tag, no release key was
generated, and `install.sh` and Homebrew need a published release.

| Workflow | Purpose |
|---|---|
| `ci.yml` | fmt, clippy, tests (Ubuntu 24.04 on x86_64 and ARM, macOS 15 on ARM and Intel), wasm and fixture builds, docs, cargo-deny, trust footprint, container smoke test, release scripts. Runs for pushes to `main` and for pull requests |
| `release.yml` | for a `v*` tag: builds four targets, each on two machines, compares them, signs them with cosign and creates a draft |
| `publish-release.yml` | started by hand: checks the CI results of the commit and both signatures, then publishes the draft and the container image |
| `reproducibility.yml` | package reproducibility on one host and across macOS 15, Ubuntu 22.04 and 24.04 |
| `advisories.yml` | daily check of every lockfile against the RustSec database |
| `bus-factor.yml` | weekly; fails by design while each role in `docs/maintainers/roles.toml` has one holder |

A release also needs a rotation note that is at most 35 days old and names two
holders for each role.

## Read next

- [`README.md`](README.md)
- [`docs/install.md`](docs/install.md)
- [`docs/tutorial.md`](docs/tutorial.md)
- [`docs/operations.md`](docs/operations.md)
- [`docs/architecture.md`](docs/architecture.md)
- [`CHANGELOG.md`](CHANGELOG.md)
