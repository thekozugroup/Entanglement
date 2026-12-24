# Status

Snapshot of the code on `claude/pensive-darwin-8e8jd5` at commit `080ab0b`.
Nothing is tagged or released.

## Build health

Measured on `080ab0b`:

| Check | Result |
|---|---|
| `cargo fmt --check` | clean |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean |
| `RUSTDOCFLAGS=-D warnings cargo doc` | clean |
| `cargo test --workspace` | 1552 passed, 0 failed, 10 ignored (summed over all test binaries) |

Baseline at the start of this work (commit `43cdef5`): 624 passed, 0 failed, 28 ignored.

The tests that use a reproducibility fixture key were re-run after the key
(`tests/fixtures/repro-ci-key.pem`) was committed. Before that fix, 17 tests
failed on a fresh checkout because the key was gitignored.

`cargo deny` runs in CI. Rust 1.91 or newer is required; the workspace, CI and the example plugins pin 1.91.1.

## Acceptance matrix (architecture.md §16)

- 35 IDs are defined in §16. All 35 are covered by at least one live test.
- No ID is covered only by an ignored test, and none by a stub.
- Enforcement: `crates/entangle-atc-matrix/tests/matrix.rs`, test
  `atc_matrix_full_coverage`, is a normal (not ignored) test. It scans
  `crates/`, `plugins/` and `tools/` for functions named `atc_<group>_<n>_...`.
  It fails if a §16 ID has no live test or only ignored or stubbed tests, if
  any `atc_*` test body calls `unimplemented!` or `todo!`, or if an `atc_*`
  test name does not have the `ATC-<GROUP>-<N>` shape.
- An audit compared each test with the GIVEN/WHEN/THEN of its ID and
  strengthened 9 of them.
- For two IDs the local test checks less than the ID states. The ATC-PKG-2
  test checks the workflow file; the three-host build runs only in
  `reproducibility.yml`. The ATC-REL-1 tests use a fake `cosign` script; real
  cosign runs only in the `sigstore-attest` job of `release.yml`, which runs
  on a `v*.*.*` tag push or a manual dispatch. The matrix counts live tests;
  it does not show that a CI job passed.

## Crates

30 workspace members: 29 crates under `crates/` and `tools/xtask`.

| Crate | Purpose |
|-------|---------|
| `entangle-types` | Tier, PluginId, PeerId, Task, IntegrityPolicy, resource types, error codes |
| `entangle-manifest` | `entangle.toml` schema and tier/capability validation |
| `entangle-fsutil` | Atomic writes, advisory locks, change stamps and bounded reads for the state files that the daemon and the CLI share |
| `entangle-signing` | Ed25519 publisher signing, BLAKE3 hashing, keyring, Shamir split/combine |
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
| `entangle-mesh-iroh` | Iroh QUIC transport, identity-bound; ALPNs for control, scheduler, agent, blobs, docs, stream |
| `entangle-mesh-tailscale` | Tailscale transport: liveness polling, authenticated key exchange, sealed frames, source filter, connection caps, protocol multiplexing, framed streams |
| `entangle-oci` | OCI registry client (token and basic auth, digest and size checks), push and pull, signed mirror listings |
| `entangle-peers` | Persistent peer allowlist (`~/.entangle/peers.toml`) |
| `entangle-pairing` | 6-digit code and fingerprint mutual-TOFU state machine |
| `entangle-biscuits` | biscuit-auth wrapper, bridge attenuation, cumulative byte budget (`E0425`), templates `mesh.peer`, `compute.gpu-job`, `agent.session`, and the per-request token verifier used by remote tasks and streams |
| `entangle-scheduler` | Worker pool, placement, dispatcher, multi-transport links, integrity validation and reputation, streaming task model |
| `entangle-agent-host` | MCP config adapters (claude-code, codex, opencode), per-session gateway HTTP server |
| `entangle-inference` | Client for an OpenAI-compatible inference server on the same machine (`[runtime.inference]`); the stream server does not use it yet |
| `entangle-observability` | Tracing bootstrap, metrics registry and catalogue, OTLP/HTTP JSON exporter, trace context |
| `entangle-atc-matrix` | Cross-check of §16 IDs against test names (see above) |
| `entangle-cli` (`entangle`) | Operator CLI |
| `entangle-bin` (`entangled`) | Daemon: UDS RPC, scheduler serving over Iroh and Tailscale, `/metrics`, maintenance loop |
| `entangle-bench` | Criterion benchmarks |
| `tools/xtask` | `cargo xtask plugin build <DIR>`, `hello-world build`, `hash-it build`, `bus-factor`, `rotation-note-check` |

Plugins in the repository: `examples/` has `hello-world`, `hash-it` and
`native-echo` (tier 5). `plugins/` has `compress`, `csv-stats`, `image-resize`,
`json-query`, `markdown-html`, `qr-encode`, `stream-lines`, `metric-bleu-4` and
`metric-numerical-l2-relative`.

## What works end to end

Each item has tests in the workspace; none were verified on a multi-host
deployment in this environment.

- **Identity and config:** `entangle init` with `--single-node`, `--transport`, `--headless`, a device label (`[node] label`, shown when pairing), Tailscale detection (login profiles, the shared-tailnet note, a 1.62.0 minimum version also enforced by the daemon at start), plain prompts when not on a TTY and `NO_COLOR`; it never seeds the allowlist with the node's own key and never changes a firewall (it prints the ports). `entangle config set|get|unset` edit `config.toml` in place, validated as the daemon loads it, with the spec's `mesh.*.enabled` spellings. `entangle keys gen --label [--trust]` writes a publisher keypair. `entangle install` (first run: identity, wrapper question, checksums of the agent configs it never edits), `entangle uninstall` (wrappers, leftover agent sessions, checksum report; `--purge` with confirmation) and `entangle agent host cleanup [--all]`. `entangle backup --to` / `restore --from` write and read a passphrase-encrypted archive (Argon2id, XChaCha20-Poly1305) of the identity, keyring and paired peers, optionally `config.toml`. Restore refuses to replace an existing identity without `--force`, copies what it replaces aside, and changes nothing if it fails part-way.
- **Plugins:** `plugins new|build|load|unload|invoke|list|install`; `keyring`; signed `.tar.zst` packages; `plugins verify --rebuild` compares a rebuild with the package.
- **Capability grants (wasm):** `capability.fetch` through the broker; WASI preopens `/data`, `/shared`, `/shares/<n>`; `net.lan` and `net.wan` socket rules with pinned DNS (loopback, own-host and cloud-metadata addresses refused); live revocation; operator `deny_capabilities`; `entangle perms list|revoke`. Stream plugins get the same grants.
- **Runtime lifecycle:** a panic in core daemon code, or a core task (RPC server, maintenance loop, mesh task and stream servers) ending, exits `entangled` with status 70 and one `ENTANGLE-E0787` line so the service manager restarts it (systemd unit and a launchd plist in `packaging/`); a panic inside one plugin call fails that call (`E0788`) and the daemon keeps running. Loaded plugins are recorded in `~/.entangle/plugins.state.toml` and reloaded at start through the full load path (signature, keyring, ceiling, `[plugins] disabled`); a package changed while the daemon was down is not reloaded. Compiled components are cached in `~/.entangle/aot` (keyed MAC per entry; any mismatch recompiles). Manifest `[lifecycle]` gives lazy activation and idle teardown. Loading a new version of a loaded plugin hot-reloads it: in-flight calls and streams finish on the old version, new calls go to the new one, an optional `migrate` export runs first, and more capabilities, a higher tier or a downgrade need `--accept-new-capabilities` / `--allow-downgrade`.
- **Tier-5 native plugins:** run under the Linux sandbox. The runtime-kind check (ATC-MAN-3) and the install-time tier ceiling check (ATC-MAN-4, no state change on refusal) are tested. `[security] allow_unsandboxed_native` exists.
- **Max tier and wrapper:** `entangle security set-max-tier` and `entangle config reload` apply a new ceiling to the running daemon. Lowering it drains in-flight calls and streams of the affected plugins before unloading them, and adds them to `[plugins] disabled` in `config.toml`. The daemon (re-reading the list before each load) and the CLI's local kernel refuse to load a plugin on that list, including metric plugins; `entangle plugins enable <id>` and `disable <id>` edit the list, and `enable` is refused above the ceiling. Audit codes: `W0214`, `I0215`, `I0216`, `I0217`. `entangle config validate` only checks the file. `config reload` applies only `max_tier_allowed`; other settings need a restart. `entangle wrapper enable`, `disable`, `status`, `repair`; `doctor` detects shadowing.
- **Pairing:** 6-digit code over the network, with a terminal QR code and the full SHA-256 fingerprint of the peer, explicit messages for an expired code and a fingerprint mismatch (with a docs link) and, when no transport reaches the peer, the transports tried; `entangle diag pair` reports what pairing needs on this host. `entangle mesh routes` shows per trusted peer which transports the router can use and which it would pick. On acceptance each side mints a `mesh.peer` capability token for the other and both store the token they received; a pairing that fails after the exchange revokes the token it sent. A race where the responder closed the connection before its last frame was delivered is fixed (36 of 100 runs failed under load before, 0 of 100 after).
- **Transports:** `mesh.local`, `mesh.iroh`, `mesh.tailscale`. Per peer the scheduler tries local, then tailscale (only when active), then iroh; `[mesh] preferred` and `[mesh.overrides]` change the order. It falls back only when a connect fails. The transport label appears in metrics and `diag`.
- **Remote one-shot tasks:** `entangle compute dispatch`, gated on the peer allowlist and a capability token.
- **Failure handling:** a task whose worker crashed or was lost after the request was sent is retried within its deadline on another eligible worker, after a cancel to the first; a transport request timeout, a refusal, an integrity mismatch or a plugin error is final. Speculative backup copies for slow tasks (`[scheduler] speculation`, off by default): the first valid result wins and the other copy is cancelled; for replicated tasks a backup only replaces the slow replica. Streams restart from their input when they fail before delivering a chunk (after delivery only if the task opts in, with an attempt epoch on re-delivered chunks); stall reactions are preempt, extend and preempt-and-reassign, and a producer that stalls repeatedly or after half its output loses reputation (credit stalls and waiting for the submitter's input do not count). A `Deterministic` task for a plugin whose verified manifest declares non-determinism is refused at submit (`ENTANGLE-E0470`). `--workload a|b|c` presets on `compute dispatch` and `compute stream`; explicit flags win. Placement uses the NPU seen over mDNS and measured round-trip times (a worker that does not answer probes ranks last). Metric plugin `metric-embedding-cosine`; `TrustedExecutor` results record the executed component's digest.
- **Capability tokens on remote paths:** every task frame (including spot-check re-runs) and stream `Open` carries an attenuation of the `mesh.peer` token the worker issued at pairing: expiry within 60 s, a fresh nonce, a binding to the request. The worker checks root key, presenter, capability, expiry, binding, replay cache and the local revocation set before any work (`ENTANGLE-E0450`..`E0463`). `entangle peers list` shows which peers hold a token; `peers remove`, `mesh untrust` and `mesh revoke` revoke the token this node issued. `[trust] require_capability_tokens` (default true) can be set to false for peers paired before tokens existed; re-pairing is the upgrade path. Revocations are local: there is no revocation gossip.
- **Integrity:** `Deterministic` (majority hash quorum across distinct workers), `SemanticEquivalent` (signed metric component, metric runs on the verifier, output-size guard before the metric loads), `TrustedExecutor`, policy hash envelope (`INV-INT-1`), `PolicyMutation` rejection, per-peer per-policy reputation (EWMA). Layer-2 replay spot-checks (1% of accepted `Deterministic` and `SemanticEquivalent` tasks by default, `[scheduler] spot_check_probability`) re-run a task after its result is returned, preferring the submitter's own kernel; a confirmed mismatch lowers the reputation of the replicas behind the accepted output. They detect, they do not prevent: the returned result is never changed. A lone remote checker cannot get honest replicas penalised: a tie-breaker re-run decides, and a checker that is outvoted loses reputation. Known limits are in `docs/operations.md` §11.
- **Streaming tasks:** credit flow control, heartbeat with `PeerLost` after three missed pongs, signed chunks bound to the request, total-byte and chunk-count caps, partial-result policies. The daemon serves ALPN `entangle/stream/1` over Iroh and Tailscale. `entangle compute stream` uses the dispatcher's router (local, then tailscale, then iroh; `[mesh] preferred` and `[mesh.overrides]`; fallback only on connect failure, never after `Open` is sent). Stream invocations get a `plugin.invoke` span and `entangle_plugin_streams_total{plugin,outcome}` plus a duration histogram.
- **Agents:** `entangle agent run` for claude-code, codex and opencode with a session-scoped config; the gateway authenticates a bearer token, applies allow/deny policy, writes an audit record, and starts stdio downstream servers with connection and size limits. HTTP (`url`) downstream servers are proxied over Streamable HTTP (JSON or SSE replies, `Mcp-Session-Id`, per-route request-id remapping, cancellation on timeout, no redirects, https only except loopback); the gateway's bearer token is never forwarded. Legacy `type: "sse"` servers are refused with `ENTANGLE-E0664`. Every HTTP server from the project's own config needs consent. Servers from the project's own config need consent (`--trust-project-servers`). On Linux the agent process runs in an OS sandbox: a Landlock allowlist (the project directory read-write, the session directory, the agent's own state and install paths), a seccomp filter (socket families, namespaces, `io_uring`, terminal keystroke injection), `no_new_privs` and rlimits; `--no-sandbox`, `--require-sandbox`, `--sandbox-read`, `--sandbox-write`. It is defence in depth, not a containment boundary: network access is unrestricted and local Unix sockets (D-Bus, ssh-agent, tmux, X11, Docker) stay reachable. The daemon's RPC socket now requires a per-start token from `~/.entangle/sock.token`, which a sandboxed agent cannot read. A session in `$HOME` or `/` is refused; a user-level MCP server that is new or changed since the last session needs confirmation (`--trust-new-servers`). `--entangle-tools` adds a built-in gateway server that exposes loaded plugins as MCP tools under the same policy and audit. `entangle agent run aider|cline|continue` is refused with `ENTANGLE-E0689`.
- **Observability:** `/metrics` (disabled by default, loopback by default), `entangle metrics`, OTLP/HTTP JSON traces (`http://` endpoints only), `traceparent` on the scheduler wire, `entangle diag mesh [--probe]`. `entangle logs <plugin|scheduler|mesh|gateway|daemon> [--follow] [--filter] [--level] [--since] [--json]` reads bounded in-memory log buffers in the daemon (plugin stdout, stderr and `log` calls per plugin; tracing events per subsystem), with secrets redacted by field name and pattern and control characters escaped. `entangle trace task <id>` prints a task's span tree from a bounded in-daemon span store (spans another node recorded stay on that node). Buffers are not persisted. `cargo xtask loc-budget` (CI job `trust-footprint`) keeps the trust footprint under 25k lines: 15,854 counted, including `entangle-runtime`, `-aot`, `-sandbox` and `-biscuits`. A 10,000-case property test checks tier monotonicity (spec §4.3).
- **Distribution:** `plugins publish|tags|install oci://...`; `plugins mirror-sign` writes signed mirror listings (they expire, 7 days by default) with separate mirror keys (ATC-MIR-1/2); reproducible archives and provenance; `Cargo.lock` is required. `plugins install` also takes an `https://…/<name>-<version>.tar.zst` URL with a detached `.sig` (verified against the keyring before anything is unpacked; the signature covers the plugin id, and the URL's name and version must match or `--expect` must name them), a local `.tar.zst`, and an `.entanglepack` made by `entangle pack` for offline installs (keys in a pack are trusted only when `--trust-pack-keys` lists their fingerprints; a pack installs all-or-none). Every install path refuses a downgrade without `--allow-downgrade`; OCI installs pin the publisher per repository on first install. `entangle mirror set|get|unset` configures a mirror that is tried before the origin, with no mirror host built in; a mirror that serves the wrong package falls back to the origin. Mirror listings older than the newest one seen for a repository and key are refused, as are future-dated ones. `plugins build` refuses floating WIT imports, a toolchain that is not pinned to an exact version or is not the compiler in use, and compiler wrappers; `--threads N` warns that the archive is then not bit-stable; native plugin archives are reproducible on one host.
- **Release tooling:** `entangle release verify` (Ed25519 release key and cosign, with the cosign identity pinned to the tag being verified: `--tag` or inferred from the artifact name), `release key split|combine` (Shamir secret sharing, 2-of-3 by default), `cargo xtask bus-factor`, `cargo xtask rotation-note-check`, `.github/workflows/reproducibility.yml`. CI builds for `wasm32-wasip2` in the test job.

## Not done / deferred

| Item | State | Reason |
|---|---|---|
| `Attested` integrity | Returns `ENTANGLE-E0304` | Needs TEE hardware (SEV-SNP, TDX, Apple); none is available to test |
| Native Windows | Not started (Phase 5); WSL2 only | AppContainer and Job Objects do not give the same rigor as Landlock/Seatbelt without further work |
| bubblewrap and Seatbelt paths | Profiles generated and unit-tested; not run on a real bubblewrap or macOS host in this work. `crates/entangle-sandbox/tests/seatbelt_smoke.rs` runs `sandbox-exec` and compiles only on macOS (CI macos-14 test job); no result from it is recorded here | No macOS or bubblewrap host was used in this work |
| Cross-host reproducibility, real cosign | Run only in CI workflows | `reproducibility.yml` needs macos-14, ubuntu-22.04 and ubuntu-24.04 runners; real cosign runs in `release.yml` on a `v*.*.*` tag or manual dispatch, and no tag exists |
| Capability revocation | Lasts until the plugin is loaded again; daemon restarts re-apply it | `deny_capabilities` is the permanent setting |
| Runtime lifecycle gaps | Panics on Tokio's blocking pool (for example inside WASI filesystem calls) exit the daemon instead of failing the call; the `mesh.tailscale` accept loops are covered by the panic hook but not supervised; the WIT `init` / `activate` / `idle` / `shutdown` exports are not implemented; after a hot reload, calls addressed to the old version's id run the new version | Not implemented |
| Distribution gaps | The downgrade check looks only at the destination directory and `~/.entangle/plugins/<name>`; the WIT pin check does not cover WIT written inline in Rust macros or a component's binary imports; native archive reproducibility is not claimed across hosts; no project mirror is hosted, so none is configured by default | Not implemented |
| Native plugin limits | No `RLIMIT_NPROC`, `RLIMIT_FSIZE` or cgroups | Not implemented; a plugin can fork or fill its writable directory |
| `net.wan` for native plugins | No per-host allowlist | Not implemented |
| `entangle upgrade` | Command does not exist | Not implemented |
| Bus-factor check | Fails by design | One holder per role in `docs/maintainers/roles.toml` |
| Published release | None | `install.sh` and the Homebrew formula need a `v0.1.0` tag |
| Reputation gossip | Not implemented | Not started |
| Agent integration gaps | The agent sandbox was exercised with test programs and `claude --version` only, not a full agent session (an agent that rewrites a state file in `$HOME` by rename would be denied; use `--sandbox-write` or `--no-sandbox`); no network-egress restriction; local Unix sockets other than the daemon's stay reachable; no agent sandbox on macOS; Aider, Cline and Continue adapters are deferred (config formats not confirmed); the built-in `entangle` tool server has no remote dispatch and a generic input schema; agent hosts are not installed as tier-5 plugins, so the spec's install prompt and broker-granted agent capabilities do not apply | Not implemented |
| Scheduler failure-handling gaps | A remote task that outlives the transport's 30 s request timeout fails with `ENTANGLE-E0432` and is not re-run (the task's budget is not passed down to the transport); the Workload C preset's "rerun on flake" is not implemented; the `image-ssim` metric and `require_attested_inputs` do not exist | Not implemented |

`main` itself is still at `43cdef5`, the baseline; the work in this file is on
branch `claude/pensive-darwin-8e8jd5`.

## Release pipeline

- `.github/workflows/ci.yml` — fmt, clippy, tests (ubuntu-24.04 and macos-14, with the `wasm32-wasip2` target), hello-world wasm build, metric-plugin and fixture rebuilds, docs, cargo-deny, Docker smoke build.
- `.github/workflows/release.yml` — matrix build, provenance, cosign, GitHub Release.
- `.github/workflows/reproducibility.yml` — ATC-PKG-1 and ATC-PKG-2.
- `.github/workflows/bus-factor.yml` — weekly bus-factor check (currently failing by design).

## Read next

- [`README.md`](README.md)
- [`docs/architecture.md`](docs/architecture.md)
- [`docs/tutorial.md`](docs/tutorial.md)
- [`docs/operations.md`](docs/operations.md)
- [`CHANGELOG.md`](CHANGELOG.md)
