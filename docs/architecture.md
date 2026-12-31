# Entanglement — Architecture (FINAL)

**Status:** Approved for implementation. Implementation status of each feature is in [`STATUS.md`](../STATUS.md); "Implementation note" passages in this document record some of the places where the code differs from the design; they do not cover every difference.
**Date:** 2026-04-29
**Author:** Architect role
**Audience:** experienced Rust engineers; implementing team Monday morning
**Working name:** **Entanglement** (project brand) — published crates use the `entangle-*` prefix (see §0)

---

## 0. Front Matter

**Status:** Approved for implementation

**License:** Apache-2.0

**GitHub org:** `entanglement-dev` &nbsp;·&nbsp; **Crate prefix:** `entangle-*` &nbsp;·&nbsp; **Binaries:** `entangle` (CLI) and `entangled` (daemon) &nbsp;·&nbsp; **Homebrew tap:** `entanglement-dev/tap` &nbsp;·&nbsp; **Error code prefix:** `ENTANGLE-Exxxx`

*Implementation note (names): the repository is `github.com/thekozugroup/Entanglement`. The organisation `entanglement-dev`, its tap `entanglement-dev/tap`, the crates.io packages, the plugin registry and the hosts below `entanglement.dev` are names of this design. The project has not published anything under them yet. Passages that use them, and the install commands with them, describe the plan. One name of the domain is already in use as a contact: the security address in `SECURITY.md` (§12.1).*

**Naming history.** This project went through two prior codenames before settling on Entanglement. *Centrifuge* collided with `centrifugal/centrifuge` (Go pubsub) and the Centrifuge Chain L1. *Strata* collided with the `crates.io/crates/strata` package (alpenlabs Bitcoin-Stratum) and Strata Identity at `strata.io`. *Entanglement* is a heavily-loaded term in quantum computing (IBM Quantum, several blockchain projects), but the metaphor — paired devices share state and compute as if quantum-entangled — is the best conceptual fit. Crate-prefix and org policy use `entangle-*` and `entanglement-dev` to keep namespace ownership clean.

### 0.2 Supported platforms

Cross-platform support per OS: sandbox primitive and install path:

| OS | Arch | Sandbox primitive (subprocess plugins) | Install path | Phase |
|---|---|---|---|---|
| macOS | x86_64, aarch64 | Seatbelt (`sandbox-exec`) + Endpoint Security entitlements; App Sandbox profile per declared caps | `brew install thekozugroup/entanglement/entangle` | 1 |
| Linux | x86_64, aarch64, riscv64 | Landlock (≥6.7) + seccomp-bpf + user namespaces; bubblewrap as fallback wrapper for older kernels | `curl -fsSL get.entanglement.dev \| sh` (script verifies signed checksum) and `apt`/`dnf` repo | 1 |
| Windows | x86_64, aarch64 | **WSL2 only** for Phase 1–3. Native Windows (AppContainer + Job Objects) deferred to Phase 5. | `winget install Entanglement.Entanglement` (installs WSL2 distro + daemon inside) | 1 (WSL2), 5 (native) |

*Implementation note (deviation, Linux install path): `get.entanglement.dev` is not set up and nothing is released; `scripts/install.sh` is fetched from the repository. It always checks a SHA-256 file, which is not signed, and verifies the release's keyless cosign signature only when `cosign` is installed. Without it the script says that only the checksum was verified. It does not check the Ed25519 release signature. There is no `apt` or `dnf` repository.*

*Implementation note (other install paths and macOS): the Homebrew formula `packaging/homebrew/entangle.rb` is a template with placeholders. It is written for the tap `thekozugroup/entanglement`, as in the table, not for `entanglement-dev/tap` (§0). No tap is published yet. There is no `winget` package. On macOS the sandbox is a generated Seatbelt profile; Endpoint Security and App Sandbox are not used.*

Native Windows is rejected for MVP because AppContainer + Job Objects do not give equivalent rigor to Landlock/Seatbelt without significant kernel-driver-class work. Telling Windows users "use WSL2" is honest; promising "AppContainer parity" would not be. `entangle print-platform` prints the detected platform and which sandbox primitive it will use. **Tailscale availability per OS** (relevant because §6 elevates Tailscale to a first-class transport):

| OS | Tailscale client | Entanglement daemon? | Notes |
|---|---|---|---|
| macOS | yes (App Store + standalone) | yes | `tailscale status --json` works against the menu-bar client |
| Linux | yes (`tailscaled`) | yes | systemd unit standard; `tailscale` CLI assumed in `$PATH` |
| Windows | yes (native + WSL2) | yes (WSL2 only, see above) | Entanglement in WSL2 reads the Windows host's tailnet via the WSL Tailscale integration |
| iOS | yes | **no** | Phone can sit on the same tailnet as a control surface (web UI, future Entanglement mobile app); does not host plugins |
| Android | yes | **no** | Same as iOS |

Entanglement only runs the daemon on the first three OSes, but the tailnet itself can include phones acting as control surfaces (e.g. a future `entangle-remote` PWA reachable over MagicDNS). This is the rationale for treating Tailscale as a deployment target rather than a per-OS detail. ---

## 1. System Overview

Entanglement is a **small Rust core runtime** that runs Wasm Component plugins under a capability-based permission model and federates them across a mesh of devices. It is the substrate for: distributed compute over LAN/WAN, AI agent hosting (Claude Code, Codex, OpenCode, Aider), batched compute scheduling, network management, and similar device-fleet workloads — all delivered *as plugins*. We previously called the trusted layer a "kernel". This document fixes that two ways: (1) renames the trusted layer to **core runtime**; (2) shrinks it materially — see §2.

### What Entanglement IS

- A **plugin host** (Wasmtime + WASI 0.2/Preview 2 Component Model) with a typed capability surface.

- A **capability broker** (separate crate the core runtime *uses*) that issues opaque handles.

- A **mesh node** with three first-class transports the user picks per node: LAN-only Iroh (`mesh.local`), WAN Iroh with hole-punching+DERP (`mesh.iroh`), or Tailscale (`mesh.tailscale`) — see §6.1.

- A **single static binary** (`entangled`) plus the same binary invoked as `entangle` for the CLI.

- A **substrate** for: compute scheduler, agent host, network manager — each a plugin.

*Implementation note: there are two programs, `entangled` (crate `entangle-bin`) and `entangle` (crate `entangle-cli`). They are not static: the Linux release builds use the `gnu` targets and need glibc on the machine. The scheduler and the agent host are linked crates, not plugins: the scheduler is in both programs, the agent host only in `entangle` (§2.2). A network manager does not exist, and this document does not define what it would do.*

### What Entanglement IS NOT

- Not a container runtime; not a Kubernetes alternative; not a general orchestrator.

- Not a JIT loader for untrusted internet code (signed publishers only).

- Not opinionated about scheduling, agent protocol, or network topology — those are plugins.

- Not Byzantine-tolerant by default (§7.5 makes opt-in replication and reputation explicit).

### One-paragraph elevator

**Entanglement is a tiny Rust runtime + plugin ecosystem that turns the devices you already own into one cooperative compute fabric.** Two roles drive every design decision: (1) **AI sysadmin** plugins — agents like Claude Code, Codex, OpenCode that operate the system on the user's behalf, including managing Docker on the host as a sealed tier-5 capability; and (2) **swarm compute** — pooling CPU/GPU/NPU across paired devices so individual workloads (LLM inference, batch jobs, test parallelization) finish faster than they would on any single machine. Everything else in this document — the tier model, the capability broker, the three mesh transports, the biscuit auth, the OCI/tarball distribution — exists to make those two roles safe and ship-able. **How it actually feels to a user.** A user runs `brew install entangle && entangle init`. The init wizard generates an Ed25519 identity, writes `~/.config/entangle/config.toml`, opens the firewall hole (or skips it if Tailscale is detected), and prints a 6-digit pairing code. *(Implementation note (deviation): `entangle init` never changes a host firewall; it prints the ports to open, see §9.2 step 6.)* On the second device they run `entangle pair <code>` — TOFU on both sides with explicit accept. Each daemon discovers peers via mDNS on LAN or by probing the online peers of its tailnet (§6.1.1), and dials `mesh.iroh` peers on the WAN from the `[scheduler] peers` address list (`<pubkey-hex>@host:port`) — whichever transports the node is configured to participate in. (pkarr is not implemented.) UDP-hostile network? Tell the user to install Tailscale; Entanglement's `mesh.tailscale` mode then works without our shipping our own TURN. Plugins — distributed as signed OCI artifacts *or* `.tar.zst` from an HTTPS URL — declare the capabilities they need. Capability handles are the only authority. From there: a `scheduler` plugin places signed Wasm work units (the swarm-compute role); an `agent-host-claude-code` subprocess plugin runs Claude Code with the kernel intercepting every MCP tool call (the AI-sysadmin role); a `entangle-mesh-fs` plugin shares storage. The core stays small. ---

*Implementation note (Docker): the capability is the native plugin `plugins/docker`. It lists containers, reads bounded logs, and runs, starts, stops and removes containers of its own from images the operator lists; agents reach it with `entangle agent run --entangle-tools`. A plugin with `host.docker-socket` does not run for tasks of other nodes. It is sealed only if the agent's user cannot open the Docker socket: the agent sandbox does not block Unix sockets (docs/agents.md).*

*Implementation note (paths and plugins): the configuration, the keys and the state are in `.entangle` below the home directory on every platform, not in `~/.config/entangle`. There is no `scheduler` plugin and no `agent-host-claude-code` plugin (§2.2, §3.4), and no `entangle-mesh-fs` plugin: for storage shared between nodes only the protocol name `entangle/docs/1` is reserved.*

## 2. Core Runtime Responsibilities

The **core runtime** (`entangle-core` crate) owns, exhaustively, just three things:

| Responsibility | What it does |
|---|---|
| **Process lifecycle** | Daemon start/stop, signal handling, supervised tasks, structured shutdown, **broker fault isolation** (see below) |
| **Plugin host** | Wasmtime engine ownership; component instantiation; lifecycle WIT; Cap'n Proto subprocess bridge |
| **Capability broker bus** | Wires plugins to broker; mediates host calls; **does not implement** capability surfaces itself |

Everything else — manifest validation, signature verification, OCI fetch, IPC framing, capability surfaces — is in **separate crates the core uses**. The core runtime depends on them but does not *contain* them.

*Implementation note: the three responsibilities are spread over several crates. `entangle-core` holds only the fault handling of §2.1 (panic hook, supervisor, contained plugin calls). Start, signal handling and shutdown are in `entangle-bin`. The plugin host is `entangle-host` for components and `entangle-sandbox` for native plugins. `entangle-runtime` connects plugins, signature checks and the broker. The line budget of §10 counts all of these except `entangle-bin`. The Cap'n Proto bridge in the table does not exist; native plugins exchange frames with the host over stdin and stdout (§3.4).*

### 2.1 Broker fault isolation

A panic in the capability broker would kill the daemon. commits:

- The core runs the broker on a dedicated tokio task with `catch_unwind` + an outer supervisor.

- Panic in broker = **clean process exit** with non-zero code; systemd / launchd / Windows Service Manager restarts the daemon. State on disk (identity, trust keyring, plugin AOT cache) is unaffected.

- Plugin states are reconstructed on restart from manifest + last-known-good. Mesh re-converges via SWIM in <10s.

- We accept the tradeoff that a core panic = brief unavailability, in exchange for the operational simplicity of one binary. Documented honestly in §13 (item 6) and the operator runbook.

> **Implementation note (fault isolation).** The broker is a library the
> request-serving tasks call synchronously, not a task of its own, so the
> isolation boundary is drawn differently: `entangled` installs a process
> panic hook (`entangle_core::fault`) under which a panic anywhere outside a
> contained plugin call logs one `ENTANGLE-E0787` line and exits with status
> 70; the broker's grant-table updates are critical sections that always
> exit; one plugin call (`Kernel::invoke` / `invoke_stream`) is contained
> (`ENTANGLE-E0788`: that call fails, the daemon keeps running); and the
> long-lived core tasks (RPC server, maintenance loop, scheduler servers, and
> the background loops for discovery, the worker pool, probes, reports,
> reputation, metrics and the tailnet) run
> under a supervisor that exits with status 70 when one ends. Plugin state is
> reconstructed from `~/.entangle/plugins.state.toml` through the full load
> path. See `docs/operations.md` §22–§23.

> **Implementation note (after a restart).** The daemon loads each recorded
> plugin again from its package directory and compares the package with the
> digests recorded at the last load. A package that has changed, or that fails
> a check of the load path, is not loaded (`ENTANGLE-E0784`); its entry stays
> in the file and is tried again at the next start. No copy of the last good
> package is kept. SWIM is not used and there is no membership protocol: the
> node finds its peers again through mDNS, by probing the tailnet, and from the
> addresses in its configuration. No time limit is promised for this.

### 2.2 What's deliberately NOT in the core

- HTTP server/client, telemetry exporter, config-reload watcher → plugins *(deviation: the Prometheus endpoint and the OTLP exporter ship built in — `entangle-observability`, `entangle-bin` — see §9.6)*
- Iroh transport itself → `entangle-mesh-iroh` plugin (also `entangle-mesh-local` LAN-only and `entangle-mesh-tailscale` plugins)
- Storage backends → `storage-local` / `storage-shared` plugins
- The compute scheduler → `scheduler` plugin (§7)
- The agent host → `agent-host-*` plugins (§8)
- **Manifest validation, signature verification, OCI fetch, IPC framing** → separate `entangle-manifest`, `entangle-signing`, `entangle-oci`, `entangle-ipc` crates (the core *links* them, but the trust footprint is each crate's responsibility — see §10)

*Implementation note: these parts are outside `entangle-core`, but they are not plugins. The transports (`entangle-mesh-local`, `entangle-mesh-iroh`, `entangle-mesh-tailscale`) and the scheduler (`entangle-scheduler`) are crates linked into both programs. The agent host (`entangle-agent-host`) is a crate linked into the CLI `entangle` only; the daemon has none. The storage directories of plugins are managed by `entangle-host`; storage shared between nodes does not exist. No component watches `config.toml`. In a running daemon, `entangle config reload` applies a changed `[security] max_tier_allowed` (`entangle security set-max-tier` changes the file and the daemon together), and `[plugins] disabled` is read before every load. The daemon reads every other key only when it starts. `entangle` commands read the file each time they run, so for them a change of the keys they use, such as `[trust] require_cosign`, works at once.*

### 2.3 Layered architecture

```mermaid
flowchart TB
  subgraph L0["Layer 0 — OS"]
    OS[macOS / Linux / WSL2]
  end
  subgraph L1["Layer 1 — Core runtime (entangle-core)"]
    LIFE[Process Lifecycle]
    HOST[Plugin Host]
    BUS[Broker Bus]
  end
  subgraph L2["Layer 2 — Trusted libraries (linked into binary)"]
    BROK[entangle-broker]
    MAN[entangle-manifest]
    SIGN[entangle-signing]
    OCI[entangle-oci]
    IPC[entangle-ipc]
  end
  subgraph L3["Layer 3 — Built-in plugins (shipped in binary, swappable)"]
    MESHL[mesh-local]
    MESH[entangle-mesh-iroh]
    MESHT[entangle-mesh-tailscale]
    STOR[storage-local]
    OBS[observability]
  end
  subgraph L4["Layer 4 — User plugins (installed)"]
    SCHED[scheduler]
    AGENT[agent-host-claude]
    USER[user plugins...]
  end
  L0 --> L1
  L1 --> L2
  L2 --> L3
  L3 --> L4
```

The trust footprint is L1+L2 — a CI check enforces that L1+L2 LOC stays under a budget (initial: 25k LOC excluding tests). L3 plugins ship inside the binary at first boot but can be replaced by the user via `entangle plugin replace`. ---

*Implementation note: no plugin is shipped in the binary. The boxes of layer 3 and the `scheduler` and `agent-host-claude` boxes of layer 4 are linked code (§2.2): crates, except `storage-local`, which is a module of `entangle-host`. So they cannot be replaced, and `entangle plugin replace` does not exist. A plugin that a user installed is replaced by loading a newer version of it (§3.3). A lower version is refused unless the downgrade is allowed explicitly. A version that asks for more capabilities or a higher tier is refused until the user accepts that, and a version whose `migrate` hook fails is refused.*

## 3. Plugin Model

### 3.1 Mechanism: Wasm Component Model (Wasmtime + WASI 0.2)

Plugins are **WebAssembly components** targeting WASI Preview 2, executed by Wasmtime ≥27 (pinning to a known stable line —.1). capability-by-construction, WIT as stable contract, AOT via Cranelift, multi-language, hot reload, production-grade. Tier-5 native plugins (§3.5) are the explicit escape hatch.

### 3.2 ABI / contract

Every plugin imports `entangle:plugin/lifecycle@0.1.0` plus its declared capability worlds. The lifecycle world (`init`/`activate`/`idle`/`shutdown`) is as defined.

*Implementation note (languages): the repository has an SDK for Rust only (`entangle-sdk`). `entangle plugins build --wasm <FILE>` packages a component that another toolchain built; to run, it must export what the `plugin` or the `stream-plugin` world in `crates/entangle-wit/wit/world.wit` asks for. A metric for `SemanticEquivalent` (§7.5) exports the `metric-plugin` world in `crates/entangle-wit/wit-integrity/metric.wit` instead. No component from another language is tested.*

### 3.3 Lifecycle

Standard lifecycle — install → load → validate → verify → pre-compile → instantiate → init → activate ↔ idle → shutdown → unload. Hot-reload uses an explicit `migrate` hook OR drains then swaps; if the plugin holds long-lived stateful handles (e.g. iroh-blobs streams) it MUST implement `migrate` or the kernel refuses hot-reload and downgrades to drain-and-swap (closing streams cleanly).

> **Implementation note (hot reload).** Every call and stream runs in its own
> Wasmtime store, so there is no in-memory state to hand over: the optional
> `migrate(from-version: string) -> result<_, string>` export (WIT world
> `migrate-hook`) runs once on the **new** version, with its grants, before
> the swap — typically to convert the plugin's storage — and a failure keeps
> the old version. The kernel never refuses a reload for lack of the hook: it
> drains, letting the old version's calls and streams finish rather than
> closing them, while new calls (also those addressed to the old version's
> id) go to the new version. The `init` / `activate` / `idle` / `shutdown`
> lifecycle exports are not implemented; "instantiate" and "activate ↔ idle"
> are the kernel's `[lifecycle]` handling (§4.4). See `docs/operations.md`
> §25.

### 3.4 Tier-5 escape hatch: subprocess plugins

For plugins needing raw access (CUDA, Node.js, exotic devices), Entanglement launches a native binary in a sandboxed subprocess. IPC is **Cap'n Proto** over a Unix Domain Socket (or named pipe on Windows). The OS sandbox is per §0.2: Seatbelt on macOS, Landlock+seccomp on Linux, deferred on native Windows. The agent-host commits to using this path for Claude Code, Codex, and OpenCode (§8).

**Implementation deviation (Phase 1).** IPC is not Cap'n Proto: the host writes one length-prefixed request frame (`u32` big-endian length + input bytes) to the plugin's **stdin** and reads one response frame (`u32` length + tag byte `0` ok / `1` err + body) from its **stdout**; stderr goes to the daemon log. A single request/response shape needs no schema compiler, and a pipe pair needs no socket path the sandbox would have to expose. Each invocation runs a fresh sandboxed process (deadline → the process group is killed; an oversized response is refused from its header). See `crates/entangle-sandbox` (`frame`, `supervisor`).

*Implementation note (agents).* Agents do not use this path. `entangle agent run` starts the installed agent program as a child process of the CLI. On Linux the agent gets a sandbox profile of its own (§8.2), unless `--no-sandbox` is given. On a kernel without Landlock it starts with a warning and without a file system allowlist; `--require-sandbox` refuses to start instead. On macOS and other systems agents run without a sandbox. An agent has no plugin manifest, no tier and no broker grants, and `[security] max_tier_allowed` does not apply to it. It does apply to the plugins of the local daemon, which the agent can call through the gateway only if the session was started with `--entangle-tools` (off by default).

### 3.5 Subprocess sandbox honesty

This section documents the realities:

| Primitive | OS | Quality | Known weakness |
|---|---|---|---|
| Landlock + seccomp-bpf + user namespaces | Linux ≥6.7 | Strong | Older kernels lose Landlock; we fall back to bubblewrap and document reduced isolation |
| Seatbelt (`sandbox-exec`) | macOS | Functional but on private API | Apple has signaled deprecation for years; we monitor and ship a Light entitlement-only fallback as Plan B |
| (deferred) | Windows native | N/A in MVP | WSL2 used until Phase 5 |

*Implementation note: Landlock works from kernel 5.13 on and is used at every ABI; what an ABI does not restrict (truncation below ABI 3, device ioctls below 5, signals below 6) is named in the plan that the log, `entangle print-platform` and `entangle doctor` show. bubblewrap is used without Landlock, and below ABI 3 (kernel 6.2) for plugins without network where a trial run of it works, not for every kernel below 6.7: from ABI 3 on, Landlock with a network namespace and seccomp restricts as much. See `docs/operations.md` §12.*

The threat model for tier-5 plugins is **per-OS** and stated up front: a user installing a tier-5 plugin sees the precise sandbox primitive being used in the install prompt, with a link to the per-OS limitations doc.

### 3.6 Distribution & signing — TWO paths

Entanglement supports two paths against the **same Ed25519 publisher key**:

**Path A — OCI artifact (production)**
- `oci://ghcr.io/thekozugroup/entangle-scheduler:1.4.2`
- One layer `application/vnd.entangle.plugin.layer.v1.tar+zstd` (artifactType `application/vnd.entangle.plugin.v1`) holding `entangle.toml`, `plugin.wasm` and `plugin.wasm.sig`; the signature is verified from those bytes, never from registry metadata. See `docs/plugin-authoring.md` section 7.
- Cosign provenance optional but recommended. **Path B — Plain HTTPS tarball (hobbyist)**
- `https://github.com/alice/my-plugin/releases/download/v0.1/my-plugin.tar.zst`
- Detached signature at the same URL with `.sig` suffix.

- The tarball contains: `manifest.toml`, `plugin.wasm`, optional `assets/`.

- `entangle install https://...tar.zst` fetches both, verifies signature against trusted publisher keyring, installs. **Both paths verify the same way.** Trust is keyed to publisher Ed25519 pubkey, not registry. `entangle trust add ed25519:abc... --label "alice"` adds a publisher; `entangle install <ref>` from any source then works. Offline / air-gapped: `entangle pack` produces a `.entanglepack` (signed tarball + dependency closure) for sneakernet install.

*Implementation note (path B and packs).* `entangle plugins install <url|oci://…|file>` is the command; `entangle install <source>` delegates to it and keeps its no-argument first-run behaviour. The tarball is the archive `entangle plugins build` writes (`entangle.toml`, `plugin.wasm`, `plugin.wasm.sig`, `provenance.json`; no `manifest.toml`, no `assets/`), and the `.sig` is the detached document of §9.3 note (h), checked on the raw bytes before the archive is opened; it signs the plugin id with the archive hash, and that id must match the URL's `<name>-<version>.tar.zst` file name (or `--expect <publisher/name@version>`) before the archive is opened (`ENTANGLE-E0945`); the signature inside the package is then verified as on every other path and must be by the same publisher, for the same id. On every install path a lower version over an installed one of the same publisher is refused unless `--allow-downgrade` (`ENTANGLE-E0946`). Only `https://` is accepted (`http://` for loopback), and a redirect may not change the scheme. A `.entanglepack` is an uncompressed deterministic tar of package archives with an index of their digests and the signers' public keys; it is **not** signed as a whole (each package carries its publisher's signature, which is what the installer verifies), keys found in it are never trusted automatically (`ENTANGLE-E0940`, or the explicit `--trust-pack-keys <FP>[,<FP>...]` naming exactly the missing keys), a pack holds one package per plugin name and installs all or none, and since manifests have no plugin-to-plugin dependencies the "dependency closure" is the set of packages named. The publisher keyring command is `entangle keyring add`, not `entangle trust add`.

*Implementation note (cosign).* A package may carry a cosign bundle over its publisher signature file, stored next to it as `plugin.wasm.sig.sigstore`; that file holds the digests of the artifact and the manifest, so the bundle covers both. It does not cover `provenance.json`. `entangle plugins build --cosign` makes it. `[trust] require_cosign` with `cosign_identity` and `cosign_issuer` patterns makes it mandatory at install and at every load, checked by running the `cosign` program; a missing program, a missing signature, a bundle without a certificate or another identity refuses the plugin (`ENTANGLE-E0230`..`E0233`). The Ed25519 publisher signature is required in every case. The tests use a stand-in for the program; a real Rekor entry for a plugin has not been exercised. ---

## 4. Permission Model — Tiers AND Capabilities

." That overrode the user's brief without saying so in the body. corrects this: **both layers are first-class.**

### 4.1 Position

- **Capabilities** are the runtime enforcement primitive. Every host call goes through a capability handle. The broker logs every grant.

- **Tiers (1–5)** are a first-class **authoring concept**. A plugin's manifest declares its tier explicitly. The runtime tracks the underlying capability set independently. **The tier is a ceiling; capabilities below it are gates.** Both layers are real and both are checked. This means:

1. A plugin manifest declares `tier = 3`.

2. The manifest also declares specific capabilities (`compute.cpu`, `net.lan` scoped).

3. At install, the runtime computes the *minimum tier* implied by the capability set and ensures `declared_tier >= implied_tier`. A plugin that declares tier 2 but requests tier-4 capabilities **fails install**.

4. At runtime, every capability invocation is checked against the granted handle (capability layer) AND the plugin's tier (a kernel-side flag controls "block tier ≥ N at runtime, e.g. user has globally disabled tier-5 plugins).

*Implementation note (handles): the broker decides and logs every grant, but a host call does not take a handle as an argument. `capability.fetch` returns one, and `release` is the only function that accepts it. File and network access follow from the standing grants that the broker made at load: every call of a wasm plugin gets a WASI context with the granted directories and network rules, and a native plugin gets a sandbox profile. On a Linux or macOS host without a usable sandbox primitive a native plugin is refused, unless the operator sets `[security] allow_unsandboxed_native = true` (default `false`); then it runs with only the restrictions that the host supports. After a revocation, a wasm plugin no longer has the grant in its next call. A call or stream that is already running is stopped with `ENTANGLE-E0511` when its `net.lan` or `net.wan` grant is withdrawn; directories stay open until the call ends. The sandbox of a native plugin is fixed when the plugin is loaded: a call that is already running keeps its access, and every later call is refused with `ENTANGLE-E0125` until the plugin is loaded again.*

### 4.2 The 5 tiers (definitions)

| Tier | Authority level | Examples | Default policy |
|---|---|---|---|
| **1 — Pure** | Compute only, plugin-local data, no I/O beyond own data dir | math kernels, Wasm transformers | auto-load |
| **2 — Sandboxed** | Scoped LAN, scoped storage, CPU compute | mesh-aware utilities | auto-load with prompt |
| **3 — Networked** | LAN-wide, GPU-exclusive, agent invocation | scheduler, mesh-fs | prompt at install |
| **4 — Privileged** | WAN egress wildcards, host-root storage scopes, agent bypass | backup tools, sync clients | prompt with warning |
| **5 — Native** | Subprocess with OS sandbox, raw devices, kernel-bypass NICs | Claude Code agent, GPU drivers | hard prompt + per-session re-confirm |

*Implementation note (native plugins): two kinds of direct access exist. `compute.gpu` opens the GPU device nodes of a Linux host (`/dev/dri`, `/dev/kfd`, `/dev/nvidia*`), and `host.docker-socket` opens the Docker socket. On macOS `compute.gpu` opens nothing. `compute.npu` gives a native plugin no device access on any system. The GPU is shared; a plugin cannot reserve it for itself. There is no capability for the root file system of the host, for other devices or for kernel-bypass network cards. A native plugin is one executable file in the format of the operating system. A script is refused, so a Node.js program must be packed into one executable together with its runtime. Agents are not plugins (§3.4).*

### 4.3 Tier ↔ capability binding

Each capability has an associated `min_tier: u8` constant in the WIT package metadata. The kernel computes:

```rust
fn implied_tier(caps: &CapSet) -> u8 {
  caps.iter().map(|c| c.min_tier).max().unwrap_or(1)
}
```

This replaces the  hand-rolled if/else ladder. The function is one line; the data lives in the capability definitions. A property test enforces monotonicity (adding a capability never lowers implied tier). Adding a new capability requires declaring its `min_tier` — that's the security review surface.

*Implementation note: the minimum tiers are not in the WIT files. They are in one Rust function, `CapabilityKind::min_tier` (`crates/entangle-types/src/capability.rs`). Its `match` has no default branch, so adding a variant without a tier is a compile error. The exception is `custom.<name>`: a manifest may declare any such name, and its minimum tier is always 1. The tier of two capabilities depends on a parameter: `storage.local` on its scope (plugin 1, shared 2) and `net.wan` on its hosts (3, or 4 with a wildcard or without a host list). The property test is `crates/entangle-manifest/tests/tier_property.rs`.*

### 4.4 Manifest schema (`entangle.toml`)

```toml
[plugin]
id = "scheduler"
version = "1.4.2"
description = "Distributed compute scheduler"
publisher = "ed25519:abc123..."
tier = 3                                  # first-class, declared (the ceiling)
implied_tier = 3                          # advisory; computed by `cargo entangle build`,
                                          # written here so a reader (and reviewers) can
                                          # see the manifest is internally consistent
                                          # without running the daemon. Mismatches between
                                          # `tier` and `implied_tier` are NOT errors at
                                          # install — see §4.4.1. [runtime]
kind = "wasm-component"                   # or "subprocess" for tier-5
abi = "entangle:plugin@0.1.0"
component = "scheduler.wasm"

[capabilities.compute-cpu]
max-threads = 8
fuel-budget = "1G"
rationale = "Run distributed work units submitted by mesh peers."
# min_tier from WIT metadata: 2

[capabilities.mesh-peer]
scope = "any"
rationale = "Schedule across all known peers."
# min_tier from WIT metadata: 3

[capabilities.storage-local]
mode = "rw"
scope = "$plugin_data"
rationale = "Cache compiled work-unit AOT artifacts."
# min_tier from WIT metadata: 1

# Therefore implied_tier = max(2, 3, 1) = 3. Declared tier = 3. Install permitted. [lifecycle]
activation = "lazy"
idle-timeout-secs = 300

[signature]
ed25519 = "...sig over manifest+component..."
```

> **Implementation note (capability parameters).** Manifests key capabilities
> as `"storage.local" = { … }`, `"net.wan" = { … }` (dotted names). The
> parameters implemented and validated are `storage.local { scope = "plugin" |
> "$plugin_data" | "shared", mode = "ro" | "rw" }`, `storage.share.<n> { mode
> }` and `net.wan { hosts = ["host[:port]", …] }`, plus `rationale` everywhere.
> Any other parameter — including `max-threads` / `fuel-budget` and
> `mesh-peer { scope }` shown above — is rejected (`ENTANGLE-E0203`) rather than
> accepted unenforced; CPU and memory are bounded by the host's resource
> limits. `hosts` has at most 512 entries. A `net.wan` without `hosts`, or
> with a `*` entry, is a WAN egress wildcard and implies tier 4 (§4.2).

> **Implementation note (`[limits]`).** An optional table that is not in the
> example above: `memory-mb`, `cpu-time-secs`, `max-processes` and `max-file-mb`
> of a native plugin. It can only lower the limits of the node (`[native]` in
> config.toml). A wasm plugin with the table is refused (`ENTANGLE-E0967`).

> **Implementation note (`[lifecycle]`).** `activation` defaults to `"eager"`
> (the spec gives no default; eager is how plugins loaded before the table
> existed behave). The "instance" that lazy activation defers and
> `idle-timeout-secs` drops is the compiled, pre-instantiated component; a
> lazy plugin is still fully verified, and compiled once, at load. Both apply
> to wasm plugins only: a native plugin asking for them is refused
> (`ENTANGLE-E0780`).

> **Implementation note (`implied_tier`).** `entangle plugins build` computes it,
> writes it into the signed `dist/entangle.toml` and prints it. A different
> value written by the author is replaced, with a warning. The build refuses a
> declared tier below it (`ENTANGLE-E0042`) instead of warning and leaving the
> refusal to the install. The kernel computes the value again from the
> capabilities and does not read the field.

#### 4.4.1 `tier` vs `implied_tier` — two worked examples

`tier` is a **declared ceiling** the author commits to; `implied_tier` is the **floor computed from capabilities**. The invariant is `declared_tier >= implied_tier`. Three cases:

**Case A — author under-declares (auto-rejected at install).** A plugin's manifest says `tier = 2` but declares `mesh.peer { scope = "any" }` (whose `min_tier = 3`). `cargo entangle build` writes `implied_tier = 3` into the manifest and emits a warning at *build* time. If the author ignores it and ships, `entangle install` rejects with:

```
error: plugin 'scheduler' declares tier=2 but uses capability 'mesh.peer'
       which requires tier >= 3 (declared at entangle:cap/mesh-peer@0.1.0). implied_tier = 3. Either:
         - raise [plugin] tier to 3 (you commit to the higher authority level), or
         - drop the mesh.peer capability if not needed.
```

This is the headline soundness invariant from §4.3 and §11 #4. The build tool catches it locally; the daemon catches it again at install — defense in depth. **Case B — author over-declares (allowed; tier is a *ceiling*).** A plugin's manifest says `tier = 3` but declares only `compute.cpu` (`min_tier = 2`) and `storage.local` (`min_tier = 1`). `implied_tier = 2`. Declared `tier = 3` is **permitted**: the author has reserved future headroom (e.g. they intend to add `mesh.peer` in a 1.x release). The runtime treats this plugin as tier-3 for global-cap purposes (`max_tier_allowed`, see §9.4). Powerbox prompts show the *implied* tier so the user is not lied to:

```
Install scheduler v1.4.2? Declared tier:   3 (Networked) — author's stated ceiling
  Actual tier:     2 (Sandboxed) — based on requested capabilities
  Capabilities:    compute.cpu (8 threads, 1G fuel), storage.local (rw, $plugin_data)
  [Y]es / [n]o
```

The user makes the decision against the *declared* ceiling (the worst-case). The author cannot stealth-add capabilities later without re-prompting, because every install/upgrade re-runs the powerbox flow against the *new* manifest. **Case C — author lies about the runtime kind.** `[runtime] kind = "wasm-component"` but the binary is a tier-5 native ELF. `entangle-manifest` rejects at parse time (the WIT validator fails); `entangle-host` rejects again at instantiation. Tier-5 is gated on `kind = "subprocess"` plus an OS-sandbox profile. These three cases are property-tested in `entangle-manifest`'s test suite; the test list is referenced from §12 Phase-1 deliverables.

### 4.5 Capability resolution flow

```mermaid
flowchart TB
  A[Plugin requests capability handle] --> B{Manifest declares it?}
  B -->|No| X1[Reject — undeclared]
  B -->|Yes| C{User consented at install?}
  C -->|No| D[Powerbox prompt with rationale]
  D -->|Deny| X2[Reject — user denied]
  D -->|Allow| E
  C -->|Yes| E{Plugin tier within global cap?}
  E -->|No| X3[Reject — tier disabled]
  E -->|Yes| F{Handle scope matches request?}
  F -->|No| X4[Reject — scope violation]
  F -->|Yes| G[Issue handle, log grant]
  G --> H[Plugin uses handle until revoked or dropped]
```

> **Implementation note.** There is no interactive consent step yet: loading a
> signed plugin from a trusted publisher stands in for install consent, and the
> operator's `[security] deny_capabilities` list is the "deny" branch. The
> kernel runs this flow for every declared capability once at load; a denied
> capability does not fail the load — the plugin runs without it — and the
> resulting grants are what the wasm WASI context and the native sandbox are
> built from. Each runtime `capability.fetch` runs the flow again.
>
> *Network scope of native plugins:* `net.lan` and `net.wan { hosts }` are
> enforced by a proxy outside the plugin's network namespace (Linux) or
> Seatbelt profile (macOS), which checks each destination against the grant,
> resolves names itself and refuses loopback, link-local, metadata and the
> host's own addresses. Where the host lacks the namespace, Landlock or seccomp
> the plugin is refused (`ENTANGLE-E0672`) unless the operator set
> `allow_unsandboxed_native`. TCP only. See `docs/operations.md` §12.

### 4.6 Powerbox (runtime grants)

Standard lifecycle §4.6 in semantics: plugins request scopes at use-time; user picks; broker mints a fresh narrowed handle. Two new commitments:

- **Headless mode:** `entangled` running as a service has no TTY. Powerbox prompts in headless mode are queued and presented via (a) `entangle perms pending` CLI command, (b) optional webhook to a configured admin URL, (c) optional desktop notification on macOS/Linux when a frontend is installed. A plugin requesting a powerbox grant with no consent path errors after 5 minutes.

- **Audit:** every powerbox grant is logged with (plugin-id, capability, scope, timestamp, grant-method) to the observability plugin. `entangle perms list` shows current grants; `entangle perms revoke` removes them.

> **Implementation note.** The interactive powerbox is not built. Every grant
> that the broker gives is logged with the plugin id, the capability, the scope,
> the time and the method: `load` (declared in the manifest), `fetch` (asked for
> by the running plugin), `capability-token` or `host` (the program that embeds
> the broker). `entangle perms list` shows the method of each grant.

### 4.7 Monotonic narrowing

`capabilities::drop(handle)` permanently surrenders authority. as defined. ---

## 5. Capability Surfaces

Identical WIT shapes to  §5 (compute-cpu, compute-gpu, compute-npu, storage-local, storage-shared, net-lan, net-wan, agent-invoke, mesh-peer). One addition: each capability's WIT package metadata declares its `min_tier` (§4.3). Example:

```wit
// entangle:cap/compute-gpu@0.1.0
package entangle:cap;

@entangle-meta(min-tier = 3)
interface compute-gpu {
  resource device { /*... */ }
}
```

*Implementation note: the package `entangle:cap` and the annotation `min-tier` do not exist. `crates/entangle-wit/wit/capability.wit` has one interface for all capabilities, with an enum of their kinds and the functions `fetch` and `release`. §4.3 says where the minimum tiers are, and §4.1 how a grant takes effect.*

---

## 6. Mesh / Network Layer

### 6.1 Transports — three first-class modes, mixable

An earlier draft answered this with a custom `entangle-mesh-https` WebSocket-rendezvous fallback. This document **drops that** in favor of Tailscale, which solves the same problem (NAT, identity, ACLs) without us shipping our own TURN. Reasoning: corporate-locked-down users overwhelmingly already deploy Tailscale; reinventing what Tailscale already ships is code we'd own forever for diminishing return. Entanglement exposes three transport plugins, all implementing the `mesh.peer` capability. **A node selects which transports it participates in via config** — modes are not mutually exclusive within a deployment (some nodes can be `mesh.iroh`-only, others `mesh.tailscale`-only, others both; the broker computes per-pair reachability from the union). | Mode | Plugin | Network reach | Default for | Phase |
|---|---|---|---|---|
| **A — `mesh.local`** | `entangle-mesh-local` | LAN-only, no internet required. mDNS discovery + Iroh direct streams (no DERP). *Implementation note: with this transport alone the daemon contacts nothing outside the local network, and does not ask the router for a port.* | Hobbyist single-LAN install (one home, one switch) | 1 |
| **B — `mesh.iroh`** | `entangle-mesh-iroh` | WAN-capable. QUIC over direct UDP, hole-punched UDP, DERP-relayed TCP. Implemented on `iroh = "1.0"` (the 0.34 pin predated iroh's 1.0 release; 0.95 is unbuildable — it hard-pins a prerelease `ed25519-dalek` that no longer compiles). *Implementation note: a relay is used only for a peer whose address in `[scheduler] peers` names it (`?relay=<url>`), or that sent such an address while pairing, and hole punching starts from such a relayed connection. Without it only direct addresses are dialled. The daemon asks the router for a public port (UPnP, PCP, NAT-PMP) unless `[scheduler] port_mapping = false`. `docs/operations.md` §20 says what a relay operator can see.* | Prosumer multi-site without a tailnet | 1 |
| **C — `mesh.tailscale`** | `entangle-mesh-tailscale` | WAN-capable via the user's existing tailnet. Plain TCP/QUIC between MagicDNS hostnames; NAT/firewall handled by Tailscale. | Users already on Tailscale (most common in our target audience); locked-down corporate networks where UDP is dead | 2 |

*Implementation note: the three transports are not plugins. They are ordinary crates that are linked into `entangled` and `entangle`. A transport is on when `[mesh] transports` lists it; `tailscale` also needs `[mesh.tailscale] enabled = true` (`entangle init --transport tailscale` sets both). They cannot be installed or replaced on their own.*

**When a node uses which** (mermaid):

```mermaid
flowchart TB
  N[Entanglement node boots] --> CFG{transports in config.toml}
  CFG -->|"['local']"| ML[mesh.local: mDNS + direct Iroh streams<br/>scope = LAN broadcast domain only]
  CFG -->|"['iroh']"| MI[mesh.iroh: pkarr + DERP-fallback QUIC<br/>scope = global internet]
  CFG -->|"['tailscale']"| MT[mesh.tailscale: MagicDNS + tailnet TCP/QUIC<br/>scope = user's tailnet]
  CFG -->|"['local', 'iroh']"| LI[Try LAN first, fall back to Iroh WAN]
  CFG -->|"['local', 'tailscale']"| LT[LAN at home; tailnet for remote peers<br/>typical 'I have a tailnet' deployment]
  CFG -->|"['tailscale', 'iroh']"| TI[Tailscale to tailnet peers; Iroh otherwise]
  ML --> BR[Broker computes per-peer reachability]
  MI --> BR
  MT --> BR
  LI --> BR
  LT --> BR
  TI --> BR
  BR --> CONN[Pick transport per peer-pair, log choice]
```

**Negotiation between modes:** for any peer pair where both nodes share more than one transport, Entanglement picks in order: `mesh.local` (cheapest) → `mesh.tailscale` (already on a trusted overlay) → `mesh.iroh` (last because of DERP latency). The chosen transport is recorded on the peer record. The user can force a transport via `[mesh] preferred = "tailscale"` or per-peer overrides. *Implementation note (deviation):* the choice is made per request (or stream) by the scheduler's transport router, trying candidates in the order of the `[mesh] transports` list (§9.4; `entangle init` writes it in the order above) and moving to the next only when *connecting* fails — a failure after the request may have been delivered, or any answer from the peer, is never retried elsewhere. `preferred` moves one transport to the front and keeps the others as fallbacks; a per-peer override (`[mesh.overrides] "<peer-id>" = "iroh"` or an ordered list) is exact, with no fallback outside it. "Recorded on the peer record" is the router's in-memory record of the transport that last carried traffic to the peer, shown by `entangle diag mesh` and as a `transport` metric label; it is not persisted to `peers.toml`. `mesh.local` candidates are mDNS sightings that advertise a key and a port. They are dialled over the same QUIC endpoint as `mesh.iroh`. With only `"local"` in `transports` that endpoint uses no relay and runs only while at least one peer is trusted, so a node that was never paired listens on no port. **Honestly unsupported configurations** (documented):

- Networks blocking UDP outbound AND not running Tailscale AND with no LAN peers: not supported. Tell the user to install Tailscale. *Implementation note: the hint is part of the error of `entangle pair` when the other device cannot be reached (`ENTANGLE-E0888`), of `entangle diag pair`, and of `entangle mesh routes` for a peer that no running transport reaches. Nothing detects blocked UDP as such; the hint is conditional. A relay (`mesh.iroh` with `[scheduler] relay = true`) needs only an outgoing HTTPS connection and is the other way out.*

- Fully air-gapped meshes without any tailnet or LAN: use `entangle pack` and sneakernet (§3.6).

#### 6.1.1 Tailscale-mode specifics

**Detection.** At boot, `entangle-mesh-tailscale` shells out to `tailscale status --json` (or the Windows/macOS equivalent). If the call succeeds AND the user has set `[mesh.tailscale] enabled = true` in their config, the node advertises `mesh.tailscale`. Detection is opt-in — the daemon never surreptitiously joins a tailnet it found running. **Liveness polling — three states.** When `[mesh.tailscale] enabled = true`, `entangle-mesh-tailscale` runs a 5-second poll loop that re-invokes `tailscale status --json` and classifies the result into one of three terminal states (with a small hysteresis: a state change must persist for two consecutive polls before it fires, to avoid flap on transient `tailscaled` reloads):

| State | Detection | Entanglement behavior | Observability |
|---|---|---|---|
| `tailnet-active` | `BackendState == "Running"`, `Self.Online == true`, MagicDNS records resolvable. *Implementation note (deviation): MagicDNS resolvability is not checked; the transport dials the tailnet IPs listed by `tailscale status` and never resolves MagicDNS names, so a tailnet with MagicDNS disabled works.* | Normal operation. Continue advertising `mesh.tailscale`; peer enumeration re-run every 60s (no SRV/TXT records are published; see *Discovery on Tailscale* below). | `entangle_mesh_tailscale_state{state="active"} 1` |
| `tailnet-installed-but-stopped` | Binary present (`tailscale version` succeeds), `BackendState != "Running"` (e.g. `Stopped`, `NeedsLogin`, `NoState`) | **Degrade.** Mark every peer reachable only via `mesh.tailscale` as unreachable. Re-route peers also reachable via `mesh.local` or `mesh.iroh` to those transports (per the §6.1 negotiation order). Emit one structured warning per state transition (not per poll); do NOT spam logs. Re-run peer enumeration on the next `tailnet-active` transition. | `entangle_mesh_tailscale_state{state="stopped"} 1`; `entangle diag mesh` shows `tailscale: stopped (since: 2026-04-28T14:31:02Z, reason: NeedsLogin)`. |
| `tailnet-uninstalled` | `tailscale` binary not on `$PATH` AND no socket at the platform default path. Distinct from `stopped` — this is "the user uninstalled it." | Same degradation as `stopped`, plus: stop the 5s poll loop entirely (replace with a 5-minute "did they reinstall it?" check). Emit a one-time hint pointing to `entangle config set mesh.tailscale.enabled false` if they meant to drop the transport. | `entangle_mesh_tailscale_state{state="uninstalled"} 1` |

On transition `* → tailnet-active`, the plugin re-attaches by re-running the peer enumeration; existing biscuit caps are unaffected (biscuits live for 24h and are signed by the Entanglement key, not Tailscale's). *Implementation note: the `mesh.peer` tokens from pairing have no expiry, see §6.3.* **No silent split-brain:** the broker logs every transition with timestamp and structured reason; the operator runbook (§9.6) covers each state. The Tailscale binary itself can also restart (e.g. macOS auto-update). The poll loop tolerates a *brief* gap — up to 30s — before declaring `stopped`. This eliminates the most common false positive. **No embedded `tsnet` in MVP.** We deliberately do **not** bundle the Tailscale Go library into `entangled`. `entangle-mesh-tailscale` uses the Tailscale daemon already on the host. Reasons: (a) avoids vendoring a Go runtime into our Rust binary, (b) avoids dual identity (the user already has a tailnet identity), (c) keeps the trust footprint small. Phase-3 optional: `entangle-mesh-tailscale-embedded` plugin using `tsnet` for headless servers without a Tailscale daemon (e.g. minimal Docker images). This is explicitly Phase 3, not MVP. **Discovery on Tailscale.** No external DNS or pkarr needed. *Implementation note (deviation):* Tailscale cannot host custom SRV/TXT records for us, so the `_entangle._tcp` / `_entangle-key` records described in earlier drafts are not published. Instead the plugin enumerates **online** tailnet peers from `tailscale status --json` and probes each one on the configured Entanglement TCP port (`[mesh.tailscale] port`) with the identity handshake; peers that answer are candidates (PeerId ↔ tailnet IP / MagicDNS name). Probes use a throw-away key so the node's real identity is not disclosed to unpaired peers. Headscale (self-hosted Tailscale control plane) works by virtue of being protocol-compatible; we don't need to special-case it. **Identity.** Each Entanglement node still has its own Ed25519 keypair (the canonical `NodeId`). Tailnet membership provides reachability and a coarse identity envelope; Entanglement layers its own keypair on top. On first contact between two Entanglement nodes over a tailnet, TOFU runs as in §6.3 — Tailscale being on the path does **not** skip pairing. **Trust — critical framing.** "This peer is on my tailnet" is necessary but **not sufficient** to talk Entanglement. Tailnets are commonly shared across organizations (e.g. contractors, family-and-friends shares, MSP-managed tailnets). A malicious tailnet peer that speaks Entanglement protocol must still pass:

1. Per-node `[trust] entangle.peers` allowlist of Ed25519 fingerprints (mandatory in tailscale mode), AND
2. Biscuit capability tokens for any actual operation. ACLs can be configured two ways — toggle in config:

- `[mesh.tailscale] acl-mode = "trust-tailnet"` (spelled `tailscale-only` in earlier drafts; both accepted): defer reachability gating to Tailscale ACLs entirely; Entanglement only enforces biscuits on top.

- `[mesh.tailscale] acl-mode = "entangle-on-top"` (default, recommended): Entanglement enforces its own peer allowlist + biscuits regardless of what the tailnet ACL allows. We strongly recommend `entangle-on-top` unless the user controls the tailnet end-to-end. Documented in the install wizard.

*Implementation note: there is no `[trust] entangle.peers` key, and the daemon refuses a file that contains it. The allowlist is the file `peers.toml`, which `entangle pair` and `entangle mesh trust` write. `acl-mode` decides only which tailnet nodes may open a connection; `trust-tailnet` also refuses peers that are revoked in `peers.toml`, and every peer while that file cannot be used. In both modes the task and stream servers require a trusted entry in `peers.toml` before they decode a request. They then check the token. A request without a token is refused, unless `[trust] require_capability_tokens = false` is set (the default is `true`). For `trust-tailnet` this is stricter than the text above.*

### 6.2 Discovery

- **LAN-fast-path (`mesh.local`):** mDNS via `mdns-sd` on `_entangle._udp.local`.

- **WAN (`mesh.iroh`):** pkarr via `iroh-dns-server`. A node is reachable from `NodeId` alone. *Implementation note: not implemented. The iroh endpoint is built with iroh's `Minimal` preset and no pkarr or DNS discovery is configured (`crates/entangle-mesh-iroh/src/transport.rs`), so a `NodeId` alone is not enough. The daemon dials the long addresses (`<pubkey-hex>@host:port`, where `host` may be a host name, with an optional `?relay=<url>`) listed in `[scheduler] peers`.*

- **Tailnet (`mesh.tailscale`):** peer enumeration from `tailscale status --json` plus handshake probing as in §6.1.1; no external DNS needed.

### 6.3 Pairing — the user-facing onboarding flow

Pairing is mutual TOFU with an out-of-band 6-digit code. **`entangle pair`** on device A prints:

```
Pairing code:    734-291
Fingerprint:     SHA256:abc12... (matches device A's NodeId)
Expires in:      5 minutes
Scan QR (terminal): ▮▮▮... ▮▮▮
```

On device B: `entangle pair 734-291`

1. Device B uses the short code as a discriminator on a rendezvous bucket (LAN mDNS first; pkarr or MagicDNS-tailnet lookup if the two devices are on different networks but share `mesh.iroh` or `mesh.tailscale`). *Implementation note (deviation): the code does not select a device. Whatever is derived from a 6-digit code and shown to a whole network can be reversed by everybody on it. Device B lists the devices that are waiting to pair, with their fingerprints, and the user picks one if there are several. It searches the LAN over mDNS and, if `mesh.tailscale` is enabled, the tailnet: a device that shows a code then answers on TCP port 41644 there, and the online nodes of `tailscale status` are asked (no MagicDNS names are looked up). There is no pkarr lookup: across networks without a tailnet, device B needs an address that device A prints (`--peer`).*

2. Both devices show each other's NodeId fingerprint and a human-readable label (hostname).

3. User confirms on **both** sides (mutual TOFU). Either side can reject. *Implementation note: the answers travel over the connection on which the code was proved. A no, Ctrl-C, or 300 s without both answers ends the pairing on both devices, and neither stores anything. On the copy-paste channel (`entangle pair --manual`) entering the code is the yes of that device.*

4. On accept, both sides mint long-lived biscuit tokens granting `mesh.peer` to each other and persist them.

> **Implementation note (keys).** Over the network each device signs the code, a nonce, the protocol version, its role, both node keys and the keys of both QUIC endpoints with its node key. The endpoint that uses a relay has a temporary key while the daemon of the node runs, because a relay keeps one connection for a key. What is compared, stored and used for the tokens is always the node key.

> **Implementation note (order).** The tokens are minted after both users have agreed. Each device records the revocation ids of its token in `peers.toml` before it sends the token, and revokes them if the pairing is not finished, so no valid token is unrecorded. The device that showed the code stores the other one first. On the copy-paste channel the responder's token travels in a fourth message (`ENT-GRANT-…`), because the message in which it would otherwise go (`ENT-ACC-…`) leaves the device before the other user has agreed.

> **Implementation note (deviations).** The `mesh.peer` tokens minted here have no expiry: they live until revoked locally (`entangle peers remove`; §6.5 gossip is not implemented), not 24 h as §6.1.1 states. Per-request attenuations carry the 60 s expiry. Control frames carry no token, since they execute nothing; task frames and stream `Open`s do.

5. Pairing is bidirectional and revocable: `entangle peers list`, `entangle peers remove <nodeid>`. *Implementation note: the daemon follows `peers.toml`, so pairing and revoking take effect on the next request without a restart. An unreadable file denies every peer (`ENTANGLE-E0107`).* **Failure modes (each with an explicit message):**

- *Code expired*: B says "code expired; ask A to run `entangle pair` again." *Implementation note: A answers for at most 60 s after the code expired. Later B cannot reach it and says that the code may have expired.*
- *Fingerprint mismatch*: hard error with a link to "what this means" docs (probable MITM on rendezvous).

- *No reachability*: B reports which transports it tried; suggests `entangle diag pair`. QR via terminal (Unicode block renderer) is offered as a convenience but the 6-digit code is canonical.

### 6.4 Transport bridging — reachability across disjoint transports

A node `N1` participating only in `mesh.iroh` and a node `N2` participating only in `mesh.tailscale` share **zero common transport**. By default, the broker on either side reports the other as **unreachable** and fails any operation that requires direct contact. **Default — no bridging.** Disjoint-transport peers cannot communicate. The broker's reachability calculation is the *intersection* of the two nodes' transport sets, evaluated against actual connectivity (not just configuration). *Implementation note: `entangle mesh routes` shows an address-book entry or an mDNS sighting without a recent answered request as `configured`, not as reachable, and a path as not reachable when the last try over its transport got no answer (when the last report question failed, nothing was answered since and no transport is named for it, every path), or when the peer turned this node down (no work accepted, another protocol version); a tailnet candidate answered discovery and otherwise counts as it is; `--probe` tries every path at once. An observer gets no route, so its paths are judged without one. `LAST SEEN` counts answered requests and probes of this node, not requests of the peer; the daemon keeps it in `last-seen.toml`, not in `peers.toml`. Nothing marks a device as a control surface, so the table marks observers as `(observer)` instead.* The user-facing surface:

```
$ entangle mesh routes
PEER                                FINGERPRINT     TRANSPORT(S) REACHABLE       LAST SEEN
alice-laptop  (myself)             abc12... local, iroh, tailscale       —
bob-desktop                        def34... local, iroh                  3s ago (iroh)
charlie-server                     ghi56... tailscale                    NOT REACHABLE — disjoint
                                                                                hint: charlie advertises only mesh.tailscale,
                                                                                      but this node has tailscale disabled. Run: entangle config set mesh.tailscale.enabled true
                                                                                      Or:  ask charlie to also enable mesh.iroh.
  diana-phone                        jkl78... tailscale (control surface)  12m ago (tailscale)
```

The hint is *prescriptive*: it names which side needs a config change and gives the literal command. *Implementation note (deviation): nodes do not advertise their transport set, so `entangle mesh routes` cannot say which transports the peer has; for a peer no running transport reaches, it lists the literal `entangle config set mesh.<transport>.enabled true` for each transport this node lacks, plus a stopped tailnet, a missing `[scheduler] peers` address, or asking the peer to enable one of this node's transports, and states that bridging is not supported (the opt-in bridging below is not implemented).* This is the same UX philosophy as `entangle pair` failure modes (§6.3). **Opt-in bridging.** A node that participates in both `mesh.iroh` and `mesh.tailscale` MAY relay traffic between two peers that share no direct transport — a "transport bridge." This is **off by default** and requires three things:

1. The bridging node sets `[mesh.bridge] enabled = true` in `config.toml` AND lists which transport pairs it is willing to bridge: `pairs = ["iroh<->tailscale"]`.

2. Each endpoint biscuit cap explicitly authorizes relaying via the bridging node's NodeId. Concretely, a relayed message carries a biscuit chain `endpoint_A -> bridge -> endpoint_B` where `endpoint_A` and `endpoint_B` have each independently delegated the `mesh.relay` capability to the bridge's NodeId. **Without that delegation the bridge refuses; without that delegation the receiver also refuses.** This is dual-side opt-in.

3. The bridge logs every relayed message (peer-pair, byte-count, ALPN) to the observability plugin; the operator runbook calls out that bridges are an attack-amplifier surface and should be enabled sparingly. **Bridge cap-arithmetic — mandatory attenuations.** A bridge biscuit MUST be a *strictly attenuated* delegation of the endpoint's full cap. Delegation without attenuation would let a compromised bridge silently amplify itself into the endpoint's full network authority. The runtime rejects any bridge biscuit that lacks **all three** of the following Datalog facts:

*Implementation note (deviation): the transport bridge does not exist; no network path creates, sends or accepts a bridge token, so the token format may still change. What exists is the check of a token (`entangle_biscuits::bridge::verify_bridge_cap`) and the byte accounting of a receiver (`entangle_biscuits::relay::BridgeReceiver`). The restrictions are plain facts, not Datalog checks: `dest_pin("<peer-id>")`, `rate_limit_bps(N)`, `total_bytes_cap(N)`, `expires(<unix seconds>)` and `bridge(true)`. The verifier compares them with the ceilings below, so a token cannot leave out or weaken a comparison. All five must stand in one appended block, each once; in the authority block they are refused (`ENTANGLE-E0129`), as is a second value (`ENTANGLE-E0131`). The endpoint must hand the bridge only the finished token: with the unattenuated base token the bridge could append the restrictions itself.*

```datalog
// (a) Destination peer pinning — bridge can ONLY relay to this exact NodeId
check if relay_dest_node($d), $d == "ed25519:def34..."

// (b) Rate-limit — at most this many bytes per second
check if relay_rate_max($r), $r <= 1048576  // 1 MiB/s ceiling

// (c) TTL — bridge cap expires within ≤1 hour
check if time($t), $t <= 2026-04-28T15:00:00Z

// (d) Lifetime byte cap — cumulative bytes across the cap's lifetime
//     ( tightening alongside A-N1- task limits): a 1 MiB/s rate over
//     a 1h TTL implies up to 3.6 GiB. The lifetime cap closes the open-ended
//     amplification by capping the total at 1 GiB regardless of duration.
check if relay_total_bytes_max($t), $t <= 1073741824  // 1 GiB ceiling

// (e) Mandatory marker — recipients reject if absent
fact bridge_cap(true)
```

The receiver verifies the chain end-to-end:

```datalog
// At endpoint_B, verifying a relayed call:
allow if
    chain_origin($o), $o == "ed25519:abc12..."        // endpoint_A's pub key
    && chain_includes($b), $b == "ed25519:bridge..."  // the named bridge
    && bridge_cap(true)                                // attenuation marker present
    && relay_dest_node($d), $d == self_node_id()      // pinned to me
    && time($t), $t <= cap_ttl()                      // not expired
```

*Implementation note: `BridgeReceiver::verify` makes these checks. `chain_origin`: the token is signed by the identity key of the endpoint the traffic claims to come from. `chain_includes`: the `peer` fact of the authority block names the bridge that the transport authenticated (`ENTANGLE-E0128` otherwise, also when the fact is absent). `relay_dest_node`: the pinned peer is the receiver's own identity, derived from its key. It also requires `capability("mesh.relay")` and refuses a token whose revocation id is in the local set (`ENTANGLE-E0134`). Not covered: the second delegation of the dual-side opt-in, from the receiving endpoint to the bridge.*

**Test vectors.** The `entangle-signing` crate ships three test vectors at `crates/entangle-signing/testdata/bridge-vectors/`:

| Vector | Expected outcome | Why |
|---|---|---|
| `valid-bridge.bsk` | accept | All five attenuations present; chain signed by endpoint_A; bridge NodeId pinned to endpoint_B. |
| `missing-rate-limit.bsk` | reject (`ENTANGLE-E0118`) | (b) absent → bridge could amplify endpoint's bandwidth caps. |
| `wrong-dest.bsk` | reject (`ENTANGLE-E0119`) | (a) pins a NodeId other than the verifier's; bridge attempted lateral delegation. |
| `expired-ttl.bsk` | reject (`ENTANGLE-E0120`) | (c) `time($t)` exceeds biscuit's wall-clock at verification. |
| `missing-total-bytes-cap.bsk` | reject (`ENTANGLE-E0122`) | (d) absent → 1 MiB/s × 1h = 3.6 GiB unbounded amplification surface. (vector.) |
| `no-bridge-marker.bsk` | reject (`ENTANGLE-E0121`) | (e) `bridge_cap(true)` missing — receiver assumes a non-bridge cap is being abused as a bridge cap. |

*Implementation note (deviation): the vectors are in `crates/entangle-biscuits/testdata/bridge-vectors/`, with the public key and a list of the expected outcomes, and `crates/entangle-biscuits/tests/bridge_vectors.rs` runs them. Besides the files above they cover the other mandatory facts, the ceilings, a wrong signer, a wrong bridge and refused content. The refusals carry the codes of §16.3, not those of this table: `missing-rate-limit`, `missing-total-bytes-cap` and `no-bridge-marker` give `ENTANGLE-E0420`, `wrong-dest` gives `ENTANGLE-E0424`, `expired-ttl` gives `ENTANGLE-E0412`. E0120 and E0121 belong to the capability broker (capability not declared, plugin unloaded), and E0122 to an unused general variant of `EntangleError`. E0118 and E0119 are free, but using only these two would give one missing fact another code than the rest.*

CI runs the verifier against every vector; a regression that accepts any rejection vector breaks the build. **Implementation invariant (one line, machine-checkable;  expanded set).** `Bridge biscuits MUST satisfy: |attenuation_facts ∩ {dest_pin, rate_limit, total_bytes_cap, ttl_le_3600s, bridge_marker}| == 5` — enforced in `entangle-signing::verify_bridge` with a property test in `crates/entangle-signing/tests/bridge_attenuation.rs`. The receiver also tracks cumulative relayed bytes per bridge-cap-id and rejects further frames once `total_bytes_cap` is reached, even if the per-second rate-limit and TTL are still satisfied. *Implementation note: the property test is `crates/entangle-biscuits/tests/bridge_property.rs`. `BridgeReceiver` keeps one count per bridge cap, identified by the revocation id of the block with the five facts, so a copy that the bridge attenuated further continues the same count. In any period of one second at most `rate_limit_bps` bytes are accepted (`ENTANGLE-E0133` otherwise); a single frame above that number is always refused. The counts are in memory: after a restart of the receiver, a token that is still valid (at most one hour) starts again at zero.* The default-off posture is a deliberate security choice: a malicious node that accidentally has both transports enabled cannot become a covert relay without the explicit biscuit chain. The `entangle mesh routes` view annotates bridged peers: `bob-desktop... iroh (via charlie-server bridge)`. Latency and bandwidth from the bridge are surfaced in `entangle diag mesh`. **Capability tokens are transport-agnostic.** A biscuit minted under `mesh.local` is valid when the same peers later talk over `mesh.iroh` — the biscuit is signed by the Entanglement Ed25519 key, not the transport's keypair. This is what enables seamless transport handoff during a Wi-Fi/Tailscale flap.

### 6.4.1 Membership: chitchat-on-iroh-gossip

Entanglement commits to **chitchat layered on iroh-gossip** rather than plain SWIM-on-UDP. Chitchat's failure detector is tunable and we ship two profiles:

- `home` (default): generous timeouts, accepts a roaming laptop's 8-second sleep.

- `lan-stable` (advanced): tighter timeouts for desktop-only meshes.

### 6.5 Identity & key compromise recovery

`NodeId` = SHA-256(Ed25519 pubkey), stored at `$data_dir/identity.key`..:

*Implementation note (deviation): the code calls it `PeerId`: the first 16 bytes of the BLAKE3 hash of the public key, written as 32 hex characters (`crates/entangle-types/src/peer_id.rs`). Publisher fingerprints are made in the same way. A SHA-256 of the public key exists only as an additional fingerprint that `entangle pair` shows. The file `identity.key` holds the private key and is always in `~/.entangle`.*

- **Backup:** `entangle backup --to <path>` exports identity + trust keyring + paired-peer list, encrypted with a passphrase (Argon2id + XChaCha20-Poly1305).

- **Restore:** `entangle restore --from <path>` imports on a new device. Existing biscuits remain valid.

- **Identity rotation:** `entangle identity rotate` mints a new keypair. The old identity emits a signed "successor" record gossiped via chitchat for 7 days. Peers automatically migrate trust if they previously trusted the old identity (this is opt-in per peer with a prompt; default opt-in).

- **Key compromise:** `entangle trust revoke <ed25519:...>` adds the key to a local revocation set. Revocations are gossiped on the membership channel as signed messages with monotonic counters (preventing replay-revocation-spam). Receiving peers add the revocation to their local set. Critical: a compromised *publisher* key leaks into a kill-list within seconds across the connected mesh — closing. *Implementation note: nothing is gossiped. `entangle trust revoke` writes a record that the node signs into `~/.entangle/revoked-publishers.toml`; the key is refused on that node from then on, and a running daemon unloads its plugins at once and stops their calls after 10 s. Other nodes get the revocations as a file (`entangle trust export-revocations`, `import-revocations`): only records of trusted peers are accepted, and the operator of each node confirms them. The counter orders the records of an issuer and decides nothing; a replayed record is recognised by its digest, also after it was lifted. `entangle keyring remove` only forgets a key. See `docs/operations.md` §13.*

### 6.6 Capability tokens: biscuit-auth

Biscuits unchanged in semantics. Two additions:

- **Revocation gossip** as above (§6.5).

- **Datalog complexity mitigation:** Entanglement ships a curated set of biscuit *templates* (`mesh.peer`, `compute.gpu-job`, `agent.session`) in the SDK. Plugin authors compose templates rather than writing Datalog from scratch. Power-users can drop to raw Datalog. Acknowledged: this caps expressiveness in exchange for debuggability —. *Implementation note: a request for a GPU needs a `compute.gpu-job` token, and such a token is refused for every other request. The holder of a `mesh.peer` token appends the restriction by itself, without asking the issuer. No code uses `agent.session` yet.* *Implementation note (deviation): raw Datalog in tokens is not accepted. The per-request verifier (`entangle_biscuits::templates`) accepts only the facts of the templates and refuses third-party blocks (`ENTANGLE-E0461`). The verifiers for direct grants and bridge tokens (`entangle_biscuits::verifier`, `::bridge`) refuse rules, unknown facts, `trusting` scopes and third-party blocks (`ENTANGLE-E0130`); they evaluate checks over `time`, the only fact this node states, and refuse checks over anything else.*

*Implementation note (deviation): the three templates are in the host-side crate `entangle-biscuits` (`templates.rs`), not in the SDK. `entangle-sdk` has no token functions, and there is no interface through which a plugin creates or restricts a token.*

### 6.7 ALPN multiplexing

`entangle/control/1` membership; `entangle/scheduler/1` work; `entangle/stream/1` streaming tasks (§7.1; served on the same endpoint and port as `entangle/scheduler/1`); `entangle/agent/1` A2A; `entangle/blobs/1` blob transfer; `entangle/docs/1` shared-storage. Same as. *Implementation note:* `mesh.tailscale` has no ALPN (one TCP stream per connection), so a connection names the same protocol string in its first sealed record after the handshake and the server answers served / not served before anything else; streams over the tailnet carry the frames as sealed records whose first record authenticates the frame length. ---

## 7. Distributed Compute Scheduler (a Plugin)

### 7.0 Reference workloads

This document pins three reference workloads. The scheduler must satisfy each at MVP+1.

**Workload A — LLM inference offload (north-star).**
- Laptop running on battery launches a chat that needs 70B-parameter inference.

- Scheduler routes inference to the user's desktop with an Apple M4 Max / RTX 4090.

- Tokens stream back over the mesh; latency budget <300ms first-token, ≥30 tok/s sustained.

- Recipe: `llama.cpp` compiled as a tier-5 subprocess plugin for GPU offload (`compute.gpu` + `compute.npu` capabilities). A pure-Wasm CPU fallback exists for tier-2/3 deployments.

  *Implementation note: `llama.cpp` is not packaged as a plugin, and native (tier 4–5) plugins cannot stream. Instead a node can be configured with an OpenAI-compatible inference server that already runs on it (`[runtime.inference]`, crate `entangle-inference`, docs/operations.md §33). The daemon does not start that server and does not check which hardware it uses, and the server runs outside the OS sandbox and the capability broker. The adapter is implemented, but it is not connected to the stream server yet, so peers cannot use it. There is no pure-Wasm CPU fallback: a node without an inference server cannot run this workload unless the operator loads a `stream-plugin` component that does.*

- **Task type:** `StreamingTask` (§7.1). One executor; `Integrity::TrustedExecutor { allowlist: ["abc12...desktop-nodeid"] }` (§7.5). The submitter has out-of-band reason to trust the destination — it's their own desktop. Replication is rejected at submit-time (`replication=1`, `quorum=1` enforced).

- **RPC shape:** bidirectional QUIC stream over the `entangle/stream/1` ALPN (same endpoint as `entangle/scheduler/1`); `Credit`-based backpressure window of 32 chunks; partial results accepted (a half-streamed answer is still useful to the user). **Workload B — Batch image processing across a home cluster.**
- User has 8,000 RAW photos; runs `image-tool dehaze --recursive`. *Implementation note: the command is `entangle image dehaze --recursive <DIR> --output-dir <DIR>`. It divides each image into tiles and spreads them over the machines itself (docs/operations.md §32). RAW files need an external converter on the submitter. `scripts/benchmark-image-dehaze.py` measures the speedup on a mesh; the one below has not been measured.*

- Scheduler shards across 3 desktops; bandwidth-aware placement keeps blob transfers off the slow Wi-Fi link.

- Acceptance: 10× wall-clock speedup vs single machine on a well-balanced 3-node mesh. **Workload C — Test-suite parallelization for a Rust monorepo.**
- `cargo test --workspace` across mesh peers.

- Test crates packaged as Wasm components (where possible) or tier-5 subprocess units.

- Acceptance: results aggregated; flakiness retained semantics. If any of these three cannot be satisfied by the scheduler design, the scheduler is over- or under-engineered and we revise.

### 7.1 Task model — one-shot AND streaming

The task model has two variants. **One-shot** is the  design (submit-fetch-run-return).

```rust
enum Task {
  OneShot(OneShotTask),
  Streaming(StreamingTask),
}

struct OneShotTask {
  id: TaskId,
  component: Cid,
  signature: Ed25519Sig,
  resources: ResourceSpec,
  inputs: Vec<InputRef>,
  deadline: Option<Instant>,
  affinity: Affinity,
  retry: RetryPolicy,
  integrity: IntegrityPolicy,        // §7.5 — taxonomy
  // DoS limits — declared by submitter, enforced by both worker and submitter.
  // (A-N1-): without max_output_bytes, a malicious worker can return
  // arbitrarily large bytes and OOM the SemanticEquivalent verifier on the
  // submitter (which runs the metric locally per §7.5 verifier-locality).
  max_input_bytes:  u64,             // default: 16 MiB; submitter-side guard
                                     //   on the work-unit envelope before dispatch
  max_output_bytes: u64,             // default: 16 MiB; worker truncates,
                                     //   submitter rejects oversize before metric
}

struct StreamingTask {
  id: TaskId,
  component: Cid,                    // or subprocess binary CID for tier-5
  signature: Ed25519Sig,
  resources: ResourceSpec,
  initial_inputs: Vec<InputRef>,     // prompt, system prompt, generation params
  // Bidirectional channel handling — opened over the `entangle/stream/1` ALPN
  // upon task acceptance.
  channel: ChannelSpec {
    inbound:  ChunkSchema,           // submitter -> worker (e.g. additional turns)
    outbound: ChunkSchema,           // worker -> submitter (e.g. token chunks)
    backpressure: BackpressureMode,  // CreditBased { window: u32 } | Drop | Block
    max_chunk_bytes: u32,
    max_total_bytes: u64,            // (A-N1- tightening): cap on cumulative
                                     //   stream byte count across the task's
                                     //   lifetime. Default: 256 MiB. Worker
                                     //   closes with Reason::TotalBytesExceeded
                                     //   on overflow; submitter independently
                                     //   tracks and tears down at the same
                                     //   threshold (defense-in-depth).
    idle_timeout: Duration,          // close stream if no chunk in this window
  },
  integrity: IntegrityPolicy,        // §7.5 — TrustedExecutor or None for streams;
                                     // SemanticEquivalent rejected at submit-time
                                     // because per-chunk semantic equivalence is
                                     // not the right granularity (see §7.5)
  partial_result: PartialResultPolicy {
    // What does "result" mean if the stream is interrupted?
    accept_partial: bool,            // true for LLM (partial generation is useful)
    minimum_useful_bytes: u32,       // below this, treat as failure for retry
  },
  retry: RetryPolicy,                // retries restart from initial_inputs only
}

struct ResourceSpec {
  cpu: f32,
  memory_mb: u32,
  gpu: Option<GpuReq>,
  npu: Option<NpuReq>,
  custom: HashMap<String, f32>,
  network: NetReq,
  replication: u8,                   // 1 for streaming tasks (validated at submit)
  quorum: u8,                        // 1 for streaming tasks
}
```

*Implementation note: a task names its plugin by id and, optionally, the component by the BLAKE3 digest of the installed artifact; there is no Cid. A node with another component does not run it. The signature is the binding in the capability token (§7.4). `affinity` is a list of preferred nodes: it orders the nodes that can run the task and excludes none, because a fixed set of nodes is `TrustedExecutor`. `custom` has at most 16 entries; the operator of a node declares what it offers, and running tasks do not reduce it. The network requirement is a bandwidth that only changes the score. Replication and quorum are in the integrity policy.*

*Implementation note: `idle_timeout` is `ChannelSpec.idle_timeout_ms`. It is optional and off by default, the submitter enforces it, and it does not run while the worker has no credit. `max_total_bytes` counts input chunks and output together. The initial input has its own limit, `max_input_bytes`. `minimum_useful_bytes` is a field of the task, not of the partial-result policy: an interrupted stream with less output keeps nothing and may restart although chunks were delivered.*

**Integrity for streams.** Streaming tasks accept only `Integrity::TrustedExecutor` or `Integrity::None` (see §7.5). Hash-quorum across replicas does not apply — there is one executor and tokens flow back as they are produced. Replication of streaming inference would require running the same prompt on N executors, comparing outputs *somehow* (semantic? per-chunk?), and choosing a winner — and the latency-to-first-token would explode. The right answer is: **trust the executor (your own desktop, by NodeId allowlist) or don't dispatch**. **DoS limits — explicit byte ceilings on every task variant.** The verifier-locality rule of §7.5 (the `SemanticEquivalent` metric runs on the **submitter** over raw outputs from N replicas) closes the rubber-stamp attack but creates a new amplification: a malicious worker can return arbitrarily large bytes and OOM the submitter before the metric is even instantiated. | Field | Default | Worker MUST | Submitter MUST |
|---|---|---|---|
| `OneShotTask.max_input_bytes` | 16 MiB | Reject envelopes whose `inputs` resolve to >limit (refuse before fetch) | Validate own envelope before signing/dispatch |
| `OneShotTask.max_output_bytes` | 16 MiB | Truncate output at limit; set `truncated=true` in `ResultEnvelope` | Reject any `ResultEnvelope` with `actual_bytes > declared` **before** invoking the integrity metric; emit `OutputSizeExceededWarning { peer_id, declared, actual }` to telemetry; decrement peer reputation per §7.5 layer 3 |
| `StreamingTask.channel.max_chunk_bytes` | (existing, u32) | Reject submitter-issued chunks above limit; abort stream | Drop worker-issued chunks above limit; close with `Reason::ChunkSizeExceeded` |
| `StreamingTask.channel.max_total_bytes` | 256 MiB | Track running total; close stream with `Reason::TotalBytesExceeded` on overflow | Track independently; tear down + reputation penalty if worker exceeds without self-closing |

**Workload A defaults updated.** Workload A (LLM offload) declares `max_output_bytes = 1 MiB` for the one-shot non-streaming variant (a typical inference response with 1024 tokens at ~4 chars/token + JSON envelope = comfortably under 1 MiB). The streaming variant declares `max_total_bytes = 64 MiB` (covers very long generations without enabling memory exhaustion). **Verifier short-circuit (formal).** The submitter's result-acceptance pipeline is:

```rust
// Submitter-side, before invoking the SemanticEquivalent metric:
fn accept_result(env: ResultEnvelope, task: &OneShotTask) -> Result<RawOutput> {
    if env.actual_bytes > task.max_output_bytes {
        telemetry::emit(OutputSizeExceededWarning {
            peer_id: env.executor_node_id,
            declared: task.max_output_bytes,
            actual: env.actual_bytes,
        });
        reputation::decrement(env.executor_node_id, ReputationReason::OversizedOutput);
        return Err(Error::OutputSizeExceeded);   // metric is NEVER instantiated
    }
    // Only past this guard does the metric component get loaded:
    metric::compare(...)
}
```

The metric (a Wasm component) is **never instantiated** for an oversized result. This bounds the verifier's worst-case memory at `N × max_output_bytes` regardless of worker behavior. *Implementation note: the submitter reads at most `max_output_bytes` + 64 KiB of an answer, checked against the declared length before anything is allocated. While it decodes an answer it holds both the frame and the output, so up to twice that for a moment. Over `mesh.iroh` a peer can in addition have about 5 MB per connection on the way that nobody has read yet; QUIC flow control stops it there.* **Tightening pass — parallel limit audit.** While addressing `A-N1-`,  audited every task-shaped surface for the parallel "missing limit" defect:

  *Implementation note (deviation): a `ResultEnvelope` has no `truncated` flag. A worker whose output is larger than the limit returns the error `OutputTooLarge` and no output at all. The submitter treats that answer as a failed replica and does not lower the worker's reputation. The submitter also checks the size itself before it starts the metric. If a worker sends more bytes than allowed, the submitter lowers the reputation of that worker, and the complete task fails with `ENTANGLE-E0300`, even if the other replicas agree.*

- **`max_input_bytes` (OneShotTask):** added (default 16 MiB). Without this, a malicious *submitter* could ask 100 honest workers to fetch 100-GiB blobs and consume their bandwidth — a reverse-direction DoS. Worker validates before fetching `InputRef` blobs from `iroh-blobs`.

- **`max_total_bytes` (StreamingTask):** added (default 256 MiB). capped per-chunk size but had no lifetime cap — a worker could send 16 MiB chunks forever. Both ends track and tear down at the threshold.

- **Bridge biscuit lifetime byte cap (§6.4):**  specified a per-second rate limit (`relay_rate_max($r), $r <= 1048576`) but no cumulative session cap. adds a fifth mandatory attenuation `relay_total_bytes_max($t), $t <= 1073741824` (1 GiB ceiling per bridge cap lifetime). See §6.4 update below; bridge attenuation invariant becomes `|attenuation_facts ∩ {dest_pin, rate_limit, total_bytes_cap, ttl_le_3600s, bridge_marker}| == 5`. **Streaming RPC shape (Workload A example).** Submitter opens a bidirectional QUIC stream over the `entangle/stream/1` ALPN (accepted on the worker's scheduler endpoint, same port) to the chosen worker:

```
Submitter -> Worker:  StreamOpen { task_id, initial_inputs: { prompt: "...", max_tokens: 1024, temperature: 0.7 } }
Worker    -> Submitter: StreamAccepted { task_id, first_token_eta_ms: 120 }
Worker    -> Submitter: Chunk { seq: 0, bytes: "Hello" }
Worker    -> Submitter: Chunk { seq: 1, bytes: " world" }
Submitter -> Worker:    Credit { add: 32 }                # backpressure window refill
Worker    -> Submitter: Chunk { seq: 2, bytes: "!" }
Worker    -> Submitter: StreamClosed { reason: EndOfGeneration, total_bytes: 4827, tokens: 1024 }
```

*Implementation note (deviation): the frames are in `crates/entangle-scheduler/src/stream/frame.rs` and carry less than the examples here and below:*

| Frame in the examples | Field in the example | What the code has |
|---|---|---|
| `StreamAccepted` | `first_token_eta_ms` | no estimate; the frame returns the policy hash, the channel limits, the input window and the timeout |
| `StreamClosed` | `tokens` | no token count; the end frame has the number of chunks and bytes, the transcript hash and a signature |
| `StreamClosed` | `reason` | not in the end frame, which exists only for a normal end; the error and cancel frames have a reason |
| `Pong` | `rtt_estimate_ms` | not sent; the side that sent the `Ping` measures the round-trip time. `Pong` returns the sequence number and time of the `Ping` |
| `Chunk` | `ts`, `executor_node_id` | neither; the executor is the peer that the transport authenticated |

`Credit` flow control implements the `BackpressureMode::CreditBased { window: 32 }` channel spec. Backpressure is end-to-end: a slow-reading submitter does not OOM the worker. The `chunk` envelope carries a per-task biscuit (so a misbehaving submitter cannot inject extra turns into someone else's stream); biscuits are minted at task acceptance and attenuated for the stream lifetime. *Implementation note: a chunk carries no token. The transport authenticates the peer of every frame, and the token is bound to the stream's `Open`. The worker asks after it has read the `Open`, and while the stream runs at each heartbeat (at least every 5 s), whether the peer is still on its allowlist and the token's revocation ids are still unrevoked, and closes the stream if not.* **Credit-exhaustion deadlock — explicit behavior.** When the producer (worker) saturates the credit window and the consumer (submitter) issues no further `Credit { add: N }` frame, the worker MUST NOT spin-wait or block forever. The runtime defines the following sequence:

```rust
// Worker-side, inside the streaming task loop:
loop {
    if credits_remaining == 0 {
        match timeout(task_timeout, await_credit_signal()).await {
            Ok(Credit { add }) => credits_remaining += add,
            Err(_) => {
                // No credit issued before task_timeout elapsed.
                emit_event(StalledEvent {
                    task_id, peer_id: self_id,
                    last_seq: last_emitted_chunk,
                    bytes_emitted, ts_now,
                });
                state = StreamingState::Stalled;
                scheduler.notify(StalledEvent { /*... */ });
                // Scheduler may: (a) preempt and reassign, (b) extend the
                // timeout via a control frame, or (c) cancel the task with
                // CancelReason::SubmitterUnresponsive. return Ok(StreamOutcome::Stalled);
            }
        }
    }
    let chunk = produce_next_chunk().await?;
    send(chunk).await?;
    credits_remaining -= 1;
}
```

**Defaults and overrides.** `task_timeout` defaults to **30 minutes**, configurable per task via `StreamingTask.channel.credit_exhaustion_timeout`. Streams with `task_timeout == 0` are rejected at submit-time (would cause an immediate stall on the first credit underflow). **Heartbeat ping (mandatory).** Independent of `Credit` frames, both ends of the stream send a `Ping` frame every **5 seconds**. Three consecutive missed pings (15s) auto-close the channel with `Reason::PeerLost`. The `Ping` frame is a 16-byte fixed-size control frame on the same QUIC stream [Implementation: `Ping { seq, ts_ms }` is a small postcard-encoded control frame (varint fields, at most `CONTROL_FRAME_MAX` = 2 KiB, typically under 32 bytes), not fixed-size] — it is unaffected by application-level credit exhaustion (i.e. `Ping` flows even when data credits are 0). *Implementation note: a ping, and the answer to it, wait behind the frame that is being written, and behind what the transport has buffered. On a slow link a missed answer therefore does not mean that the peer is gone. An accepted chunk, input chunk or `Credit` counts like a `Pong`, and so does a `Ping` that arrives while the receiver's own chunks are still being written, or can still be on their way after the transport took them, at 8 KiB/s or more. The 15 s count from the end of that time. A `Ping` alone does not.* The implementation lives in `entangle-plugin-scheduler::stream::heartbeat`.

```
Worker    -> Submitter: Ping { seq: 41, ts: 2026-04-28T11:23:55Z }
Submitter -> Worker:    Pong { seq: 41, ts: 2026-04-28T11:23:55Z, rtt_estimate_ms: 18 }
```

**State transitions:**

```
Active -- credit_exhausted + task_timeout --> Stalled
Stalled -- scheduler.preempt() ----------> Cancelled
Stalled -- credit received -------------> Active
Stalled -- task_timeout * 2 (no recovery) -> Cancelled
Active|Stalled -- 3 missed pings -------> Closed { reason: PeerLost }
```

*Implementation note: at the defaults (`task_timeout` 30 minutes, a stream of at most 1 hour) twice the `task_timeout` and the wall-clock limit of the stream end together. A stream that is stalled then is closed as `SubmitterUnresponsive`, not as timed out.*

**StalledEvent surface.** Operators see stalled streams in `entangle logs scheduler --filter StalledEvent` and as the Prometheus counter `entangle_scheduler_streams_stalled_total{peer_id="..."}`. [Implementation: the counter is labelled by what the scheduler did — `{outcome="preempted"|"extended"|"reassigned"|"waited"}` — never by peer id, which would make its cardinality unbounded; the peer is in the `StalledEvent` log line. The submitter also reports a *producer* stall (credit held, nothing sent), which is what stall blame counts.] **Partial-result attribution — chunk signing.** Every `Chunk` frame is signed by the executor with their `peer_id`'s Ed25519 key:

```rust
struct SignedChunk {
    seq: u64,
    bytes: Vec<u8>,
    ts: Instant,
    executor_node_id: NodeId,
    // Signature over "entangle/stream/chunk/v1" || 0x00 || task_id || policy_hash
    //   || request_digest || seq (u64 BE) || BLAKE3(bytes)  — domain-separated,
    //   bound to the task's policy hash (INV-INT-1) and to the request itself
    //   (request_digest: BLAKE3 over the Open frame's plugin, BLAKE3(input)
    //   and requested limits; a reused task_id cannot relabel output); no
    //   timestamp: ordering is the seq.
    // Verified by submitter on each chunk against the executor's
    // transport-authenticated key; chunks chain into a BLAKE3 transcript
    // hash that the executor's signed End frame commits to.
    signature: Ed25519Sig,
}
```

Submitter accumulates the signed chain locally. On stall, disconnect, or `Cancelled` outcome:

- The partial transcript is cryptographically attributable to the named executor — useful for **billing** (federated mesh: pay-per-token), **audit** (which peer produced the half-completed answer), and **blame** (a peer that consistently stalls after 50% completion is reputation-downranked separately from peers that fail-fast).

- The chunk-signature transcript is also the input to the §11 #19 **false-attribution attack** mitigation: a submitter cannot fabricate "this peer gave me bad output" without forging a chain of valid signatures (which the threat model treats as equivalent to key compromise, handled by §6.5 revocation gossip). The chunk-signing overhead is amortized: signing happens on the executor at chunk-emission time (~50µs per chunk on commodity hardware); verification on the submitter is async and does not gate UI rendering for `accept_partial: true` workloads. Streams with `accept_partial: false` block on signature-chain validity before marking the result complete. **False-attribution closure.** §11 gains threat-model entry #19: "Submitter fabricates partial-output blame against an executor." Closed by chunk signing: the executor's pubkey is the only entity that can produce a valid `SignedChunk`; absent key compromise, attribution is provable.

*Implementation note: the submitter checks the signature of every chunk before it delivers the chunk, also with `accept_partial: true`. The code is in `crates/entangle-scheduler/src/stream/submitter.rs`. The threat table in §11 ends at #18; the entry #19 named above is not in it.*

### 7.2 Resource advertising

Standard lifecycle §7.2 — gossiped capability surface records with cpu/gpu/npu/storage/links.

*Implementation note (deviation): there is no gossip. A node asks each trusted peer for its record about every 20 s, over the scheduler protocol, which already authenticates the peer and checks its trust. The record holds CPU, memory, GPU, NPU, cost, task slots, running tasks, free stream places and the loaded plugins. It has no storage field, because no task can ask for storage, and no link field, because the submitter measures the round trip itself (§7.3). Until a peer has answered, its hardware comes from its mDNS record; a peer known only from the tailnet or from `[scheduler] peers` is then placed as one core without memory or accelerators. What it answered is kept while it is trusted, also when no source reports it for a while. The worker pool is refreshed every 3 s and holds only peers that are `trusted` in `peers.toml`.*

### 7.3 Placement

Greedy bin-packing with multi-criteria score (resource fit + locality + link quality + load − cost). Tie-breaker: lower NodeId lex order wins. Network-bandwidth-aware placement remains a differentiator — placement reads link quality from the gossip record..iroh.computer` being marketing latency is honored: link quality is **measured locally** by `iroh-net-report` probes between this node and each peer; the public benchmark is referenced only as evidence the underlying transport is observable.

*Implementation note: the submitting node is a candidate for its own tasks. A node that lacks a resource or the plugin, or whose reputation is excluded, is left out. The others are ordered by: answered the last question for its record, has a free task slot, is preferred by the task, is known to have the plugin, load (among full nodes), score, this node first, lower peer id. This node wins a tie because nothing has to be sent; between other nodes the tie-breaker is the one above. Load is the number of running tasks divided by the task slots of the node (`[scheduler] task_slots`, by default one per core), and an attempt counts from the moment it is placed. Slots are not enforced: tasks are not packed by the CPU and memory they declare, because nothing limits a task to them. Bandwidth is part of the score but never excludes a node, because nothing measures it. Link quality is the round trip that this node measures with a control frame, not an `iroh-net-report` probe.*

### 7.4 Work unit format

Submitter `iroh-blobs put`s component → Cid; signs `(Cid, ResourceSpec, inputs_cid, deadline)` → biscuit; sends to scheduler peer; scheduler picks worker(s); worker fetches, verifies signature against publisher allowlist, instantiates, runs.

*Implementation note (deviation): the submitter does not sign a work unit. It appends to its capability token a block that names the hash of the component, the resources, the input, the limits, the deadline and the policy. The token names the submitter as its holder, the transport proves that identity, and the token is valid once and for 60 s. So the worker knows that this peer asked for exactly this task, as with a signature. What is missing: only the worker can check this, and nothing remains that proves the request to a third party. The component is named by the BLAKE3 digest of the installed artifact and is not fetched by CID.*

### 7.5 Byzantine result integrity — policy taxonomy

 had one mechanism (replication + hash quorum). That works for deterministic Wasm; it does **not** work for the north-star workload (LLM inference is non-deterministic by sampling, by GPU-kernel precision, and by batch size). generalizes to a **policy taxonomy** chosen per-task by the submitter and validated at submit-time:

```rust
enum IntegrityPolicy {
  /// Hash-quorum. For pure CPU/GPU compute with fixed seeds and bit-stable kernels.
  /// Byzantine fault tolerance up to floor((N-1)/2). Rejected at submit if the
  /// task's component manifest declares `pure: false` or uses non-deterministic
  /// host functions (system.entropy, system.clock with sub-second resolution, GPU
  /// floating-point kernels not flagged `bit-stable`).
  /// [Implementation: non-determinism is declared in the manifest as
  /// `[plugin] pure = false` and/or `nondeterministic = ["clock" | "entropy" |
  /// "network" | "gpu-float"]`, and implied by a `net.lan` / `net.wan`
  /// capability; the submitter checks the copy its kernel loaded and each
  /// executor its own (`ENTANGLE-E0470`). The functions that the component
  /// imports are checked against a list of permitted ones
  /// (`ENTANGLE-E0220`); `--assume-deterministic` overrides this for one
  /// task. `wasi:cli/environment` is permitted, because the host gives an
  /// empty environment, and the hash seed is computed from the input.]
  /// [Implementation: `Deterministic { replicas }` — the quorum is not a field;
  /// it is always a strict majority, replicas / 2 + 1, which gives the stated
  /// tolerance and the `{ 3, 2 }` default.]
  Deterministic { replication: u8, quorum: u8 },

  /// Replicate and compare via a plugin-supplied similarity metric. For LLM /
  /// vision / any non-deterministic-but-semantically-equivalent workload. The
  /// metric is itself a Wasm component (interface `entangle:integrity/metric@0.1.0`)
  /// whose `compare(a, b) -> f64` returns a pairwise distance; the policy accepts
  /// if pairwise distance < threshold for at least `quorum` pairs. ///
  /// [Implementation: the `quorum` pairs are counted within the agreement
  /// cluster of the returned output — it plus the replicas within threshold of
  /// it — so agreeing pairs in an unrelated cluster never count toward it;
  /// equally-supported outputs that contradict each other are refused.]
  /// The metric plugin is supplied by the submitter and signed by a publisher in
  /// the user's trust root. Common choices:
  ///   - `entangle-metric-bleu`              (BLEU score for token-stream output)
  ///   - `entangle-metric-embedding-cosine`  (cosine over a sentence-embedding model)
  ///   - `entangle-metric-logprob-kl`        (KL divergence over per-token logprobs)
  /// [Implementation: `plugins/metric-logprob-kl` takes a JSON array of
  /// token-to-logprob objects, one per position, and returns the mean
  /// symmetrised KL divergence.]
  /// Streaming tasks reject this policy at submit-time (chunk-level semantic
  /// equivalence is not well-defined; you'd compare two whole streams against
  /// each other after both finish, which loses the streaming property).
  SemanticEquivalent {
    replication: u8,
    quorum: u8,
    metric: PluginRef,        // signed Wasm component implementing the metric
    threshold: f64,
  },

  /// Single-source from a NodeId the submitter has out-of-band reason to trust
  /// (their own desktop, a server they admin, a paired family device). No
  /// replication; correctness rests on the allowlist. The work unit's signed
  /// component CID is recorded with the result for after-the-fact audit.
  /// [Implementation: the result records the BLAKE3 digest of the component
  /// artifact the executor reports having run (plugins are addressed by id,
  /// not shipped by CID); `require_attested_inputs` is not implemented — it
  /// needs attestation hardware.]
  TrustedExecutor {
    allowlist: Vec<NodeId>,   // candidate executors; scheduler picks one
    require_attested_inputs: bool,  // require Ed25519-signed input refs
  },

  /// Future work: TEE attestation (SEV-SNP, TDX, Apple Secure Enclave for some
  /// workloads). Spec carries the variant so the wire format is forward-compatible
  /// but the scheduler rejects it with `unsupported_in_phase` until Phase 4+.
  Attested { tee: TeeKind /* SevSnp | Tdx | AppleSe | NitroEnclave */ },

  /// Explicit opt-out for cache-warming, best-effort jobs, fire-and-forget
  /// telemetry processing. The submitter accepts that any peer can return
  /// anything; reputation tracking is still applied. None,
}
```

**Default policy per workload type** (also stated in §7.0):

| Workload | Default policy | Rationale |
|---|---|---|
| Workload A (LLM offload to user's own desktop) | `TrustedExecutor { allowlist: <user's own NodeIds> }` | The user trusts their own hardware. Hash-quorum is the wrong tool. |
| Workload B (image batch) | `Deterministic { replication: 1, quorum: 1 }` for trusted-peer mesh; `Deterministic { 3, 2 }` for federated mesh | Image filters are deterministic; replication is cheap. |
| Workload C (test parallelization) | `Deterministic { replication: 1, quorum: 1 }` | Tests must be deterministic to be useful; rerun on flake (`retry`). *Implementation note: a flaky test is one that fails and then passes. With the `c` preset a task whose plugin returns an error or traps runs once more, and a success of the second run is reported as flaky. A failure that is written into a successful output is not seen.* |
| Federated public LLM eval | `SemanticEquivalent { 3, 2, metric: bleu, threshold: 0.85 }` | Distributed eval where workers don't know each other; semantic agreement is the right primitive. *Implementation note: `--workload a-federated`. The code compares distances, so the threshold is 0.15 = 1 − 0.85, and the quorum counts agreeing pairs.* |

- **Layer 2 (deterministic-replay attestation).** Applies to `Deterministic` and `SemanticEquivalent` tasks. The scheduler spot-checks 1% of completed tasks. Attestation failures downrank the offending peer. [Implementation: "completed" means accepted; the re-run happens after the result is returned and never changes it, on the submitter's own kernel when it has the plugin, else on a randomly drawn remote executor that ran none of the task's replicas (an outvoted local replica's output counts as the re-run). One re-run never outweighs the replicas: a mismatch is decisive only from a `Deterministic` re-run on the submitter's own kernel; otherwise an independent tie-breaking re-run decides — it corroborates the mismatch, which downranks every remote replica behind the accepted output (the offending peers), or it reproduces the accepted output, which downranks the remote checker instead; with no tie-breaker nobody is blamed. A confirmation credits the replicas. Tasks whose accepted output the submitter's own kernel already produced are not re-run. The rate is `[scheduler] spot_check_probability`.]

- **Layer 3 (per-peer correctness reputation).** EWMA of `correct / total` per peer per policy variant. Thresholds 0.95 / 0.90 / 0.80. Reputation is maintained *separately* per policy: a peer can be trusted for `Deterministic` jobs and not for `SemanticEquivalent`, and that asymmetry is preserved. [Implementation: an excluded peer gets no task of that policy, not a first try either, also when the task's allowlist names it. An accepted result under `None` and `TrustedExecutor` raises the score; a single `Deterministic` run does not, because nobody compared its output. An exclusion ends in probation 24 h after the last observation, because a peer without work could not recover. The scores are kept in `~/.entangle/reputation.toml` over a restart and never leave the node.] **Submit-time validation.** `entangle-scheduler` rejects mismatched combinations at submit-time with a clear error:

```
error: task uses StreamingTask + Integrity::Deterministic
       Streaming tasks cannot be hash-replicated (chunked outputs do not
       support quorum across replicas). Use Integrity::TrustedExecutor.
 hint: declare your own NodeIds in compute.peers.trusted, then submit
             with --integrity trusted-executor=<nodeid>.
```

*Implementation note: an entry of `compute.peers.trusted` counts only while `peers.toml` also has the peer as `trusted`. `--integrity trusted-executor` without a node id uses all entries that count. A task can also name its executors: `--integrity trusted-executor --allow <peer-id>`.*

The threat model (§11) names them separately. **SemanticEquivalent metric TCB — verifier-locality rule.** The  `SemanticEquivalent { metric, threshold }` policy referenced "plugin-supplied metrics" without nailing down trust. Left unconstrained, a malicious metric plugin could rubber-stamp poisoned outputs by always returning `distance < threshold`. **Rule 1 — Curated stdlib metrics signed by Entanglement's publisher key.** Entanglement ships a fixed, audited set of stdlib metrics signed by `ed25519:entangle-stdlib-metrics-2026` (the project's publisher key, distinct from any release key). These run in the broker's wasm sandbox at **tier 2** (no network, no fs):

| Metric crate | Computes | When to use |
|---|---|---|
| `entangle-metric-bleu-4` | BLEU-4 over token streams | Generic NLG eval. |
| `entangle-metric-embedding-cosine` | Cosine over a pinned sentence-embedding model | Semantic equivalence of free-text outputs. [Implementation: the pinned model is a self-contained feature-hashing embedding (words and character trigrams into 512 signed buckets), not a neural sentence-embedding model; numeric outputs are compared as embeddings directly.] |
| `entangle-metric-numerical-l2-relative` | Relative L2 over numeric tensors | Numerical workloads (matrix multiply, simulation). |
| `entangle-metric-image-ssim` | SSIM over images | Vision pipelines; fixed reference impl. [Implementation: `plugins/metric-image-ssim` compares PNG or JPEG outputs of equal size, decoded inside the component with size limits; the distance is `1 - SSIM`.] |

*Implementation note (deviation): the project has no separate publisher key for metrics. The metrics are source packages (`plugins/metric-*`), and whoever builds one signs it with their own key. Rule 2 therefore applies to them as well.*

The stdlib set is deliberately small and is curated by the `security-lead` role (§12.1). New entries require the same review as any L2 crate addition. **Rule 2 — Custom metrics MUST be signed by a key on the SUBMITTER's keyring (not the worker's).** A custom metric plugin (e.g. `acme-metric-domain-specific-similarity`) can be used iff:

```
worker.verify_metric_signature(metric_plugin) == true
   iff metric_plugin.publisher_pubkey ∈ submitter.signed_keyring
```

Concretely: the submitter signs the integrity policy (including the metric plugin's CID + publisher pubkey) inside the work-unit envelope. Worker rejects metrics it cannot verify against the submitter's pinned key. **A malicious worker cannot silently substitute its own metric plugin** — the signed envelope is the source of truth. **Rule 3 — Verifier-locality: the metric runs on the SUBMITTER's machine.** This is the keystone fix. Workers run the actual job (e.g. LLM inference) and return raw outputs. They **never** run the integrity metric. The submitter receives N raw outputs from N replicas, runs the metric *locally* over each pair, and computes the quorum decision. Workers cannot rubber-stamp because workers never produce the metric output:

```
[Submitter]                         [Worker_1]         [Worker_2]         [Worker_3]
  |                                    |                  |                  |
  |--- WorkUnit { task, metric_cid } ->|                  |                  |
  |--- WorkUnit { task, metric_cid } -------------------->|                  |
  |--- WorkUnit { task, metric_cid } ----------------------------------------->|
  |                                    |                  |                  |
  |                              [run task, return        |                  |
  |                                raw output_1]          |                  |
  |<--- raw output_1 -------------------|                  |                  |
  |<--- raw output_2 ---------------------------------------|                  |
  |<--- raw output_3 ----------------------------------------------------------|
  |                                                                            |
  | [Submitter loads metric.wasm in local wasm sandbox. |
  |  Runs metric.compare(output_i, output_j) for each pair. |
  |  Accept iff distance < threshold for ≥ quorum pairs.]                     |
```

The metric CID flows in the envelope so workers know **which** metric the submitter intends, but workers do not execute it. Workers receive the same envelope; the metric reference is purely for logging/audit (so a worker can refuse a task whose metric they recognize as too expensive to be plausible — e.g. an `embedding-cosine` over a 1TB embedding model on a worker without 1TB of memory). *Implementation note: the operator of a worker names the metrics to refuse in `[compute] refuse_metrics`; the worker does not judge the cost of a metric itself.* **Sequence diagram explicitly added to §7.5.** The above is canonical. If a paper-protocol divergence ever ships, the  invariant is the spec. Implementation lives in `entangle-plugin-scheduler::integrity::semantic_equivalent` with a verifier in `entangle-plugin-scheduler::tests::integrity::no_worker_metric_execution` that asserts (via wasmtime trace) that no metric component is ever instantiated on the worker side. **TCB consequence.** A malicious metric plugin can only ever poison the submitter's *own* result acceptance (which is by definition the submitter's risk). It cannot rubber-stamp poisoned worker output for unrelated submitters. The metric plugin TCB is bounded by the submitter's keyring, not the global mesh trust root. **IntegrityPolicy mid-task immutability  — invariant.** `IntegrityPolicy` is part of the **signed work-unit envelope**. The worker MUST verify `sha256(envelope.policy_canonical_form) == envelope.policy_hash` before execution begins, and again before each replica result is returned. The submitter cannot mutate the policy mid-task; replications receive the **same** policy. Stated as a one-line invariant:

> **INV-INT-1:** ∀ replica r ∈ task.replicas. r.observed_policy_hash == task.envelope.policy_hash, and the policy is immutable for the lifetime of the task. Enforced in `entangle-plugin-scheduler::work_unit::verify_envelope` and tested by `tests::policy_immutability::cannot_mutate_after_dispatch`. **Verifier output-size short-circuit  — invariant.** The verifier-locality rule (metric on submitter) closes rubber-stamping but enables an output-size DoS: a malicious worker returns 1 GiB of garbage, the submitter loads the metric Wasm component and OOMs while feeding the comparison. makes the size guard a precondition for instantiation, not a post-hoc check inside the metric:

> **INV-INT-2:** The verifier (metric runner on the submitter) MUST enforce `max_output_bytes` before instantiating the metric component. Oversized `ResultEnvelope` short-circuits to result rejection + reputation penalty without invoking `metric.compare(...)`. Equivalently: in the submitter's result-acceptance pipeline, `env.actual_bytes > task.max_output_bytes` is a terminal `Err(OutputSizeExceeded)` branch above the metric load site, and `OutputSizeExceededWarning { peer_id, declared, actual }` is emitted to telemetry on every trip. Enforced in `entangle-plugin-scheduler::integrity::semantic_equivalent::accept_result` and tested by `tests::integrity::oversized_output_short_circuits` (asserts via wasmtime trace that no metric component is instantiated when `actual_bytes > max_output_bytes`).

*Implementation note (deviation): the policy envelope has no signature of its own. The worker checks SHA-256(policy) against `policy_hash` before it runs the task and computes the hash again for the result. What protects the envelope is the authenticated connection and the submitter's capability token, which covers the task id, the plugin id, the BLAKE3 hash of the input and `policy_hash`. A request without a token, possible only with `[trust] require_capability_tokens = false`, has no such binding; it relies on the connection and the list of trusted peers. The worker checks that the metric's publisher key matches its plugin id; whether that key is trusted is decided by the submitter, against its own keyring.*

*Implementation note: the paths `entangle-plugin-scheduler::…` in this section and in §7.1 are design names. The code is in `crates/entangle-scheduler` (`work_unit.rs`, `integrity.rs`, `stream/heartbeat.rs`), the tests are `crates/entangle-scheduler/tests/integrity_atc.rs` and `stream_atc.rs`.*

### 7.6 Failure handling

Crash → retry per policy. Partition → SWIM marks `dead` after `home`-profile timeout, in-flight tasks reassigned. Deadline miss → cancel. Speculative execution + stragglers are documented in §7.5.

*Implementation note: §7.5 does not describe them. `[scheduler] speculation` (`off`, `fixed` or `median`; default `off`) controls the second copy of a slow one-shot task. Only an attempt that runs on a remote worker gets one, and only if another eligible worker exists; a task on the local kernel gets none. See "Failure handling" in docs/operations.md §11.*

*Implementation note: there is no SWIM membership, so no peer is marked `dead`. A partition is noticed per one-shot task instead: the worker sends a "still running" frame on the task's exchange every twelfth of the task's timeout (at least 1.5 s, at most 5 s), and after four such intervals without any byte the submitter takes it for lost and retries under the task's policy. When the deadline passes, the submitter closes the exchange and sends a `Cancel` frame on a new connection. A worker stops a task whose submitter's connection has ended; behind a silent partition it notices after the QUIC idle timeout (30 s) over `mesh.iroh`, and over `mesh.tailscale` on Linux when a frame has not been acknowledged for 30 s (`TCP_USER_TIMEOUT`). On macOS TCP keep-alive probes take the place of that limit.*

---

## 8. Agent Integration — Subprocess Tier-5 (committed)

This section commits to tier-5 subprocess for the agent host.

### 8.1 Decision

**Claude Code, Codex, OpenCode, Aider, Cline, and Continue run as tier-5 subprocess plugins.** Bundling a Node.js runtime as a Wasm-embedded JS engine is **rejected** — Claude Code and peers use Node's native `fs`, `child_process`, native modules, and pty; porting them is intractable. The user's first tier-5 install (typically Claude Code) sees a clear prompt:

```
Entanglement is about to install:    agent-host-claude-code v1.7.3
Tier:                          5 (Native subprocess)
Sandbox:                       Linux/Landlock+seccomp
Granted capabilities:          net.wan { hosts: ["api.anthropic.com"] }
                               storage.local { mode: rw, scope: $plugin_data }
                               agent.invoke
                               (proposed, can edit)
Why this is tier-5:            Claude Code is a Node.js application that
                               requires a native runtime; cannot run as Wasm.
                               It runs in a per-OS sandbox; tool calls flow
                               through Entanglement's MCP gateway and are audited.

  [Y]es / [n]o / [c]ustomize caps / [l]earn more
```

*Implementation note (deviation): an agent is not a plugin. `entangle agent run <agent>` starts the program that is already installed, behind the gateway and, on Linux, in the agent sandbox. On other systems there is no agent sandbox. If the Linux host lacks a layer of it, the agent starts with a warning; `--require-sandbox` refuses the start instead, and `--no-sandbox` turns the sandbox off. An agent has no package, manifest or tier, so there is no install prompt like the one above, and `max_tier_allowed` does not apply to it.*

### 8.2 Per-OS sandboxing of the Node.js subprocess

| OS | Isolation |
|---|---|
| Linux | `unshare` + Landlock (filesystem allowlist matches `storage.local` scope) + seccomp-bpf (network syscalls allowed only to `net.wan` allowlist via socket filter; raw sockets blocked); user namespace; cgroup memory + CPU limits. *Phase 1 implements the socket filter per address family (no network capability → no IP sockets; `net.lan`/`net.wan` → TCP sockets in a network namespace whose only way out is the egress proxy, see §4.5) and rlimits. cgroups are used where systemd delegates one to the daemon: then each invocation has a group that limits memory, processes and CPU time of all its processes together (`pids.max`, `memory.max`, and a total of CPU time that is read four times a second; no `cpu.max`).* *Implementation note (agent subprocess): `entangle agent run` engages a separate agent profile — Landlock allowlist (project directory, temporary directories, the agent's own state, session directory; system and install paths read-only), `no_new_privs` with all capabilities dropped, a user and network namespace whose only way out is the egress proxy (see §8.3), a seccomp filter refusing Unix sockets except connected pairs, raw/packet sockets, families other than IPv4/IPv6/netlink (`NETLINK_ROUTE` only), the `TIOCSTI`/`TIOCLINUX` ioctls, `io_uring` and namespace creation, and rlimits (core dumps off; address space and open files optional). A session whose project directory would expose the home directory, credentials or Entanglement's state directory is refused (`ENTANGLE-E0683`). Deviations: a cgroup for the agent only with `--sandbox-cgroup`; where the host has no unprivileged user namespaces, Landlock's TCP rules limit the port numbers only and the session starts with a warning; `--allow-unix-sockets` opens path-named Unix sockets (D-Bus, tmux, X11, Docker, ssh-agent) for a session, and through them the agent can act outside the sandbox; the profile is defence in depth and **not a containment boundary**: the agent inherits the user's environment, and programs run later can use what it wrote; Landlock never restricts chmod/chown/timestamps/xattrs, and below ABI 3 (counted as degraded, refused by `--require-sandbox`) not truncation; a session whose project directory is the home directory or `/` is refused; the allowlist is derived from the session, not from a `storage.local` grant (agent hosts are not installed as tier-5 plugins); without Landlock the agent starts unconfined with a warning unless `--require-sandbox`; `--no-sandbox` opts out; limits on CPU time, processes and memory are off unless asked for and hold for the whole session only with `--sandbox-cgroup`, in a unit to which systemd delegates a cgroup. See docs/agents.md.* |
| macOS | `sandbox-exec` profile generated from declared caps (network, fs scopes); Endpoint Security agent observes child processes. *Implementation note (agent subprocess): `entangle agent run --require-sandbox` starts the agent under a Seatbelt profile (writing only in the writable directories, reading in the home directory only what is granted, network only to the egress proxy and the gateway). Without the flag no sandbox is engaged on macOS. Endpoint Security is not used.* |
| Windows | WSL2 (uses Linux profile inside) |

### 8.3 MCP gateway — configuration-adapter model

 said "fd-injected at spawn." That works for agents whose MCP transport Entanglement controls (e.g. Aider when launched via Entanglement's wrapper). It does **not** work for Claude Code: Claude Code launches per-tool MCP server subprocesses *itself* based on the user's `~/.claude/settings.json` (or project-scoped `.claude/settings.json`). Entanglement cannot fd-inject anything at Claude Code's startup — Claude Code spawns its own children. commits to a **configuration-adapter model** instead. The mechanism is the same in spirit (every tool call routes through a Entanglement-mediated endpoint) but the integration is per-agent-host. **The Entanglement MCP gateway endpoint.** Each agent session spawns a per-session HTTP server on `127.0.0.1` at a randomly chosen high port (recorded in the session record). The gateway exposes one route per logical MCP tool: `http://127.0.0.1:<port>/mcp/<tool>`. The gateway runs the `before_tool` (audit + policy) hook, forwards to the actual Entanglement capability or a downstream MCP server, runs `after_tool`, returns to the agent. This endpoint is bound to loopback and authenticated by a per-session bearer token written into the agent's environment as `ENTANGLE_SESSION_TOKEN`. **Per-agent-host configuration adapter.** For each supported agent host, Entanglement ships a small adapter that knows that host's config format. The adapter:

1. **Reads** the user's existing config (e.g. `~/.claude/settings.json`).

2. **Snapshots** the `mcpServers` section to `$data_dir/agent-host/<agent>/<session>/original-mcp-config.json` so the user's config can always be restored.

3. **Generates** a Entanglement-mediated config that points every MCP server entry at `http://127.0.0.1:<port>/mcp/<tool>` instead of the user's original command/args. The original command/args are stored in Entanglement so the gateway can launch the real MCP server (or terminate the request) per the audit policy.

4. **Writes** the rewritten config to a session-scoped path (e.g. `$XDG_RUNTIME_DIR/entangle/sessions/<session>/.claude/settings.json`) and launches the agent with that path as its config root via the agent's documented mechanism (for Claude Code: the `--settings` flag where supported, or `CLAUDE_CONFIG_DIR` environment variable).

5. **On session exit**, deletes the session-scoped path. The user's original config under `~/.claude/` is **never modified**.

```
User runs: entangle agent run claude-code
                   |
                   v
+----------------------------------+
| entangle-agent-host-claude-code    |
|  - reads ~/.claude/settings.json |
|  - allocates port 11733          |
|  - generates session config      |
|  - spawns claude-code with       |
|    CLAUDE_CONFIG_DIR=/tmp/... |
+----------------------------------+
                   |
                   v
+----------------------------------+        +-------------------------------+
| claude-code (sandboxed subproc)  | -----> | http://127.0.0.1:11733/mcp/fs |
|  reads session settings.json     |        |  - before_tool (policy)        |
|  launches MCP servers as routed  |        |  - audit log                   |
|  by that file (every entry now   |        |  - forward to original MCP fs  |
|  points at 127.0.0.1:11733)      |        |    server (whose command was   |
+----------------------------------+        |    snapshotted)                |
                                            |  - after_tool                  |
                                            +-------------------------------+
```

**Cleanup-on-uninstall.** `entangle uninstall` runs `entangle agent host cleanup --all`, which deletes every session-scoped path and verifies the user's original `~/.claude/settings.json` is untouched (by checksum, captured at install). The user's pristine config survives the lifecycle. **What if the user adds an MCP server outside Entanglement?** Entanglement cannot prevent the user from running `claude-code` directly (without Entanglement's wrapper), and in that mode the user's original config takes effect with no Entanglement mediation. This is **honest** and explicitly documented:

> Entanglement mediates Claude Code only when launched via `entangle agent run claude-code`. Running `claude-code` directly bypasses Entanglement, by design — your existing workflow is preserved. Tier-5 audit only applies to Entanglement-launched sessions. **Wrapper-bypass UX trap — opt-in shell shim.** "User thinks they're sandboxed but isn't" is a real footgun. mitigates with an **opt-in shell function/alias** installed at `entangle install`-time:

1. **Default install** adds (idempotently, with a clear marker) to `~/.zshrc` / `~/.bashrc` / `~/.config/fish/conf.d/entangle.fish`:

   ```bash
   # >>> entangle wrapper >>>
   # Installed by `entangle install` on 2026-04-28. Manage via `entangle wrapper {enable,disable,status}`. claude-code() {
     if [ -z "$ENTANGLE_SESSION_ID" ]; then
       printf '\033[33mwarning:\033[0m claude-code launched outside Entanglement session.\n' >&2
       printf '         Tools are NOT routed through Entanglement gateway.\n' >&2
       printf '         For sandboxed mode: entangle agent run claude-code "$@"\n' >&2
       printf '         To silence: entangle wrapper disable\n' >&2
     fi
     command claude-code "$@"
   }
   # <<< entangle wrapper <<<
   ```

   The same shim is installed for `codex`, `aider`, and other supported agent hosts (per §8.3.1).

2. **Opt-in.** The first-run wizard asks: *"Install shell wrappers that warn when agent hosts run outside Entanglement? [Y/n]"*. User can disable at any time via `entangle wrapper disable` (which removes the block) or by setting `[wrappers] install = false` in `~/.entangle/config.toml`. Users who never want the shim can run `entangle install --no-wrapper`. *(Implementation status: `entangle install` asks this question; `--wrapper` / `--no-wrapper` answer it and win over a choice recorded in `[wrappers] install` (`--no-wrapper` also removes an installed shim); without a flag the recorded choice is respected (deviation: `--headless` with neither flag installs nothing). The shell-history note of item 3 is a separate informational `shell history` line of `entangle doctor`: it counts recent direct invocations of agent binaries from the shell history files whether or not `ENTANGLE_SESSION_ID` is set, prints counts only, and is skipped with `ENTANGLE_DOCTOR_NO_HISTORY=1`. See docs/operations.md §4, §15, §30.)*

3. **Doctor check.** `entangle doctor` validates the wrapper is in place AND not shadowed:
   - If the wrapper block is missing from the user's rc files → warning with `entangle wrapper enable`.

- If `which claude-code` resolves to a binary path before the shell function (i.e. the function is shadowed by `PATH` or a different alias) → warning naming the shadow source: `warning: 'claude-code' is shadowed by /usr/local/bin/claude-code (PATH ahead of shell function). Run 'entangle wrapper repair' or 'unalias claude-code'.`
   - If `ENTANGLE_SESSION_ID` is set but the user's shell history shows recent `claude-code` invocations without the wrapper → informational note.

4. **Wrapper opt-out is loud.** Disabling via `entangle wrapper disable` records the choice in `~/.entangle/config.toml`; subsequent installs respect the choice. There is no way to silently lose the wrapper.

5. **Honest disclosure stays.** The original disclosure block above remains the spec contract — the wrapper is a **UX guardrail**, not a security boundary. A determined user who runs `command claude-code` or `\claude-code` bypasses the warning. That's intentional: a wrapper that cannot be bypassed by the user is malware, not a guardrail. If the user adds an MCP server to their `~/.claude/settings.json` while Entanglement is **not** running an active session, the next Entanglement-launched session re-reads the live config, snapshots the new entry, and routes it through the gateway like the others. There is no need for the user to "tell Entanglement about" new MCP servers. If the user adds an MCP server to a Entanglement session's *temp* config directly (by reaching into `$XDG_RUNTIME_DIR/entangle/sessions/...`), the next gateway request for that tool will fail at `before_tool` because the audit-policy plugin has no rule for it — the user gets an error pointing them at `~/.claude/settings.json` for the durable change. *Implementation note (audit): each session appends its tool calls (server, tool, decision, result, duration, sizes; no arguments or results unless `--audit-payloads`) and the requests the gateway refused to `~/.entangle/agent-host/audit/<session>.jsonl`, bounded in size and age; when the file is full, the gateway denies further tool calls; see `docs/agents.md`.* *Implementation note (configuration): Claude Code keeps no MCP servers in `~/.claude/settings.json`. The adapter reads `~/.claude.json` and the `.mcp.json` files of the project, writes the session config to a file and passes it with `--mcp-config --strict-mcp-config`; the durable file that an error names is `~/.claude.json`. Codex and OpenCode merge the session config with the project's files, so the session overrides each of their servers. The copy of the original configuration (item 2) is deleted at the end of a session that left the original unchanged. The gateway's port is in the session record (`.entangle-session.json` in the session directory).* **Per-session sharding.** Each session gets its own gateway port and bearer token. Two concurrent Claude Code sessions cannot see each other's tool traffic. SPOF-closure preserved. **OS sandbox plus gateway = defense in depth.** The agent's network egress is restricted by the OS sandbox to `127.0.0.1:<gateway-port>` plus the explicit `net.wan` allowlist (e.g. `api.anthropic.com`). It cannot bypass the gateway by talking to a hardcoded address. If the OS sandbox fails (Landlock 0day + Node 0day), the gateway alone is not sufficient and the threat model (§11 #10) remains the residual risk we own. *Implementation note: on Linux the agent runs in a network namespace; a proxy outside it (`entangle_sandbox::egress`) lets it reach the gateway, the API hosts of its adapter, and the hosts in `[agent] allow_hosts` and `--allow-host`, and refuses the rest (`ENTANGLE-E0676`). `--net open` removes the limit. Without user namespaces only port numbers are limited (Landlock ABI ≥ 4) or nothing, and the session says so; `--require-sandbox` refuses then. On macOS only the proxy variables are set, unless `--require-sandbox` starts the agent under a Seatbelt profile. Unix sockets are closed, except with `--allow-unix-sockets`; the daemon's RPC socket also requires a per-start token (`~/.entangle/sock.token`, `0600`) on every connection, which the sandboxed agent cannot read; because the agent can write its own config, the "next session re-reads the live config" rule above is qualified: a user-level server that is new or changed since the user last approved it needs consent (`--trust-new-servers` or a terminal prompt; `ENTANGLE-E0684` otherwise), recorded per agent and config file in `~/.entangle/agent-host/approved-servers.json`. "Forwards to the actual Entanglement capability" is the gateway's built-in `entangle` server (opt-in, `entangle agent run --entangle-tools`): loaded plugins as MCP tools, invoked locally through the daemon's `plugins/invoke`; remote dispatch is not offered through it. A request for a server that is not in the session config is refused by the gateway's routing (404, `ENTANGLE-E0668`) rather than at `before_tool`, with the durable config file named in the error. See docs/agents.md.*

### 8.3.1 Supported agent-host adapters (Phase 5)

| Agent | Adapter crate | Config rewrite path | Status |
|---|---|---|---|
| Claude Code | `entangle-agent-host-claude-code` | `CLAUDE_CONFIG_DIR` env var → `<dir>/settings.json` | Phase 5 |
| Codex (CLI) | `entangle-agent-host-codex` | `--config` flag | Phase 5 |
| Aider | `entangle-agent-host-aider` | `~/.aider.conf.yml` (snapshot+rewrite) | Phase 5 |
| OpenCode | `entangle-agent-host-opencode` | per project `.opencode/config.json` | Phase 5 (later) |
| Cline | `entangle-agent-host-cline` | VSCode workspace config | Phase 5 (stretch) |
| Continue | `entangle-agent-host-continue` | `~/.continue/config.json` | Phase 5 (stretch) |

Each adapter is its own crate and each ships its own snapshot/rewrite/cleanup logic. Adding a new agent host is a self-contained PR with a known shape. *Implementation note (deviation): the adapters are modules of one crate, `crates/entangle-agent-host/src/adapters/` (`claude_code.rs`, `codex.rs`, `opencode.rs`), and share the snapshot and cleanup code in `session.rs`. Claude Code gets its session servers through `--mcp-config` with `--strict-mcp-config`, not through `CLAUDE_CONFIG_DIR`.* *Implementation note (deviation): the Aider, Cline and Continue adapters are deferred. Their MCP server formats and session-config mechanisms could not be confirmed from material available offline, and a guessed format would leave tool calls outside the gateway; `entangle agent run aider|cline|continue` refuses with `ENTANGLE-E0689` and the reason, and no wrapper shim is installed for them. OpenCode does not read `.opencode/config.json` (checked with 1.19.6); the adapter reads the files OpenCode merges, among them `.opencode/opencode.json(c)`, and passes the session config in `OPENCODE_CONFIG` and `OPENCODE_CONFIG_CONTENT`. For Codex the session config is a `config.toml` in a session-scoped `CODEX_HOME`, with one `-c` argument for the servers of other files.*

### 8.4 Cross-device A2A

Same as: local agent → local MCP gateway → A2A over `entangle/agent/1` ALPN with biscuit attenuation → remote MCP gateway → remote capability. Audit log entries on both ends.

### 8.5 Threat-model entry

§11 #10 explicitly: "Tier-5 agent escapes sandbox via Node.js native module exploit." Mitigations: pinned Node version, supply-chain-pinned plugin manifest, OS sandbox primitives, MCP gateway interposition. Acknowledged residual risk: a Node 0day + a Landlock bypass is fatal. Documented honestly. *Implementation note: neither the Node version nor the agent's version is pinned. `entangle agent run` records the SHA-256 of the agent's executable and prints a notice when it changed. The MCP servers the gateway starts run outside the sandbox. The gateway starts a stdio server at its first request, and again at the next request after it ended. If such a program, script or package changes, the running session uses the new version as soon as the gateway starts the server for the first time or starts it again. Every later session uses it too. Keep these programs outside directories that the agent can write (the project, granted caches); see `docs/agents.md`.*

---

## 9. Operations

### 9.1 Install paths — concrete first-run

.:

**macOS:**
```
brew install thekozugroup/entanglement/entangle
entangle init                       # wizard
```

**Linux:**
```
curl -fsSL https://get.entanglement.dev | sh
# script: downloads signed binary + SHA256SUMS.sig, verifies, installs to
#         /usr/local/bin/entangle, creates `entangle` user, installs systemd unit
sudo systemctl enable --now entangled
entangle init
```

*Implementation note (deviation): `scripts/install.sh` puts both binaries in `$HOME/.local/bin` (or `--prefix`). It creates no user and installs no systemd unit; `docs/install.md` §4 has the manual steps. What it verifies is described in the note in §0.2.*

*Implementation note: under the systemd unit the daemon runs as the user `entangle` and reads `/var/lib/entangle/.entangle`. `entangle init` run by the operator writes to the operator's own `~/.entangle`, which that daemon does not read. Initialise the daemon's files with `sudo -u entangle env HOME=/var/lib/entangle entangle init --non-interactive`, then restart the unit.*

Or via package managers: `apt install entangle` (our PPA), `dnf install entangle` (our COPR), `pacman -S entangle` (AUR), as Phase-3 deliverables. **Docker:**
```
docker run -d --name entangle \
  --net=host \
  -v entangle-data:/var/lib/entangle \
  -v entangle-config:/etc/entangle \
  ghcr.io/thekozugroup/entanglement:1.x
docker exec -it entangle entangle init
```

*Implementation note (deviation): the image keeps configuration, identity and state in one place, `/var/lib/entangle/.entangle`. Nothing reads `/etc/entangle`, so the volume `entangle-config` has no use. The daemon reads what `init` wrote after `docker restart entangle`.*

**Windows (WSL2):**
```
winget install Entanglement.Entanglement
# installs WSL2 distro + daemon; pins to a versioned distro image
entangle init
```

**Tailscale quickstart (any OS):**
```
# If you're already running Tailscale, skip the WAN/Iroh setup entirely:
entangle init --transport tailscale
# Implemented: this sets `[mesh] transports` and `[mesh.tailscale] enabled = true` after the
# §9.1.1 checks; the daemon then enumerates online tailnet peers and probes them (§6.1.1);
# no SRV/TXT records are published.
# No DERP, no pkarr, no firewall holes — Tailscale already solved that.
```

This is the recommended path for users who already have a tailnet — including Headscale users.

#### 9.1.1 `entangle init --transport tailscale` failure modes

*Implementation note: implemented by `entangle init --transport tailscale` (and by the interactive wizard when `mesh.tailscale` is chosen), with these messages and exit codes; profiles are read from `tailscale switch --list`, and `--headless` refuses several profiles (exit 64) unless `--tailscale-profile` names the active one. Added: a `tailscale` older than 1.62.0 (§11 #17) exits 69 with `ENTANGLE-E0891` (the CLI's version and the one tailscaled reports in `status --json` are both checked), and one whose version cannot be read at all exits 69 with `ENTANGLE-E0893`. The MagicDNS row is not checked (the transport works without MagicDNS, §6.1.1). The daemon reports the liveness states of §6.1.1 (`entangle diag mesh`, `entangle_mesh_tailscale_state`).*

The Tailscale path is one command on the happy path and a careful ladder of error messages otherwise. Each failure mode has a precise message, a clear remedy, and an exit code. Mirrors §6.3's pairing UX commitment. | Detected condition | Message | Exit code |
|---|---|---|
| Tailscale binary not found on `$PATH` | `error: tailscale binary not found.` `Install: https://tailscale.com/download` `Or: rerun with --transport local,iroh` | `64` (EX_USAGE) |
| Binary present but `tailscale status --json` returns `BackendState: NeedsLogin` | `error: tailnet not authenticated.` `Run 'tailscale up' then retry.` `If you intended to skip Tailscale: rerun with --transport local,iroh` | `65` |
| Multiple Tailscale profiles configured (`tailscale status --json --peers=false` shows multiple `Users` records OR a non-default `LoginProfile`) | `warning: multiple tailnets/profiles detected. Active profile: 'corp.ts.net' (admin@corp.ts.net).` `If this is wrong, run 'tailscale switch <profile>' or pass --tailscale-profile <name> and retry.` `Continue with 'corp.ts.net'? [y/N]` | `0` if y, `64` if N |
| `BackendState: Running` but `Self.Online == false` (e.g. routing not yet established) | `error: tailnet authenticated but offline. Wait a few seconds and retry, or check 'tailscale netcheck'.` | `75` (EX_TEMPFAIL) |
| `BackendState: Stopped` (user has it installed, paused) | `error: tailnet stopped. Run 'tailscale up' to resume.` | `65` |
| MagicDNS disabled on the tailnet | `error: MagicDNS is disabled on tailnet '<name>'. Entanglement uses MagicDNS for peer discovery.` (design; the transport dials tailnet IPs and works without MagicDNS, see §6.1.1) `Enable MagicDNS in your tailnet admin panel, or rerun with --transport iroh.` | `65` |
| Detection succeeds, init completes, **but the user is on a tailnet they don't fully control** | `note: tailnet 'corp.ts.net' may be shared with other Entanglement users.` `Default: [mesh.tailscale] acl-mode = "entangle-on-top" — Entanglement enforces its own peer allowlist regardless of tailnet ACLs.` `Run 'entangle peers list' to see currently trusted peers (initially: only this node).` | `0` |

*Implementation note: the errors have these codes:*

| Condition | Code |
|---|---|
| binary not found, `NeedsLogin`, offline, `Stopped` | `ENTANGLE-E0889` |
| several profiles | `ENTANGLE-E0884` |
| `tailscale` too old | `ENTANGLE-E0891` |
| version cannot be read | `ENTANGLE-E0893` |
| MagicDNS disabled | none: not checked |

*The message for a stopped tailnet also names the backend state and the way to skip Tailscale. It is used for every other state that is not running, with exit code 65.*

*The last line of the shared-tailnet note reads `Run 'entangle peers list' to see trusted peers (initially: none; pair one first).`, because the node's own key is never on its allowlist (§9.2).*

**Post-pairing tailnet logout.** If the user runs `tailscale logout` *after* successfully pairing peers via `mesh.tailscale`, Entanglement's liveness loop (§6.1.1) detects the transition `tailnet-active → tailnet-installed-but-stopped` within ≤30s and degrades. Biscuit caps remain valid until expiry — they were minted by Entanglement's Ed25519 key, not Tailscale's WireGuard key, so the cryptographic trust survives the tailnet logout. Peers reachable only via `mesh.tailscale` go silent until a `* → tailnet-active` transition. The operator runbook (§9.6) calls this out and includes the recovery (`tailscale up` → wait ≤30s → `entangle diag mesh` to confirm re-attachment). *Implementation note (deviation): the daemon polls every 5 s and accepts a change after two equal polls. Leaving `tailnet-active` also waits for a grace time of 30 s from the first poll that saw the change, so this transition takes about 30 to 35 s plus the time of the CLI calls.*

### 9.2 `entangle init` wizard

Interactive. makes the single-node-vs-multi-node split explicit and resolves the  contradiction between §9.2 and §11 #16. **The invariant (also restated in §11 #16):**
> The daemon refuses to start in any **multi-node** transport mode (`mesh.iroh` or `mesh.tailscale`) without a populated `[trust] entangle.peers` allowlist. **Single-node mode** (no transports configured, OR only `mesh.local` with no peers ever paired) is permitted with an empty allowlist. Steps:

1. Generates Ed25519 identity, writes `$data_dir/identity.key` (mode 0600). Prints the public fingerprint and asks the user to write it down for backup.

2. Writes default `config.toml` to platform-appropriate path. *Implementation note: this is `~/.entangle/config.toml` on every platform.*

3. Asks for an optional human label ("alice-laptop").

4. **Single-node-or-not branch.** Asks: *"Will this daemon ever talk to another Entanglement node?"*
   - **No** → single-node mode. No transports enabled by default; `[trust] entangle.peers` left empty; daemon starts. The user can later run `entangle config set mesh.local.enabled true` etc., which re-runs the wizard's pairing prompt. *(Implementation note (deviation): `entangle config set` prints the `entangle pair --print-code` / `entangle pair <code>` commands when it switches a transport on with no device paired, rather than prompting.)*

- **Yes** → continue to step 5. The wizard will not let `init` finish without populating `[trust] entangle.peers` (or the user explicitly opting back into single-node mode).

5. Detects whether `tailscale status --json` succeeds. If yes: offers `mesh.tailscale` (default-on if detected). Asks about `mesh.local` and `mesh.iroh`. Failure modes per §9.1.1.

6. Tries to open the firewall hole for the enabled transports (skipped entirely in tailnet-only mode). *Implementation note (deviation): `entangle init` never modifies a host firewall; it prints the port to allow for each enabled transport (and the pairing port) instead.*

7. On success, the second device's fingerprint is added to `[trust] entangle.peers`. The daemon then starts.

- **Pair later** → wizard adds the local node's *own* fingerprint to `[trust] entangle.peers` (so the allowlist is non-empty, satisfying the invariant) and prints: *(Implementation note (deviation): the node's own key is never put on its allowlist. Instead `[mesh] multi_node` is written `false` until a device is paired — the wizard sets it after a successful "pair now" — so the daemon can start. The message differs from the one below: its first line is `Daemon configured as single-node until a device is paired. Pair one:`, then come the same two `entangle pair` commands, and its last line is `Then make the daemon require a paired peer at start: entangle config set mesh.multi_node true`.)*
     ```
     Daemon configured but not started. Pair a peer first:
       entangle pair --print-code     # on this device
       entangle pair <code>           # on the other device
     Then: sudo systemctl start entangled
     ```
   - The user can also explicitly demote to single-node: `entangle init --single-node` skips this step and disables all multi-node transports.

8. Prints next steps: "Run `entangle pair` on this device to add another peer, or `entangle install <ref>` to add a plugin."

The daemon's startup check (in `entangle-core`) re-validates the invariant: any transport in `[mesh.iroh]` or `[mesh.tailscale]` `enabled = true` requires `[trust] entangle.peers` to contain at least one entry, otherwise startup fails with:

```
error: multi-node transport configured (mesh.tailscale) but no peers trusted. Run 'entangle pair --print-code' or 'entangle init' to pair a peer.
Or disable the transport: entangle config set mesh.tailscale.enabled false
```

*Implementation note (deviation): the check is in the daemon program (`crates/entangle-bin/src/main.rs`, with `BrokerPolicy` from `entangle-broker`), not in `entangle-core`. It reads `[mesh] multi_node`, not the list of transports: with `multi_node = true`, `peers.toml` must hold at least one trusted peer. Revoked peers and observers do not count. With `multi_node = false` an empty allowlist does not stop the start, whatever transports are enabled. The task and stream servers then refuse every peer (§6.1.1). The error is `ENTANGLE-E0050: daemon is in multi-node mode but peer allowlist is empty (it holds no trusted peer)`. It names neither the transport nor the remedies.*

This closes the §9.2 / §11 #16 contradiction — the invariant holds at every layer (init wizard, config validation, daemon start). A non-interactive `entangle init --headless --single-node --identity-label X` exists for Docker/CI; multi-node headless init requires `--peer <fingerprint>` to seed the allowlist. *Implementation note (deviation): there is no `--peer` flag (a fingerprint alone cannot authenticate a peer); headless init with multi-node transports writes them with `multi_node = false` and prints the `entangle pair` commands. Step 8's `entangle install <ref>` is `entangle plugins install <NAME>`; `entangle install` is the first-run path of §8.3.*

*Implementation note: `[trust] entangle.peers` stands for the file `peers.toml` everywhere in this section. A `config.toml` with such a key does not load (§9.4).*

### 9.3 Hello-world walkthrough

**Status.** The walkthrough immediately below uses what exists today. The text
from the horizontal rule onward is the original design. Most of what it
describes exists under other names; the table after the rule lists the commands.
`entangle --help` lists every subcommand. `cargo xtask` (`tools/xtask`) builds a
plugin by calling `entangle plugins build`. That command signs the plugin and
also writes the `.tar.zst` package. `entangle plugins new` creates a project,
and `entangle plugins verify --rebuild` checks a package against its source.
Not present: the `cargo-entangle` crate, `entangle trust`, `entangle plugin
start` and `entangle upgrade`.

**Step 1 — Install `entangle` and generate an identity.** The target install
path from §9.1 (`brew install thekozugroup/entanglement/entangle`, or the
`get.entanglement.dev` script) is not published yet. Today, build from
source:

```
cargo install --path crates/entangle-cli --locked   # `entangle`
cargo install --path crates/entangle-bin --locked   # `entangled`, the daemon
entangle init --non-interactive
# writes ~/.entangle/identity.key, config.toml, peers.toml, keyring.toml
```

**Step 2 — Add the `wasm32-wasip2` target:**

```
rustup target add wasm32-wasip2
```

**Step 3 — Build and sign the example plugin** with `cargo xtask` (from the
workspace root):

```
cargo xtask hello-world build
# optionally: cargo xtask hello-world build --key /path/to/identity.key
```

This compiles `examples/hello-world` for `wasm32-wasip2`, copies the artifact
to `examples/hello-world/dist/plugin.wasm`, signs it with your identity key
into `dist/plugin.wasm.sig`, and writes `dist/entangle.toml` with your real
publisher fingerprint substituted into `[plugin] id`.

**Step 4 — Trust your own publisher key.** Step 3 prints this command with the
key filled in. The argument is the public key (64 hex characters), not the
32-character fingerprint, which is refused:

```
entangle keyring add <PUBLIC_KEY_HEX> --name self
```

**Step 5 — Start the daemon, then load and invoke the plugin** from a second
terminal:

```
entangled run
```

```
entangle plugins load examples/hello-world/dist/
entangle plugins invoke <fingerprint_hex>/hello-world --input world
# → Hello, world!
```

`load` and `invoke` need a running daemon. With `--allow-local`, and only when
no daemon runs, each command starts its own in-process kernel, which ends with
the command: a plugin loaded that way is not loaded for the next command. While
a daemon runs, the flag has no effect on these commands. `entangle --allow-local
compute dispatch hello-world --plugin-dir examples/hello-world/dist --input
world` loads the package and runs it in one command, without a daemon. See
`examples/hello-world/README.md` for the full walkthrough, including the
end-to-end integration test
(`cargo test -p entangle-runtime --test hello_world_e2e`), which builds the
example, invokes it and fails when it cannot be built.

**What CI actually enforces today.** `.github/workflows/ci.yml` runs `cargo
fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test
--workspace` on Linux and macOS (both x86_64 and arm64), a `wasm32-wasip2`
build check, `cargo doc`, and `cargo-deny`. The end-to-end test above is part of
the workspace tests; the typed steps of this walkthrough (install, daemon, log
line) are not run as such. `reproducibility.yml` builds hello-world packages and
compares them (§16.2), and `advisories.yml` audits every lockfile. Everything below
this line is the **original design intent**: a `cargo-entangle` tool and CI
enforcement of the complete walkthrough, neither of which exists, and
reproducible packages, which exist as described under "As implemented" below.

---

*(Original design below. The commands are the design's; this table has the ones that exist.)*

| Design | Today |
|---|---|
| `cargo entangle new <name>` | `entangle plugins new <name>` |
| `cargo entangle build`, `package`, `sign --key <label>` | one command: `entangle plugins build <dir> [--key <file>]` |
| `cargo entangle verify --rebuild` | `entangle plugins verify --rebuild` |
| `entangle keys gen --label <label>` | the same; it writes to `~/.entangle/publishers/` |
| `entangle trust add ed25519:… --label <label>` | `entangle keyring add <public_key_hex> --name <label>`, or `keys gen --trust` |
| `entangle install <file>.tar.zst` | the same, or `entangle plugins install <file>.tar.zst` |
| `entangle plugin start <name>` | none; a plugin runs when it is invoked (`entangle plugins invoke`) |
| `entangle logs <name>` | the same |

*The sample files below are the design's too. `entangle plugins new` writes other ones: its `entangle.toml` has `id = "<publisher>/<name>@<version>"` and `runtime = "wasm"` in `[plugin]`, but no `publisher`, no `implied_tier` and no `[runtime]` table. It writes no `wit/world.wit`, and `src/lib.rs` uses the macro of `entangle-sdk`.*

**Step 1 — Install entangle** (per §9.1). Pick one (Linux example):

```
brew install entanglement-dev/tap/entangle     # macOS or Linuxbrew
```

The Homebrew tap is `entanglement-dev/tap` — registered to thekozugroup, redirects to `github.com/thekozugroup/homebrew-tap`. The path is `entanglement-dev/tap/<formula>` for **every** Entanglement-published formula (see also Step 3 for `cargo-entangle`). **Step 2 — Create publisher key:**
```
entangle keys gen --label "alice"
# writes ~/.config/entangle/publishers/alice.key (private, mode 0600)
# prints: ed25519:abc...
# also writes ~/.config/entangle/publishers/alice.pub (public)
```

**Step 3 — Install `cargo-entangle` and scaffold:**

`cargo-entangle` is published in two places, identical bits, signed by the same Ed25519 key:

| Path | Use when |
|---|---|
| `cargo install cargo-entangle` (from `crates.io`) | You want the canonical Rust workflow. The crate is reserved at start-of-Phase-0. |
| `brew install entanglement-dev/tap/cargo-entangle` | You want a brew-tracked install with auto-update on `brew upgrade`. |

**Pick the crates.io path as canonical** — it works on all platforms with a Rust toolchain and matches the rest of the Rust ecosystem's expectations. The Homebrew option is offered for consistency for users who installed `entangle` via brew.

```
cargo install cargo-entangle               # canonical
cargo entangle new hello-world
cd hello-world
```

This generates a tree with **all four files concretely populated** (no implicit content):

```
hello-world/
├── Cargo.toml
├── entangle.toml
├── src/lib.rs
└── wit/world.wit
```

`wit/world.wit` (the file  only referenced):

```wit
package alice:hello-world@0.1.0;

// Entanglement plugin lifecycle — every plugin imports this.
// Defined in `entangle-wit` crate; published with the toolchain.
world hello-world {
  // Imports we use:
  import entangle:plugin/lifecycle@0.1.0;     // init/activate/idle/shutdown hooks
  import entangle:plugin/log@0.1.0;           // structured logging into journald/os_log

  // Exports we provide: the well-known Echo interface, demonstrating a custom interface.
  export entangle:plugin/echo@0.1.0;          // an example user-facing interface
}

// The custom interface this plugin implements (would normally live in a
// shared `wit/` package; inlined here for clarity).
package entangle:plugin@0.1.0 {
  interface echo {
    // Round-trip a message — used by the test harness. say-hello: func(name: string) -> string;
  }
  interface lifecycle {
    init: func() -> result<_, string>;
    activate: func() -> result<_, string>;
    idle: func() -> result<_, string>;
    shutdown: func() -> result<_, string>;
  }
  interface log {
    info: func(msg: string);
    warn: func(msg: string);
    error: func(msg: string);
  }
}
```

`src/lib.rs`:
```rust
use entangle_sdk::prelude::*;

#[entangle::plugin]
struct Hello;

impl Lifecycle for Hello {
    fn init(ctx: PluginContext) -> Result<()> {
        entangle::log::info(&format!("hello from {}", ctx.plugin_id));
        Ok(())
    }
    fn activate() -> Result<()> { Ok(()) }
    fn idle() -> Result<()> { Ok(()) }
    fn shutdown() -> Result<()> { Ok(()) }
}

impl Echo for Hello {
    fn say_hello(name: String) -> String {
        format!("hello, {name}!")
    }
}
```

`entangle.toml`:
```toml
[plugin]
id = "hello-world"
version = "0.1.0"
publisher = "ed25519:abc..."
tier = 1
implied_tier = 1                          # see §4.4.1; cargo-entangle writes this

[runtime]
kind = "wasm-component"
abi = "entangle:plugin@0.1.0"
component = "hello_world.wasm"
```

**Step 4 — Build, package, sign:** three explicit commands, three explicit outputs.

```
cargo entangle build                        # uses cargo-component; produces target/wasm32-wasi/release/hello_world.wasm
# Output: 'Built component: target/wasm32-wasi/release/hello_world.wasm (12,488 bytes)'

cargo entangle sign --key alice
# Output: 'Signed: target/entangle/hello-world-0.1.0.tar.zst.sig (64 bytes)'
#         Detached Ed25519 signature over the SHA-256 of the.tar.zst.
```

The `.tar.zst` exists after `package`; `sign` produces a sibling `.sig` file. Both are needed for `install`. *(Implementation note (deviation): the package contains a signature of the plugin, which every installation checks. The sibling `.sig` file is required for an `https://` source, not for a package file on disk.)* the confusion ("where did the `.tar.zst` come from?") is fixed by promoting `package` to a first-class step. **Reproducible packaging.** `cargo entangle package` MUST produce a **byte-identical** `.tar.zst` from the same source on the same toolchain. This makes signature verification meaningful: a verifier (or a third-party rebuilder) can rebuild from source and confirm the bytes match what was signed. Implementation requirements:

| Determinism input | Mechanism |
|---|---|
| Build timestamps in `.wasm` | `SOURCE_DATE_EPOCH` honored by `cargo-component`/`wasm-tools`; `cargo entangle package` exports `SOURCE_DATE_EPOCH=$(git -C. log -1 --pretty=%ct)` automatically (override with `--source-date-epoch`). |
| Tar entry ordering | Deterministic alphabetical sort of entries; mtime/atime zeroed; uid/gid set to `0`; mode normalized to `0644` for files, `0755` for dirs. Implemented via `tar-rs` with a custom builder; equivalent to `--sort=name --mtime=@$SOURCE_DATE_EPOCH --owner=0 --group=0 --numeric-owner` in GNU tar. |
| Compression | `zstd` level **19** (long-mode off), single-threaded by default for determinism. `--threads=N` supported but emits a warning that the resulting file is not bit-stable across thread counts. |
| Cargo lockfile | `Cargo.lock` MUST be present and committed; `cargo entangle package` refuses to package without it (`error: Cargo.lock missing — non-reproducible build`). |
| WIT versions | Every WIT package import in `world.wit` MUST pin to a `@x.y.z` version (no `@x` floats). `cargo entangle package` validates and rejects floating imports. |
| Toolchain | `rust-toolchain.toml` MUST be present and pinned to a specific stable version (`channel = "1.83.0"` not `"stable"`). |
| Filesystem locale | `LC_ALL=C` and `TZ=UTC` enforced in the package step. |

**As implemented (deviations from the text above).** The shipped command is `entangle plugins build` (there is no `cargo-entangle` crate) and the rebuild check is `entangle plugins verify --rebuild <package> [--source <dir>]`. Differences: (a) timestamps use `--source-date-epoch`, else `SOURCE_DATE_EPOCH` (refused when it is not a number, `ENTANGLE-E0971`), else the fixed epoch 2024-01-01T00:00:00Z, not the last git commit time; the only timestamp in a package is `created_at` in the signature bundle, and the wasm is built with `--remap-path-prefix` for the project, path dependencies, the cargo target directory, `$CARGO_HOME`, `$RUSTUP_HOME` and the sysroot, and with crate identities (`-C metadata`) that `entangle` computes, because cargo's contain the absolute path of path dependencies; (b) the archive holds `entangle.toml`, `plugin.wasm`, `plugin.wasm.sig` and `provenance.json` (SHA-256 of the source tree, path dependencies, workspace files and other files that the build read, git commit when available and whether the source was exactly that commit, toolchain, flags, crate-identity scheme, zstd version and threads) in that (alphabetical) order, written by `entangle-oci::pack`, not `tar-rs`; (c) `provenance.json` is not covered by the publisher signature, `verify --rebuild` is what checks it, every field (the publisher signature is checked first, before code of the source runs), and it compares the bytes of the archive when the zstd versions are equal; (d) `--source` is a local directory; its git commit may be another one than the recorded, but its files must be those of the recorded commit, and `--clone` clones that directory's repository locally at the recorded commit, which must be on a branch or tag, into `~/.entangle` (the package does not record where the source can be fetched from); (e) the packager validates both rules of the table before compiling: a `rust-toolchain.toml` must be present in the project or its cargo workspace root (a file further up does not count) with `channel` an exact `MAJOR.MINOR.PATCH` release, and `rustc -vV` in the project must report that release, so a `RUSTUP_TOOLCHAIN` or non-rustup override is refused too (`ENTANGLE-E0943`); `[build] wit_world` in `entangle.toml` and every `import`/`export`/`use`/`include` of another package's item in the `.wit` files of the project and of its path dependencies must name an exact `@x.y.z` (`ENTANGLE-E0942`, listing each as `file:line`). The check reads WIT source: the project's, its path dependencies', and the files their `wit_bindgen::generate!` names by `path:` (the SDK reads `crates/entangle-wit/wit` that way; it is not a cargo path dependency), with whitespace between tokens ignored; inline WIT in Rust macros and the component binary's import names are not inspected. A compiler wrapper or other `rustc` (`RUSTC`, `RUSTC_WRAPPER`, `CARGO_BUILD_RUSTC*`, `[build] rustc`/`rustc-wrapper` in `.cargo/config.toml` up to the workspace root) and a directory with both `rust-toolchain` and `rust-toolchain.toml` are refused (`ENTANGLE-E0943`). Outside the project, a wrapper in a cargo configuration file is overridden, `CARGO_PROFILE_*` variables are removed, and `[profile.release]`, `[patch]`, `paths`, or a `linker` for the wasm target or in a `cfg()` table are refused (`ENTANGLE-E0970`). `ENTANGLE-E0943` and `ENTANGLE-E0970` are hard errors for `plugins build`; catalog self-builds (`plugins install NAME`, `quickstart`) and the rebuild of `verify --rebuild` only warn about them. `ENTANGLE-E0942` is a hard error in all of these. Pre-built artifacts (`--wasm`/`--bin`) skip the toolchain rules, `--wasm` still checks the WIT versions of the project directory, and `provenance.json` records `"prebuilt": true`; (f) native plugins (`plugin.bin`) are built with the same recipe and get the same archive (`entangle.toml`, `plugin.bin`, `plugin.bin.sig`, `provenance.json`, the last also recording the host triple). They reproduce byte for byte on the same kind of host (tested from two directories, and by `verify --rebuild`), but not across hosts: the executable is linked by the system linker against the system C runtime, which the packager does not pin, so native packages are outside ATC-PKG-2; (g) `--threads N` compresses the tar stream as N independent zstd frames on N threads (the bundled zstd is built without its multithreading), with the warning the table asks for; the output is stable for a given N and differs between values of N; (h) the build also writes `<name>-<version>.tar.zst.sig`, the detached signature of §3.6 path B: a TOML document (format version 2) with the publisher fingerprint, the plugin id, the archive's SHA-256 and an Ed25519 signature over a domain prefix, the plugin id, a NUL and that hash (not a bare 64-byte file).

**CI verification.** `.github/workflows/reproducibility.yml` runs `cargo entangle package` twice in series in the same workspace and asserts `sha256` of the two `.tar.zst` outputs match. A separate matrix job runs the build on Ubuntu-22.04, Ubuntu-24.04, and macOS-14 with the pinned toolchain and asserts the hashes match across hosts (this catches non-deterministic dependency-tree resolution). *(Implementation note: the matrix uses macOS 15 instead of macOS 14, because GitHub retired the macOS 14 runner image on 2 November 2026. The workflow runs `entangle plugins build`, and the two builds of the first job run in two different directories, so that a path left in the output is found too.)* A regression that breaks reproducibility is a P0 release-blocker, documented in `docs/release/reproducibility-checklist.md`. **Third-party rebuild surface.** Any user can run `cargo entangle verify --rebuild./hello-world-0.1.0.tar.zst` to:
1. Extract the source manifest.

2. Re-clone the source at the recorded commit.

3. Re-run `cargo entangle package` with the recorded `SOURCE_DATE_EPOCH`.

4. Compare hashes.

5. Output PASS / FAIL. This is the user-facing closure of "did the publisher really build this from the source they say they did?"

**Step 5 — Install + run:**
```
entangle trust add ed25519:abc... --label alice
entangle install./target/entangle/hello-world-0.1.0.tar.zst
entangle plugin start hello-world
entangle logs hello-world
# → "hello from hello-world"
```

In this design, the walkthrough would be end-to-end CI-tested on every commit: the CI invocation would run all of the above (Step 1 using a pre-installed daemon) and assert the final log line equals `hello from hello-world`, so that any regression breaking the walkthrough breaks CI. That CI job does not exist — see "What CI actually enforces today" above for what runs.

### 9.4 Daemon mode, config, telemetry

Daemon: `entangled` runs as the `entangle` user, drops privileges. Systemd unit ships in the deb/rpm. Config (`config.toml`) per §9.2, with rename and additions:

*Implementation note (deviation): the daemon does not drop privileges. The systemd unit and the container image start it as an unprivileged user (`entangle`). Started as root, it runs as root, logs a warning, and `entangle doctor` reports it (`daemon-user`).*

*Implementation note: one daemon runs per socket and per state directory. It locks `<socket>.lock` before it reads any state and until its process ends, and also `~/.entangle/sock.lock` when `--socket` names another socket. A second daemon exits with `ENTANGLE-E0868` and changes nothing. The lock is advisory (`flock`). See docs/operations.md §3.*

*Implementation note (deviation): `[node] label` is implemented (set by `entangle init`, shown when pairing, advertised by the daemon). `data_dir` and `identity` are not: every command and the daemon resolve their files under `~/.entangle` (relocate it with `$HOME`), and a config that sets either fails to load with a message saying so.*

```toml
[node]
label = "alice-laptop"

[mesh]
transports = ["local", "tailscale", "iroh"]   # tried in this order
preferred  = "local"                          # tried first when several reach a peer
multi_node = true                             # the daemon starts only with a paired device in peers.toml

[mesh.tailscale]
enabled  = true                               # set by `entangle init --transport tailscale`
port     = 41643                              # TCP port on the tailnet
acl-mode = "entangle-on-top"                  # or "trust-tailnet" (alias "tailscale-only")

[scheduler]
bind  = "0.0.0.0:11431"                       # UDP address of `local` and `iroh`; default: a random port
relay = true                                  # `iroh`: use the public relays; `relay_urls` names others

[trust]
require_capability_tokens = true              # default; see §6.6

[security]
max_tier_allowed = 5         # ceiling on plugin tiers loadable on this daemon (1..=5)
                             # default: 5 (no cap). Set 3 to forbid native plugins entirely.
                             # See §9.4.1 for use cases.

[telemetry.otlp]
enabled  = false                              # default; trace export to a collector you run
endpoint = "http://localhost:4318"
```

*Implementation note (deviation): the daemon's parser and its checks of the values accept the example above (test `crates/entangle-bin/tests/spec_config_example.rs`). Because of `multi_node = true`, the daemon starts with it only after a device is paired (`ENTANGLE-E0050` otherwise), and `entangle config validate` refuses it until then (`ENTANGLE-E0882`). docs/operations.md §2 describes the keys. The design had further keys. The daemon refuses a file that contains one of them:*

| Key of the design | What the program has |
|---|---|
| `[node] data_dir`, `identity` | not implemented, see the note above |
| `[mesh] listen` | `[scheduler] bind` for `local` and `iroh`, `[mesh.tailscale] port` for the tailnet |
| `[mesh] chitchat-profile` | nothing: there is no gossip membership (§6.4.1) |
| `[mesh.local] mdns` | `"local"` in `[mesh] transports` |
| `[mesh.iroh] pkarr` | nothing: pkarr is not used |
| `[mesh.iroh] relay` | `[scheduler] relay` and `relay_urls` |
| `[mesh.tailscale] magicdns-suffix` | nothing: the transport dials tailnet addresses |
| `[plugins.builtin]` | nothing: these components are part of the daemon, not plugins; transports are chosen in `[mesh] transports`, and `tailscale` also needs `[mesh.tailscale] enabled = true` |
| `[trust] publishers` | the file `keyring.toml` (`entangle keyring`) |
| `[trust] entangle.peers` | the file `peers.toml` (`entangle pair`, `entangle mesh trust`) |
| `[telemetry] opt_in`, `endpoint` | nothing is sent to the project; `[telemetry.otlp]` exports traces to your own collector |

Telemetry: opt-in, anonymous, never plugin payloads or agent prompts.

*Implementation note: the telemetry that exists is the OTLP trace export
(`[telemetry.otlp]`, off by default, to a collector the operator names). It
sends only listed span and event attribute names, leaves out the lines plugins
print, and reduces a failed span's message to its error code, unless
`include_plugin_output = true` (docs/operations.md §14b).*

#### 9.4.1 `[security] max_tier_allowed`

Operators frequently need to forbid entire tiers globally — not just per-plugin. the §4.1 mentioned "a kernel-side flag" but never showed it in `config.toml`. fixes this with an explicit field. `max_tier_allowed` is a hard ceiling on plugin tiers. Effects:

- At install time: `entangle install` rejects any plugin whose declared tier > `max_tier_allowed`. The error names the policy: `error: plugin 'agent-host-claude-code' declares tier=5; this daemon caps at max_tier_allowed=3 (configured in /etc/entangle/config.toml). Edit the config to raise the ceiling, or install a lower-tier alternative.`
- At runtime: a plugin whose tier was raised by an upgrade past the cap is **suspended** (not unloaded — handles preserved) until the cap is raised or the plugin is downgraded. The daemon emits a structured warning per occurrence.

  *Implementation note (deviation): there is no suspended state. Loading a version whose tier is above the cap is refused with `ENTANGLE-E0043`, and the version that is loaded keeps running. The caller gets this error; the daemon writes no warning to its log. A plugin recorded from an earlier run whose tier is above the cap is not loaded at the start of the daemon, which logs a warning (`ENTANGLE-E0784`). It stays recorded and is tried again at the next start; raising the cap does not load it by itself.*

- The cap can be **raised** by editing `config.toml` and running `entangle config reload` (which is itself a privileged, audited operation — only the `entangle` user can do it).

- The cap **cannot** be lowered silently below an active plugin's tier. See the lowering workflow below. **Lowering workflow.** When `max_tier_allowed` is reduced (e.g. from 5 → 3) while plugins above the new ceiling are loaded, the daemon **never** unloads them silently. The flow is:

1. `entangle config reload` parses the new config and computes the **delta set** = `{p ∈ loaded_plugins: p.tier > new_max_tier_allowed}`.

2. If `|delta_set| == 0` → reload proceeds.

3. If `|delta_set| > 0` → reload is **paused** and the operator is prompted (interactive sessions) or returned an explicit error (non-interactive):

   ```
   entangle config reload
   ----
   Lowering [security] max_tier_allowed from 5 to 3 will affect 2 running plugins:

     - agent-host-claude-code   (tier 5, native subprocess, 1h17m uptime)
     - cuda-runner              (tier 4, native subprocess, 22h uptime)

   Choose action:
     [u] unload-and-disable  (default; plugins are stopped, marked disabled in config)
     [c] cancel              (config reload aborted; max_tier_allowed unchanged)

   Decision [u/c]:
   ```

4. **Default = unload-and-disable.** On `u`: each plugin in the delta set is gracefully drained (current invocations complete with `task_timeout`), then unloaded; the plugin's enabled flag is set to `false` in `config.toml` so it does not resurface on next start. The daemon emits a structured `ENTANGLE-W0214` warning per plugin and a final `ENTANGLE-I0215` summary.

   *Implementation note: running invocations get one drain time for all affected plugins (10 s by default, `--drain-timeout`), not their full `task_timeout`; what still runs is then stopped with `ENTANGLE-E0874`. The disabled plugins are listed in `[plugins] disabled`. The daemon saves the ceiling and this list before it applies them. With the daemon stopped, the delta set is taken from `plugins.state.toml`. See operations.md §16.*

5. **Cancel.** On `c`: the proposed `max_tier_allowed` change is reverted in `config.toml` (with operator's permission to back out the edit) and the daemon continues with the previous ceiling. A `ENTANGLE-I0216` log entry records the cancelled lowering.

6. **Scripted use.** `entangle security set-max-tier <N> --force-unload` is the non-interactive path: it auto-selects unload-and-disable for any plugins above `N`. **NEVER silent** — even with `--force-unload`, the operation prints the affected-plugin list to stderr and writes the audit-log entry. There is no flag that skips the audit trail.

7. **Validation hook.** `entangle config validate` (run on `reload` and standalone) computes the delta set without applying changes. CI uses `validate` to fail-fast on configs that would orphan plugins. This is the explicit answer to "what happens when a user lowers `max_tier_allowed` from 5 to 3 with tier-4/5 plugins running": **prompt with the list, default unload-and-disable, never silent, audit-logged.**

**Use cases:**

| Deployment | `max_tier_allowed` | Why |
|---|---|---|
| Default desktop | `5` | The user is the operator; full authority is permitted. |
| Locked-down household kiosk (running on the family TV's compute box) | `3` | Forbid native subprocess plugins (no agent hosts; no GPU drivers). Only Wasm components. |
| Enterprise tier-2 deployment (corp-issued laptop) | `2` | Hobbyist mesh utilities are permitted; no networking-wide or agent-invoking plugins. |
| Pure-Wasm research box | `1` | Compute-only, no I/O beyond plugin's own data dir. The strictest sandbox. |

The cap is enforced by `entangle-broker` (the same crate that gates capability handles) and the cap is logged at every install/load decision.

#### 9.4.2 i18n / a11y stance

Human-readable strings in the Entanglement CLI fall into two categories that  treats differently:

**English-MVP for prose strings.** All user-facing prose strings (powerbox prompts, install dialog descriptions, error message bodies, the `init` wizard) ship in English in MVP and 1.x. Translation is deferred to a community-driven gettext catalog, slated for the 2.0 release. We say so out loud rather than promising universal i18n we can't deliver: localizing security-critical UI is a known-hard problem that needs review by native speakers and we won't fake it. **i18n-stable structured error codes.** Every error the daemon emits has a structured code (`ENTANGLE-E0042`, `ENTANGLE-W0103`, etc.). The codes are **stable across versions and locales** — a dashboard or a translation script can match on the code without parsing the prose. The codes are documented in `docs/error-codes.md` (also the canonical place a localizer would translate). Example error in JSON-formatted log output:

```json
{"level":"error","code":"ENTANGLE-E0042","plugin":"scheduler","message":"plugin declares tier=2 but uses capability 'mesh.peer' which requires tier >= 3","at":"entangle-manifest::validate"}
```

**Accessibility — screen-reader testing for the init wizard.** The `init` wizard is the user's first interaction. The project commits to **at least one** screen-reader pass per minor release (VoiceOver on macOS, Orca on Linux) by a contributor familiar with the tool. The wizard avoids ANSI cursor games (no curses-style overwriting); each prompt is a discrete line; option lists are linear; the QR code (§6.3) is presented with an accompanying SHA-256 hex line so it is fully usable without the visual code. The CI pipeline includes a "no-color, no-unicode" run of the init wizard to catch regressions. A11y for the powerbox prompt is the highest-stakes case (security-critical UI). The powerbox is prompt deliberately minimal: question, capability, scope, rationale, [Y]es/[n]o/[c]ustomize/[l]earn-more. No tables, no animations. A future `gettext` catalog will be added to the `entangle-i18n` crate (reserved on crates.io); the build system already loads catalogues if present so adding a translation is purely additive. *Implementation note: neither exists yet. There is no `entangle-i18n` crate in the workspace, and nothing loads catalogues.*

### 9.5 Maintenance plugin scope

. splits:

**Built-in `maintenance` plugin (kernel-internal):** AOT cache GC, biscuit expiry sweeps, blob cache GC, log rotation, plugin pre-compilation on idle. *Implementation note: maintenance is a task inside `entangled`, not a plugin. It has no biscuit expiry sweep, and no blob cache GC because nothing keeps a blob cache. It rotates the log file the launchd plist or the Homebrew service redirects the daemon to; journald and Docker rotate their own. Pre-compilation covers the packages under `~/.entangle/plugins`, one a minute while no plugin call is running, after the publisher signature check (docs/operations.md §34).* **`device-maintenance` plugin (separate, optional, ships in our marketplace):**
- Plugin auto-update (opt-in, scoped to publishers user trusts).

- Health checks: disk SMART, ZFS scrub status, memory pressure, thermal events.

- Key rotation reminders (90-day default).

- Identity backup nag (weekly until acknowledged).

- Garbage collection of old plugin data dirs.

- Optional integrations: Tailscale status, Borg/Restic backup verification, smartctl reports. The split is explicit: kernel-maintenance is automatic and uninteresting; device-maintenance is a product surface, user-configurable, and downstream of MVP.

### 9.6 Operator DX — logs, metrics, tracing, upgrade, backup

**Status.** What ships today: `entangle-observability`'s tracing-subscriber
bootstrap (compact human-readable format on a TTY stderr, newline-delimited
JSON off a TTY, level filter via `RUST_LOG`, default
`info,tokio=warn,wasmtime=warn`); the daemon's metrics registry, served on the
optional `/metrics` endpoint and over the `metrics/export` RPC (which
`entangle metrics` prints); the built-in OTLP/HTTP exporter; `entangle diag
mesh`, a mesh reachability report backed by the `diag/mesh` RPC; and `entangle
doctor`, which runs structured health checks (identity, config, keyring,
peers, daemon reachability, OS sandbox, disk space and clock skew, among
others; see `crates/entangle-cli/src/cmd/doctor.rs`).

`entangle logs` and `entangle trace task` also ship (see **As implemented**
below); `entangle upgrade` is planned design and does not exist yet. Everything
else below is planned design unless marked otherwise.
`entangle backup`/`restore` exist (`docs/operations.md` §7); they deviate from
the **Backup** paragraph below in one respect: plugin data directories are not
archived and there is no include/exclude list (only `--include-config` for
`config.toml`).

**Logs:** structured JSON to stderr by default. systemd captures via journald; macOS via `os_log`; Docker via stdout. Per-plugin log streams visible via `entangle logs <plugin-id> [--follow]`. Rotation handled by the host's logger or by the maintenance plugin. **Metrics:** the daemon serves a Prometheus `/metrics` endpoint (`[metrics] enabled = true`; loopback only unless `allow_non_loopback = true`). It is built into `entangled`, not a separate `observability` plugin. Standard metrics: capability grants and denials, plugin uptime, mesh peer count, scheduler in-flight tasks (the dispatcher has no queue to measure), biscuit verification latency, capability-token checks on requests from peers (`entangle_remote_capability_checks_total{path,outcome}`), and `entangle_mesh_tailscale_state{state}`; `entangle metrics` prints the same text over RPC. Full catalogue: `docs/operations.md` §14. **Tracing:** an OTLP/HTTP exporter with JSON encoding, built in and optional (`[telemetry.otlp]`; `http://` endpoints only). Span propagation across the mesh uses a W3C `traceparent` carried as an optional extension of the one-shot task request on the scheduler ALPN (`entangle/scheduler/1`), not on every `entangle/*` ALPN. `entangle trace task <id>` prints a task's span tree from the daemon's in-memory span store (see **As implemented** below). **Upgrade:** `entangle upgrade` updates the binary atomically (downloads to side path, swaps symlink, restarts via supervisor). Plugins re-instantiate. Mesh re-converges in <10s. Daemon downtime: typically 1–2s. **Backup:** `entangle backup --to <path>` packages identity + trust + paired peers (and optionally `config.toml`); plugin data dirs are not included (deviation, see Status above). Encrypted. `entangle restore --from` restores onto a fresh install. **Disaster recovery:** lost laptop → restore from backup on new device → mesh peers see the same NodeId via the restored identity; OR rotate identity (§6.5) and let peers migrate. `entangle diag mesh` checks reachability and prints a triage report.

*Implementation note (deviation): nothing writes to `os_log`. On macOS the launchd agent writes the daemon's output to `~/Library/Logs/entangled.log`, and the Homebrew service writes it to `var/log/entangled.log` below the Homebrew prefix (docs/operations.md §34).*

**As implemented (logs and traces).** `entangle logs <plugin-id|scheduler|mesh|gateway|daemon> [--follow] [--filter] [--level] [--since] [--json]` reads bounded in-memory ring buffers inside `entangled` (`[logs]`: 1000 lines per plugin and per subsystem by default), filled by a `tracing` layer and by captured plugin output (wasm stdout, stderr and `log` calls; native stderr), over the `logs/read` RPC with a cursor and a long-poll for `--follow`. Differences from the text above: the buffers are not persisted (they start empty at every daemon start; journald and the console remain the durable record), `--filter` matches an event name exactly or a substring of the message, target or fields, and secrets are redacted by pattern before they are stored. `entangle trace task <id>` reads a bounded in-memory span store (`[telemetry.trace_store]`) over the `trace/get` RPC, fed by the same span pipeline as the OTLP exporter and working without a collector; each node holds only its own spans, and the output says when part of a trace lives on a peer. `entangle compute dispatch` prints the task id to look up. `entangle logs gateway` reads the audit files of agent sessions instead, without the daemon: the gateway runs in `entangle agent run` (§8.3). Details and limits: `docs/operations.md` §14d and §14e.

### 9.7 License

Apache-2.0 OR MIT (dual). Closes. *Implementation note (deviation): `Cargo.toml` and `LICENSE` name only Apache-2.0. The MIT text is not in the repository.* ---

## 10. Crate Layout

*Implementation note: the tree below is the design. The crates as built are under `crates/`, plus `tools/xtask`; STATUS.md lists them. `entangle-aot` (the plugin AOT compilation cache, §2.1/§9.5) is a separate crate because it holds the one `unsafe` call Wasmtime requires to load a compiled artifact (`Component::deserialize`), which `entangle-host`'s `forbid(unsafe_code)` keeps out. None of the `entangle-plugin-*`, `entangle-agent-host-<agent>`, `entangle-sdk-rust`, `entangle-https-fetch`, `entangle-i18n` or `cargo-entangle` crates exist. The transports, scheduler, observability and MCP gateway are ordinary crates, not plugins; the claude-code, codex and opencode adapters are modules of `entangle-agent-host`; the metric plugins are the packages `entangle-metric-*` in `plugins/metric-*`, not in `metrics-plugins/`; each is a stand-alone package outside the workspace and is not published (`publish = false`). `entangled` and `entangle` are two programs from two crates, `entangle-bin` and `entangle-cli`; there is no selection by argv0. `entangle-wit` holds `entangle:plugin` and `entangle:integrity`, but no `entangle:cap` (§5). `docs/legal/name-audit.md` does not exist: the project name has not been audited.*

Workspace re-shaped to honor the smaller-core decision  and the `entangle-*` crates.io prefix policy 1.1). **Every** first-party crate uses the `entangle-` prefix; no plugin crate names collide with the unprefixed `entangle` Bitcoin-Stratum crate.

```
entanglement/                                    # the project (GitHub: thekozugroup/entanglement)
├── Cargo.toml                              # [workspace]
├── crates/
│   ├── entangle-core/                        # SMALL: lifecycle, plugin host, broker bus only
│   ├── entangle-broker/                      # capability broker + powerbox runtime
│   ├── entangle-manifest/                    # TOML parser + validator + tier checker
│   ├── entangle-signing/                     # cosign verify + minisign + biscuit-auth
│   ├── entangle-oci/                         # OCI fetch + verify
│   ├── entangle-https-fetch/                 # plain-HTTPS tarball fetch + verify
│   ├── entangle-host/                        # Wasmtime embedding + capability host impls
│   ├── entangle-ipc/                         # Cap'n Proto subprocess bridge
│   ├── entangle-bin/                         # `entangled` and `entangle` (single binary, argv0)
│   ├── entangle-wit/                         # WIT contracts (`entangle:plugin/*`, `entangle:cap/*`)
│   ├── entangle-types/                       # NodeId, PluginId, TaskId, Cid
│   ├── entangle-sdk-rust/                    # plugin author SDK; published as `entangle-sdk` on crates.io
│   ├── entangle-i18n/                        # gettext catalog hook (reserved; empty until 2.0)
│   └── cargo-entangle/                       # `cargo entangle build/package/sign/publish`
├── plugins/                                # all published crates: `entangle-plugin-<name>`
│   ├── entangle-plugin-mesh-local/           # LAN-only Iroh + mDNS
│   ├── entangle-plugin-mesh-iroh/            # WAN Iroh with DERP fallback
│   ├── entangle-plugin-mesh-tailscale/       # Tailscale-mode (Phase 2)
│   ├── entangle-plugin-scheduler/
│   ├── entangle-plugin-observability/
│   ├── entangle-plugin-storage-local/
│   ├── entangle-plugin-storage-shared/
│   ├── entangle-plugin-mcp-gateway/
│   ├── entangle-agent-host-claude-code/      # tier-5 subprocess; per-host adapter (§8.3)
│   ├── entangle-agent-host-codex/            # tier-5 subprocess
│   ├── entangle-agent-host-aider/
│   ├── entangle-plugin-maintenance/          # kernel-internal
│   └── entangle-plugin-device-maintenance/   # user-facing, optional
├── metrics-plugins/                        # IntegrityPolicy::SemanticEquivalent metrics (§7.5)
│   ├── entangle-metric-bleu/
│   ├── entangle-metric-embedding-cosine/
│   └── entangle-metric-logprob-kl/
└── docs/
    ├── supply-chain/                       # cargo-vet audits, dep-by-dep notes
    ├── error-codes.md                      # i18n-stable codes (§9.4.2)
    └── legal/name-audit.md                 # rerun yearly
```

The trust-footprint CI check enforces that `entangle-core` + `entangle-broker` + `entangle-manifest` + `entangle-signing` + `entangle-oci` + `entangle-https-fetch` + `entangle-host` + `entangle-ipc` total < 25k LOC excluding tests. Anything above that is reviewed. The `entangle-mesh-tailscale` plugin sits in the L3 plugin layer (not L2 trusted libraries) and shells out to the host `tailscale` binary; it does not increase the trust-footprint LOC. *Implementation note: `cargo xtask loc-budget` (CI job `trust-footprint`, crate list in `docs/trust-footprint.toml`) counts the crates named here that exist (`entangle-https-fetch` does not; HTTPS fetching lives in `entangle-oci`) plus `entangle-runtime`, `entangle-aot`, `entangle-sandbox`, `entangle-biscuits` and `entangle-fsutil`, which carry the kernel, precompiled-code loading, tier-5 sandbox, token-verification and trust-file writing work this design assigns to `entangle-core` and `entangle-host`. Non-blank, non-comment Rust lines outside tests; about 19.1k of the 25k when this note was last changed.*

### 10.1 Trust footprint with transitive dependencies

LOC count of first-party crates is half the story. The actual security-review surface includes every transitive dependency that runs unsandboxed in `entangled`. publishes the *full* trust footprint with each dep's posture:

| Crate (L1/L2 trust layer) | Critical transitive deps | Trust posture | Notes |
|---|---|---|---|
| `entangle-core` | `tokio`, `tracing`, `parking_lot` | tokio `cargo-vet` ✓ (Mozilla-reviewed); `tracing` ✓; `parking_lot` ✓ | All pinned to `~major.minor`; updates require code-review + cargo-vet refresh. |
| `entangle-host` | **`wasmtime` ≥27** | pinned `~27.x`; **vendored** (committed to monorepo as a git subtree) so a wasmtime CVE is patched on our schedule. cargo-vet partial — wasmtime's deps not all reviewed. | The single largest trust dep. ~hundreds of kLOC including cranelift. We track wasmtime's security advisories list directly; security patches are out-of-cycle releases. *(Implementation note: the workspace uses the 36 LTS line from crates.io, not vendored, with only the cargo features that the host needs. `advisories.yml` checks every lockfile daily and opens an issue; the procedure is `docs/release/advisories.md`.)* |
| `entangle-host` | `wasmtime-component-macro`, `wit-bindgen-rt` | bound to `wasmtime` major; pinned together | Per wasmtime |
| `entangle-host` | `cap-std`, `system-interface` | pinned, cargo-vet ✓ | These provide the WASI host APIs |
| `entangle-broker` | `parking_lot`, `dashmap` | cargo-vet ✓; pinned `~major.minor` | Broker is small, deps are minimal |
| `entangle-manifest` | `toml`, `serde`, `semver` | cargo-vet ✓; pinned | Standard config parsing |
| `entangle-signing` | **`ed25519-dalek` v2.x**, **`biscuit-auth`**, **`sigstore` (cosign verify)**, **`minisign-verify`** | ed25519-dalek pinned `~2.x` cargo-vet ✓; biscuit-auth pinned `~5.x` cargo-vet partial — we add our own audit; sigstore ✓; minisign-verify ✓ | Crypto primitives. We add our own internal audit on biscuit-auth (the largest crypto-policy crate we use). Critical deps for code-trust. |
| `entangle-oci` | **`oci-distribution`**, **`oci-spec`**, `reqwest` | oci-distribution pinned cargo-vet partial; reqwest cargo-vet ✓; rustls (no openssl) | All HTTPS goes through rustls; no openssl in the trust path. |
| `entangle-https-fetch` | `reqwest`, `rustls`, `webpki-roots` | cargo-vet ✓ | Plain HTTPS+detached-sig path (§3.6 path B) |
| `entangle-ipc` | `capnp`, `tokio` | capnp pinned, internal review (we wrote our schema); tokio ✓ | Cap'n Proto schemas are first-party |
| `entangle-bin` | `clap`, `tracing-subscriber` | cargo-vet ✓ | CLI shell only |

*Implementation note: `entangle-signing` uses `ed25519-dalek` 3, `entangle-biscuits` uses `biscuit-auth` 7. The lock file holds one version of `ed25519-dalek`, the one `iroh` uses too.*

**`entangle-mesh-iroh` (L3, not L2 — but worth naming because most users will run it):**

| Critical dep | Posture | Notes |
|---|---|---|
| `iroh 1.0` | pinned `1.0`; iroh team is the upstream; cargo-vet partial | Iroh has its own active security review process; we track their advisories. Not in the L1/L2 trust layer because `entangle-mesh-iroh` is a plugin loaded under capability gates, but a malicious iroh release would be catastrophic. We pin the version and ship lockfiles. |
| `mdns-sd` | pinned, cargo-vet ✓ | LAN discovery |
| `chitchat` | pinned, internal review (small crate, simple gossip protocol) | We may fork if upstream stalls; tracked in §13 |

**`entangle-mesh-tailscale`:** zero Rust transitive deps in the trust path beyond the standard library and `serde-json` (for parsing `tailscale status --json`). The host `tailscale` binary is the trust dependency — see new §11 #17 for the host-binary supply-chain entry. **Posture key:**
- ✓ **cargo-vet ✓**: a `cargo-vet` audit (Mozilla's supply-chain review framework) covers the crate.

- **partial**: cargo-vet covers some, not all, of the crate's own deps; we add our own audit notes in `docs/supply-chain/audits.md`.

- **pinned**: `Cargo.toml` uses `=x.y.z` or `~x.y` to prevent surprise upgrades; updates land via PR with security review.

- **vendored**: source is committed to the monorepo as a git subtree (currently only `wasmtime`); patches are applied on our schedule. **Honest framing:** the *first-party* L1+L2 LOC budget (<25k) is small. The *real* trust footprint, including transitive deps, is dominated by Wasmtime (~hundreds of kLOC of Cranelift + WASI implementations). We don't pretend otherwise. The discipline is: minimize first-party trust, vendor and pin the largest transitive trust dep, and track upstream security disclosures for every dep in this table. The full audit list lives in `docs/supply-chain/` and is reviewed yearly. ---

*Implementation note: the direct third-party dependencies of the trust layer (the crates of `docs/trust-footprint.toml` and the first-party crates that they depend on), and `iroh` and `mdns-sd`, are pinned with `=x.y.z` in the root `Cargo.toml`; `tools/xtask/tests/supply_chain.rs` checks this. `entangle-types` states ranges, and so does `entangle-sdk`, because plugin projects build both with lockfiles of their own. Dependencies that only crates outside the trust layer use have ranges. `Cargo.lock` fixes every other version, and the build and test commands of CI use `--locked`. wasmtime is not vendored. The tables above name some crates that are not used; `Cargo.toml` is the list.*

*Implementation note (cargo-vet): the audit store is `supply-chain/` in the root of the repository, not `docs/supply-chain/`. CI checks that every dependency in `Cargo.lock` has an imported audit or an exemption. The project has no audit of its own yet, and many crates, including crates that the tables above mark with ✓, are exemptions, which means that they are not reviewed to the level that the policy asks for. The ✓ marks state the aim; `supply-chain/config.toml` states the facts.*

## 11. Threat Model

| # | Threat | Mitigation |
|---|---|---|
| 1 | Malicious plugin escapes Wasm sandbox | Wasmtime hardening; tier-5 plugins additionally OS-sandboxed per §3.5; signed publishers |
| 2 | Supply-chain: trusted publisher signs malicious update | User-controlled trust roots; minor-version pinning by default; `entangle audit` diff; key revocation gossip (§6.5) |
| 3 | Capability handle leakage between plugins | WIT resource handles per-instance; broker logs every handoff |
| 4 | Confused deputy: tier-3 plugin coerces tier-5 plugin | Capabilities gate calls; biscuit attenuation across boundaries |
| 5 | Mesh impersonation / Sybil | Ed25519 NodeIds; explicit pairing TOFU; revocation gossip. *Implementation note: no gossip; each node revokes a peer for itself with `entangle mesh revoke`.* |
| 6 | DoS via runaway plugin | Wasmtime fuel + memory caps; cgroup limits on subprocess; broker rate-limits powerbox. *Implementation note: without a delegated cgroup (systemd 254) a native plugin has per-process rlimits only, and the total size of its files is not limited (`docs/operations.md` §12).* |
| 7 | Eavesdropping on mesh traffic | Iroh QUIC TLS 1.3 with NodeId-pinned certs; tailscale-mode uses WireGuard (Tailscale's transport) plus Entanglement's own biscuit-authenticated session |
| 8 | Replay of capability tokens | Biscuit nonce + 60s expiry; receivers track recent nonces. *Implementation note (deviation): the receiver checks a token only once its whole frame has arrived, so a frame of N received bytes earns ⌊N / 256 KiB⌋ s (at most 600 s) of late-arrival grace past the 60 s expiry, and its nonce is tracked for that extended window; presenters attenuate per send attempt, after connecting.* |
| 9 | Powerbox prompt fatigue | Required rationale; plain-English authority; narrow defaults |
| 10 | Tier-5 agent escapes via Node.js exploit | Pinned Node, OS sandbox, MCP gateway interposition; documented residual risk |
| 11 | **Byzantine worker poisons compute results**  | §7.5 replication + quorum + reputation; trust for connectivity ≠ trust for correctness |
| 12 | **Publisher key compromise**  | Signed revocation gossip on membership channel; monotonic counters; `entangle trust revoke`. *Implementation note: signed records, passed on as a file and confirmed by the operator of each node; no gossip (§6.5).* |
| 13 | **Cross-plugin side channels via shared CPU/blob cache**  | Per-plugin fuel budgets; per-plugin blob cache namespaces; opt-in cache flushing on capability drop |
| 14 | **Registry compromise (OCI host)**  | Trust roots are publisher keys, not registries; tarball path (§3.6) bypasses registry entirely; `entangle audit` diffs versions before install |
| 15 | **Compromise-recovery UX**  | Backup/restore (§9.6); identity rotation (§6.5); per-user keyring rotation procedure documented |
| 16 | **Tailnet-shared-by-multiple-tenants attack** (v2.1; sharpened) | A malicious tailnet peer (e.g. on a contractor- or family-shared tailnet, or an MSP-managed tailnet) speaks Entanglement protocol but is not a sanctioned Entanglement node. Mitigation: in `mesh.tailscale` mode (and any other multi-node mode), `[trust] entangle.peers` allowlist of Ed25519 fingerprints is **mandatory** (the daemon refuses to start in any multi-node mode without a populated allowlist; single-node mode is permitted with an empty allowlist — see §9.2); biscuit caps gate every operation; default `acl-mode = "entangle-on-top"` does not defer to tailnet ACLs. We additionally recommend the user configure Tailscale ACLs to restrict reachability to the Entanglement port (`[mesh.tailscale] port`, default 41643) — the install wizard prints a sample ACL fragment. *Implementation note: no SRV record is published; `entangle init` prints a sample ACL fragment when `mesh.tailscale` is chosen. The allowlist, here and in row 18, is the list of trusted peers in `~/.entangle/peers.toml`; `entangle pair` is the usual way to add a peer, `entangle mesh trust` adds one by its key, and `entangle peers` lists and removes them; the key `[trust] entangle.peers` does not exist.* |
| 17 | **Host `tailscale` binary supply chain**  | `entangle-mesh-tailscale` shells out to the host `tailscale` binary and trusts its `--json` output for peer enumeration. A compromised `tailscale` binary could lie about peer state, advertise rogue peers, or leak Entanglement's Ed25519 fingerprint. Mitigation: pin a minimum supported Tailscale version (`tailscale version >= 1.62.0` checked at boot); document expected provenance (Tailscale's official packages, Apple App Store on macOS); recommend Tailscale's auto-update; structured logging records the detected Tailscale version on every state transition. We do **not** verify the `tailscale` binary signature ourselves — the OS package manager does that, and re-implementing it would be redundant. The user-facing surface in the `init` wizard names this trust dependency explicitly: "Entanglement trusts the local Tailscale binary (`/usr/bin/tailscale`, version 1.x) for peer discovery." *Implementation note: `entangle init` and the daemon check the minimum version (`ENTANGLE-E0891`, `ENTANGLE-E0893`; `docs/operations.md` §10). Nothing checks where the binary comes from or whether it is updated automatically. Both are left to the operator: install Tailscale from its own packages, the packages of the operating system or the App Store, and turn on its automatic updates.* |
| 18 | **Hostile Tailscale/Headscale control plane**  | A self-hosted Headscale operator (or a compromised control plane) can rewrite MagicDNS or the peer list to point Entanglement's peer probes at attacker-controlled nodes (no SRV/TXT records are used; see §6.1.1). Mitigation: Entanglement's own TOFU (§6.3) is the security primitive; MagicDNS provides rendezvous, not authentication. A peer that resolves via a hostile MagicDNS record still must pass the `[trust] entangle.peers` allowlist *and* present a biscuit signed by a key the local node trusts. We recommend `entangle-on-top` ACL mode (default) precisely because it doesn't trust the tailnet's reachability decisions; we document this in the install wizard for users on shared/non-self-controlled control planes. |

### Out of scope

- Hardware side channels (Spectre on shared GPU). Requires HW.

- A backdoored daemon the user compiled themselves.

- Physical device theft (mitigated only by passphrase-encrypted backup).

### Trust-domain split

The threat model now distinguishes:

- **Connectivity trust:** "this peer can talk to me." Granted at pairing. Wide.

- **Correctness trust:** "this peer's compute results are believed without replication." Per-publisher and per-peer, narrow by default. The scheduler's `compute.peers` allowlist is separate from the mesh's paired-peers list. *Implementation note: the integrity policy of each task decides (§7.5). With `TrustedExecutor` (`--integrity trusted-executor`, `--workload a`) only the peers named for the task are used (`--allow`), and for a task that names none the list `compute.peers.trusted`. An entry of the list counts only while `peers.toml` has the peer as `trusted`. The default of `entangle compute dispatch` is the policy `none`: the one result of any trusted peer is accepted, without replication and without that list. `Deterministic` with one replica, as in the presets `b` and `c`, compares nothing either.*

- **Code trust:** "I trust plugins signed by this publisher." Per-publisher. Independent of who runs them. ---

## 12. Build Phases — Honest Re-Scope

.0" was implausible for a small team. re-scopes:

| Phase | Milestone | Realistic timeline (3-person team) | Scope | Out of scope |
|---|---|---|---|---|
| **0 — Skeleton** | Daemon boots, loads no-op Wasm plugin | 6 weeks | core, host, lifecycle WIT, manifest, hello-world plugin | signing, mesh, scheduler, agents |
| **1 — Capability broker + signed plugins** | Plugin reads sandboxed dir, can't read elsewhere; OCI + tarball install with signature verification | **4–6 months total (with Phase 0)** | broker, powerbox CLI prompts, storage-local, system.clock, system.entropy, OCI fetch, tarball fetch, signing, tier check, install wizard, hello-world walkthrough, **first plugin shipping in production** | mesh, multi-node, scheduler, agents |
| **2 — Mesh + identity + pairing** | Two daemons pair, exchange biscuit tokens, communicate over Iroh (LAN or WAN) OR Tailscale | +6 months (10–12 months total) | `entangle-mesh-local`, `entangle-mesh-iroh`, `entangle-mesh-tailscale` (uses host `tailscale` binary), mDNS, pkarr, tailnet peer probing, chitchat, biscuit-auth, pairing UX, revocation gossip, backup/restore (design scope; pkarr, chitchat and revocation gossip are not implemented) | scheduler, agent-host, embedded `tsnet` |
| **3 — Compute MVP (workload A floor)** | Submit Wasm CPU job; runs on best-fit peer; replication+quorum optional; LLM inference offload partially demonstrable | +5 months (15–17 months total) | scheduler, gossip resource ads, placement, iroh-blobs transfer, retry/cancel, integrity policy plumbing | GPU/NPU, full-fidelity workloads B/C |
| **4 — Heterogeneous compute** | GPU + NPU jobs route to capable peers; workloads B and C demonstrable | +4 months (~20 months total) | compute.gpu via WASI-GFX (or fallback), compute.npu via WASI-NN, bandwidth-aware scoring, tier-5 subprocess hardened | agents |
| **5 — Agent host + native Windows** | Claude Code on laptop calls GPU on desktop; full audit; native Windows sandbox | +6 months (~24 months total) | mcp-gateway sharded per session, agent-host-claude-code, agent-host-codex, A2A bridge, before/after_tool hooks, native Windows sandbox primitive evaluation | further agent variants |

**Explicit cuts from "MVP":**

- **No mesh at all in Phase 1 (single-node MVP).** LAN-only mesh (`mesh.local`) and WAN Iroh (`mesh.iroh`) ship in Phase 2. `mesh.tailscale` ships in Phase 2 alongside them.

- **No scheduler in MVP.** Phase 3.

- **No agent host in MVP.** Phase 5.

- **No GPU/NPU in MVP.** Phase 4.

- **No native Windows in MVP.** WSL2 only until Phase 5.

- **No hot-reload migration of stateful handles in MVP.** Drain-and-swap only; `migrate` hook is a Phase-4 addition. **Transport phasing — explicit:**

| Transport | Ships in | Notes |
|---|---|---|
| `mesh.local` | Phase 2 | mDNS + direct Iroh streams; LAN-only |
| `mesh.iroh` | Phase 2 | pkarr + DERP fallback; WAN |
| `mesh.tailscale` (host-daemon mode) | Phase 2 | Shells to host `tailscale` binary; no embedded Go |
| `mesh.tailscale-embedded` (`tsnet`) | Phase 3 | Optional, for headless servers without a Tailscale daemon (e.g. minimal containers). Adds Go runtime to the binary; opt-in build feature. |

*Implementation status:* `mesh.local`, `mesh.iroh` (without pkarr; peers are dialed from `[scheduler] peers`) and `mesh.tailscale` (host-daemon mode) are implemented; the scheduler, agent host (gateway, `entangle agent run`), tier-5 sandboxing on Linux, integrity policies other than `Attested`, and streaming tasks also exist in the code, ahead of the phase order above. `mesh.tailscale-embedded`, `Attested` integrity, native Windows and the items under "Not done / deferred" in STATUS.md are not implemented.

*Implementation note (clock and entropy): `system.clock` and `system.entropy` in Phase 1 are not capabilities. Every wasm plugin can read the clocks and random numbers of WASI 0.2 without declaring it, and `deny_capabilities` has no name for them. A manifest can only say that the plugin's output depends on them (`nondeterministic`, §7.5).*

**Shippable "1.0":** end of Phase 1 (4–6 months). It is small but real: a single-binary daemon, signed plugins, capability-secured execution, full operator DX, end-to-end hello-world walkthrough. Mesh, scheduler, agent host are genuine 1.x releases. This is honest. If we ship faster, great; we don't promise it. **Phase-1 falsifiable monthly schedule.** The 4–6 month estimate is a guess unless it is decomposed into checkable monthly checkpoints. commits to the following month-by-month schedule for Phase 1, with the **exact PRs/issues that constitute "done"** at each milestone. Project tracking lives in `github.com/entanglement-dev/entanglement` issues with labels `phase-1`, `month-1`…`month-6`. **If Phase 1 is not done by month 6, the spec is wrong** — that is a falsifiable statement and we will say so in the  retrospective. | Month | Theme | Concrete deliverables (each = labeled GitHub issue) | "Done" gate |
|---|---|---|---|
| **M1** | Skeleton | Issue `#P1-M1-1`: `entangled` boots, parses `config.toml`, drops privileges, idle-loops. Issue `#P1-M1-2`: `entangle-core` skeleton + plugin host shell (loads no-op Wasm component). Issue `#P1-M1-3`: WIT contracts at `entangle:plugin/lifecycle@0.1.0` published as crates 0.0.1. Issue `#P1-M1-4`: CI matrix green on macOS, Ubuntu-24.04, WSL2. Issue `#P1-M1-5`: `crates.io` placeholder reservations published from project key. | A no-op plugin loads, lifecycle hooks fire, daemon shuts down cleanly. CI is green. |
| **M2** | Manifest + signing | Issue `#P1-M2-1`: `entangle-manifest` parses `entangle.toml` per §4.4 schema (incl. `implied_tier`). Issue `#P1-M2-2`: `entangle-signing` Ed25519 + cosign verification + Rekor lookup. Issue `#P1-M2-3`: `entangle keys gen`, `entangle trust add`. Issue `#P1-M2-4`: cosign defense-in-depth verifier; `[trust] require_cosign` flag. Issue `#P1-M2-5`: name-collision audit committed (`docs/legal/name-audit.md`). | A signed plugin manifest is parsed, signature verified two ways, trust root pinned. Rejection vectors covered (bad sig, bad cosign, expired Rekor entry). |
| **M3** | Capability broker + powerbox | Issue `#P1-M3-1`: `entangle-broker` capability handle issuance + revocation. Issue `#P1-M3-2`: `storage.local`, `system.clock`, `system.entropy` host implementations. Issue `#P1-M3-3`: `entangle-host` Wasmtime embedding with `wasi:io@0.2`, `wasi:filesystem@0.2`. Issue `#P1-M3-4`: powerbox CLI prompt + `[Y]es/[n]o/[c]ustomize/[l]earn-more` flow per §4.6. Issue `#P1-M3-5`: tier-vs-capability check `tier_required = max(cap.min_tier)` property test. | A tier-1 plugin can read its sandboxed dir and cannot read `~/`. Property test passes 10k random manifests. Powerbox prompt rendered + accessible per §9.4.2. |
| **M4** | Distribution + install + reproducibility | Issue `#P1-M4-1`: `entangle-oci` OCI fetch with sigstore signature verification. Issue `#P1-M4-2`: `entangle-https-fetch` tarball path + detached `.sig`. Issue `#P1-M4-3`: `cargo-entangle` (build/package/sign/publish/verify-rebuild). Issue `#P1-M4-4`: reproducible-packaging CI per §9.3 (`SOURCE_DATE_EPOCH`, deterministic tar). Issue `#P1-M4-5`: `entangle install` + `entangle pack` + `.entanglepack` import. Issue `#P1-M4-6`: bridge-vector test suite scaffolding (deferred to Phase 2 use, scaffolded now). | `cargo entangle package` produces byte-identical output across macOS + Linux for the hello-world fixture. `entangle install` accepts both OCI and tarball paths. |
| **M5** | Operator DX + hello-world walkthrough + max_tier | Issue `#P1-M5-1`: `entangle logs`, `entangle diag`, `entangle doctor`, `entangle wrapper {enable,disable,repair,status}` per §8.3 wrapper UX. Issue `#P1-M5-2`: Prometheus `/metrics` endpoint + OpenTelemetry exporter. Issue `#P1-M5-3`: `[security] max_tier_allowed` per §9.4.1 incl. lowering workflow with prompts. Issue `#P1-M5-4`: `entangle backup`/`restore`. Issue `#P1-M5-5`: hello-world walkthrough §9.3 CI-tested end-to-end on every commit. Issue `#P1-M5-6`: `entangle init` wizard incl. screen-reader pass on Orca + VoiceOver. | Hello-world walkthrough green in CI on macOS + Linux + WSL2. `entangle doctor` returns clean. `max_tier_allowed` lowering prompts an operator. |
| **M6** | Hardening + 1.0 release rehearsal | Issue `#P1-M6-1`: 2-of-3 Shamir release-key rehearsal per §12.1 (live key ceremony documented). Issue `#P1-M6-2`: Phase-1 acceptance criteria (§16) all green. Issue `#P1-M6-3`: documentation site `docs.entanglement.dev` + `entanglement-dev.github.io` published. Issue `#P1-M6-4`: `mirror.entanglement.dev` 5-year prepaid hosting contract signed (provenance receipt in `docs/governance/`). Issue `#P1-M6-5`: 1.0 RC published with cosign + Ed25519 sigs; security-disclosure SLA rehearsal. | All §16 acceptance tests pass on CI. RC artifacts verifiable by independent rebuild. Maintainer rotation review notes filed for months 1–6. *(Implementation note: the tag run builds every archive on two machines and stops when they differ; how to rebuild one is in `docs/release/publishing.md`. No release candidate exists yet.)* |

*Implementation note (schedule): the issues `#P1-M1-1` to `#P1-M6-5` and the labels `phase-1` and `month-1` to `month-6` do not exist in the repository's issue tracker. The numbers only name the deliverables in this table.*

**Slip policy (§12.2).** If at the end of any month the listed deliverables are not green:
- One-month slip is acceptable and recorded; the team pulls the next month's slack.

- Two-month slip means Phase 1 will not finish by month 6; the spec is **honestly updated** with revised estimates and the 1.0 ship date is publicly moved.

- The spec MUST NOT say "shipping in 4–6 months" in retrospective copy if the actual ship is at month 8. commits to that honesty. **Critical-path dependencies.** Wasmtime async maturity (M3), cargo-component stability (M4), and `cargo entangle` plumbing (M4) are the highest-risk items. Each has a documented fallback in `docs/risk/phase-1-fallbacks.md`: e.g. if Component-Model async is not stable enough, M3 falls back to a sync-only host with documented latency cost; the fallback is a tracked GitHub project, not an unknown unknown.

### 12.1 Bus-factor mitigations

A 3-person team is bus-factor-1 by default. commits to mitigations that survive any single departure. **All of the following are Phase-1 deliverables** (so they are in place from "1.0," not aspirational for "later"):

**Maintainer ROLES  — checkable, not aspirational.** commits to **roles, not just people**. A role is a named responsibility with ≥2 holders, an onboarding doc, and a monthly rotation review. Bus factor becomes a property the team can *check* (does every role still have ≥2 active holders?) rather than aspire to. | Role | Responsibility | Onboarding doc | Min holders |
|---|---|---|---|
| `core-runtime-lead` | `entangle-core`, `entangle-host`, lifecycle/broker bus, panic-fault isolation | `docs/maintainers/core-runtime-lead.md` | 2 |
| `mesh-lead` | `entangle-plugin-mesh-{local,iroh,tailscale}`, chitchat, biscuit transport-bridging, transport phasing | `docs/maintainers/mesh-lead.md` | 2 |
| `agent-lead` | `entangle-agent-host-*` adapters, MCP gateway, OS sandboxing of subprocess plugins, wrapper UX | `docs/maintainers/agent-lead.md` | 2 |
| `security-lead` | `entangle-signing`, biscuit-auth, threat model, signing-key ceremony, security-disclosure intake | `docs/maintainers/security-lead.md` | 2 |
| `release-lead` | `cargo-entangle`, reproducibility CI, mirror operations, deb/rpm/brew/winget release plumbing | `docs/maintainers/release-lead.md` | 2 |

The five onboarding docs are **stub files committed in Phase 1** (M1 deliverable); content fills in incrementally as team forms. Each stub contains: scope, on-call rotation, decision authority, escalation path, dependencies on other roles, expected weekly hours. **Maintainer roster (PR/CODEOWNERS-enforced).** Every L0/L1 crate (the trust footprint, plus `entangle-bin` and `cargo-entangle`) has **at least two named maintainers** in `crates/<crate>/MAINTAINERS.md`, drawn from the relevant role pool. A crate with only one maintainer cannot be merged into the L0/L1 layer. | Layer | Crate | Primary role | Lead | Co-maintainer | Reviewer-of-record |
|---|---|---|---|---|---|
| L1 | `entangle-core` | core-runtime-lead | A | B | C |
| L2 | `entangle-broker` | core-runtime-lead | B | A | C |
| L2 | `entangle-manifest` | release-lead | C | A | B |
| L2 | `entangle-signing` | security-lead | A | C | B |
| L2 | `entangle-oci`, `entangle-https-fetch` | release-lead | B | C | A |
| L2 | `entangle-host` | core-runtime-lead | A | B | C |
| L2 | `entangle-ipc` | core-runtime-lead | C | B | A |
| L2 | `entangle-bin`, `cargo-entangle` | release-lead | C | A | B |
| L3 | `entangle-plugin-mesh-*` | mesh-lead | (per crate) | (per crate) | (per crate) |
| L3 | `entangle-agent-host-*` | agent-lead | (per crate) | (per crate) | (per crate) |

(Letters are placeholders pending team formation; the actual roster is committed at start-of-Phase-0 in `MAINTAINERS.md` and enforced via GitHub `CODEOWNERS`.)

**Monthly maintainer rotation review (Phase-1 deliverable, M6 finalized).** First Monday of each month, the team holds a 30-minute meeting with three outputs: (1) confirm each role has ≥2 active holders; (2) confirm the maintainer roster is still current; (3) identify any crate where one maintainer has done >80% of recent commits, and rebalance via paired work or pair-review for the next month. A short note is written to `docs/governance/rotations.md`. **The spec asserts: a release MUST NOT ship if the most recent rotation note is >35 days old or shows a role with <2 active holders.** *Implementation note: `release.yml` and `publish-release.yml` stop for an old note and for a note that lists fewer than two holders of a role. The project has one maintainer, so no release can be made until every role has a second holder.*

*Implementation note.* `cargo xtask commit-share` computes output (3). `cargo xtask rotation-note-check` enforces both release conditions: the newest note must be at most 35 days old and must list two holders of every role. With one maintainer it fails. `cargo xtask maintainers-check` reports the crates without two maintainers in `MAINTAINERS.md`; no CI job runs it. `entangle-cli` stands for `cargo-entangle`. In the invariant below, a "merge" is a merge commit on the first-parent history of `HEAD`, authored by the holder, whose difference to the first parent changes a crate the role owns; `# role:` lines in `.github/CODEOWNERS` give crates to roles. Squash and rebase merges leave no merge commit and do not count.

**Bus-factor as checkable state.** The invariant is one line:

> **INV-BUS-1:** `∀ role ∈ {core-runtime, mesh, agent, security, release}. |active_holders(role)| ≥ 2`

Active = at least one merge into a primary-role-owned crate in the trailing 60 days. CI surface: `.github/workflows/bus-factor.yml` runs weekly, computes the count from git log + CODEOWNERS, opens a P0 issue if any role drops below 2. **Dual-control on signing keys.** The release-signing Ed25519 key and the cosign signing key are split via Shamir 2-of-3:
- Share 1 held by Lead A, encrypted on a YubiKey.

- Share 2 held by Lead B, encrypted on a YubiKey.

- Share 3 held offline in a safe by an org officer (sealed; opened only on signed request from any two leads). A release **requires two of the three shares** to mint a signature. No single person can ship a signed Entanglement release. The first 1.0 release rehearses this; the runbook lives in `docs/governance/key-ceremony.md`. **Upstream OCI registry kill-switch.** Entanglement's canonical plugin registry is `ghcr.io/entanglement-dev/entanglement-plugins/...` (provided by GitHub Container Registry, owned by the entanglement-dev org per §0). If the project is wound down, abandoned, or its GitHub org goes dark, the kill-switch ensures users are not stranded:

1. The `entangle` daemon hard-codes a fallback to `https://mirror.entanglement.dev/oci/...` (and the same content is also published to a project-controlled IPFS pin and a Hetzner mirror).

2. `mirror.entanglement.dev` is operated under the project's foundation funding (or, if no foundation: a 5-year prepaid hosting agreement initiated at 1.0). The mirror runs read-only and is updated nightly from `ghcr.io`.

3. **Tarball-path users (§3.6 path B) are immune** by definition — their plugins live wherever the publisher hosts them; no project infra is involved.

4. The kill-switch is documented in `docs/governance/upstream-shutdown.md` and in the security policy. The user-facing CLI command `entangle mirror set <url>` reconfigures the registry without daemon restart.

*Implementation note (deviation from items 1 and 2).* No project mirror is hosted, so **no fallback host is hard-coded**: `mirror.entanglement.dev` appears nowhere in the code. The kill-switch is the operator's own setting: `entangle mirror set <url>` / `get` / `unset` store one URL in `~/.entangle/mirror.toml`, read by the CLI on each pull (the daemon does not pull from registries, so nothing restarts). With a mirror set, OCI pulls and tag-listing fetches ask the mirror first and the origin registry second; with none, only the origin. A mirror's packages need the same publisher signature and its listings are verified against the mirror keyring. A listing older than the newest one already seen for a repository and signing key is refused (`ENTANGLE-E0820`; the record is `~/.entangle/mirror-listing-state.toml`, keyed on repository and key, not on the serving host); one dated more than 300 s ahead, one claiming a lifetime over 366 days, and a different listing with an already seen `generated_at` are invalid. A mirror is not merely able to fail to deliver: it could serve another validly signed package, so every install check (name/version binding, the repository's pinned publisher, the downgrade check, and, with mirror keys configured, resolution of a floating tag through a verified, not rolled back listing) runs per source, and a source that fails one is skipped for the origin. See `docs/operations.md` §13. **Mirror signing path.** A mirror that re-signed plugins would be a parallel trust root; that is unacceptable. nails down the mirror's role:

| Surface | Mirror's role | Verifier's role |
|---|---|---|
| Plugin `.tar.zst` artifact bytes | **Relays** verbatim. Mirror never re-signs the artifact. | Verifier validates the **publisher**'s Ed25519 signature (and optional cosign) regardless of which mirror served the bytes. The mirror's hostname is irrelevant to artifact trust. |
| Plugin `.sig` (publisher's detached Ed25519) | Relays verbatim. | Verifier validates against publisher pubkey on submitter's keyring. |
| Plugin cosign sig (Rekor entry) | Relays verbatim. | Verifier checks Rekor transparency-log presence; does not depend on which mirror served the artifact. |
| Directory listing (`/v2/_catalog`, `/v2/<plugin>/tags/list`) | **Mirror signs the listing** with the mirror's own Ed25519 key (`ed25519:entangle-mirror-2026`). | Verifier confirms the listing came from the canonical mirror (so a network attacker cannot inject "this plugin doesn't exist"). The listing signature is for *enumeration integrity*, not artifact trust. |

The invariant: **the mirror is a CDN, not a CA.** A compromised mirror can refuse-to-serve or serve stale-but-still-validly-signed bytes, but cannot forge a publisher signature. **Continuity guarantee.** If the primary registry vanishes, the mirror keeps publishing for **≥5 years** under the prepaid hosting agreement. The agreement receipt is committed to `docs/governance/mirror-receipt.md` (redacted PII). Renewal triggers at year 4; if no foundation has formed by then, the spec's continuity claim is honestly downgraded. **Implementation.** `entangle-signing::verify_mirror_listing` validates the listing signature; `entangle-signing::verify_artifact` is mirror-agnostic. The CI suite includes a `mirror-cdn-only.test` that asserts no path in the trust verifier consults the mirror's identity for artifact bytes. **Incident-response chain.** A security disclosure email (`security@entanglement.dev`) is monitored by all three leads with PGP keys published in `SECURITY.md`. Acknowledgment SLA: 72h. Coordinated disclosure window: 90 days default (negotiable case-by-case). The first disclosure rehearsal happens in Phase 1. These mitigations are not "the team is bigger than three." They are "the project survives any one of three people leaving without warning." That is the bus-factor question worth answering.

*Implementation note (listing check).* The listing check is `entangle_oci::verify_listing`; `entangle_signing::verify_artifact` takes no information about the mirror. The test is `crates/entangle-oci/tests/mirror_cdn_only.rs`.

*Implementation note (security reports).* The project has one maintainer, not three leads. `SECURITY.md` names the address; the repository has no record of a delivery test for it. No PGP key is published. `SECURITY.md` promises an answer within three business days, not 72 hours, and no disclosure rehearsal has taken place.

## 13. Open Questions / Known Weak Points

1. **WASI-GFX timing.** Phase 4 still depends on it. Fallback: custom `compute.gpu` host function (works, less portable).

2. **Component-Model async maturity.** Same risk as; Phase 1 budgeted with workaround time.

3. **Tailscale-mode upgrade path to embedded `tsnet`.** Phase 3 promises an optional `tsnet`-embedded build feature for headless containers. Adding a Go runtime to a Rust binary is a meaningful build-system surface. Acceptable risk; Phase-3 deliverable. (Replaces the  question about `entangle-mesh-https` rendezvous economics, which became moot when Tailscale replaced it.)
4. **Datalog biscuit footgun.** Mitigated by templates but expressiveness ceiling exists; will revisit at Phase 3.

5. **chitchat-on-iroh-gossip integration.** Real but unproven combo; Phase 2 prototype risk.

6. **Single-binary panic blast radius.** Documented and accepted (§2.1); revisit if real-world panic frequency is non-trivial.

7. **MCP gateway per-session sharding correctness.** Concept clean; implementation subtle when the agent reconnects.

8. **Biscuit revocation gossip race conditions.** Monotonic counters help but a partition + revocation + new biscuit could permit a brief window of valid tokens. Bounded by partition-detection latency; acceptable but documented. ---

## 14. Glossary

- **Capability** — a typed handle issued by the broker that authorizes a specific operation on a specific resource. The runtime enforcement primitive.

- **Tier (1–5)** — a first-class authoring concept declared in a plugin's manifest, indicating broad authority level. Tiers and capabilities both gate execution.

- **Core runtime** — the trusted Rust layer that owns process lifecycle, plugin hosting, and the broker bus. Renamed from the "kernel."
- **Plugin** — a Wasm component (default) or tier-5 native subprocess that imports capability worlds.

- **Manifest (`entangle.toml`)** — TOML file declaring a plugin's identity, tier, capabilities (with rationales), runtime kind, and signature.

- **Powerbox** — runtime UX for granting use-time scoped capabilities (e.g. directory pickers).

- **Biscuit** — Datalog-checked attenuable offline-verifiable token; used for cross-node capability delegation.

- **NodeId** — Ed25519-public-key-derived identifier for a Entanglement daemon; doubles as the mesh address.

- **Pairing** — the user-facing flow that establishes mutual TOFU between two devices via 6-digit code + fingerprint confirmation.

- **TOFU** — trust-on-first-use; both sides explicitly accept on first contact.

- **mesh-local / mesh-iroh / mesh-tailscale** — three first-class transport plugins implementing the `mesh.peer` capability. LAN-only Iroh, WAN Iroh with hole-punching/DERP, and Tailscale-overlay respectively. Mixable per node.

- **MagicDNS** — Tailscale's DNS-over-tailnet feature. `mesh.tailscale` mode does not publish SRV/TXT records; it probes the online peers listed by `tailscale status --json` (§6.1.1).

- **`tsnet`** — Tailscale's embedded Go library that lets a process join a tailnet without a separate `tailscaled`. Entanglement's Phase-3 optional build feature for headless containers.

- **Replication / quorum** — Byzantine-tolerance settings on a compute task (`replication: N, quorum: M`).

- **Reputation** — per-peer EWMA of correctness, separate from liveness.

- **Connectivity trust vs correctness trust vs code trust** — three orthogonal trust domains in the threat model.

- **MCP gateway** — per-session interception layer that routes agent tool calls through `before_tool`/`after_tool` hooks, even when the agent runs as an opaque subprocess.

- **Tier-5 / subprocess plugin** — native binary in a per-OS sandbox; reserved for runtimes that cannot run as Wasm components (Node-based agents, GPU drivers).

- **Hot-reload** — atomic plugin replacement; `migrate` hook for stateful plugins; drain-and-swap fallback.

- **Trust footprint** — total LOC of crates linked into `entangled`'s trusted layer (L1+L2 in §2.3); CI-budgeted.

- **`entangle pack` / `.entanglepack`** — signed self-contained tarball of plugin + dependency closure for offline install.

- **`IntegrityPolicy`** — taxonomy on a compute task: `Deterministic`, `SemanticEquivalent { metric, threshold }`, `TrustedExecutor { allowlist }`, `Attested { tee }`, `None`. Picked per task; submit-time validated.

- **StreamingTask** — bidirectional, chunked compute task with credit-based backpressure. Used by LLM inference (Workload A). Single executor only; no replication.

- **Configuration adapter** — per-agent-host module that snapshots, rewrites, and restores the user's MCP config so every tool call routes through the per-session Entanglement gateway endpoint (`http://127.0.0.1:<port>/mcp/<tool>`).

- **Transport bridge** — a node that relays traffic between two peers on disjoint transports. Off by default; requires dual-side biscuit delegation of `mesh.relay` and explicit `[mesh.bridge] enabled = true`.

- **`max_tier_allowed`** — `[security]` config field (1..=5, default 5) that caps the highest tier loadable on a daemon. 3 forbids native plugins; 1 forbids everything but pure compute. ---

## 16. Acceptance criteria (Phase-1 deliverables, written as testable contracts)

*There is no section 15. The tests and the other documents cite this section as §16.*

This section converts the spec into a contract. Every Phase-1 deliverable below has 2–6 GIVEN/WHEN/THEN propositions, each written so it can be expressed as a `cargo test` (or `bats` for shell-driven flows). Critics can verify the contracts exist even if implementations don't. CI label: `phase-1-acceptance`. *Implementation note: it is a job of `.github/workflows/ci.yml` that passes only when every other job of that workflow passed.*

### 16.1 Manifest + tier checks (M2 / M3)

```
ATC-MAN-1
  GIVEN  a entangle.toml with `tier = 1` and a capability whose `min_tier = 3`
  WHEN   entangle-manifest::validate(manifest) is invoked
  THEN   it returns Err(Error::TierUnderDeclared { cap, min_tier: 3, declared: 1 })
         (implemented as ValidationError::TierBelowCapability { declared, implied, capability })
  TEST   crates/entangle-manifest/tests/atc_spec.rs::atc_man_1_tier_under_declared_rejected
         (with host.docker-socket, whose min_tier is 5)

ATC-MAN-2
  GIVEN  a entangle.toml with `tier = 5` but only tier-1 capabilities declared
  WHEN   entangle-manifest::validate(manifest) is invoked
  THEN   it returns Ok(_) — over-declaration is allowed; tier acts as a ceiling
  TEST   crates/entangle-manifest/tests/atc_spec.rs::atc_man_2_tier_over_declared_ok
         (with compute.cpu, whose min_tier is 2)

ATC-MAN-3
  GIVEN  a entangle.toml with `runtime.kind = "wasm-component"` and a binary that is actually ELF
  WHEN   entangle-host instantiates the plugin
  THEN   instantiation fails with Err(Error::RuntimeKindMismatch { declared, observed })
  TEST   crates/entangle-host/tests/runtime_kind.rs::atc_man_3_lie_at_instantiation_rejected

ATC-MAN-4 (§9.4.1)
  GIVEN  a entangle.toml with `tier = 3` AND a config with `[security] max_tier_allowed = 2`
  WHEN   entangle install <manifest> is invoked
  THEN   it returns Err(Error::TierExceeded { plugin_tier: 3, ceiling: 2 })
         (implemented as PolicyError::TierAboveCeiling { plugin, ceiling }, ENTANGLE-E0043)
  AND    no plugin state is mutated
  TEST   crates/entangle-bin/tests/install_max_tier.rs::atc_man_4_install_rejects_above_ceiling
```

### 16.2 Reproducible packaging (M4)

```
ATC-PKG-1
  GIVEN  examples/hello-world with its pinned Cargo.lock and the pinned toolchain
  WHEN   `entangle plugins build` runs twice, from two different project and target directories
  THEN   sha256 of both <name>-<version>.tar.zst outputs are identical
  TEST   crates/entangle-cli/tests/reproducible.rs::atc_pkg_1_two_builds_are_byte_identical
         and ::atc_pkg_1_two_checkouts_at_different_paths_give_the_same_package
         (CI: .github/workflows/reproducibility.yml::serial_double_build)

ATC-PKG-2
  GIVEN  the hello-world fixture
  WHEN   `entangle plugins build` runs on macOS-14 AND Ubuntu-22.04 AND Ubuntu-24.04 with the pinned toolchain
  THEN   sha256 is identical across all three hosts
  TEST   .github/workflows/reproducibility.yml::cross_host_matrix + ::compare (the comparison itself runs only in CI);
         structure pinned by crates/entangle-cli/tests/reproducible.rs::atc_pkg_2_workflow_builds_on_three_hosts_and_compares_digests
  NOTE   the workflow runs on macOS 15: GitHub retired the macOS 14 runner image on 2 November 2026

ATC-PKG-3
  GIVEN  a workspace missing Cargo.lock
  WHEN   `entangle plugins build` is invoked
  THEN   it returns exit code != 0 with message containing "Cargo.lock missing" (ENTANGLE-E0830), fetching and writing nothing
  TEST   crates/entangle-cli/tests/reproducible.rs::atc_pkg_3_no_lockfile_rejected

ATC-PKG-4
  GIVEN  a package .tar.zst whose provenance.json records source digest, git commit (when available), toolchain and build flags
  WHEN   `entangle plugins verify --rebuild <package> --source <dir>` runs
  THEN   exit code == 0 AND output contains "PASS"; a mismatch prints "FAIL: <first difference>" and exits non-zero
  TEST   crates/entangle-cli/tests/reproducible.rs::atc_pkg_4_rebuild_verify_pass_and_fail
```

### 16.3 Bridge cap-arithmetic (scaffolded M4, used in Phase 2; A-N2-)

```
ATC-BRG-1 (v5: 5 attenuations including total_bytes_cap)
  GIVEN  a bridge biscuit with all 5 attenuation facts (dest_pin, rate_limit, total_bytes_cap, ttl_le_3600s, bridge_marker)
  WHEN   entangle_biscuits::bridge::verify_bridge_cap(biscuit, root_pubkey, &BridgeVerifyContext) runs
  THEN   it returns Ok(BridgeFacts {... })
  TEST   crates/entangle-biscuits/tests/bridge.rs::atc_brg_1_full_attenuation_accepted

ATC-BRG-2
  GIVEN  a bridge biscuit missing the rate_limit fact
  WHEN   entangle_biscuits::bridge::verify_bridge_cap(biscuit, root_pubkey, &BridgeVerifyContext) runs
  THEN   it returns Err(BridgeError::AttenuationMissing("rate_limit_bps")) (ENTANGLE-E0420)
  TEST   crates/entangle-biscuits/tests/bridge.rs::atc_brg_2_missing_rate_limit_rejected

ATC-BRG-3
  GIVEN  a bridge biscuit pinned to NodeId X but verified by NodeId Y (Y ≠ X)
  WHEN   entangle_biscuits::bridge::verify_bridge_cap(biscuit, root_pubkey, &BridgeVerifyContext{expected_destination: Y}) runs
  THEN   it returns Err(BridgeError::DestPinMismatch) (ENTANGLE-E0424)
  TEST   crates/entangle-biscuits/tests/bridge.rs::atc_brg_3_dest_pin_mismatch_rejected

ATC-BRG-4
  GIVEN  a bridge biscuit whose expiry (expires fact) is in the past
  WHEN   entangle_biscuits::bridge::verify_bridge_cap(biscuit, root_pubkey, &BridgeVerifyContext{now_unix_secs >= expires}) runs
  THEN   it returns Err(BridgeError::Biscuit(BiscuitError::Verify(..))) (ENTANGLE-E0412, raised by the shared verifier before the bridge checks)
  TEST   crates/entangle-biscuits/tests/bridge.rs::atc_brg_4_expired_ttl_rejected

ATC-BRG-5 (: total_bytes_cap; A-N1- tightening)
  GIVEN  a bridge biscuit missing the total_bytes_cap fact
  WHEN   entangle_biscuits::bridge::verify_bridge_cap(biscuit, root_pubkey, &BridgeVerifyContext) runs
  THEN   it returns Err(BridgeError::AttenuationMissing("total_bytes_cap")) (ENTANGLE-E0420)
  TEST   crates/entangle-biscuits/tests/bridge.rs::atc_brg_5_missing_total_bytes_cap_rejected

ATC-BRG-6 (: cumulative byte enforcement)
  GIVEN  a valid bridge biscuit with total_bytes_cap = 1024, verified into BridgeFacts and wrapped in BridgeBudget::from_facts
  WHEN   the bridge has already relayed 1024 bytes under this cap (budget.try_consume(1024) == Ok)
         AND attempts to relay one more byte (budget.try_consume(1))
  THEN   it returns Err(BridgeError::BridgeBudgetExhausted { cap: 1024, used: 1024, requested: 1 }) (ENTANGLE-E0425)
  TEST   crates/entangle-biscuits/tests/bridge.rs::atc_brg_6_cumulative_byte_cap_enforced
```

### 16.4 IntegrityPolicy (M3 plumbing; A-N1-, A-N5-)

```
ATC-INT-1 (verifier-locality)
  GIVEN  a SemanticEquivalent task with metric_cid = X and 3 worker peers
  WHEN   the task executes end-to-end
  THEN   no worker instantiates a wasm component matching X (verified via wasmtime trace)
  AND    the submitter instantiates X exactly once per pair-comparison
  TEST   crates/entangle-scheduler/tests/integrity_atc.rs::atc_int_1_metric_runs_only_on_the_submitter_once_per_pair

ATC-INT-2 (custom-metric submitter-keyring)
  GIVEN  a custom metric plugin signed by a key NOT on the submitter's keyring
  WHEN   submitter sends WorkUnit { integrity: SemanticEquivalent { metric: <unsigned>,... } }
  THEN   entangle-plugin-scheduler::submit returns Err(MetricNotInKeyring)
         (implemented in entangle_scheduler::Dispatcher::dispatch_one_shot, ENTANGLE-E0307)
  TEST   crates/entangle-scheduler/tests/integrity_atc.rs::atc_int_2_metric_signed_outside_the_submitter_keyring_is_refused

ATC-INT-3 (policy immutability INV-INT-1)
  GIVEN  a dispatched task with policy_hash H
  WHEN   submitter attempts to send a control frame mutating the policy mid-flight
  THEN   workers reject the frame with Err(PolicyMutation)
  AND    each replica's observed_policy_hash == H at result-return time
  TEST   crates/entangle-scheduler/tests/integrity_atc.rs::atc_int_3_policy_mutation_mid_flight_is_rejected

ATC-INT-4 (streaming + Deterministic rejected at submit-time)
  GIVEN  a StreamingTask with Integrity::Deterministic {... }
  WHEN   submitter calls scheduler::submit
  THEN   the call returns Err(InvalidIntegrityForStreaming) with a hint to use TrustedExecutor
         (implemented in entangle_scheduler::stream::validate_submit, ENTANGLE-E0350)
  TEST   crates/entangle-scheduler/tests/stream_atc.rs::atc_int_4_streaming_deterministic_rejected_at_submit

ATC-INT-5 (output-size DoS short-circuit, INV-INT-2; A-N1-)
  GIVEN  a OneShotTask with max_output_bytes = 1024 AND Integrity::SemanticEquivalent { metric: M,... }
  WHEN   a worker returns a ResultEnvelope with actual_bytes = 2048
  THEN   the submitter rejects the result with Err(OutputSizeExceeded)
  AND    no Wasm component matching M is instantiated on the submitter
         (verified via wasmtime trace / instantiate-counter assertion)
  AND    OutputSizeExceededWarning { peer_id, declared: 1024, actual: 2048 }
         is emitted to telemetry
  AND    reputation::get(peer_id) is strictly less than the pre-task value
  TEST   crates/entangle-scheduler/tests/integrity_atc.rs::atc_int_5_oversized_output_short_circuits_before_the_metric

ATC-INT-6 (streaming total-byte cap, both ends; A-N1-)
  GIVEN  a StreamingTask with channel.max_total_bytes = 1024
  WHEN   the executor's chunks would carry the stream past 1024 cumulative bytes
  THEN   the executor does not send the chunk that crosses the cap and closes the
         stream with Reason::TotalBytesExceeded
  AND    against an executor that does not self-close, the submitter tears the
         stream down with Err(StreamBytesExceeded) — refusing the oversized chunk
         from its frame header, before allocating it — and lowers the executor's
         reputation
  TEST   crates/entangle-scheduler/tests/stream_atc.rs::atc_int_6_executor_closes_at_max_total_bytes
         crates/entangle-scheduler/tests/stream_atc.rs::atc_int_6_submitter_tears_down_an_executor_that_does_not_self_close
```

### 16.5 StreamingTask credit + heartbeat + signing (A-N3-, B-streaming)

```
ATC-STR-1 (credit-exhaustion stall)
  GIVEN  a StreamingTask with task_timeout = 5s and a submitter that issues no Credit frames after the initial window
  WHEN   the worker exhausts credits
  THEN   within 5s ± 0.5s the worker emits a StalledEvent and transitions to state=Stalled
  TEST   crates/entangle-scheduler/tests/stream_atc.rs::atc_str_1_credit_exhaustion_stalls_at_timeout (simulated time)
  NOTE   the field is channel.credit_exhaustion_timeout_ms; its default is 30 minutes

ATC-STR-2 (heartbeat ping)
  GIVEN  an active StreamingTask
  WHEN   the network drops Pong frames for 3 consecutive 5s windows
  THEN   the channel auto-closes with Reason::PeerLost within 15s ± 2s
  TEST   crates/entangle-scheduler/tests/stream_atc.rs::atc_str_2_three_missed_pings_close_channel (simulated time)

ATC-STR-3 (chunk signing)
  GIVEN  an executor with NodeId N issuing chunks
  WHEN   submitter receives chunks
  THEN   each chunk's signature verifies against N's pubkey
  AND    a forged chunk (signed by NodeId N' ≠ N) is rejected with Err(BadChunkSignature)
  TEST   crates/entangle-scheduler/tests/stream_atc.rs::atc_str_3_forged_chunk_rejected
```

### 16.6 Wrapper UX (A-N4-) — M5

```
ATC-WRP-1
  GIVEN  the user opted in to wrappers (`entangle wrapper enable`, or the install-time prompt)
  WHEN   the user runs `claude` (the adapter's `binary()`; `claude-code` is its `entangle agent run` name) in a fresh shell with ENTANGLE_SESSION_ID unset
  THEN   stderr contains the string "claude launched outside Entanglement session"
  AND    exit code matches `command claude --version` (warning is non-blocking)
  TEST   crates/entangle-cli/tests/wrapper.rs::atc_wrp_1_warns_outside_session

ATC-WRP-2
  GIVEN  `entangle wrapper disable` has run
  WHEN   the user runs `claude`
  THEN   stderr does NOT contain the wrapper warning
  TEST   crates/entangle-cli/tests/wrapper.rs::atc_wrp_2_disable_silences

ATC-WRP-3
  GIVEN  the user's shell resolves /usr/local/bin/claude (the adapter's `binary()`) instead of the shell function
  WHEN   `entangle doctor` runs
  THEN   stdout contains "shadowed" AND exit code == 1
  TEST   crates/entangle-cli/tests/wrapper.rs::atc_wrp_3_detects_shadowed_wrapper
```

### 16.7 max_tier_allowed lowering (B-max_tier-) — M5

```
ATC-MAX-1 (interactive prompt)
  GIVEN  a daemon with max_tier_allowed = 5 AND tier-5 plugin "agent-host" loaded
  WHEN   user lowers to max_tier_allowed = 3 via interactive `entangle config reload`
  THEN   stdout contains "agent-host" in the affected list
  AND    default action is unload-and-disable; cancel reverts the edit
  TEST   crates/entangle-cli/tests/max_tier.rs::atc_max_1_interactive_lowering_prompts

ATC-MAX-2 (force-unload non-silent)
  GIVEN  same precondition as ATC-MAX-1
  WHEN   `entangle security set-max-tier 3 --force-unload` runs
  THEN   stderr contains the affected-plugin list AND audit log has ENTANGLE-W0214 entry per plugin
  TEST   crates/entangle-cli/tests/max_tier.rs::atc_max_2_force_unload_is_loud

ATC-MAX-3 (cancel revert)
  GIVEN  same precondition as ATC-MAX-1
  WHEN   user chooses "cancel" at the prompt
  THEN   max_tier_allowed remains 5 in config.toml
  AND    audit log has ENTANGLE-I0216 entry
  TEST   crates/entangle-cli/tests/max_tier.rs::atc_max_3_cancel_reverts_edit
```

### 16.8 Mirror-as-CDN (B-mirror-signing-) — M4

```
ATC-MIR-1
  GIVEN  a plugin.tar.zst served by mirror.entanglement.dev
  WHEN   entangle install verifies it
  THEN   the verifier code path NEVER consults the mirror's identity for artifact bytes
  TEST   crates/entangle-oci/tests/mirror_cdn_only.rs::atc_mir_1_no_mirror_in_artifact_trust

ATC-MIR-2
  GIVEN  a directory listing served by mirror with a valid mirror-listing signature
  WHEN   entangle-oci::list_tags() is called
  THEN   it returns the listing AND records the listing-signature verification result
  TEST   crates/entangle-oci/tests/listing.rs::atc_mir_2_mirror_listing_verified
```

### 16.9 Reproducible 1.0 release (M6)

```
ATC-REL-1 (cosign + Ed25519)
  GIVEN  a 1.0 RC release artifact
  WHEN   verifier runs `entangle release verify <artifact>`
  THEN   both Ed25519 (release key, a trust class distinct from plugin publishers) AND cosign (Rekor) signatures pass
  TEST   crates/entangle-cli/tests/release.rs::atc_rel_1_dual_sig_pass (Ed25519 for real, cosign faked; real cosign runs in
         .github/workflows/release.yml, job sigstore-attest)
  NOTE   the tag run only creates a draft. .github/workflows/publish-release.yml publishes it after `entangle release
         verify` passed for every archive, so a release without the Ed25519 signature is not published
         (crates/entangle-cli/tests/workflows.rs::publishing_waits_for_every_check, scripts/release/tests)

ATC-REL-2 (Shamir 2-of-3)
  GIVEN  the release-key ceremony rehearsal recorded in docs/governance/key-ceremony.md
  WHEN   any 1 share is unavailable AND 2 shares are present
  THEN   the release key can be reconstructed (`entangle release key combine`)
  AND    with only 1 share, reconstruction is impossible
  TEST   crates/entangle-cli/tests/release.rs::atc_rel_2_two_of_three,
         crates/entangle-signing/tests/shamir.rs::atc_rel_2_single_share_is_equally_consistent_with_every_secret
```

### 16.10 Bus-factor invariant (B-bus-factor-) — M1 + every release

```
ATC-BUS-1 (INV-BUS-1)
  GIVEN  the git log + CODEOWNERS at HEAD
  WHEN   .github/workflows/bus-factor.yml runs `cargo xtask bus-factor` (weekly; release.yml runs it too, but only warns)
  THEN   for every role in {core-runtime, mesh, agent, security, release},
         |active_holders(role)| ≥ 2 (active = ≥1 merge in trailing 60d)
  AND    if any role drops below 2, a P0 GitHub issue is opened
  TEST   tools/xtask/tests/governance.rs::atc_bus_1_fails_when_a_holder_has_no_merge_in_sixty_days
         (workflow: .github/workflows/bus-factor.yml::invariant_check)

ATC-BUS-2 (rotation note freshness)
  GIVEN  docs/governance/rotations.md
  WHEN   a release is published
  THEN   the most recent rotation note is dated within the trailing 35 days
  AND    it lists two holders of every role
  AND    release fails if not (`cargo xtask rotation-note-check`)
  TEST   tools/xtask/tests/governance.rs::atc_bus_2_stale_note_fails_one_day_past_the_limit
         (workflow: .github/workflows/release.yml::rotation_note_fresh)
```

### Acceptance summary

| Bucket | Count | Spec section |
|---|---|---|
| Manifest + tier checks | 4 | §4.4 / §9.4.1 |
| Reproducible packaging | 4 | §9.3 |
| Bridge cap-arithmetic | 6 | §6.4 |
| IntegrityPolicy (incl. INV-INT-2 output-size guard) | 6 | §7.5 / §7.1 |
| Streaming + heartbeat + signing | 3 | §7.1 |
| Wrapper UX | 3 | §8.3 |
| max_tier_allowed lowering | 3 | §9.4.1 |
| Mirror-as-CDN | 2 | §12.1 |
| Reproducible release | 2 | §12 / §12.1 |
| Bus-factor | 2 | §12.1 |
| **Total** | **35** | — |

*Implementation note: `crates/entangle-atc-matrix` shows that each ID has a test. The CI job `acceptance-matrix` shows the results: `cargo xtask acceptance` reads the output of `cargo test` on the four platforms of the `test` job, writes a table of ID and platform to the summary of the run, and fails when an ID did not pass where it is tested. `docs/acceptance.toml` lists the IDs that are tested on one operating system only (ATC-MAX-1 to ATC-MAX-3: Linux), so for those the statement above holds for that system alone. The three-host build of ATC-PKG-2 (`reproducibility.yml`) and the real cosign check of ATC-REL-1 (`release.yml`) are not part of the table.*

Each acceptance test is a falsifiable proposition. The spec asserts: **Phase 1 is "done" iff all 35 propositions pass on CI.** No proposition relaxes; if a proposition cannot be implemented as written, the spec is wrong and the next revision documents the change.

## Appendix A. Decision summary

These are the decisions of the design. Where the code differs, an implementation note in the section of the subject usually says so, but the notes do not cover every difference. For example, D6 is not implemented: there is no chitchat and no gossip between nodes.

| # | Decision | Reason |
|---|---|---|
| D1 | Wasm Component Model is the default plugin runtime | Capability-by-construction + multi-language + ABI stability |
| D2 | Capabilities AND tiers are both first-class | Honors the brief: the tier is a ceiling, capabilities are gates |
| D3 | Three first-class transports: `mesh.local`, `mesh.iroh`, `mesh.tailscale` (mixable per node) | UDP-hostile networks demand a second transport; Tailscale is a better answer than reinventing TURN or an HTTPS tunnel |
| D4 | Plugins distributed via OCI **or** signed HTTPS tarball | Hobbyist-friendly; same Ed25519 trust root |
| D5 | biscuit-auth with curated templates + revocation gossip | Attenuable + offline-verifiable + recoverable from compromise |
| D6 | chitchat over iroh-gossip (not plain SWIM) | Wi-Fi roam tolerance |
| D7 | Tier-5 subprocess for Node-based agents | The only honest path; OS sandbox + MCP gateway interception |
| D8 | Per-session MCP gateway sharding | No single-point-of-failure across sessions |
| D9 | Powerbox + headless-mode pending-prompts | Daemon-first deployments need an asynchronous consent path |
| D10 | Single-binary daemon with broker fault isolation via supervisor restart | Operational simplicity > microkernel-grade fault domains for this product class |
| D11 | macOS, Linux first-class; Windows = WSL2 in MVP, native in Phase 5 | Honest about sandbox primitive parity |
| D12 | Renamed Centrifuge → Entanglement | SEO collision unwinnable; conceptual fit (stratified tiers over capabilities) |
| D13 | 1.0 = end of Phase 1 (4–6 months); mesh/scheduler/agent are 1.x | Realistic for a 3-person team |
| D14 | Trust-footprint LOC budget enforced in CI | Prevents core re-bloat |
| D15 | Three reference workloads pin scheduler design | Stops engineering for its own sake |
| D16 | Spec ships with §16 acceptance criteria (35 GIVEN/WHEN/THEN propositions) | Converts spec into a contract; "done" is checkable |
| D17 | Bus-factor enforced as `INV-BUS-1` invariant on CI (≥2 active holders per of 5 roles) | Bus-factor is a checkable state, not aspiration |
| D18 | Phase-1 has a falsifiable monthly schedule (M1–M6) with named GitHub issues per gate | Spec slip is detectable and honestly reported |
| D19 | Verifier-locality for SemanticEquivalent integrity metric | Closes the rubber-stamp attack on plugin TCB |
| D20 | Defense-in-depth release signatures: Ed25519 (Shamir 2-of-3) + cosign/Rekor | Either trust path alone is insufficient under key compromise |
| D21 | Declared, dual-enforced byte ceilings on every task variant + bridge cap (`max_input_bytes`, `max_output_bytes`, `max_total_bytes`, `relay_total_bytes_max`) | Verifier-locality (D19) creates an output-size DoS surface; closes it with INV-INT-2 (metric never instantiates on oversize) and parallel limits everywhere a byte stream crosses a trust boundary |
