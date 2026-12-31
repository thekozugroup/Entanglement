# Changelog

All notable changes to Entanglement are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

Covers the work since commit `43cdef5`, up to commit `a90809e4` (1056 non-merge commits). No release has been published.

### Changes that need action

These matter if you ran an earlier build of this repository.

Mesh
- The scheduler wire version is 4 and the wire version of streams is 2. Update all nodes of a mesh together: nodes with different versions refuse each other's tasks (`ENTANGLE-E0330`) and streams (`E0360`).
- Remote work needs a capability token. Run `entangle pair` again with each peer that holds none (`ENTANGLE-E0450`). While you migrate, `[trust] require_capability_tokens = false` accepts requests without a token.
- `entangle pair` over the network uses protocol version 2. Both devices need the same version (`ENTANGLE-E0707`); earlier pairings stay valid. Without a terminal the command needs `--yes`.
- Only peers with trust level `trusted` submit and run work. A `peers.toml` that cannot be used denies every peer (`ENTANGLE-E0107`), and the daemon does not start with it. With a `revoked-tokens.toml` that cannot be used the daemon starts, but accepts no capability token (`ENTANGLE-E0463`).
- `[mesh] transports = ["local"]` now carries work. While at least one peer is trusted, the node listens on a UDP port (`[scheduler] bind`; by default a random port on all IPv4 interfaces). No relay is used, and the router is not asked for a port.
- The order of `[mesh] transports` is now the order of preference. Check lists that are not in the order local, tailscale, iroh. `preferred` and `[mesh.overrides]` still come first.
- `mesh.tailscale` needs Tailscale 1.62.0 or later (`ENTANGLE-E0891`; `E0893` if no version can be read).
- With `"iroh"` in `[mesh] transports` the daemon also listens on IPv6, and asks the router (UPnP, PCP, NAT-PMP) to forward a public UDP port to its endpoint. Turn these off with `[scheduler] bind = "0.0.0.0:0"` and `port_mapping = false`.

Daemon and configuration
- An older build refuses a `config.toml` with sections or keys it does not know, such as `[node]`, `[logs]`, `[trust]`, `[agent]`, `[compute]`, `[native]`, `[runtime.inference]`, `[telemetry.trace_store]`, or `task_slots` and `cost` in `[scheduler]`. Remove them before you go back.
- Update `entangle` and `entangled` together. Every RPC connection presents the token from `<socket>.token`, raw socket clients included. `security set-max-tier` and `config reload` do not change the tier ceiling of an older daemon (`ENTANGLE-E0877`).
- A state file that is a symbolic link to a missing file counts as a file that cannot be read, not as an absent one. With such a `config.toml` the daemon does not start; such a trust file denies what it governs. `entangle init`, `install` and `quickstart` stop before they write anything if one of the files they set up is such a link. A `config.toml` must be a regular file of at most 4 MiB.
- The daemon removes the access of the group and of others from its state directory when it starts, and logs that. If another user needs to read that directory, change this before you update.
- The daemon checks the whole `config.toml` when it starts, and does not start with an invalid one. Run `entangle config validate` before you restart the daemon. That command also fails in two cases in which the daemon starts: a limit in `[agent]` that is out of range, and a `max_tier_allowed` below the tier of a loaded plugin.
- The home directory is `HOME`, or without it the one in the password database. A `HOME` that is not an absolute path is an error, and the socket is no longer looked for in the runtime directory.
- `entangle keyring` and `entangle trust` commands do not change a keyring or a set of revoked keys that belongs to another user, also not as root (`ENTANGLE-E0439`, `E0952`), because its owner could not read the new file. The same holds for `peers.toml` and `revoked-tokens.toml` (`E0290`) and for `config.toml` (`E0754`). For a system service, run the command as the user of the service. `entangle init`, `install` and `quickstart` refuse the state directory of another user before they ask or write anything.

Commands and scripts
- `entangle plugins invoke` prints the output itself, without the `output: ` prefix.
- `ENTANGLE_ALLOW_LOCAL` turns the local fallback on only for `1`, `true`, `yes` or `on`.
- `entangle agent run` refuses a `config.toml` with a section or key it does not know. `--config <file>` fails if the file does not exist, for every agent. A named pipe, a device or another special file is refused in a directory that agents can write, also in `/tmp` (`ENTANGLE-E0684`); `--config <(command)` and `/dev/stdin` work as before.
- A build from before publisher-key revocation ignores `~/.entangle/revoked-publishers.toml`. Before you go back to one, remove the revoked keys from `keyring.toml` (`entangle keyring remove`), `release-keyring.toml` and `mirror-keys.toml`.
- Installing or loading an older version of a plugin needs `--allow-downgrade`. A hot reload that adds capabilities or raises the tier needs consent (`--accept-new-capabilities`).

Agents
- On Linux, `entangle agent run` starts the agent in an OS sandbox by default. Grant further paths with `--sandbox-read` and `--sandbox-write`, or turn the sandbox off with `--no-sandbox`.
- On Linux with network namespaces a session reaches only the gateway, the API hosts of its agent and the hosts that you allow with `--allow-host` or `[agent] allow_hosts`, and it connects to no Unix socket that has a path. So `git` over ssh, UDP and services on this machine do not work in a session unless you give `--net open`, `--allow-unix-sockets` or both. Without network namespaces less is enforced, and the session starts with a warning.
- `--require-sandbox` now also needs a network namespace, unless you give `--net open`. Ubuntu 23.10 and later need an AppArmor profile for that.
- A sandboxed session is refused if its project directory exposes the home directory, credential locations or Entanglement's state (`ENTANGLE-E0683`).
- MCP servers of project files need consent (`--trust-project-servers` or the prompt). Your own servers are recorded at the first session of an agent and config file without a question; later additions and changes need consent (`--trust-new-servers` or the prompt). So does a server that your settings turned off or limited to some tools, once they no longer do. Consent belongs to the path of the configuration file: a file that has become a symbolic link needs it again, and so does a server of yours that gets its headers from a command.

Plugin authors
- `entangle plugins build` needs a committed `Cargo.lock` (`ENTANGLE-E0830`). Earlier scaffolds listed `Cargo.lock` in the generated `.gitignore`: remove that line and commit the file.
- `entangle plugins build` needs an exact toolchain pin in `rust-toolchain.toml` that is the compiler in use, exact WIT versions, and no `RUSTC` override or compiler wrapper (`ENTANGLE-E0942`, `E0943`). Cargo settings from outside the plugin are cleared or refused (`E0970`).
- Provenance schema 2: the same source can give a different component, archive and digest than before. Packages with schema 1 are still rebuilt by the earlier rules; an older `entangle` cannot rebuild-check new packages.
- `net.lan` no longer reaches 169.254.0.0/16, the address ranges in which cloud providers serve instance metadata, and the IPv6 range of Tailscale. `net.wan` reaches IPv6 addresses only in 2000::/3, without its special-purpose ranges, and a manifest names at most 512 hosts there.
- On Linux a native plugin with `net.lan` or `net.wan` reaches only the destinations that it was granted, over TCP through the proxy that `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` name. It has no UDP and no DNS of its own. A host that cannot enforce this refuses the plugin (`ENTANGLE-E0672`) unless `[security] allow_unsandboxed_native = true`.
- A component whose core modules use shared memory, atomic instructions or `externref` is refused when it is loaded (`ENTANGLE-E0500`).
- The Rust API changed: `entangle_biscuits::mint` and `templates::root_keypair` use `biscuit_auth::PrivateKey` instead of `KeyPair`, and `shamir::split_with_rng` is removed. `Keyring::load` and `MirrorKeyring::load` take the revoked keys as second argument, `KeyringSource::file` takes the path of `revoked-publishers.toml` as second argument, and `KernelConfig` has the field `revocation_grace`.

### Added

Transports and scheduling
- `mesh.tailscale` transport: authenticated key exchange (X25519, Ed25519), ChaCha20-Poly1305 frames, tailnet-only source filter, connection caps, liveness polling; `acl-mode` `entangle-on-top` or `trust-tailnet` (alias `tailscale-only`). It serves one-shot tasks and streams. It is off by default and runs only with both `[mesh.tailscale] enabled = true` and `"tailscale"` in `[mesh] transports`; `entangle config set mesh.tailscale.enabled true` sets both.
- A transport is chosen per peer, in the order of `[mesh] transports`, with `[mesh] preferred` and `[mesh.overrides]`. The next one is tried only if a connection fails. Metrics and diag name the transport.
- Peer addresses may name a host, and may name a relay (`?relay=<url>`); `[scheduler] relay_urls` selects other relays than the public ones. Relays and `relay_urls` have an effect only with `"iroh"` in `[mesh] transports`. Two devices that both use relays learn each other's relay address when they pair over the network; after `entangle pair --manual`, and for a peer found over mDNS, copy the address with `?relay=` by hand. A peer is dialled over every address and relay that is known; `[scheduler] bind` takes one IPv4 and one IPv6 address.
- Placement by measured values: every node asks its workers about every 20 s for their cores, memory, GPU, NPU, load, cost and loaded plugins. A one-shot task goes to a node that has the plugin and what the task asks for, a free node before a busy one, and this node is a candidate for its own tasks. `[scheduler] task_slots` and `cost` set what a node tells the others. Until the first report a peer counts with the hardware of its mDNS advert, or else as one core with no memory, GPU or NPU. If no node can run a task, `ENTANGLE-E0404` names what each one lacks.
- A task or stream can ask for a GPU backend, an NPU and custom resources (`--gpu-backend`, `--npu`, `--resource`; a node declares its own in `[compute.resources]`) and for one build of a plugin (`--component <digest>`). The capability token is bound to both, and the worker checks them before it runs anything (`ENTANGLE-E0214`, `E0216`). `--prefer <peer id>` puts nodes first for `compute dispatch`.
- `entangle diag mesh [--probe]` and `entangle mesh routes`: for each peer whether it is reachable, and which paths are only configured or did not answer. `mesh routes` also shows when a peer last answered (kept in `last-seen.toml`).

Integrity
- `SemanticEquivalent` with signed metric components (`entangle:integrity/metric`), run on the verifier, with an output size limit before the metric loads.
- Policy hash envelope and `PolicyMutation` rejection; majority hash quorum for `Deterministic` across distinct workers.
- Reputation of each peer for each policy, kept in `~/.entangle/reputation.toml` over a restart. A peer whose score falls below 0.80 gets no task of that policy for 24 h.
- Replay spot-checks of accepted results (`[scheduler] spot_check_probability`, default 0.01; `spot_check_max_concurrent`; `ENTANGLE-E0319`). They cover only `deterministic` and `semantic-equivalent` tasks, run after the result was returned, and do not change it.
- Metric plugins `metric-bleu-4`, `metric-numerical-l2-relative`, `metric-embedding-cosine`, `metric-image-ssim` (PNG, JPEG) and `metric-logprob-kl`.
- Submit-time determinism check: a `deterministic` task is refused if the manifest declares side effects (`ENTANGLE-E0470`) or the component imports a clock, random numbers or sockets (`E0220`). `--assume-deterministic` overrides the check of the imports for one task.
- Every result records the digest of the component that produced it (`Component:`), as the executor reports it.
- `[compute.peers] trusted` lists the nodes for `trusted-executor` tasks that name none. With `[compute] refuse_metrics` a node refuses tasks that are compared with certain metrics (`ENTANGLE-E0217`).

Scheduler failure handling
- Retries of one-shot tasks after a worker is lost, with a cancel to the lost attempt. No retry after a timeout, refusal, mismatch or plugin error.
- Speculative backup copies (`[scheduler] speculation*`, off by default).
- In the `entangle-scheduler` library only: streaming retry from the input, a choice of stall reaction, stall blame, moving on from an executor that is busy or lacks the plugin, an idle timeout (`ENTANGLE-E0373`), a minimum of useful output and the counter `entangle_scheduler_streams_stalled_total`. No command or configuration key turns them on. `entangle compute stream` waits on a stall and does not restart.
- Workload presets `--workload a|a-federated|b|b-federated|c`; all but `a` work only with `compute dispatch` (`ENTANGLE-E0473`). NPU and measured round-trip time in placement.
- With workload `c` or `--rerun-failed`, a task whose plugin fails runs once more, on another node if there is one. If the second run succeeds, the result is marked as `flaky`. The side effects of the plugin then happen twice.

Streaming
- Streaming tasks: credit flow control, heartbeat, signed chunks bound to the request, caps on bytes and chunks, partial-result policies.
- Stream protocol `entangle/stream/1` over iroh, LAN and tailnet; `stream-lines` plugin; `entangle compute stream`.
- Spans, counters and a duration histogram for stream invocations.

Plugins and sandboxing
- Tier-5 native plugins run in an OS sandbox: Landlock, namespaces, seccomp, `no_new_privs`, rlimits; bubblewrap and Seatbelt profiles. Without a sandbox they are refused unless `[security] allow_unsandboxed_native` is set.
- Limits for each call of a native plugin: 2048 MiB of memory, 512 processes and threads, 4096 MiB for each file, and its CPU time (`[native]`; `[limits]` in the manifest can lower them; `ENTANGLE-E0967` to `E0969`, `E0990`, `E0991`). With systemd 254 or later and the new unit file each call has a control group, and the limits hold for all its processes together. Without one, memory and CPU time are limited for each process, and the number of processes only on Linux 5.14 or later for a daemon that does not run as root. An upgrade does not change a unit file that is already installed. The control group limits for memory and processes have not run on a kernel yet.
- Runtime-kind check, and refusal to install above the tier ceiling.
- Capability grants for wasm plugins, one-shot and stream: `/data`, `/shared` and `/shares/<n>` directories, `net.lan` and `net.wan` rules with pinned DNS, revocation while running, `deny_capabilities`.
- `entangle perms list|revoke`. The list and the audit log say how each grant was given (`load`, `fetch`, `capability-token`, `host`) and with which scope.
- New catalog plugins: `image-dehaze`, `stream-lines`, `docker` and the five `metric-*` plugins. New example: `native-echo`.
- `docker` plugin (tier 5): a fixed set of operations on Docker. It runs only the images that `docker.toml` allows, and starts, stops and removes only containers it created. It lists up to 200 containers of the whole host, and reads the logs of its own containers only, unless `logs = "all"` is set. Without `docker.toml` no image runs. A plugin that holds `host.docker-socket` runs only for callers on its own node.
- `entangle image dehaze`: dehazes PNG, JPEG and camera RAW photos (RAW needs `dcraw_emu`; not tested on macOS), with tiles spread over this machine and trusted peers that have the plugin.
- `plugins invoke`, `plugins unload`, `compute dispatch`, `perms list` and `perms revoke` accept a plugin without its version when one loaded plugin matches (`ENTANGLE-E0762`, `E0763`). `compute stream` needs the exact `<publisher>/<name>@<version>`.

Runtime lifecycle
- A panic in core code exits `entangled` with status 70 (`ENTANGLE-E0787`); a panic in one plugin call is contained (`E0788`). launchd plist next to the systemd unit.
- Loaded plugins and capability revocations survive restarts (`plugins.state.toml`).
- On-disk cache of compiled components with a keyed MAC (`[runtime] aot_cache*`). Installed packages are precompiled while the daemon is idle (`[runtime] precompile_idle`).
- Manifest `[lifecycle]`: eager or lazy activation, idle timeout. Lazy activation and the idle timeout apply to wasm plugins only; a native plugin that asks for them is refused (`ENTANGLE-E0780`).
- Hot reload with drain-and-swap and an optional `migrate` export.

Operations
- `entangle trust revoke|lift|revocations` stops a publisher key on this node: its plugins are unloaded at once, no task for them is sent to another node, and nothing signed with it is accepted until the revocation is lifted (`ENTANGLE-E0950` to `E0957`). `export-revocations` and `import-revocations` carry signed revocations to a paired node, whose operator confirms them. For a daemon with its own `--socket`, give the commands the same option. `entangle doctor` has the check `revoked-publishers`.
- `entangle security set-max-tier`, `entangle config reload|validate|get|set|unset`, `[node] label`.
- `entangle wrapper enable|disable|status|repair`.
- `entangle init` wizard (`--single-node`, `--transport`, `--headless`, Tailscale detection); `entangle keys gen`.
- Pairing: QR code, SHA-256 fingerprint, clearer expiry and mismatch messages, `entangle diag pair`, `pair --print-code`. `entangle pair` without arguments shows a code, and up to eight addresses at which other devices can dial this one, its tailnet address among them. With `mesh.tailscale` enabled on both devices they also find each other on the tailnet.
- `entangle install`, `entangle uninstall`; `entangle plugins enable|disable`; `entangle peers list|remove`.
- `entangle backup` and `entangle restore`: passphrase-encrypted archive of identity, publisher and release keyrings, paired peers and token revocations; `config.toml` only with `--include-config`. Publisher keys and their revocations (`revoked-publishers.toml`), plugin data and mirror keys are not in it.
- `/metrics` endpoint (off by default, loopback by default), `entangle metrics`, OTLP/HTTP JSON trace export (`http://` only).
- `entangle logs` and `entangle trace task <id>`, with redaction (`[logs]`, `[telemetry.trace_store]`).
- `compute dispatch --raw` and `--output-file` deliver the output bytes alone.
- The daemon log file of the launchd and Homebrew services is rotated at 100 MiB; 5 archives are kept. An existing launchd service needs only the new binary. An existing Homebrew service needs the updated formula, which sets `ENTANGLED_LOG_FILE`, and then `brew services restart entangle`.
- `[runtime.inference]`: settings and adapter for a local OpenAI-compatible server on loopback, off by default. The adapter reports whether an answer is complete or was cut off at the token limit. On Linux it sends requests only to a server that is run by root, by the daemon's user or by `server_uid` (`ENTANGLE-E0594`). Peers cannot use it yet.

Agents
- MCP gateway over HTTP with bearer authentication, allow and deny policy, limits, and stdio and Streamable HTTP downstream servers. A pattern of the policy applies to the name in the agent's configuration, also when the session serves the server under another one. Legacy `type: "sse"` servers are refused.
- `entangle agent run` for claude-code, codex and opencode with a configuration per session.
- A session has the MCP servers of every file the agent reads; disabled servers stay disabled, tool lists and timeouts are kept. MCP servers of Claude Code plugins and claude.ai connectors are turned off in a session. Codex plugin servers and those in OpenCode's `/etc/opencode` run outside the gateway, and the gateway does not perform OAuth logins.
- A remote MCP server can get its request headers from a command (Claude Code `headersHelper`, Codex `http_headers_helper`). The gateway runs the command outside the sandbox (`ENTANGLE-E0744` to `E0747`). When the server refuses the headers, it runs the command again and repeats the call. The command needs the same consent as the server: your own servers are recorded at the first session without a question, later changes and servers of project files need consent.
- Agent sandbox on Linux (Landlock, seccomp, `no_new_privs`, rlimits, a network namespace with a proxy that allows listed hosts); `--require-sandbox` refuses to start without it. Refused destinations are listed when the session ends. On a kernel without Landlock or a host without network namespaces the agent starts with a warning that names what is not enforced, unless `--require-sandbox` is given. MCP servers run outside the sandbox. On macOS the agent is confined only with `--require-sandbox`, by a Seatbelt profile that it can go around and that was not tried on a Mac. The sandbox has been tried with test programs and `claude --version`, not with a full agent session.
- Optional limits for an agent session: `--sandbox-max-cpu-secs`, `--sandbox-max-processes`, and `--sandbox-cgroup`, which makes them and `--sandbox-max-memory-mb` hold for the whole session (`[agent] max_cpu_time_secs`, `max_processes`, `cgroup`; `ENTANGLE-E0993`). A separate process counts the CPU time and ends the group, so this does not depend on the terminal, and works also when `entangle` itself is killed. Before Linux 6.12 the CPU time holds only for each process; a warning says so. In a session with `--sandbox-cgroup` a program changes priority, scheduling and processor affinity only for itself.
- At the end of a session `entangle agent run` names the settings, hooks and servers of the agent that changed during it.
- One audit file per session, read with `entangle logs gateway`. Arguments and results are written only with `--audit-payloads`, and only until the file is half full. No tool call runs once the file is full (`ENTANGLE-E0661`).
- The original MCP configuration is copied at the start of a session; if the original changed during the session (`ENTANGLE-E0660`), the copy is kept until the first session after 30 days. `entangle agent host cleanup` removes session files.
- `--entangle-tools` offers loaded plugins as MCP tools.

Distribution and release
- OCI registry client; `plugins install oci://...`, `plugins publish`, `plugins tags`; publisher pin per repository.
- Installs from HTTPS and local `.tar.zst` files and `.entanglepack` packs; `entangle pack`; mirrors (`entangle mirror`) with signed, expiring listings (`plugins mirror-sign`).
- Reproducible plugin archives with provenance; `plugins verify --rebuild [--clone]`.
- Optional cosign signature on plugins (`plugins build --cosign`), required by `[trust] require_cosign` for every install and load; the Ed25519 signature stays required. With the setting on, a build from the catalog is refused, because it has no such signature (`ENTANGLE-E0231`). A `cosign` program that does not answer does not hold up the daemon, which tries again later.
- `entangle release verify` (Ed25519 release key and cosign, identity pinned to the tag); `entangle release key split|combine` (2 of 3 by default).
- Release workflows: a tag builds each target twice and creates a signed draft; a separate manual run checks that the commit is on `main`, the CI results, current advisories and every file again, then publishes it. Linux programs need glibc 2.35 or later.
- Acceptance scripts (`scripts/acceptance`) check the programs on a LAN, behind NAT, on a private tailnet, with a real Docker daemon, from a release archive, and in a virtual machine with systemd control groups; `docs/testing.md` describes them. CI also checks links and anchors in the Markdown files.
- The direct dependencies of the trust layer are pinned to exact versions, and every CI build uses the committed lock files. CI checks with cargo-vet that every dependency in the root `Cargo.lock` has an imported audit or a recorded exemption. The project has no audit of its own yet, and an exemption is not a review.
- The lock files of all plugins, examples and test fixtures have no known advisory. The prebuilt test components rebuild to the same bytes in any directory, and CI checks all of them.
- A CI job records which acceptance proposition passed on which platform (`cargo xtask acceptance`). ATC-MAX-1 to ATC-MAX-3 are tested on Linux only. The job has not run on GitHub yet.
- CI runs the tests of every catalog plugin and calls each of them once (`scripts/catalog-smoke.py`), and runs the tests that need multicast in a private network namespace (`scripts/ci/multicast-tests.sh`).
- Maintainer checks `cargo xtask bus-factor`, `commit-share`, `maintainers-check` and `rotation-note-check`; a daily advisory check of all lockfiles; key ceremony and shutdown documents under `docs/governance/`.

Tokens
- Pairing exchanges `mesh.peer` tokens; every task and stream request carries a short-lived token bound to the request, checked by the worker before any work. Local revocation list.
- Byte and rate limits for bridge tokens. No network path uses bridge tokens yet.

### Changed

- A remote task runs as long as its own deadline, not at most 30 s; a worker runs none for longer than 5 minutes. A worker that is silent for a third of the task's timeout (at least 6 s, at most 20 s) counts as lost (`ENTANGLE-E0328`, `E0329`), and the retry starts at once. A missed deadline (`E0331`) cancels the task.
- Two devices are paired only if both users say yes. If one says no, stops the command or does not answer within 300 s, neither device stores anything (`ENTANGLE-E0708` to `E0710`). Capability tokens are sent after both answers. The copy-paste channel has a fourth blob, GRANT.
- `entangle pair` uses only the relays that the daemon may use: none without `"iroh"` in `[mesh] transports` or with `[scheduler] relay = false`.
- A task whose worker has not loaded the plugin, has another build of it than the task names, or lacks a resource moves to another node, and this uses up none of its attempts.
- A task or stream that asks for a GPU needs a capability token with the restriction `compute.gpu-job`. The node that submits it adds the restriction by itself.
- A failure of the plugin itself has the remote code `plugin-failed`; `execution` is left for timeouts and limits.
- The daemon ends with status 70 when one of its background loops ends, among them discovery, the tailnet, the questions to workers and the metrics endpoint.
- A transport that does not start is tried again, after 2 s at first and at most every 5 minutes.
- A node has at most 12 tasks open to one peer over one transport. A further task waits for a place until its own deadline and then fails with `ENTANGLE-E0332`; the peer does not count as unreachable. Control frames have two places of their own.
- `entangle_plugin_invocations_total` has the outcome `cancelled` for a call that was dropped before the plugin returned.
- Trusted peers stay in the worker pool, and `[scheduler] peers` enter it. A change of the online tailnet nodes starts a discovery round.
- Unloading a plugin and lowering the tier ceiling stop calls that still run after the drain time (default 10 s, `--drain-timeout`; `ENTANGLE-E0874`), also calls on versions that a reload has replaced. The daemon saves a new ceiling before it applies it, and records it in `~/.entangle/audit.log` before it waits for calls. A ceiling that was edited in the file is recorded when a daemon starts with it.
- A second daemon on the same socket or state directory is refused (`ENTANGLE-E0868`); the message names the process and the socket of the one that runs. `entangled status` gives up after 5 s (`E0873`).
- RPC requests have a size limit per method (`ENTANGLE-E0604`): about 64 MiB for `plugins/invoke` and `compute/dispatch`, 1 MiB for `security/apply-max-tier`, 64 KiB for the others. The daemon holds at most 4 requests over 64 KiB at a time (`ENTANGLE-E0606`). A request id that is a string may have at most 1024 bytes. Error replies carry the error code in `error.data`.
- `entangle` and `entangled status` wait some seconds for a place when many processes connect to the daemon's RPC socket at once. A connection to that socket has 10 s to present its token, and counts towards the limit of 128 clients only after that. The daemon closes a connection whose client takes no byte of its reply for 60 s.
- The daemon loads the plugins of its last run again before it accepts connections from peers. If it cannot open its RPC socket, it ends with status 1 and the reason.
- A node runs at most 16 streams of one peer; the next one is refused as busy. `max_total_bytes` of a stream counts input chunks and output together. When the plugin has finished, the rest of the output is sent for as long as it moves.
- `entangle compute stream --peer <peer id>` uses the addresses in `[scheduler] peers` together with the one that the peer sent while pairing. While a daemon with the same identity runs, it uses only direct addresses, because a relay serves one connection per node.
- `entangle mesh peers` and `entangle peers list` show the trust of each peer, and tell a revoked peer from an unpaired one. `entangle diag mesh` shows what placement knows about this node and each peer. `port_mapping` in `entangle mesh status --json` is missing while no endpoint runs.
- `entangle init` says when the daemon must be restarted, and `entangle doctor` compares the transports of the running daemon with `config.toml`.
- An `entangle` command whose output is no longer read (`entangle ... | head -1`) ends without a message, with status 141.
- `security set-max-tier`, `config reload` and `plugins disable` wait for a daemon that is starting, and change nothing if a daemon runs that they cannot ask (`ENTANGLE-E0879`). While `set-max-tier` works without a daemon, no daemon starts. `entangle uninstall --purge` refuses while a daemon uses `~/.entangle` (`E0890`).
- `compute dispatch` for a plugin that is not loaded fails with `ENTANGLE-E0293` when this node has no connection to another one that could run the task.
- When a task fails on another node, the submitter gets the error code, the limit that was reached or the plugin's own answer. The complete error is in the log of that node.
- The daemon logs a plugin load that it refuses. When it refuses requests of peers, it logs one warning for each peer and reason, then at most one a minute with the number of refusals; peers that may not run work here have a log of their own. Refused streams are counted in `entangle_remote_stream_refusals_total`.
- An entry of `peers.toml` whose key does not belong to its id is refused like a revoked peer, also with `acl-mode = "trust-tailnet"`, until it is corrected, paired again or removed. A change of another entry no longer drops it.
- `entangle release verify` needs a writable `~/.entangle` and creates it if it is missing.
- When a peer is revoked or removed, its open iroh connection takes no new request, and is closed about 3 s after its running work has ended.
- `entangle doctor` checks the whole `config.toml`, the limits in `[agent]`, peer trust, the daemon's user, the agent sandbox, and the `wasm32-wasip2` target of the Rust release that a new plugin would pin. The daemon warns when it runs as root.
- In the audit log, the events of a grant and of its release name the capability by its manifest key, for example `net.wan`. Hosts and other parameters are in the field `scope` of the grant.
- `entangle plugins build --cosign` stops when `config.toml` exists but cannot be read.
- `entangle version` prints the exact Wasmtime version and the compiler that built it, and `entangle doctor` names the same compiler.
- `mesh.tailscale` repeats a discovery round every 10 s, up to six times after a change, while an online node does not answer.
- A worker on Linux stops the task of a submitter that disappeared from the tailnet without a word after about 35 s.
- The directory of `peers.toml` or `revoked-tokens.toml` is created with mode 0700 if it is missing.
- The systemd unit no longer sets `PrivateDevices`, which would hide GPUs from plugins.
- `plugins mirror-sign` fails, and `plugins publish` warns, when the publisher keyring cannot be read.
- Installed packages are precompiled one per minute at most, on one thread, and only up to a size limit. A package whose compilation ended the daemon is not precompiled again (`ENTANGLE-E0928`). Precompiled entries that were never loaded leave the cache first.
- A loaded plugin can also be named as `<name>@<version>`. `compute dispatch` and `plugins invoke` check the `--output-file` before the task runs.
- `entangle quickstart` refuses a plugin without a `run` export before it builds it (`ENTANGLE-E0764`).
- The wasm runtime uses the LTS line of Wasmtime (36.0.25). The daemon compiles each plugin once more after the update. One host call takes over at most 128 MiB from a plugin, and a request for random bytes returns at most 64 MiB. An error names the trap that ended a plugin, not its call stack. An instance with a network grant has at most 64 sockets open at a time, TCP and UDP together.
- Capability tokens use `biscuit-auth` 7.1, and signatures use `ed25519-dalek` 3. Keys, packages, tokens, revocation lists, share sets and backups of earlier builds stay valid.
- `scripts/verify-release.sh` fails when `cosign` or the signature bundle is missing, and pins the tag. If you have a release keyring, the Ed25519 signature must be there too, unless you give `--without-release-key`. `install.sh` replaces both programs in one transaction and checks the signature when `cosign` is installed; otherwise it checks only the checksum and says so, or stops with `--require-signature`. It does not replace a newer version unless you name the older one. Both need `cosign` 2.4.2 or newer.
- The Docker image is built from base images pinned by digest and is called `localhost/entangle:dev`.

### Fixed

- Pairing: the final frame of the responder could be lost. Waiting for a pairing could outlast the code's expiry.
- mDNS announces the bound address and follows interface changes; bad records are rejected; old sightings are removed. Advertised memory respects the cgroup limit.
- Streams: output that the executor sent before it closed the connection is delivered. Calls that read the next chunk, send input or finish input no longer wait forever when the stream ends at the same moment.
- Changes to `config.toml` or the keyring made at the same time are all kept.
- `security set-max-tier` does not write a `config.toml` that the daemon would refuse (`ENTANGLE-E0882`).
- The daemon's log is also cut when the disk is too full to archive it (`ENTANGLE-E0929`), and its size is checked every minute.
- After a daemon was killed, every command treats its socket like that of a stopped daemon. When the socket cannot be looked up, commands show the reason and not "daemon not running".
- `entangle plugins new` names the toolchain that the new project needs.
- A native plugin with `host.docker-socket` starts when Docker is not running.
- The `quickstart` sample input is valid, and a failed invocation fails the command.
- The daemon binds its RPC socket before other tasks start. `[runtime] bus_capacity = 0` is refused instead of causing a panic.
- The container image is built and run on the same Debian release.
- The OpenCode adapter writes the configuration that OpenCode reads.
- The same metric component signed by another publisher, or packaged under another version, loads beside the first one.
- A peer on the LAN that announces its hardware but has no open endpoint is no longer chosen for a task.
- An open iroh endpoint stays open while `peers.toml` cannot be used, so work that is running goes on; no peer gets a new connection.
- Proxy settings accept host names with `_` and with a final dot. An unencoded `/`, `?` or `#` in the password gives an error that says so.
- `entangle doctor` names the daemon's user only while something listens on the socket, and says so when the socket refuses the current user.
- `entangle peers list` works with a damaged `revoked-tokens.toml`. It warns, and shows `unknown` for the token that this node issued.
- A stop of the daemon right after its start removes the socket and the token file, like every other stop.
- A stream to a peer that refuses this node fails with the reason (`ENTANGLE-E0320`) or goes over the next transport.
- When a peer gets another address while this node connects to it, for example because its daemon started again on another port, the node connects to the new address at once.
- `entangle agent run` ends when it is stopped while an MCP server is still starting. A session has the same Claude Code servers as Claude Code itself when `allowedMcpServers` is set or when a project server is turned off.
- `entangle uninstall` and `entangle agent host cleanup` go on when the list of session directories cannot be read.
- `install.sh --require-signature` installs a verified download also over the same version.

### Security

- MCP gateway: a `tools/call` without an id is denied and audited; connections, header read time and audit size are limited.
- Agent and native sandboxes: the child drops all capabilities, and cannot create namespaces or change the resource limits of another process. A native plugin also leaves the parent's keyrings. `bwrap` is taken only from system directories, `sandbox-exec` only from `/usr/bin`. A `cosign` without a path is looked for only in absolute directories of `PATH`, and refused if every user can replace it, a link or a directory on the way to it.
- On Linux with user namespaces, Landlock and seccomp, native plugins and agents reach only hosts that they were granted, and their proxy refuses loopback, link-local and cloud metadata addresses. `--net open` and `--no-sandbox` turn this off for an agent, and `[security] allow_unsandboxed_native = true` lets a native plugin run without it on a host that cannot enforce it.
- The RPC socket requires a per-start token.
- With `acl-mode = "trust-tailnet"`, `mesh.tailscale` refuses a peer that is revoked in `peers.toml`, also on an open connection.
- An instance of a wasm plugin has at most 256 files and directories open at a time.
- The private copies that `cosign` checks are made below `~/.entangle/tmp` and compared with the checked bytes afterwards.
- MCP servers of project files need consent, remote servers included. So do user-level servers that are added or changed after the first session of an agent, in whichever file. The prompt names the variables of your environment whose values a remote server gets.
- Incoming connections are limited on iroh, LAN and tailnet; over iroh and LAN, a peer that is not paired is closed after the handshake. The number of dialled mDNS addresses is limited.
- While a stream runs, the node that runs it asks at least every 5 s whether the submitter is still trusted and its token unrevoked, and ends the stream if not (`ENTANGLE-E0372`).
- An iroh connection holds at most 64 KiB of a peer that is not admitted yet and at most 5 MB after that; a peer has at most four streams open on it. From its second handshake at the same time on, a source must first prove that it receives packets at its address. A peer that does not take its answer is given up.
- Names, paths and error texts that come from project files, packages, configuration files of agents or other nodes are printed with their control characters escaped, error texts on one line.
- Configuration files of agents must be regular files and have a size limit.
- Trust files are read again when they change. The publisher keyring is read for every load; a keyring that cannot be used refuses the load. Plugins that are already loaded keep running.
- Tokens with unknown or malformed content are refused, and so are tokens that contain a key of another algorithm than Ed25519 (`ENTANGLE-E0410`, `E0451`), a block signed by a third party (`E0461`) or a check without a query (`E0130`). `mesh.peer` tokens may hold no checks; in bridge tokens a check may only compare the time.
- Error messages about refused tokens quote at most 160 bytes of token content, with control characters escaped, and name one failed check and the number of the others. Messages about a damaged trust file give the line and the column, not the text.
- The byte count of a bridge token is kept until the token has expired by the wall clock and by the monotonic clock.
- `entangle plugins verify` without `--rebuild` also checks that the signer is the publisher that the manifest names.
- Package files have size limits and must be regular files (`ENTANGLE-E0440`).
- OCI: registry credentials from the environment are used only for `ENTANGLE_OCI_REGISTRY`.
- An oversized answer lowers the reputation of the peer that sent it. Streams cap the number of chunks.
- Exported traces leave out plugin output and error text unless `[telemetry.otlp] include_plugin_output` is set.
- An imported identity key file is private from the start. A new `identity.key` appears with its whole content or not at all.
- Dependencies updated within their version requirements.

### Deferred

- Revocation gossip: a node does not send its revocations to others. Publisher-key revocations can be carried over as a file.
- `Attested` integrity needs TEE hardware and returns `ENTANGLE-E0304`.
- Native Windows.
- bubblewrap has run only in a virtual machine with a kernel without Landlock. The Seatbelt profile has not been run on a Mac.
- Limits for all processes of a native plugin together exist only where systemd (254 or later) gives the daemon a control group. Nothing limits the total size of the files of a plugin.
- A capability revocation lasts until the plugin is unloaded and loaded again, or reloaded to another version.
- A panic on the blocking pool exits the daemon.
- The task that publishes the tailnet state as a metric is not supervised.
- No WIT `init`, `activate`, `idle` or `shutdown` exports.
- After a hot reload, the old version's id answers with the new version.
- Bridges, and requests from peers to the local inference server.
- `entangle upgrade`.
- `[node] data_dir` and `identity` (all files are under `~/.entangle`). `init` opens no firewall ports.
- The release workflows have not produced a release, and there is no release key yet. A release needs a rotation note with two holders of every role.
- `install.sh` and the Homebrew formula need a published release.

### Earlier, before `43cdef5`

- Runtime, `entangle` CLI, daemon, pairing, `mesh.local` discovery, one-shot tasks on a remote peer over iroh, and six catalog plugins (`compress`, `csv-stats`, `image-resize`, `json-query`, `markdown-html`, `qr-encode`).
- Phase 1 architecture spec, tutorial, example plugins, Criterion benchmarks and the `.iterations/` sprint log.

## How releases work
1. Update this file under `## [Unreleased]`.
2. When ready, rename `[Unreleased]` to `[X.Y.Z] - YYYY-MM-DD`. Its section becomes the text of the release.
3. Tag the commit `vX.Y.Z` and push. CI builds, signs with cosign and creates a draft release.
4. Two custodians of the release key add the Ed25519 signatures to the draft.
5. A maintainer starts the publish workflow, which checks everything again and publishes.

The full steps are in [docs/release/publishing.md](docs/release/publishing.md).
