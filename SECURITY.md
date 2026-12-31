# Security Policy

## Reporting a Vulnerability

Email **security@entanglement.dev** with:

- A description of the issue.
- The smallest reproducer you can produce.
- Affected version (commit SHA or release tag).
- Impact assessment if you have one.

Include the transport, operating system and relevant configuration when they
affect the report. Use a fresh test identity in any material you share.

A PGP key will be linked here once published; until then, plaintext email is
acceptable but please do not include exploit code in plaintext for issues you
believe are critical — instead, ask for an encrypted channel.

The project has one maintainer (`docs/maintainers/roles.toml`), so one person
reads the reports.

## Response timeline

- **Acknowledgement:** within 3 business days.
- **Triage:** within 7 business days.
- **Fix or detailed plan:** within 30 days for high/critical severity.
- **Public disclosure:** target 90 days from report, coordinated with the reporter.

## Scope

All code in this repository is in scope. That includes:

- The kernel and capability enforcement: `entangle-core`, `entangle-runtime`,
  `entangle-host` (Wasmtime), `entangle-broker`, `entangle-manifest`, and the OS
  sandbox for native plugins (`entangle-sandbox`).
- Signing, packaging and distribution: publisher keys and the keyring, plugin
  packages, OCI, mirror, plain HTTPS and offline installs, the cosign
  requirement for plugins (`[trust] require_cosign`), `entangle release
  verify`, and the install and verification scripts.
- The mesh: pairing, discovery, the `local`, `iroh` and `tailscale` transports,
  capability tokens for remote work, and the distributed scheduler including
  streaming tasks and replica checks.
- The `entangled` daemon (Unix-socket RPC, metrics endpoint), the `entangle`
  CLI (including backup and restore), and the agent host: the MCP gateway and
  `entangle agent run`.

Reports about features that are not implemented (see "Not implemented" below)
are welcome as design issues. They are not handled as security advisories.

No release has been published. Report against a commit.

## What is checked

The full threat model is in `docs/architecture.md` §11. Operator details are in
`docs/operations.md`.

- **Plugins.** A plugin loads only if its Ed25519 signature verifies against a
  publisher key in the operator's keyring. With `[trust] require_cosign = true`
  (default `false`) it also needs a cosign signature by the configured identity
  and OIDC issuer, at install, verify and every load
  (`docs/operations.md` §21). Without that setting no Sigstore signature is
  required. A registry or mirror is not a trust root.
- **Release archives.** `entangle release verify` requires both an Ed25519
  signature by a key in the separate release keyring and a cosign bundle from
  the release workflow of this repository for the expected tag. No release key
  has been generated yet (`docs/governance/key-ceremony.md`).
- **Revoked publisher keys.** `entangle trust revoke` stops a publisher key on this
  node: its plugins are unloaded and nothing signed with it is accepted until
  `entangle trust lift`. Other nodes are not told; `export-revocations` writes a
  signed file that the operator of a paired node imports and confirms. Whoever
  holds the identity key of a node can sign revocations that its peers accept as
  proposals, and whoever can write `~/.entangle/revoked-publishers.toml` can lift
  one. `entangle keyring remove` only forgets a key; it does not stop loaded
  plugins (`docs/operations.md` §13).
- **Tier ceiling.** `[security] max_tier_allowed` in `config.toml` limits which
  plugins load. `4` refuses every tier-5 plugin.
- **WebAssembly plugins** run under Wasmtime and get only what the capability
  broker granted.
- **Native plugins** run as subprocesses in an OS sandbox (Landlock and seccomp
  on Linux, Seatbelt on macOS). `docs/operations.md` §12 lists the layers and
  where the isolation is reduced, and the limits on memory, processes, file size
  and CPU time of a call. A plugin with a network grant reaches only the
  destinations it was granted, through a proxy of the daemon. A host with no
  sandbox primitive refuses native plugins, and a host that cannot enforce a
  network grant refuses the plugins that have one, unless `[security]
  allow_unsandboxed_native = true`.
- **Daemon RPC.** The Unix socket has mode `0600`, the daemon checks the peer's
  user id, and each connection must present a token from a `0600` file that the
  daemon writes at start.
- **Multi-node startup.** With `[mesh] multi_node = true` the daemon refuses to
  start while the peer allowlist holds no peer with the trust level `Trusted`.
  Single-node mode needs no allowlist.
- **Remote work** needs an allowlisted peer with the trust level `Trusted` and a
  capability token (below). An `Observer` may connect and be queried, but may
  not submit work and is not given any.
- **Replicated results.** `Deterministic` and `SemanticEquivalent` replication
  and `TrustedExecutor` are enforced by the submitting node
  (`docs/operations.md` §11).

### Remote-work tokens

A paired peer (`mesh.peer`, spec §6.6) must hold a biscuit rooted at the
worker's own identity key, naming it as holder, to have a task or stream
executed; the allowlist alone is not enough. Each request carries an attenuated
copy that expires within 60 s, is bound to that exact request and carries a
nonce the worker remembers. The copy is made per attempt, after the transport
has connected, so dialling and falling back across transports do not shorten its
life, and every attempt has its own nonce. Because the worker checks the token
only once the whole frame is in, a large frame earns a late-arrival grace: one
second per 256 KiB the worker's transport actually received (never a declared
size), at most 600 s; the per-request expiry counts as passed only once
`now >= expires + grace`, and the nonce is remembered for that extended window,
so a replay inside it is still refused. The grace extends only the expiry of the
per-request block (the one carrying the nonce); an expiry on the grant or on any
other attenuation stays strict, so padding a frame cannot keep a lapsed grant
alive. A presented copy is therefore usable for at most its 60 s plus its own
frame's grace (64 s for the largest task frame), only by its holder, and only for
the request it is bound to. A token with content that the verifier does not know
is refused.

A token proves *this key was paired with this node and has not been revoked
here*. It does not prove the peer is well behaved, and it limits nothing the
plugin capabilities do not already limit: a trusted peer can run every loaded
plugin, except one that holds `host.docker-socket`, which runs only for callers on
this node. The pairing tokens themselves have no
expiry: they stay valid until revoked, and revocation is local to the issuing
node (no gossip), so a revoked peer keeps any access other nodes granted it.
Whoever can read `peers.toml` holds the tokens this node presents (the file is
mode 0600); whoever can write `revoked-tokens.toml` can un-revoke.
`[trust] require_capability_tokens = false` turns the node back into an
allowlist-only node and is meant for migration only.

## Attackers and limits

The design considers a malicious plugin publisher, a malicious peer on the mesh
and a local user without root on the same host.

It does **not** defend against:

- An attacker with root on the same host, or one who runs as the same user as
  the daemon. That user can read `identity.key`, which is not encrypted on disk.
- Side channels between plugins on the same machine.
- A publisher you added to your keyring who then signs a harmful plugin. The
  plugin is still limited to its grants.
- A peer overloading this node. The daemon does not rate-limit peers.
- An agent that you run with `entangle agent run` and do not trust. That sandbox
  is defence in depth, not a containment boundary: MCP servers run outside it,
  allowed hosts can be used to carry data out, hosts without network namespaces
  enforce less, and the macOS profile can be gone around
  (`docs/agents.md`, "What the sandbox does not contain").
- Colluding replicas that outvote the submitter's own kernel. They are penalised
  only on sampled tasks (never at spot-check probability 0). The sealed policy
  also shows `replicas: N` to executors, so a worker that is never best-ranked
  can tell that a `Deterministic { replicas: 1 }` frame is a spot-check and
  answer it honestly or make it inconclusive. The spot-check (1 % of accepted
  tasks by default) detects and does not prevent: the result already returned
  stands (`docs/operations.md` §11).

The metrics endpoint has no authentication. It is off by default and refuses a
non-loopback address unless `[metrics] allow_non_loopback = true`. With the
`iroh` transport the daemon may use third-party relay servers unless
`[scheduler] relay = false`, and asks the router to forward a public port to it
unless `[scheduler] port_mapping = false`. `entangle pair` uses the relays that
the daemon may use, and never asks the router.

## Not implemented

- Relaying between peers that share no transport (spec §6.4). The verifier for
  bridge tokens exists (`entangle_biscuits::verify_bridge_cap`), but no daemon
  relays traffic.
- Remote attestation (`Attested`, TEE).
- A project-run plugin mirror.

## If the project stops

An installed node does not need a server run by this project to load and run its
plugins. If the project's registry or GitHub organisation disappears, point the
CLI at another registry with `entangle mirror set <url>`, or install packages
over HTTPS or from a file. See `docs/governance/upstream-shutdown.md`.

## Acknowledgement

Reporters who follow responsible disclosure will be credited in the release notes (with their consent) and listed in `docs/security/hall-of-fame.md` once the project ships its first release.
