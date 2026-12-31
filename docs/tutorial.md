# Entanglement Tutorial

This tutorial walks through the single-machine happy path: installing the
daemon, initializing your identity, building a plugin, loading it, invoking it,
and pairing a second device. Features beyond that (remote tasks, streaming,
agents, tier-5 plugins, OCI) are listed in section 12 and documented in
[operations.md](operations.md). Commands are shown with their output, shortened
where it is long. Your fingerprint, key, hashes and paths differ.

Cross-references to deeper theory live in [docs/architecture.md](architecture.md).

---

## 1. Setup

### Option A — Homebrew (not published yet)

There is no tap and no release. `packaging/homebrew/entangle.rb` is a template
for the first release; see [install.md §6](install.md#6-homebrew-requires-a-published-release).

### Option B — Docker (image not published yet)

You can build the image from a clone: [install.md §2](install.md#2-docker). The
steps below assume binaries on your machine, not a container.

### Option C — Build from source (works today)

```bash
git clone https://github.com/thekozugroup/Entanglement
cd Entanglement
cargo install --locked --path crates/entangle-cli      # `entangle` CLI binary
cargo install --locked --path crates/entangle-bin      # `entangled` daemon binary
```

Verify:

```
$ entangle --version
entangle 0.1.0

$ entangled --version
entangled 0.1.0
```

---

## 2. Initialize — Generate Your Identity

```bash
entangle init --non-interactive
```

Expected output (shortened):

```
Setting up identity...
  Identity ready at /home/alice/.entangle/identity.key (mode 0600)
  Fingerprint: 5c3d-4718-6a7a-acbd-608c-8a27-54f7-9a86
  Write the fingerprint down: it identifies this device. Back the key up with `entangle backup`.
  Wrote /home/alice/.entangle/config.toml
  Wrote /home/alice/.entangle/peers.toml (empty)
  Wrote /home/alice/.entangle/keyring.toml (empty)

Firewall
init does not change your firewall. If one is on, allow:
  mesh.local      UDP 5353 (mDNS multicast) and the UDP port of [scheduler] bind, on the LAN interface
  ...

Pairing
Daemon configured as single-node until a device is paired. Pair one:
  entangle pair --print-code     # on this device
  entangle pair <code>           # on the other device
  ...

Next steps:
  - Start the daemon:        entangled run
  ...
```

`--non-interactive` (or `--headless`) skips the guided wizard (useful for
CI). Omit it for one-line prompts that ask for this device's label, whether it
will talk to other devices, which transports to use (it detects a Tailscale
tailnet and offers it), the plugin tier ceiling and whether to generate or
import the identity key. Flags answer the same questions without prompting:
`--label <name>`, `--single-node`, `--transport local,iroh,tailscale`,
`--max-tier <1-5>`. `entangle install` runs this step for you on first use and
also asks about the shell wrappers. Change settings later with `entangle
config set <key> <value>` (for example `entangle config set node.label
alice-laptop`).

> **Note:** The `~/.entangle/` directory contains your private key. Back it up.
> If you lose it you cannot sign future plugin releases under the same publisher
> fingerprint.

---

## 3. Inspect Your Identity

```bash
entangle version
```

Expected output (shortened):

```
entangle 0.1.0
  CLI                0.1.0
  Runtime            0.1.0
  ...

Daemon
  Status             (not reachable)
  Version            (not reachable)
  Socket             /home/alice/.entangle/sock

Build
  ...
  Wasmtime           36.0.25
  WASI               0.2

Identity
  Fingerprint        5c3d-4718-6a7a-acbd-608c-8a27-54f7-9a86 (loaded)
  Keyring entries    0
```

The **fingerprint** is the first 16 bytes of the BLAKE3 hash of your Ed25519
public key, written as 32 hex characters (here in groups of four). It is your
publisher ID: every plugin id you build starts with it, without the dashes,
for example `5c3d47186a7aacbd608c8a2754f79a86/hash-it@0.1.0`. See
[architecture.md §6.5](architecture.md#65-identity--key-compromise-recovery)
for the identity model.

---

## 4. Build a Plugin

We will use the `hash-it` example: a pure-compute BLAKE3 hasher that declares
**zero capabilities** at tier 2. This contrasts with `hello-world` (tier 1,
also zero capabilities) to show the tier axis is independent of capability
count.

### 4.1 Add the Wasm target

```bash
rustup target add wasm32-wasip2
```

Output (first time):

```
info: downloading component 'rust-std' for 'wasm32-wasip2'
info: installing component 'rust-std' for 'wasm32-wasip2'
```

### 4.2 Build

From the root of the clone:

```bash
entangle plugins build examples/hash-it
```

`cargo xtask hash-it build` does the same without an installed `entangle`; it
first compiles the CLI from the clone.

Expected output:

Expected output (shortened; the fingerprint, the key and the hash differ on your
machine):

```
[entangle] publisher fingerprint: 5c3d47186a7aacbd608c8a2754f79a86
[entangle] plugin id:             5c3d47186a7aacbd608c8a2754f79a86/hash-it@0.1.0
[entangle] effective tier:        2
[entangle] implied tier:          1 (from the capabilities)
[entangle] compiling entangle-hash-it for wasm32-wasip2...
...
[entangle] wrote examples/hash-it/dist/plugin.wasm
[entangle] wrote examples/hash-it/dist/entangle.toml
[entangle] wrote examples/hash-it/dist/plugin.wasm.sig
[entangle] wrote examples/hash-it/dist/hash-it-0.1.0.tar.zst
[entangle] wrote examples/hash-it/dist/hash-it-0.1.0.tar.zst.sig
[entangle] package sha256: e50451324ed822a6f2b18148f51d35d16d62382fcfaa73210b6376ea633801ad
...
Next steps:
  entangle keyring add 4933874797dbeff7dd5a31d71cb60f6a25ea52478a1e92ad45a29d5898c6dbea --name self
  entangle plugins load examples/hash-it/dist
  entangle plugins invoke 5c3d47186a7aacbd608c8a2754f79a86/hash-it@0.1.0 --input 'world'
```

If the build says `the wasm32-wasip2 target is not installed`, re-run step 4.1
**inside the clone**: `rust-toolchain.toml` there selects the toolchain that needs
the target.

---

## 5. Trust Your Publisher Key

The daemon loads only plugins signed by a key in your keyring. Add your own
**public key**: 64 hex characters, printed by the build under `Next steps`. The
fingerprint (32 characters) is not accepted here.

```bash
entangle keyring add 4933874797dbeff7dd5a31d71cb60f6a25ea52478a1e92ad45a29d5898c6dbea --name self
```

Expected output:

```
added 5c3d47186a7aacbd608c8a2754f79a86 "self"
```

Run `entangle keyring list` at any time to see trusted publishers. See
[architecture.md §3.6](architecture.md#36-distribution--signing--two-paths) for the trust model.

---

## 6. Load the Plugin

Loaded plugins live in the daemon. Start it in a second terminal and leave it
running (section 9 says more about it):

```bash
entangled run
```

Then, in the first terminal:

```bash
entangle plugins load examples/hash-it/dist
```

Expected output:

```
loaded 5c3d47186a7aacbd608c8a2754f79a86/hash-it@0.1.0
```

Without a daemon the command stops with `daemon not running at
~/.entangle/sock`. `entangle plugins load … --allow-local` then loads the plugin
in a kernel inside the command itself. That kernel ends with the command, so it
only shows that the package loads; a later `invoke` does not find the plugin.

If you see `ENTANGLE-E0101: publisher fingerprint not in keyring`, make sure you
ran step 5 first.

---

## 7. Invoke the Plugin

```bash
entangle plugins invoke 5c3d47186a7aacbd608c8a2754f79a86/hash-it@0.1.0 --input "hello"
```

Expected output, the BLAKE3 hash of the five bytes `hello`:

```
ea8f163db38682925e4491c5e58d4bb3506ef8c14eb78a86e908c5624a67200f
```

While only one loaded plugin has that name, `entangle plugins invoke hash-it`
is enough. Pass arbitrary bytes with `--input-file`; for standard input use
`/dev/stdin` (`-` is not supported):

```bash
echo -n "hello" | entangle plugins invoke hash-it --input-file /dev/stdin
# → ea8f163db38682925e4491c5e58d4bb3506ef8c14eb78a86e908c5624a67200f
```

The plugin writes one log line per call. Read it with `entangle logs hash-it`:

```
2026-12-31T08:26:07.616Z INFO  hash-it: hashing 5 bytes stream=log
```

---

## 8. Inspect Tier Enforcement

A plugin may not declare a capability whose minimum tier is above the tier it
declares. `hash-it` declares no capability, which is always fine. Let's
deliberately break it to see the error.

Edit `examples/hash-it/entangle.toml`, add a line under `[capabilities]`:

```toml
[capabilities]
"host.docker-socket" = {}      # a tier-5 capability
```

Build again:

```bash
entangle plugins build examples/hash-it
```

Expected error:

```
error: the rendered entangle.toml is not a valid plugin manifest
  caused by: ENTANGLE-E0042: declared tier Sandboxed below implied tier Native from capability 'host.docker-socket'
```

The build stops before it compiles or signs anything. The daemon makes the same
check when it loads a package, before any Wasm runs. A plugin that needs this
capability declares `tier = 5` and `runtime = "native"`. See
[architecture.md §4.2](architecture.md#42-the-5-tiers-definitions) for the tiers and
[plugin-authoring.md](plugin-authoring.md#the-tier--capability-rule) for the
minimum tier of each capability.

Revert the change before continuing:

```bash
git checkout examples/hash-it/entangle.toml
```

---

## 9. Daemon Mode

You started the daemon in section 6:

```bash
# Terminal 2
entangled run
```

It logs to its terminal (set `RUST_LOG` to change the level); when its output
goes to a file or a service manager, the lines are JSON. Among the first lines:

```
2026-12-31T08:28:03.698763Z  INFO entangled: entangled starting version="0.1.0" socket=/home/alice/.entangle/sock pid=3020
2026-12-31T08:28:03.710965Z  INFO entangle_bin::server: RPC server listening socket_path=/home/alice/.entangle/sock
2026-12-31T08:28:03.715182Z  WARN entangle_bin::maintenance: maintenance: identity has no backup sentinel — after backing up, run: touch ~/.entangle/.identity_backed_up …
```

The warning stops after `entangle backup --to <file>`, which writes that file
itself. In the first terminal, the `entangle` commands that need loaded plugins
talk to the daemon over the Unix socket:

```bash
# Terminal 1
entangle plugins list
# → 5c3d47186a7aacbd608c8a2754f79a86/hash-it@0.1.0

entangle plugins invoke hash-it --input "world"
# → d7894ae9716d38d2dfad0ec55424ca321ee12453d51f1b3adeb77d0475ed988c
```

`Ctrl-C` stops the daemon gracefully. It keeps the list of loaded plugins in
`~/.entangle/plugins.state.toml` and loads them again from the same directories
at the next start. A package that has changed on disk since then stays unloaded
until you load it again. Details:
[operations.md §23](operations.md#23-plugins-after-a-restart-the-plugin-state-file).

### 9.1 Logs and traces

With the daemon running, `entangle logs` reads what a plugin printed and what
the daemon said about it, and `entangle trace task` shows where a dispatched
task spent its time:

```bash
entangle logs hash-it --follow          # a plugin's output and daemon messages about it (Ctrl-C to stop)
entangle logs scheduler --filter StalledEvent
entangle logs daemon --level warn --since 10m

entangle compute dispatch 5c3d47186a7aacbd608c8a2754f79a86/hash-it@0.1.0 --input "world"
# → Reason: no workers — falling back to local
# → Task: aed773f8-5316-4c2d-9222-8a0dd42932fd  (entangle trace task aed773f8-5316-4c2d-9222-8a0dd42932fd)
# → Output: d7894ae9716d38d2dfad0ec55424ca321ee12453d51f1b3adeb77d0475ed988c
entangle trace task aed773f8-5316-4c2d-9222-8a0dd42932fd
# → rpc.request  1.8ms  server  method=compute/dispatch
# → └─ task.dispatch  1.5ms  task_id=aed773f8-…  plugin=5c3d47186a7aacbd608c8a2754f79a86/hash-it@0.1.0  policy=none  input_bytes=5
# →    └─ plugin.invoke  1.2ms  plugin=5c3d47186a7aacbd608c8a2754f79a86/hash-it@0.1.0  world=plugin  input_bytes=5
```

Both read bounded in-memory buffers inside the daemon: they start empty when
it starts, hold only recent lines and spans, and need no collector. Secrets
are redacted before they are stored. Details and limits:
[operations.md §14d and §14e](operations.md#14d-entangle-logs).

---

## 10. Doctor

At any time, run:

```bash
entangle doctor
```

It prints one `[ok]`/`[warn]`/`[fail]`/`[skip]` line for each check (see
`crates/entangle-cli/src/cmd/doctor.rs`). Output on Linux when you run it in the
clone while the daemon is stopped (long lines shortened):

```
[ok]     identity                  Ed25519 keypair, fp 5c3d-4718-6a7a-acbd-608c-8a27-54f7-9a86
[ok]     identity-perms            mode 0600
[ok]     config                    /home/alice/.entangle/config.toml
[ok]     keyring                   1 trusted publisher(s)
[ok]     revoked-publishers        0 revoked key(s)
[ok]     peers                     0 trusted peer(s)
[ok]     revoked-tokens            0 revoked capability token id(s)
[ok]     dir-perms                 mode 0700
[ok]     rust-toolchain            rustc 1.91.1 (ed61e7d7e 2025-11-07)
[ok]     wasm32-wasip2             installed for Rust 1.91.1
[warn]   daemon-reachable          not running (start with `entangled run`) — socket /home/alice/.entangle/sock absent
[skip]   daemon-version-match      skipped (daemon not reachable)
[skip]   daemon-user               no daemon listens on the socket
[skip]   daemon-transports         skipped (daemon not reachable)
[ok]     OS sandbox                would engage Landlock ABI 7 + seccomp + user/net namespace + …
[ok]     plugin network            Landlock ABI 7 + seccomp + user/net namespace + …
[ok]     sandbox trial             child ran under Landlock ABI 7 + seccomp + user/net namespace + …
[ok]     agent sandbox             `entangle agent run` engages Landlock ABI 7 filesystem allowlist + …
[ok]     disk-space                25.1 GiB free
[skip]   clock-skew                skipped (daemon not reachable)
[skip]   tailscale                 mesh.tailscale not enabled
[skip]   wrapper                   not enabled (opt-in); `entangle wrapper enable` installs the warning shim
[skip]   shell history             no shell history file found

Summary: 15 ok, 1 warn, 0 fail, 7 skip
```

`warn` does not fail the command; `entangle doctor` only exits non-zero if any
check reports `[fail]` (e.g. a corrupt `identity.key` or a `peers.toml` parse
error). While `entangled run` is running, the checks that need the daemon run
too. `rust-toolchain` shows the compiler that built `entangle`. `wasm32-wasip2`
looks at the toolchain of the current directory, so it can differ outside the
clone.

---

## 11. Pair a Second Device

Pairing establishes mutual trust-on-first-use (TOFU) between two devices: each
side records the other's Ed25519 public key and display name in
`~/.entangle/peers.toml`, gated by a 6-digit code (read aloud / typed
out-of-band) plus a fingerprint comparison.

There are two channels:

- **Over the network (default).** On device B run `entangle pair`. It binds a
  QUIC endpoint, announces itself over mDNS and shows a 6-digit code, its
  fingerprint (short and full SHA-256) and a QR code. On device A run
  `entangle pair <code>` and pick device B from the list if several are waiting
  (or pass `--peer <address>` with an address that B shows). Then compare the
  fingerprints and confirm on both devices. If one of them says no, neither
  stores anything. Neither side needs a running daemon. If it fails, the error says whether the code
  expired, the fingerprints did not match (see [operations.md, "Fingerprint
  mismatch"](operations.md#fingerprint-mismatch)) or the device could not be
  reached (with each transport tried); `entangle diag pair` shows what pairing
  can use on each device. Devices on different networks need `--peer` with the
  address that the code screen prints. If they have no direct path to each
  other, both also need the `iroh` transport, which allows relays (`entangle
  config set mesh.iroh.enabled true`); without it pairing contacts no relay.
- **Copy-paste (`--manual`).** Four text blobs are carried between the devices
  by hand. Use it on air-gapped hosts or where neither mDNS nor QUIC can
  cross. Any `--*-file` blob option also selects it.

Sections 11.1 to 11.5 show the copy-paste channel. The network channel stores
the same result: the peer with its key and name, and a capability token that
authorises remote tasks and streams. There is **no** `--respond`, `--accept` or `--finalize` flag,
and the blobs are not colon-separated; see
`crates/entangle-cli/src/cmd/pair.rs` for the implementation.

### 11.1 Initiator (device A), copy-paste

```bash
entangle pair --manual
```

Output:

```
Generating pairing material...
Code:         632-627  (read aloud — expires in 5 minutes)
Fingerprint:  13b6-3cd6-538d-eeb2
Display name: alice-laptop

Paste this REQUEST blob to the other device's `entangle pair --responder --manual`:

ENT-REQ-eyJpbml0aWF0b3JfcGVlcl9pZCI6WzE5…

Waiting for ACCEPT blob (paste below, then press Enter):
>
```

The pairing screens show the first 16 characters of the fingerprint. Read the
6-digit code aloud to whoever is on device B and send them the
`ENT-REQ-...` blob over whatever out-of-band channel you trust (chat,
AirDrop, a shared file).

### 11.2 Responder (device B)

```bash
entangle pair --responder --manual
```

Output:

```
Paste REQUEST blob (then press Enter):
> ENT-REQ-eyJpbml0aWF0b3JfcGVlcl9pZCI6WzE5…

Initiator:             'alice-laptop'
Initiator fingerprint: 13b6-3cd6-538d-eeb2
Your fingerprint:      3086-5ded-abe8-31b2

Verify with the other device that BOTH fingerprints match what it shows.
Then enter the 6-digit code displayed on the initiator: 632627
✓ Code matches

Paste this ACCEPT blob to the initiator:

ENT-ACC-eyJyZXNwb25kZXJfcGVlcl9pZCI6WzQ4…

Waiting for FINALIZE blob:
>
```

You can type the code with or without the dash —
`entangle pair --responder --manual --code 632627` also works
non-interactively. Send the `ENT-ACC-...` blob back to
the initiator.

### 11.3 Initiator receives the ACCEPT blob

Paste `ENT-ACC-...` at the initiator's "Waiting for ACCEPT blob" prompt. It
verifies the responder's signature and asks you to compare the fingerprints
(`--yes` answers for you):

```
✓ The codes match. The other device is 'bob-desktop'
  Their fingerprint: 3086-5ded-abe8-31b2
  Their SHA-256:     SHA256:5f0c…
  Your fingerprint:  13b6-3cd6-538d-eeb2
  Verify BOTH lines appear, swapped, on the other device.
Do both fingerprints match the other device's screen? [y/N] y

Paste this FINALIZE blob to the other device:

ENT-FIN-eyJzaWduYXR1cmVfaGV4IjoiMTVhNmZk…

Waiting for GRANT blob (the other device prints it after the FINALIZE blob):
>
```

Send the `ENT-FIN-...` blob back to the responder. If you answer no, there is
no FINALIZE blob, and neither device stores anything.

### 11.4 Responder receives the FINALIZE blob

Paste it at the responder's "Waiting for FINALIZE blob" prompt:

```
Paste this GRANT blob to the initiator:

ENT-GRANT-eyJjYXBhYmlsaXR5X3Rva2VuX2hleCI6Ii4uLiJ9

✓ Paired with 'alice-laptop' (13b6-3cd6-538d-eeb2)
✓ added to /home/bob/.entangle/peers.toml
✓ capability tokens exchanged (remote tasks and streams to it are authorised)
```

Paste the `ENT-GRANT-...` blob at the initiator's prompt. It prints `✓ added
to /home/alice/.entangle/peers.toml`, and both devices have the other's public
key and display name in `peers.toml`.

FINALIZE and GRANT carry the capability tokens of the two devices (see
[operations.md §21](operations.md)): whoever gets one can use it only with the
private key of the device it was made for. A device whose GRANT blob never
arrives stores nothing when its command ends without it, and revokes its own
token. To trust plugins *published* by the other device's key, also
run `entangle keyring add <their_public_key_hex> --name <label>` on each side —
pairing and publisher trust are separate keyrings.

### 11.5 Non-interactive / scripted pairing

Every prompt has a file-based flag so pairing can run in CI or across two
terminals on the same machine without hand-copying blobs:

| Flag | Side | Meaning |
|------|------|---------|
| `--responder` | either | act as the responder instead of the initiator |
| `--display-name <NAME>` | either | override the display name (default: `[node] label`, else the host name) |
| `--emit-request-file <PATH>` | initiator | write the REQUEST blob to a file instead of stdout |
| `--consume-accept-file <PATH>` | initiator | read the ACCEPT blob from a file instead of stdin |
| `--emit-finalize-file <PATH>` | initiator | write the FINALIZE blob to a file instead of stdout |
| `--request-file <PATH>` | responder | read the REQUEST blob from a file instead of stdin |
| `--code <CODE>` | responder | pass the 6-digit code non-interactively |
| `--emit-accept-file <PATH>` | responder | write the ACCEPT blob to a file instead of stdout |
| `--consume-finalize-file <PATH>` | responder | read the FINALIZE blob from a file instead of stdin |
| `--emit-grant-file <PATH>` | responder | write the GRANT blob to a file instead of stdout |
| `--consume-grant-file <PATH>` | initiator | read the GRANT blob from a file instead of stdin |
| `--yes` | initiator | do not ask whether the fingerprints match |

Without a terminal the initiator needs `--yes`; compare the fingerprints first.
A `--consume-*-file` option reads its file at once, so the file must exist when
the command gets there; to wait for the other device, leave the option out and
write the blob to the command's stdin.

In the copy-paste channel the blob exchange is manual (copy-paste, a shared
file, or a QR code you generate yourself). See [architecture.md §6.3](architecture.md#63-pairing--the-user-facing-onboarding-flow)
for the protocol and its failure modes.

---

## 12. Beyond this tutorial

This tutorial covers one machine plus pairing. The features below exist but are
not walked through here. Commands and flags are in
[operations.md](operations.md); gaps are in [STATUS.md](../STATUS.md).

| Feature | Where to read |
|---------|---------------|
| Remote one-shot tasks (`entangle compute dispatch`) and streaming tasks (`entangle compute stream`) over `mesh.local`, `mesh.tailscale` and `mesh.iroh` | operations.md §17, §20 |
| Integrity policies (`deterministic`, `semantic-equivalent`, `trusted-executor`) | operations.md, architecture.md §7.5 |
| MCP gateway and `entangle agent run` | operations.md, [agents.md](agents.md) |
| Tier-5 native plugins and the Linux sandbox | architecture.md §3.4, operations.md |
| Capability grants (`entangle perms`) and `entangle security set-max-tier` | operations.md |
| OCI publish and pull (`plugins publish`, `plugins install oci://...`) | operations.md |
| Metrics, traces, `entangle logs`, `entangle trace task`, `entangle diag mesh` | operations.md §14 |
| Backup and restore (`entangle backup`, `entangle restore`) | operations.md §7 |
| `entangle plugins enable` and `disable` | operations.md |
| `entangle config set|get|unset` | operations.md §26 |
| Which transport reaches each peer (`entangle mesh routes`) | operations.md §29 |
| `entangle install`, `entangle uninstall`, `entangle agent host cleanup` | operations.md §30 |
| Publisher keys (`entangle keys gen`) | operations.md §31 |

Not implemented: `Attested` integrity (needs TEE hardware), native Windows,
`entangle upgrade`.

If you encounter an error code not listed in this tutorial, check the full
error reference in [operations.md §6](operations.md#6-reading-entangle-exxxx-error-codes).

---

## Quick Reference

| Command | What it does |
|---------|-------------|
| `entangle init` | Generate identity key and config |
| `entangle version` | Show version and fingerprint |
| `entangle keyring add <public-key-hex> --name <n>` | Trust a publisher |
| `entangle keyring list` | List trusted publishers |
| `entangle plugins build <dir>` | Build + sign a plugin project |
| `entangle plugins load <dir>` | Load a built plugin into the daemon |
| `entangle plugins list` | List loaded plugins |
| `entangle plugins invoke <id> --input <s>` | Call a plugin |
| `entangled run` | Start the background daemon |
| `entangle doctor` | Health check |
| `entangle logs <plugin\|scheduler\|mesh\|daemon> [--follow]` | Read the daemon's log buffers |
| `entangle logs gateway` | Read the audit files of agent sessions |
| `entangle trace task <id>` | Show a dispatched task's span tree |
| `entangle pair` | Show a pairing code and wait (same as `--print-code`) |
| `entangle pair <code>` | Enter the code shown on the other device |
| `entangle pair --manual` | Pair by copy-paste blobs instead of the network |
| `entangle diag pair` | What pairing can use on this host, and the last attempts |
| `entangle config set <key> <value>` | Change a setting (checked as the daemon loads it) |
| `entangle mesh routes` | Which transport reaches each paired device |

---

*Entanglement — see [architecture.md](architecture.md) for deeper reference.*
