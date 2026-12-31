# Entanglement Tutorial

This tutorial walks through the single-machine happy path: installing the
daemon, initializing your identity, building a plugin, loading it, invoking it,
and pairing a second device. Features beyond that (remote tasks, streaming,
agents, tier-5 plugins, OCI) are listed in section 12 and documented in
[operations.md](operations.md). Every command is shown with expected output.

Cross-references to deeper theory live in [docs/architecture.md](architecture.md).

---

## 1. Setup

### Option A — Homebrew (placeholder; not yet published)

```bash
brew tap entanglement-dev/tap
brew install entangled
```

### Option B — Docker (placeholder; not yet published)

```bash
docker pull ghcr.io/entanglement-dev/entangled:latest
docker run --rm -v ~/.entangle:/root/.entangle ghcr.io/entanglement-dev/entangled:latest version
```

### Option C — Build from source (works today)

```bash
git clone https://github.com/thekozugroup/Entanglement
cd Entanglement
cargo install --path crates/entangle-cli      # `entangle` CLI binary
cargo install --path crates/entangle-bin      # `entangled` daemon binary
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

Expected output (paths and the fingerprint differ on your machine):

```
Setting up identity...
  Identity ready at ~/.entangle/identity.key (mode 0600)
  Fingerprint: 0e88-c865-76c1-6122-71a2-96d9-101c-ce35
  Write the fingerprint down: it identifies this device. Back the key up with `entangle backup`.
  Wrote ~/.entangle/config.toml
  Wrote ~/.entangle/peers.toml (empty)
  Wrote ~/.entangle/keyring.toml (empty)

Firewall
init does not change your firewall. If one is on, allow:
  mesh.local      UDP 5353 (mDNS multicast) on the LAN interface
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

Expected output:

```
entangle 0.1.0
identity: a3f9…c7d1          ← fingerprint (first 8 hex chars shown)
config:   ~/.entangle/config.toml
keyring:  1 key(s)
```

The **fingerprint** is the hex-encoded SHA-256 of your Ed25519 public key. It
acts as your publisher ID — every plugin you build is prefixed with it (e.g.
`a3f9c7d1/hash-it@0.1.0`). See [architecture.md §4](architecture.md#4-identity)
for the full identity model.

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

From the workspace root:

```bash
cargo xtask hash-it build
```

Expected output:

```
[xtask] checking wasm32-wasip2 target...
[xtask] building hash-it plugin...
   Compiling blake3 v1.5.1
   Compiling entangle-sdk v0.1.0
   Compiling entangle-hash-it v0.1.0
    Finished release [optimized] target(s) in 8.42s
[xtask] reading identity key from /Users/alice/.entangle/identity.key
[xtask] publisher fingerprint: a3f9…c7d1
[xtask] wrote examples/hash-it/dist/plugin.wasm
[xtask] wrote examples/hash-it/dist/plugin.wasm.sig
[xtask] wrote examples/hash-it/dist/entangle.toml

[xtask] done. dist/:
  plugin.wasm
  plugin.wasm.sig
  entangle.toml  (plugin id: a3f9c7d1/hash-it)

Next steps:
  entangle keyring add a3f9…c7d1 --name self
  entangle plugins load examples/hash-it/dist/
```

If you see `wasm32-wasip2 target not installed`, re-run step 4.1.

---

## 5. Trust Your Publisher Key

Before the broker will accept your locally-built plugin, your own fingerprint
must be in the keyring:

```bash
entangle keyring add a3f9…c7d1 --name self
```

Expected output:

```
added a3f9c7d1... "self"
```

Run `entangle keyring list` at any time to see trusted publishers. See
[architecture.md §5](architecture.md#5-keyring) for the trust model.

---

## 6. Load the Plugin

```bash
entangle plugins load examples/hash-it/dist/ --allow-local
```

Expected output:

```
plugins: verifying signature...  ok
plugins: checking tier constraints...
  tier=2, capabilities=[]  →  ok (zero-capability tier-2 plugin)
plugins: registered a3f9c7d1/hash-it@0.1.0
```

`--allow-local` permits plugins whose manifest `id` was built from a local
keyring entry. In a production flow you would publish to the registry instead.

If you see `ENTANGLE-E0011: unknown publisher`, make sure you ran step 5 first.

---

## 7. Invoke the Plugin

```bash
entangle plugins invoke a3f9c7d1/hash-it@0.1.0 --input "hello"
```

Expected output:

```
9d54da…  (BLAKE3 hex of "hello\n")
```

Pass arbitrary bytes via `--input-file`:

```bash
echo -n "hello" | entangle plugins invoke a3f9c7d1/hash-it@0.1.0 --input-file -
# → ea8f763f29b62a3887c3c3f3f3a9f9d9...  (BLAKE3 of bare "hello", no newline)
```

The plugin writes one log line via the host-provided logging convenience:

```
[hash-it] hash-it: hashing 5 bytes
```

This log appears in `~/.entangle/logs/plugins.log` (or stdout if no daemon is
running).

---

## 8. Inspect Tier Enforcement

Tier 2 enforces that no capabilities in `[capabilities]` exceed what tier 2
permits. `hash-it` declares none, which is always fine. Let's deliberately
break it to see the error.

Edit `examples/hash-it/entangle.toml`, add a line under `[capabilities]`:

```toml
[capabilities]
host.docker-socket = true      # ← this is a tier-4 capability
```

Rebuild and try to load:

```bash
cargo xtask hash-it build
entangle plugins load examples/hash-it/dist/ --allow-local
```

Expected error:

```
Error ENTANGLE-E0042: capability 'host.docker-socket' requires tier >= 4,
  but plugin declares tier = 2.
  Fix: raise [plugin] tier to 4 in entangle.toml, or remove the capability.
```

The broker rejects the bundle before any Wasm executes. Tier enforcement is
purely manifest-driven at load time. See [architecture.md §7](architecture.md#7-tier-model)
for the full tier table.

Revert the change before continuing:

```bash
git checkout examples/hash-it/entangle.toml
cargo xtask hash-it build
entangle plugins load examples/hash-it/dist/ --allow-local
```

---

## 9. Daemon Mode

So far every command ran in-process. For persistent operation — and to support
multi-app plugin sharing — start the daemon:

```bash
# Terminal 1
entangled run
```

Expected output (illustrative — the daemon's exact banner lives in `entangle-bin`):

```
entangled 0.1.0
listening on ~/.entangle/sock
broker: ready
```

In a second terminal, all `entangle` CLI commands transparently talk to the
daemon via the Unix socket:

```bash
# Terminal 2
entangle plugins list
# → a3f9c7d1/hash-it@0.1.0  (tier=2, caps=[])

entangle plugins invoke a3f9c7d1/hash-it@0.1.0 --input "world"
# → <BLAKE3 hex of "world">
```

The daemon keeps the plugin registry in memory for the life of its process.
Persisting the registry across `entangled` restarts (so plugins reload
automatically on the next `entangled run`) is not implemented.
Stopping the daemon (`Ctrl-C`) is graceful, but you currently need to
`entangle plugins load` again after a restart.

### 9.1 Logs and traces

With the daemon running, `entangle logs` reads what a plugin printed and what
the daemon said about it, and `entangle trace task` shows where a dispatched
task spent its time:

```bash
entangle logs hash-it --follow          # a plugin's output and daemon messages about it (Ctrl-C to stop)
entangle logs scheduler --filter StalledEvent
entangle logs daemon --level warn --since 10m

entangle compute dispatch a3f9c7d1/hash-it@0.1.0 --input "world"
# → ...
# → Task: 6f9619ff-8b86-d011-b42d-00c04fc964ff  (entangle trace task 6f96...)
entangle trace task 6f9619ff-8b86-d011-b42d-00c04fc964ff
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

`entangle doctor` runs 13 structured checks and prints one `[ok]`/`[warn]`/
`[fail]`/`[skip]` line per check (see `crates/entangle-cli/src/cmd/doctor.rs`).
Expected output (healthy, daemon not running):

```
[ok]    identity                  Ed25519 keypair, fp a3f9…c7d1
[ok]    identity-perms            mode 0600
[ok]    config                    /home/alice/.entangle/config.toml
[ok]    keyring                   1 trusted publisher(s)
[ok]    peers                     0 trusted peer(s)
[ok]    dir-perms                 mode 0700
[ok]    rust-toolchain            rustc 1.91.0 (...)
[ok]    wasm32-wasip2             installed
[warn]  daemon-reachable          not running (start with `entangled run`) — socket /home/alice/.entangle/sock absent
[skip]  daemon-version-match      skipped (daemon not reachable)
[ok]    OS sandbox                Landlock available
[ok]    disk-space                42.0 GiB free
[skip]  clock-skew                skipped (daemon not reachable)

Summary: 10 ok, 1 warn, 0 fail, 2 skip
```

`warn` does not fail the command; `entangle doctor` only exits non-zero if any
check reports `[fail]` (e.g. a corrupt `identity.key` or a `peers.toml` parse
error). Run `entangled run` in another terminal to turn the two daemon-related
checks green.

---

## 11. Pair a Second Device

Pairing establishes mutual trust-on-first-use (TOFU) between two devices: each
side records the other's Ed25519 public key and display name in
`~/.entangle/peers.toml`, gated by a 6-digit code (read aloud / typed
out-of-band) plus a fingerprint comparison.

There are two channels:

- **Over the network (default).** On device B run `entangle pair
  --print-code` (the older spelling `--responder` still works). It binds a
  QUIC endpoint, announces itself over mDNS and shows a 6-digit code, its
  fingerprint (short and full SHA-256) and a QR code. On device A run
  `entangle pair <code>` (or just `entangle pair` and type the code), pick
  device B from the list if several are waiting (or pass `--peer
  <pubkey-hex>@<host>:<port>`), compare the fingerprints and confirm. Neither
  side needs a running daemon. If it fails, the error says whether the code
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
the same result. There is **no** `--respond`, `--accept` or `--finalize` flag,
and the blobs are not colon-separated; see
`crates/entangle-cli/src/cmd/pair.rs` for the implementation.

### 11.1 Initiator (device A), copy-paste

```bash
entangle pair --manual
```

Output:

```
Generating pairing material...
Code:         123-456  (read aloud — expires in 5 minutes)
Fingerprint:  a3f9…c7d1
Display name: alice-laptop

Paste this REQUEST blob to the other device's `entangle pair --responder --manual`:

ENT-REQ-eyJpbml0aWF0b3JfcGVlcl9pZCI6Ii4uLiJ9

Waiting for ACCEPT blob (paste below, then press Enter):
>
```

Read the 6-digit code aloud to whoever is on device B and send them the
`ENT-REQ-...` blob over whatever out-of-band channel you trust (chat,
AirDrop, a shared file).

### 11.2 Responder (device B)

```bash
entangle pair --responder --manual
```

Output:

```
Paste REQUEST blob (then press Enter):
> ENT-REQ-eyJpbml0aWF0b3JfcGVlcl9pZCI6Ii4uLiJ9

Initiator:             'alice-laptop'
Initiator fingerprint: a3f9…c7d1
Your fingerprint:      b71e…04aa

Verify with the other device that BOTH fingerprints match what it shows.
Then enter the 6-digit code displayed on the initiator: 123456
✓ Code matches

Paste this ACCEPT blob to the initiator:

ENT-ACC-eyJyZXNwb25kZXJfcGVlcl9pZCI6Ii4uLiJ9

Waiting for FINALIZE blob:
>
```

You can type the code with or without the dash —
`entangle pair --responder --manual --code 123456` also works
non-interactively. Send the `ENT-ACC-...` blob back to
the initiator.

### 11.3 Initiator receives the ACCEPT blob

Paste `ENT-ACC-...` at the initiator's "Waiting for ACCEPT blob" prompt. It
verifies the responder's signature and asks you to compare the fingerprints
(`--yes` answers for you):

```
✓ The codes match. The other device is 'bob-desktop'
  Their fingerprint: b71e…04aa
  Their SHA-256:     SHA256:5f0c…
  Your fingerprint:  a3f9…c7d1
  Verify BOTH lines appear, swapped, on the other device.
Do both fingerprints match the other device's screen? [y/N] y

Paste this FINALIZE blob to the other device:

ENT-FIN-eyJzaWduYXR1cmVfaGV4IjoiLi4uIn0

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

✓ Paired with 'alice-laptop' (a3f9…c7d1)
✓ added to /home/bob/.entangle/peers.toml
```

Paste the `ENT-GRANT-...` blob at the initiator's prompt. It prints `✓ added
to /home/alice/.entangle/peers.toml`, and both devices have the other's public
key and display name in `peers.toml`.

FINALIZE and GRANT carry the capability tokens of the two devices (see
[operations.md §21](operations.md)): whoever gets one can use it only with the
private key of the device it was made for. A device whose GRANT blob never
arrives stores nothing when its command ends without it, and revokes its own
token. To trust plugins *published* by the other device's key, also
run `entangle keyring add <their_pubkey_hex> --name <label>` on each side —
pairing and publisher trust are separate keyrings.

### 11.5 Non-interactive / scripted pairing

Every prompt has a file-based flag so pairing can run in CI or across two
terminals on the same machine without hand-copying blobs:

| Flag | Side | Meaning |
|------|------|---------|
| `--responder` | either | act as the responder instead of the initiator |
| `--display-name <NAME>` | either | override the display name (default: hostname) |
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
file, or a QR code you generate yourself). See [architecture.md §6.3](architecture.md#63-pairing--the-user-facing-onboarding-flow) for the
protocol's threat model.

---

## 12. Beyond this tutorial

This tutorial covers one machine plus pairing. The features below exist but are
not walked through here. Commands and flags are in
[operations.md](operations.md); gaps are in [STATUS.md](../STATUS.md).

| Feature | Where to read |
|---------|---------------|
| Remote one-shot tasks (`entangle compute dispatch`) over `mesh.iroh` and `mesh.tailscale`; streaming tasks (`entangle compute stream`, which dials over `mesh.iroh` only) | operations.md |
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
| `entangle keyring add <fp> --name <n>` | Trust a publisher |
| `entangle keyring list` | List trusted publishers |
| `cargo xtask hash-it build` | Build + sign hash-it plugin |
| `cargo xtask hello-world build` | Build + sign hello-world plugin |
| `entangle plugins load <dir/> --allow-local` | Register a built plugin |
| `entangle plugins list` | List registered plugins |
| `entangle plugins invoke <id> --input <s>` | Call a plugin |
| `entangled run` | Start the background daemon |
| `entangle doctor` | Health check |
| `entangle logs <plugin\|scheduler\|mesh\|gateway\|daemon> [--follow]` | Read the daemon's log buffers |
| `entangle trace task <id>` | Show a dispatched task's span tree |
| `entangle pair --print-code` | Show a pairing code and wait (same as `--responder`) |
| `entangle pair <code>` | Enter the code shown on the other device |
| `entangle pair --manual` | Pair by copy-paste blobs instead of the network |
| `entangle diag pair` | What pairing can use on this host, and the last attempts |
| `entangle config set <key> <value>` | Change a setting (checked as the daemon loads it) |
| `entangle mesh routes` | Which transport reaches each paired device |

---

*Entanglement — see [architecture.md](architecture.md) for deeper reference.*
