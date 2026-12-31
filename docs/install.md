# Installing Entanglement

> ## Start here
>
> **There is no published release yet**, so the `curl … | sh` one-liner and the
> Homebrew formula cannot work today — they only ever install prebuilt release
> tarballs, and there are none. Build from source instead:
>
> ```bash
> git clone https://github.com/thekozugroup/Entanglement
> cd Entanglement
> ./scripts/bootstrap.sh
> ```
>
> That needs a Rust toolchain (1.91+). If you would rather not install one, use
> [Docker](#2-docker) instead. Everything else on this page is documented
> honestly as either *works today* or *waiting on a release*.

Entanglement ships two binaries:

| Binary | What it is | Typical use |
|--------|------------|-------------|
| `entangled` | the daemon — runs the kernel and serves JSON-RPC 2.0 over a Unix socket | one long-running process per device |
| `entangle` | the CLI — talks to that daemon | interactive / scripted operator commands |

The configuration, keys and state of both binaries live under `~/.entangle/`
(`config.toml`, `identity.key`, `keyring.toml`, `peers.toml`, and the `sock`
Unix socket). There is **no config-directory flag** — the daemon resolves that
path from `$HOME` (if it is unset, from the user's home directory in the
password database), so whatever runs `entangled` must have the same `$HOME` as
the user running `entangle`.

---

## Which method should I use?

Ordered by what actually works right now.

| # | Method | Works today? | Needs Rust? | Best for |
|---|--------|--------------|-------------|----------|
| 1 | [`scripts/bootstrap.sh`](#1-from-source-recommended-today) (from source) | **Yes** | yes (1.91+) | everyone, right now |
| 2 | [Docker](#2-docker) | **Yes**\* | no (builds in the image) | Linux servers; strongest isolation |
| 3 | [`cargo install --git`](#3-cargo-install---git) | **Yes** | yes (1.91+) | no clone wanted; installs from the default branch |
| 4 | [systemd](#4-systemd-bare-metal-linux) | **Yes**, once you have binaries | either | bare-metal Linux servers |
| 5 | [Install script (`curl \| sh`)](#5-install-script-requires-a-published-release) | **No** — needs a release | no | workstations, once v0.1.0 is cut |
| 6 | [Homebrew](#6-homebrew-requires-a-published-release) | **No** — needs a release | no | macOS / Linuxbrew, once v0.1.0 is cut |

\* Docker needs no release and no host toolchain. The image was built on
x86_64, and its daemon reported healthy with the hardening options of
`docker-compose.yml`. `docker compose up` itself and an arm64 build were not
run for this page. Method 1 was run end to end.

### Supported platforms

Building from source works anywhere the Rust toolchain and Wasmtime do. The
**release** pipeline targets exactly four triples, which is what methods 5 and 6
will consume:

| OS | Architecture | Release target triple |
|----|--------------|-----------------------|
| Linux (glibc) | x86_64 | `x86_64-unknown-linux-gnu` |
| Linux (glibc) | aarch64 | `aarch64-unknown-linux-gnu` |
| macOS | Apple silicon | `aarch64-apple-darwin` |
| macOS | Intel | `x86_64-apple-darwin` |

Windows is WSL2-only in Phase 1 — `entangled run` requires Unix domain sockets
and refuses to start elsewhere. Native AppContainer support is Phase 5. musl
(Alpine) is not a release target; build from source or use the container image.

---

## 1. From source (recommended today)

### The scripted path

[`scripts/bootstrap.sh`](../scripts/bootstrap.sh) is the companion to
`install.sh`: same conventions, same safety bar, but it compiles from your
checkout instead of downloading a release, so it does not need one to exist.

```bash
git clone https://github.com/thekozugroup/Entanglement
cd Entanglement
./scripts/bootstrap.sh --dry-run      # see exactly what it would do
./scripts/bootstrap.sh
```

What it does:

1. Checks that `cargo` and `rustc` exist and that Rust is **1.91 or newer** (the
   workspace MSRV). It never installs a toolchain for you — it points you at
   <https://rustup.rs>. The workspace and every bundled plugin pin exactly
   **1.91.1** in `rust-toolchain.toml`; with rustup, cargo selects (and if
   needed downloads) that toolchain by itself. Without rustup any rustc 1.91+
   builds the two binaries; building a plugin from the catalog
   (`plugins install NAME`, `quickstart`) with a compiler other than 1.91.1
   prints an `ENTANGLE-E0943` warning and goes on, while
   `entangle plugins build` of your own project refuses until the pin and
   the compiler agree (see docs/plugin-authoring.md).
2. Checks for the **`wasm32-wasip2`** target that plugins compile to, and offers
   to add it with `rustup target add wasm32-wasip2`. The two binaries build fine
   without it; you only need it to compile plugins. It will not touch your
   toolchain unprompted — when stdin is not a terminal it prints the command and
   moves on.
3. Runs `cargo install --path crates/entangle-cli --locked` and the same for
   `crates/entangle-bin`, installing `entangle` and `entangled`.
4. Smoke-tests the result with `entangle --version`.
5. Warns if the install directory is not on your `PATH`, or if a different
   `entangle` earlier on your `PATH` would win.
6. Runs `entangle init` **only if `~/.entangle/identity.key` does not exist.**
   If you already have an identity it says so and leaves it completely alone —
   overwriting it breaks every pairing you have and the old private key is
   unrecoverable.

Like `install.sh`, it **never calls `sudo`**, never edits your shell rc files,
and refuses to run as root unless you pass `--allow-root`.

### Options

```
--prefix DIR        Install prefix; binaries land in DIR/bin. If DIR ends in
                    /bin its parent is used (cargo appends "bin" itself).
                    Default: $PREFIX, else $CARGO_HOME, else $HOME/.cargo
                    (=> $HOME/.cargo/bin)
--clone-to DIR      git clone the repo into DIR first, then build there.
                    Refuses to write into a non-empty directory.
--cli-only          Install only the `entangle` CLI.
--daemon-only       Install only the `entangled` daemon.
--add-wasm-target   Add wasm32-wasip2 without asking.
--skip-wasm-target  Do not check for or add wasm32-wasip2.
--skip-init         Do not run `entangle init` at the end.
--dry-run           Print every command that would run; change nothing.
--allow-root        Permit running as root (refused by default).
--force             Pass --force to cargo install (rebuild/reinstall).
-h, --help          Show help.
```

Because it needs the `crates/` tree, `bootstrap.sh` **cannot be piped from
curl** the way `install.sh` can. If you have no checkout yet it can make one:

```bash
curl -fsSLO https://raw.githubusercontent.com/thekozugroup/Entanglement/main/scripts/bootstrap.sh
sh bootstrap.sh --clone-to ~/src/Entanglement
```

### The manual path

Exactly what the script automates, if you would rather drive it yourself:

```bash
git clone https://github.com/thekozugroup/Entanglement
cd Entanglement

# Both binaries into ./target/release/
cargo build --release --workspace --bins --locked

# Or install them onto your PATH (~/.cargo/bin by default)
cargo install --path crates/entangle-cli --locked   # installs `entangle`
cargo install --path crates/entangle-bin --locked   # installs `entangled`
```

Note the crate-name / binary-name split, which matters for `cargo uninstall`:

| Package (crate) | Binary it installs |
|-----------------|--------------------|
| `entangle-cli` | `entangle` |
| `entangle-bin` | `entangled` |

To build plugins you also need the WASM target and an identity key to sign with:

```bash
rustup target add wasm32-wasip2
entangle init                       # once: creates the key (see "First run")
cargo xtask hello-world build       # builds + signs the bundled example
```

A release build of this workspace compiles Wasmtime and Iroh; budget several GB
of disk and a few minutes of CPU on a first build.

See [`CONTRIBUTING.md`](../CONTRIBUTING.md) for the full dev loop and
[`docs/tutorial.md`](./tutorial.md) for a hands-on walkthrough.

---

## 2. Docker

The container image is the recommended Linux server path, and the only path that
needs **no Rust toolchain on your machine** today — the toolchain lives in the
builder stage. It builds both binaries and runs `entangled` as a non-root
`entangle` user with `HOME=/var/lib/entangle`, so all state lands in
`/var/lib/entangle/.entangle/`.

Note there is **no published image to pull yet** either (`publish-release.yml`
pushes it to GHCR when a release is published, not when a tag is pushed), so build
it locally. The local image has a name on `localhost`, so Docker never looks for it
in a public registry.

Both stages of [`docker/Dockerfile`](../docker/Dockerfile) use Debian trixie
(glibc 2.41), and the build ends by running `entangle --version` and
`entangled --version` as the `entangle` user.

### docker compose

```bash
git clone https://github.com/thekozugroup/Entanglement
cd Entanglement
docker compose -f docker/docker-compose.yml build
# Before the first start: identity, keyring and config.toml in the volume
docker compose -f docker/docker-compose.yml run --rm --entrypoint entangle entangled init --non-interactive
docker compose -f docker/docker-compose.yml up
docker compose -f docker/docker-compose.yml down          # stop
docker compose -f docker/docker-compose.yml down -v       # stop + delete state
```

The compose service is hardened: `read_only: true`, `cap_drop: [ALL]`,
`no-new-privileges`, a 16 MB tmpfs `/tmp`, and a named `entangle-data` volume
for the only writable path the daemon needs.

`docker-compose.yml` sets `network_mode: host` so `mesh.local` mDNS discovery
reaches the LAN. That works on **Linux hosts only**; on Docker Desktop for Mac
"host" is the VM's network, not your Mac's. See
[`docker/README.md`](../docker/README.md) for details and workarounds.

### Plain docker build / run

From the **repository root** (the build context needs `crates/` and `Cargo.lock`):

```bash
docker build -f docker/Dockerfile -t localhost/entangle:dev . &&
# Before the first start: identity, keyring and config.toml in the volume
docker run --rm \
  --pull=never \
  -v ent:/var/lib/entangle \
  --entrypoint entangle \
  localhost/entangle:dev init --non-interactive &&
docker run -d \
  --name entangled \
  --pull=never \
  -v ent:/var/lib/entangle \
  localhost/entangle:dev
```

The image's `ENTRYPOINT` is `entangled` with a default command of `run`, so the
container starts the daemon with no extra arguments. The image publishes no
ports. With `[mesh] transports = ["local"]` (what `entangle init
--non-interactive` writes) and `[metrics]` off, the daemon opens no TCP port:
RPC is on its Unix socket and discovery uses mDNS. Once a peer is paired it
also opens one UDP port for work from that peer (`[scheduler] bind`, random by
default). Adding `iroh` or `tailscale` to `transports`, or setting `[metrics]
enabled = true`, opens a UDP or TCP port at once. mDNS does not cross Docker's
bridge network: to find other nodes on the LAN, add `--network host`.

The daemon reads `config.toml` when it starts. If you run `init` in a container
that already runs, restart it afterwards (`docker restart entangled`): without
the file the daemon has no transports.

Run CLI commands inside the container (they share the volume, hence the same
`~/.entangle`):

```bash
docker exec -it entangled entangle doctor
docker exec -it entangled entangle mesh status
```

Both the image `HEALTHCHECK` and the compose `healthcheck` run
`entangled status`, which round-trips a `version` RPC over the socket — unlike
`entangle doctor`, it exits non-zero when the daemon is dead or wedged.

### Published image (after a release)

Publishing a release ([`docs/release/publishing.md`](./release/publishing.md)) also
pushes a multi-arch (`linux/amd64`, `linux/arm64`) image with SBOM and provenance.
A pushed tag alone does not. Once v0.1.0 is published:

```bash
docker pull ghcr.io/thekozugroup/entanglement:<version>
```

The image is **not signed**, and neither are its SBOM and provenance. Only the
release archives carry the two signatures that `entangle release verify` checks.
If you need that check, install from an archive.

---

## 3. `cargo install --git`

No clone required — cargo fetches the default branch and builds it:

```bash
cargo install --git https://github.com/thekozugroup/Entanglement entangle-cli   # the `entangle` CLI
cargo install --git https://github.com/thekozugroup/Entanglement entangle-bin   # the `entangled` daemon
```

Package names are `entangle-cli` / `entangle-bin`; the binaries they install are
`entangle` and `entangled`. Add `--locked` to build against the committed
`Cargo.lock`.

This installs whatever is on the default branch, not a released version, so it
moves as the branch moves. For a pinned build use `--tag` or `--rev` once tags
exist, or [method 1](#1-from-source-recommended-today).

> **Previously broken, now fixed.** Until recently this failed with
> `failed to update submodule 'tools/graphify' — no URL configured`: the repo
> carried a gitlink with no `.gitmodules` entry, and `cargo install --git`
> always runs a submodule update. Plain `git clone` tolerated it, which is why
> building from a clone kept working. The stale gitlink has been removed. If you
> hit this error, you are on an older commit — update and retry.

---

## 4. systemd (bare-metal Linux)

[`packaging/entangled.service`](../packaging/entangled.service) is a hardened
unit: dedicated `entangle` user, `StateDirectory=entangle` at mode 0700,
`ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, empty capability bounding
set, `SystemCallFilter=@system-service`, and `RestrictAddressFamilies` limited
to `AF_UNIX`/`AF_INET`/`AF_INET6`/`AF_NETLINK` (the last three are for mDNS).

Get the binaries first (method 1 above — `bootstrap.sh` installs into your
user prefix, so copy them out of `~/.cargo/bin` or `./target/release/`), then:

```bash
sudo useradd --system --user-group --home /var/lib/entangle entangle
sudo install -m0755 target/release/entangled /usr/local/bin/entangled
sudo install -m0755 target/release/entangle  /usr/local/bin/entangle
sudo install -m0644 packaging/entangled.service /etc/systemd/system/
sudo systemctl daemon-reload

# Before the first start: identity, keyring and config.toml
sudo install -d -m0700 -o entangle -g entangle /var/lib/entangle
sudo -u entangle env HOME=/var/lib/entangle entangle init --non-interactive

sudo systemctl enable --now entangled
```

The daemon reads `config.toml` when it starts. After a later `init` or
`entangle config set`, run `sudo systemctl restart entangled`.

Check on it:

```bash
systemctl status entangled
journalctl -u entangled -f
```

`Environment=HOME=/var/lib/entangle` in the unit names the state directory: the
daemon has no config-dir flag, and without `HOME` it would use the home
directory of the user in the password database. State therefore lives in
`/var/lib/entangle/.entangle/`. To run CLI commands against that daemon, run
them as the `entangle` user:

```bash
sudo -u entangle env HOME=/var/lib/entangle entangle doctor
sudo -u entangle env HOME=/var/lib/entangle entangle mesh status
```

> `MemoryDenyWriteExecute` is deliberately **not** set: the daemon embeds the
> wasmtime JIT, which needs to map executable pages.

---

## 5. Install script (requires a published release)

> **Not usable yet.** This project has **zero published releases**, so there is
> no tarball to download. Run today, the script exits non-zero and points you
> back at methods 1 and 2. Everything below becomes correct when `v0.1.0` is
> published. A pushed tag only creates a draft, which the script cannot see: see
> [`docs/release/publishing.md`](./release/publishing.md).

```bash
curl -fsSL https://raw.githubusercontent.com/thekozugroup/Entanglement/main/scripts/install.sh | sh
```

Prefer to read before you run (always a good habit for `curl | sh`):

```bash
curl -fsSLO https://raw.githubusercontent.com/thekozugroup/Entanglement/main/scripts/install.sh
less install.sh
sh install.sh
```

What it will do:

1. Detects your OS and CPU and maps them to one of the four release targets
   above (Rosetta-translated shells on Apple silicon are detected and get the
   native `aarch64` build).
2. Resolves the latest release tag, or takes the one you passed with `--version`.
   When a newer version is installed than the latest release, it stops before the
   download: an older version is only installed when you name it.
3. Downloads `entanglement-<tag>-<target>.tar.gz` **and** its `.sha256`.
4. Verifies the SHA-256 digest. On a mismatch it deletes the archive and exits
   non-zero.
5. With `cosign` on `PATH`, downloads `<tarball>.sigstore` and verifies that the
   release workflow signed the tarball when it ran on the requested tag. A
   missing or rejected signature, or a bundle without a certificate, stops the
   install. **Without `cosign` only the
   checksum is verified**, and the script says so. The checksum is downloaded
   from the same release as the tarball, so it detects a damaged download, not a
   replaced release. With `--require-signature` it stops without `cosign`, before
   the download. Use that in scripts, and under `sudo`, which can hide a `cosign`
   that your own `PATH` finds. `cosign` must be 2.4.2 or newer; an older one cannot
   read the signature bundles, and the script stops. Nothing is extracted before
   these checks pass.
6. Copies both binaries into a lock directory in the destination,
   `.entangle-install.lock`, and requires `entangle --version` and
   `entangled --version` to report the requested version.
7. Renames both into `$HOME/.local/bin` (or your `--prefix`). If that fails, or
   the script gets `HUP`, `INT`, `QUIT`, `PIPE` or `TERM`, the previous files are
   put back.

It does nothing when both binaries already report the requested version, and then
checks nothing else about them. With `--require-signature` it downloads, verifies
and installs that version again, because the signature of installed files cannot
be checked.

The Ed25519 release signature is not checked by the installer: see
[Verify the release yourself](#verify-the-release-yourself).

If the script is killed with `SIGKILL` or the machine loses power, the lock
directory stays and the next run refuses to start. Check `entangle --version`
and `entangled --version`; if one fails or is wrong, copy the files in
`.entangle-install.lock/previous` back into the bin directory. Then remove the
lock directory.

### Options

```
--version X.Y.Z     Install a specific release (default: latest).
                    The leading "v" is optional. Without it, a newer
                    installed version is not replaced.
--prefix DIR        Install prefix. If DIR ends in /bin it is used verbatim,
                    otherwise "/bin" is appended.
                    Default: $PREFIX, else $HOME/.local  (=> $HOME/.local/bin)
--dry-run           Print the resolved platform, URLs and destination; download
                    and install nothing.
--require-signature Stop when cosign is not installed, instead of checking only
                    the checksum. A version that is already installed is
                    installed again. ENTANGLE_INSTALL_REQUIRE_SIGNATURE=1 does
                    the same.
--allow-root        Permit running as root (refused by default).
--force             Reinstall even when that version is already present.
-h, --help          Show help.
```

`--dry-run` works today and is a useful way to check platform detection — with
no release to resolve it substitutes a `vX.Y.Z` placeholder and tells you so.

Two behaviours worth knowing about:

- **It never calls `sudo`.** If the target directory is not writable it tells
  you so and exits. Installing into `/usr/local/bin` means either making that
  directory writable by you, or running the script yourself under `sudo` with
  `--allow-root`.
- **It refuses to run as root** unless you pass `--allow-root`, so a piped
  one-liner cannot quietly scatter root-owned binaries across a shared prefix.

If `$HOME/.local/bin` is not on your `PATH`, the script prints the line to add:

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.profile
```

### Verify the release yourself

Every release tarball is signed with cosign (keyless / sigstore, with SLSA
build provenance) and with the offline Ed25519 release key, and has SHA-256 and
BLAKE3 sidecars. A release without the `.ed25519` files did not go through
[`publish-release.yml`](./release/publishing.md): do not install it.
[`scripts/verify-release.sh`](../scripts/verify-release.sh) checks a downloaded
tarball and fails when it cannot check the cosign signature.

```bash
TAG=v0.1.0
TARGET=x86_64-unknown-linux-gnu
BASE="https://github.com/thekozugroup/Entanglement/releases/download/${TAG}"
TARBALL="entanglement-${TAG}-${TARGET}.tar.gz"

# From a repository checkout. Each step runs only if the one before succeeded.
curl -fsSLO "${BASE}/${TARBALL}" &&
  curl -fsSLO "${BASE}/${TARBALL}.sha256" &&
  curl -fsSLO "${BASE}/${TARBALL}.b3" &&
  curl -fsSLO "${BASE}/${TARBALL}.sigstore" &&
  curl -fsSLO "${BASE}/${TARBALL}.ed25519" &&
  ./scripts/verify-release.sh "${TARBALL}" &&
  tar -xzf "${TARBALL}" &&
  mkdir -p ~/.local/bin &&
  install -m0755 "entanglement-${TAG}-${TARGET}/entangle"  ~/.local/bin/ &&
  install -m0755 "entanglement-${TAG}-${TARGET}/entangled" ~/.local/bin/
```

Without an `entangle` program, `verify-release.sh` cannot check the Ed25519
signature and says so. If you have one that you already trust, give the script that
program and the release public key:

```bash
ENTANGLE=/path/to/trusted/entangle ./scripts/verify-release.sh --release-key HEX "${TARBALL}"
```

`HEX` is the line `Public key (hex)` under "Production records" in
[`docs/governance/key-ceremony.md`](./governance/key-ceremony.md) on the `main`
branch. There is no such record before the first release.

`verify-release.sh` needs `bash`, `sha256sum` or `shasum`, and `cosign` 2.4.2 or
newer:

- It compares the SHA-256 of the file you name with the digest in
  `<tarball>.sha256`. The file name inside the sidecar is not used.
- It requires `cosign` and `<tarball>.sigstore`, a Sigstore bundle with a
  certificate. The certificate identity is
  pinned to the release workflow run on one tag, taken from the file name
  `entanglement-<tag>-<target>.tar.gz`, so an older release renamed to a newer
  version fails. Pass `--tag vX.Y.Z` for a file with another name.
- It checks BLAKE3 when `<tarball>.b3` and `b3sum` are present, and says when
  it did not.
- It checks the Ed25519 release signature with `entangle release verify` when
  `<tarball>.ed25519` and an `entangle` binary are present, and says when it did
  not. That needs the release public key, either in your release keyring
  (`entangle release key add`) or as `--release-key <hex>`; without the key the
  script fails. With `--release-key`, or when `~/.entangle/release-keyring.toml`
  exists, a missing `.ed25519` file or `entangle` binary is a failure too.
  `--without-release-key` leaves this check out. Set `ENTANGLE` to choose the
  binary, and use one you already trust, not one from the tarball being verified.

A run without the Ed25519 check is weaker than `entangle release verify`, which
requires both signatures.

---

## 6. Homebrew (requires a published release)

> **Not usable yet**, for two reasons: there is no release tarball to pour
> from, and the formula in this repo is still a template whose `version` and
> four `sha256` values are literal `PLACEHOLDER_*` strings. It deliberately
> fails loudly rather than installing something unverified. The tap
> (`homebrew-entanglement`) is populated when a release is cut.

```bash
brew install thekozugroup/entanglement/entangle
brew services start entangle      # runs `entangled run` in the background
```

The formula source lives at
[`packaging/homebrew/entangle.rb`](../packaging/homebrew/entangle.rb) and is
copied into the tap when a release is cut. It installs both binaries from the
prebuilt release tarball (no Rust toolchain needed), generates shell completions
from the binary itself, and defines a `service` block so `brew services` can
supervise the daemon.

The service intentionally runs as your user with your normal `$HOME`, because
`entangled` and `entangle` must agree on `~/.entangle`. Run `entangle init`
once before starting the service.

```bash
brew services stop entangle
brew services restart entangle
```

---

## First run

`bootstrap.sh` does this step for you when you have no identity yet. To do it by
hand:

```bash
entangle install                   # first run: init if needed, the wrapper question, agent-config checksums
entangle init                      # just the wizard (label, single/multi-node, transports, tier, identity)
entangle init --headless           # ask nothing: transports=local, max_tier=5, new identity
entangle init --headless --single-node --label ci-box
entangle init --headless --transport tailscale --label lab    # checks the tailnet first
```

`entangle install` runs `init` when there is no identity yet, asks whether to
install the shell wrappers that warn when an agent host runs outside
Entanglement (`--wrapper` / `--no-wrapper` answer it), and records checksums of
your own agent config files so `entangle uninstall` can show they were never
modified. The wizard asks plain one-line questions (it works on `TERM=dumb`,
with a screen reader and with stdin piped) and honours `NO_COLOR`. Choosing
`mesh.tailscale` checks `tailscale` first (installed, at least 1.62.0, logged
in, online; several profiles need confirming) and fails with a specific exit
code otherwise. `init` never changes your firewall: it prints the ports to
open. See [operations.md §27](operations.md#27-first-run-entangle-init) for
every flag and exit code.

`init` creates `~/.entangle/` at mode 0700 containing:

| File | Mode | Contents |
|------|------|----------|
| `identity.key` | 0600 | your Ed25519 device identity (never share it) |
| `config.toml` | 0644 | `[node] label`; `[mesh] transports`, `multi_node` (and `[mesh.tailscale]` when chosen); `[security] max_tier_allowed` |
| `keyring.toml` | 0600 | trusted publisher keys |
| `peers.toml` | 0600 | the trusted-peer allowlist (empty: pair a device with `entangle pair --print-code`) |

Change any setting later with `entangle config set <key> <value>`
(`entangle config get` lists them), e.g. `entangle config set
mesh.tailscale.enabled true`.

`init` is idempotent: with all four files present it prints
`Already initialized` and changes nothing. Importing a *different* key over an
existing `identity.key` prompts for confirmation and backs the old one up first.

Then start the daemon and check your work:

```bash
entangled run                 # foreground (Phase 1 has no daemonize mode)

# in another terminal
entangle doctor               # identity, config, keyring, peers, daemon reachability
entangle version              # CLI + crate + daemon versions
entangle mesh status
entangle plugins list
```

`entangle doctor` exits 0 even when the daemon is down — it reports that as a
warning. Use `entangled status` when you need a hard up/down check (that is what
the container healthcheck uses).

Optional shell completions:

```bash
entangle completions bash > ~/.local/share/bash-completion/completions/entangle
entangle completions zsh  > "${fpath[1]}/_entangle"
entangle completions fish > ~/.config/fish/completions/entangle.fish
```

`entangle completions` also accepts `powershell` and `elvish`.

### Your first plugin

Loaded plugins live in the daemon. Start it in a second terminal and leave it
running:

```bash
entangled run
```

Then run these commands inside the clone:

```bash
rustup target add wasm32-wasip2                 # once
cargo xtask hello-world build                   # prints your public key and the next steps
entangle keyring add <PUBLIC_KEY_HEX> --name self
entangle plugins load examples/hello-world/dist
entangle plugins invoke hello-world --input world
```

The keyring takes the public key (64 hex characters); a plugin id starts with
the fingerprint (32 hex characters). The build prints both.

Without a daemon, this loads the package and runs it once:

```bash
entangle --allow-local compute dispatch hello-world \
  --plugin-dir examples/hello-world/dist --input world
```

`entangle quickstart` does the whole way with one command: it builds, signs,
loads and runs a plugin of the catalog. `entangle plugins new <name>` scaffolds a
plugin project that builds and loads as it is, and `entangle plugins build <dir>`
builds and signs any plugin directory, not only the examples of this repository.
The directory `plugins/` of the clone holds more plugins: `entangle plugins
available` lists them and `entangle plugins install <name>` builds, signs and loads
one. Outside the clone, name the directory with `--catalog` or `$ENTANGLE_CATALOG`,
or copy it to `~/.entangle/catalog`. `entangle plugins --help` lists all plugin
commands. A walkthrough with the output of each step is in
[`tutorial.md`](./tutorial.md).

---

## Upgrading

| Installed with | Upgrade |
|----------------|---------|
| `bootstrap.sh` | `git pull && ./scripts/bootstrap.sh --force` |
| source (manual) | `git pull && cargo install --path crates/entangle-cli --locked --force` (and `entangle-bin`) |
| Docker | `docker compose -f docker/docker-compose.yml up --build -d` |
| systemd | install the new binaries, then `sudo systemctl restart entangled` |
| install script | re-run it (add `--force` to reinstall the same version) — *after a release exists* |
| Homebrew | `brew update && brew upgrade entangle` — *after a release exists* |

Stop the daemon before replacing its binary on disk; the install script's atomic
rename keeps a running process safe, but the new code only takes effect after a
restart.

---

## Uninstall

First let `entangle` clean up after itself:

```bash
entangle uninstall            # wrappers, leftover agent sessions, verify your agent configs
entangle uninstall --purge    # also delete ~/.entangle (asks you to type `purge`; --yes skips)
```

`entangle uninstall` removes the shell wrappers, deletes every per-session
agent config directory (`entangle agent host cleanup --all`), and compares
your `~/.claude/settings.json`, Codex's `config.toml` (in `$CODEX_HOME`, default
`~/.codex`) and OpenCode's configs (its global directory, `~/.opencode` and
`$OPENCODE_CONFIG_DIR`) with the checksums `entangle install` recorded, reporting any that changed
(Entanglement never writes them). It keeps `~/.entangle` unless
`--purge`, which refuses while the daemon is running. It does not remove the
binaries or a service unit: do that as below.

Removing the binaries never removes your identity or config — that is a
separate, deliberate step.

**Built from source (`bootstrap.sh` or `cargo install --path`)** — uninstall by
*package* name, not binary name:

```bash
cargo uninstall entangle-cli      # removes the `entangle` binary
cargo uninstall entangle-bin      # removes the `entangled` binary
```

If you used `--prefix`/`--root`, point cargo at the same place, or just delete
the two files:

```bash
cargo uninstall --root "$HOME/.local" entangle-cli entangle-bin
# or
rm -f ~/.cargo/bin/entangle ~/.cargo/bin/entangled
```

A `cargo build` (rather than `cargo install`) leaves nothing on your `PATH`;
`rm -rf target/` reclaims the disk.

**Install script / manual tarball:**

```bash
rm -f ~/.local/bin/entangle ~/.local/bin/entangled
# or wherever you pointed --prefix
```

**Docker:**

```bash
docker compose -f docker/docker-compose.yml down -v   # -v also deletes the state volume
# or, for a plain `docker run`:
docker rm -f entangled
docker volume rm ent
docker rmi localhost/entangle:dev
```

**Homebrew:**

```bash
brew services stop entangle
brew uninstall entangle
```

**systemd:**

```bash
sudo systemctl disable --now entangled
sudo rm /etc/systemd/system/entangled.service
sudo systemctl daemon-reload
sudo rm -f /usr/local/bin/entangled /usr/local/bin/entangle
sudo rm -rf /var/lib/entangle      # deletes the daemon's identity and config
sudo userdel entangle
```

**Finally, the state directory** (this destroys your device identity; every
device you have paired with will no longer recognise you):

```bash
entangle uninstall --purge   # before removing the binaries; or by hand:
rm -rf ~/.entangle
```

Also worth reclaiming after a source build:

```bash
rustup target remove wasm32-wasip2   # if you added it only for this project
```

---

## Troubleshooting

### Install-time

**`error: could not resolve a release to download`** (from `install.sh`) — with
"has no published release" this is the expected result today: use
[method 1](#1-from-source-recommended-today) or [method 2](#2-docker). With "the
request for the latest release failed", the script could not reach GitHub; the
error of `curl` or `wget` is printed above it.

**`error: the latest release is X, but entangle Y is installed, which is newer`**
(from `install.sh`) — if you want the older release, name it with `--version X`. If
you did not expect this, look at the release page first.

**`cosign X is too old`** (from `install.sh` or `verify-release.sh`) — update
`cosign` to 2.4.2 or newer.

**`error: failed to update submodule 'tools/graphify'`** (from
`cargo install --git`), or **`fatal: no submodule mapping found in .gitmodules for
path 'tools/graphify'`** (from `git submodule update`) — you are on an older commit.
Update; see [method 3](#3-cargo-install---git).

**`Rust X.Y.Z is too old`** (from `bootstrap.sh`) — the workspace MSRV is
**1.91** because iroh 1.0 requires it. With rustup, `rust-toolchain.toml`
(which pins exactly 1.91.1) fetches the right toolchain automatically;
otherwise `rustup toolchain install 1.91.1` or install rustup from
<https://rustup.rs>.

**`no Rust toolchain found`** (from `bootstrap.sh`) — install rustup, or use
[Docker](#2-docker), which needs no toolchain on the host.

**`this script must be run from inside an Entanglement checkout`** — you piped
`bootstrap.sh` from curl, or ran a copy from outside the repo. It compiles from
source, so it needs the `crates/` tree. Either clone first, or pass
`--clone-to DIR`.

**`refusing to run as root`** — intended, in both scripts. Re-run as your normal
user, or pass `--allow-root` if you are scripting a container image build.

**The build dies partway through** — a release build of this workspace compiles
Wasmtime and Iroh and wants several GB of disk plus real RAM. On a small VM,
`cargo build --release -j2` (or `CARGO_BUILD_JOBS=2`) trades wall time for peak
memory. Expect roughly 10 minutes for a cold release build of the CLI on a
modest machine; the daemon reuses most of that work.

**`warning: package 'spin v0.9.8' in Cargo.lock is yanked in registry
'crates-io', consider running without --locked`** — a warning, not an error, and
the build succeeds. Keep `--locked`: it is what makes the build reproducible and
matches what CI and `docker/Dockerfile` do. Do not drop it to silence this.

**`brew install` fails on a `PLACEHOLDER_SHA256_*` string** — intended. The
formula is a template until a release fills in its `version` and four digests;
see [method 6](#6-homebrew-requires-a-published-release).

**`SHA-256 MISMATCH`** — the installer deletes the archive and installs nothing.
Retry once (a truncated download looks the same); if it persists, treat it as a
supply-chain issue and report it at
<https://github.com/thekozugroup/Entanglement/security/advisories/new>.

### Run-time

**`entangle: command not found`** — the install directory is not on your `PATH`.
For a source install that is `~/.cargo/bin`; for the install script,
`~/.local/bin`. Add it:

```bash
echo 'export PATH="$HOME/.cargo/bin:$PATH"' >> ~/.profile
```

**Another `entangle` wins** — an older copy is earlier on your `PATH`. Both
scripts warn about this. Find it with `command -v entangle` and remove it, or
reorder `PATH`.

**`error: daemon not running at ~/.entangle/sock`** — start it with
`entangled run`. `--allow-local` runs a throwaway in-process kernel instead (no
persistent state; testing only). It starts with no plugin loaded, so it does not
serve `plugins invoke` or `plugins unload`.

**Daemon fails to start or uses another state directory under systemd or
Docker** — almost always `$HOME`. The daemon resolves `~/.entangle` from
`$HOME`, and from the password database if it is unset; the unit sets
`Environment=HOME=/var/lib/entangle` and the image sets
`ENV HOME=/var/lib/entangle` for exactly this reason. Don't remove them.

**GLIBC version errors on Linux** — the release binaries need glibc 2.35 or
later (Ubuntu 22.04, Debian 12). On older distros or on musl (Alpine), use the
container image or build from source.

**Peers are not discovered** — if `entangle mesh status` shows no active transport,
the daemon started before `config.toml` existed (`entangle init` writes it) or the
file lists none: restart the daemon after `init`. Automatic discovery is mDNS on the LAN
(`mesh.local`) and, with `mesh.tailscale` enabled, probing of the online
tailnet peers. `mesh.iroh` peers are not discovered; list them in
`[scheduler] peers`. Under Docker it needs `network_mode: host` on a Linux host;
Docker Desktop for Mac cannot bridge mDNS to your LAN.

For the full operator runbook — config schema, error codes, backup/restore —
see [`docs/operations.md`](./operations.md).

---

## What a `v0.1.0` release unblocks

Pushing a `v0.1.0` tag creates a draft. Publishing that draft
([`docs/release/publishing.md`](./release/publishing.md)) turns on:

- `curl … | sh` via [`scripts/install.sh`](../scripts/install.sh) — the script is
  already correct and only fails today because tag resolution finds nothing.
- Homebrew, after a further step by hand: a maintainer puts `version` and the four
  `sha256` values into
  [`packaging/homebrew/entangle.rb`](../packaging/homebrew/entangle.rb) and copies
  it into the tap (`docs/release/publishing.md`, "After publishing").
- `docker pull ghcr.io/thekozugroup/entanglement:<version>`.
- `scripts/verify-release.sh` against real `.sha256` / `.b3` / `.sigstore`
  sidecars. The release workflow does not produce `.ed25519` files; the holder
  of the release key adds them (`docs/governance/key-ceremony.md`).
