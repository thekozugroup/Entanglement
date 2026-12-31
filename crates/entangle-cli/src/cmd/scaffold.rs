//! `entangle plugins new` — scaffold a ready-to-build plugin project.
//!
//! The generated project builds and loads with **no boilerplate editing**:
//!
//! ```text
//! <name>/
//!   Cargo.toml     cdylib crate-type, wasm-sized release profile, SDK dependency
//!   entangle.toml  manifest with a documented tier + capability table
//!   src/lib.rs     a working `run` wired up by `entangle_plugin!`
//!   README.md      the exact build/sign/load/invoke commands for this plugin
//!   rust-toolchain.toml   the exact Rust release in use (builds need the pin)
//!   .gitignore     target/ and dist/ (Cargo.lock is deliberately NOT ignored:
//!                  `entangle plugins build` requires it, see ATC-PKG-3)
//! ```
//!
//! With `--native` the project is instead a dependency-free Rust **binary**
//! (tier 4–5): `src/main.rs` implements the stdin/stdout frame protocol the
//! daemon speaks to sandboxed native plugins, and `entangle.toml` declares
//! `runtime = "native"`.
//!
//! # Why the SDK dependency is a choice
//! A generated project cannot use `path = "../../crates/entangle-sdk"` — that
//! only resolves inside this repository. [`SdkSource`] models the three real
//! options (crates.io, git, local path) and [`SdkSource::resolve_auto`] picks
//! the one that actually works on the machine running the command. See
//! `docs/plugin-authoring.md` for the tradeoffs.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use entangle_types::plugin_id::is_valid_name;

use crate::cmd::package::PUBLISHER_PLACEHOLDER;

/// Upstream repository, used for the `git` SDK source.
pub const REPO_URL: &str = env!("CARGO_PKG_REPOSITORY");

/// Version requirement written for the crates.io SDK source.
pub const SDK_VERSION_REQ: &str = "0.1";

/// Environment variable that points `--sdk auto` at a local checkout.
pub const SDK_PATH_ENV: &str = "ENTANGLE_SDK_PATH";

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

/// Options for [`run`].
#[derive(Debug, Clone)]
pub struct NewOptions {
    /// Plugin name — also the crate name. Must match `^[a-z][a-z0-9-]{0,62}$`.
    pub name: String,
    /// Directory to create. Defaults to `./<name>`.
    pub path: Option<PathBuf>,
    /// Declared tier (1..=3 for wasm plugins, 4..=5 for native ones).
    pub tier: u8,
    /// Scaffold a native (subprocess) plugin instead of a wasm component.
    pub native: bool,
    /// Manifest description.
    pub description: Option<String>,
    /// SDK dependency source spec — see [`SdkSource::parse`].
    pub sdk: String,
    /// Overwrite files that already exist.
    pub force: bool,
    /// Do not run `cargo generate-lockfile` after scaffolding.
    pub no_lockfile: bool,
}

// ---------------------------------------------------------------------------
// SDK dependency source
// ---------------------------------------------------------------------------

/// Where a scaffolded project gets `entangle-sdk` from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SdkSource {
    /// `entangle-sdk = "<req>"` — requires the crate to be published.
    CratesIo(String),
    /// `entangle-sdk = { git = "<url>", ... }`.
    Git {
        /// Repository URL.
        url: String,
        /// Optional `rev`/branch/tag pin.
        rev: Option<String>,
    },
    /// `entangle-sdk = { path = "<dir>" }` — local development.
    Path(PathBuf),
}

impl SdkSource {
    /// Parse a `--sdk` spec.
    ///
    /// | Spec | Result |
    /// |------|--------|
    /// | `auto` (default) | local checkout if one is detectable, else `git` |
    /// | `crates-io` / `crates-io:<req>` | [`SdkSource::CratesIo`] |
    /// | `git` / `git:<url>` / `git:<url>#<rev>` | [`SdkSource::Git`] |
    /// | `path:<dir>` | [`SdkSource::Path`] |
    pub fn parse(spec: &str) -> Result<Self> {
        let (kind, rest) = match spec.split_once(':') {
            Some((k, r)) => (k, Some(r)),
            None => (spec, None),
        };
        match kind {
            "auto" => Ok(Self::resolve_auto()),
            "crates-io" | "crates.io" | "cratesio" => Ok(SdkSource::CratesIo(
                rest.unwrap_or(SDK_VERSION_REQ).to_owned(),
            )),
            "git" => {
                let spec = rest.unwrap_or(REPO_URL);
                let (url, rev) = match spec.split_once('#') {
                    Some((u, r)) => (u, Some(r.to_owned())),
                    None => (spec, None),
                };
                let url = if url.is_empty() { REPO_URL } else { url };
                Ok(SdkSource::Git {
                    url: url.to_owned(),
                    rev,
                })
            }
            "path" => {
                let p = rest.filter(|s| !s.is_empty()).context(
                    "--sdk path:<DIR> needs a directory, e.g. --sdk path:../Entanglement/crates/entangle-sdk",
                )?;
                Ok(SdkSource::Path(PathBuf::from(p)))
            }
            other => bail!(
                "unknown --sdk source {other:?}.\n\
                 Expected one of: auto, crates-io[:<req>], git[:<url>[#<rev>]], path:<DIR>"
            ),
        }
    }

    /// Pick the source that will actually resolve on this machine.
    ///
    /// Prefers an explicit `ENTANGLE_SDK_PATH`, then a checkout detected by
    /// walking up from the current directory, and otherwise falls back to git —
    /// **not** crates.io, because `entangle-sdk` is not published yet and a
    /// crates.io dependency would produce a project that cannot build.
    pub fn resolve_auto() -> Self {
        if let Some(p) = std::env::var_os(SDK_PATH_ENV) {
            return SdkSource::Path(PathBuf::from(p));
        }
        if let Some(p) = detect_local_sdk() {
            return SdkSource::Path(p);
        }
        SdkSource::Git {
            url: REPO_URL.to_owned(),
            rev: None,
        }
    }

    /// The `[dependencies]` line(s) for this source.
    pub fn dependency_line(&self) -> String {
        match self {
            SdkSource::CratesIo(req) => format!("entangle-sdk = \"{req}\""),
            SdkSource::Git { url, rev: None } => {
                format!("entangle-sdk = {{ git = \"{url}\" }}")
            }
            SdkSource::Git {
                url,
                rev: Some(rev),
            } => format!("entangle-sdk = {{ git = \"{url}\", rev = \"{rev}\" }}"),
            SdkSource::Path(p) => {
                format!("entangle-sdk = {{ path = \"{}\" }}", p.display())
            }
        }
    }

    /// One-line human summary printed after scaffolding.
    pub fn summary(&self) -> String {
        match self {
            SdkSource::CratesIo(req) => format!("crates.io (entangle-sdk = \"{req}\")"),
            SdkSource::Git { url, .. } => format!("git ({url})"),
            SdkSource::Path(p) => format!("local path ({})", p.display()),
        }
    }
}

/// Walk up from the current directory looking for `crates/entangle-sdk`.
fn detect_local_sdk() -> Option<PathBuf> {
    let cwd = std::env::current_dir().ok()?;
    for dir in cwd.ancestors() {
        let candidate = dir.join("crates").join("entangle-sdk");
        if candidate.join("Cargo.toml").is_file() {
            return Some(candidate);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// File rendering (pure — unit tested below)
// ---------------------------------------------------------------------------

/// Render the generated `Cargo.toml`.
///
/// The `[workspace]` stanza is deliberate: without it, scaffolding into a
/// directory that happens to sit inside another cargo workspace fails with
/// "current package believes it's in a workspace when it's not".
pub fn render_cargo_toml(name: &str, sdk: &SdkSource) -> String {
    let dep = sdk.dependency_line();
    format!(
        r#"[workspace]
# Stand-alone project — not a member of any surrounding cargo workspace.

[package]
name = "{name}"
version = "0.1.0"
edition = "2021"
license = "Apache-2.0"
publish = false

# A wasm component plugin MUST be a cdylib. `entangle plugins build` refuses to
# package anything else.
[lib]
crate-type = ["cdylib"]

[dependencies]
# --- entangle-sdk dependency ------------------------------------------------
# Three supported sources; exactly one may be active.
#
#   1. crates.io  (requires entangle-sdk to have been published):
#        entangle-sdk = "{version_req}"
#   2. git        (works today, tracks the default branch):
#        entangle-sdk = {{ git = "{repo}" }}
#      pin it for reproducible builds:
#        entangle-sdk = {{ git = "{repo}", rev = "<commit-sha>" }}
#   3. local path (for hacking on the SDK alongside your plugin):
#        entangle-sdk = {{ path = "../Entanglement/crates/entangle-sdk" }}
#
# Regenerate with a different source: entangle plugins new {name} --sdk <SPEC>
{dep}

# Small wasm binaries load faster and hash faster. Keep these settings.
[profile.release]
strip = true
lto = true
codegen-units = 1
opt-level = "s"
"#,
        version_req = SDK_VERSION_REQ,
        repo = REPO_URL,
    )
}

/// Render the generated `src/lib.rs` — a complete, working plugin.
pub fn render_lib_rs(name: &str) -> String {
    format!(
        r#"//! {name} — an Entanglement wasm component plugin.
//!
//! Build and sign it with:
//!
//! ```text
//! entangle plugins build .
//! ```

use entangle_sdk::{{entangle_plugin, log, PluginError}};

/// The plugin entrypoint.
///
/// `input` is the raw byte payload passed to `entangle plugins invoke`; the
/// returned bytes are handed straight back to the caller. Returning
/// `Err(PluginError::...)` surfaces as a failed invocation.
fn run(input: Vec<u8>) -> Result<Vec<u8>, PluginError> {{
    let name = std::str::from_utf8(&input)
        .map_err(|e| PluginError::InvalidInput(e.to_string()))?;
    let name = if name.is_empty() {{ "world" }} else {{ name }};

    log::info(&format!("{name} received: {{name}}"));

    Ok(format!("Hello, {{name}}! — from {name}").into_bytes())
}}

entangle_plugin!(run);
"#
    )
}

/// Render the generated `entangle.toml` manifest.
///
/// The `[capabilities]` table is emitted fully commented with each capability's
/// minimum tier, so an author can uncomment one and immediately see what tier
/// it forces them up to.
pub fn render_manifest(name: &str, tier: u8, description: &str) -> String {
    format!(
        r#"# Entanglement plugin manifest (spec §4.4).
#
# `entangle plugins build` rewrites `id` before signing: the
# {PUBLISHER_PLACEHOLDER} segment becomes your identity key's fingerprint and
# `@<version>` is forced to match `version` below. Both parts are required —
# the kernel rejects an id without `@<version>` (ENTANGLE-E0201).
[plugin]
id = "{PUBLISHER_PLACEHOLDER}/{name}@0.1.0"
version = "0.1.0"

# Declared tier ceiling, 1..=5. `runtime = "wasm"` supports tiers 1-3;
# tiers 4-5 require `runtime = "native"`.
#   1 pure        no I/O at all (logging is host-provided and always available)
#   2 sandboxed   scoped local storage
#   3 networked   outbound network to declared hosts
tier = {tier}
runtime = "wasm"
description = "{description}"

# Declaring a capability whose minimum tier is ABOVE `tier` above fails
# validation with ENTANGLE-E0042. Declaring a tier higher than your
# capabilities need is allowed (the effective tier is the max of the two),
# but grant the least privilege you can.
#
#   capability                  min tier
#   "compute.cpu" = {{}}           2
#   "compute.gpu" = {{}}           3
#   "compute.npu" = {{}}           3
#   "storage.local" = {{ scope = "plugin" }}   1   (/data in the guest; mode = "ro" | "rw")
#   "storage.local" = {{ scope = "shared" }}   2   (/shared in the guest)
#   "net.lan" = {{}}               3   (RFC 1918 / IPv6 link-local / ULA hosts only)
#   "net.wan" = {{ hosts = ["api.example.com:443"] }}  3   (only these host[:port]s)
#   "agent.invoke" = {{}}          2
#   "storage.share.<name>" = {{ mode = "ro" }} 4   (requires runtime = "native")
#   "mesh.peer" = {{}}             4               (requires runtime = "native")
#   "host.docker-socket" = {{}}    5               (requires runtime = "native")
[capabilities]

[build]
wit_world = "entangle:plugin@0.1.0/plugin"
target = "wasm32-wasip2"
"#
    )
}

/// The command that installs what the build of a new project needs, if it is
/// known. A release has to be installed under its number: `plugins build` uses
/// the one in `rust-toolchain.toml`, and an installed `stable` is not that one
/// for rustup, even if it is the same release.
pub(crate) fn toolchain_command(release: Option<&str>, wasm: bool) -> Option<String> {
    let target = crate::cmd::package::DEFAULT_TARGET;
    match (release, wasm) {
        (Some(release), true) => Some(format!(
            "rustup toolchain install {release} --target {target}"
        )),
        (Some(release), false) => Some(format!("rustup toolchain install {release}")),
        (None, true) => Some(format!("rustup target add {target}")),
        (None, false) => None,
    }
}

/// Render the generated `README.md`; `toolchain` is a [`toolchain_command`].
pub fn render_readme(name: &str, tier: u8, sdk: &SdkSource, toolchain: &str) -> String {
    format!(
        r#"# {name}

An [Entanglement]({REPO_URL}) wasm component plugin, scaffolded with
`entangle plugins new {name}`.

- **tier**: {tier}
- **capabilities**: none declared (see `entangle.toml`)
- **SDK source**: {sdk_summary}

## Build and sign

```sh
{toolchain}
entangle init                     # once per machine — creates your publisher key
entangle plugins build .
```

That writes `dist/plugin.wasm`, `dist/entangle.toml` (with your real publisher
fingerprint in the plugin id) and `dist/plugin.wasm.sig`.

## Trust your own key, then load and run

`entangle plugins build` finishes by printing the exact three commands to run,
with your public key and fully-qualified plugin id already filled in:

```text
entangle keyring add <YOUR_PUBLIC_KEY_HEX> --name self
entangle plugins load dist/
entangle plugins invoke <PUBLISHER_FINGERPRINT>/{name}@0.1.0 --input 'world'
```

## Editing

- `src/lib.rs` — your `run` function.
- `entangle.toml` — tier and capabilities. Raising a capability above the
  declared tier fails the build with `ENTANGLE-E0042`.

Full guide: `docs/plugin-authoring.md` in the Entanglement repository.
"#,
        sdk_summary = sdk.summary(),
    )
}

// ---------------------------------------------------------------------------
// Native (tier 4-5) templates
// ---------------------------------------------------------------------------

/// `Cargo.toml` for a native plugin: a stand-alone binary crate with no
/// dependencies.
pub fn render_native_cargo_toml(name: &str) -> String {
    format!(
        r#"[workspace]
# Stand-alone project — not a member of any surrounding cargo workspace.

[package]
name = "{name}"
version = "0.1.0"
edition = "2021"
license = "Apache-2.0"
publish = false

# A native plugin is an ordinary executable that the Entanglement daemon runs
# inside an OS sandbox. `entangle plugins build` packages it as plugin.bin.
[[bin]]
name = "{name}"
path = "src/main.rs"

[dependencies]

[profile.release]
strip = true
lto = true
codegen-units = 1
"#
    )
}

/// `src/main.rs` for a native plugin: the frame protocol plus a `run`.
pub fn render_native_main_rs(name: &str) -> String {
    format!(
        r#"//! {name} — an Entanglement native (tier 4-5) plugin.
//!
//! The daemon runs this executable inside an OS sandbox derived from the
//! capabilities in `entangle.toml`, and talks to it over stdin/stdout:
//!
//! ```text
//! request  (stdin):  u32 big-endian length | input bytes
//! response (stdout): u32 big-endian length | tag | body
//!                    tag 0 = ok (body = output), tag 1 = err (body = message)
//! ```
//!
//! The response length includes the tag byte. Serve requests until stdin
//! closes. Write diagnostics to stderr — they end up in the daemon's log.
//! Environment: `ENTANGLE_PLUGIN_ID`, and `ENTANGLE_DATA_DIR` when the
//! `storage.local` capability is granted. Nothing else is inherited.

use std::io::{{self, Read, Write}};

/// The plugin entrypoint: input bytes in, output bytes (or an error) out.
fn run(input: Vec<u8>) -> Result<Vec<u8>, String> {{
    let name = String::from_utf8(input).map_err(|e| format!("invalid input: {{e}}"))?;
    let name = if name.is_empty() {{ "world".to_owned() }} else {{ name }};
    eprintln!("{name} received: {{name}}");
    Ok(format!("Hello, {{name}}! — from {name}").into_bytes())
}}

/// Refuse requests larger than this rather than allocating for them.
const MAX_REQUEST: usize = 64 * 1024 * 1024;

fn read_request(input: &mut impl Read) -> io::Result<Option<Vec<u8>>> {{
    let mut header = [0u8; 4];
    match input.read_exact(&mut header) {{
        Ok(()) => {{}}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }}
    let len = u32::from_be_bytes(header) as usize;
    if len > MAX_REQUEST {{
        return Err(io::Error::new(io::ErrorKind::InvalidData, "request too large"));
    }}
    let mut body = vec![0u8; len];
    input.read_exact(&mut body)?;
    Ok(Some(body))
}}

fn write_response(out: &mut impl Write, result: Result<&[u8], &str>) -> io::Result<()> {{
    let (tag, body) = match result {{
        Ok(bytes) => (0u8, bytes),
        Err(msg) => (1u8, msg.as_bytes()),
    }};
    let len = u32::try_from(body.len() + 1)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "response too large"))?;
    out.write_all(&len.to_be_bytes())?;
    out.write_all(&[tag])?;
    out.write_all(body)?;
    out.flush()
}}

fn main() {{
    let (stdin, stdout) = (io::stdin(), io::stdout());
    let (mut input, mut out) = (stdin.lock(), stdout.lock());
    loop {{
        let request = match read_request(&mut input) {{
            Ok(Some(r)) => r,
            Ok(None) => return,
            Err(e) => {{
                eprintln!("{name}: bad request: {{e}}");
                std::process::exit(2);
            }}
        }};
        let result = run(request);
        let sent = match &result {{
            Ok(bytes) => write_response(&mut out, Ok(bytes)),
            Err(msg) => write_response(&mut out, Err(msg)),
        }};
        if sent.is_err() {{
            return;
        }}
    }}
}}
"#
    )
}

/// `entangle.toml` for a native plugin.
pub fn render_native_manifest(name: &str, tier: u8, description: &str) -> String {
    format!(
        r#"# Entanglement plugin manifest (spec §4.4) — NATIVE plugin.
#
# `entangle plugins build` rewrites `id` with your publisher fingerprint,
# compiles this crate for the host, and signs dist/plugin.bin.
[plugin]
id = "{PUBLISHER_PLACEHOLDER}/{name}@0.1.0"
version = "0.1.0"

# Native plugins are tier 4 (privileged) or 5 (native). They run as a
# subprocess under the host's OS sandbox — Landlock + seccomp + namespaces on
# Linux, Seatbelt on macOS — and are refused on hosts without one. An operator
# can disable them entirely with `[security] max_tier_allowed = 3` (or tier 5
# alone with `= 4`).
tier = {tier}
runtime = "native"
description = "{description}"

# Granted capabilities ARE the sandbox profile: nothing below means no files
# beyond the binary and system libraries, no network, no Unix sockets.
#
#   "storage.local" = {{ scope = "plugin" }}    rw $ENTANGLE_DATA_DIR (own dir)
#   "storage.local" = {{ scope = "shared" }}    rw $ENTANGLE_SHARED_DIR
#   "storage.share.<name>" = {{ mode = "ro" }}  ro $ENTANGLE_SHARE_<NAME>
#   "net.lan" = {{}}                            private addresses, TCP
#   "net.wan" = {{ hosts = ["api.example.com"] }}  these hosts, TCP (omit hosts
#                                               for any host, tier 4)
#   Both work only through the proxy that $HTTPS_PROXY, $HTTP_PROXY and
#   $ALL_PROXY name (HTTP CONNECT and SOCKS5); there is no UDP and no DNS.
#   "compute.gpu" = {{}}                        GPU device nodes
#   "host.docker-socket" = {{}}                 /var/run/docker.sock (tier 5)
[capabilities]

[build]
target = "host"
"#
    )
}

/// `README.md` for a native plugin.
pub fn render_native_readme(name: &str, tier: u8) -> String {
    format!(
        r#"# {name}

An [Entanglement]({REPO_URL}) **native** (tier {tier}) plugin, scaffolded with
`entangle plugins new {name} --native`.

The daemon runs the executable inside an OS sandbox derived from the
`[capabilities]` in `entangle.toml` and exchanges length-prefixed frames with
it on stdin/stdout (see `src/main.rs`).

## Build, sign, trust, load, run

```sh
entangle init                     # once per machine — creates your publisher key
entangle plugins build .          # cargo build --release for this host + sign
entangle keyring add <YOUR_PUBLIC_KEY_HEX> --name self
entangle plugins load dist/
entangle plugins invoke <PUBLISHER_FINGERPRINT>/{name}@0.1.0 --input 'world'
```

`entangle doctor` shows which sandbox your host will engage. A host with no
sandbox primitive refuses native plugins unless the operator sets
`[security] allow_unsandboxed_native = true`.
"#
    )
}

/// Render the generated `rust-toolchain.toml`: the exact release that
/// `entangle plugins build` requires (`ENTANGLE-E0943`), plus the wasm
/// target for wasm plugins so rustup installs it with the toolchain.
pub fn render_rust_toolchain(release: &str, wasm: bool) -> String {
    let mut out = String::from(
        "# The exact compiler this plugin is built with. `entangle plugins build`\n\
         # refuses to package without an exact pin (ENTANGLE-E0943): the same source\n\
         # must give the same bytes on every machine. Bump it deliberately.\n\
         [toolchain]\n",
    );
    out.push_str(&format!("channel = \"{release}\"\n"));
    if wasm {
        out.push_str(&format!(
            "targets = [\"{}\"]\n",
            crate::cmd::package::DEFAULT_TARGET
        ));
    }
    out
}

/// Render the generated `.gitignore`.
pub fn render_gitignore() -> String {
    "target/\ndist/\n".to_owned()
}

// ---------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------

/// Scaffold a new plugin project.
pub fn run(opts: NewOptions) -> Result<()> {
    if !is_valid_name(&opts.name) {
        bail!(
            "invalid plugin name {:?}.\n\
             Names must match ^[a-z][a-z0-9-]{{0,62}}$ (lowercase, digits, dashes; \
             starting with a letter) — the same rule the kernel applies to plugin ids.",
            opts.name
        );
    }
    if opts.native && !(4..=5).contains(&opts.tier) {
        bail!(
            "--tier {} is out of range for a native plugin.\n\
             Native plugins are tier 4 or 5; tiers 1-3 are wasm plugins (omit --native).",
            opts.tier
        );
    }
    if !opts.native && !(1..=3).contains(&opts.tier) {
        bail!(
            "--tier {} is out of range for a wasm plugin.\n\
             Tiers 1-3 run on `runtime = \"wasm\"`; tiers 4-5 require \
             `runtime = \"native\"` — scaffold one with --native.",
            opts.tier
        );
    }

    let sdk = if opts.native {
        None
    } else {
        Some(SdkSource::parse(&opts.sdk)?)
    };
    let dir = opts
        .path
        .clone()
        .unwrap_or_else(|| PathBuf::from(&opts.name));
    let description = opts
        .description
        .clone()
        .unwrap_or_else(|| format!("{} — an Entanglement plugin", opts.name));

    std::fs::create_dir_all(dir.join("src"))
        .with_context(|| format!("creating {}", dir.join("src").display()))?;

    // `plugins build` refuses to build without an exact toolchain pin
    // (ENTANGLE-E0943): pin the compiler in use now. Skipped when there is no
    // rustc to ask or it is not a stable release (a nightly cannot be pinned
    // by version); the build then says what to write.
    let pinned = crate::cmd::repro::active_exact_release(&dir);
    let toolchain = toolchain_command(pinned.as_deref(), !opts.native);

    let mut files: Vec<(PathBuf, String)> = match &sdk {
        Some(sdk) => vec![
            (dir.join("Cargo.toml"), render_cargo_toml(&opts.name, sdk)),
            (dir.join("src/lib.rs"), render_lib_rs(&opts.name)),
            (
                dir.join("entangle.toml"),
                render_manifest(&opts.name, opts.tier, &description),
            ),
            (
                dir.join("README.md"),
                render_readme(
                    &opts.name,
                    opts.tier,
                    sdk,
                    toolchain.as_deref().unwrap_or_default(),
                ),
            ),
            (dir.join(".gitignore"), render_gitignore()),
        ],
        None => vec![
            (dir.join("Cargo.toml"), render_native_cargo_toml(&opts.name)),
            (dir.join("src/main.rs"), render_native_main_rs(&opts.name)),
            (
                dir.join("entangle.toml"),
                render_native_manifest(&opts.name, opts.tier, &description),
            ),
            (
                dir.join("README.md"),
                render_native_readme(&opts.name, opts.tier),
            ),
            (dir.join(".gitignore"), render_gitignore()),
        ],
    };
    if let Some(release) = &pinned {
        files.push((
            dir.join("rust-toolchain.toml"),
            render_rust_toolchain(release, !opts.native),
        ));
    }

    if !opts.force {
        let existing: Vec<&Path> = files
            .iter()
            .map(|(p, _)| p.as_path())
            .filter(|p| p.exists())
            .collect();
        if !existing.is_empty() {
            bail!(
                "refusing to overwrite existing files (pass --force to replace them):\n  {}",
                existing
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join("\n  ")
            );
        }
    }

    for (path, contents) in &files {
        std::fs::write(path, contents).with_context(|| format!("writing {}", path.display()))?;
    }
    // `plugins build` refuses to build without a Cargo.lock (ENTANGLE-E0830),
    // so pin dependencies now. Best effort: needs a reachable registry.
    let lockfile = (!opts.no_lockfile).then(|| {
        std::process::Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned()))
            .args(["generate-lockfile", "--manifest-path"])
            .arg(dir.join("Cargo.toml"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
    });

    // Only now: a closed output ends the command at the first line it prints.
    for (path, _) in &files {
        println!("  created {}", path.display());
    }

    println!();
    println!("Scaffolded plugin '{}' in {}", opts.name, dir.display());
    println!("  tier:       {}", opts.tier);
    match &sdk {
        Some(sdk) => println!("  SDK source: {}", sdk.summary()),
        None => println!("  runtime:    native (sandboxed subprocess)"),
    }
    if pinned.is_none() {
        println!(
            "  note: could not pin the Rust toolchain (no stable rustc found). Create \
             rust-toolchain.toml with an exact `channel` before building."
        );
    }
    if let Some(status) = lockfile {
        match status {
            Ok(st) if st.success() => println!("  created {}", dir.join("Cargo.lock").display()),
            _ => println!(
                "  note: could not generate Cargo.lock (registry unreachable?). \
                 Run `cargo generate-lockfile` in {} before building.",
                dir.display()
            ),
        }
    }

    println!();
    println!("Next steps:");
    if let Some(command) = &toolchain {
        println!("  {command}");
    }
    println!("  entangle init                     # once, creates your publisher key");
    println!("  entangle plugins build {}", dir.display());
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd::package::render_dist_manifest;

    const FP: &str = "aabbccddeeff00112233445566778899";

    #[test]
    fn sdk_spec_parsing() {
        assert_eq!(
            SdkSource::parse("crates-io").unwrap(),
            SdkSource::CratesIo(SDK_VERSION_REQ.into())
        );
        assert_eq!(
            SdkSource::parse("crates-io:0.2").unwrap(),
            SdkSource::CratesIo("0.2".into())
        );
        assert_eq!(
            SdkSource::parse("git").unwrap(),
            SdkSource::Git {
                url: REPO_URL.into(),
                rev: None
            }
        );
        assert_eq!(
            SdkSource::parse("git:https://example.com/x.git#abc123").unwrap(),
            SdkSource::Git {
                url: "https://example.com/x.git".into(),
                rev: Some("abc123".into())
            }
        );
        assert_eq!(
            SdkSource::parse("path:../sdk").unwrap(),
            SdkSource::Path("../sdk".into())
        );
        assert!(SdkSource::parse("nope").is_err());
        assert!(SdkSource::parse("path:").is_err());
    }

    #[test]
    fn dependency_lines_are_valid_toml() {
        for src in [
            SdkSource::CratesIo("0.1".into()),
            SdkSource::Git {
                url: REPO_URL.into(),
                rev: None,
            },
            SdkSource::Git {
                url: REPO_URL.into(),
                rev: Some("deadbeef".into()),
            },
            SdkSource::Path("../entangle-sdk".into()),
        ] {
            let line = src.dependency_line();
            let parsed: toml::Value =
                toml::from_str(&line).unwrap_or_else(|e| panic!("not valid TOML: {line}\n{e}"));
            assert!(parsed.get("entangle-sdk").is_some(), "{line}");
        }
    }

    /// The generated Cargo.toml must parse, be a cdylib, and depend on the SDK.
    #[test]
    fn generated_cargo_toml_is_well_formed() {
        let toml_text = render_cargo_toml("my-plugin", &SdkSource::CratesIo("0.1".into()));
        let v: toml::Value = toml::from_str(&toml_text).expect("Cargo.toml must parse");
        assert_eq!(v["package"]["name"].as_str(), Some("my-plugin"));
        assert_eq!(
            v["lib"]["crate-type"].as_array().unwrap()[0].as_str(),
            Some("cdylib")
        );
        assert!(v["dependencies"].get("entangle-sdk").is_some());
        // Detached from any surrounding workspace.
        assert!(v.get("workspace").is_some());
        // Release profile tuned for small wasm.
        assert_eq!(v["profile"]["release"]["opt-level"].as_str(), Some("s"));
    }

    /// The scaffolded manifest is valid TOML and, once `entangle plugins build`
    /// substitutes the real publisher fingerprint, parses AND validates through
    /// entangle-manifest. (The raw file cannot validate on its own: its
    /// publisher is a placeholder by design.)
    #[test]
    fn scaffolded_manifest_validates_after_id_substitution() {
        for tier in 1..=3u8 {
            let src = render_manifest("my-plugin", tier, "scaffolded");
            // Parses as TOML on its own.
            let _: toml::Value = toml::from_str(&src).expect("manifest must parse");
            // Placeholder publisher is intentional and must be present.
            assert!(src.contains(PUBLISHER_PLACEHOLDER));

            let rendered = render_dist_manifest(&src, FP).expect("must validate");
            assert_eq!(rendered.plugin_id, format!("{FP}/my-plugin@0.1.0"));
            assert_eq!(rendered.effective_tier, tier);
        }
    }

    /// The generated plugin id is fully qualified — `<publisher>/<name>@<version>`.
    #[test]
    fn scaffolded_plugin_id_is_fully_qualified() {
        let src = render_manifest("my-plugin", 1, "scaffolded");
        let rendered = render_dist_manifest(&src, FP).unwrap();
        let id: entangle_types::plugin_id::PluginId =
            rendered.plugin_id.parse().expect("id must parse");
        assert_eq!(id.publisher, FP);
        assert_eq!(id.name, "my-plugin");
        assert_eq!(id.version.to_string(), "0.1.0");
    }

    /// The commented capability table must not accidentally declare anything.
    #[test]
    fn scaffolded_manifest_declares_no_capabilities() {
        let src = render_manifest("my-plugin", 1, "scaffolded");
        let m: entangle_manifest::Manifest = toml::from_str(&src).unwrap();
        assert!(m.capabilities.is_empty(), "got: {:?}", m.capabilities);
    }

    #[test]
    fn generated_lib_rs_mentions_the_sdk_entrypoint() {
        let src = render_lib_rs("my-plugin");
        assert!(src.contains("entangle_plugin!(run)"));
        assert!(src.contains("fn run(input: Vec<u8>) -> Result<Vec<u8>, PluginError>"));
    }

    #[test]
    fn scaffold_writes_all_files_and_refuses_to_clobber() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("my-plugin");
        let opts = NewOptions {
            name: "my-plugin".into(),
            path: Some(dir.clone()),
            tier: 1,
            native: false,
            description: None,
            sdk: "crates-io".into(),
            force: false,
            no_lockfile: true,
        };
        run(opts.clone()).expect("scaffold should succeed");

        for f in [
            "Cargo.toml",
            "entangle.toml",
            "src/lib.rs",
            "README.md",
            ".gitignore",
        ] {
            assert!(dir.join(f).exists(), "{f} not generated");
        }

        // Second run without --force must fail rather than clobber.
        let err = run(opts).expect_err("second scaffold must refuse");
        assert!(
            format!("{err:#}").contains("refusing to overwrite"),
            "got: {err:#}"
        );
    }

    #[test]
    fn scaffolded_toolchain_file_is_an_exact_pin_the_packager_accepts() {
        let text = render_rust_toolchain("1.91.1", true);
        let doc: toml::Table = toml::from_str(&text).unwrap();
        assert_eq!(doc["toolchain"]["channel"].as_str(), Some("1.91.1"));
        assert_eq!(
            doc["toolchain"]["targets"][0].as_str(),
            Some("wasm32-wasip2")
        );
        assert!(!render_rust_toolchain("1.91.1", false).contains("targets"));

        // `plugins new` writes it, and `plugins build`'s check passes on it.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pinned");
        run(NewOptions {
            name: "pinned".into(),
            path: Some(dir.clone()),
            tier: 1,
            native: false,
            description: None,
            sdk: "crates-io".into(),
            force: false,
            no_lockfile: true,
        })
        .unwrap();
        let written = std::fs::read_to_string(dir.join("rust-toolchain.toml")).unwrap();
        let channel = toml::from_str::<toml::Table>(&written).unwrap()["toolchain"]["channel"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(crate::cmd::repro::is_exact_toolchain(&channel), "{channel}");
        if std::env::var_os("RUSTUP_TOOLCHAIN").is_some() {
            assert_eq!(
                crate::cmd::repro::require_pinned_toolchain(
                    &dir,
                    crate::cmd::repro::PinPolicy::Require
                )
                .unwrap(),
                Some(channel)
            );
        }
    }

    #[test]
    fn invalid_names_and_tiers_are_rejected() {
        let base = NewOptions {
            name: "MyPlugin".into(),
            path: Some(PathBuf::from("/nonexistent-should-not-be-created")),
            tier: 1,
            native: false,
            description: None,
            sdk: "crates-io".into(),
            force: false,
            no_lockfile: true,
        };
        let err = run(base.clone()).expect_err("uppercase name must be rejected");
        assert!(
            format!("{err:#}").contains("invalid plugin name"),
            "{err:#}"
        );

        let mut bad_tier = base.clone();
        bad_tier.name = "ok-name".into();
        bad_tier.tier = 5;
        let err = run(bad_tier).expect_err("tier 5 wasm must be rejected");
        assert!(format!("{err:#}").contains("out of range"), "{err:#}");
    }

    #[test]
    fn native_scaffold_renders_a_valid_native_manifest() {
        for tier in [4u8, 5] {
            let src = render_native_manifest("my-native", tier, "scaffolded");
            let rendered = render_dist_manifest(&src, FP).expect("must validate");
            assert!(rendered.native, "runtime must be native");
            assert_eq!(rendered.effective_tier, tier);
            assert_eq!(rendered.plugin_id, format!("{FP}/my-native@0.1.0"));
            let m: entangle_manifest::Manifest = toml::from_str(&src).unwrap();
            assert!(m.capabilities.is_empty(), "no capabilities by default");
        }
        let cargo: toml::Value = toml::from_str(&render_native_cargo_toml("my-native")).unwrap();
        assert_eq!(cargo["bin"][0]["name"].as_str(), Some("my-native"));
        assert!(
            cargo.get("lib").is_none(),
            "a native plugin is a binary, not a cdylib"
        );
        let main = render_native_main_rs("my-native");
        assert!(main.contains("fn run(input: Vec<u8>) -> Result<Vec<u8>, String>"));
        assert!(main.contains("to_be_bytes"));
    }

    #[test]
    fn native_scaffold_writes_a_binary_project_and_checks_tiers() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("my-native");
        let opts = NewOptions {
            name: "my-native".into(),
            path: Some(dir.clone()),
            tier: 5,
            native: true,
            description: None,
            sdk: "auto".into(),
            force: false,
            no_lockfile: true,
        };
        run(opts.clone()).expect("native scaffold");
        assert!(dir.join("src/main.rs").exists());
        assert!(!dir.join("src/lib.rs").exists());
        let manifest = std::fs::read_to_string(dir.join("entangle.toml")).unwrap();
        assert!(manifest.contains("runtime = \"native\""));

        let mut low = opts;
        low.path = Some(tmp.path().join("other"));
        low.tier = 3;
        let err = run(low).expect_err("native tier 3 must be rejected");
        assert!(format!("{err:#}").contains("out of range for a native plugin"));
    }
}
