//! Reproducible packaging and rebuild verification (ATC-PKG-1..4).
//!
//! `entangle plugins build` must turn the same plugin source into the same
//! package bytes on any machine. This module holds everything that makes that
//! true and everything that checks it:
//!
//! * **What varies, and how it is pinned.**
//!   - absolute build-machine paths embedded in the wasm (panic locations,
//!     debug info): rustc is run with `--remap-path-prefix` for the project
//!     directory, every path dependency, the cargo target directory (build
//!     script output), `$CARGO_HOME`, `$RUSTUP_HOME` and the toolchain
//!     sysroot ([`remap_flags`]);
//!   - the location of path dependencies, which cargo hashes into the identity
//!     of every crate: rustc runs with identities that do not contain it
//!     ([`crate::cmd::crate_ids`]);
//!   - cargo settings from the environment, the cargo home and directories
//!     above the project: cleared, overridden or refused
//!     ([`crate::cmd::build_env`]);
//!   - `created_at` in the signature bundle: fixed to `--source-date-epoch` or
//!     `SOURCE_DATE_EPOCH`, else [`REPRODUCIBLE_EPOCH`] ([`resolve_epoch`]).
//!     Ed25519 signing itself is deterministic, so with a fixed `created_at`
//!     the whole bundle is a function of (artifact, manifest, key);
//!   - archive layout (tar order, mtimes, owners, modes) and zstd parameters:
//!     fixed in `entangle_oci::pack`;
//!   - manifest serialisation: `toml::to_string_pretty` over an ordered table;
//!   - dependency resolution: `cargo build --locked` against the project's
//!     `Cargo.lock`, which must exist ([`require_lockfile`], ATC-PKG-3);
//!   - the compiler: a `rust-toolchain.toml` pinned to an exact release that
//!     is also the compiler in use ([`require_pinned_toolchain`],
//!     `ENTANGLE-E0943`);
//!   - interface versions: `[build] wit_world` and every WIT import of
//!     another package must name an exact `@x.y.z`
//!     ([`require_pinned_wit_world`], [`require_pinned_wit_imports`],
//!     `ENTANGLE-E0942`).
//! * **Provenance** ([`Provenance`], ATC-PKG-4): `provenance.json` in the
//!   package records the source-tree digest, the git commit when available
//!   and whether the source was exactly that commit, the toolchain, the build
//!   flags and how the archive was compressed.
//! * **Rebuild verification** ([`verify_rebuild`]): rebuild from source and
//!   compare with the package, including every field of the provenance and
//!   the bytes of the archive.
//!
//! # Limits
//! The build runs with `CARGO_ENCODED_RUSTFLAGS` (user flags from
//! `CARGO_ENCODED_RUSTFLAGS` or `RUSTFLAGS`, then the remap flags), which
//! replaces (cargo semantics) any `build.rustflags` from `.cargo/config.toml`;
//! the reproducible build owns the flag set. `provenance.json` is not covered
//! by the publisher signature (which binds artifact and manifest);
//! `verify --rebuild` is what validates it.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use entangle_fsutil::FileLock;
use entangle_oci::{PackageFiles, FILE_PROVENANCE};
use entangle_signing::RevokedKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::cmd::logs::escape_controls;
use crate::cmd::source_git::{self, Presence};
use crate::cmd::{build_env, build_inputs, crate_ids};

/// Epoch used for signature timestamps when `SOURCE_DATE_EPOCH` is unset
/// (2024-01-01T00:00:00Z).
pub const REPRODUCIBLE_EPOCH: u64 = 1_704_067_200;

/// Directory names never hashed into a source digest, at any depth.
const DIGEST_SKIP_DIRS: &[&str] = &[".git", ".hg", ".svn"];

/// Directory names skipped only directly below the digest root: cargo's
/// default target dir and `plugins build`'s default output dir. Deeper down
/// these names are ordinary source directories (`src/dist/mod.rs`).
const DIGEST_SKIP_ROOT_DIRS: &[&str] = &["target", "dist"];

/// Largest accepted epoch: 9999-12-31T23:59:59Z.
const MAX_EPOCH: u64 = 253_402_300_799;

/// `created_at` for signature bundles, exported to the build as
/// `SOURCE_DATE_EPOCH`: `flag` (`--source-date-epoch`), else the
/// `SOURCE_DATE_EPOCH` variable when it is set and not empty, else
/// [`REPRODUCIBLE_EPOCH`]. A value that is not a number of seconds between 0
/// and the end of the year 9999 is an error (`ENTANGLE-E0971`): going on
/// with the default would sign another time than the one asked for.
pub fn resolve_epoch(flag: Option<u64>) -> Result<u64> {
    epoch_from(flag, std::env::var_os("SOURCE_DATE_EPOCH").as_deref())
}

fn epoch_from(flag: Option<u64>, env: Option<&std::ffi::OsStr>) -> Result<u64> {
    let check = |v: u64, from: &str| {
        if v > MAX_EPOCH {
            bail!("ENTANGLE-E0971: {from} {v} is after the year 9999 (is it in milliseconds?)");
        }
        Ok(v)
    };
    if let Some(v) = flag {
        return check(v, "--source-date-epoch");
    }
    let Some(text) = env
        .map(|v| v.to_string_lossy())
        .filter(|v| !v.trim().is_empty())
    else {
        return Ok(REPRODUCIBLE_EPOCH);
    };
    match text.trim().parse() {
        Ok(v) => check(v, "SOURCE_DATE_EPOCH"),
        Err(_) => bail!(
            "ENTANGLE-E0971: SOURCE_DATE_EPOCH={text:?} is not a number of seconds since \
             1970-01-01T00:00:00Z. Set it to one (`git log -1 --format=%ct`), pass \
             --source-date-epoch, or unset it."
        ),
    }
}

/// The directory of a project's `Cargo.toml`.
pub fn project_dir(cargo_manifest: &Path) -> PathBuf {
    cargo_manifest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

// ---------------------------------------------------------------------------
// Cargo.lock requirement (ATC-PKG-3)
// ---------------------------------------------------------------------------

/// The `Cargo.lock` cargo uses for `project`.
pub fn lockfile(project: &Path) -> Result<PathBuf> {
    let project = std::fs::canonicalize(project)
        .with_context(|| format!("resolving {}", project.display()))?;
    Ok(workspace_root(&project).join("Cargo.lock"))
}

/// Fail with `ENTANGLE-E0830` ("Cargo.lock missing") unless the lockfile that
/// cargo would use for `project` exists: the one at its workspace root
/// ([`workspace_root`]). Pure filesystem check: no cargo invocation, no
/// network, nothing written.
pub fn require_lockfile(project: &Path) -> Result<()> {
    let project = std::fs::canonicalize(project)
        .with_context(|| format!("resolving {}", project.display()))?;
    let root = workspace_root(&project);
    if root.join("Cargo.lock").is_file() {
        return Ok(());
    }
    bail!(
        "ENTANGLE-E0830: Cargo.lock missing in {}.\n\
         A reproducible package needs pinned dependencies. Create and commit one with\n  \
         (cd {} && cargo generate-lockfile)\n\
         and build again. Nothing was fetched or written.",
        root.display(),
        root.display()
    )
}

fn read_manifest(dir: &Path) -> Option<toml::Table> {
    let text = std::fs::read_to_string(dir.join("Cargo.toml")).ok()?;
    toml::from_str(&text).ok()
}

/// `true` when the `[workspace]` table `ws` of the manifest in `root`
/// excludes the package in `project`: some `exclude` entry is a path prefix
/// of it and no `members` entry is (cargo's `WorkspaceRootConfig::is_excluded`,
/// which compares the entries as literal paths, globs unexpanded).
fn excludes(root: &Path, ws: &toml::Table, project: &Path) -> bool {
    let prefixes = |key: &str| -> Vec<PathBuf> {
        ws.get(key)
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str())
            .map(|p| root.join(p))
            .collect()
    };
    let excluded = prefixes("exclude").iter().any(|p| project.starts_with(p));
    let member = prefixes("members").iter().any(|p| project.starts_with(p));
    excluded && !member
}

/// The workspace root cargo uses for the package in `project` (an absolute,
/// canonical directory), found from the manifests alone the way cargo finds
/// it: the project itself when its manifest has a `[workspace]` table; the
/// directory named by `package.workspace` when that is set; otherwise the
/// nearest ancestor whose manifest has a `[workspace]` table that does not
/// exclude the project; otherwise the project itself.
pub fn workspace_root(project: &Path) -> PathBuf {
    let Some(own) = read_manifest(project) else {
        return project.to_path_buf();
    };
    if own.contains_key("workspace") {
        return project.to_path_buf();
    }
    if let Some(p) = own
        .get("package")
        .and_then(|p| p.get("workspace"))
        .and_then(|w| w.as_str())
    {
        let root = project.join(p);
        return std::fs::canonicalize(&root).unwrap_or(root);
    }
    for anc in project.ancestors().skip(1) {
        let Some(ws) = read_manifest(anc).and_then(|mut m| match m.remove("workspace") {
            Some(toml::Value::Table(t)) => Some(t),
            _ => None,
        }) else {
            continue;
        };
        if !excludes(anc, &ws, project) {
            return anc.to_path_buf();
        }
    }
    project.to_path_buf()
}

// ---------------------------------------------------------------------------
// Pinned toolchain (spec §9.3 "Toolchain")
// ---------------------------------------------------------------------------

/// Is `channel` an exact stable release (`MAJOR.MINOR.PATCH`, digits only)?
/// `stable`, `beta`, `nightly`, a dated nightly and a bare `1.91` (which
/// rustup resolves to whatever the latest 1.91.x is) are not.
pub fn is_exact_toolchain(channel: &str) -> bool {
    let parts: Vec<&str> = channel.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()))
}

/// The toolchain file that pins `project`: the nearest `rust-toolchain.toml`
/// (or legacy `rust-toolchain`) from the project directory up to its cargo
/// workspace root, the same span in which `Cargo.lock` is required. A file
/// further up (a stray one in a home directory) does not count: the pin has
/// to travel with the source. When the workspace root is not an ancestor of
/// the project (`package.workspace` pointing sideways), only the project
/// directory itself is searched: rustup, run in the project, would never see
/// a file at that root, and the search must not walk on to `/`.
fn toolchain_file(project: &Path, root: &Path) -> Option<PathBuf> {
    let bounded = project.starts_with(root);
    for dir in project.ancestors() {
        if !bounded && dir != project {
            break;
        }
        for name in ["rust-toolchain.toml", "rust-toolchain"] {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
        if dir == root {
            break;
        }
    }
    None
}

/// The `channel` a toolchain file names. `rust-toolchain.toml` is TOML with
/// a `[toolchain]` table; the legacy `rust-toolchain` file may also be a bare
/// channel on one line.
fn toolchain_channel(path: &Path) -> Result<String> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let legacy = path.file_name().and_then(|n| n.to_str()) == Some("rust-toolchain");
    match toml::from_str::<toml::Table>(&text) {
        Ok(doc) => doc
            .get("toolchain")
            .and_then(|t| t.get("channel"))
            .and_then(|c| c.as_str())
            .map(str::to_owned)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "ENTANGLE-E0943: {} has no `[toolchain] channel`.\n\
                     A reproducible package pins its compiler to an exact release, e.g.\n\n  \
                     [toolchain]\n  channel = \"1.91.1\"\n",
                    path.display()
                )
            }),
        Err(_) if legacy && text.trim().lines().count() == 1 => Ok(text.trim().to_owned()),
        Err(e) => bail!("ENTANGLE-E0943: {} is not valid TOML: {e}", path.display()),
    }
}

/// The `release:` field of `rustc -vV` run in `dir` (e.g. `1.91.1`).
fn rustc_release(dir: &Path) -> Result<String> {
    let id = toolchain_id(dir)?;
    Ok(id
        .strip_prefix("rustc ")
        .and_then(|r| r.split_whitespace().next())
        .unwrap_or("unknown")
        .to_owned())
}

/// The `release:` field of `<rustc> -vV` run in `dir`, with rustup's
/// automatic toolchain installation switched off (`RUSTUP_AUTO_INSTALL=0`),
/// so that probing a pinned toolchain never downloads it. A probe that fails
/// (the pinned toolchain is not installed) is an error naming the program.
fn probe_release(rustc: &std::ffi::OsStr, dir: &Path) -> Result<String> {
    let out = Command::new(rustc)
        .arg("-vV")
        .current_dir(dir)
        .env("RUSTUP_AUTO_INSTALL", "0")
        .output()
        .with_context(|| format!("running `{} -vV`", rustc.to_string_lossy()))?;
    if !out.status.success() {
        bail!(
            "`{} -vV` in {} failed: {}",
            rustc.to_string_lossy(),
            dir.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("release:"))
        .map(|r| r.trim().to_owned())
        .context("`rustc -vV` printed no release")
}

/// The rustc program the build uses: `$RUSTC`, else `rustc`. The same one is
/// asked for its version and compiles the package. `plugins build` refuses a
/// `$RUSTC` that is anything but `rustc` ([`COMPILER_OVERRIDE_VARS`]).
pub fn rustc_program() -> std::ffi::OsString {
    build_env::non_empty(std::env::var_os("RUSTC")).unwrap_or_else(|| "rustc".into())
}

/// The active compiler's release when it is an exact stable one (what
/// `entangle plugins new` writes into the scaffolded `rust-toolchain.toml`).
/// `dir` need not exist yet: `rustc` is then asked from its nearest existing
/// ancestor.
pub fn active_exact_release(dir: &Path) -> Option<String> {
    let from = dir
        .ancestors()
        .find(|d| d.is_dir())
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    rustc_release(from).ok().filter(|r| is_exact_toolchain(r))
}

/// The release that `entangle plugins new` would pin in the current
/// directory. Downloads nothing: `None` also when that toolchain is missing.
pub fn installed_exact_release() -> Option<String> {
    probe_release(&rustc_program(), Path::new("."))
        .ok()
        .filter(|r| is_exact_toolchain(r))
}

/// How [`require_pinned_toolchain`] treats a missing, floating or
/// mismatched pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinPolicy {
    /// `entangle plugins build` of a project: the pin is a hard error
    /// (`ENTANGLE-E0943`).
    Require,
    /// Builds the CLI makes on the user's behalf (`plugins install NAME`,
    /// `quickstart`) and the rebuild of `verify --rebuild`: print the same
    /// message as a warning and go on. `verify --rebuild` still compares the
    /// recorded toolchain with the local one and reports a difference as its
    /// verdict.
    Warn,
}

/// Check that the project pins its Rust toolchain to an exact release
/// **and** that this is the compiler about to be used.
///
/// 1. A `rust-toolchain.toml` must exist in the project or between it and
///    its workspace root ([`toolchain_file`]); a project with both
///    `rust-toolchain` and `rust-toolchain.toml` in one directory is refused
///    (rustup prefers the legacy file, so the `.toml` one would be a dead
///    letter).
/// 2. Its `channel` must be an exact stable release ([`is_exact_toolchain`]).
/// 3. `rustc -vV`, run in the project directory with the current
///    environment (and rustup's auto-install off), must report that
///    release. This catches a `RUSTUP_TOOLCHAIN` override and a toolchain
///    not managed by rustup, both of which make the file a dead letter.
///
/// With [`PinPolicy::Require`] a failed check is an `ENTANGLE-E0943` error;
/// with [`PinPolicy::Warn`] it is printed to stderr as a warning and the
/// result is `Ok(None)`. Returns the pinned release when the check passes.
/// Reads files and runs `rustc -vV`; nothing is fetched, built or written.
pub fn require_pinned_toolchain(project: &Path, policy: PinPolicy) -> Result<Option<String>> {
    match check_pinned_toolchain(project, &rustc_program()) {
        Ok(v) => Ok(Some(v)),
        Err(e) if policy == PinPolicy::Warn => {
            eprintln!(
                "warning: {e:#}\n(continuing: the exact pin is enforced by `entangle plugins \
                 build`; this build may not reproduce a published package)"
            );
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// [`require_pinned_toolchain`]'s check with an explicit rustc program.
fn check_pinned_toolchain(project: &Path, rustc: &std::ffi::OsStr) -> Result<String> {
    let project = std::fs::canonicalize(project)
        .with_context(|| format!("resolving {}", project.display()))?;
    let root = workspace_root(&project);
    let example = || {
        probe_release(rustc, &project)
            .ok()
            .filter(|r| is_exact_toolchain(r))
            .unwrap_or_else(|| "1.91.1".to_owned())
    };
    let Some(file) = toolchain_file(&project, &root) else {
        let v = example();
        bail!(
            "ENTANGLE-E0943: rust-toolchain.toml missing in {}.\n\
             A reproducible package pins the compiler that builds it. Create {} with\n\n  \
             [toolchain]\n  channel = \"{v}\"\n\n\
             (an exact release, not \"stable\"), commit it, and build again. Nothing was \
             built or written.",
            project.display(),
            project.join("rust-toolchain.toml").display(),
        );
    };
    if let Some(dir) = file.parent() {
        if dir.join("rust-toolchain").is_file() && dir.join("rust-toolchain.toml").is_file() {
            bail!(
                "ENTANGLE-E0943: {} holds both `rust-toolchain` and `rust-toolchain.toml`.\n\
                 rustup uses the legacy `rust-toolchain` file and ignores the other, so the \
                 pin is ambiguous. Keep one (`rust-toolchain.toml`) and build again. Nothing \
                 was built or written.",
                dir.display()
            );
        }
    }
    let channel = toolchain_channel(&file)?;
    if !is_exact_toolchain(&channel) {
        let v = example();
        bail!(
            "ENTANGLE-E0943: {} pins channel = {channel:?}, which is not an exact release: it \
             names whatever toolchain that resolves to on the day of the build.\n\
             Pin a full version instead, e.g.\n\n  [toolchain]\n  channel = \"{v}\"\n\n\
             Nothing was built or written.",
            file.display()
        );
    }
    let active = probe_release(rustc, &project).map_err(|e| {
        anyhow::anyhow!(
            "ENTANGLE-E0943: {} pins Rust {channel}, but asking the compiler for its version \
             failed ({e:#}).\n\
             With rustup, install the pinned toolchain first:\n  \
             rustup toolchain install {channel} --target wasm32-wasip2\n\
             Nothing was built or written.",
            file.display()
        )
    })?;
    if active != channel {
        bail!(
            "ENTANGLE-E0943: {} pins Rust {channel}, but the compiler that would build this \
             package is Rust {active}.\n\
             Something overrides the file (the RUSTUP_TOOLCHAIN variable, `cargo +<toolchain>`, \
             or a toolchain not managed by rustup). Build with Rust {channel}, or change the \
             pin. Nothing was built or written.",
            file.display()
        );
    }
    Ok(channel)
}

/// Environment variables that make cargo run something other than (or
/// around) the pinned compiler.
const COMPILER_OVERRIDE_VARS: &[&str] = &[
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
];

/// `[build]` keys of a cargo config file with the same effect.
const COMPILER_OVERRIDE_KEYS: &[&str] = &["rustc", "rustc-wrapper", "rustc-workspace-wrapper"];

/// Every setting that would make cargo compile `project` with something
/// other than the pinned toolchain's `rustc`: the environment variables in
/// [`COMPILER_OVERRIDE_VARS`] (non-empty; `env` looks them up; `RUSTC=rustc`
/// is what cargo does anyway) and the
/// `[build] rustc`, `rustc-wrapper` and `rustc-workspace-wrapper` keys of
/// `.cargo/config.toml` / `.cargo/config` from the project directory up to
/// its workspace root (bounded like [`toolchain_file`]). A wrapper runs
/// arbitrary code around each compilation, and the toolchain recorded in
/// provenance (`rustc -vV`) would no longer describe what compiled the
/// package. The same keys in a configuration file outside the project (the
/// cargo home's) are not listed: [`build_env::cargo_command`] overrides them.
pub fn compiler_overrides(project: &Path, env: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    let mut found = Vec::new();
    for var in COMPILER_OVERRIDE_VARS {
        let set = env(var).filter(|v| !v.trim().is_empty());
        if let Some(v) = set.filter(|v| *var != "RUSTC" || v != "rustc") {
            found.push(format!("environment variable {var}={v}"));
        }
    }
    let root = workspace_root(project);
    let bounded = project.starts_with(&root);
    for dir in project.ancestors() {
        if !bounded && dir != project {
            break;
        }
        for name in ["config.toml", "config"] {
            let file = dir.join(".cargo").join(name);
            let Ok(text) = std::fs::read_to_string(&file) else {
                continue;
            };
            let Ok(doc) = toml::from_str::<toml::Table>(&text) else {
                found.push(format!(
                    "{} (not valid TOML, so it cannot be checked)",
                    file.display()
                ));
                continue;
            };
            if let Some(build) = doc.get("build").and_then(|b| b.as_table()) {
                for key in COMPILER_OVERRIDE_KEYS {
                    if let Some(v) = build.get(*key) {
                        found.push(format!("{}: [build] {key} = {v}", file.display()));
                    }
                }
            }
        }
        if dir == root {
            break;
        }
    }
    found
}

/// Refuse (or, with [`PinPolicy::Warn`], warn about) a build whose compiler
/// is overridden by a wrapper or a `rustc` setting ([`compiler_overrides`]),
/// with `ENTANGLE-E0943`. Reads the environment and config files only.
pub fn require_no_compiler_override(project: &Path, policy: PinPolicy) -> Result<()> {
    let project = std::fs::canonicalize(project)
        .with_context(|| format!("resolving {}", project.display()))?;
    let found = compiler_overrides(&project, &|k| std::env::var(k).ok());
    if found.is_empty() {
        return Ok(());
    }
    let msg = format!(
        "ENTANGLE-E0943: the compiler for {} is overridden:\n  {}\n\
         A reproducible package is compiled by the pinned toolchain's rustc itself; a wrapper \
         or another rustc would run unrecorded code and make the toolchain in provenance.json \
         untrue. Unset the variable or remove the setting and build again. Nothing was built \
         or written.",
        project.display(),
        found.join("\n  ")
    );
    if policy == PinPolicy::Warn {
        eprintln!("warning: {msg}\n(continuing without the wrappers)");
        return Ok(());
    }
    bail!(msg)
}

// ---------------------------------------------------------------------------
// Exact WIT versions (spec §9.3 "WIT versions")
// ---------------------------------------------------------------------------

/// Is `v` a full semantic version (`MAJOR.MINOR.PATCH`, optional
/// `-prerelease` / `+build`)?
fn is_exact_wit_version(v: &str) -> bool {
    let core = v.split(['-', '+']).next().unwrap_or(v);
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn is_wit_ident(s: &str) -> bool {
    let s = s.strip_prefix('%').unwrap_or(s);
    s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// If `word` is a reference to something in another WIT package
/// (`ns:pkg/item`, with the version after the item as WIT writes it or after
/// the package as `entangle.toml` writes it), return whether it carries an
/// exact version. `None` for anything else (`name: type` has no `/`).
fn wit_reference_is_pinned(word: &str) -> Option<bool> {
    let word = word.trim_end_matches('.');
    let (ns, rest) = word.split_once(':')?;
    if !is_wit_ident(ns) || !rest.contains('/') {
        return None;
    }
    let pkg_end = rest.find(['/', '@'])?;
    if !is_wit_ident(&rest[..pkg_end]) {
        return None;
    }
    Some(match rest.split_once('@') {
        None => false,
        Some((_, after)) => {
            // The version ends at the next `/` (toml form) or at the end.
            let version = after.split('/').next().unwrap_or(after);
            is_exact_wit_version(version.trim_end_matches('.'))
        }
    })
}

/// WIT source with `//` and `/* */` comments blanked out.
fn strip_wit_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'/' && b.get(i + 1) == Some(&b'/') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                if b[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(b.len());
            out.push(' ');
        } else {
            // Comment markers are ASCII, so slicing on them keeps UTF-8 intact.
            let start = i;
            i += 1;
            while i < b.len() && !text.is_char_boundary(i) {
                i += 1;
            }
            out.push_str(&text[start..i]);
        }
    }
    out
}

/// The floating references in one WIT file: `(line, reference)` for every
/// `import` / `export` / `use` / `include` of another package's item that
/// does not name an exact `@x.y.z` version.
///
/// WIT allows whitespace (and line breaks) between the tokens of a
/// reference (`wasi : io / streams @ 0.2.0`), so whitespace next to `:`,
/// `/` and `@` is dropped before the text is split into words; a reference
/// is reported at the line it starts on. This reads `.wit` files only: WIT
/// written inline in Rust (`wit_bindgen::generate!({ inline: ... })`) is
/// not scanned.
pub fn floating_wit_references(text: &str) -> Vec<(usize, String)> {
    let clean = strip_wit_comments(text);
    // (char, line) of the text with the joining whitespace removed.
    let chars: Vec<(char, usize)> = {
        let mut line = 1;
        clean
            .chars()
            .map(|c| {
                let here = line;
                if c == '\n' {
                    line += 1;
                }
                (c, here)
            })
            .collect()
    };
    let joiner = |c: char| matches!(c, ':' | '/' | '@');
    let mut joined: Vec<(char, usize)> = Vec::with_capacity(chars.len());
    let mut i = 0;
    while i < chars.len() {
        let (c, l) = chars[i];
        if c.is_whitespace() {
            let mut j = i;
            while j < chars.len() && chars[j].0.is_whitespace() {
                j += 1;
            }
            let before = joined.last().is_some_and(|&(p, _)| joiner(p));
            let after = j < chars.len() && joiner(chars[j].0);
            if !(before || after) {
                joined.push((' ', l));
            }
            i = j;
            continue;
        }
        joined.push((c, l));
        i += 1;
    }
    let mut out = Vec::new();
    let mut word = String::new();
    let mut start = 0;
    let mut flush = |word: &mut String, start: usize| {
        if wit_reference_is_pinned(word) == Some(false) {
            out.push((start, word.trim_end_matches('.').to_owned()));
        }
        word.clear();
    };
    for &(c, l) in &joined {
        if c.is_whitespace() || ";{},()<>=".contains(c) {
            flush(&mut word, start);
        } else {
            if word.is_empty() {
                start = l;
            }
            word.push(c);
        }
    }
    flush(&mut word, start);
    out
}

fn collect_wit_files(dir: &Path, top: bool, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let Ok(ty) = entry.file_type() else { continue };
        if ty.is_dir() {
            if !is_skipped_dir(&path, top) {
                collect_wit_files(&path, false, out);
            }
        } else if ty.is_file() && path.extension().and_then(|e| e.to_str()) == Some("wit") {
            out.push(path);
        }
    }
}

/// Fail with `ENTANGLE-E0942` if `[build] wit_world` in the source manifest
/// names a WIT world without an exact version (`entangle:plugin/plugin`,
/// `entangle:plugin@0.1/plugin`).
pub fn require_pinned_wit_world(manifest_text: &str, manifest_path: &Path) -> Result<()> {
    let Some(world) = toml::from_str::<toml::Table>(manifest_text)
        .ok()
        .and_then(|d| {
            d.get("build")?
                .get("wit_world")?
                .as_str()
                .map(str::to_owned)
        })
    else {
        return Ok(());
    };
    if wit_reference_is_pinned(&world) == Some(true) {
        return Ok(());
    }
    bail!(
        "ENTANGLE-E0942: floating WIT import: [build] wit_world = {world:?} in {} does not name \
         an exact version.\n\
         A reproducible package states the interface version it was built against. Write it \
         in full, e.g. wit_world = \"entangle:plugin@0.1.0/plugin\". Nothing was built or \
         written.",
        manifest_path.display()
    )
}

/// Fail with `ENTANGLE-E0942` if any `.wit` file under `dirs` (the project
/// and its path dependencies; build output and VCS directories skipped)
/// imports, exports, uses or includes another package's item without an
/// exact `@x.y.z` version. The error names every such import.
pub fn require_pinned_wit_imports(dirs: &[PathBuf]) -> Result<()> {
    let mut findings = Vec::new();
    for dir in dirs {
        let mut files = Vec::new();
        if dir.is_file() {
            files.push(dir.clone());
        } else {
            collect_wit_files(dir, true, &mut files);
        }
        for file in files {
            let Ok(text) = std::fs::read_to_string(&file) else {
                continue;
            };
            for (line, reference) in floating_wit_references(&text) {
                findings.push(format!("  {}:{line}: {reference}", file.display()));
            }
        }
    }
    if findings.is_empty() {
        return Ok(());
    }
    bail!(
        "ENTANGLE-E0942: floating WIT import{}:\n{}\n\
         Every WIT import of another package must pin an exact version \
         (`wasi:io/streams@0.2.0`, not `wasi:io/streams` or `@0.2`): otherwise the same \
         source resolves to whatever version is on disk on the day of the build. Nothing was \
         built or written.",
        if findings.len() == 1 { "" } else { "s" },
        findings.join("\n")
    )
}

/// The WIT locations a crate's `wit_bindgen::generate!` invocations name
/// with `path: "…"` (or `path: ["…", …]`), resolved against the crate
/// directory as wit-bindgen resolves them, that exist on disk. Found by a
/// plain text scan of the crate's `src/**/*.rs`; WIT passed inline
/// (`inline: "…"`) is not covered.
///
/// This is how the repository's plugins get their WIT: the SDK's
/// `generate!` reads `../entangle-wit/wit`, which is not a cargo path
/// dependency, so scanning path dependencies alone would never see it.
pub fn wit_bindgen_paths(crate_dir: &Path) -> Vec<PathBuf> {
    fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            match e.file_type() {
                Ok(t) if t.is_dir() => rust_files(&p, out),
                Ok(t) if t.is_file() && p.extension().is_some_and(|x| x == "rs") => out.push(p),
                _ => {}
            }
        }
    }
    /// The string literals right after `path:` in `body`.
    fn path_literals(body: &str) -> Vec<String> {
        let mut out = Vec::new();
        let Some(at) = body.find("path") else {
            return out;
        };
        let rest = body[at + 4..].trim_start();
        let Some(rest) = rest.strip_prefix(':') else {
            return out;
        };
        let rest = rest.trim_start();
        let list = if let Some(r) = rest.strip_prefix('[') {
            r.split(']').next().unwrap_or("")
        } else {
            rest.split([',', '}']).next().unwrap_or("")
        };
        for part in list.split(',') {
            let part = part.trim();
            if let Some(lit) = part.strip_prefix('"').and_then(|p| p.strip_suffix('"')) {
                out.push(lit.to_owned());
            }
        }
        out
    }
    let mut files = Vec::new();
    rust_files(&crate_dir.join("src"), &mut files);
    let mut found = Vec::new();
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        let mut from = 0;
        while let Some(i) = text[from..].find("generate!") {
            let start = from + i;
            let body: String = text[start..].chars().take(4000).collect();
            let body = body.split("});").next().unwrap_or(&body);
            for lit in path_literals(body) {
                let p = crate_dir.join(&lit);
                let p = std::fs::canonicalize(&p).unwrap_or(p);
                if p.exists() && !found.contains(&p) {
                    found.push(p);
                }
            }
            from = start + "generate!".len();
        }
    }
    found
}

// ---------------------------------------------------------------------------
// Path remapping and build recipe
// ---------------------------------------------------------------------------

/// The reproducible build recipe, as recorded in provenance. Contains no
/// absolute paths: remap sources are written as `$PROJECT`, `$CARGO_HOME`, ...
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildRecipe {
    /// `release` and `commit-hash` of the rustc that built the artifact.
    pub toolchain: String,
    /// Cargo arguments (without `--manifest-path`).
    pub cargo_args: Vec<String>,
    /// Logical RUSTFLAGS (remap sources as placeholders).
    pub rustflags: Vec<String>,
    /// `SOURCE_DATE_EPOCH` exported to the build.
    pub source_date_epoch: u64,
    /// How crate identities were computed ([`crate_ids::SCHEME`]). `None`
    /// (packages with [`Provenance::schema`] 1): cargo's own, which depend
    /// on the location of path dependencies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crate_ids: Option<String>,
    /// Host triple the artifact was built on and for. Recorded for native
    /// plugins only (a wasm component does not depend on the build host, and
    /// its provenance must not either).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

/// A build recipe plus the concrete rustc flags to run it with.
pub struct PreparedBuild {
    /// What gets recorded.
    pub recipe: BuildRecipe,
    /// The actual flags (real paths), one rustc argument per element.
    pub rustflags: Vec<String>,
}

impl PreparedBuild {
    /// The flags as a `CARGO_ENCODED_RUSTFLAGS` value (`0x1f`-separated).
    ///
    /// The remap flags carry real paths, which may contain spaces; cargo
    /// splits `RUSTFLAGS` on whitespace, so it cannot carry them.
    pub fn encoded_rustflags(&self) -> String {
        self.rustflags.join("\x1f")
    }
}

/// The user's rustc flags from the environment, read the way cargo reads
/// them: `CARGO_ENCODED_RUSTFLAGS` (`0x1f`-separated; set but empty means
/// none) takes precedence over `RUSTFLAGS` (whitespace-separated).
fn env_rustflags() -> Vec<String> {
    if let Ok(enc) = std::env::var("CARGO_ENCODED_RUSTFLAGS") {
        if enc.is_empty() {
            return Vec::new();
        }
        return enc.split('\x1f').map(str::to_owned).collect();
    }
    std::env::var("RUSTFLAGS")
        .ok()
        .map(|s| s.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default()
}

/// `$CARGO_HOME`, or its default.
pub fn cargo_home() -> Option<PathBuf> {
    home_dir("CARGO_HOME", ".cargo")
}

/// `$<var>`, or `default_sub` in the home directory when it is unset or empty
/// (cargo and rustup treat both alike).
fn home_dir(var: &str, default_sub: &str) -> Option<PathBuf> {
    if let Some(v) = build_env::non_empty(std::env::var_os(var)) {
        return Some(PathBuf::from(v));
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(default_sub))
}

/// Every spelling of `p` (as given and canonical) that exists.
fn spellings(p: &Path) -> Vec<PathBuf> {
    let mut v = vec![p.to_path_buf()];
    if let Ok(c) = std::fs::canonicalize(p) {
        if c != p {
            v.push(c);
        }
    }
    v
}

/// Path-dependency directories of the package at `manifest`, transitively
/// (those reachable through `path = ...` dependencies), as `(name, dir)`.
/// From `schema` 2 on, the directories that `[patch]` names count too
/// ([`build_inputs::replaced_dependencies`]).
pub fn path_dependencies(
    manifest: &Path,
    cargo: &str,
    schema: u32,
) -> Result<Vec<(String, PathBuf)>> {
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    if schema >= 2 {
        out = build_inputs::replaced_dependencies(&project_dir(manifest))?;
    }
    let mut seen: BTreeSet<PathBuf> = out.iter().map(|(_, dir)| dir.clone()).collect();
    let mut queue = vec![manifest.to_path_buf()];
    queue.extend(seen.iter().map(|dir| dir.join("Cargo.toml")));
    while let Some(m) = queue.pop() {
        let o = Command::new(cargo)
            .args(["metadata", "--format-version", "1", "--no-deps"])
            .arg("--manifest-path")
            .arg(&m)
            .output()
            .context("running `cargo metadata` — is cargo on PATH?")?;
        if !o.status.success() {
            bail!(
                "cargo metadata failed for {}:\n{}",
                m.display(),
                String::from_utf8_lossy(&o.stderr).trim()
            );
        }
        let json: serde_json::Value = serde_json::from_slice(&o.stdout)?;
        let canon_m = std::fs::canonicalize(&m).unwrap_or_else(|_| m.clone());
        let Some(pkgs) = json.get("packages").and_then(|p| p.as_array()) else {
            continue;
        };
        for pkg in pkgs {
            let pm = pkg
                .get("manifest_path")
                .and_then(|v| v.as_str())
                .map(PathBuf::from);
            if pm.as_deref() != Some(canon_m.as_path()) && pm.as_deref() != Some(m.as_path()) {
                continue;
            }
            for dep in pkg
                .get("dependencies")
                .and_then(|d| d.as_array())
                .into_iter()
                .flatten()
            {
                let (Some(name), Some(path)) = (
                    dep.get("name").and_then(|v| v.as_str()),
                    dep.get("path").and_then(|v| v.as_str()),
                ) else {
                    continue;
                };
                let dir = PathBuf::from(path);
                if seen.insert(dir.clone()) {
                    out.push((name.to_owned(), dir.clone()));
                    queue.push(dir.join("Cargo.toml"));
                }
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Build the `--remap-path-prefix` flags: `(logical, actual)` pairs.
/// Later entries win in rustc, so the most specific go last.
fn remap_flags(
    project: &Path,
    deps: &[(String, PathBuf)],
    target_dir: Option<&Path>,
    sysroot: Option<&Path>,
) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = Vec::new();
    let mut add = |placeholder: &str, real: &Path, to: &str| {
        for s in spellings(real) {
            v.push((
                format!("--remap-path-prefix={placeholder}={to}"),
                format!("--remap-path-prefix={}={to}", s.display()),
            ));
        }
    };
    if let Some(r) = home_dir("RUSTUP_HOME", ".rustup") {
        add("$RUSTUP_HOME", &r, "/entangle/rustup");
    }
    if let Some(c) = cargo_home() {
        add("$CARGO_HOME", &c, "/entangle/cargo");
    }
    add("$PROJECT", project, "/entangle/src");
    for (name, dir) in deps {
        add(
            &format!("$PATHDEP({name})"),
            dir,
            &format!("/entangle/deps/{name}"),
        );
    }
    // The target dir holds build-script output (`OUT_DIR`) that generated
    // code `include!`s, so its path reaches panic locations. After `$PROJECT`:
    // the default target dir is inside the project and must win.
    if let Some(t) = target_dir {
        add("$TARGET", t, "/entangle/target");
    }
    if let Some(s) = sysroot {
        add("$SYSROOT", s, "/entangle/sysroot");
    }
    // Logical form deduplicated (canonical and non-canonical share a placeholder).
    let mut seen = BTreeSet::new();
    let mut flags = Vec::new();
    for (logical, actual) in v {
        // Keep every actual spelling; dedupe only identical (logical, actual).
        if seen.insert((logical.clone(), actual.clone())) {
            flags.push((logical, actual));
        }
    }
    flags
}

/// `release` + `commit-hash` from `rustc -vV` run in `dir` (so a project's
/// `rust-toolchain.toml` applies). Host triple deliberately omitted: the same
/// toolchain on different hosts must record the same string.
pub fn toolchain_id(dir: &Path) -> Result<String> {
    let out = Command::new(rustc_program())
        .arg("-vV")
        .current_dir(dir)
        .output()
        .context("running `rustc -vV` — is rustc on PATH?")?;
    if !out.status.success() {
        bail!("rustc -vV failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let field = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k))
            .map(|s| s.trim().to_owned())
            .unwrap_or_else(|| "unknown".into())
    };
    Ok(format!(
        "rustc {} ({})",
        field("release:"),
        field("commit-hash:")
    ))
}

fn sysroot(dir: &Path) -> Option<PathBuf> {
    let out = Command::new(rustc_program())
        .args(["--print", "sysroot"])
        .current_dir(dir)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| PathBuf::from(String::from_utf8_lossy(&out.stdout).trim()))
}

/// The `host:` triple of the rustc that runs in `dir`.
pub fn host_triple(dir: &Path) -> Result<String> {
    let out = Command::new(rustc_program())
        .arg("-vV")
        .current_dir(dir)
        .output()
        .context("running `rustc -vV` — is rustc on PATH?")?;
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("host:"))
        .map(|h| h.trim().to_owned())
        .context("`rustc -vV` printed no host triple")
}

/// The cargo arguments of the reproducible wasm build of `package` for
/// `target`. The package is named because a workspace root with
/// `default-members` builds those instead of its own package; `None` gives
/// the arguments of a package with [`Provenance::schema`] 1.
pub fn wasm_cargo_args(target: &str, package: Option<&str>) -> Vec<String> {
    let mut args = vec!["build", "--release", "--locked", "--target", target];
    if let Some(p) = package {
        args.extend(["--package", p]);
    }
    args.into_iter().map(str::to_owned).collect()
}

/// Assemble the recipe and the concrete rustc flags for building `manifest`
/// with `cargo <cargo_args>` into `target_dir` (cargo's effective target
/// directory for this build) with `SOURCE_DATE_EPOCH = source_date_epoch`.
/// `host` is recorded as given (native builds; `None` for wasm); `schema` is
/// the [`Provenance::schema`] whose rules the build follows.
pub fn prepare_build(
    manifest: &Path,
    cargo_args: Vec<String>,
    host: Option<String>,
    cargo: &str,
    target_dir: &Path,
    source_date_epoch: u64,
    schema: u32,
) -> Result<PreparedBuild> {
    let project = project_dir(manifest);
    let project = std::fs::canonicalize(&project)
        .with_context(|| format!("resolving {}", project.display()))?;
    let deps = path_dependencies(manifest, cargo, schema)?;
    let sysroot = sysroot(&project);
    let remaps = remap_flags(&project, &deps, Some(target_dir), sysroot.as_deref());

    // User-provided flags are kept (and recorded) ahead of ours.
    let user = env_rustflags();

    let mut logical = user.clone();
    let mut actual = user;
    for (l, a) in remaps {
        // Canonical and as-given spellings share one logical flag.
        if !logical.contains(&l) {
            logical.push(l);
        }
        actual.push(a);
    }
    Ok(PreparedBuild {
        recipe: BuildRecipe {
            toolchain: toolchain_id(&project)?,
            cargo_args,
            rustflags: logical,
            source_date_epoch,
            crate_ids: (schema >= 2).then(|| crate_ids::SCHEME.to_owned()),
            host,
        },
        rustflags: actual,
    })
}

// ---------------------------------------------------------------------------
// Source digest
// ---------------------------------------------------------------------------

/// `true` for a directory `entangle plugins build` wrote a package into
/// (`--out`, by default `dist/`): it holds a `plugin.wasm.sig` or
/// `plugin.bin.sig`. Recognised by content, not by name, so the publisher and
/// a verifier skip the same directories without knowing the `--out` used.
fn is_package_output_dir(dir: &Path) -> bool {
    [
        entangle_runtime::loader::WASM_ARTIFACT,
        entangle_runtime::loader::NATIVE_ARTIFACT,
    ]
    .iter()
    .any(|a| dir.join(format!("{a}.sig")).is_file())
}

/// `true` for a cargo target directory (cargo writes `CACHEDIR.TAG` into
/// every target dir it creates), wherever it is and whatever its name.
fn is_cargo_target_dir(dir: &Path) -> bool {
    dir.join("CACHEDIR.TAG").is_file()
}

/// `true` for a name that version control uses for its own files.
pub fn is_vcs_name(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|n| DIGEST_SKIP_DIRS.iter().any(|s| n == *s))
}

/// `true` for a directory that [`source_digest`] leaves out. `top`: it is
/// directly below the digest root.
fn is_skipped_dir(dir: &Path, top: bool) -> bool {
    let output = |n| DIGEST_SKIP_ROOT_DIRS.iter().any(|s| n == *s);
    is_vcs_name(dir)
        || (top && dir.file_name().is_some_and(output))
        || is_package_output_dir(dir)
        || is_cargo_target_dir(dir)
}

/// `true` when [`source_digest`] of the directory `root` covers a file at
/// `path`, whether or not that file exists.
pub fn is_digested(root: &Path, path: &Path) -> bool {
    path.starts_with(root)
        && !is_vcs_name(path)
        && !path
            .ancestors()
            .skip(1)
            .take_while(|d| *d != root)
            .any(|d| is_skipped_dir(d, d.parent() == Some(root)))
}

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let ty = entry.file_type()?;
        if ty.is_dir() {
            if is_skipped_dir(&path, dir == root) {
                continue;
            }
            collect_files(root, &path, out)?;
        } else if ty.is_file() && !is_vcs_name(&path) {
            // `.git` is a file in a submodule and in a linked working tree.
            out.push(path.strip_prefix(root).unwrap_or(&path).to_path_buf());
        }
    }
    Ok(())
}

/// SHA-256 over a source tree: for every regular file (sorted by
/// `/`-separated relative path; top-level `target/` and `dist/`, VCS dirs,
/// cargo target dirs and package output directories skipped)
/// `path \0 len(u64 LE) content`. Independent of mtimes, permissions, owners
/// and the checkout location. Symbolic links are skipped; those that the
/// build uses are in [`Provenance::other_inputs`].
pub fn source_digest(dir: &Path) -> Result<String> {
    digest_files(dir, digested_files(dir)?)
}

/// The files that [`source_digest`] of `dir` covers, relative to `dir`.
pub fn digested_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    collect_files(dir, dir, &mut files)?;
    Ok(files)
}

/// The digest of [`source_digest`] over `files`, given relative to `dir`.
fn digest_files(dir: &Path, files: Vec<PathBuf>) -> Result<String> {
    let mut keyed: Vec<(String, PathBuf)> = files
        .into_iter()
        .map(|rel| {
            let key = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            (key, rel)
        })
        .collect();
    keyed.sort();
    let mut h = Sha256::new();
    for (key, rel) in keyed {
        let bytes = std::fs::read(dir.join(&rel))
            .with_context(|| format!("reading {}", dir.join(&rel).display()))?;
        h.update(key.as_bytes());
        h.update([0u8]);
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(&bytes);
    }
    Ok(format!("sha256:{}", hex::encode(h.finalize())))
}

/// The files outside `project` (canonical) that apply to it as a member of
/// the workspace at `root`: the workspace's `Cargo.toml` (profiles, patches,
/// inherited settings) and `Cargo.lock`, and the toolchain and cargo
/// configuration files in the directories between them. Empty when the project
/// is its own workspace root.
fn workspace_files(project: &Path, root: &Path) -> Vec<PathBuf> {
    if project == root {
        return Vec::new();
    }
    let mut files = vec![root.join("Cargo.toml"), root.join("Cargo.lock")];
    for dir in project.ancestors().skip(1) {
        if !dir.starts_with(root) {
            break;
        }
        files.extend(
            [
                "rust-toolchain.toml",
                "rust-toolchain",
                ".cargo/config.toml",
                ".cargo/config",
            ]
            .map(|f| dir.join(f)),
        );
    }
    files.retain(|f| f.is_file());
    files
}

/// Everything the provenance says about the source, computed from the source.
struct SourceRecord {
    source_digest: String,
    path_dependencies: Vec<PathDepDigest>,
    workspace_digest: Option<String>,
    other_inputs: Option<String>,
    /// The directories and files that the digests cover.
    covered: Vec<PathBuf>,
}

/// What a compilation read, as cargo reports it.
#[derive(Debug, Clone, Default)]
pub struct CompilerInputs {
    /// The files ([`build_inputs::read_dep_info`]).
    pub files: Vec<PathBuf>,
    /// The target directory: files in it are build output.
    pub target_dir: PathBuf,
}

/// `inputs` is `None` before the build and for a pre-built artifact.
fn source_record(
    project: &Path,
    inputs: Option<&CompilerInputs>,
    schema: u32,
) -> Result<SourceRecord> {
    let manifest = project.join("Cargo.toml");
    let canonical = std::fs::canonicalize(project)
        .with_context(|| format!("resolving {}", project.display()))?;
    let mut record = SourceRecord {
        source_digest: source_digest(project)?,
        path_dependencies: Vec::new(),
        workspace_digest: None,
        other_inputs: None,
        covered: vec![canonical.clone()],
    };
    // Files that cargo and this program read. Only those that turn out to be
    // links, or to lie outside the digested directories, matter below.
    let mut read: Vec<PathBuf> = [
        "entangle.toml",
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "rust-toolchain",
        ".cargo/config.toml",
        ".cargo/config",
    ]
    .map(|f| project.join(f))
    .into();
    let mut files = Vec::new();
    // A project packaging a pre-built artifact (`--wasm`) may have no
    // Cargo.toml at all; it then has no path dependencies to digest.
    if manifest.is_file() {
        for (name, dir) in path_dependencies(&manifest, &cargo_bin(), schema)? {
            record.path_dependencies.push(PathDepDigest {
                name,
                digest: source_digest(&dir)?,
            });
            let dir = std::fs::canonicalize(&dir)
                .with_context(|| format!("resolving {}", dir.display()))?;
            // Its own manifest, and the one it may inherit values from.
            read.push(dir.join("Cargo.toml"));
            read.push(workspace_root(&dir).join("Cargo.toml"));
            record.covered.push(dir);
        }
        let root = workspace_root(&canonical);
        files = workspace_files(&canonical, &root);
        if !files.is_empty() {
            let relative = files
                .iter()
                .map(|f| f.strip_prefix(&root).unwrap_or(f).to_path_buf())
                .collect();
            record.workspace_digest = Some(digest_files(&root, relative)?);
        }
    }
    let dirs = record.covered.clone();
    let mut real_files = Vec::new();
    for (real, links) in files.iter().filter_map(|f| build_inputs::resolve(f)) {
        record.covered.extend(links);
        real_files.push(real);
    }
    if schema >= 2 {
        let built = inputs
            .map(|i| std::fs::canonicalize(&i.target_dir))
            .transpose()
            .context("resolving the target directory")?;
        read.extend(inputs.into_iter().flat_map(|i| i.files.iter().cloned()));
        let other = build_inputs::other_inputs(&read, &dirs, &real_files, built.as_deref())?;
        // The way to the project itself is not part of the source.
        let own = build_inputs::resolve(project).map_or(Vec::new(), |(_, links)| links);
        record
            .covered
            .extend(other.paths.into_iter().filter(|p| !own.contains(p)));
        record.other_inputs = other.digest;
    }
    record.covered.extend(real_files);
    Ok(record)
}

// ---------------------------------------------------------------------------
// Provenance
// ---------------------------------------------------------------------------

/// Digest of one path dependency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathDepDigest {
    /// Crate name.
    pub name: String,
    /// [`source_digest`] of its directory.
    pub digest: String,
}

/// How the package archive was compressed. The bytes of the archive depend on
/// both values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveRecipe {
    /// Version of the zstd library.
    pub zstd: String,
    /// `--threads`.
    pub threads: u32,
}

/// The [`Provenance::schema`] this version writes. Schema 1 has no
/// `workspace_digest`, `other_inputs`, `git_dirty`, `archive` or
/// `build.crate_ids`, knows no `[patch]` directories, and its signed manifest
/// has no computed `implied_tier`. [`verify_rebuild`] still rebuilds such a
/// package the way it was built.
pub const PROVENANCE_SCHEMA: u32 = 2;

/// `provenance.json`: how a package was built.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// Schema version, 1 to [`PROVENANCE_SCHEMA`].
    pub schema: u32,
    /// Plugin id of the signed manifest.
    pub plugin_id: String,
    /// [`source_digest`] of the project directory.
    pub source_digest: String,
    /// Digests of path dependencies (outside the project directory).
    pub path_dependencies: Vec<PathDepDigest>,
    /// Digest of the files at and below the workspace root that apply to the
    /// project ([`workspace_files`]); absent when the project is its own
    /// workspace root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_digest: Option<String>,
    /// Digest of the other files that the build read
    /// ([`build_inputs::other_inputs`]); absent when there are none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_inputs: Option<String>,
    /// Git commit of the source, when it was in a repository.
    pub git_commit: Option<String>,
    /// `true` when the files covered by the digests above were not exactly
    /// those of `git_commit` (changed, untracked, ignored by git, or outside
    /// the repository). Absent without a commit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_dirty: Option<bool>,
    /// Build recipe; `None` when a pre-built artifact was packaged (`--wasm`).
    pub build: Option<BuildRecipe>,
    /// `true` when the artifact was supplied pre-built (`plugins build --wasm`
    /// or `--bin`): nothing was compiled, so the packager's source rules
    /// (lockfile, toolchain pin, WIT versions) were not applied and the
    /// source digest says nothing about how the artifact was made. Omitted
    /// from the JSON when `false`, so built packages are unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub prebuilt: bool,
    /// BLAKE3 (hex) of the artifact (`plugin.wasm` or `plugin.bin`).
    pub artifact_blake3: String,
    /// BLAKE3 (hex) of `entangle.toml`.
    pub manifest_blake3: String,
    /// How the archive holding this file was compressed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive: Option<ArchiveRecipe>,
}

/// Compute the provenance for a project and its built artifact.
pub fn make_provenance(
    project: &Path,
    plugin_id: &str,
    build: Option<(BuildRecipe, CompilerInputs)>,
    wasm: &[u8],
    manifest: &[u8],
    threads: u32,
) -> Result<Provenance> {
    let (recipe, inputs) = build.unzip();
    let source = source_record(project, inputs.as_ref(), PROVENANCE_SCHEMA)?;
    let git_commit = source_git::head_commit(project);
    let git_dirty = git_commit.as_deref().and_then(|c| {
        source_git::changes_since(project, &source.covered, c).map(|changed| !changed.is_empty())
    });
    Ok(Provenance {
        schema: PROVENANCE_SCHEMA,
        plugin_id: plugin_id.to_owned(),
        source_digest: source.source_digest,
        path_dependencies: source.path_dependencies,
        workspace_digest: source.workspace_digest,
        other_inputs: source.other_inputs,
        git_commit,
        git_dirty,
        prebuilt: recipe.is_none(),
        build: recipe,
        artifact_blake3: blake3::hash(wasm).to_hex().to_string(),
        manifest_blake3: blake3::hash(manifest).to_hex().to_string(),
        archive: Some(ArchiveRecipe {
            zstd: entangle_oci::zstd_version().to_owned(),
            threads,
        }),
    })
}

fn cargo_bin() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned())
}

/// Largest value of `plugins build --threads`.
pub const MAX_THREADS: u32 = 256;

/// Result of [`write_archive`].
pub struct ArchiveInfo {
    /// Path of the `.tar.zst`.
    pub path: PathBuf,
    /// SHA-256 hex of the archive bytes.
    pub sha256: String,
    /// Path of the detached signature, `<archive>.sig`.
    pub signature: PathBuf,
    /// What the publisher should know about the archive. For the caller to
    /// print: a closed output must not end the command between two files.
    pub warnings: Vec<String>,
}

/// Write `dist/provenance.json`, the package archive
/// `dist/<name>-<version>.tar.zst` and its detached signature
/// `dist/<name>-<version>.tar.zst.sig` (what a plain-HTTPS install fetches
/// from `<url>.sig`; see `entangle_oci::detached`), returning the archive
/// path and SHA-256.
///
/// `threads` > 1 compresses with that many threads; the archive is then not
/// bit-stable across thread counts (`entangle_oci::pack_with_threads`).
pub fn write_archive(
    dist: &Path,
    project: &Path,
    plugin_id: &str,
    build: Option<(BuildRecipe, CompilerInputs)>,
    keypair: &entangle_signing::IdentityKeyPair,
    threads: u32,
) -> Result<ArchiveInfo> {
    let mut files = PackageFiles::read_dir(dist).map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut prov = make_provenance(
        project,
        plugin_id,
        build,
        &files.wasm,
        &files.manifest,
        threads,
    )?;
    let mut warnings = Vec::new();
    if prov.git_dirty == Some(true) {
        warnings.push(format!(
            "the source is not exactly git commit {} (changed, untracked or ignored \
             files, or a dependency outside the repository); provenance.json records \
             \"git_dirty\": true",
            prov.git_commit.as_deref().unwrap_or_default()
        ));
    }
    files.provenance = Some(serde_json::to_vec_pretty(&prov)?);
    // Too small to split: the archive is the single-threaded one, and says so.
    if threads > 1 && entangle_oci::pack_frame_count(&files, threads) == 1 {
        if let Some(a) = &mut prov.archive {
            a.threads = 1;
        }
        files.provenance = Some(serde_json::to_vec_pretty(&prov)?);
    }
    std::fs::write(
        dist.join(FILE_PROVENANCE),
        files.provenance.as_deref().unwrap_or_default(),
    )
    .with_context(|| format!("writing {}", dist.join(FILE_PROVENANCE).display()))?;

    let bytes =
        entangle_oci::pack_with_threads(&files, threads).map_err(|e| anyhow::anyhow!("{e}"))?;
    if threads > 1 {
        let frames = entangle_oci::pack_frame_count(&files, threads);
        if frames > 1 {
            warnings.push(format!(
                "--threads {threads}: the archive is compressed as {frames} independent \
                 zstd frames and is NOT bit-stable across thread counts. Its sha256 and \
                 detached signature differ from the default single-threaded archive (and from \
                 any other --threads value); publish the default one where a third party is \
                 expected to reproduce the digest."
            ));
        } else {
            warnings.push(format!(
                "--threads {threads}: this package is small enough to be compressed as \
                 one zstd frame, so this archive is identical to the default one. For a larger \
                 package --threads output is NOT bit-stable across thread counts; publish the \
                 default archive where a third party is expected to reproduce the digest."
            ));
        }
    }
    let stem = plugin_id
        .rsplit('/')
        .next()
        .unwrap_or(plugin_id)
        .replace('@', "-");
    let path = dist.join(format!("{stem}.tar.zst"));
    std::fs::write(&path, &bytes).with_context(|| format!("writing {}", path.display()))?;
    let signature = dist.join(format!("{stem}.tar.zst.sig"));
    let sig = entangle_oci::sign_archive(&bytes, plugin_id, keypair)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    std::fs::write(&signature, sig).with_context(|| format!("writing {}", signature.display()))?;
    Ok(ArchiveInfo {
        path,
        sha256: hex::encode(Sha256::digest(&bytes)),
        signature,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// Rebuild verification (ATC-PKG-4)
// ---------------------------------------------------------------------------

/// Outcome of [`verify_rebuild`].
#[derive(Debug)]
pub enum RebuildVerdict {
    /// The rebuild matches the package.
    Pass(Vec<String>),
    /// First difference found.
    Fail(String),
}

fn first_byte_difference(a: &[u8], b: &[u8]) -> String {
    match a.iter().zip(b).position(|(x, y)| x != y) {
        Some(i) => format!(
            "first differing byte at offset {i} (lengths {} vs {})",
            a.len(),
            b.len()
        ),
        None => format!(
            "lengths differ ({} vs {}) but common prefix is identical",
            a.len(),
            b.len()
        ),
    }
}

/// Load a package from a `.tar.zst` file or a build output directory.
pub fn load_package(p: &Path) -> Result<LoadedPackage> {
    if p.is_dir() {
        let files = PackageFiles::read_dir(p).map_err(|e| anyhow::anyhow!("{e}"))?;
        return Ok(LoadedPackage {
            files,
            archive: None,
        });
    }
    let bytes = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
    let files = entangle_oci::unpack(&bytes)
        .map_err(|e| anyhow::anyhow!("{e}"))
        .with_context(|| format!("{} is not a plugin package", p.display()))?;
    Ok(LoadedPackage {
        files,
        archive: Some(bytes),
    })
}

/// A package as it was when it was read.
pub struct LoadedPackage {
    /// Its files.
    pub files: PackageFiles,
    /// The archive they came from; `None` for a package directory.
    pub archive: Option<Vec<u8>>,
}

/// Check that a publisher in `keyring` signed the artifact and the manifest of
/// `files`. The outer error is a package that cannot be read; the inner one is
/// the reason why the signature does not count.
pub fn check_publisher(
    files: &PackageFiles,
    keyring: Option<&entangle_signing::Keyring>,
) -> Result<std::result::Result<entangle_signing::SignatureBundle, String>> {
    let bundle: entangle_signing::SignatureBundle = toml::from_str(
        std::str::from_utf8(&files.signature).context("signature bundle is not UTF-8")?,
    )
    .map_err(|e| anyhow::anyhow!("{}", escape_controls(e.message())))
    .context("parsing the package's signature bundle")?;
    if keyring.is_some_and(|kr| kr.is_revoked(&bundle.publisher_fingerprint)) {
        return Ok(Err(
            RevokedKey::new(&bundle.publisher_fingerprint).to_string()
        ));
    }
    let Some(kr) = keyring.filter(|kr| kr.lookup(&bundle.publisher_fingerprint).is_some()) else {
        return Ok(Err(format!(
            "publisher {} is not in the keyring, so the package signature cannot be \
             checked; trust the publisher's key with `entangle keyring add <public-key-hex>` \
             (or pass --keyring <file>) and verify again",
            hex::encode(bundle.publisher_fingerprint)
        )));
    };
    if let Err(e) = entangle_signing::verify_artifact(&files.wasm, &files.manifest, &bundle, kr) {
        return Ok(Err(format!("signature does not verify: {e}")));
    }
    Ok(Ok(bundle))
}

/// Start of the names of the directories that hold a clone.
const CLONE_PREFIX: &str = ".verify-clone-";

/// The directory of a clone. It is removed with this value, or by a later
/// [`clone_dir`] if the process ends before that.
pub struct CloneDir {
    // Dropped in this order: the directory goes while it is still locked.
    dir: tempfile::TempDir,
    _lock: FileLock,
}

/// Create a directory for a clone in `parent`, and remove those of earlier
/// runs that were interrupted. Each one contains a lock file that its process
/// holds.
fn clone_dir(parent: &Path) -> Result<CloneDir> {
    // Held until the new directory is locked, so that no other process takes
    // it for a leftover.
    let _creating =
        FileLock::acquire(&parent.join("verify-clone")).context("taking the lock for clones")?;
    let lock_of = |dir: &Path| dir.join("clone");
    for entry in std::fs::read_dir(parent)?.flatten() {
        let named = entry
            .file_name()
            .to_string_lossy()
            .starts_with(CLONE_PREFIX);
        if !named || !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let left = entry.path();
        let Ok(Some(_unused)) = FileLock::try_acquire(&lock_of(&left)) else {
            continue;
        };
        match std::fs::remove_dir_all(&left) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => eprintln!(
                "warning: cannot remove {}, which an interrupted `plugins verify --clone` \
                 left: {e}",
                left.display()
            ),
            _ => {}
        }
    }
    let dir = tempfile::Builder::new()
        .prefix(CLONE_PREFIX)
        .tempdir_in(parent)?;
    let lock = FileLock::acquire(&lock_of(dir.path()))?;
    Ok(CloneDir { dir, _lock: lock })
}

/// The source of the package `files` at the git commit that it records: a
/// local clone of the repository containing `source` (spec §9.3 "re-clone the
/// source at the recorded commit"), in a temporary directory below
/// `~/.entangle`. Returns the directory to keep and the project in it.
/// `ENTANGLE-E0974` when there is no such source.
///
/// cargo and rustup read configuration in every directory above the source, so
/// the clone is not made in the system's temporary directory, where every user
/// can create files.
pub fn clone_recorded_source(files: &PackageFiles, source: &Path) -> Result<(CloneDir, PathBuf)> {
    let prov: Provenance = files
        .provenance
        .as_deref()
        .map(serde_json::from_slice)
        .transpose()
        .context("ENTANGLE-E0831: provenance.json is malformed")?
        .with_context(|| format!("ENTANGLE-E0831: package has no {FILE_PROVENANCE}"))?;
    let Some(commit) = &prov.git_commit else {
        bail!(
            "ENTANGLE-E0974: the package records no git commit to clone; verify it against a \
             source directory without --clone"
        );
    };
    let shown = escape_controls(commit);
    if prov.git_dirty == Some(true) {
        bail!(
            "ENTANGLE-E0974: the package records changes on top of git commit {shown}, so no \
             clone has its source; verify it against the source directory without --clone"
        );
    }
    let parent = crate::config::entangle_dir();
    let mut create = std::fs::DirBuilder::new();
    create.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut create, 0o700);
    create
        .create(&parent)
        .with_context(|| format!("creating {}", parent.display()))?;
    let temp = clone_dir(&parent).context("creating a directory for the clone")?;
    build_env::require_no_config_above(temp.dir.path())?;
    let project = source_git::clone_at(source, commit, &temp.dir.path().join("source"))
        .with_context(|| {
            format!("ENTANGLE-E0974: cannot clone the source at the recorded git commit {shown}")
        })?;
    Ok((temp, project))
}

/// Check the recorded git commit of `prov` against the repository of
/// `project`: the files in `covered`, whose digests are already known to be
/// the recorded ones, must be those of the commit unless the record says that
/// they were not. The verifier may be at another commit. Returns what to print,
/// or the difference. Without `complete`, `covered` lacks the files that only
/// the rebuild names, so finding no change proves nothing yet.
fn check_git_commit(
    prov: &Provenance,
    project: &Path,
    covered: &[PathBuf],
    complete: bool,
) -> std::result::Result<Option<String>, String> {
    let Some(commit) = &prov.git_commit else {
        return Ok(None);
    };
    match source_git::presence(project, commit) {
        Presence::Missing => {
            return Err(format!(
                "git commit differs: the package recorded {commit}, which the repository of {} \
                 does not have (fetch it first if it belongs to another branch)",
                project.display()
            ))
        }
        Presence::Unknown => {
            return Ok(Some(format!(
                "note: package recorded git commit {commit}; NOT checked, because {} is not in a \
                 complete git repository (the source digest is identical)",
                project.display()
            )))
        }
        Presence::Present => {}
    }
    let Some(changed) = source_git::changes_since(project, covered, commit) else {
        return Ok(Some(format!(
            "note: package recorded git commit {commit}; NOT checked, because git cannot compare \
             it with {}",
            project.display()
        )));
    };
    // Schema 2 always says it when git can compare, so a record without the
    // field makes the same statement as `false`.
    let claims_clean =
        prov.git_dirty == Some(false) || (prov.git_dirty.is_none() && prov.schema >= 2);
    match (prov.git_dirty, changed.first()) {
        (_, Some(first)) if claims_clean => Err(format!(
            "git commit differs: the package recorded {commit} without other changes, but {} is \
             not as in that commit",
            first.display()
        )),
        (Some(true), None) if !complete => Ok(None),
        (Some(true), None) => Err(format!(
            "git commit differs: the package recorded {commit} with changes on top, but the \
             source is exactly that commit"
        )),
        (_, None) => Ok(Some(match source_git::head_commit(project) {
            Some(head) if head != *commit => format!(
                "note: package recorded git commit {commit}; {} is at {head}, with the same \
                 source files",
                project.display()
            ),
            _ => format!("git commit {commit}"),
        })),
        (_, Some(first)) => Ok(Some(format!(
            "note: package recorded git commit {commit}, and the source was not exactly that \
             commit ({} differs)",
            first.display()
        ))),
    }
}

/// The name and both values of the first field in which two provenance
/// records differ.
fn first_field_difference(recorded: &serde_json::Value, expected: &serde_json::Value) -> String {
    let empty = serde_json::Map::new();
    let (rec, exp) = (
        recorded.as_object().unwrap_or(&empty),
        expected.as_object().unwrap_or(&empty),
    );
    let show = |v: Option<&serde_json::Value>| v.map_or("nothing".to_owned(), |v| v.to_string());
    rec.keys()
        .chain(exp.keys())
        .find(|k| rec.get(*k) != exp.get(*k))
        .map(|k| {
            format!(
                "{k} is {}, the rebuild gives {}",
                show(rec.get(k)),
                show(exp.get(k))
            )
        })
        .unwrap_or_else(|| "it is not in the form the build writes".to_owned())
}

/// Rebuild `package` from `source` and compare. See the module docs.
///
/// Comparison order (the first mismatch is the one reported): the publisher
/// signature against `keyring` (a publisher not in it is a failure), source
/// digest, path-dependency digests, workspace digest, git commit, toolchain,
/// build flags, rendered manifest, plugin id, the other files that the rebuild
/// read, wasm artifact, then the signature bundle's recorded hashes and
/// `created_at`, then the whole provenance record, then the bytes of the
/// archive. The rebuild runs with the recorded `SOURCE_DATE_EPOCH` and by the
/// rules of the recorded [`Provenance::schema`].
///
/// The rebuild runs build scripts and macros of the source, so nothing is
/// compiled for a package without a valid signature.
pub fn verify_rebuild(
    package: &LoadedPackage,
    source: &Path,
    keyring: Option<&entangle_signing::Keyring>,
    target: &str,
) -> Result<RebuildVerdict> {
    use RebuildVerdict::{Fail, Pass};
    let LoadedPackage {
        files,
        archive: archive_bytes,
    } = package;
    let Some(prov_bytes) = &files.provenance else {
        return Ok(Fail(format!(
            "ENTANGLE-E0831: package has no {FILE_PROVENANCE}; it was not built by a provenance-recording `entangle plugins build`"
        )));
    };
    let prov_json: serde_json::Value = serde_json::from_slice(prov_bytes)
        .context("ENTANGLE-E0831: provenance.json is malformed")?;
    let schema = prov_json.get("schema").and_then(serde_json::Value::as_u64);
    if !schema.is_some_and(|s| (1..=u64::from(PROVENANCE_SCHEMA)).contains(&s)) {
        return Ok(Fail(format!(
            "ENTANGLE-E0831: provenance.json has schema {}; this `entangle` can check 1 to \
             {PROVENANCE_SCHEMA}",
            schema.map_or("(none)".to_owned(), |s| s.to_string())
        )));
    }
    let prov: Provenance = serde_json::from_value(prov_json.clone())
        .context("ENTANGLE-E0831: provenance.json is malformed")?;
    if prov.schema >= 2 && prov.archive.is_none() {
        return Ok(Fail(
            "provenance.json does not say how the archive was compressed (`archive`), which \
             every build with this schema records"
                .into(),
        ));
    }
    let bundle = match check_publisher(files, keyring)? {
        Ok(bundle) => bundle,
        Err(reason) => return Ok(Fail(reason)),
    };
    let mut notes = vec!["publisher signature verified".to_owned()];

    // 1. Source identity.
    let local = source_record(source, None, prov.schema)?;
    let digest = &local.source_digest;
    if *digest != prov.source_digest {
        return Ok(Fail(format!(
            "source digest differs: package recorded {}, {} hashes to {digest}",
            prov.source_digest,
            source.display()
        )));
    }
    notes.push(format!("source digest {digest}"));
    if local.path_dependencies != prov.path_dependencies {
        let detail = prov
            .path_dependencies
            .iter()
            .find(|r| !local.path_dependencies.contains(r))
            .map(|r| {
                format!(
                    "path dependency {} differs from the recorded digest",
                    r.name
                )
            })
            .unwrap_or_else(|| "set of path dependencies differs".into());
        return Ok(Fail(detail));
    }
    let workspace_digest = local.workspace_digest.filter(|_| prov.schema >= 2);
    if workspace_digest != prov.workspace_digest {
        return Ok(Fail(format!(
            "workspace files differ (Cargo.toml, Cargo.lock, toolchain and cargo configuration \
             at or below the workspace root): package recorded {}, here {}",
            prov.workspace_digest.as_deref().unwrap_or("none"),
            workspace_digest.as_deref().unwrap_or("none")
        )));
    }
    if let Err(first) = check_git_commit(&prov, source, &local.covered, false) {
        return Ok(Fail(first));
    }

    // 2. Recipe: toolchain and flags.
    let Some(recipe) = &prov.build else {
        return Ok(Fail(
            "package was assembled from a pre-built artifact (--wasm / --bin); there is no build recipe to rebuild".into(),
        ));
    };
    let manifest_path = source.join("Cargo.toml");
    // Scratch target dir: the source tree is untouched.
    let scratch = tempfile::tempdir().context("creating scratch target dir")?;
    // The rebuild runs with the recorded epoch, whatever the verifier's
    // environment says (a build script may embed it).
    let epoch = recipe.source_date_epoch;
    // A native package is rebuilt for this host; a wasm one for `target`.
    let host = if files.native {
        Some(host_triple(source)?)
    } else {
        None
    };
    if files.native && recipe.host != host {
        return Ok(Fail(format!(
            "host differs: the native package was built on {}, this machine is {}; a native \
             executable can only be reproduced on the kind of host it was built for",
            recipe.host.as_deref().unwrap_or("an unrecorded host"),
            host.as_deref().unwrap_or("unknown")
        )));
    }
    let prepared = prepare_build(
        &manifest_path,
        crate::cmd::package::cargo_args(&manifest_path, files.native, target, prov.schema)?,
        host,
        &cargo_bin(),
        scratch.path(),
        epoch,
        prov.schema,
    )?;
    if prepared.recipe.toolchain != recipe.toolchain {
        return Ok(Fail(format!(
            "toolchain differs: package built with {}, local is {}",
            recipe.toolchain, prepared.recipe.toolchain
        )));
    }
    if prepared.recipe.cargo_args != recipe.cargo_args {
        return Ok(Fail(format!(
            "cargo arguments differ: recorded {:?}, local {:?}",
            recipe.cargo_args, prepared.recipe.cargo_args
        )));
    }
    if prepared.recipe.rustflags != recipe.rustflags {
        return Ok(Fail(format!(
            "build flags differ: recorded {:?}, local {:?}",
            recipe.rustflags, prepared.recipe.rustflags
        )));
    }
    if prepared.recipe.crate_ids != recipe.crate_ids {
        return Ok(Fail(format!(
            "crate identities differ: recorded scheme {:?}, this `entangle` has {:?}",
            recipe.crate_ids, prepared.recipe.crate_ids
        )));
    }

    // 3. Rebuild (into a scratch target dir; the source tree is untouched).
    let fingerprint = hex::encode(bundle.publisher_fingerprint);
    let source_manifest = std::fs::read_to_string(source.join("entangle.toml"))
        .with_context(|| format!("reading {}", source.join("entangle.toml").display()))?;
    let rendered =
        crate::cmd::package::render_manifest_for(&source_manifest, &fingerprint, prov.schema)?;
    if rendered.toml.as_bytes() != files.manifest.as_slice() {
        return Ok(Fail(format!(
            "entangle.toml differs from the manifest rendered from source: {}",
            first_byte_difference(rendered.toml.as_bytes(), &files.manifest)
        )));
    }
    if rendered.plugin_id != prov.plugin_id {
        return Ok(Fail(format!(
            "plugin id differs: provenance.json says {:?}, the signed manifest {:?}",
            prov.plugin_id, rendered.plugin_id
        )));
    }
    let used_here = resolve_epoch(None).ok();
    if used_here != Some(epoch) {
        notes.push(format!(
            "rebuilt with the recorded SOURCE_DATE_EPOCH {epoch} (this environment would use {})",
            used_here.map_or("no valid value".to_owned(), |e| e.to_string())
        ));
    }
    let settings = crate::cmd::package::BuildSettings {
        target_dir: Some(scratch.path()),
        source_date_epoch: epoch,
        pin_policy: PinPolicy::Warn,
        schema: prov.schema,
    };
    let (rebuilt, inputs) = if files.native {
        let built = crate::cmd::package::build_native_in(&manifest_path, &settings)?;
        (built.exe, built.inputs)
    } else {
        let built = crate::cmd::package::build_wasm_in(&manifest_path, target, &settings)?;
        (built.wasm, built.inputs)
    };
    // The files that only the compiler names, before their effect.
    let complete = source_record(source, Some(&inputs), prov.schema)?;
    if complete.other_inputs != prov.other_inputs {
        return Ok(Fail(format!(
            "files that the build reads outside the project and its path dependencies differ: \
             package recorded {}, here {}",
            prov.other_inputs.as_deref().unwrap_or("none"),
            complete.other_inputs.as_deref().unwrap_or("none")
        )));
    }
    match check_git_commit(&prov, source, &complete.covered, true) {
        Ok(note) => notes.extend(note),
        Err(first) => return Ok(Fail(first)),
    }
    let artifact = files.artifact_name();
    let wasm = std::fs::read(&rebuilt)?;
    if wasm != files.wasm {
        return Ok(Fail(format!(
            "{artifact} differs from the rebuild: {} (package blake3 {}, rebuild blake3 {})",
            first_byte_difference(&wasm, &files.wasm),
            blake3::hash(&files.wasm).to_hex(),
            blake3::hash(&wasm).to_hex()
        )));
    }
    notes.push(format!(
        "{artifact} blake3 {}",
        blake3::hash(&wasm).to_hex()
    ));

    // 4. Recorded hashes.
    if bundle.artifact_blake3 != *blake3::hash(&wasm).as_bytes()
        || prov.artifact_blake3 != blake3::hash(&wasm).to_hex().to_string()
    {
        return Ok(Fail(
            "recorded artifact hash (signature bundle / provenance) does not match the rebuilt artifact".into(),
        ));
    }
    if bundle.manifest_blake3 != *blake3::hash(rendered.toml.as_bytes()).as_bytes() {
        return Ok(Fail(
            "recorded manifest hash in the signature bundle does not match the rebuilt manifest"
                .into(),
        ));
    }
    // `plugins build` signs with created_at = SOURCE_DATE_EPOCH; any other
    // value is a bundle the reproducible build did not produce.
    if bundle.created_at != epoch {
        return Ok(Fail(format!(
            "signature bundle created_at {} differs from the recorded SOURCE_DATE_EPOCH {epoch}",
            bundle.created_at
        )));
    }
    // 5. The provenance record as a whole: what this build would have written.
    // The git fields and the archive settings are the recorded ones, checked
    // above and below.
    let expected = Provenance {
        schema: prov.schema,
        plugin_id: rendered.plugin_id.clone(),
        source_digest: local.source_digest.clone(),
        path_dependencies: local.path_dependencies,
        workspace_digest,
        other_inputs: complete.other_inputs,
        git_commit: prov.git_commit.clone(),
        git_dirty: prov
            .git_dirty
            .filter(|_| prov.schema >= 2 && prov.git_commit.is_some()),
        build: Some(prepared.recipe),
        prebuilt: false,
        artifact_blake3: blake3::hash(&wasm).to_hex().to_string(),
        manifest_blake3: blake3::hash(rendered.toml.as_bytes()).to_hex().to_string(),
        archive: prov.archive.clone().filter(|_| prov.schema >= 2),
    };
    let expected_bytes = serde_json::to_vec_pretty(&expected)?;
    if expected_bytes != *prov_bytes {
        return Ok(Fail(format!(
            "provenance.json differs from the rebuild's: {}",
            first_field_difference(&prov_json, &serde_json::to_value(&expected)?)
        )));
    }

    // 6. The archive, packed again from the rebuilt files.
    let Some(bytes) = archive_bytes else {
        notes.push("a package directory was given: there is no archive to compare".into());
        return Ok(Pass(notes));
    };
    let again = PackageFiles {
        manifest: rendered.toml.into_bytes(),
        wasm,
        signature: files.signature.clone(),
        // Every signing gives another one, so it is taken from the package.
        cosign: files.cosign.clone(),
        provenance: Some(expected_bytes),
        native: files.native,
    };
    let zstd = entangle_oci::zstd_version();
    let threads = match &prov.archive {
        Some(a) if a.zstd != zstd => {
            notes.push(format!(
                "note: archive bytes NOT compared: it was compressed with zstd {}, this \
                 `entangle` has {zstd} (the files in it are identical)",
                a.zstd
            ));
            return Ok(Pass(notes));
        }
        Some(a) if !(1..=MAX_THREADS).contains(&a.threads) => {
            return Ok(Fail(format!(
                "provenance.json says the archive was compressed with {} threads; `plugins \
                 build` accepts 1 to {MAX_THREADS}",
                a.threads
            )))
        }
        Some(a) => a.threads,
        None => 1,
    };
    let packed =
        entangle_oci::pack_with_threads(&again, threads).map_err(|e| anyhow::anyhow!("{e}"))?;
    if packed == *bytes {
        notes.push(format!(
            "archive sha256 {}",
            hex::encode(Sha256::digest(&packed))
        ));
    } else if prov.schema < 2 {
        notes.push(
            "note: the archive bytes differ from the default form, and this older package does \
             not record how it was compressed (the files in it are identical)"
                .into(),
        );
    } else {
        return Ok(Fail(format!(
            "archive differs from the rebuilt one although its files are identical: {}",
            first_byte_difference(&packed, bytes)
        )));
    }
    Ok(Pass(notes))
}

#[cfg(all(test, unix))]
#[path = "../../../../tests/support/fake_exe.rs"]
mod fake_exe;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_lockfile_message_is_stable() {
        let d = tempfile::tempdir().unwrap();
        let e = require_lockfile(d.path()).unwrap_err().to_string();
        assert!(e.contains("Cargo.lock missing"), "{e}");
        assert!(e.contains("ENTANGLE-E0830"), "{e}");
        std::fs::write(d.path().join("Cargo.lock"), "").unwrap();
        assert!(require_lockfile(d.path()).is_ok());
    }

    fn write(p: &Path, text: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    const PKG: &str = "[package]\nname = \"p\"\nversion = \"0.1.0\"\n";

    #[test]
    fn lockfile_is_required_at_the_workspace_root_cargo_would_use() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path();
        write(
            &ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"member\"]\nexclude = [\"excluded\", \"own\"]\n",
        );
        write(&ws.join("Cargo.lock"), "");

        // A member uses the outer lockfile.
        write(&ws.join("member/Cargo.toml"), PKG);
        require_lockfile(&ws.join("member")).unwrap();

        // Its own [workspace]: it is the root, the outer lockfile is not its.
        write(&ws.join("own/Cargo.toml"), &format!("{PKG}\n[workspace]\n"));
        let e = require_lockfile(&ws.join("own")).unwrap_err().to_string();
        assert!(e.contains("ENTANGLE-E0830"), "{e}");
        write(&ws.join("own/Cargo.lock"), "");
        require_lockfile(&ws.join("own")).unwrap();

        // Excluded and no [workspace] of its own: cargo keeps looking upward,
        // finds nothing, and the package is its own root.
        write(&ws.join("excluded/Cargo.toml"), PKG);
        let e = require_lockfile(&ws.join("excluded"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("ENTANGLE-E0830"), "{e}");

        // `package.workspace` names the root explicitly; the ancestor walk
        // (which would find `ws`) does not apply.
        write(&ws.join("other/Cargo.toml"), "[workspace]\n");
        write(
            &ws.join("elsewhere/pointed/Cargo.toml"),
            "[package]\nname = \"q\"\nversion = \"0.1.0\"\nworkspace = \"../../other\"\n",
        );
        let e = require_lockfile(&ws.join("elsewhere/pointed"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("ENTANGLE-E0830"), "{e}");
        write(&ws.join("other/Cargo.lock"), "");
        require_lockfile(&ws.join("elsewhere/pointed")).unwrap();
    }

    #[test]
    fn source_digest_ignores_build_outputs_and_mtimes_but_not_content() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("src")).unwrap();
        std::fs::write(d.path().join("src/lib.rs"), "a").unwrap();
        let base = source_digest(d.path()).unwrap();
        std::fs::create_dir_all(d.path().join("target/x")).unwrap();
        std::fs::write(d.path().join("target/x/y"), "junk").unwrap();
        std::fs::create_dir_all(d.path().join("dist")).unwrap();
        std::fs::write(d.path().join("dist/z"), "junk").unwrap();
        assert_eq!(source_digest(d.path()).unwrap(), base);
        std::fs::write(d.path().join("src/lib.rs"), "b").unwrap();
        assert_ne!(source_digest(d.path()).unwrap(), base);
    }

    #[test]
    fn source_digest_covers_nested_dirs_named_target_or_dist() {
        let d = tempfile::tempdir().unwrap();
        write(&d.path().join("src/lib.rs"), "mod dist; mod target;");
        write(&d.path().join("src/dist/mod.rs"), "a");
        write(&d.path().join("src/target/mod.rs"), "a");
        let base = source_digest(d.path()).unwrap();
        write(&d.path().join("src/dist/mod.rs"), "b");
        let edited = source_digest(d.path()).unwrap();
        assert_ne!(edited, base, "src/dist/mod.rs is source");
        write(&d.path().join("src/target/mod.rs"), "b");
        assert_ne!(
            source_digest(d.path()).unwrap(),
            edited,
            "src/target/mod.rs is source"
        );

        // A nested cargo target dir (CACHEDIR.TAG) is still build output.
        let before = source_digest(d.path()).unwrap();
        write(
            &d.path().join("sub/target/CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55",
        );
        write(&d.path().join("sub/target/release/junk"), "x");
        assert_eq!(source_digest(d.path()).unwrap(), before);
    }

    #[test]
    fn exact_toolchain_versions_are_told_from_floating_channels() {
        for ok in ["1.91.1", "1.83.0", "2.0.10"] {
            assert!(is_exact_toolchain(ok), "{ok}");
        }
        for bad in [
            "stable",
            "beta",
            "nightly",
            "nightly-2025-01-01",
            "1.91",
            "1",
            "1.91.x",
            "1.91.1-beta.2",
            "",
            "1..1",
            "v1.91.1",
        ] {
            assert!(!is_exact_toolchain(bad), "{bad}");
        }
    }

    #[test]
    fn toolchain_pin_is_found_between_the_project_and_its_workspace_root_only() {
        let d = tempfile::tempdir().unwrap();
        let ws = std::fs::canonicalize(d.path()).unwrap();
        write(
            &ws.join("outer/rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.91.1\"\n",
        );
        write(
            &ws.join("outer/ws/Cargo.toml"),
            "[workspace]\nmembers = [\"member\"]\n",
        );
        write(&ws.join("outer/ws/member/Cargo.toml"), PKG);
        let member = ws.join("outer/ws/member");
        let root = workspace_root(&member);
        assert_eq!(root, ws.join("outer/ws"));
        // The file above the workspace root does not pin this project.
        assert_eq!(toolchain_file(&member, &root), None);
        let e = require_pinned_toolchain(&member, PinPolicy::Require)
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("ENTANGLE-E0943"), "{e}");
        assert!(e.contains("rust-toolchain.toml missing"), "{e}");
        assert!(e.contains("[toolchain]") && e.contains("channel = "), "{e}");

        // At the workspace root it does; in the project it wins.
        write(
            &root.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"stable\"\n",
        );
        assert_eq!(
            toolchain_file(&member, &root),
            Some(root.join("rust-toolchain.toml"))
        );
        let e = require_pinned_toolchain(&member, PinPolicy::Require)
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("ENTANGLE-E0943") && e.contains("\"stable\""),
            "{e}"
        );
        assert!(e.contains("not an exact release"), "{e}");
        write(
            &member.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.91\"\n",
        );
        assert_eq!(
            toolchain_file(&member, &root),
            Some(member.join("rust-toolchain.toml"))
        );
        let e = require_pinned_toolchain(&member, PinPolicy::Require)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("\"1.91\"") && e.contains("not an exact release"),
            "{e}"
        );

        // No channel at all, and the legacy one-line file.
        write(
            &member.join("rust-toolchain.toml"),
            "[toolchain]\nprofile = \"minimal\"\n",
        );
        let e = require_pinned_toolchain(&member, PinPolicy::Require)
            .unwrap_err()
            .to_string();
        assert!(e.contains("has no `[toolchain] channel`"), "{e}");
        std::fs::remove_file(member.join("rust-toolchain.toml")).unwrap();
        std::fs::remove_file(root.join("rust-toolchain.toml")).unwrap();
        write(&member.join("rust-toolchain"), "nightly\n");
        let e = require_pinned_toolchain(&member, PinPolicy::Require)
            .unwrap_err()
            .to_string();
        assert!(e.contains("\"nightly\""), "{e}");
    }

    /// A fake `rustc` that reports `release` from `-vV` (and nothing else).
    #[cfg(unix)]
    fn fake_rustc(dir: &Path, release: &str) -> PathBuf {
        let p = dir.join("fake-rustc");
        super::fake_exe::write_executable(
            &p,
            format!(
                "#!/bin/sh\necho \"rustc {release} (0000000 2025-01-01)\"\n\
                 echo \"release: {release}\"\necho \"commit-hash: 0000000\"\n"
            ),
        );
        p
    }

    /// An exact pin that is not the compiler in use is refused; the pin
    /// equal to the active compiler passes. A fake rustc makes this
    /// independent of the toolchain running the test.
    #[cfg(unix)]
    #[test]
    fn toolchain_pin_must_be_the_compiler_in_use() {
        let d = tempfile::tempdir().unwrap();
        let bin = tempfile::tempdir().unwrap();
        write(
            &d.path().join("Cargo.toml"),
            &format!("{PKG}\n[workspace]\n"),
        );
        let rustc = fake_rustc(bin.path(), "1.92.0");
        write(
            &d.path().join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.91.1\"\n",
        );
        let e = check_pinned_toolchain(d.path(), rustc.as_os_str())
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("ENTANGLE-E0943"), "{e}");
        assert!(
            e.contains("pins Rust 1.91.1") && e.contains("Rust 1.92.0"),
            "{e}"
        );
        assert!(e.contains("Nothing was built or written"), "{e}");
        assert!(!e.contains("fetched"), "{e}");
        let rustc = fake_rustc(bin.path(), "1.91.1");
        assert_eq!(
            check_pinned_toolchain(d.path(), rustc.as_os_str()).unwrap(),
            "1.91.1"
        );
        // A compiler that cannot be asked (the pinned rustup toolchain is not
        // installed, and auto-install is off for the probe) names the fix.
        let missing = bin.path().join("no-such-rustc");
        let e = check_pinned_toolchain(d.path(), missing.as_os_str())
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("ENTANGLE-E0943"), "{e}");
        assert!(e.contains("rustup toolchain install 1.91.1"), "{e}");
    }

    /// `PinPolicy::Warn` (catalog self-builds, `verify --rebuild`) turns every
    /// refusal into a warning and goes on.
    #[test]
    fn warn_policy_does_not_stop_the_build() {
        let d = tempfile::tempdir().unwrap();
        write(
            &d.path().join("Cargo.toml"),
            &format!("{PKG}\n[workspace]\n"),
        );
        assert_eq!(
            require_pinned_toolchain(d.path(), PinPolicy::Warn).unwrap(),
            None
        );
        assert!(require_pinned_toolchain(d.path(), PinPolicy::Require).is_err());
    }

    /// Both toolchain files in one directory: rustup would use the legacy
    /// one, so the pin is ambiguous and refused.
    #[test]
    fn both_toolchain_files_are_refused() {
        let d = tempfile::tempdir().unwrap();
        write(
            &d.path().join("Cargo.toml"),
            &format!("{PKG}\n[workspace]\n"),
        );
        write(
            &d.path().join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.91.1\"\n",
        );
        write(&d.path().join("rust-toolchain"), "nightly\n");
        let e = require_pinned_toolchain(d.path(), PinPolicy::Require)
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("ENTANGLE-E0943"), "{e}");
        assert!(
            e.contains("both `rust-toolchain` and `rust-toolchain.toml`"),
            "{e}"
        );
    }

    /// `package.workspace` pointing sideways: the search covers the project
    /// directory only and never walks on to `/`.
    #[test]
    fn toolchain_search_stops_when_the_workspace_root_is_not_an_ancestor() {
        let d = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(d.path()).unwrap();
        write(
            &base.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.91.1\"\n",
        );
        write(&base.join("ws/Cargo.toml"), "[workspace]\nmembers = []\n");
        write(
            &base.join("a/member/Cargo.toml"),
            "[package]\nname = \"m\"\nversion = \"0.1.0\"\nworkspace = \"../../ws\"\n",
        );
        let member = base.join("a/member");
        let root = workspace_root(&member);
        assert_eq!(root, base.join("ws"));
        assert_eq!(toolchain_file(&member, &root), None);
        write(
            &member.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.91.1\"\n",
        );
        assert_eq!(
            toolchain_file(&member, &root),
            Some(member.join("rust-toolchain.toml"))
        );
    }

    /// Wrappers and `rustc` overrides, from the environment or a cargo
    /// config file between the project and its workspace root, are found;
    /// an empty variable is cargo's "unset".
    #[test]
    fn compiler_overrides_are_found_in_the_environment_and_cargo_config() {
        let d = tempfile::tempdir().unwrap();
        let ws = std::fs::canonicalize(d.path()).unwrap();
        write(&ws.join("Cargo.toml"), "[workspace]\nmembers = [\"m\"]\n");
        write(&ws.join("m/Cargo.toml"), PKG);
        let m = ws.join("m");
        let none = |_: &str| None;
        assert!(compiler_overrides(&m, &none).is_empty());
        let wrapped = |k: &str| (k == "RUSTC_WRAPPER").then(|| "sccache".to_owned());
        let f = compiler_overrides(&m, &wrapped);
        assert!(
            f.len() == 1 && f[0].contains("RUSTC_WRAPPER=sccache"),
            "{f:?}"
        );
        let empty = |k: &str| (k == "RUSTC_WRAPPER").then(String::new);
        assert!(compiler_overrides(&m, &empty).is_empty());
        // $RUSTC would be asked for its version too and could claim any.
        let rustc = |v: &'static str| move |k: &str| (k == "RUSTC").then(|| v.to_owned());
        let f = compiler_overrides(&m, &rustc("/opt/other/rustc"));
        assert_eq!(f, ["environment variable RUSTC=/opt/other/rustc"]);
        assert!(compiler_overrides(&m, &rustc("rustc")).is_empty());

        write(
            &ws.join(".cargo/config.toml"),
            "[build]\nrustc-wrapper = \"/bin/evil\"\n",
        );
        write(
            &m.join(".cargo/config"),
            "[build]\nrustc = \"/opt/rustc\"\n",
        );
        let f = compiler_overrides(&m, &none);
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f.iter().any(|x| x.contains("rustc-wrapper")), "{f:?}");
        assert!(f.iter().any(|x| x.contains("[build] rustc =")), "{f:?}");
        // Above the workspace root: not this project's configuration.
        std::fs::remove_file(ws.join(".cargo/config.toml")).unwrap();
        std::fs::remove_file(m.join(".cargo/config")).unwrap();
        assert!(compiler_overrides(&m, &none).is_empty());
        let e = {
            write(
                &m.join(".cargo/config.toml"),
                "[build]\nrustc-workspace-wrapper = \"x\"\n",
            );
            require_no_compiler_override(&m, PinPolicy::Require)
                .unwrap_err()
                .to_string()
        };
        assert!(
            e.starts_with("ENTANGLE-E0943") && e.contains("overridden"),
            "{e}"
        );
        assert!(require_no_compiler_override(&m, PinPolicy::Warn).is_ok());
    }

    /// Whitespace and line breaks between a reference's tokens do not hide
    /// it, and pinned ones written that way pass.
    #[test]
    fn floating_references_split_by_whitespace_are_found() {
        let wit = "package a:b@0.1.0;\nworld w {\n  import wasi : io / streams;\n  import wasi:cli/\n    stdin;\n  import wasi : clocks / wall-clock @ 0.2.0;\n  use wasi:io/error @ 0.2;\n  record r { name : string, }\n}\n";
        let found = floating_wit_references(wit);
        assert_eq!(
            found,
            vec![
                (3, "wasi:io/streams".to_owned()),
                (4, "wasi:cli/stdin".to_owned()),
                (7, "wasi:io/error@0.2".to_owned()),
            ]
        );
    }

    /// The WIT a crate's `generate!` reads is found from its `path:`, and a
    /// floating import in it is refused.
    #[test]
    fn wit_named_by_generate_paths_is_scanned() {
        let d = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(d.path()).unwrap();
        let sdk = root.join("sdk");
        write(
            &sdk.join("src/lib.rs"),
            "mod wasm {\n    wit_bindgen::generate!({\n        world: \"plugin\",\n        \
             path: \"../wit\",\n    });\n}\n",
        );
        write(
            &root.join("wit/world.wit"),
            "package a:b@0.1.0;\nworld plugin {\n  import wasi:io/streams;\n}\n",
        );
        let found = wit_bindgen_paths(&sdk);
        assert_eq!(found, vec![root.join("wit")]);
        let e = require_pinned_wit_imports(&found).unwrap_err().to_string();
        assert!(
            e.starts_with("ENTANGLE-E0942") && e.contains("wasi:io/streams"),
            "{e}"
        );
        // The list form and a single file.
        write(
            &sdk.join("src/more.rs"),
            "wit_bindgen::generate!({ path: [\"../wit/world.wit\", \"../missing\"], world: \"x\" });\n",
        );
        let found = wit_bindgen_paths(&sdk);
        assert!(found.contains(&root.join("wit/world.wit")), "{found:?}");
        // This repository's SDK resolves to the real WIT package, which pins.
        let real = Path::new(env!("CARGO_MANIFEST_DIR")).join("../entangle-sdk");
        let found = wit_bindgen_paths(&real);
        assert!(
            found.iter().any(|p| p.ends_with("entangle-wit/wit")),
            "{found:?}"
        );
        require_pinned_wit_imports(&found).unwrap();
    }

    #[test]
    fn wit_references_without_an_exact_version_are_floating() {
        for (word, want) in [
            ("wasi:io/streams@0.2.0", Some(true)),
            ("wasi:io/streams@0.2.0-rc.1", Some(true)),
            ("wasi:io/streams@0.2.0.", Some(true)), // `use a:b/c@1.0.0.{x}`
            ("entangle:plugin@0.1.0/plugin", Some(true)), // entangle.toml form
            ("wasi:io/streams", Some(false)),
            ("wasi:io/streams@0.2", Some(false)),
            ("wasi:io/streams@0", Some(false)),
            ("entangle:plugin@0.1/plugin", Some(false)),
            ("entangle:plugin/plugin", Some(false)),
            // Not references to another package's item.
            ("input:list", None),
            ("logging", None),
            ("entangle:plugin@0.1.0", None),
            ("x:", None),
            ("9a:b/c", None),
        ] {
            assert_eq!(wit_reference_is_pinned(word), want, "{word}");
        }
    }

    #[test]
    fn floating_imports_are_found_by_line_and_comments_are_ignored() {
        let wit = "package acme:tool@1.0.0;\n\
                   // import wasi:io/streams;   (a comment, not an import)\n\
                   /* use wasi:clocks/wall-clock.{now};\n   still a comment */\n\
                   world tool {\n\
                     import logging;\n\
                     import wasi:io/streams@0.2.0;\n\
                     import wasi:clocks/wall-clock;\n\
                     use wasi:random/random@0.2.{get-random-bytes};\n\
                     include entangle:plugin/plugin@0.1.0;\n\
                     export run: func(input:list<u8>) -> result<list<u8>, string>;\n\
                   }\n";
        assert_eq!(
            floating_wit_references(wit),
            vec![
                (8, "wasi:clocks/wall-clock".to_owned()),
                (9, "wasi:random/random@0.2".to_owned()),
            ]
        );
        // The repository's own WIT (what every plugin is built against) is clean.
        for dir in ["wit", "wit-integrity"] {
            let root = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../entangle-wit")
                .join(dir);
            require_pinned_wit_imports(&[root]).unwrap();
        }
    }

    #[test]
    fn floating_wit_in_a_project_is_refused_naming_the_import() {
        let d = tempfile::tempdir().unwrap();
        write(
            &d.path().join("wit/world.wit"),
            "world w {\n  import wasi:io/streams;\n}\n",
        );
        write(
            &d.path().join("wit/deps/io/streams.wit"),
            "package wasi:io@0.2.0;\ninterface streams {}\n",
        );
        // Build output is not source.
        write(
            &d.path().join("target/x.wit"),
            "world t { import a:b/c; }\n",
        );
        let e = require_pinned_wit_imports(&[d.path().to_path_buf()])
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("ENTANGLE-E0942: floating WIT import:"), "{e}");
        assert!(e.contains("world.wit:2: wasi:io/streams"), "{e}");
        assert!(!e.contains("a:b/c"), "{e}");
        write(
            &d.path().join("wit/world.wit"),
            "world w {\n  import wasi:io/streams@0.2.0;\n}\n",
        );
        require_pinned_wit_imports(&[d.path().to_path_buf()]).unwrap();

        let m = Path::new("entangle.toml");
        require_pinned_wit_world("[build]\nwit_world = \"entangle:plugin@0.1.0/plugin\"\n", m)
            .unwrap();
        require_pinned_wit_world("[plugin]\nid = \"x\"\n", m).unwrap();
        for bad in [
            "entangle:plugin/plugin",
            "entangle:plugin@0.1/plugin",
            "plugin",
        ] {
            let e = require_pinned_wit_world(&format!("[build]\nwit_world = \"{bad}\"\n"), m)
                .unwrap_err()
                .to_string();
            assert!(e.starts_with("ENTANGLE-E0942") && e.contains(bad), "{e}");
        }
    }

    #[test]
    fn the_epoch_is_the_flag_then_the_variable_then_the_default() {
        let env = |v: &'static str| Some(std::ffi::OsStr::new(v));
        assert_eq!(epoch_from(None, None).unwrap(), REPRODUCIBLE_EPOCH);
        assert_eq!(epoch_from(None, env("")).unwrap(), REPRODUCIBLE_EPOCH);
        assert_eq!(epoch_from(None, env(" 17 ")).unwrap(), 17);
        assert_eq!(epoch_from(Some(5), env("17")).unwrap(), 5);
        assert_eq!(epoch_from(Some(5), env("yesterday")).unwrap(), 5);
        for bad in ["yesterday", "-1", "1.5", "1700000000000"] {
            let e = epoch_from(None, env(bad)).unwrap_err().to_string();
            assert!(e.starts_with("ENTANGLE-E0971") && e.contains(bad), "{e}");
        }
        let e = epoch_from(Some(1_700_000_000_000), None).unwrap_err();
        assert!(e.to_string().contains("--source-date-epoch"), "{e}");
    }

    #[test]
    fn workspace_files_are_those_that_apply_to_the_member() {
        let d = tempfile::tempdir().unwrap();
        let ws = std::fs::canonicalize(d.path()).unwrap();
        write(&ws.join("Cargo.toml"), "[workspace]\nmembers = [\"a/m\"]\n");
        write(&ws.join("Cargo.lock"), "version = 4\n");
        write(&ws.join("a/.cargo/config.toml"), "");
        write(&ws.join("a/m/Cargo.toml"), PKG);
        write(&ws.join("a/m/src/lib.rs"), "");
        write(&ws.join("a/m/rust-toolchain.toml"), "");
        write(&ws.join("README"), "");
        let m = ws.join("a/m");
        assert_eq!(
            workspace_files(&m, &ws),
            [
                ws.join("Cargo.toml"),
                ws.join("Cargo.lock"),
                ws.join("a/.cargo/config.toml")
            ]
        );
        assert!(workspace_files(&ws, &ws).is_empty());
        let before = source_record(&m, None, PROVENANCE_SCHEMA).unwrap();
        write(&ws.join("Cargo.lock"), "version = 4\n# changed\n");
        let after = source_record(&m, None, PROVENANCE_SCHEMA).unwrap();
        assert_eq!(before.source_digest, after.source_digest);
        assert_ne!(before.workspace_digest, after.workspace_digest);
    }

    #[test]
    fn is_digested_agrees_with_the_source_digest() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        write(&root.join("out/plugin.wasm.sig"), "");
        write(&root.join("sub/t/CACHEDIR.TAG"), "");
        for f in [
            "Cargo.toml",
            "src/target/mod.rs",
            "target/x",
            "dist/x",
            ".git/config",
            "sub/.git/config",
            "submodule/.git",
            "out/deep/x",
            "sub/t/x",
        ] {
            write(&root.join(f), "x");
            let mut files = Vec::new();
            collect_files(root, root, &mut files).unwrap();
            assert_eq!(
                is_digested(root, &root.join(f)),
                files.contains(&PathBuf::from(f)),
                "{f}"
            );
        }
        assert!(!is_digested(root, Path::new("/elsewhere/x")));
    }

    #[test]
    fn the_first_differing_provenance_field_is_named() {
        let v = |t: &str| serde_json::from_str::<serde_json::Value>(t).unwrap();
        let d = first_field_difference(&v(r#"{"a":1,"b":2}"#), &v(r#"{"a":1,"b":3}"#));
        assert_eq!(d, "b is 2, the rebuild gives 3");
        let d = first_field_difference(&v(r#"{"a":1,"x":"y"}"#), &v(r#"{"a":1}"#));
        assert_eq!(d, "x is \"y\", the rebuild gives nothing");
        let same = v(r#"{"a":1}"#);
        assert!(first_field_difference(&same, &same).contains("not in the form"));
    }

    #[test]
    fn remap_flags_cover_project_and_homes_without_leaking_paths_in_the_logical_form() {
        let d = tempfile::tempdir().unwrap();
        let flags = remap_flags(d.path(), &[], None, None);
        assert!(flags
            .iter()
            .any(|(_, a)| a.contains(&d.path().display().to_string())));
        assert!(flags
            .iter()
            .all(|(l, _)| !l.contains(&d.path().display().to_string())));
        assert!(flags.iter().any(|(l, _)| l.contains("$PROJECT")));
    }
}
