//! `entangle plugins build` — build and sign an **arbitrary** plugin project.
//!
//! This is the supported third-party build path. It works on any directory that
//! contains a `Cargo.toml` (a `cdylib` crate depending on `entangle-sdk`) and an
//! `entangle.toml` manifest — it is **not** limited to the two bundled examples
//! the way `cargo xtask hello-world build` used to be. `cargo xtask` now
//! delegates here rather than carrying a second copy of this pipeline.
//!
//! Output layout (what [`entangle_runtime`]'s loader expects):
//!
//! ```text
//! <dir>/dist/plugin.wasm       compiled component            (runtime = "wasm")
//! <dir>/dist/plugin.bin        host executable               (runtime = "native")
//! <dir>/dist/entangle.toml     manifest, id rewritten to the real publisher
//! <dir>/dist/plugin.*.sig      detached signature bundle over artifact + manifest
//! ```
//!
//! # Native plugins
//! When the manifest declares `runtime = "native"` (tier 4–5) the project is a
//! Rust **binary** crate: it is built with `cargo build --release` for the
//! host (no `--target`), and the executable is packaged as `plugin.bin`. The
//! signature covers it exactly as it covers a wasm component, and the build
//! follows the same reproducibility recipe ([`build_native_in`]): the archive
//! reproduces on the same kind of host, not across hosts.
//!
//! # Plugin id rewriting
//! The author writes a placeholder publisher in their source `entangle.toml`
//! (they cannot know their own fingerprint before `entangle init`). At build
//! time the `<publisher>` segment is replaced with the fingerprint of the
//! signing key, and `@<version>` is forced to equal `plugin.version`. The
//! fully-qualified `<publisher>/<name>@<version>` form is mandatory: an id
//! without `@<version>` is rejected by the kernel with `ENTANGLE-E0201`, which
//! is exactly the bug that made every previously-built example unloadable.
//! [`render_dist_manifest`] is the single place that decides this string, and
//! it is covered by unit tests below.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use entangle_signing::{sign_artifact_at, IdentityKeyPair};

use crate::cmd::logs::escape_controls;
use crate::cmd::{build_env, build_inputs, repro};
use crate::config;

/// Default rustup/cargo target triple for wasm plugins.
pub const DEFAULT_TARGET: &str = "wasm32-wasip2";

/// Placeholder publisher segment written by `entangle plugins new`.
pub const PUBLISHER_PLACEHOLDER: &str = "PUBLISHER_PLACEHOLDER";

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

/// Options for [`run`].
#[derive(Debug, Clone)]
pub struct BuildOptions {
    /// Plugin project directory (contains `Cargo.toml` + `entangle.toml`).
    pub dir: PathBuf,
    /// Identity key PEM. Defaults to `~/.entangle/identity.key`.
    pub key: Option<PathBuf>,
    /// Output directory. Defaults to `<dir>/dist`.
    pub out: Option<PathBuf>,
    /// Pre-built `.wasm` to package instead of invoking cargo (wasm plugins).
    pub wasm: Option<PathBuf>,
    /// Pre-built host executable to package instead of invoking cargo
    /// (native plugins).
    pub bin: Option<PathBuf>,
    /// Target triple to build for (wasm plugins; native ones build for the host).
    pub target: String,
    /// Threads for compressing the package archive. `1` (the default) gives
    /// the reproducible archive; more is faster but not bit-stable across
    /// thread counts.
    pub threads: u32,
    /// How an inexact or mismatched toolchain pin is treated:
    /// [`repro::PinPolicy::Require`] for `plugins build`,
    /// [`repro::PinPolicy::Warn`] for builds the CLI makes on the user's
    /// behalf (`plugins install NAME`, `quickstart`).
    pub pin_policy: repro::PinPolicy,
    /// Also sign with cosign (`plugins build --cosign`).
    pub cosign: bool,
    /// `--source-date-epoch`; `None`: [`repro::resolve_epoch`].
    pub source_date_epoch: Option<u64>,
}

// ---------------------------------------------------------------------------
// Rendered manifest — the pure, unit-testable core
// ---------------------------------------------------------------------------

/// A `dist/entangle.toml` rendered from an author's source manifest.
#[derive(Debug, Clone)]
pub struct RenderedManifest {
    /// Exact bytes written to `dist/entangle.toml` (and covered by the signature).
    pub toml: String,
    /// Fully-qualified `<publisher>/<name>@<version>` plugin id.
    pub plugin_id: String,
    /// Effective tier after validation (`max(declared, implied)`).
    pub effective_tier: u8,
    /// Tier computed from the capabilities (spec §4.4), written into the
    /// signed manifest as `plugin.implied_tier`.
    pub implied_tier: u8,
    /// The author's own `implied_tier`, when it was not the computed one.
    pub wrong_implied_tier: Option<String>,
    /// `runtime = "native"`: package a host executable as `plugin.bin`.
    pub native: bool,
}

/// What [`build`] produced — everything a caller needs to trust, load, and
/// invoke the package without re-deriving it from disk.
///
/// `entangle plugins install` and `entangle quickstart` consume this instead of
/// re-implementing the signing pipeline; [`run`] is just `build` plus the
/// "next steps" banner that `plugins build` prints.
#[derive(Debug, Clone)]
pub struct BuildOutcome {
    /// Fully-qualified `<publisher>/<name>@<version>` id of the signed package.
    pub plugin_id: String,
    /// Directory holding `plugin.wasm`, `entangle.toml`, and `plugin.wasm.sig`.
    pub dist: PathBuf,
    /// Signing key fingerprint (32 hex chars) — the `<publisher>` segment.
    pub fingerprint: String,
    /// Signing key's public key (64 hex chars) — what `keyring add` takes.
    pub public_key_hex: String,
    /// Effective tier of the signed manifest.
    pub effective_tier: u8,
    /// Reproducible package archive (`<dist>/<name>-<version>.tar.zst`).
    pub archive: Option<PathBuf>,
    /// SHA-256 (hex) of [`BuildOutcome::archive`].
    pub archive_sha256: Option<String>,
    /// Detached signature of [`BuildOutcome::archive`] (`<archive>.sig`).
    pub archive_signature: Option<PathBuf>,
}

/// Split an `entangle.toml` `plugin.id` into its bare `<name>` segment.
///
/// Accepts every shape an author might plausibly write:
/// `PUBLISHER_PLACEHOLDER/my-plugin@0.1.0`, `<fingerprint>/my-plugin`, or a
/// bare `my-plugin`. Only the name survives — the publisher always comes from
/// the signing key and the version always comes from `plugin.version`, so a
/// stale or hand-edited id can never leak into the signed artifact.
pub fn plugin_name_from_id(id: &str) -> &str {
    let after_slash = match id.rfind('/') {
        Some(i) => &id[i + 1..],
        None => id,
    };
    match after_slash.rfind('@') {
        Some(i) => &after_slash[..i],
        None => after_slash,
    }
}

/// Rewrite an author's `entangle.toml` into the signed `dist/entangle.toml`.
///
/// * `source` — the author's manifest text.
/// * `fingerprint_hex` — 32 lowercase hex chars from [`IdentityKeyPair::fingerprint_hex`].
///
/// The returned manifest is guaranteed to have passed
/// [`entangle_manifest::validate`], [`entangle_manifest::lifecycle::parse`]
/// and [`entangle_manifest::limits::parse`], so tier/capability violations (`ENTANGLE-E0042`), malformed ids
/// (`ENTANGLE-E0201`) and an invalid `[lifecycle]` table (`ENTANGLE-E0780`)
/// surface at build time rather than at load time on someone else's machine.
pub fn render_dist_manifest(source: &str, fingerprint_hex: &str) -> Result<RenderedManifest> {
    render_manifest_for(source, fingerprint_hex, repro::PROVENANCE_SCHEMA)
}

/// [`render_dist_manifest`] by the rules of [`repro::Provenance::schema`]
/// `schema`: in schema 1 the author's `implied_tier`, if any, is kept as it is
/// and none is added.
pub fn render_manifest_for(
    source: &str,
    fingerprint_hex: &str,
    schema: u32,
) -> Result<RenderedManifest> {
    let mut doc: toml::Value =
        toml::from_str(source).context("parsing entangle.toml (source manifest)")?;

    let table = doc
        .as_table_mut()
        .context("entangle.toml must be a TOML table")?;

    let plugin = table
        .get_mut("plugin")
        .context("entangle.toml is missing the required [plugin] section")?
        .as_table_mut()
        .context("[plugin] must be a TOML table")?;

    let version = plugin
        .get("version")
        .and_then(|v| v.as_str())
        .context("[plugin] is missing a `version` string (e.g. version = \"0.1.0\")")?
        .to_owned();

    let raw_id = plugin
        .get("id")
        .and_then(|v| v.as_str())
        .context("[plugin] is missing an `id` string (e.g. id = \"PUBLISHER_PLACEHOLDER/my-plugin@0.1.0\")")?
        .to_owned();

    let name = plugin_name_from_id(&raw_id).to_owned();
    if name.is_empty() {
        bail!("could not derive a plugin name from id {raw_id:?}");
    }

    // The fully-qualified form. Both `/` and `@<version>` are mandatory.
    let plugin_id = format!("{fingerprint_hex}/{name}@{version}");
    plugin.insert("id".into(), toml::Value::String(plugin_id.clone()));

    // An optional `[signature]` section pins the expected signer. It is NOT
    // rewritten the way `id` is: it exists to narrow trust, so silently
    // retargeting it at whatever key happens to be signing would defeat its
    // only purpose. Disagreement is the author's mistake, and the kernel would
    // reject the load anyway (ENTANGLE-E0105) — say so now instead.
    if let Some(declared) = table
        .get("signature")
        .and_then(|s| s.get("publisher"))
        .and_then(|p| p.as_str())
    {
        if !declared.eq_ignore_ascii_case(fingerprint_hex) {
            bail!(
                "[signature] publisher = {declared:?} does not match the signing key \
                 ({fingerprint_hex}).\n\
                 Either remove the [signature] section or sign with that key (--key <PEM>)."
            );
        }
    }

    // The implied tier follows from the validated capabilities, so validation
    // comes first; the exact bytes are validated again below.
    let computed = entangle_manifest::validate::validate(
        doc.clone()
            .try_into()
            .context("entangle.toml is not a plugin manifest")?,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
    .context("the rendered entangle.toml is not a valid plugin manifest")?
    .implied_tier as u8;
    let value = toml::Value::Integer(computed.into());
    let mut wrong_implied_tier = None;
    if schema >= 2 {
        if let Some(plugin) = doc.get_mut("plugin").and_then(|p| p.as_table_mut()) {
            wrong_implied_tier = plugin
                .insert("implied_tier".into(), value.clone())
                .filter(|old| *old != value)
                .map(|old| old.to_string());
        }
    }

    let rendered = toml::to_string_pretty(&doc).context("serializing dist/entangle.toml")?;

    // Validate the exact bytes we are about to sign.
    let parsed: entangle_manifest::Manifest = toml::from_str(&rendered)
        .context("re-parsing the rendered manifest (this is a bug in `entangle plugins build`)")?;
    let validated = entangle_manifest::validate::validate(parsed)
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("the rendered entangle.toml is not a valid plugin manifest")?;
    // `[lifecycle]` is read from the text, not the raw `Manifest`: validate
    // it here too, as the kernel will (`ENTANGLE-E0780`).
    entangle_manifest::lifecycle::parse(&rendered, validated.runtime)
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("the rendered entangle.toml has an invalid [lifecycle] table")?;
    entangle_manifest::limits::parse(&rendered, validated.runtime)
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("the rendered entangle.toml has an invalid [limits] table")?;

    // Belt and braces: the kernel parses the id back out of the manifest, so a
    // regression here is a load-time ENTANGLE-E0201 for every consumer.
    let validated_id = validated.plugin_id.to_string();
    if validated_id != plugin_id {
        bail!(
            "internal error: rendered id {plugin_id:?} did not round-trip (got {validated_id:?})"
        );
    }

    Ok(RenderedManifest {
        toml: rendered,
        plugin_id,
        effective_tier: validated.effective_tier as u8,
        implied_tier: computed,
        wrong_implied_tier,
        native: validated.runtime == entangle_manifest::Runtime::Native,
    })
}

// ---------------------------------------------------------------------------
// Cargo metadata
// ---------------------------------------------------------------------------

/// The bits of `cargo metadata` output we need to find the built artifact.
#[derive(Debug, Clone)]
struct CrateInfo {
    /// Package name from `[package] name`.
    name: String,
    /// Cargo's `target_directory` for this package's workspace.
    target_dir: PathBuf,
    /// Name of the lib target when it declares `crate-type = ["cdylib"]`.
    cdylib: Option<String>,
    /// Names of the package's `bin` targets.
    bins: Vec<String>,
}

/// The cdylib output stem: cargo replaces `-` with `_` in artifact filenames.
fn artifact_stem(package_name: &str) -> String {
    package_name.replace('-', "_")
}

fn cargo_metadata(manifest_path: &Path) -> Result<CrateInfo> {
    let out = Command::new(cargo_bin())
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .arg("--manifest-path")
        .arg(manifest_path)
        .output()
        .context("running `cargo metadata` — is cargo on PATH?")?;
    if !out.status.success() {
        bail!(
            "cargo metadata failed for {}:\n{}",
            manifest_path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let json: serde_json::Value =
        serde_json::from_slice(&out.stdout).context("parsing cargo metadata JSON")?;

    let target_dir = json
        .get("target_directory")
        .and_then(|v| v.as_str())
        .map(PathBuf::from)
        .context("cargo metadata had no target_directory")?;

    // In a workspace cargo lists every member, in no useful order.
    let wanted = std::fs::canonicalize(manifest_path)
        .with_context(|| format!("resolving {}", manifest_path.display()))?;
    let pkg = json
        .get("packages")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .find(|p| {
            p.get("manifest_path")
                .and_then(|v| v.as_str())
                .and_then(|m| std::fs::canonicalize(m).ok())
                .is_some_and(|m| m == wanted)
        })
        .with_context(|| {
            format!(
                "ENTANGLE-E0973: {} is not the manifest of a package (a workspace root without a \
                 [package] section?). Name the plugin's own directory.",
                manifest_path.display()
            )
        })?;

    let name = pkg
        .get("name")
        .and_then(|v| v.as_str())
        .context("cargo metadata package had no name")?
        .to_owned();

    let cdylib = pkg
        .get("targets")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        // `kind`, not `crate_types`: an example can be a cdylib too.
        .find(|t| {
            t.get("kind")
                .and_then(|v| v.as_array())
                .is_some_and(|k| k.iter().any(|c| c.as_str() == Some("cdylib")))
        })
        .and_then(|t| t.get("name").and_then(|n| n.as_str()).map(str::to_owned));

    let bins = pkg
        .get("targets")
        .and_then(|v| v.as_array())
        .map(|targets| {
            targets
                .iter()
                .filter(|t| {
                    t.get("kind")
                        .and_then(|k| k.as_array())
                        .map(|k| k.iter().any(|c| c.as_str() == Some("bin")))
                        .unwrap_or(false)
                })
                .filter_map(|t| t.get("name").and_then(|n| n.as_str()).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();

    Ok(CrateInfo {
        name,
        target_dir,
        cdylib,
        bins,
    })
}

/// Honour cargo's `$CARGO` when we are invoked from a cargo subcommand.
fn cargo_bin() -> String {
    std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned())
}

// ---------------------------------------------------------------------------
// Build driver
// ---------------------------------------------------------------------------

/// Fail early with an actionable message when the wasm target is missing
/// from the toolchain that builds `project`. `rustup` runs in the project
/// directory, so its `rust-toolchain.toml` selects the toolchain whose
/// targets are listed; rustup's auto-install is off for the query.
pub fn ensure_target_installed(target: &str, project: &Path) -> Result<()> {
    let out = match Command::new("rustup")
        .args(["target", "list", "--installed"])
        .current_dir(project)
        .env("RUSTUP_AUTO_INSTALL", "0")
        .output()
    {
        Ok(o) if o.status.success() => o,
        // No rustup (distro toolchain, nix, ...) — let cargo produce the error.
        _ => return Ok(()),
    };
    let installed = String::from_utf8_lossy(&out.stdout);
    if !installed.lines().any(|l| l.trim() == target) {
        bail!("the {target} target is not installed.\nRun: rustup target add {target}");
    }
    Ok(())
}

/// `entangle plugins build` — [`build`] plus the "next steps" banner.
///
/// The banner is deliberately *not* part of [`build`]: `plugins install` and
/// `quickstart` perform those next steps themselves, and printing a list of
/// commands the user does not need to run is how onboarding output becomes
/// noise.
pub fn run(opts: BuildOptions) -> Result<()> {
    let outcome = build(opts)?;

    if let (Some(a), Some(h)) = (&outcome.archive, &outcome.archive_sha256) {
        println!();
        println!("Package archive: {} (sha256 {h})", a.display());
        if let Some(sig) = &outcome.archive_signature {
            println!(
                "Detached signature: {} (publish both at the same URL to serve the package \
                 over plain HTTPS)",
                sig.display()
            );
        }
    }
    println!();
    println!("Next steps:");
    println!(
        "  entangle keyring add {} --name self",
        outcome.public_key_hex
    );
    println!("  entangle plugins load {}", outcome.dist.display());
    println!(
        "  entangle plugins invoke {} --input 'world'",
        outcome.plugin_id
    );
    Ok(())
}

/// Options for [`run_verify`].
#[derive(Debug, Clone)]
pub struct VerifyOptions {
    /// Package archive or build output directory.
    pub package: PathBuf,
    /// Rebuild from source and compare.
    pub rebuild: bool,
    /// Source directory (default `.`).
    pub source: Option<PathBuf>,
    /// Rebuild from a clone of the source's repository at the recorded
    /// commit instead of the files in `source`.
    pub clone: bool,
    /// Publisher keyring (default `~/.entangle/keyring.toml`).
    pub keyring: Option<PathBuf>,
    /// Target triple of the package.
    pub target: String,
}

/// `entangle plugins verify`. Prints `PASS ...` and returns `Ok`, or prints
/// `FAIL: <first difference>` and returns an error (non-zero exit).
///
/// With `[trust] require_cosign` on, the package's cosign signature must be
/// acceptable too, as for installing it.
pub fn run_verify(opts: VerifyOptions) -> Result<()> {
    // Read once: every check below is about the same bytes.
    let package = repro::load_package(&opts.package)?;
    let files = &package.files;
    if let Some(policy) = config::cosign_policy()? {
        policy
            .verify(&files.signature, files.cosign.as_deref())
            .map_err(|e| anyhow::anyhow!("FAIL: {}", escape_controls(&e.to_string())))?;
        println!("[entangle] cosign signature accepted");
    }
    let kr_path = opts.keyring.clone().unwrap_or_else(config::keyring_path);
    let keyring =
        config::load_keyring(&kr_path).with_context(|| format!("loading {}", kr_path.display()))?;
    if !opts.rebuild {
        let manifest = package.files.manifest.clone();
        // The errors can contain text from the package, so they stay on one line.
        let verified = entangle_oci::verify_files(package.files, &keyring)
            .map_err(|e| anyhow::anyhow!("FAIL: {}", escape_controls(&e.to_string())))?;
        check_signed_manifest(&manifest)?;
        println!(
            "PASS: {} is signed by its publisher, whose key is in the keyring (no rebuild \
             requested)",
            verified.plugin_id
        );
        return Ok(());
    }
    let mut source = opts.source.clone().unwrap_or_else(|| PathBuf::from("."));
    let mut _clone = None;
    let mut refused = None;
    if opts.clone {
        // The package chooses the commit whose code the rebuild runs, so its
        // signature comes first.
        refused = repro::check_publisher(files, Some(&keyring))?.err();
        if refused.is_none() {
            let (dir, project) = repro::clone_recorded_source(files, &source)?;
            println!("[entangle] cloned the source at the recorded commit");
            (_clone, source) = (Some(dir), project);
        }
    }
    let verdict = match refused {
        Some(reason) => repro::RebuildVerdict::Fail(reason),
        None => repro::verify_rebuild(&package, &source, Some(&keyring), &opts.target)?,
    };
    // Both contain text from the package's unsigned provenance.
    match verdict {
        repro::RebuildVerdict::Pass(notes) => {
            check_signed_manifest(&files.manifest)?;
            for n in &notes {
                println!("[entangle] {}", escape_controls(n));
            }
            println!(
                "PASS: rebuild from {} reproduces the package",
                source.display()
            );
            Ok(())
        }
        repro::RebuildVerdict::Fail(first) => {
            let first = escape_controls(&first);
            println!("FAIL: {first}");
            bail!("ENTANGLE-E0832: rebuild verification failed: {first}")
        }
    }
}

/// Refuse a signed manifest that no node would load.
fn check_signed_manifest(manifest: &[u8]) -> Result<()> {
    let check = || -> Result<()> {
        let text = std::str::from_utf8(manifest).context("it is not UTF-8")?;
        let parsed: entangle_manifest::Manifest = toml::from_str(text)?;
        let runtime = entangle_manifest::validate::validate(parsed)?.runtime;
        entangle_manifest::lifecycle::parse(text, runtime)?;
        entangle_manifest::limits::parse(text, runtime)?;
        Ok(())
    };
    check()
        .map_err(|e| anyhow::anyhow!("{}", escape_controls(&format!("{e:#}"))))
        .context("FAIL: the package's entangle.toml is not a valid plugin manifest")
}

/// Build + sign the plugin project described by `opts`.
///
/// This is the single implementation of the signing pipeline: render the
/// manifest, compile (or accept) the wasm, and write a signed `dist/`. Every
/// other command that needs a signed package calls this.
pub fn build(opts: BuildOptions) -> Result<BuildOutcome> {
    let dir = opts.dir.clone();
    if !dir.is_dir() {
        bail!("{} is not a directory", dir.display());
    }
    let cargo_manifest = dir.join("Cargo.toml");
    let source_manifest = dir.join("entangle.toml");
    if !source_manifest.exists() {
        bail!(
            "{} not found.\n\
             A plugin project needs an entangle.toml manifest next to its Cargo.toml.\n\
             Scaffold one with: entangle plugins new <name>",
            source_manifest.display()
        );
    }

    let epoch = repro::resolve_epoch(opts.source_date_epoch)?;

    // Step 1 — read the signing key first: a missing key should fail before we
    // spend minutes compiling wasm.
    let key_path = opts.key.clone().unwrap_or_else(config::identity_path);
    if !key_path.exists() {
        bail!(
            "identity key not found at {}\n\
             Run `entangle init --non-interactive` to generate one \
             (or `entangle quickstart` to do everything at once).",
            key_path.display()
        );
    }
    let pem = std::fs::read_to_string(&key_path)
        .with_context(|| format!("reading {}", key_path.display()))?;
    let keypair = IdentityKeyPair::from_pem(&pem)
        .map_err(|e| anyhow::anyhow!("invalid identity key: {e}"))?;
    let fingerprint = keypair.fingerprint_hex();
    let cosign_program = opts.cosign.then(crate::cmd::cosign::program).transpose()?;

    // Step 2 — render + validate the manifest before building, for the same
    // reason: a tier/capability mistake (ENTANGLE-E0042) is a one-second failure.
    let source_text = std::fs::read_to_string(&source_manifest)
        .with_context(|| format!("reading {}", source_manifest.display()))?;
    let rendered = render_dist_manifest(&source_text, &fingerprint)?;
    // Reproducibility rules that need no toolchain: a floating WIT version
    // is a one-second failure too (ENTANGLE-E0942).
    if !rendered.native {
        repro::require_pinned_wit_world(&source_text, &source_manifest)?;
        repro::require_pinned_wit_imports(std::slice::from_ref(&dir))?;
    }

    println!("[entangle] publisher fingerprint: {fingerprint}");
    println!("[entangle] plugin id:             {}", rendered.plugin_id);
    println!(
        "[entangle] effective tier:        {}",
        rendered.effective_tier
    );
    println!(
        "[entangle] implied tier:          {} (from the capabilities)",
        rendered.implied_tier
    );
    if let Some(wrong) = &rendered.wrong_implied_tier {
        eprintln!(
            "warning: entangle.toml says implied_tier = {wrong}, but its capabilities imply {}; \
             the package says {0}",
            rendered.implied_tier
        );
    }
    // The other mismatch, declared below implied, was refused above.
    if rendered.effective_tier > rendered.implied_tier {
        println!(
            "[entangle] note: the declared tier is above the implied one. That is allowed: it is \
             a ceiling, and the host treats the plugin as tier {}.",
            rendered.effective_tier
        );
    }

    // Step 3 — obtain the artifact.
    let mut built_from = None;
    let settings = BuildSettings {
        target_dir: None,
        source_date_epoch: epoch,
        pin_policy: opts.pin_policy,
        schema: repro::PROVENANCE_SCHEMA,
    };
    let artifact_src = if rendered.native {
        if opts.wasm.is_some() {
            bail!(
                "--wasm was given, but entangle.toml declares runtime = \"native\".\n\
                 Pass a pre-built executable with --bin <FILE>, or omit it to build with cargo."
            );
        }
        match &opts.bin {
            Some(p) => {
                if !p.exists() {
                    bail!("--bin {} does not exist", p.display());
                }
                p.clone()
            }
            None => {
                if !cargo_manifest.exists() {
                    bail!(
                        "{} not found.\n\
                         Pass --bin <FILE> to package an executable built elsewhere.",
                        cargo_manifest.display()
                    );
                }
                let built = build_native_in(&cargo_manifest, &settings)?;
                built_from = Some((built.recipe, built.inputs));
                built.exe
            }
        }
    } else {
        if opts.bin.is_some() {
            bail!(
                "--bin was given, but entangle.toml declares runtime = \"wasm\".\n\
                 Pass a pre-built component with --wasm <FILE> instead."
            );
        }
        match &opts.wasm {
            Some(p) => {
                if !p.exists() {
                    bail!("--wasm {} does not exist", p.display());
                }
                p.clone()
            }
            None => {
                if !cargo_manifest.exists() {
                    bail!(
                        "{} not found.\n\
                         Pass --wasm <FILE> to package an artifact built elsewhere.",
                        cargo_manifest.display()
                    );
                }
                let built = build_wasm_in(&cargo_manifest, &opts.target, &settings)?;
                built_from = Some((built.recipe, built.inputs));
                built.wasm
            }
        }
    };

    // Step 4 — write dist/. Nothing is printed before step 5 is done: a
    // closed output ends the command at the next line it prints, and dist/
    // must not keep files of two builds then.
    let dist = opts.out.clone().unwrap_or_else(|| dir.join("dist"));
    let artifact_name = if rendered.native {
        entangle_runtime::loader::NATIVE_ARTIFACT
    } else {
        entangle_runtime::loader::WASM_ARTIFACT
    };
    let mut written = write_dist_artifact(
        &dist,
        &artifact_src,
        artifact_name,
        &rendered,
        &keypair,
        epoch,
    )?;
    if let Some(program) = cosign_program {
        written.push(crate::cmd::cosign::sign(
            &program,
            &dist.join(format!("{artifact_name}.sig")),
        )?);
    }

    // Step 5 — reproducible archive + provenance.
    let archive = {
        let info = repro::write_archive(
            &dist,
            &dir,
            &rendered.plugin_id,
            built_from,
            &keypair,
            opts.threads,
        )?;
        written.extend([info.path.clone(), info.signature.clone()]);
        for warning in &info.warnings {
            eprintln!("warning: {warning}");
        }
        for path in &written {
            println!("[entangle] wrote {}", path.display());
        }
        println!("[entangle] package sha256: {}", info.sha256);
        Some(info)
    };

    Ok(BuildOutcome {
        archive_sha256: archive.as_ref().map(|a| a.sha256.clone()),
        archive_signature: archive.as_ref().map(|a| a.signature.clone()),
        archive: archive.map(|a| a.path),
        plugin_id: rendered.plugin_id,
        dist,
        fingerprint,
        public_key_hex: hex::encode(keypair.public().as_bytes()),
        effective_tier: rendered.effective_tier,
    })
}

/// A compiled wasm artifact and the recipe that produced it.
pub struct WasmBuild {
    /// Path of the built `.wasm`.
    pub wasm: PathBuf,
    /// Toolchain, flags and epoch used (recorded in provenance).
    pub recipe: repro::BuildRecipe,
    /// The files that the compiler read.
    pub inputs: repro::CompilerInputs,
}

/// How [`build_wasm_in`] and [`build_native_in`] build.
#[derive(Debug, Clone, Copy)]
pub struct BuildSettings<'a> {
    /// Replaces the project's cargo target directory (`verify --rebuild`
    /// leaves the source tree untouched).
    pub target_dir: Option<&'a Path>,
    /// `SOURCE_DATE_EPOCH` of the build.
    pub source_date_epoch: u64,
    /// See [`BuildOptions::pin_policy`].
    pub pin_policy: repro::PinPolicy,
    /// The [`repro::Provenance::schema`] whose rules the build follows.
    pub schema: u32,
}

/// Directory below cargo's target directory for package builds. cargo does
/// not see that a wrapper changes the crate identities, so it would reuse
/// what an ordinary build (or another version of this program) left in the
/// target directory itself.
const TARGET_SUBDIR: &str = "entangle-package";

/// The target directory of a package build, created: its canonical spelling
/// is remapped too, which needs it to exist.
fn package_target_dir(info: &CrateInfo, settings: &BuildSettings<'_>) -> Result<PathBuf> {
    let root = settings.target_dir.unwrap_or(&info.target_dir);
    let dir = root.join(TARGET_SUBDIR);
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    mark_as_build_output(&dir)?;
    // Only while it holds nothing else: the configuration can name a directory
    // that also has other files than build output.
    let ours = |e: std::io::Result<std::fs::DirEntry>| e.is_ok_and(|e| e.path() == dir);
    let entries = std::fs::read_dir(root).with_context(|| format!("reading {}", root.display()))?;
    if entries.into_iter().all(ours) {
        mark_as_build_output(root)?;
    }
    Ok(dir)
}

/// Write the `CACHEDIR.TAG` that cargo writes into a target directory, unless
/// there is one. cargo does it only for a directory that it creates itself.
/// [`repro::source_digest`] recognises build output by this file.
fn mark_as_build_output(dir: &Path) -> Result<()> {
    let tag = dir.join("CACHEDIR.TAG");
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tag)
        .and_then(|mut file| {
            file.write_all(
                b"Signature: 8a477f597d28d172789f06886806bc55\n\
                  # This file is a cache directory tag created by entangle.\n\
                  # For information about cache directory tags see https://bford.info/cachedir/\n",
            )
        });
    match written {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
            Err(e).with_context(|| format!("writing {}", tag.display()))
        }
        _ => Ok(()),
    }
}

/// Remove what an earlier build left at `artifact` (and its dependency file),
/// so that a cargo run which writes to another place cannot pass off the old
/// file as its result. cargo puts an artifact that is up to date back there.
fn remove_earlier(artifact: &Path) -> Result<()> {
    for file in [artifact.to_path_buf(), artifact.with_extension("d")] {
        match std::fs::remove_file(&file) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("removing {}", file.display()))
            }
            _ => {}
        }
    }
    Ok(())
}

/// What the build of `artifact` in `target_dir` read.
fn compiler_inputs(artifact: &Path, target_dir: PathBuf) -> Result<repro::CompilerInputs> {
    Ok(repro::CompilerInputs {
        files: build_inputs::read_dep_info(&artifact.with_extension("d"))?,
        target_dir,
    })
}

/// Compile the plugin to wasm reproducibly (`--locked`, path-remapped,
/// `SOURCE_DATE_EPOCH` fixed).
pub fn build_wasm_in(
    cargo_manifest: &Path,
    target: &str,
    settings: &BuildSettings<'_>,
) -> Result<WasmBuild> {
    let pin_policy = settings.pin_policy;
    let cargo_manifest = &absolute_manifest(cargo_manifest)?;
    // ATC-PKG-3: refuse before touching rustup, cargo, or the network.
    let project = &repro::project_dir(cargo_manifest);
    repro::require_lockfile(project)?;
    // Spec §9.3 "Toolchain": an exact pin that is also the compiler in use.
    repro::require_pinned_toolchain(project, pin_policy)?;
    repro::require_no_compiler_override(project, pin_policy)?;
    build_env::require_no_outside_config(project, Some(target), pin_policy)?;
    ensure_target_installed(target, project)?;

    let info = cargo_metadata(cargo_manifest)?;
    let Some(cdylib) = &info.cdylib else {
        bail!(
            "{} does not declare `crate-type = [\"cdylib\"]`.\n\
             A wasm component plugin must be a cdylib:\n\n  [lib]\n  crate-type = [\"cdylib\"]\n",
            cargo_manifest.display()
        );
    };

    let target_root = package_target_dir(&info, settings)?;
    // Spec §9.3 "WIT versions": the project's own WIT and that of the path
    // dependencies it is built against.
    let mut wit_dirs = vec![project.to_path_buf()];
    wit_dirs.extend(
        repro::path_dependencies(cargo_manifest, &cargo_bin(), settings.schema)?
            .into_iter()
            .map(|(_, dir)| dir),
    );
    // ...and the WIT those crates' `wit_bindgen::generate!` read by `path:`
    // (the SDK's comes from `crates/entangle-wit/wit`, not a path dependency).
    let generated: Vec<PathBuf> = wit_dirs
        .iter()
        .flat_map(|d| repro::wit_bindgen_paths(d))
        .collect();
    wit_dirs.extend(generated);
    repro::require_pinned_wit_imports(&wit_dirs)?;
    let prepared = repro::prepare_build(
        cargo_manifest,
        wasm_args(&info, target, settings.schema),
        None,
        &cargo_bin(),
        &target_root,
        settings.source_date_epoch,
        settings.schema,
    )?;

    // A release wasm build takes tens of seconds to minutes (and longer on the
    // first run, when the SDK and wit-bindgen have to be fetched and compiled).
    // Say so *before* handing the terminal to cargo, so a long silence reads as
    // "working" rather than "hung".
    println!("[entangle] compiling {} for {target}...", info.name);
    println!(
        "[entangle] this is a cargo release build: expect 30s-2min, and longer the first\n\
         [entangle] time while dependencies are fetched and compiled."
    );
    println!("[entangle] toolchain: {}", prepared.recipe.toolchain);
    let wasm = target_root
        .join(target)
        .join("release")
        .join(format!("{}.wasm", artifact_stem(cdylib)));
    remove_earlier(&wasm)?;
    let status = build_env::cargo_command(
        &cargo_bin(),
        cargo_manifest,
        Some(target),
        &prepared,
        &target_root,
    )?
    .status()
    .context("running cargo build")?;
    if !status.success() {
        bail!("cargo build --release --locked --target {target} failed");
    }

    if !wasm.exists() {
        bail!(
            "built artifact not found at {}\n\
             Expected a cdylib named {}.wasm — check the [package] name and [lib] crate-type.",
            wasm.display(),
            artifact_stem(cdylib)
        );
    }
    Ok(WasmBuild {
        inputs: compiler_inputs(&wasm, target_root)?,
        wasm,
        recipe: prepared.recipe,
    })
}

/// `cargo_manifest` made absolute. cargo runs with the project as its
/// working directory (so the project's rust-toolchain.toml and .cargo/config
/// apply), and a relative `--manifest-path` would then resolve against the
/// wrong directory.
fn absolute_manifest(cargo_manifest: &Path) -> Result<PathBuf> {
    std::path::absolute(cargo_manifest)
        .with_context(|| format!("resolving {}", cargo_manifest.display()))
}

/// A compiled native executable and the recipe that produced it.
pub struct NativeBuild {
    /// Path of the built executable.
    pub exe: PathBuf,
    /// Toolchain, flags, epoch and host used (recorded in provenance).
    pub recipe: repro::BuildRecipe,
    /// The files that the compiler read.
    pub inputs: repro::CompilerInputs,
}

/// The binary target a native plugin project packages: its only one, or the
/// one named after the package.
fn native_bin(cargo_manifest: &Path, info: &CrateInfo) -> Result<String> {
    match info.bins.as_slice() {
        [] => bail!(
            "{} has no binary target.\n\
             A native plugin is an executable: add src/main.rs (or a [[bin]] section).",
            cargo_manifest.display()
        ),
        [only] => Ok(only.clone()),
        many => many
            .iter()
            .find(|b| **b == info.name)
            .cloned()
            .with_context(|| {
                format!(
                    "{} has several binaries ({}) and none is named after the package; \
                     pass the one to package with --bin <FILE>",
                    cargo_manifest.display(),
                    many.join(", ")
                )
            }),
    }
}

fn wasm_args(info: &CrateInfo, target: &str, schema: u32) -> Vec<String> {
    repro::wasm_cargo_args(target, (schema >= 2).then_some(info.name.as_str()))
}

fn native_args(info: &CrateInfo, bin: &str, schema: u32) -> Vec<String> {
    let mut args = vec!["build", "--release", "--locked"];
    if schema >= 2 {
        args.extend(["--package", info.name.as_str()]);
    }
    args.extend(["--bin", bin]);
    args.into_iter().map(str::to_owned).collect()
}

/// The cargo arguments (without `--manifest-path`) of the package build of
/// the project at `cargo_manifest`, by the rules of `schema`.
pub fn cargo_args(
    cargo_manifest: &Path,
    native: bool,
    target: &str,
    schema: u32,
) -> Result<Vec<String>> {
    let cargo_manifest = &absolute_manifest(cargo_manifest)?;
    let info = cargo_metadata(cargo_manifest)?;
    if native {
        let bin = native_bin(cargo_manifest, &info)?;
        return Ok(native_args(&info, &bin, schema));
    }
    Ok(wasm_args(&info, target, schema))
}

/// Compile a native plugin for the host, reproducibly: the same lockfile,
/// toolchain-pin, path-remapping, `SOURCE_DATE_EPOCH` and locale rules as
/// [`build_wasm_in`]. Two builds of the same source with the same toolchain
/// **on the same kind of host** give the same executable wherever the
/// project and target directories are; across hosts the result depends on
/// the system linker and C runtime, which this does not control.
pub fn build_native_in(cargo_manifest: &Path, settings: &BuildSettings<'_>) -> Result<NativeBuild> {
    let cargo_manifest = &absolute_manifest(cargo_manifest)?;
    let project = repro::project_dir(cargo_manifest);
    repro::require_lockfile(&project)?;
    repro::require_pinned_toolchain(&project, settings.pin_policy)?;
    repro::require_no_compiler_override(&project, settings.pin_policy)?;
    build_env::require_no_outside_config(&project, None, settings.pin_policy)?;
    let info = cargo_metadata(cargo_manifest)?;
    let bin = native_bin(cargo_manifest, &info)?;
    let target_root = package_target_dir(&info, settings)?;
    let prepared = repro::prepare_build(
        cargo_manifest,
        native_args(&info, &bin, settings.schema),
        Some(repro::host_triple(&project)?),
        &cargo_bin(),
        &target_root,
        settings.source_date_epoch,
        settings.schema,
    )?;
    println!(
        "[entangle] compiling native plugin {} ({bin}) for this host ({})...",
        info.name,
        prepared.recipe.host.as_deref().unwrap_or("unknown")
    );
    println!("[entangle] toolchain: {}", prepared.recipe.toolchain);
    let exe = target_root
        .join("release")
        .join(format!("{bin}{}", std::env::consts::EXE_SUFFIX));
    remove_earlier(&exe)?;
    let status =
        build_env::cargo_command(&cargo_bin(), cargo_manifest, None, &prepared, &target_root)?
            .status()
            .context("running cargo build")?;
    if !status.success() {
        bail!("cargo build --release --locked --bin {bin} failed");
    }
    if !exe.exists() {
        bail!(
            "built executable not found at {}\n\
             A native plugin is built for the host. If a .cargo/config.toml of the project sets \
             `[build] target`, remove that setting.",
            exe.display()
        );
    }
    Ok(NativeBuild {
        inputs: compiler_inputs(&exe, target_root)?,
        exe,
        recipe: prepared.recipe,
    })
}

/// Write `<artifact_name>` (`plugin.wasm` or `plugin.bin`), `entangle.toml`,
/// and `<artifact_name>.sig` into `dist`.
///
/// Split out of [`run`] so the packaging half is testable without a
/// toolchain: it takes an already-built artifact and an already-rendered
/// manifest, and does nothing but copy, sign, and write. A stale artifact of
/// the other kind is removed (the loader prefers
/// `plugin.wasm` when both exist, so a leftover would shadow a native build).
/// `epoch` is the signature's `created_at`. Returns the files written, for the
/// caller to print when the package is complete.
pub fn write_dist_artifact(
    dist: &Path,
    artifact_src: &Path,
    artifact_name: &str,
    rendered: &RenderedManifest,
    keypair: &IdentityKeyPair,
    epoch: u64,
) -> Result<Vec<PathBuf>> {
    std::fs::create_dir_all(dist).with_context(|| format!("creating {}", dist.display()))?;

    for stale in [
        entangle_runtime::loader::WASM_ARTIFACT,
        entangle_runtime::loader::NATIVE_ARTIFACT,
    ] {
        if stale != artifact_name {
            for p in [
                dist.join(stale),
                dist.join(format!("{stale}.sig")),
                dist.join(format!("{stale}.sig.sigstore")),
            ] {
                if p.exists() {
                    std::fs::remove_file(&p)
                        .with_context(|| format!("removing stale {}", p.display()))?;
                }
            }
        }
    }

    let wasm_dst = dist.join(artifact_name);
    std::fs::copy(artifact_src, &wasm_dst).with_context(|| {
        format!(
            "copying {} to {}",
            artifact_src.display(),
            wasm_dst.display()
        )
    })?;

    // The manifest must be on disk *before* signing: the bundle covers both the
    // wasm bytes and the manifest bytes, so tier/capabilities are bound to the
    // signature and cannot be raised after the fact.
    let manifest_dst = dist.join("entangle.toml");
    std::fs::write(&manifest_dst, &rendered.toml)
        .with_context(|| format!("writing {}", manifest_dst.display()))?;

    let wasm_bytes = std::fs::read(&wasm_dst).context("reading the artifact for signing")?;
    let bundle = sign_artifact_at(&wasm_bytes, rendered.toml.as_bytes(), keypair, epoch);
    let sig_toml = toml::to_string(&bundle).context("serializing signature bundle")?;
    let sig_dst = dist.join(format!("{artifact_name}.sig"));
    let before = std::fs::read(&sig_dst).ok();
    std::fs::write(&sig_dst, &sig_toml)
        .with_context(|| format!("writing {}", sig_dst.display()))?;
    crate::cmd::cosign::remove_stale(&sig_dst, before.as_deref())?;

    Ok(vec![wasm_dst, manifest_dst, sig_dst])
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// 32 lowercase hex chars, as produced by `IdentityKeyPair::fingerprint_hex`.
    const FP: &str = "aabbccddeeff00112233445566778899";

    fn source(tier: u8, caps: &str, id: &str) -> String {
        format!(
            r#"[plugin]
id = "{id}"
version = "0.2.3"
tier = {tier}
runtime = "wasm"
description = "test plugin"

[capabilities]
{caps}

[build]
wit_world = "entangle:plugin@0.1.0/plugin"
target = "wasm32-wasip2"
"#
        )
    }

    #[test]
    fn name_is_extracted_from_every_id_shape() {
        assert_eq!(
            plugin_name_from_id("PUBLISHER_PLACEHOLDER/foo@0.1.0"),
            "foo"
        );
        assert_eq!(plugin_name_from_id("aabb/foo"), "foo");
        assert_eq!(plugin_name_from_id("foo@1.0.0"), "foo");
        assert_eq!(plugin_name_from_id("foo"), "foo");
    }

    /// The regression this whole module exists to prevent: the rendered id must
    /// always carry `@<version>`, or the kernel rejects the load with
    /// ENTANGLE-E0201.
    #[test]
    fn rendered_id_is_always_fully_qualified() {
        // Even when the author's id has no version suffix at all.
        for raw in [
            "PUBLISHER_PLACEHOLDER/my-plugin@0.1.0",
            "PUBLISHER_PLACEHOLDER/my-plugin",
            "my-plugin",
        ] {
            let r = render_dist_manifest(&source(1, "", raw), FP).expect("should render");
            assert_eq!(r.plugin_id, format!("{FP}/my-plugin@0.2.3"));
            assert!(
                r.plugin_id.contains('@'),
                "id not fully qualified: {}",
                r.plugin_id
            );
            // and the version in the id agrees with plugin.version
            assert!(r.plugin_id.ends_with("@0.2.3"));
        }
    }

    /// The id embedded in the rendered TOML (the bytes that get signed) is the
    /// one we report — not just the string we returned.
    #[test]
    fn rendered_toml_contains_the_qualified_id() {
        let r = render_dist_manifest(&source(1, "", "PUBLISHER_PLACEHOLDER/my-plugin@0.1.0"), FP)
            .unwrap();
        assert!(
            r.toml.contains(&format!("{FP}/my-plugin@0.2.3")),
            "rendered manifest missing qualified id:\n{}",
            r.toml
        );
        assert!(!r.toml.contains(PUBLISHER_PLACEHOLDER));
    }

    /// A stale publisher fingerprint baked into the source id is replaced, so a
    /// copied manifest can never be signed under someone else's publisher.
    #[test]
    fn stale_publisher_is_replaced() {
        let stale = "00112233445566778899aabbccddeeff";
        let r =
            render_dist_manifest(&source(1, "", &format!("{stale}/my-plugin@9.9.9")), FP).unwrap();
        assert_eq!(r.plugin_id, format!("{FP}/my-plugin@0.2.3"));
        assert!(!r.toml.contains(stale));
    }

    /// Author-declared tier and capabilities survive the rewrite untouched —
    /// only the id is machine-controlled.
    #[test]
    fn tier_and_capabilities_are_preserved() {
        let r = render_dist_manifest(
            &source(
                2,
                "\"compute.cpu\" = {}",
                "PUBLISHER_PLACEHOLDER/my-plugin@0.1.0",
            ),
            FP,
        )
        .unwrap();
        assert_eq!(r.effective_tier, 2);
        assert!(r.toml.contains("compute.cpu"));
        assert!(r.toml.contains("tier = 2"));
    }

    /// The computed `implied_tier` is in the signed bytes, whatever the
    /// author wrote; only a differing value is reported.
    #[test]
    fn implied_tier_is_computed_and_replaces_the_authors() {
        let with = |line: &str| {
            source(
                3,
                "\"compute.cpu\" = {}",
                "PUBLISHER_PLACEHOLDER/my-plugin@0.1.0",
            )
            .replace("tier = 3\n", &format!("tier = 3\n{line}"))
        };
        for (line, reported) in [
            ("", None),
            ("implied_tier = 2\n", None),
            ("implied_tier = 1\n", Some("1")),
            ("implied_tier = \"two\"\n", Some("\"two\"")),
        ] {
            let r = render_dist_manifest(&with(line), FP).unwrap();
            assert_eq!((r.implied_tier, r.effective_tier), (2, 3));
            assert_eq!(
                r.toml.matches("implied_tier = 2\n").count(),
                1,
                "{}",
                r.toml
            );
            assert_eq!(r.toml.matches("implied_tier").count(), 1, "{}", r.toml);
            assert_eq!(r.wrong_implied_tier.as_deref(), reported, "{line:?}");
        }
        // Packages with schema 1 carry whatever the author wrote.
        let old = render_manifest_for(&with("implied_tier = 1\n"), FP, 1).unwrap();
        assert!(old.toml.contains("implied_tier = 1\n"), "{}", old.toml);
        let old = render_manifest_for(&with(""), FP, 1).unwrap();
        assert!(!old.toml.contains("implied_tier"), "{}", old.toml);
    }

    /// Under-declaring a tier fails at build time with ENTANGLE-E0042 rather
    /// than at load time on a user's machine.
    #[test]
    fn under_declared_tier_fails_with_e0042() {
        let err = render_dist_manifest(
            &source(
                1,
                "\"net.wan\" = {}",
                "PUBLISHER_PLACEHOLDER/my-plugin@0.1.0",
            ),
            FP,
        )
        .expect_err("tier 1 + net.wan must fail");
        let msg = format!("{err:#}");
        assert!(msg.contains("ENTANGLE-E0042"), "got: {msg}");
    }

    /// A `[signature]` section pinning a different signer is a hard error, not
    /// something we silently retarget at the current key.
    #[test]
    fn mismatched_signature_publisher_is_rejected() {
        let other = "00112233445566778899aabbccddeeff";
        let src = format!(
            "{}\n[signature]\npublisher = \"{other}\"\n",
            source(1, "", "PUBLISHER_PLACEHOLDER/my-plugin@0.1.0")
        );
        let err = render_dist_manifest(&src, FP).expect_err("must reject a foreign signer");
        assert!(format!("{err:#}").contains("does not match the signing key"));

        // The same section naming *our* key is fine.
        let ok = format!(
            "{}\n[signature]\npublisher = \"{FP}\"\n",
            source(1, "", "PUBLISHER_PLACEHOLDER/my-plugin@0.1.0")
        );
        render_dist_manifest(&ok, FP).expect("matching signer must be accepted");
    }

    /// An invalid `[limits]` table is refused where the package is built, and
    /// by `plugins verify` for one that was built elsewhere.
    #[test]
    fn invalid_limits_fail_at_build_and_at_verify() {
        let native = |id: &str, table: &str| {
            format!(
                "[plugin]\nid = \"{id}/n@0.1.0\"\nversion = \"0.1.0\"\ntier = 5\n\
                 runtime = \"native\"\n\n{table}"
            )
        };
        let good = "[limits]\nmemory-mb = 64\nmax-processes = 4\n";
        render_dist_manifest(&native("PUBLISHER_PLACEHOLDER", good), FP).unwrap();
        check_signed_manifest(native(FP, good).as_bytes()).unwrap();
        for bad in [
            "[limits]\nmemory-mb = 0\n",
            "[limits]\nmemory_mb = 64\n",
            "[limits]\nmax-processes = \"4\"\n",
        ] {
            let built = render_dist_manifest(&native("PUBLISHER_PLACEHOLDER", bad), FP);
            let verified = check_signed_manifest(native(FP, bad).as_bytes());
            for err in [built.map(|_| ()).unwrap_err(), verified.unwrap_err()] {
                let err = format!("{err:#}");
                assert!(err.contains("ENTANGLE-E0967"), "{bad}: {err}");
            }
        }
        let lazy = native(FP, "[lifecycle]\nactivation = \"lazy\"\n");
        let err = check_signed_manifest(lazy.as_bytes()).unwrap_err();
        assert!(format!("{err:#}").contains("ENTANGLE-E0780"), "{err:#}");
    }

    /// An invalid `[lifecycle]` table fails the build (`ENTANGLE-E0780`)
    /// instead of being signed and shipped, then refused by every consumer's
    /// `plugins load`.
    #[test]
    fn invalid_lifecycle_fails_at_build_time() {
        let native = "[plugin]\nid = \"PUBLISHER_PLACEHOLDER/n@0.1.0\"\nversion = \"0.1.0\"\n\
                      tier = 5\nruntime = \"native\"\n\n[lifecycle]\nactivation = \"lazy\"\n";
        let err = render_dist_manifest(native, FP).expect_err("native + lazy must fail");
        assert!(format!("{err:#}").contains("ENTANGLE-E0780"), "{err:#}");

        let zero = format!(
            "{}\n[lifecycle]\nidle-timeout-secs = 0\n",
            source(1, "", "PUBLISHER_PLACEHOLDER/my-plugin@0.1.0")
        );
        let err = render_dist_manifest(&zero, FP).expect_err("a zero idle timeout must fail");
        assert!(format!("{err:#}").contains("ENTANGLE-E0780"), "{err:#}");

        let unknown = format!(
            "{}\n[lifecycle]\nactivaton = \"lazy\"\n",
            source(1, "", "PUBLISHER_PLACEHOLDER/my-plugin@0.1.0")
        );
        render_dist_manifest(&unknown, FP).expect_err("a misspelt key must fail");

        // A valid table is kept in the signed bytes.
        let lazy = format!(
            "{}\n[lifecycle]\nactivation = \"lazy\"\nidle-timeout-secs = 300\n",
            source(1, "", "PUBLISHER_PLACEHOLDER/my-plugin@0.1.0")
        );
        let r = render_dist_manifest(&lazy, FP).unwrap();
        assert!(r.toml.contains("activation = \"lazy\""), "{}", r.toml);
    }

    #[test]
    fn missing_plugin_section_is_a_clear_error() {
        let err = render_dist_manifest("[capabilities]\n", FP).expect_err("must fail");
        assert!(format!("{err:#}").contains("[plugin]"));
    }

    #[test]
    fn artifact_stem_underscores_dashes() {
        assert_eq!(artifact_stem("my-cool-plugin"), "my_cool_plugin");
        assert_eq!(artifact_stem("plain"), "plain");
    }

    /// End-to-end packaging on a directory that is not one of the bundled
    /// examples: render → write dist → verify the signature against a keyring.
    #[test]
    fn packaging_an_arbitrary_directory_produces_a_verifiable_bundle() {
        use entangle_signing::{verify_artifact, Keyring, TrustEntry};

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("some-third-party-plugin");
        std::fs::create_dir_all(&dir).unwrap();
        let fake_wasm = dir.join("prebuilt.wasm");
        std::fs::write(&fake_wasm, b"\0asm\x01\x00\x00\x00").unwrap();

        let kp = IdentityKeyPair::from_seed(&[7u8; 32]);
        let rendered = render_dist_manifest(
            &source(1, "", "PUBLISHER_PLACEHOLDER/third-party@0.1.0"),
            &kp.fingerprint_hex(),
        )
        .unwrap();

        let dist = dir.join("dist");
        write_dist_artifact(&dist, &fake_wasm, "plugin.wasm", &rendered, &kp, 0).unwrap();

        assert!(dist.join("plugin.wasm").exists());
        assert!(dist.join("entangle.toml").exists());
        assert!(dist.join("plugin.wasm.sig").exists());

        // The signature must verify over exactly the bytes we wrote.
        let wasm = std::fs::read(dist.join("plugin.wasm")).unwrap();
        let manifest = std::fs::read(dist.join("entangle.toml")).unwrap();
        let sig_text = std::fs::read_to_string(dist.join("plugin.wasm.sig")).unwrap();
        let bundle: entangle_signing::SignatureBundle = toml::from_str(&sig_text).unwrap();

        let mut keyring = Keyring::new();
        keyring.add(TrustEntry {
            fingerprint: kp.fingerprint(),
            public_key: *kp.public().as_bytes(),
            publisher_name: "self".into(),
            added_at: 0,
            note: String::new(),
        });
        verify_artifact(&wasm, &manifest, &bundle, &keyring).expect("signature must verify");

        // And the shipped manifest still loads + validates from disk.
        let vm = entangle_manifest::load_manifest(&dist.join("entangle.toml")).unwrap();
        assert_eq!(vm.plugin_id.to_string(), rendered.plugin_id);
        assert_eq!(vm.plugin_id.name, "third-party");
    }
}
