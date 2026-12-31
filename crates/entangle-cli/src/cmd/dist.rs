//! Installing a signed package that came from somewhere: the steps every
//! such path shares, plus the plain-HTTPS URL, local archive and
//! `.entanglepack` paths (spec §3.6 path B and "offline / air-gapped").
//!
//! Whatever delivered the bytes (a registry, a mirror, a web server, a USB
//! stick), the order is the same and nothing is written until all of it has
//! passed:
//!
//! 1. [`entangle_oci::verify_package`] against the user's publisher keyring;
//! 2. [`check_policy`]: the manifest is valid, its effective tier is within
//!    `[security] max_tier_allowed` (`ENTANGLE-E0043`), the plugin is not in
//!    `[plugins] disabled` (`ENTANGLE-E0759`), the artifact is what the
//!    manifest's `runtime` says it is (`ENTANGLE-E0507`), and the package has
//!    the cosign signature that `[trust] require_cosign` asks for, if it is on
//!    (`ENTANGLE-E0230`..`E0233`);
//! 3. [`write_verified`]: staged next to the destination and swapped in whole;
//! 4. [`load_installed`]: the kernel verifies the signature again.
//!
//! The URL path adds a step **before** 1: the detached signature
//! (`<url>.sig`) is checked on the raw archive bytes, so an archive nobody in
//! the keyring vouches for is never even decompressed.

use std::path::{Path, PathBuf};
use std::str::FromStr as _;

use anyhow::{bail, Context, Result};
use entangle_oci::{
    archive_signature_signer, fetch_url, parse_download_url, read_pack, signature_url,
    verify_archive_signature, verify_package, FetchOptions, OciError, VerifiedPackage,
    MAX_ARCHIVE_SIGNATURE_BYTES, MAX_PACK_BYTES,
};
use entangle_signing::{CosignPolicy, Keyring, RevokedKey, TrustEntry, VerificationError};
use entangle_types::plugin_id::PluginId;

use crate::cmd::plugins::Session;
use crate::config;

/// Largest package archive accepted from a URL or a local file.
pub const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;

/// What to tell the user when a publisher is not in their keyring.
const TRUST_HINT: &str = "Only plugins signed by a publisher in your keyring are accepted, \
     wherever the bytes came from; trust a publisher with \
     `entangle keyring add <PUBLIC_KEY_HEX> --name <NAME>`";

/// `what`, with [`TRUST_HINT`] unless the publisher is revoked: adding a
/// revoked key to the keyring is refused, so that advice would be wrong.
pub(crate) fn not_installed(e: OciError, what: String) -> anyhow::Error {
    let revoked = matches!(&e, OciError::Verification(VerificationError::Revoked(_)));
    anyhow::Error::from(e).context(if revoked {
        what
    } else {
        format!("{what}. {TRUST_HINT}")
    })
}

// ---------------------------------------------------------------------------
// Shared steps
// ---------------------------------------------------------------------------

/// A verified package that also passed [`check_policy`].
pub(crate) struct Cleared {
    /// The verified package.
    pub verified: VerifiedPackage,
    /// Its parsed plugin id.
    pub id: PluginId,
    /// Its effective tier.
    pub tier: u8,
}

/// The policy checks every install path applies to a verified package before
/// anything is written. `max_tier`, `disabled` and `cosign` (`None`: no
/// cosign signature required) come from config.toml.
pub(crate) fn check_policy_with(
    verified: VerifiedPackage,
    max_tier: u8,
    disabled: &[String],
    cosign: Option<&CosignPolicy>,
) -> Result<Cleared> {
    let text =
        std::str::from_utf8(&verified.files.manifest).context("entangle.toml is not UTF-8")?;
    let parsed: entangle_manifest::Manifest =
        toml::from_str(text).context("parsing entangle.toml from the package")?;
    let validated = entangle_manifest::validate::validate(parsed)
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("the package's entangle.toml is not a valid plugin manifest")?;
    entangle_manifest::limits::parse(text, validated.runtime)
        .map_err(|e| anyhow::anyhow!("{e}"))
        .context("the package's entangle.toml is not a valid plugin manifest")?;
    let tier = validated.effective_tier as u8;
    if tier > max_tier {
        bail!(
            "ENTANGLE-E0043: {} declares effective tier {tier}, above this machine's \
             security.max_tier_allowed = {max_tier} (~/.entangle/config.toml); not installed",
            verified.plugin_id
        );
    }
    let id = PluginId::from_str(&verified.plugin_id)
        .map_err(|e| anyhow::anyhow!("plugin id {}: {e}", verified.plugin_id))?;
    if disabled.iter().any(|d| *d == id.to_string()) {
        bail!(
            "ENTANGLE-E0759: plugin {id} is disabled in config.toml ([plugins] disabled); not \
             installed. Allow it again with `entangle plugins enable {id}`"
        );
    }
    let declared = match validated.runtime {
        entangle_manifest::Runtime::Native => entangle_host::DeclaredRuntime::Native,
        _ => entangle_host::DeclaredRuntime::Wasm,
    };
    let native = declared == entangle_host::DeclaredRuntime::Native;
    if native != verified.files.native {
        bail!(
            "ENTANGLE-E0507: {id} declares runtime = \"{declared}\" but its package carries {}; \
             it was NOT installed",
            verified.files.artifact_name()
        );
    }
    entangle_host::check_runtime_kind(declared, &verified.files.wasm)
        .map_err(|e| anyhow::anyhow!("{e}"))
        .with_context(|| format!("{id} was NOT installed"))?;
    // Last: it runs a program, which may use the network.
    crate::cmd::cosign::require(&verified, cosign)?;
    Ok(Cleared { verified, id, tier })
}

/// [`check_policy_with`] using this machine's `~/.entangle/config.toml`.
pub(crate) fn check_policy(verified: VerifiedPackage) -> Result<Cleared> {
    let cfg = config::load(&config::config_path())?;
    check_policy_with(
        verified,
        cfg.security.max_tier_allowed,
        &cfg.plugins.disabled,
        config::cosign_policy()?.as_ref(),
    )
}

/// The default install directory is keyed on the plugin name only; do not let
/// one trusted publisher's plugin silently replace another's there.
fn refuse_other_publishers_install(dir: &Path, id: &PluginId) -> Result<()> {
    let Ok(text) = std::fs::read_to_string(dir.join("entangle.toml")) else {
        return Ok(());
    };
    let existing = toml::from_str::<toml::Value>(&text)
        .ok()
        .and_then(|v| v.get("plugin")?.get("id")?.as_str().map(str::to_owned))
        .and_then(|s| PluginId::from_str(&s).ok());
    if let Some(old) = existing {
        if old.publisher != id.publisher {
            bail!(
                "{} already holds `{old}`, installed from a different publisher than `{id}`; \
                 not overwriting it. Pick another directory with --out",
                dir.display()
            );
        }
    }
    Ok(())
}

/// Refuse an existing `out` that is not a plugin package directory
/// (`ENTANGLE-E0949`). Installing swaps the destination out whole, so an
/// `--out` pointing at a populated directory that is not a package (a home
/// directory, a project) would be moved aside and replaced. Absent, an empty
/// directory, or a directory holding `entangle.toml` are accepted; a symlink
/// or a file is not.
pub(crate) fn check_out_dir(out: &Path) -> Result<()> {
    let meta = match std::fs::symlink_metadata(out) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", out.display())),
    };
    let ok = meta.is_dir()
        && (out.join(entangle_oci::FILE_MANIFEST).is_file()
            || std::fs::read_dir(out)
                .map(|mut rd| rd.next().is_none())
                .unwrap_or(false));
    if !ok {
        bail!(
            "ENTANGLE-E0949: {} exists and is not a plugin package directory (no entangle.toml); \
             installing would replace it whole. Nothing was written. Give --out a new or empty \
             directory, or one that holds a package",
            out.display()
        );
    }
    Ok(())
}

/// A package written into a hidden staging directory next to its
/// destination, not yet in place.
struct Staged {
    staging: PathBuf,
    out: PathBuf,
}

fn parent_of(out: &Path) -> PathBuf {
    match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn hidden_prefix(out: &Path, what: &str) -> String {
    let base = out
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "plugin".into());
    format!(".{base}.{what}-")
}

/// Write `files` into a fresh staging directory created (with an
/// unpredictable name, mode 0700) in `out`'s parent, so the later rename is
/// on one filesystem and nothing else can have prepared the path.
fn stage(files: &entangle_oci::PackageFiles, out: &Path) -> Result<Staged> {
    check_out_dir(out)?;
    let parent = parent_of(out);
    std::fs::create_dir_all(&parent).with_context(|| format!("creating {}", parent.display()))?;
    let dir = tempfile::Builder::new()
        .prefix(&hidden_prefix(out, "staging"))
        .tempdir_in(&parent)
        .with_context(|| format!("creating a staging directory in {}", parent.display()))?;
    files
        .write_dir(dir.path())
        .with_context(|| format!("writing package to {}", dir.path().display()))?;
    Ok(Staged {
        staging: dir.keep(),
        out: out.to_path_buf(),
    })
}

/// One destination swapped in: where its previous content was moved, if
/// it had any.
struct Swapped {
    out: PathBuf,
    backup: Option<PathBuf>,
}

/// Undo `done` in reverse order: remove each new package and move the old
/// content back.
fn roll_back(done: &[Swapped]) {
    for d in done.iter().rev() {
        let _ = std::fs::remove_dir_all(&d.out);
        if let Some(holder) = &d.backup {
            let _ = std::fs::rename(holder.join("pkg"), &d.out);
            let _ = std::fs::remove_dir_all(holder);
        }
    }
}

/// Move every staged package into place, then run `commit`; all of it
/// happens, or none: if a rename or `commit` fails, the packages already
/// swapped are removed, the previous contents are put back and the staging
/// directories are deleted.
fn swap_in_all(staged: Vec<Staged>, commit: impl FnOnce() -> Result<()>) -> Result<()> {
    let mut done: Vec<Swapped> = Vec::with_capacity(staged.len());
    let mut result = Ok(());
    for s in &staged {
        let step = (|| -> Result<Swapped> {
            let backup = if std::fs::symlink_metadata(&s.out).is_ok() {
                // Re-checked here: the directory may have changed since staging.
                check_out_dir(&s.out)?;
                let holder = tempfile::Builder::new()
                    .prefix(&hidden_prefix(&s.out, "old"))
                    .tempdir_in(parent_of(&s.out))?
                    .keep();
                if let Err(e) = std::fs::rename(&s.out, holder.join("pkg")) {
                    let _ = std::fs::remove_dir_all(&holder);
                    return Err(e.into());
                }
                Some(holder)
            } else {
                None
            };
            if let Err(e) = std::fs::rename(&s.staging, &s.out) {
                if let Some(holder) = &backup {
                    let _ = std::fs::rename(holder.join("pkg"), &s.out);
                    let _ = std::fs::remove_dir_all(holder);
                }
                return Err(e.into());
            }
            Ok(Swapped {
                out: s.out.clone(),
                backup,
            })
        })();
        match step {
            Ok(d) => done.push(d),
            Err(e) => {
                result = Err(e.context(format!("writing package to {}", s.out.display())));
                break;
            }
        }
    }
    if result.is_ok() {
        result = commit();
    }
    if result.is_err() {
        roll_back(&done);
    }
    for s in &staged {
        // Already renamed into place when the swap succeeded: then this
        // finds nothing.
        let _ = std::fs::remove_dir_all(&s.staging);
    }
    if result.is_ok() {
        for d in &done {
            if let Some(holder) = &d.backup {
                // Best effort: the new packages are already in place.
                let _ = std::fs::remove_dir_all(holder);
            }
        }
    }
    result
}

/// Write `files` into `out` so that a failure never leaves a mixed
/// directory: staged next to it, then swapped into place.
fn write_package_atomically(files: &entangle_oci::PackageFiles, out: &Path) -> Result<()> {
    let staged = stage(files, out)?;
    swap_in_all(vec![staged], || Ok(()))
}

/// The plugin id recorded in an installed package directory, if any.
fn installed_id(dir: &Path) -> Option<PluginId> {
    let text = std::fs::read_to_string(dir.join("entangle.toml")).ok()?;
    toml::from_str::<toml::Value>(&text)
        .ok()
        .and_then(|v| v.get("plugin")?.get("id")?.as_str().map(str::to_owned))
        .and_then(|s| PluginId::from_str(&s).ok())
}

/// Refuse to replace an installed plugin of the same publisher and name with
/// a **lower** version (`ENTANGLE-E0946`) unless `allow_downgrade`.
///
/// "Installed" means the package in the destination directory and the one
/// in the default directory `~/.entangle/plugins/<name>`. A validly signed
/// old release is still a validly signed package, so the signature alone
/// cannot stop a mirror, web host or pack from rolling a plugin back to a
/// version with a known flaw; this check does, on every install path.
pub(crate) fn refuse_downgrade(id: &PluginId, out: &Path, allow_downgrade: bool) -> Result<()> {
    let default = crate::cmd::catalog::default_out_dir(&id.name);
    for dir in [out, default.as_path()] {
        let Some(old) = installed_id(dir) else {
            continue;
        };
        if old.publisher != id.publisher || old.name != id.name || old.version <= id.version {
            continue;
        }
        if allow_downgrade {
            println!(
                "      note: downgrading {} from {} to {} (--allow-downgrade)",
                id.name, old.version, id.version
            );
            continue;
        }
        bail!(
            "ENTANGLE-E0946: {} already holds `{old}`; the package offered is the older `{id}`. \
             A downgrade is refused: an old release is still validly signed, so whoever served \
             it may be rolling you back. Nothing was written. If you mean to go back to {}, \
             re-run with --allow-downgrade",
            dir.display(),
            id.version
        );
    }
    Ok(())
}

/// Where a cleared package goes: `out`, or `~/.entangle/plugins/<name>`.
/// The default directory is guarded against a different publisher's plugin
/// of the same name; an explicit `--out` must be empty, absent or hold a
/// plugin package. Either way a lower version over an
/// installed one is refused unless `allow_downgrade` ([`refuse_downgrade`]).
pub(crate) fn destination(
    cleared: &Cleared,
    out: Option<&Path>,
    allow_downgrade: bool,
) -> Result<PathBuf> {
    let dir = match out {
        Some(p) => p.to_path_buf(),
        None => {
            let dir = crate::cmd::catalog::default_out_dir(&cleared.id.name);
            refuse_other_publishers_install(&dir, &cleared.id)?;
            dir
        }
    };
    check_out_dir(&dir)?;
    refuse_downgrade(&cleared.id, &dir, allow_downgrade)?;
    Ok(dir)
}

/// Write a cleared package to `out`, whole or not at all.
pub(crate) fn write_verified(cleared: &Cleared, out: &Path) -> Result<()> {
    write_package_atomically(&cleared.verified.files, out)
        .with_context(|| format!("writing package to {}", out.display()))
}

/// Load an installed package (or say how to, with `--no-load`).
pub(crate) async fn load_installed(
    step: &str,
    out: &Path,
    plugin_id: &str,
    no_load: bool,
) -> Result<()> {
    if no_load {
        println!("{step} skipped loading (--no-load)");
        println!(
            "      load it with: entangle plugins load {}",
            out.display()
        );
        return Ok(());
    }
    println!("{step} loading (the kernel verifies the signature again)");
    let session = Session::connect().await?;
    let report = session
        .load_package(out, plugin_id)
        .await
        .with_context(|| {
            format!(
                "loading {plugin_id} (the verified package is at {}; retry with `entangle plugins load {}`)",
                out.display(),
                out.display()
            )
        })?;
    if report.already_loaded {
        println!("      {} was already loaded — nothing to do", report.id);
    } else {
        println!("      loaded {} into the {}", report.id, session.describe());
    }
    if !session.is_daemon() {
        println!("      NOTE: no daemon is running, so that load was temporary.");
    }
    Ok(())
}

/// Read a local file that may be large, refusing one over `limit` before
/// reading it.
fn read_capped(path: &Path, limit: u64, what: &str) -> Result<Vec<u8>> {
    let meta = std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    if meta.len() > limit {
        return Err(OciError::TooLarge {
            what: format!("{what} {}", path.display()),
            size: meta.len(),
            limit,
        }
        .into());
    }
    std::fs::read(path).with_context(|| format!("reading {}", path.display()))
}

// ---------------------------------------------------------------------------
// `entangle plugins install https://…/x.tar.zst`
// ---------------------------------------------------------------------------

/// Options for [`install_url`].
pub struct UrlInstallOptions {
    /// `https://…/<name>-<version>.tar.zst` (plain `http://` for a loopback
    /// host only).
    pub url: String,
    /// Where to write the verified package (default `~/.entangle/plugins/<name>`).
    pub out: Option<PathBuf>,
    /// Verify and write, but do not load.
    pub no_load: bool,
    /// `<publisher>/<name>@<version>` the package must be, for a URL whose
    /// file name is not `<name>-<version>.tar.zst`.
    pub expect: Option<String>,
    /// Allow replacing an installed plugin with a lower version.
    pub allow_downgrade: bool,
}

/// Bind the plugin id a detached signature vouches for to what the user
/// asked for, before the archive is opened (`ENTANGLE-E0945`).
///
/// Without `expect`, the URL's last path segment must be exactly
/// `<name>-<version>.tar.zst` as `entangle plugins build` names the archive,
/// with the signed name and version. With `expect` (`<publisher>/<name>@<version>`),
/// the signed id must equal it and the file name is not consulted. Either
/// way a web host cannot answer one plugin's URL with another plugin, or
/// with an older release of the same one.
pub(crate) fn check_url_binding(
    url: &url::Url,
    signed: &PluginId,
    expect: Option<&PluginId>,
) -> Result<()> {
    if let Some(want) = expect {
        if want != signed {
            bail!(
                "ENTANGLE-E0945: {url} serves `{signed}`, but --expect asked for `{want}`; the \
                 signature is valid but this is not the package you asked for. Nothing was \
                 written"
            );
        }
        return Ok(());
    }
    let file = url
        .path_segments()
        .and_then(|mut s| s.next_back())
        .unwrap_or_default();
    let want = format!("{}-{}.tar.zst", signed.name, signed.version);
    if file != want {
        bail!(
            "ENTANGLE-E0945: {url} serves `{signed}`, whose archive is named `{want}`, but the \
             URL names `{file}`. The URL must end in `<name>-<version>.tar.zst` (as `entangle \
             plugins build` names it) and match the signed package, so that a web host cannot \
             substitute another plugin or an older release. If the file name is right for \
             another reason, say what you expect with --expect {signed}. Nothing was written"
        );
    }
    Ok(())
}

/// `entangle plugins install <URL>`: fetch `<URL>.sig` and `<URL>`, check the
/// detached signature against the keyring before the archive is opened, then
/// the shared steps.
pub async fn install_url(opts: UrlInstallOptions) -> Result<()> {
    let url = parse_download_url(&opts.url)?;
    let sig_url = signature_url(&url);

    println!("[1/5] fetching {sig_url}");
    let sig = fetch_url(
        &sig_url,
        "detached signature",
        &FetchOptions {
            max_bytes: MAX_ARCHIVE_SIGNATURE_BYTES,
            ..FetchOptions::default()
        },
    )
    .await
    .map_err(|e| match e {
        OciError::Status { status: 404, .. } => OciError::DetachedSignature(format!(
            "there is no detached signature at {sig_url} (HTTP 404). A package served over \
             plain HTTPS needs the `<name>.tar.zst.sig` file that `entangle plugins build` \
             writes next to the archive, published at the same URL plus `.sig`"
        )),
        other => other,
    })
    .with_context(|| format!("{url} was NOT installed; nothing was written"))?;
    println!("      fetching {url}");
    let archive = fetch_url(
        &url,
        "package archive",
        &FetchOptions {
            max_bytes: MAX_ARCHIVE_BYTES,
            ..FetchOptions::default()
        },
    )
    .await
    .with_context(|| format!("{url} was NOT installed; nothing was written"))?;
    println!(
        "      {} bytes, sha256 {}",
        archive.len(),
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&archive))
    );

    let expect = opts
        .expect
        .as_deref()
        .map(|e| {
            PluginId::from_str(e).map_err(|err| {
                anyhow::anyhow!("--expect {e:?} is not `<publisher>/<name>@<version>`: {err}")
            })
        })
        .transpose()?;

    println!("[2/5] checking the detached signature against your keyring (the archive is not opened yet)");
    let keyring = config::load_keyring(&config::keyring_path())?;
    let detached = verify_archive_signature(&archive, &sig, &keyring).map_err(|e| {
        let signer = archive_signature_signer(&sig).map_or(String::new(), |fp| {
            format!(" (its detached signature names publisher key {fp})")
        });
        not_installed(e, format!("{url} was NOT installed{signer}"))
    })?;
    let detached_signer = detached.signer.clone();
    let signed_id = PluginId::from_str(&detached.plugin_id).map_err(|e| {
        OciError::DetachedSignature(format!(
            "it names plugin id {:?}, which is not valid: {e}",
            detached.plugin_id
        ))
    })?;
    if signed_id.publisher != detached_signer {
        return Err(OciError::DetachedSignature(format!(
            "the detached signature is by {detached_signer} but vouches for `{signed_id}`; the \
             signer and the plugin's publisher must be the same publisher. It was NOT installed"
        ))
        .into());
    }
    check_url_binding(&url, &signed_id, expect.as_ref())?;
    println!("      archive signed by trusted key {detached_signer} for {signed_id}");

    println!("[3/5] verifying the package (publisher signature over artifact and manifest)");
    let verified = verify_package(&archive, &keyring)
        .map_err(|e| not_installed(e, format!("{url} was NOT installed")))?;
    if verified.signer_fingerprint != detached_signer {
        return Err(OciError::DetachedSignature(format!(
            "the detached signature is by {detached_signer}, but the package inside is {} \
             signed by {}; the two must be the same publisher. It was NOT installed",
            verified.plugin_id, verified.signer_fingerprint
        ))
        .into());
    }
    if verified.plugin_id != detached.plugin_id {
        return Err(OciError::DetachedSignature(format!(
            "the detached signature vouches for `{}`, but the package inside is `{}`. It was \
             NOT installed",
            detached.plugin_id, verified.plugin_id
        ))
        .into());
    }
    let cleared = check_policy(verified)?;
    println!(
        "      {} signed by trusted key {} (effective tier {})",
        cleared.verified.plugin_id, cleared.verified.signer_fingerprint, cleared.tier
    );

    let out = destination(&cleared, opts.out.as_deref(), opts.allow_downgrade)?;
    println!("[4/5] writing package to {}", out.display());
    write_verified(&cleared, &out)?;
    load_installed("[5/5]", &out, &cleared.verified.plugin_id, opts.no_load).await
}

// ---------------------------------------------------------------------------
// `entangle plugins install ./x.tar.zst`
// ---------------------------------------------------------------------------

/// `entangle plugins install <FILE.tar.zst>`: a package archive on disk.
pub async fn install_archive_file(
    path: &Path,
    out: Option<PathBuf>,
    no_load: bool,
    allow_downgrade: bool,
) -> Result<()> {
    println!("[1/4] reading {}", path.display());
    let archive = read_capped(path, MAX_ARCHIVE_BYTES, "package archive")?;
    println!("[2/4] verifying the publisher signature against your keyring");
    let keyring = config::load_keyring(&config::keyring_path())?;
    let verified = verify_package(&archive, &keyring)
        .map_err(|e| not_installed(e, format!("{} was NOT installed", path.display())))?;
    let cleared = check_policy(verified)?;
    println!(
        "      {} signed by trusted key {} (effective tier {})",
        cleared.verified.plugin_id, cleared.verified.signer_fingerprint, cleared.tier
    );
    let out = destination(&cleared, out.as_deref(), allow_downgrade)?;
    println!("[3/4] writing package to {}", out.display());
    write_verified(&cleared, &out)?;
    load_installed("[4/4]", &out, &cleared.verified.plugin_id, no_load).await
}

// ---------------------------------------------------------------------------
// `entangle plugins install ./x.entanglepack`
// ---------------------------------------------------------------------------

/// Options for [`install_pack`].
pub struct PackInstallOptions {
    /// The `.entanglepack` file.
    pub path: PathBuf,
    /// Parent directory for the packages (each goes to `<out>/<name>`);
    /// default `~/.entangle/plugins`.
    pub out: Option<PathBuf>,
    /// Verify and write, but do not load.
    pub no_load: bool,
    /// The fingerprints of the pack's publisher keys that are not yet in
    /// the keyring, which the user agrees to add. Must be exactly that set.
    pub trust_pack_keys: Option<String>,
    /// Allow replacing an installed plugin with a lower version.
    pub allow_downgrade: bool,
}

/// Add the keys of `new` that the keyring file does not hold.
///
/// Works on the file as it is now, not on the keyring that the packages were
/// verified against: that one was loaded before they were written, and another
/// command may have added or removed a key since.
fn add_missing_keys(path: &Path, new: &[TrustEntry]) -> Result<()> {
    Keyring::edit(path, |current| {
        for entry in new {
            if current.lookup(&entry.fingerprint).is_none() {
                current.add(entry.clone());
            }
        }
        Ok(())
    })
}

/// `entangle plugins install <FILE.entanglepack>`: verify every package in
/// the pack offline against the keyring, then install all of them or none.
pub async fn install_pack(opts: PackInstallOptions) -> Result<()> {
    let path = &opts.path;
    println!("[1/4] reading {}", path.display());
    let bytes = read_capped(path, MAX_PACK_BYTES, "pack")?;
    let pack =
        read_pack(&bytes).with_context(|| format!("{} was NOT installed", path.display()))?;
    println!(
        "      {} package(s), signed by {} publisher key(s)",
        pack.packages.len(),
        pack.index.keys.len()
    );

    println!("[2/4] verifying every package against your keyring (offline)");
    let keyring_path = config::keyring_path();
    let mut keyring = config::load_keyring(&keyring_path)?;

    // Publisher keys the pack needs that the user has not trusted.
    let mut unknown: Vec<(&entangle_oci::PackKey, Vec<&str>)> = Vec::new();
    for key in &pack.index.keys {
        let fp = hex::decode(&key.fingerprint)
            .ok()
            .and_then(|b| <[u8; 16]>::try_from(b).ok())
            .with_context(|| format!("malformed key fingerprint {:?}", key.fingerprint))?;
        // Before the list of unknown keys, which advises to add them.
        if keyring.is_revoked(&fp) {
            return Err(anyhow::Error::from(RevokedKey::new(&fp)).context(format!(
                "{} was NOT installed: it holds a package of a revoked publisher. Nothing was \
                 installed and the keyring is unchanged",
                path.display()
            )));
        }
        if keyring.lookup(&fp).is_some() {
            continue;
        }
        let ids: Vec<&str> = pack
            .packages
            .iter()
            .filter(|p| p.entry.publisher == key.fingerprint)
            .map(|p| p.entry.plugin_id.as_str())
            .collect();
        if !ids.is_empty() {
            unknown.push((key, ids));
        }
    }
    let mut newly_trusted: Vec<TrustEntry> = Vec::new();
    let unknown_fps: std::collections::BTreeSet<String> = unknown
        .iter()
        .map(|(k, _)| k.fingerprint.to_ascii_lowercase())
        .collect();
    let consented: Option<std::collections::BTreeSet<String>> =
        opts.trust_pack_keys.as_deref().map(|v| {
            v.split(',')
                .map(|f| f.trim().to_ascii_lowercase())
                .filter(|f| !f.is_empty())
                .collect()
        });
    if let Some(given) = &consented {
        if *given != unknown_fps {
            let list = |set: &std::collections::BTreeSet<String>| {
                if set.is_empty() {
                    "(none)".to_owned()
                } else {
                    set.iter().cloned().collect::<Vec<_>>().join(",")
                }
            };
            bail!(
                "ENTANGLE-E0948: --trust-pack-keys names {}, but the publisher keys in {} that \
                 your keyring does not hold are {}. The fingerprints must be exactly those, so \
                 that you agree to each key by name. Nothing was installed and the keyring is \
                 unchanged",
                list(given),
                path.display(),
                list(&unknown_fps)
            );
        }
    }
    if !unknown.is_empty() {
        if consented.is_none() {
            let mut msg = format!(
                "ENTANGLE-E0940: {} holds package(s) signed by {} publisher key(s) that are \
                 not in your keyring. A key inside a pack is never trusted automatically. \
                 Nothing was installed.\n",
                path.display(),
                unknown.len()
            );
            for (key, ids) in &unknown {
                msg.push_str(&format!(
                    "\n  fingerprint {}\n    signs: {}\n    to trust it: entangle keyring add {} --name <NAME>\n",
                    key.fingerprint,
                    ids.join(", "),
                    key.public_key
                ));
            }
            msg.push_str(&format!(
                "\nCheck each fingerprint with the publisher through another channel first. \
                 To add exactly these in one step, re-run with\n  --trust-pack-keys {}\n\
                 A key you add is trusted for that publisher's plugins from every source, not \
                 only this pack.",
                unknown_fps.iter().cloned().collect::<Vec<_>>().join(",")
            ));
            bail!(msg);
        }
        println!(
            "      --trust-pack-keys: will add {} publisher key(s) from the pack to your keyring \
             (trusted for that publisher's plugins from every source), once every package has \
             been verified and written",
            unknown.len()
        );
        for (key, ids) in &unknown {
            println!("        fingerprint {}", key.fingerprint);
            println!("          public key {}", key.public_key);
            println!("          signs      {}", ids.join(", "));
            let public_key: [u8; 32] = hex::decode(&key.public_key)
                .ok()
                .and_then(|b| b.try_into().ok())
                .with_context(|| format!("malformed public key for {}", key.fingerprint))?;
            // `read_pack` already checked the fingerprint is this key's own.
            let fingerprint = entangle_signing::IdentityPublicKey::from_bytes(&public_key)
                .map_err(|e| anyhow::anyhow!("public key for {}: {e}", key.fingerprint))?
                .fingerprint();
            let entry = TrustEntry {
                fingerprint,
                public_key,
                publisher_name: format!("pack-{}", &key.fingerprint[..8]),
                added_at: crate::cmd::pairlog::now(),
                note: format!(
                    "added by `plugins install --trust-pack-keys` from {}",
                    path.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default()
                ),
            };
            keyring.add(entry.clone());
            newly_trusted.push(entry);
        }
    }

    // Everything is verified and cleared before anything is written.
    let cfg = config::load(&config::config_path())?;
    let cosign = config::cosign_policy()?;
    let mut cleared = Vec::with_capacity(pack.packages.len());
    for p in &pack.packages {
        let verified = verify_package(&p.bytes, &keyring).map_err(|e| {
            let unknown_publisher = matches!(
                &e,
                OciError::Verification(VerificationError::UnknownPublisher)
            );
            anyhow::Error::from(e).context(if unknown_publisher {
                format!(
                    "{} in {} was NOT installed, and neither was anything else from the pack. \
                     {TRUST_HINT}",
                    p.entry.plugin_id,
                    path.display()
                )
            } else {
                format!(
                    "{} in {} does not verify; nothing from the pack was installed",
                    p.entry.plugin_id,
                    path.display()
                )
            })
        })?;
        // Defence in depth: `read_pack` already compared the index with each
        // manifest, and the verified id is that manifest's.
        if verified.plugin_id != p.entry.plugin_id {
            return Err(anyhow::Error::from(OciError::InvalidPack(format!(
                "the pack index lists {} but the signed manifest says {}",
                p.entry.plugin_id, verified.plugin_id
            )))
            .context("nothing was installed"));
        }
        let c = check_policy_with(
            verified,
            cfg.security.max_tier_allowed,
            &cfg.plugins.disabled,
            cosign.as_ref(),
        )
        .context("nothing from the pack was installed")?;
        println!(
            "      {} signed by trusted key {} (effective tier {})",
            c.verified.plugin_id, c.verified.signer_fingerprint, c.tier
        );
        cleared.push(c);
    }
    let mut targets = Vec::with_capacity(cleared.len());
    for c in &cleared {
        let out = match &opts.out {
            Some(parent) => {
                let out = parent.join(&c.id.name);
                check_out_dir(&out)?;
                refuse_downgrade(&c.id, &out, opts.allow_downgrade)?;
                out
            }
            None => destination(c, None, opts.allow_downgrade)?,
        };
        if targets.contains(&out) {
            bail!(
                "two packages in the pack would be written to {}; install them one at a time \
                 with different --out directories",
                out.display()
            );
        }
        targets.push(out);
    }

    // All or none: stage every package, swap them all in, and change the
    // keyring last; if any step fails, everything is rolled back.
    println!("[3/4] writing {} package(s)", cleared.len());
    let mut staged = Vec::with_capacity(cleared.len());
    for (c, out) in cleared.iter().zip(&targets) {
        match stage(&c.verified.files, out) {
            Ok(st) => staged.push(st),
            Err(e) => {
                for st in &staged {
                    let _ = std::fs::remove_dir_all(&st.staging);
                }
                return Err(
                    e.context("nothing from the pack was installed and the keyring is unchanged")
                );
            }
        }
    }
    swap_in_all(staged, || {
        if newly_trusted.is_empty() {
            return Ok(());
        }
        add_missing_keys(&keyring_path, &newly_trusted)
    })
    .context("nothing from the pack was installed and the keyring is unchanged")?;
    for (c, out) in cleared.iter().zip(&targets) {
        println!("      {} -> {}", c.verified.plugin_id, out.display());
    }
    if !newly_trusted.is_empty() {
        println!(
            "      saved {} new key(s) to {}",
            newly_trusted.len(),
            keyring_path.display()
        );
    }
    if opts.no_load {
        println!("[4/4] skipped loading (--no-load)");
        for out in &targets {
            println!("      load with: entangle plugins load {}", out.display());
        }
        return Ok(());
    }
    for (c, out) in cleared.iter().zip(&targets) {
        load_installed("[4/4]", out, &c.verified.plugin_id, false).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_oci::{pack, PackageFiles};
    use entangle_signing::{sign_artifact, IdentityKeyPair, RevocationSet};

    /// A pack install adds its keys to what is in the file at that moment.
    #[test]
    fn pack_keys_are_added_to_the_current_keyring() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.toml");
        let entry = |seed: u8, name: &str| {
            let key = IdentityKeyPair::from_seed(&[seed; 32]).public();
            TrustEntry {
                fingerprint: key.fingerprint(),
                public_key: *key.as_bytes(),
                publisher_name: name.to_owned(),
                added_at: 0,
                note: String::new(),
            }
        };
        // Written by other commands while the pack was being installed: an
        // unrelated key, and one of the pack's keys under the user's name.
        let mut now = Keyring::new();
        now.add(entry(1, "other"));
        now.add(entry(2, "chosen by the user"));
        now.save(&path).unwrap();

        add_missing_keys(&path, &[entry(2, "pack-2"), entry(3, "pack-3")]).unwrap();
        let saved = Keyring::load(&path, &RevocationSet::new()).unwrap();
        for (seed, name) in [(1, "other"), (2, "chosen by the user"), (3, "pack-3")] {
            assert_eq!(
                saved.lookup(&entry(seed, "").fingerprint),
                Some(&entry(seed, name))
            );
        }
    }

    fn package(k: &IdentityKeyPair, tier: u8, runtime: &str, artifact: &[u8]) -> VerifiedPackage {
        package_with(k, tier, runtime, artifact, "")
    }

    fn package_with(
        k: &IdentityKeyPair,
        tier: u8,
        runtime: &str,
        artifact: &[u8],
        extra: &str,
    ) -> VerifiedPackage {
        let manifest = format!(
            "[plugin]\nid = \"{}/tool@0.1.0\"\nversion = \"0.1.0\"\ntier = {tier}\n\
             runtime = \"{runtime}\"\ndescription = \"t\"\n\n[capabilities]\n{extra}",
            k.fingerprint_hex()
        );
        let bundle = sign_artifact(artifact, manifest.as_bytes(), k);
        let bytes = pack(&PackageFiles {
            manifest: manifest.into_bytes(),
            wasm: artifact.to_vec(),
            signature: toml::to_string(&bundle).unwrap().into_bytes(),
            native: runtime == "native",
            ..PackageFiles::default()
        })
        .unwrap();
        let mut ring = Keyring::new();
        ring.add(TrustEntry {
            fingerprint: k.fingerprint(),
            public_key: *k.public().as_bytes(),
            publisher_name: "t".into(),
            added_at: 0,
            note: String::new(),
        });
        verify_package(&bytes, &ring).unwrap()
    }

    const WASM: &[u8] = b"\0asm\x0d\x00\x01\x00";

    fn pkg_files(tag: &str) -> PackageFiles {
        PackageFiles {
            manifest: format!("[plugin]\nid = \"{tag}\"\n").into_bytes(),
            wasm: WASM.to_vec(),
            signature: b"sig".to_vec(),
            ..PackageFiles::default()
        }
    }

    /// When the commit step (saving the keyring) fails after every package
    /// was swapped in, all of them are rolled back: new ones removed, old
    /// ones restored, no staging or backup directories left.
    #[test]
    fn a_failed_commit_rolls_every_package_back() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("a"), d.path().join("b"));
        pkg_files("old-a").write_dir(&a).unwrap();
        let staged = vec![
            stage(&pkg_files("new-a"), &a).unwrap(),
            stage(&pkg_files("new-b"), &b).unwrap(),
        ];
        let e = swap_in_all(staged, || anyhow::bail!("keyring save failed")).unwrap_err();
        assert!(format!("{e:#}").contains("keyring save failed"));
        assert_eq!(PackageFiles::read_dir(&a).unwrap(), pkg_files("old-a"));
        assert!(!b.exists());
        let left: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(left.len(), 1, "{left:?}");
    }

    /// A rename that fails half-way (the second destination's parent is gone)
    /// undoes the first swap.
    #[test]
    fn a_failed_swap_undoes_the_earlier_ones() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a");
        let sub = d.path().join("sub");
        let b = sub.join("b");
        pkg_files("old-a").write_dir(&a).unwrap();
        let staged = vec![
            stage(&pkg_files("new-a"), &a).unwrap(),
            stage(&pkg_files("new-b"), &b).unwrap(),
        ];
        // Pull the second package's staging directory away.
        std::fs::remove_dir_all(&sub).unwrap();
        assert!(swap_in_all(staged, || Ok(())).is_err());
        assert_eq!(PackageFiles::read_dir(&a).unwrap(), pkg_files("old-a"));
        let left: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(left.len(), 1, "{left:?}");
    }

    /// `--out` that exists but is not a package (a home or project
    /// directory, a file, a symlink) is refused; absent, empty or a package
    /// directory is fine.
    #[test]
    fn out_must_be_absent_empty_or_a_package() {
        let d = tempfile::tempdir().unwrap();
        assert!(check_out_dir(&d.path().join("absent")).is_ok());
        let empty = d.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        assert!(check_out_dir(&empty).is_ok());
        let pkg = d.path().join("pkg");
        pkg_files("x").write_dir(&pkg).unwrap();
        assert!(check_out_dir(&pkg).is_ok());
        let project = d.path().join("project");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(project.join("notes.txt"), "mine").unwrap();
        let file = d.path().join("file");
        std::fs::write(&file, "x").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&pkg, d.path().join("link")).unwrap();
        for bad in [project.clone(), file, d.path().join("link")] {
            if !bad.exists() {
                continue;
            }
            let e = check_out_dir(&bad).unwrap_err().to_string();
            assert!(e.starts_with("ENTANGLE-E0949"), "{e}");
        }
        // ...and the write refuses it before touching anything.
        assert!(write_package_atomically(&pkg_files("y"), &project).is_err());
        assert_eq!(
            std::fs::read_to_string(project.join("notes.txt")).unwrap(),
            "mine"
        );
    }

    const ELF: &[u8] = b"\x7fELF\x02\x01\x01\x00rest";

    #[test]
    fn policy_refuses_tier_disabled_and_runtime_kind_and_accepts_the_rest() {
        let k = IdentityKeyPair::from_seed(&[4; 32]);
        let id = format!("{}/tool@0.1.0", k.fingerprint_hex());

        let ok = check_policy_with(package(&k, 1, "wasm", WASM), 5, &[], None).unwrap();
        assert_eq!((ok.tier, ok.id.to_string()), (1, id.clone()));
        // Equal to the ceiling is allowed.
        assert!(check_policy_with(package(&k, 1, "wasm", WASM), 1, &[], None).is_ok());

        let e = check_policy_with(package(&k, 3, "wasm", WASM), 2, &[], None)
            .err()
            .unwrap();
        assert!(format!("{e:#}").contains("ENTANGLE-E0043"), "{e:#}");

        let e = check_policy_with(package(&k, 1, "wasm", WASM), 5, &[id], None)
            .err()
            .unwrap();
        assert!(format!("{e:#}").contains("ENTANGLE-E0759"), "{e:#}");

        // A `[limits]` table that no node would load.
        for (table, ok) in [("max-processes = 4", true), ("max-processes = 0", false)] {
            let table = format!("\n[limits]\n{table}\n");
            let r = check_policy_with(package_with(&k, 5, "native", ELF, &table), 5, &[], None);
            assert_eq!(r.is_ok(), ok, "{table}");
            if let Err(e) = r {
                assert!(format!("{e:#}").contains("ENTANGLE-E0967"), "{e:#}");
            }
        }

        // A native executable shipped as a wasm plugin.
        let e = check_policy_with(package(&k, 1, "wasm", ELF), 5, &[], None)
            .err()
            .unwrap();
        assert!(format!("{e:#}").contains("ENTANGLE-E0507"), "{e:#}");
    }
}
