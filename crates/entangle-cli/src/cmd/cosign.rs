//! Cosign signatures of plugins (spec §3.6): making one while building
//! (`entangle plugins build --cosign`), and applying this machine's
//! `[trust] require_cosign` before a plugin is installed.
//!
//! What the signature covers and how it is checked is in
//! `entangle_signing::cosign`. The kernel makes the same check at every load.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use entangle_oci::VerifiedPackage;
use entangle_signing::cosign::{
    bundle_path, locate, CosignError, CosignPolicy, DEFAULT_COSIGN_PROGRAM,
};

use crate::config;

/// Refuse `package` if `policy` (`[trust] require_cosign`) is given and its
/// cosign signature is missing, unacceptable or cannot be checked.
pub(crate) fn require(package: &VerifiedPackage, policy: Option<&CosignPolicy>) -> Result<()> {
    if let Some(policy) = policy {
        package
            .check_cosign(policy)
            .with_context(|| format!("{} was NOT installed", package.plugin_id))?;
        println!(
            "      cosign signature accepted (identity {}, issuer {})",
            policy.identity, policy.issuer
        );
    }
    Ok(())
}

/// Refuse to build `name` from the catalog into the plugin directory while
/// `[trust] require_cosign` is on: such a build has no cosign signature, so
/// this machine would not load it.
pub(crate) fn refuse_unsigned_build(name: &str, source: &Path) -> Result<()> {
    if config::cosign_policy()?.is_some() {
        bail!(
            "ENTANGLE-E0231: [trust] require_cosign is on, and a plugin that is built on this \
             machine from the catalog has no cosign signature, so it could not be loaded. \
             Nothing was built, signed or written.\n\
             Build {name} with a cosign signature and install the package:\n  \
             entangle plugins build {} --cosign\n  \
             entangle plugins install <the .tar.zst file it writes>",
            source.display()
        );
    }
    Ok(())
}

/// The program `plugins build --cosign` runs: `[trust] cosign_program`, else
/// `cosign` from `PATH`.
pub(crate) fn program() -> Result<PathBuf> {
    let text = match std::fs::read_to_string(config::config_path()) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => {
            return Err(e).with_context(|| format!("reading {}", config::config_path().display()))
        }
    };
    Ok(entangle_bin::config::TrustSection::from_config_text(&text)
        .with_context(|| format!("[trust] in {}", config::config_path().display()))?
        .cosign_program
        .unwrap_or_else(|| PathBuf::from(DEFAULT_COSIGN_PROGRAM)))
}

/// `cosign sign-blob` over a publisher signature file, writing the bundle
/// next to it. cosign keeps the terminal: outside CI it asks the publisher
/// to log in with a browser.
pub(crate) fn sign(program: &Path, signature_file: &Path) -> Result<PathBuf> {
    let bundle = bundle_path(signature_file);
    let status = locate(program)
        .and_then(|program| {
            Command::new(program)
                .args(["sign-blob", "--yes", "--bundle"])
                .arg(&bundle)
                .arg(signature_file)
                // cosign also prints the bare signature, which nothing here uses.
                .stdout(std::process::Stdio::null())
                .status()
        })
        .map_err(|e| CosignError::Program {
            program: program.to_path_buf(),
            reason: e.to_string(),
        });
    let failed = match status {
        Ok(s) if s.success() && bundle.is_file() => return Ok(bundle),
        Ok(s) => format!("cosign sign-blob did not sign the plugin ({s})"),
        Err(e) => format!("--cosign needs the cosign program: {e}"),
    };
    // Half a bundle must not end up in a package.
    let _ = std::fs::remove_file(&bundle);
    bail!(failed)
}

/// Remove the bundle of `signature_file` unless it was made for the bytes
/// `before` that the file still has. A rebuild that changes the plugin
/// changes the signature file, and the old cosign signature no longer covers
/// it.
pub(crate) fn remove_stale(signature_file: &Path, before: Option<&[u8]>) -> Result<()> {
    let now = std::fs::read(signature_file).ok();
    if now.is_some() && now.as_deref() == before {
        return Ok(());
    }
    let bundle = bundle_path(signature_file);
    match std::fs::remove_file(&bundle) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing stale {}", bundle.display()))
        }
        _ => Ok(()),
    }
}
