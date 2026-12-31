//! Cosign signatures: running the `cosign` program, and the operator's
//! requirement that plugins carry one (`[trust] require_cosign`).
//!
//! Cosign is a second signature, never a replacement: a plugin's Ed25519
//! publisher signature ([`crate::verify_artifact`]) is required whether or
//! not this policy is on.
//!
//! # What a plugin's cosign signature covers
//! The signed blob is the publisher signature file (`plugin.wasm.sig` or
//! `plugin.bin.sig`), and the bundle that `cosign sign-blob --bundle` writes
//! is stored next to it as `<signature file>.sigstore`. The signature file
//! holds the BLAKE3 digests of everything the publisher signed, and
//! [`crate::verify_artifact`] compares those digests with the package, so a
//! cosign signature over that one file covers the whole signed package. The
//! caller must pass the same bytes to both checks.
//!
//! # How it is checked
//! `cosign verify-blob` runs over private copies of the bytes, as
//! `entangle release verify` runs it for a release. The copies are in
//! `~/.entangle/tmp` ([`copies_dir`]), not in the temporary directory of the
//! system, and are compared with the bytes when the program has ended. Rekor and the
//! certificate chain are cosign's business; this module never asks it to
//! skip a check. The certificate's identity and OIDC issuer must match the
//! operator's two patterns. cosign searches a pattern anywhere in the text,
//! so both are anchored here: a pattern must match the whole value.
//!
//! Identity and issuer are read from the certificate in the bundle, so the
//! bundle must carry one. That is checked here, before the program runs, and
//! does not depend on the program's version: a bundle that holds a bare
//! public key, or fields that `cosign sign-blob` does not write for a
//! certificate, is refused. The program gets the parsed bundle written out
//! again, so it cannot read the document in another way.
//!
//! Everything that is not a clear acceptance is a refusal: a program that is
//! missing, cannot run or does not finish in time, a package without a
//! bundle, and settings that name no identity or issuer.

use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Seek as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::Value;

/// Appended to the signature file's name to get the bundle's name
/// (`plugin.wasm.sig.sigstore`).
pub const COSIGN_BUNDLE_SUFFIX: &str = ".sigstore";

/// The program run when the operator names none.
pub const DEFAULT_COSIGN_PROGRAM: &str = "cosign";

/// How long one `cosign verify-blob` may take. It normally needs a second;
/// the first run on a machine also downloads the Sigstore trust root.
pub const COSIGN_TIMEOUT: Duration = Duration::from_secs(60);

/// Most of cosign's error output that is kept.
const MAX_STDERR: u64 = 16 * 1024;

/// Why a plugin was refused by a [`CosignPolicy`].
#[derive(Debug, thiserror::Error)]
pub enum CosignError {
    /// The program is missing, could not run or did not finish.
    #[error(
        "ENTANGLE-E0230: [trust] require_cosign is on, and the cosign program {} could not be \
         used ({reason}), so the plugin's cosign signature cannot be checked; the plugin is \
         refused. Install cosign or set [trust] cosign_program to its path",
        program.display()
    )]
    Program {
        /// The program that was to be run.
        program: PathBuf,
        /// What went wrong.
        reason: String,
    },
    /// The package carries no cosign bundle.
    #[error(
        "ENTANGLE-E0231: [trust] require_cosign is on, and the plugin has no cosign signature \
         (a `.sig{COSIGN_BUNDLE_SUFFIX}` file next to its publisher signature); the plugin is \
         refused. Its publisher adds one with `entangle plugins build --cosign`"
    )]
    Missing,
    /// `cosign verify-blob` refused the signature.
    #[error(
        "ENTANGLE-E0232: cosign did not accept the plugin's signature for an identity matching \
         `{identity}` from an issuer matching `{issuer}`; the plugin is refused: {stderr}"
    )]
    Rejected {
        /// The operator's identity pattern.
        identity: String,
        /// The operator's issuer pattern.
        issuer: String,
        /// What cosign wrote to its standard error.
        stderr: String,
    },
    /// The settings do not say whom to accept.
    #[error("ENTANGLE-E0233: the [trust] cosign settings are not usable: {0}")]
    Settings(String),
}

/// Why [`verify_blob`] did not accept a signature.
#[derive(Debug)]
pub enum BlobFailure {
    /// The program could not be started or watched.
    NotRunnable(std::io::Error),
    /// It did not finish in the time given, and was stopped.
    TimedOut(Duration),
    /// [`StopFlag::stop`] was called while it ran.
    Stopped,
    /// It ran and reported failure (the text is its standard error), or it
    /// was not run because the bundle carries no certificate.
    Rejected(String),
}

/// Ends the checks that hold a clone of it: the running program is stopped
/// and its signature is not accepted, and later checks fail at once. For a
/// process that is about to exit.
#[derive(Clone, Debug, Default)]
pub struct StopFlag(Arc<AtomicBool>);

impl StopFlag {
    /// Stop the running checks and refuse later ones.
    pub fn stop(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    fn is_stopped(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// The flag is not a setting, so it does not take part in comparing two
/// [`CosignPolicy`] values.
impl PartialEq for StopFlag {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for StopFlag {}

/// `bundle`, parsed and written out again, if it is a bundle that
/// `cosign sign-blob --bundle` writes for a keyless signature: cosign's own
/// format, or the Sigstore bundle format. Both must carry a certificate.
///
/// Every field name at the levels that decide what verifies the signature
/// must be a known one, spelled exactly. cosign ignores the case of names in
/// its own format and accepts a second spelling in the other one, and the
/// program must not find a key where this function found none.
fn with_certificate(bundle: &[u8]) -> Result<Vec<u8>, String> {
    // A name given twice keeps its last value here, and only that is written.
    let doc: Value = serde_json::from_slice(bundle)
        .map_err(|e| format!("the bundle is not a JSON document: {e}"))?;
    let only = |value: &Value, known: &[&str]| match value.as_object() {
        None => Err("the bundle is not one that `cosign sign-blob` writes".to_owned()),
        Some(fields) => match fields.keys().find(|k| !known.contains(&k.as_str())) {
            Some(other) => Err(format!(
                "the bundle has a field {other:?} that `cosign sign-blob` does not write for a \
                 signature with a certificate"
            )),
            None => Ok(()),
        },
    };
    let der = |value: &Value| {
        value
            .get("rawBytes")
            .and_then(Value::as_str)
            .is_some_and(|b| !b.is_empty())
    };
    let certified = if let Some(material) = doc.get("verificationMaterial") {
        only(
            &doc,
            &["mediaType", "verificationMaterial", "messageSignature"],
        )?;
        only(
            material,
            &[
                "certificate",
                "x509CertificateChain",
                "tlogEntries",
                "timestampVerificationData",
            ],
        )?;
        let chain = material
            .get("x509CertificateChain")
            .and_then(|c| c.get("certificates"))
            .and_then(Value::as_array);
        material.get("certificate").is_some_and(der)
            || chain.is_some_and(|c| !c.is_empty() && c.iter().all(der))
    } else {
        only(&doc, &["base64Signature", "cert", "rekorBundle"])?;
        doc.get("cert").and_then(Value::as_str).is_some_and(|c| {
            base64::engine::general_purpose::STANDARD
                .decode(c)
                .is_ok_and(|pem| is_certificate_pem(&pem))
        })
    };
    if !certified {
        return Err("the bundle carries no certificate, so nothing says who signed".into());
    }
    serde_json::to_vec(&doc).map_err(|e| e.to_string())
}

/// Whether `pem` starts with a certificate block and has no block of another
/// kind, such as a public key.
fn is_certificate_pem(pem: &[u8]) -> bool {
    const BEGIN: &str = "-----BEGIN ";
    let Ok(text) = std::str::from_utf8(pem) else {
        return false;
    };
    text.starts_with(BEGIN)
        && text
            .split(BEGIN)
            .skip(1)
            .all(|block| block.starts_with("CERTIFICATE-----"))
}

/// The OIDC issuer a certificate must name.
#[derive(Clone, Copy, Debug)]
pub enum Issuer<'a> {
    /// Exactly this issuer.
    Exact(&'a str),
    /// An issuer in which cosign finds this regular expression.
    Regexp(&'a str),
}

/// The file to run for `program`. A path is taken as it is; a plain name is
/// looked up in `PATH`.
///
/// The answer of this program decides whether a plugin is accepted, so the
/// lookup is stricter than the one of a shell: directories in `PATH` that
/// are not absolute are left out, because they depend on the working
/// directory, and a file that every user of the machine could replace is
/// refused: by writing to it, to a directory that holds it or a link on the
/// way to it, or to a directory above. An owner other than the caller is
/// accepted: package managers install programs under their own user. A group
/// that can write is accepted for the same reason.
pub fn locate(program: &Path) -> std::io::Result<PathBuf> {
    locate_in(program, &std::env::var_os("PATH").unwrap_or_default())
}

fn locate_in(program: &Path, search_path: &OsStr) -> std::io::Result<PathBuf> {
    if program.file_name() != Some(program.as_os_str()) {
        return Ok(program.to_path_buf());
    }
    let found = std::env::split_paths(search_path)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(program))
        .find(|file| {
            std::fs::metadata(file)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
        .ok_or(std::io::ErrorKind::NotFound)?;
    check_way(&found).map_err(|(why, path)| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "{} is not used, because {why} {}",
                found.display(),
                path.display()
            ),
        )
    })?;
    // Not the resolved path: a version manager installs links to one program
    // that looks at the name it was started with.
    Ok(found)
}

/// Links followed on the way to one program, as many as Linux follows.
const MAX_LINKS: usize = 40;

/// Refuse `file` (absolute) when every user of the machine could put another
/// program in its place: by writing to it, to a directory that holds it or a
/// link on the way to it, or to a directory above one of these.
///
/// A directory above may be writable for everyone when it is sticky, as
/// `/tmp` is: others cannot remove or rename what they do not own there. What
/// it holds must then belong to the caller or root, because another user
/// could have made it.
fn check_way(file: &Path) -> Result<(), (String, PathBuf)> {
    let unreadable = |path: &Path, e: std::io::Error| (format!("{e}:"), path.to_owned());
    let parts = |path: &Path| -> Vec<OsString> {
        path.components()
            .rev()
            .map(|c| c.as_os_str().to_owned())
            .collect()
    };
    // Holds no link: each one is replaced by where it leads.
    let mut here = PathBuf::from("/");
    let mut rest = parts(file);
    let mut links = 0;
    while let Some(part) = rest.pop() {
        if part == ".." {
            here.pop();
            continue;
        }
        let entry = here.join(&part);
        if entry == here {
            continue; // The root.
        }
        let meta = std::fs::symlink_metadata(&entry).map_err(|e| unreadable(&entry, e))?;
        let dir = std::fs::metadata(&here).map_err(|e| unreadable(&here, e))?;
        if dir.mode() & 0o002 != 0 {
            let is_program = rest.is_empty();
            if is_program || dir.mode() & 0o1000 == 0 {
                return Err(("every user of this machine can write to".into(), here));
            }
            if meta.uid() != 0 && meta.uid() != rustix::process::geteuid().as_raw() {
                return Err(("another user of this machine owns".into(), entry));
            }
        }
        if !meta.is_symlink() {
            here = entry;
            continue;
        }
        links += 1;
        if links > MAX_LINKS {
            return Err((
                "there are too many links on the way to it, such as".into(),
                entry,
            ));
        }
        let target = std::fs::read_link(&entry).map_err(|e| unreadable(&entry, e))?;
        if target.is_absolute() {
            here = PathBuf::from("/");
        }
        rest.extend(parts(&target));
    }
    let program = std::fs::metadata(&here).map_err(|e| unreadable(&here, e))?;
    if program.mode() & 0o002 != 0 {
        return Err(("every user of this machine can write to".into(), here));
    }
    Ok(())
}

/// Where the copies of what cosign checks are made: `~/.entangle/tmp`.
///
/// The program must read the bytes that this process checked, so nobody else
/// may change the copies. An agent under `entangle agent run` runs as the same
/// user. Its sandbox lets it write to the temporary directories of the system,
/// but not here.
pub fn copies_dir() -> std::io::Result<PathBuf> {
    Ok(entangle_fsutil::state_dir()?.join("tmp"))
}

/// Name prefix of a directory with copies.
const COPIES_PREFIX: &str = "cosign-";

/// Age from which a directory with copies belongs to a process that was
/// killed: no check runs that long.
const COPIES_STALE: Duration = Duration::from_secs(3600);

/// A new directory in `parent`, with mode 0700 and removed when dropped.
/// Removes what killed processes left there. Refused in the state directory of
/// another user, who could not use what root creates there.
fn private_dir(parent: &Path) -> std::io::Result<tempfile::TempDir> {
    entangle_fsutil::check_owner(parent.parent().unwrap_or(parent))?;
    entangle_fsutil::create_private_dir(parent)?;
    for old in std::fs::read_dir(parent)?.flatten() {
        let stale = || {
            old.metadata()?
                .modified()?
                .elapsed()
                .map_err(std::io::Error::other)
        };
        if old.file_name().to_string_lossy().starts_with(COPIES_PREFIX)
            && stale().is_ok_and(|age| age > COPIES_STALE)
        {
            let _ = std::fs::remove_dir_all(old.path());
        }
    }
    tempfile::Builder::new()
        .prefix(COPIES_PREFIX)
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)
}

/// Run `cosign verify-blob` for the bytes of `blob` and of its `bundle`, which
/// are copied to a private directory in `copies_in` (see [`copies_dir`]). The
/// bundle must carry a certificate (see the module docs). A plain
/// name in `program` is looked up with [`locate`].
///
/// Only a zero exit status is an acceptance. The identity expression is
/// passed as it is: anchor it. Blocks until the program ends, its time is up
/// or `stop` is set.
#[allow(clippy::too_many_arguments)]
pub fn verify_blob(
    program: &Path,
    copies_in: &Path,
    blob: &[u8],
    bundle: &[u8],
    identity_regexp: &str,
    issuer: Issuer<'_>,
    timeout: Duration,
    stop: &StopFlag,
) -> Result<(), BlobFailure> {
    let checked = with_certificate(bundle).map_err(BlobFailure::Rejected)?;
    let failed = |e: std::io::Error| {
        let text = format!("private copies in {}: {e}", copies_in.display());
        BlobFailure::NotRunnable(std::io::Error::other(text))
    };
    let private = private_dir(copies_in).map_err(failed)?;
    let copies = [("bundle", &checked[..]), ("blob", blob)]
        .map(|(name, bytes)| (private.path().join(name), bytes));
    for (path, bytes) in &copies {
        std::fs::write(path, bytes).map_err(failed)?;
    }
    let (issuer_flag, issuer) = match issuer {
        Issuer::Exact(i) => ("--certificate-oidc-issuer", i),
        Issuer::Regexp(i) => ("--certificate-oidc-issuer-regexp", i),
    };
    let program = locate(program).map_err(BlobFailure::NotRunnable)?;
    // A file, not a pipe: nothing has to be read while the program runs, and
    // a process it leaves behind cannot keep this one waiting.
    let mut stderr = tempfile::tempfile().map_err(BlobFailure::NotRunnable)?;
    let mut child = Command::new(program)
        .arg("verify-blob")
        .arg("--bundle")
        .arg(&copies[0].0)
        .arg("--certificate-identity-regexp")
        .arg(identity_regexp)
        .arg(issuer_flag)
        .arg(issuer)
        .arg(&copies[1].0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr.try_clone().map_err(BlobFailure::NotRunnable)?)
        .spawn()
        .map_err(BlobFailure::NotRunnable)?;
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline && !stop.is_stopped() => {
                std::thread::sleep(Duration::from_millis(10));
            }
            outcome => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(match outcome {
                    Err(e) => BlobFailure::NotRunnable(e),
                    _ if stop.is_stopped() => BlobFailure::Stopped,
                    _ => BlobFailure::TimedOut(timeout),
                });
            }
        }
    };
    if status.success() {
        for (path, bytes) in &copies {
            if std::fs::read(path).map_err(failed)? != *bytes {
                let why = "the copy that cosign checked was changed while it ran";
                return Err(BlobFailure::Rejected(why.into()));
            }
        }
        return Ok(());
    }
    let mut text = Vec::new();
    if stderr.rewind().is_ok() {
        let _ = stderr.take(MAX_STDERR).read_to_end(&mut text);
    }
    let text = String::from_utf8_lossy(&text).trim().to_owned();
    Err(BlobFailure::Rejected(if text.is_empty() {
        format!("cosign ended with {status} and no message")
    } else {
        text
    }))
}

/// Whom the operator accepts as the cosign signer of a plugin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CosignPolicy {
    /// The `cosign` program: a name looked up in `PATH`, or an absolute path.
    pub program: PathBuf,
    /// Regular expression the whole certificate identity must match.
    pub identity: String,
    /// Regular expression the whole OIDC issuer must match.
    pub issuer: String,
    /// How long the program may run.
    pub timeout: Duration,
    /// The directory for private copies; `None`: [`copies_dir`].
    pub copies_in: Option<PathBuf>,
    /// Shared by all clones of this policy. A daemon sets it when it stops,
    /// so that it does not wait for the program.
    pub stop: StopFlag,
}

impl CosignPolicy {
    /// Require a signature by `identity`, as attested by `issuer`, checked
    /// with the `cosign` in `PATH`.
    pub fn new(identity: impl Into<String>, issuer: impl Into<String>) -> Self {
        Self {
            program: PathBuf::from(DEFAULT_COSIGN_PROGRAM),
            identity: identity.into(),
            issuer: issuer.into(),
            timeout: COSIGN_TIMEOUT,
            copies_in: None,
            stop: StopFlag::default(),
        }
    }

    /// Whether the settings can be used: both patterns present and valid,
    /// and a program that is a plain name or an absolute path (a relative
    /// path would depend on the working directory).
    ///
    /// [`Self::verify`] makes the same check, so settings nobody checked
    /// refuse every plugin.
    pub fn check(&self) -> Result<(), CosignError> {
        for (key, pattern) in [
            ("cosign_identity", &self.identity),
            ("cosign_issuer", &self.issuer),
        ] {
            if pattern.trim().is_empty() {
                return Err(CosignError::Settings(format!(
                    "require_cosign needs {key}, a regular expression for whose signature to \
                     accept"
                )));
            }
            // It must be an expression on its own: `a)|(b` would otherwise
            // close the group that `anchored` puts around it.
            regex::Regex::new(pattern).map_err(|e| {
                CosignError::Settings(format!("{key} is not a valid regular expression: {e}"))
            })?;
        }
        let plain_name = self.program.file_name() == Some(self.program.as_os_str());
        if !plain_name && !self.program.is_absolute() {
            return Err(CosignError::Settings(format!(
                "cosign_program must be a program name or an absolute path, not {:?}",
                self.program
            )));
        }
        Ok(())
    }

    /// Check the cosign signature of a plugin whose publisher signature file
    /// has the bytes `signature_file`. `bundle` is the content of its
    /// `.sigstore` file, `None` when the package has none.
    ///
    /// Blocks until the program ends, its time is up or [`Self::stop`] is
    /// set.
    pub fn verify(&self, signature_file: &[u8], bundle: Option<&[u8]>) -> Result<(), CosignError> {
        self.check()?;
        let bundle = bundle.ok_or(CosignError::Missing)?;
        let unusable = |reason: String| CosignError::Program {
            program: self.program.clone(),
            reason,
        };
        let copies_in = match &self.copies_in {
            Some(dir) => dir.clone(),
            None => copies_dir().map_err(|e| unusable(format!("private copies: {e}")))?,
        };
        verify_blob(
            &self.program,
            &copies_in,
            signature_file,
            bundle,
            &anchored(&self.identity),
            Issuer::Regexp(&anchored(&self.issuer)),
            self.timeout,
            &self.stop,
        )
        .map_err(|e| match e {
            BlobFailure::NotRunnable(e) if e.kind() == std::io::ErrorKind::NotFound => {
                unusable("it was not found".into())
            }
            BlobFailure::NotRunnable(e) => unusable(e.to_string()),
            BlobFailure::TimedOut(t) => {
                unusable(format!("it did not finish within {} s", t.as_secs_f32()))
            }
            BlobFailure::Stopped => unusable("the check was stopped".into()),
            BlobFailure::Rejected(stderr) => CosignError::Rejected {
                identity: self.identity.clone(),
                issuer: self.issuer.clone(),
                stderr,
            },
        })
    }
}

/// `pattern`, made to match a whole string.
fn anchored(pattern: &str) -> String {
    format!("^(?:{pattern})$")
}

/// The bundle's file for a signature file name or path.
pub fn bundle_path(signature_file: &Path) -> PathBuf {
    let mut s = signature_file.as_os_str().to_owned();
    s.push(OsStr::new(COSIGN_BUNDLE_SUFFIX));
    PathBuf::from(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One directory for the process: never the real home directory.
    fn copies_for_tests() -> PathBuf {
        static DIR: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
        let dir = DIR.get_or_init(|| tempfile::tempdir().unwrap());
        dir.path().join("tmp")
    }

    fn policy(program: &Path) -> CosignPolicy {
        CosignPolicy {
            program: program.to_path_buf(),
            copies_in: Some(copies_for_tests()),
            ..CosignPolicy::new("https://ci.example/alice/.*", "https://issuer.example")
        }
    }

    #[test]
    fn settings_that_name_nobody_refuse_every_plugin() {
        for (identity, issuer) in [("", "x"), ("x", ""), ("  ", "x"), ("x", "(")] {
            let p = CosignPolicy::new(identity, issuer);
            assert!(matches!(p.check(), Err(CosignError::Settings(_))));
            // Not only a separate check: `verify` refuses too.
            assert!(matches!(
                p.verify(b"sig", Some(b"bundle")),
                Err(CosignError::Settings(_))
            ));
        }
        // An alternative that would escape the anchors.
        let e = CosignPolicy::new("alice)|(.*", "x").check().unwrap_err();
        assert!(e.to_string().starts_with("ENTANGLE-E0233"), "{e}");
        // A path that depends on the working directory.
        let e = policy(Path::new("tools/cosign")).check().unwrap_err();
        assert!(e.to_string().contains("absolute path"), "{e}");
        policy(Path::new("cosign")).check().unwrap();
        policy(Path::new("/usr/bin/cosign")).check().unwrap();
    }

    fn b64(bytes: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    const CERT: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

    /// A bundle in cosign's own format with a certificate.
    fn bundle_with(signature: &str) -> Vec<u8> {
        serde_json::json!({
            "base64Signature": signature,
            "cert": b64(CERT),
            "rekorBundle": {"SignedEntryTimestamp": "AAAA", "Payload": {"logIndex": 1}},
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn a_bundle_must_carry_a_certificate_and_nothing_else_that_verifies() {
        with_certificate(&bundle_with("s")).unwrap();
        let chained = b64(&format!("{CERT}{CERT}"));
        with_certificate(format!(r#"{{"base64Signature":"s","cert":"{chained}"}}"#).as_bytes())
            .unwrap();
        let sigstore = |material: &str| {
            format!(
                r#"{{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json",
                    "verificationMaterial":{material},
                    "messageSignature":{{"messageDigest":{{}},"signature":"s"}}}}"#
            )
        };
        for material in [
            r#"{"certificate":{"rawBytes":"MII="},"tlogEntries":[],"timestampVerificationData":{}}"#,
            r#"{"x509CertificateChain":{"certificates":[{"rawBytes":"MII="}]},"tlogEntries":[]}"#,
        ] {
            with_certificate(sigstore(material).as_bytes()).unwrap();
        }

        let key = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n";
        let (cert, key_only) = (b64(CERT), b64(key));
        let mixed = b64(&format!("{key}{CERT}"));
        let after = b64(&format!("{CERT}{key}"));
        for bad in [
            "bundle".to_owned(),
            "[]".to_owned(),
            "{}".to_owned(),
            r#"{"base64Signature":"s"}"#.to_owned(),
            format!(r#"{{"base64Signature":"s","cert":"{key_only}"}}"#),
            format!(r#"{{"base64Signature":"s","cert":"{mixed}"}}"#),
            format!(r#"{{"base64Signature":"s","cert":"{after}"}}"#),
            // The same field in another spelling, and given twice.
            format!(r#"{{"base64Signature":"s","cert":"{cert}","Cert":"{key_only}"}}"#),
            format!(r#"{{"base64Signature":"s","cert":"{cert}","\u0063erT":"{key_only}"}}"#),
            format!(r#"{{"base64Signature":"s","cert":"{cert}","cert":"{key_only}"}}"#),
            // Both formats in one document.
            format!(
                r#"{{"cert":"{key_only}",
                    "verificationMaterial":{{"certificate":{{"rawBytes":"MII="}}}}}}"#
            ),
            sigstore("{}"),
            sigstore(r#"{"certificate":null}"#),
            sigstore(r#"{"certificate":{"rawBytes":""}}"#),
            sigstore(r#"{"x509CertificateChain":{"certificates":[]}}"#),
            sigstore(r#"{"publicKey":{"hint":"x"}}"#),
            sigstore(r#"{"certificate":{"rawBytes":"MII="},"publicKey":{"hint":"x"}}"#),
            sigstore(r#"{"certificate":{"rawBytes":"MII="},"public_key":{"hint":"x"}}"#),
        ] {
            let result = with_certificate(bad.as_bytes());
            assert!(result.is_err(), "{bad}");
        }

        // Given twice with the certificate last: only the certificate is
        // passed on.
        let twice = format!(r#"{{"cert":"{key_only}","cert":"{cert}"}}"#);
        let passed = String::from_utf8(with_certificate(twice.as_bytes()).unwrap()).unwrap();
        assert!(!passed.contains(&key_only), "{passed}");
    }

    #[test]
    fn a_missing_program_or_bundle_is_a_refusal() {
        let d = tempfile::tempdir().unwrap();
        let p = policy(&d.path().join("no-such-program"));
        assert!(matches!(p.verify(b"sig", None), Err(CosignError::Missing)));
        let e = p.verify(b"sig", Some(&bundle_with("s"))).unwrap_err();
        assert!(matches!(e, CosignError::Program { .. }));
        assert!(e.to_string().contains("not found"), "{e}");
    }

    #[test]
    fn a_name_is_looked_up_in_absolute_directories_only() {
        let d = tempfile::tempdir().unwrap();
        let mode = |p: &Path, mode| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let dir = |name: &str| {
            let dir = d.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            // Not subject to the umask of the test run.
            mode(&dir, 0o755);
            dir
        };
        let (empty, bin, open) = (dir("empty"), dir("bin"), dir("open"));
        for dir in [&bin, &open] {
            std::fs::write(dir.join("cosign"), "").unwrap();
            mode(&dir.join("cosign"), 0o755);
        }
        // Not executable, so it is passed over.
        std::fs::write(empty.join("cosign"), "").unwrap();
        mode(&empty.join("cosign"), 0o644);

        let name = Path::new("cosign");
        let find = |dirs: &[&Path]| locate_in(name, &std::env::join_paths(dirs).unwrap());
        let here = Path::new("");
        assert_eq!(find(&[&empty, &bin]).unwrap(), bin.join("cosign"));
        // A relative directory is skipped although the file is there.
        let cwd = std::env::current_dir().unwrap();
        let up: PathBuf = cwd.components().skip(1).map(|_| "..").collect();
        let relative = up.join(bin.strip_prefix("/").unwrap());
        assert!(relative.join("cosign").is_file());
        for dirs in [vec![here, relative.as_path()], vec![empty.as_path()]] {
            let e = find(&dirs).unwrap_err();
            assert_eq!(e.kind(), std::io::ErrorKind::NotFound);
        }

        // Writable by everyone: the directory, the file, or the directory
        // that a link leads to.
        let refused = |dir: &Path, why: &Path| {
            let e = find(&[dir, &bin]).unwrap_err();
            assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(e.to_string().ends_with(why.to_str().unwrap()), "{e}");
        };
        let real_open = std::fs::canonicalize(&open).unwrap();
        let links = dir("links");
        std::os::unix::fs::symlink(open.join("cosign"), links.join("cosign")).unwrap();
        find(&[&links]).unwrap();
        mode(&open, 0o1777);
        refused(&open, &open);
        refused(&links, &real_open);
        mode(&open, 0o755);
        mode(&open.join("cosign"), 0o777);
        refused(&open, &real_open.join("cosign"));
        mode(&open.join("cosign"), 0o755);

        // A link on the way to the program, or a directory on the way to the
        // link, that every user could replace.
        let chain = dir("chain");
        std::os::unix::fs::symlink("../links/cosign", chain.join("cosign")).unwrap();
        let real_links = std::fs::canonicalize(&links).unwrap();
        find(&[&chain]).unwrap();
        mode(&links, 0o777);
        refused(&chain, &real_links);
        mode(&links, 0o755);
        let above = dir("above");
        let inner = above.join("bin");
        std::fs::create_dir(&inner).unwrap();
        mode(&inner, 0o755);
        std::os::unix::fs::symlink(open.join("cosign"), inner.join("cosign")).unwrap();
        let real_above = std::fs::canonicalize(&above).unwrap();
        find(&[&inner]).unwrap();
        mode(&above, 0o777);
        refused(&inner, &real_above);
        // Sticky: nobody else can replace what is ours in it.
        mode(&above, 0o1777);
        find(&[&inner]).unwrap();
        if rustix::process::geteuid().is_root() {
            std::os::unix::fs::chown(&inner, Some(12345), None).unwrap();
            refused(&inner, &real_above.join("bin"));
        }
        // A loop ends with an error instead of running for ever.
        let around = dir("around");
        std::os::unix::fs::symlink("cosign", around.join("cosign")).unwrap();
        assert!(check_way(&around.join("cosign")).is_err());

        // A path is the caller's own choice.
        let path = open.join("cosign");
        assert_eq!(locate_in(&path, OsStr::new("")).unwrap(), path);
    }

    #[cfg(unix)]
    mod with_a_program {
        use super::*;
        use std::sync::OnceLock;

        /// A stand-in cosign. It accepts a bundle whose signature field reads
        /// `<identity> <issuer> <cksum of the blob>` and whose identity and
        /// issuer match the expressions given. `HANG` as the identity makes
        /// it wait.
        ///
        /// Written once per process, before anything is started: a process
        /// forked while the file is still open for writing would make its
        /// execution fail (ETXTBSY).
        fn stand_in() -> &'static Path {
            static BIN: OnceLock<PathBuf> = OnceLock::new();
            BIN.get_or_init(|| {
                let dir = tempfile::tempdir().unwrap().keep();
                let bin = dir.join("cosign");
                std::fs::write(
                    &bin,
                    r#"#!/bin/sh
[ "$1 $2 $4 $6 $#" = "verify-blob --bundle --certificate-identity-regexp --certificate-oidc-issuer-regexp 8" ] || { echo "bad arguments: $*" >&2; exit 64; }
read -r id issuer sum <<FIELDS
$(sed -n 's/.*"base64Signature":"\([^"]*\)".*/\1/p' "$3")
FIELDS
[ "$id" != HANG ] || { echo waiting >&2; exec sleep 30; }
printf '%s\n' "$id" | grep -Eq -- "$(printf %s "$5" | sed 's/(?:/(/')" || { echo "no identity matched" >&2; exit 1; }
printf '%s\n' "$issuer" | grep -Eq -- "$(printf %s "$7" | sed 's/(?:/(/')" || { echo "no issuer matched" >&2; exit 1; }
[ "$sum" = "$(cksum < "$8" | cut -d' ' -f1)" ] || { echo "invalid signature" >&2; exit 1; }
"#,
                )
                .unwrap();
                std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
                bin
            })
        }

        fn bundle(identity: &str, issuer: &str, sum: &str) -> Vec<u8> {
            bundle_with(&format!("{identity} {issuer} {sum}"))
        }

        fn sum_of(bytes: &[u8]) -> String {
            let d = tempfile::tempdir().unwrap();
            let f = d.path().join("f");
            std::fs::write(&f, bytes).unwrap();
            let out = Command::new("cksum")
                .stdin(std::fs::File::open(&f).unwrap())
                .output()
                .unwrap();
            let text = String::from_utf8(out.stdout).unwrap();
            text.split(' ').next().unwrap().to_owned()
        }

        #[test]
        fn only_the_named_identity_and_issuer_over_the_same_bytes_are_accepted() {
            let p = policy(stand_in());
            let (id, iss) = ("https://ci.example/alice/tool", "https://issuer.example");
            let good = sum_of(b"sig");
            p.verify(b"sig", Some(&bundle(id, iss, &good))).unwrap();
            let refused = |blob: &[u8], b: Vec<u8>, why: &str| {
                let e = p.verify(blob, Some(&b)).unwrap_err().to_string();
                assert!(e.starts_with("ENTANGLE-E0232") && e.contains(why), "{e}");
            };
            refused(b"sig", bundle(id, iss, "0"), "invalid signature");
            refused(b"other", bundle(id, iss, &good), "invalid signature");
            refused(
                b"sig",
                bundle("https://ci.example/mallory/x", iss, &good),
                "no identity",
            );
            // The pattern occurs in these, but is not the whole of them.
            refused(
                b"sig",
                bundle(&format!("https://evil.example/{id}"), iss, &good),
                "no identity",
            );
            refused(
                b"sig",
                bundle(id, "https://issuer.example.evil", &good),
                "no issuer",
            );
        }

        #[test]
        fn a_program_that_does_not_finish_is_stopped_and_refused() {
            let mut p = policy(stand_in());
            p.timeout = Duration::from_millis(300);
            let start = Instant::now();
            let e = p
                .verify(b"sig", Some(&bundle("HANG", "x", "y")))
                .unwrap_err();
            assert!(e.to_string().contains("did not finish"), "{e}");
            assert!(start.elapsed() < Duration::from_secs(20));
        }

        /// A cosign that accepts everything after running `script`.
        fn accepting(dir: &Path, script: &str) -> PathBuf {
            let bin = dir.join("cosign");
            // Written by another process, so that no file open for writing is
            // passed on to a program started meanwhile (ETXTBSY).
            let made = Command::new("sh")
                .args([
                    "-c",
                    "printf '%s' \"$1\" > \"$2\" && chmod 755 \"$2\"",
                    "sh",
                ])
                .arg(format!("#!/bin/sh\n{script}\n"))
                .arg(&bin)
                .status();
            assert!(made.unwrap().success());
            bin
        }

        #[test]
        fn the_copies_are_private_and_removed_on_every_path() {
            let d = tempfile::tempdir().unwrap();
            let copies = d.path().join("state/tmp");
            let seen = d.path().join("seen");
            let mut p = policy(&accepting(
                d.path(),
                &format!(
                    "stat -c %a \"$(dirname \"$8\")\" > '{0}'; echo \"$8\" >> '{0}'",
                    seen.display()
                ),
            ));
            p.copies_in = Some(copies.clone());
            let old = copies.join("cosign-left-by-a-killed-process");
            std::fs::create_dir_all(&old).unwrap();
            let long_ago = std::time::SystemTime::now() - 2 * COPIES_STALE;
            std::fs::File::open(&old)
                .unwrap()
                .set_modified(long_ago)
                .unwrap();
            p.verify(b"sig", Some(&bundle_with("s"))).unwrap();
            let seen = std::fs::read_to_string(&seen).unwrap();
            let (mode, blob) = seen.trim().split_once('\n').unwrap();
            assert_eq!(mode, "700");
            assert!(Path::new(blob).starts_with(&copies), "{blob}");

            let mode_of = |p: &Path| std::fs::metadata(p).unwrap().mode() & 0o777;
            let empty = || std::fs::read_dir(&copies).unwrap().next().is_none();
            assert!(empty(), "{old:?} or the copies of the check are left");
            p.program = accepting(d.path(), "exit 1");
            assert!(p.verify(b"sig", Some(&bundle_with("s"))).is_err());
            p.program = d.path().join("no-such-program");
            assert!(p.verify(b"sig", Some(&bundle_with("s"))).is_err());
            assert!(empty());

            // Nothing is created in the state directory of another user.
            let other = d.path().join("other");
            std::fs::create_dir(&other).unwrap();
            // Only root can give it away. Another user takes one of root.
            let other = match std::os::unix::fs::chown(&other, Some(65534), None) {
                Ok(()) => other,
                Err(_) => PathBuf::from("/usr"),
            };
            p.copies_in = Some(other.join("entangle-tmp"));
            let e = p.verify(b"sig", Some(&bundle_with("s"))).unwrap_err();
            assert!(
                e.to_string().contains("run the command as its owner"),
                "{e}"
            );
            assert!(!other.join("entangle-tmp").exists());

            // Created with the parents, for the owner only.
            let fresh = d.path().join("fresh/tmp");
            p.copies_in = Some(fresh.clone());
            assert!(p.verify(b"sig", Some(&bundle_with("s"))).is_err());
            assert_eq!(
                (mode_of(&fresh), mode_of(fresh.parent().unwrap())),
                (0o700, 0o700)
            );
        }

        #[test]
        fn a_copy_that_changes_while_cosign_runs_is_a_refusal() {
            for argument in ["$3", "$8"] {
                let d = tempfile::tempdir().unwrap();
                let p = policy(&accepting(d.path(), &format!("echo x >> \"{argument}\"")));
                let e = p.verify(b"sig", Some(&bundle_with("s"))).unwrap_err();
                assert!(matches!(e, CosignError::Rejected { .. }), "{e}");
                assert!(e.to_string().contains("was changed"), "{e}");
            }
        }

        #[test]
        fn a_bundle_without_a_certificate_is_refused_though_the_program_accepts_it() {
            // `true` stands for a program that accepts everything.
            let p = policy(Path::new("true"));
            p.verify(b"sig", Some(&bundle_with("s"))).unwrap();
            let key = b64("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n");
            let bare = format!(r#"{{"base64Signature":"s","cert":"{key}"}}"#);
            let e = p.verify(b"sig", Some(bare.as_bytes())).unwrap_err();
            assert!(matches!(e, CosignError::Rejected { .. }), "{e}");
            assert!(e.to_string().contains("no certificate"), "{e}");
        }

        #[test]
        fn setting_the_stop_flag_ends_running_and_later_checks() {
            let p = policy(stand_in());
            let start = Instant::now();
            let clone = p.clone();
            let check = std::thread::spawn(move || {
                clone
                    .verify(b"sig", Some(&bundle("HANG", "x", "y")))
                    .unwrap_err()
            });
            std::thread::sleep(Duration::from_millis(50));
            p.stop.stop();
            let e = check.join().unwrap();
            assert!(e.to_string().contains("was stopped"), "{e}");
            let e = p.verify(b"sig", Some(&bundle("HANG", "x", "y")));
            assert!(e.unwrap_err().to_string().contains("was stopped"));
            assert!(start.elapsed() < Duration::from_secs(20));
        }
    }
}
