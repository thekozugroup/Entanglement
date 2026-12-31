//! Compiling installed packages while the daemon is idle (spec §9.5).
//!
//! The packages are the directories under `~/.entangle/plugins`, where
//! `entangle plugins install` writes them by default; one written elsewhere
//! (`--out`) is compiled when it is loaded, as before. See
//! [`Kernel::precompile`] for the checks a package passes first.
//!
//! Each call of [`Precompiler::step`] compiles at most one package, and none
//! while a plugin call or stream is running. A package is looked at once per
//! daemon run, and again when its files or the keyring change, so that an
//! entry the cache's size limit evicts is not compiled again every time.
//!
//! When the cosign program that `[trust] require_cosign` asks for cannot be
//! used, nothing is known about the package: the step ends, and all packages
//! wait for [`COSIGN_PAUSE`].

use entangle_fsutil::FileStamp;
use entangle_runtime::{Kernel, Precompiled, RuntimeError};
use entangle_signing::Keyring;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

/// How long nothing is precompiled after the cosign program could not be used.
pub const COSIGN_PAUSE: Duration = Duration::from_secs(600);

/// The files whose change makes a package worth another look.
type Stamps = [Option<FileStamp>; 6];

/// Compiles installed packages into the kernel's AOT cache, one per step.
pub struct Precompiler {
    kernel: Arc<Kernel>,
    packages: PathBuf,
    keyring: PathBuf,
    seen: HashMap<PathBuf, Stamps>,
    keyring_unreadable: bool,
    paused_until: Option<Instant>,
}

impl Precompiler {
    /// For the packages under `packages`, verified against the keyring file
    /// at `keyring`.
    pub fn new(kernel: Arc<Kernel>, packages: PathBuf, keyring: PathBuf) -> Self {
        Self {
            kernel,
            packages,
            keyring,
            seen: HashMap::new(),
            keyring_unreadable: false,
            paused_until: None,
        }
    }

    /// Compile the next package that needs it, if the daemon is idle.
    /// Returns the directory compiled.
    pub async fn step(&mut self) -> Option<PathBuf> {
        if self.paused_until.is_some_and(|t| Instant::now() < t) {
            return None;
        }
        // Taken before the keyring is read, and the same for every package of
        // this step: a keyring replaced meanwhile must not be recorded as the
        // one that a package was checked against.
        let keyring_stamp = FileStamp::of(&self.keyring).ok().flatten();
        let keyring_settled = keyring_stamp.is_none_or(|stamp| stamp.is_settled());
        // Read at each step, so a publisher removed since the daemon started
        // is not compiled for. A keyring that cannot be read trusts nobody.
        let keyring = match Keyring::load(&self.keyring) {
            Ok(keyring) => {
                self.keyring_unreadable = false;
                Arc::new(keyring)
            }
            Err(e) => {
                if !std::mem::replace(&mut self.keyring_unreadable, true) {
                    tracing::warn!(
                        code = "ENTANGLE-E0927",
                        keyring = %self.keyring.display(),
                        error = %e,
                        "ENTANGLE-E0927: the keyring cannot be read; nothing is precompiled"
                    );
                }
                return None;
            }
        };
        for dir in package_dirs(&self.packages) {
            if !self.kernel.is_idle() {
                return None;
            }
            let stamps = stamps(&dir, keyring_stamp);
            if self.seen.get(&dir) == Some(&stamps) {
                continue;
            }
            // A file changed within the clock's resolution can keep its
            // stamp: look again at the next step.
            if keyring_settled && stamps.iter().flatten().all(FileStamp::is_settled) {
                self.seen.insert(dir.clone(), stamps);
            }
            match self.compile(dir.clone(), Arc::clone(&keyring)).await {
                Ok(Precompiled::Compiled) => {
                    tracing::info!(dir = %dir.display(), "maintenance: precompiled a plugin");
                    return Some(dir);
                }
                Ok(Precompiled::Cached) => {}
                Ok(Precompiled::Skipped(why)) => {
                    tracing::debug!(dir = %dir.display(), why, "maintenance: not precompiled");
                }
                Err((error, no_cosign)) => {
                    tracing::warn!(
                        code = "ENTANGLE-E0926",
                        dir = %dir.display(),
                        error = %error,
                        "ENTANGLE-E0926: an installed package was not precompiled"
                    );
                    if no_cosign {
                        self.seen.remove(&dir);
                        self.paused_until = Some(Instant::now() + COSIGN_PAUSE);
                        return None;
                    }
                }
            }
        }
        None
    }

    /// Off the async worker threads, and contained: a compiler panic on one
    /// package must not take the daemon down (and again after every restart).
    /// The error says whether the cosign program could not be used.
    async fn compile(
        &self,
        dir: PathBuf,
        keyring: Arc<Keyring>,
    ) -> Result<Precompiled, (String, bool)> {
        let kernel = Arc::clone(&self.kernel);
        let runtime = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            runtime.block_on(entangle_core::fault::contain(async {
                kernel.precompile(&dir, &keyring).map_err(|e| {
                    let no_cosign = matches!(
                        &e,
                        RuntimeError::Cosign(entangle_signing::CosignError::Program { .. })
                    );
                    (e.to_string(), no_cosign)
                })
            }))
        })
        .await
        .map_err(|e| (e.to_string(), false))?
        .map_err(|panic| (format!("the compiler panicked: {}", panic.message), false))?
    }
}

fn stamps(dir: &Path, keyring: Option<FileStamp>) -> Stamps {
    let of = |path: PathBuf| FileStamp::of(&path).ok().flatten();
    let signature = dir.join(format!("{}.sig", entangle_runtime::loader::WASM_ARTIFACT));
    [
        of(dir.join("entangle.toml")),
        of(dir.join(entangle_runtime::loader::WASM_ARTIFACT)),
        of(entangle_signing::cosign::bundle_path(&signature)),
        of(signature),
        of(dir.join(entangle_runtime::loader::NATIVE_ARTIFACT)),
        keyring,
    ]
}

/// The package directories under `root`, in name order. Hidden entries are
/// installs still being written.
fn package_dirs(root: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .map(|e| e.path())
        .filter(|p| p.join("entangle.toml").is_file())
        .collect();
    dirs.sort();
    dirs
}
