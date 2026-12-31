//! Compiling installed packages while the daemon is idle (spec §9.5).
//!
//! The packages are the directories under `~/.entangle/plugins`, where
//! `entangle plugins install` writes them by default; one written elsewhere
//! (`--out`) is compiled when it is loaded, as before. See
//! [`Kernel::precompile`] for the checks a package passes first.
//!
//! Each call of [`Precompiler::step`] compiles at most one package, and none
//! while a plugin call or stream is running. A package is looked at once per
//! daemon run, and again when its files, the keyring or the set of revoked
//! publishers change, so that an
//! entry the cache's size limit evicts is not compiled again every time.

use entangle_fsutil::FileStamp;
use entangle_runtime::{Kernel, Precompiled};
use entangle_signing::{Keyring, KeyringError, RevocationSet};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The files whose change makes a package worth another look.
type Stamps = [Option<FileStamp>; 7];

/// Compiles installed packages into the kernel's AOT cache, one per step.
pub struct Precompiler {
    kernel: Arc<Kernel>,
    packages: PathBuf,
    keyring: PathBuf,
    revocations: PathBuf,
    seen: HashMap<PathBuf, Stamps>,
    keyring_unreadable: bool,
}

impl Precompiler {
    /// For the packages under `packages`, verified against the keyring file
    /// at `keyring` without the keys that the set at `revocations` revokes.
    pub fn new(
        kernel: Arc<Kernel>,
        packages: PathBuf,
        keyring: PathBuf,
        revocations: PathBuf,
    ) -> Self {
        Self {
            kernel,
            packages,
            keyring,
            revocations,
            seen: HashMap::new(),
            keyring_unreadable: false,
        }
    }

    /// Compile the next package that needs it, if the daemon is idle.
    /// Returns the directory compiled.
    pub async fn step(&mut self) -> Option<PathBuf> {
        // Read at each step, so a publisher removed since the daemon started
        // is not compiled for. A keyring that cannot be read trusts nobody.
        let keyring = RevocationSet::load(&self.revocations)
            .map_err(KeyringError::from)
            .and_then(|revoked| Keyring::load(&self.keyring, &revoked));
        let keyring = match keyring {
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
            let stamps = self.stamps(&dir);
            if self.seen.get(&dir) == Some(&stamps) {
                continue;
            }
            // A file changed within the clock's resolution can keep its
            // stamp: look again at the next step.
            if stamps.iter().flatten().all(FileStamp::is_settled) {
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
                Err(error) => tracing::warn!(
                    code = "ENTANGLE-E0926",
                    dir = %dir.display(),
                    error = %error,
                    "ENTANGLE-E0926: an installed package was not precompiled"
                ),
            }
        }
        None
    }

    fn stamps(&self, dir: &Path) -> Stamps {
        let of = |path: PathBuf| FileStamp::of(&path).ok().flatten();
        let signature = dir.join(format!("{}.sig", entangle_runtime::loader::WASM_ARTIFACT));
        [
            of(dir.join("entangle.toml")),
            of(dir.join(entangle_runtime::loader::WASM_ARTIFACT)),
            of(entangle_signing::cosign::bundle_path(&signature)),
            of(signature),
            of(dir.join(entangle_runtime::loader::NATIVE_ARTIFACT)),
            of(self.keyring.clone()),
            of(self.revocations.clone()),
        ]
    }

    /// Off the async worker threads, and contained: a compiler panic on one
    /// package must not take the daemon down (and again after every restart).
    async fn compile(&self, dir: PathBuf, keyring: Arc<Keyring>) -> Result<Precompiled, String> {
        let kernel = Arc::clone(&self.kernel);
        let runtime = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            runtime.block_on(entangle_core::fault::contain(async {
                kernel.precompile(&dir, &keyring).map_err(|e| e.to_string())
            }))
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|panic| format!("the compiler panicked: {}", panic.message))?
    }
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
