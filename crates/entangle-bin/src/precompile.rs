//! Compiling installed packages while the daemon is idle (spec §9.5).
//!
//! The packages are the directories under `~/.entangle/plugins`, where
//! `entangle plugins install` writes them by default; one written elsewhere
//! (`--out`) is compiled when it is loaded, as before. See
//! [`Kernel::plan_precompile`] for the checks a package passes first.
//!
//! Each call of [`Precompiler::step`] gives at most one package to the
//! compiler, and none while a plugin call or stream is running. A package is
//! looked at once per daemon run, and again when its files, the keyring or the
//! set of revoked publishers change, so that an entry the cache's size limit
//! evicts is not compiled again every time. One held back by the policy is asked about at every step.
//!
//! A compilation cannot be interrupted. It runs on a thread that nothing waits
//! for at shutdown, and a marker in the cache directory records it, so that a
//! package whose compilation ends the process is not tried again after the
//! restart.
//!
//! When the cosign program that `[trust] require_cosign` asks for cannot be
//! used, nothing is known about the package: the step ends, and all packages
//! wait for [`COSIGN_PAUSE`].

use crate::state::DaemonState;
use entangle_fsutil::FileStamp;
use entangle_runtime::{Kernel, PrecompilePlan, Precompiled, RuntimeError};
use entangle_signing::{Keyring, KeyringError, RevocationSet};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::time::Instant;

/// How long nothing is precompiled after the cosign program could not be used.
pub const COSIGN_PAUSE: Duration = Duration::from_secs(600);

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
    refresh_policy: Box<dyn Fn() + Send + Sync>,
    paused_until: Option<Instant>,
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
            refresh_policy: Box::new(|| {}),
            paused_until: None,
        }
    }

    /// [`Precompiler::new`] for the kernel of a running daemon, which re-reads
    /// `[plugins] disabled` from its config.toml at each step.
    pub fn for_daemon(
        state: Arc<DaemonState>,
        packages: PathBuf,
        keyring: PathBuf,
        revocations: PathBuf,
    ) -> Self {
        Self::new(Arc::clone(&state.kernel), packages, keyring, revocations)
            .with_policy_refresh(move || state.refresh_disabled_plugins())
    }

    /// Call `refresh` at the start of each step, so that the kernel knows the
    /// `[plugins] disabled` list as it is on disk.
    #[must_use]
    pub fn with_policy_refresh(mut self, refresh: impl Fn() + Send + Sync + 'static) -> Self {
        self.refresh_policy = Box::new(refresh);
        self
    }

    /// Compile the next package that needs it, if the daemon is idle.
    /// Returns the directory given to the compiler, whatever the result.
    pub async fn step(&mut self) -> Option<PathBuf> {
        if self.paused_until.is_some_and(|t| Instant::now() < t) || !self.kernel.is_idle() {
            return None;
        }
        (self.refresh_policy)();
        // Taken before the two files are read, and the same for every package
        // of this step: a file replaced meanwhile must not be recorded as the
        // one that a package was checked against.
        let trust = [&self.keyring, &self.revocations].map(|p| FileStamp::of(p).ok().flatten());
        let trust_settled = trust.iter().flatten().all(FileStamp::is_settled);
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
            let stamps = stamps(&dir, trust);
            if self.seen.get(&dir) == Some(&stamps) {
                continue;
            }
            // A file changed within the clock's resolution can keep its
            // stamp: look again at the next step.
            let settled = trust_settled && stamps.iter().flatten().all(FileStamp::is_settled);
            let (kernel, package, keyring) =
                (Arc::clone(&self.kernel), dir.clone(), Arc::clone(&keyring));
            let plan = checked(move || kernel.plan_precompile(&package, &keyring)).await;
            let mut compiled = None;
            let outcome = match plan {
                Ok(PrecompilePlan::Done(outcome)) => Ok(outcome),
                Ok(PrecompilePlan::Compile(job)) => {
                    // A call may have started since the check above.
                    if !self.kernel.is_idle() {
                        return None;
                    }
                    tracing::info!(dir = %dir.display(), "maintenance: precompiling a plugin");
                    compiled = Some(dir.clone());
                    match job.begin() {
                        // Removed when this future ends or is dropped, i.e.
                        // unless the process ends first.
                        Ok(_attempt) => {
                            detached(move || {
                                entangle_core::fault::inject("precompile");
                                if entangle_core::fault::injected("precompile-stall") {
                                    std::thread::sleep(std::time::Duration::from_secs(600));
                                }
                                job.run()
                            })
                            .await
                        }
                        Err(e) => Err(format!("cannot mark the attempt: {e}").into()),
                    }
                }
                Err(e) => Err(e),
            };
            let no_cosign = matches!(&outcome, Err(failure) if failure.no_cosign);
            if settled && !no_cosign && !matches!(outcome, Ok(Precompiled::NotNow(_))) {
                self.seen.insert(dir.clone(), stamps);
            }
            match outcome {
                Ok(Precompiled::Compiled) => {
                    tracing::info!(dir = %dir.display(), "maintenance: precompiled a plugin");
                }
                Ok(Precompiled::Cached) => {}
                Ok(Precompiled::Skipped(why) | Precompiled::NotNow(why)) => {
                    tracing::debug!(dir = %dir.display(), why, "maintenance: not precompiled");
                }
                Ok(Precompiled::Unfinished) => tracing::warn!(
                    code = "ENTANGLE-E0928",
                    dir = %dir.display(),
                    "ENTANGLE-E0928: the daemon ended while it precompiled this package before; \
                     it is not precompiled again until its component changes or is loaded"
                ),
                Err(failure) => tracing::warn!(
                    code = "ENTANGLE-E0926",
                    dir = %dir.display(),
                    error = %failure.error,
                    "ENTANGLE-E0926: an installed package was not precompiled"
                ),
            }
            if no_cosign {
                self.paused_until = Some(Instant::now() + COSIGN_PAUSE);
                return None;
            }
            if compiled.is_some() {
                return compiled;
            }
        }
        None
    }
}

/// Why a package was not compiled.
struct Failure {
    error: String,
    /// The cosign program could not be used, so nothing is known about the
    /// package.
    no_cosign: bool,
}

impl From<String> for Failure {
    fn from(error: String) -> Self {
        Self {
            error,
            no_cosign: false,
        }
    }
}

impl From<RuntimeError> for Failure {
    fn from(e: RuntimeError) -> Self {
        Self {
            error: e.to_string(),
            no_cosign: matches!(
                e,
                RuntimeError::Cosign(entangle_signing::CosignError::Program { .. })
            ),
        }
    }
}

/// Run the checks of a package. The end of the process waits for them, so that
/// a cosign program that is asked is ended with the daemon and not left behind.
async fn checked<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, RuntimeError> + Send + 'static,
) -> Result<T, Failure> {
    let runtime = Handle::current();
    tokio::task::spawn_blocking(move || contained(&runtime, work))
        .await
        .map_err(|e| e.to_string())?
}

/// Run `work` on a thread of its own that nothing waits for at the end of the
/// process (which does wait for `spawn_blocking`).
async fn detached<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, RuntimeError> + Send + 'static,
) -> Result<T, Failure> {
    let (done, result) = tokio::sync::oneshot::channel();
    let runtime = Handle::current();
    std::thread::Builder::new()
        .name("entangle-precompile".into())
        .spawn(move || {
            // Nobody listens any more when the daemon is stopping.
            let _ = done.send(contained(&runtime, work));
        })
        .map_err(|e| e.to_string())?;
    result.await.map_err(|e| e.to_string())?
}

/// A panic in `work` becomes an error instead of ending the daemon.
fn contained<T>(
    runtime: &Handle,
    work: impl FnOnce() -> Result<T, RuntimeError>,
) -> Result<T, Failure> {
    match runtime.block_on(entangle_core::fault::contain(async { work() })) {
        Ok(result) => result.map_err(Failure::from),
        Err(panic) => Err(format!("the compiler panicked: {}", panic.message).into()),
    }
}

/// `trust`: the stamps of the keyring and of the set of revoked publishers.
fn stamps(dir: &Path, [keyring, revocations]: [Option<FileStamp>; 2]) -> Stamps {
    let of = |path: PathBuf| FileStamp::of(&path).ok().flatten();
    let signature = dir.join(format!("{}.sig", entangle_runtime::loader::WASM_ARTIFACT));
    [
        of(dir.join("entangle.toml")),
        of(dir.join(entangle_runtime::loader::WASM_ARTIFACT)),
        of(entangle_signing::cosign::bundle_path(&signature)),
        of(signature),
        of(dir.join(entangle_runtime::loader::NATIVE_ARTIFACT)),
        keyring,
        revocations,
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
