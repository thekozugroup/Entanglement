//! Built-in maintenance loop: log rotation, AOT cache GC, precompilation of
//! installed packages, stale-worker eviction, key-rotation reminders and
//! identity-backup nags.
//!
//! Spec §9.5 — maintenance plugin (Phase-1 built-in tier-2 task scheduler).
//!
//! All tasks are small async fns driven from a single [`MaintenanceLoop`] that
//! runs on a tokio interval and is spawned by the daemon's main loop.

use crate::log_rotation;
use crate::precompile::Precompiler;
use entangle_scheduler::WorkerPool;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};
use tokio::time::{interval, interval_at, Instant, MissedTickBehavior};
use tracing::{error, info, warn};

// ── Configuration ─────────────────────────────────────────────────────────────

/// Configuration for the built-in maintenance loop.
#[derive(Clone, Debug)]
pub struct MaintenanceConfig {
    /// Rotate the daemon's log file once it reaches this size in bytes
    /// (default 100 MiB).
    pub log_rotate_threshold_bytes: u64,
    /// Files the daemon's output may be redirected to; see
    /// [`log_rotation`].
    pub log_files: Vec<PathBuf>,
    /// Path to `~/.entangle/identity.key`.
    pub identity_path: PathBuf,
    /// Emit a key-rotation warning once the identity key is this many days old (default 365).
    pub key_rotation_warn_days: u64,
    /// Emit a backup nag if the sentinel file is absent for this many days (default 7).
    /// In Phase-1 this is not a per-sentinel age check — we nag unconditionally if the
    /// `.identity_backed_up` sentinel is absent.
    pub backup_nag_days: u64,
    /// How often the size of the log file is checked, in seconds (default 60).
    pub log_check_interval_secs: u64,
    /// How often the loop ticks in seconds (default 3600 = 1 h).
    pub tick_interval_secs: u64,
    /// Evict workers whose last advert is older than this many seconds
    /// (default 60, matching the dispatcher's placement TTL).
    pub worker_ttl_secs: u64,
    /// How often stale-worker eviction runs, in seconds (default 60).
    pub worker_evict_interval_secs: u64,
    /// How often the next installed package is precompiled, in seconds
    /// (default 60); the first after one such interval.
    pub precompile_interval_secs: u64,
}

impl Default for MaintenanceConfig {
    fn default() -> Self {
        // The daemon does not start without a home directory.
        let home = entangle_fsutil::home_dir().unwrap_or_default();
        Self {
            log_rotate_threshold_bytes: 100 * 1024 * 1024,
            log_files: log_rotation::candidates(
                Some(home.clone().into_os_string()).filter(|h| !h.is_empty()),
                std::env::var_os(log_rotation::LOG_FILE_ENV),
            ),
            identity_path: home.join(".entangle").join("identity.key"),
            key_rotation_warn_days: 365,
            backup_nag_days: 7,
            log_check_interval_secs: 60,
            tick_interval_secs: 3600,
            worker_ttl_secs: 60,
            worker_evict_interval_secs: 60,
            precompile_interval_secs: 60,
        }
    }
}

// ── MaintenanceLoop ───────────────────────────────────────────────────────────

/// Tier-2 task scheduler that runs inside the daemon process.
pub struct MaintenanceLoop {
    config: MaintenanceConfig,
    /// Scheduler worker pool to prune; `None` when no pool is attached
    /// (e.g. unit tests exercising only the filesystem tasks).
    worker_pool: Option<WorkerPool>,
    /// The kernel's AOT compilation cache, garbage-collected at startup and
    /// on every tick (spec §9.5 "AOT cache GC").
    aot_cache: Option<std::sync::Arc<entangle_runtime::AotCache>>,
    /// Compiles installed packages while idle; `None` when turned off.
    precompiler: Option<Precompiler>,
}

impl MaintenanceLoop {
    /// Create a new loop with the given configuration.
    pub fn new(config: MaintenanceConfig) -> Self {
        Self {
            config,
            worker_pool: None,
            aot_cache: None,
            precompiler: None,
        }
    }

    /// Garbage-collect `cache` at startup and on every tick: entries unused
    /// for its `max_unused`, then the least recently used above its
    /// `max_bytes` (see `entangle_aot::AotCache::gc`).
    #[must_use]
    pub fn with_aot_cache(
        mut self,
        cache: Option<std::sync::Arc<entangle_runtime::AotCache>>,
    ) -> Self {
        self.aot_cache = cache;
        self
    }

    /// Precompile installed packages, one per `precompile_interval_secs`
    /// (see [`crate::precompile`]).
    #[must_use]
    pub fn with_precompiler(mut self, precompiler: Option<Precompiler>) -> Self {
        self.precompiler = precompiler;
        self
    }

    /// One AOT cache GC pass, off the async worker threads. `None` without
    /// a cache.
    pub async fn gc_aot_cache(&self) -> Option<entangle_runtime::AotGcReport> {
        let cache = self.aot_cache.clone()?;
        match tokio::task::spawn_blocking(move || cache.gc()).await {
            Ok(report) => Some(report),
            Err(e) => {
                error!(error = %e, "maintenance: AOT cache GC task failed");
                None
            }
        }
    }

    /// Attach the scheduler's [`WorkerPool`] so [`MaintenanceLoop::run`]
    /// evicts stale workers via [`WorkerPool::remove_stale`] every
    /// `worker_evict_interval_secs`.
    #[must_use]
    pub fn with_worker_pool(mut self, pool: WorkerPool) -> Self {
        self.worker_pool = Some(pool);
        self
    }

    /// Run the maintenance loop until the shutdown watch fires `true`.
    ///
    /// Designed to be called from [`tokio::spawn`] in the daemon's main loop:
    /// ```ignore
    /// let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    /// tokio::spawn(MaintenanceLoop::new(Default::default()).run(shutdown_rx));
    /// // …on signal: shutdown_tx.send(true).ok();
    /// ```
    pub async fn run(mut self, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        let mut tick = interval(Duration::from_secs(self.config.tick_interval_secs.max(1)));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

        // Stale-worker eviction runs on its own, much shorter cadence (~60 s)
        // so the pool tracks mDNS liveness far more tightly than the hourly
        // filesystem tasks.
        let mut evict_tick = interval(Duration::from_secs(
            self.config.worker_evict_interval_secs.max(1),
        ));
        evict_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

        // Reading a file's size costs nothing, and an hour of heavy logging can
        // fill a disk.
        let mut log_tick = interval(Duration::from_secs(
            self.config.log_check_interval_secs.max(1),
        ));
        log_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut log_error = String::new();

        // Not at once: a daemon that just started is loading its plugins.
        let precompile_every = Duration::from_secs(self.config.precompile_interval_secs.max(1));
        let mut precompile_tick = interval_at(Instant::now() + precompile_every, precompile_every);
        precompile_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // Runs beside the other tasks: compiling one package can take minutes,
        // and so can the cosign program.
        // Dropped with this function, which ends the attempt.
        let precompiler = self.precompiler.take();
        let precompile = async move {
            let Some(mut precompiler) = precompiler else {
                return std::future::pending().await;
            };
            loop {
                precompile_tick.tick().await;
                precompiler.step().await;
            }
        };
        tokio::pin!(precompile);

        // Debug-build fault points (spec §2.1): a panic in, or an early
        // return of, this supervised core task.
        entangle_core::fault::inject("maintenance");
        if entangle_core::fault::injected("maintenance-return") {
            return;
        }

        // Before the first tick, so entries over the limits are purged on
        // restart.
        self.gc_aot_cache().await;

        loop {
            tokio::select! {
                _ = log_tick.tick() => {
                    let error = self.rotate_logs().await.err().map(|e| e.to_string());
                    let error = error.unwrap_or_default();
                    // Once per cause, not once per minute.
                    if !error.is_empty() && error != log_error {
                        error!(%error, "maintenance: log rotation failed");
                    }
                    log_error = error;
                }
                _ = tick.tick() => {
                    if let Err(e) = self.warn_key_rotation().await {
                        error!(error = %e, "maintenance: key-rotation check failed");
                    }
                    if let Err(e) = self.warn_backup().await {
                        error!(error = %e, "maintenance: backup nag failed");
                    }
                    self.gc_aot_cache().await;
                }
                _ = evict_tick.tick() => {
                    self.evict_stale_workers();
                }
                () = &mut precompile => {}
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
        }

        info!("maintenance loop shut down cleanly");
    }

    // ── Individual tasks ──────────────────────────────────────────────────────

    /// Drop workers whose last advert is older than `worker_ttl_secs` from
    /// the attached pool. Returns how many were evicted (0 without a pool).
    pub fn evict_stale_workers(&self) -> usize {
        let Some(pool) = &self.worker_pool else {
            return 0;
        };
        let removed = pool.remove_stale(Duration::from_secs(self.config.worker_ttl_secs));
        if removed > 0 {
            info!(removed, "maintenance: evicted stale workers from pool");
        }
        removed
    }

    /// Rotate the file the daemon's output goes to, if it is one of
    /// `log_files` and has reached the threshold (see [`log_rotation`]).
    pub async fn rotate_logs(&self) -> std::io::Result<()> {
        let files = self.config.log_files.clone();
        let threshold = self.config.log_rotate_threshold_bytes;
        tokio::task::spawn_blocking(move || {
            for file in &files {
                if let Some(archive) =
                    log_rotation::rotate_own_output(file, threshold, log_rotation::KEEP_ARCHIVES)?
                {
                    info!(archive = %archive.display(), "maintenance: rotated the log file");
                }
            }
            Ok(())
        })
        .await
        .map_err(std::io::Error::other)?
    }

    /// Emit a warning when the identity key file is older than
    /// `key_rotation_warn_days` (see [`key_age`]).
    pub async fn warn_key_rotation(&self) -> std::io::Result<()> {
        if !self.config.identity_path.exists() {
            return Ok(());
        }
        let metadata = std::fs::metadata(&self.config.identity_path)?;
        if let Some(age) = key_age(&metadata, SystemTime::now()) {
            let days = age.as_secs() / 86400;
            if days >= self.config.key_rotation_warn_days {
                warn!(
                    days,
                    "maintenance: identity key is {days} days old; consider rotating"
                );
            }
        }
        Ok(())
    }

    /// Emit a warning when the `.identity_backed_up` sentinel file is absent.
    pub async fn warn_backup(&self) -> std::io::Result<()> {
        let sentinel = self
            .config
            .identity_path
            .parent()
            .map(|p| p.join(".identity_backed_up"))
            .unwrap_or_default();

        if sentinel.exists() {
            return Ok(());
        }

        warn!(
            identity = %self.config.identity_path.display(),
            "maintenance: identity has no backup sentinel — after backing up, \
             run: touch ~/.entangle/.identity_backed_up"
        );
        Ok(())
    }
}

// ── Key age ───────────────────────────────────────────────────────────────────

/// Age of the identity key file at `now`, from the older of its creation
/// and modification times. `entangle restore` writes a new file (a new
/// creation time) but gives it the archived key's original time as its
/// modification time, so a restored old key still counts as old; a rotated
/// key is a new file, new on both counts.
pub fn key_age(metadata: &std::fs::Metadata, now: SystemTime) -> Option<Duration> {
    let oldest = [metadata.created().ok(), metadata.modified().ok()]
        .into_iter()
        .flatten()
        .min()?;
    Some(now.duration_since(oldest).unwrap_or(Duration::ZERO))
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn cfg_for(tmp: &TempDir) -> MaintenanceConfig {
        MaintenanceConfig {
            log_rotate_threshold_bytes: 512 * 1024, // 512 KiB for tests
            log_files: vec![tmp.path().join("entangled.log")],
            identity_path: tmp.path().join("identity.key"),
            key_rotation_warn_days: 365,
            backup_nag_days: 7,
            log_check_interval_secs: 60,
            tick_interval_secs: 3600,
            worker_ttl_secs: 60,
            worker_evict_interval_secs: 60,
            precompile_interval_secs: 60,
        }
    }

    // -- rotate_logs -----------------------------------------------------------

    /// The test process does not write to the configured file, so the loop
    /// must leave it, however large (`log_rotation` covers the rest).
    #[tokio::test]
    async fn rotate_logs_leaves_a_file_that_is_not_the_daemons_output() {
        let tmp = TempDir::new().unwrap();
        let cfg = cfg_for(&tmp);
        let log_path = cfg.log_files[0].clone();
        std::fs::write(&log_path, vec![b'x'; 1024 * 1024]).unwrap();

        MaintenanceLoop::new(cfg).rotate_logs().await.unwrap();

        assert_eq!(std::fs::metadata(&log_path).unwrap().len(), 1024 * 1024);
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
    }

    // -- warn_backup -----------------------------------------------------------

    #[tokio::test]
    async fn warn_backup_silent_when_sentinel_present() {
        let tmp = TempDir::new().unwrap();
        let cfg = cfg_for(&tmp);
        // Create the sentinel file.
        std::fs::write(tmp.path().join(".identity_backed_up"), b"").unwrap();
        let loop_ = MaintenanceLoop::new(cfg);
        loop_.warn_backup().await.unwrap(); // should succeed silently
    }

    #[tokio::test]
    async fn warn_backup_succeeds_when_sentinel_absent() {
        let tmp = TempDir::new().unwrap();
        let cfg = cfg_for(&tmp);
        // No sentinel — warn_backup should still return Ok (just emit a warning).
        let loop_ = MaintenanceLoop::new(cfg);
        loop_.warn_backup().await.unwrap();
    }

    // -- warn_key_rotation -----------------------------------------------------

    #[tokio::test]
    async fn warn_key_rotation_noop_when_identity_missing() {
        let tmp = TempDir::new().unwrap();
        let cfg = cfg_for(&tmp);
        let loop_ = MaintenanceLoop::new(cfg);
        loop_.warn_key_rotation().await.unwrap();
    }

    #[test]
    fn key_age_counts_from_the_older_file_time() {
        let tmp = TempDir::new().unwrap();
        let p = tmp.path().join("identity.key");
        std::fs::write(&p, b"key").unwrap();
        let then = SystemTime::now() - Duration::from_secs(400 * 86_400);
        std::fs::File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(then)
            .unwrap();
        let age = key_age(&std::fs::metadata(&p).unwrap(), SystemTime::now()).unwrap();
        assert!(age.as_secs() / 86_400 >= 400, "{age:?}");
    }

    // -- evict_stale_workers ---------------------------------------------------

    fn make_worker(byte: u8) -> entangle_scheduler::WorkerInfo {
        entangle_scheduler::WorkerInfo {
            peer_id: entangle_types::peer_id::PeerId::from_public_key_bytes(&[byte; 32]),
            display_name: "test-node".into(),
            cpu_cores: 4.0,
            memory_bytes: 8 * 1024 * 1024 * 1024,
            gpu: None,
            npu: None,
            network_bandwidth_bps: 1_000_000_000,
            rtt_ms: 1,
            load: 0.1,
            cost: 1.0,
            custom: Default::default(),
        }
    }

    #[test]
    fn evict_without_pool_is_a_noop() {
        let tmp = TempDir::new().unwrap();
        let loop_ = MaintenanceLoop::new(cfg_for(&tmp));
        assert_eq!(loop_.evict_stale_workers(), 0);
    }

    #[test]
    fn evict_removes_workers_older_than_ttl() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = cfg_for(&tmp);
        // TTL 0: every entry's age is >= 0 s, so all are stale.
        cfg.worker_ttl_secs = 0;

        let pool = WorkerPool::new();
        assert!(pool.upsert(make_worker(1)));
        assert!(pool.upsert(make_worker(2)));
        assert_eq!(pool.len(), 2);

        let loop_ = MaintenanceLoop::new(cfg).with_worker_pool(pool.clone());
        assert_eq!(loop_.evict_stale_workers(), 2);
        assert!(pool.is_empty());
    }

    #[test]
    fn evict_keeps_fresh_workers() {
        let tmp = TempDir::new().unwrap();
        let cfg = cfg_for(&tmp); // worker_ttl_secs = 60 from Default-mirroring cfg

        let pool = WorkerPool::new();
        assert!(pool.upsert(make_worker(1)));

        let loop_ = MaintenanceLoop::new(cfg).with_worker_pool(pool.clone());
        assert_eq!(loop_.evict_stale_workers(), 0);
        assert_eq!(pool.len(), 1);
    }

    /// End-to-end through `run`: the evict interval fires (first tick is
    /// immediate), prunes a stale entry, and the loop shuts down cleanly.
    #[tokio::test]
    async fn run_loop_evicts_stale_workers_and_shuts_down() {
        let tmp = TempDir::new().unwrap();
        let mut cfg = cfg_for(&tmp);
        cfg.worker_ttl_secs = 0; // everything is instantly stale
        cfg.worker_evict_interval_secs = 1;
        cfg.tick_interval_secs = 3600;

        let pool = WorkerPool::new();
        assert!(pool.upsert(make_worker(7)));

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn(
            MaintenanceLoop::new(cfg)
                .with_worker_pool(pool.clone())
                .run(shutdown_rx),
        );

        // The first evict tick fires immediately; poll briefly for it.
        for _ in 0..50 {
            if pool.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(pool.is_empty(), "stale worker should have been evicted");

        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("loop should shut down promptly")
            .expect("loop task should not panic");
    }
}
