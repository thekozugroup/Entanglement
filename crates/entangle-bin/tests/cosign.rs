//! The daemon with `[trust] require_cosign` on and a cosign program that does
//! not answer: it starts, stays in service, tries again and stops.
//!
//! The program is a stand-in that accepts every signature it is asked about.

use entangle_bin::maintenance::{MaintenanceConfig, MaintenanceLoop};
use entangle_bin::plugin_state::{
    restore, retry_unchecked, PluginStateFile, PluginStateStore, STATE_FILE,
};
use entangle_bin::precompile::{Precompiler, COSIGN_PAUSE};
use entangle_runtime::{AotCacheConfig, Kernel, KernelConfig};
use entangle_scheduler::{WorkerInfo, WorkerPool};
use entangle_signing::revocation::PUBLISHER_REVOCATIONS_FILE;
use entangle_signing::{
    sign_artifact, CosignPolicy, IdentityKeyPair, Keyring, RevocationSet, TrustEntry,
};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

const HELLO: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/hello-pong.wasm");

/// Longer than anything a test waits for, and less than the time a check
/// that nobody ends takes.
const DEADLINE: Duration = Duration::from_secs(40);

/// Counts its runs in `$0.runs`, and does not end while `$0.hang` exists.
/// Written once per process, before any other process is started (ETXTBSY).
fn stand_in() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let bin = tempfile::tempdir().unwrap().keep().join("cosign");
        std::fs::write(
            &bin,
            "#!/bin/sh\necho run >> \"$0.runs\"\nwhile [ -e \"$0.hang\" ]; do sleep 0.1; done\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        bin
    })
}

/// `~/.entangle` of a node, its publisher key and its cosign program.
struct Home {
    tmp: tempfile::TempDir,
    kp: IdentityKeyPair,
}

impl Home {
    fn new() -> Self {
        let home = Self {
            tmp: tempfile::tempdir().unwrap(),
            kp: IdentityKeyPair::generate(),
        };
        std::fs::create_dir_all(home.path("")).unwrap();
        std::os::unix::fs::symlink(stand_in(), home.path("cosign")).unwrap();
        let mut keyring = Keyring::new();
        keyring.add(TrustEntry {
            fingerprint: home.kp.fingerprint(),
            public_key: *home.kp.public().as_bytes(),
            publisher_name: "test".into(),
            added_at: 0,
            note: String::new(),
        });
        keyring.save(&home.path("keyring.toml")).unwrap();
        home
    }

    fn path(&self, name: &str) -> PathBuf {
        self.tmp.path().join(".entangle").join(name)
    }

    fn hang(&self) {
        std::fs::write(self.path("cosign.hang"), "").unwrap();
    }

    fn answer(&self) {
        std::fs::remove_file(self.path("cosign.hang")).unwrap();
    }

    /// How often the program was started.
    fn runs(&self) -> usize {
        std::fs::read_to_string(self.path("cosign.runs"))
            .unwrap_or_default()
            .lines()
            .count()
    }

    fn install(&self, name: &str) -> PathBuf {
        let dir = self.path("plugins").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = format!(
            "[plugin]\nid = \"{}/{name}@0.1.0\"\nversion = \"0.1.0\"\ntier = 1\n\
             runtime = \"wasm\"\n",
            self.kp.fingerprint_hex()
        );
        let files = [
            ("entangle.toml", manifest.clone().into_bytes()),
            ("plugin.wasm", HELLO.to_vec()),
            (
                "plugin.wasm.sig",
                toml::to_string(&sign_artifact(HELLO, manifest.as_bytes(), &self.kp))
                    .unwrap()
                    .into_bytes(),
            ),
            (
                "plugin.wasm.sig.sigstore",
                br#"{"cert":"LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCkFBQUEKLS0tLS1FTkQgQ0VSVElGSUNBVEUtLS0tLQo="}"#
                    .to_vec(),
            ),
        ];
        for (file, bytes) in files {
            std::fs::write(dir.join(file), bytes).unwrap();
        }
        dir
    }

    fn kernel(&self, timeout: Duration) -> Arc<Kernel> {
        let config = KernelConfig {
            aot_cache: Some(AotCacheConfig::new(self.path("aot"))),
            cosign: Some(CosignPolicy {
                program: self.path("cosign"),
                timeout,
                copies_in: Some(self.path("tmp")),
                ..CosignPolicy::new("id", "issuer")
            }),
            ..KernelConfig::default()
        };
        let keyring = Keyring::load(&self.path("keyring.toml"), &RevocationSet::new()).unwrap();
        Arc::new(Kernel::new(config, keyring).unwrap())
    }

    fn store(&self) -> PluginStateStore {
        PluginStateStore::new(self.path(STATE_FILE))
    }

    fn failed(&self) -> Vec<Option<String>> {
        let file = PluginStateFile::read(&self.path(STATE_FILE)).unwrap();
        file.plugins.into_iter().map(|e| e.failed).collect()
    }

    /// Install `names` and record them as loaded.
    async fn record(&self, names: &[&str]) -> Vec<PathBuf> {
        let kernel = self.kernel(DEADLINE);
        let mut dirs = Vec::new();
        for name in names {
            dirs.push(self.install(name));
            kernel
                .load_plugin_from_dir(dirs.last().unwrap())
                .await
                .unwrap();
        }
        self.store().record(&kernel, None);
        std::fs::remove_file(self.path("cosign.runs")).unwrap();
        dirs
    }
}

async fn until(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + DEADLINE;
    while !condition() {
        assert!(Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restore_asks_an_unanswering_cosign_once_and_retries_later() {
    let home = Home::new();
    let dirs = home.record(&["alpha", "beta", "gamma"]).await;
    home.hang();
    let kernel = home.kernel(Duration::from_millis(500));
    let store = home.store();
    let report = restore(&kernel, &store, None).await;
    assert_eq!(
        home.runs(),
        1,
        "one check that cannot be made ends them all"
    );
    assert_eq!(report.failed.len(), 3, "{report:?}");
    for reason in home.failed() {
        assert!(reason.unwrap().contains("ENTANGLE-E0230"));
    }

    // The program answers again; one package has lost its bundle meanwhile.
    home.answer();
    let kernel = home.kernel(DEADLINE);
    std::fs::remove_file(dirs[1].join("plugin.wasm.sig.sigstore")).unwrap();
    let retry = retry_unchecked(&kernel, &store, None, Duration::from_millis(10));
    tokio::time::timeout(DEADLINE, retry)
        .await
        .expect("nothing is left to try");
    let loaded: Vec<String> = kernel.list_plugins().into_iter().map(|p| p.name).collect();
    assert_eq!(loaded, ["alpha", "gamma"]);
    let failed = home.failed();
    assert_eq!((&failed[0], &failed[2]), (&None, &None));
    let reason = failed[1].as_ref().unwrap();
    assert!(reason.contains("ENTANGLE-E0231"), "{reason}");
}

/// An entry the operator dropped while its signature was being checked does
/// not come back.
#[tokio::test(flavor = "multi_thread")]
async fn a_retry_does_not_load_what_the_operator_forgot_meanwhile() {
    let home = Home::new();
    home.record(&["alpha"]).await;
    home.hang();
    let store = home.store();
    restore(&home.kernel(Duration::from_millis(500)), &store, None).await;

    let kernel = home.kernel(DEADLINE);
    let id = format!("{}/alpha@0.1.0", home.kp.fingerprint_hex());
    let retry = retry_unchecked(&kernel, &store, None, Duration::from_millis(10));
    let operator = async {
        until("the retry starts the program", || home.runs() == 2).await;
        store.record(&kernel, Some(&id.parse().unwrap()));
        home.answer();
    };
    tokio::join!(retry, operator);
    assert!(kernel.list_plugins().is_empty());
    assert!(home.failed().is_empty());
}

#[tokio::test]
async fn precompiling_pauses_when_cosign_cannot_be_used_and_tries_again() {
    let home = Home::new();
    let alpha = home.install("alpha");
    home.install("beta");
    // Old enough that the files' times prove their content.
    std::thread::sleep(Duration::from_millis(150));
    home.hang();
    let mut precompiler = Precompiler::new(
        home.kernel(Duration::from_secs(1)),
        home.path("plugins"),
        home.path("keyring.toml"),
        home.path(PUBLISHER_REVOCATIONS_FILE),
    );
    assert_eq!(precompiler.step().await, None);
    assert_eq!(home.runs(), 1, "the step ends with the first package");
    home.answer();
    assert_eq!(precompiler.step().await, None);
    assert_eq!(home.runs(), 1, "paused");

    tokio::time::pause();
    tokio::time::advance(COSIGN_PAUSE).await;
    tokio::time::resume();
    assert_eq!(precompiler.step().await, Some(alpha));
}

#[tokio::test(flavor = "multi_thread")]
async fn maintenance_goes_on_while_a_precompile_step_waits_for_cosign() {
    let home = Home::new();
    home.install("alpha");
    home.hang();
    let kernel = home.kernel(Duration::from_secs(600));
    let pool = WorkerPool::new();
    let maintenance = MaintenanceLoop::new(MaintenanceConfig {
        log_files: Vec::new(),
        identity_path: home.path("identity.key"),
        precompile_interval_secs: 1,
        worker_evict_interval_secs: 1,
        worker_ttl_secs: 0,
        ..MaintenanceConfig::default()
    })
    .with_worker_pool(pool.clone())
    .with_precompiler(Some(Precompiler::new(
        Arc::clone(&kernel),
        home.path("plugins"),
        home.path("keyring.toml"),
        home.path(PUBLISHER_REVOCATIONS_FILE),
    )));
    let (shutdown, rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(maintenance.run(rx));

    until("the program is started", || home.runs() == 1).await;
    pool.upsert(WorkerInfo {
        peer_id: entangle_types::peer_id::PeerId::from_public_key_bytes(&[1; 32]),
        display_name: "gone".into(),
        cpu_cores: 1.0,
        memory_bytes: 1,
        gpu: None,
        npu: None,
        network_bandwidth_bps: 1,
        rtt_ms: 1,
        load: 0.0,
        cost: 1.0,
    });
    until("the stale worker is evicted", || pool.is_empty()).await;

    // As the daemon does when it stops.
    shutdown.send(true).unwrap();
    tokio::time::timeout(DEADLINE, task).await.unwrap().unwrap();
    kernel.cosign_policy().unwrap().stop.stop();
}

/// The end of the daemon waits for a check of the precompiler, so that the
/// program does not outlive it.
#[test]
fn the_end_of_the_process_waits_for_a_check_of_the_precompiler() {
    let home = Home::new();
    home.install("alpha");
    home.hang();
    let kernel = home.kernel(Duration::from_secs(600));
    let mut precompiler = Precompiler::new(
        Arc::clone(&kernel),
        home.path("plugins"),
        home.path("keyring.toml"),
        home.path(PUBLISHER_REVOCATIONS_FILE),
    );
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.spawn(async move { precompiler.step().await });
    runtime.block_on(until("the program is started", || home.runs() == 1));

    let stopped = Arc::new(AtomicBool::new(false));
    let (flag, stop) = (
        Arc::clone(&stopped),
        kernel.cosign_policy().unwrap().stop.clone(),
    );
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        flag.store(true, Ordering::SeqCst);
        stop.stop();
    });
    // As at the end of `main`.
    drop(runtime);
    assert!(
        stopped.load(Ordering::SeqCst),
        "nothing waited for the check"
    );
}

/// The real daemon: it serves RPC although a recorded plugin cannot be
/// checked, and SIGTERM ends it although a check is running.
#[tokio::test(flavor = "multi_thread")]
async fn an_unanswering_cosign_delays_neither_the_start_nor_the_end_for_long() {
    let home = Home::new();
    let dirs = home.record(&["alpha", "beta"]).await;
    home.hang();
    std::fs::write(
        home.path("config.toml"),
        format!(
            "[mesh]\ntransports = []\n[trust]\nrequire_cosign = true\ncosign_identity = 'id'\n\
             cosign_issuer = 'issuer'\ncosign_program = {:?}\n",
            home.path("cosign")
        ),
    )
    .unwrap();
    let log = std::fs::File::create(home.path("log")).unwrap();
    let mut daemon = std::process::Command::new(env!("CARGO_BIN_EXE_entangled"))
        .arg("run")
        .env("HOME", home.tmp.path())
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("RUST_LOG")
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    let socket = home.path("sock");
    until("the daemon serves RPC", || {
        std::os::unix::net::UnixStream::connect(&socket).is_ok()
    })
    .await;

    let runs = home.runs();
    let client = entangle_rpc::client::Client::new(socket);
    let load = tokio::spawn(async move { client.plugins_load(&dirs[0]).await });
    until("the load starts the program", || home.runs() > runs).await;
    let pid = daemon.id().to_string();
    let killed = std::process::Command::new("kill").arg(&pid).status();
    assert!(killed.unwrap().success());
    let deadline = Instant::now() + DEADLINE;
    let ended = loop {
        if let Some(status) = daemon.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() > deadline {
            break None;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    if ended.is_none() {
        let _ = daemon.kill();
        let _ = daemon.wait();
    }
    let log = std::fs::read_to_string(home.path("log")).unwrap();
    assert!(ended.expect(&log).success(), "{log}");
    load.abort();
}
