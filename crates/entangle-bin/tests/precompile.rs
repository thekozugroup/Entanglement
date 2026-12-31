//! The maintenance loop compiles installed packages while the daemon is idle
//! (spec §9.5).

use entangle_bin::maintenance::{MaintenanceConfig, MaintenanceLoop};
use entangle_bin::precompile::Precompiler;
use entangle_bin::state::DaemonState;
use entangle_peers::PeerStore;
use entangle_runtime::{AotCacheConfig, Kernel, KernelConfig};
use entangle_scheduler::{Dispatcher, WorkerPool};
use entangle_signing::revocation::PUBLISHER_REVOCATIONS_FILE;
use entangle_signing::{
    sign_artifact, CosignPolicy, IdentityKeyPair, Keyring, RevocationError, RevocationSet,
    TrustEntry,
};
use entangle_types::peer_id::PeerId;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const HELLO: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/hello-pong.wasm");
const STREAM_PROBE: &[u8] =
    include_bytes!("../../entangle-host/tests/fixtures/stream-caps-probe.wasm");

fn entry(kp: &IdentityKeyPair) -> TrustEntry {
    TrustEntry {
        fingerprint: kp.fingerprint(),
        public_key: *kp.public().as_bytes(),
        publisher_name: "precompile".into(),
        added_at: 0,
        note: String::new(),
    }
}

struct Home {
    dir: tempfile::TempDir,
    kp: IdentityKeyPair,
}

impl Home {
    fn new() -> Self {
        let home = Self {
            dir: tempfile::tempdir().unwrap(),
            kp: IdentityKeyPair::generate(),
        };
        let mut keyring = Keyring::new();
        keyring.add(entry(&home.kp));
        keyring.save(&home.path("keyring.toml")).unwrap();
        home
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Install a package as `plugins/<name>`. A distinct component per
    /// `name`, so each needs its own cache entry.
    fn install(&self, name: &str) {
        self.install_component(name, HELLO);
    }

    fn id(&self, name: &str) -> String {
        format!("{}/{name}@0.1.0", self.kp.fingerprint_hex())
    }

    fn install_component(&self, name: &str, component: &[u8]) {
        let dir = self.path("plugins").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        // A custom section changes the bytes and nothing else.
        let mut wasm = component.to_vec();
        wasm.extend([0, u8::try_from(name.len() + 1).unwrap()]);
        wasm.push(u8::try_from(name.len()).unwrap());
        wasm.extend(name.as_bytes());
        let manifest = format!(
            "[plugin]\nid = \"{}/{name}@0.1.0\"\nversion = \"0.1.0\"\ntier = 1\n\
             runtime = \"wasm\"\n",
            self.kp.fingerprint_hex()
        );
        std::fs::write(dir.join("entangle.toml"), &manifest).unwrap();
        std::fs::write(dir.join("plugin.wasm"), &wasm).unwrap();
        std::fs::write(
            dir.join("plugin.wasm.sig"),
            toml::to_string(&sign_artifact(&wasm, manifest.as_bytes(), &self.kp)).unwrap(),
        )
        .unwrap();
        // Old enough that the files' times prove their content.
        std::thread::sleep(Duration::from_millis(150));
    }

    fn kernel(&self) -> Arc<Kernel> {
        self.kernel_with_cache_limit(AotCacheConfig::DEFAULT_MAX_BYTES)
    }

    fn kernel_with_cache_limit(&self, max_bytes: u64) -> Arc<Kernel> {
        let kernel = Kernel::new(
            KernelConfig {
                aot_cache: Some(AotCacheConfig {
                    max_bytes,
                    ..AotCacheConfig::new(self.path("aot"))
                }),
                ..KernelConfig::default()
            },
            Keyring::load(&self.path("keyring.toml"), &RevocationSet::new()).unwrap(),
        )
        .unwrap();
        Arc::new(kernel)
    }

    fn precompiler_for(&self, kernel: Arc<Kernel>) -> Precompiler {
        Precompiler::new(
            kernel,
            self.path("plugins"),
            self.path("keyring.toml"),
            self.path(PUBLISHER_REVOCATIONS_FILE),
        )
    }

    fn precompiler(&self) -> Precompiler {
        self.precompiler_for(self.kernel())
    }

    /// The files in the cache directory with this extension.
    fn cache_files(&self, extension: &str) -> Vec<PathBuf> {
        std::fs::read_dir(self.path("aot"))
            .into_iter()
            .flatten()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == extension))
            .collect()
    }

    fn compiled_entries(&self) -> usize {
        count_entries(&self.path("aot"))
    }
}

fn count_entries(cache: &Path) -> usize {
    std::fs::read_dir(cache)
        .unwrap()
        .filter(|e| {
            let path = e.as_ref().unwrap().path();
            path.extension().is_some_and(|x| x == "cwasm")
        })
        .count()
}

#[tokio::test(flavor = "multi_thread")]
async fn one_package_is_compiled_per_step_and_only_once() {
    let home = Home::new();
    home.install("alpha");
    home.install("beta");
    // An install still being staged.
    std::fs::create_dir_all(home.path("plugins/.gamma.staging")).unwrap();
    let mut precompiler = home.precompiler();

    assert_eq!(precompiler.step().await, Some(home.path("plugins/alpha")));
    assert_eq!(home.compiled_entries(), 1);
    assert_eq!(precompiler.step().await, Some(home.path("plugins/beta")));
    assert_eq!(precompiler.step().await, None);

    // An entry the cache dropped is not compiled again for unchanged files.
    for entry in std::fs::read_dir(home.path("aot")).unwrap() {
        let path = entry.unwrap().path();
        if path
            .extension()
            .is_some_and(|x| x == "cwasm" || x == "meta")
        {
            std::fs::remove_file(path).unwrap();
        }
    }
    assert_eq!(precompiler.step().await, None);
    assert_eq!(home.compiled_entries(), 0);

    // A reinstall is.
    home.install("alpha");
    assert_eq!(precompiler.step().await, Some(home.path("plugins/alpha")));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_keyring_on_disk_decides_and_an_unreadable_one_trusts_nobody() {
    let home = Home::new();
    home.install("alpha");
    let keyring = std::fs::read_to_string(home.path("keyring.toml")).unwrap();
    let mut precompiler = home.precompiler();

    // The publisher was removed after the daemon started.
    Keyring::new().save(&home.path("keyring.toml")).unwrap();
    assert_eq!(precompiler.step().await, None);
    std::fs::write(home.path("keyring.toml"), "not toml [").unwrap();
    assert_eq!(precompiler.step().await, None);
    assert_eq!(home.compiled_entries(), 0);

    // Trusted again: the changed keyring makes it worth another look.
    std::fs::write(home.path("keyring.toml"), keyring).unwrap();
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(precompiler.step().await, Some(home.path("plugins/alpha")));
}

/// A keyring replaced while a step walks the packages counts at the next step,
/// also for the packages that this step still checked against the old one.
#[tokio::test(flavor = "multi_thread")]
async fn a_keyring_replaced_during_a_step_makes_every_package_worth_another_look() {
    use std::os::unix::fs::PermissionsExt as _;
    // Carries a certificate, without which the program is not asked.
    const BUNDLE: &str = r#"{"cert":"LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCkFBQUEKLS0tLS1FTkQgQ0VSVElGSUNBVEUtLS0tLQo="}"#;

    let mut home = Home::new();
    home.install("alpha");
    // `beta` is signed by somebody whom the keyring does not have yet.
    let trusted = std::mem::replace(&mut home.kp, IdentityKeyPair::generate());
    home.install("beta");
    let mut both = Keyring::new();
    for kp in [&trusted, &home.kp] {
        both.add(entry(kp));
    }
    both.save(&home.path("both.toml")).unwrap();
    for name in ["alpha", "beta"] {
        let bundle = home.path("plugins").join(name);
        std::fs::write(bundle.join("plugin.wasm.sig.sigstore"), BUNDLE).unwrap();
    }
    // The stand-in for cosign accepts everything. Its first run, for `alpha`,
    // replaces the keyring and waits until the file's times have settled.
    let script = home.path("cosign");
    let (both, keyring) = (home.path("both.toml"), home.path("keyring.toml"));
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nif [ -e '{both}' ]; then mv '{both}' '{keyring}'; sleep 0.3; exit 1; fi\n",
            both = both.display(),
            keyring = keyring.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let kernel = Kernel::new(
        KernelConfig {
            aot_cache: Some(AotCacheConfig::new(home.path("aot"))),
            cosign: Some(CosignPolicy {
                program: script,
                copies_in: Some(home.path("tmp")),
                ..CosignPolicy::new("id", "issuer")
            }),
            ..KernelConfig::default()
        },
        Keyring::load(&keyring, &RevocationSet::new()).unwrap(),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(150));
    let mut precompiler = home.precompiler_for(Arc::new(kernel));

    assert_eq!(precompiler.step().await, None);
    assert!(!both.exists(), "the keyring was replaced during the step");
    assert_eq!(precompiler.step().await, Some(home.path("plugins/alpha")));
    assert_eq!(precompiler.step().await, Some(home.path("plugins/beta")));
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_compiled_for_a_revoked_publisher() {
    let home = Home::new();
    home.install("alpha");
    let set = home.path(PUBLISHER_REVOCATIONS_FILE);
    let key = home.kp.fingerprint();
    RevocationSet::edit(&set, |s| {
        s.revoke(key, "", 0, &IdentityKeyPair::generate()).map(drop)
    })
    .unwrap();
    let mut precompiler = home.precompiler();
    assert_eq!(precompiler.step().await, None);
    std::fs::write(&set, "").unwrap();
    assert_eq!(precompiler.step().await, None);
    assert_eq!(home.compiled_entries(), 0);

    // Lifted: the changed set makes the package worth another look.
    std::fs::remove_file(&set).unwrap();
    RevocationSet::edit(&set, |s| {
        s.revoke(key, "", 0, &IdentityKeyPair::generate())?;
        s.lift(&key, 1);
        Ok::<_, RevocationError>(())
    })
    .unwrap();
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(precompiler.step().await, Some(home.path("plugins/alpha")));
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_compiled_while_a_stream_is_running() {
    let home = Home::new();
    // A stream plugin that waits for more input after its first chunk.
    let probe = home.path("probe");
    let manifest = format!(
        "[plugin]\nid = \"{}/probe@0.1.0\"\nversion = \"0.1.0\"\ntier = 1\n\
         runtime = \"wasm\"\n",
        home.kp.fingerprint_hex()
    );
    std::fs::create_dir_all(&probe).unwrap();
    std::fs::write(probe.join("entangle.toml"), &manifest).unwrap();
    std::fs::write(probe.join("plugin.wasm"), STREAM_PROBE).unwrap();
    std::fs::write(
        probe.join("plugin.wasm.sig"),
        toml::to_string(&sign_artifact(STREAM_PROBE, manifest.as_bytes(), &home.kp)).unwrap(),
    )
    .unwrap();
    home.install("alpha");
    let kernel = home.kernel();
    let id = kernel.load_plugin_from_dir(&probe).await.unwrap();
    let mut precompiler = home.precompiler_for(Arc::clone(&kernel));

    let (port, mut driver) = entangle_host::stream_port(1);
    let mut running = Box::pin(kernel.invoke_stream(&id, b"info x\n", port, 30_000));
    tokio::select! {
        r = &mut running => panic!("the plugin waits for its input to end, got {r:?}"),
        chunk = driver.chunks.recv() => chunk.expect("first chunk").ack.sent(),
    }
    let cached = home.compiled_entries();
    assert_eq!(precompiler.step().await, None);
    assert_eq!(home.compiled_entries(), cached);

    drop(running);
    assert_eq!(precompiler.step().await, Some(home.path("plugins/alpha")));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_maintenance_loop_drives_the_precompiler() {
    let home = Home::new();
    home.install("alpha");
    let loop_ = MaintenanceLoop::new(MaintenanceConfig {
        log_files: Vec::new(),
        identity_path: home.path("identity.key"),
        precompile_interval_secs: 1,
        ..MaintenanceConfig::default()
    })
    .with_precompiler(Some(home.precompiler()));
    let (shutdown, rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(loop_.run(rx));

    let deadline = Instant::now() + Duration::from_secs(60);
    while home.compiled_entries() == 0 {
        assert!(Instant::now() < deadline, "nothing was precompiled");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    shutdown.send(true).unwrap();
    task.await.unwrap();
}

/// After a restart the installed but unused package must not outlive the one
/// that is loaded.
#[tokio::test(flavor = "multi_thread")]
async fn a_package_that_is_only_installed_does_not_displace_one_in_use() {
    let home = Home::new();
    home.install("installed");
    home.install("used");
    let kernel = home.kernel();
    let used = home.path("plugins/used");
    kernel.load_plugin_from_dir(&used).await.unwrap();
    let in_use = home.cache_files("cwasm");
    let one = std::fs::metadata(&in_use[0]).unwrap().len() + 1024;
    let mut precompiler = home.precompiler_for(Arc::clone(&kernel));
    assert_eq!(
        precompiler.step().await,
        Some(home.path("plugins/installed"))
    );
    assert_eq!(home.compiled_entries(), 2);
    drop((precompiler, kernel));

    let kernel = home.kernel_with_cache_limit(one);
    kernel.load_plugin_from_dir(&used).await.unwrap();
    // Looks at the cached package.
    let mut precompiler = home.precompiler_for(Arc::clone(&kernel));
    assert_eq!(precompiler.step().await, None);
    assert_eq!(kernel.aot_cache().unwrap().gc().over_cap, 1);
    assert_eq!(home.cache_files("cwasm"), in_use);

    // And with the cache full, nothing is compiled that would not fit.
    let mut precompiler = home.precompiler_for(kernel);
    precompiler.step().await;
    assert_eq!(home.cache_files("cwasm"), in_use);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_metric_package_is_not_compiled() {
    const METRIC: &[u8] =
        include_bytes!("../../entangle-scheduler/tests/fixtures/metric-bleu-4.wasm");
    let home = Home::new();
    home.install_component("a-metric", METRIC);
    home.install("plugin");
    let mut precompiler = home.precompiler();
    assert_eq!(precompiler.step().await, Some(home.path("plugins/plugin")));
    assert_eq!(home.compiled_entries(), 1);
}

/// One package per step, also when the compiler refuses it.
#[tokio::test(flavor = "multi_thread")]
async fn a_package_that_does_not_compile_uses_up_the_step() {
    let home = Home::new();
    // Appends a type section whose content is invalid: the sections are well
    // formed, and the component is not valid.
    let mut broken = HELLO.to_vec();
    broken.extend([7, 1, 0xff]);
    home.install_component("broken", &broken);
    home.install("plugin");
    let mut precompiler = home.precompiler();
    assert_eq!(precompiler.step().await, Some(home.path("plugins/broken")));
    assert_eq!(home.compiled_entries(), 0);
    assert_eq!(precompiler.step().await, Some(home.path("plugins/plugin")));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_policy_of_the_moment_decides() {
    let home = Home::new();
    home.install("alpha");
    let kernel = home.kernel();
    let disabled = Arc::new(std::sync::Mutex::new(vec![home.id("alpha")]));
    let (list, target) = (Arc::clone(&disabled), Arc::clone(&kernel));
    let mut precompiler = home
        .precompiler_for(kernel)
        .with_policy_refresh(move || target.set_disabled_plugins(list.lock().unwrap().clone()));
    // Disabled since the kernel was made.
    assert_eq!(precompiler.step().await, None);
    assert_eq!(home.compiled_entries(), 0);
    // Enabled again: no file of the package has changed.
    disabled.lock().unwrap().clear();
    assert_eq!(precompiler.step().await, Some(home.path("plugins/alpha")));
}

/// The daemon's precompiler follows `[plugins] disabled` in config.toml.
#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_disabled_in_the_config_file_is_not_compiled_by_the_daemon() {
    let home = Home::new();
    home.install("alpha");
    let config = home.path("config.toml");
    let kernel = home.kernel();
    let (pool, identity) = (WorkerPool::new(), IdentityKeyPair::generate());
    let peer = PeerId::from_public_key_bytes(identity.public().as_bytes());
    let dispatcher = Dispatcher::new(pool.clone(), Arc::clone(&kernel), peer);
    let state = DaemonState::new(
        kernel,
        Arc::new(dispatcher),
        pool,
        PeerStore::new(),
        identity,
        "precompile".into(),
    )
    .with_config_path(config.clone());
    let mut precompiler = Precompiler::for_daemon(
        Arc::new(state),
        home.path("plugins"),
        home.path("keyring.toml"),
        home.path(PUBLISHER_REVOCATIONS_FILE),
    );

    let disabled = format!("[plugins]\ndisabled = [\"{}\"]\n", home.id("alpha"));
    std::fs::write(&config, disabled).unwrap();
    assert_eq!(precompiler.step().await, None);
    assert_eq!(home.compiled_entries(), 0);
    std::fs::write(&config, "[plugins]\ndisabled = []\n").unwrap();
    assert_eq!(precompiler.step().await, Some(home.path("plugins/alpha")));
}

/// Fault points are read from the environment of the whole process, so these
/// tests run themselves again in a process of their own.
#[cfg(debug_assertions)]
mod faults {
    use super::*;
    use entangle_core::fault::FAULT_INJECT_ENV;

    /// Whether this is the process with the fault armed. If not, start it and
    /// wait for it.
    fn in_child(test: &str, fault: &str) -> bool {
        if std::env::var(FAULT_INJECT_ENV).is_ok_and(|v| v == fault) {
            return true;
        }
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("faults::{test}"), "--nocapture"])
            .env(FAULT_INJECT_ENV, fault)
            .spawn()
            .unwrap();
        // The stalled compilation takes ten minutes.
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "{status}");
                return false;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the process did not end");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn a_compiler_panic_does_not_end_the_daemon() {
        if !in_child("a_compiler_panic_does_not_end_the_daemon", "precompile") {
            return;
        }
        entangle_core::fault::install_panic_hook();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let home = Home::new();
            home.install("alpha");
            let mut precompiler = home.precompiler();
            assert_eq!(precompiler.step().await, Some(home.path("plugins/alpha")));
            assert_eq!(home.compiled_entries(), 0);
            // It ended in order, so the next daemon may try again.
            assert!(home.cache_files("attempt").is_empty());
        });
    }

    #[test]
    fn a_running_compilation_holds_up_neither_maintenance_nor_shutdown() {
        let name = "a_running_compilation_holds_up_neither_maintenance_nor_shutdown";
        if !in_child(name, "precompile-stall") {
            return;
        }
        let home = Home::new();
        home.install("alpha");
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let loop_ = MaintenanceLoop::new(MaintenanceConfig {
                log_files: Vec::new(),
                identity_path: home.path("identity.key"),
                precompile_interval_secs: 1,
                ..MaintenanceConfig::default()
            })
            .with_precompiler(Some(home.precompiler()));
            let (shutdown, rx) = tokio::sync::watch::channel(false);
            let task = tokio::spawn(loop_.run(rx));
            let deadline = Instant::now() + Duration::from_secs(60);
            while home.cache_files("attempt").is_empty() {
                assert!(Instant::now() < deadline, "no compilation started");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            // The loop still answers while the compiler runs.
            shutdown.send(true).unwrap();
            task.await.unwrap();
        });
        // The end of `main`: waits for every blocking task of the runtime.
        drop(runtime);
        assert!(
            home.cache_files("attempt").is_empty(),
            "a clean stop is not a failed attempt"
        );
    }
}
