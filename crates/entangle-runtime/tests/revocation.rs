//! Revoked publishers in a running kernel: `Kernel::apply_revocations` takes
//! their plugins out at once and stops the calls that outlast the grace time.
//!
//! The native plugin is in `native_e2e.rs`; the races with a load and with a
//! lift are in the unit tests of the kernel.

use entangle_host::{stream_port, StreamInput};
use entangle_runtime::{
    AppliedRevocations, Kernel, KernelConfig, KeyringSource, LifecyclePhase, RuntimeError,
};
use entangle_signing::revocation::PUBLISHER_REVOCATIONS_FILE;
use entangle_signing::{
    sign_artifact, IdentityKeyPair, Keyring, RevocationError, RevocationSet, TrustEntry,
};
use entangle_types::plugin_id::PluginId;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;

const PROBE: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/lifecycle-probe.wasm");
const STREAM_PROBE: &[u8] =
    include_bytes!("../../entangle-host/tests/fixtures/stream-caps-probe.wasm");

/// Far longer than anything here takes, far shorter than the calls' timeout.
const LIMIT: Duration = Duration::from_secs(60);
const CALL_TIMEOUT_MS: u64 = 600_000;

/// A kernel whose keyring trusts the keys 1 and 2.
struct Node {
    tmp: tempfile::TempDir,
    kernel: Arc<Kernel>,
}

fn kp(seed: u8) -> IdentityKeyPair {
    IdentityKeyPair::from_seed(&[seed; 32])
}

fn id(seed: u8, name: &str, version: &str) -> PluginId {
    format!("{}/{name}@{version}", kp(seed).fingerprint_hex())
        .parse()
        .unwrap()
}

impl Node {
    fn new(grace: Duration) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let path = |name: &str| tmp.path().join(name);
        let mut keyring = Keyring::new();
        for key in [kp(1), kp(2)] {
            keyring.add(TrustEntry {
                fingerprint: key.fingerprint(),
                public_key: *key.public().as_bytes(),
                publisher_name: "p".into(),
                added_at: 0,
                note: String::new(),
            });
        }
        keyring.save(&path("keyring.toml")).unwrap();
        let config = KernelConfig {
            revocation_grace: grace,
            ..KernelConfig::default()
        };
        let source = KeyringSource::file(path("keyring.toml"), path(PUBLISHER_REVOCATIONS_FILE));
        let kernel = Arc::new(Kernel::new(config, source).unwrap());
        Self { tmp, kernel }
    }

    fn set(&self) -> PathBuf {
        self.tmp.path().join(PUBLISHER_REVOCATIONS_FILE)
    }

    async fn revoke(&self, seed: u8) -> AppliedRevocations {
        RevocationSet::edit(&self.set(), |set| {
            set.revoke(kp(seed).fingerprint(), "", 0, &kp(9))
        })
        .unwrap();
        self.kernel.apply_revocations().await.unwrap()
    }

    async fn lift(&self, seed: u8) -> AppliedRevocations {
        RevocationSet::edit(&self.set(), |set| {
            set.lift(&kp(seed).fingerprint(), 1);
            Ok::<_, RevocationError>(())
        })
        .unwrap();
        self.kernel.apply_revocations().await.unwrap()
    }

    async fn load(
        &self,
        seed: u8,
        name: &str,
        version: &str,
        wasm: &[u8],
    ) -> Result<PluginId, RuntimeError> {
        let dir = self.tmp.path().join(format!("{seed}-{name}-{version}"));
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = format!(
            "[plugin]\nid = \"{}\"\nversion = \"{version}\"\ntier = 1\nruntime = \"wasm\"\n",
            id(seed, name, version)
        );
        std::fs::write(dir.join("entangle.toml"), &manifest).unwrap();
        std::fs::write(dir.join("plugin.wasm"), wasm).unwrap();
        std::fs::write(
            dir.join("plugin.wasm.sig"),
            toml::to_string(&sign_artifact(wasm, manifest.as_bytes(), &kp(seed))).unwrap(),
        )
        .unwrap();
        self.kernel.load_plugin_from_dir(&dir).await
    }

    /// Start `call` and wait until its plugin runs.
    async fn running<T: Send + 'static>(
        &self,
        plugin: &PluginId,
        call: impl Future<Output = Result<T, RuntimeError>> + Send + 'static,
    ) -> JoinHandle<Result<T, RuntimeError>> {
        let mut events = self.kernel.bus().subscribe();
        let call = tokio::spawn(call);
        within(async {
            loop {
                let event = events.recv().await.unwrap().payload;
                if event.plugin == *plugin && event.phase == LifecyclePhase::Activated {
                    break;
                }
            }
        })
        .await;
        call
    }

    /// A call that computes for `ms`.
    async fn spinning(
        &self,
        plugin: &PluginId,
        ms: u64,
    ) -> JoinHandle<Result<Vec<u8>, RuntimeError>> {
        let (kernel, id) = (self.kernel.clone(), plugin.clone());
        self.running(plugin, async move {
            let input = format!("spin:{ms}");
            kernel.invoke(&id, input.as_bytes(), CALL_TIMEOUT_MS).await
        })
        .await
    }

    /// Wait until nothing is registered but `count` plugins.
    async fn registered(&self, count: usize) {
        within(async {
            while self.kernel.broker().registered_tiers().len() != count {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
    }
}

async fn within<T>(what: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, what).await.expect("in time")
}

async fn stopped<T: std::fmt::Debug>(call: JoinHandle<Result<T, RuntimeError>>) {
    let err = within(call).await.unwrap().unwrap_err();
    assert!(matches!(err, RuntimeError::PublisherRevoked(_)), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_plugins_of_a_revoked_key_are_gone_when_the_apply_returns() {
    let node = Node::new(LIMIT);
    let two = node.load(1, "two", "0.1.0", PROBE).await.unwrap();
    let one = node.load(1, "one", "0.1.0", PROBE).await.unwrap();
    let other = node.load(2, "other", "0.1.0", PROBE).await.unwrap();
    // Nothing revoked, nothing changes.
    let applied = node.kernel.apply_revocations().await.unwrap();
    assert!(applied.revoked.is_empty() && applied.unloaded.is_empty());

    // A call shorter than the grace time ends normally.
    let short = node.spinning(&one, 300).await;
    let applied = node.revoke(1).await;
    assert_eq!(applied.unloaded, vec![one.clone(), two.clone()]);
    assert_eq!(applied.revoked, [kp(1).fingerprint()].into());
    assert_eq!(applied.grace, LIMIT);
    assert_eq!(node.kernel.list_plugins(), vec![other.clone()]);
    for plugin in [&one, &two] {
        let err = node.kernel.invoke(plugin, b"id", 30_000).await.unwrap_err();
        assert!(matches!(err, RuntimeError::NotLoaded(_)), "{err}");
    }
    node.kernel.invoke(&other, b"id", 30_000).await.unwrap();
    within(short).await.unwrap().expect("within the grace time");
    node.registered(1).await;

    // Again: nothing left to do, and the same answer to what is in force.
    let applied = node.revoke(1).await;
    assert!(applied.unloaded.is_empty());
    assert_eq!(applied.revoked, [kp(1).fingerprint()].into());
}

/// After the grace time no code of the publisher runs: not a computing guest,
/// not a waiting stream, and neither of them on a version that a hot reload
/// had already replaced. No drain deadline ends the calls on such a version.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn calls_that_outlast_the_grace_time_are_stopped() {
    let node = Node::new(Duration::from_millis(200));
    let spinner = node.load(1, "spinner", "0.1.0", PROBE).await.unwrap();
    let other = node.load(2, "other", "0.1.0", PROBE).await.unwrap();
    let old = node
        .load(1, "streamer", "0.1.0", STREAM_PROBE)
        .await
        .unwrap();
    let spinning = node.spinning(&spinner, CALL_TIMEOUT_MS).await;
    let unaffected = node.spinning(&other, 3_000).await;
    let stream = |plugin: PluginId| {
        let (port, driver) = stream_port(1);
        let (kernel, id) = (node.kernel.clone(), plugin.clone());
        let call = async move {
            kernel
                .invoke_stream(&id, b"", port, CALL_TIMEOUT_MS)
                .await
                .map(drop)
        };
        (plugin, call, driver)
    };
    let (plugin, call, _old_driver) = stream(old);
    let on_old = node.running(&plugin, call).await;
    let new = node
        .load(1, "streamer", "0.2.0", STREAM_PROBE)
        .await
        .unwrap();
    let (plugin, call, new_driver) = stream(new.clone());
    let on_new = node.running(&plugin, call).await;

    let first = node.load(1, "worker", "0.1.0", PROBE).await.unwrap();
    let spinning_on_old = node.spinning(&first, CALL_TIMEOUT_MS).await;
    let second = node.load(1, "worker", "0.2.0", PROBE).await.unwrap();

    let applied = node.revoke(1).await;
    assert_eq!(applied.unloaded, vec![spinner, new, second]);
    assert_eq!(applied.draining, vec![plugin_of(1, "streamer"), first]);
    stopped(spinning).await;
    stopped(spinning_on_old).await;
    stopped(on_old).await;
    stopped(on_new).await;
    let end = new_driver.input.send(StreamInput::End).await;
    assert!(end.is_err(), "the guest's end of the stream is gone");
    within(unaffected)
        .await
        .unwrap()
        .expect("another publisher");
    node.registered(1).await;
}

fn plugin_of(seed: u8, name: &str) -> PluginId {
    id(seed, name, "0.1.0")
}

/// An unload that still waits for its calls has taken the plugin out of the
/// list. The revocation names it all the same and ends its calls, one-shot and
/// streaming, and the unload reports them as stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_reaches_the_calls_of_a_plugin_that_is_being_unloaded() {
    let node = Node::new(Duration::from_millis(200));
    let spinner = node.load(1, "spinner", "0.1.0", PROBE).await.unwrap();
    let streamer = node
        .load(1, "streamer", "0.1.0", STREAM_PROBE)
        .await
        .unwrap();
    // Nothing runs on it, so its unload is over at once.
    let idle = node.load(1, "idle", "0.1.0", PROBE).await.unwrap();
    let other = node.load(2, "other", "0.1.0", PROBE).await.unwrap();
    node.kernel.unload(&idle).await.unwrap();

    let one_shot = node.spinning(&spinner, CALL_TIMEOUT_MS).await;
    let unaffected = node.spinning(&other, 1_000).await;
    let (port, _driver) = stream_port(1);
    let (kernel, id) = (node.kernel.clone(), streamer.clone());
    let stream = node
        .running(&streamer, async move {
            let call = kernel.invoke_stream(&id, b"", port, CALL_TIMEOUT_MS);
            call.await.map(drop)
        })
        .await;
    let unloads: Vec<_> = [&spinner, &streamer, &other]
        .map(|plugin| {
            let (kernel, id) = (node.kernel.clone(), plugin.clone());
            let drain = Duration::from_millis(CALL_TIMEOUT_MS);
            tokio::spawn(async move { kernel.unload_within(&id, drain).await })
        })
        .into();
    within(async {
        while !node.kernel.list_plugins().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;

    let applied = node.revoke(1).await;
    assert_eq!(applied.unloaded, vec![]);
    assert_eq!(applied.draining, vec![spinner, streamer]);
    stopped(one_shot).await;
    stopped(stream).await;
    within(unaffected)
        .await
        .unwrap()
        .expect("another publisher");
    let mut counts = Vec::new();
    for unload in unloads {
        let report = within(unload).await.unwrap().unwrap();
        counts.push((report.finished, report.cancelled, report.still_running));
    }
    assert_eq!(counts, [(0, 1, 0), (0, 1, 0), (1, 0, 0)]);
}

/// Lifted, the publisher is as good as before, also after a grace time that
/// ended while the key was revoked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lift_makes_the_plugins_loadable_again() {
    let node = Node::new(Duration::from_millis(50));
    let one = node.load(1, "one", "0.1.0", PROBE).await.unwrap();
    let call = node.spinning(&one, CALL_TIMEOUT_MS).await;
    node.revoke(1).await;
    stopped(call).await;
    node.registered(0).await;
    let err = node.load(1, "one", "0.1.0", PROBE).await.unwrap_err();
    assert!(err.to_string().contains("ENTANGLE-E0951"), "{err}");

    // Lifted in the file only: the set in force still refuses the load.
    let revoked = std::fs::read(node.set()).unwrap();
    std::fs::remove_file(node.set()).unwrap();
    let err = node.load(1, "one", "0.1.0", PROBE).await.unwrap_err();
    assert!(matches!(err, RuntimeError::PublisherRevoked(_)), "{err}");
    std::fs::write(node.set(), revoked).unwrap();

    let applied = node.lift(1).await;
    assert!(applied.revoked.is_empty() && applied.unloaded.is_empty());
    let one = node.load(1, "one", "0.1.0", PROBE).await.unwrap();
    node.kernel.invoke(&one, b"id", 30_000).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_set_that_cannot_be_read_changes_nothing() {
    let node = Node::new(LIMIT);
    let other = node.load(2, "other", "0.1.0", PROBE).await.unwrap();
    node.revoke(1).await;
    let good = std::fs::read(node.set()).unwrap();
    std::fs::write(node.set(), "").unwrap();
    let err = node.kernel.apply_revocations().await.unwrap_err();
    assert!(err.to_string().starts_with("ENTANGLE-E0950"), "{err}");
    assert_eq!(node.kernel.list_plugins(), vec![other]);

    // Key 1 is still revoked in the kernel: only the file accepts it again.
    std::fs::remove_file(node.set()).unwrap();
    let err = node.load(1, "one", "0.1.0", PROBE).await.unwrap_err();
    assert!(matches!(err, RuntimeError::PublisherRevoked(_)), "{err}");
    std::fs::write(node.set(), good).unwrap();
    let applied = node.kernel.apply_revocations().await.unwrap();
    assert_eq!(applied.revoked, [kp(1).fingerprint()].into());
}

/// A `plugin` component whose `migrate` hook never returns.
fn endless_migration() -> Vec<u8> {
    wat::parse_str(
        r#"(component
  (core module $m
    (memory (export "memory") 1)
    (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32) (i32.const 1024))
    (func (export "run") (param i32 i32) (result i32) unreachable)
    (func (export "migrate") (param i32 i32) (result i32) (loop $l (br $l)) unreachable))
  (core instance $i (instantiate $m))
  (type $error-variant (variant
    (case "invalid-input" string)
    (case "resource-exhausted" string)
    (case "capability-denied" string)
    (case "internal" string)))
  (export $error "plugin-error" (type $error-variant))
  (func $run (param "input" (list u8)) (result (result (list u8) (error $error)))
    (canon lift (core func $i "run") (memory (core memory $i "memory")) (realloc (core func $i "cabi_realloc"))))
  (func $migrate (param "from-version" string) (result (result (error string)))
    (canon lift (core func $i "migrate") (memory (core memory $i "memory")) (realloc (core func $i "cabi_realloc"))))
  (export "run" (func $run))
  (export "migrate" (func $migrate)))"#,
    )
    .expect("the component assembles")
}

/// The hook of a version that is being loaded runs before any list shows the
/// plugin. It is the publisher's code all the same: it is stopped like a call,
/// not at its own time limit, and the load fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_migrate_hook_of_a_revoked_publisher_is_stopped() {
    let node = Arc::new(Node::new(Duration::from_millis(100)));
    let old = node.load(1, "one", "0.1.0", PROBE).await.unwrap();
    let mut events = node.kernel.bus().subscribe();
    let loader = Arc::clone(&node);
    let wasm = endless_migration();
    let load = tokio::spawn(async move { loader.load(1, "one", "0.2.0", &wasm).await });
    within(async {
        loop {
            let event = events.recv().await.unwrap().payload;
            if event.plugin == id(1, "one", "0.2.0") && event.phase == LifecyclePhase::Registered {
                break;
            }
        }
    })
    .await;
    let applied = node.revoke(1).await;
    assert_eq!(applied.unloaded, vec![old]);
    // The hook's own limit is 30 s and would be reported as E0783.
    stopped(load).await;
    assert!(node.kernel.list_plugins().is_empty());
    node.registered(0).await;
}
