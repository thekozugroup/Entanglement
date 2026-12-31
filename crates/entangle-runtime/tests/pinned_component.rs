//! Which artifact runs, what it imports, and what a run can observe: a call
//! may name the component that must run (`ENTANGLE-E0214`), a loaded plugin
//! reports the functions it imports, and a `Deterministic` run gets a hash
//! seed that depends only on its input (spec §7.5).

use entangle_host::stream_port;
use entangle_runtime::{Kernel, KernelConfig, LifecyclePhase, RuntimeError};
use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, TrustEntry};
use entangle_types::peer_id::PeerId;
use entangle_types::plugin_id::PluginId;
use entangle_types::task::{IntegrityPolicy, OneShotTask};
use std::sync::Arc;
use std::time::Duration;

const HELLO: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/hello-pong.wasm");
const STRESS: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/stress.wasm");
const CAPS: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/caps-probe.wasm");
const PROBE: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/lifecycle-probe.wasm");
const STREAM: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/stream-caps-probe.wasm");

/// A `plugin` component whose `run` returns 24 bytes: the two numbers of
/// `wasi:random/insecure-seed`, then how many environment variables and how
/// many arguments it sees.
fn observer() -> Vec<u8> {
    wat::parse_str(
        r#"(component
  (import "entangle:plugin/types@0.1.0" (instance $types
    (type $e (variant (case "invalid-input" string) (case "resource-exhausted" string)
      (case "capability-denied" string) (case "internal" string)))
    (export "plugin-error" (type (eq $e)))))
  (alias export $types "plugin-error" (type $plugin-error))
  (import "wasi:random/insecure-seed@0.2.0" (instance $random
    (export "insecure-seed" (func (result (tuple u64 u64))))))
  (import "wasi:cli/environment@0.2.0" (instance $cli
    (export "get-environment" (func (result (list (tuple string string)))))
    (export "get-arguments" (func (result (list string))))))
  (core module $mem
    (memory (export "memory") 1)
    (global $next (mut i32) (i32.const 1024))
    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
      (local $p i32)
      (local.set $p (i32.and (i32.add (global.get $next) (i32.const 7)) (i32.const -8)))
      (global.set $next (i32.add (local.get $p) (local.get 3)))
      (local.get $p)))
  (core instance $mem (instantiate $mem))
  (alias core export $mem "memory" (core memory $memory))
  (alias core export $mem "realloc" (core func $realloc))
  (core func $seed (canon lower (func $random "insecure-seed") (memory $memory)))
  (core func $env (canon lower (func $cli "get-environment")
    (memory $memory) (realloc $realloc)))
  (core func $args (canon lower (func $cli "get-arguments")
    (memory $memory) (realloc $realloc)))
  (core module $main
    (import "h" "memory" (memory 1))
    (import "h" "seed" (func $seed (param i32)))
    (import "h" "env" (func $env (param i32)))
    (import "h" "args" (func $args (param i32)))
    (func (export "run") (param i32 i32) (result i32)
      (call $seed (i32.const 16))
      (call $env (i32.const 64))
      (i32.store (i32.const 32) (i32.load (i32.const 68)))
      (call $args (i32.const 64))
      (i32.store (i32.const 36) (i32.load (i32.const 68)))
      (i32.store (i32.const 100) (i32.const 16))
      (i32.store (i32.const 104) (i32.const 24))
      (i32.const 96)))
  (core instance $host
    (export "memory" (memory $memory))
    (export "seed" (func $seed))
    (export "env" (func $env))
    (export "args" (func $args)))
  (core instance $main (instantiate $main (with "h" (instance $host))))
  (func (export "run") (param "input" (list u8))
    (result (result (list u8) (error $plugin-error)))
    (canon lift (core func $main "run") (memory $memory) (realloc $realloc))))"#,
    )
    .expect("the component assembles")
}

struct Node {
    tmp: tempfile::TempDir,
    key: IdentityKeyPair,
    kernel: Arc<Kernel>,
}

fn kernel_for(key: &IdentityKeyPair, config: KernelConfig) -> Arc<Kernel> {
    let mut keyring = Keyring::new();
    keyring.add(TrustEntry {
        fingerprint: key.fingerprint(),
        public_key: *key.public().as_bytes(),
        publisher_name: "pinned".into(),
        added_at: 0,
        note: String::new(),
    });
    Arc::new(Kernel::new(config, keyring).expect("kernel"))
}

impl Node {
    fn new() -> Self {
        let key = IdentityKeyPair::generate();
        Self {
            tmp: tempfile::tempdir().unwrap(),
            kernel: kernel_for(&key, KernelConfig::default()),
            key,
        }
    }

    fn package(&self, version: &str, wasm: &[u8]) -> std::path::PathBuf {
        let dir = self.tmp.path().join(version);
        std::fs::create_dir_all(&dir).unwrap();
        let id = format!("{}/x@{version}", self.key.fingerprint_hex());
        let manifest = format!(
            "[plugin]\nid = \"{id}\"\nversion = \"{version}\"\ntier = 1\nruntime = \"wasm\"\n"
        );
        std::fs::write(dir.join("entangle.toml"), &manifest).unwrap();
        std::fs::write(dir.join("plugin.wasm"), wasm).unwrap();
        let signature = sign_artifact(wasm, manifest.as_bytes(), &self.key);
        std::fs::write(
            dir.join("plugin.wasm.sig"),
            toml::to_string(&signature).unwrap(),
        )
        .unwrap();
        dir
    }

    async fn load(&self, version: &str, wasm: &[u8]) -> PluginId {
        self.kernel
            .load_plugin_from_dir(&self.package(version, wasm))
            .await
            .expect("loads")
    }

    fn imports(&self, id: &PluginId) -> Vec<String> {
        self.kernel.loaded_source(id).expect("loaded").imports
    }
}

fn digest(wasm: &[u8]) -> [u8; 32] {
    *blake3::hash(wasm).as_bytes()
}

fn me() -> PeerId {
    PeerId::from_public_key_bytes(&[1; 32])
}

fn refused(result: Result<impl std::fmt::Debug, RuntimeError>) {
    match result {
        Err(e @ RuntimeError::ComponentMismatch { .. }) => {
            assert!(e.to_string().starts_with("ENTANGLE-E0214"), "{e}");
            assert!(!e.is_plugin_failure());
        }
        other => panic!("expected E0214, got {other:?}"),
    }
}

#[tokio::test]
async fn every_way_to_run_a_plugin_refuses_another_component() {
    let node = Node::new();
    let id = node.load("1.0.0", HELLO).await;
    let mut events = node.kernel.bus().subscribe();
    let wrong = Some([9; 32]);

    refused(node.kernel.invoke_pinned(&id, b"x", 5_000, wrong).await);
    let mut task = OneShotTask::with_defaults(id.clone(), b"x".to_vec());
    task.component = wrong;
    refused(node.kernel.invoke_once(&task).await);
    for policy in [
        IntegrityPolicy::None,
        IntegrityPolicy::TrustedExecutor {
            allowlist: vec![me()],
        },
        IntegrityPolicy::Deterministic { replicas: 1 },
        IntegrityPolicy::Deterministic { replicas: 3 },
    ] {
        task.integrity = policy;
        refused(node.kernel.invoke_with_integrity(&task, me()).await);
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), events.recv())
            .await
            .is_err(),
        "the plugin was not activated by a refused call"
    );

    // The right digest runs, and every way reports what ran.
    task.component = Some(digest(HELLO));
    for replicas in [1, 3] {
        task.integrity = IntegrityPolicy::Deterministic { replicas };
        let out = node.kernel.invoke_with_integrity(&task, me()).await;
        let out = out.expect("runs");
        assert_eq!(out.output, b"Hello, x!");
        assert_eq!(out.component, digest(HELLO));
    }

    let stream = Node::new();
    let id = stream.load("1.0.0", STREAM).await;
    let (port, _driver) = stream_port(4);
    refused(
        stream
            .kernel
            .invoke_stream_pinned(&id, b"", port, 5_000, wrong)
            .await,
    );
}

#[tokio::test]
async fn after_a_hot_reload_the_pin_names_the_version_that_answers() {
    let node = Node::new();
    let old = node.load("1.0.0", HELLO).await;
    node.load("1.1.0", PROBE).await;
    refused(
        node.kernel
            .invoke_pinned(&old, b"id", 5_000, Some(digest(HELLO)))
            .await,
    );
    let out = node
        .kernel
        .invoke_pinned(&old, b"id", 5_000, Some(digest(PROBE)))
        .await
        .expect("the new version answers under the old id");
    assert_eq!(out.component, digest(PROBE));
}

/// The digest is that of the version a call runs on, also when a reload
/// replaces the version while the call runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_reports_the_version_it_ran_on() {
    let node = Node::new();
    let id = node.load("1.0.0", STRESS).await;
    let mut events = node.kernel.bus().subscribe();
    let kernel = Arc::clone(&node.kernel);
    let called = id.clone();
    let call = tokio::spawn(async move {
        kernel
            .invoke_pinned(&called, b"spin:1500", 60_000, None)
            .await
    });
    loop {
        let event = events.recv().await.expect("an event");
        if event.payload.phase == LifecyclePhase::Activated {
            break;
        }
    }
    node.load("1.1.0", HELLO).await;
    let out = call.await.unwrap().expect("the call ends on its version");
    assert_eq!(out.component, digest(STRESS));
    let next = node.kernel.invoke_pinned(&id, b"x", 5_000, None).await;
    assert_eq!(next.expect("runs").component, digest(HELLO));
}

#[tokio::test]
async fn the_imported_functions_of_a_plugin_are_known() {
    let node = Node::new();
    let id = node.load("1.0.0", STRESS).await;
    let imports = node.imports(&id);
    assert!(
        imports.contains(&"wasi:clocks/monotonic-clock#now".to_owned()),
        "{imports:?}"
    );

    // Types alone do not count: this one names the clock interfaces only for
    // the types of its file and poll functions.
    let node = Node::new();
    let id = node.load("1.0.0", CAPS).await;
    let imports = node.imports(&id);
    assert!(
        imports.iter().any(|i| i.starts_with("wasi:sockets/")),
        "{imports:?}"
    );
    assert!(
        !imports.iter().any(|i| i.starts_with("wasi:clocks/")),
        "{imports:?}"
    );

    let node = Node::new();
    let id = node.load("1.0.0", &observer()).await;
    assert_eq!(
        node.imports(&id),
        [
            "wasi:cli/environment#get-arguments",
            "wasi:cli/environment#get-environment",
            "wasi:random/insecure-seed#insecure-seed",
        ]
    );
}

#[tokio::test]
async fn the_imports_are_known_for_a_component_from_the_aot_cache() {
    let node = Node::new();
    let dir = node.package("1.0.0", STRESS);
    let mut seen = Vec::new();
    for _ in 0..2 {
        let kernel = kernel_for(
            &node.key,
            KernelConfig {
                aot_cache: Some(entangle_runtime::AotCacheConfig::new(
                    node.tmp.path().join("aot"),
                )),
                ..KernelConfig::default()
            },
        );
        let id = kernel.load_plugin_from_dir(&dir).await.expect("loads");
        seen.push(kernel.loaded_source(&id).expect("loaded").imports);
    }
    assert!(!seen[0].is_empty());
    assert_eq!(seen[0], seen[1]);
}

/// Every plugin built with the Rust standard library imports
/// `wasi:cli/environment`, so it does not make a plugin non-deterministic
/// here. That holds only while a plugin sees nothing of the daemon's
/// environment.
#[tokio::test]
async fn a_plugin_sees_no_environment_and_no_arguments() {
    let node = Node::new();
    assert!(std::env::vars_os().count() > 0);
    let id = node.load("1.0.0", &observer()).await;
    let out = node.kernel.invoke(&id, b"", 5_000).await.expect("runs");
    assert_eq!(out[16..], [0; 8], "environment variables, arguments");
}

#[tokio::test]
async fn a_deterministic_run_takes_its_hash_seed_from_the_input() {
    let (a, b) = (Node::new(), Node::new());
    let mut seeds = Vec::new();
    for node in [&a, &b] {
        let id = node.load("1.0.0", &observer()).await;
        let mut task = OneShotTask::with_defaults(id, b"one input".to_vec());
        task.integrity = IntegrityPolicy::Deterministic { replicas: 2 };
        seeds.push(node.kernel.invoke_with_integrity(&task, me()).await);
        task.input = b"another input".to_vec();
        seeds.push(node.kernel.invoke_once(&task).await);
    }
    let seeds: Vec<Vec<u8>> = seeds.into_iter().map(|s| s.expect("runs").output).collect();
    assert_eq!(seeds[0], seeds[2], "one input, two nodes");
    assert_ne!(seeds[0], seeds[1], "two inputs");
    assert_eq!(seeds[1], seeds[3]);

    // Without the policy the seed stays random.
    let id = a.kernel.list_plugins().remove(0);
    let task = OneShotTask::with_defaults(id, b"one input".to_vec());
    let mut random = Vec::new();
    for _ in 0..2 {
        random.push(a.kernel.invoke_once(&task).await.expect("runs").output);
    }
    assert_ne!(random[0], random[1]);
}
