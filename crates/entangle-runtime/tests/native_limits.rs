//! The limits of native plugins from the configuration of the kernel to the
//! running process.
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use entangle_runtime::os_sandbox::cgroup::{CgroupState, GroupParent};
use entangle_runtime::{Kernel, KernelConfig, NativeConfig};
use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, TrustEntry};

#[path = "../../../tests/support/cgroup.rs"]
mod support;
use support::{eventually, processes, Delegated};

/// `tests/fixtures/limits_plugin.rs`, compiled once for each test process.
fn plugin_binary() -> &'static [u8] {
    static BIN: OnceLock<Vec<u8>> = OnceLock::new();
    BIN.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("plugin");
        let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
        let status = std::process::Command::new(rustc)
            .args(["--edition=2021", "-o"])
            .arg(&bin)
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/limits_plugin.rs"))
            .status()
            .expect("run rustc");
        assert!(status.success());
        std::fs::read(bin).unwrap()
    })
}

struct Node {
    dir: tempfile::TempDir,
    key: IdentityKeyPair,
}

impl Node {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            key: IdentityKeyPair::generate(),
        }
    }

    /// A signed package whose manifest ends with `extra`.
    fn package(&self, name: &str, extra: &str) -> PathBuf {
        let dir = self.dir.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = format!(
            "[plugin]\nid = \"{}/{name}@0.1.0\"\nversion = \"0.1.0\"\ntier = 5\n\
             runtime = \"native\"\n\n[capabilities]\n{extra}",
            self.key.fingerprint_hex()
        );
        let bin = plugin_binary();
        std::fs::write(dir.join("entangle.toml"), &manifest).unwrap();
        std::fs::write(dir.join("plugin.bin"), bin).unwrap();
        let bundle = sign_artifact(bin, manifest.as_bytes(), &self.key);
        std::fs::write(
            dir.join("plugin.bin.sig"),
            toml::to_string(&bundle).unwrap(),
        )
        .unwrap();
        dir
    }

    fn kernel(&self, native: NativeConfig) -> Kernel {
        let mut keyring = Keyring::new();
        keyring.add(TrustEntry {
            fingerprint: self.key.fingerprint(),
            public_key: *self.key.public().as_bytes(),
            publisher_name: "limits".into(),
            added_at: 0,
            note: String::new(),
        });
        let config = KernelConfig {
            native: NativeConfig {
                staging_dir: Some(self.dir.path().join("staging")),
                ..native
            },
            ..KernelConfig::default()
        };
        Kernel::new(config, keyring).unwrap()
    }
}

async fn ask(kernel: &Kernel, id: &entangle_types::plugin_id::PluginId, request: &str) -> u64 {
    let out = kernel.invoke(id, request.as_bytes(), 60_000).await;
    let out = out.unwrap_or_else(|e| panic!("{request}: {e}"));
    String::from_utf8(out).unwrap().parse().unwrap()
}

/// `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE`.
const CPU: u32 = 0;
const ADDRESS_SPACE: u32 = 9;
const FILE_SIZE: u32 = 1;

#[tokio::test(flavor = "multi_thread")]
async fn the_limits_of_the_node_reach_the_process() {
    let node = Node::new();
    let kernel = node.kernel(NativeConfig {
        memory_limit_bytes: Some(700 << 20),
        max_processes: Some(9),
        max_file_bytes: Some(3 << 20),
        ..NativeConfig::default()
    });
    let id = kernel
        .load_plugin_from_dir(&node.package("plain", ""))
        .await
        .unwrap();
    let as_limit = ask(&kernel, &id, &format!("getrlimit:{ADDRESS_SPACE}")).await;
    assert_eq!(as_limit, 700 << 20);
    let file_limit = ask(&kernel, &id, &format!("getrlimit:{FILE_SIZE}")).await;
    assert_eq!(file_limit, 3 << 20);
    if kernel.native_sandbox(&id).unwrap().nproc {
        assert_eq!(ask(&kernel, &id, "threads:20").await, 8);
    } else {
        // Root, and no group with the pids controller.
        assert_eq!(ask(&kernel, &id, "threads:20").await, 20);
    }
}

/// The manifest lowers the limits of the node and cannot raise them.
#[tokio::test(flavor = "multi_thread")]
async fn the_manifest_makes_the_limits_tighter() {
    let node = Node::new();
    let kernel = node.kernel(NativeConfig::default());
    let table = "\n[limits]\nmemory-mb = 600\nmax-file-mb = 1048576\ncpu-time-secs = 3\n\
                 max-processes = 4\n";
    let id = kernel
        .load_plugin_from_dir(&node.package("modest", table))
        .await
        .unwrap();
    let limit = |n: u32| format!("getrlimit:{n}");
    assert_eq!(ask(&kernel, &id, &limit(ADDRESS_SPACE)).await, 600 << 20);
    assert_eq!(ask(&kernel, &id, &limit(FILE_SIZE)).await, 4096 << 20);
    // The deadline of these calls is a minute.
    assert_eq!(ask(&kernel, &id, &limit(CPU)).await, 3);
    let started = ask(&kernel, &id, "threads:20").await;
    let nproc = kernel.native_sandbox(&id).unwrap().nproc;
    assert_eq!(started, if nproc { 3 } else { 20 });

    for (name, table) in [
        ("zero", "\n[limits]\nmax-processes = 0\n"),
        ("typo", "\n[limits]\nmax_processes = 5\n"),
    ] {
        let err = kernel
            .load_plugin_from_dir(&node.package(name, table))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("ENTANGLE-E0967"), "{err}");
    }
    assert_eq!(kernel.list_plugins(), [id]);
}

/// Each call has a group, which is gone after the call; and when no group can
/// be made there is no call.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_runs_in_a_group_or_not_at_all() {
    let Some(test) = Delegated::new() else { return };
    let node = Node::new();
    let kernel = Arc::new(node.kernel(NativeConfig {
        groups: CgroupState::Ready(GroupParent::open(&test.dir).unwrap()),
        ..NativeConfig::default()
    }));
    let id = kernel
        .load_plugin_from_dir(&node.package("grouped", ""))
        .await
        .unwrap();
    assert!(test.groups().is_empty(), "a load needs no group");
    let running = tokio::spawn({
        let (kernel, id) = (kernel.clone(), id.clone());
        async move { ask(&kernel, &id, "sleep:1500").await }
    });
    eventually("the plugin runs in a group", || {
        test.groups()
            .first()
            .is_some_and(|g| processes(&test.dir.join(g)).len() == 1)
    });
    assert_eq!(running.await.unwrap(), 1500);
    assert!(test.groups().is_empty(), "{:?}", test.groups());

    std::fs::remove_dir(&test.dir).unwrap();
    let err = kernel.invoke(&id, b"sleep:0", 60_000).await.unwrap_err();
    assert!(err.to_string().contains("ENTANGLE-E0969"), "{err}");
}

/// What a kernel with `groups` logs when it loads two plugins.
async fn log_of_two_loads(groups: CgroupState) -> String {
    #[derive(Clone, Default)]
    struct Out(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Out {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let out = Out::default();
    let writer = out.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let node = Node::new();
    let kernel = node.kernel(NativeConfig {
        groups,
        ..NativeConfig::default()
    });
    for name in ["one", "two"] {
        kernel
            .load_plugin_from_dir(&node.package(name, ""))
            .await
            .unwrap();
    }
    let log = out.0.lock().unwrap().clone();
    String::from_utf8(log).unwrap()
}

/// One warning that says what is limited and why not more, and a note on every
/// plugin whose processes are not limited.
#[tokio::test]
async fn the_log_says_once_what_is_limited() {
    let log = log_of_two_loads(CgroupState::Unavailable("nobody gave us one".into())).await;
    let lines: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("limits of native plugins"))
        .collect();
    assert_eq!(lines.len(), 1, "{log}");
    assert!(lines[0].contains("WARN"), "{log}");
    assert!(lines[0].contains("no cgroup: nobody gave us one"), "{log}");
    assert!(lines[0].contains("NOT for all files together"), "{log}");
    let limited = entangle_sandbox::probe().nproc_per_namespace;
    let notes = log
        .lines()
        .filter(|l| l.contains("number of processes NOT limited"))
        .count();
    assert_eq!(notes, if limited { 0 } else { 2 }, "{log}");

    // A group without its controllers is no full limit either.
    let Some(test) = Delegated::new() else { return };
    let parent = GroupParent::open(&test.dir).unwrap();
    if parent.controllers().pids {
        return;
    }
    let log = log_of_two_loads(CgroupState::Ready(parent)).await;
    let line = log
        .lines()
        .find(|l| l.contains("limits of native plugins"))
        .unwrap();
    assert!(line.contains("WARN"), "{log}");
    assert!(line.contains("the cgroup has no pids controller"), "{log}");
    assert!(
        line.contains("the cgroup has no memory controller"),
        "{log}"
    );
}
