//! End-to-end for tier-5 native plugins: build `examples/native-echo` with
//! cargo, sign it, load it through the kernel, and invoke it under the real
//! OS sandbox this host offers.
//!
//! Linux-only: the macOS Seatbelt path is smoke-tested in
//! `entangle-sandbox/tests/seatbelt_smoke.rs`.
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use entangle_broker::{AuditKind, PolicyError};
use entangle_host::{ArtifactKind, DeclaredRuntime, HostError};
use entangle_runtime::{Kernel, KernelConfig, NativeConfig, RuntimeError};
use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, RevocationSet, TrustEntry};
use entangle_types::capability::{CapabilityKind, StorageMode, StorageScope};
use entangle_types::tier::Tier;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root")
        .to_path_buf()
}

/// Build the example once per test binary (debug profile, separate target
/// dir so it never contends with the workspace build lock).
fn native_echo_binary() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let root = workspace_root();
        let target_dir = root.join("target").join("native-examples");
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
        let status = std::process::Command::new(cargo)
            .args(["build", "--quiet", "--manifest-path"])
            .arg(root.join("examples/native-echo/Cargo.toml"))
            .arg("--target-dir")
            .arg(&target_dir)
            .status()
            .expect("run cargo build for examples/native-echo");
        assert!(status.success(), "building examples/native-echo failed");
        let bin = target_dir.join("debug").join("entangle-native-echo");
        assert!(bin.is_file(), "missing {}", bin.display());
        bin
    })
}

fn keyring_for(kp: &IdentityKeyPair) -> Keyring {
    let mut kr = Keyring::new();
    kr.add(TrustEntry {
        fingerprint: kp.fingerprint(),
        public_key: *kp.public().as_bytes(),
        publisher_name: "native-e2e".into(),
        added_at: 0,
        note: String::new(),
    });
    kr
}

/// Write a signed package; returns the plugin id.
fn write_package(
    dir: &Path,
    kp: &IdentityKeyPair,
    artifact: &[u8],
    artifact_name: &str,
    tier: u8,
    runtime: &str,
    caps: &str,
) -> String {
    let id = format!("{}/native-echo@0.1.0", kp.fingerprint_hex());
    let manifest = format!(
        "[plugin]\nid = \"{id}\"\nversion = \"0.1.0\"\ntier = {tier}\nruntime = \"{runtime}\"\n\
         description = \"e2e\"\n\n[capabilities]\n{caps}\n"
    );
    std::fs::write(dir.join("entangle.toml"), &manifest).unwrap();
    std::fs::write(dir.join(artifact_name), artifact).unwrap();
    let bundle = sign_artifact(artifact, manifest.as_bytes(), kp);
    std::fs::write(
        dir.join(format!("{artifact_name}.sig")),
        toml::to_string(&bundle).unwrap(),
    )
    .unwrap();
    id
}

struct Env {
    _tmp: tempfile::TempDir,
    pkg: PathBuf,
    data: PathBuf,
    staging: PathBuf,
}

fn env() -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let pkg = tmp.path().join("pkg");
    let data = tmp.path().join("data");
    let staging = tmp.path().join("staging");
    std::fs::create_dir_all(&pkg).unwrap();
    Env {
        pkg,
        data,
        staging,
        _tmp: tmp,
    }
}

fn config(e: &Env, max_tier: Tier) -> KernelConfig {
    KernelConfig {
        max_tier_allowed: max_tier,
        native: NativeConfig {
            data_dir: Some(e.data.clone()),
            staging_dir: Some(e.staging.clone()),
            ..NativeConfig::default()
        },
        ..KernelConfig::default()
    }
}

fn kernel(e: &Env, kp: &IdentityKeyPair, max_tier: Tier) -> Kernel {
    Kernel::new(config(e, max_tier), keyring_for(kp)).unwrap()
}

fn entries(dir: &Path) -> usize {
    std::fs::read_dir(dir).map(|d| d.count()).unwrap_or(0)
}

const STORAGE: &str = "\"storage.local\" = { scope = \"plugin\" }";

#[tokio::test(flavor = "multi_thread")]
async fn native_plugin_loads_and_invokes_through_the_kernel() {
    let kp = IdentityKeyPair::generate();
    let e = env();
    let bin = std::fs::read(native_echo_binary()).unwrap();
    write_package(&e.pkg, &kp, &bin, "plugin.bin", 5, "native", STORAGE);
    let k = kernel(&e, &kp, Tier::Native);

    let id = k.load_plugin_from_dir(&e.pkg).await.expect("native load");
    assert_eq!(k.list_plugins(), vec![id.clone()]);

    // The sandbox that will be engaged is the full one on this host, and the
    // plugin has no network (it was not granted any).
    let plan = k
        .native_sandbox(&id)
        .expect("native plugin has a sandbox plan");
    // Not degraded wherever the host offers the full set of layers. Below
    // Landlock ABI 6 (CI's ubuntu-24.04 kernel) signals are not scoped, and a
    // host without seccomp leaves Unix sockets unfiltered: the plan must then
    // say "reduced", and it does.
    let host = entangle_sandbox::probe();
    // bubblewrap, which is used only without Landlock or below ABI 3, isolates
    // signals too.
    let full_host = match host.landlock_abi {
        Some(abi) if abi >= 3 => abi >= 6 && host.seccomp,
        _ => matches!(
            plan.mechanism,
            entangle_sandbox::Mechanism::Bubblewrap { .. }
        ),
    };
    assert_eq!(plan.is_degraded(), !full_host, "{}", plan.describe());
    assert_eq!(
        plan.network,
        entangle_sandbox::NetworkIsolation::Denied,
        "{}",
        plan.describe()
    );

    // The capability was granted through the broker (audited).
    let grants = k.broker().snapshot_grants(&id);
    assert_eq!(grants.len(), 1);
    assert_eq!(
        grants[0].kind,
        CapabilityKind::StorageLocal {
            scope: StorageScope::Plugin,
            mode: StorageMode::Rw,
        }
    );

    // The binary is staged privately, not run from the package directory.
    assert_eq!(entries(&e.staging), 1);

    let out = k
        .invoke(&id, b"hello sandbox", 10_000)
        .await
        .expect("invoke");
    assert_eq!(out, b"hello sandbox");
    let out = k
        .invoke(&id, &[0, 159, 255], 10_000)
        .await
        .expect("binary invoke");
    assert_eq!(out, vec![0, 159, 255]);

    // It wrote inside its own storage scope — and only there.
    let own = e
        .data
        .join("plugins")
        .join(kp.fingerprint_hex())
        .join("native-echo");
    assert_eq!(std::fs::read_to_string(own.join("requests")).unwrap(), "2");

    // Revoking the grant its sandbox was built from refuses further
    // invocations (the profile cannot shed it) until the plugin is reloaded.
    assert_eq!(k.inventory().len(), 1);
    k.revoke_capability(&id, "storage.local").unwrap();
    let err = k.invoke(&id, b"after revoke", 10_000).await.unwrap_err();
    assert!(err.to_string().contains("ENTANGLE-E0125"), "{err}");
    assert!(k.inventory().is_empty(), "peers are not told of it either");
    assert!(!k.serves(&id, "plugin"));
    assert_eq!(
        std::fs::read_to_string(own.join("requests")).unwrap(),
        "2",
        "a refused invocation never ran"
    );

    k.unload(&id).await.unwrap();
    assert!(k.list_plugins().is_empty());
    assert!(k.broker().snapshot_grants(&id).is_empty());
    assert_eq!(entries(&e.staging), 0, "staging copy removed on unload");
}

#[tokio::test(flavor = "multi_thread")]
async fn declared_native_but_artifact_is_wasm_is_rejected_without_state() {
    let kp = IdentityKeyPair::generate();
    let e = env();
    let wasm =
        std::fs::read(workspace_root().join("crates/entangle-host/tests/fixtures/hello-pong.wasm"))
            .unwrap();
    write_package(&e.pkg, &kp, &wasm, "plugin.bin", 5, "native", "");
    let k = kernel(&e, &kp, Tier::Native);

    let err = k.load_plugin_from_dir(&e.pkg).await.unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::Host(HostError::RuntimeKindMismatch {
                declared: DeclaredRuntime::Native,
                observed: ArtifactKind::WasmComponent
            })
        ),
        "{err}"
    );
    assert!(k.list_plugins().is_empty());
    assert_eq!(entries(&e.staging), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn wasm_manifest_shipping_a_native_binary_is_rejected() {
    let kp = IdentityKeyPair::generate();
    let e = env();
    let bin = std::fs::read(native_echo_binary()).unwrap();
    // Named plugin.wasm, declared wasm, tier 1 — but it is an ELF.
    write_package(&e.pkg, &kp, &bin, "plugin.wasm", 1, "wasm", "");
    let k = kernel(&e, &kp, Tier::Native);
    let err = k.load_plugin_from_dir(&e.pkg).await.unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::Host(HostError::RuntimeKindMismatch {
                declared: DeclaredRuntime::Wasm,
                observed: ArtifactKind::Elf
            })
        ),
        "{err}"
    );
    assert!(k.list_plugins().is_empty());
}

/// `max_tier_allowed = 4` is the one config line that disables tier-5
/// plugins: refused before signature work, grants, or any file write.
#[tokio::test(flavor = "multi_thread")]
async fn tier_ceiling_refuses_native_before_any_state_exists() {
    let kp = IdentityKeyPair::generate();
    let e = env();
    let bin = std::fs::read(native_echo_binary()).unwrap();
    write_package(&e.pkg, &kp, &bin, "plugin.bin", 5, "native", STORAGE);
    let k = kernel(&e, &kp, Tier::Privileged);

    let err = k.load_plugin_from_dir(&e.pkg).await.unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::Broker(entangle_broker::BrokerError::Policy(
                PolicyError::TierAboveCeiling {
                    plugin: Tier::Native,
                    ceiling: Tier::Privileged
                }
            ))
        ),
        "{err}"
    );
    assert!(err.to_string().contains("ENTANGLE-E0043"), "{err}");
    assert!(k.list_plugins().is_empty());
    assert!(k.broker().audit_log().is_empty(), "no broker events");
    assert!(!e.staging.exists(), "nothing staged");
    assert!(!e.data.exists(), "no storage scope created");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_native_binary_altered_after_signing_is_rejected() {
    let kp = IdentityKeyPair::generate();
    let e = env();
    let mut bin = std::fs::read(native_echo_binary()).unwrap();
    write_package(&e.pkg, &kp, &bin, "plugin.bin", 5, "native", "");
    let last = bin.len() - 1;
    bin[last] ^= 0xFF;
    std::fs::write(e.pkg.join("plugin.bin"), &bin).unwrap();
    let k = kernel(&e, &kp, Tier::Native);
    let err = k.load_plugin_from_dir(&e.pkg).await.unwrap_err();
    assert!(matches!(err, RuntimeError::Signing(_)), "{err}");
    assert!(!e.staging.exists());
    assert!(!k
        .broker()
        .audit_log()
        .snapshot()
        .iter()
        .any(|ev| ev.kind() == AuditKind::PluginRegistered));
}

/// A share name is one directory under `<data>/shares`. A signed manifest
/// naming `/` or `../..` (the daemon's config directory, holding its identity
/// key and keyring) must be refused at load — before any grant, staging copy
/// or directory exists — not turned into a Landlock rule on that path.
#[tokio::test(flavor = "multi_thread")]
async fn a_share_name_outside_the_shares_directory_is_refused_at_load() {
    for (caps, label) in [
        ("\"storage.share./\" = { mode = \"rw\" }", "/"),
        ("\"storage.share.../..\" = { mode = \"ro\" }", "../.."),
        ("\"storage.share..\" = { mode = \"rw\" }", "."),
    ] {
        let kp = IdentityKeyPair::generate();
        let e = env();
        // The manifest is refused before the artifact is examined.
        write_package(
            &e.pkg,
            &kp,
            b"\x7fELF\x02\x01\x01",
            "plugin.bin",
            5,
            "native",
            caps,
        );
        let k = kernel(&e, &kp, Tier::Native);
        match k.load_plugin_from_dir(&e.pkg).await {
            Ok(id) => panic!(
                "share {label:?} loaded; grants {:?}, sandbox profile {:?}",
                k.broker().snapshot_grants(&id),
                k.native_sandbox(&id).map(|p| p.describe())
            ),
            Err(err) => assert!(err.to_string().contains("share name"), "{label}: {err}"),
        }
        assert!(k.list_plugins().is_empty());
        assert!(
            k.broker().audit_log().is_empty(),
            "{label}: no broker events"
        );
        assert!(!e.staging.exists(), "{label}: nothing staged");
        assert!(!e.data.exists(), "{label}: no storage scope created");
    }
}

/// `p` (absolute) spelled relative to the current working directory, e.g.
/// `../../../../tmp/.tmpXYZ/pkg`, without changing the process-wide cwd.
fn relative_to_cwd(p: &Path) -> PathBuf {
    let cwd = std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap();
    let mut rel = PathBuf::new();
    for _ in cwd.components().skip(1) {
        rel.push("..");
    }
    rel.join(p.strip_prefix("/").unwrap())
}

/// A package directory, data directory or staging root given relative to
/// the daemon's working directory (`entangle plugins load h/.entangle/...`,
/// a relative `$HOME`) must yield a plugin that runs — not one that loads,
/// is listed and holds its grants, then fails every invocation with
/// `ENTANGLE-E0704: path ... is not absolute`.
#[tokio::test(flavor = "multi_thread")]
async fn a_plugin_loaded_through_relative_paths_invokes() {
    let kp = IdentityKeyPair::generate();
    let e = env();
    let bin = std::fs::read(native_echo_binary()).unwrap();
    write_package(&e.pkg, &kp, &bin, "plugin.bin", 5, "native", STORAGE);
    let root = std::fs::canonicalize(e._tmp.path()).unwrap();
    let k = Kernel::new(
        KernelConfig {
            native: NativeConfig {
                data_dir: Some(relative_to_cwd(&root.join("data"))),
                staging_dir: Some(relative_to_cwd(&root.join("staging"))),
                ..NativeConfig::default()
            },
            ..KernelConfig::default()
        },
        keyring_for(&kp),
    )
    .unwrap();
    let rel_pkg = relative_to_cwd(&root.join("pkg"));
    assert!(
        rel_pkg.is_relative() && rel_pkg.is_dir(),
        "{}",
        rel_pkg.display()
    );

    let id = k.load_plugin_from_dir(&rel_pkg).await.expect("load");
    let out = k
        .invoke(&id, b"relative", 10_000)
        .await
        .expect("a plugin that loaded must also run");
    assert_eq!(out, b"relative");
    // Its scope landed where the absolute configuration would put it.
    let own = e
        .data
        .join("plugins")
        .join(kp.fingerprint_hex())
        .join("native-echo");
    assert_eq!(std::fs::read_to_string(own.join("requests")).unwrap(), "1");
    k.unload(&id).await.unwrap();
}

/// Set (to a scratch root) only when
/// `stale_staging_copies_are_swept_when_a_kernel_starts` re-runs this test
/// binary as a child process.
const STAGE_AND_EXIT: &str = "ENTANGLE_E2E_STAGE_AND_EXIT";

/// Child-process half of `stale_staging_copies_are_swept_when_a_kernel_starts`.
/// With [`STAGE_AND_EXIT`] set it loads a native plugin, staging it under
/// `<root>/staging`, and exits without unloading — as a SIGKILLed or
/// OOM-killed daemon would: no destructor runs, and the OS releases whatever
/// the process held. Without the variable (every ordinary run) it does
/// nothing.
#[tokio::test(flavor = "multi_thread")]
async fn child_loads_a_native_plugin_then_exits_without_unloading() {
    let Some(root) = std::env::var_os(STAGE_AND_EXIT).map(PathBuf::from) else {
        return;
    };
    let kp = IdentityKeyPair::generate();
    let pkg = root.join("child-pkg");
    std::fs::create_dir_all(&pkg).unwrap();
    // Loading stages the bytes; they are never executed here.
    write_package(
        &pkg,
        &kp,
        b"\x7fELF\x02\x01\x01",
        "plugin.bin",
        5,
        "native",
        "",
    );
    let k = Kernel::new(
        KernelConfig {
            native: NativeConfig {
                data_dir: Some(root.join("data")),
                staging_dir: Some(root.join("staging")),
                ..NativeConfig::default()
            },
            ..KernelConfig::default()
        },
        keyring_for(&kp),
    )
    .unwrap();
    k.load_plugin_from_dir(&pkg).await.expect("child load");
    std::process::exit(0);
}

/// A daemon killed with plugins loaded leaves each staged binary behind.
/// The next kernel to start on that staging root — the daemon restarting,
/// or the CLI's local kernel, which shares `~/.entangle/native` with a
/// running daemon — removes those copies, and only those: a copy a live
/// kernel is using stays and keeps running.
#[tokio::test(flavor = "multi_thread")]
async fn stale_staging_copies_are_swept_when_a_kernel_starts() {
    let kp = IdentityKeyPair::generate();
    let e = env();
    let bin = std::fs::read(native_echo_binary()).unwrap();
    write_package(&e.pkg, &kp, &bin, "plugin.bin", 5, "native", "");

    // A kernel that stays up with a plugin loaded …
    let live = kernel(&e, &kp, Tier::Native);
    let id = live.load_plugin_from_dir(&e.pkg).await.expect("load");
    assert_eq!(entries(&e.staging), 1);

    // … and a process that staged into the same root and was killed.
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "child_loads_a_native_plugin_then_exits_without_unloading",
            "--nocapture",
        ])
        .env(STAGE_AND_EXIT, e._tmp.path())
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "child failed: {}\n{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    assert_eq!(
        entries(&e.staging),
        2,
        "the killed process left its staged copy behind"
    );

    // The next kernel to start on that root sweeps the dead copy only.
    let _next = kernel(&e, &kp, Tier::Native);
    assert_eq!(
        entries(&e.staging),
        1,
        "the copy of the process that died is removed; the live one stays"
    );
    let out = live
        .invoke(&id, b"still staged", 10_000)
        .await
        .expect("the live kernel's staged copy was kept");
    assert_eq!(out, b"still staged");
    live.unload(&id).await.unwrap();
    assert_eq!(entries(&e.staging), 0);
}

/// Compile a one-file native plugin that needs no crate.
fn compile(dir: &Path, name: &str, code: &str) -> Vec<u8> {
    let source = dir.join(format!("{name}.rs"));
    std::fs::write(&source, code).unwrap();
    let bin = dir.join(name);
    let status = std::process::Command::new("rustc")
        .current_dir(workspace_root())
        .args(["--edition", "2021", "-o"])
        .args([&bin, &source])
        .status()
        .expect("run rustc");
    assert!(status.success(), "building the plugin {name} failed");
    std::fs::read(bin).unwrap()
}

/// A native plugin that never answers, and writes to its storage directory
/// for as long as it lives.
fn hanging_plugin(dir: &Path) -> Vec<u8> {
    compile(
        dir,
        "hang",
        r#"use std::io::Write;
fn main() {
    let dir = std::env::var_os("ENTANGLE_DATA_DIR").expect("storage grant");
    let mut beat = std::fs::File::create(std::path::Path::new(&dir).join("beat")).unwrap();
    loop {
        beat.write_all(b".").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}
"#,
    )
}

/// A native plugin that asks its proxy for a tunnel to the destination in
/// the request, or connects itself for `direct <address>`, and returns the
/// answer.
fn connecting_plugin(dir: &Path) -> Vec<u8> {
    compile(
        dir,
        "connect",
        r#"use std::io::{Read, Write};
use std::net::TcpStream;
fn ask(target: &str) -> std::io::Result<String> {
    if let Some(address) = target.strip_prefix("direct ") {
        return TcpStream::connect(address).map(|_| "connected".to_owned());
    }
    let proxy = std::env::var("HTTPS_PROXY").map_err(std::io::Error::other)?;
    let mut s = TcpStream::connect(proxy.trim_start_matches("http://"))?;
    write!(s, "CONNECT {target} HTTP/1.1\r\n\r\n")?;
    let mut answer = String::new();
    s.read_to_string(&mut answer)?;
    Ok(answer)
}
fn main() {
    let mut len = [0u8; 4];
    let (mut input, mut out) = (std::io::stdin(), std::io::stdout());
    input.read_exact(&mut len).unwrap();
    let mut target = vec![0u8; u32::from_be_bytes(len) as usize];
    input.read_exact(&mut target).unwrap();
    let answer = match ask(std::str::from_utf8(&target).unwrap()) {
        Ok(answer) => answer,
        Err(e) => format!("error: {e}"),
    };
    out.write_all(&(answer.len() as u32 + 1).to_be_bytes()).unwrap();
    out.write_all(&[0]).unwrap();
    out.write_all(answer.as_bytes()).unwrap();
}
"#,
    )
}

/// Everything that is logged, as text.
#[derive(Clone, Default)]
struct Log(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `net.wan { hosts }` of a native plugin is a limit: other destinations are
/// refused with ENTANGLE-E0676, told to the plugin and logged once, and
/// there is no way around the proxy.
#[tokio::test(flavor = "current_thread")]
async fn a_native_plugin_reaches_only_the_hosts_it_was_granted() {
    let host = entangle_sandbox::probe();
    if !(host.net_namespace && host.seccomp && host.landlock_abi.is_some()) {
        assert!(
            std::env::var("ENTANGLE_REQUIRE_NETNS_TESTS").map_or(true, |v| v != "1"),
            "ENTANGLE_REQUIRE_NETNS_TESTS=1, but this host has {}",
            host.describe()
        );
        eprintln!("skipping: {}", host.describe());
        return;
    }
    let log = Log::default();
    let writer = log.clone();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let kp = IdentityKeyPair::generate();
    let e = env();
    let bin = connecting_plugin(e._tmp.path());
    let caps = "\"net.wan\" = { hosts = [\"granted.example:443\"] }";
    write_package(&e.pkg, &kp, &bin, "plugin.bin", 5, "native", caps);
    let k = kernel(&e, &kp, Tier::Native);
    let id = k.load_plugin_from_dir(&e.pkg).await.expect("native load");

    // Something listens at the address, on this host.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let local = listener.local_addr().unwrap();
    let k = &k;
    let id = &id;
    let ask = |target: String| async move {
        let out = k.invoke(id, target.as_bytes(), 60_000).await.unwrap();
        String::from_utf8(out).unwrap()
    };
    for target in [
        "other.example:443",
        "granted.example:80",
        "10.0.0.1:443",
        "169.254.169.254:80",
        &local.to_string(),
    ] {
        let answer = ask(target.to_owned()).await;
        assert!(answer.starts_with("HTTP/1.1 403 "), "{target}: {answer}");
        assert!(answer.contains("ENTANGLE-E0676"), "{target}: {answer}");
        let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        let line = format!("connection to {target} refused");
        assert_eq!(log.matches(&line).count(), 1, "{target}: {log}");
    }
    let answer = ask(format!("direct {local}")).await;
    assert!(answer.starts_with("error: "), "{answer}");
}

/// A call on a plugin that never answers, and the file its process writes to.
struct Hanging {
    id: entangle_types::plugin_id::PluginId,
    call: tokio::task::JoinHandle<Result<Vec<u8>, RuntimeError>>,
    beat: PathBuf,
}

impl Hanging {
    /// Load the plugin and wait until its process runs.
    async fn start(e: &Env, k: &std::sync::Arc<Kernel>, kp: &IdentityKeyPair) -> Self {
        let bin = hanging_plugin(e._tmp.path());
        write_package(&e.pkg, kp, &bin, "plugin.bin", 5, "native", STORAGE);
        let id = k.load_plugin_from_dir(&e.pkg).await.expect("native load");
        let (kk, pid) = (k.clone(), id.clone());
        let call = tokio::spawn(async move { kk.invoke(&pid, b"x", 300_000).await });
        let plugins = e.data.join("plugins");
        let beat = plugins.join(&id.publisher).join(&id.name).join("beat");
        let hanging = Self { id, call, beat };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while hanging.written() == 0 {
            assert!(std::time::Instant::now() < deadline, "never started");
            assert!(!hanging.call.is_finished(), "{:?}", hanging.call.await);
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        hanging
    }

    fn written(&self) -> u64 {
        std::fs::metadata(&self.beat).map(|m| m.len()).unwrap_or(0)
    }

    /// The call's error, once its process is seen to be gone.
    async fn killed(mut self) -> RuntimeError {
        let limit = std::time::Duration::from_secs(60);
        let result = tokio::time::timeout(limit, &mut self.call).await;
        let err = result.expect("the call ends").unwrap().unwrap_err();
        // SIGKILL was sent before the call ended; let it arrive.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let after = self.written();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(self.written(), after, "the process is still writing");
        err
    }
}

/// Unloading a native plugin whose process does not answer kills the process
/// once the drain time is over; it does not wait for the call's own timeout.
#[tokio::test(flavor = "multi_thread")]
async fn an_unload_kills_a_native_plugin_that_does_not_finish() {
    let kp = IdentityKeyPair::generate();
    let e = env();
    let k = std::sync::Arc::new(kernel(&e, &kp, Tier::Native));
    let hanging = Hanging::start(&e, &k, &kp).await;

    let started = std::time::Instant::now();
    let report = k
        .unload_within(&hanging.id, std::time::Duration::from_millis(100))
        .await
        .unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(60));
    assert_eq!((report.finished, report.cancelled), (0, 1), "{report:?}");
    let err = hanging.killed().await;
    assert!(matches!(err, RuntimeError::Stopped(_)), "{err}");
}

/// A revoked publisher's native process is killed when the grace time is over.
#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_kills_a_native_plugin_that_does_not_finish() {
    let kp = IdentityKeyPair::generate();
    let e = env();
    let keyring = std::sync::Arc::new(parking_lot::RwLock::new(keyring_for(&kp)));
    let config = KernelConfig {
        revocation_grace: std::time::Duration::from_millis(200),
        ..config(&e, Tier::Native)
    };
    let k = std::sync::Arc::new(Kernel::new(config, keyring.clone()).unwrap());
    let hanging = Hanging::start(&e, &k, &kp).await;

    let mut set = RevocationSet::new();
    set.revoke(kp.fingerprint(), "", 0, &kp).unwrap();
    keyring.write().apply_revocations(&set);
    let applied = k.apply_revocations().await.unwrap();
    assert_eq!(applied.unloaded, vec![hanging.id.clone()]);
    let err = hanging.killed().await;
    assert!(matches!(err, RuntimeError::PublisherRevoked(_)), "{err}");
}
