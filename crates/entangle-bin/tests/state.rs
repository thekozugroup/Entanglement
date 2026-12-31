//! Integration tests for `DaemonState` construction and mesh RPC methods.

use entangle_bin::{methods, state::DaemonState};
use entangle_peers::{PeerStore, TrustedPeer};
use entangle_runtime::{Kernel, KernelConfig};
use entangle_scheduler::{Dispatcher, WorkerPool};
use entangle_signing::{IdentityKeyPair, Keyring};
use entangle_types::peer_id::PeerId;
use std::sync::Arc;

// ── helpers ───────────────────────────────────────────────────────────────────

fn build_state_with_store(peer_store: PeerStore) -> Arc<DaemonState> {
    let keyring = Keyring::new();
    let kernel_cfg = KernelConfig {
        multi_node: false,
        bus_capacity: 64,
        ..KernelConfig::default()
    };
    let kernel = Arc::new(Kernel::new(kernel_cfg, keyring).expect("kernel init"));
    let worker_pool = WorkerPool::new();
    let identity = IdentityKeyPair::generate();
    let local_peer_id = PeerId::from_public_key_bytes(identity.public().as_bytes());
    let dispatcher = Arc::new(Dispatcher::new(
        worker_pool.clone(),
        kernel.clone(),
        local_peer_id,
    ));
    Arc::new(DaemonState::new(
        kernel,
        dispatcher,
        worker_pool,
        peer_store,
        identity,
        "test-node".to_owned(),
    ))
}

fn default_state() -> Arc<DaemonState> {
    build_state_with_store(PeerStore::new())
}

fn make_trusted_peer(seed: u8, name: &str) -> TrustedPeer {
    let key = [seed; 32];
    let peer_id = PeerId::from_public_key_bytes(&key);
    TrustedPeer::new(peer_id, hex::encode(key), name.to_owned())
}

// ── tests ─────────────────────────────────────────────────────────────────────

/// Smoke test: DaemonState can be constructed and all fields are present.
#[test]
fn daemon_state_smoke() {
    let state = default_state();

    // local_peer_id is a non-zero hash of the generated key.
    assert_ne!(state.local_peer_id.to_hex(), "0".repeat(32));
    assert_eq!(state.local_display_name, "test-node");
    // peer store starts empty
    assert!(state.peer_store.is_empty());
}

/// DaemonState::local_peer_id is deterministically derived from the identity key.
#[test]
fn daemon_state_local_peer_id_matches_identity() {
    let identity = IdentityKeyPair::generate();
    let expected_id = PeerId::from_public_key_bytes(identity.public().as_bytes());

    let keyring = Keyring::new();
    let kernel = Arc::new(Kernel::new(KernelConfig::default(), keyring).expect("kernel"));
    let worker_pool = WorkerPool::new();
    let dispatcher = Arc::new(Dispatcher::new(
        worker_pool.clone(),
        kernel.clone(),
        expected_id,
    ));
    let state = DaemonState::new(
        kernel,
        dispatcher,
        worker_pool,
        PeerStore::new(),
        identity,
        "host".to_owned(),
    );
    assert_eq!(state.local_peer_id, expected_id);
}

/// `mesh/peers` returns an entry per trusted peer, each with `trusted=true`.
#[tokio::test]
async fn mesh_peers_returns_trusted_from_store() {
    let store = PeerStore::new();
    store.add(make_trusted_peer(1, "alice")).unwrap();
    store.add(make_trusted_peer(2, "bob")).unwrap();

    let state = build_state_with_store(store);

    let req = r#"{"jsonrpc":"2.0","id":1,"method":"mesh/peers","params":{}}"#;
    let resp = methods::dispatch(req, &state).await;

    let v: serde_json::Value = serde_json::from_str(&resp).expect("valid JSON");
    let peers = v["result"]["peers"].as_array().expect("peers array");
    assert_eq!(peers.len(), 2, "expected 2 peers, got {}", peers.len());
    for peer in peers {
        assert_eq!(
            peer["trusted"].as_bool(),
            Some(true),
            "all PeerStore entries should be trusted=true"
        );
        // Phase 1: addresses are never cryptographically verified.
        assert_eq!(
            peer["addresses_verified"].as_bool(),
            Some(false),
            "addresses_verified must be false in Phase 1"
        );
    }
}

/// `mesh/status` exposes the real identity-derived `local_peer_id`.
#[tokio::test]
async fn mesh_status_includes_real_local_peer_id() {
    let state = default_state();
    let expected_hex = state.local_peer_id.to_hex();
    assert_eq!(expected_hex.len(), 32, "hex should be 32 chars (16 bytes)");

    let req = r#"{"jsonrpc":"2.0","id":2,"method":"mesh/status","params":{}}"#;
    let resp = methods::dispatch(req, &state).await;

    let v: serde_json::Value = serde_json::from_str(&resp).expect("valid JSON");
    let got_id = v["result"]["local_peer_id"]
        .as_str()
        .expect("local_peer_id string");
    assert_eq!(got_id, expected_hex);
    // Should no longer be the all-zero placeholder.
    assert_ne!(got_id, "0".repeat(32));
}

/// `mesh/peers` merges sighted (mDNS) and trusted (PeerStore) peers correctly.
///
/// Two trusted peers in the store + discovery not wired (None) → both appear
/// with `trusted=true` and empty addresses (the trusted-but-not-sighted path).
///
/// The full sighted-and-trusted merge path requires a live Discovery with a
/// mutable internal peer map that is not publicly accessible, so the half that
/// exercises the sighted view is marked `#[ignore]`.
#[tokio::test]
async fn mesh_peers_merges_trusted_only_when_no_discovery() {
    let store = PeerStore::new();
    store.add(make_trusted_peer(3, "carol")).unwrap();
    store.add(make_trusted_peer(4, "dave")).unwrap();

    // state.discovery is None (default) — only trusted peers should appear.
    let state = build_state_with_store(store);
    assert!(state.discovery.is_none());

    let req = r#"{"jsonrpc":"2.0","id":10,"method":"mesh/peers","params":{}}"#;
    let resp = methods::dispatch(req, &state).await;

    let v: serde_json::Value = serde_json::from_str(&resp).expect("valid JSON");
    let peers = v["result"]["peers"].as_array().expect("peers array");
    assert_eq!(peers.len(), 2, "expected carol and dave");
    for peer in peers {
        assert_eq!(
            peer["trusted"].as_bool(),
            Some(true),
            "all PeerStore entries must be trusted=true"
        );
        // No live sighting → addresses should be empty.
        assert_eq!(
            peer["addresses"].as_array().map(|a| a.len()),
            Some(0),
            "trusted-but-not-sighted peers have no addresses"
        );
    }
}

/// Full merge: sighted AND trusted peers both appear, with correct flags.
///
/// Ignored because `Discovery`'s internal peer map is not publicly mutable.
/// Run manually with: `cargo test -p entangle-bin -- --ignored mesh_peers_merges_sighted_and_trusted`
#[tokio::test]
#[ignore]
async fn mesh_peers_merges_sighted_and_trusted() {
    // This test requires a controllable Discovery mock; deferred to Phase 2
    // when the internal peer map will have a test-injection API.
}

/// `mesh/status` trusted_peer_count reflects the live store.
#[tokio::test]
async fn mesh_status_trusted_peer_count() {
    let store = PeerStore::new();
    store.add(make_trusted_peer(10, "x")).unwrap();
    store.add(make_trusted_peer(11, "y")).unwrap();

    let state = build_state_with_store(store);
    let req = r#"{"jsonrpc":"2.0","id":3,"method":"mesh/status","params":{}}"#;
    let resp = methods::dispatch(req, &state).await;

    let v: serde_json::Value = serde_json::from_str(&resp).expect("valid JSON");
    let count = v["result"]["trusted_peer_count"]
        .as_u64()
        .expect("trusted_peer_count");
    assert_eq!(count, 2);

    // With no discovery transport running, seen_peer_count must NOT be
    // conflated with the trusted count, and the transport list is empty.
    assert_eq!(
        v["result"]["seen_peer_count"].as_u64(),
        Some(0),
        "seen_peer_count must reflect discovery sightings, not trusted peers"
    );
    assert_eq!(
        v["result"]["transports_active"],
        serde_json::json!([]),
        "no transport configured → empty transport list"
    );
}

/// The daemon re-reads `[plugins] disabled` before each load, so
/// `entangle plugins enable` needs no restart; a broken edit never re-enables.
#[test]
fn daemon_refreshes_plugins_disabled_from_config() {
    let state = default_state();
    let kernel = state.kernel.clone();
    let id: entangle_types::plugin_id::PluginId = format!("{}/x@0.1.0", "aa".repeat(16))
        .parse()
        .expect("plugin id");
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config.toml");
    std::fs::write(&path, format!("[plugins]\ndisabled = [\"{id}\"]\n")).unwrap();
    let state = Arc::try_unwrap(state)
        .map_err(|_| "unique")
        .expect("unique state")
        .with_config_path(path.clone());

    state.refresh_disabled_plugins();
    assert!(kernel.is_plugin_disabled(&id));
    std::fs::write(&path, "[plugins]\ndisabled = [").unwrap();
    state.refresh_disabled_plugins();
    assert!(
        kernel.is_plugin_disabled(&id),
        "a broken file keeps the list"
    );
    std::fs::write(&path, "[plugins]\ndisabled = []\n").unwrap();
    state.refresh_disabled_plugins();
    assert!(!kernel.is_plugin_disabled(&id));
}

/// Loads and idle precompilation re-read config.toml at the same time: the list
/// that was read last stays, also when an earlier read takes longer.
#[test]
fn an_older_list_of_disabled_plugins_does_not_replace_a_newer_one() {
    let id: entangle_types::plugin_id::PluginId =
        format!("{}/x@0.1.0", "aa".repeat(16)).parse().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let state = DaemonState::clone(&default_state()).with_config_path(path.clone());
    // Takes much longer to parse than to read.
    let other = format!("\"{}/y@0.1.0\",\n", "bb".repeat(16));
    let old = format!("[plugins]\ndisabled = [\n{}]\n", other.repeat(40_000));
    let new = format!("[plugins]\ndisabled = [\"{id}\"]\n");
    // The new file has to appear after the slow read and before its end; how
    // long that takes depends on the machine.
    for wait_ms in [1, 2, 4, 8, 16, 32, 64, 128] {
        std::fs::write(&path, &old).unwrap();
        state.refresh_disabled_plugins();
        assert!(!state.kernel.is_plugin_disabled(&id));
        let slow = state.clone();
        let slow = std::thread::spawn(move || slow.refresh_disabled_plugins());
        std::thread::sleep(std::time::Duration::from_millis(wait_ms));
        let next = dir.path().join("next.toml");
        std::fs::write(&next, &new).unwrap();
        std::fs::rename(&next, &path).unwrap();
        state.refresh_disabled_plugins();
        slow.join().unwrap();
        assert!(state.kernel.is_plugin_disabled(&id), "after {wait_ms} ms");
    }
}

/// Idle precompilation re-reads config.toml every minute, so a file that stays
/// broken is reported once per cause.
#[test]
fn a_config_file_that_stays_broken_is_logged_once_per_cause() {
    #[derive(Clone, Default)]
    struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Captured {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let state = DaemonState::clone(&default_state()).with_config_path(path.clone());
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    // The number of reports after two more reads of a file with this text.
    let reports_after = |text: &str| {
        std::fs::write(&path, text).unwrap();
        state.refresh_disabled_plugins();
        state.refresh_disabled_plugins();
        let log = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        log.matches("cannot re-read [plugins] disabled").count()
    };
    tracing::subscriber::with_default(subscriber, || {
        assert_eq!(reports_after("[plugins]\ndisabled = ["), 1);
        assert_eq!(reports_after("[plugins]\ndisabled = 5\n"), 2, "new cause");
        assert_eq!(reports_after(""), 2);
        assert_eq!(
            reports_after("[plugins]\ndisabled = 5\n"),
            3,
            "broken again"
        );
    });
}

/// The mesh reports of a running daemon follow `peers.toml`, tell an observer
/// from a trusted peer, and say when the file cannot be used.
#[tokio::test]
async fn mesh_reports_follow_the_peer_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peers.toml");
    let state = build_state_with_store(PeerStore::open(&path).unwrap());
    let call = |method: &'static str| {
        let state = state.clone();
        async move {
            let req = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{{}}}}"#);
            let resp: serde_json::Value =
                serde_json::from_str(&methods::dispatch(&req, &state).await).unwrap();
            resp["result"].clone()
        }
    };
    assert_eq!(call("mesh/status").await["trusted_peer_count"], 0);

    let cli = PeerStore::open(&path).unwrap();
    let (trusted, mut observer) = (make_trusted_peer(1, "alice"), make_trusted_peer(2, "bob"));
    observer.trust = entangle_peers::TrustLevel::Observer;
    cli.add(trusted).unwrap();
    cli.add(observer).unwrap();
    assert_eq!(call("mesh/status").await["trusted_peer_count"], 1);
    let peers = call("mesh/peers").await["peers"].clone();
    let flags = |name: &str| {
        let p = peers.as_array().unwrap().iter();
        let p = p.clone().find(|p| p["display_name"] == name).unwrap();
        (p["trusted"].as_bool(), p["observer"].as_bool())
    };
    assert_eq!(flags("alice"), (Some(true), Some(false)));
    assert_eq!(flags("bob"), (Some(false), Some(true)));
    let diag = call("diag/mesh").await;
    assert_eq!(diag["peers"].as_array().unwrap().len(), 2);
    assert!(diag.get("peer_store_error").is_none(), "{diag}");

    std::fs::write(&path, "[[peer]\n").unwrap();
    assert_eq!(call("mesh/status").await["trusted_peer_count"], 0);
    let diag = call("diag/mesh").await;
    assert!(diag["peers"].as_array().unwrap().is_empty());
    let error = diag["peer_store_error"].as_str().unwrap();
    assert!(
        error.contains("ENTANGLE-E0107") && error.contains("peers.toml"),
        "{error}"
    );
}
