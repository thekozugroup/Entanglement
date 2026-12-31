//! Integration tests for the entangle-runtime kernel.
//!
//! Each test constructs everything in-process, writes a fixture plugin package
//! to a tempdir, and exercises the kernel end-to-end.

use std::time::Duration;

use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, TrustEntry};
use entangle_types::{plugin_id::PluginId, tier::Tier};

use crate::{Kernel, KernelConfig, LifecyclePhase};

// ── helpers ──────────────────────────────────────────────────────────────────

/// Minimal valid WebAssembly component bytes.
///
/// Uses `(component)` — the smallest valid component-model binary.
/// Falls back to an empty vec if the `wat` crate does not support the
/// component text format (same approach as entangle-host tests).
fn minimal_wasm() -> Vec<u8> {
    match wat::parse_str("(component)") {
        Ok(b) => b,
        Err(_) => {
            // If wat doesn't support component text, use the raw binary encoding
            // of an empty component (magic + version + layer bytes).
            // Component magic: \0asm, version 0x0a000100 (component-model)
            vec![
                0x00, 0x61, 0x73, 0x6d, // \0asm
                0x0a, 0x00, 0x01, 0x00, // component-model version
            ]
        }
    }
}

/// A real, instantiable plugin component (the committed hello-pong fixture).
///
/// Tests that expect a *successful* load must use this rather than
/// [`minimal_wasm`]: the host now instantiates the component eagerly at load
/// time (fail-fast), so an empty `(component)` with no `run` export is
/// correctly rejected before the plugin is registered.
fn loadable_wasm() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../entangle-host/tests/fixtures/hello-pong.wasm"
    ))
    .expect("hello-pong.wasm fixture not found — run fixtures-src/hello-pong/build.sh")
}

/// Build a trusted [`Keyring`] containing `keypair`'s public key.
fn keyring_for(keypair: &IdentityKeyPair) -> Keyring {
    let pub_key = keypair.public();
    let entry = TrustEntry {
        fingerprint: pub_key.fingerprint(),
        public_key: *pub_key.as_bytes(),
        publisher_name: "test-publisher".to_owned(),
        added_at: 0,
        note: String::new(),
    };
    let mut kr = Keyring::new();
    kr.add(entry);
    kr
}

/// Write a complete plugin package to `dir` and return the plugin id string.
///
/// The `publisher` is 32 lowercase hex chars (fingerprint of `keypair`).
fn write_plugin_package(
    dir: &std::path::Path,
    keypair: &IdentityKeyPair,
    wasm_bytes: &[u8],
    tier: u8,
) -> String {
    let publisher = keypair.fingerprint_hex();
    write_plugin_package_as(dir, keypair, &publisher, wasm_bytes, tier)
}

/// Like [`write_plugin_package`], but the manifest names `publisher` while the
/// signature bundle is produced by `signer` — the two need not match, which
/// lets tests exercise the publisher-binding check.
fn write_plugin_package_as(
    dir: &std::path::Path,
    signer: &IdentityKeyPair,
    publisher: &str,
    wasm_bytes: &[u8],
    tier: u8,
) -> String {
    let plugin_id_str = format!("{publisher}/test-plugin@0.1.0");
    write_package_with_id(dir, signer, &plugin_id_str, wasm_bytes, tier);
    plugin_id_str
}

/// Like [`write_plugin_package`], for a plugin called `name`.
fn write_named_plugin_package(
    dir: &std::path::Path,
    keypair: &IdentityKeyPair,
    wasm_bytes: &[u8],
    tier: u8,
    name: &str,
) {
    let id = format!("{}/{name}@0.1.0", keypair.fingerprint_hex());
    write_package_with_id(dir, keypair, &id, wasm_bytes, tier);
}

fn write_package_with_id(
    dir: &std::path::Path,
    signer: &IdentityKeyPair,
    plugin_id_str: &str,
    wasm_bytes: &[u8],
    tier: u8,
) {
    // Per spec §4.4.1 case 3: tier 1-3 require runtime=wasm, tier 4-5 require runtime=native.
    let runtime = if tier <= 3 { "wasm" } else { "native" };
    let manifest_toml = format!(
        r#"[plugin]
id = "{plugin_id_str}"
version = "0.1.0"
tier = {tier}
runtime = "{runtime}"
description = "runtime integration test plugin"
"#
    );

    // Write manifest
    std::fs::write(dir.join("entangle.toml"), manifest_toml.as_bytes()).expect("write manifest");

    // Write wasm artifact
    std::fs::write(dir.join("plugin.wasm"), wasm_bytes).expect("write wasm");

    // Sign (artifact + manifest bytes) and write signature bundle
    let bundle = sign_artifact(wasm_bytes, manifest_toml.as_bytes(), signer);
    let sig_toml = toml::to_string(&bundle).expect("serialize bundle");
    std::fs::write(dir.join("plugin.wasm.sig"), sig_toml.as_bytes()).expect("write sig");
}

// ── tests ─────────────────────────────────────────────────────────────────────

/// 1. Full happy-path load: manifest → signature → broker → host → bus events.
#[tokio::test(flavor = "multi_thread")]
async fn load_plugin_end_to_end() {
    let keypair = IdentityKeyPair::generate();
    let keyring = keyring_for(&keypair);
    let wasm = loadable_wasm();

    let dir = tempfile::tempdir().expect("tempdir");
    write_plugin_package(dir.path(), &keypair, &wasm, 1);

    let kernel = Kernel::new(KernelConfig::default(), keyring).expect("kernel");

    // Subscribe before loading so we catch all events.
    let mut sub = kernel.bus().subscribe();

    let plugin_id = kernel
        .load_plugin_from_dir(dir.path())
        .await
        .expect("load should succeed");

    assert!(
        kernel.list_plugins().contains(&plugin_id),
        "plugin should appear in list"
    );

    // Collect the 4 lifecycle events emitted during load.
    let expected = [
        LifecyclePhase::ManifestValidated,
        LifecyclePhase::SignatureVerified,
        LifecyclePhase::Registered,
        LifecyclePhase::Loaded,
    ];
    for phase in expected {
        let env = tokio::time::timeout(Duration::from_secs(1), sub.recv())
            .await
            .expect("event should arrive within 1s")
            .expect("recv ok");
        assert_eq!(env.payload.phase, phase, "unexpected phase order");
        assert_eq!(env.payload.plugin, plugin_id);
    }
}

/// 2. Empty keyring → VerificationError::UnknownPublisher.
#[tokio::test(flavor = "multi_thread")]
async fn unknown_publisher_blocks_load() {
    let keypair = IdentityKeyPair::generate();
    let empty_keyring = Keyring::new(); // no trusted keys
    let wasm = minimal_wasm();

    let dir = tempfile::tempdir().expect("tempdir");
    write_plugin_package(dir.path(), &keypair, &wasm, 1);

    let kernel = Kernel::new(KernelConfig::default(), empty_keyring).expect("kernel");
    let err = kernel
        .load_plugin_from_dir(dir.path())
        .await
        .expect_err("should fail with unknown publisher");

    assert!(
        matches!(
            err,
            crate::RuntimeError::Signing(entangle_signing::VerificationError::UnknownPublisher)
        ),
        "expected UnknownPublisher, got: {err}"
    );
}

/// 3. Tampered artifact bytes → ArtifactHashMismatch.
#[tokio::test(flavor = "multi_thread")]
async fn tampered_artifact_blocks_load() {
    let keypair = IdentityKeyPair::generate();
    let keyring = keyring_for(&keypair);
    let wasm_a = minimal_wasm();

    let dir = tempfile::tempdir().expect("tempdir");
    // Write package with wasm_a bytes + sign wasm_a.
    write_plugin_package(dir.path(), &keypair, &wasm_a, 1);

    // Overwrite the wasm with tampered bytes (flip one byte).
    let mut wasm_b = wasm_a.clone();
    if let Some(b) = wasm_b.last_mut() {
        *b ^= 0xff;
    } else {
        wasm_b.push(0xde);
    }
    std::fs::write(dir.path().join("plugin.wasm"), &wasm_b).expect("overwrite wasm");

    let kernel = Kernel::new(KernelConfig::default(), keyring).expect("kernel");
    let err = kernel
        .load_plugin_from_dir(dir.path())
        .await
        .expect_err("should fail with hash mismatch");

    assert!(
        matches!(
            err,
            crate::RuntimeError::Signing(
                entangle_signing::VerificationError::ArtifactHashMismatch { .. }
            )
        ),
        "expected ArtifactHashMismatch, got: {err}"
    );
}

/// 4. Plugin tier above daemon ceiling → Broker(Policy(TierAboveCeiling)).
#[tokio::test(flavor = "multi_thread")]
async fn tier_above_ceiling_blocks_load() {
    let keypair = IdentityKeyPair::generate();
    let keyring = keyring_for(&keypair);
    let wasm = minimal_wasm();

    let dir = tempfile::tempdir().expect("tempdir");
    // Plugin declares tier 5 (Native).
    write_plugin_package(dir.path(), &keypair, &wasm, 5);

    let config = KernelConfig {
        max_tier_allowed: Tier::Sandboxed, // ceiling at tier 2
        ..KernelConfig::default()
    };
    let kernel = Kernel::new(config, keyring).expect("kernel");
    let err = kernel
        .load_plugin_from_dir(dir.path())
        .await
        .expect_err("should fail with tier ceiling");

    assert!(
        matches!(
            err,
            crate::RuntimeError::Broker(entangle_broker::BrokerError::Policy(
                entangle_broker::PolicyError::TierAboveCeiling { .. }
            ))
        ),
        "expected TierAboveCeiling, got: {err}"
    );
}

/// `[plugins] disabled`: a listed id is refused with E0759 naming the
/// `entangle plugins enable` remedy, nothing is registered, and removing it
/// from the list (what `plugins enable` + the daemon's re-read does) lets the
/// same package load.
#[tokio::test(flavor = "multi_thread")]
async fn disabled_plugin_is_refused_until_reenabled() {
    let keypair = IdentityKeyPair::generate();
    let wasm = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../entangle-host/tests/fixtures/hello-pong.wasm"
    ))
    .expect("hello-pong fixture");
    let dir = tempfile::tempdir().expect("tempdir");
    write_plugin_package(dir.path(), &keypair, &wasm, 1);

    // Learn the id with a throwaway kernel.
    let probe = Kernel::new(KernelConfig::default(), keyring_for(&keypair)).expect("kernel");
    let id = probe
        .load_plugin_from_dir(dir.path())
        .await
        .expect("probe load");

    let kernel = Kernel::new(
        KernelConfig {
            disabled_plugins: vec![id.to_string()],
            ..KernelConfig::default()
        },
        keyring_for(&keypair),
    )
    .expect("kernel");
    let err = kernel
        .load_plugin_from_dir(dir.path())
        .await
        .expect_err("disabled plugin must not load");
    assert!(
        matches!(err, crate::RuntimeError::PluginDisabled(_)),
        "{err}"
    );
    let msg = err.to_string();
    assert!(msg.contains("ENTANGLE-E0759"), "{msg}");
    assert!(
        msg.contains(&format!("entangle plugins enable {id}")),
        "{msg}"
    );
    assert!(kernel.list_plugins().is_empty(), "nothing registered");

    kernel.set_disabled_plugins(Vec::new());
    let loaded = kernel
        .load_plugin_from_dir(dir.path())
        .await
        .expect("load after enable");
    assert_eq!(loaded, id);
}

/// 6. invoke emits Activated then Idled around the plugin call.
#[tokio::test(flavor = "multi_thread")]
async fn invoke_plugin_emits_activated_and_idled() {
    let keypair = IdentityKeyPair::generate();
    let keyring = keyring_for(&keypair);
    // Use the hello-pong fixture which has a real `run` export.
    let wasm = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../entangle-host/tests/fixtures/hello-pong.wasm"
    ))
    .expect("hello-pong.wasm fixture not found — run fixtures-src/hello-pong/build.sh");

    let dir = tempfile::tempdir().expect("tempdir");
    let plugin_id_str = write_plugin_package(dir.path(), &keypair, &wasm, 1);

    let kernel = Kernel::new(KernelConfig::default(), keyring).expect("kernel");

    // Subscribe before load so we capture all events.
    let mut sub = kernel.bus().subscribe();

    let plugin_id = kernel
        .load_plugin_from_dir(dir.path())
        .await
        .expect("load ok");

    // Drain the 4 load events (ManifestValidated, SignatureVerified, Registered, Loaded).
    for _ in 0..4 {
        tokio::time::timeout(Duration::from_secs(1), sub.recv())
            .await
            .expect("load event timeout")
            .expect("recv ok");
    }

    // Invoke the plugin.
    let _output = kernel
        .invoke(&plugin_id, b"hi", 30_000)
        .await
        .expect("invoke ok");

    // The next two events must be Activated then Idled, in order.
    let activated = tokio::time::timeout(Duration::from_secs(2), sub.recv())
        .await
        .expect("Activated event timeout")
        .expect("recv ok");
    assert_eq!(
        activated.payload.phase,
        LifecyclePhase::Activated,
        "expected Activated, got {:?}",
        activated.payload.phase
    );
    assert_eq!(activated.payload.plugin.to_string(), plugin_id_str);

    let idled = tokio::time::timeout(Duration::from_secs(2), sub.recv())
        .await
        .expect("Idled event timeout")
        .expect("recv ok");
    assert_eq!(
        idled.payload.phase,
        LifecyclePhase::Idled,
        "expected Idled, got {:?}",
        idled.payload.phase
    );
    assert_eq!(idled.payload.plugin.to_string(), plugin_id_str);
}

/// 5. Load then unload: list is empty, Unloaded event was emitted.
#[tokio::test(flavor = "multi_thread")]
async fn unload_plugin_emits_event_and_removes_from_list() {
    let keypair = IdentityKeyPair::generate();
    let keyring = keyring_for(&keypair);
    let wasm = loadable_wasm();

    let dir = tempfile::tempdir().expect("tempdir");
    write_plugin_package(dir.path(), &keypair, &wasm, 1);

    let kernel = Kernel::new(KernelConfig::default(), keyring).expect("kernel");

    // Subscribe before load so we get all events.
    let mut sub = kernel.bus().subscribe_topic("runtime.plugin.lifecycle");

    let plugin_id = kernel
        .load_plugin_from_dir(dir.path())
        .await
        .expect("load ok");

    // Drain the 4 load events.
    for _ in 0..4 {
        tokio::time::timeout(Duration::from_secs(1), sub.recv())
            .await
            .expect("load event timeout")
            .expect("recv ok");
    }

    // Unload.
    kernel.unload(&plugin_id).await.expect("unload ok");

    assert!(
        kernel.list_plugins().is_empty(),
        "plugin list should be empty after unload"
    );

    // The next event must be Unloaded.
    let env = tokio::time::timeout(Duration::from_secs(1), sub.recv())
        .await
        .expect("unload event timeout")
        .expect("recv ok");
    assert_eq!(env.payload.phase, LifecyclePhase::Unloaded);
    assert_eq!(env.payload.plugin, plugin_id);
}

/// 7. WP3: raising the tier in `entangle.toml` after signing (wasm and .sig
///    untouched) must fail the load with `ManifestHashMismatch` — the
///    manifest's tier/capability declarations are covered by the signature.
#[tokio::test(flavor = "multi_thread")]
async fn tampered_manifest_blocks_load() {
    let keypair = IdentityKeyPair::generate();
    let keyring = keyring_for(&keypair);
    let wasm = minimal_wasm();

    let dir = tempfile::tempdir().expect("tempdir");
    let plugin_id_str = write_plugin_package(dir.path(), &keypair, &wasm, 1);

    // Attacker raises the tier post-signing; wasm and .sig stay untouched.
    let tampered_manifest = format!(
        r#"[plugin]
id = "{plugin_id_str}"
version = "0.1.0"
tier = 2
runtime = "wasm"
description = "runtime integration test plugin"
"#
    );
    std::fs::write(
        dir.path().join("entangle.toml"),
        tampered_manifest.as_bytes(),
    )
    .expect("overwrite manifest");

    let kernel = Kernel::new(KernelConfig::default(), keyring).expect("kernel");
    let err = kernel
        .load_plugin_from_dir(dir.path())
        .await
        .expect_err("tampered manifest must fail load");

    assert!(
        matches!(
            err,
            crate::RuntimeError::Signing(
                entangle_signing::VerificationError::ManifestHashMismatch { .. }
            )
        ),
        "expected ManifestHashMismatch, got: {err}"
    );
    assert!(
        kernel.list_plugins().is_empty(),
        "no plugin may be loaded from a tampered package"
    );
}

/// 8. WP3: trusted key B signing a package whose manifest names publisher A
///    must fail with `PublisherMismatch` — trust in a publisher does not let
///    them impersonate another publisher's plugin id.
#[tokio::test(flavor = "multi_thread")]
async fn cross_publisher_signature_blocks_load() {
    let publisher_a = IdentityKeyPair::generate();
    let signer_b = IdentityKeyPair::generate();
    // Only B is trusted; the manifest names A as the publisher.
    let keyring = keyring_for(&signer_b);
    let wasm = minimal_wasm();

    let dir = tempfile::tempdir().expect("tempdir");
    write_plugin_package_as(
        dir.path(),
        &signer_b,
        &publisher_a.fingerprint_hex(),
        &wasm,
        1,
    );

    let kernel = Kernel::new(KernelConfig::default(), keyring).expect("kernel");
    let err = kernel
        .load_plugin_from_dir(dir.path())
        .await
        .expect_err("cross-publisher signature must fail load");

    assert!(
        matches!(
            err,
            crate::RuntimeError::Signing(
                entangle_signing::VerificationError::PublisherMismatch { .. }
            )
        ),
        "expected PublisherMismatch, got: {err}"
    );
    assert!(
        kernel.list_plugins().is_empty(),
        "no plugin may be loaded on publisher mismatch"
    );
}

/// 9. WP3: a second load of the same plugin id fails with `AlreadyLoaded`
///    before touching the broker — broker and audit state are unchanged.
#[tokio::test(flavor = "multi_thread")]
async fn double_load_leaves_broker_and_audit_state_unchanged() {
    let keypair = IdentityKeyPair::generate();
    let keyring = keyring_for(&keypair);
    let wasm = loadable_wasm();

    let dir = tempfile::tempdir().expect("tempdir");
    write_plugin_package(dir.path(), &keypair, &wasm, 1);

    let kernel = Kernel::new(KernelConfig::default(), keyring).expect("kernel");
    let plugin_id = kernel
        .load_plugin_from_dir(dir.path())
        .await
        .expect("first load ok");

    let audit = kernel.broker().audit_log();
    let audit_len_before = audit.len();
    let dropped_before = audit.dropped();

    let err = kernel
        .load_plugin_from_dir(dir.path())
        .await
        .expect_err("second load of same id must fail");
    assert!(
        matches!(err, crate::RuntimeError::AlreadyLoaded(ref id) if *id == plugin_id),
        "expected AlreadyLoaded, got: {err}"
    );

    // Broker/audit state untouched by the rejected load.
    assert_eq!(
        audit.len(),
        audit_len_before,
        "rejected duplicate load must not add audit events"
    );
    assert_eq!(audit.dropped(), dropped_before);
    assert_eq!(
        kernel.list_plugins(),
        vec![plugin_id.clone()],
        "original plugin must remain loaded"
    );

    // The original registration is still live: unloading succeeds.
    kernel.unload(&plugin_id).await.expect("unload ok");
}

/// 10. WP3: a compile failure after broker registration rolls the
///     registration back — no partial state remains.
#[tokio::test(flavor = "multi_thread")]
async fn compile_failure_rolls_back_broker_registration() {
    let keypair = IdentityKeyPair::generate();
    let keyring = keyring_for(&keypair);
    // Correctly signed package whose artifact is not valid wasm.
    let garbage = b"definitely not a wasm component".to_vec();

    let dir = tempfile::tempdir().expect("tempdir");
    let plugin_id_str = write_plugin_package(dir.path(), &keypair, &garbage, 1);
    let plugin_id: entangle_types::plugin_id::PluginId =
        plugin_id_str.parse().expect("valid plugin id");

    let kernel = Kernel::new(KernelConfig::default(), keyring).expect("kernel");
    let err = kernel
        .load_plugin_from_dir(dir.path())
        .await
        .expect_err("garbage wasm must fail compilation");
    assert!(
        matches!(err, crate::RuntimeError::Host(_)),
        "expected Host error, got: {err}"
    );

    // The broker registration was rolled back...
    let unreg = kernel.broker().unregister_plugin(&plugin_id);
    assert!(
        matches!(
            unreg,
            Err(entangle_broker::BrokerError::PluginNotRegistered(_))
        ),
        "broker must not retain the plugin after rollback, got: {unreg:?}"
    );
    // ...and the kernel holds no record either.
    assert!(kernel.list_plugins().is_empty());
}

// ── max_tier_allowed lowering (spec §9.4.1) ──────────────────────────────────

/// Wait for the lifecycle event `phase` on `sub`.
async fn wait_for_phase(
    sub: &mut entangle_ipc::bus::Subscriber<crate::LifecycleEvent>,
    phase: LifecyclePhase,
) {
    loop {
        let env = tokio::time::timeout(Duration::from_secs(30), sub.recv())
            .await
            .expect("lifecycle event within 30s")
            .expect("recv ok");
        if env.payload.phase == phase {
            return;
        }
    }
}

/// A load that the broker registered under the old ceiling but that has not
/// yet been recorded as loaded (here: while its component compiles) must not
/// end up loaded above a ceiling lowered in that window. Either the lowering
/// sees and unloads it, or the load is refused with ENTANGLE-E0043.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn load_racing_a_ceiling_lowering_never_lands_above_it() {
    let keypair = IdentityKeyPair::generate();
    let keyring = keyring_for(&keypair);
    let dir = tempfile::tempdir().expect("tempdir");
    write_plugin_package(dir.path(), &keypair, &loadable_wasm(), 3);

    let kernel =
        std::sync::Arc::new(Kernel::new(KernelConfig::default(), keyring).expect("kernel"));
    let mut sub = kernel.bus().subscribe();
    let k = kernel.clone();
    let path = dir.path().to_path_buf();
    let load = tokio::spawn(async move { k.load_plugin_from_dir(&path).await });

    // Lower the ceiling as soon as the broker has registered the plugin, i.e.
    // while the kernel is still compiling it.
    wait_for_phase(&mut sub, LifecyclePhase::Registered).await;
    let outcome = kernel
        .apply_max_tier(Tier::Sandboxed, true, None)
        .await
        .expect("unload authorised");
    let loaded = load.await.expect("load task");

    assert_eq!(kernel.max_tier_allowed(), Tier::Sandboxed);
    assert!(
        kernel.plugins_above(Tier::Sandboxed).is_empty(),
        "a tier-3 plugin is loaded under ceiling 2 (load result {loaded:?}, outcome {outcome:?})"
    );
    match loaded {
        Ok(id) => assert!(outcome.unloaded.contains(&id), "{outcome:?}"),
        Err(e) => assert!(e.to_string().contains("ENTANGLE-E0043"), "{e}"),
    }
    assert!(
        kernel.broker().registered_tiers().is_empty(),
        "no broker registration may outlive the refused or unloaded plugin"
    );
}

/// The `stress.wasm` fixture: input `spin:<ms>` busy-loops that long.
fn stress_wasm() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../entangle-host/tests/fixtures/stress.wasm"
    ))
    .expect("stress.wasm fixture not found — run fixtures-src/stress/build.sh")
}

/// Spec §9.4.1 step 4: each plugin above a lowered ceiling is drained —
/// invocations that end within the drain time complete — and only then
/// unloaded and reported (ENTANGLE-W0214). `apply_max_tier` must not return, and must not
/// audit the plugin as unloaded, while an invocation of it is still running.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lowering_drains_in_flight_invocations_before_unloading() {
    let keypair = IdentityKeyPair::generate();
    let keyring = keyring_for(&keypair);
    let dir = tempfile::tempdir().expect("tempdir");
    write_plugin_package(dir.path(), &keypair, &stress_wasm(), 3);
    let kernel =
        std::sync::Arc::new(Kernel::new(KernelConfig::default(), keyring).expect("kernel"));
    let id = kernel.load_plugin_from_dir(dir.path()).await.expect("load");

    let mut sub = kernel.bus().subscribe();
    let (k, pid) = (kernel.clone(), id.clone());
    let started = std::time::Instant::now();
    // The guest busy-loops for 1500 ms of wall-clock time once it runs.
    let invocation = tokio::spawn(async move { k.invoke(&pid, b"spin:1500", 30_000).await });
    wait_for_phase(&mut sub, LifecyclePhase::Activated).await;

    let outcome = kernel
        .apply_max_tier(Tier::Sandboxed, true, None)
        .await
        .expect("unload authorised");
    // apply_max_tier records W0214 only after the drain, so by the time it
    // returns the 1500 ms invocation has run to completion.
    assert!(
        started.elapsed() >= Duration::from_millis(1400),
        "apply_max_tier returned (and audited the plugin unloaded) after {:?}, while its \
         1500 ms invocation was still running",
        started.elapsed()
    );
    let result = invocation.await.expect("invocation task");
    assert!(
        result.is_ok(),
        "the drained invocation completes: {result:?}"
    );
    assert_eq!(outcome.unloaded, vec![id.clone()]);
    assert_eq!(outcome.drains, vec![report(&id, 1, 0)]);
    assert!(kernel
        .broker()
        .audit_log()
        .snapshot()
        .iter()
        .any(|e| e.code() == Some("ENTANGLE-W0214")));
    assert!(kernel.list_plugins().is_empty());
}

/// The `stream-lines` fixture: a `stream-plugin` component that emits its
/// input line by line, then each inbound chunk, until its input ends.
fn stream_lines_wasm() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../entangle-scheduler/tests/fixtures/stream-lines.wasm"
    ))
    .expect("stream-lines.wasm fixture not found — run entangle-scheduler/tests/fixtures/build.sh")
}

/// Spec §9.4.1 step 4 for streaming tasks: the drain covers an active stream
/// exactly as it covers a one-shot invocation. Lowering the ceiling below a
/// stream plugin's tier refuses new streams of it at once, but releases its
/// grants and audits it as unloaded (`ENTANGLE-W0214`) only once the stream
/// that was running has ended, and after that stream's `Idled`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lowering_drains_active_streams_before_unloading() {
    let keypair = IdentityKeyPair::generate();
    let keyring = keyring_for(&keypair);
    let dir = tempfile::tempdir().expect("tempdir");
    write_plugin_package(dir.path(), &keypair, &stream_lines_wasm(), 2);
    let kernel =
        std::sync::Arc::new(Kernel::new(KernelConfig::default(), keyring).expect("kernel"));
    let id = kernel.load_plugin_from_dir(dir.path()).await.expect("load");
    assert_eq!(kernel.plugin_world(&id), Some("stream-plugin"));

    let mut sub = kernel.bus().subscribe();
    // The guest parks in `next-chunk` until its input ends: the stream stays
    // active for as long as the test holds the driver end open.
    let (port, driver) = entangle_host::stream_port(1);
    let (k, pid) = (kernel.clone(), id.clone());
    let stream = tokio::spawn(async move { k.invoke_stream(&pid, b"", port, 30_000).await });
    wait_for_phase(&mut sub, LifecyclePhase::Activated).await;

    let k = kernel.clone();
    let lowering = tokio::spawn(async move { k.apply_max_tier(Tier::Pure, true, None).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !lowering.is_finished(),
        "the lowering returned while a stream of the affected plugin was still running"
    );
    let w0214 = |kernel: &Kernel| {
        kernel
            .broker()
            .audit_log()
            .snapshot()
            .iter()
            .any(|e| e.code() == Some("ENTANGLE-W0214"))
    };
    assert!(!w0214(&kernel), "audited as unloaded before the drain");
    assert_eq!(
        kernel.broker().registered_tiers().len(),
        1,
        "the plugin's broker registration (and grants) must outlive its running stream"
    );

    // Already draining: a new stream (or one-shot call) of the plugin is refused.
    let (port2, _driver2) = entangle_host::stream_port(1);
    let refused = kernel.invoke_stream(&id, b"", port2, 1_000).await;
    assert!(
        matches!(refused, Err(crate::RuntimeError::NotLoaded(_))),
        "a new stream of a draining plugin: {refused:?}"
    );

    // End the stream: the submitter finishes its input and the guest returns.
    driver
        .input
        .send(entangle_host::StreamInput::End)
        .await
        .expect("guest still reading");
    let ran = tokio::time::timeout(Duration::from_secs(30), stream)
        .await
        .expect("stream ends once its input ends")
        .expect("stream task");
    assert!(ran.is_ok(), "the drained stream completes: {ran:?}");
    let outcome = tokio::time::timeout(Duration::from_secs(30), lowering)
        .await
        .expect("the lowering completes once the stream has ended")
        .expect("lowering task")
        .expect("unload authorised");
    assert_eq!(outcome.unloaded, vec![id.clone()]);
    assert!(w0214(&kernel));
    assert!(kernel.list_plugins().is_empty());
    assert!(kernel.broker().registered_tiers().is_empty());

    // The stream's `Idled` is published before the plugin's `Unloaded`.
    let mut phases = Vec::new();
    while let Ok(Ok(env)) = tokio::time::timeout(Duration::from_secs(1), sub.recv()).await {
        phases.push(env.payload.phase);
    }
    let idled = phases.iter().position(|p| *p == LifecyclePhase::Idled);
    let unloaded = phases.iter().position(|p| *p == LifecyclePhase::Unloaded);
    assert!(
        matches!((idled, unloaded), (Some(i), Some(u)) if i < u),
        "expected Idled before Unloaded, got {phases:?}"
    );
}

fn report(id: &PluginId, finished: u32, cancelled: u32) -> crate::DrainReport {
    crate::DrainReport {
        plugin: id.clone(),
        finished,
        cancelled,
        still_running: 0,
    }
}

fn stopped<T>(result: &Result<T, crate::RuntimeError>, id: &PluginId) -> bool {
    matches!(result, Err(crate::RuntimeError::Stopped(p)) if p == id)
}

/// A lowering that unloads what it must, with `drain` for running calls.
fn lowering(new: Tier, drain: Duration) -> crate::MaxTierChange<'static> {
    crate::MaxTierChange {
        unload: true,
        drain,
        ..crate::MaxTierChange::to(new)
    }
}

/// How long the calls below would run if nothing stopped them. The tests
/// fail before that.
const LONG: Duration = Duration::from_secs(300);

/// Lowering the ceiling ends within a bounded time: a guest that computes
/// without ever calling the host, and a stream that waits for input, are
/// both stopped once the drain time is over, their plugins unloaded and
/// audited. One deadline covers all affected plugins.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lowering_stops_what_still_runs_at_the_drain_deadline() {
    let keypair = IdentityKeyPair::generate();
    let kernel =
        std::sync::Arc::new(Kernel::new(KernelConfig::default(), keyring_for(&keypair)).unwrap());
    let (busy_dir, stream_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    write_named_plugin_package(busy_dir.path(), &keypair, &stress_wasm(), 3, "busy");
    write_named_plugin_package(
        stream_dir.path(),
        &keypair,
        &stream_lines_wasm(),
        3,
        "lines",
    );
    let busy = kernel.load_plugin_from_dir(busy_dir.path()).await.unwrap();
    let lines = kernel
        .load_plugin_from_dir(stream_dir.path())
        .await
        .unwrap();

    let mut sub = kernel.bus().subscribe();
    let (k, id) = (kernel.clone(), busy.clone());
    let call = tokio::spawn(async move { k.invoke(&id, b"spin:300000", 300_000).await });
    wait_for_phase(&mut sub, LifecyclePhase::Activated).await;
    let (port, mut driver) = entangle_host::stream_port(1);
    let (k, id) = (kernel.clone(), lines.clone());
    let stream = tokio::spawn(async move { k.invoke_stream(&id, b"", port, 300_000).await });
    wait_for_phase(&mut sub, LifecyclePhase::Activated).await;

    let started = std::time::Instant::now();
    let drain = Duration::from_millis(300);
    let outcome = kernel
        .change_max_tier(lowering(Tier::Sandboxed, drain), |_| async { Ok(()) })
        .await
        .unwrap();
    assert!(started.elapsed() >= drain, "{:?}", started.elapsed());
    assert!(started.elapsed() < LONG, "{:?}", started.elapsed());
    let mut unloaded = outcome.unloaded.clone();
    unloaded.sort_by_key(ToString::to_string);
    assert_eq!(unloaded, vec![busy.clone(), lines.clone()]);
    assert_eq!(
        outcome.drains,
        vec![report(&busy, 0, 1), report(&lines, 0, 1)]
    );

    let call = call.await.unwrap();
    assert!(stopped(&call, &busy), "{call:?}");
    assert!(call.unwrap_err().to_string().contains("ENTANGLE-E0874"));
    let stream = stream.await.unwrap();
    assert!(stopped(&stream, &lines), "{stream:?}");
    assert!(
        driver.chunks.recv().await.is_none(),
        "the port of the stopped stream is closed"
    );
    assert!(kernel.broker().registered_tiers().is_empty());
    let w0214 = kernel
        .broker()
        .audit_log()
        .snapshot()
        .iter()
        .filter(|e| e.code() == Some("ENTANGLE-W0214"))
        .count();
    assert_eq!(w0214, 2);
}

/// The drain time that a lowering gave to running calls holds: applying the
/// same ceiling again, with a shorter time, does not touch them. Only an
/// unload of the leaving version does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_change_does_not_cut_short_the_drain_of_an_earlier_one() {
    let keypair = IdentityKeyPair::generate();
    let kernel =
        std::sync::Arc::new(Kernel::new(KernelConfig::default(), keyring_for(&keypair)).unwrap());
    let dir = tempfile::tempdir().unwrap();
    write_plugin_package(dir.path(), &keypair, &stress_wasm(), 3);
    let id = kernel.load_plugin_from_dir(dir.path()).await.unwrap();
    let mut sub = kernel.bus().subscribe();
    let (k, pid) = (kernel.clone(), id.clone());
    let call = tokio::spawn(async move { k.invoke(&pid, b"spin:300000", 300_000).await });
    wait_for_phase(&mut sub, LifecyclePhase::Activated).await;

    let k = kernel.clone();
    let first = tokio::spawn(async move {
        k.change_max_tier(lowering(Tier::Sandboxed, LONG), |_| async { Ok(()) })
            .await
    });
    while !kernel.list_plugins().is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for same_or_raised in [Tier::Sandboxed, Tier::Sandboxed, Tier::Networked] {
        let again = kernel
            .change_max_tier(lowering(same_or_raised, Duration::ZERO), |_| async {
                Ok(())
            })
            .await
            .unwrap();
        assert!(again.drains.is_empty(), "{again:?}");
    }
    assert!(!call.is_finished() && !first.is_finished());

    let shortened = kernel.unload_within(&id, Duration::ZERO).await.unwrap();
    assert_eq!(shortened, report(&id, 0, 1));
    assert!(stopped(&call.await.unwrap(), &id));
    let first = first.await.unwrap().unwrap();
    assert_eq!(first.unloaded, vec![id.clone()]);
    assert!(kernel.broker().registered_tiers().is_empty());
}

/// `unload` has the same bound, and the plugin can be loaded again after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unload_stops_what_still_runs_at_its_deadline() {
    let keypair = IdentityKeyPair::generate();
    let kernel =
        std::sync::Arc::new(Kernel::new(KernelConfig::default(), keyring_for(&keypair)).unwrap());
    let dir = tempfile::tempdir().unwrap();
    write_plugin_package(dir.path(), &keypair, &stress_wasm(), 3);
    let id = kernel.load_plugin_from_dir(dir.path()).await.unwrap();
    let mut sub = kernel.bus().subscribe();
    let (k, pid) = (kernel.clone(), id.clone());
    let call = tokio::spawn(async move { k.invoke(&pid, b"spin:300000", 300_000).await });
    wait_for_phase(&mut sub, LifecyclePhase::Activated).await;

    let drained = kernel.unload_within(&id, Duration::ZERO).await.unwrap();
    assert_eq!(drained, report(&id, 0, 1));
    let result = call.await.unwrap();
    assert!(stopped(&result, &id), "{result:?}");
    assert!(kernel.broker().registered_tiers().is_empty());

    kernel.load_plugin_from_dir(dir.path()).await.unwrap();
    assert_eq!(
        kernel.invoke(&id, b"spin:1", 60_000).await.unwrap(),
        b"spun"
    );
}

/// An unload whose caller goes away still completes: the grants of a plugin
/// that left the map do not stay behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unload_completes_when_its_caller_is_dropped() {
    let keypair = IdentityKeyPair::generate();
    let kernel =
        std::sync::Arc::new(Kernel::new(KernelConfig::default(), keyring_for(&keypair)).unwrap());
    let dir = tempfile::tempdir().unwrap();
    write_plugin_package(dir.path(), &keypair, &stress_wasm(), 3);
    let id = kernel.load_plugin_from_dir(dir.path()).await.unwrap();
    let mut sub = kernel.bus().subscribe();
    let (k, pid) = (kernel.clone(), id.clone());
    let call = tokio::spawn(async move { k.invoke(&pid, b"spin:300000", 300_000).await });
    wait_for_phase(&mut sub, LifecyclePhase::Activated).await;

    let unload = kernel.unload_within(&id, Duration::from_millis(500));
    let gave_up = tokio::time::timeout(Duration::from_millis(100), unload).await;
    assert!(gave_up.is_err(), "{gave_up:?}");
    assert!(stopped(&call.await.unwrap(), &id));
    wait_for_phase(&mut sub, LifecyclePhase::Unloaded).await;
    assert!(kernel.broker().registered_tiers().is_empty());
}

/// The new ceiling is saved before anything changes: while `save` runs the
/// old ceiling holds and calls start as before, a load waits and is then
/// judged by the new ceiling, and a failed save changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ceiling_is_saved_before_it_is_applied() {
    let keypair = IdentityKeyPair::generate();
    let kernel =
        std::sync::Arc::new(Kernel::new(KernelConfig::default(), keyring_for(&keypair)).unwrap());
    let (dir, late_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    write_plugin_package(dir.path(), &keypair, &stress_wasm(), 3);
    write_named_plugin_package(late_dir.path(), &keypair, &loadable_wasm(), 3, "late");
    let id = kernel.load_plugin_from_dir(dir.path()).await.unwrap();
    let events = kernel.broker().audit_log().len();

    let change = lowering(Tier::Sandboxed, Duration::from_secs(10));
    let refused = kernel
        .change_max_tier(change, |_| async { Err("disk full".to_owned()) })
        .await;
    assert!(
        matches!(&refused, Err(crate::MaxTierRefusal::NotSaved(why)) if why == "disk full"),
        "{refused:?}"
    );
    assert_eq!(kernel.max_tier_allowed(), Tier::Native);
    assert_eq!(kernel.list_plugins(), vec![id.clone()]);
    assert_eq!(kernel.broker().audit_log().len(), events, "nothing audited");

    let (k, pid) = (kernel.clone(), id.clone());
    let mut sub = kernel.bus().subscribe();
    let (started, late) = tokio::sync::oneshot::channel();
    let save = |affected: Vec<PluginId>| async move {
        assert_eq!(affected, vec![pid.clone()]);
        assert_eq!(k.max_tier_allowed(), Tier::Native);
        assert_eq!(k.invoke(&pid, b"spin:1", 60_000).await.unwrap(), b"spun");
        // A load that starts now passes the old ceiling and is registered.
        let kk = k.clone();
        let late = tokio::spawn(async move { kk.load_plugin_from_dir(late_dir.path()).await });
        wait_for_phase(&mut sub, LifecyclePhase::Registered).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(k.list_plugins(), vec![pid], "a load landed during the save");
        started.send(late).expect("the test waits for the load");
        Ok(())
    };
    let outcome = kernel.change_max_tier(change, save).await.unwrap();
    assert_eq!(outcome.unloaded, vec![id]);
    let refused = late
        .await
        .expect("started by the save")
        .await
        .unwrap()
        .unwrap_err();
    assert!(refused.to_string().contains("ENTANGLE-E0043"), "{refused}");
    assert!(kernel.list_plugins().is_empty());
    assert!(kernel.broker().registered_tiers().is_empty());
}

/// Spec §9.4.1: raising the ceiling is "a privileged, audited operation" —
/// every change of the ceiling leaves an audit entry, not only lowering.
#[tokio::test(flavor = "multi_thread")]
async fn raising_the_ceiling_is_audited() {
    let keyring = keyring_for(&IdentityKeyPair::generate());
    let config = KernelConfig {
        max_tier_allowed: Tier::Networked,
        ..KernelConfig::default()
    };
    let kernel = Kernel::new(config, keyring).expect("kernel");
    let before = kernel.broker().audit_log().snapshot().len();

    kernel
        .apply_max_tier(Tier::Native, false, None)
        .await
        .expect("raising needs no confirmation");
    let events = kernel.broker().audit_log().snapshot();
    assert_eq!(
        events.len(),
        before + 1,
        "one audit event for the raise: {events:?}"
    );
    let last = events.last().expect("event");
    assert_eq!(last.code(), Some("ENTANGLE-I0217"), "{last:?}");

    // Re-applying the same ceiling changes nothing and audits nothing.
    kernel
        .apply_max_tier(Tier::Native, false, None)
        .await
        .expect("no-op");
    assert_eq!(kernel.broker().audit_log().snapshot().len(), before + 1);
}
