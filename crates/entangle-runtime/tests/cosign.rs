//! `[trust] require_cosign` at the kernel and the metric registry: a package
//! without an acceptable cosign signature is refused at load, and one with
//! such a signature still needs its publisher signature.
//!
//! The cosign program is a stand-in script that accepts a bundle whose
//! signature field holds the checksum of the blob; the argument vector is covered by
//! `entangle_signing::cosign`'s own tests. Real cosign is not run.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use entangle_runtime::{
    ExpectedPackage, Kernel, KernelConfig, KeyringSource, LoadOptions, MaxTierChange,
    MetricRegistry, RuntimeError,
};
use entangle_signing::{
    sign_artifact, CosignError, CosignPolicy, IdentityKeyPair, Keyring, TrustEntry,
};
use entangle_types::tier::Tier;

const HELLO: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/hello-pong.wasm");

/// Written once per process, before any other process is started (ETXTBSY).
fn stand_in() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let bin = tempfile::tempdir().unwrap().keep().join("cosign");
        std::fs::write(
            &bin,
            r#"#!/bin/sh
for blob; do :; done
echo run >> "$0.runs"
while [ -e "$0.hang" ]; do sleep 0.1; done
[ "$(sed 's/.*"base64Signature":"\([^"]*\)".*/\1/' "$3")" = "$(cksum < "$blob")" ] || { echo 'invalid signature' >&2; exit 1; }
"#,
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        bin
    })
}

fn policy(program: &Path) -> CosignPolicy {
    CosignPolicy {
        program: program.to_path_buf(),
        // Never the real home directory.
        copies_in: Some(stand_in().with_file_name("copies")),
        ..CosignPolicy::new("id", "issuer")
    }
}

fn keyring(kp: &IdentityKeyPair) -> Keyring {
    let mut kr = Keyring::new();
    kr.add(TrustEntry {
        fingerprint: kp.fingerprint(),
        public_key: *kp.public().as_bytes(),
        publisher_name: "test".into(),
        added_at: 0,
        note: String::new(),
    });
    kr
}

fn write_package(dir: &Path, kp: &IdentityKeyPair) {
    write_version(dir, kp, "0.1.0");
}

fn write_version(dir: &Path, kp: &IdentityKeyPair, version: &str) {
    let manifest = format!(
        "[plugin]\nid = \"{}/hello@{version}\"\nversion = \"{version}\"\ntier = 1\nruntime = \"wasm\"\n",
        kp.fingerprint_hex()
    );
    std::fs::write(dir.join("entangle.toml"), &manifest).unwrap();
    std::fs::write(dir.join("plugin.wasm"), HELLO).unwrap();
    std::fs::write(
        dir.join("plugin.wasm.sig"),
        toml::to_string(&sign_artifact(HELLO, manifest.as_bytes(), kp)).unwrap(),
    )
    .unwrap();
}

/// What the stand-in accepts for the signature file as it is now.
fn cosign_sign(dir: &Path) {
    let sig = std::fs::File::open(dir.join("plugin.wasm.sig")).unwrap();
    let out = std::process::Command::new("cksum")
        .stdin(sig)
        .output()
        .unwrap();
    write_bundle(dir, String::from_utf8(out.stdout).unwrap().trim());
}

fn write_bundle(dir: &Path, signature: &str) {
    // The certificate is a PEM block without a real certificate in it.
    let bundle = format!(
        r#"{{"base64Signature":"{signature}","cert":"LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCkFBQUEKLS0tLS1FTkQgQ0VSVElGSUNBVEUtLS0tLQo="}}"#
    );
    std::fs::write(dir.join("plugin.wasm.sig.sigstore"), bundle).unwrap();
}

fn kernel(kp: &IdentityKeyPair, cosign: Option<CosignPolicy>) -> Kernel {
    let config = KernelConfig {
        cosign,
        ..KernelConfig::default()
    };
    Kernel::new(config, keyring(kp)).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kernel_that_requires_cosign_loads_only_packages_that_carry_it() {
    let script = stand_in();
    let kp = IdentityKeyPair::generate();
    let pkg = tempfile::tempdir().unwrap();
    write_package(pkg.path(), &kp);
    let k = kernel(&kp, Some(policy(script)));

    let refused = |e: RuntimeError, code: &str| {
        assert!(matches!(e, RuntimeError::Cosign(_)), "{e}");
        assert!(e.to_string().contains(code), "{e}");
    };
    // No bundle.
    let e = k.load_plugin_from_dir(pkg.path()).await.unwrap_err();
    refused(e, "ENTANGLE-E0231");
    // A bundle for something else.
    write_bundle(pkg.path(), "1 2");
    let e = k.load_plugin_from_dir(pkg.path()).await.unwrap_err();
    refused(e, "ENTANGLE-E0232");
    // A good one, but no program to check it with.
    cosign_sign(pkg.path());
    let gone = kernel(&kp, Some(policy(&pkg.path().join("no-cosign"))));
    let e = gone.load_plugin_from_dir(pkg.path()).await.unwrap_err();
    refused(e, "ENTANGLE-E0230");
    // Settings that name nobody.
    let nobody = kernel(&kp, Some(CosignPolicy::new("", "")));
    let e = nobody.load_plugin_from_dir(pkg.path()).await.unwrap_err();
    refused(e, "ENTANGLE-E0233");
    // A bundle behind a link is refused unread, like every package file.
    let bundle = pkg.path().join("plugin.wasm.sig.sigstore");
    let moved = pkg.path().join("moved");
    std::fs::rename(&bundle, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &bundle).unwrap();
    let e = k.load_plugin_from_dir(pkg.path()).await.unwrap_err();
    assert!(e.to_string().contains("ENTANGLE-E0440"), "{e}");
    std::fs::rename(&moved, &bundle).unwrap();
    assert!(k.list_plugins().is_empty() && gone.list_plugins().is_empty());

    // The refusals left nothing behind: the same kernel loads it now.
    let id = k.load_plugin_from_dir(pkg.path()).await.unwrap();
    assert_eq!(k.invoke(&id, b"", 10_000).await.unwrap(), b"pong");

    // An acceptable cosign signature does not replace the publisher's: the
    // package of a stranger with a good bundle is refused.
    let stranger = tempfile::tempdir().unwrap();
    write_package(stranger.path(), &IdentityKeyPair::generate());
    cosign_sign(stranger.path());
    let e = k.load_plugin_from_dir(stranger.path()).await.unwrap_err();
    assert!(matches!(e, RuntimeError::Signing(_)), "{e}");

    // Without the setting a bundle is not looked at, good or bad.
    write_bundle(pkg.path(), "1 2");
    let plain = kernel(&kp, None);
    plain.load_plugin_from_dir(pkg.path()).await.unwrap();
}

#[test]
fn metric_packages_need_the_cosign_signature_too() {
    let script = stand_in();
    let kp = IdentityKeyPair::generate();
    let pkg = tempfile::tempdir().unwrap();
    write_package(pkg.path(), &kp);
    let registry = MetricRegistry::new(Arc::new(parking_lot::RwLock::new(keyring(&kp))), "me")
        .with_cosign_policy(Some(policy(script)));
    let load = || registry.load_from_dir(pkg.path()).unwrap_err().to_string();
    assert!(load().contains("ENTANGLE-E0231"), "{}", load());
    // Past the signature checks, the plugin is not a metric component.
    cosign_sign(pkg.path());
    let e = load();
    assert!(e.contains("not an entangle:integrity/metric"), "{e}");

    // A package given in memory has no place for a cosign signature.
    let pkg = entangle_runtime::PluginPackage::from_directory(pkg.path()).unwrap();
    let bundle: entangle_signing::SignatureBundle =
        toml::from_str(&std::fs::read_to_string(&pkg.signature_path).unwrap()).unwrap();
    let e = registry
        .load_package("mem", &pkg.bytes, &pkg.manifest_bytes, &bundle)
        .unwrap_err();
    assert!(
        e.to_string().contains(&CosignError::Missing.to_string()),
        "{e}"
    );
}

/// While the program runs for a new version, the operator can still lower
/// the ceiling and unload the loaded one; and what changed meanwhile counts.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_cosign_holds_up_neither_the_ceiling_nor_an_unload() {
    const LIMIT: Duration = Duration::from_secs(40);
    let own = tempfile::tempdir().unwrap();
    let program = own.path().join("cosign");
    std::os::unix::fs::symlink(stand_in(), &program).unwrap();
    let kp = IdentityKeyPair::generate();
    let (v1, v2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    write_package(v1.path(), &kp);
    write_version(v2.path(), &kp, "0.2.0");
    cosign_sign(v1.path());
    cosign_sign(v2.path());
    let policy = CosignPolicy {
        timeout: Duration::from_secs(600),
        ..policy(&program)
    };
    let config = KernelConfig {
        cosign: Some(policy),
        ..KernelConfig::default()
    };
    let trusted = own.path().join("keyring.toml");
    keyring(&kp).save(&trusted).unwrap();
    let k = Arc::new(
        Kernel::new(
            config,
            KeyringSource::file(&trusted, own.path().join("revoked-publishers.toml")),
        )
        .unwrap(),
    );
    let old = k.load_plugin_from_dir(v1.path()).await.unwrap();

    let hang = own.path().join("cosign.hang");
    std::fs::write(&hang, "").unwrap();
    let load = tokio::spawn({
        let (k, dir) = (Arc::clone(&k), v2.path().to_path_buf());
        async move { k.load_plugin_from_dir(&dir).await }
    });
    let runs = || std::fs::read_to_string(own.path().join("cosign.runs")).unwrap();
    let started = std::time::Instant::now();
    while runs().lines().count() < 2 {
        assert!(started.elapsed() < LIMIT, "the program was not started");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let change = MaxTierChange::to(Tier::Pure);
    tokio::time::timeout(LIMIT, k.change_max_tier(change, |_| async { Ok(()) }))
        .await
        .expect("does not wait for cosign")
        .expect("is not refused");
    tokio::time::timeout(LIMIT, k.unload(&old))
        .await
        .expect("does not wait for cosign")
        .unwrap();

    // The publisher is removed before the program ends.
    Keyring::new().save(&trusted).unwrap();
    std::fs::remove_file(&hang).unwrap();
    let e = load.await.unwrap().unwrap_err();
    assert!(matches!(e, RuntimeError::Signing(_)), "{e}");
    assert!(k.list_plugins().is_empty());
}

/// What the daemon's later tries ask for: never replace what was loaded since.
#[tokio::test(flavor = "multi_thread")]
async fn a_load_can_refuse_to_replace_another_version() {
    let kp = IdentityKeyPair::generate();
    let (v1, v2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    write_package(v1.path(), &kp);
    write_version(v2.path(), &kp, "0.2.0");
    let k = kernel(&kp, None);
    let old = k.load_plugin_from_dir(v1.path()).await.unwrap();
    let digest = |file: &str| {
        let bytes = std::fs::read(v2.path().join(file)).unwrap();
        blake3::hash(&bytes).to_hex().to_string()
    };
    let mut expected = ExpectedPackage {
        plugin_id: old.to_string().replace("0.1.0", "0.2.0").parse().unwrap(),
        artifact_digest: digest("plugin.wasm"),
        manifest_digest: digest("entangle.toml"),
        revoked: Vec::new(),
        cosign_timeout: None,
        only_if_absent: true,
    };
    let load = |e: ExpectedPackage| {
        let (k, dir) = (&k, v2.path());
        async move {
            k.load_plugin_expecting(dir, LoadOptions::default(), &e)
                .await
        }
    };
    let e = load(expected.clone()).await.unwrap_err();
    assert!(matches!(e, RuntimeError::ReloadRaced(_)), "{e}");
    assert_eq!(k.list_plugins(), [old]);
    expected.only_if_absent = false;
    load(expected).await.unwrap();
}

/// The caller is asked again after the checks, and the disabled plugins are
/// looked up once more after its answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_load_is_refused_when_it_is_no_longer_wanted_after_the_checks() {
    let kp = IdentityKeyPair::generate();
    let dir = tempfile::tempdir().unwrap();
    write_package(dir.path(), &kp);
    let k = kernel(&kp, None);
    let id = k.load_plugin_from_dir(dir.path()).await.unwrap();
    k.unload(&id).await.unwrap();

    let opts = LoadOptions::default();
    let dropped = || Err(RuntimeError::NotLoaded(id.clone()));
    let e = k.load_plugin_if(dir.path(), opts, None, &dropped).await;
    assert!(matches!(e, Err(RuntimeError::NotLoaded(_))), "{e:?}");
    let disabled = || {
        k.set_disabled_plugins([id.to_string()]);
        Ok(())
    };
    let e = k.load_plugin_if(dir.path(), opts, None, &disabled).await;
    assert!(matches!(e, Err(RuntimeError::PluginDisabled(_))), "{e:?}");
    assert!(k.list_plugins().is_empty());

    k.set_disabled_plugins([]);
    k.load_plugin_if(dir.path(), opts, None, &|| Ok(()))
        .await
        .unwrap();
}
