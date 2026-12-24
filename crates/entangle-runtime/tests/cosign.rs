//! `[trust] require_cosign` at the kernel and the metric registry: a package
//! without an acceptable cosign signature is refused at load, and one with
//! such a signature still needs its publisher signature.
//!
//! The cosign program is a stand-in script that accepts a bundle holding the
//! checksum of the blob; the argument vector is covered by
//! `entangle_signing::cosign`'s own tests. Real cosign is not run.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use entangle_runtime::{Kernel, KernelConfig, MetricRegistry, RuntimeError};
use entangle_signing::{
    sign_artifact, CosignError, CosignPolicy, IdentityKeyPair, Keyring, TrustEntry,
};

const HELLO: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/hello-pong.wasm");

/// Written once per process, before any other process is started (ETXTBSY).
fn stand_in() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let bin = tempfile::tempdir().unwrap().keep().join("cosign");
        std::fs::write(
            &bin,
            "#!/bin/sh\nfor blob; do :; done\n\
             [ \"$(cat \"$3\")\" = \"$(cksum < \"$blob\")\" ] || { echo 'invalid signature' >&2; exit 1; }\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        bin
    })
}

fn policy(program: &Path) -> CosignPolicy {
    CosignPolicy {
        program: program.to_path_buf(),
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
    let manifest = format!(
        "[plugin]\nid = \"{}/hello@0.1.0\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n",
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
    std::fs::write(dir.join("plugin.wasm.sig.sigstore"), out.stdout).unwrap();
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
    std::fs::write(pkg.path().join("plugin.wasm.sig.sigstore"), "1 2").unwrap();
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
    std::fs::write(pkg.path().join("plugin.wasm.sig.sigstore"), "1 2").unwrap();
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
