//! `Kernel::precompile`: an installed package is compiled into the AOT cache
//! before it is loaded, and only one that a load would accept.

use entangle_observability::Registry;
use entangle_runtime::{AotCacheConfig, Kernel, KernelConfig, Precompiled};
use entangle_signing::{sign_artifact, CosignPolicy, IdentityKeyPair, Keyring, TrustEntry};
use entangle_types::tier::Tier;
use std::path::Path;

const HELLO: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/hello-pong.wasm");

fn keyring_for(kp: &IdentityKeyPair) -> Keyring {
    let mut kr = Keyring::new();
    kr.add(TrustEntry {
        fingerprint: kp.fingerprint(),
        public_key: *kp.public().as_bytes(),
        publisher_name: "precompile".into(),
        added_at: 0,
        note: String::new(),
    });
    kr
}

fn write_package(dir: &Path, kp: &IdentityKeyPair) -> String {
    std::fs::create_dir_all(dir).unwrap();
    let id = format!("{}/hello@0.1.0", kp.fingerprint_hex());
    let manifest =
        format!("[plugin]\nid = \"{id}\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n");
    std::fs::write(dir.join("entangle.toml"), &manifest).unwrap();
    std::fs::write(dir.join("plugin.wasm"), HELLO).unwrap();
    std::fs::write(
        dir.join("plugin.wasm.sig"),
        toml::to_string(&sign_artifact(HELLO, manifest.as_bytes(), kp)).unwrap(),
    )
    .unwrap();
    id
}

fn kernel(cache: &Path, kp: &IdentityKeyPair, config: KernelConfig) -> Kernel {
    Kernel::new(
        KernelConfig {
            aot_cache: Some(AotCacheConfig::new(cache)),
            ..config
        },
        keyring_for(kp),
    )
    .unwrap()
    .with_metrics(Registry::new())
}

fn compiled_entries(cache: &Path) -> usize {
    std::fs::read_dir(cache)
        .unwrap()
        .filter(|e| {
            let path = e.as_ref().unwrap().path();
            path.extension().is_some_and(|x| x == "cwasm")
        })
        .count()
}

#[tokio::test]
async fn a_package_is_compiled_before_it_is_loaded() {
    let tmp = tempfile::tempdir().unwrap();
    let kp = IdentityKeyPair::generate();
    let (pkg, cache) = (tmp.path().join("pkg"), tmp.path().join("aot"));
    write_package(&pkg, &kp);
    let kernel = kernel(&cache, &kp, KernelConfig::default());
    let keyring = keyring_for(&kp);

    assert_eq!(
        kernel.precompile(&pkg, &keyring).unwrap(),
        Precompiled::Compiled
    );
    assert_eq!(compiled_entries(&cache), 1);
    assert!(kernel.list_plugins().is_empty(), "nothing is loaded");
    assert_eq!(
        kernel.precompile(&pkg, &keyring).unwrap(),
        Precompiled::Cached
    );

    // The load finds what precompilation stored, and still works.
    let id = kernel.load_plugin_from_dir(&pkg).await.unwrap();
    assert_eq!(compiled_entries(&cache), 1);
    assert!(!kernel.invoke(&id, b"x", 10_000).await.unwrap().is_empty());
    assert_eq!(
        kernel.precompile(&pkg, &keyring).unwrap(),
        Precompiled::Skipped("it is loaded")
    );
}

#[test]
fn a_package_that_fails_the_signature_is_never_compiled() {
    let tmp = tempfile::tempdir().unwrap();
    let kp = IdentityKeyPair::generate();
    let (pkg, cache) = (tmp.path().join("pkg"), tmp.path().join("aot"));
    write_package(&pkg, &kp);
    let kernel = kernel(&cache, &kp, KernelConfig::default());

    // The keyring given decides, not the one the kernel started with.
    let err = kernel.precompile(&pkg, &Keyring::new()).unwrap_err();
    assert!(err.to_string().contains("signature"), "{err}");

    // Signed by somebody else than the manifest's publisher.
    let other = IdentityKeyPair::generate();
    let manifest = std::fs::read(pkg.join("entangle.toml")).unwrap();
    std::fs::write(
        pkg.join("plugin.wasm.sig"),
        toml::to_string(&sign_artifact(HELLO, &manifest, &other)).unwrap(),
    )
    .unwrap();
    kernel.precompile(&pkg, &keyring_for(&other)).unwrap_err();

    // Changed after signing.
    write_package(&pkg, &kp);
    let mut bytes = HELLO.to_vec();
    bytes.push(0);
    std::fs::write(pkg.join("plugin.wasm"), bytes).unwrap();
    kernel.precompile(&pkg, &keyring_for(&kp)).unwrap_err();

    assert_eq!(compiled_entries(&cache), 0);
}

#[test]
fn what_a_load_would_refuse_by_policy_is_not_compiled() {
    let tmp = tempfile::tempdir().unwrap();
    let kp = IdentityKeyPair::generate();
    let (pkg, cache) = (tmp.path().join("pkg"), tmp.path().join("aot"));
    let id = write_package(&pkg, &kp);
    let keyring = keyring_for(&kp);

    let disabled = kernel(
        &cache,
        &kp,
        KernelConfig {
            disabled_plugins: vec![id],
            ..KernelConfig::default()
        },
    );
    assert_eq!(
        disabled.precompile(&pkg, &keyring).unwrap(),
        Precompiled::Skipped("it is disabled")
    );

    // The package declares tier 1; no ceiling is below that, so raise it.
    let manifest = std::fs::read_to_string(pkg.join("entangle.toml"))
        .unwrap()
        .replace("tier = 1", "tier = 3");
    std::fs::write(pkg.join("entangle.toml"), &manifest).unwrap();
    let capped = kernel(
        &cache,
        &kp,
        KernelConfig {
            max_tier_allowed: Tier::try_from(2u8).unwrap(),
            ..KernelConfig::default()
        },
    );
    assert_eq!(
        capped.precompile(&pkg, &keyring).unwrap(),
        Precompiled::Skipped("it is above the tier ceiling")
    );
    assert_eq!(compiled_entries(&cache), 0);
}

#[test]
fn without_a_cache_there_is_nothing_to_do() {
    let tmp = tempfile::tempdir().unwrap();
    let kp = IdentityKeyPair::generate();
    let kernel = Kernel::new(KernelConfig::default(), keyring_for(&kp)).unwrap();
    assert_eq!(
        kernel.precompile(tmp.path(), &keyring_for(&kp)).unwrap(),
        Precompiled::Skipped("there is no AOT cache")
    );
}

/// A package that a load would refuse for its cosign signature is not compiled
/// either.
#[tokio::test]
async fn a_package_without_the_required_cosign_signature_is_not_compiled() {
    let tmp = tempfile::tempdir().unwrap();
    let kp = IdentityKeyPair::generate();
    let (pkg, cache) = (tmp.path().join("pkg"), tmp.path().join("aot"));
    write_package(&pkg, &kp);
    let config = KernelConfig {
        cosign: Some(CosignPolicy::new("id", "issuer")),
        ..KernelConfig::default()
    };
    let kernel = kernel(&cache, &kp, config);

    let err = kernel.precompile(&pkg, &keyring_for(&kp)).unwrap_err();
    assert!(err.to_string().contains("ENTANGLE-E0231"), "{err}");
    assert_eq!(compiled_entries(&cache), 0);
}
