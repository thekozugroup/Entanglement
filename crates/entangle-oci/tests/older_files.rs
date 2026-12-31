//! A detached archive signature and a signed mirror listing of an earlier
//! release. `tests/fixtures/biscuit6-dalek2/README.md` says how they were
//! made.

use std::path::PathBuf;

use entangle_oci::{verify_archive_signature, verify_listing, ListingVerification, MirrorKeyring};
use entangle_signing::{IdentityKeyPair, Keyring, RevocationSet};

fn fixture(name: &str) -> PathBuf {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fixtures/biscuit6-dalek2"
    );
    PathBuf::from(dir).join(name)
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(fixture(name)).unwrap()
}

#[test]
fn older_archive_signature_and_listing_verify() {
    let publisher = IdentityKeyPair::from_seed(&[0x33; 32]);
    let keyring = Keyring::load(&fixture("state/keyring.toml"), &RevocationSet::new()).unwrap();
    let signature = read("package/archive.sig");
    let signed =
        verify_archive_signature(&read("package/artifact.bin"), &signature, &keyring).unwrap();
    assert_eq!(signed.signer, publisher.fingerprint_hex());
    assert!(signed.plugin_id.ends_with("/old-crypto@1.0.0"));
    assert!(verify_archive_signature(b"other", &signature, &keyring).is_err());

    let mut mirrors = MirrorKeyring::new();
    mirrors.add_public_key(&publisher.public(), "mirror");
    let signature = read("package/listing.json.sig");
    let check = |listing: &[u8]| {
        verify_listing(
            listing,
            Some(&signature),
            "entangle/old-crypto",
            &mirrors,
            1_767_225_600,
        )
        .0
    };
    let mut listing = read("package/listing.json");
    assert!(matches!(
        check(&listing),
        ListingVerification::Verified { .. }
    ));
    listing.push(b'\n');
    assert!(matches!(
        check(&listing),
        ListingVerification::Invalid { .. }
    ));
}
