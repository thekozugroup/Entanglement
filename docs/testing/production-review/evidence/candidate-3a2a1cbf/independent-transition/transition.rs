use entangle_signing::{IdentityKeyPair, IdentityPublicKey, Signature};
use std::{env, fs, path::PathBuf};

fn main() {
    let work = PathBuf::from(env::args_os().nth(1).unwrap());
    let private = fs::read_to_string(work.join("private")).unwrap();
    let public = fs::read_to_string(work.join("public")).unwrap();
    let key = IdentityKeyPair::from_pem(&private).unwrap();
    let trusted = IdentityPublicKey::from_pem(&public).unwrap();
    assert_eq!(key.public(), trusted);
    assert_eq!(key.to_pem(), private);
    assert_eq!(trusted.to_pem(), public);
    let original = b"Entanglement cross-version signing compatibility fixture";
    let bytes: [u8; 64] = fs::read(work.join("sig")).unwrap().try_into().unwrap();
    let existing = Signature(bytes);
    trusted.verify(original, &existing).unwrap();
    assert_eq!(key.sign(original).0, existing.0);

    let challenge = fs::read(work.join("challenge")).unwrap();
    let signature = key.sign(&challenge);
    trusted.verify(&challenge, &signature).unwrap();
    assert!(trusted.verify(b"modified", &signature).is_err());
    fs::write(work.join("challenge.sig"), signature.0).unwrap();

    let new_identity = IdentityKeyPair::generate();
    let new_public = new_identity.public();
    assert_ne!(new_public, trusted);
    let new_signature = new_identity.sign(&challenge);
    new_public.verify(&challenge, &new_signature).unwrap();
    assert!(trusted.verify(&challenge, &new_signature).is_err());
    fs::write(work.join("new-public.pem"), new_public.to_pem()).unwrap();
    fs::write(work.join("new-signature"), new_signature.0).unwrap();
    println!("Persisted identity {} and fresh OS identity {} verified", trusted.fingerprint_hex(), new_public.fingerprint_hex());
}
