use ed25519_dalek::{pkcs8::DecodePublicKey, Signature, VerifyingKey};
use std::{env, fs, path::PathBuf};

fn main() {
    let root = PathBuf::from(env::args_os().nth(1).unwrap());
    let challenge = fs::read(root.join("challenge")).unwrap();
    for (key, sig) in [("public", "challenge.sig"), ("new-public.pem", "new-signature")] {
        let public = VerifyingKey::from_public_key_pem(&fs::read_to_string(root.join(key)).unwrap()).unwrap();
        let raw: [u8; 64] = fs::read(root.join(sig)).unwrap().try_into().unwrap();
        let signature = Signature::from_bytes(&raw);
        public.verify_strict(&challenge, &signature).unwrap();
        assert!(public.verify_strict(b"modified", &signature).is_err());
    }
    println!("Legacy verifier accepted both current challenge signatures and rejected modified messages.");
}
