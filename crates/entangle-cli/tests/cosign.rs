//! `[trust] require_cosign` and `plugins build --cosign` through the CLI.
//!
//! The cosign program is a stand-in script. The signature field of its bundle
//! is `<identity> <issuer> <checksum of the blob>`; `verify-blob` accepts it
//! when the identity and issuer match the expressions given and the checksum
//! is that of the blob, and `sign-blob` writes one for `$SIGN_AS`. Real
//! cosign and a real Rekor entry are not exercised: that needs a network
//! identity.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::OnceLock;

use assert_cmd::Command;
use entangle_oci::{pack, unpack, write_pack, PackageFiles};
use entangle_signing::{sign_artifact_at, IdentityKeyPair, Keyring, TrustEntry};
use tempfile::TempDir;

const IDENTITY: &str = "https://ci.example/alice/hello";
const ISSUER: &str = "https://issuer.example";

/// Written once per process, before any other process is started (ETXTBSY).
fn stand_in() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let bin = TempDir::new().unwrap().keep().join("cosign");
        std::fs::write(
            &bin,
            r#"#!/bin/sh
sum() { cksum < "$1" | cut -d' ' -f1; }
case "$1" in
sign-blob)
  [ "$2 $3 $#" = "--yes --bundle 5" ] || { echo "bad arguments: $*" >&2; exit 64; }
  [ -n "$SIGN_AS" ] || { echo "login failed" >&2; exit 1; }
  # The certificate is a PEM block without a real certificate in it.
  printf '{"base64Signature":"%s","cert":"%s"}' "$SIGN_AS $(sum "$5")" \
    "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCkFBQUEKLS0tLS1FTkQgQ0VSVElGSUNBVEUtLS0tLQo=" > "$4" ;;
verify-blob)
  [ "$2 $4 $6 $#" = "--bundle --certificate-identity-regexp --certificate-oidc-issuer-regexp 8" ] || { echo "bad arguments: $*" >&2; exit 64; }
  read -r id issuer sum <<FIELDS
$(sed 's/.*"base64Signature":"\([^"]*\)".*/\1/' "$3")
FIELDS
  echo "$id" | grep -Eq -- "$(echo "$5" | sed 's/(?:/(/')" || { echo "no identity matched" >&2; exit 1; }
  echo "$issuer" | grep -Eq -- "$(echo "$7" | sed 's/(?:/(/')" || { echo "no issuer matched" >&2; exit 1; }
  [ "$sum" = "$(sum "$8")" ] || { echo "invalid signature" >&2; exit 1; }
  [ -z "$THEN_OVERWRITE" ] || echo replaced > "$THEN_OVERWRITE" ;;
*) exit 64 ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        bin
    })
}

struct Machine {
    home: TempDir,
}

impl Machine {
    /// A machine that trusts `publisher` and whose config.toml is `config`.
    fn new(publisher: &IdentityKeyPair, config: &str) -> Self {
        let home = TempDir::new().unwrap();
        let mut ring = Keyring::new();
        ring.add(TrustEntry {
            fingerprint: publisher.fingerprint(),
            public_key: *publisher.public().as_bytes(),
            publisher_name: "test".into(),
            added_at: 0,
            note: String::new(),
        });
        ring.save(&home.path().join(".entangle/keyring.toml"))
            .unwrap();
        std::fs::write(home.path().join(".entangle/config.toml"), config).unwrap();
        Self { home }
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::cargo_bin("entangle").unwrap();
        cmd.env("HOME", self.home.path())
            .env_remove("ENTANGLE_ALLOW_LOCAL")
            .args(args);
        cmd
    }

    fn install(&self, archive: &[u8]) -> Output {
        let p = self.home.path().join("in.tar.zst");
        std::fs::write(&p, archive).unwrap();
        self.run(&["plugins", "install", p.to_str().unwrap(), "--no-load"])
    }

    fn installed(&self) -> PathBuf {
        self.home.path().join(".entangle/plugins/hello")
    }
}

fn err(o: &Output) -> String {
    assert!(
        !o.status.success(),
        "should have failed: {}",
        String::from_utf8_lossy(&o.stdout)
    );
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn ok(o: &Output) -> String {
    assert!(
        o.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn requiring(program: &Path) -> String {
    format!(
        "[trust]\nrequire_cosign = true\ncosign_identity = 'https://ci\\.example/alice/.*'\n\
         cosign_issuer = 'https://issuer\\.example'\ncosign_program = {program:?}\n"
    )
}

fn files(k: &IdentityKeyPair) -> PackageFiles {
    named(k, "hello")
}

fn named(k: &IdentityKeyPair, name: &str) -> PackageFiles {
    let wasm = b"\0asm\x01\x00\x00\x00 fake component".to_vec();
    let manifest = format!(
        "[plugin]\nid = \"{}/{name}@0.1.0\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n",
        k.fingerprint_hex()
    );
    let bundle = sign_artifact_at(&wasm, manifest.as_bytes(), k, 1);
    PackageFiles {
        manifest: manifest.into_bytes(),
        wasm,
        signature: toml::to_string(&bundle).unwrap().into_bytes(),
        ..PackageFiles::default()
    }
}

/// A bundle by `who` over the publisher signature file of `f`.
fn bundle(f: &PackageFiles, who: &str) -> Vec<u8> {
    let d = TempDir::new().unwrap();
    std::fs::write(d.path().join("blob"), &f.signature).unwrap();
    let out = d.path().join("bundle");
    let status = std::process::Command::new(stand_in())
        .env("SIGN_AS", who)
        .args(["sign-blob", "--yes", "--bundle"])
        .arg(&out)
        .arg(d.path().join("blob"))
        .status()
        .unwrap();
    assert!(status.success());
    std::fs::read(out).unwrap()
}

#[test]
fn an_install_needs_an_acceptable_cosign_signature_once_it_is_required() {
    let script = stand_in();
    let alice = IdentityKeyPair::from_seed(&[1; 32]);
    let plain = files(&alice);
    let with = |cosign: Vec<u8>| {
        pack(&PackageFiles {
            cosign: Some(cosign),
            ..plain.clone()
        })
        .unwrap()
    };
    let good = with(bundle(&plain, &format!("{IDENTITY} {ISSUER}")));

    let m = Machine::new(&alice, &requiring(script));
    let refused = |archive: &[u8], code: &str| {
        let e = err(&m.install(archive));
        assert!(e.contains(code) && e.contains("NOT installed"), "{e}");
        assert!(!m.installed().exists(), "nothing may be written");
    };
    refused(&pack(&plain).unwrap(), "ENTANGLE-E0231");
    // A bundle with a bare key says nothing about an identity. The stand-in
    // would accept this one.
    let bare = String::from_utf8(bundle(&plain, &format!("{IDENTITY} {ISSUER}")))
        .unwrap()
        .replace(
            "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCkFBQUEKLS0tLS1FTkQgQ0VSVElGSUNBVEUtLS0tLQo=",
            "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KQUFBQQotLS0tLUVORCBQVUJMSUMgS0VZLS0tLS0K",
        );
    refused(&with(bare.into_bytes()), "ENTANGLE-E0232");
    // Signed by somebody else, by the right name from another issuer, and by
    // the right identity for other bytes.
    let mallory = format!("https://ci.example/mallory/hello {ISSUER}");
    refused(&with(bundle(&plain, &mallory)), "ENTANGLE-E0232");
    let elsewhere = format!("{IDENTITY} https://other.example");
    refused(&with(bundle(&plain, &elsewhere)), "ENTANGLE-E0232");
    let mut other = plain.clone();
    other.signature.push(b'\n');
    refused(
        &with(bundle(&other, &format!("{IDENTITY} {ISSUER}"))),
        "ENTANGLE-E0232",
    );

    // The good one installs, and the bundle stays with the plugin: the
    // kernel checks it again at every load.
    let out = ok(&m.install(&good));
    assert!(out.contains("cosign signature accepted"), "{out}");
    let on_disk = PackageFiles::read_dir(&m.installed()).unwrap();
    assert_eq!(pack(&on_disk).unwrap(), good);

    // A machine without cosign refuses even that.
    let without = Machine::new(&alice, &requiring(&m.home.path().join("no-cosign")));
    let e = err(&without.install(&good));
    assert!(e.contains("ENTANGLE-E0230"), "{e}");
    assert!(!without.installed().exists());

    // The publisher signature stays required.
    let stranger = Machine::new(&IdentityKeyPair::from_seed(&[9; 32]), &requiring(script));
    let e = err(&stranger.install(&good));
    assert!(e.contains("ENTANGLE-E0101"), "{e}");

    // Off (the default), the bundle is neither needed nor judged.
    let off = Machine::new(&alice, "");
    ok(&off.install(&with(b"nonsense".to_vec())));
}

#[test]
fn a_requirement_that_names_nobody_is_refused_not_ignored() {
    let alice = IdentityKeyPair::from_seed(&[1; 32]);
    let m = Machine::new(&alice, "[trust]\nrequire_cosign = true\n");
    let e = err(&m.install(&pack(&files(&alice)).unwrap()));
    assert!(e.contains("ENTANGLE-E0233"), "{e}");
    assert!(!m.installed().exists());

    // `config set` refuses to write such a file, and accepts the settings in
    // an order that never leaves one behind.
    let m = Machine::new(&alice, "");
    let e = err(&m.run(&["config", "set", "trust.require_cosign", "true"]));
    assert!(e.contains("ENTANGLE-E0233"), "{e}");
    for (key, value) in [
        ("trust.cosign_identity", "alice@example\\.org"),
        ("trust.cosign_issuer", "https://accounts\\.example"),
        ("trust.require_cosign", "true"),
    ] {
        ok(&m.run(&["config", "set", key, value]));
    }
    let e = err(&m.install(&pack(&files(&alice)).unwrap()));
    assert!(e.contains("ENTANGLE-E0231"), "{e}");
}

#[test]
fn build_cosign_puts_the_bundle_into_the_archive_and_a_changed_build_drops_it() {
    let script = stand_in();
    let alice = IdentityKeyPair::from_seed(&[1; 32]);
    let m = Machine::new(&alice, &requiring(script));
    let key = m.home.path().join("key.pem");
    std::fs::write(&key, alice.to_pem()).unwrap();
    let project = m.home.path().join("hello");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        project.join("entangle.toml"),
        "[plugin]\nid = \"x/hello@0.1.0\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n",
    )
    .unwrap();
    let wasm = m.home.path().join("hello.wasm");
    std::fs::write(&wasm, b"\0asm\x01\x00\x00\x00 one").unwrap();
    let build = |cosign: bool, sign_as: &str| {
        let mut cmd = m.command(&["plugins", "build"]);
        cmd.arg(&project).arg("--key").arg(&key);
        cmd.arg("--wasm").arg(&wasm).env("SIGN_AS", sign_as);
        if cosign {
            cmd.arg("--cosign");
        }
        cmd.output().unwrap()
    };
    let dist = project.join("dist");
    let archive = || std::fs::read(dist.join("hello-0.1.0.tar.zst")).unwrap();
    let who = format!("{IDENTITY} {ISSUER}");

    ok(&build(true, &who));
    let signed = archive();
    let in_archive = unpack(&signed).unwrap().cosign.expect("bundle packed");
    let on_disk = std::fs::read(dist.join("plugin.wasm.sig.sigstore")).unwrap();
    assert_eq!(in_archive, on_disk);
    ok(&m.install(&signed));
    let verify = |p: &Path| m.run(&["plugins", "verify", p.to_str().unwrap()]);
    ok(&verify(&dist));

    // The same plugin again: its signature file is unchanged, so the bundle
    // still covers it.
    ok(&build(false, ""));
    assert_eq!(archive(), signed);

    // Another artifact: the old bundle must not travel with it.
    std::fs::write(&wasm, b"\0asm\x01\x00\x00\x00 two").unwrap();
    ok(&build(false, ""));
    assert_eq!(unpack(&archive()).unwrap().cosign, None);
    let e = err(&verify(&dist));
    assert!(e.contains("ENTANGLE-E0231"), "{e}");

    // cosign failing fails the build.
    let e = err(&build(true, ""));
    assert!(e.contains("did not sign"), "{e}");
    assert!(!dist.join("plugin.wasm.sig.sigstore").exists());
}

/// A pack is checked like a single package, and as a whole.
#[test]
fn a_pack_needs_an_acceptable_cosign_signature_for_every_package() {
    let alice = IdentityKeyPair::from_seed(&[1; 32]);
    let bob = IdentityKeyPair::from_seed(&[2; 32]);
    let entry = |k: &IdentityKeyPair| TrustEntry {
        fingerprint: k.fingerprint(),
        public_key: *k.public().as_bytes(),
        publisher_name: "test".into(),
        added_at: 0,
        note: String::new(),
    };
    let mut packer = Keyring::new();
    packer.add(entry(&alice));
    packer.add(entry(&bob));
    let signed = |files: PackageFiles, who: &str| {
        let cosign = Some(bundle(&files, who));
        pack(&PackageFiles { cosign, ..files }).unwrap()
    };
    let who = format!("{IDENTITY} {ISSUER}");
    let hello = signed(named(&alice, "hello"), &who);
    let mallory = format!("https://ci.example/mallory/x {ISSUER}");

    let m = Machine::new(&alice, &requiring(stand_in()));
    let keyring = m.home.path().join(".entangle/keyring.toml");
    let before = std::fs::read(&keyring).unwrap();
    let install = |packages: &[Vec<u8>]| {
        let file = m.home.path().join("in.entanglepack");
        std::fs::write(&file, write_pack(packages, &packer).unwrap()).unwrap();
        let mut args = vec!["plugins", "install", file.to_str().unwrap(), "--no-load"];
        let bob = bob.fingerprint_hex();
        if packages.len() > 1 {
            args.extend(["--trust-pack-keys", &bob]);
        }
        m.run(&args)
    };
    for (other, code) in [
        (pack(&named(&bob, "other")).unwrap(), "ENTANGLE-E0231"),
        (signed(named(&bob, "other"), &mallory), "ENTANGLE-E0232"),
    ] {
        let e = err(&install(&[hello.clone(), other]));
        assert!(e.contains(code), "{e}");
        assert!(e.contains("nothing from the pack was installed"), "{e}");
        assert!(!m.home.path().join(".entangle/plugins").exists());
        assert_eq!(std::fs::read(&keyring).unwrap(), before);
    }
    ok(&install(&[hello, signed(named(&bob, "other"), &who)]));
    assert!(m.installed().exists());
    assert_ne!(std::fs::read(&keyring).unwrap(), before);
}

/// A build from the catalog has no cosign signature. It must not take the
/// place of an installed plugin that has one.
#[test]
fn a_catalog_build_is_refused_before_it_replaces_anything() {
    let alice = IdentityKeyPair::from_seed(&[1; 32]);
    let m = Machine::new(&alice, &requiring(stand_in()));
    let plain = files(&alice);
    let cosign = Some(bundle(&plain, &format!("{IDENTITY} {ISSUER}")));
    let good = PackageFiles { cosign, ..plain };
    ok(&m.install(&pack(&good).unwrap()));

    std::fs::write(m.home.path().join(".entangle/identity.key"), alice.to_pem()).unwrap();
    let catalog = m.home.path().join("catalog");
    std::fs::create_dir_all(catalog.join("hello")).unwrap();
    std::fs::write(
        catalog.join("hello/entangle.toml"),
        "[plugin]\nid = \"x/hello@0.2.0\"\nversion = \"0.2.0\"\ntier = 1\nruntime = \"wasm\"\n",
    )
    .unwrap();
    let wasm = m.home.path().join("hello.wasm");
    std::fs::write(&wasm, b"\0asm\x01\x00\x00\x00 new").unwrap();
    let install = || {
        let mut cmd = m.command(&["plugins", "install", "hello", "--no-load", "--catalog"]);
        cmd.arg(&catalog).arg("--wasm").arg(&wasm);
        cmd.output().unwrap()
    };
    let e = err(&install());
    assert!(e.contains("ENTANGLE-E0231"), "{e}");
    assert!(e.contains("plugins build") && e.contains("--cosign"), "{e}");
    assert_eq!(PackageFiles::read_dir(&m.installed()).unwrap(), good);

    // It is the requirement that refuses it.
    std::fs::write(m.home.path().join(".entangle/config.toml"), "").unwrap();
    ok(&install());
}

/// The kernel inside the CLI (`--allow-local`) has the requirement too.
#[test]
fn a_local_load_needs_the_cosign_signature() {
    let alice = IdentityKeyPair::from_seed(&[1; 32]);
    let m = Machine::new(&alice, &requiring(stand_in()));
    let dir = m.home.path().join("pkg");
    let plain = files(&alice);
    std::fs::create_dir_all(&dir).unwrap();
    plain.write_dir(&dir).unwrap();
    let load = || err(&m.run(&["--allow-local", "plugins", "load", dir.to_str().unwrap()]));
    let e = load();
    assert!(e.contains("ENTANGLE-E0231"), "{e}");
    // With it, the load gets as far as the artifact, which is not a component.
    let cosign = Some(bundle(&plain, &format!("{IDENTITY} {ISSUER}")));
    PackageFiles { cosign, ..plain }.write_dir(&dir).unwrap();
    let e = load();
    assert!(!e.contains("ENTANGLE-E023"), "{e}");
}

/// `plugins verify` reads the package once: its verdict is about one package
/// even if the file changes while cosign runs.
#[test]
fn verify_judges_the_package_that_cosign_was_given() {
    let alice = IdentityKeyPair::from_seed(&[1; 32]);
    let m = Machine::new(&alice, &requiring(stand_in()));
    let plain = files(&alice);
    let cosign = Some(bundle(&plain, &format!("{IDENTITY} {ISSUER}")));
    let archive = m.home.path().join("hello.tar.zst");
    std::fs::write(&archive, pack(&PackageFiles { cosign, ..plain }).unwrap()).unwrap();
    let mut verify = m.command(&["plugins", "verify"]);
    verify.arg(&archive).env("THEN_OVERWRITE", &archive);
    let out = ok(&verify.output().unwrap());
    assert!(out.contains("PASS"), "{out}");
    assert_eq!(std::fs::read(&archive).unwrap(), b"replaced\n");
    err(&m.run(&["plugins", "verify", archive.to_str().unwrap()]));
}

/// `plugins build --cosign` finds `cosign` with the same rules as the check:
/// not through a relative directory in `PATH`, nor in one that every user can
/// write to. The stand-in would sign.
#[test]
fn build_does_not_sign_with_a_replaceable_cosign() {
    let script = stand_in();
    let alice = IdentityKeyPair::from_seed(&[1; 32]);
    let m = Machine::new(&alice, "");
    let key = m.home.path().join("key.pem");
    std::fs::write(&key, alice.to_pem()).unwrap();
    std::fs::write(
        m.home.path().join("entangle.toml"),
        "[plugin]\nid = \"x/hello@0.1.0\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n",
    )
    .unwrap();
    let wasm = m.home.path().join("hello.wasm");
    std::fs::write(&wasm, b"\0asm\x01\x00\x00\x00 one").unwrap();
    let bin = m.home.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let mode = |mode| {
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    std::os::unix::fs::symlink(script, bin.join("cosign")).unwrap();
    // The other directories stay, for the tools the stand-in uses.
    let others: Vec<PathBuf> = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .filter(|d| !d.join("cosign").exists())
        .collect();
    let build = |first: &Path| {
        let path = std::iter::once(first.to_owned()).chain(others.clone());
        let mut cmd = m.command(&["plugins", "build", "."]);
        cmd.current_dir(m.home.path())
            .env("PATH", std::env::join_paths(path).unwrap())
            .env("SIGN_AS", format!("{IDENTITY} {ISSUER}"));
        cmd.arg("--key").arg(&key).arg("--wasm").arg(&wasm);
        cmd.arg("--cosign").output().unwrap()
    };
    mode(0o755);
    ok(&build(&bin));
    let e = err(&build(Path::new("bin")));
    assert!(e.contains("ENTANGLE-E0230"), "{e}");
    mode(0o777);
    let e = err(&build(&bin));
    assert!(
        e.contains("ENTANGLE-E0230") && e.contains("every user"),
        "{e}"
    );
    assert!(!m.home.path().join("dist/plugin.wasm.sig.sigstore").exists());
}

/// A config.toml that cannot be read, here a link that leads nowhere, may name
/// another cosign program. The one from `PATH` is not run in its place.
#[test]
fn build_cosign_does_not_guess_the_program_of_a_config_it_cannot_read() {
    let alice = IdentityKeyPair::from_seed(&[1; 32]);
    let m = Machine::new(&alice, "");
    let home = m.home.path();
    std::fs::write(home.join("key.pem"), alice.to_pem()).unwrap();
    std::fs::write(
        home.join("entangle.toml"),
        "[plugin]\nid = \"x/hello@0.1.0\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n",
    )
    .unwrap();
    std::fs::write(home.join("hello.wasm"), b"\0asm\x01\x00\x00\x00 one").unwrap();
    let mut path = vec![stand_in().parent().unwrap().to_owned()];
    path.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap()));
    let path = std::env::join_paths(path).unwrap();
    let build = || {
        m.command(&["plugins", "build", "--cosign"])
            .arg(home)
            .arg("--key")
            .arg(home.join("key.pem"))
            .arg("--wasm")
            .arg(home.join("hello.wasm"))
            .env("SIGN_AS", format!("{IDENTITY} {ISSUER}"))
            .env("PATH", &path)
            .output()
            .unwrap()
    };
    ok(&build());

    let config = home.join(".entangle/config.toml");
    std::fs::remove_file(&config).unwrap();
    std::os::unix::fs::symlink("gone.toml", &config).unwrap();
    let e = err(&build());
    assert!(
        e.contains("config.toml") && e.contains("symbolic link"),
        "{e}"
    );
}
