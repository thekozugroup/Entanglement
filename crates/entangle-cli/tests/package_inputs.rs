//! What may and may not change a plugin package (spec §9.3): the place of the
//! source and its path dependencies, cargo settings around the project, the
//! rest of its workspace, and a provenance record that does not fit.
//!
//! The plugins built here have no registry dependencies and compile for
//! `wasm32-wasip2` in a few seconds. Two complete checkouts of this
//! repository are compared in `reproducible.rs`.

#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Output;

use assert_cmd::Command;
use entangle_oci::PackageFiles;
use serde_json::Value;
use tempfile::TempDir;

/// One test: an isolated home that trusts the fixture key.
struct Env {
    root: TempDir,
}

const TARGET: &str = "wasm32-wasip2";

fn key() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/repro-ci-key.pem")
}

fn keypair() -> entangle_signing::IdentityKeyPair {
    entangle_signing::IdentityKeyPair::from_pem(&std::fs::read_to_string(key()).unwrap()).unwrap()
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn rustc_release() -> String {
    let out = std::process::Command::new("rustc")
        .arg("-vV")
        .output()
        .unwrap();
    text(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("release: "))
        .unwrap()
        .to_owned()
}

impl Env {
    fn new() -> Self {
        let env = Env {
            root: TempDir::new().unwrap(),
        };
        std::fs::create_dir_all(env.cargo_home()).unwrap();
        let public = hex::encode(keypair().public().as_bytes());
        env.entangle()
            .args(["keyring", "add", &public, "--name", "fixture"])
            .assert()
            .success();
        env
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    /// An empty cargo home: nothing here needs the registry.
    fn cargo_home(&self) -> PathBuf {
        self.path("home/.cargo")
    }

    fn entangle(&self) -> Command {
        let mut c = Command::cargo_bin("entangle").unwrap();
        if std::env::var_os("RUSTUP_HOME").is_none() {
            let home = std::env::var_os("HOME").map(PathBuf::from).unwrap();
            c.env("RUSTUP_HOME", home.join(".rustup"));
        }
        c.env("HOME", self.path("home"))
            .env("CARGO_HOME", self.cargo_home());
        for var in [
            "SOURCE_DATE_EPOCH",
            "CARGO_TARGET_DIR",
            "RUSTC",
            "RUSTFLAGS",
        ] {
            c.env_remove(var);
        }
        c
    }

    fn build_with(&self, project: &Path, setup: impl FnOnce(&mut Command)) -> Output {
        let mut c = self.entangle();
        c.args(["plugins", "build"])
            .arg(project)
            .arg("--key")
            .arg(key());
        setup(&mut c);
        c.output().unwrap()
    }

    /// Build `project` and return its archive.
    fn build(&self, project: &Path) -> PathBuf {
        archive(project, &self.build_with(project, |_| {}))
    }

    fn verify(&self, package: &Path, project: &Path) -> (bool, String) {
        let out = self
            .entangle()
            .args(["plugins", "verify", "--rebuild"])
            .arg(package)
            .arg("--source")
            .arg(project)
            .output()
            .unwrap();
        let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
        assert_eq!(out.status.success(), all.contains("PASS: "), "{all}");
        (out.status.success(), all)
    }

    #[track_caller]
    fn passes(&self, package: &Path, project: &Path) -> String {
        let (ok, out) = self.verify(package, project);
        assert!(ok, "{out}");
        out
    }

    #[track_caller]
    fn fails(&self, package: &Path, project: &Path, needle: &str) {
        let (ok, out) = self.verify(package, project);
        assert!(!ok, "expected {needle:?}:\n{out}");
        let fail = out.lines().find(|l| l.starts_with("FAIL: "));
        assert!(
            fail.is_some_and(|l| l.contains(needle)),
            "expected {needle:?} in:\n{out}"
        );
    }
}

#[track_caller]
fn archive(project: &Path, out: &Output) -> PathBuf {
    assert!(
        out.status.success(),
        "{}{}",
        text(&out.stdout),
        text(&out.stderr)
    );
    let archive = project.join("dist/tiny-0.1.0.tar.zst");
    assert!(archive.is_file());
    archive
}

fn unpack(archive: &Path) -> PackageFiles {
    entangle_oci::unpack(&std::fs::read(archive).unwrap()).unwrap()
}

fn provenance(archive: &Path) -> Value {
    serde_json::from_slice(&unpack(archive).provenance.unwrap()).unwrap()
}

/// `archive` with `from` in its provenance replaced by `to`, everything else
/// in the form the build writes.
#[track_caller]
fn forge(archive: &Path, from: &str, to: &str) -> PathBuf {
    let mut files = unpack(archive);
    let record = text(&files.provenance.unwrap());
    assert_eq!(record.matches(from).count(), 1, "{from:?} in:\n{record}");
    files.provenance = Some(record.replace(from, to).into_bytes());
    let out = archive.with_file_name("forged.tar.zst");
    std::fs::write(&out, entangle_oci::pack(&files).unwrap()).unwrap();
    out
}

const ENTANGLE_TOML: &str = "[plugin]\nid = \"PUBLISHER_PLACEHOLDER/tiny@0.1.0\"\n\
     version = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n\n[capabilities]\n\n\
     [build]\nwit_world = \"entangle:plugin@0.1.0/plugin\"\n";

fn package(name: &str, rest: &str) -> String {
    format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{rest}")
}

fn lock(packages: &str) -> String {
    format!("version = 4\n{packages}")
}

/// The files every plugin project has, next to its `Cargo.toml` and source.
fn plugin_files(dir: &Path) {
    write(&dir.join("entangle.toml"), ENTANGLE_TOML);
    write(
        &dir.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{}\"\n", rustc_release()),
    );
}

const LIB: &str = "#[no_mangle]\npub extern \"C\" fn tiny(x: u32) -> u32 { x.wrapping_mul(3) }\n";

/// A plugin without dependencies.
fn tiny(dir: &Path) {
    plugin_files(dir);
    write(
        &dir.join("Cargo.toml"),
        &package(
            "tiny",
            "\n[workspace]\n\n[lib]\ncrate-type = [\"cdylib\"]\n",
        ),
    );
    write(
        &dir.join("Cargo.lock"),
        &lock("\n[[package]]\nname = \"tiny\"\nversion = \"0.1.0\"\n"),
    );
    write(&dir.join("src/lib.rs"), LIB);
}

/// `<checkout>/plugin`, which depends on `<checkout>/sdk` by path, outside
/// its own workspace, as a plugin depends on an SDK checkout. The symbols are
/// kept, so the crate identities are visible in the component. The SDK's
/// build script puts its `OUT_DIR` into a panic message.
fn plugin_with_sdk(checkout: &Path) -> PathBuf {
    let plugin = checkout.join("plugin");
    plugin_files(&plugin);
    write(
        &plugin.join("Cargo.toml"),
        &package(
            "tiny",
            "\n[workspace]\n\n[lib]\ncrate-type = [\"cdylib\"]\n\n\
             [dependencies]\nsdk = { path = \"../sdk\" }\n",
        ),
    );
    write(
        &plugin.join("Cargo.lock"),
        &lock(
            "\n[[package]]\nname = \"sdk\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"tiny\"\n\
             version = \"0.1.0\"\ndependencies = [\n \"sdk\",\n]\n",
        ),
    );
    write(
        &plugin.join("src/lib.rs"),
        "#[no_mangle]\npub extern \"C\" fn tiny(x: u32) -> u32 { sdk::one(x) ^ sdk::two(x) }\n",
    );
    let sdk = checkout.join("sdk");
    write(&sdk.join("Cargo.toml"), &package("sdk", ""));
    write(
        &sdk.join("build.rs"),
        "fn main() {\n    let out = std::env::var(\"OUT_DIR\").unwrap();\n    \
         std::fs::write(format!(\"{out}/gen.rs\"), \"pub fn gen(x: Option<u32>) -> u32 { \
         x.expect(\\\"generated\\\") }\\n\").unwrap();\n}\n",
    );
    write(
        &sdk.join("src/lib.rs"),
        "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n\
         #[inline(never)]\npub fn one(x: u32) -> u32 { gen(x.checked_add(1)) }\n\
         #[inline(never)]\npub fn two(x: u32) -> u32 { gen(x.checked_mul(7)) }\n",
    );
    plugin
}

/// The defect this file exists for: cargo's `-C metadata` contains the path
/// of a path dependency, and it reaches the component.
#[test]
fn the_place_of_a_path_dependency_does_not_change_the_package() {
    let env = Env::new();
    let a = plugin_with_sdk(&env.path("a"));
    let b = plugin_with_sdk(&env.path("another/much deeper/checkout"));
    let (pa, pb) = (env.build(&a), env.build(&b));
    assert_eq!(unpack(&pa).wasm, unpack(&pb).wasm, "the components differ");
    assert_eq!(std::fs::read(&pa).unwrap(), std::fs::read(&pb).unwrap());
    let prov = provenance(&pa);
    assert_eq!(prov["build"]["crate_ids"], "entangle-crate-ids-1");
    assert_eq!(prov["schema"], 2);
    // Verified from the other checkout, down to the bytes of the archive.
    let out = env.passes(&pa, &b);
    assert!(out.contains("archive sha256 "), "{out}");

    // An ordinary release build of the same project, whose output sits in the
    // same target directory, still has cargo's identities: the package build
    // must neither reuse nor disturb it.
    let plain = std::process::Command::new("cargo")
        .args(["build", "--release", "--locked", "--target", TARGET])
        .current_dir(&a)
        .env("CARGO_HOME", env.cargo_home())
        .env_remove("CARGO_TARGET_DIR")
        .output()
        .unwrap();
    assert!(plain.status.success(), "{}", text(&plain.stderr));
    let again = env.build(&a);
    assert_eq!(std::fs::read(&again).unwrap(), std::fs::read(&pb).unwrap());
}

/// The same for a native plugin, on one host. The host executable keeps its
/// symbol table, which names the crates and their object files.
#[cfg(target_os = "linux")]
#[test]
fn the_place_of_a_path_dependency_does_not_change_a_native_package() {
    let env = Env::new();
    let native = |checkout: PathBuf| {
        let plugin = plugin_with_sdk(&checkout);
        let manifest = plugin.join("Cargo.toml");
        let text = std::fs::read_to_string(&manifest).unwrap();
        write(
            &manifest,
            &text.replace("[lib]\ncrate-type = [\"cdylib\"]\n\n", ""),
        );
        std::fs::remove_file(plugin.join("src/lib.rs")).unwrap();
        write(
            &plugin.join("src/main.rs"),
            "fn main() { println!(\"{}\", sdk::one(1) ^ sdk::two(2)); }\n",
        );
        write(
            &plugin.join("entangle.toml"),
            &ENTANGLE_TOML
                .replace("tier = 1", "tier = 5")
                .replace("\"wasm\"", "\"native\""),
        );
        plugin
    };
    let a = native(env.path("a"));
    let b = native(env.path("another/much deeper/checkout"));
    let (pa, pb) = (env.build(&a), env.build(&b));
    assert!(unpack(&pa).native);
    assert!(
        unpack(&pa).wasm == unpack(&pb).wasm,
        "the executables differ"
    );
    assert_eq!(std::fs::read(&pa).unwrap(), std::fs::read(&pb).unwrap());
}

/// Settings around the project that used to reach the build unseen.
#[test]
fn cargo_settings_from_the_environment_do_not_change_the_package() {
    let env = Env::new();
    let project = plugin_with_sdk(&env.path("checkout"));
    let want = std::fs::read(env.build(&project)).unwrap();

    // A cargo home with a compiler wrapper, as people set for a build cache.
    write(
        &env.cargo_home().join("config.toml"),
        "[build]\nrustc-wrapper = \"/no/such/wrapper\"\nrustc-workspace-wrapper = \"/none\"\n\
         rustc = \"/no/such/rustc\"\nrustflags = [\"-Copt-level=1\"]\n",
    );
    let out = env.build_with(&project, |c| {
        c.env("CARGO_PROFILE_RELEASE_OPT_LEVEL", "0")
            .env("CARGO_PROFILE_RELEASE_PANIC", "abort")
            .env("CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS", "true")
            .env("CARGO_TARGET_WASM32_WASIP2_LINKER", "/no/such/linker")
            .env("CARGO_BUILD_TARGET", "wasm32-unknown-unknown")
            .env("CARGO_BUILD_BUILD_DIR", env.path("elsewhere"))
            .env("RUSTC_BOOTSTRAP", "1");
    });
    let archive = archive(&project, &out);
    assert_eq!(std::fs::read(archive).unwrap(), want);
    assert!(!env.path("elsewhere").exists());
    for var in ["CARGO_PROFILE_RELEASE_OPT_LEVEL", "RUSTC_BOOTSTRAP"] {
        let line = format!("ignoring {var} from the environment");
        assert!(text(&out.stdout).contains(&line), "{}", text(&out.stdout));
    }
}

/// `$RUSTC` would also answer the version question, so it could name any
/// toolchain. A profile outside the project cannot be overridden.
#[test]
fn another_compiler_and_outside_profiles_are_refused() {
    let env = Env::new();
    let project = env.path("tiny");
    tiny(&project);
    let refused = |out: Output, needles: &[&str]| {
        let err = text(&out.stderr);
        assert!(!out.status.success(), "built anyway:\n{err}");
        for n in needles {
            assert!(err.contains(n), "expected {n:?} in:\n{err}");
        }
        assert!(!project.join("dist").exists() && !project.join("target").exists());
    };
    let real = std::process::Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .unwrap();
    let real = format!("{}/bin/rustc", text(&real.stdout).trim());
    refused(
        env.build_with(&project, |c| {
            c.env("RUSTC", &real);
        }),
        &["ENTANGLE-E0943", "environment variable RUSTC="],
    );

    let config = env.cargo_home().join("config.toml");
    write(&config, "[profile.release]\nlto = \"fat\"\n");
    refused(
        env.build_with(&project, |_| {}),
        &[
            "ENTANGLE-E0970",
            "[profile.release]",
            "home/.cargo/config.toml",
        ],
    );
    std::fs::remove_file(&config).unwrap();
    // Above the project, but not in the cargo home.
    write(&env.path(".cargo/config.toml"), "paths = [\"/x\"]\n");
    refused(
        env.build_with(&project, |_| {}),
        &["ENTANGLE-E0970", "paths = "],
    );
    std::fs::remove_file(env.path(".cargo/config.toml")).unwrap();
    // In the project it is source: it applies and is covered by the digest.
    write(
        &project.join(".cargo/config.toml"),
        "[profile.release]\nopt-level = 0\n",
    );
    let archive = env.build(&project);
    env.passes(&archive, &project);
}

/// cargo lists all members of a workspace; the plugin is the one whose
/// directory was named. The rest of the workspace that applies to it (the
/// lockfile, the profile) is covered by the provenance.
#[test]
fn a_workspace_member_is_selected_by_its_directory() {
    let env = Env::new();
    let ws = env.path("ws");
    // `aaa` comes first in cargo's list, and the workspace builds it by default.
    let members = "[workspace]\nresolver = \"2\"\nmembers = [\"aaa\", \"tiny\"]\n\
                   default-members = [\"aaa\"]\n\n[profile.release]\nopt-level = \"s\"\n";
    write(&ws.join("Cargo.toml"), members);
    let entry = |n: &str| format!("\n[[package]]\nname = \"{n}\"\nversion = \"0.1.0\"\n");
    write(
        &ws.join("Cargo.lock"),
        &lock(&format!("{}{}", entry("aaa"), entry("tiny"))),
    );
    let cdylib = "\n[lib]\ncrate-type = [\"cdylib\"]\n";
    write(&ws.join("aaa/Cargo.toml"), &package("aaa", cdylib));
    write(&ws.join("aaa/src/lib.rs"), &LIB.replace("tiny", "wrong"));
    let project = ws.join("tiny");
    plugin_files(&project);
    // The library may have another name than the package.
    write(
        &project.join("Cargo.toml"),
        &package(
            "tiny",
            "\n[lib]\nname = \"other_name\"\ncrate-type = [\"cdylib\"]\n",
        ),
    );
    write(&project.join("src/lib.rs"), LIB);

    let archive = env.build(&project);
    let has = |wasm: &[u8], name: &[u8]| wasm.windows(name.len()).any(|w| w == name);
    let wasm = unpack(&archive).wasm;
    assert!(has(&wasm, b"tiny") && !has(&wasm, b"wrong"));
    let digest = provenance(&archive)["workspace_digest"].clone();
    assert!(digest.as_str().is_some_and(|d| d.starts_with("sha256:")));
    env.passes(&archive, &project);

    write(&ws.join("Cargo.toml"), &members.replace("\"s\"", "3"));
    env.fails(&archive, &project, "workspace files differ");

    // The root of this workspace is not a package.
    plugin_files(&ws);
    let out = env.build_with(&ws, |_| {});
    let err = text(&out.stderr);
    assert!(
        !out.status.success() && err.contains("ENTANGLE-E0973"),
        "{err}"
    );
}

/// `--source-date-epoch` wins over the variable; a value that is no number
/// is an error instead of being replaced by the default.
#[test]
fn the_source_date_epoch_can_be_given_as_a_flag() {
    let env = Env::new();
    let project = env.path("tiny");
    tiny(&project);
    let wasm = env.path("prebuilt.wasm");
    std::fs::write(&wasm, b"\0asm\x01\0\0\0").unwrap();
    let build = |flag: Option<&str>, var: &str| {
        env.build_with(&project, |c| {
            c.arg("--wasm").arg(&wasm).env("SOURCE_DATE_EPOCH", var);
            if let Some(f) = flag {
                c.args(["--source-date-epoch", f]);
            }
        })
    };
    let created_at = |out: &Output| {
        let sig = text(&unpack(&archive(&project, out)).signature);
        let v: toml::Table = toml::from_str(&sig).unwrap();
        v["created_at"].as_integer().unwrap()
    };
    assert_eq!(
        created_at(&build(Some("1600000000"), "1700000000")),
        1_600_000_000
    );
    assert_eq!(created_at(&build(None, "1700000000")), 1_700_000_000);
    std::fs::remove_dir_all(project.join("dist")).unwrap();
    let out = build(None, "last tuesday");
    let err = text(&out.stderr);
    assert!(
        !out.status.success() && err.contains("ENTANGLE-E0971"),
        "{err}"
    );
    assert!(!project.join("dist").exists());
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
    text(&out.stdout).trim().to_owned()
}

/// The provenance says whether the source was the commit it names, and the
/// rebuild checks both statements.
#[test]
fn the_recorded_commit_and_dirty_flag_are_checked() {
    let env = Env::new();
    let project = env.path("tiny");
    tiny(&project);
    git(&project, &["init", "-q"]);
    write(&project.join(".gitignore"), "target/\ndist/\n");
    git(&project, &["add", "-A"]);
    git(&project, &["commit", "-q", "-m", "one"]);
    let first = git(&project, &["rev-parse", "HEAD"]);

    let clean = env.build(&project);
    assert_eq!(provenance(&clean)["git_commit"], first.as_str());
    assert_eq!(provenance(&clean)["git_dirty"], false);
    let clean_bytes = std::fs::read(&clean).unwrap();
    // The build's own output is not a change.
    assert_eq!(std::fs::read(env.build(&project)).unwrap(), clean_bytes);

    // An uncommitted change is recorded, with a warning.
    write(&project.join("src/lib.rs"), &LIB.replace("(3)", "(5)"));
    let out = env.build_with(&project, |_| {});
    assert!(text(&out.stderr).contains("not exactly git commit"));
    let dirty = env.path("dirty.tar.zst");
    std::fs::copy(archive(&project, &out), &dirty).unwrap();
    assert_eq!(provenance(&dirty)["git_dirty"], true);
    let said = env.passes(&dirty, &project);
    assert!(said.contains("not exactly that commit"), "{said}");

    // The same record claiming a clean tree.
    let lie = forge(&dirty, "\"git_dirty\": true", "\"git_dirty\": false");
    env.fails(&lie, &project, "without other changes");
    // A commit that exists but has other content.
    git(&project, &["commit", "-qam", "two"]);
    let second = git(&project, &["rev-parse", "HEAD"]);
    let honest = env.build(&project);
    env.passes(&honest, &project);
    let lie = forge(&honest, &second, &first);
    env.fails(&lie, &project, "git commit differs");
    // A commit nobody has. A shallow clone cannot tell, and says so.
    let lie = forge(&honest, &second, &"0".repeat(40));
    env.fails(&lie, &project, "does not have");
    let url = format!("file://{}", project.display());
    git(
        env.root.path(),
        &["clone", "-q", "--depth", "1", &url, "shallow"],
    );
    let said = env.passes(&lie, &env.path("shallow"));
    assert!(said.contains("NOT checked"), "{said}");
    // The true record holds at a later commit with the same content.
    git(&project, &["commit", "-q", "--allow-empty", "-m", "three"]);
    let said = env.passes(&honest, &project);
    assert!(said.contains(&format!("git commit {second}")), "{said}");
}

/// `--clone` takes the source from git at the recorded commit, so the state of
/// the working directory does not matter. The path dependency is in the same
/// repository and comes with it.
#[test]
fn a_rebuild_from_a_clone_uses_the_recorded_commit() {
    let env = Env::new();
    let repo = env.path("repo");
    let project = plugin_with_sdk(&repo);
    write(&repo.join(".gitignore"), "target/\ndist/\n");
    git(&repo, &["init", "-q"]);
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "one"]);
    let package = env.path("package.tar.zst");
    std::fs::copy(env.build(&project), &package).unwrap();
    assert_eq!(provenance(&package)["git_dirty"], false);

    write(
        &project.join("src/lib.rs"),
        "compile_error!(\"moved on\");\n",
    );
    git(&repo, &["commit", "-qam", "two"]);
    env.fails(&package, &project, "source digest differs");
    let verify = |package: &Path| {
        let out = env
            .entangle()
            .args(["plugins", "verify", "--rebuild", "--clone"])
            .arg(package)
            .arg("--source")
            .arg(&project)
            .output()
            .unwrap();
        let all = format!("{}{}", text(&out.stdout), text(&out.stderr));
        (out.status.success(), all)
    };
    let (ok, out) = verify(&package);
    assert!(ok && out.contains("PASS: "), "{out}");

    for (from, to) in [
        ("\"git_dirty\": false", "\"git_dirty\": true".to_owned()),
        (
            provenance(&package)["git_commit"].as_str().unwrap(),
            "0".repeat(40),
        ),
        (
            provenance(&package)["git_commit"].as_str().unwrap(),
            "--upload-pack=x".to_owned(),
        ),
    ] {
        let (ok, out) = verify(&forge(&package, from, &to));
        assert!(!ok && out.contains("ENTANGLE-E0974"), "{out}");
    }
}

/// Every field of the record is compared, and so is the archive itself.
#[test]
fn a_false_provenance_field_or_repacked_archive_fails_verification() {
    let env = Env::new();
    let project = env.path("tiny");
    tiny(&project);
    let archive = env.build(&project);
    let bytes = std::fs::read(&archive).unwrap();
    env.passes(&archive, &project);

    let record = provenance(&archive);
    let fails = |from: &str, to: &str, needle: &str| {
        env.fails(&forge(&archive, from, to), &project, needle);
    };
    fails("\"schema\": 2", "\"schema\": 3", "ENTANGLE-E0831");
    fails("\"schema\": 2,", "", "ENTANGLE-E0831");
    fails(
        record["plugin_id"].as_str().unwrap(),
        "someone/else@0.1.0",
        "plugin id differs",
    );
    fails(
        "entangle-crate-ids-1",
        "entangle-crate-ids-9",
        "crate identities differ",
    );
    fails(
        record["manifest_blake3"].as_str().unwrap(),
        &"0".repeat(64),
        "manifest_blake3 is",
    );
    fails(
        "\"git_commit\": null",
        "\"git_commit\": null,\n  \"git_dirty\": false",
        "git_dirty is false",
    );
    fails(
        "\"schema\": 2",
        "\"reviewed_by\": \"nobody\",\n  \"schema\": 2",
        "reviewed_by is",
    );
    fails("\"threads\": 1", "\"threads\": 0", "0 threads");

    // The same files with data that zstd readers skip after them.
    let mut padded = bytes.clone();
    padded.extend(b"\x50\x2a\x4d\x18\x04\0\0\0junk");
    let other = env.path("padded.tar.zst");
    std::fs::write(&other, padded).unwrap();
    assert_eq!(unpack(&other), unpack(&archive));
    env.fails(&other, &project, "archive differs from the rebuilt one");
}

/// A large package built with `--threads` records it, so its archive can be
/// compared too.
#[test]
fn a_threaded_archive_is_reproduced_with_the_recorded_thread_count() {
    let env = Env::new();
    let project = env.path("tiny");
    tiny(&project);
    // Data that does not compress: a linear congruential generator.
    let mut x = 1u32;
    let data: Vec<u8> = std::iter::repeat_with(|| {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (x >> 24) as u8
    })
    .take(200_000)
    .collect();
    std::fs::write(project.join("src/data.bin"), data).unwrap();
    write(
        &project.join("src/lib.rs"),
        &format!(
            "{LIB}#[no_mangle]\npub static DATA: [u8; 200000] = *include_bytes!(\"data.bin\");\n"
        ),
    );
    let archive = archive(
        &project,
        &env.build_with(&project, |c| {
            c.args(["--threads", "3"]);
        }),
    );
    assert_eq!(provenance(&archive)["archive"]["threads"], 3);
    let said = env.passes(&archive, &project);
    assert!(said.contains("archive sha256 "), "{said}");
    let lie = env.path("lie.tar.zst");
    let mut files = unpack(&archive);
    let single = text(&files.provenance.unwrap()).replace("\"threads\": 3", "\"threads\": 1");
    files.provenance = Some(single.into_bytes());
    std::fs::write(&lie, entangle_oci::pack_with_threads(&files, 3).unwrap()).unwrap();
    env.fails(&lie, &project, "archive differs from the rebuilt one");
}

/// Packages with provenance schema 1 were built with cargo's own crate
/// identities and without a computed `implied_tier`. They still verify, by
/// those rules.
#[test]
fn a_package_with_provenance_schema_1_still_verifies() {
    let env = Env::new();
    let project = plugin_with_sdk(&env.path("checkout"));
    let new = env.build(&project);
    let mut files = unpack(&new);
    let record = text(&files.provenance.unwrap());

    // What the earlier build ran: the same flags, cargo's own identities.
    let sysroot = std::process::Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .unwrap();
    let old_target = env.path("old-target");
    let flags: Vec<String> = [
        (project.display().to_string(), "/entangle/src"),
        (
            env.path("checkout/sdk").display().to_string(),
            "/entangle/deps/sdk",
        ),
        (old_target.display().to_string(), "/entangle/target"),
        (text(&sysroot.stdout).trim().to_owned(), "/entangle/sysroot"),
    ]
    .iter()
    .map(|(from, to)| format!("--remap-path-prefix={from}={to}"))
    .collect();
    let args = ["build", "--release", "--locked", "--target", TARGET];
    let out = std::process::Command::new("cargo")
        .args(args)
        .current_dir(&project)
        .env("CARGO_HOME", env.cargo_home())
        .env("CARGO_TARGET_DIR", &old_target)
        .env("CARGO_ENCODED_RUSTFLAGS", flags.join("\x1f"))
        .env("CARGO_INCREMENTAL", "0")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    let wasm = std::fs::read(old_target.join(TARGET).join("release/tiny.wasm")).unwrap();
    assert!(wasm != files.wasm, "the schemes must be distinguishable");
    let manifest = text(&files.manifest).replace("implied_tier = 1\n", "");
    assert_ne!(manifest.as_bytes(), files.manifest);

    // The record as that version wrote it: without the fields added later.
    let hash = |b: &[u8]| blake3::hash(b).to_hex().to_string();
    let record = record
        .replace("\"schema\": 2", "\"schema\": 1")
        .replace(&hash(&files.wasm), &hash(&wasm))
        .replace(&hash(&files.manifest), &hash(manifest.as_bytes()));
    let cut = |text: String, from: &str, to: &str| {
        let start = text
            .find(from)
            .unwrap_or_else(|| panic!("{from:?} in {text}"));
        let end = start + text[start..].find(to).unwrap();
        format!("{}{}", &text[..start], &text[end..])
    };
    let record = cut(record, ",\n  \"archive\"", "\n}");
    let record = cut(record, ",\n    \"crate_ids\"", "\n  }");
    let record = cut(record, ",\n      \"--package\"", "\n    ]");
    let bundle =
        entangle_signing::sign_artifact_at(&wasm, manifest.as_bytes(), &keypair(), 1_704_067_200);
    files.wasm = wasm;
    files.manifest = manifest.into_bytes();
    files.signature = toml::to_string(&bundle).unwrap().into_bytes();
    files.provenance = Some(record.into_bytes());
    let old = env.path("old.tar.zst");
    std::fs::write(&old, entangle_oci::pack(&files).unwrap()).unwrap();
    env.passes(&old, &project);
}
