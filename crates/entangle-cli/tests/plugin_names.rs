//! Naming a loaded plugin without its version (spec §9.3): the commands that
//! act on a loaded plugin, against an in-process daemon and, for
//! `--allow-local`, without one.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;

use entangle_bin::{config as dcfg, server, state::DaemonState};
use entangle_peers::PeerStore;
use entangle_runtime::Kernel;
use entangle_scheduler::{Dispatcher, WorkerPool};
use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, TrustEntry};
use entangle_types::peer_id::PeerId;

const HELLO: &[u8] = include_bytes!("../../entangle-host/tests/fixtures/hello-pong.wasm");

/// A signed package of the hello plugin called `name`, its publisher added to
/// `keyring`. Returns the plugin id.
fn package(dir: &Path, name: &str, keyring: &mut Keyring) -> String {
    let kp = IdentityKeyPair::generate();
    let id = format!("{}/{name}@0.1.0", kp.fingerprint_hex());
    let manifest = format!(
        "[plugin]\nid = \"{id}\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n\n[capabilities]\n"
    );
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("entangle.toml"), &manifest).unwrap();
    std::fs::write(dir.join("plugin.wasm"), HELLO).unwrap();
    std::fs::write(
        dir.join("plugin.wasm.sig"),
        toml::to_string(&sign_artifact(HELLO, manifest.as_bytes(), &kp)).unwrap(),
    )
    .unwrap();
    keyring.add(TrustEntry {
        fingerprint: kp.fingerprint(),
        public_key: *kp.public().as_bytes(),
        publisher_name: name.into(),
        added_at: 0,
        note: String::new(),
    });
    id
}

async fn entangle(home: &Path, args: &[&str]) -> Output {
    let home = home.to_owned();
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_entangle"))
            .args(&args)
            .env("HOME", &home)
            .env_remove("ENTANGLE_ALLOW_LOCAL")
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

/// The stdout of a run that must succeed.
async fn ok(home: &Path, args: &[&str]) -> String {
    let out = entangle(home, args).await;
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// The stderr of a run that must fail.
async fn refused(home: &Path, args: &[&str]) -> String {
    let out = entangle(home, args).await;
    assert!(!out.status.success(), "{args:?} succeeded");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn without_version(id: &str) -> &str {
    id.split_once('@').unwrap().0
}

#[tokio::test(flavor = "multi_thread")]
async fn loaded_plugins_can_be_named_without_the_version() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("h");
    let cdir = home.join(".entangle");
    std::fs::create_dir_all(&cdir).unwrap();

    // Two publishers' `hello`, and one `solo`.
    let mut keyring = Keyring::new();
    let dirs: Vec<PathBuf> = ["a", "b", "c"].iter().map(|d| tmp.path().join(d)).collect();
    let first = package(&dirs[0], "hello", &mut keyring);
    let second = package(&dirs[1], "hello", &mut keyring);
    let solo = package(&dirs[2], "solo", &mut keyring);

    let cfg = dcfg::load_config(&cdir.join("config.toml")).unwrap();
    let kernel = Arc::new(Kernel::new(dcfg::kernel_config(&cfg, &cdir), keyring).unwrap());
    for dir in &dirs {
        kernel.load_plugin_from_dir(dir).await.unwrap();
    }
    let pool = WorkerPool::new();
    let identity = IdentityKeyPair::generate();
    let local = PeerId::from_public_key_bytes(identity.public().as_bytes());
    let state = Arc::new(DaemonState::new(
        kernel.clone(),
        Arc::new(Dispatcher::new(pool.clone(), kernel.clone(), local)),
        pool,
        PeerStore::new(),
        identity,
        "names".into(),
    ));
    let sock = cdir.join("sock");
    {
        let (sock, state) = (sock.clone(), state.clone());
        tokio::spawn(async move {
            let _ = server::serve(sock, state).await;
        });
    }
    for _ in 0..1000 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(sock.exists(), "daemon socket never appeared");

    // One match: by name alone.
    let out = ok(&home, &["plugins", "invoke", "solo", "--input", "world"]).await;
    // The output itself, with nothing around it (spec §9.3).
    assert_eq!(out, "Hello, world!\n");
    let out = ok(&home, &["compute", "dispatch", "solo", "--input", "world"]).await;
    assert!(out.contains("Hello, world!"), "{out}");
    let out = ok(&home, &["perms", "list", "solo"]).await;
    assert!(out.contains(&solo), "{out}");
    // With the version and without the publisher.
    let out = ok(
        &home,
        &["plugins", "invoke", "solo@0.1.0", "--input", "world"],
    )
    .await;
    assert_eq!(out, "Hello, world!\n");
    let out = ok(
        &home,
        &["compute", "dispatch", "solo@0.1.0", "--input", "world"],
    )
    .await;
    assert!(out.contains("Hello, world!"), "{out}");
    let out = ok(&home, &["perms", "list", "solo@0.1.0"]).await;
    assert!(out.contains(&solo), "{out}");
    let err = refused(&home, &["plugins", "invoke", "solo@0.2.0"]).await;
    assert!(err.contains("ENTANGLE-E0762"), "{err}");
    // Revoking an undeclared capability is refused by the daemon, which names
    // the plugin it was asked about.
    let err = refused(&home, &["perms", "revoke", "solo", "net.wan"]).await;
    assert!(err.contains(&solo), "{err}");

    // Two matches: every command lists them, and none acts.
    for args in [
        &["plugins", "invoke", "hello"][..],
        &["plugins", "unload", "hello"],
        &["compute", "dispatch", "hello"],
        &["perms", "list", "hello"],
        &["plugins", "unload", "hello@0.1.0"],
    ] {
        let err = refused(&home, args).await;
        assert!(err.contains("ENTANGLE-E0763"), "{args:?}: {err}");
        assert!(err.contains(&first) && err.contains(&second), "{err}");
        assert!(!err.contains(&solo), "{err}");
    }
    assert_eq!(kernel.list_plugins().len(), 3);

    // Publisher and name pick one; unloading it leaves one `hello`.
    let out = ok(&home, &["plugins", "unload", without_version(&first)]).await;
    assert_eq!(out, format!("unloaded {first}\n"));
    let out = ok(&home, &["plugins", "invoke", "hello", "--input", "you"]).await;
    assert!(out.contains("Hello, you!"), "{out}");

    let err = refused(&home, &["plugins", "invoke", without_version(&first)]).await;
    assert!(err.contains("ENTANGLE-E0762"), "{err}");

    // `| head`: no message when the reader of the output is gone.
    for args in [
        &["plugins", "invoke", "solo"][..],
        &["plugins", "invoke", "solo", "--raw"],
        &["compute", "dispatch", "solo", "--raw"],
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_entangle"));
        cmd.args(args).env("HOME", &home).stdout(writer);
        let run = tokio::task::spawn_blocking(move || cmd.output().unwrap());
        let out = run.await.unwrap();
        let notes = String::from_utf8_lossy(&out.stderr);
        assert!(!notes.contains("error"), "{args:?}: {notes}");
        assert_eq!(out.status.code(), Some(141), "{args:?}: {notes}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_daemon_a_name_still_reports_the_daemon_or_the_local_kernel() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("h");
    std::fs::create_dir_all(home.join(".entangle")).unwrap();
    let mut keyring = Keyring::new();
    let pkg = tmp.path().join("pkg");
    package(&pkg, "hello", &mut keyring);
    keyring.save(&home.join(".entangle/keyring.toml")).unwrap();
    let pkg = pkg.to_str().unwrap();

    // `--allow-local` cannot help with a plugin that has to be loaded already,
    // so it is not suggested on its own; what works instead is.
    let err = refused(&home, &["plugins", "invoke", "hello"]).await;
    assert!(err.contains("daemon not running"), "{err}");
    assert!(!err.contains("pass --allow-local"), "{err}");
    assert!(
        err.contains("compute dispatch <plugin> --plugin-dir"),
        "{err}"
    );
    let id = format!("{}/hello@0.1.0", "0".repeat(32));
    let err = refused(&home, &["plugins", "unload", &id]).await;
    assert!(err.contains("daemon not running"), "{err}");
    assert!(!err.contains("--allow-local"), "{err}");
    // A fresh local kernel has nothing loaded.
    let err = refused(&home, &["--allow-local", "plugins", "invoke", "hello"]).await;
    assert!(err.contains("ENTANGLE-E0762"), "{err}");
    // `compute dispatch` loads the package itself, and the name must fit it.
    let dispatch = ["--allow-local", "compute", "dispatch"];
    let out = ok(
        &home,
        &[
            &dispatch[..],
            &["hello", "--input", "world", "--plugin-dir", pkg],
        ]
        .concat(),
    )
    .await;
    assert!(out.contains("Hello, world!"), "{out}");
    let err = refused(
        &home,
        &[&dispatch[..], &["other", "--plugin-dir", pkg]].concat(),
    )
    .await;
    assert!(err.contains("holds") && err.contains("not other"), "{err}");
}
