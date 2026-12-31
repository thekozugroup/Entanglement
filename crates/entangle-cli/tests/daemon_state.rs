//! What the CLI makes of a daemon that ended without cleaning up, that is
//! starting, or that has read an earlier `config.toml`; and of a reader of its
//! output that goes away.
#![cfg(unix)]

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use entangle_bin::ownership::DaemonLock;
use entangle_bin::{config as dcfg, server, state::DaemonState, state::MeshDiagSources};
use entangle_peers::PeerStore;
use entangle_runtime::Kernel;
use entangle_scheduler::{Dispatcher, WorkerPool};
use entangle_signing::{IdentityKeyPair, Keyring};
use entangle_types::peer_id::PeerId;
use tempfile::TempDir;

const PLUGIN: &str = "0123456789abcdef0123456789abcdef/demo@0.1.0";

fn command(home: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_entangle"));
    cmd.args(args)
        .env("HOME", home)
        .env_remove("ENTANGLE_ALLOW_LOCAL")
        .stdin(Stdio::null());
    cmd
}

fn run(home: &Path, args: &[&str]) -> Output {
    command(home, args).output().unwrap()
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// `~/.entangle` with `config` as its config.toml, and the default socket path.
fn home(config: &str) -> (TempDir, PathBuf) {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".entangle");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join("config.toml"), config).unwrap();
    let socket = dir.join("sock");
    (home, socket)
}

fn config(home: &TempDir) -> String {
    std::fs::read_to_string(home.path().join(".entangle/config.toml")).unwrap()
}

/// A daemon in this process that has read `[mesh] transports = [transport]`.
fn daemon(transport: &str) -> Arc<DaemonState> {
    let cfg = dcfg::Config::default();
    let dir = tempfile::tempdir().unwrap();
    let kernel =
        Arc::new(Kernel::new(dcfg::kernel_config(&cfg, dir.path()), Keyring::new()).unwrap());
    let pool = WorkerPool::new();
    let identity = IdentityKeyPair::generate();
    let local = PeerId::from_public_key_bytes(identity.public().as_bytes());
    let dispatcher = Arc::new(Dispatcher::new(pool.clone(), kernel.clone(), local));
    Arc::new(
        DaemonState::new(
            kernel,
            dispatcher,
            pool,
            PeerStore::new(),
            identity,
            "daemon".into(),
        )
        .with_diag(MeshDiagSources {
            configured_transports: vec![transport.to_owned()],
            ..Default::default()
        }),
    )
}

/// The row `name` of `entangle doctor`.
fn doctor_row(home: &Path, name: &str) -> String {
    let all = text(&run(home, &["doctor"]));
    all.lines()
        .find(|line| line.split_whitespace().nth(1) == Some(name))
        .unwrap_or_else(|| panic!("no {name} row: {all}"))
        .to_owned()
}

/// A killed daemon leaves its socket behind. That is no daemon.
#[test]
fn a_socket_that_nobody_listens_on_is_a_stopped_daemon() {
    let (home, socket) = home("");
    let leave_socket = || {
        let _ = std::fs::remove_file(&socket);
        drop(UnixListener::bind(&socket).unwrap());
        assert!(socket.exists());
    };
    leave_socket();
    let out = run(home.path(), &["plugins", "list"]);
    assert!(!out.status.success());
    assert!(text(&out).contains("entangled run"), "{}", text(&out));
    let row = doctor_row(home.path(), "daemon-reachable");
    assert!(row.contains("start with `entangled run`"), "{row}");

    for args in [
        &["--allow-local", "plugins", "list"][..],
        &["security", "set-max-tier", "3"],
        &["config", "validate"],
        &["plugins", "disable", PLUGIN],
    ] {
        leave_socket();
        let out = run(home.path(), args);
        assert!(out.status.success(), "{args:?}: {}", text(&out));
    }
    let config = config(&home);
    assert!(config.contains("max_tier_allowed = 3"), "{config}");
    assert!(config.contains(PLUGIN), "{config}");
}

/// A daemon without a socket has read the list of disabled plugins already.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_changes_while_a_daemon_cannot_be_asked() {
    let (home, socket) = home("# mine\n");
    let _lock = DaemonLock::for_socket(&socket).await.unwrap();
    let out = run(home.path(), &["plugins", "disable", PLUGIN]);
    assert!(!out.status.success());
    assert!(text(&out).contains("ENTANGLE-E0879"), "{}", text(&out));
    let out = run(home.path(), &["uninstall", "--purge", "--yes"]);
    assert!(!out.status.success());
    assert!(text(&out).contains("ENTANGLE-E0890"), "{}", text(&out));
    assert_eq!(config(&home), "# mine\n");
}

/// A lock that cannot be taken does not show that no daemon runs.
#[test]
fn purge_deletes_nothing_when_the_lock_cannot_be_opened() {
    let (home, socket) = home("# mine\n");
    std::fs::create_dir(entangle_fsutil::lock_path(&socket)).unwrap();
    let out = run(home.path(), &["uninstall", "--purge", "--yes"]);
    assert!(!out.status.success());
    for part in ["ENTANGLE-E0890", "ENTANGLE-E0869", "sock.lock"] {
        assert!(text(&out).contains(part), "{part}: {}", text(&out));
    }
    assert_eq!(config(&home), "# mine\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plugins_disable_waits_for_a_daemon_that_is_starting() {
    let (home, socket) = home("");
    let state = daemon("local");
    let lock = DaemonLock::for_socket(&socket).await.unwrap();
    let mut disable = command(home.path(), &["plugins", "disable", PLUGIN]);
    let disable = tokio::task::spawn_blocking(move || disable.output().unwrap());
    // Enough for the command to look for the daemon once. If it takes longer
    // it finds a running one, and the test proves less.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let bound = server::bind(&lock).unwrap();
    tokio::spawn(server::serve_listener(bound, state));
    let out = disable.await.unwrap();
    assert!(out.status.success(), "{}", text(&out));
    assert!(config(&home).contains(PLUGIN));
}

/// With the daemon stopped, a file that it would refuse to start with is not
/// changed: the new ceiling would never apply.
#[test]
fn set_max_tier_refuses_a_file_that_the_daemon_refuses() {
    let before = "[telemetry.otlp]\ntypo = 1\n";
    let (home, _) = home(before);
    let out = run(home.path(), &["security", "set-max-tier", "2"]);
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("ENTANGLE-E0882"), "{}", text(&out));
    assert_eq!(config(&home), before);
}

/// A daemon that was started before `entangle init` has no transports. `init`
/// and `doctor` say that it needs a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn init_and_doctor_tell_when_the_daemon_needs_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().to_owned();
    let entangle = move |args: &'static [&'static str]| {
        let home = home.clone();
        async move {
            let out = tokio::task::spawn_blocking(move || run(&home, args));
            text(&out.await.unwrap())
        }
    };
    const INIT: &[&str] = &["init", "--non-interactive"];
    let lock = DaemonLock::for_socket(&dir.path().join(".entangle/sock"))
        .await
        .unwrap();
    let bound = server::bind(&lock).unwrap();
    let server = tokio::spawn(server::serve_listener(bound, daemon("iroh")));

    let out = entangle(INIT).await;
    assert!(out.contains("restart it"), "{out}");
    assert!(!out.contains("Start the daemon"), "{out}");
    // It changed nothing this time.
    let out = entangle(INIT).await;
    assert!(!out.contains("restart it"), "{out}");
    let doctor = entangle(&["doctor"]).await;
    let row = doctor
        .lines()
        .position(|line| line.contains("daemon-transports"))
        .unwrap_or_else(|| panic!("{doctor}"));
    let row = doctor.lines().skip(row).take(2).collect::<String>();
    assert!(row.contains("[warn]") && row.contains("restart"), "{row}");

    std::fs::write(
        dir.path().join(".entangle/config.toml"),
        "[mesh]\ntransports = [\"iroh\"]\n",
    )
    .unwrap();
    let doctor = entangle(&["doctor"]).await;
    let row = doctor.lines().find(|l| l.contains("daemon-transports"));
    assert!(row.unwrap().contains("[ok]"), "{doctor}");

    server.abort();
    let _ = server.await;
    drop(lock);
    std::fs::remove_file(dir.path().join(".entangle/config.toml")).unwrap();
    let out = entangle(INIT).await;
    assert!(out.contains("Start the daemon"), "{out}");
}

/// `entangle ... | head -1`: a quiet end, and `init` has done its work.
#[test]
fn a_closed_output_ends_the_command_quietly() {
    let dir = tempfile::tempdir().unwrap();
    for (args, status) in [
        (&["init", "--headless"][..], 141),
        (&["version"], 141),
        (&["completions", "bash"], 141),
        // clap prints these and ignores a failed write.
        (&["--help"], 0),
        (&["--version"], 0),
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = command(dir.path(), args).stdout(writer).output().unwrap();
        assert_eq!(text(&out), "", "{args:?}");
        assert_eq!(out.status.code(), Some(status), "{args:?}");
    }
    for file in ["identity.key", "config.toml", "peers.toml", "keyring.toml"] {
        let path = dir.path().join(".entangle").join(file);
        assert!(path.exists(), "{file} is missing");
    }
}
