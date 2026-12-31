//! What the CLI makes of a daemon that ended without cleaning up, that is
//! starting, or that has read an earlier `config.toml`; and of a reader of its
//! output that goes away.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::io::Read as _;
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

#[path = "../../../tests/support/fake_exe.rs"]
mod fake_exe;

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

/// A socket that cannot be looked up does not tell whether a daemon runs.
#[test]
fn plugins_disable_changes_nothing_when_the_socket_cannot_be_looked_up() {
    let (home, socket) = home("# mine\n");
    std::os::unix::fs::symlink(&socket, &socket).unwrap();
    let out = run(home.path(), &["plugins", "disable", PLUGIN]);
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("nothing was changed"), "{}", text(&out));
    assert_eq!(config(&home), "# mine\n");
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
        let stderr = with_closed_output(dir.path(), args, status);
        assert_eq!(stderr, "", "{args:?}");
    }
    for file in ["identity.key", "config.toml", "peers.toml", "keyring.toml"] {
        let path = dir.path().join(".entangle").join(file);
        assert!(path.exists(), "{file} is missing");
    }
}

/// `args` with an output that is closed from the start: a quiet end.
fn closed_output(home: &Path, args: &[&str]) {
    assert_eq!(stderr_with_closed_output(home, args), "", "{args:?}");
}

/// Its messages, for a command that also prints some.
fn stderr_with_closed_output(home: &Path, args: &[&str]) -> String {
    with_closed_output(home, args, 141)
}

fn with_closed_output(home: &Path, args: &[&str], status: i32) -> String {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let out = command(home, args).stdout(writer).output().unwrap();
    assert_eq!(out.status.code(), Some(status), "{args:?}");
    text(&out)
}

/// The new ceiling and its line in the audit log are written before the first
/// line of the output.
#[test]
fn a_ceiling_changed_with_a_closed_output_is_audited() {
    let home = tempfile::tempdir().unwrap();
    for ceiling in ["3", "4"] {
        let args = ["security", "set-max-tier", ceiling];
        let stderr = stderr_with_closed_output(home.path(), &args);
        assert!(!stderr.contains("panicked"), "{stderr}");
    }
    let state = home.path().join(".entangle");
    let config = std::fs::read_to_string(state.join("config.toml")).unwrap();
    assert!(config.contains("max_tier_allowed = 4"), "{config}");
    let audit = std::fs::read_to_string(state.join("audit.log")).unwrap();
    for code in ["ENTANGLE-I0215", "ENTANGLE-I0217"] {
        assert_eq!(audit.matches(code).count(), 1, "{code}: {audit}");
    }
}

/// Commands that write several files write all of them before the first line.
#[test]
fn a_closed_output_leaves_no_half_written_set_of_files() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path();
    let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();

    // A native project has no dependencies, so its Cargo.lock needs no registry.
    closed_output(
        dir,
        &["plugins", "new", "demo", "--native", "--path", &at("demo")],
    );
    for file in ["entangle.toml", "src/main.rs", ".gitignore", "Cargo.lock"] {
        assert!(dir.join("demo").join(file).exists(), "{file} is missing");
    }

    closed_output(dir, &["keys", "gen", "--label", "ci", "--trust"]);
    let public = std::fs::read_to_string(dir.join(".entangle/publishers/ci.pub")).unwrap();
    let keyring = std::fs::read_to_string(dir.join(".entangle/keyring.toml")).unwrap();
    assert!(keyring.contains(public.trim()), "{keyring}");

    let split = ["release", "key", "split", "--threshold", "2"];
    let key = at(".entangle/publishers/ci.key");
    closed_output(dir, &[&split[..], &["--shares", "3", &key]].concat());
    for share in 1..=3 {
        assert!(PathBuf::from(format!("{key}.share-{share}")).exists());
    }
}

/// The files directly in `dir`.
fn contents(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .map(|path| (path.clone(), std::fs::read(path).unwrap()))
        .collect()
}

/// `entangle plugins build ... | head -1` over an earlier `dist/`: the output
/// is closed while the files are written, and `dist/` is one build all the same.
#[test]
fn a_closed_output_leaves_a_complete_package() {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path();
    let at = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    std::fs::create_dir(dir.join("demo")).unwrap();
    std::fs::write(
        dir.join("demo/entangle.toml"),
        "[plugin]\nid = \"x/demo@0.1.0\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n",
    )
    .unwrap();
    std::fs::create_dir(dir.join(".entangle")).unwrap();
    std::fs::write(
        dir.join("key.pem"),
        IdentityKeyPair::from_seed(&[1; 32]).to_pem(),
    )
    .unwrap();
    // The stand-in runs between two files of the package. It waits for the
    // test while `sync` exists and `sync/go` does not. It prints nothing: the
    // output is closed for it too.
    let sync = dir.join("sync");
    fake_exe::write_executable(
        dir.join("cosign"),
        format!(
            "#!/bin/sh\necho bundle > \"$4\"\ncd '{}' 2>/dev/null || exit 0\n: > started\n\
             while [ -e started ] && [ ! -e go ]; do sleep 0.05; done\n",
            sync.display()
        ),
    );
    std::fs::write(
        dir.join(".entangle/config.toml"),
        format!("[trust]\ncosign_program = \"{}\"\n", at("cosign")),
    )
    .unwrap();

    let (project, wasm, key) = (at("demo"), at("demo.wasm"), at("key.pem"));
    let args = [
        &["plugins", "build", &project, "--wasm", &wasm, "--key", &key][..],
        &["--cosign", "--threads", "2"],
    ]
    .concat();
    let artifact = |text: &[u8]| {
        std::fs::write(&wasm, [b"\0asm\x01\0\0\0", text].concat()).unwrap();
    };
    let dist = dir.join("demo/dist");
    // The files after a build that nobody interrupts.
    let undisturbed = || {
        let out = run(dir, &args);
        assert!(out.status.success(), "{}", text(&out));
        contents(&dist)
    };
    artifact(b"one");
    let first = undisturbed();

    // stdout, closed while cosign runs.
    artifact(b"two");
    std::fs::create_dir(&sync).unwrap();
    let (mut reader, writer) = std::io::pipe().unwrap();
    let mut child = command(dir, &args)
        .stdout(writer)
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    while !sync.join("started").exists() {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("the build ended before cosign: {status}");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let mut printed = vec![0; 1 << 16];
    let length = reader.read(&mut printed).unwrap();
    let printed = String::from_utf8_lossy(&printed[..length]);
    assert!(printed.contains("implied tier"), "{printed}");
    assert!(!printed.contains("wrote"), "{printed}");
    drop(reader);
    std::fs::write(sync.join("go"), "").unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(141));
    std::fs::remove_dir_all(&sync).unwrap();
    let second = contents(&dist);
    assert_ne!(second, first);
    assert!(second == undisturbed(), "dist/ has files of two builds");

    // stderr: `--threads` always prints a warning.
    artifact(b"three");
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let out = command(dir, &args).stderr(writer).output().unwrap();
    assert_eq!(out.status.code(), Some(141), "{}", text(&out));
    let third = contents(&dist);
    assert_ne!(third, second);
    assert!(third == undisturbed(), "dist/ has files of two builds");
}
