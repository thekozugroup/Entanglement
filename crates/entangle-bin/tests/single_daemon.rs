//! One daemon per socket and per state directory, against the real
//! `entangled` process: a second one is refused before it changes anything,
//! and an exiting daemon removes only its own socket and token.

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime};

const DEADLINE: Duration = Duration::from_secs(30);

fn entangled(home: &Path, socket: Option<&Path>) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_entangled"));
    cmd.arg("run")
        .env("HOME", home)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("RUST_LOG")
        .env_remove("ENTANGLE_FAULT_INJECT")
        .stdin(Stdio::null());
    if let Some(socket) = socket {
        cmd.arg("--socket").arg(socket);
    }
    cmd
}

/// A daemon that answers on its socket; killed when dropped.
struct Daemon {
    child: Child,
    socket: PathBuf,
    stderr: tempfile::NamedTempFile,
}

impl Daemon {
    fn spawn(mut cmd: Command, socket: &Path) -> Self {
        let stderr = tempfile::NamedTempFile::new().unwrap();
        let child = cmd
            .stdout(Stdio::null())
            .stderr(stderr.reopen().unwrap())
            .spawn()
            .unwrap();
        Self {
            child,
            socket: socket.to_path_buf(),
            stderr,
        }
    }

    fn start(cmd: Command, socket: &Path) -> Self {
        let mut daemon = Self::spawn(cmd, socket);
        let deadline = Instant::now() + DEADLINE;
        while UnixStream::connect(&daemon.socket).is_err() {
            assert_eq!(daemon.child.try_wait().unwrap(), None, "{}", daemon.log());
            assert!(Instant::now() < deadline, "daemon never listened");
            std::thread::sleep(Duration::from_millis(20));
        }
        daemon
    }

    fn at_home(home: &Path) -> Self {
        Self::start(entangled(home, None), &home.join(".entangle/sock"))
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.stderr.path()).unwrap()
    }

    fn token(&self) -> PathBuf {
        entangle_rpc::auth::token_path(&self.socket)
    }

    /// An authenticated connection.
    fn connect(&self) -> UnixStream {
        let mut stream = UnixStream::connect(&self.socket).unwrap();
        stream.set_read_timeout(Some(DEADLINE)).unwrap();
        let token = entangle_rpc::auth::read_token(&self.socket).unwrap();
        writeln!(stream, "{}", entangle_rpc::auth::auth_line(&token)).unwrap();
        stream
    }

    fn assert_answers(&self) {
        let mut stream = self.connect();
        writeln!(stream, "{VERSION_REQUEST}").unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        assert!(line.contains("\"entangled\""), "{line}");
    }

    fn wait(&mut self) -> Option<i32> {
        let deadline = Instant::now() + DEADLINE;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            assert!(
                Instant::now() < deadline,
                "daemon did not exit: {}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn terminate(&mut self) -> Option<i32> {
        let pid = self.child.id().to_string();
        assert!(Command::new("kill").arg(&pid).status().unwrap().success());
        self.wait()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const VERSION_REQUEST: &str = r#"{"jsonrpc":"2.0","id":1,"method":"version","params":{}}"#;

/// Name, modification time and content of every file in `dir`.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, (SystemTime, Option<Vec<u8>>)> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            let bytes = meta
                .is_file()
                .then(|| std::fs::read(entry.path()).unwrap_or_default());
            (entry.path(), (meta.modified().unwrap(), bytes))
        })
        .collect()
}

fn assert_refused(out: &Output, first: &Daemon, socket: &Path) {
    let text = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("ENTANGLE-E0868"), "{text}");
    assert!(text.contains(&socket.display().to_string()), "{text}");
    let pid = first.child.id();
    assert!(text.contains(&format!("process {pid}")), "{text}");
    assert!(text.contains(&format!("kill {pid}")), "no remedy: {text}");
}

#[test]
fn a_second_daemon_is_refused_and_changes_nothing() {
    let home = tempfile::tempdir().unwrap();
    let mut first = Daemon::at_home(home.path());
    first.assert_answers();
    let state = home.path().join(".entangle");
    let before = snapshot(&state);
    assert!(before.contains_key(&first.token()));

    let out = entangled(home.path(), None).output().unwrap();
    assert_refused(&out, &first, &first.socket);
    // Another socket does not make another state directory.
    let elsewhere = tempfile::tempdir().unwrap();
    let other_socket = elsewhere.path().join("sock");
    let out = entangled(home.path(), Some(&other_socket))
        .output()
        .unwrap();
    assert_refused(&out, &first, &first.socket);
    assert!(!other_socket.exists());

    assert_eq!(snapshot(&state), before, "the state directory changed");
    first.assert_answers();

    // A clean stop takes the socket and the token away, and the next daemon
    // starts.
    assert_eq!(first.terminate(), Some(0));
    assert!(!first.socket.exists() && !first.token().exists());
    Daemon::at_home(home.path()).assert_answers();
}

/// The lock of the state directory is the lock of its default socket, also
/// for a daemon that serves another socket.
#[test]
fn a_daemon_on_another_socket_owns_its_state_directory() {
    let (home, other_home) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let run = tempfile::tempdir().unwrap();
    let socket = run.path().join("sock");
    let first = Daemon::start(entangled(home.path(), Some(&socket)), &socket);

    let default_socket = home.path().join(".entangle/sock");
    let lock = entangle_fsutil::FileLock::try_acquire(&default_socket).unwrap();
    assert!(lock.is_none(), "the state directory is not locked");
    let out = entangled(home.path(), None).output().unwrap();
    let text = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("ENTANGLE-E0868"), "{text}");
    assert!(
        text.contains(&format!("{}.lock", default_socket.display())),
        "{text}"
    );

    // The same socket is refused whatever the state directory is.
    let out = entangled(other_home.path(), Some(&socket))
        .output()
        .unwrap();
    assert_refused(&out, &first, &socket);
    first.assert_answers();

    // With its own socket and its own state directory a second daemon runs.
    Daemon::at_home(other_home.path()).assert_answers();
}

/// Put another socket and another token file at the paths of `daemon`.
fn replace_files(daemon: &Daemon) -> UnixListener {
    let new_socket = daemon.socket.with_extension("new");
    let listener = UnixListener::bind(&new_socket).unwrap();
    std::fs::rename(&new_socket, &daemon.socket).unwrap();
    let new_token = daemon.token().with_extension("new");
    std::fs::write(&new_token, "theirs").unwrap();
    std::fs::rename(&new_token, daemon.token()).unwrap();
    listener
}

fn assert_replaced_files_remain(daemon: &Daemon) {
    UnixStream::connect(&daemon.socket).expect("the socket of somebody else was removed");
    assert_eq!(std::fs::read(daemon.token()).unwrap(), b"theirs");
}

#[test]
fn a_clean_stop_leaves_files_that_are_not_its_own() {
    let home = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::at_home(home.path());
    let _listener = replace_files(&daemon);
    assert_eq!(daemon.terminate(), Some(0));
    assert_replaced_files_remain(&daemon);
}

#[cfg(debug_assertions)] // fault points exist only in debug builds
#[test]
fn a_fault_exit_removes_its_own_files_and_leaves_others() {
    for replace in [false, true] {
        let home = tempfile::tempdir().unwrap();
        let mut cmd = entangled(home.path(), None);
        cmd.env(entangle_core::fault::FAULT_INJECT_ENV, "rpc");
        let mut daemon = Daemon::start(cmd, &home.path().join(".entangle/sock"));
        let mut stream = daemon.connect();
        let _listener = replace.then(|| replace_files(&daemon));
        writeln!(stream, "{VERSION_REQUEST}").unwrap();
        assert_eq!(daemon.wait(), Some(entangle_core::fault::EXIT_CORE_FAULT));
        if replace {
            assert_replaced_files_remain(&daemon);
        } else {
            assert!(!daemon.socket.exists() && !daemon.token().exists());
        }
    }
}

#[test]
fn a_daemon_that_runs_as_root_warns() {
    use std::os::unix::fs::MetadataExt as _;
    let home = tempfile::tempdir().unwrap();
    let root = std::fs::metadata(home.path()).unwrap().uid() == 0;
    let mut daemon = Daemon::at_home(home.path());
    daemon.terminate();
    let warned = daemon.log().contains("entangled runs as root");
    assert_eq!(warned, root, "{}", daemon.log());
}

fn assert_start_fails(cmd: Command, reasons: &[&str]) {
    let mut daemon = Daemon::spawn(cmd, Path::new(""));
    let status = daemon.wait();
    let text = daemon.log();
    assert_eq!(status, Some(1), "{text}");
    for reason in reasons {
        assert!(text.contains(reason), "no {reason:?} in {text}");
    }
}

#[test]
fn a_socket_path_that_is_too_long_is_an_error_of_the_start() {
    let home = tempfile::tempdir().unwrap();
    let long = home.path().join("d".repeat(120));
    std::fs::create_dir(&long).unwrap();
    let limit = if cfg!(target_os = "linux") {
        "at most 107"
    } else {
        "at most 103"
    };
    assert_start_fails(entangled(&long, None), &[limit, "--socket"]);
    // A short path for the same HOME.
    let socket = home.path().join("s");
    Daemon::start(entangled(&long, Some(&socket)), &socket).assert_answers();
}

/// Addresses that the daemon would retry for ever, or skip.
#[test]
fn invalid_scheduler_addresses_are_an_error_of_the_start() {
    for (scheduler, reason) in [
        ("bind = \"0.0.0.0\"", "[scheduler] bind"),
        ("peers = [\"abc\"]", "\"abc\""),
    ] {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".entangle");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(
            dir.join("config.toml"),
            format!("[mesh]\ntransports = [\"iroh\"]\n[scheduler]\n{scheduler}\n"),
        )
        .unwrap();
        assert_start_fails(entangled(home.path(), None), &[reason, "config.toml"]);
    }
}

#[test]
fn a_home_that_is_no_absolute_path_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut cmd = entangled(Path::new("somewhere"), None);
    cmd.current_dir(dir.path());
    assert_start_fails(cmd, &["Set HOME"]);
}

/// A task for a plugin that is still being loaded would be refused for good.
#[test]
fn the_plugins_are_back_before_a_transport_listens() {
    use entangle_bin::plugin_state::{PluginEntry, PluginStateFile, STATE_FILE};
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".entangle");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(
        dir.join("config.toml"),
        "[mesh]\ntransports = [\"iroh\"]\n[scheduler]\nbind = \"127.0.0.1:0\"\nrelay = false\n",
    )
    .unwrap();
    // Nothing is there to load; the daemon reports that when it has tried.
    PluginStateFile {
        format: 1,
        plugins: vec![PluginEntry {
            id: format!("{}/gone@0.1.0", "ab".repeat(16)),
            dir: home.path().join("gone"),
            artifact_digest: String::new(),
            manifest_digest: String::new(),
            tier: 1,
            granted: Vec::new(),
            denied: Vec::new(),
            revoked: Vec::new(),
            failed: None,
        }],
    }
    .write(&dir.join(STATE_FILE))
    .unwrap();
    let mut daemon = Daemon::at_home(home.path());
    daemon.terminate();
    let log = daemon.log();
    let at = |text: &str| {
        log.find(text)
            .unwrap_or_else(|| panic!("no {text:?}: {log}"))
    };
    assert!(
        at("plugin state restored") < at("transport listening"),
        "{log}"
    );
}
