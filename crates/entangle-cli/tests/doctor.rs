//! Integration tests for `entangle doctor`.
//!
//! These tests set `$HOME` to a temporary directory so the doctor checks
//! run against an isolated environment — no real `~/.entangle/` is touched.

#[cfg(unix)]
#[path = "../../../tests/support/fake_exe.rs"]
mod fake_exe;

use assert_cmd::Command;
#[cfg(unix)]
use fake_exe::write_executable;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

// ---------------------------------------------------------------------------
// Helper: build a Command for `entangle doctor` with HOME set to a temp dir.
// ---------------------------------------------------------------------------
fn doctor_cmd(home: &std::path::Path) -> Command {
    let mut cmd = Command::cargo_bin("entangle").unwrap();
    cmd.arg("doctor").env("HOME", home);
    cmd
}

// ---------------------------------------------------------------------------
// Test 1: uninitialized home → identity missing = [fail] = exit 1.
//         All other fails (if any) must also be identity-related.
// ---------------------------------------------------------------------------
#[test]
fn doctor_on_uninitialized_succeeds_with_warns_only() {
    let dir = tempfile::tempdir().unwrap();
    // Neither ~/.entangle/ nor its files exist.
    // identity.key missing → [fail] → exit code 1 (that is the expected outcome).
    let output = doctor_cmd(dir.path()).output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);

    // At least some check lines must appear.
    assert!(
        stdout.contains("[warn]") || stdout.contains("[fail]") || stdout.contains("[skip]"),
        "expected non-ok output, got:\n{stdout}"
    );

    // identity check must be present.
    assert!(
        stdout.contains("identity"),
        "expected identity check:\n{stdout}"
    );

    // config absent → [warn].
    assert!(
        stdout.contains("config"),
        "expected config check:\n{stdout}"
    );

    // The only [fail] line may be "identity" (missing key).
    for line in stdout.lines().filter(|l| l.contains("[fail]")) {
        assert!(
            line.contains("identity"),
            "unexpected [fail] line (expected only identity): {line}"
        );
    }
}

// ---------------------------------------------------------------------------
// Test 2: after init → identity present, config present → no warn/fail on
//         the core checks.  (Daemon, wasm32, etc. may still warn — that's ok.)
// ---------------------------------------------------------------------------
#[test]
fn doctor_after_init_no_core_fails() {
    let dir = tempfile::tempdir().unwrap();
    let entangle_dir = dir.path().join(".entangle");
    fs::create_dir_all(&entangle_dir).unwrap();

    // Write a valid Ed25519 identity.key.
    let kp = entangle_signing::IdentityKeyPair::generate();
    let pem = kp.to_pem();
    let id_path = entangle_dir.join("identity.key");
    fs::write(&id_path, &pem).unwrap();

    // Correct permissions on Unix.
    #[cfg(unix)]
    {
        fs::set_permissions(&id_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&entangle_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Write a minimal config.toml.
    fs::write(entangle_dir.join("config.toml"), "[mesh]\n").unwrap();

    let output = doctor_cmd(dir.path()).output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);

    // identity must be ok.
    let identity_line = stdout
        .lines()
        .find(|l| l.contains("identity") && !l.contains("identity-perms"))
        .expect("identity check line missing");
    assert!(
        identity_line.contains("[ok]"),
        "expected [ok] for identity, got: {identity_line}"
    );

    // config must be ok.
    let config_line = stdout
        .lines()
        .find(|l| {
            l.contains("  config ")
                || l.contains("  config\t")
                || l.split_whitespace().nth(1) == Some("config")
        })
        .unwrap_or_else(|| {
            stdout
                .lines()
                .find(|l| {
                    let parts: Vec<&str> = l.split_whitespace().collect();
                    parts.get(1).map(|s| *s == "config").unwrap_or(false)
                })
                .unwrap_or("")
        });
    if !config_line.is_empty() {
        assert!(
            config_line.contains("[ok]"),
            "expected [ok] for config, got: {config_line}"
        );
    }

    // No [fail] lines at all.
    for line in stdout.lines() {
        assert!(
            !line.contains("[fail]"),
            "unexpected [fail] line after init: {line}"
        );
    }
}

// ---------------------------------------------------------------------------
// Test 3: identity.key with mode 0644 → identity-perms warns.
// ---------------------------------------------------------------------------
#[cfg(unix)]
#[test]
fn doctor_when_identity_perms_too_loose_warns() {
    let dir = tempfile::tempdir().unwrap();
    let entangle_dir = dir.path().join(".entangle");
    fs::create_dir_all(&entangle_dir).unwrap();
    fs::set_permissions(&entangle_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let kp = entangle_signing::IdentityKeyPair::generate();
    let pem = kp.to_pem();
    let id_path = entangle_dir.join("identity.key");
    fs::write(&id_path, &pem).unwrap();
    // Intentionally too loose.
    fs::set_permissions(&id_path, fs::Permissions::from_mode(0o644)).unwrap();

    let output = doctor_cmd(dir.path()).output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);

    let perm_line = stdout
        .lines()
        .find(|l| l.contains("identity-perms"))
        .expect("identity-perms check missing");
    assert!(
        perm_line.contains("[warn]"),
        "expected [warn] for loose identity-perms, got: {perm_line}"
    );
}

// ---------------------------------------------------------------------------
// Test 4: multi_node = true + empty peers.toml → peers warns.
// ---------------------------------------------------------------------------
#[test]
fn doctor_when_peers_empty_in_multi_node_warns() {
    let dir = tempfile::tempdir().unwrap();
    let entangle_dir = dir.path().join(".entangle");
    fs::create_dir_all(&entangle_dir).unwrap();

    #[cfg(unix)]
    {
        fs::set_permissions(&entangle_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Write a valid identity so identity check doesn't fail.
    let kp = entangle_signing::IdentityKeyPair::generate();
    let pem = kp.to_pem();
    let id_path = entangle_dir.join("identity.key");
    fs::write(&id_path, &pem).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&id_path, fs::Permissions::from_mode(0o600)).unwrap();

    // config.toml with multi_node = true.
    fs::write(
        entangle_dir.join("config.toml"),
        "[mesh]\nmulti_node = true\n",
    )
    .unwrap();

    // peers.toml exists but is empty (no peers).
    fs::write(entangle_dir.join("peers.toml"), "").unwrap();

    let output = doctor_cmd(dir.path()).output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);

    let peers_line = stdout
        .lines()
        .find(|l| l.contains("peers"))
        .expect("peers check line missing");
    assert!(
        peers_line.contains("[warn]"),
        "expected [warn] for multi_node + empty peers, got: {peers_line}"
    );
    assert!(
        peers_line.contains("multi_node"),
        "expected multi_node mention in warn, got: {peers_line}"
    );
}

// ---------------------------------------------------------------------------
// tailscale row: mirrors the daemon's activation rule and validation.
// ---------------------------------------------------------------------------

/// Run doctor with `config` as `~/.entangle/config.toml`; return the
/// `tailscale` row.
fn tailscale_row(config: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let entangle_dir = dir.path().join(".entangle");
    fs::create_dir_all(&entangle_dir).unwrap();
    fs::write(entangle_dir.join("config.toml"), config).unwrap();
    let output = doctor_cmd(dir.path()).output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    stdout
        .lines()
        .find(|l| l.split_whitespace().nth(1) == Some("tailscale"))
        .unwrap_or_else(|| panic!("no tailscale row in:\n{stdout}"))
        .to_owned()
}

#[test]
fn doctor_tailscale_row_follows_the_daemon_activation_rule() {
    // enabled, but [mesh] transports does not list "tailscale": the daemon
    // never runs the transport, so doctor must not report on it as if it did.
    let row = tailscale_row(
        "[mesh]\ntransports = [\"local\"]\n\n[mesh.tailscale]\nenabled = true\ntailscale-cli = \"/nonexistent/tailscale\"\n",
    );
    assert!(row.contains("[warn]"), "{row}");
    assert!(row.contains("transports"), "{row}");
    assert!(!row.contains("uninstalled"), "{row}");
}

#[test]
fn doctor_tailscale_row_fails_on_a_config_the_daemon_rejects() {
    let row = tailscale_row(
        "[mesh]\ntransports = [\"tailscale\"]\n\n[mesh.tailscale]\nenabled = true\nacl-mode = \"bogus\"\ntailscale-cli = \"/nonexistent/tailscale\"\n",
    );
    assert!(row.contains("[fail]"), "{row}");
    assert!(row.contains("acl-mode"), "{row}");
}

#[test]
fn doctor_tailscale_row_does_not_call_an_unparsable_config_not_enabled() {
    let row = tailscale_row("[mesh\ntransports = [\"tailscale\"]\n");
    assert!(!row.contains("not enabled"), "{row}");
    assert!(row.contains("parse"), "{row}");
}

// ---------------------------------------------------------------------------
// peers and revoked-tokens rows: trust levels, damaged files.
// ---------------------------------------------------------------------------

/// The rows of a home whose `.entangle` holds `files`.
fn rows_with(files: &[(&str, &str)]) -> (Vec<String>, bool) {
    let home = tempfile::tempdir().unwrap();
    let dir = home.path().join(".entangle");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("identity.key"),
        entangle_signing::IdentityKeyPair::generate().to_pem(),
    )
    .unwrap();
    for (name, content) in files {
        fs::write(dir.join(name), content).unwrap();
    }
    let output = doctor_cmd(home.path()).output().unwrap();
    let lines = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    (lines, output.status.success())
}

fn row<'a>(lines: &'a [String], needle: &str) -> &'a str {
    lines
        .iter()
        .find(|l| l.contains(needle))
        .unwrap_or_else(|| panic!("no {needle} row: {lines:#?}"))
}

#[test]
fn doctor_fails_on_a_damaged_trust_file() {
    let damaged = "[[peer]\nnot toml";
    let (lines, success) = rows_with(&[("peers.toml", damaged), ("revoked-tokens.toml", damaged)]);
    assert!(!success);
    let peers = row(&lines, "every peer is refused");
    assert!(peers.contains("[fail]"), "{peers}");
    let revoked = row(&lines, "every remote request is refused");
    assert!(
        revoked.contains("[fail]") && revoked.contains("revoked-tokens"),
        "{revoked}"
    );
}

/// A trust file that is a link to a file that does not exist is not absent.
#[cfg(unix)]
#[test]
fn doctor_fails_on_a_trust_file_whose_link_has_no_target() {
    for config in ["", "[mesh]\nmulti_node = true\n"] {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(".entangle");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("config.toml"), config).unwrap();
        let names = ["peers", "revoked-tokens", "keyring"];
        for name in names {
            let file = format!("{name}.toml");
            std::os::unix::fs::symlink(home.path().join("volume").join(&file), dir.join(&file))
                .unwrap();
        }
        let output = doctor_cmd(home.path()).output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        for name in names {
            let shown = stdout
                .lines()
                .find(|l| l.split_whitespace().nth(1) == Some(name))
                .unwrap_or_else(|| panic!("no {name} row in:\n{stdout}"));
            assert!(
                shown.contains("[fail]") && shown.contains("symbolic link"),
                "{name}:\n{stdout}"
            );
        }
    }
}

#[test]
fn doctor_counts_only_trusted_peers() {
    use entangle_peers::{PeerStore, TrustLevel, TrustedPeer};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peers.toml");
    let store = PeerStore::open(&path).unwrap();
    let add = |seed: u8, trust| {
        let key = [seed; 32];
        let id = entangle_types::peer_id::PeerId::from_public_key_bytes(&key);
        let mut peer = TrustedPeer::new(id, hex::encode(key), "p".into());
        peer.trust = trust;
        store.add(peer).unwrap();
    };
    add(1, TrustLevel::Revoked);
    add(2, TrustLevel::Observer);
    let config = ("config.toml", "[mesh]\nmulti_node = true\n");
    let (lines, _) = rows_with(&[config, ("peers.toml", &fs::read_to_string(&path).unwrap())]);
    let peers = row(&lines, "multi_node");
    assert!(
        peers.contains("[warn]") && peers.contains("0 trusted peer(s), 1 observer, 1 revoked"),
        "{peers}"
    );
    add(3, TrustLevel::Trusted);
    let (lines, _) = rows_with(&[config, ("peers.toml", &fs::read_to_string(&path).unwrap())]);
    let peers = row(&lines, "1 trusted peer(s)");
    assert!(peers.contains("[ok]"), "{peers}");
}

/// The trusted list of `[compute.peers]` cannot make a node trusted that is
/// not paired for work, and the owner is told about the entry.
#[test]
fn doctor_names_the_trusted_executors_that_do_not_count() {
    use entangle_peers::{PeerStore, TrustLevel, TrustedPeer};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peers.toml");
    let store = PeerStore::open(&path).unwrap();
    let id = |seed: u8| entangle_types::peer_id::PeerId::from_public_key_bytes(&[seed; 32]);
    for (seed, trust) in [(1, TrustLevel::Trusted), (2, TrustLevel::Revoked)] {
        let mut peer = TrustedPeer::new(id(seed), hex::encode([seed; 32]), "p".into());
        peer.trust = trust;
        store.add(peer).unwrap();
    }
    let peers = fs::read_to_string(&path).unwrap();
    let rows = |ids: &[u8]| {
        let listed: Vec<String> = ids
            .iter()
            .map(|n| format!("{:?}", id(*n).to_hex()))
            .collect();
        let config = format!("[compute.peers]\ntrusted = [{}]\n", listed.join(", "));
        rows_with(&[("config.toml", &config), ("peers.toml", &peers)]).0
    };
    let lines = rows(&[1, 2, 3]);
    let found = row(&lines, "trusted-executors");
    assert!(found.contains("[warn]"), "{found}");
    assert!(!found.contains(&id(1).to_hex()), "{found}");
    assert!(
        found.contains(&format!("{} (revoked)", id(2).to_hex()))
            && found.contains(&format!("{} (not paired)", id(3).to_hex())),
        "{found}"
    );
    let lines = rows(&[1]);
    assert!(row(&lines, "trusted-executors").contains("[ok]"));
    let without = rows_with(&[]).0;
    assert!(!without.iter().any(|l| l.contains("trusted-executors")));
}

// ---------------------------------------------------------------------------
// The daemon's user: the owner of the socket. Root is a warning.
// ---------------------------------------------------------------------------
#[cfg(unix)]
#[test]
fn doctor_reports_the_user_of_the_daemon() {
    use std::os::unix::fs::MetadataExt as _;
    let dir = tempfile::tempdir().unwrap();
    let line = |stdout: &[u8]| {
        String::from_utf8_lossy(stdout)
            .lines()
            .find(|l| l.contains("daemon-user"))
            .expect("daemon-user line missing")
            .to_owned()
    };
    let output = doctor_cmd(dir.path()).output().unwrap();
    assert!(line(&output.stdout).contains("[skip]"));

    let socket = dir.path().join(".entangle/sock");
    fs::create_dir_all(socket.parent().unwrap()).unwrap();
    // Left by a killed daemon: nothing runs as its owner any more.
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    let shown = line(&doctor_cmd(dir.path()).output().unwrap().stdout);
    assert!(shown.contains("[skip]"), "{shown}");
    fs::remove_file(&socket).unwrap();

    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    // Ends each connection at once: the version is not known, the user is.
    std::thread::spawn({
        let listener = listener.try_clone().unwrap();
        move || listener.incoming().for_each(drop)
    });
    let shown = line(&doctor_cmd(dir.path()).output().unwrap().stdout);
    match fs::metadata(&socket).unwrap().uid() {
        0 => assert!(
            shown.contains("[warn]") && shown.contains("root"),
            "{shown}"
        ),
        uid => assert!(
            shown.contains("[ok]") && shown.contains(&format!("uid {uid}")),
            "{shown}"
        ),
    }
}

/// A socket that refuses this user does not tell whether anybody listens on
/// it: here nobody does.
#[cfg(target_os = "linux")]
#[test]
fn doctor_does_not_claim_a_daemon_behind_a_socket_it_may_not_use() {
    use std::os::unix::{fs::MetadataExt as _, process::CommandExt as _};
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join(".entangle");
    fs::create_dir_all(&state).unwrap();
    let socket = state.join("sock");
    drop(std::os::unix::net::UnixListener::bind(&socket).unwrap());
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o400)).unwrap();
    let owner = fs::metadata(&socket).unwrap().uid();

    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin("entangle"));
    let owner = if owner == 0 {
        // Root may use every socket: run as somebody else.
        for path in [dir.path(), &state] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        cmd.uid(65534).gid(65534);
        "root".to_owned()
    } else {
        format!("uid {owner}")
    };
    let out = cmd
        .arg("doctor")
        .env("HOME", dir.path())
        .current_dir(dir.path())
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let row = |name: &str| text.lines().find(|l| l.contains(name)).expect(&text);
    assert!(
        row("daemon-reachable").contains("Permission denied"),
        "{text}"
    );
    let user = row("daemon-user");
    assert!(
        user.contains(&format!(
            "the socket belongs to {owner}; not known whether a daemon runs"
        )),
        "{user}"
    );
}

/// A socket path that leads in a circle, or through a link into a directory
/// that this user may not enter, does not tell whether a daemon runs. The owner
/// of the link is not shown as the owner of the socket.
#[cfg(target_os = "linux")]
#[test]
fn doctor_does_not_take_a_link_for_the_socket() {
    use std::os::unix::{
        fs::{symlink, MetadataExt as _},
        process::CommandExt as _,
    };
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join(".entangle");
    let other = dir.path().join("other");
    fs::create_dir_all(&state).unwrap();
    fs::create_dir(&other).unwrap();
    let _listener = std::os::unix::net::UnixListener::bind(other.join("sock")).unwrap();
    let root = fs::metadata(&state).unwrap().uid() == 0;
    for path in [dir.path(), &state] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::set_permissions(&other, fs::Permissions::from_mode(0o000)).unwrap();

    let socket = state.join("sock");
    let shown = [
        ("sock", "Too many levels of symbolic links"),
        ("../other/sock", "Permission denied"),
    ]
    .map(|(target, reason)| {
        let _ = fs::remove_file(&socket);
        symlink(target, &socket).unwrap();
        let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin("entangle"));
        if root {
            // Root may enter every directory: run as somebody else.
            cmd.uid(65534).gid(65534);
        }
        let out = cmd
            .arg("doctor")
            .env("HOME", dir.path())
            .current_dir(dir.path())
            .output()
            .unwrap();
        (reason, String::from_utf8_lossy(&out.stdout).into_owned())
    });
    fs::set_permissions(&other, fs::Permissions::from_mode(0o700)).unwrap();

    for (reason, text) in shown {
        let row = |name: &str| text.lines().find(|l| l.contains(name)).expect(&text);
        assert!(row("daemon-reachable").contains(reason), "{text}");
        let user = row("daemon-user");
        assert!(
            user.contains("[warn]") && user.contains("not known whether a daemon runs"),
            "{user}"
        );
        assert!(user.contains(reason), "{user}");
        assert!(!user.contains("belongs to"), "{user}");
    }
}

/// The state directory of another user, which this user may not enter, tells
/// neither that no daemon runs nor that the identity is missing.
#[cfg(target_os = "linux")]
#[test]
fn doctor_does_not_call_missing_what_it_may_not_see() {
    use std::os::unix::{fs::MetadataExt as _, process::CommandExt as _};
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join(".entangle");
    fs::create_dir_all(&state).unwrap();
    let _listener = std::os::unix::net::UnixListener::bind(state.join("sock")).unwrap();
    fs::write(state.join("identity.key"), "").unwrap();
    let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin("entangle"));
    if fs::metadata(&state).unwrap().uid() == 0 {
        // Root may enter every directory: run as somebody else.
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        cmd.uid(65534).gid(65534);
    }
    fs::set_permissions(&state, fs::Permissions::from_mode(0o000)).unwrap();
    let out = cmd
        .arg("doctor")
        .env("HOME", dir.path())
        .current_dir(dir.path())
        .output();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let text = String::from_utf8_lossy(&out.unwrap().stdout).into_owned();
    let row = |name: &str| {
        text.lines()
            .find(|l| l.split_whitespace().nth(1) == Some(name))
            .expect(&text)
    };
    let reachable = row("daemon-reachable");
    assert!(reachable.contains("Permission denied"), "{text}");
    assert!(!reachable.contains("not running"), "{text}");
    let user = row("daemon-user");
    assert!(user.contains("not known whether a daemon runs"), "{text}");
    let identity = row("identity");
    assert!(identity.contains("Permission denied"), "{text}");
    assert!(!identity.contains("entangle init"), "{text}");
}

/// A link whose target is missing is not "no file": the daemon does not start.
#[cfg(unix)]
#[test]
fn doctor_fails_on_a_config_link_that_leads_nowhere() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join(".entangle");
    fs::create_dir_all(&state).unwrap();
    std::os::unix::fs::symlink("gone.toml", state.join("config.toml")).unwrap();
    let out = doctor_cmd(dir.path()).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        text.lines()
            .any(|l| l.contains("[fail]") && l.contains("config") && l.contains("symbolic link")),
        "{text}"
    );
}

/// A keyring that exists but cannot be used is a failure with the reason, not
/// "absent" and not an empty keyring.
#[test]
fn doctor_fails_on_a_keyring_that_cannot_be_used() {
    let dir = tempfile::tempdir().unwrap();
    let keyring = dir.path().join(".entangle/keyring.toml");
    fs::create_dir_all(keyring.parent().unwrap()).unwrap();
    let report = || {
        let out = doctor_cmd(dir.path()).output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    assert!(report().contains("0 trusted publishers (absent"));

    fs::write(&keyring, "entries = [").unwrap();
    let text = report();
    assert!(text.contains("ENTANGLE-E0437"), "{text}");

    fs::remove_file(&keyring).unwrap();
    fs::create_dir(&keyring).unwrap();
    let text = report();
    assert!(text.contains("ENTANGLE-E0436"), "{text}");
}

// ---------------------------------------------------------------------------
// config row: the whole file, as the daemon loads it.
// ---------------------------------------------------------------------------

/// Run doctor with `config` as `~/.entangle/config.toml`; return its whole
/// output and whether it exited 0.
fn doctor_with_config(config: &str) -> (String, bool) {
    let dir = tempfile::tempdir().unwrap();
    let entangle_dir = dir.path().join(".entangle");
    fs::create_dir_all(&entangle_dir).unwrap();
    fs::write(entangle_dir.join("config.toml"), config).unwrap();
    let output = doctor_cmd(dir.path()).output().unwrap();
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        output.status.success(),
    )
}

#[test]
fn doctor_config_row_fails_on_anything_the_daemon_refuses() {
    for (config, names) in [
        // A misspelled key in a section the CLI itself reads.
        ("[mesh]\ntransport = [\"local\"]\n", "transport"),
        // Sections only the daemon reads.
        ("[runtime]\nbus_capacity = \"many\"\n", "bus_capacity"),
        ("[shceduler]\n", "shceduler"),
        ("[logs]\ncapture_level = \"loud\"\n", "capture_level"),
        ("[security]\nmax_tier_allowed = 9\n", "max_tier_allowed"),
        ("[scheduler]\nbind = \"0.0.0.0\"\n", "[scheduler] bind"),
        ("[scheduler]\npeers = [\"abc\"]\n", "\"abc\""),
    ] {
        let (stdout, ok) = doctor_with_config(config);
        let row = stdout
            .lines()
            .position(|l| l.split_whitespace().nth(1) == Some("config"))
            .unwrap_or_else(|| panic!("no config row in:\n{stdout}"));
        // The parser's message runs over several lines.
        let rest = stdout.lines().skip(row).collect::<Vec<_>>().join("\n");
        assert!(
            stdout.lines().nth(row).unwrap().contains("[fail]"),
            "{config:?}:\n{stdout}"
        );
        assert!(rest.contains("ENTANGLE-E0882"), "{config:?}:\n{stdout}");
        assert!(rest.contains(names), "{config:?}:\n{stdout}");
        assert!(!ok, "{config:?}: doctor must exit non-zero");
    }
}

/// Values for agent sessions that the daemon ignores and `agent run` refuses.
#[test]
fn doctor_names_values_that_agent_run_refuses() {
    for (config, code) in [
        ("[agent]\nmax_cpu_time_secs = 0\n", "ENTANGLE-E0990"),
        ("[agent]\nallow_hosts = [\"localhost\"]\n", "ENTANGLE-E0674"),
    ] {
        let (stdout, ok) = doctor_with_config(config);
        assert!(!ok, "{stdout}");
        let row = stdout
            .lines()
            .find(|l| l.split_whitespace().nth(1) == Some("config"))
            .unwrap_or_else(|| panic!("no config row in:\n{stdout}"));
        assert!(row.contains("[fail]"), "{stdout}");
        assert!(
            stdout.contains("`entangle agent run` would refuse this file"),
            "{stdout}"
        );
        assert!(stdout.contains(code), "{stdout}");
        assert!(!stdout.contains("ENTANGLE-E0882"), "{stdout}");
    }
}

/// `multi_node` without a peer is the peers row's finding, not the config's.
#[test]
fn doctor_config_row_accepts_daemon_only_sections() {
    let (stdout, _) = doctor_with_config(
        "[mesh]\nmulti_node = true\n[runtime]\nbus_capacity = 64\n[logs]\ncapture_level = \"warn\"\n",
    );
    let row = stdout
        .lines()
        .find(|l| l.split_whitespace().nth(1) == Some("config"))
        .unwrap_or_else(|| panic!("no config row in:\n{stdout}"));
    assert!(row.contains("[ok]"), "{row}");
}

/// A plugin project pins a release, and rustup keeps the targets of each
/// toolchain apart: the target of `stable` does not help the release.
#[cfg(unix)]
#[test]
fn doctor_checks_the_wasm_target_of_the_release_that_a_plugin_would_pin() {
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin");
    fs::create_dir(&bin).unwrap();
    write_executable(
        bin.join("rustc"),
        "#!/bin/sh\n[ \"$1\" = -vV ] && echo 'release: 1.91.1' || echo 'rustc 1.91.1'\n",
    );
    let row = |target_of: &str| {
        write_executable(
            bin.join("rustup"),
            format!(
                "#!/bin/sh\n[ \"$RUSTUP_AUTO_INSTALL\" = 0 ] || exit 1\n\
                 case \"$*\" in \"target list --installed{target_of}\") echo wasm32-wasip2 ;; \
                 *) echo x86_64-unknown-linux-gnu ;; esac\n"
            ),
        );
        let out = doctor_cmd(dir.path())
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env_remove("RUSTC")
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        let at = text
            .lines()
            .position(|l| l.split_whitespace().nth(1) == Some("wasm32-wasip2"))
            .unwrap_or_else(|| panic!("no wasm32-wasip2 row in:\n{text}"));
        text.lines().skip(at).take(2).collect::<Vec<_>>().join("\n")
    };
    let only_stable = row("");
    assert!(only_stable.contains("[warn]"), "{only_stable}");
    assert!(
        only_stable.contains("rustup toolchain install 1.91.1 --target wasm32-wasip2"),
        "{only_stable}"
    );
    let release = row(" --toolchain 1.91.1");
    assert!(release.contains("[ok]"), "{release}");
}

// ---------------------------------------------------------------------------
// print-platform
// ---------------------------------------------------------------------------

/// The platform line, the host's primitives and the tier-5 plan with and
/// without network, under the default policy (spec §3.5).
#[test]
fn print_platform_shows_the_host_and_both_tier5_plans() {
    use entangle_runtime::os_sandbox;
    let dir = tempfile::tempdir().unwrap();
    let output = Command::cargo_bin("entangle")
        .unwrap()
        .arg("print-platform")
        .env("HOME", dir.path())
        .output()
        .unwrap();
    assert!(output.status.success());

    let plan = |network| match os_sandbox::plan_for(network, os_sandbox::Policy::default()) {
        Ok(plan) => plan.describe(),
        Err(e) => format!("refused — {e}"),
    };
    let expected = format!(
        "{} {} (sandbox: {})\n  host:      {}\n  tier-5 (no network): {}\n  \
         tier-5 (with network): {}\n",
        std::env::consts::OS,
        std::env::consts::ARCH,
        entangle_runtime::probe_os_sandbox().description(),
        os_sandbox::host_support().describe(),
        plan(false),
        plan(true),
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), expected);
}

/// `doctor` names the compiler that built the program, as `version` does,
/// whatever `rustc` is in `PATH`.
#[cfg(unix)]
#[test]
fn doctor_and_version_name_the_compiler_of_the_build() {
    let home = tempfile::tempdir().unwrap();
    let bin = home.path().join("bin");
    fs::create_dir(&bin).unwrap();
    fs::write(bin.join("rustc"), "#!/bin/sh\necho rustc 9.9.9\n").unwrap();
    fs::set_permissions(bin.join("rustc"), fs::Permissions::from_mode(0o755)).unwrap();
    let line = |command: &str, label: &str| {
        let out = Command::cargo_bin("entangle")
            .unwrap()
            .arg(command)
            .env("HOME", home.path())
            .env("PATH", &bin)
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        let line = text.lines().find(|l| l.contains(label));
        let line = line.unwrap_or_else(|| panic!("no {label} line: {text}"));
        let version = line.split_once(label).unwrap().1;
        version.trim().to_owned()
    };
    let built_with = line("version", "Toolchain");
    assert!(built_with.starts_with("rustc 1."), "{built_with}");
    assert_eq!(line("doctor", "rust-toolchain"), built_with);
}

/// The daemon does not start with a config.toml that is a link to nothing. No
/// command takes it for a missing file, which would mean the defaults.
#[cfg(unix)]
#[test]
fn a_config_that_links_to_nothing_is_not_taken_for_the_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join(".entangle");
    fs::create_dir_all(&state).unwrap();
    std::os::unix::fs::symlink("missing.toml", state.join("config.toml")).unwrap();

    let output = doctor_cmd(dir.path()).output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    let row = |name: &str| {
        text.lines()
            .find(|l| l.split_whitespace().nth(1) == Some(name))
            .unwrap_or_else(|| panic!("no row {name}:\n{text}"))
    };
    assert!(row("config").contains("[fail]"), "{text}");
    assert!(row("tailscale").contains("cannot read"), "{text}");

    for args in [
        &["config", "get", "security.max_tier_allowed"][..],
        &["plugins", "list", "--allow-local"],
        &["init", "--non-interactive"],
    ] {
        let out = Command::cargo_bin("entangle")
            .unwrap()
            .args(args)
            .env("HOME", dir.path())
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{args:?}: {out:?}");
        assert!(text.contains("config.toml"), "{args:?}: {text}");
    }
}
