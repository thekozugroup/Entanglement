//! Integration tests for `entangle pair`.
//!
//! The network flow is exercised end to end by driving two real `entangle`
//! processes on loopback (`pair_over_the_network_*`): one shows a code, the
//! other dials it with `--peer` + `--code`. No mDNS is involved — `--no-mdns`
//! keeps the test off multicast, which sandboxes generally do not have — so
//! what is under test is the exchange itself and both sides' persistence.
//!
//! The copy-paste (`--manual`) tests below cover the escape-hatch channel's
//! round trip, its rule that both users agree before a token is sent, and its
//! error paths.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::time::Duration;

use assert_cmd::Command;
use base64::Engine as _;
use predicates::prelude::*;
use tempfile::TempDir;

#[cfg(unix)]
#[path = "../../../tests/support/fake_exe.rs"]
mod fake_exe;
#[cfg(unix)]
use fake_exe::write_executable;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn entangle(tmp: &TempDir) -> Command {
    let mut cmd = Command::cargo_bin("entangle").expect("entangle binary built");
    cmd.env("HOME", tmp.path());
    cmd
}

fn binary() -> PathBuf {
    assert_cmd::cargo::cargo_bin("entangle")
}

/// What the responder printed: the code to type, its dialable address and
/// its own full fingerprint (the `SHA-256:` line of the code screen).
struct Responder {
    code: String,
    node_addr: String,
    sha256: String,
    banner: String,
    child: std::process::Child,
    stderr: BufReader<std::process::ChildStderr>,
}

/// Start `entangle pair --yes` on loopback, which shows a code, and read its
/// banner.
fn start_responder(home: &TempDir, peers: &Path, identity: &Path) -> Responder {
    start_responder_with(home, peers, identity, &["--yes", "--timeout", "60"])
}

fn start_responder_with(
    home: &TempDir,
    peers: &Path,
    identity: &Path,
    extra: &[&str],
) -> Responder {
    let mut child = StdCommand::new(binary())
        .args(["pair", "--display-name", "studio", "--no-mdns"])
        .args(["--bind", "127.0.0.1:0"])
        .args(["--peers-file", peers.to_str().unwrap()])
        .args(["--identity-file", identity.to_str().unwrap()])
        .args(extra)
        .env("HOME", home.path())
        .env_remove("RUST_LOG")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("responder must start");

    let mut stderr = BufReader::new(child.stderr.take().expect("piped stderr"));
    let (mut code, mut node_addr, mut sha256) = (None, None, None);
    let mut transcript = String::new();
    let mut line = String::new();
    // The banner is printed as soon as the endpoint is bound, before the
    // process blocks waiting for a dial.
    while code.is_none() || node_addr.is_none() || sha256.is_none() {
        line.clear();
        let read = stderr.read_line(&mut line).expect("read responder stderr");
        assert!(read > 0, "responder exited early:\n{transcript}");
        transcript.push_str(&line);
        if let Some(rest) = line.trim().strip_prefix("Pairing code:") {
            code = rest.split_whitespace().next().map(str::to_string);
        }
        if let Some(rest) = line.trim().strip_prefix("SHA-256:") {
            sha256 = Some(rest.trim().to_string());
        }
        if let Some(rest) = line
            .trim()
            .strip_prefix("Direct address: entangle pair --peer ")
        {
            node_addr = Some(rest.trim().to_string());
        }
    }

    Responder {
        code: code.expect("a code"),
        node_addr: node_addr.expect("a node address"),
        sha256: sha256.expect("a SHA-256 line"),
        banner: transcript,
        child,
        stderr,
    }
}

impl Responder {
    /// Wait for the responder to exit, returning (success, remaining stderr).
    fn finish(mut self) -> (bool, String) {
        let status = self
            .child
            .wait_timeout(Duration::from_secs(60))
            .expect("responder must exit");
        let mut rest = String::new();
        // Drain whatever it printed after the banner.
        let mut line = String::new();
        while self.stderr.read_line(&mut line).unwrap_or(0) > 0 {
            rest.push_str(&line);
            line.clear();
        }
        (status, rest)
    }
}

/// Minimal `wait_timeout` so a hung child fails the test instead of CI.
trait WaitTimeout {
    fn wait_timeout(&mut self, dur: Duration) -> Option<bool>;
}

impl WaitTimeout for std::process::Child {
    fn wait_timeout(&mut self, dur: Duration) -> Option<bool> {
        let deadline = std::time::Instant::now() + dur;
        loop {
            match self.try_wait().expect("try_wait") {
                Some(status) => return Some(status.success()),
                None if std::time::Instant::now() >= deadline => {
                    let _ = self.kill();
                    return None;
                }
                None => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 1. The network flow, end to end, two processes.
// ---------------------------------------------------------------------------

/// The headline behaviour: `entangle pair` without a code on one device, a
/// 6-digit code typed on the other, and both devices end up holding each
/// other in `peers.toml`. Not a blob in sight.
#[test]
fn pair_over_the_network_stores_both_peers() {
    let r_home = TempDir::new().unwrap();
    let i_home = TempDir::new().unwrap();
    let work = TempDir::new().unwrap();

    let r_peers = work.path().join("r-peers.toml");
    let i_peers = work.path().join("i-peers.toml");
    let r_key = work.path().join("r-identity.key");
    let i_key = work.path().join("i-identity.key");

    let responder = start_responder(&r_home, &r_peers, &r_key);
    let responder_pubkey = responder
        .node_addr
        .split('@')
        .next()
        .expect("long address is <pubkey>@<addr>")
        .to_string();

    // The code is given positionally here — spec §6.3 spells the initiator's
    // invocation `entangle pair 734-291`.
    entangle(&i_home)
        .args([
            "pair",
            &responder.code,
            "--display-name",
            "laptop",
            "--peer",
            &responder.node_addr,
            "--yes",
            "--no-mdns",
            "--bind",
            "127.0.0.1:0",
            "--peers-file",
            i_peers.to_str().unwrap(),
            "--identity-file",
            i_key.to_str().unwrap(),
        ])
        .timeout(Duration::from_secs(60))
        .assert()
        .success()
        .stderr(predicate::str::contains("Their fingerprint:"))
        .stderr(predicate::str::contains("Your fingerprint:"));

    let (ok, tail) = responder.finish();
    assert!(ok, "responder must exit cleanly; tail:\n{tail}");

    // The initiator stored the responder's *authenticated* key.
    let initiator_store = std::fs::read_to_string(&i_peers).expect("initiator peers.toml");
    assert!(
        initiator_store.contains(&responder_pubkey),
        "initiator must store the key it dialled:\n{initiator_store}"
    );
    assert!(initiator_store.contains("studio"));

    // …and the responder stored the initiator.
    let responder_store = std::fs::read_to_string(&r_peers).expect("responder peers.toml");
    assert!(
        responder_store.contains("laptop"),
        "responder must store the device that paired with it:\n{responder_store}"
    );
    assert!(
        !responder_store.contains(&responder_pubkey),
        "neither side may store itself"
    );

    // Spec §6.3 step 4: on accept both sides minted a `mesh.peer` token for
    // the other, exchanged them, and stored the one they received — and each
    // recorded the revocation ids of the one it issued.
    assert_tokens_exchanged(&i_peers, &i_key, &r_peers, &r_key);
}

/// The value after `label` on the line that starts with it.
fn line_value<'a>(text: &'a str, label: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|l| l.trim().strip_prefix(label))
        .map(str::trim)
}

/// `SHA256:<hex>` of a raw public key, computed here independently of the
/// CLI: the SHA-256 digest of the 32 key bytes.
fn sha256_of_key(pubkey_hex: &str) -> String {
    use sha2::Digest as _;
    let key = hex::decode(pubkey_hex).expect("hex public key");
    assert_eq!(key.len(), 32, "an Ed25519 public key");
    format!("SHA256:{}", hex::encode(sha2::Sha256::digest(&key)))
}

/// Spec §6.3 / §9.4.2: after the exchange each device shows the *other*
/// device's full fingerprint as "Their SHA-256" — on the device that shows
/// the code too, where it must be the device that typed it, never itself.
#[test]
fn each_side_shows_the_other_devices_sha256() {
    let r_home = TempDir::new().unwrap();
    let i_home = TempDir::new().unwrap();
    let work = TempDir::new().unwrap();
    let r_peers = work.path().join("r-peers.toml");
    let i_peers = work.path().join("i-peers.toml");
    let r_key = work.path().join("r-identity.key");
    let i_key = work.path().join("i-identity.key");

    let responder = start_responder(&r_home, &r_peers, &r_key);
    let responder_sha = responder.sha256.clone();
    let responder_pubkey = responder
        .node_addr
        .split('@')
        .next()
        .expect("long address is <pubkey>@<addr>")
        .to_string();
    assert_eq!(
        responder_sha,
        sha256_of_key(&responder_pubkey),
        "the code screen shows this device's own SHA-256"
    );

    let out = entangle(&i_home)
        .args([
            "pair",
            &responder.code,
            "--display-name",
            "laptop",
            "--peer",
            &responder.node_addr,
            "--yes",
            "--no-mdns",
            "--bind",
            "127.0.0.1:0",
            "--peers-file",
            i_peers.to_str().unwrap(),
            "--identity-file",
            i_key.to_str().unwrap(),
        ])
        .timeout(Duration::from_secs(60))
        .assert()
        .success()
        .get_output()
        .stderr
        .clone();
    let i_stderr = String::from_utf8_lossy(&out).into_owned();
    let (ok, r_tail) = responder.finish();
    assert!(ok, "responder must exit cleanly; tail:\n{r_tail}");

    // The initiator's key, as the responder authenticated and stored it.
    let r_store = entangle_peers::PeerStore::open(&r_peers).unwrap();
    let stored = r_store.list();
    assert_eq!(stored.len(), 1, "the responder stored the initiator");
    let initiator_sha = sha256_of_key(&stored[0].public_key_hex);
    assert_ne!(initiator_sha, responder_sha);

    assert_eq!(
        line_value(&i_stderr, "Their SHA-256:"),
        Some(responder_sha.as_str()),
        "the typing device shows the code screen's SHA-256:\n{i_stderr}"
    );
    assert_eq!(
        line_value(&r_tail, "Their SHA-256:"),
        Some(initiator_sha.as_str()),
        "the code-showing device shows the typing device's SHA-256, not its own:\n{r_tail}"
    );
}

/// Both peer lists hold exactly the other device, with a `mesh.peer` token
/// that verifies under the *other* device's key, issued to *this* device, and
/// the revocation ids of the token this device issued — which are exactly the
/// ids of the token the other device holds.
fn assert_tokens_exchanged(a_peers: &Path, a_key: &Path, b_peers: &Path, b_key: &Path) {
    use entangle_biscuits::templates::{now_unix_secs, verify_mesh_peer_grant};
    use entangle_peers::PeerStore;
    use entangle_signing::IdentityKeyPair;
    use entangle_types::peer_id::PeerId;

    let identity = |p: &Path| {
        IdentityKeyPair::from_pem(&std::fs::read_to_string(p).expect("identity file"))
            .expect("identity parses")
    };
    let (a, b) = (identity(a_key), identity(b_key));
    let a_id = PeerId::from_public_key_bytes(a.public().as_bytes());
    let b_id = PeerId::from_public_key_bytes(b.public().as_bytes());
    let record = |peers: &Path, of: PeerId| {
        let list = PeerStore::open(peers).expect("peers.toml loads").list();
        assert_eq!(list.len(), 1, "exactly the other device: {list:?}");
        assert_eq!(list[0].peer_id, of);
        list.into_iter().next().unwrap()
    };
    let (a_rec, b_rec) = (record(a_peers, b_id), record(b_peers, a_id));

    let a_holds = a_rec
        .capability_token_bytes()
        .expect("side A stored the token side B issued it");
    let b_holds = b_rec
        .capability_token_bytes()
        .expect("side B stored the token side A issued it");
    let now = now_unix_secs();
    let a_grant = verify_mesh_peer_grant(&a_holds, b.public().as_bytes(), a_id, now)
        .expect("A's token is a mesh.peer grant rooted at B, issued to A");
    let b_grant = verify_mesh_peer_grant(&b_holds, a.public().as_bytes(), b_id, now)
        .expect("B's token is a mesh.peer grant rooted at A, issued to B");
    assert_eq!(a_grant.expires, None, "pairing tokens live until revoked");
    assert_eq!(b_grant.expires, None, "pairing tokens live until revoked");
    assert_eq!(
        a_rec.issued_revocation_ids(),
        b_grant.revocation_ids,
        "A recorded the revocation ids of the token it issued to B"
    );
    assert_eq!(
        b_rec.issued_revocation_ids(),
        a_grant.revocation_ids,
        "B recorded the revocation ids of the token it issued to A"
    );

    #[cfg(unix)]
    for peers in [a_peers, b_peers] {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(peers).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{} holds tokens: mode 0600", peers.display());
    }
}

/// A wrong code must fail, and must leave *no* peer behind on either device.
#[test]
fn pair_over_the_network_rejects_a_wrong_code() {
    let r_home = TempDir::new().unwrap();
    let i_home = TempDir::new().unwrap();
    let work = TempDir::new().unwrap();

    let r_peers = work.path().join("r-peers.toml");
    let i_peers = work.path().join("i-peers.toml");
    let r_key = work.path().join("r-identity.key");
    let i_key = work.path().join("i-identity.key");

    let mut responder = start_responder(&r_home, &r_peers, &r_key);

    // A code that is definitely not the one displayed.
    let wrong = if responder.code.starts_with('1') {
        "999-999"
    } else {
        "111-111"
    };

    entangle(&i_home)
        .args([
            "pair",
            "--display-name",
            "laptop",
            "--peer",
            &responder.node_addr,
            "--code",
            wrong,
            "--yes",
            "--no-mdns",
            "--bind",
            "127.0.0.1:0",
            "--peers-file",
            i_peers.to_str().unwrap(),
            "--identity-file",
            i_key.to_str().unwrap(),
        ])
        .timeout(Duration::from_secs(60))
        .assert()
        .failure()
        .stderr(predicate::str::contains("pairing failed"));

    assert!(
        !i_peers.exists(),
        "a failed pairing must not write a peer store"
    );
    // No token existed yet, so there is nothing to revoke either.
    assert!(!work.path().join("revoked-tokens.toml").exists());

    // The responder is still waiting; kill it and confirm it stored nothing.
    let _ = responder.child.kill();
    assert!(
        !r_peers.exists(),
        "the responder must not store a peer that failed the code check"
    );
}

/// Let this device use a relay that does not exist, so that the endpoint has
/// a relay transport and nothing leaves this machine.
fn relay_config(home: &TempDir) {
    let dir = home.path().join(".entangle");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("config.toml"),
        "[mesh]\ntransports = [\"iroh\"]\n[scheduler]\nrelay_urls = [\"http://127.0.0.1:9\"]\n",
    )
    .unwrap();
}

/// With default settings the commands show their own lines only: no log line
/// of a library, on either device, also when an endpoint with a relay closes.
#[test]
fn a_pairing_prints_no_log_line_of_a_library() {
    let (r_home, i_home) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    relay_config(&r_home);
    relay_config(&i_home);
    let work = TempDir::new().unwrap();
    let r_peers = work.path().join("r-peers.toml");
    let responder = start_responder(&r_home, &r_peers, &work.path().join("r-identity.key"));
    let out = entangle(&i_home)
        .args(["pair", &responder.code, "--peer", &responder.node_addr])
        .args(["--yes", "--no-mdns", "--bind", "127.0.0.1:0"])
        .env_remove("RUST_LOG")
        .timeout(Duration::from_secs(60))
        .assert()
        .success()
        .get_output()
        .clone();
    let banner = responder.banner.clone();
    let (ok, tail) = responder.finish();
    assert!(ok, "{tail}");
    let shown = format!(
        "{banner}{tail}{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // Without a terminal a log line is a JSON object with a level.
    let logged: Vec<&str> = shown.lines().filter(|l| l.contains("\"level\"")).collect();
    assert!(logged.is_empty(), "{logged:#?}");
}

/// Without a terminal and without `--yes` nobody can agree. The command says
/// so at once: before it connects, shows a code or writes a file.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_terminal_and_without_yes_nothing_is_sent() {
    let (listener, address) = library_listener().await;
    let code = listener.code().display_grouped();
    let roles = [
        vec!["pair"],
        vec!["pair", &code, "--peer", &address],
        vec!["pair", "--manual"],
    ];
    for role in roles {
        let (home, work) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        let out = entangle(&home)
            .args(&role)
            .arg("--peers-file")
            .arg(work.path().join("peers.toml"))
            .arg("--identity-file")
            .arg(work.path().join("identity.key"))
            .write_stdin("")
            .timeout(Duration::from_secs(30))
            .assert()
            .failure()
            .get_output()
            .clone();
        let text = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(text.contains("no terminal to confirm"), "{role:?}:\n{text}");
        assert_eq!(text.lines().count(), 1, "nothing before it: {text}");
        assert!(out.stdout.is_empty(), "{role:?}");
        let written: Vec<_> = std::fs::read_dir(work.path()).unwrap().collect();
        assert!(written.is_empty(), "{role:?}: {written:?}");
    }
    // The other device did not hear of it: its code is still good.
    assert_eq!(listener.session().ended(), None);
    assert_eq!(listener.session().attempts(), 0);
}

/// A device that shows a code, driven by the test through the library.
async fn library_listener() -> (entangle_pairing::PairingListener, String) {
    let listener = entangle_pairing::PairingListener::start(
        entangle_signing::IdentityKeyPair::generate(),
        entangle_pairing::HostConfig::new("studio"),
        "127.0.0.1:0".parse().unwrap(),
        &entangle_pairing::PairingRelays::None,
        entangle_pairing::RelayKey::Node,
        false,
    )
    .await
    .unwrap();
    let address = listener.node_addrs().remove(0);
    (listener, address)
}

/// A device that enters a code, driven by the test. The endpoint must live as
/// long as the pairing.
async fn library_dialer(
    address: &str,
    code: &str,
) -> (entangle_pairing::PendingPairing, impl Drop) {
    struct Keep<T>(#[allow(dead_code)] T);
    impl<T> Drop for Keep<T> {
        fn drop(&mut self) {}
    }
    let id = entangle_signing::IdentityKeyPair::generate();
    let bind = "127.0.0.1:0".parse().unwrap();
    let relays = entangle_pairing::PairingRelays::None;
    let endpoint = entangle_pairing::start_pairing_transport(&id, bind, &relays)
        .await
        .unwrap();
    let peer = entangle_pairing::parse_node_addr(address).unwrap();
    let code = code.parse().unwrap();
    let pairing = entangle_pairing::dial_and_pair(&endpoint, &peer, &id, "laptop", code)
        .await
        .unwrap();
    (pairing, Keep(endpoint))
}

const CONFIRM: Duration = Duration::from_secs(60);

/// The user of the other device says no. This one had agreed (`--yes`), is
/// told, and writes nothing, whichever of the two showed the code.
#[tokio::test(flavor = "multi_thread")]
async fn a_rejection_by_the_other_device_stores_nothing() {
    let no = || std::future::ready(false);
    let check = |ok: bool, text: &str, name: &str, dir: &Path| {
        let expected = format!("ENTANGLE-E0708: '{name}' rejected the pairing. Nothing was stored");
        assert!(!ok && text.contains(&expected), "{text}");
        assert!(!dir.join("peers.toml").exists());
        assert!(!dir.join("revoked-tokens.toml").exists());
        let log = std::fs::read_to_string(dir.join("pairing-attempts.json")).unwrap();
        assert!(log.contains("\"rejected\""), "{log}");
    };

    let (home, work) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let dir = work.path();
    let responder = start_responder(&home, &dir.join("peers.toml"), &dir.join("identity.key"));
    let (pairing, _endpoint) = library_dialer(&responder.node_addr, &responder.code).await;
    let declined = pairing.confirm(no(), std::future::pending(), CONFIRM).await;
    assert!(declined.is_err());
    let (ok, text) = responder.finish();
    check(ok, &text, "laptop", dir);

    let (home, work) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let dir = work.path().to_owned();
    let (listener, address) = library_listener().await;
    let code = listener.code().display_grouped();
    let command = StdCommand::new(binary())
        .args(["pair", &code, "--peer", &address, "--yes", "--no-mdns"])
        .args(["--bind", "127.0.0.1:0"])
        .arg("--peers-file")
        .arg(dir.join("peers.toml"))
        .arg("--identity-file")
        .arg(dir.join("identity.key"))
        .env("HOME", home.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pairing = listener.wait().await.unwrap();
    let declined = pairing.confirm(no(), std::future::pending(), CONFIRM).await;
    assert!(declined.is_err());
    let out = command.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&out.stderr).into_owned();
    check(out.status.success(), &text, "studio", &dir);
}

/// A command at a terminal. `script` (from util-linux, part of every Debian
/// and Ubuntu) provides it.
#[cfg(target_os = "linux")]
struct Terminal {
    child: std::process::Child,
    screen: std::process::ChildStdout,
    text: String,
}

#[cfg(target_os = "linux")]
impl Terminal {
    fn entangle(home: &TempDir, args: &[&str]) -> Self {
        let mut command = format!("'{}'", binary().display());
        for arg in args {
            command.push_str(&format!(" '{arg}'"));
        }
        let mut child = StdCommand::new("script")
            .args(["-qec", &command, "/dev/null"])
            .env("HOME", home.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("`script` from util-linux");
        Self {
            screen: child.stdout.take().unwrap(),
            child,
            text: String::new(),
        }
    }

    fn read_until(&mut self, wanted: &str) {
        use std::io::Read as _;
        let mut buf = [0u8; 4096];
        while !self.text.contains(wanted) {
            let n = self.screen.read(&mut buf).unwrap();
            assert!(n > 0, "ended before {wanted:?}:\n{}", self.text);
            self.text.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    }

    /// The word on the screen after `label`.
    fn word_after(&self, label: &str) -> String {
        let rest = self.text.split(label).nth(1).expect(label);
        rest.split_whitespace().next().unwrap().to_owned()
    }

    fn type_line(&mut self, line: &str) {
        use std::io::Write as _;
        writeln!(self.child.stdin.as_mut().unwrap(), "{line}").unwrap();
    }
}

#[cfg(target_os = "linux")]
impl Drop for Terminal {
    fn drop(&mut self) {
        // Closing the terminal ends the command in it.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// At a terminal the user is asked, and the answer decides.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn the_answer_at_the_terminal_decides() {
    for (answer, agreed) in [("n", false), ("y", true)] {
        let (home, work) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        let peers = work.path().join("peers.toml");
        let key = work.path().join("identity.key");
        let mut terminal = Terminal::entangle(
            &home,
            &[
                "pair",
                "--no-mdns",
                "--no-qr",
                "--bind",
                "127.0.0.1:0",
                "--peers-file",
                peers.to_str().unwrap(),
                "--identity-file",
                key.to_str().unwrap(),
            ],
        );
        terminal.read_until("Relays:");
        let code = terminal.word_after("Pairing code:");
        let address = terminal.word_after("entangle pair --peer");
        let (pairing, _endpoint) = library_dialer(&address, &code).await;
        terminal.read_until("[y/N]");
        terminal.type_line(answer);
        let yes = std::future::ready(true);
        let result = pairing.confirm(yes, std::future::pending(), CONFIRM).await;
        assert_eq!(result.is_ok(), agreed, "{result:?}");
        if !agreed {
            terminal.read_until("ENTANGLE-E0887");
            assert!(!peers.exists());
        }
    }
}

/// On the copy-paste channel the device that shows the code is asked before
/// it writes the blob with its token.
#[cfg(target_os = "linux")]
#[test]
fn the_manual_initiator_asks_before_it_finalizes() {
    let m = Manual::new();
    let (req, fin) = (m.path("req.blob"), m.path("fin.blob"));
    let mut terminal = Terminal::entangle(
        &m.homes.0,
        &[
            "pair",
            "--manual",
            "--emit-request-file",
            req.to_str().unwrap(),
            "--emit-finalize-file",
            fin.to_str().unwrap(),
            "--peers-file",
            m.peers("i").to_str().unwrap(),
            "--identity-file",
            m.path("i/identity.key").to_str().unwrap(),
        ],
    );
    terminal.read_until("Waiting for ACCEPT blob");
    let mut responder = m.responder(&terminal.word_after("Code:"));
    wait_for_file(&m.path("acc.blob"));
    let accept = std::fs::read_to_string(m.path("acc.blob")).unwrap();
    terminal.type_line(accept.trim());
    terminal.read_until("[y/N]");
    assert!(!fin.exists(), "nothing is sent before the answer");
    terminal.type_line("n");
    terminal.read_until("ENTANGLE-E0887");
    assert!(!fin.exists());
    let _ = responder.kill();
    let _ = responder.wait();
    for side in ["i", "r"] {
        assert!(!m.peers(side).exists());
    }
}

/// While the daemon of this node runs, pairing uses the relay with a temporary
/// key, and says so. Without one it uses the key of the node.
#[tokio::test(flavor = "multi_thread")]
async fn pairing_has_a_key_of_its_own_at_the_relay_beside_a_daemon() {
    let home = TempDir::new().unwrap();
    relay_config(&home);
    let dir = home.path().join(".entangle");
    let relays = || {
        let mut child = StdCommand::new(binary())
            .args([
                "pair",
                "--yes",
                "--no-mdns",
                "--no-qr",
                "--bind",
                "127.0.0.1:0",
            ])
            .env("HOME", home.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stderr = BufReader::new(child.stderr.take().unwrap());
        let mut line = String::new();
        while !line.contains("Relays:") {
            line.clear();
            assert!(stderr.read_line(&mut line).unwrap() > 0, "ended");
        }
        let _ = child.kill();
        let _ = child.wait();
        line
    };
    let line = relays();
    assert!(line.contains("http://127.0.0.1:9"), "{line}");
    assert!(!line.contains("temporary key"), "{line}");
    let _daemon = entangle_bin::ownership::DaemonLock::for_socket(&dir.join("sock"))
        .await
        .unwrap();
    let line = relays();
    assert!(
        line.contains("http://127.0.0.1:9")
            && line.contains("temporary key")
            && line.contains("the daemon of this device runs"),
        "{line}"
    );
}

/// Two devices that may use the same relay pair over a direct address, with
/// `--yes`, so without a pause for the answers. Each stores where the other
/// can be reached over the relay.
#[tokio::test(flavor = "multi_thread")]
async fn a_pairing_over_a_direct_address_passes_both_relays_on() {
    use iroh_relay::server::{RelayConfig, Server, ServerConfig};
    let mut config = ServerConfig::default();
    config.relay = Some(RelayConfig::new((std::net::Ipv4Addr::LOCALHOST, 0)));
    let relay = Server::spawn(config).await.expect("the relay starts");
    let url = format!("http://{}/", relay.http_addr().unwrap());

    let homes = [TempDir::new().unwrap(), TempDir::new().unwrap()];
    for home in &homes {
        let dir = home.path().join(".entangle");
        std::fs::create_dir_all(&dir).unwrap();
        let settings =
            format!("[mesh]\ntransports = [\"iroh\"]\n[scheduler]\nrelay_urls = [\"{url}\"]\n");
        std::fs::write(dir.join("config.toml"), settings).unwrap();
    }
    // Processes are waited for, so not on a thread of the relay.
    let run = move || {
        let work = TempDir::new().unwrap();
        let file = |name: &str| work.path().join(name);
        let (r_peers, i_peers) = (file("r-peers.toml"), file("i-peers.toml"));
        let responder = start_responder(&homes[0], &r_peers, &file("r-identity.key"));
        let direct = responder.node_addr.split('?').next().unwrap();
        entangle(&homes[1])
            .args(["pair", &responder.code, "--peer", direct])
            .args(["--yes", "--no-mdns", "--bind", "127.0.0.1:0"])
            .arg("--peers-file")
            .arg(&i_peers)
            .arg("--identity-file")
            .arg(file("i-identity.key"))
            .timeout(Duration::from_secs(90))
            .assert()
            .success();
        let (ok, tail) = responder.finish();
        assert!(ok, "{tail}");
        for peers in [&r_peers, &i_peers] {
            let stored = entangle_peers::PeerStore::open(peers).unwrap().list();
            let address = stored[0].address.as_deref().expect("an address");
            assert!(address.starts_with(&stored[0].public_key_hex), "{address}");
            assert!(address.ends_with(&format!("?relay={url}")), "{address}");
        }
    };
    tokio::task::spawn_blocking(run).await.unwrap();
}

/// Two devices with a running daemon and no direct path pair over a relay:
/// the code screen gives an address for it, and both store the node key of
/// the other, not the key that was used at the relay.
#[tokio::test(flavor = "multi_thread")]
async fn devices_with_a_daemon_pair_over_the_relay() {
    use iroh_relay::server::{RelayConfig, Server, ServerConfig};
    let mut config = ServerConfig::default();
    config.relay = Some(RelayConfig::new((std::net::Ipv4Addr::LOCALHOST, 0)));
    let relay = Server::spawn(config).await.expect("the relay starts");
    let url = format!("http://{}/", relay.http_addr().unwrap());

    let homes = [TempDir::new().unwrap(), TempDir::new().unwrap()];
    let mut daemons = Vec::new();
    for home in &homes {
        let dir = home.path().join(".entangle");
        std::fs::create_dir_all(&dir).unwrap();
        let settings =
            format!("[mesh]\ntransports = [\"iroh\"]\n[scheduler]\nrelay_urls = [\"{url}\"]\n");
        std::fs::write(dir.join("config.toml"), settings).unwrap();
        let socket = dir.join("sock");
        let lock = entangle_bin::ownership::DaemonLock::for_socket(&socket).await;
        daemons.push(lock.unwrap());
    }
    let work = TempDir::new().unwrap();
    let file = |name: &str| work.path().join(name);
    let (r_peers, r_key) = (file("r-peers.toml"), file("r-identity.key"));
    let (i_peers, i_key) = (file("i-peers.toml"), file("i-identity.key"));

    // Processes are waited for, so not on a thread of the relay.
    let run = move || {
        let mut responder = start_responder(&homes[0], &r_peers, &r_key);
        assert!(!responder.node_addr.contains("relay="));
        let node_key = responder.node_addr.split('@').next().unwrap().to_owned();
        let mut line = String::new();
        while !line.contains("Over a relay:") {
            line.clear();
            assert!(responder.stderr.read_line(&mut line).unwrap() > 0, "ended");
        }
        let shown = line.split_whitespace().find(|w| w.contains('@')).unwrap();
        let (temporary, rest) = shown.split_once('@').unwrap();
        assert_ne!(temporary, node_key);
        // Nothing answers at this address: only the relay leads there.
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (_, relay) = rest.split_once('?').expect("a relay");
        let address = format!("{temporary}@{}?{relay}", silent.local_addr().unwrap());

        entangle(&homes[1])
            .args(["pair", &responder.code, "--peer", &address])
            .args(["--yes", "--no-mdns", "--bind", "127.0.0.1:0"])
            .args(["--display-name", "laptop"])
            .arg("--peers-file")
            .arg(&i_peers)
            .arg("--identity-file")
            .arg(&i_key)
            .timeout(Duration::from_secs(90))
            .assert()
            .success()
            .stderr(predicate::str::contains("temporary key"));
        let (ok, tail) = responder.finish();
        assert!(ok, "{tail}");
        assert_tokens_exchanged(&i_peers, &i_key, &r_peers, &r_key);
        let stored = std::fs::read_to_string(&i_peers).unwrap();
        assert!(stored.contains(&node_key) && !stored.contains(temporary));
    };
    tokio::task::spawn_blocking(run).await.unwrap();
}

#[cfg(unix)]
fn press_ctrl_c(child: &std::process::Child) {
    let pid = child.id().to_string();
    let sent = StdCommand::new("kill").args(["-INT", &pid]).status();
    assert!(sent.unwrap().success());
}

/// Ctrl-C while the other device's user has not answered: that device is told
/// at once, and nothing is stored.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn ctrl_c_tells_the_other_device() {
    let (home, work) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let peers = work.path().join("peers.toml");
    let mut responder = start_responder(&home, &peers, &work.path().join("identity.key"));
    let (pairing, _endpoint) = library_dialer(&responder.node_addr, &responder.code).await;
    let mut line = String::new();
    while !line.contains("Waiting for the other device to confirm") {
        line.clear();
        assert!(responder.stderr.read_line(&mut line).unwrap() > 0, "ended");
    }
    press_ctrl_c(&responder.child);
    let never = std::future::pending::<bool>;
    let told = pairing
        .confirm(never(), std::future::pending(), Duration::from_secs(60))
        .await
        .expect_err("stopped there")
        .to_string();
    assert!(
        told.contains("ENTANGLE-E0710") && told.contains("stopped on the other device"),
        "{told}"
    );
    let (ok, text) = responder.finish();
    assert!(!ok && text.contains("Nothing was stored"), "{text}");
    assert!(!peers.exists());
}

/// A trust file that cannot be read ends the command before a code is shown
/// or asked for, on either device.
#[test]
fn a_damaged_trust_file_stops_pairing_before_the_code() {
    for file in ["peers.toml", "revoked-tokens.toml"] {
        for role in [&["--responder"][..], &["--code", "123-456"]] {
            let home = TempDir::new().unwrap();
            let work = TempDir::new().unwrap();
            std::fs::write(work.path().join(file), "[[broken").unwrap();
            let ghost = format!("{}@127.0.0.1:9", "11".repeat(32));
            let out = entangle(&home)
                .args(["pair", "--yes"])
                .args(role)
                .args(["--peer", &ghost, "--no-mdns", "--bind", "127.0.0.1:0"])
                .arg("--peers-file")
                .arg(work.path().join("peers.toml"))
                .arg("--identity-file")
                .arg(work.path().join("identity.key"))
                .timeout(Duration::from_secs(30))
                .assert()
                .failure()
                .get_output()
                .stderr
                .clone();
            let text = String::from_utf8_lossy(&out);
            assert!(text.contains(file), "{file} {role:?}:\n{text}");
            assert!(!text.contains("Pairing code"), "{text}");
            assert!(!text.contains("Pairing with"), "{text}");
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Copy-paste channel (the escape hatch) still works.
// ---------------------------------------------------------------------------

/// The files of one copy-paste pairing between two processes.
struct Manual {
    homes: (TempDir, TempDir),
    work: TempDir,
}

impl Manual {
    fn new() -> Self {
        Self {
            homes: (TempDir::new().unwrap(), TempDir::new().unwrap()),
            work: TempDir::new().unwrap(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.work.path().join(name)
    }

    /// Start the device that shows the code. It writes REQUEST and FINALIZE
    /// to files and reads the other two on stdin. Returns it with the code.
    fn initiator(&self, extra: &[&str]) -> (std::process::Child, Stderr, String) {
        let mut child = StdCommand::new(binary())
            .args(["pair", "--manual", "--display-name", "laptop"])
            .args(extra)
            .arg("--emit-request-file")
            .arg(self.path("req.blob"))
            .arg("--emit-finalize-file")
            .arg(self.path("fin.blob"))
            .arg("--peers-file")
            .arg(self.path("i/peers.toml"))
            .arg("--identity-file")
            .arg(self.path("i/identity.key"))
            .env("HOME", self.homes.0.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("initiator starts");
        // The code is printed before the REQUEST blob is written.
        let mut stderr = BufReader::new(child.stderr.take().unwrap());
        let mut line = String::new();
        let code = loop {
            line.clear();
            assert!(stderr.read_line(&mut line).unwrap() > 0, "initiator exited");
            if let Some(rest) = line.trim().strip_prefix("Code:") {
                break rest.split_whitespace().next().unwrap().to_owned();
            }
        };
        wait_for_file(&self.path("req.blob"));
        (child, stderr, code)
    }

    /// Start the device that enters the code. It writes ACCEPT and GRANT to
    /// files and reads FINALIZE on stdin.
    fn responder(&self, code: &str) -> std::process::Child {
        StdCommand::new(binary())
            .args(["pair", "--responder", "--manual", "--code", code])
            .args(["--display-name", "studio"])
            .arg("--request-file")
            .arg(self.path("req.blob"))
            .arg("--emit-accept-file")
            .arg(self.path("acc.blob"))
            .arg("--emit-grant-file")
            .arg(self.path("grant.blob"))
            .arg("--peers-file")
            .arg(self.path("r/peers.toml"))
            .arg("--identity-file")
            .arg(self.path("r/identity.key"))
            .env("HOME", self.homes.1.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("responder starts")
    }

    /// Carry a blob from its file to the other process.
    fn carry(&self, blob: &str, to: &mut std::process::Child) {
        use std::io::Write as _;
        let path = self.path(blob);
        wait_for_file(&path);
        let text = std::fs::read_to_string(path).unwrap();
        writeln!(to.stdin.as_mut().unwrap(), "{}", text.trim()).unwrap();
    }

    fn peers(&self, side: &str) -> PathBuf {
        self.path(side).join("peers.toml")
    }
}

type Stderr = BufReader<std::process::ChildStderr>;

/// Wait for `child` to end; its success and the rest of its stderr.
fn ended(child: &mut std::process::Child, mut stderr: Stderr) -> (bool, String) {
    drop(child.stdin.take());
    let ok = child
        .wait_timeout(Duration::from_secs(60))
        .expect("the process ends");
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut stderr, &mut rest).unwrap();
    (ok, rest)
}

/// The JSON behind a blob.
fn blob_json(path: &Path, prefix: &str) -> serde_json::Value {
    let text = std::fs::read_to_string(path).unwrap();
    let body = text.trim().strip_prefix(prefix).expect("the prefix");
    let json = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(body)
        .unwrap();
    serde_json::from_slice(&json).unwrap()
}

/// The copy-paste channel end to end, two processes. Both end holding the
/// other's key and a `mesh.peer` token from it, and the ACCEPT blob, which is
/// sent before the initiator's user has agreed, carries none.
#[test]
fn pair_manual_round_trip_exchanges_capability_tokens() {
    let m = Manual::new();
    let (mut initiator, i_err, code) = m.initiator(&["--yes"]);
    let request = blob_json(&m.path("req.blob"), "ENT-REQ-");
    let request: entangle_pairing::PairingRequest = serde_json::from_value(request).unwrap();
    assert_ne!(request.nonce, [0; 32], "both sides sign a random nonce");
    let mut responder = m.responder(&code);
    let r_err = BufReader::new(responder.stderr.take().unwrap());
    m.carry("acc.blob", &mut initiator);
    let accept = blob_json(&m.path("acc.blob"), "ENT-ACC-");
    assert!(accept.get("capability_token_hex").is_none(), "{accept}");
    m.carry("fin.blob", &mut responder);
    m.carry("grant.blob", &mut initiator);

    let (r_ok, r_text) = ended(&mut responder, r_err);
    assert!(r_ok, "responder failed:\n{r_text}");
    let (i_ok, i_text) = ended(&mut initiator, i_err);
    assert!(i_ok, "initiator failed:\n{i_text}");
    assert!(i_text.contains("Their SHA-256:"), "{i_text}");
    assert_tokens_exchanged(
        &m.peers("i"),
        &m.path("i/identity.key"),
        &m.peers("r"),
        &m.path("r/identity.key"),
    );
}

/// FINALIZE went out with this device's token, and the GRANT never came.
#[test]
fn a_manual_pairing_without_a_grant_revokes_the_sent_token() {
    let m = Manual::new();
    let (mut initiator, i_err, code) = m.initiator(&["--yes"]);
    let mut responder = m.responder(&code);
    m.carry("acc.blob", &mut initiator);
    wait_for_file(&m.path("fin.blob"));
    let _ = responder.kill();
    let _ = responder.wait();
    let (ok, text) = ended(&mut initiator, i_err);
    assert!(!ok && text.contains("no GRANT blob"), "{text}");

    let finalize = blob_json(&m.path("fin.blob"), "ENT-FIN-");
    let token = finalize["capability_token_hex"].as_str().expect("a token");
    let ids = token_ids(token, &m.path("i/identity.key"), &m.path("r/identity.key"));
    let revoked =
        entangle_peers::RevocationStore::open(m.path("i").join("revoked-tokens.toml")).unwrap();
    for id in ids {
        assert!(revoked.any_revoked(&[id]).unwrap());
    }
    let peers = entangle_peers::PeerStore::open(m.peers("i")).unwrap();
    assert!(peers.list().is_empty(), "{:?}", peers.list());
}

/// Ctrl-C at the prompt for the GRANT blob, when FINALIZE has gone out with
/// this device's token: the token is revoked. A peer from an earlier pairing
/// keeps the token it had.
#[cfg(unix)]
#[test]
fn ctrl_c_while_waiting_for_the_grant_revokes_the_sent_token() {
    for known in [false, true] {
        let m = Manual::new();
        let before = if known {
            let (mut initiator, i_err, code) = m.initiator(&["--yes"]);
            let mut responder = m.responder(&code);
            let r_err = BufReader::new(responder.stderr.take().unwrap());
            m.carry("acc.blob", &mut initiator);
            m.carry("fin.blob", &mut responder);
            m.carry("grant.blob", &mut initiator);
            assert!(ended(&mut responder, r_err).0 && ended(&mut initiator, i_err).0);
            for blob in ["req.blob", "acc.blob", "fin.blob", "grant.blob"] {
                std::fs::remove_file(m.path(blob)).unwrap();
            }
            entangle_peers::PeerStore::open(m.peers("i"))
                .unwrap()
                .list()
        } else {
            Vec::new()
        };

        let (mut initiator, mut i_err, code) = m.initiator(&["--yes"]);
        let mut responder = m.responder(&code);
        m.carry("acc.blob", &mut initiator);
        let mut line = String::new();
        while !line.contains("Waiting for GRANT blob") {
            line.clear();
            assert!(i_err.read_line(&mut line).unwrap() > 0, "ended");
        }
        press_ctrl_c(&initiator);
        // Its stdin stays open: only the signal can end it.
        let ok = initiator.wait_timeout(Duration::from_secs(60));
        let _ = responder.kill();
        let _ = responder.wait();
        let (_, text) = ended(&mut initiator, i_err);
        assert_eq!(ok, Some(false), "{text}");
        assert!(text.contains("stopped."), "{text}");

        let finalize = blob_json(&m.path("fin.blob"), "ENT-FIN-");
        let token = finalize["capability_token_hex"].as_str().expect("a token");
        let ids = token_ids(token, &m.path("i/identity.key"), &m.path("r/identity.key"));
        let revoked =
            entangle_peers::RevocationStore::open(m.path("i").join("revoked-tokens.toml")).unwrap();
        for id in ids {
            assert!(revoked.any_revoked(&[id]).unwrap(), "known: {known}");
        }
        let after = entangle_peers::PeerStore::open(m.peers("i"))
            .unwrap()
            .list();
        assert_eq!(after.len(), before.len(), "{after:?}");
        for (peer, old) in after.iter().zip(&before) {
            assert_eq!(peer.trust, old.trust);
            let ids = peer.issued_revocation_ids();
            assert_eq!(ids, old.issued_revocation_ids());
            assert!(!revoked.any_revoked(&ids).unwrap(), "the first token lives");
        }
    }
}

/// The same on the device that enters the code, stopped while it hands out the
/// GRANT blob. Nobody reads from the pipe, so it cannot finish that step.
#[cfg(unix)]
#[test]
fn ctrl_c_while_the_grant_is_written_revokes_its_token() {
    let m = Manual::new();
    let made = StdCommand::new("mkfifo").arg(m.path("grant.blob")).status();
    assert!(made.unwrap().success());
    let (mut initiator, _i_err, code) = m.initiator(&["--yes"]);
    let mut responder = m.responder(&code);
    let r_err = BufReader::new(responder.stderr.take().unwrap());
    m.carry("acc.blob", &mut initiator);
    m.carry("fin.blob", &mut responder);
    wait_for_file(&m.peers("r"));
    let recorded = entangle_peers::PeerStore::open(m.peers("r"))
        .unwrap()
        .list();
    let ids = recorded[0].issued_revocation_ids();
    assert!(!ids.is_empty());
    press_ctrl_c(&responder);
    let ok = responder.wait_timeout(Duration::from_secs(60));
    let _ = initiator.kill();
    let _ = initiator.wait();
    let (_, text) = ended(&mut responder, r_err);
    assert_eq!(ok, Some(false), "{text}");
    let revoked =
        entangle_peers::RevocationStore::open(m.path("r").join("revoked-tokens.toml")).unwrap();
    for id in ids {
        assert!(revoked.any_revoked(&[id]).unwrap());
    }
    let peers = entangle_peers::PeerStore::open(m.peers("r")).unwrap();
    assert!(peers.list().is_empty(), "{:?}", peers.list());
}

fn identity(path: &Path) -> entangle_signing::IdentityKeyPair {
    entangle_signing::IdentityKeyPair::from_pem(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The revocation ids of a token that `issuer` made for `holder`.
fn token_ids(token_hex: &str, issuer: &Path, holder: &Path) -> Vec<Vec<u8>> {
    let holder = identity(holder);
    entangle_biscuits::templates::verify_mesh_peer_grant(
        &hex::decode(token_hex).unwrap(),
        identity(issuer).public().as_bytes(),
        entangle_types::peer_id::PeerId::from_public_key_bytes(holder.public().as_bytes()),
        entangle_biscuits::templates::now_unix_secs(),
    )
    .expect("a valid grant")
    .revocation_ids
}

/// A device of the previous version puts its token into ACCEPT and prints no
/// GRANT blob. The pairing still works.
#[test]
fn an_accept_blob_of_the_previous_version_still_pairs() {
    use base64::Engine as _;
    use std::io::Write as _;
    let m = Manual::new();
    let (mut initiator, i_err, code) = m.initiator(&["--yes"]);
    let request: entangle_pairing::PairingRequest =
        serde_json::from_value(blob_json(&m.path("req.blob"), "ENT-REQ-")).unwrap();
    let old = entangle_signing::IdentityKeyPair::generate();
    let old_id = entangle_types::peer_id::PeerId::from_public_key_bytes(old.public().as_bytes());
    let token = entangle_pairing::grant::issue(&old, request.initiator_peer_id).unwrap();
    let payload = entangle_pairing::signing_payload(code.parse().unwrap(), &request.nonce);
    let accept = serde_json::json!({
        "responder_peer_id": old_id,
        "responder_pubkey_hex": hex::encode(old.public().as_bytes()),
        "responder_display_name": "old",
        "signature_hex": old.sign(&payload).to_hex(),
        "created_at_secs": request.created_at_secs,
        "capability_token_hex": entangle_pairing::grant::to_hex(&token),
    });
    let blob = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(accept.to_string());
    writeln!(initiator.stdin.as_mut().unwrap(), "ENT-ACC-{blob}").unwrap();
    let (ok, text) = ended(&mut initiator, i_err);
    assert!(ok, "{text}");
    let stored = entangle_peers::PeerStore::open(m.peers("i")).unwrap();
    let stored = stored.get(&old_id).expect("the old device");
    assert_eq!(stored.capability_token_bytes(), Some(token.bytes));
    assert!(!stored.issued_token_revocation_ids.is_empty());
}

fn wait_for_file(p: &Path) {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while !p.exists() || std::fs::read(p).map(|b| b.is_empty()).unwrap_or(true) {
        assert!(
            std::time::Instant::now() < deadline,
            "{} never appeared",
            p.display()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The responder's user types another code than the one the initiator shows:
/// no ACCEPT blob, nothing stored.
#[test]
fn a_manual_pairing_with_a_wrong_code_aborts() {
    let m = Manual::new();
    let (mut initiator, _, code) = m.initiator(&["--yes"]);
    let wrong = if code == "111-111" {
        "222-222"
    } else {
        "111-111"
    };
    let mut responder = m.responder(wrong);
    let r_err = BufReader::new(responder.stderr.take().unwrap());
    let (ok, text) = ended(&mut responder, r_err);
    let _ = initiator.kill();
    let _ = initiator.wait();
    assert!(!ok && text.contains("code does not match"), "{text}");
    assert!(!m.path("acc.blob").exists());
    assert!(!m.peers("r").exists());
}

/// Tampered request blob (bad JSON payload) → error.
#[test]
fn pair_tampered_request_blob_is_rejected() {
    let r_home = TempDir::new().unwrap();
    let blobs = TempDir::new().unwrap();

    let req_file = blobs.path().join("req.blob");
    let r_peers = blobs.path().join("r-peers.toml");

    // Valid ENT-REQ- prefix but the base64 decodes to "this is not valid json"
    std::fs::write(&req_file, b"ENT-REQ-dGhpcyBpcyBub3QgdmFsaWQganNvbg").unwrap();

    entangle(&r_home)
        .args([
            "pair",
            "--responder",
            "--request-file",
            req_file.to_str().unwrap(),
            "--code",
            "123-456",
            "--peers-file",
            r_peers.to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("failed to decode REQUEST blob")
                .or(predicate::str::contains("JSON decode failed")),
        );
}

/// Wrong blob prefix → error mentions the expected prefix.
#[test]
fn pair_wrong_prefix_is_rejected() {
    let r_home = TempDir::new().unwrap();
    let blobs = TempDir::new().unwrap();
    let req_file = blobs.path().join("req.blob");

    // An ACCEPT blob passed where a REQUEST blob is expected.
    std::fs::write(&req_file, b"ENT-ACC-somedata").unwrap();

    entangle(&r_home)
        .args([
            "pair",
            "--responder",
            "--request-file",
            req_file.to_str().unwrap(),
            "--code",
            "123-456",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("ENT-REQ-"));
}

/// `--manual` selects the blob channel explicitly, and it must not try to
/// touch the network: with no request on stdin it fails on the blob, not on a
/// socket.
#[test]
fn manual_flag_selects_the_blob_channel() {
    let home = TempDir::new().unwrap();
    let work = TempDir::new().unwrap();

    entangle(&home)
        .args([
            "pair",
            "--responder",
            "--manual",
            "--code",
            "123-456",
            "--peers-file",
            work.path().join("peers.toml").to_str().unwrap(),
        ])
        .write_stdin("")
        .assert()
        .failure()
        .stderr(predicate::str::contains("blob"));
}

/// `--print-code` shows a code and waits on the network. On the copy-paste
/// channel the code is shown by the side that runs without `--responder`,
/// so `--print-code` with `--manual` (or a blob file option) is refused as a
/// usage error instead of running the side that asks for a REQUEST blob.
#[test]
fn print_code_is_refused_on_the_manual_channel() {
    let home = TempDir::new().unwrap();
    let work = TempDir::new().unwrap();
    let peers = work.path().join("peers.toml");
    let req = work.path().join("req.txt");
    for extra in [
        vec!["--manual"],
        vec!["--request-file", req.to_str().unwrap()],
    ] {
        let mut args = vec![
            "pair",
            "--print-code",
            "--peers-file",
            peers.to_str().unwrap(),
        ];
        args.extend(extra.iter().copied());
        let out = entangle(&home)
            .args(&args)
            .write_stdin("\n")
            .assert()
            .code(2)
            .get_output()
            .clone();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("REQUEST"), "{extra:?}:\n{stderr}");
        assert!(stderr.contains("--print-code"), "{extra:?}:\n{stderr}");
    }
}

// ---------------------------------------------------------------------------
// 3. Help text.
// ---------------------------------------------------------------------------

#[test]
fn pair_help_shows_flags() {
    let tmp = TempDir::new().unwrap();
    entangle(&tmp)
        .args(["pair", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--responder"))
        .stdout(predicate::str::contains("--display-name"))
        .stdout(predicate::str::contains("--request-file"))
        .stdout(predicate::str::contains("--emit-request-file"));
}

/// The network flow's flags are discoverable, and so is the escape hatch.
#[test]
fn pair_help_shows_network_flags() {
    let tmp = TempDir::new().unwrap();
    entangle(&tmp)
        .args(["pair", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--peer"))
        .stdout(predicate::str::contains("--code"))
        .stdout(predicate::str::contains("--manual"))
        .stdout(predicate::str::contains("--yes"))
        .stdout(predicate::str::contains("--timeout"));
}

// ---------------------------------------------------------------------------
// 4. Pairing UX (spec §6.3 failure modes, §9.4.2).
// ---------------------------------------------------------------------------

/// `--print-code` shows the code, the short and the full SHA-256
/// fingerprint and a QR code; when nobody pairs in time it says the code
/// expired and how to get a new one, and records the attempt for
/// `entangle diag pair`.
#[test]
fn print_code_shows_sha256_and_qr_then_expires_with_a_remedy() {
    let home = TempDir::new().unwrap();
    let work = TempDir::new().unwrap();
    let peers = work.path().join("peers.toml");
    let out = StdCommand::new(binary())
        .args([
            "pair",
            "--print-code",
            "--yes",
            "--display-name",
            "studio",
            "--bind",
            "127.0.0.1:0",
            "--no-mdns",
            "--timeout",
            "10",
            "--peers-file",
            peers.to_str().unwrap(),
            "--identity-file",
            work.path().join("id.key").to_str().unwrap(),
        ])
        .env("HOME", home.path())
        .env_remove("TERM")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    let sha = stderr
        .lines()
        .find_map(|l| l.trim().strip_prefix("SHA-256:"))
        .unwrap_or_else(|| panic!("no SHA-256 line:\n{stderr}"))
        .trim();
    assert!(
        sha.starts_with("SHA256:") && sha.len() == 7 + 64,
        "full hex fingerprint: {sha}"
    );
    // The value is the SHA-256 of the identity file's raw public key,
    // computed here independently of the CLI.
    let identity = entangle_signing::IdentityKeyPair::from_pem(
        &std::fs::read_to_string(work.path().join("id.key")).expect("identity written"),
    )
    .expect("identity parses");
    assert_eq!(
        sha,
        sha256_of_key(&hex::encode(identity.public().as_bytes())),
        "the printed SHA-256 is the digest of this device's public key"
    );
    assert!(stderr.contains("Pairing code:"), "{stderr}");
    let qr_rows = stderr.lines().filter(|l| l.contains('█')).count();
    assert!(qr_rows > 10, "a QR code is drawn:\n{stderr}");
    assert!(stderr.contains("ENTANGLE-E0886: code expired"), "{stderr}");
    assert!(stderr.contains("entangle pair --print-code"), "{stderr}");
    assert!(
        stderr.contains("The code expired. For the next 10s"),
        "{stderr}"
    );

    let log = std::fs::read_to_string(work.path().join("pairing-attempts.json")).unwrap();
    assert!(
        log.contains("\"show-code\"") && log.contains("\"failed\""),
        "{log}"
    );
}

/// A device that enters the code after it expired is told so by the device
/// that showed it, which then ends.
#[test]
fn a_device_that_enters_the_code_late_is_told_that_it_expired() {
    let (r_home, i_home) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let work = TempDir::new().unwrap();
    let mut responder = start_responder_with(
        &r_home,
        &work.path().join("r-peers.toml"),
        &work.path().join("r-identity.key"),
        &["--yes", "--timeout", "10"],
    );
    let mut line = String::new();
    while !line.contains("The code expired.") {
        line.clear();
        assert!(responder.stderr.read_line(&mut line).unwrap() > 0, "ended");
    }
    let i_peers = work.path().join("i-peers.toml");
    entangle(&i_home)
        .args(["pair", &responder.code, "--peer", &responder.node_addr])
        .args(["--yes", "--no-mdns", "--bind", "127.0.0.1:0"])
        .args(["--peers-file", i_peers.to_str().unwrap()])
        .timeout(Duration::from_secs(60))
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "ENTANGLE-E0886: code expired; ask",
        ))
        .stderr(predicate::str::contains("ENTANGLE-E0888").not());
    let (ok, text) = responder.finish();
    assert!(!ok && text.contains("ENTANGLE-E0886"), "{text}");
}

/// No reachability: the error lists each transport tried and why it failed,
/// names what was not tried, and points at `entangle diag pair`, which then
/// shows the attempt.
#[test]
fn unreachable_device_lists_what_was_tried_and_diag_pair_shows_it() {
    let home = TempDir::new().unwrap();
    let peers = home.path().join(".entangle/peers.toml");
    std::fs::create_dir_all(peers.parent().unwrap()).unwrap();
    // A key nobody listens for, on a loopback port nothing serves.
    let ghost = hex::encode(
        entangle_signing::IdentityKeyPair::generate()
            .public()
            .as_bytes(),
    );
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead = sock.local_addr().unwrap();
    drop(sock);
    let a = entangle(&home)
        .args([
            "pair",
            "--peer",
            &format!("{ghost}@{dead}"),
            "--code",
            "123-456",
            "--yes",
            "--no-mdns",
            "--bind",
            "127.0.0.1:0",
        ])
        .timeout(Duration::from_secs(90))
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&a.get_output().stderr).into_owned();
    for needle in [
        "ENTANGLE-E0888",
        "Transports tried:",
        "mesh.iroh (QUIC)",
        &dead.to_string(),
        "code may have expired",
        "mesh.tailscale",
        "blocks UDP, install Tailscale",
        "entangle diag pair",
    ] {
        assert!(stderr.contains(needle), "missing {needle:?}:\n{stderr}");
    }

    let a = entangle(&home)
        .args([
            "diag",
            "pair",
            "--json",
            "--no-mdns",
            "--bind",
            "127.0.0.1:0",
        ])
        .env("PATH", "/nonexistent")
        .timeout(Duration::from_secs(60))
        .assert()
        .success();
    let report: serde_json::Value = serde_json::from_slice(&a.get_output().stdout).unwrap();
    assert_eq!(report["quic"]["status"], "ok", "{report:#}");
    assert_eq!(report["mdns"]["status"], "skipped");
    assert_eq!(report["tailscale"]["state"], "uninstalled");
    let last = &report["last_attempts"][0];
    assert_eq!(last["role"], "enter-code", "{report:#}");
    assert_eq!(last["outcome"], "failed");
    assert!(
        last["tried"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["transport"] == "mesh.iroh (QUIC)"),
        "{report:#}"
    );
    assert!(
        report["hints"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h.as_str().unwrap().contains("last pairing attempt failed")),
        "{report:#}"
    );

    // The text form says the same.
    entangle(&home)
        .args(["diag", "pair", "--no-mdns", "--bind", "127.0.0.1:0"])
        .env("PATH", "/nonexistent")
        .timeout(Duration::from_secs(60))
        .assert()
        .success()
        .stdout(predicate::str::contains("Last pairing attempts"))
        .stdout(predicate::str::contains("enter-code"))
        .stdout(predicate::str::contains("QUIC endpoint"));
}

/// A `tailscale` that is up at 100.101.102.103 and leaves a mark when it is
/// run.
#[cfg(unix)]
fn fake_tailscale(dir: &Path) -> PathBuf {
    let cli = dir.join("tailscale");
    let mark = dir.join("tailscale-was-run");
    let status = r#"{"Version":"1.80.0","BackendState":"Running","Self":{"Online":true,"DNSName":"studio.ts.net.","TailscaleIPs":["100.101.102.103"]}}"#;
    write_executable(
        &cli,
        format!(
            "#!/bin/sh\ntouch '{}'\ncase \"$1\" in\n  version) echo 1.80.0 ;;\n  *) echo '{status}' ;;\nesac\n",
            mark.display()
        ),
    );
    cli
}

/// Write a config.toml that names that `tailscale`.
#[cfg(unix)]
fn tailnet_config(home: &TempDir, cli: &Path, enabled: bool) {
    let dir = home.path().join(".entangle");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("config.toml"),
        format!(
            "[mesh]\ntransports = [\"tailscale\"]\n[mesh.tailscale]\nenabled = {enabled}\n\
             tailscale-cli = {:?}\n",
            cli.display().to_string()
        ),
    )
    .unwrap();
}

/// The code screen of a device on a tailnet names the address there, which
/// works without a search.
///
/// Two processes cannot find each other over a fake tailnet: its addresses
/// exist on no interface of this machine. The search and the beacon are
/// tested on loopback in `entangle_pairing::tailnet`. Another program may
/// hold the fixed port of the beacon here; then only a warning follows.
#[cfg(unix)]
#[test]
fn the_code_screen_prints_the_tailnet_address() {
    let home = TempDir::new().unwrap();
    let work = TempDir::new().unwrap();
    tailnet_config(&home, &fake_tailscale(work.path()), true);
    let mut child = StdCommand::new(binary())
        .args(["pair", "--yes", "--no-mdns", "--no-qr", "--timeout", "60"])
        .args(["--bind", "0.0.0.0:0"])
        .env("HOME", home.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut text = String::new();
    while !text.contains("Relays:") {
        assert!(stderr.read_line(&mut text).unwrap() > 0, "ended:\n{text}");
    }
    let _ = child.kill();
    let _ = child.wait();
    let line = text
        .lines()
        .find(|l| l.contains("@100.101.102.103:"))
        .unwrap_or_else(|| panic!("no tailnet address:\n{text}"));
    assert!(line.contains("entangle pair --peer "), "{line}");
}

/// Spec §6.1.1: the tailnet is opt-in. Nothing runs `tailscale` before.
#[cfg(unix)]
#[test]
fn the_tailscale_cli_is_not_run_when_the_transport_is_off() {
    let home = TempDir::new().unwrap();
    let work = TempDir::new().unwrap();
    let cli = fake_tailscale(work.path());
    let mark = work.path().join("tailscale-was-run");
    let search = |enabled: bool| {
        tailnet_config(&home, &cli, enabled);
        entangle(&home)
            .args(["pair", "--code", "123-456", "--peer", "studio"])
            .args(["--yes", "--no-mdns", "--discover-secs", "1"])
            .timeout(Duration::from_secs(60))
            .assert()
            .failure()
            .get_output()
            .stderr
            .clone()
    };
    search(false);
    assert!(!mark.exists());
    // The same search with the transport on does run it.
    let text = String::from_utf8_lossy(&search(true)).into_owned();
    assert!(mark.exists(), "{text}");
    assert!(
        text.contains("mesh.tailscale (tailnet)") && text.contains("none answered"),
        "{text}"
    );
}

/// The copy-paste channel's expiry says so with a stable code and the remedy.
#[test]
fn manual_request_past_its_expiry_says_the_code_expired() {
    let home = TempDir::new().unwrap();
    let work = TempDir::new().unwrap();
    let kp = entangle_signing::IdentityKeyPair::generate();
    let key = *kp.public().as_bytes();
    let code: entangle_pairing::PairingCode = "123-456".parse().unwrap();
    let request = entangle_pairing::PairingRequest {
        initiator_peer_id: entangle_types::peer_id::PeerId::from_public_key_bytes(&key),
        initiator_pubkey_hex: hex::encode(key),
        initiator_display_name: "old".into(),
        code_commit: entangle_pairing::make_code_commit(code, &key),
        nonce: [0; 32],
        created_at_secs: 1,
    };
    let blob = format!(
        "ENT-REQ-{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&request).unwrap())
    );
    let req = work.path().join("req.blob");
    std::fs::write(&req, blob).unwrap();
    entangle(&home)
        .args([
            "pair",
            "--responder",
            "--request-file",
            req.to_str().unwrap(),
            "--code",
            "123-456",
            "--peers-file",
            work.path().join("peers.toml").to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("ENTANGLE-E0886: code expired"))
        .stderr(predicate::str::contains("entangle pair --manual"));
}
