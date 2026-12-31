//! CLI integration tests for the `entangle compute` subcommand.

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

fn entangle(tmp: &TempDir) -> Command {
    let mut cmd = Command::cargo_bin("entangle").expect("entangle binary built");
    cmd.env("HOME", tmp.path());
    cmd
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// `entangle compute dispatch --help` must list all expected flags.
#[test]
fn compute_dispatch_help_lists_all_flags() {
    let tmp = TempDir::new().unwrap();
    entangle(&tmp)
        .args(["compute", "dispatch", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("integrity"))
        .stdout(predicate::str::contains("replicas"))
        .stdout(predicate::str::contains("allow"))
        .stdout(predicate::str::contains("timeout-ms"))
        .stdout(predicate::str::contains("cpu-cores"))
        .stdout(predicate::str::contains("memory-bytes"))
        .stdout(predicate::str::contains("gpu"))
        .stdout(predicate::str::contains("semantic-equivalent"))
        .stdout(predicate::str::contains("--metric"))
        .stdout(predicate::str::contains("--metric-dir"))
        .stdout(predicate::str::contains("--threshold"))
        .stdout(predicate::str::contains("--quorum"))
        .stdout(predicate::str::contains("--json"));
}

/// `semantic-equivalent` needs a metric and a threshold; the CLI says so
/// before contacting anything.
#[test]
fn semantic_equivalent_requires_metric_and_threshold() {
    let tmp = TempDir::new().unwrap();
    let plugin = "0123456789abcdef0123456789abcdef/demo@0.1.0";
    let metric = "0123456789abcdef0123456789abcdef/metric-bleu-4@0.1.0";
    entangle(&tmp)
        .args([
            "compute",
            "dispatch",
            plugin,
            "--integrity",
            "semantic-equivalent",
        ])
        .args(["--threshold", "0.2"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--metric"));
    entangle(&tmp)
        .args([
            "compute",
            "dispatch",
            plugin,
            "--integrity",
            "semantic-equivalent",
        ])
        .args(["--metric", metric])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--threshold"));
    entangle(&tmp)
        .args([
            "compute",
            "dispatch",
            plugin,
            "--integrity",
            "semantic-equivalent",
        ])
        .args(["--metric", metric, "--threshold", "0.2", "--replicas", "1"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--replicas 2"));
    entangle(&tmp)
        .args([
            "compute",
            "dispatch",
            plugin,
            "--integrity",
            "semantic-equivalent",
        ])
        .args(["--metric", metric, "--threshold", "nan"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--threshold"));
}

/// A well-formed semantic-equivalent request gets as far as the daemon: the
/// remaining error is the usual "daemon not running", not a flag problem.
#[test]
fn semantic_equivalent_flags_parse_through_to_the_daemon_call() {
    let tmp = TempDir::new().unwrap();
    entangle(&tmp)
        .args([
            "compute",
            "dispatch",
            "0123456789abcdef0123456789abcdef/demo@0.1.0",
            "--integrity",
            "semantic-equivalent",
            "--metric",
            "0123456789abcdef0123456789abcdef/metric-bleu-4@0.1.0",
            "--threshold",
            "0.15",
            "--replicas",
            "3",
            "--quorum",
            "2",
            "--json",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not running"));
}

/// Without a daemon running (and without --allow-local), `compute dispatch`
/// must fail with a clear error message.
#[test]
fn compute_dispatch_with_no_daemon_errors_clearly() {
    let tmp = TempDir::new().unwrap();
    // Point the socket at a path that will never exist.
    entangle(&tmp)
        .args(["compute", "dispatch", "pub/nonexistent@0.1.0"])
        .assert()
        .failure()
        .stderr(
            predicate::str::contains("daemon not running")
                .or(predicate::str::contains("not running")),
        );
}

/// The `compute` subcommand itself should require a subcommand.
#[test]
fn compute_subcommand_required() {
    let tmp = TempDir::new().unwrap();
    entangle(&tmp).arg("compute").assert().failure();
}

/// `entangle compute --help` should mention dispatch.
#[test]
fn compute_help_mentions_dispatch() {
    let tmp = TempDir::new().unwrap();
    entangle(&tmp)
        .args(["compute", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("dispatch"));
}

// ---------------------------------------------------------------------------
// Review fixes: stray integrity flags, and the --allow-local path
// ---------------------------------------------------------------------------

const METRIC: &str = "0123456789abcdef0123456789abcdef/metric-bleu-4@0.1.0";
const PLUGIN: &str = "0123456789abcdef0123456789abcdef/demo@0.1.0";

/// `--metric`, `--metric-dir`, `--threshold` and `--quorum` only mean
/// something under `--integrity semantic-equivalent`. Forgetting that flag
/// used to run the task once, unverified, and exit 0; now it is an error
/// before anything is contacted, for every other mode.
#[test]
fn semantic_flags_without_semantic_equivalent_are_refused() {
    let tmp = TempDir::new().unwrap();
    let cases: [(&[&str], &str); 5] = [
        (&["--metric", METRIC], "--metric"),
        (&["--threshold", "0.15"], "--threshold"),
        (&["--quorum", "2"], "--quorum"),
        (&["--metric-dir", "/nonexistent"], "--metric-dir"),
        (
            &["--integrity", "deterministic", "--metric", METRIC],
            "--metric",
        ),
    ];
    for (flags, named) in cases {
        entangle(&tmp)
            .args(["compute", "dispatch", PLUGIN])
            .args(flags)
            .assert()
            .failure()
            .stderr(predicate::str::contains(named))
            .stderr(predicate::str::contains("semantic-equivalent"));
    }
}

/// `--quorum` is range-checked against the replica pair count locally, not
/// only after the daemon has loaded the metric package.
#[test]
fn semantic_quorum_out_of_range_is_refused_locally() {
    let tmp = TempDir::new().unwrap();
    for quorum in ["0", "4"] {
        entangle(&tmp)
            .args(["compute", "dispatch", PLUGIN])
            .args(["--integrity", "semantic-equivalent", "--metric", METRIC])
            .args(["--threshold", "0.2", "--replicas", "3", "--quorum", quorum])
            .assert()
            .failure()
            .stderr(predicate::str::contains("--quorum"));
    }
}

/// Write a signed tier-1 package for `hello-pong.wasm` under `dir` and trust
/// its publisher in `home`'s keyring. Returns the plugin id.
fn install_hello(home: &TempDir, dir: &std::path::Path) -> String {
    use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, TrustEntry};
    let kp = IdentityKeyPair::generate();
    let wasm = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../entangle-host/tests/fixtures/hello-pong.wasm"
    ))
    .expect("hello-pong fixture");
    let id = format!("{}/hello@0.1.0", kp.fingerprint_hex());
    let manifest =
        format!("[plugin]\nid = \"{id}\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n");
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("entangle.toml"), &manifest).unwrap();
    std::fs::write(dir.join("plugin.wasm"), &wasm).unwrap();
    let bundle = sign_artifact(&wasm, manifest.as_bytes(), &kp);
    std::fs::write(
        dir.join("plugin.wasm.sig"),
        toml::to_string(&bundle).unwrap(),
    )
    .unwrap();
    let mut keyring = Keyring::new();
    keyring.add(TrustEntry {
        fingerprint: kp.fingerprint(),
        public_key: *kp.public().as_bytes(),
        publisher_name: "self".into(),
        added_at: 0,
        note: String::new(),
    });
    keyring
        .save(&home.path().join(".entangle/keyring.toml"))
        .unwrap();
    id
}

/// `--allow-local` with no daemon loads the task plugin from its package
/// directory (`--plugin-dir`, default `~/.entangle/plugins/<name>`) and runs
/// it; before, the fresh kernel never had the plugin and every local dispatch
/// failed "not loaded".
#[test]
fn allow_local_dispatch_loads_and_runs_the_task_plugin() {
    let tmp = TempDir::new().unwrap();
    let pkg = tmp.path().join("pkg");
    let id = install_hello(&tmp, &pkg);
    entangle(&tmp)
        .args(["--allow-local", "compute", "dispatch", &id])
        .args(["--input", "world", "--plugin-dir"])
        .arg(&pkg)
        .assert()
        .success()
        .stdout(predicate::str::contains("Hello, world!"));

    // Default location, and a package that is not the requested plugin.
    let default_dir = tmp.path().join(".entangle/plugins/hello");
    std::fs::create_dir_all(default_dir.parent().unwrap()).unwrap();
    std::fs::rename(&pkg, &default_dir).unwrap();
    entangle(&tmp)
        .args(["--allow-local", "compute", "dispatch", &id])
        .args(["--input", "world"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Hello, world!"));
    entangle(&tmp)
        .args(["--allow-local", "compute", "dispatch", PLUGIN])
        .args(["--input", "world", "--plugin-dir"])
        .arg(&default_dir)
        .assert()
        .failure()
        .stderr(predicate::str::contains("holds"));
}

/// Without the daemon the command itself applies the pinned component and the
/// trusted list of the config.
#[test]
fn allow_local_dispatch_checks_the_component_and_the_trusted_list() {
    let tmp = TempDir::new().unwrap();
    let pkg = tmp.path().join("pkg");
    let id = install_hello(&tmp, &pkg);
    let run = |flags: &[&str]| {
        let mut cmd = entangle(&tmp);
        cmd.args(["--allow-local", "compute", "dispatch", &id, "--json"])
            .args(["--input", "world", "--plugin-dir"])
            .arg(&pkg)
            .args(flags);
        cmd.assert()
    };
    let out = run(&[]).success().get_output().stdout.clone();
    let result: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let digest = result["executed_component"].as_str().expect("a digest");
    assert_eq!(result["flaky"], false);
    run(&["--component", digest]).success();
    run(&["--component", &"00".repeat(32)])
        .failure()
        .stderr(predicate::str::contains("ENTANGLE-E0214"));

    let trusted = ["--integrity", "trusted-executor"];
    run(&trusted)
        .failure()
        .stderr(predicate::str::contains("ENTANGLE-E0219"));
    let identity = entangle_signing::IdentityKeyPair::generate();
    let own = entangle_types::peer_id::PeerId::from_public_key_bytes(identity.public().as_bytes());
    let dir = tmp.path().join(".entangle");
    std::fs::write(dir.join("identity.key"), identity.to_pem()).unwrap();
    std::fs::write(
        dir.join("config.toml"),
        format!("[compute.peers]\ntrusted = [\"{}\"]\n", own.to_hex()),
    )
    .unwrap();
    let out = run(&trusted).success().get_output().stdout.clone();
    let result: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(result["chosen_peer"], own.to_hex());
}

/// Without the daemon a task that asks for resources runs if this machine has
/// them, and is refused otherwise.
#[test]
fn allow_local_dispatch_compares_the_resources_with_this_machine() {
    let tmp = TempDir::new().unwrap();
    let pkg = tmp.path().join("pkg");
    let id = install_hello(&tmp, &pkg);
    let run = |flags: &[&str]| {
        let mut cmd = entangle(&tmp);
        cmd.args(["--allow-local", "compute", "dispatch", &id])
            .args(["--input", "world", "--plugin-dir"])
            .arg(&pkg)
            .args(flags);
        cmd.assert()
    };
    run(&["--cpu-cores", "0.5"])
        .success()
        .stdout(predicate::str::contains("Hello, world!"));
    run(&["--cpu-cores", "1000000"])
        .failure()
        .stderr(predicate::str::contains("CPU cores, 1000000 asked"));

    let licence = ["--resource", "licence=1"];
    run(&licence)
        .failure()
        .stderr(predicate::str::contains("0 licence, 1 asked"));
    std::fs::write(
        tmp.path().join(".entangle/config.toml"),
        "[compute.resources]\nlicence = 1\n",
    )
    .unwrap();
    run(&licence).success();
    // The replicas of a replicated task run here as well.
    run(&[
        "--resource",
        "licence=1",
        "--integrity",
        "deterministic",
        "--replicas",
        "2",
    ])
    .success();
}

/// `--raw` and `--output-file` deliver the output bytes alone; the report
/// moves to stderr.
#[test]
fn dispatch_raw_and_output_file_deliver_the_exact_bytes() {
    let tmp = TempDir::new().unwrap();
    let pkg = tmp.path().join("pkg");
    let id = install_hello(&tmp, &pkg);
    let dispatch = || {
        let mut cmd = entangle(&tmp);
        cmd.args(["--allow-local", "compute", "dispatch", &id])
            .args(["--input", "world", "--plugin-dir"])
            .arg(&pkg);
        cmd
    };
    dispatch()
        .arg("--raw")
        .assert()
        .success()
        .stdout("Hello, world!")
        .stderr(predicate::str::contains("Chosen: "))
        .stderr(predicate::str::contains("Output:").not());

    let out = tmp.path().join("out.bin");
    dispatch()
        .arg("--output-file")
        .arg(&out)
        .assert()
        .success()
        .stdout("")
        .stderr(predicate::str::contains("Chosen: "));
    assert_eq!(std::fs::read(&out).unwrap(), b"Hello, world!");

    for flags in [&["--raw", "--json"][..], &["--raw", "--output-file", "x"]] {
        dispatch()
            .args(flags)
            .assert()
            .failure()
            .stderr(predicate::str::contains("cannot be used with"));
    }
}

/// An output file that cannot be written is refused before the task runs, and
/// a task that fails leaves an existing file as it was.
#[test]
fn an_unwritable_output_file_is_refused_before_the_task_runs() {
    let tmp = TempDir::new().unwrap();
    let pkg = tmp.path().join("pkg");
    let id = install_hello(&tmp, &pkg);
    let dispatch = |input: &str, out: &std::path::Path| {
        let mut cmd = entangle(&tmp);
        cmd.args(["--allow-local", "compute", "dispatch", &id])
            .args(["--input", input, "--plugin-dir"])
            .arg(&pkg)
            .arg("--output-file")
            .arg(out);
        cmd
    };
    let missing = tmp.path().join("absent/out.bin");
    for target in [missing.as_path(), tmp.path()] {
        dispatch("world", target)
            .assert()
            .failure()
            .stderr(predicate::str::contains("nothing was run"))
            .stderr(predicate::str::contains("Chosen:").not());
        entangle(&tmp)
            .args(["plugins", "invoke", &id, "--output-file"])
            .arg(target)
            .assert()
            .failure()
            .stderr(predicate::str::contains("nothing was run"));
    }

    // A writable target is not touched by the check.
    let out = tmp.path().join("out.bin");
    dispatch("world", &out)
        .args(["--max-output-bytes", "1"])
        .assert()
        .failure();
    assert!(!out.exists(), "a failed task created the output file");
    std::fs::write(&out, "old").unwrap();
    dispatch("world", &out)
        .args(["--max-output-bytes", "1"])
        .assert()
        .failure();
    assert_eq!(std::fs::read(&out).unwrap(), b"old");
    dispatch("world", &out).assert().success();
    assert_eq!(std::fs::read(&out).unwrap(), b"Hello, world!");
}

/// Without a package to load the local path says so instead of "not loaded".
#[test]
fn allow_local_dispatch_without_a_plugin_package_explains_itself() {
    let tmp = TempDir::new().unwrap();
    entangle(&tmp)
        .args(["--allow-local", "compute", "dispatch", PLUGIN])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--plugin-dir"));
}

// ---------------------------------------------------------------------------
// compute stream
// ---------------------------------------------------------------------------

/// Write a signed package of the `stream-lines` fixture under `dir`, trust
/// its publisher in `home`'s keyring, and return the plugin id.
fn install_stream_lines(home: &TempDir, dir: &std::path::Path) -> String {
    use entangle_signing::{sign_artifact, IdentityKeyPair, Keyring, TrustEntry};
    let kp = IdentityKeyPair::generate();
    let wasm = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../entangle-scheduler/tests/fixtures/stream-lines.wasm"
    ))
    .expect("stream-lines fixture");
    let id = format!("{}/stream-lines@0.1.0", kp.fingerprint_hex());
    let manifest =
        format!("[plugin]\nid = \"{id}\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n");
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("entangle.toml"), &manifest).unwrap();
    std::fs::write(dir.join("plugin.wasm"), &wasm).unwrap();
    let bundle = sign_artifact(&wasm, manifest.as_bytes(), &kp);
    std::fs::write(
        dir.join("plugin.wasm.sig"),
        toml::to_string(&bundle).unwrap(),
    )
    .unwrap();
    let mut keyring = Keyring::new();
    keyring.add(TrustEntry {
        fingerprint: kp.fingerprint(),
        public_key: *kp.public().as_bytes(),
        publisher_name: "self".into(),
        added_at: 0,
        note: String::new(),
    });
    keyring
        .save(&home.path().join(".entangle/keyring.toml"))
        .unwrap();
    id
}

/// `compute stream --allow-local` runs the real stream plugin through the
/// full stream protocol in-process and prints each chunk as it arrives —
/// raw by default, one JSON object per chunk with `--json`.
#[test]
fn compute_stream_prints_chunks_as_they_arrive() {
    let tmp = TempDir::new().unwrap();
    let pkg = tmp.path().join("pkg");
    let id = install_stream_lines(&tmp, &pkg);
    let wasm = std::fs::read(pkg.join("plugin.wasm")).unwrap();
    let component = blake3::hash(&wasm).to_hex().to_string();
    entangle(&tmp)
        .args(["--allow-local", "compute", "stream", &id])
        .args([
            "--input",
            "alpha\nbeta\ngamma",
            "--credit-window",
            "1",
            "--plugin-dir",
        ])
        .arg(&pkg)
        .assert()
        .success()
        .stdout("alpha\nbeta\ngamma")
        .stderr(predicate::str::contains(format!("Component: {component}")));

    let out = entangle(&tmp)
        .args(["--allow-local", "compute", "stream", &id, "--json"])
        .args([
            "--input",
            "one\ntwo\n",
            "--partial",
            "discard",
            "--plugin-dir",
        ])
        .arg(&pkg)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let lines: Vec<serde_json::Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).expect("one JSON object per line"))
        .collect();
    assert_eq!(lines.len(), 3, "two chunks and a status: {lines:?}");
    assert_eq!(lines[0]["seq"], 0);
    assert_eq!(lines[0]["text"], "one\n");
    assert_eq!(lines[0]["signature"], "verified");
    assert_eq!(lines[1]["seq"], 1);
    assert_eq!(lines[2]["status"], "complete");
    assert_eq!(lines[2]["chunks"], 2);
    assert_eq!(lines[2]["executed_component"], component);

    // An interrupted stream was run by something too.
    let out = entangle(&tmp)
        .args(["--allow-local", "compute", "stream", &id, "--json"])
        .args(["--input", "one\ntwo\n", "--max-total-bytes", "5"])
        .arg("--plugin-dir")
        .arg(&pkg)
        .assert()
        .failure()
        .get_output()
        .stdout
        .clone();
    let out = String::from_utf8(out).unwrap();
    let last: serde_json::Value = serde_json::from_str(out.lines().last().unwrap()).unwrap();
    assert_eq!(last["status"], "interrupted", "{last}");
    assert_eq!(last["executed_component"], component);
}

/// The executor in this process checks the component and the resources like
/// another node.
#[test]
fn compute_stream_sends_the_component_and_the_resources() {
    let tmp = TempDir::new().unwrap();
    let pkg = tmp.path().join("pkg");
    let id = install_stream_lines(&tmp, &pkg);
    let run = |flags: &[&str]| {
        let mut cmd = entangle(&tmp);
        cmd.args(["--allow-local", "compute", "stream", &id])
            .args(["--input", "alpha", "--plugin-dir"])
            .arg(&pkg)
            .args(flags);
        cmd.assert()
    };
    run(&["--component", &"00".repeat(32)])
        .failure()
        .stderr(predicate::str::contains("component"));
    run(&["--resource", "scanner=1"])
        .failure()
        .stderr(predicate::str::contains("scanner"));
    std::fs::write(
        tmp.path().join(".entangle/config.toml"),
        "[compute.resources]\nscanner = 1\n",
    )
    .unwrap();
    run(&["--resource", "scanner=1", "--memory-bytes", "1"])
        .success()
        .stdout("alpha");
}

/// `entangle compute stream ... | head -1`: a quiet end with status 141.
#[test]
fn compute_stream_ends_quietly_when_its_output_is_closed() {
    let tmp = TempDir::new().unwrap();
    let pkg = tmp.path().join("pkg");
    let id = install_stream_lines(&tmp, &pkg);
    for more in [&[][..], &["--json"], &["--partial", "discard"]] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_entangle"))
            .env("HOME", tmp.path())
            .args(["--allow-local", "compute", "stream", &id])
            .args(["--input", "one\ntwo\nthree", "--plugin-dir"])
            .arg(&pkg)
            .args(more)
            .stdout(writer)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(141), "{more:?}: {stderr}");
        assert!(!stderr.contains("panicked"), "{more:?}: {stderr}");
        assert!(!stderr.contains("Error:"), "{more:?}: {stderr}");
    }
}

/// A stream with a Deterministic policy is refused at submit time with the
/// scheduler's E0350 hint, before anything is dialled (ATC-INT-4, CLI end).
#[test]
fn compute_stream_refuses_deterministic_with_the_trusted_executor_hint() {
    let tmp = TempDir::new().unwrap();
    entangle(&tmp)
        .args(["compute", "stream", PLUGIN, "--integrity", "deterministic"])
        .args(["--peer", &format!("{}@127.0.0.1:9", "ab".repeat(32))])
        .assert()
        .failure()
        .stderr(predicate::str::contains("ENTANGLE-E0350"))
        .stderr(predicate::str::contains("TrustedExecutor"));
    entangle(&tmp)
        .args([
            "compute",
            "stream",
            PLUGIN,
            "--integrity",
            "semantic-equivalent",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("TrustedExecutor"));
}

/// `--partial keep-signed` keeps nothing attributable in text mode (raw bytes
/// carry no signatures), so it is refused there; with `--json` it is accepted.
#[test]
fn compute_stream_keep_signed_needs_json() {
    let tmp = TempDir::new().unwrap();
    entangle(&tmp)
        .args(["compute", "stream", PLUGIN, "--partial", "keep-signed"])
        .args(["--peer", &format!("{}@127.0.0.1:9", "ab".repeat(32))])
        .assert()
        .failure()
        .stderr(predicate::str::contains("keep-signed"))
        .stderr(predicate::str::contains("--json"));
}

/// While the daemon of this node runs, the command leaves the relay to it,
/// and the error of a stream that cannot be opened says so.
#[tokio::test(flavor = "multi_thread")]
async fn compute_stream_names_the_relay_that_it_left_to_a_running_daemon() {
    use entangle_mesh_iroh::{MeshIroh, MeshIrohConfig};
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join(".entangle");
    std::fs::create_dir_all(&dir).unwrap();
    let identity = entangle_signing::IdentityKeyPair::generate();
    std::fs::write(dir.join("identity.key"), identity.to_pem()).unwrap();
    std::fs::write(
        dir.join("config.toml"),
        "[mesh]\ntransports = [\"iroh\"]\n[scheduler]\nrelay_urls = [\"http://127.0.0.1:9\"]\n",
    )
    .unwrap();
    // It answers, and speaks another protocol than streams: refused at once.
    let peer_key = entangle_signing::IdentityKeyPair::generate();
    let peer = MeshIroh::start(MeshIrohConfig::loopback(), &peer_key)
        .await
        .unwrap();
    let peer = std::sync::Arc::new(peer);
    tokio::spawn(entangle_mesh_iroh::serve(
        std::sync::Arc::clone(&peer),
        |_peer, bytes| async move { bytes },
    ));
    entangle_peers::PeerStore::open(dir.join("peers.toml"))
        .unwrap()
        .add(entangle_peers::TrustedPeer::new(
            entangle_types::peer_id::PeerId::from_public_key_bytes(peer_key.public().as_bytes()),
            hex::encode(peer_key.public().as_bytes()),
            "studio".into(),
        ))
        .unwrap();
    let address = format!("{}?relay=http://127.0.0.1:9/", peer.node_addrs()[0]);
    let error = || {
        let out = entangle(&tmp)
            .args(["compute", "stream", PLUGIN, "--peer", &address])
            .timeout(std::time::Duration::from_secs(60))
            .assert()
            .failure()
            .get_output()
            .stderr
            .clone();
        String::from_utf8_lossy(&out).into_owned()
    };
    let alone = error();
    assert!(!alone.contains("daemon of this device"), "{alone}");
    let _daemon = entangle_bin::ownership::DaemonLock::for_socket(&dir.join("sock"))
        .await
        .unwrap();
    let beside = error();
    assert!(
        beside.contains("the relay http://127.0.0.1:9/ was not used")
            && beside.contains("the daemon of this device runs"),
        "{beside}"
    );
}

/// Without --peer the command needs --allow-local; an unpaired peer is
/// refused before it is dialled.
#[test]
fn compute_stream_needs_a_paired_peer_or_allow_local() {
    let tmp = TempDir::new().unwrap();
    entangle(&tmp)
        .args(["compute", "stream", PLUGIN])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--peer"))
        .stderr(predicate::str::contains("--allow-local"));

    let identity = entangle_signing::IdentityKeyPair::generate();
    std::fs::create_dir_all(tmp.path().join(".entangle")).unwrap();
    std::fs::write(tmp.path().join(".entangle/identity.key"), identity.to_pem()).unwrap();
    entangle(&tmp)
        .args(["compute", "stream", PLUGIN])
        .args(["--peer", &format!("{}@127.0.0.1:9", "ab".repeat(32))])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not trusted"));
    // A bare peer id is refused the same way when it is not paired...
    entangle(&tmp)
        .args(["compute", "stream", PLUGIN, "--peer", &"cd".repeat(16)])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not trusted"));
    // ...and, once paired, needs a transport that knows it: with no long
    // address, no [scheduler] peers entry and neither `local` nor
    // mesh.tailscale enabled, nothing can carry the stream.
    let paired = entangle_signing::IdentityKeyPair::generate();
    let paired_id =
        entangle_types::peer_id::PeerId::from_public_key_bytes(paired.public().as_bytes());
    entangle_peers::PeerStore::open(tmp.path().join(".entangle/peers.toml"))
        .unwrap()
        .add(entangle_peers::TrustedPeer::new(
            paired_id,
            hex::encode(paired.public().as_bytes()),
            "desk".into(),
        ))
        .unwrap();
    entangle(&tmp)
        .args(["compute", "stream", PLUGIN, "--peer", &paired_id.to_hex()])
        .assert()
        .failure()
        .stderr(predicate::str::contains("ENTANGLE-E0430"))
        .stderr(predicate::str::contains("[scheduler] peers"));

    // An observer may be queried, but is given no work.
    let store = entangle_peers::PeerStore::open(tmp.path().join(".entangle/peers.toml")).unwrap();
    let mut observer = store.get(&paired_id).unwrap();
    observer.trust = entangle_peers::TrustLevel::Observer;
    store.add(observer).unwrap();
    entangle(&tmp)
        .args(["compute", "stream", PLUGIN, "--peer", &paired_id.to_hex()])
        .assert()
        .failure()
        .stderr(predicate::str::contains("ENTANGLE-E0108"))
        .stderr(predicate::str::contains("observer"));
}

/// When nothing can carry the stream to a paired peer, the command fails
/// with the routing codes the docs promise (`ENTANGLE-E0430` inside
/// `ENTANGLE-E0363`) and says, per transport, why it could not be used —
/// from what is configured: with `"local"` enabled it is never told to
/// enable `"local"`, and a peer the LAN browse did not see says so.
#[test]
fn compute_stream_without_a_route_names_the_code_and_what_is_configured() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join(".entangle");
    std::fs::create_dir_all(&dir).unwrap();
    let identity = entangle_signing::IdentityKeyPair::generate();
    std::fs::write(dir.join("identity.key"), identity.to_pem()).unwrap();
    let paired = entangle_signing::IdentityKeyPair::generate();
    let paired_id =
        entangle_types::peer_id::PeerId::from_public_key_bytes(paired.public().as_bytes());
    entangle_peers::PeerStore::open(dir.join("peers.toml"))
        .unwrap()
        .add(entangle_peers::TrustedPeer::new(
            paired_id,
            hex::encode(paired.public().as_bytes()),
            "desk".into(),
        ))
        .unwrap();

    // Nothing configured: every transport's reason names its setting.
    entangle(&tmp)
        .args(["compute", "stream", PLUGIN, "--peer", &paired_id.to_hex()])
        .assert()
        .failure()
        .stderr(predicate::str::contains("ENTANGLE-E0363"))
        .stderr(predicate::str::contains("ENTANGLE-E0430"))
        .stderr(predicate::str::contains(
            "\"local\" is not in [mesh] transports",
        ))
        .stderr(predicate::str::contains("[mesh.tailscale]"))
        .stderr(predicate::str::contains("[scheduler] peers"));

    // `local` enabled, the peer off the LAN: no advice to enable it.
    std::fs::write(
        dir.join("config.toml"),
        "[mesh]\ntransports = [\"local\"]\n",
    )
    .unwrap();
    entangle(&tmp)
        .args(["compute", "stream", PLUGIN, "--peer", &paired_id.to_hex()])
        .assert()
        .failure()
        .stderr(predicate::str::contains("ENTANGLE-E0430"))
        .stderr(predicate::str::contains("local: "))
        .stderr(predicate::str::contains("not in [mesh] transports").not())
        .stderr(predicate::str::contains("enable \"local\"").not())
        .stderr(predicate::str::contains("[scheduler] peers"));
}

/// A relay serves one connection per node: while a daemon runs with this
/// identity the command leaves the relay to it and says so.
#[test]
fn compute_stream_leaves_the_relay_to_a_running_daemon() {
    let relay = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    relay.set_nonblocking(true).unwrap();
    let url = format!("http://{}", relay.local_addr().unwrap());
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join(".entangle");
    std::fs::create_dir_all(&dir).unwrap();
    let identity = entangle_signing::IdentityKeyPair::generate();
    std::fs::write(dir.join("identity.key"), identity.to_pem()).unwrap();
    std::fs::write(
        dir.join("config.toml"),
        format!("[mesh]\ntransports = [\"iroh\"]\n[scheduler]\nrelay_urls = [\"{url}\"]\n"),
    )
    .unwrap();
    let paired = entangle_signing::IdentityKeyPair::generate();
    let key = hex::encode(paired.public().as_bytes());
    let paired_id =
        entangle_types::peer_id::PeerId::from_public_key_bytes(paired.public().as_bytes());
    entangle_peers::PeerStore::open(dir.join("peers.toml"))
        .unwrap()
        .add(entangle_peers::TrustedPeer::new(
            paired_id,
            key.clone(),
            "desk".into(),
        ))
        .unwrap();
    let peer = format!("{key}@{}?relay={url}", silent.local_addr().unwrap());
    let stream = || {
        let out = entangle(&tmp)
            .args(["compute", "stream", PLUGIN, "--peer", &peer])
            .assert()
            .failure();
        String::from_utf8_lossy(&out.get_output().stderr).into_owned()
    };

    let daemon = entangle_fsutil::FileLock::acquire(&dir.join("sock")).unwrap();
    let err = stream();
    assert!(err.contains("only direct addresses were tried"), "{err}");
    assert!(relay.accept().is_err(), "connected to the relay");

    drop(daemon);
    // Nor when it is not known whether a daemon runs.
    let lock = dir.join("sock.lock");
    std::fs::remove_file(&lock).unwrap();
    std::fs::create_dir(&lock).unwrap();
    let err = stream();
    assert!(err.contains("ENTANGLE-E0869"), "{err}");
    assert!(relay.accept().is_err(), "connected to the relay");
    std::fs::remove_dir(&lock).unwrap();

    let err = stream();
    assert!(!err.contains("only direct addresses"), "{err}");
    assert!(relay.accept().is_ok(), "the relay was not used: {err}");
}

/// `compute stream --help` documents the flags.
#[test]
fn compute_stream_help_lists_its_flags() {
    let tmp = TempDir::new().unwrap();
    entangle(&tmp)
        .args(["compute", "stream", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--peer"))
        .stdout(predicate::str::contains("--integrity"))
        .stdout(predicate::str::contains("--allow"))
        .stdout(predicate::str::contains("--json"))
        .stdout(predicate::str::contains("--partial"));
}

/// Impossible resource requirements are refused before anything is contacted.
#[test]
fn dispatch_refuses_impossible_resource_requirements() {
    let tmp = TempDir::new().unwrap();
    let plugin = "0123456789abcdef0123456789abcdef/demo@0.1.0";
    for flag in [
        "--cpu-cores=-1",
        "--cpu-cores=NaN",
        "--cpu-cores=inf",
        // 2^44 MiB is 2^64 bytes.
        "--gpu-vram-min-mib=17592186044416",
    ] {
        entangle(&tmp)
            .args(["compute", "dispatch", plugin, flag])
            .assert()
            .failure()
            .stderr(predicate::str::contains("ENTANGLE-E0605"));
    }
}

/// Only a yes-like `ENTANGLE_ALLOW_LOCAL` turns the local fallback on.
#[test]
fn allow_local_variable_must_say_yes() {
    let tmp = TempDir::new().unwrap();
    let plugin = "0123456789abcdef0123456789abcdef/demo@0.1.0";
    let run = |value: &str| {
        let out = entangle(&tmp)
            .env("ENTANGLE_ALLOW_LOCAL", value)
            .args(["compute", "dispatch", plugin])
            .assert()
            .failure();
        String::from_utf8_lossy(&out.get_output().stderr).into_owned()
    };
    for off in ["", "0", "false", "no", "off", "2"] {
        let err = run(off);
        assert!(err.contains("daemon not running"), "{off:?}: {err}");
    }
    // The local path is taken, and then finds no package for the plugin.
    for on in ["1", "true", "YES", "on"] {
        let err = run(on);
        assert!(err.contains("--plugin-dir"), "{on:?}: {err}");
    }
}

/// The text of a refusal can come from another node or a plugin. It is shown
/// without control sequences, which the terminal would run, and for a task on
/// one line. (Other errors, of a manifest for example, have several lines.)
#[test]
fn text_from_another_node_cannot_control_the_terminal() {
    use std::io::{BufRead, BufReader, Write};
    let id = "0123456789abcdef0123456789abcdef/demo@0.1.0";
    for (args, method, line_break) in [
        (vec!["compute", "dispatch", id], "compute/dispatch", r"\n"),
        (vec!["plugins", "invoke", id], "plugins/invoke", r"\n"),
        (vec!["plugins", "list"], "plugins/list", "\n"),
    ] {
        let tmp = TempDir::new().unwrap();
        let dot = tmp.path().join(".entangle");
        std::fs::create_dir_all(&dot).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(dot.join("sock")).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let stream = stream.unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                let mut reply = serde_json::json!({"jsonrpc": "2.0", "id": request["id"]});
                if request["method"] == method {
                    reply["error"] = serde_json::json!({
                        "code": -32000,
                        "message": "ENTANGLE-E0403: peer x: \r\u{1b}[2K\u{1b}]0;t\u{7}\nok: finished",
                    });
                } else {
                    reply["result"] = serde_json::json!({ "plugins": [id] });
                }
                writeln!(&stream, "{reply}").unwrap();
            }
        });
        let out = entangle(&tmp).args(args).assert().failure();
        let stderr = String::from_utf8(out.get_output().stderr.clone()).unwrap();
        assert!(
            !stderr.chars().any(|c| c.is_control() && c != '\n'),
            "{stderr:?}"
        );
        assert!(
            stderr.contains(&format!(
                r"peer x: \r\u{{1b}}[2K\u{{1b}}]0;t\u{{7}}{line_break}ok: finished"
            )),
            "{stderr:?}"
        );
    }
}
