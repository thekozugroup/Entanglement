//! `entangle config set|get|unset` end to end (spec §6.1.1, §6.4, §9.2).
//!
//! Each test runs the real binary with `HOME` pointed at a fresh tempdir.

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

fn entangle(home: &TempDir) -> Command {
    let mut cmd = Command::cargo_bin("entangle").expect("entangle binary built");
    cmd.env("HOME", home.path())
        .env_remove("XDG_RUNTIME_DIR")
        .env("NO_COLOR", "1");
    cmd
}

fn cfg_path(home: &TempDir) -> std::path::PathBuf {
    home.path().join(".entangle/config.toml")
}

fn write_cfg(home: &TempDir, text: &str) {
    let p = cfg_path(home);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

const HAND_EDITED: &str = "# my notes: keep me\n\
[mesh]\n\
transports = [\"local\"]   # LAN only for now\n\
\n\
[security]\n\
max_tier_allowed = 4 # ceiling\n";

/// The shipped liveness hint (`entangle config set mesh.tailscale.enabled
/// false`) names a working command, and its inverse enables the transport
/// as the daemon needs it: both `[mesh.tailscale] enabled` and the
/// `transports` entry. Comments, order and the file mode survive.
#[test]
fn tailscale_switch_edits_both_places_and_preserves_the_file() {
    let home = TempDir::new().unwrap();
    write_cfg(&home, HAND_EDITED);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(cfg_path(&home), std::fs::Permissions::from_mode(0o640)).unwrap();
    }

    entangle(&home)
        .args(["config", "set", "mesh.tailscale.enabled", "true"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "set mesh.tailscale.enabled = true",
        ))
        .stdout(predicate::str::contains(
            "takes effect when the daemon (re)starts",
        ));
    let text = std::fs::read_to_string(cfg_path(&home)).unwrap();
    assert!(
        text.starts_with(
            "# my notes: keep me\n[mesh]\ntransports = [\"local\", \"tailscale\"]   # LAN only for now\n"
        ),
        "{text}"
    );
    assert!(text.contains("max_tier_allowed = 4 # ceiling"), "{text}");
    assert!(
        text.contains("[mesh.tailscale]\nenabled = true\n"),
        "{text}"
    );
    let cfg: entangle_bin::config::Config = toml::from_str(&text).unwrap();
    assert!(entangle_bin::tailscale::enabled(&cfg.mesh));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(cfg_path(&home))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o640, "the file mode is kept");
    }

    entangle(&home)
        .args(["config", "get", "mesh.tailscale.enabled"])
        .assert()
        .success()
        .stdout("true\n");

    entangle(&home)
        .args(["config", "set", "mesh.tailscale.enabled", "false"])
        .assert()
        .success();
    let cfg: entangle_bin::config::Config =
        toml::from_str(&std::fs::read_to_string(cfg_path(&home)).unwrap()).unwrap();
    assert_eq!(cfg.mesh.transports, ["local"]);
    assert!(!cfg.mesh.tailscale.enabled);
}

/// A value of the wrong type, or a file the daemon would refuse, is
/// reported and nothing is written.
#[test]
fn refused_edits_leave_the_file_byte_for_byte_unchanged() {
    let home = TempDir::new().unwrap();
    write_cfg(&home, HAND_EDITED);
    for (args, code) in [
        (vec!["mesh.tailscale.port", "99999"], "ENTANGLE-E0881"),
        (vec!["security.max_tier_allowed", "9"], "ENTANGLE-E0881"),
        (vec!["mesh.tailscale.prot", "1"], "ENTANGLE-E0880"),
        (vec!["mesh.overrides.bob", "iroh"], "ENTANGLE-E0882"),
        (vec!["compute.peers.trusted", "bob"], "ENTANGLE-E0223"),
        (vec!["compute.refuse_metrics", "bleu"], "ENTANGLE-E0223"),
        (vec!["scheduler.bind", "0.0.0.0"], "ENTANGLE-E0881"),
        (vec!["scheduler.peers", "abc"], "\"abc\""),
        // multi-node with no paired peer: the daemon would not start.
        (vec!["mesh.multi_node", "true"], "ENTANGLE-E0050"),
    ] {
        let mut all = vec!["config", "set"];
        all.extend(args.iter().copied());
        entangle(&home)
            .args(&all)
            .assert()
            .failure()
            .stderr(predicate::str::contains(code));
        assert_eq!(
            std::fs::read_to_string(cfg_path(&home)).unwrap(),
            HAND_EDITED,
            "{args:?} changed the file"
        );
    }
}

#[test]
fn metrics_listen_is_validated_when_enabled() {
    let home = TempDir::new().unwrap();
    write_cfg(&home, "[metrics]\nlisten = \"0.0.0.0:9464\"\n");
    entangle(&home)
        .args(["config", "set", "metrics.enabled", "true"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("ENTANGLE-E0882"))
        .stderr(predicate::str::contains("E0656"));
    assert_eq!(
        std::fs::read_to_string(cfg_path(&home)).unwrap(),
        "[metrics]\nlisten = \"0.0.0.0:9464\"\n"
    );
}

/// The section is checked when it is switched on, so the models come first
/// and an address on another machine is refused.
#[test]
fn inference_is_validated_when_enabled() {
    let home = TempDir::new().unwrap();
    write_cfg(&home, "");
    let set = |key: &str, value: &str| {
        entangle(&home)
            .args(["config", "set", &format!("runtime.inference.{key}"), value])
            .assert()
    };
    set("enabled", "true")
        .failure()
        .stderr(predicate::str::contains("ENTANGLE-E0882"))
        .stderr(predicate::str::contains("E0582"));
    set("models", "llama,qwen").success();
    set("enabled", "true").success();
    set("endpoint", "http://192.0.2.1:8080")
        .failure()
        .stderr(predicate::str::contains("E0581"));
    set("endpoint", "http://127.0.0.1:11434/v1").success();
    let text = std::fs::read_to_string(cfg_path(&home)).unwrap();
    let cfg: toml::Table = text.parse().unwrap();
    let inference = cfg["runtime"]["inference"].as_table().unwrap();
    assert_eq!(inference["enabled"].as_bool(), Some(true));
    assert_eq!(inference["models"].as_array().unwrap().len(), 2);
    assert_eq!(
        inference["endpoint"].as_str(),
        Some("http://127.0.0.1:11434/v1")
    );
}

#[test]
fn label_get_unset_and_the_listing() {
    let home = TempDir::new().unwrap();
    entangle(&home)
        .args(["config", "set", "node.label", "alice-laptop"])
        .assert()
        .success();
    entangle(&home)
        .args(["config", "get", "node.label"])
        .assert()
        .success()
        .stdout("alice-laptop\n");
    entangle(&home)
        .args(["config", "get", "mesh.tailscale.port", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"value\":41643"))
        .stdout(predicate::str::contains("\"explicit\":false"));
    entangle(&home)
        .args(["config", "get"])
        .assert()
        .success()
        .stdout(predicate::str::contains("* node.label"))
        .stdout(predicate::str::contains("security.max_tier_allowed"))
        .stdout(predicate::str::contains("[reload]"));
    entangle(&home)
        .args(["config", "unset", "node.label"])
        .assert()
        .success();
    entangle(&home)
        .args(["config", "get", "node.label"])
        .assert()
        .success()
        .stdout("(unset)\n");
    entangle(&home)
        .args(["config", "set", "security.max_tier_allowed", "3"])
        .assert()
        .success()
        .stdout(predicate::str::contains("entangle config reload"));
}

/// Every `entangle config set ...` hint shipped in the code names a key the
/// command accepts with the value shown.
#[test]
fn shipped_config_set_hints_name_working_commands() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut hints = Vec::new();
    let mut stack = vec![root.join("crates"), root.join("docs")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                if !p.ends_with("target") {
                    stack.push(p);
                }
                continue;
            }
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !matches!(ext, "rs" | "md") || p.ends_with("config_set.rs") {
                continue;
            }
            // A Rust string continued over a line (`\` + newline) is one
            // command for this purpose.
            let text = std::fs::read_to_string(&p)
                .unwrap_or_default()
                .replace("\\\n", " ");
            for (i, _) in text.match_indices("entangle config set ") {
                let rest = &text[i + "entangle config set ".len()..];
                // A command in backticks ends with them.
                let rest = rest.split('`').next().unwrap_or_default();
                let words: Vec<&str> = rest.split_whitespace().take(2).collect();
                if words.len() == 2 {
                    let clean =
                        |w: &str| w.trim_matches(|c: char| "`'\".,;)".contains(c)).to_owned();
                    let (k, v) = (clean(words[0]), clean(words[1]));
                    if [&k, &v].iter().any(|w| w.contains(['<', '{'])) || v.is_empty() {
                        continue;
                    }
                    hints.push((p.display().to_string(), k, v));
                }
            }
        }
    }
    assert!(
        hints
            .iter()
            .any(|(_, k, v)| k == "mesh.tailscale.enabled" && v == "false"),
        "the liveness hint was not found: {hints:?}"
    );
    for (file, key, value) in hints {
        let home = TempDir::new().unwrap();
        // A paired peer, so a hint that turns multi-node on is not refused
        // for want of one.
        let peers = home.path().join(".entangle/peers.toml");
        std::fs::create_dir_all(peers.parent().unwrap()).unwrap();
        let k = entangle_signing::IdentityKeyPair::generate();
        let id = entangle_types::peer_id::PeerId::from_public_key_bytes(k.public().as_bytes());
        entangle_peers::PeerStore::open(&peers)
            .unwrap()
            .add(entangle_peers::TrustedPeer::new(
                id,
                hex::encode(k.public().as_bytes()),
                "p".into(),
            ))
            .unwrap();
        let out = entangle(&home)
            .args(["config", "set", &key, &value])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{file}: `entangle config set {key} {value}` failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// A revoked peer is not a reason to accept `multi_node = true`: the daemon
/// would refuse to start.
#[test]
fn multi_node_needs_a_trusted_peer_not_a_revoked_one() {
    let home = TempDir::new().unwrap();
    let peers = home.path().join(".entangle/peers.toml");
    std::fs::create_dir_all(peers.parent().unwrap()).unwrap();
    let store = entangle_peers::PeerStore::open(&peers).unwrap();
    let key = [7u8; 32];
    let id = entangle_types::peer_id::PeerId::from_public_key_bytes(&key);
    let record = entangle_peers::TrustedPeer::new(id, hex::encode(key), "p".into());
    store.add(record.clone()).unwrap();
    store.revoke(&id).unwrap();
    let set = || {
        entangle(&home)
            .args(["config", "set", "mesh.multi_node", "true"])
            .assert()
    };
    set()
        .failure()
        .stderr(predicate::str::contains("ENTANGLE-E0050"));
    store.add(record).unwrap();
    set().success();
}

/// The pairing commands are printed when a transport is switched on with no
/// device paired, and not when one is switched off.
#[test]
fn enabling_a_transport_with_no_peer_prints_the_pairing_commands() {
    let home = TempDir::new().unwrap();
    entangle(&home)
        .args(["config", "set", "mesh.iroh.enabled", "true"])
        .assert()
        .success()
        .stdout(predicate::str::contains("entangle pair --print-code"));
    entangle(&home)
        .args(["config", "set", "mesh.local.enabled", "true"])
        .assert()
        .success();
    entangle(&home)
        .args(["config", "set", "mesh.local.enabled", "false"])
        .assert()
        .success()
        .stdout(predicate::str::contains("entangle pair").not());
}

/// `entangle diag pair` names a command that really checks config.toml as
/// the daemon loads it, and that command catches what the daemon refuses
/// (here the unsupported `[node] data_dir`), then passes once it is fixed.
#[test]
fn diag_pair_names_a_check_that_catches_what_the_daemon_refuses() {
    let home = TempDir::new().unwrap();
    write_cfg(&home, "[node]\nlabel = \"studio\"\ndata_dir = \"/x\"\n");
    let out = entangle(&home)
        .args([
            "diag",
            "pair",
            "--json",
            "--no-mdns",
            "--bind",
            "127.0.0.1:0",
        ])
        .env("PATH", "/nonexistent")
        .timeout(std::time::Duration::from_secs(60))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let hint = report["hints"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|h| h.as_str())
        .find(|h| h.contains("config.toml is invalid"))
        .unwrap_or_else(|| panic!("no config hint: {report:#}"))
        .to_owned();
    assert!(hint.contains("`entangle config validate`"), "{hint}");

    entangle(&home)
        .args(["config", "validate"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("ENTANGLE-E0882"))
        .stderr(predicate::str::contains("data_dir"));
    write_cfg(&home, "[node]\nlabel = \"studio\"\n");
    entangle(&home)
        .args(["config", "validate"])
        .assert()
        .success()
        .stdout(predicate::str::contains("config ok"));
}

/// Every command that changes config.toml waits for the lock of the file and
/// reads the file only then, so it cannot undo a change that another command
/// makes at the same time.
#[test]
fn every_writer_of_config_toml_waits_for_its_lock() {
    use std::time::{Duration, Instant};

    let commands: &[(&[&str], &str)] = &[
        (&["config", "set", "node.label", "desk"], "label = \"desk\""),
        (&["config", "unset", "runtime.aot_cache"], ""),
        (
            &[
                "plugins",
                "disable",
                "00112233445566778899aabbccddeeff/x@0.1.0",
            ],
            "\"00112233445566778899aabbccddeeff/x@0.1.0\"",
        ),
        (
            &[
                "plugins",
                "enable",
                "00112233445566778899aabbccddeeff/old@0.1.0",
            ],
            "disabled = []",
        ),
        (&["wrapper", "disable"], "install = false"),
        (
            &["security", "set-max-tier", "3"],
            "max_tier_allowed = 3 # ceiling",
        ),
        (
            &["init", "--headless", "--label", "desk"],
            "label = \"desk\"",
        ),
    ];
    for (args, written) in commands {
        let home = TempDir::new().unwrap();
        let start = format!(
            "{HAND_EDITED}\n[plugins]\ndisabled = [\"00112233445566778899aabbccddeeff/old@0.1.0\"]\n\n[runtime]\naot_cache = false\n"
        );
        write_cfg(&home, &start);
        let lock = entangle_fsutil::FileLock::acquire(&cfg_path(&home)).unwrap();
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_entangle"))
            .args(*args)
            .env("HOME", home.path())
            .env_remove("XDG_RUNTIME_DIR")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(400));
        assert_eq!(child.try_wait().unwrap(), None, "{args:?} did not wait");

        // The change of another writer, which holds the lock.
        write_cfg(&home, &format!("{start}bus_capacity = 77\n"));
        drop(lock);
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("{args:?} still waits after the lock was released");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(status.success(), "{args:?}: {status}");
        let text = std::fs::read_to_string(cfg_path(&home)).unwrap();
        assert!(text.contains(written), "{args:?}:\n{text}");
        assert!(
            text.contains("bus_capacity = 77"),
            "{args:?} lost it:\n{text}"
        );
        assert_ne!(text, format!("{start}bus_capacity = 77\n"), "{args:?}");
    }
}

/// `config validate` refuses the addresses that `config set` refuses.
#[test]
fn validate_names_an_invalid_scheduler_address() {
    let home = TempDir::new().unwrap();
    for (entry, reason) in [
        ("bind = \"0.0.0.0\"", "[scheduler] bind"),
        ("peers = [\"abc\"]", "\"abc\""),
    ] {
        write_cfg(&home, &format!("[scheduler]\n{entry}\n"));
        entangle(&home)
            .args(["config", "validate"])
            .assert()
            .failure()
            .stderr(predicate::str::contains("ENTANGLE-E0882"))
            .stderr(predicate::str::contains(reason));
    }
}

/// `config validate` checks the values that `agent run` checks. `config reload`
/// does not: the daemon ignores them.
#[test]
fn validate_names_values_that_agent_run_refuses() {
    let home = TempDir::new().unwrap();
    write_cfg(&home, "[agent]\nmax_processes = 0\n");
    let config = |command: &str| {
        let out = entangle(&home).args(["config", command]).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        (out.status.success(), err)
    };
    let (ok, err) = config("validate");
    assert!(!ok, "{err}");
    for text in ["ENTANGLE-E0990", "max_processes = 0", "entangle agent run"] {
        assert!(err.contains(text), "{err}");
    }
    assert!(!err.contains("ENTANGLE-E0882"), "{err}");
    let (_, err) = config("reload");
    assert!(!err.contains("ENTANGLE-E0990"), "{err}");

    write_cfg(
        &home,
        "[agent]\nallow_hosts = [\"a.org:443\", \"localhost\"]\n",
    );
    let (ok, err) = config("validate");
    assert!(!ok, "{err}");
    for text in [
        "[agent] allow_hosts: ENTANGLE-E0674",
        "localhost",
        "entangle agent run",
    ] {
        assert!(err.contains(text), "{err}");
    }
    let (_, err) = config("reload");
    assert!(!err.contains("ENTANGLE-E0674"), "{err}");

    write_cfg(
        &home,
        "[agent]\nmax_processes = 5\nallow_hosts = [\"a.org:443\"]\n",
    );
    let (ok, err) = config("validate");
    assert!(ok, "{err}");
}
