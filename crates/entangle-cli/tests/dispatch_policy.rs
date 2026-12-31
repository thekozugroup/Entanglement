//! `entangle compute dispatch` against a daemon that this test plays: which
//! requests it gets, and what a daemon of an earlier version is not asked.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};

use assert_cmd::Command;
use tempfile::TempDir;

const PLUGIN: &str = "0123456789abcdef0123456789abcdef/demo@0.1.0";

/// One case for each option that an earlier daemon does not know.
const NEW_FLAGS: &[&[&str]] = &[&["--assume-deterministic"]];

/// The requests a played daemon got.
#[derive(Clone, Default)]
struct Requests(Arc<Mutex<Vec<serde_json::Value>>>);

impl Requests {
    fn methods(&self) -> Vec<String> {
        let requests = self.0.lock().unwrap();
        requests
            .iter()
            .map(|r| r["method"].as_str().unwrap_or_default().to_owned())
            .collect()
    }

    /// The parameters of the one `compute/dispatch`.
    fn dispatched(&self) -> serde_json::Value {
        let requests = self.0.lock().unwrap();
        let mut found = requests
            .iter()
            .filter(|r| r["method"] == "compute/dispatch");
        let one = found.next().expect("a dispatch").clone();
        assert!(found.next().is_none(), "one dispatch");
        one["params"].clone()
    }
}

/// Listen on the socket of `home` and answer `version` (with `features`, if
/// any) and `compute/dispatch`.
fn daemon(home: &TempDir, features: Option<&[&str]>) -> Requests {
    let dir = home.path().join(".entangle");
    std::fs::create_dir_all(&dir).unwrap();
    let listener = UnixListener::bind(dir.join("sock")).expect("bind");
    let seen = Requests::default();
    let log = seen.clone();
    let features = features.map(|f| serde_json::json!(f));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let request: serde_json::Value = serde_json::from_str(&line).expect("JSON");
            log.0.lock().unwrap().push(request.clone());
            let result = match request["method"].as_str() {
                Some("version") => {
                    let mut v = serde_json::json!({
                        "entangled": "0.0.1", "runtime": "x", "types": "x"
                    });
                    if let Some(f) = &features {
                        v["features"] = f.clone();
                    }
                    v
                }
                Some("compute/dispatch") => serde_json::json!({
                    "chosen_peer": "p", "score": 1.0, "reason": "r", "output": [111, 107],
                }),
                _ => serde_json::json!({ "plugins": [] }),
            };
            let answer = serde_json::json!({
                "jsonrpc": "2.0", "id": request["id"], "result": result
            });
            let _ = writeln!(stream, "{answer}");
        }
    });
    seen
}

fn dispatch(home: &TempDir, flags: &[&str]) -> assert_cmd::assert::Assert {
    Command::cargo_bin("entangle")
        .expect("entangle binary built")
        .env("HOME", home.path())
        .args(["compute", "dispatch", PLUGIN])
        .args(flags)
        .assert()
}

/// A daemon ignores fields it does not know. It would run the task without
/// what the flag asks for, so it is not asked at all.
#[test]
fn a_daemon_that_would_ignore_an_option_gets_no_task() {
    for flags in NEW_FLAGS {
        let home = TempDir::new().unwrap();
        let requests = daemon(&home, None);
        let out = dispatch(&home, flags).failure();
        let err = String::from_utf8_lossy(&out.get_output().stderr).into_owned();
        assert!(err.contains("ENTANGLE-E0224"), "{flags:?}: {err}");
        assert!(err.contains("restart the daemon"), "{err}");
        assert!(
            !requests.methods().contains(&"compute/dispatch".to_owned()),
            "{flags:?}: {:?}",
            requests.methods()
        );
    }
    // Without such an option it is asked as before.
    let home = TempDir::new().unwrap();
    let requests = daemon(&home, None);
    dispatch(&home, &["--input", "x"]).success();
    assert_eq!(requests.dispatched()["input"], serde_json::json!([120]));
}

#[test]
fn an_option_reaches_a_daemon_that_knows_it() {
    let home = TempDir::new().unwrap();
    let requests = daemon(&home, Some(&["dispatch-policy"]));
    dispatch(&home, &["--workload", "c", "--assume-deterministic"]).success();
    let params = requests.dispatched();
    assert_eq!(params["assume_deterministic"], true);
    assert_eq!(params["integrity"]["kind"], "deterministic");
}

#[test]
fn workload_a_federated_uses_the_installed_bleu_metric() {
    let home = TempDir::new().unwrap();
    let requests = daemon(&home, None);
    let out = dispatch(&home, &["--workload", "a-federated"]).failure();
    let err = String::from_utf8_lossy(&out.get_output().stderr).into_owned();
    assert!(err.contains("ENTANGLE-E0222"), "{err}");

    let package = home.path().join(".entangle/plugins/metric-bleu-4");
    std::fs::create_dir_all(&package).unwrap();
    let id = "0123456789abcdef0123456789abcdef/metric-bleu-4@0.1.0";
    std::fs::write(
        package.join("entangle.toml"),
        format!("[plugin]\nid = \"{id}\"\nversion = \"0.1.0\"\ntier = 1\nruntime = \"wasm\"\n"),
    )
    .unwrap();
    dispatch(&home, &["--workload", "a-federated"]).success();
    let integrity = requests.dispatched()["integrity"].clone();
    assert_eq!(integrity["kind"], "semantic-equivalent");
    assert_eq!(integrity["replicas"], 3);
    assert_eq!(integrity["quorum"], 2);
    assert_eq!(integrity["threshold"], 0.15);
    assert_eq!(integrity["metric"], id);
}
