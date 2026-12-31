//! `entangle compute dispatch` against a daemon that this test plays: which
//! requests it gets, and what a daemon of an earlier version is not asked.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};

use assert_cmd::Command;
use tempfile::TempDir;

const PLUGIN: &str = "0123456789abcdef0123456789abcdef/demo@0.1.0";

/// One case for each option that an earlier daemon does not know.
const NEW_FLAGS: &[&[&str]] = &[
    &["--assume-deterministic"],
    &["--component", COMPONENT],
    &["--gpu-backend", "cuda"],
    &["--npu", "any"],
    &["--network-bps", "1"],
    &["--resource", "scanner=1"],
    &["--prefer", PEER],
    &["--rerun-failed"],
    &["--workload", "c"],
];

const COMPONENT: &str = "0011223344556677889900112233445566778899001122334455667788990011";
const PEER: &str = "00112233445566778899001122334455";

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
fn every_option_is_in_the_request() {
    let home = TempDir::new().unwrap();
    let requests = daemon(&home, Some(&["dispatch-policy"]));
    let flags = "--cpu-cores 2 --memory-bytes 3 --gpu-vram-min-mib 1 --npu apple \
                 --gpu-backend cuda --network-bps 5 --resource scanner=1 --resource x=0.5 \
                 --rerun-failed";
    let mut argv: Vec<&str> = flags.split_whitespace().collect();
    argv.extend(["--component", COMPONENT, "--prefer", PEER]);
    dispatch(&home, &argv).success();
    let params = requests.dispatched();
    for (name, value) in [
        ("cpu_cores", serde_json::json!(2.0)),
        ("memory_bytes", serde_json::json!(3)),
        ("gpu_required", serde_json::json!(true)),
        ("gpu_vram_min_bytes", serde_json::json!(1 << 20)),
        ("gpu_backend", serde_json::json!("cuda")),
        ("npu_vendor", serde_json::json!("apple")),
        ("network_bandwidth_bps", serde_json::json!(5)),
        (
            "custom_resources",
            serde_json::json!({ "scanner": 1.0, "x": 0.5 }),
        ),
        ("component", serde_json::json!(COMPONENT)),
        ("prefer", serde_json::json!([PEER])),
        ("rerun_failed", serde_json::json!(true)),
    ] {
        assert_eq!(params[name], value, "{name}: {params}");
    }
}

/// The daemon has the config list, so the command sends no node.
#[test]
fn a_trusted_executor_task_without_a_node_is_left_to_the_daemon() {
    let trusted = |argv: &[&str]| {
        let home = TempDir::new().unwrap();
        let requests = daemon(&home, None);
        dispatch(&home, argv).success();
        let integrity = requests.dispatched()["integrity"].clone();
        assert_eq!(integrity["kind"], "trusted-executor");
        integrity["allowlist"].clone()
    };
    let none = serde_json::json!([]);
    assert_eq!(trusted(&["--workload", "a"]), none);
    assert_eq!(trusted(&["--integrity", "trusted-executor"]), none);
    let one = serde_json::json!([PEER]);
    let policy = format!("trusted-executor={PEER}");
    assert_eq!(trusted(&["--integrity", &policy]), one);
    assert_eq!(trusted(&["--workload", "a", "--allow", PEER]), one);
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
