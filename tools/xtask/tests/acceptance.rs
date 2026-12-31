//! `cargo xtask acceptance` against the spec and the limits of this repository,
//! and the CI jobs that feed it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;
use yaml_serde::Value;

#[path = "../src/spec_ids.rs"]
mod spec_ids;

const RUNNERS: &[&str] = &[
    "ubuntu-24.04",
    "ubuntu-24.04-arm",
    "macos-15",
    "macos-15-intel",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &str) -> String {
    let path = repo_root().join(path);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The output that each runner gives when every proposition of the spec passes
/// where `docs/acceptance.toml` says it is tested.
fn passing_logs() -> BTreeMap<&'static str, String> {
    let limits: toml::Table = read("docs/acceptance.toml").parse().unwrap();
    let limits = limits["limits"].as_table().unwrap();
    let ids = spec_ids::spec_ids(&read("docs/architecture.md"));
    RUNNERS
        .iter()
        .map(|runner| {
            let family = if runner.starts_with("ubuntu") {
                "linux"
            } else {
                "macos"
            };
            let log = ids
                .keys()
                .filter(|id| {
                    limits
                        .get(id.as_str())
                        .is_none_or(|limit| limit.as_str() == Some(family))
                })
                .map(|id| format!("{}\n", line(id, "ok")))
                .collect();
            (*runner, log)
        })
        .collect()
}

fn line(id: &str, result: &str) -> String {
    let name = id.to_ascii_lowercase().replace('-', "_");
    format!("test {name}_case ... {result}")
}

fn acceptance(logs: &BTreeMap<&str, String>) -> Output {
    let dir = TempDir::new().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_xtask"));
    command.current_dir(repo_root()).arg("acceptance");
    for runner in RUNNERS {
        let file = dir.path().join(runner);
        if let Some(log) = logs.get(runner) {
            std::fs::write(&file, log).unwrap();
        }
        command
            .arg("--log")
            .arg(format!("{runner}={}", file.display()));
    }
    command.output().unwrap()
}

/// The command failed and named `problem`.
fn refused(logs: &BTreeMap<&str, String>, problem: &str) {
    let out = acceptance(logs);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains(problem), "{problem:?} not in {stderr}");
}

#[test]
fn every_proposition_passing_gives_a_table_with_the_platform_limits() {
    let out = acceptance(&passing_logs());
    assert!(out.status.success(), "{out:?}");
    let table = String::from_utf8(out.stdout).unwrap();
    assert!(
        table.contains("| ATC-MAN-1 | pass | pass | pass | pass |"),
        "{table}"
    );
    assert!(
        table.contains("| ATC-MAX-1 | pass | pass | linux only | linux only |"),
        "{table}"
    );
    let rows = table.lines().filter(|l| l.starts_with("| ATC-")).count();
    let ids = spec_ids::spec_ids(&read("docs/architecture.md")).len();
    assert_eq!(rows, ids);
    assert!(table.contains(&format!("{ids} of {ids} propositions passed")));
}

#[test]
fn a_proposition_that_did_not_pass_is_refused() {
    let without = |runner: &str, id: &str| {
        let mut logs = passing_logs();
        let log = logs.get_mut(runner).unwrap();
        let passed = format!("{}\n", line(id, "ok"));
        assert!(log.contains(&passed), "{id} is not in §16");
        *log = log.replace(&passed, "");
        logs
    };
    refused(
        &without("macos-15", "ATC-INT-1"),
        "ATC-INT-1 did not pass on macos-15: not run",
    );

    let mut logs = without("ubuntu-24.04-arm", "ATC-INT-1");
    let log = logs.get_mut("ubuntu-24.04-arm").unwrap();
    log.push_str(&line("ATC-INT-1", "ignored"));
    refused(&logs, "ATC-INT-1 did not pass on ubuntu-24.04-arm: ignored");

    // One failing test of an ID is enough, whatever the others did.
    let mut logs = passing_logs();
    let log = logs.get_mut("ubuntu-24.04").unwrap();
    log.push_str(&line("ATC-INT-1", "FAILED"));
    refused(&logs, "ATC-INT-1 failed on ubuntu-24.04");

    let mut logs = passing_logs();
    logs.remove("macos-15-intel");
    refused(&logs, "no test output from macos-15-intel");
}

#[test]
fn a_limit_that_no_longer_holds_is_refused() {
    let mut logs = passing_logs();
    let log = logs.get_mut("macos-15").unwrap();
    log.push_str(&line("ATC-MAX-1", "ok"));
    refused(
        &logs,
        "ATC-MAX-1 passed on macos-15, but its limit says linux only",
    );
}

/// The `run` text and the step of a job that holds `needle`.
fn step<'a>(job: &'a Value, needle: &str) -> (&'a str, &'a Value) {
    job["steps"]
        .as_sequence()
        .unwrap()
        .iter()
        .find_map(|step| {
            let run = step["run"].as_str()?;
            run.contains(needle).then_some((run, step))
        })
        .unwrap_or_else(|| panic!("no step runs {needle:?}"))
}

#[test]
fn ci_records_the_propositions_of_every_test_platform() {
    let ci: Value = yaml_serde::from_str(&read(".github/workflows/ci.yml")).unwrap();
    let test = &ci["jobs"]["test"];
    let runners: Vec<&str> = test["strategy"]["matrix"]["os"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|os| os.as_str().unwrap())
        .collect();
    assert_eq!(runners, RUNNERS);
    let (run, step_) = step(test, "cargo test");
    assert!(run.contains("| tee test.log"), "{run}");
    // Without the flag cargo stops at the first test program that fails, and
    // the propositions of the programs after it count as not run.
    assert!(run.contains("--no-fail-fast"), "{run}");
    // Without pipefail the step would pass when a test fails.
    assert_eq!(step_["shell"].as_str(), Some("bash"), "{run}");

    let job = &ci["jobs"]["acceptance"];
    assert_eq!(job["needs"].as_str(), Some("test"));
    assert_eq!(job["if"].as_str(), Some("always()"));
    let (run, _) = step(job, "cargo xtask acceptance");
    for runner in RUNNERS {
        assert!(run
            .split_whitespace()
            .any(|w| w.trim_end_matches(';') == *runner));
    }
}
