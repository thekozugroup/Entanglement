//! What the files in `.github/` promise, as far as it can be checked without
//! GitHub: the order and the permissions of the release jobs, the runners, the
//! pinned actions, `--locked`, and that every lockfile is audited and updated.
//! Steps with logic of their own are run with stand-ins for `gh`.
//!
//! The scripts the release workflows call have their own tests in
//! `scripts/release/tests`; one test here runs them, so it needs `python3`.

#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_yaml::Value;
use tempfile::TempDir;

const TAG_PUSH: &str = "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &str) -> String {
    let path = repo_root().join(path);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn workflow(name: &str) -> Value {
    serde_yaml::from_str(&read(&format!(".github/workflows/{name}"))).unwrap()
}

/// Every workflow file, by name.
fn workflows() -> BTreeMap<String, Value> {
    let found: BTreeMap<_, _> = std::fs::read_dir(repo_root().join(".github/workflows"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .map(|name| (name.clone(), workflow(&name)))
        .collect();
    assert!(found.len() >= 6, "{:?}", found.keys());
    found
}

fn jobs(doc: &Value) -> Vec<(&str, &Value)> {
    doc["jobs"]
        .as_mapping()
        .unwrap()
        .iter()
        .map(|(name, job)| (name.as_str().unwrap(), job))
        .collect()
}

fn steps(job: &Value) -> &[Value] {
    job["steps"].as_sequence().unwrap()
}

/// A string or a list of strings, as `needs:` allows both.
fn strings(value: &Value) -> Vec<&str> {
    match value {
        Value::String(one) => vec![one],
        Value::Sequence(many) => many.iter().map(|v| v.as_str().unwrap()).collect(),
        _ => vec![],
    }
}

/// All text a job runs.
fn scripts(job: &Value) -> String {
    let runs: Vec<_> = steps(job)
        .iter()
        .filter_map(|s| s["run"].as_str())
        .collect();
    runs.join("\n")
}

fn step<'a>(job: &'a Value, name: &str) -> &'a str {
    steps(job)
        .iter()
        .find(|s| s["name"].as_str() == Some(name))
        .unwrap_or_else(|| panic!("no step {name:?}"))["run"]
        .as_str()
        .unwrap()
}

/// Run a step's script as GitHub does for `shell: bash`.
fn bash(script: &str, dir: &Path, env: &[(&str, &str)]) -> Output {
    std::fs::write(dir.join("step.sh"), script).unwrap();
    Command::new("bash")
        .args(["--noprofile", "--norc", "-eo", "pipefail"])
        .arg(dir.join("step.sh"))
        .current_dir(dir)
        .envs(env.iter().copied())
        .output()
        .unwrap()
}

fn tracked_lockfile_directories() -> BTreeSet<String> {
    let out = Command::new("git")
        .args(["ls-files", "--", "Cargo.lock", "**/Cargo.lock"])
        .current_dir(repo_root())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let directories: BTreeSet<_> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|path| match path.strip_suffix("/Cargo.lock") {
            Some(directory) => directory.to_owned(),
            None => ".".to_owned(),
        })
        .collect();
    assert!(directories.len() > 1, "{directories:?}");
    directories
}

// ---------------------------------------------------------------------------
// Release: draft first, publish by hand
// ---------------------------------------------------------------------------

/// A tag creates a signed draft and nothing public: no job of the tag run
/// publishes a release or pushes an image, and the draft waits for the second
/// build and for the signatures.
#[test]
fn a_tag_run_creates_a_draft_and_publishes_nothing() {
    let doc = workflow("release.yml");
    let all = serde_yaml::to_string(&doc["jobs"]).unwrap();
    for publishing in [
        "docker/",
        "ghcr.io",
        "draft=false",
        "packages:",
        "gh release edit",
    ] {
        assert!(!all.contains(publishing), "release.yml has {publishing:?}");
    }
    let needs: BTreeMap<_, _> = jobs(&doc)
        .into_iter()
        .map(|(name, job)| (name, strings(&job["needs"])))
        .collect();
    assert_eq!(needs["build"], ["rotation_note_fresh"]);
    assert_eq!(needs["compare"], ["build"]);
    assert_eq!(needs["sigstore-attest"], ["compare"]);
    assert_eq!(needs["draft"], ["rotation_note_fresh", "sigstore-attest"]);
    for signed in ["sigstore-attest", "draft"] {
        assert_eq!(doc["jobs"][signed]["if"].as_str(), Some(TAG_PUSH));
    }
    // Only these two jobs hold a token that can sign or write.
    assert_eq!(doc["permissions"]["contents"].as_str(), Some("read"));
    for (name, job) in jobs(&doc) {
        let writes = serde_yaml::to_string(&job["permissions"])
            .unwrap()
            .contains("write");
        assert_eq!(
            writes,
            ["sigstore-attest", "draft"].contains(&name),
            "{name}"
        );
    }
}

/// The draft step refuses a tag that has a release or a draft, and otherwise
/// creates a draft with all sixteen files, marked as a prerelease for a version
/// with a suffix.
#[test]
fn the_draft_step_creates_one_complete_draft_per_tag() {
    let doc = workflow("release.yml");
    let script = step(&doc["jobs"]["draft"], "Create the draft");
    let run = |tag: &str, existing: &str, files: usize| {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir(dir.path().join("dist")).unwrap();
        for n in 0..files {
            std::fs::write(dir.path().join(format!("dist/{n}")), b"x").unwrap();
        }
        // A shell function in front of the script stands in for `gh`.
        let gh = r#"gh() {
            if [ "$1" = api ]; then
              if [ "$EXISTING" = error ]; then return 1; fi
              echo "$EXISTING"
            else echo "$*" > calls; fi
        }
        "#;
        let out = bash(
            &format!("{gh}{script}"),
            dir.path(),
            &[
                ("TAG", tag),
                ("EXISTING", existing),
                ("GITHUB_REPOSITORY", "o/r"),
                ("GITHUB_STEP_SUMMARY", "summary"),
            ],
        );
        let calls = std::fs::read_to_string(dir.path().join("calls")).unwrap_or_default();
        (out.status.success(), calls)
    };
    let (ok, calls) = run("v1.0.0", "v0.9.0\nv1.0.0-rc.1", 16);
    assert!(ok);
    assert!(calls.starts_with("release create v1.0.0 --repo o/r --draft --verify-tag "));
    assert!(!calls.contains("--prerelease"), "{calls}");
    let (ok, calls) = run("v1.0.0-rc.1", "", 16);
    assert!(ok && calls.contains("--prerelease"), "{calls}");
    for (tag, existing, files) in [
        ("v1.0.0", "v0.9.0\nv1.0.0", 16),
        ("v1.0.0", "error", 16),
        ("v1.0.0", "v0.9.0", 15),
    ] {
        let (ok, calls) = run(tag, existing, files);
        assert!(!ok && calls.is_empty(), "{tag} {existing} {files}: {calls}");
    }
}

/// Publishing is a manual run on main. The release goes public only after the
/// checks of the commit, both signatures and all four archives passed, and the
/// container image after that. No job can sign.
#[test]
fn publishing_waits_for_every_check() {
    let doc = workflow("publish-release.yml");
    let on = &doc["on"];
    assert_eq!(on.as_mapping().unwrap().len(), 1, "{on:?}");
    assert_eq!(
        on["workflow_dispatch"]["inputs"]["tag"]["required"].as_bool(),
        Some(true)
    );
    let needs = |job: &str| strings(&doc["jobs"][job]["needs"]);
    assert_eq!(needs("fetch"), ["gate"]);
    assert_eq!(needs("verify"), ["fetch"]);
    assert_eq!(needs("run-archives"), ["fetch"]);
    assert_eq!(needs("publish"), ["verify", "run-archives"]);
    assert_eq!(needs("docker-publish"), ["gate", "publish"]);

    for (job, call) in [
        ("gate", "promote.py gate --tag \"${TAG}\""),
        ("gate", "cargo xtask rotation-note-check"),
        (
            "fetch",
            "promote.py fetch --tag \"${TAG}\" --directory draft",
        ),
        (
            "verify",
            "promote.py verify --tag \"${TAG}\" --directory draft",
        ),
        ("verify", "cargo build --release --locked -p entangle-cli"),
        ("run-archives", "smoke.py --version \"${TAG}\" draft/assets"),
        (
            "publish",
            "promote.py publish --tag \"${TAG}\" --directory draft",
        ),
    ] {
        assert!(
            scripts(&doc["jobs"][job]).contains(call),
            "{job} lacks {call:?}"
        );
    }
    let mut runners = strings(&doc["jobs"]["run-archives"]["strategy"]["matrix"]["os"]);
    runners.sort_unstable();
    assert_eq!(
        runners,
        [
            "macos-15",
            "macos-15-intel",
            "ubuntu-22.04",
            "ubuntu-22.04-arm"
        ]
    );

    for (name, job) in jobs(&doc) {
        for key in ["if", "continue-on-error"] {
            assert!(job.get(key).is_none(), "{name} has `{key}`");
            for step in steps(job) {
                assert!(step.get(key).is_none(), "a step of {name} has `{key}`");
            }
        }
        let permissions = serde_yaml::to_string(&job["permissions"]).unwrap();
        assert!(!permissions.contains("id-token"), "{name} could sign");
        let writes = permissions.contains("contents: write");
        assert_eq!(writes, ["fetch", "publish"].contains(&name), "{name}");
    }

    // A run on another branch would use that branch's scripts and key record.
    let guard = step(&doc["jobs"]["gate"], "The run must be on main");
    for (git_ref, passes) in [
        ("refs/heads/main", true),
        ("refs/heads/main2", false),
        ("refs/tags/v1.0.0", false),
    ] {
        let dir = TempDir::new().unwrap();
        let out = bash(guard, dir.path(), &[("GITHUB_REF", git_ref)]);
        assert_eq!(out.status.success(), passes, "{git_ref}: {out:?}");
    }
}

/// The builds run natively on the oldest supported systems, twice, restore no
/// cache, and pack and start the programs with the tested scripts.
#[test]
fn release_builds_are_native_uncached_and_started() {
    let doc = workflow("release.yml");
    let build = &doc["jobs"]["build"];
    let matrix = &build["strategy"]["matrix"];
    assert_eq!(
        matrix["attempt"],
        serde_yaml::from_str::<Value>("[1, 2]").unwrap()
    );
    let runners: BTreeMap<_, _> = matrix["include"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|i| (i["target"].as_str().unwrap(), i["os"].as_str().unwrap()))
        .collect();
    assert_eq!(
        runners,
        BTreeMap::from([
            ("aarch64-apple-darwin", "macos-15"),
            ("aarch64-unknown-linux-gnu", "ubuntu-22.04-arm"),
            ("x86_64-apple-darwin", "macos-15-intel"),
            ("x86_64-unknown-linux-gnu", "ubuntu-22.04"),
        ])
    );
    let targets: BTreeSet<_> = strings(&matrix["target"]).into_iter().collect();
    assert_eq!(targets, runners.keys().copied().collect());

    for job in ["build", "compare", "sigstore-attest", "draft"] {
        for step in steps(&doc["jobs"][job]) {
            let uses = step["uses"].as_str().unwrap_or_default();
            assert!(!uses.contains("cache"), "{job} restores a cache");
        }
    }
    // Every job builds the commit that the first job resolved, never the branch
    // a manual run was started on.
    for (name, job) in jobs(&doc) {
        for step in steps(job) {
            if step["uses"]
                .as_str()
                .is_some_and(|u| u.starts_with("actions/checkout@"))
            {
                let expected = if name == "rotation_note_fresh" {
                    "${{ inputs.tag && format('refs/tags/{0}', inputs.tag) || github.ref }}"
                } else {
                    "${{ needs.rotation_note_fresh.outputs.commit }}"
                };
                assert_eq!(step["with"]["ref"].as_str(), Some(expected), "{name}");
            }
        }
    }
    let run = scripts(build);
    let order: Vec<_> = ["cargo build --release", "package.py", "smoke.py"]
        .map(|call| {
            run.find(call)
                .unwrap_or_else(|| panic!("build lacks {call}"))
        })
        .into();
    assert!(order.is_sorted(), "{run}");
}

/// The two builds of a target must have the same digest, and all four must be
/// there.
#[test]
fn differing_or_missing_second_builds_stop_the_release() {
    let doc = workflow("release.yml");
    let script = step(&doc["jobs"]["compare"], "The digests must be equal");
    let run = |second: &[(&str, &str)]| {
        let dir = TempDir::new().unwrap();
        let write = |side: &str, name: &str, digest: &str| {
            let side = dir.path().join(side);
            std::fs::create_dir_all(&side).unwrap();
            std::fs::write(side.join(name), digest).unwrap();
        };
        for target in ["a", "b", "c", "d"] {
            write("first", &format!("{target}.tar.gz.sha256"), "1");
            write("first", &format!("{target}.tar.gz"), "archive");
        }
        for (target, digest) in second {
            write("second", &format!("{target}.tar.gz.sha256"), digest);
        }
        bash(script, dir.path(), &[]).status.success()
    };
    assert!(run(&[("a", "1"), ("b", "1"), ("c", "1"), ("d", "1")]));
    assert!(!run(&[("a", "1"), ("b", "2"), ("c", "1"), ("d", "1")]));
    assert!(!run(&[("a", "1"), ("b", "1"), ("c", "1")]));
}

/// CI runs the tests of all scripts without a Rust build, too.
#[test]
fn ci_runs_the_script_tests() {
    let doc = workflow("ci.yml");
    let run = step(&doc["jobs"]["release-scripts"], "Test the scripts");
    for directory in ["scripts/release/tests", "scripts/tests"] {
        let command = format!("python3 -m unittest discover --start-directory {directory}");
        assert!(run.lines().any(|line| line == command), "{directory}");
    }
}

/// The scripts of the release workflows pass their own tests.
#[test]
fn the_release_scripts_pass_their_tests() {
    let out = Command::new("python3")
        .args(["-B", "-m", "unittest", "discover", "--start-directory"])
        .arg(repo_root().join("scripts/release/tests"))
        .output()
        .expect("python3 is needed for the release scripts");
    let report = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{report}");
    assert!(!report.contains("Ran 0 tests"), "{report}");
}

// ---------------------------------------------------------------------------
// Every workflow
// ---------------------------------------------------------------------------

/// A runner label GitHub does not know leaves the job waiting until it times
/// out. The macos-14 image was retired on 2 November 2026.
#[test]
fn workflows_use_runners_that_exist() {
    let known = [
        "ubuntu-22.04",
        "ubuntu-22.04-arm",
        "ubuntu-24.04",
        "ubuntu-24.04-arm",
        "macos-15",
        "macos-15-intel",
    ];
    for (file, doc) in workflows() {
        for (name, job) in jobs(&doc) {
            let matrix = &job["strategy"]["matrix"];
            let mut labels = strings(&matrix["os"]);
            for include in matrix["include"].as_sequence().into_iter().flatten() {
                labels.extend(include["os"].as_str());
            }
            match job["runs-on"].as_str().unwrap() {
                "${{ matrix.os }}" => assert!(!labels.is_empty(), "{file} {name}"),
                label => labels = vec![label],
            }
            for label in labels {
                assert!(known.contains(&label), "{file} {name} runs on {label:?}");
            }
        }
    }
}

/// Actions are pinned to a commit with the version beside it, and one action
/// has the same pin everywhere.
#[test]
fn actions_are_pinned_by_commit() {
    let mut pins: BTreeMap<String, String> = BTreeMap::new();
    for file in workflows().keys() {
        for line in read(&format!(".github/workflows/{file}")).lines() {
            let Some((_, uses)) = line.split_once("uses: ") else {
                continue;
            };
            let (action, pin) = uses
                .split_once('@')
                .unwrap_or_else(|| panic!("{file}: {uses}"));
            let (commit, version) = pin.split_once(" # ").unwrap_or((pin, ""));
            assert!(
                commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()),
                "{file}: {uses} is not pinned to a commit"
            );
            assert!(!version.is_empty(), "{file}: {uses} names no version");
            let first = pins
                .entry(action.to_owned())
                .or_insert_with(|| pin.to_owned());
            assert_eq!(first, pin, "{file}: {action} has two pins");
        }
    }
    assert!(pins.len() > 5, "{pins:?}");
}

/// Without `--locked`, cargo may resolve other dependencies than the committed
/// lockfile names, and the job then checks something that is not in the
/// repository. (`cargo xtask` is the alias in `.cargo/config.toml`.)
#[test]
fn cargo_commands_in_workflows_are_locked() {
    let mut seen = 0;
    for (file, doc) in workflows() {
        for (name, job) in jobs(&doc) {
            for line in scripts(job).replace("\\\n", " ").lines() {
                for command in ["build", "test", "clippy", "doc", "run", "install"] {
                    if line.contains(&format!("cargo {command} ")) {
                        seen += 1;
                        assert!(line.contains("--locked"), "{file} {name}: {line}");
                    }
                }
            }
        }
    }
    assert!(seen >= 8, "found only {seen} cargo commands");
}

/// Every workflow states what its token may do, so none gets the repository's
/// default.
#[test]
fn workflows_declare_their_permissions() {
    for (file, doc) in workflows() {
        assert!(doc["permissions"].is_mapping(), "{file} has no permissions");
    }
}

// ---------------------------------------------------------------------------
// Dependencies
// ---------------------------------------------------------------------------

/// Every tracked lockfile is checked against the advisory database, also when
/// nothing changes in the repository.
#[test]
fn every_lockfile_is_audited_on_a_schedule() {
    let doc = workflow("advisories.yml");
    for event in ["schedule", "push", "pull_request", "workflow_dispatch"] {
        assert!(
            doc["on"].as_mapping().unwrap().contains_key(event),
            "advisories.yml does not run on {event}"
        );
    }
    // The list the matrix uses is what git tracks.
    assert!(scripts(&doc["jobs"]["lockfiles"]).contains("scripts/lockfile-directories.py"));
    let out = Command::new(repo_root().join("scripts/lockfile-directories.py"))
        .current_dir(repo_root())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let listed: BTreeSet<String> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(listed, tracked_lockfile_directories());

    let audit = &doc["jobs"]["audit"];
    for key in ["if", "continue-on-error"] {
        assert!(audit.get(key).is_none(), "audit has `{key}`");
    }
    assert_eq!(
        audit["strategy"]["matrix"]["directory"].as_str(),
        Some("${{ fromJSON(needs.lockfiles.outputs.directories) }}")
    );
    let deny = steps(audit).last().unwrap();
    assert!(deny["uses"]
        .as_str()
        .unwrap()
        .contains("cargo-deny-action@"));
    assert_eq!(deny["with"]["command"].as_str(), Some("check advisories"));
    assert_eq!(
        deny["with"]["manifest-path"].as_str(),
        Some("./${{ matrix.directory }}/Cargo.toml")
    );
}

/// Dependabot proposes updates for every tracked lockfile and for the actions.
#[test]
fn dependabot_covers_every_lockfile_and_the_actions() {
    let doc: Value = serde_yaml::from_str(&read(".github/dependabot.yml")).unwrap();
    let updates = doc["updates"].as_sequence().unwrap();
    let directories = |ecosystem: &str| -> Vec<&str> {
        updates
            .iter()
            .filter(|u| u["package-ecosystem"].as_str() == Some(ecosystem))
            .flat_map(|u| {
                let mut found = strings(&u["directories"]);
                found.extend(u["directory"].as_str());
                found
            })
            .collect()
    };
    assert_eq!(directories("github-actions"), ["/"]);
    let cargo = directories("cargo");
    for lockfile in tracked_lockfile_directories() {
        let covered = cargo
            .iter()
            .any(|pattern| match pattern.strip_suffix("/*") {
                Some(parent) => lockfile
                    .rsplit_once('/')
                    .is_some_and(|(dir, _)| format!("/{dir}") == parent),
                None => *pattern == "/" && lockfile == ".",
            });
        assert!(covered, "dependabot.yml does not cover {lockfile}");
    }
}

// ---------------------------------------------------------------------------
// CI
// ---------------------------------------------------------------------------

/// `phase-1-acceptance` (spec 16) stands for all of ci.yml: it needs every other
/// job, also runs when one failed, and then fails.
#[test]
fn phase_1_acceptance_needs_every_job() {
    let doc = workflow("ci.yml");
    let gate = &doc["jobs"]["phase-1-acceptance"];
    let needed: BTreeSet<_> = strings(&gate["needs"]).into_iter().collect();
    let others: BTreeSet<_> = jobs(&doc)
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| *name != "phase-1-acceptance")
        .collect();
    assert_eq!(needed, others);
    assert_eq!(gate["if"].as_str(), Some("always()"));
    let [check] = steps(gate) else {
        panic!("one step expected")
    };
    assert_eq!(check["run"].as_str(), Some("exit 1"));
    for result in ["failure", "cancelled", "skipped"] {
        assert!(check["if"]
            .as_str()
            .unwrap()
            .contains(&format!("contains(needs.*.result, '{result}')")));
    }
    for (name, job) in jobs(&doc) {
        assert!(job.get("continue-on-error").is_none(), "{name} may fail");
    }
}

/// The tests run on every platform that releases are built for.
#[test]
fn ci_tests_every_release_platform() {
    let doc = workflow("ci.yml");
    let mut runners = strings(&doc["jobs"]["test"]["strategy"]["matrix"]["os"]);
    runners.sort_unstable();
    assert_eq!(
        runners,
        [
            "macos-15",
            "macos-15-intel",
            "ubuntu-24.04",
            "ubuntu-24.04-arm"
        ]
    );
}
