//! The documents and workflows that describe the governance checks and the
//! product say what the code does, `commit-share` and `bus-factor` refuse a
//! history that is cut off, and every crate has a role.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

/// 2026-06-30T00:00:00Z.
const NOW: i64 = 1_782_777_600;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn shipped(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// The text with its line breaks and indentation replaced by single blanks,
/// without the `#` of comment lines, so that a sentence is found however it is
/// wrapped.
fn flat(text: &str) -> String {
    text.lines()
        .map(|l| {
            let l = l.trim();
            l.strip_prefix("# ").unwrap_or(l)
        })
        .collect::<Vec<_>>()
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// The text from the line `heading` up to the next heading of the same level.
fn section(text: &str, heading: &str) -> String {
    let level = format!("{} ", heading.split(' ').next().unwrap());
    let body: Vec<&str> = text
        .lines()
        .skip_while(|l| *l != heading)
        .skip(1)
        .take_while(|l| !l.starts_with(&level))
        .collect();
    assert!(!body.is_empty(), "no section {heading:?}");
    body.join("\n")
}

/// Make `cmd` ignore the caller's git configuration.
fn isolated(mut cmd: Command) -> Command {
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE");
    cmd
}

fn xtask(args: &[&str]) -> Output {
    isolated(Command::new(env!("CARGO_BIN_EXE_xtask")))
        .args(args)
        .output()
        .unwrap()
}

fn git(dir: &Path, author: &str, args: &[&str]) {
    let date = format!("{} +0000", NOW - 86_400);
    let email = format!("{author}@example.com");
    let out = isolated(Command::new("git"))
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .env("GIT_AUTHOR_NAME", author)
        .env("GIT_AUTHOR_EMAIL", &email)
        .env("GIT_AUTHOR_DATE", &date)
        .env("GIT_COMMITTER_NAME", author)
        .env("GIT_COMMITTER_EMAIL", &email)
        .env("GIT_COMMITTER_DATE", &date)
        .output()
        .expect("git on PATH");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn write(dir: &Path, rel: &str, text: &str) {
    let p = dir.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

// ---------------------------------------------------------------------------
// History that is cut off
// ---------------------------------------------------------------------------

/// In a shallow clone git shows the oldest fetched commit as the author of
/// every file and hides what came before, so both checks that read the history
/// refuse it.
#[test]
fn history_checks_refuse_a_shallow_clone() {
    let d = TempDir::new().unwrap();
    let full = d.path().join("full");
    std::fs::create_dir(&full).unwrap();
    git(&full, "alice", &["init", "-q"]);
    write(&full, ".github/CODEOWNERS", "* @alice\n");
    write(&full, "roles.toml", "[role.a]\nholders = [\"alice\"]\n");
    for (i, author) in ["alice", "alice", "alice", "bob"].iter().enumerate() {
        write(&full, &format!("crates/one/f{i}"), "x\n");
        git(&full, author, &["add", "-A"]);
        git(&full, author, &["commit", "-q", "-m", "c"]);
    }
    let shallow = d.path().join("shallow");
    let url = format!("file://{}", full.display());
    git(
        d.path(),
        "alice",
        &["clone", "-q", "--depth", "1", &url, "shallow"],
    );

    let now = NOW.to_string();
    let run = |check: &str, repo: &Path| {
        let roles = repo.join("roles.toml");
        xtask(&[
            check,
            "--repo",
            repo.to_str().unwrap(),
            "--roles",
            roles.to_str().unwrap(),
            "--now",
            &now,
        ])
    };

    let out = run("commit-share", &full);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("3/4 commits by alice"), "{out:?}");

    for check in ["commit-share", "bus-factor"] {
        let out = run(check, &shallow);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{check}: {out:?}");
        assert!(
            stderr.contains("git fetch --unshallow"),
            "{check}: {stderr}"
        );
        assert!(out.stdout.is_empty(), "{check}: {out:?}");
    }
}

// ---------------------------------------------------------------------------
// Ownership
// ---------------------------------------------------------------------------

/// A crate without a role gives nobody credit in `bus-factor`, which does not
/// say so. `maintainers-check` names such a crate; run it with every crate of
/// this repository listed as part of the trust footprint.
#[test]
fn every_crate_has_a_role_in_codeowners() {
    let mut crates: Vec<String> = std::fs::read_dir(repo_root().join("crates"))
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.path().join("Cargo.toml").is_file())
        .map(|e| format!("crates/{}", e.file_name().to_string_lossy()))
        .collect();
    crates.sort();
    assert!(crates.len() > 20, "{crates:?}");

    let d = TempDir::new().unwrap();
    for rel in [".github/CODEOWNERS", "docs/maintainers/roles.toml"] {
        write(d.path(), rel, &shipped(rel));
    }
    write(
        d.path(),
        "docs/trust-footprint.toml",
        &format!("budget = 1\ncrates = {crates:?}\n"),
    );
    let out = xtask(&["maintainers-check", "--root", d.path().to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // No crate of the copy has a MAINTAINERS.md, so each one with a role is
    // reported for that.
    assert!(
        stderr.contains("crates/entangle-core: no MAINTAINERS.md"),
        "{stderr}"
    );
    let unowned: Vec<&str> = stderr
        .lines()
        .filter(|l| l.contains("CODEOWNERS gives it no role"))
        .collect();
    assert!(unowned.is_empty(), "{unowned:#?}");
}

// ---------------------------------------------------------------------------
// Release documents and workflows
// ---------------------------------------------------------------------------

/// The step that runs `rotation-note-check` also fails when a role lists fewer
/// than two holders, so the guide and both workflows say so.
#[test]
fn the_release_texts_say_that_the_note_must_list_two_holders() {
    let guide = shipped("docs/release/publishing.md");
    let before = flat(&section(&guide, "## Before the tag"));
    assert!(
        before.contains("cargo xtask rotation-note-check"),
        "{before}"
    );
    assert!(before.contains("two holders"), "{before}");
    assert!(before.contains("no release can be made"), "{before}");
    for step in ["## 1. Push the tag", "## 3. Publish"] {
        let text = flat(&section(&guide, step));
        assert!(text.contains("two holders"), "{step}: {text}");
    }

    for workflow in ["release.yml", "publish-release.yml"] {
        let doc: serde_yaml::Value =
            serde_yaml::from_str(&shipped(&format!(".github/workflows/{workflow}"))).unwrap();
        let names: Vec<&str> = doc["jobs"]
            .as_mapping()
            .unwrap()
            .values()
            .flat_map(|job| job["steps"].as_sequence().into_iter().flatten())
            .filter(|s| {
                s["run"]
                    .as_str()
                    .is_some_and(|r| r.contains("cargo xtask rotation-note-check"))
            })
            .map(|s| s["name"].as_str().unwrap())
            .collect();
        assert_eq!(names.len(), 1, "{workflow}: {names:?}");
        assert!(names[0].contains("two holders"), "{workflow}: {names:?}");
    }

    let release = flat(&shipped(".github/workflows/release.yml"));
    assert!(!release.contains("does not stop it"), "{release}");
    let spec = flat(&shipped("docs/architecture.md"));
    assert!(
        !spec.contains("`release.yml` shows a warning and goes on"),
        "the note in section 12.1 contradicts the rotation-note check"
    );
}

/// release.yml compares two builds of every archive; the checklist says so and
/// treats a difference like the other reproducibility failures.
#[test]
fn the_reproducibility_checklist_covers_the_release_archives() {
    let list = shipped("docs/release/reproducibility-checklist.md");
    assert!(!flat(&list).contains("nothing checks that"), "{list}");
    for heading in [
        "## 4. CI verification (must be green on the release commit)",
        "## 7. Regression rule (P0)",
    ] {
        let text = flat(&section(&list, heading));
        assert!(text.contains("`compare`"), "{heading}: {text}");
        assert!(text.contains("release.yml"), "{heading}: {text}");
    }
    assert!(flat(&list).contains("Rebuilding a published archive"));
}

// ---------------------------------------------------------------------------
// Security policy
// ---------------------------------------------------------------------------

#[test]
fn the_security_policy_names_the_cosign_requirement() {
    let policy = shipped("SECURITY.md");
    let checked = flat(&section(&policy, "## What is checked"));
    assert!(!checked.contains("Sigstore is not checked"), "{checked}");
    assert!(
        checked.contains("`[trust] require_cosign = true`"),
        "{checked}"
    );
    let scope = flat(&section(&policy, "## Scope"));
    assert!(scope.contains("`[trust] require_cosign`"), "{scope}");
}

/// Only a peer with the level `Trusted` may submit or be given work, and only
/// such a peer lets a multi-node daemon start.
#[test]
fn the_security_policy_names_the_trust_level_that_runs_work() {
    let policy = shipped("SECURITY.md");
    let checked = section(&policy, "## What is checked");
    let item = |title: &str| {
        let lines: Vec<&str> = checked
            .lines()
            .skip_while(|l| !l.starts_with(title))
            .enumerate()
            .take_while(|(i, l)| *i == 0 || l.starts_with("  "))
            .map(|(_, l)| l)
            .collect();
        assert!(!lines.is_empty(), "no item {title:?}");
        flat(&lines.join("\n"))
    };
    for title in ["- **Multi-node startup.**", "- **Remote work**"] {
        let text = item(title);
        assert!(text.contains("trust level `Trusted`"), "{text}");
    }
    assert!(item("- **Remote work**").contains("`Observer`"));
}
