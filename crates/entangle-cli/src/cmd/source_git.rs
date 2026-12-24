//! The git facts in `provenance.json`: which commit a package was built
//! from, and whether the source was exactly that commit.
//!
//! "The source" is the set of files the recorded digests cover (the project,
//! its path dependencies and the workspace files that apply to it), so a
//! build output next to the source does not count as a change, and a file
//! that git ignores but the digest covers does.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::cmd::repro::is_digested;

/// A `git` process for the repository containing `dir`, independent of the
/// variables a git hook sets for its own repository. Settings of the
/// repository that would start other programs, or make the answer depend on
/// file modes (not covered by the digests), are switched off.
fn git(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(dir).args([
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.fileMode=false",
        "-c",
        "core.quotePath=false",
    ]);
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_PREFIX",
    ] {
        cmd.env_remove(var);
    }
    cmd.env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        // A partial clone would otherwise fetch objects that are asked for.
        .env("GIT_NO_LAZY_FETCH", "1");
    cmd
}

fn output(cmd: &mut Command) -> Option<Vec<u8>> {
    let out = cmd.output().ok()?;
    out.status.success().then_some(out.stdout)
}

fn line(cmd: &mut Command) -> Option<String> {
    Some(String::from_utf8(output(cmd)?).ok()?.trim_end().to_owned())
}

/// A full object name (SHA-1 or SHA-256 repository), as `git rev-parse`
/// prints it.
fn is_object_name(s: &str) -> bool {
    matches!(s.len(), 40 | 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// `git rev-parse HEAD` for the repository containing `dir`, if any.
pub fn head_commit(dir: &Path) -> Option<String> {
    line(git(dir).args(["rev-parse", "HEAD"])).filter(|s| is_object_name(s))
}

/// Whether the repository containing `dir` has `commit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    /// The commit object is there.
    Present,
    /// It is not, and the repository has its complete history.
    Missing,
    /// It is not, but the repository is a shallow or partial clone, there is
    /// no repository, or git cannot be run.
    Unknown,
}

/// Look `commit` up in the repository containing `dir`. Nothing is fetched.
pub fn presence(dir: &Path, commit: &str) -> Presence {
    // Anything but a full object name could be read as an option or a branch.
    if !is_object_name(commit) {
        return Presence::Missing;
    }
    let object = format!("{commit}^{{commit}}");
    if output(git(dir).args(["cat-file", "-e", &object])).is_some() {
        return Presence::Present;
    }
    match line(git(dir).args(["rev-parse", "--is-shallow-repository"])) {
        Some(s) if s == "false" => {
            // `extensions.partialClone` names the remote that has the rest.
            match line(git(dir).args(["config", "--get", "extensions.partialClone"])) {
                Some(_) => Presence::Unknown,
                None => Presence::Missing,
            }
        }
        _ => Presence::Unknown,
    }
}

/// The digested files below `sources` that differ from `commit`: changed,
/// deleted, or not in it. `sources` are directories (digested as
/// [`crate::cmd::repro::source_digest`] does) and single files; those outside
/// the repository containing `project` count as differing. `None` when git
/// cannot tell.
pub fn changes_since(project: &Path, sources: &[PathBuf], commit: &str) -> Option<Vec<PathBuf>> {
    let top = PathBuf::from(line(git(project).args(["rev-parse", "--show-toplevel"]))?);
    let mut changed = Vec::new();
    for source in sources {
        let source = std::fs::canonicalize(source).ok()?;
        let Ok(below) = source.strip_prefix(&top) else {
            changed.push(source);
            continue;
        };
        let spec = if below.as_os_str().is_empty() {
            Path::new(".")
        } else {
            below
        };
        let tracked = output(
            git(&top)
                .args(["--literal-pathspecs", "diff", "--name-only", "--no-renames"])
                .args(["--no-ext-diff", "-z", commit, "--"])
                .arg(spec),
        )?;
        // Without exclude options this lists ignored files too.
        let untracked = output(
            git(&top)
                .args(["--literal-pathspecs", "ls-files", "--others", "-z", "--"])
                .arg(spec),
        )?;
        for name in tracked
            .split(|b| *b == 0)
            .chain(untracked.split(|b| *b == 0))
        {
            if name.is_empty() {
                continue;
            }
            let path = top.join(String::from_utf8_lossy(name).as_ref());
            if source.is_file() || is_digested(&source, &path) {
                changed.push(path);
            }
        }
    }
    changed.sort();
    changed.dedup();
    Some(changed)
}

/// Clone the repository containing `project` into `into` (which must not
/// exist) at `commit`, and return the project's directory in the clone. The
/// clone is local: nothing is fetched from another host, no hook runs, and
/// submodules are not filled in.
pub fn clone_at(project: &Path, commit: &str, into: &Path) -> Result<PathBuf> {
    if !is_object_name(commit) {
        bail!("{commit:?} is not a git commit");
    }
    let ask = |what: &str| {
        line(git(project).args(["rev-parse", what]))
            .with_context(|| format!("{} is not in a git repository", project.display()))
    };
    let (top, prefix) = (ask("--show-toplevel")?, ask("--show-prefix")?);
    let run = |cmd: &mut Command| -> Result<()> {
        let out = cmd.output().context("running git")?;
        if !out.status.success() {
            bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(())
    };
    // The committed bytes, whatever line endings the user's git prefers.
    let plain = [
        "-c",
        "core.autocrlf=false",
        "-c",
        "core.hooksPath=/dev/null",
    ];
    let parent = into.parent().unwrap_or_else(|| Path::new("."));
    run(git(parent)
        .args(plain)
        .args(["clone", "--quiet", "--no-checkout", "--no-hardlinks", "--"])
        .arg(&top)
        .arg(into))?;
    run(git(into)
        .args(plain)
        .args(["checkout", "--quiet", "--detach", commit]))?;
    Ok(into.join(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    }

    fn write(p: &Path, text: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    #[test]
    fn changes_are_the_digested_files_that_differ_from_the_commit() {
        let d = tempfile::tempdir().unwrap();
        let top = std::fs::canonicalize(d.path()).unwrap();
        let project = top.join("a plugin");
        write(&project.join("src/lib.rs"), "one");
        write(&project.join(".gitignore"), "target/\n*.secret\n");
        write(&top.join("elsewhere/file"), "x");
        run(&top, &["init", "-q"]);
        run(&top, &["add", "-A"]);
        run(&top, &["commit", "-q", "-m", "one"]);
        let first = head_commit(&project).unwrap();
        let sources = [project.clone()];
        let names = |commit: &str| -> Vec<String> {
            changes_since(&project, &sources, commit)
                .unwrap()
                .iter()
                .map(|p| p.strip_prefix(&project).unwrap().display().to_string())
                .collect()
        };
        assert!(names(&first).is_empty());

        // Outside the source, and build output: not changes.
        write(&top.join("elsewhere/file"), "y");
        write(&project.join("target/junk"), "x");
        write(&project.join("dist/plugin.wasm.sig"), "x");
        write(&project.join("out/plugin.wasm.sig"), "x");
        assert!(names(&first).is_empty(), "{:?}", names(&first));

        // Modified, new, and ignored by git but covered by the digest.
        write(&project.join("src/lib.rs"), "two");
        write(&project.join("src/näw.rs"), "x");
        write(&project.join("k.secret"), "x");
        assert_eq!(names(&first), ["k.secret", "src/lib.rs", "src/näw.rs"]);

        // Committed: no change against the new commit, still one against the
        // first, and going back to the first content clears that too.
        std::fs::remove_file(project.join("k.secret")).unwrap();
        run(&top, &["add", "a plugin/src"]);
        run(&top, &["commit", "-q", "-m", "two"]);
        let second = head_commit(&project).unwrap();
        assert!(names(&second).is_empty());
        assert_eq!(names(&first), ["src/lib.rs", "src/näw.rs"]);
        std::fs::remove_file(project.join("src/näw.rs")).unwrap();
        assert_eq!(names(&second), ["src/näw.rs"]);

        // A source outside the repository is no part of any commit.
        let other = tempfile::tempdir().unwrap();
        let foreign = std::fs::canonicalize(other.path()).unwrap();
        assert_eq!(
            changes_since(&project, std::slice::from_ref(&foreign), &second),
            Some(vec![foreign])
        );
    }

    #[test]
    fn a_commit_is_present_missing_or_unknown() {
        let d = tempfile::tempdir().unwrap();
        let repo = d.path().join("repo");
        write(&repo.join("f"), "1");
        run(&repo, &["init", "-q"]);
        run(&repo, &["add", "-A"]);
        run(&repo, &["commit", "-q", "-m", "one"]);
        let first = head_commit(&repo).unwrap();
        run(&repo, &["commit", "-q", "--allow-empty", "-m", "two"]);
        assert_eq!(presence(&repo, &first), Presence::Present);
        assert_eq!(presence(&repo, &"0".repeat(40)), Presence::Missing);
        // Not an object name: never handed to git.
        for bad in ["HEAD", "--help", "", "abc"] {
            assert_eq!(presence(&repo, bad), Presence::Missing, "{bad}");
        }
        let url = format!("file://{}", std::fs::canonicalize(&repo).unwrap().display());
        run(d.path(), &["clone", "-q", "--depth", "1", &url, "shallow"]);
        assert_eq!(
            presence(&d.path().join("shallow"), &first),
            Presence::Unknown
        );
        let loose = tempfile::tempdir().unwrap();
        if head_commit(loose.path()).is_none() {
            assert_eq!(presence(loose.path(), &first), Presence::Unknown);
        }
    }
}
