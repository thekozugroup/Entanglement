//! The git facts in `provenance.json`: which commit a package was built
//! from, and whether the source was exactly that commit.
//!
//! "The source" is the set of files the recorded digests cover (the project,
//! its path dependencies and the workspace files that apply to it), so a
//! build output next to the source does not count as a change, and a file
//! that git ignores but the digest covers does.
//!
//! The files on disk are compared with the objects of the commit, byte for
//! byte, as the digests are. The repository's index is not read, because its
//! entries can hide a change, and no filter or line-ending conversion is
//! applied. A file that a checkout converts (`eol=crlf`, Git LFS) therefore
//! counts as changed. So does every file in a submodule: the commit names the
//! submodule's commit, not its files.
//!
//! # Not covered
//! The objects of the repository are trusted to have the content that their
//! names promise. Verify against a repository that you cloned yourself.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

use crate::cmd::repro::{digested_files, is_digested};

/// A `git` process for the repository containing `dir`, independent of the
/// variables a git hook sets for its own repository. Settings of the
/// repository that would start other programs are switched off, and no
/// transport may be used: a partial clone would otherwise fetch objects that
/// are asked for, with programs that its configuration names.
fn git(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("--no-pager")
        .arg("-C")
        .arg(dir)
        .args(["-c", "core.fsmonitor=false"]);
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
        // `refs/replace/` can put other content under the name of a commit.
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        // Older versions of git do not know GIT_NO_LAZY_FETCH.
        .env("GIT_ALLOW_PROTOCOL", "none");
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

/// A file or symbolic link in a commit.
struct TreeEntry {
    link: bool,
    id: String,
}

/// Every file and link of `commit`, by its path below `top`. A submodule is
/// left out.
fn tree(top: &Path, commit: &str) -> Option<BTreeMap<PathBuf, TreeEntry>> {
    let listing = output(git(top).args(["ls-tree", "-r", "-z", "--full-tree", commit]))?;
    let mut out = BTreeMap::new();
    for entry in listing.split(|b| *b == 0).filter(|e| !e.is_empty()) {
        // <mode> <type> <object>\t<path>
        let tab = entry.iter().position(|b| *b == b'\t')?;
        let mut fields = std::str::from_utf8(&entry[..tab]).ok()?.split(' ');
        let (mode, kind, id) = (fields.next()?, fields.next()?, fields.next()?);
        if kind == "blob" {
            let entry_path = path_from_git(&entry[tab + 1..]);
            let link = mode == "120000";
            let id = id.to_owned();
            out.insert(entry_path, TreeEntry { link, id });
        }
    }
    Some(out)
}

#[cfg(unix)]
fn path_from_git(name: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt as _;
    PathBuf::from(OsStr::from_bytes(name))
}

#[cfg(not(unix))]
fn path_from_git(name: &[u8]) -> PathBuf {
    PathBuf::from(String::from_utf8_lossy(name).into_owned())
}

/// The object names git gives to the bytes of `files`.
fn file_ids(top: &Path, files: &[&Path]) -> Option<Vec<String>> {
    let mut ids = Vec::with_capacity(files.len());
    // In groups, because the length of a command line is limited.
    for group in files.chunks(64) {
        let mut cmd = git(top);
        cmd.args(["hash-object", "--no-filters", "--"]).args(group);
        ids.extend(line(&mut cmd)?.lines().map(str::to_owned));
    }
    (ids.len() == files.len()).then_some(ids)
}

/// The object name git gives to a symbolic link with the text `target`.
fn link_id(top: &Path, target: &Path) -> Option<String> {
    let mut child = git(top)
        .args(["hash-object", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let written = child
        .stdin
        .take()?
        .write_all(target.as_os_str().as_encoded_bytes());
    let out = child.wait_with_output().ok()?;
    written.ok()?;
    let id = out.status.success().then_some(out.stdout)?;
    Some(String::from_utf8(id).ok()?.trim_end().to_owned())
}

/// The files of `sources` that differ from `commit`: changed, deleted, or not
/// in it. A source is a directory (its digested files count, see
/// [`crate::cmd::repro::source_digest`]), a file, or a symbolic link (its
/// target path counts). Files outside the repository containing `project`
/// differ; links outside it are where the checkout is and do not count.
/// `None` when git cannot tell.
pub fn changes_since(project: &Path, sources: &[PathBuf], commit: &str) -> Option<Vec<PathBuf>> {
    let top = PathBuf::from(line(git(project).args(["rev-parse", "--show-toplevel"]))?);
    let tree = tree(&top, commit)?;
    let mut changed = BTreeSet::new();
    // Files that the commit has too, and the object it has for them.
    let mut compare: BTreeMap<PathBuf, &str> = BTreeMap::new();
    for source in sources {
        if source.is_symlink() {
            let Ok(below) = source.strip_prefix(&top) else {
                continue;
            };
            let id = link_id(&top, &std::fs::read_link(source).ok()?)?;
            if !tree.get(below).is_some_and(|e| e.link && e.id == id) {
                changed.insert(source.clone());
            }
            continue;
        }
        let source = std::fs::canonicalize(source).ok()?;
        let Ok(below) = source.strip_prefix(&top) else {
            changed.insert(source);
            continue;
        };
        let files: BTreeSet<PathBuf> = if source.is_dir() {
            let found = digested_files(&source).ok()?;
            found.iter().map(|f| source.join(f)).collect()
        } else {
            [source.clone()].into()
        };
        if source.is_dir() {
            changed.extend(
                tree.iter()
                    .filter(|(path, entry)| !entry.link && path.starts_with(below))
                    .map(|(path, _)| top.join(path))
                    .filter(|path| is_digested(&source, path) && !files.contains(path)),
            );
        }
        for file in files {
            match file.strip_prefix(&top).ok().and_then(|f| tree.get(f)) {
                Some(entry) if !entry.link => {
                    compare.insert(file, &entry.id);
                }
                _ => {
                    changed.insert(file);
                }
            }
        }
    }
    let files: Vec<&Path> = compare.keys().map(PathBuf::as_path).collect();
    let ids = file_ids(&top, &files)?;
    for ((file, committed), id) in compare.iter().zip(ids) {
        if *committed != id {
            changed.insert(file.clone());
        }
    }
    Some(changed.into_iter().collect())
}

/// `true` when a branch, a tag or the checked-out commit of the repository
/// containing `dir` leads to `commit`. An object that was only fetched, such
/// as the head of a pull request, is in the repository without that.
fn is_reachable(dir: &Path, commit: &str) -> bool {
    let contains = format!("--contains={commit}");
    line(
        git(dir)
            .args(["for-each-ref", "--count=1", "--format=%(refname)"])
            .arg(contains)
            .args(["refs/heads", "refs/remotes", "refs/tags"]),
    )
    .is_some_and(|name| !name.is_empty())
        || output(git(dir).args(["merge-base", "--is-ancestor", commit, "HEAD"])).is_some()
}

/// Clone the repository containing `project` into `into` (which must not
/// exist) at `commit`, and return the project's directory in the clone. The
/// clone is local: nothing is fetched from another host, no hook runs, and
/// submodules are not filled in. `commit` must be one that a branch, a tag or
/// `HEAD` leads to: the caller builds it, which runs its code.
pub fn clone_at(project: &Path, commit: &str, into: &Path) -> Result<PathBuf> {
    if !is_object_name(commit) {
        bail!("{commit:?} is not a git commit");
    }
    let ask = |what: &str| {
        line(git(project).args(["rev-parse", what]))
            .with_context(|| format!("{} is not in a git repository", project.display()))
    };
    let (top, prefix) = (ask("--show-toplevel")?, ask("--show-prefix")?);
    if presence(project, commit) == Presence::Present && !is_reachable(project, commit) {
        bail!("the repository has the commit, but no branch or tag that contains it");
    }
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
        .env("GIT_ALLOW_PROTOCOL", "file")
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

    /// A repository with one committed file, `f` = "one".
    fn repo(dir: &Path) -> (PathBuf, String) {
        write(&dir.join("f"), "one");
        let top = std::fs::canonicalize(dir).unwrap();
        run(&top, &["init", "-q"]);
        run(&top, &["add", "-A"]);
        run(&top, &["commit", "-q", "-m", "one"]);
        let commit = head_commit(&top).unwrap();
        (top, commit)
    }

    #[test]
    fn the_index_and_replaced_objects_do_not_hide_a_change() {
        let d = tempfile::tempdir().unwrap();
        let (top, first) = repo(d.path());
        let changed = || changes_since(&top, std::slice::from_ref(&top), &first).unwrap();
        assert!(changed().is_empty());
        write(&top.join("f"), "two");
        assert_eq!(changed(), [top.join("f")]);
        for bit in ["assume-unchanged", "skip-worktree"] {
            run(&top, &["update-index", &format!("--{bit}"), "f"]);
            assert_eq!(changed(), [top.join("f")], "{bit}");
            run(&top, &["update-index", &format!("--no-{bit}"), "f"]);
        }
        run(&top, &["commit", "-q", "-am", "two"]);
        run(&top, &["replace", &first, "HEAD"]);
        assert_eq!(changed(), [top.join("f")]);
    }

    #[test]
    fn files_of_a_submodule_are_not_files_of_the_commit() {
        let d = tempfile::tempdir().unwrap();
        repo(&d.path().join("made"));
        let (top, _) = repo(&d.path().join("outer"));
        let url = d.path().join("made").display().to_string();
        let add = ["-c", "protocol.file.allow=always", "submodule", "--quiet"];
        run(&top, &[&add[..], &["add", &url, "vendor"]].concat());
        run(&top, &["commit", "-q", "-m", "vendor"]);
        let commit = head_commit(&top).unwrap();
        let sources = [top.join("vendor")];
        assert_eq!(
            changes_since(&top, &sources, &commit).unwrap(),
            [top.join("vendor/f")]
        );
    }

    #[cfg(unix)]
    #[test]
    fn links_count_only_where_they_are_named_as_a_source() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().unwrap();
        let (top, _) = repo(d.path());
        symlink("f", top.join("link")).unwrap();
        run(&top, &["add", "-A"]);
        run(&top, &["commit", "-q", "-m", "link"]);
        let commit = head_commit(&top).unwrap();
        let changed = |sources: &[PathBuf]| changes_since(&top, sources, &commit).unwrap();
        // Not in the commit, and not covered by the digest either.
        symlink("/nonexistent", top.join("result")).unwrap();
        assert!(changed(std::slice::from_ref(&top)).is_empty());
        assert!(changed(&[top.join("link")]).is_empty());
        assert_eq!(changed(&[top.join("result")]), [top.join("result")]);
        // Another target, and a link in the place of a committed file.
        std::fs::remove_file(top.join("link")).unwrap();
        symlink("g", top.join("link")).unwrap();
        assert_eq!(changed(&[top.join("link")]), [top.join("link")]);
        std::fs::rename(top.join("f"), top.join("g")).unwrap();
        symlink("g", top.join("f")).unwrap();
        assert_eq!(
            changed(std::slice::from_ref(&top)),
            [top.join("f"), top.join("g")]
        );
    }

    #[test]
    fn only_a_commit_with_a_branch_or_tag_is_cloned() {
        let d = tempfile::tempdir().unwrap();
        let (top, first) = repo(&d.path().join("repo"));
        run(&top, &["checkout", "-q", "-b", "side"]);
        run(&top, &["commit", "-q", "--allow-empty", "-m", "side"]);
        let side = head_commit(&top).unwrap();
        let clone = |commit: &str, into: &str| clone_at(&top, commit, &d.path().join(into));
        clone(&side, "a").unwrap();
        run(&top, &["checkout", "-q", "--detach", &first]);
        run(&top, &["branch", "-q", "-D", "side"]);
        let e = clone(&side, "b").unwrap_err().to_string();
        assert!(e.contains("no branch or tag"), "{e}");
        clone(&first, "c").unwrap();
        run(&top, &["tag", "kept", &side]);
        clone(&side, "d").unwrap();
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
