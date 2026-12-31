//! The files a package build reads that are in neither the project nor a path
//! dependency nor the workspace files, and the crates that `[patch]` puts
//! into the build.
//!
//! Examples of such files are the target of `src/lib.rs` when that is a
//! symbolic link, `include_str!("../../notes.txt")`, the WIT that the SDK
//! reads from the crate next to it, and the workspace `Cargo.toml` from which
//! a path dependency inherits its version. They are found in the dependency
//! file that cargo writes next to the artifact, so a link that nothing reads
//! (`result`, `node_modules`) does not count. `provenance.json` has one digest
//! over all of them.
//!
//! # Not covered
//! Files that a build script reads without `cargo::rerun-if-changed`, that a
//! procedural macro reads without telling the compiler, or that a registry
//! crate reads. In a directory of the project that a build script names,
//! symbolic links and the subdirectories that the source digest leaves out; a
//! file in them that it names by itself is covered. Files in version-control directories (`.git/HEAD`) are left
//! out on purpose: they differ between two checkouts of one commit. Nothing is
//! compiled for a pre-built artifact, so only the manifests are looked at.

use std::collections::{BTreeSet, VecDeque};
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use sha2::{Digest as _, Sha256};

use crate::cmd::repro::{is_digested, is_vcs_name, source_digest, workspace_root};

/// The files that `dep_info` names: what cargo's `<artifact>.d` lists as the
/// inputs of the artifact. The build has set `build.dep-info-basedir` to its
/// target directory, so a relative path is build output and is left out.
pub fn read_dep_info(dep_info: &Path) -> Result<Vec<PathBuf>> {
    let text = std::fs::read_to_string(dep_info)
        .with_context(|| format!("reading {}", dep_info.display()))?;
    let mut files = Vec::new();
    // <artifact>: <input> <input> ...     A space in a path is written "\ ".
    for line in text.lines() {
        let (mut word, mut words) = (String::new(), Vec::new());
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\\' if chars.next_if_eq(&' ').is_some() => word.push(' '),
                ' ' => words.push(std::mem::take(&mut word)),
                c => word.push(c),
            }
        }
        words.push(word);
        files.extend(words.into_iter().skip(1).map(PathBuf::from));
    }
    files.retain(|f| f.is_absolute());
    Ok(files)
}

/// `path` without symbolic links, and the links that were on the way. The
/// directory of each link is itself free of links. `None` when it does not
/// exist.
pub fn resolve(path: &Path) -> Option<(PathBuf, Vec<PathBuf>)> {
    let path = std::path::absolute(path).ok()?;
    let owned = |p: &Path| -> Vec<OsString> {
        p.components()
            .map(|c| c.as_os_str().to_os_string())
            .collect()
    };
    let mut left: VecDeque<OsString> = owned(&path).into();
    let (mut at, mut links) = (PathBuf::new(), Vec::new());
    while let Some(part) = left.pop_front() {
        match Path::new(&part).components().next() {
            Some(Component::ParentDir) => {
                at.pop();
                continue;
            }
            Some(Component::CurDir) => continue,
            _ => {}
        }
        let next = at.join(&part);
        if !next.symlink_metadata().ok()?.is_symlink() {
            at = next;
            continue;
        }
        if links.len() == 64 {
            return None;
        }
        for part in owned(&std::fs::read_link(&next).ok()?).into_iter().rev() {
            left.push_front(part);
        }
        links.push(next);
    }
    Some((at, links))
}

/// The inputs that no other digest covers.
#[derive(Debug, Default)]
pub struct OtherInputs {
    /// Digest over their names (without directories) and content.
    pub digest: Option<String>,
    /// The files, and the symbolic links that lead to them.
    pub paths: Vec<PathBuf>,
}

/// Those of `inputs` that are neither covered by the [`source_digest`] of one
/// of the directories `dirs` nor one of `files`, nor below `built` (build
/// output). A file that is reached through a symbolic link inside `dirs` is
/// not covered, because the digests leave links out. All but `inputs` are
/// paths without links.
pub fn other_inputs(
    inputs: &[PathBuf],
    dirs: &[PathBuf],
    files: &[PathBuf],
    built: Option<&Path>,
) -> Result<OtherInputs> {
    let mut entries = BTreeSet::new();
    let mut paths = BTreeSet::new();
    for input in inputs {
        // cargo also lists files whose absence matters.
        let Some((real, links)) = resolve(input) else {
            continue;
        };
        // Covered for a directory: what is in it.
        let probe = if real.is_dir() {
            real.join("file")
        } else {
            real.clone()
        };
        let in_vcs_dir = real
            .ancestors()
            .filter(|a| !dirs.iter().any(|d| d.starts_with(a)))
            .any(is_vcs_name);
        let linked = links.iter().any(|l| dirs.iter().any(|d| l.starts_with(d)));
        let covered = dirs.iter().any(|d| is_digested(d, &probe)) && !linked;
        if covered
            || files.contains(&real)
            || in_vcs_dir
            || built.is_some_and(|b| real.starts_with(b))
        {
            continue;
        }
        let digest = if real.is_dir() {
            source_digest(&real)?
        } else {
            let bytes =
                std::fs::read(&real).with_context(|| format!("reading {}", real.display()))?;
            format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
        };
        // The place of the file depends on the checkout; its name does not,
        // unless it is a directory that holds the source, such as the
        // checkout itself.
        let name = input
            .file_name()
            .filter(|_| !dirs.iter().any(|d| d.starts_with(&real)))
            .map_or("..".into(), |n| n.to_string_lossy())
            .into_owned();
        entries.insert((name, digest));
        paths.insert(real);
        paths.extend(links);
    }
    if entries.is_empty() {
        return Ok(OtherInputs::default());
    }
    let mut h = Sha256::new();
    for (name, digest) in entries {
        h.update(format!("{name}\0{digest}\n"));
    }
    Ok(OtherInputs {
        digest: Some(format!("sha256:{}", hex::encode(h.finalize()))),
        paths: paths.into_iter().collect(),
    })
}

/// `path` without `.` and `..`, resolved as text, which is how cargo writes
/// the directories of path packages.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            c => out.push(c),
        }
    }
    out
}

/// The crates that `[patch]` and `[replace]` in the workspace manifest of
/// `project`, and `[patch]` and `paths` in the cargo configuration files of
/// the project (up to its workspace root), take from a directory, as
/// `(name, directory)`. cargo does not list them as dependencies of the
/// package. Entries that the build does not use are included.
pub fn replaced_dependencies(project: &Path) -> Result<Vec<(String, PathBuf)>> {
    let project = &std::path::absolute(project)
        .with_context(|| format!("resolving {}", project.display()))?;
    let root = workspace_root(project);
    let table = |file: &Path| -> toml::Table {
        std::fs::read_to_string(file)
            .ok()
            .and_then(|t| toml::from_str(&t).ok())
            .unwrap_or_default()
    };
    let mut docs = vec![(root.clone(), table(&root.join("Cargo.toml")))];
    let manifests = docs.len();
    for dir in project.ancestors() {
        if dir != project && !(project.starts_with(&root) && dir.starts_with(&root)) {
            break;
        }
        for name in [".cargo/config.toml", ".cargo/config"] {
            docs.push((dir.to_path_buf(), table(&dir.join(name))));
        }
    }
    let mut out = BTreeSet::new();
    for (i, (base, doc)) in docs.iter().enumerate() {
        let sub = |key: &str| doc.get(key).and_then(|t| t.as_table());
        // [patch.<registry>] <crate> = {..}, [replace] "<crate>:<version>" = {..}
        let patches = sub("patch").into_iter().flatten();
        let mut tables: Vec<&toml::Table> = patches.filter_map(|(_, t)| t.as_table()).collect();
        if i < manifests {
            tables.extend(sub("replace"));
        }
        for (key, dep) in tables.into_iter().flatten() {
            let field = |k: &str| dep.get(k).and_then(|v| v.as_str());
            if let Some(path) = field("path") {
                let name = key.rsplit('#').next().unwrap_or(key);
                let name = name.split([':', '@']).next().unwrap_or(name);
                let name = field("package").unwrap_or(name).to_owned();
                out.insert((name, normalize(&base.join(path))));
            }
        }
        let paths = doc.get("paths").and_then(|p| p.as_array());
        for path in paths.into_iter().flatten().filter_map(|p| p.as_str()) {
            let dir = normalize(&base.join(path));
            let manifest = table(&dir.join("Cargo.toml"));
            let name = manifest.get("package").and_then(|p| p.get("name"));
            let Some(name) = name.and_then(|n| n.as_str()) else {
                bail!(
                    "ENTANGLE-E0970: `paths` in the cargo configuration of {} names {}, which is \
                     not a package. Name the directory of each package.",
                    base.display(),
                    dir.display()
                );
            };
            out.insert((name.to_owned(), dir));
        }
    }
    Ok(out.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(p: &Path, text: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn dependency_files_are_read_as_cargo_writes_them() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("x.d");
        write(
            &file,
            "release/x\\ y.wasm: /a/src/lib.rs build/out/gen.rs /a/two\\ \\ words.txt\n",
        );
        assert_eq!(
            read_dep_info(&file).unwrap(),
            [
                PathBuf::from("/a/src/lib.rs"),
                PathBuf::from("/a/two  words.txt")
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn inputs_behind_links_or_outside_the_source_have_a_digest() {
        use std::os::unix::fs::symlink;
        let d = tempfile::tempdir().unwrap();
        let top = std::fs::canonicalize(d.path()).unwrap();
        let project = top.join("p");
        write(&project.join("src/lib.rs"), "");
        write(&project.join(".git/HEAD"), "x");
        write(&top.join("built/gen.rs"), "x");
        write(&top.join("common/a.rs"), "one");
        symlink("../../common", project.join("src/shared")).unwrap();
        let of = |inputs: &[&str]| {
            let inputs: Vec<PathBuf> = inputs.iter().map(|i| project.join(i)).collect();
            let built = top.join("built");
            other_inputs(&inputs, std::slice::from_ref(&project), &[], Some(&built)).unwrap()
        };
        let none = of(&[
            "src/lib.rs",
            "src/../src/lib.rs",
            ".git/HEAD",
            "../built/gen.rs",
            "../missing",
        ]);
        assert!(none.digest.is_none() && none.paths.is_empty(), "{none:?}");

        let outside = of(&["../common/a.rs"]);
        assert_eq!(outside.paths, [top.join("common/a.rs")]);
        let linked = of(&["src/shared/a.rs"]);
        assert_eq!(
            linked.paths,
            [top.join("common/a.rs"), project.join("src/shared")]
        );
        // The digest is over the content, not over the way to it.
        assert_eq!(linked.digest, outside.digest);
        assert!(of(&["../common"]).digest.is_some());
        write(&top.join("common/a.rs"), "two");
        assert_ne!(of(&["../common/a.rs"]).digest, outside.digest);

        // The directory that holds the project has no name of its own.
        let above = |checkout: &str, input: &str| {
            let project = top.join(checkout).join("p");
            write(&project.join("src/lib.rs"), "");
            other_inputs(&[project.join(input)], &[project], &[], None).unwrap()
        };
        let one = above("one", "..").digest;
        assert!(one.is_some());
        for (checkout, input) in [("two", ".."), ("two", "../../two"), ("one", "src/../..")] {
            assert_eq!(above(checkout, input).digest, one, "{checkout} {input}");
        }

        symlink("loop", top.join("loop")).unwrap();
        assert!(resolve(&top.join("loop/x")).is_none());
    }

    #[test]
    fn replaced_crates_are_found_in_every_place_cargo_reads() {
        let d = tempfile::tempdir().unwrap();
        let ws = std::path::absolute(d.path()).unwrap();
        write(
            &ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"m\"]\n[patch.crates-io]\na = { path = \"../a\" }\n\
             b2 = { path = \"b\", package = \"b\" }\ngit = { git = \"https://example.com/x\" }\n\
             [replace]\n\"c:1.0.0\" = { path = \"c\" }\n",
        );
        write(&ws.join("m/Cargo.toml"), "[package]\nname = \"m\"\n");
        write(
            &ws.join("m/.cargo/config.toml"),
            "paths = [\"d\"]\n[patch.crates-io]\ne = { path = \"../e\" }\n",
        );
        write(&ws.join("m/d/Cargo.toml"), "[package]\nname = \"dd\"\n");
        let found = replaced_dependencies(&ws.join("m")).unwrap();
        let want = [
            ("a", ws.parent().unwrap().join("a")),
            ("b", ws.join("b")),
            ("c", ws.join("c")),
            ("dd", ws.join("m/d")),
            ("e", ws.join("e")),
        ];
        assert_eq!(found, want.map(|(n, p)| (n.to_owned(), p)));
    }
}
