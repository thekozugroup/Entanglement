//! The configuration file whose text a session copies (spec §8.3).
//!
//! The session config holds more of the user's own configuration than its MCP
//! servers, and the agent can read it. The file can be in a directory that the
//! agent writes (`~/.codex`), so it may have become a symbolic link to a file
//! that the sandbox keeps from the agent. People do link their configuration
//! into a collection of dotfiles, so a link is accepted, once: the file it
//! leads to is recorded in `~/.entangle/agent-host/config-files.json`, which
//! the agent cannot reach, and another one needs the user's consent.

use std::collections::BTreeMap;
use std::fs::FileType;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context as _, Result};
use camino::Utf8Path;
use entangle_agent_host::{printable, CopiedFile, NamedFile};
use entangle_sandbox::agent::link_in;

use super::{agent_sandbox, agent_state};

/// Agent -> configuration file -> the file it leads to.
type Record = BTreeMap<String, BTreeMap<PathBuf, PathBuf>>;

fn record_path() -> PathBuf {
    agent_state::dir().join("config-files.json")
}

/// Ask before the text of a file is copied that the user has not seen as the
/// target of `copied`. `writable` are the directories agents can write,
/// `trusted` is `--trust-new-servers`.
pub(crate) fn confirm(
    agent: &str,
    copied: Option<&CopiedFile>,
    writable: &[PathBuf],
    trusted: bool,
    interactive: bool,
) -> Result<()> {
    let home = agent_sandbox::canonical_home();
    confirm_in(
        &record_path(),
        agent,
        copied,
        writable,
        home.as_deref(),
        |question| {
            if trusted {
                return Ok(true);
            }
            if !interactive {
                return Ok(false);
            }
            eprint!("{question} Use it? [y/N] ");
            let mut answer = String::new();
            std::io::stdin()
                .read_line(&mut answer)
                .context("reading the answer")?;
            Ok(matches!(
                answer.trim().to_ascii_lowercase().as_str(),
                "y" | "yes"
            ))
        },
    )
}

fn confirm_in(
    file: &Path,
    agent: &str,
    copied: Option<&CopiedFile>,
    writable: &[PathBuf],
    home: Option<&Path>,
    ask: impl FnOnce(&str) -> Result<bool>,
) -> Result<()> {
    let record: Record = agent_state::load(file)?;
    let known = record.get(agent);
    let link = copied.and_then(|c| link_in(c.path.as_std_path(), writable).map(|link| (c, link)));
    let mut accepted = None;
    if let Some((c, link)) = link {
        let target = c.target.as_std_path();
        let recorded = known.and_then(|k| k.get(c.path.as_std_path()));
        // The first session takes the configuration as it is, as for the MCP
        // servers, but not the user's keys.
        let first = known.is_none() && !agent_sandbox::holds_credentials(target, home);
        if recorded.is_none_or(|t| t != target) && !first {
            let question = format!(
                "The configuration of {agent} is read from {}, because {} is a symbolic link. \
                 {agent} could have made it in an earlier session, and it would get to read the \
                 file.",
                printable(c.target.as_str()),
                printable(&link.display().to_string())
            );
            if !ask(&question)? {
                bail!(
                    "ENTANGLE-E0684: {question} If the link is yours, run in a terminal and \
                     answer the prompt, or pass --trust-new-servers"
                );
            }
        }
        accepted = Some((c.path.clone().into_std_path_buf(), target.to_path_buf()));
    }
    let unchanged = known.is_some_and(|k| match &accepted {
        Some((path, target)) => k.get(path) == Some(target),
        None => true,
    });
    if unchanged {
        return Ok(());
    }
    // The agent is known from now on, also without a link.
    agent_state::update(file, |record: &mut Record| {
        record.entry(agent.to_owned()).or_default().extend(accepted);
    })
}

/// The file that `--config` names. The session goes by the kind found here:
/// where a regular file was, it reads nothing else.
///
/// `writable` gives the directories that agents can write. It is called only
/// when they matter.
pub(crate) fn named(
    path: &Utf8Path,
    writable: impl FnOnce() -> Result<Vec<PathBuf>>,
) -> Result<NamedFile<'_>> {
    // The adapters read a missing file as an empty one, which is right only
    // for the agent's own default files.
    let found = std::fs::metadata(path)
        .with_context(|| format!("reading --config {}", printable(path.as_str())))?;
    let special = !found.is_file();
    if special {
        check_special(path.as_std_path(), found.file_type(), writable)?;
    }
    Ok(NamedFile { path, special })
}

/// Refuse `path`, named with `--config`, when it leads to something other than
/// a regular file (`kind`) and an agent could have chosen that: it lies in one
/// of `writable`, the directories that agents can write, or a link in one of
/// them leads to it. A pipe has no file that [`confirm`] could compare with an
/// earlier session, and reading one can block for ever.
///
/// Open files of this process (`--config <(command)`) and `/dev/null` are not
/// the choice of an agent. Nothing is opened here.
fn check_special(
    path: &Path,
    kind: FileType,
    writable: impl FnOnce() -> Result<Vec<PathBuf>>,
) -> Result<()> {
    let path = std::path::absolute(path).context("resolving the path of --config")?;
    if is_open_file(&path) {
        return Ok(());
    }
    let writable = writable()?;
    let place = if let Some(link) = link_in(&path, &writable) {
        format!(
            "{} is a symbolic link in a directory that agents can write",
            link.display()
        )
    } else {
        // A pipe in /proc has no path that can be resolved.
        let real = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        let inside = writable.iter().any(|dir| {
            real.starts_with(std::fs::canonicalize(dir).unwrap_or_else(|_| dir.clone()))
        });
        if !inside || real == Path::new("/dev/null") {
            return Ok(());
        }
        format!("{} is in a directory that agents can write", real.display())
    };
    bail!(
        "ENTANGLE-E0684: --config {} leads to {}, not to a regular file, and {}. An agent could \
         have put it there in an earlier session. Look at it, then put a regular file in its \
         place. If it is yours, name a file in another directory, or pass what it holds with \
         --config <(cat FILE)",
        printable(&path.display().to_string()),
        kind_of(kind),
        printable(&place),
    )
}

/// Whether `path` names a file that this process was started with.
fn is_open_file(path: &Path) -> bool {
    let number = |name: &std::ffi::OsStr| {
        name.to_str()
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    };
    path == Path::new("/dev/stdin")
        || ["/dev/fd", "/proc/self/fd"]
            .iter()
            .any(|dir| path.parent() == Some(Path::new(dir)))
            && path.file_name().is_some_and(number)
}

fn kind_of(kind: FileType) -> &'static str {
    use std::os::unix::fs::FileTypeExt as _;
    if kind.is_fifo() {
        "a pipe"
    } else if kind.is_dir() {
        "a directory"
    } else if kind.is_socket() {
        "a socket"
    } else {
        "a device"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use camino::Utf8PathBuf;

    /// Something else than a file is read only where no agent can put it.
    #[test]
    fn a_special_file_that_an_agent_can_choose_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let (project, own) = (base.join("project"), base.join("own"));
        for d in [&project, &own] {
            std::fs::create_dir(d).unwrap();
            let made = std::process::Command::new("mkfifo")
                .arg(d.join("fifo"))
                .status();
            assert!(made.unwrap().success());
        }
        let link = |target: &Path, link: PathBuf| {
            std::os::unix::fs::symlink(target, link).unwrap();
        };
        link(&own.join("fifo"), project.join("to-own"));
        link(Path::new("/dev/zero"), project.join("to-zero"));
        link(Path::new("/dev/fd/0"), project.join("to-stdin"));
        link(&project.join("fifo"), own.join("to-project"));
        link(&own.join("fifo"), own.join("to-own"));
        let writable = [project.clone(), "/dev/null".into(), "/dev/shm".into()];
        let check = |path: &Path| {
            // The kind of an open file depends on how the test was started.
            let kind = std::fs::metadata(path).unwrap().file_type();
            check_special(path, kind, || Ok(writable.to_vec())).map_err(|e| e.to_string())
        };
        for (path, kind) in [
            (project.join("fifo"), "a pipe"),
            (project.join("to-own"), "a pipe"),
            (project.join("to-zero"), "a device"),
            (project.join("to-stdin"), ""),
            (own.join("to-project"), "a pipe"),
            (project.clone(), "a directory"),
        ] {
            let e = check(&path).unwrap_err();
            assert!(e.starts_with("ENTANGLE-E0684"), "{e}");
            assert!(e.contains(kind) && e.contains("agents can write"), "{e}");
        }
        for path in [own.join("fifo"), own.join("to-own")] {
            assert_eq!(check(&path), Ok(()));
        }
        for path in ["/dev/fd/0", "/dev/stdin", "/dev/null", "/dev/zero"] {
            assert_eq!(check(Path::new(path)), Ok(()), "{path}");
        }
        // Not a number: it leads out of the directory of the open files.
        assert!(!is_open_file(Path::new("/dev/fd/..")));
        assert!(!is_open_file(Path::new("/dev/fd/0/fifo")));
    }

    #[test]
    fn a_name_with_a_line_feed_does_not_begin_a_line_of_the_question() {
        let dir = tempfile::tempdir().unwrap();
        let base = Utf8PathBuf::from_path_buf(std::fs::canonicalize(dir.path()).unwrap()).unwrap();
        let (link, target) = (base.join("a\nlink"), base.join("a\ntarget"));
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let copied = CopiedFile { path: link, target };
        let file = base.join("record.json");
        let writable = [base.clone().into_std_path_buf()];
        let confirm = |copied, ask: fn(&str) -> Result<bool>| {
            confirm_in(file.as_std_path(), "codex", copied, &writable, None, ask)
        };
        confirm(None, |_| panic!("nothing to ask")).unwrap();
        let err = confirm(Some(&copied), |_| Ok(false)).unwrap_err();
        let err = err.to_string();
        assert!(
            err.contains(r"a\ntarget, because") && err.contains(r"a\nlink is"),
            "{err}"
        );
        assert!(!err.contains('\n'), "{err}");
    }

    /// The kind is decided once: what takes the place of a regular file after
    /// the check is not read, and the session does not wait for it.
    #[test]
    fn a_pipe_in_place_of_the_checked_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = Utf8Path::from_path(dir.path()).unwrap().join("servers");
        for agent in ["claude-code", "codex", "opencode"] {
            std::fs::write(&path, "").unwrap();
            let file = named(&path, || panic!("not needed for a regular file")).unwrap();
            assert!(!file.special);
            std::fs::remove_file(&path).unwrap();
            let made = std::process::Command::new("mkfifo").arg(&path).status();
            assert!(made.unwrap().success());
            let adapter = entangle_agent_host::find_adapter(agent).unwrap();
            let session = entangle_agent_host::AgentSession::with_source(adapter, Some(file));
            let err = session.err().unwrap().to_string();
            assert!(err.contains("is not a regular file"), "{agent}: {err}");
            std::fs::remove_file(&path).unwrap();
        }
        let null = named("/dev/null".into(), || Ok(Vec::new())).unwrap();
        assert!(null.special);
    }

    #[test]
    fn a_link_to_another_file_needs_consent() {
        let dir = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let record = base.join("record/config-files.json");
        let home = base.join("home");
        let state = home.join(".codex");
        for d in [".codex", ".cargo", "dotfiles", ".ssh"] {
            std::fs::create_dir_all(home.join(d)).unwrap();
        }
        for f in [
            "dotfiles/codex.toml",
            "other.toml",
            ".cargo/credentials.toml",
        ] {
            std::fs::write(home.join(f), "x = 1").unwrap();
        }
        let config = state.join("config.toml");
        let link = |target: &str| {
            let _ = std::fs::remove_file(&config);
            std::os::unix::fs::symlink(home.join(target), &config).unwrap();
        };
        // Whether the session goes on, and whether the user was asked.
        let run = |record: &Path, agent: &str, answer: bool| {
            let copied = config.exists().then(|| CopiedFile {
                path: config.clone().try_into().unwrap(),
                target: std::fs::canonicalize(&config).unwrap().try_into().unwrap(),
            });
            let asked = std::cell::Cell::new(false);
            let writable = [state.clone()];
            let result = confirm_in(
                record,
                agent,
                copied.as_ref(),
                &writable,
                Some(&home),
                |_| {
                    asked.set(true);
                    Ok(answer)
                },
            );
            if let Err(e) = &result {
                assert!(e.to_string().starts_with("ENTANGLE-E0684"), "{e}");
            }
            (result.is_ok(), asked.get())
        };

        // A plain file, then a link that appears later.
        std::fs::write(&config, "x = 1").unwrap();
        assert_eq!(run(&record, "codex", false), (true, false));
        link("other.toml");
        assert_eq!(run(&record, "codex", false), (false, true));
        assert_eq!(run(&record, "codex", true), (true, true));
        assert_eq!(run(&record, "codex", false), (true, false), "recorded");
        link(".cargo/credentials.toml");
        assert_eq!(run(&record, "codex", false), (false, true));

        // The user's dotfiles in the first session; keys not even then.
        link("dotfiles/codex.toml");
        assert_eq!(run(&record, "first", false), (true, false));
        assert_eq!(run(&record, "first", false), (true, false));
        link("other.toml");
        assert_eq!(run(&record, "first", false), (false, true));
        link(".cargo/credentials.toml");
        assert_eq!(run(&record, "second", false), (false, true));

        // An agent that had no configuration is known too.
        std::fs::remove_file(&config).unwrap();
        assert_eq!(run(&record, "third", false), (true, false));
        link("other.toml");
        assert_eq!(run(&record, "third", false), (false, true));
    }
}
