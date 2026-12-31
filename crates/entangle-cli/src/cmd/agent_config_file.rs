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
use std::path::{Path, PathBuf};

use anyhow::{bail, Context as _, Result};
use entangle_agent_host::CopiedFile;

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
    let link = copied.and_then(|c| {
        entangle_sandbox::agent::link_in(c.path.as_std_path(), writable).map(|link| (c, link))
    });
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
                c.target,
                link.display()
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

#[cfg(test)]
mod tests {
    use super::*;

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
