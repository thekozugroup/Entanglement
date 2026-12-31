//! What agent sessions keep in `~/.entangle/agent-host`, besides the audit
//! files and the approved servers:
//!
//! * `session-roots.json`: every directory in which sessions were started
//!   (`$ENTANGLE_SESSIONS_DIR` and `$XDG_RUNTIME_DIR` change it), so that
//!   `entangle agent host cleanup` and `entangle uninstall` find them all;
//! * `<agent>/<session>/original-mcp-config.json`: the user's MCP
//!   configuration as it was when the session started (spec §8.3);
//! * `config-files.json`: which file each agent's configuration leads to, see
//!   [`super::agent_config_file`];
//! * `writable-dirs.json`: every directory that a sandboxed agent could write,
//!   because a link there may be an agent's (see
//!   [`super::agent_sandbox::written_by_others`]);
//! * `agent-binaries.json`: the SHA-256 of each agent executable that was
//!   started (spec §8.5).

use anyhow::{Context, Result};
use entangle_agent_host::AgentSession;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Largest state file that is read.
const MAX_FILE: u64 = 1024 * 1024;

/// How long a copy of the original configuration is kept when its session
/// did not remove it.
const COPY_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 3600);

/// `~/.entangle/agent-host`.
pub(crate) fn dir() -> PathBuf {
    crate::config::entangle_dir().join("agent-host")
}

fn roots_file() -> PathBuf {
    dir().join("session-roots.json")
}

fn create_private(dir: &Path) -> Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)
        .with_context(|| format!("creating {}", dir.display()))
}

/// The value in `file`, the empty one when there is no such file.
pub(crate) fn load<T: serde::de::DeserializeOwned + Default>(file: &Path) -> Result<T> {
    let read = entangle_fsutil::read_state_file(file, MAX_FILE)
        .with_context(|| format!("reading {}", file.display()))?;
    match read {
        None => Ok(T::default()),
        Some(c) => serde_json::from_slice(&c.bytes)
            .with_context(|| format!("{} cannot be parsed", file.display())),
    }
}

/// Read `file`, change the value and write it back, under the file's lock.
pub(crate) fn update<T>(file: &Path, change: impl FnOnce(&mut T)) -> Result<()>
where
    T: serde::de::DeserializeOwned + serde::Serialize + Default,
{
    if let Some(parent) = file.parent() {
        create_private(parent)?;
    }
    let _lock = entangle_fsutil::FileLock::acquire(file)
        .with_context(|| format!("locking {}", file.display()))?;
    let mut value: T = load(file)?;
    change(&mut value);
    entangle_fsutil::write_private_atomically(file, &serde_json::to_vec_pretty(&value)?)
        .with_context(|| format!("writing {}", file.display()))
}

/// Remember that sessions are started in `root`. Roots that are gone are
/// forgotten.
pub(crate) fn record_session_root(root: &Path) -> Result<()> {
    record_root_in(&roots_file(), root)
}

fn record_root_in(file: &Path, root: &Path) -> Result<()> {
    let root = std::path::absolute(root).context("resolving the sessions directory")?;
    if load::<Vec<PathBuf>>(file)?.contains(&root) {
        return Ok(());
    }
    update(file, |roots: &mut Vec<PathBuf>| {
        roots.retain(|r| r.is_dir());
        if !roots.contains(&root) {
            roots.push(root);
        }
    })
}

/// Every directory that may hold session directories: the current one, the
/// default one and the recorded ones. A record that cannot be read is only
/// warned about: the uninstall has to go on without it.
pub(crate) fn session_roots() -> Vec<PathBuf> {
    let mut roots = vec![
        crate::cmd::agent::sessions_root(),
        crate::config::entangle_dir().join("sessions"),
    ];
    match load::<Vec<PathBuf>>(&roots_file()) {
        Ok(recorded) => roots.extend(recorded),
        Err(e) => eprintln!(
            "warning: {e:#}. Session directories in other places than {} and {} are not looked \
             at; delete the file to get rid of this warning",
            roots[0].display(),
            roots[1].display()
        ),
    }
    let mut out: Vec<PathBuf> = Vec::new();
    for r in roots {
        let r = std::path::absolute(&r).unwrap_or(r);
        if !out.contains(&r) {
            out.push(r);
        }
    }
    out
}

fn writable_file() -> PathBuf {
    dir().join("writable-dirs.json")
}

/// The directories that sandboxed agents of earlier sessions could write. A
/// list that cannot be read stops the session: without it links that an agent
/// made would be taken for the user's own.
pub(crate) fn writable_dirs() -> Result<Vec<PathBuf>> {
    load(&writable_file()).context(
        "ENTANGLE-E0681: cannot prepare the agent sandbox: the list of directories that agents \
         could write cannot be used",
    )
}

/// Remember that the agent of a session can write in `dirs`.
pub(crate) fn record_writable_dirs<'a>(dirs: impl Iterator<Item = &'a PathBuf>) -> Result<()> {
    record_writable_in(&writable_file(), dirs).context(
        "ENTANGLE-E0681: cannot prepare the agent sandbox: the directories that the agent can \
         write cannot be recorded",
    )
}

fn record_writable_in<'a>(file: &Path, dirs: impl Iterator<Item = &'a PathBuf>) -> Result<()> {
    let real = |d: &PathBuf| std::fs::canonicalize(d).unwrap_or_else(|_| d.clone());
    // Every session can write these.
    let always: Vec<PathBuf> = entangle_sandbox::agent::AGENT_TEMP_DIRS
        .iter()
        .map(|d| real(&PathBuf::from(d)))
        .collect();
    let covered = |by: &[PathBuf], d: &PathBuf| by.iter().any(|b| d.starts_with(b));
    let mut new: Vec<PathBuf> = dirs.map(real).filter(|d| !covered(&always, d)).collect();
    let known: Vec<PathBuf> = load(file)?;
    new.retain(|d| !covered(&known, d));
    if new.is_empty() {
        return Ok(());
    }
    // A directory that is gone is kept: it can be on a disk that is not mounted.
    update(file, |known: &mut Vec<PathBuf>| {
        for dir in new {
            if !covered(known, &dir) {
                known.retain(|k| !k.starts_with(&dir));
                known.push(dir);
            }
        }
    })
}

/// Agent name -> path of the executable -> SHA-256 of the file.
type Binaries = BTreeMap<String, BTreeMap<PathBuf, String>>;

/// Compare the executable `program` of `agent` with the digest recorded when
/// it was last started, and record the current one. Returns the notice to
/// print when it is not one the agent was started from before. It is no
/// refusal: agents update themselves.
pub(crate) fn check_agent_binary(agent: &str, program: &Path) -> Result<Option<String>> {
    check_binary_in(&dir().join("agent-binaries.json"), agent, program)
}

fn check_binary_in(file: &Path, agent: &str, program: &Path) -> Result<Option<String>> {
    use sha2::Digest as _;
    let path = std::fs::canonicalize(program)
        .with_context(|| format!("resolving {}", program.display()))?;
    let mut hasher = sha2::Sha256::new();
    std::fs::File::open(&path)
        .and_then(|mut f| std::io::copy(&mut f, &mut hasher))
        .with_context(|| format!("reading {}", path.display()))?;
    let now = hex::encode(hasher.finalize());

    let known: Binaries = load(file)?;
    let known = known.get(agent);
    let before = known.and_then(|k| k.get(&path)).cloned();
    if before.as_ref() == Some(&now) {
        return Ok(None);
    }
    let notice = match &before {
        Some(before) => Some(format!(
            "the {agent} executable {} changed since its last session (SHA-256 {before}, now \
             {now}). An update does this; if there was none, find out what did",
            path.display()
        )),
        None if known.is_some() => Some(format!(
            "{agent} is started from {} for the first time (SHA-256 {now})",
            path.display()
        )),
        None => None,
    };
    update(file, |all: &mut Binaries| {
        let paths = all.entry(agent.to_owned()).or_default();
        // An installer that puts each version in its own directory.
        paths.retain(|p, _| p.exists());
        paths.insert(path, now);
    })?;
    Ok(notice)
}

/// The copy of the user's original MCP configuration one session keeps.
pub(crate) struct OriginalCopy {
    dir: PathBuf,
    file: PathBuf,
}

impl OriginalCopy {
    /// Write the copy (mode 0600: a configuration can hold credentials).
    pub(crate) fn write(session: &AgentSession, session_id: &str) -> Result<Self> {
        let agent_dir = dir().join(session.agent());
        prune_copies(&agent_dir);
        let dir = agent_dir.join(session_id);
        create_private(&dir)?;
        let file = dir.join("original-mcp-config.json");
        entangle_fsutil::write_private_atomically(&file, &session.original_config()?)
            .with_context(|| format!("writing {}", file.display()))?;
        Ok(Self { dir, file })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.file
    }

    /// Delete the copy: the original is unchanged.
    pub(crate) fn remove(self) {
        if let Err(e) = std::fs::remove_dir_all(&self.dir) {
            eprintln!(
                "warning: the copy of the original MCP configuration {} could not be deleted: {e}",
                self.file.display()
            );
        }
    }
}

/// Delete copies older than [`COPY_MAX_AGE`]: of sessions that were killed,
/// or that found the original changed.
fn prune_copies(agent_dir: &Path) {
    let now = SystemTime::now();
    for entry in std::fs::read_dir(agent_dir).into_iter().flatten().flatten() {
        let is_session = entry.file_name().to_string_lossy().starts_with("sess-");
        let old = entry
            .path()
            .symlink_metadata()
            .and_then(|m| m.modified())
            .is_ok_and(|t| now.duration_since(t).is_ok_and(|age| age > COPY_MAX_AGE));
        if is_session && old {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roots_are_remembered_once_and_forgotten_when_gone() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("agent-host/session-roots.json");
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        let load_roots = |f: &Path| load::<Vec<PathBuf>>(f);
        assert!(load_roots(&file).unwrap().is_empty());
        for root in [&a, &b, &a] {
            record_root_in(&file, root).unwrap();
        }
        assert_eq!(load_roots(&file).unwrap(), [a.clone(), b.clone()]);
        std::fs::remove_dir(&a).unwrap();
        let c = dir.path().join("c");
        record_root_in(&file, &c).unwrap();
        assert_eq!(load_roots(&file).unwrap(), [b, c]);
        // A list that cannot be read is not taken for an empty one.
        std::fs::write(&file, "{").unwrap();
        assert!(load_roots(&file).is_err());
        assert!(record_root_in(&file, &a).is_err());
    }

    #[test]
    fn writable_directories_are_remembered_without_those_inside_others() {
        let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let base = std::fs::canonicalize(dir.path()).unwrap();
        let file = base.join("agent-host/writable-dirs.json");
        let (a, b, inner) = (base.join("a"), base.join("b"), base.join("a/inner"));
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::create_dir(&b).unwrap();
        let record = |dirs: &[&PathBuf]| {
            record_writable_in(&file, dirs.iter().copied()).unwrap();
            load::<Vec<PathBuf>>(&file).unwrap()
        };
        assert!(record(&[&PathBuf::from("/tmp")]).is_empty());
        assert!(!file.exists(), "every session can write /tmp");
        assert_eq!(record(&[&inner, &b]), [inner.clone(), b.clone()]);
        assert_eq!(record(&[&a]), [b.clone(), a.clone()]);
        // Also when it is gone.
        std::fs::remove_dir(&b).unwrap();
        assert_eq!(record(&[&inner, &a]), [b, a.clone()]);
        std::fs::write(&file, "{").unwrap();
        assert!(record_writable_in(&file, std::iter::once(&a)).is_err());
    }

    #[test]
    fn a_changed_agent_executable_is_reported_once() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("agent-binaries.json");
        let bin = dir.path().join("agent");
        let check = |bin: &Path| check_binary_in(&file, "codex", bin).unwrap();
        std::fs::write(&bin, "one").unwrap();
        assert_eq!(check(&bin), None, "the first start is only recorded");
        assert_eq!(check(&bin), None);
        std::fs::write(&bin, "two").unwrap();
        let notice = check(&bin).unwrap();
        // SHA-256 of "two".
        assert!(
            notice.contains("changed")
                && notice
                    .contains("3fc4ccfe745870e2c0d99f71f30ff0656c8dedd41cc1d7d3d376b0dbe685e2f3"),
            "{notice}"
        );
        assert_eq!(check(&bin), None);
        let other = dir.path().join("other");
        std::fs::write(&other, "two").unwrap();
        assert!(check(&other).unwrap().contains("first time"));
        assert_eq!(check(&other), None);
        assert_eq!(check(&bin), None, "both are known now");
    }

    #[test]
    fn only_old_copies_are_pruned() {
        let dir = tempfile::tempdir().unwrap();
        let old = SystemTime::now() - COPY_MAX_AGE - Duration::from_secs(60);
        for name in ["sess-new", "sess-old", "other-old"] {
            let d = dir.path().join(name);
            std::fs::create_dir(&d).unwrap();
            std::fs::write(d.join("f"), "x").unwrap();
            if name.ends_with("old") {
                let d = std::fs::File::open(&d).unwrap();
                d.set_modified(old).unwrap();
            }
        }
        prune_copies(dir.path());
        let mut left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        assert_eq!(left, ["other-old", "sess-new"]);
    }
}
