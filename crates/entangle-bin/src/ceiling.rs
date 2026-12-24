//! Saving `[security] max_tier_allowed` in `config.toml` (spec §9.4.1).
//!
//! The process that owns the ceiling writes the file: the daemon while it
//! runs, before it applies a new ceiling, so that a crash or a restart cannot
//! bring the old one back; the CLI while no daemon runs. Both use these
//! functions. They take the file's lock ([`entangle_fsutil::FileLock`]),
//! and change only the keys named.
//!
//! These functions block. Call them on a blocking thread from async code.

use crate::config::Config;
use crate::configedit::ConfigDoc;
use anyhow::{bail, Context as _, Result};
use entangle_fsutil::FileLock;
use entangle_types::tier::Tier;
use std::path::Path;
use std::time::{Duration, Instant};

/// How long a change waits for another process that holds the file's lock.
pub const LOCK_WAIT: Duration = Duration::from_secs(5);

/// Set the ceiling to `new` and add `disabled` to `[plugins] disabled`, for
/// a running daemon: the file must be one it can start with again, or the new
/// ceiling would not hold. Returns whether the file changed. On an error it did
/// not.
pub fn save(path: &Path, new: Tier, disabled: &[String], wait: Duration) -> Result<bool> {
    edit(path, wait, check, |doc| set_both(doc, new, disabled))
}

/// [`save`] while no daemon runs: other sections of the file are not
/// checked, because nothing depends on them yet.
pub fn save_stopped(path: &Path, new: Tier, disabled: &[String], wait: Duration) -> Result<bool> {
    edit(path, wait, |_| Ok(()), |doc| set_both(doc, new, disabled))
}

/// Put `current` back if the file holds `requested`: the operator edited
/// the file and then cancelled the lowering. A file that holds something else
/// by now is left alone. Returns whether the file changed.
pub fn revert(path: &Path, requested: Tier, current: Tier, wait: Duration) -> Result<bool> {
    edit(path, wait, check, |doc| {
        if doc.get_int("security", "max_tier_allowed") == Some(i64::from(requested as u8)) {
            set(doc, current)?;
        }
        Ok(())
    })
}

fn set_both(doc: &mut ConfigDoc, new: Tier, disabled: &[String]) -> Result<()> {
    set(doc, new)?;
    for id in disabled {
        doc.add_to_str_array("plugins", "disabled", id)?;
    }
    Ok(())
}

/// What the daemon checks when it reads the file at its start.
fn check(text: &str) -> Result<()> {
    toml::from_str::<Config>(text)
        .map_err(anyhow::Error::from)
        .and_then(|cfg| cfg.validate())
        .context("the daemon would refuse to start with it; run `entangle config validate`")
}

fn set(doc: &mut ConfigDoc, tier: Tier) -> Result<()> {
    let value = i64::from(tier as u8);
    if doc.get_int("security", "max_tier_allowed") == Some(value) {
        return Ok(());
    }
    doc.set_int("security", "max_tier_allowed", value)
}

fn edit(
    path: &Path,
    wait: Duration,
    check: impl Fn(&str) -> Result<()>,
    change: impl Fn(&mut ConfigDoc) -> Result<()>,
) -> Result<bool> {
    let _lock = lock(path, wait)?;
    let mut doc = ConfigDoc::load(path)?;
    let before = doc.to_text();
    change(&mut doc)?;
    let after = doc.to_text();
    if after == before {
        return Ok(false);
    }
    check(&after).with_context(|| format!("checking {}", path.display()))?;
    doc.save(path)?;
    Ok(true)
}

fn lock(path: &Path, wait: Duration) -> Result<FileLock> {
    let deadline = Instant::now() + wait;
    loop {
        let held =
            FileLock::try_acquire(path).with_context(|| format!("locking {}", path.display()))?;
        if let Some(lock) = held {
            return Ok(lock);
        }
        if Instant::now() >= deadline {
            bail!("another process is changing {}", path.display());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(text: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, text).unwrap();
        (dir, path)
    }

    fn read(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap()
    }

    #[test]
    fn save_changes_only_the_ceiling_and_the_disabled_list() {
        let (_dir, path) = file("# mine\n[security]\nmax_tier_allowed = 5 # cap\n");
        let id = ["ab/x@0.1.0".to_owned()];
        assert!(save(&path, Tier::Networked, &id, LOCK_WAIT).unwrap());
        let text = read(&path);
        assert!(
            text.starts_with("# mine\n[security]\nmax_tier_allowed = 3 # cap\n"),
            "{text}"
        );
        let cfg: Config = toml::from_str(&text).unwrap();
        assert_eq!(cfg.plugins.disabled, id);
        // Nothing left to change.
        assert!(!save(&path, Tier::Networked, &id, LOCK_WAIT).unwrap());
        assert_eq!(read(&path), text);
    }

    #[test]
    fn a_file_that_does_not_exist_is_created() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/config.toml");
        assert!(save(&path, Tier::Sandboxed, &[], LOCK_WAIT).unwrap());
        let cfg = crate::config::load_config(&path).unwrap();
        assert_eq!(cfg.security.max_tier_allowed, Tier::Sandboxed);
    }

    /// The new ceiling must hold after a restart, so it is not written into
    /// a file the daemon would refuse to start with.
    #[test]
    fn a_file_the_daemon_would_refuse_is_left_alone() {
        for text in [
            "[security]\nmax_tier_allowed = 5\ntypo = 1\n",
            "[logs]\ncapture_level = \"loud\"\n",
            "security = { max_tier_allowed = 5 }\n",
            "[security\n",
        ] {
            let (_dir, path) = file(text);
            save(&path, Tier::Networked, &[], LOCK_WAIT).unwrap_err();
            assert_eq!(read(&path), text);
        }
        let (_dir, path) = file("[later]\nkey = 1\n");
        assert!(save_stopped(&path, Tier::Networked, &[], LOCK_WAIT).unwrap());
        assert!(read(&path).contains("max_tier_allowed = 3"));
    }

    #[test]
    fn a_change_waits_for_the_lock_and_gives_up_in_time() {
        let (_dir, path) = file("");
        let held = FileLock::acquire(&path).unwrap();
        let err = save(&path, Tier::Networked, &[], Duration::from_millis(50)).unwrap_err();
        assert!(err.to_string().contains("another process"), "{err}");
        assert_eq!(read(&path), "");
        let (p, writer) = (path.clone(), std::time::Duration::from_secs(30));
        let waiting = std::thread::spawn(move || save(&p, Tier::Networked, &[], writer));
        drop(held);
        assert!(waiting.join().unwrap().unwrap());
    }

    #[test]
    fn revert_undoes_the_edit_and_nothing_newer() {
        let (_dir, path) = file("[security]\nmax_tier_allowed = 3\n");
        assert!(revert(&path, Tier::Networked, Tier::Native, LOCK_WAIT).unwrap());
        assert_eq!(read(&path), "[security]\nmax_tier_allowed = 5\n");
        // The operator wrote another value meanwhile.
        std::fs::write(&path, "[security]\nmax_tier_allowed = 4\n").unwrap();
        assert!(!revert(&path, Tier::Networked, Tier::Native, LOCK_WAIT).unwrap());
        assert_eq!(read(&path), "[security]\nmax_tier_allowed = 4\n");
    }
}
