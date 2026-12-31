//! The durable operator trail `~/.entangle/audit.log`: changes of the tier
//! ceiling (spec §9.4.1), one JSON object per line, mode `0600`.
//!
//! The process that saves a new ceiling (see [`crate::ceiling`]) records it
//! here at once, before running calls are waited for: the daemon while it
//! runs, the CLI while no daemon runs. What became of the running calls
//! follows as a second record. A ceiling that was changed in `config.toml`
//! in another way is recorded when a daemon starts with it.
//!
//! These functions block. Call them on a blocking thread from async code.

use anyhow::{Context as _, Result};
use entangle_rpc::methods::{AffectedPlugin, PluginDrain};
use entangle_types::tier::Tier;
use serde_json::{json, Value};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// File name of the trail inside the config directory.
pub const FILE: &str = "audit.log";

const LOWERED: &str = "ENTANGLE-I0215";
const RAISED: &str = "ENTANGLE-I0217";

/// One record.
#[derive(Clone, Debug)]
pub struct Entry {
    /// Its `ENTANGLE-…` code.
    pub code: &'static str,
    /// What happened.
    pub message: &'static str,
    /// The other fields (a JSON object).
    pub fields: Value,
}

/// Where the trail of the config directory `dir` is.
pub fn path_in(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

/// Append `entries` to the trail in `dir`, all with one write.
pub fn append(dir: &Path, entries: &[Entry]) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut text = String::new();
    for entry in entries {
        let mut line = json!({ "ts_unix": ts, "code": entry.code, "message": entry.message });
        if let (Some(line), Some(fields)) = (line.as_object_mut(), entry.fields.as_object()) {
            line.extend(fields.clone());
        }
        text.push_str(&line.to_string());
        text.push('\n');
    }
    std::fs::create_dir_all(dir)?;
    let path = path_in(dir);
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&path)
        .with_context(|| format!("opening audit log {}", path.display()))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_data())
        .with_context(|| format!("writing audit log {}", path.display()))
}

/// Record that the ceiling changed from `old` to `new`: `ENTANGLE-W0214` for
/// each plugin that is unloaded and disabled, then `ENTANGLE-I0215`, or
/// `ENTANGLE-I0217` for a raise. Entries of `affected` marked `draining` are
/// versions that are not loaded any more but still run calls. A change that
/// changes nothing is not recorded.
pub fn ceiling_changed(
    dir: &Path,
    old: u8,
    new: u8,
    affected: &[AffectedPlugin],
    applied_to: &str,
) -> Result<()> {
    if old == new && affected.is_empty() {
        return Ok(());
    }
    let (draining, unloaded): (Vec<_>, Vec<_>) = affected.iter().partition(|a| a.draining);
    let mut entries: Vec<Entry> = unloaded
        .iter()
        .map(|a| Entry {
            code: "ENTANGLE-W0214",
            message: "plugin unloaded and disabled: tier above new max_tier_allowed",
            fields: json!({
                "plugin": a.plugin_id, "tier": a.tier,
                "old_ceiling": old, "new_ceiling": new, "applied_to": applied_to,
            }),
        })
        .collect();
    let mut fields = json!({ "old_ceiling": old, "new_ceiling": new, "applied_to": applied_to });
    let ids = |v: &[&AffectedPlugin]| v.iter().map(|a| json!(a.plugin_id)).collect::<Vec<_>>();
    let (code, message) = if new > old {
        (RAISED, "max_tier_allowed raised")
    } else {
        fields["unloaded"] = match unloaded.len() {
            0 => json!(0),
            _ => ids(&unloaded).into(),
        };
        if !draining.is_empty() {
            fields["draining"] = ids(&draining).into();
        }
        (LOWERED, "max_tier_allowed lowered")
    };
    entries.push(Entry {
        code,
        message,
        fields,
    });
    append(dir, &entries)
}

/// Record the calls that a change of the ceiling stopped at the drain
/// deadline, or could not interrupt yet (`ENTANGLE-E0874`), per plugin.
pub fn calls_stopped(dir: &Path, drains: &[PluginDrain]) -> Result<()> {
    let entries: Vec<Entry> = drains
        .iter()
        .filter(|d| d.cancelled > 0 || d.still_running > 0)
        .map(|d| Entry {
            code: "ENTANGLE-E0874",
            message: "running calls stopped after a change of max_tier_allowed",
            fields: json!({
                "plugin": d.plugin_id, "calls_finished": d.finished,
                "calls_cancelled": d.cancelled, "calls_still_running": d.still_running,
            }),
        })
        .collect();
    append(dir, &entries)
}

/// The ceiling that the trail in `dir` recorded last.
fn last_ceiling(dir: &Path) -> Result<Option<Tier>> {
    let path = path_in(dir);
    let text = match std::fs::read(&path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    Ok(text
        .lines()
        .rev()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|v| v["code"] == LOWERED || v["code"] == RAISED)
        .find_map(|v| {
            let n = u8::try_from(v["new_ceiling"].as_u64()?).ok()?;
            Tier::try_from(n).ok()
        }))
}

/// A daemon starts with `ceiling`. If that is not the ceiling recorded last
/// (the built-in default if none was), `config.toml` was changed by hand or
/// with `entangle config set`: record it now that it takes effect. A failure
/// is logged; it does not keep the daemon from starting.
pub fn daemon_started(dir: &Path, ceiling: Tier) {
    let default = crate::config::SecurityConfig::default().max_tier_allowed;
    let recorded = last_ceiling(dir).and_then(|last| {
        let (old, new) = (last.unwrap_or(default) as u8, ceiling as u8);
        if old != new {
            let code = if new > old { RAISED } else { LOWERED };
            tracing::info!(target: "entangle::audit", code, old, new, "the tier ceiling in config.toml changed while no daemon ran");
        }
        ceiling_changed(dir, old, new, &[], "daemon start (config.toml was edited)")
    });
    if let Err(e) = recorded {
        tracing::warn!(target: "entangle::audit", error = format!("{e:#}"), ceiling = ceiling as u8, "cannot record the tier ceiling in the audit trail");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(dir: &Path) -> Vec<Value> {
        std::fs::read_to_string(path_in(dir))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// A ceiling edited by hand is recorded when a daemon starts with it,
    /// once; one that was recorded when it was changed is not repeated.
    #[test]
    fn a_start_records_a_ceiling_that_was_changed_in_the_file() {
        let dir = tempfile::tempdir().unwrap();
        daemon_started(dir.path(), Tier::Native);
        assert!(lines(dir.path()).is_empty(), "the default is no change");

        ceiling_changed(dir.path(), 5, 2, &[], "daemon").unwrap();
        daemon_started(dir.path(), Tier::Sandboxed);
        assert_eq!(lines(dir.path()).len(), 1);

        // Lines that say nothing about the ceiling do not count.
        std::fs::write(
            path_in(dir.path()),
            std::fs::read_to_string(path_in(dir.path())).unwrap()
                + "not json\n{\"code\":\"ENTANGLE-I0216\",\"requested_ceiling\":1}\n",
        )
        .unwrap();
        for _ in 0..2 {
            daemon_started(dir.path(), Tier::Native);
        }
        let text = std::fs::read_to_string(path_in(dir.path())).unwrap();
        assert_eq!(text.lines().count(), 4, "{text}");
        let last: Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
        assert_eq!(last["code"], RAISED);
        assert_eq!(
            (&last["old_ceiling"], &last["new_ceiling"]),
            (&json!(2), &json!(5))
        );
    }

    #[test]
    fn a_lowering_names_unloaded_plugins_and_draining_versions() {
        let dir = tempfile::tempdir().unwrap();
        let plugin = |id: &str, draining| AffectedPlugin {
            plugin_id: id.into(),
            tier: 4,
            native: true,
            uptime_secs: 0,
            draining,
        };
        let affected = [plugin("a", false), plugin("b", true)];
        ceiling_changed(dir.path(), 5, 3, &affected, "daemon").unwrap();
        let got = lines(dir.path());
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(
            (&got[0]["plugin"], &got[0]["tier"]),
            (&json!("a"), &json!(4))
        );
        assert_eq!(got[1]["unloaded"], json!(["a"]));
        assert_eq!(got[1]["draining"], json!(["b"]));
    }
}
