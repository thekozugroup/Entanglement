//! The `[limits]` table of `entangle.toml`: what a plugin needs at most.
//!
//! ```toml
//! [limits]
//! memory-mb = 512        # MiB
//! cpu-time-secs = 20     # for each call
//! max-processes = 32     # threads count
//! max-file-mb = 100      # each file, MiB
//! ```
//!
//! The node has limits of its own, and the lower one holds: a manifest can
//! only make them tighter. A larger value is not an error, because the author
//! cannot know the limits of every node; it has no effect. An absent key or
//! table leaves the node's limit.
//!
//! The table is for native plugins. For a wasm plugin it is refused, because
//! this version does not apply it there.
//!
//! The raw [`crate::Manifest`] does not carry this table; it is read from the
//! same manifest text with [`parse`], as [`crate::lifecycle`] is. A node that
//! is older than this table ignores it and applies its own limits.

use crate::schema::Runtime;
use crate::validate::ValidationError;
use serde::{Deserialize, Serialize};

/// Largest `memory-mb` and `max-file-mb`: 1 TiB.
pub const MAX_MB: u64 = 1 << 20;
/// Largest `cpu-time-secs`: one day.
pub const MAX_CPU_TIME_SECS: u64 = 86_400;
/// Largest `max-processes`.
pub const MAX_PROCESSES: u64 = 65_536;

/// A validated `[limits]`. `None` leaves the limit to the node.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct PluginLimits {
    /// Memory in MiB.
    pub memory_mb: Option<u64>,
    /// Processor time of one call, in seconds.
    pub cpu_time_secs: Option<u64>,
    /// Processes and threads.
    pub max_processes: Option<u64>,
    /// Size of each file that the plugin writes, in MiB.
    pub max_file_mb: Option<u64>,
}

/// Only the `[limits]` table of a manifest, not yet typed, so that a wrong
/// type is an error of this table and not of the file.
#[derive(Deserialize)]
struct LimitsOnly {
    limits: Option<toml::Value>,
}

/// Read and validate the `[limits]` table of the manifest `text`, for a plugin
/// of `runtime` (`ENTANGLE-E0967`).
pub fn parse(text: &str, runtime: Runtime) -> Result<PluginLimits, ValidationError> {
    let raw: LimitsOnly = toml::from_str(text)?;
    let Some(table) = raw.limits else {
        return Ok(PluginLimits::default());
    };
    if runtime != Runtime::Native {
        return Err(ValidationError::InvalidLimits(
            "it is not supported for wasm plugins yet; remove the table".into(),
        ));
    }
    let limits: PluginLimits = table
        .try_into()
        .map_err(|e: toml::de::Error| ValidationError::InvalidLimits(e.message().to_owned()))?;
    for (key, value, max) in [
        ("memory-mb", limits.memory_mb, MAX_MB),
        ("cpu-time-secs", limits.cpu_time_secs, MAX_CPU_TIME_SECS),
        ("max-processes", limits.max_processes, MAX_PROCESSES),
        ("max-file-mb", limits.max_file_mb, MAX_MB),
    ] {
        if value.is_some_and(|v| v == 0 || v > max) {
            return Err(ValidationError::InvalidLimits(format!(
                "{key} must be from 1 to {max}"
            )));
        }
    }
    Ok(limits)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str =
        "[plugin]\nid = \"x\"\nversion = \"0.1.0\"\ntier = 5\nruntime = \"native\"\n";

    fn native(table: &str) -> Result<PluginLimits, ValidationError> {
        parse(&format!("{HEAD}{table}"), Runtime::Native)
    }

    #[test]
    fn absent_keys_leave_the_limit_to_the_node() {
        assert_eq!(native("").unwrap(), PluginLimits::default());
        assert_eq!(native("[limits]\n").unwrap(), PluginLimits::default());
        let some = native("[limits]\nmax-processes = 32\n").unwrap();
        assert_eq!(some.max_processes, Some(32));
        assert_eq!(some.memory_mb, None);
        let all = native(
            "[limits]\nmemory-mb = 512\ncpu-time-secs = 20\nmax-processes = 32\nmax-file-mb = 100\n",
        )
        .unwrap();
        assert_eq!(
            all,
            PluginLimits {
                memory_mb: Some(512),
                cpu_time_secs: Some(20),
                max_processes: Some(32),
                max_file_mb: Some(100),
            }
        );
    }

    #[test]
    fn each_bound_holds() {
        for (key, max) in [
            ("memory-mb", MAX_MB),
            ("cpu-time-secs", MAX_CPU_TIME_SECS),
            ("max-processes", MAX_PROCESSES),
            ("max-file-mb", MAX_MB),
        ] {
            for (value, ok) in [(0, false), (1, true), (max, true), (max + 1, false)] {
                let r = native(&format!("[limits]\n{key} = {value}\n"));
                assert_eq!(r.is_ok(), ok, "{key} = {value}");
                if let Err(e) = r {
                    let e = e.to_string();
                    assert!(e.starts_with("ENTANGLE-E0967") && e.contains(key), "{e}");
                }
            }
        }
    }

    #[test]
    fn a_bad_table_is_named_as_such() {
        for bad in [
            "[limits]\nmemory-mb = -1\n",
            "[limits]\nmemory-mb = \"512\"\n",
            "[limits]\nmemory-mb = 1.5\n",
            "[limits]\nmemory_mb = 512\n",
            "[limits]\nmax-threads = 5\n",
            "[[limits]]\nmemory-mb = 5\n",
        ] {
            let e = native(bad).unwrap_err().to_string();
            assert!(e.starts_with("ENTANGLE-E0967"), "{bad}: {e}");
        }
        assert!(matches!(native("[limits"), Err(ValidationError::Toml(_))));
    }

    /// A limit that would not be applied is not accepted.
    #[test]
    fn a_wasm_plugin_cannot_have_the_table() {
        for table in ["[limits]\n", "[limits]\nmemory-mb = 5\n"] {
            let e = parse(&format!("{HEAD}{table}"), Runtime::Wasm)
                .unwrap_err()
                .to_string();
            assert!(e.starts_with("ENTANGLE-E0967") && e.contains("wasm"), "{e}");
        }
        assert!(parse(HEAD, Runtime::Wasm).is_ok());
    }
}
