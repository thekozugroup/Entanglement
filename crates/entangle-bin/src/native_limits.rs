//! `[native]` — the limits of native plugins on this node (docs/operations.md
//! §12). The daemon and the CLI's in-process kernel read the same section, so
//! that a local load is not more permissive.

use entangle_runtime::NativeConfig;
use serde::{Deserialize, Serialize};

/// ```toml
/// [native]
/// memory_mb = 2048      # memory of a call, in MiB
/// max_processes = 512   # processes and threads of a call
/// max_file_mb = 4096    # each file that a plugin writes, in MiB
/// ```
///
/// There is no value that switches a limit off.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NativeSection {
    /// Memory in MiB: address space of each process, and with a control group
    /// also the memory of all processes together.
    pub memory_mb: u64,
    /// Processes and threads of one call.
    pub max_processes: u64,
    /// Size of each file in MiB. The number of files is not limited.
    pub max_file_mb: u64,
}

/// Smallest and largest `memory_mb`.
pub const MEMORY_MB: (u64, u64) = (16, 1 << 20);
/// Smallest and largest `max_processes`.
pub const MAX_PROCESSES: (u64, u64) = (1, 65_536);
/// Smallest and largest `max_file_mb`.
pub const MAX_FILE_MB: (u64, u64) = (1, 1 << 20);

impl Default for NativeSection {
    fn default() -> Self {
        Self {
            memory_mb: 2048,
            max_processes: 512,
            max_file_mb: 4096,
        }
    }
}

impl NativeSection {
    /// Whether the section says nothing new, so that it need not be written.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// `ENTANGLE-E0990` for a value out of range.
    pub fn check(&self) -> anyhow::Result<()> {
        for (key, value, (min, max)) in [
            ("memory_mb", self.memory_mb, MEMORY_MB),
            ("max_processes", self.max_processes, MAX_PROCESSES),
            ("max_file_mb", self.max_file_mb, MAX_FILE_MB),
        ] {
            anyhow::ensure!(
                (min..=max).contains(&value),
                "ENTANGLE-E0990: [native] {key} = {value} is out of range: use {min} to {max}"
            );
        }
        Ok(())
    }

    /// Set these limits in `native`.
    pub fn apply(&self, native: &mut NativeConfig) {
        native.memory_limit_bytes = Some(self.memory_mb << 20);
        native.max_processes = Some(self.max_processes);
        native.max_file_bytes = Some(self.max_file_mb << 20);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_are_those_of_the_runtime() {
        let default = NativeConfig::default();
        let mut native = NativeConfig {
            memory_limit_bytes: None,
            max_processes: None,
            max_file_bytes: None,
            ..NativeConfig::default()
        };
        NativeSection::default().apply(&mut native);
        assert_eq!(native.memory_limit_bytes, default.memory_limit_bytes);
        assert_eq!(native.max_processes, default.max_processes);
        assert_eq!(native.max_file_bytes, default.max_file_bytes);
    }

    #[test]
    fn each_bound_is_checked() {
        for (key, (min, max)) in [
            ("memory_mb", MEMORY_MB),
            ("max_processes", MAX_PROCESSES),
            ("max_file_mb", MAX_FILE_MB),
        ] {
            for (value, ok) in [(min - 1, false), (min, true), (max, true), (max + 1, false)] {
                let cfg: crate::config::Config =
                    toml::from_str(&format!("[native]\n{key} = {value}\n")).unwrap();
                let checked = cfg.validate();
                assert_eq!(checked.is_ok(), ok, "{key} = {value}");
                if let Err(e) = checked {
                    let e = format!("{e:#}");
                    assert!(e.contains("ENTANGLE-E0990") && e.contains(key), "{e}");
                }
            }
        }
    }

    #[test]
    fn the_values_reach_the_kernel_and_groups_stay_off() {
        let cfg: crate::config::Config =
            toml::from_str("[native]\nmemory_mb = 100\nmax_processes = 7\nmax_file_mb = 3\n")
                .unwrap();
        let native = crate::config::kernel_config(&cfg, std::path::Path::new("/x")).native;
        assert_eq!(native.memory_limit_bytes, Some(100 << 20));
        assert_eq!(native.max_processes, Some(7));
        assert_eq!(native.max_file_bytes, Some(3 << 20));
        // Only the start of the daemon looks for them.
        assert!(native.groups.parent().is_none());
    }
}
