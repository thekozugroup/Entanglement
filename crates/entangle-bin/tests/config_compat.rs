//! CLI ↔ daemon `config.toml` schema compatibility lock.
//!
//! The `entangle` CLI **writes** `~/.entangle/config.toml` (see
//! `entangle init` → `crates/entangle-cli/src/cmd/init.rs`), and the
//! `entangled` daemon **reads** it (`entangle_bin::config::load_config`).
//! Since every daemon section carries `#[serde(deny_unknown_fields)]`, any
//! drift between the two schemas is not a silently-ignored setting — it is a
//! **startup outage**: the daemon refuses to boot on a file the CLI just
//! wrote.
//!
//! This test file makes that drift impossible to merge, in three layers:
//!
//! 1. [`cli_mirror`] reproduces the CLI's `Config` structs field-for-field and
//!    serializes them through the exact call the CLI's `config::save` uses
//!    (`toml::to_string_pretty`). The daemon must parse the resulting bytes.
//! 2. [`source_of_truth`] reads `crates/entangle-cli/src/config.rs` off disk
//!    at test time and asserts the mirror still matches it — so the mirror
//!    itself cannot go stale without a test failure.
//! 3. The remaining tests pin the semantics that make layers 1–2 meaningful:
//!    unknown keys really are rejected, omitted sections really do default,
//!    and the tier boundaries really are validated.
//!
//! `entangle-cli` is a **binary-only crate** (no `[lib]` target — see
//! `crates/entangle-cli/Cargo.toml`), so it cannot be added as a
//! dev-dependency and its types cannot be imported directly. Layer 2 exists
//! precisely to compensate for that.

use entangle_bin::config::Config as DaemonConfig;
use entangle_types::tier::Tier;

// ---------------------------------------------------------------------------
// Layer 1 — mirror of the CLI's on-disk schema
// ---------------------------------------------------------------------------

/// A field-for-field mirror of the CLI's config structs.
///
/// **SOURCE OF TRUTH: `crates/entangle-cli/src/config.rs`.** Do not edit these
/// structs to make a test pass — edit them only to track a deliberate change
/// to the CLI, and make sure the daemon's `crates/entangle-bin/src/config.rs`
/// tracks it in the same commit. The [`source_of_truth`] tests below verify
/// this mirror against the real CLI source file on every run.
mod cli_mirror {
    /// The CLI uses the daemon's own type.
    use entangle_bin::native_limits::NativeSection;
    use serde::{Deserialize, Serialize};

    /// Mirrors `entangle_cli::config::Config`.
    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    pub struct Config {
        #[serde(default, skip_serializing_if = "NodeConfig::is_default")]
        pub node: NodeConfig,
        #[serde(default)]
        pub mesh: MeshConfig,
        #[serde(default)]
        pub security: SecurityConfig,
        #[serde(default, skip_serializing_if = "WrappersConfig::is_default")]
        pub wrappers: WrappersConfig,
        #[serde(default, skip_serializing_if = "PluginsConfig::is_default")]
        pub plugins: PluginsConfig,
        #[serde(default, skip_serializing_if = "AgentConfig::is_default")]
        pub agent: AgentConfig,
        #[serde(default, skip_serializing_if = "NativeSection::is_default")]
        pub native: NativeSection,
    }

    /// Mirrors `entangle_cli::config::NodeConfig`.
    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct NodeConfig {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub label: Option<String>,
    }

    impl NodeConfig {
        fn is_default(&self) -> bool {
            *self == Self::default()
        }
    }

    /// Mirrors `entangle_cli::config::WrappersConfig`.
    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WrappersConfig {
        #[serde(default)]
        pub install: bool,
    }

    impl WrappersConfig {
        fn is_default(&self) -> bool {
            *self == Self::default()
        }
    }

    /// Mirrors `entangle_cli::config::PluginsConfig`.
    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct PluginsConfig {
        #[serde(default)]
        pub disabled: Vec<String>,
    }

    impl PluginsConfig {
        fn is_default(&self) -> bool {
            *self == Self::default()
        }
    }

    /// Mirrors `entangle_cli::config::AgentConfig`.
    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct AgentConfig {
        #[serde(default)]
        pub allow_hosts: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub max_cpu_time_secs: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub max_processes: Option<i64>,
        #[serde(default)]
        pub cgroup: bool,
    }

    impl AgentConfig {
        fn is_default(&self) -> bool {
            *self == Self::default()
        }
    }

    /// Mirrors `entangle_cli::config::MeshConfig`.
    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    pub struct MeshConfig {
        #[serde(default)]
        pub transports: Vec<String>,
        #[serde(default)]
        pub multi_node: bool,
    }

    /// Mirrors `entangle_cli::config::SecurityConfig`. Note the bare `u8` —
    /// the daemon parses the same integer into a `Tier`.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct SecurityConfig {
        #[serde(default = "default_max_tier")]
        pub max_tier_allowed: u8,
        #[serde(default)]
        pub allow_unsandboxed_native: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pub deny_capabilities: Vec<String>,
    }

    impl Default for SecurityConfig {
        fn default() -> Self {
            Self {
                max_tier_allowed: default_max_tier(),
                allow_unsandboxed_native: false,
                deny_capabilities: Vec::new(),
            }
        }
    }

    /// Mirrors `entangle_cli::config::default_max_tier`.
    pub fn default_max_tier() -> u8 {
        5
    }

    /// Mirrors the body of `entangle_cli::config::save` — the CLI writes
    /// exactly these bytes to `~/.entangle/config.toml`.
    pub fn save_to_string(c: &Config) -> String {
        toml::to_string_pretty(c).expect("CLI config must serialize")
    }
}

/// Serialize a CLI config the way `entangle init` does, then parse it with the
/// daemon's parser. Panics with the offending TOML on failure.
fn daemon_parses_cli_output(cfg: &cli_mirror::Config) -> DaemonConfig {
    let written = cli_mirror::save_to_string(cfg);
    match toml::from_str::<DaemonConfig>(&written) {
        Ok(parsed) => parsed,
        Err(e) => panic!(
            "CLI ↔ daemon config drift: the daemon refuses to parse a file the CLI writes.\n\
             This is a STARTUP OUTAGE, not a warning.\n\
             --- CLI-written config.toml ---\n{written}\
             --- daemon parse error ---\n{e}\n\
             Reconcile crates/entangle-cli/src/config.rs with \
             crates/entangle-bin/src/config.rs."
        ),
    }
}

#[test]
fn daemon_parses_the_exact_bytes_entangle_init_writes() {
    // Precisely the value `entangle init` constructs in
    // crates/entangle-cli/src/cmd/init.rs.
    let cli_cfg = cli_mirror::Config {
        mesh: cli_mirror::MeshConfig {
            transports: vec!["local".to_owned()],
            multi_node: false,
        },
        security: cli_mirror::SecurityConfig {
            max_tier_allowed: 3,
            allow_unsandboxed_native: false,
            deny_capabilities: Vec::new(),
        },
        ..Default::default()
    };

    let daemon = daemon_parses_cli_output(&cli_cfg);

    // Every value survives the crossing — no field silently falls back to a
    // default, which is the failure mode `deny_unknown_fields` cannot catch.
    assert_eq!(daemon.mesh.transports, vec!["local".to_owned()]);
    assert!(!daemon.mesh.multi_node);
    assert_eq!(daemon.security.max_tier_allowed, Tier::Networked);
    // Daemon-only section the CLI never writes: defaults must fill it in.
    assert_eq!(daemon.runtime.bus_capacity, 1024);
}

#[test]
fn daemon_parses_the_wrapper_and_disabled_plugin_sections_the_cli_writes() {
    let cli_cfg = cli_mirror::Config {
        wrappers: cli_mirror::WrappersConfig { install: true },
        plugins: cli_mirror::PluginsConfig {
            disabled: vec!["ab/agent-host@0.1.0".to_owned()],
        },
        ..Default::default()
    };
    let daemon = daemon_parses_cli_output(&cli_cfg);
    assert!(daemon.wrappers.install);
    assert_eq!(
        daemon.plugins.disabled,
        vec!["ab/agent-host@0.1.0".to_owned()]
    );
}

#[test]
fn daemon_parses_the_agent_section_the_cli_writes() {
    let cli_cfg = cli_mirror::Config {
        agent: cli_mirror::AgentConfig {
            allow_hosts: vec!["registry.npmjs.org:443".to_owned()],
            // The CLI checks the range, so the daemon starts all the same.
            max_cpu_time_secs: Some(-1),
            max_processes: Some(64),
            cgroup: true,
        },
        ..Default::default()
    };
    let daemon = daemon_parses_cli_output(&cli_cfg);
    assert_eq!(daemon.agent.allow_hosts, ["registry.npmjs.org:443"]);
    assert_eq!(daemon.agent.max_cpu_time_secs, Some(-1));
    assert_eq!(daemon.agent.max_processes, Some(64));
    assert!(daemon.agent.cgroup);
}

#[test]
fn daemon_parses_the_native_section_the_cli_writes() {
    let native = entangle_bin::native_limits::NativeSection {
        max_processes: 64,
        ..Default::default()
    };
    let daemon = daemon_parses_cli_output(&cli_mirror::Config {
        native: native.clone(),
        ..Default::default()
    });
    assert_eq!(daemon.native, native);
}

#[test]
fn daemon_parses_the_node_label_the_cli_writes() {
    let cli_cfg = cli_mirror::Config {
        node: cli_mirror::NodeConfig {
            label: Some("alice-laptop".to_owned()),
        },
        ..Default::default()
    };
    let daemon = daemon_parses_cli_output(&cli_cfg);
    assert_eq!(daemon.node_label(), Some("alice-laptop"));
}

#[test]
fn daemon_parses_the_cli_default_config() {
    // `Config::default()` — what a CLI with no answers would emit.
    let daemon = daemon_parses_cli_output(&cli_mirror::Config::default());
    assert!(daemon.mesh.transports.is_empty());
    assert!(!daemon.mesh.multi_node);
    // The CLI's `default_max_tier()` (5) must map onto the daemon's default.
    assert_eq!(daemon.security.max_tier_allowed, Tier::Native);
    assert_eq!(
        daemon.security.max_tier_allowed,
        Tier::try_from(cli_mirror::default_max_tier()).unwrap(),
        "CLI and daemon must agree on the default tier ceiling"
    );
}

#[test]
fn every_cli_representable_value_crosses_the_boundary_intact() {
    for multi_node in [false, true] {
        for transports in [
            vec![],
            vec!["local".to_owned()],
            vec!["local".to_owned(), "relay".to_owned()],
        ] {
            for tier_u8 in 1u8..=5 {
                let cli_cfg = cli_mirror::Config {
                    mesh: cli_mirror::MeshConfig {
                        transports: transports.clone(),
                        multi_node,
                    },
                    security: cli_mirror::SecurityConfig {
                        max_tier_allowed: tier_u8,
                        allow_unsandboxed_native: false,
                        deny_capabilities: Vec::new(),
                    },
                    ..Default::default()
                };
                let daemon = daemon_parses_cli_output(&cli_cfg);
                assert_eq!(daemon.mesh.transports, transports);
                assert_eq!(daemon.mesh.multi_node, multi_node);
                assert_eq!(
                    u8::from(daemon.security.max_tier_allowed),
                    tier_u8,
                    "tier {tier_u8} must round-trip through Tier unchanged"
                );
            }
        }
    }
}

#[test]
fn cli_can_read_back_a_daemon_written_config() {
    // The reverse direction: `entangle` subcommands also *read* config.toml.
    // A daemon-serialized file carries the daemon-only `[runtime]` section;
    // the CLI (which has no `deny_unknown_fields`) must tolerate it rather
    // than erroring out.
    let daemon = DaemonConfig::default();
    let written = toml::to_string_pretty(&daemon).expect("daemon config serializes");
    assert!(
        written.contains("[runtime]"),
        "expected the daemon-only section in {written}"
    );

    let cli: cli_mirror::Config = toml::from_str(&written).unwrap_or_else(|e| {
        panic!("CLI must tolerate a daemon-written config.toml\n--- file ---\n{written}--- error ---\n{e}")
    });
    assert_eq!(cli.mesh.transports, daemon.mesh.transports);
    assert_eq!(cli.mesh.multi_node, daemon.mesh.multi_node);
    assert_eq!(
        cli.security.max_tier_allowed,
        u8::from(daemon.security.max_tier_allowed)
    );
}

// ---------------------------------------------------------------------------
// Layer 2 — the mirror above is checked against the real CLI source
// ---------------------------------------------------------------------------

mod source_of_truth {
    /// Path to the CLI's config schema, relative to this crate's manifest.
    const CLI_CONFIG_RS: &str = "../entangle-cli/src/config.rs";

    fn cli_source() -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(CLI_CONFIG_RS);
        std::fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!(
                "cannot read the CLI config schema at {}: {e}\n\
                 If it moved, update CLI_CONFIG_RS in this test — do not delete the check: \
                 it is the only thing keeping the mirror in this file honest.",
                path.display()
            )
        })
    }

    /// Extract the `pub <name>: <type>` field declarations of `struct_name`
    /// from a Rust source string, brace-matched so nested types are safe.
    fn struct_fields(src: &str, struct_name: &str) -> Vec<String> {
        let needle = format!("pub struct {struct_name} {{");
        let start = src
            .find(&needle)
            .unwrap_or_else(|| panic!("`{needle}` not found in the CLI config source"))
            + needle.len();

        let mut depth = 1usize;
        let mut end = start;
        for (i, c) in src[start..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = start + i;
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(depth == 0, "unbalanced braces in `{struct_name}`");

        src[start..end]
            .lines()
            .map(str::trim)
            .filter_map(|l| l.strip_prefix("pub "))
            .filter_map(|l| l.split_once(':'))
            .map(|(name, ty)| format!("{}: {}", name.trim(), ty.trim().trim_end_matches(',')))
            .collect()
    }

    /// The CLI's config structs must have exactly these fields, with exactly
    /// these types. A change here is a deliberate schema change: update
    /// `cli_mirror` in this file **and** `crates/entangle-bin/src/config.rs`
    /// in the same commit, or the daemon will refuse to boot on a
    /// CLI-written config (`deny_unknown_fields`).
    #[test]
    fn cli_schema_matches_the_mirror_in_this_file() {
        let src = cli_source();

        assert_eq!(
            struct_fields(&src, "Config"),
            vec![
                "node: NodeConfig",
                "mesh: MeshConfig",
                "security: SecurityConfig",
                "wrappers: WrappersConfig",
                "plugins: PluginsConfig",
                "agent: AgentConfig",
                "native: NativeSection"
            ],
            "entangle-cli's top-level Config changed"
        );
        assert_eq!(
            struct_fields(&src, "NodeConfig"),
            vec!["label: Option<String>"],
            "entangle-cli's [node] section changed"
        );
        assert_eq!(
            struct_fields(&src, "WrappersConfig"),
            vec!["install: bool"],
            "entangle-cli's [wrappers] section changed"
        );
        assert_eq!(
            struct_fields(&src, "PluginsConfig"),
            vec!["disabled: Vec<String>"],
            "entangle-cli's [plugins] section changed"
        );
        assert_eq!(
            struct_fields(&src, "AgentConfig"),
            vec![
                "allow_hosts: Vec<String>",
                "max_cpu_time_secs: Option<i64>",
                "max_processes: Option<i64>",
                "cgroup: bool"
            ],
            "entangle-cli's [agent] section changed"
        );
        assert_eq!(
            struct_fields(&src, "MeshConfig"),
            vec!["transports: Vec<String>", "multi_node: bool"],
            "entangle-cli's [mesh] section changed"
        );
        assert_eq!(
            struct_fields(&src, "SecurityConfig"),
            vec![
                "max_tier_allowed: u8",
                "allow_unsandboxed_native: bool",
                "deny_capabilities: Vec<String>"
            ],
            "entangle-cli's [security] section changed; the daemon parses this \
             integer as a Tier (serde try_from = u8), so a type change here \
             breaks the wire form"
        );
    }

    /// The field-name scan above would be blind to a `#[serde(rename = ...)]`
    /// or `rename_all`, either of which changes the on-disk key without
    /// changing the field name. Scan the serde attributes specifically, so a
    /// doc comment that merely uses the word "rename" does not trip this.
    #[test]
    fn cli_schema_uses_no_serde_renames() {
        let offenders: Vec<String> = cli_source()
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("#[serde(") && l.contains("rename"))
            .map(str::to_owned)
            .collect();
        assert!(
            offenders.is_empty(),
            "entangle-cli's config uses a serde rename/rename_all: {offenders:?}\n\
             The on-disk keys no longer match the field names, so the mirror in \
             this file (and crates/entangle-bin/src/config.rs) must be \
             re-derived from the renamed keys"
        );
    }

    /// The CLI must keep defaulting to tier 5, matching the daemon's
    /// `SecurityConfig::default()`.
    #[test]
    fn cli_default_tier_is_still_five() {
        let src = cli_source();
        assert!(
            src.contains("fn default_max_tier() -> u8 {"),
            "entangle-cli's default tier helper changed shape"
        );
        assert_eq!(
            super::cli_mirror::default_max_tier(),
            5,
            "mirror drifted from the CLI default"
        );
    }
}

// ---------------------------------------------------------------------------
// Layer 3 — the properties that make layers 1–2 meaningful
// ---------------------------------------------------------------------------

/// `deny_unknown_fields` is active on every section. Without this the drift
/// tests above would be vacuous: an unknown key would parse fine and the
/// setting would be silently dropped.
#[test]
fn unknown_keys_are_rejected_in_every_section() {
    let cases: &[(&str, &str)] = &[
        ("unknown top-level key", "stray = 1\n"),
        ("unknown top-level section", "[telemetry]\nenabled = true\n"),
        ("typo in [security]", "[security]\nmax_teir_allowed = 2\n"),
        ("typo in [mesh]", "[mesh]\nmutli_node = true\n"),
        ("typo in [runtime]", "[runtime]\nbus_capacty = 8\n"),
        (
            "typo in [runtime.inference]",
            "[runtime.inference]\nmodel = \"x\"\n",
        ),
        // A field the CLI might plausibly add tomorrow: without a matching
        // daemon change this is a hard startup failure, which is exactly why
        // the mirror + source-of-truth tests above exist.
        ("hypothetical new CLI field", "[mesh]\nrelay_url = \"x\"\n"),
        // Knobs that used to live under [runtime] pre-WP5.
        ("moved knob: multi_node", "[runtime]\nmulti_node = true\n"),
        ("moved knob: max_tier", "[runtime]\nmax_tier = 5\n"),
    ];

    for (label, toml_src) in cases {
        assert!(
            toml::from_str::<DaemonConfig>(toml_src).is_err(),
            "{label}: expected deny_unknown_fields to reject:\n{toml_src}"
        );
    }
}

/// The CLI omits sections it does not manage, and a hand-edited file may omit
/// more. Every partial config must still parse, filling the rest from serde
/// defaults.
#[test]
fn partial_configs_fall_back_to_defaults() {
    // Only [mesh] — no [security], no [runtime].
    let cfg: DaemonConfig = toml::from_str("[mesh]\ntransports = [\"local\"]\nmulti_node = true\n")
        .expect("a [mesh]-only config must parse");
    assert_eq!(cfg.mesh.transports, vec!["local".to_owned()]);
    assert!(cfg.mesh.multi_node);
    assert_eq!(cfg.security.max_tier_allowed, Tier::Native);
    assert_eq!(cfg.runtime.bus_capacity, 1024);

    // Only [security].
    let cfg: DaemonConfig = toml::from_str("[security]\nmax_tier_allowed = 1\n")
        .expect("a [security]-only config must parse");
    assert_eq!(cfg.security.max_tier_allowed, Tier::Pure);
    assert!(cfg.mesh.transports.is_empty());
    assert!(!cfg.mesh.multi_node);

    // An empty section header, and a section with a subset of its keys.
    let cfg: DaemonConfig =
        toml::from_str("[mesh]\n[security]\n[runtime]\n").expect("empty sections must parse");
    assert_eq!(cfg.security.max_tier_allowed, Tier::Native);
    assert_eq!(cfg.runtime.bus_capacity, 1024);

    let cfg: DaemonConfig = toml::from_str("[mesh]\nmulti_node = true\n")
        .expect("a partially-populated section must parse");
    assert!(cfg.mesh.multi_node);
    assert!(cfg.mesh.transports.is_empty());

    // Entirely empty file.
    let cfg: DaemonConfig = toml::from_str("").expect("an empty config must parse");
    assert_eq!(cfg.security.max_tier_allowed, Tier::Native);
    assert_eq!(cfg.runtime.bus_capacity, 1024);
}

/// Tier boundaries: 1 and 5 are the extremes the CLI may legitimately write.
#[test]
fn tier_boundaries_one_and_five_are_accepted() {
    let low: DaemonConfig = toml::from_str("[security]\nmax_tier_allowed = 1\n")
        .expect("tier 1 is the minimum legal ceiling");
    assert_eq!(low.security.max_tier_allowed, Tier::Pure);

    let high: DaemonConfig = toml::from_str("[security]\nmax_tier_allowed = 5\n")
        .expect("tier 5 is the maximum legal ceiling");
    assert_eq!(high.security.max_tier_allowed, Tier::Native);

    // Ordering is preserved across the boundary, so the ceiling actually
    // constrains: tier 1 admits strictly less than tier 5.
    assert!(low.security.max_tier_allowed < high.security.max_tier_allowed);
}

/// Values outside 1..=5 are a parse-time hard error, not a clamp and not a
/// silent fallback to the permissive `Tier::Native` default.
#[test]
fn out_of_range_tiers_are_rejected_at_parse_time() {
    for bad in ["0", "6", "255", "-1", "2.5", "\"native\""] {
        let src = format!("[security]\nmax_tier_allowed = {bad}\n");
        assert!(
            toml::from_str::<DaemonConfig>(&src).is_err(),
            "max_tier_allowed = {bad} must be rejected, not silently accepted"
        );
    }

    // The operator gets an actionable message, not a bare type error.
    let err = toml::from_str::<DaemonConfig>("[security]\nmax_tier_allowed = 6\n")
        .expect_err("tier 6 must be rejected");
    let msg = err.to_string();
    assert!(
        msg.contains("invalid tier value") && msg.contains("1..=5"),
        "expected an actionable range error, got: {msg}"
    );
}

/// End-to-end through the real loader: the CLI writes the file, the daemon
/// loads it from disk exactly as `main.rs` does at startup.
#[test]
fn load_config_boots_on_a_cli_written_file() {
    let cli_cfg = cli_mirror::Config {
        mesh: cli_mirror::MeshConfig {
            transports: vec!["local".to_owned()],
            multi_node: true,
        },
        security: cli_mirror::SecurityConfig {
            max_tier_allowed: 2,
            allow_unsandboxed_native: false,
            deny_capabilities: Vec::new(),
        },
        ..Default::default()
    };

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config.toml");
    std::fs::write(&path, cli_mirror::save_to_string(&cli_cfg)).expect("write config.toml");

    let cfg = entangle_bin::config::load_config(&path)
        .expect("the daemon must boot on a config the CLI just wrote");
    assert_eq!(cfg.mesh.transports, vec!["local".to_owned()]);
    assert!(cfg.mesh.multi_node);
    assert_eq!(cfg.security.max_tier_allowed, Tier::Sandboxed);
    assert_eq!(cfg.runtime.bus_capacity, 1024);
}

/// `[security] deny_capabilities` crosses the CLI → daemon boundary as a list
/// of pattern strings and reaches the kernel; the daemon validates every
/// pattern at parse time, so a typo is a startup error rather than a deny
/// rule that silently matches nothing.
#[test]
fn deny_capabilities_cross_the_boundary_and_are_validated() {
    let cli_cfg = cli_mirror::Config {
        security: cli_mirror::SecurityConfig {
            deny_capabilities: vec!["net.wan".to_owned(), "storage.share.*".to_owned()],
            ..Default::default()
        },
        ..Default::default()
    };
    let daemon = daemon_parses_cli_output(&cli_cfg);
    let got: Vec<String> = daemon
        .security
        .deny_capabilities
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(got, ["net.wan", "storage.share.*"]);
    let k = entangle_bin::config::kernel_config(&daemon, std::path::Path::new("/x"));
    assert_eq!(k.denied_capabilities, daemon.security.deny_capabilities);

    // An empty list is not written at all, so older daemons still parse
    // what a newer CLI writes by default.
    let written = cli_mirror::save_to_string(&cli_mirror::Config::default());
    assert!(!written.contains("deny_capabilities"), "{written}");

    for bad in ["\"net.wann\"", "\"*.wan\"", "\"storage.share./\""] {
        let src = format!("[security]\ndeny_capabilities = [{bad}]\n");
        let err = toml::from_str::<DaemonConfig>(&src).unwrap_err();
        assert!(err.to_string().contains("ENTANGLE-E0126"), "{bad}: {err}");
    }
}

/// Both lines of work add sections to the same file: `[security]
/// deny_capabilities` (capability grants), `[wrappers]` / `[plugins]`
/// (operator safety UX, written by the CLI) and the daemon-only `[metrics]` /
/// `[telemetry.otlp]` (observability). All of them together, in one file,
/// cross the boundary in both directions: the daemon parses what the CLI
/// writes and a file holding every section, and the CLI reads every section
/// it models back out of either, ignoring the daemon-only ones.
#[test]
fn every_section_of_both_branches_crosses_the_boundary_in_one_file() {
    // CLI → daemon: what `entangle` itself writes.
    let cli_cfg = cli_mirror::Config {
        security: cli_mirror::SecurityConfig {
            max_tier_allowed: 3,
            deny_capabilities: vec!["net.wan".to_owned(), "custom.*".to_owned()],
            ..Default::default()
        },
        wrappers: cli_mirror::WrappersConfig { install: true },
        plugins: cli_mirror::PluginsConfig {
            disabled: vec!["aabbccddeeff00112233445566778899/x@0.1.0".to_owned()],
        },
        ..Default::default()
    };
    let daemon = daemon_parses_cli_output(&cli_cfg);
    assert_eq!(daemon.security.max_tier_allowed, Tier::Networked);
    let denied: Vec<String> = daemon
        .security
        .deny_capabilities
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(denied, ["net.wan", "custom.*"]);
    assert!(daemon.wrappers.install);
    assert_eq!(daemon.plugins.disabled, cli_cfg.plugins.disabled);
    assert!(!daemon.metrics.enabled && !daemon.telemetry.otlp.enabled);

    // A hand-edited file with every section of both branches.
    let full = r#"
[runtime]
bus_capacity = 512

[mesh]
transports = ["local"]
multi_node = false

[security]
max_tier_allowed = 4
allow_unsandboxed_native = false
deny_capabilities = ["net.wan", "storage.share.*"]

[wrappers]
install = true

[plugins]
disabled = ["aabbccddeeff00112233445566778899/x@0.1.0"]

[metrics]
enabled = true
listen = "127.0.0.1:9464"
allow_non_loopback = false

[telemetry.otlp]
enabled = false
endpoint = "http://localhost:4318"
service_name = "entangled"
"#;
    let daemon: DaemonConfig = toml::from_str(full).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(daemon.runtime.bus_capacity, 512);
    assert_eq!(daemon.security.max_tier_allowed, Tier::Privileged);
    assert_eq!(daemon.security.deny_capabilities.len(), 2);
    assert!(daemon.wrappers.install && daemon.metrics.enabled);
    assert_eq!(daemon.plugins.disabled.len(), 1);
    let k = entangle_bin::config::kernel_config(&daemon, std::path::Path::new("/x"));
    assert_eq!(k.denied_capabilities, daemon.security.deny_capabilities);
    assert_eq!(k.max_tier_allowed, Tier::Privileged);

    // daemon → CLI: the same file, and what the daemon serialises.
    let cli: cli_mirror::Config = toml::from_str(full).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(cli.security.max_tier_allowed, 4);
    assert_eq!(
        cli.security.deny_capabilities,
        ["net.wan", "storage.share.*"]
    );
    assert!(cli.wrappers.install);
    assert_eq!(cli.plugins.disabled.len(), 1);
    let written = toml::to_string_pretty(&daemon).expect("daemon config serializes");
    for section in [
        "[security]",
        "[wrappers]",
        "[plugins]",
        "[metrics]",
        "[telemetry.otlp]",
    ] {
        assert!(written.contains(section), "{section} in\n{written}");
    }
    let back: cli_mirror::Config = toml::from_str(&written).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        back.security.deny_capabilities,
        ["net.wan", "storage.share.*"]
    );
    assert!(back.wrappers.install);
    assert_eq!(back.plugins.disabled, cli.plugins.disabled);
    let again: DaemonConfig = toml::from_str(&written).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(again.security.deny_capabilities.len(), 2);
}
