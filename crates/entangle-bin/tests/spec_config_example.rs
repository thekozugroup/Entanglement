//! The parser and the value checks of the daemon accept the configuration
//! example of `docs/architecture.md` §9.4.
//!
//! Not covered: the start of the daemon. The example has `multi_node = true`,
//! so the daemon starts with it only when `peers.toml` has a trusted peer.
//!
//! The example is read from the document, not copied, and goes through
//! `load_config` and `Config::validate`, the same calls `entangled` makes.

use std::path::Path;

use entangle_bin::config::{load_config, Config};
use entangle_types::tier::Tier;

/// The heading of the section that holds the example.
const HEADING: &str = "### 9.4 Daemon mode, config, telemetry";

/// The first `toml` block after [`HEADING`] and before the next heading.
fn example() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/architecture.md");
    let doc = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    let mut lines = doc.lines().skip_while(|l| *l != HEADING);
    assert!(lines.next().is_some(), "no heading {HEADING:?}");
    let mut block = lines
        .take_while(|l| !is_heading(l))
        .skip_while(|l| l.trim_end() != "```toml");
    assert!(block.next().is_some(), "no toml example below {HEADING:?}");
    let text: Vec<&str> = block.take_while(|l| l.trim_end() != "```").collect();
    text.join("\n") + "\n"
}

/// A markdown heading of level 2 or deeper (a TOML comment starts with one `#`).
fn is_heading(line: &str) -> bool {
    line.starts_with("## ") || line.starts_with("### ") || line.starts_with("#### ")
}

/// Load `text` as the daemon loads its `config.toml`.
fn load(text: &str) -> anyhow::Result<Config> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("config.toml");
    std::fs::write(&path, text)?;
    let cfg = load_config(&path)?;
    cfg.validate()?;
    Ok(cfg)
}

/// The table headers of the example, for example `[mesh.tailscale]`.
fn tables(text: &str) -> Vec<&str> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or_default().trim())
        .filter(|l| l.starts_with('[') && l.ends_with(']'))
        .collect()
}

#[test]
fn the_example_of_section_9_4_loads() {
    let text = example();
    let cfg = load(&text).unwrap_or_else(|e| panic!("the example is refused: {e:#}\n{text}"));

    // The values arrive, so the block is the example and not an empty one.
    assert_eq!(cfg.mesh.transports, ["local", "tailscale", "iroh"]);
    assert_eq!(cfg.mesh.preferred.as_deref(), Some("local"));
    assert!(cfg.mesh.multi_node);
    assert!(cfg.mesh.tailscale.enabled);
    assert_eq!(cfg.security.max_tier_allowed, Tier::Native);
    for table in ["[node]", "[scheduler]", "[trust]", "[telemetry.otlp]"] {
        assert!(tables(&text).contains(&table), "no {table} in\n{text}");
    }
}

/// The parser refuses an unknown key in every table the example uses, so a
/// wrong key in the example fails the test above.
#[test]
fn an_unknown_key_in_any_table_of_the_example_is_refused() {
    let text = example();
    let tables = tables(&text);
    assert!(!tables.is_empty());
    for table in tables {
        let with_key: String = text
            .lines()
            .map(|l| {
                if l.split('#').next().unwrap_or_default().trim() == table {
                    format!("{l}\nno-such-key = 1\n")
                } else {
                    format!("{l}\n")
                }
            })
            .collect();
        let err = load(&with_key).expect_err(table);
        assert!(
            format!("{err:#}").contains("no-such-key"),
            "{table}: {err:#}"
        );
    }
}

/// The keys of the design that the section lists as refused are refused.
#[test]
fn the_keys_of_the_design_that_do_not_exist_are_refused() {
    for text in [
        "[node]\ndata_dir = \"/var/lib/entangle\"\n",
        "[node]\nidentity = \"/var/lib/entangle/identity.key\"\n",
        "[mesh]\nlisten = [\"0.0.0.0:11431\"]\n",
        "[mesh]\nchitchat-profile = \"home\"\n",
        "[mesh.local]\nmdns = true\n",
        "[mesh.iroh]\npkarr = true\n",
        "[mesh.iroh]\nrelay = \"default\"\n",
        "[mesh.tailscale]\nmagicdns-suffix = \"auto\"\n",
        "[plugins.builtin]\nmesh-local = \"enabled\"\n",
        "[trust]\npublishers = []\n",
        "[trust]\nentangle.peers = []\n",
        "[telemetry]\nopt_in = false\n",
        "[telemetry]\nendpoint = \"https://telemetry.example\"\n",
        "[compute.peers]\ntrusted = []\n",
    ] {
        assert!(load(text).is_err(), "accepted:\n{text}");
    }
}
