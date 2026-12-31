//! The first-run commands in the documents are ones the program can run.

use std::path::Path;

fn read(file: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// `keyring add` takes the public key, and a plugin stays loaded only in the
/// daemon: `plugins load --allow-local` followed by `plugins invoke` fails.
#[test]
fn the_hello_world_walkthroughs_trust_the_key_and_load_into_the_daemon() {
    for file in [
        "docs/install.md",
        "docs/architecture.md",
        "examples/hello-world/README.md",
        "scripts/bootstrap.sh",
    ] {
        let text = read(file);
        let lines: Vec<&str> = text.lines().collect();
        let mut loads = 0;
        for (i, line) in lines.iter().enumerate() {
            if line.contains("entangle keyring add") && line.contains("self") {
                assert!(line.contains("<PUBLIC_KEY_HEX>"), "{file}: {line}");
            }
            if line.contains("plugins load examples/hello-world/dist") {
                loads += 1;
                assert!(!line.contains("--allow-local"), "{file}: {line}");
                let before = lines[i.saturating_sub(40)..=i].join("\n");
                assert!(
                    before.contains("entangled run"),
                    "{file}: nothing starts the daemon before {line}"
                );
            }
        }
        assert!(loads > 0, "{file}: the walkthrough moved; update this test");
    }
}

/// The operator who looks the code up finds the section at fault.
#[test]
fn the_refused_config_row_names_every_checked_section() {
    let row = read("docs/operations.md")
        .lines()
        .find(|l| l.starts_with("| `ENTANGLE-E0882` |"))
        .expect("the E0882 row")
        .to_owned();
    for section in [
        "[logs]",
        "[metrics]",
        "[telemetry.otlp]",
        "[mesh]",
        "[mesh.tailscale]",
        "[runtime.inference]",
    ] {
        assert!(row.contains(section), "{section} is not in: {row}");
    }
}
