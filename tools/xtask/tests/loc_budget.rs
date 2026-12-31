//! `cargo xtask loc-budget` against fixture crates in temp dirs.

use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

fn write(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

fn fixture(budget: usize) -> TempDir {
    let d = TempDir::new().unwrap();
    // a: 3 counted lines; the cfg(test) module, comments, blanks and tests/ are not counted.
    write(
        d.path(),
        "crates/a/src/lib.rs",
        "//! doc\n\nfn one() {\n    let _ = 1;\n}\n\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n",
    );
    write(
        d.path(),
        "crates/a/tests/it.rs",
        "fn big() {}\n".repeat(50).as_str(),
    );
    // b: 2 counted lines (mod decl + nested module file); tests.rs is skipped.
    write(d.path(), "crates/b/src/lib.rs", "pub mod m;\n");
    write(d.path(), "crates/b/src/m.rs", "pub fn f() {}\n");
    write(d.path(), "crates/b/src/tests.rs", "fn x() {}\nfn y() {}\n");
    write(
        d.path(),
        "cfg.toml",
        &format!(
            "budget = {budget}\ncrates = [\"crates/a\", \"crates/b\"]\nnot_yet_present = [\"crates/c\"]\n"
        ),
    );
    d
}

fn run(d: &TempDir) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["loc-budget", "--root"])
        .arg(d.path())
        .arg("--config")
        .arg(d.path().join("cfg.toml"))
        .output()
        .unwrap()
}

#[test]
fn within_budget_passes_and_prints_breakdown() {
    // Total 5: under a budget of 6 (a budget of 5 is not "under": see
    // `a_total_equal_to_the_budget_fails`).
    let d = fixture(6);
    let out = run(&d);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("crates/a") && stdout.contains("crates/b"),
        "{stdout}"
    );
    assert!(stdout.contains("absent"), "{stdout}");
    assert!(
        stdout.contains("TOTAL") && stdout.contains(" 5 "),
        "{stdout}"
    );
    assert!(stdout.contains("loc-budget OK: 5 < 6"), "{stdout}");
}

#[test]
fn over_budget_fails_with_the_overage() {
    let d = fixture(4);
    let out = run(&d);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("over the 4 budget by 1"), "{stderr}");
    assert!(String::from_utf8_lossy(&out.stdout).contains("crates/a"));
}

/// Spec §10: the crates must "total < 25k LOC" — a total equal to the budget
/// is not under it.
#[test]
fn a_total_equal_to_the_budget_fails() {
    let d = fixture(5);
    let out = run(&d);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stdout}{stderr}");
    assert!(
        stderr.contains("trust footprint is 5 LOC") && stderr.contains("must stay under the 5"),
        "{stderr}"
    );
    assert!(!stdout.contains("loc-budget OK"), "{stdout}");
}

#[test]
fn missing_listed_crate_is_an_error() {
    let d = fixture(100);
    write(
        d.path(),
        "cfg.toml",
        "budget = 100\ncrates = [\"crates/a\", \"crates/zzz\"]\n",
    );
    let out = run(&d);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("crates/zzz"));
}

/// Test support that several crates use is behind the feature `testing` and is
/// not counted, so nothing but a test may turn that feature on.
#[test]
fn no_program_is_built_with_test_support() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let is_testing = |feature: &toml::Value| {
        let feature = feature.as_str().unwrap();
        feature == "testing" || feature.ends_with("/testing")
    };
    let any = |list: Option<&toml::Value>| {
        list.and_then(toml::Value::as_array)
            .is_some_and(|features| features.iter().any(is_testing))
    };
    let mut seen = 0;
    let manifests = ["crates", "tools", "plugins"]
        .into_iter()
        .flat_map(|dir| std::fs::read_dir(root.join(dir)).unwrap())
        .map(|entry| entry.unwrap().path().join("Cargo.toml"))
        .chain([root.join("Cargo.toml")])
        .filter(|path| path.is_file());
    for path in manifests {
        let text = std::fs::read_to_string(&path).unwrap();
        let manifest: toml::Table = text.parse().unwrap();
        let mut tables = vec![&manifest];
        tables.extend(manifest.get("workspace").and_then(toml::Value::as_table));
        let targets = manifest.get("target").and_then(toml::Value::as_table);
        let targets = targets.into_iter().flat_map(|t| t.values());
        tables.extend(targets.filter_map(toml::Value::as_table));
        for table in tables {
            for key in ["dependencies", "build-dependencies"] {
                let dependencies = table.get(key).and_then(toml::Value::as_table);
                for (name, dependency) in dependencies.into_iter().flatten() {
                    assert!(
                        !any(dependency.get("features")),
                        "{}: [{key}] {name}",
                        path.display()
                    );
                }
            }
            let dev = table
                .get("dev-dependencies")
                .and_then(toml::Value::as_table);
            seen += dev.map_or(0, |dev| {
                dev.values().filter(|d| any(d.get("features"))).count()
            });
        }
        let features = manifest.get("features").and_then(toml::Value::as_table);
        for (name, list) in features.into_iter().flatten() {
            assert!(!any(Some(list)), "{}: feature {name}", path.display());
        }
    }
    assert!(
        seen >= 2,
        "the tests of entangle-oci and entangle-cli use it"
    );
}
