//! Spec §10.1: the direct dependencies of the trust layer are pinned, the
//! commands of CI use the committed lockfiles, and CI checks that `cargo vet`
//! knows every dependency.
//!
//! The trust layer is the crate list of `docs/trust-footprint.toml` and the
//! first-party crates that those depend on.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use toml::Table;

/// Plugin workspaces build this crate with lockfiles of their own, so it states
/// ranges. Other crates of the trust layer pin the same dependencies.
const GUEST_FACING: &str = "entangle-types";

/// The crates that the description of the `crypto-safe` criteria in
/// `supply-chain/audits.toml` names.
const CRYPTO: &[&str] = &["biscuit-auth", "blake3", "ed25519-dalek"];

/// Named as pinned by the mesh table of spec §10.1. Not in the trust layer.
const PINNED_TRANSPORT: &[&str] = &["iroh", "mdns-sd"];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &str) -> String {
    let path = repo_root().join(path);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn table(path: &str) -> Table {
    read(path).parse().unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The manifests of the workspace members, by package name.
fn members(root: &Table) -> BTreeMap<String, Table> {
    root["workspace"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|dir| {
            let manifest = table(&format!("{}/Cargo.toml", dir.as_str().unwrap()));
            let name = manifest["package"]["name"].as_str().unwrap().to_owned();
            (name, manifest)
        })
        .collect()
}

/// Every entry of the tables that end up in a build: `dependencies` and
/// `build-dependencies`, for all targets. Test dependencies are left out.
fn dependencies(manifest: &Table) -> Vec<(&str, &toml::Value)> {
    let targets = manifest
        .get("target")
        .and_then(|t| t.as_table())
        .into_iter()
        .flat_map(|t| t.values().filter_map(|v| v.as_table()));
    std::iter::once(manifest)
        .chain(targets)
        .flat_map(|t| {
            ["dependencies", "build-dependencies"]
                .into_iter()
                .filter_map(|kind| t.get(kind)?.as_table())
        })
        .flat_map(|t| t.iter().map(|(name, spec)| (name.as_str(), spec)))
        .collect()
}

/// The listed crates and every first-party crate they depend on.
fn trust_layer(listed: &[String], members: &BTreeMap<String, Table>) -> BTreeSet<String> {
    let mut todo = listed.to_vec();
    let mut layer = BTreeSet::new();
    while let Some(name) = todo.pop() {
        let manifest = members
            .get(&name)
            .unwrap_or_else(|| panic!("{name} is not a workspace member"));
        if !layer.insert(name) {
            continue;
        }
        for (dependency, _) in dependencies(manifest) {
            if members.contains_key(dependency) {
                todo.push(dependency.to_owned());
            }
        }
    }
    layer
}

/// `=x.y.z`, with all three numbers.
fn is_exact(requirement: &str) -> bool {
    let Some(version) = requirement.strip_prefix('=') else {
        return false;
    };
    let version = version.split(['-', '+']).next().unwrap_or_default();
    let numbers: Vec<_> = version.split('.').collect();
    numbers.len() == 3 && numbers.iter().all(|n| n.parse::<u64>().is_ok())
}

/// The requirement of an entry of `[workspace.dependencies]`.
fn requirement(spec: &toml::Value) -> Option<&str> {
    spec.as_str()
        .or_else(|| spec.get("version").and_then(|v| v.as_str()))
}

/// What is not pinned, one line each.
fn unpinned(
    layer: &BTreeSet<String>,
    members: &BTreeMap<String, Table>,
    workspace: &Table,
) -> Vec<String> {
    let mut problems = Vec::new();
    let mut inherited = BTreeSet::new();
    for name in layer.iter().filter(|n| *n != GUEST_FACING) {
        for (dependency, spec) in dependencies(&members[name]) {
            if members.contains_key(dependency) {
                continue;
            }
            if spec.get("workspace").and_then(|w| w.as_bool()) == Some(true) {
                inherited.insert(dependency);
            } else {
                problems.push(format!(
                    "{name}: {dependency} does not inherit the workspace pin"
                ));
            }
        }
    }
    if layer.contains(GUEST_FACING) {
        for (dependency, _) in dependencies(&members[GUEST_FACING]) {
            if !members.contains_key(dependency) && !inherited.contains(dependency) {
                problems.push(format!(
                    "{GUEST_FACING}: no other crate of the trust layer pins {dependency}"
                ));
            }
        }
    }
    for dependency in inherited {
        let found = workspace.get(dependency).and_then(requirement);
        if !found.is_some_and(is_exact) {
            problems.push(format!("{dependency}: {found:?} is not `=x.y.z`"));
        }
    }
    problems
}

#[test]
fn direct_dependencies_of_the_trust_layer_are_pinned() {
    let root = table("Cargo.toml");
    let members = members(&root);
    let listed: Vec<String> = table("docs/trust-footprint.toml")["crates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|path| {
            let path = path.as_str().unwrap();
            path.rsplit('/').next().unwrap().to_owned()
        })
        .collect();
    let layer = trust_layer(&listed, &members);
    assert!(layer.len() >= listed.len(), "{layer:?}");

    let workspace = root["workspace"]["dependencies"].as_table().unwrap();
    let problems = unpinned(&layer, &members, workspace);
    assert!(problems.is_empty(), "{}", problems.join("\n"));

    for name in PINNED_TRANSPORT {
        let found = workspace.get(*name).and_then(requirement);
        assert!(found.is_some_and(is_exact), "{name}: {found:?}");
    }
}

#[test]
fn the_pin_check_reports_ranges_and_local_requirements() {
    let parse = |text: &str| text.parse::<Table>().unwrap();
    let members: BTreeMap<String, Table> = [
        (
            "kernel",
            "[dependencies]\n\
             ranged.workspace = true\n\
             own = \"=1.0.0\"\n\
             pinned.workspace = true\n\
             [target.'cfg(unix)'.dependencies]\n\
             unix.workspace = true\n\
             [dev-dependencies]\n\
             test-only = \"1\"\n\
             [dependencies.helper]\n\
             workspace = true\n",
        ),
        ("helper", "[build-dependencies]\nbuilder.workspace = true\n"),
        (GUEST_FACING, "[dependencies]\nalone = \"1\"\n"),
        ("outside", "[dependencies]\nloose = \"1\"\n"),
    ]
    .into_iter()
    .map(|(name, text)| (name.to_owned(), parse(text)))
    .collect();
    let workspace = parse(
        "ranged = \"1\"\n\
         pinned = { version = \"=1.2.3\" }\n\
         unix = \"~0.2\"\n\
         builder = \"=2\"\n",
    );

    let layer = trust_layer(&["kernel".to_owned(), GUEST_FACING.to_owned()], &members);
    assert!(layer.contains("helper") && !layer.contains("outside"));
    assert_eq!(
        unpinned(&layer, &members, &workspace),
        [
            "kernel: own does not inherit the workspace pin",
            "entangle-types: no other crate of the trust layer pins alone",
            "builder: Some(\"=2\") is not `=x.y.z`",
            "ranged: Some(\"1\") is not `=x.y.z`",
            "unix: Some(\"~0.2\") is not `=x.y.z`",
        ]
    );
}

/// `crates/entangle-cli/tests/workflows.rs` checks the commands written in the
/// workflows. These are the ones they run through an alias or a script.
#[test]
fn the_xtask_alias_and_the_fixture_scripts_are_locked() {
    let alias = table(".cargo/config.toml")["alias"]["xtask"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(alias.split_whitespace().any(|a| a == "--locked"), "{alias}");

    let mut scripts = vec![repo_root().join("crates/entangle-scheduler/tests/fixtures/build.sh")];
    let sources = repo_root().join("crates/entangle-host/fixtures-src");
    for entry in std::fs::read_dir(sources).unwrap() {
        let script = entry.unwrap().path().join("build.sh");
        if script.is_file() {
            scripts.push(script);
        }
    }
    assert!(scripts.len() > 3, "{scripts:?}");
    for script in scripts {
        let text = std::fs::read_to_string(&script).unwrap();
        let mut builds = 0;
        for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
            if line.contains("cargo build") {
                builds += 1;
                assert!(line.contains("--locked"), "{}: {line}", script.display());
            }
        }
        assert!(builds > 0, "{} builds nothing", script.display());
    }
}

/// `cargo vet` asks for `safe-to-deploy` unless a policy says more. So each
/// crate that uses one of the named crypto crates needs a policy for it.
#[test]
fn every_user_of_a_crypto_crate_asks_for_a_crypto_review() {
    let policy = table("supply-chain/config.toml");
    let mut users = 0;
    for (name, manifest) in members(&table("Cargo.toml")) {
        for (dependency, _) in dependencies(&manifest) {
            if !CRYPTO.contains(&dependency) {
                continue;
            }
            users += 1;
            let criteria = policy["policy"]
                .get(&name)
                .and_then(|p| p.get("dependency-criteria"))
                .and_then(|c| c.get(dependency))
                .and_then(|c| c.as_str());
            assert_eq!(
                criteria,
                Some("crypto-safe"),
                "[policy.{name}] in supply-chain/config.toml: dependency-criteria for {dependency}"
            );
        }
    }
    assert!(users > CRYPTO.len(), "{users}");
}

/// The crates of [`CRYPTO`], the Ed25519 crates under them and the hash that
/// Ed25519 uses.
const SIGNING_AND_HASHING: &[&str] = &[
    "biscuit-auth",
    "blake3",
    "curve25519-dalek",
    "ed25519",
    "ed25519-dalek",
    "sha2",
    "signature",
];

/// The versions of a crate that the exemptions or this project's audits record
/// as `crypto-safe`. No imported audit grants that criteria.
fn crypto_safe_versions(name: &str) -> BTreeSet<String> {
    let config = table("supply-chain/config.toml");
    let audits = table("supply-chain/audits.toml");
    [&config["exemptions"], &audits["audits"]]
        .into_iter()
        .filter_map(|t| t.get(name)?.as_array())
        .flatten()
        .filter(|entry| entry.get("criteria").and_then(|c| c.as_str()) == Some("crypto-safe"))
        .filter_map(|entry| entry.get("version")?.as_str().map(str::to_owned))
        .collect()
}

/// The README gives examples of crates that need no crypto review. That holds
/// only for a crate of which no version needs one.
#[test]
fn the_readme_examples_without_a_crypto_review_have_no_crypto_review() {
    let readme = read("supply-chain/README.md");
    let (_, after) = readme
        .split_once("Other cryptographic crates, such as")
        .expect("supply-chain/README.md gives examples");
    let (list, _) = after
        .split_once("need `safe-to-deploy` only")
        .expect("the examples need `safe-to-deploy` only");
    // Every second piece is between backticks.
    let examples: Vec<&str> = list.split('`').skip(1).step_by(2).collect();
    assert!(!examples.is_empty(), "{list}");
    let locked = table("Cargo.lock");
    for name in examples {
        assert!(
            locked["package"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["name"].as_str() == Some(name)),
            "{name} is not in Cargo.lock"
        );
        let reviewed = crypto_safe_versions(name);
        assert!(
            reviewed.is_empty(),
            "supply-chain/README.md: {name} {reviewed:?} needs `crypto-safe`"
        );
    }
}

/// A policy applies to what first-party crates depend on, so another version of
/// the same crate can need less. The README names those versions.
#[test]
fn the_readme_names_the_crypto_versions_without_a_crypto_review() {
    let without: BTreeSet<(String, String)> = table("Cargo.lock")["package"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["name"].as_str().unwrap(), p["version"].as_str().unwrap()))
        .filter(|(name, version)| {
            SIGNING_AND_HASHING.contains(name) && !crypto_safe_versions(name).contains(*version)
        })
        .map(|(name, version)| (name.to_owned(), version.to_owned()))
        .collect();

    // Written as the name in backticks and then the version.
    let readme = read("supply-chain/README.md");
    let mut named = BTreeSet::new();
    for name in SIGNING_AND_HASHING {
        for (_, after) in readme
            .match_indices(&format!("`{name}`"))
            .map(|(at, found)| readme.split_at(at + found.len()))
        {
            let word = after.split_whitespace().next().unwrap_or_default();
            let version = word
                .trim_end_matches(|c: char| !c.is_ascii_digit())
                .to_owned();
            if after.starts_with(char::is_whitespace)
                && version.starts_with(|c: char| c.is_ascii_digit())
            {
                named.insert(((*name).to_owned(), version));
            }
        }
    }
    assert_eq!(named, without, "supply-chain/README.md");
}

/// `cargo vet regenerate exemptions` reads Cargo.lock with `--locked`, so it
/// stops after a changed pin until the lockfile has followed.
#[test]
fn the_documents_name_every_step_of_a_version_change() {
    for path in [
        "Cargo.toml",
        "supply-chain/README.md",
        "docs/release/advisories.md",
    ] {
        let text = read(path);
        let lock = text
            .find("cargo update --workspace")
            .unwrap_or_else(|| panic!("{path} does not say how Cargo.lock follows an edit"));
        assert!(
            text[lock..].contains("cargo vet regenerate exemptions"),
            "{path}: the exemptions are regenerated after the lockfile"
        );
        assert!(
            text.contains("cargo generate-lockfile"),
            "{path} does not warn against the command that cargo suggests"
        );
    }
}

/// The exemption table is complete when `cargo vet` passes on the committed
/// files, without fetching newer audits. That `phase-1-acceptance` needs the
/// job is checked with the other jobs.
#[test]
fn ci_checks_the_vet_table() {
    let ci: serde_yaml::Value = serde_yaml::from_str(&read(".github/workflows/ci.yml")).unwrap();
    let job = &ci["jobs"]["vet"];
    for key in ["if", "continue-on-error"] {
        assert!(job.get(key).is_none(), "the vet job has `{key}`");
    }
    let commands: Vec<&str> = job["steps"]
        .as_sequence()
        .expect("ci.yml has a job `vet`")
        .iter()
        .filter_map(|step| step["run"].as_str())
        .map(str::trim)
        .collect();
    assert_eq!(commands.last(), Some(&"cargo vet --locked"), "{commands:?}");
    assert!(
        commands.iter().any(
            |c| c.starts_with("cargo install cargo-vet --version ") && c.ends_with(" --locked")
        ),
        "{commands:?}"
    );
}
