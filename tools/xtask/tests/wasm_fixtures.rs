//! The committed `.wasm` fixtures are compared byte for byte with a rebuild (CI
//! job `metric-plugins`), so their build must not depend on where the
//! repository and CARGO_HOME are.
//!
//! These tests read the committed files and the CI workflow, run the rustc
//! wrapper of the fixture builds, and run the build scripts with stand-ins for
//! the toolchain. They do not compile anything; the CI job does that.

use std::path::{Path, PathBuf};

/// Directories with committed fixtures and the scripts that build them.
const FIXTURE_DIRS: &[&str] = &[
    "crates/entangle-cli/tests/fixtures",
    "crates/entangle-host/tests/fixtures",
    "crates/entangle-scheduler/tests/fixtures",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn entries(dir: &str) -> Vec<PathBuf> {
    let dir = repo_root().join(dir);
    std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.unwrap().path())
        .collect()
}

/// Where `found` is in `bytes` without `before` in front of it.
fn without_prefix(bytes: &[u8], found: &str, before: &str) -> Vec<String> {
    let (found, before) = (found.as_bytes(), before.as_bytes());
    bytes
        .windows(found.len())
        .enumerate()
        .filter(|(at, window)| *window == found && !bytes[..*at].ends_with(before))
        .map(|(at, _)| {
            let around = at.saturating_sub(40)..(at + 80).min(bytes.len());
            String::from_utf8_lossy(&bytes[around]).into_owned()
        })
        .collect()
}

#[test]
fn committed_components_hold_no_path_of_the_machine_that_built_them() {
    let mut components = 0;
    for path in FIXTURE_DIRS.iter().flat_map(|dir| entries(dir)) {
        if path.extension().is_none_or(|e| e != "wasm") {
            continue;
        }
        components += 1;
        let bytes = std::fs::read(&path).unwrap();
        // A crate of the registry is in CARGO_HOME, a path dependency is in
        // the checkout.
        for (found, before) in [
            ("/registry/src/", "/entangle/cargo"),
            ("/crates/entangle-", "/entangle/src"),
        ] {
            let machine = without_prefix(&bytes, found, before);
            assert!(machine.is_empty(), "{}: {machine:#?}", path.display());
        }
    }
    assert!(components >= 12, "{components} components found");
}

/// The build scripts of the committed components, relative to the repository.
fn build_scripts() -> Vec<String> {
    let mut scripts: Vec<String> = FIXTURE_DIRS
        .iter()
        .map(|dir| format!("{dir}/build.sh"))
        .filter(|script| repo_root().join(script).is_file())
        .collect();
    let sources = "crates/entangle-host/fixtures-src";
    scripts.extend(entries(sources).into_iter().map(|source| {
        let name = source.file_name().unwrap().to_str().unwrap();
        format!("{sources}/{name}/build.sh")
    }));
    scripts.sort();
    assert!(scripts.len() >= 7, "{scripts:?}");
    scripts
}

#[test]
fn every_fixture_build_uses_the_path_independent_settings() {
    for script in build_scripts() {
        let text = std::fs::read_to_string(repo_root().join(&script)).unwrap();
        let mut set = false;
        let mut builds = 0;
        for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
            set |= line.starts_with(". ") && line.contains("/scripts/fixture-env.sh\"");
            if line.contains("cargo build") {
                builds += 1;
                assert!(set, "{script} does not source fixture-env.sh");
            }
        }
        assert!(builds > 0, "{script} builds nothing");
    }
}

#[test]
fn ci_rebuilds_and_compares_every_committed_component() {
    let path = repo_root().join(".github/workflows/ci.yml");
    let workflow: yaml_serde::Value =
        yaml_serde::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let commands: Vec<&str> = workflow["jobs"]["metric-plugins"]["steps"]
        .as_sequence()
        .expect("the steps of metric-plugins")
        .iter()
        .filter_map(|step| step["run"].as_str())
        .flat_map(str::lines)
        .map(str::trim)
        .collect();
    for script in build_scripts() {
        assert!(
            commands.contains(&script.as_str()),
            "CI does not run {script}"
        );
    }
    for dir in FIXTURE_DIRS {
        assert!(
            commands.iter().any(|line| {
                line.starts_with("git diff --exit-code")
                    && line.split_whitespace().any(|word| word == *dir)
            }),
            "CI does not compare all of {dir}"
        );
    }
}

/// Stand-ins for `rustup`, `rustc` and `cargo`, as bash functions. `cargo`
/// writes a new file for every component into the target directory that cargo
/// would use: `--target-dir`, else the variables, else `target`.
#[cfg(unix)]
const TOOLCHAIN_STAND_INS: &str = r#"
rustup() {
  case $1 in
    target) return 0 ;;
    run) shift 2; "$@" ;;
    *) return 1 ;;
  esac
}
rustc() {
  case $2 in
    sysroot) echo /sysroot ;;
    *) echo "commit-hash: 0" ;;
  esac
}
cargo() {
  local dir=${CARGO_TARGET_DIR:-${CARGO_BUILD_TARGET_DIR:-target}} name
  while [ $# -gt 0 ]; do
    if [ "$1" = --target-dir ]; then dir=$2; fi
    shift
  done
  mkdir -p "$dir/wasm32-wasip2/release"
  for name in $STAND_IN_ARTIFACTS; do
    printf new >"$dir/wasm32-wasip2/release/$name.wasm"
  done
}
"#;

#[cfg(unix)]
#[test]
fn a_fixture_build_copies_the_component_that_cargo_just_wrote() {
    let tree = tempfile::tempdir().unwrap();
    let root = tree.path();
    let copy = |file: &str| {
        let to = root.join(file);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(repo_root().join(file), to).unwrap();
    };
    copy("scripts/fixture-env.sh");
    copy("scripts/fixture-rustc.sh");
    let scripts = build_scripts();
    scripts.iter().for_each(|script| copy(script));
    // One script also lists the digests of its sources.
    for file in [
        "Cargo.lock",
        "Cargo.toml",
        "rust-toolchain.toml",
        "src/lib.rs",
    ] {
        copy(&format!("plugins/image-dehaze/{file}"));
    }

    // Every component with the directory of its source and its file name in
    // the target directory.
    let mut components = Vec::new();
    for dir in FIXTURE_DIRS {
        for path in entries(dir) {
            if path.extension().is_none_or(|e| e != "wasm") {
                continue;
            }
            let stem = path.file_stem().unwrap().to_str().unwrap().to_owned();
            let file = stem.replace('-', "_");
            let (source, artifact) = if dir.contains("entangle-host") {
                (format!("crates/entangle-host/fixtures-src/{stem}"), file)
            } else {
                (format!("plugins/{stem}"), format!("entangle_{file}"))
            };
            components.push((format!("{dir}/{stem}.wasm"), source, artifact));
        }
    }
    // A file of an earlier build in the default target directory.
    for (component, source, artifact) in &components {
        let release = root.join(source).join("target/wasm32-wasip2/release");
        std::fs::create_dir_all(&release).unwrap();
        std::fs::write(release.join(format!("{artifact}.wasm")), "old").unwrap();
        std::fs::create_dir_all(root.join(component).parent().unwrap()).unwrap();
    }

    let stand_ins = root.join("stand-ins.sh");
    std::fs::write(&stand_ins, TOOLCHAIN_STAND_INS).unwrap();
    let artifacts: Vec<&str> = components.iter().map(|c| c.2.as_str()).collect();
    for script in &scripts {
        let output = std::process::Command::new("bash")
            .arg(root.join(script))
            .env("BASH_ENV", &stand_ins)
            .env("STAND_IN_ARTIFACTS", artifacts.join(" "))
            .env_remove("CARGO_TARGET_DIR")
            .env("CARGO_BUILD_TARGET_DIR", root.join("elsewhere"))
            .output()
            .expect("bash");
        assert!(output.status.success(), "{script}: {output:?}");
    }

    for (component, _, _) in &components {
        let text = std::fs::read_to_string(root.join(component))
            .unwrap_or_else(|e| panic!("{component} was not built: {e}"));
        assert_eq!(text, "new", "{component}");
    }
}

/// The command line that `scripts/fixture-rustc.sh` runs, one argument on each
/// line. `printf` stands in for the compiler.
#[cfg(unix)]
fn wrapped(package: Option<&str>, out_dir: Option<&str>, args: &[&str]) -> Vec<String> {
    let mut command = std::process::Command::new("bash");
    command
        .arg(repo_root().join("scripts/fixture-rustc.sh"))
        .args(["printf", "%s\\n"])
        .args(args)
        .env_remove("CARGO_PKG_NAME")
        .env_remove("CARGO_PKG_VERSION")
        .env_remove("OUT_DIR");
    if let Some(name) = package {
        command
            .env("CARGO_PKG_NAME", name)
            .env("CARGO_PKG_VERSION", "0.1.0");
    }
    if let Some(dir) = out_dir {
        command.env("OUT_DIR", dir);
    }
    let output = command.output().expect("bash");
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[cfg(unix)]
#[test]
fn the_rustc_wrapper_replaces_only_what_depends_on_a_path() {
    let line = |metadata: &'static str| {
        [
            "--crate-name",
            "entangle_sdk",
            "/a b/src/lib.rs",
            "-C",
            metadata,
            "-C",
            "extra-filename=-8899",
            "--target",
            "wasm32-wasip2",
        ]
    };
    let expected = "metadata=fixture:entangle-sdk@0.1.0:entangle_sdk:wasm32-wasip2";

    let here = wrapped(Some("entangle-sdk"), None, &line("metadata=0011"));
    assert_eq!(here, line(expected));
    // cargo's value in a checkout at another path.
    assert_eq!(
        wrapped(Some("entangle-sdk"), None, &line("metadata=ffee")),
        here
    );

    let with_out_dir = wrapped(
        Some("entangle-sdk"),
        Some("/t/build/entangle-sdk-0a1b/out"),
        &line("metadata=0011"),
    );
    assert_eq!(with_out_dir[..here.len()], here[..]);
    assert_eq!(
        with_out_dir[here.len()..],
        ["--remap-path-prefix=/t/build/entangle-sdk-0a1b/out\
          =/entangle/target/build/entangle-sdk-0.1.0/out"]
    );

    // cargo's questions to the compiler go through as they are.
    let probe = ["-", "--crate-name", "___", "--print=cfg"];
    assert_eq!(wrapped(None, None, &probe), probe);
    assert_eq!(wrapped(Some("entangle-sdk"), None, &probe), probe);
    assert_eq!(
        wrapped(None, None, &line("metadata=0011")),
        line("metadata=0011")
    );
}
