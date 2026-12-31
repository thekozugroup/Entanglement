//! What the package build takes from its surroundings, and what it does not.
//!
//! cargo reads settings from environment variables and from configuration
//! files in every directory above the project and in `$CARGO_HOME`. None of
//! them is part of the source, so a setting that changes the compiled bytes
//! would make the package differ from what its provenance describes. The
//! package build
//!
//! * removes the environment variables that select or change the compiler,
//!   the profile or the linker ([`cargo_command`]). A cleared variable that
//!   would have changed this build is named on standard output;
//! * sets the compiler, both wrappers and the directories for intermediate
//!   files itself, which overrides the same settings in any configuration
//!   file (a `build.rustc-wrapper` in `~/.cargo/config.toml` has no effect);
//! * refuses (`ENTANGLE-E0970`) the settings of configuration files outside
//!   the project that it cannot override: `[profile]`, `[patch]`, `paths`,
//!   the wasm target's `linker` (also one in a `[target.'cfg(..)']` table),
//!   and `build.target` for a native plugin ([`require_no_outside_config`]).
//!
//! Configuration files between the project and its workspace root are source.
//! They apply, and the provenance covers them.
//!
//! # Not covered
//! Variables that only a build script, a macro or the crate itself reads
//! (`env!("X")`, `CFLAGS`) reach the build, as do the variables of an `[env]`
//! table, and so do the credentials and proxy settings that cargo needs. For
//! a native plugin the system linker is part of the host.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::cmd::crate_ids;
use crate::cmd::repro::{self, PinPolicy, PreparedBuild};

/// Variables cargo or rustc would read that must not reach the build.
/// `RUSTC_BOOTSTRAP` turns unstable features on, and build scripts that probe
/// the compiler then compile other code.
const CLEARED: &[&str] = &[
    "RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_BUILD_TARGET",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "RUSTC_BOOTSTRAP",
    "__CARGO_DEFAULT_LIB_METADATA",
];

/// `CARGO_TARGET_<TRIPLE>_LINKER` for `target`.
fn linker_var(target: &str) -> String {
    let triple: String = target
        .chars()
        .map(|c| match c {
            '-' | '.' => '_',
            c => c.to_ascii_uppercase(),
        })
        .collect();
    format!("CARGO_TARGET_{triple}_LINKER")
}

/// The variables among `present` to remove for a build of `target` (`None`:
/// a native build).
fn cleared_vars(present: impl Iterator<Item = String>, target: Option<&str>) -> Vec<String> {
    let linker = target.map(linker_var);
    let mut out: Vec<String> = present
        .filter(|k| {
            k.starts_with("CARGO_PROFILE_")
                || CLEARED.contains(&k.as_str())
                || Some(k) == linker.as_ref()
        })
        .collect();
    out.sort();
    out
}

/// `true` when clearing `var` changes this build: it is a release build that
/// passes its own flags, so other profiles and `RUSTFLAGS` (kept by
/// [`repro::prepare_build`]) are not worth a message.
fn worth_a_message(var: &str) -> bool {
    var.starts_with("CARGO_PROFILE_RELEASE_")
        || var == "CARGO_BUILD_TARGET"
        || var == "RUSTC_BOOTSTRAP"
        || var.ends_with("_LINKER")
}

/// The cargo process of a package build of `cargo_manifest`: arguments,
/// working directory and environment as `prepared` says. `target` is the
/// wasm target, `None` for a native build. Nothing is started.
pub fn cargo_command(
    cargo: &str,
    cargo_manifest: &Path,
    target: Option<&str>,
    prepared: &PreparedBuild,
    target_root: &Path,
) -> Result<Command> {
    let project = repro::project_dir(cargo_manifest);
    let mut cmd = Command::new(cargo);
    cmd.args(&prepared.recipe.cargo_args)
        .arg("--manifest-path")
        .arg(cargo_manifest)
        // Run from the project so its rust-toolchain.toml / .cargo/config apply.
        .current_dir(&project);
    let present = std::env::vars_os().filter_map(|(k, _)| k.into_string().ok());
    for var in cleared_vars(present, target) {
        if worth_a_message(&var) {
            println!(
                "[entangle] ignoring {var} from the environment: a package build takes this \
                 setting from the project only"
            );
        }
        cmd.env_remove(var);
    }
    cmd
        // Encoded form: the remap flags carry real paths, which may contain
        // spaces (cargo splits `RUSTFLAGS` on whitespace).
        .env("CARGO_ENCODED_RUSTFLAGS", prepared.encoded_rustflags())
        .env(
            "SOURCE_DATE_EPOCH",
            prepared.recipe.source_date_epoch.to_string(),
        )
        .env("CARGO_TARGET_DIR", target_root)
        // Intermediate files stay below the directory whose path is remapped.
        .env("CARGO_BUILD_BUILD_DIR", target_root)
        // Build output is relative in the dependency files, sources are not.
        .env("CARGO_BUILD_DEP_INFO_BASEDIR", target_root)
        .env("CARGO_INCREMENTAL", "0")
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .env("RUSTC", repro::rustc_program())
        // Set but empty is cargo's "no wrapper", whatever a config file says.
        .env("RUSTC_WRAPPER", "")
        .env("RUSTC_WORKSPACE_WRAPPER", "");
    match prepared.recipe.crate_ids.as_deref() {
        None => {}
        Some(crate_ids::SCHEME) => {
            let lock = repro::lockfile(&project)?;
            let text = std::fs::read_to_string(&lock)
                .with_context(|| format!("reading {}", lock.display()))?;
            crate_ids::use_stable_ids(&mut cmd, &text)
                .context("ENTANGLE-E0972: finding the `entangle` executable")?;
        }
        Some(other) => bail!(
            "ENTANGLE-E0972: the crate identity scheme {other:?} is unknown to this `entangle` \
             (it has {:?})",
            crate_ids::SCHEME
        ),
    }
    Ok(cmd)
}

/// The cargo configuration files cargo would read for `project` that are not
/// part of its source: those above its workspace root and the one in
/// `cargo_home`.
fn outside_config_files(project: &Path, cargo_home: Option<&Path>) -> Vec<PathBuf> {
    let root = repro::workspace_root(project);
    let inside =
        |dir: &Path| dir == project || (project.starts_with(&root) && dir.starts_with(&root));
    let mut dirs: Vec<PathBuf> = project
        .ancestors()
        .filter(|d| !inside(d))
        .map(|d| d.join(".cargo"))
        .collect();
    if let Some(home) = cargo_home {
        let home = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
        // `$CARGO_HOME` inside the project is still not source.
        if !dirs.contains(&home) {
            dirs.push(home);
        }
    }
    dirs.iter()
        .flat_map(|d| [d.join("config.toml"), d.join("config")])
        .filter(|f| f.is_file())
        .collect()
}

/// The settings of the cargo configuration `doc` that change a package build
/// for `target` (`None`: native) and that the build cannot override.
fn build_settings(doc: &toml::Table, target: Option<&str>) -> Vec<String> {
    let mut found = Vec::new();
    for key in ["profile", "patch"] {
        for (name, value) in doc
            .get(key)
            .and_then(|v| v.as_table())
            .into_iter()
            .flatten()
        {
            // Only the release profile is built; a custom one is not selected.
            if key == "patch" || name == "release" {
                found.push(format!("[{key}.{name}] {}", one_line(value)));
            }
        }
    }
    if let Some(paths) = doc.get("paths") {
        found.push(format!("paths = {}", one_line(paths)));
    }
    let setting = |table: &str, key: &str| {
        doc.get(table)
            .and_then(|t| t.get(key))
            .map(|v| (format!("[{table}] {key}"), v))
    };
    match target {
        Some(t) => {
            // A cfg() table is not evaluated: it may match the target.
            for (name, table) in doc
                .get("target")
                .and_then(|v| v.as_table())
                .into_iter()
                .flatten()
                .filter(|(name, _)| *name == t || name.starts_with("cfg("))
            {
                if let Some(linker) = table.get("linker") {
                    found.push(format!("[target.{name}] linker = {}", one_line(linker)));
                }
            }
        }
        None => {
            if let Some((name, value)) = setting("build", "target") {
                found.push(format!("{name} = {}", one_line(value)));
            }
        }
    }
    found
}

fn one_line(v: &toml::Value) -> String {
    v.to_string()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Refuse (`ENTANGLE-E0970`; a warning with [`PinPolicy::Warn`]) a build
/// that a cargo configuration file outside the project would change. Reads
/// configuration files only.
pub fn require_no_outside_config(
    project: &Path,
    target: Option<&str>,
    policy: PinPolicy,
) -> Result<()> {
    let project = std::fs::canonicalize(project)
        .with_context(|| format!("resolving {}", project.display()))?;
    let found = outside_settings(&project, repro::cargo_home().as_deref(), target);
    if found.is_empty() {
        return Ok(());
    }
    let list: Vec<String> = found
        .iter()
        .flat_map(|(file, settings)| {
            settings
                .iter()
                .map(move |s| format!("  {}: {s}", file.display()))
        })
        .collect();
    let msg = format!(
        "ENTANGLE-E0970: cargo configuration outside {} changes this build:\n{}\n\
         The package would differ from one built elsewhere, and provenance.json does not record \
         these settings. Move them into the project (Cargo.toml, or .cargo/config.toml next to \
         it) or remove them, and build again.",
        project.display(),
        list.join("\n")
    );
    if policy == PinPolicy::Warn {
        eprintln!("warning: {msg}");
        return Ok(());
    }
    bail!("{msg} Nothing was built or written.")
}

/// Refuse (`ENTANGLE-E0974`) to build a clone in `dir` when a directory above
/// it has a cargo configuration or a toolchain file. Such a file can name
/// programs for cargo to run, and it is not part of the cloned source. The
/// user's own configuration in `$CARGO_HOME` applies as to every build.
pub fn require_no_config_above(dir: &Path) -> Result<()> {
    let dir = std::fs::canonicalize(dir).with_context(|| format!("resolving {}", dir.display()))?;
    let home = repro::cargo_home().and_then(|h| std::fs::canonicalize(h).ok());
    let found = dir.ancestors().flat_map(|above| {
        let cargo = above.join(".cargo");
        let is_home = std::fs::canonicalize(&cargo).ok() == home && home.is_some();
        let config = [cargo.join("config.toml"), cargo.join("config")];
        config.into_iter().filter(move |_| !is_home).chain([
            above.join("rust-toolchain.toml"),
            above.join("rust-toolchain"),
        ])
    });
    let found: Vec<String> = found
        .filter(|f| f.symlink_metadata().is_ok())
        .map(|f| f.display().to_string())
        .collect();
    if found.is_empty() {
        return Ok(());
    }
    bail!(
        "ENTANGLE-E0974: a clone in {} would be built with settings that are not part of its \
         source:\n  {}\nMove these files away, or verify against a source directory without --clone.",
        dir.display(),
        found.join("\n  ")
    )
}

fn outside_settings(
    project: &Path,
    cargo_home: Option<&Path>,
    target: Option<&str>,
) -> BTreeMap<PathBuf, Vec<String>> {
    let mut out = BTreeMap::new();
    for file in outside_config_files(project, cargo_home) {
        // cargo itself stops on a file it cannot read or parse.
        let Some(doc) = std::fs::read_to_string(&file)
            .ok()
            .and_then(|t| toml::from_str::<toml::Table>(&t).ok())
        else {
            continue;
        };
        let settings = build_settings(&doc, target);
        if !settings.is_empty() {
            out.insert(file, settings);
        }
    }
    out
}

/// `value` as the program to run, `None` when unset or empty.
pub fn non_empty(value: Option<OsString>) -> Option<OsString> {
    value.filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(p: &Path, text: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    #[test]
    fn variables_that_change_the_output_are_cleared_and_others_are_kept() {
        let present = [
            "CARGO_PROFILE_RELEASE_LTO",
            "CARGO_PROFILE_DEV_DEBUG",
            "CARGO_TARGET_WASM32_WASIP2_LINKER",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
            "CARGO_BUILD_TARGET",
            "RUSTC_BOOTSTRAP",
            "CARGO_HTTP_CAINFO",
            "CARGO_NET_OFFLINE",
            "PATH",
        ];
        let list = |t| cleared_vars(present.iter().map(|s| (*s).to_owned()), t);
        assert_eq!(
            list(Some("wasm32-wasip2")),
            [
                "CARGO_BUILD_TARGET",
                "CARGO_PROFILE_DEV_DEBUG",
                "CARGO_PROFILE_RELEASE_LTO",
                "CARGO_TARGET_WASM32_WASIP2_LINKER",
                "RUSTC_BOOTSTRAP",
            ]
        );
        // The host's linker belongs to the host.
        assert!(!list(None).iter().any(|v| v.ends_with("_LINKER")));
    }

    #[test]
    fn configuration_above_the_workspace_root_and_in_cargo_home_is_outside() {
        let d = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(d.path()).unwrap();
        write(
            &base.join("ws/Cargo.toml"),
            "[workspace]\nmembers = [\"m\"]\n",
        );
        write(
            &base.join("ws/m/Cargo.toml"),
            "[package]\nname = \"m\"\nversion = \"0.1.0\"\n",
        );
        let profile = "[profile.release]\nopt-level = 0\n";
        write(&base.join(".cargo/config.toml"), profile);
        write(&base.join("home/config.toml"), profile);
        write(&base.join("ws/.cargo/config.toml"), profile);
        write(&base.join("ws/m/.cargo/config"), profile);
        let member = base.join("ws/m");
        let home = base.join("home");
        let found = outside_settings(&member, Some(&home), Some("wasm32-wasip2"));
        // Files above the test directory could exist; none may be in ws/.
        assert!(!found.keys().any(|f| f.starts_with(base.join("ws"))));
        for f in [base.join(".cargo/config.toml"), home.join("config.toml")] {
            assert_eq!(found[&f], ["[profile.release] { opt-level = 0 }"]);
        }
        // `~/.cargo` is both above the project and the cargo home: one entry.
        let same = outside_config_files(&member, Some(&base.join(".cargo")));
        assert_eq!(
            same.iter()
                .filter(|f| **f == base.join(".cargo/config.toml"))
                .count(),
            1
        );
    }

    #[test]
    fn only_settings_that_the_build_cannot_override_are_refused() {
        let doc = |t: &str| toml::from_str::<toml::Table>(t).unwrap();
        let harmless = doc(
            "[build]\nrustc-wrapper = \"sccache\"\njobs = 2\ntarget-dir = \"/t\"\n\
             rustflags = [\"-Cdebuginfo=2\"]\n[net]\noffline = true\n[profile.dev]\ndebug = 1\n\
             [target.x86_64-unknown-linux-gnu]\nlinker = \"clang\"\n[alias]\nb = \"build\"\n",
        );
        assert!(build_settings(&harmless, Some("wasm32-wasip2")).is_empty());
        assert!(build_settings(&harmless, None).is_empty());

        let wasm = doc(
            "paths = [\"/x\"]\n[target.wasm32-wasip2]\nlinker = \"my-ld\"\n\
             [patch.crates-io]\na = { path = \"/a\" }\n[build]\ntarget = \"wasm32-wasip1\"\n",
        );
        let found = build_settings(&wasm, Some("wasm32-wasip2"));
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(found.iter().any(|f| f.starts_with("[patch.crates-io]")));
        assert!(found.contains(&"paths = [\"/x\"]".to_owned()));
        assert!(found.contains(&"[target.wasm32-wasip2] linker = \"my-ld\"".to_owned()));
        let cfg = doc("[target.'cfg(target_family = \"wasm\")']\nlinker = \"my-ld\"\n");
        let found = build_settings(&cfg, Some("wasm32-wasip2"));
        assert_eq!(
            found,
            ["[target.cfg(target_family = \"wasm\")] linker = \"my-ld\""]
        );
        assert!(build_settings(&cfg, None).is_empty());
        // --target decides for wasm; nothing does for a native build.
        assert!(
            build_settings(&wasm, None).contains(&"[build] target = \"wasm32-wasip1\"".to_owned())
        );
    }
}
