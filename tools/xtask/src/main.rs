//! Entanglement xtask — workspace automation tasks (build, sign, package).
//!
//! This binary is invoked via `cargo xtask <task>` and is not a library crate.
//! It is excluded from rustdoc contracts.
//!
//! Usage:
//! ```text
//! cargo xtask plugin build <DIR> [--key PATH]   # any plugin directory
//! cargo xtask hello-world build [--key PATH]    # alias for examples/hello-world
//! cargo xtask hash-it build [--key PATH]        # alias for examples/hash-it
//! cargo xtask bus-factor | rotation-note-check | commit-share | maintainers-check
//! cargo xtask loc-budget
//! cargo xtask acceptance --log <RUNNER>=<FILE>...
//! ```
//!
//! # Why this file no longer contains a build pipeline
//!
//! Building and signing a plugin used to live here, hardcoded to the two
//! bundled example names, which meant a third party had no supported way to
//! produce a signed package at all. That pipeline now lives in the shipped CLI
//! (`entangle plugins build <DIR>`, see `crates/entangle-cli/src/cmd/package.rs`)
//! because the audience for it is a plugin author who has the `entangle` binary
//! but not this repository checked out.
//!
//! xtask keeps working for contributors by *delegating* to that one
//! implementation rather than carrying a second copy of the signing and
//! manifest-rendering logic — the two must never be able to drift, since a
//! divergence in the rendered plugin id is exactly what produced the
//! `ENTANGLE-E0201` load failures. Shelling out to `cargo run -p entangle-cli`
//! is consistent with what xtask already does (it shells out to `cargo` and
//! `rustup`) and keeps `cargo xtask` free of heavy runtime dependencies.

mod acceptance;
mod governance;
mod loc;
mod spec_ids;

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "xtask", about = "Entanglement workspace tasks")]
struct Cli {
    #[command(subcommand)]
    command: Task,
}

#[derive(Subcommand)]
enum Task {
    /// Build and sign any plugin directory.
    Plugin {
        #[command(subcommand)]
        action: PluginAction,
    },
    /// Alias for `plugin build examples/hello-world`.
    #[command(name = "hello-world")]
    HelloWorld {
        #[command(subcommand)]
        action: ExampleAction,
    },
    /// Alias for `plugin build examples/hash-it`.
    #[command(name = "hash-it")]
    HashIt {
        #[command(subcommand)]
        action: ExampleAction,
    },
    /// ATC-BUS-1: every role has >= 2 active holders (a merge into a crate the
    /// role owns in 60 days). Exits non-zero on a violation.
    #[command(name = "bus-factor")]
    BusFactor {
        /// Roles file.
        #[arg(long, default_value = "docs/maintainers/roles.toml")]
        roles: PathBuf,
        /// Git repository to read merges and .github/CODEOWNERS from.
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Override "now" (unix seconds), for tests.
        #[arg(long)]
        now: Option<i64>,
        /// Write the P0 issue body here when there is a violation.
        #[arg(long)]
        report: Option<PathBuf>,
    },
    /// Spec §2.3/§10: L1+L2 trust-footprint LOC must stay under the budget in
    /// `docs/trust-footprint.toml` (total < budget). Prints a per-crate
    /// breakdown; exits non-zero when the total reaches or exceeds it.
    #[command(name = "loc-budget")]
    LocBudget {
        /// Crate list and budget.
        #[arg(long, default_value = "docs/trust-footprint.toml")]
        config: PathBuf,
        /// Directory the crate paths in the config are relative to.
        #[arg(long, default_value = ".")]
        root: PathBuf,
    },
    /// Spec §16: a table of the propositions and the platforms they passed on,
    /// from the output of `cargo test`. Exits non-zero unless each one passed
    /// on every platform that it is tested on.
    Acceptance {
        /// The test output of one platform, as `<runner>=<file>`.
        #[arg(long = "log", value_name = "RUNNER=FILE", required = true)]
        logs: Vec<String>,
        /// The architecture document.
        #[arg(long, default_value = "docs/architecture.md")]
        spec: PathBuf,
        /// The IDs that are tested on one operating system only.
        #[arg(long, default_value = "docs/acceptance.toml")]
        limits: PathBuf,
    },
    /// ATC-BUS-2: the newest note in docs/governance/rotations.md must be at
    /// most 35 days old and list >= 2 holders per role. Exits non-zero
    /// otherwise.
    #[command(name = "rotation-note-check")]
    RotationNoteCheck {
        /// Rotations file.
        #[arg(long, default_value = "docs/governance/rotations.md")]
        file: PathBuf,
        /// Maximum age in days.
        #[arg(long, default_value_t = governance::ROTATION_MAX_AGE_DAYS)]
        max_age_days: i64,
        /// Override today's date (YYYY-MM-DD), for tests.
        #[arg(long)]
        today: Option<String>,
        /// Roles file that declares who holds each role.
        #[arg(long, default_value = "docs/maintainers/roles.toml")]
        roles: PathBuf,
    },
    /// Spec 12.1 monthly review: list each crate's largest author over the
    /// last 60 days and flag shares over 80 %. A report; it does not fail.
    #[command(name = "commit-share")]
    CommitShare {
        /// Roles file, to map authors to handles.
        #[arg(long, default_value = "docs/maintainers/roles.toml")]
        roles: PathBuf,
        /// Git repository to read commits from.
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Override "now" (unix seconds), for tests.
        #[arg(long)]
        now: Option<i64>,
    },
    /// Spec 12.1: every trust-footprint crate, entangle-bin and entangle-cli
    /// names >= 2 maintainers in MAINTAINERS.md. Exits non-zero otherwise.
    #[command(name = "maintainers-check")]
    MaintainersCheck {
        /// Repository root.
        #[arg(long, default_value = ".")]
        root: PathBuf,
    },
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Subcommand)]
enum PluginAction {
    /// Build the plugin at DIR and sign it into DIR/dist/.
    Build {
        /// Plugin project directory (contains Cargo.toml + entangle.toml).
        dir: PathBuf,
        /// Path to the identity key PEM file.
        /// Defaults to ~/.entangle/identity.key
        #[arg(long)]
        key: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ExampleAction {
    /// Build the example plugin and sign it into dist/.
    Build {
        /// Path to the identity key PEM file.
        /// Defaults to ~/.entangle/identity.key
        #[arg(long)]
        key: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Task::Plugin {
            action: PluginAction::Build { dir, key },
        } => build_plugin(&dir, key),
        Task::HelloWorld {
            action: ExampleAction::Build { key },
        } => build_plugin(&example_dir("hello-world"), key),
        Task::HashIt {
            action: ExampleAction::Build { key },
        } => build_plugin(&example_dir("hash-it"), key),
        Task::BusFactor {
            roles,
            repo,
            now,
            report,
        } => {
            let violations = governance::bus_factor(&governance::BusFactorOptions {
                roles_file: &roles,
                repo: &repo,
                now_unix: now.unwrap_or_else(unix_now),
                report: report.as_deref(),
            })?;
            if violations.is_empty() {
                println!("bus factor OK: every role has >= 2 active holders");
                Ok(())
            } else {
                for v in &violations {
                    eprintln!("VIOLATION {v}");
                }
                bail!("bus factor violated for {} role(s)", violations.len())
            }
        }
        Task::LocBudget { config, root } => {
            let text = std::fs::read_to_string(&config)
                .with_context(|| format!("reading {}", config.display()))?;
            let cfg = loc::Config::parse(&text)?;
            let report = loc::run(&root, &cfg)?;
            print!("{}", report.render());
            if report.within_budget() {
                println!("loc-budget OK: {} < {}", report.total, report.budget);
                Ok(())
            } else if report.total == report.budget {
                bail!(
                    "trust footprint is {} LOC: it must stay under the {} budget",
                    report.total,
                    report.budget
                )
            } else {
                bail!(
                    "trust footprint is {} LOC, over the {} budget by {}: it must stay under the budget",
                    report.total,
                    report.budget,
                    report.total - report.budget
                )
            }
        }
        Task::Acceptance { logs, spec, limits } => run_acceptance(&logs, &spec, &limits),
        Task::RotationNoteCheck {
            file,
            max_age_days,
            today,
            roles,
        } => {
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("reading {}", file.display()))?;
            let today_days = match today {
                Some(t) => governance::parse_date(&t)
                    .with_context(|| format!("--today {t:?} is not YYYY-MM-DD"))?,
                None => unix_now().div_euclid(86_400),
            };
            let roster = std::fs::read_to_string(&roles)
                .with_context(|| format!("reading {}", roles.display()))?;
            let roster = governance::Roster::parse(&roster)?;
            let msg = governance::rotation_note_check(&text, &roster, today_days, max_age_days)?;
            println!("rotation notes OK: {msg}");
            Ok(())
        }
        Task::CommitShare { roles, repo, now } => {
            let shares = governance::commit_share(&roles, &repo, now.unwrap_or_else(unix_now))?;
            for s in &shares {
                println!(
                    "{:<28} {}/{} commits by {}{}",
                    s.krate,
                    s.top_commits,
                    s.commits,
                    s.top_author,
                    if s.flagged() { " (FLAG)" } else { "" }
                );
            }
            println!(
                "{} of {} crate(s) with recent commits are over {} % for one author",
                shares.iter().filter(|s| s.flagged()).count(),
                shares.len(),
                governance::MAX_COMMIT_SHARE_PERCENT
            );
            Ok(())
        }
        Task::MaintainersCheck { root } => {
            let problems = governance::maintainers_check(&root)?;
            if problems.is_empty() {
                println!("maintainers OK: every required crate names >= 2 maintainers");
                Ok(())
            } else {
                for p in &problems {
                    eprintln!("VIOLATION {p}");
                }
                bail!("maintainers missing for {} crate(s)", problems.len())
            }
        }
    }
}

fn run_acceptance(logs: &[String], spec: &Path, limits: &Path) -> Result<()> {
    let read = |path: &Path| {
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
    };
    let ids = spec_ids::spec_ids(&read(spec)?).into_keys().collect();
    let limits = acceptance::parse_limits(&read(limits)?)
        .with_context(|| format!("in {}", limits.display()))?;
    let logs = logs
        .iter()
        .map(|log| {
            let (platform, file) = log
                .split_once('=')
                .with_context(|| format!("--log {log:?} is not <runner>=<file>"))?;
            let output = match std::fs::read(file) {
                Ok(bytes) => Some(String::from_utf8_lossy(&bytes).into_owned()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e).with_context(|| format!("reading {file}")),
            };
            Ok(acceptance::Log {
                platform: platform.to_owned(),
                output,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let report = acceptance::report(&ids, &limits, &logs)?;
    print!("{}", report.markdown);
    if report.problems.is_empty() {
        return Ok(());
    }
    for problem in &report.problems {
        eprintln!("VIOLATION {problem}");
    }
    bail!("{} acceptance problem(s)", report.problems.len())
}

/// Workspace root, resolved from this crate's `tools/xtask/` manifest dir.
fn workspace_root() -> PathBuf {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    manifest_dir
        .parent() // tools/
        .and_then(|p| p.parent()) // workspace root
        .map(|p| p.to_owned())
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Absolute path to a bundled example plugin directory.
fn example_dir(name: &str) -> PathBuf {
    workspace_root().join("examples").join(name)
}

/// Delegate to `entangle plugins build <dir>`, built from this workspace.
fn build_plugin(dir: &Path, key: Option<PathBuf>) -> Result<()> {
    if !dir.is_dir() {
        bail!("{} is not a directory", dir.display());
    }
    let root = workspace_root();

    println!("[xtask] delegating to `entangle plugins build` (crates/entangle-cli)");
    let mut cmd = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    cmd.arg("run")
        .arg("--quiet")
        .arg("--package")
        .arg("entangle-cli")
        .arg("--manifest-path")
        .arg(root.join("Cargo.toml"))
        .arg("--")
        .arg("plugins")
        .arg("build")
        .arg(dir);
    if let Some(k) = key {
        cmd.arg("--key").arg(k);
    }

    let status = cmd
        .status()
        .context("running `cargo run -p entangle-cli` — is cargo on PATH?")?;
    if !status.success() {
        bail!("entangle plugins build failed for {}", dir.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The example aliases must resolve to real, buildable plugin directories —
    /// this is what used to be hardcoded string matching inside the pipeline.
    #[test]
    fn example_aliases_point_at_real_plugin_dirs() {
        for name in ["hello-world", "hash-it"] {
            let dir = example_dir(name);
            assert!(dir.is_dir(), "{} missing", dir.display());
            assert!(
                dir.join("Cargo.toml").is_file(),
                "{} has no Cargo.toml",
                dir.display()
            );
            assert!(
                dir.join("entangle.toml").is_file(),
                "{} has no entangle.toml",
                dir.display()
            );
        }
    }

    /// The generic task accepts a directory that is not a bundled example — the
    /// whole point of the generalisation. `build_plugin` rejects non-directories
    /// before it ever shells out.
    #[test]
    fn generic_build_rejects_a_non_directory() {
        let err = build_plugin(Path::new("definitely/not/here"), None)
            .expect_err("missing dir must fail");
        assert!(format!("{err:#}").contains("is not a directory"), "{err:#}");
    }

    #[test]
    fn workspace_root_contains_the_workspace_manifest() {
        assert!(workspace_root().join("Cargo.toml").is_file());
    }
}
