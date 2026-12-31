//! `entangle` CLI — entry point.
//!
//! Implements Phase-1 subcommands (spec §9.2 operator UX):
//! init, install, uninstall, pack, mirror {set,get,unset}, version, doctor, keys gen, keyring {list,add,remove}, plugins {list,load,unload,invoke},
//! mesh {peers,status,trust,untrust,revoke}, peers {list,remove}, perms {list,revoke}, pair (initiator/responder),
//! wrapper, security set-max-tier, config {reload,validate,set,get,unset}, metrics, diag mesh.
//! Daemon RPC wired; falls back to local in-process kernel with --allow-local.
//! Pairing goes directly to peers.toml (no daemon RPC).

use clap::{CommandFactory, Parser, Subcommand};
use std::io::Write as _;

mod cmd;
mod config;
mod daemon;
mod identity;
mod output;

use entangle_bin::configedit;

use cmd::{
    agent::AgentArgs,
    backup::{BackupArgs, RestoreArgs},
    compute::ComputeArgs,
    diag::DiagArgs,
    image::ImageArgs,
    init::InitArgs,
    install::{InstallArgs, UninstallArgs},
    keyring::KeyringArgs,
    keys::KeysArgs,
    mesh::MeshArgs,
    pair::PairArgs,
    peers::PeersArgs,
    perms::PermsArgs,
    plugins::PluginsArgs,
    quickstart::QuickstartArgs,
    release::ReleaseArgs,
    security::{ConfigArgs, SecurityArgs},
    wrapper::WrapperArgs,
};

#[derive(Parser)]
#[command(
 name = "entangle",
 version,
 about = "Entanglement CLI — manage plugins, identity, and trusted keys",
 long_about = None
)]
struct Cli {
    /// Use local in-process kernel (no daemon, no persistent state). For testing only.
    ///
    /// When the daemon is not running, commands normally fail with an actionable error.
    /// Pass this flag (or set ENTANGLE_ALLOW_LOCAL=1) to fall back to a short-lived
    /// in-process kernel instead.  State is NOT shared with any running daemon.
    #[arg(long, global = true)]
    allow_local: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Zero to a working plugin in one command: identity, install, load, invoke.
    #[command(long_about = "\
Zero to a working plugin in one command.

  1. identity  create ~/.entangle/ and an Ed25519 identity key if absent
  2. trust     add your own publisher key to your keyring
  3. catalog   find a plugin catalog and pick a starter plugin
  4. build     compile it to wasm and sign it with your key
  5. load      into the running daemon, or a temporary in-process kernel
  6. invoke    run it on a sample input and print the output

Safe to run repeatedly: every step is a no-op when it is already done. Nothing
is downloaded — the starter plugin is built from source in a local catalog (see
`entangle plugins install --help` for how that catalog is resolved).")]
    Quickstart(QuickstartArgs),
    /// Generate identity, write ~/.entangle/identity.key and config.toml.
    Init(InitArgs),
    /// First-run setup: init if needed, the shell-wrapper question, and
    /// checksums of your agent configs (which Entanglement never modifies).
    /// With a SOURCE (a URL, `oci://` reference, package file, pack or
    /// catalog name) it installs that plugin, like `plugins install`.
    Install(InstallArgs),
    /// Remove wrappers and leftover agent sessions, verify your agent configs
    /// are untouched; `--purge` also deletes ~/.entangle.
    Uninstall(UninstallArgs),
    /// Export identity, keyrings and paired peers to a passphrase-encrypted archive.
    Backup(BackupArgs),
    /// Import an archive written by `entangle backup` (e.g. on a new device).
    Restore(RestoreArgs),
    /// Print detailed version information (CLI, runtime, toolchain, daemon).
    Version,
    /// Run health checks: identity, config, keyring, daemon reachability.
    Doctor,
    /// Manage the trusted publisher keyring.
    #[command(subcommand_required = true)]
    Keyring(KeyringArgs),
    /// Publisher keys for signing plugins (`gen`).
    #[command(subcommand_required = true)]
    Keys(KeysArgs),
    /// Author plugins (new, build) and manage loaded ones (list, load, unload, invoke).
    #[command(subcommand_required = true)]
    Plugins(PluginsArgs),
    /// Revoke publisher keys on this node: `revoke`, `lift`, `revocations`,
    /// `export-revocations`, `import-revocations`.
    #[command(subcommand_required = true)]
    Trust(cmd::trust::TrustArgs),
    /// Bundle signed plugin packages into a `.entanglepack` for offline install.
    #[command(long_about = "\
Bundle signed plugin packages into one .entanglepack file for a machine that
cannot reach a registry.

  entangle pack hello-world ./my-plugin/dist ./tool-0.2.0.tar.zst -o plugins.entanglepack

Each argument is a package archive (*.tar.zst), a package directory, or the id
or name of a plugin installed under ~/.entangle/plugins. Every package must
verify against your own keyring. The same inputs always give the same file.

Install it elsewhere with `entangle plugins install ./plugins.entanglepack`.
The public keys in a pack are never trusted automatically: the recipient must
already have the publishers in their keyring, or pass --trust-pack-keys after
checking the fingerprints.")]
    Pack(cmd::pack::PackArgs),
    /// Registry mirror used before the origin registry (`set`, `get`, `unset`).
    #[command(subcommand_required = true)]
    Mirror(cmd::mirror::MirrorArgs),
    /// Verify and sign release artifacts; release-key ceremony.
    #[command(subcommand_required = true)]
    Release(ReleaseArgs),
    /// Manage the local mesh: list peers, routes per peer, trust/untrust/revoke.
    #[command(subcommand_required = true)]
    Mesh(MeshArgs),
    /// Pair this device with another (short-code + fingerprint exchange).
    Pair(PairArgs),
    /// Paired peers and their capability tokens: list, remove (revokes).
    #[command(subcommand_required = true)]
    Peers(PeersArgs),
    /// Dispatch compute tasks via the scheduler.
    #[command(subcommand_required = true)]
    Compute(ComputeArgs),
    /// Process photos on this machine and on paired machines (`dehaze`).
    #[command(subcommand_required = true)]
    Image(ImageArgs),
    /// Run an AI coding agent with its MCP tool calls mediated by the local gateway.
    #[command(subcommand_required = true)]
    Agent(AgentArgs),
    /// Install or remove the shell shim that warns when an agent host runs outside Entanglement.
    #[command(subcommand_required = true)]
    Wrapper(WrapperArgs),
    /// Security policy: change `max_tier_allowed` safely.
    #[command(subcommand_required = true)]
    Security(SecurityArgs),
    /// Read, change, apply or validate config.toml (`get`, `set`, `unset`, `reload`, `validate`).
    #[command(subcommand_required = true)]
    Config(ConfigArgs),
    /// Print the detected platform and the sandbox primitive that would be used
    /// for tier-5 plugins on this host (spec §0.2).
    PrintPlatform,
    /// Plugins' capability grants: list them, revoke one (spec §4.6).
    #[command(subcommand_required = true)]
    Perms(PermsArgs),
    /// Operator triage reports (`diag mesh`, `diag pair`).
    #[command(subcommand_required = true)]
    Diag(DiagArgs),
    /// Read a plugin's or a subsystem's recent log lines from the daemon.
    #[command(long_about = "\
Read the daemon's in-memory log buffers.

SOURCE is a plugin (its full id, or its name when unambiguous) or one of the
subsystems `scheduler`, `mesh`, `gateway`, `daemon`. A plugin's log is what it
printed (stdout, stderr, its `log` calls) plus the daemon's own messages about
it.

  entangle logs hello-world --follow
  entangle logs scheduler --filter StalledEvent
  entangle logs mesh --level warn --since 10m --json

The buffers hold the most recent lines only and start empty when the daemon
starts. Secrets (tokens, passphrases, credentials) are redacted before they
are stored. Fails if the daemon is not running.")]
    Logs(cmd::logs::LogsArgs),
    /// Show the recorded trace of a task.
    #[command(subcommand_required = true)]
    Trace(cmd::trace::TraceArgs),
    /// Print the running daemon's metrics in the Prometheus text format.
    ///
    /// Fetches the exposition over the daemon's RPC socket (the same text
    /// `GET /metrics` serves when `[metrics] enabled = true`); it works with
    /// the HTTP endpoint disabled. Fails if the daemon is not running.
    Metrics,
    /// Generate shell completion script for the given shell to stdout.
    ///
    /// Example: `entangle completions bash > /etc/bash_completion.d/entangle`.
    Completions {
        /// Shell to generate completions for (bash, zsh, fish, powershell, elvish).
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

fn main() -> std::process::ExitCode {
    // Not a subcommand: it is for `entangle agent run` only.
    #[cfg(target_os = "linux")]
    if let Some(code) = cmd::agent_limits::guard::run_if_asked() {
        return code;
    }
    output::exit_quietly_when_closed(start)
}

#[tokio::main]
async fn start() -> std::process::ExitCode {
    // cargo runs this program around rustc during a package build.
    if let Some(code) = cmd::crate_ids::run_as_rustc_wrapper() {
        std::process::exit(code);
    }

    // `iroh::net_report` probes public relay servers on startup and logs a WARN
    // per unreachable probe. On a LAN-only or offline host that is a dozen
    // alarming-looking lines dumped into the middle of `entangle pair`, none of
    // which the user can act on — relays are a WAN fallback, and LAN pairing
    // works without them. Silenced to `error` so genuine relay failures still
    // surface; `RUST_LOG` overrides this whole string when debugging.
    //
    // The audit events of an agent session go to its audit file. On the terminal
    // that the agent uses, any local process could print lines with them by
    // sending requests that the gateway refuses.
    entangle_observability::init_with_filter(default_log_filter(std::env::args_os().skip(1)));

    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) if output::is_closed(&e) => output::CLOSED.into(),
        Err(e) => {
            // Print a clean, single-line error plus its cause chain. We
            // deliberately format with `Display` (not `Debug`) so an ambient
            // `RUST_BACKTRACE=1` never dumps a stack trace on routine errors.
            eprintln!("{}", error_report(&e));
            std::process::ExitCode::FAILURE
        }
    }
}

/// `e` and its causes. The text can come from another node (what a remote
/// worker or plugin says about a failed task), so control characters are
/// shown and not sent to the terminal.
fn error_report(e: &anyhow::Error) -> String {
    let mut out = format!("error: {e}");
    for cause in e.chain().skip(1) {
        out.push_str(&format!("\n  caused by: {cause}"));
    }
    cmd::logs::escape_controls_in_lines(&out)
}

/// What is logged to stderr if `RUST_LOG` does not say it.
///
/// The commands that open a pairing endpoint talk with a person, and report
/// every failure themselves. There the libraries stay silent: they log errors
/// for normal events, such as the end of an endpoint without a relay.
fn default_log_filter(args: impl Iterator<Item = std::ffi::OsString>) -> &'static str {
    let command = args
        .filter_map(|a| a.into_string().ok())
        .find(|a| !a.starts_with('-'));
    match command.as_deref() {
        Some("pair" | "init" | "diag") => "off,entangle=info,entangle::audit=off",
        // `compute stream` has a scheduler of its own. With `--json` the final
        // status names the transport that its router chose.
        _ => {
            "warn,entangle=info,entangle_scheduler=warn,entangle::audit=off,iroh::net_report=error"
        }
    }
}

/// Parse arguments and dispatch the selected subcommand.
///
/// Kept separate from `main` so the error-formatting boundary lives in exactly
/// one place and never leaks a backtrace.
async fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();

    // Propagate --allow-local as an env var so subcommand modules can read it
    // without threading the flag through every call frame.
    if cli.allow_local {
        std::env::set_var("ENTANGLE_ALLOW_LOCAL", "1");
    }

    match cli.cmd {
        Cmd::Quickstart(a) => cmd::quickstart::run(a).await,
        Cmd::Init(a) => exit_with(cmd::init::run(a).await?),
        Cmd::Install(a) => exit_with(cmd::install::run_install(a).await?),
        Cmd::Uninstall(a) => exit_with(cmd::install::run_uninstall(a).await?),
        Cmd::Backup(a) => cmd::backup::run_backup(a).await,
        Cmd::Restore(a) => cmd::backup::run_restore(a).await,
        Cmd::Version => cmd::version::run().await,
        Cmd::Doctor => cmd::doctor::run().await,
        Cmd::Keyring(a) => cmd::keyring::run(a).await,
        Cmd::Keys(a) => cmd::keys::run(a).await,
        Cmd::Plugins(a) => cmd::plugins::run(a).await,
        Cmd::Trust(a) => cmd::trust::run(a).await,
        Cmd::Pack(a) => cmd::pack::run(a).await,
        Cmd::Mirror(a) => cmd::mirror::run(a).await,
        Cmd::Release(a) => cmd::release::run(a).await,
        Cmd::Mesh(a) => cmd::mesh::run(a).await,
        Cmd::Pair(a) => cmd::pair::run(a).await,
        Cmd::Peers(a) => cmd::peers::run(a).await,
        Cmd::Compute(a) => cmd::compute::run(a).await,
        Cmd::Image(a) => cmd::image::run(a).await,
        Cmd::Agent(a) => {
            let code = cmd::agent::run(a).await?;
            if code != 0 {
                // Everything (gateway, session dir) is cleaned up inside
                // `agent::run` before it returns, so exiting here is safe.
                std::process::exit(code);
            }
            Ok(())
        }
        Cmd::Wrapper(a) => cmd::wrapper::run(a).await,
        Cmd::Security(a) => exit_with(cmd::security::run_security(a).await?),
        Cmd::Config(a) => exit_with(cmd::security::run_config(a).await?),
        Cmd::PrintPlatform => print_platform(),
        Cmd::Perms(a) => cmd::perms::run(a).await,
        Cmd::Diag(a) => cmd::diag::run(a).await,
        Cmd::Logs(a) => cmd::logs::run(a).await,
        Cmd::Trace(a) => cmd::trace::run(a).await,
        Cmd::Metrics => print_metrics().await,
        Cmd::Completions { shell } => generate_completions(shell),
    }
}

/// Exit with `code` if non-zero (after all cleanup the command did itself).
fn exit_with(code: i32) -> anyhow::Result<()> {
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

/// Shared "daemon not running" error used by the RPC-backed subcommands
/// (`plugins`, `mesh`, `compute`). Deduplicated here so the wording stays
/// consistent. The leading `error: ` prefix is intentionally omitted — the
/// error boundary in `main` adds it exactly once.
pub(crate) fn daemon_not_running_error() -> anyhow::Error {
    anyhow::anyhow!(
        "daemon not running at ~/.entangle/sock.\n\
         Start it with 'entangled run' or pass --allow-local to use a \
         local in-process kernel (no persistent state)."
    )
}

/// Write a shell completion script for `shell` to stdout.
fn generate_completions(shell: clap_complete::Shell) -> anyhow::Result<()> {
    let mut cmd = Cli::command();
    let bin_name = cmd.get_name().to_string();
    // Generated in memory: `generate` panics when it cannot write.
    let mut script = Vec::new();
    clap_complete::generate(shell, &mut cmd, bin_name, &mut script);
    std::io::stdout().write_all(&script)?;
    Ok(())
}

async fn print_metrics() -> anyhow::Result<()> {
    let client = entangle_rpc::Client::new(entangle_rpc::Client::default_socket());
    match client.metrics_export().await {
        Ok(r) => {
            print!("{}", r.text);
            Ok(())
        }
        Err(entangle_rpc::RpcError::DaemonNotRunning(_)) => Err(daemon_not_running_error()),
        Err(e) => Err(e.into()),
    }
}

fn print_platform() -> anyhow::Result<()> {
    use entangle_runtime::os_sandbox;
    let probe = entangle_runtime::probe_os_sandbox();
    println!(
        "{} {} (sandbox: {})",
        std::env::consts::OS,
        std::env::consts::ARCH,
        probe.description()
    );
    println!("  host:      {}", os_sandbox::host_support().describe());
    let policy = os_sandbox::Policy {
        allow_unsandboxed: config::load(&config::config_path())
            .map(|c| c.security.allow_unsandboxed_native)
            .unwrap_or(false),
    };
    for (label, net) in [("no network", false), ("with network", true)] {
        match os_sandbox::plan_for(net, policy) {
            Ok(plan) => println!("  tier-5 ({label}): {}", plan.describe()),
            Err(e) => println!("  tier-5 ({label}): refused — {e}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{default_log_filter, error_report};

    #[test]
    fn a_stream_logs_only_warnings_of_the_scheduler() {
        use tracing_subscriber::layer::SubscriberExt as _;

        let args = ["compute", "stream"].map(std::ffi::OsString::from);
        let filter = tracing_subscriber::EnvFilter::new(default_log_filter(args.into_iter()));
        let subscriber = tracing_subscriber::registry().with(filter);
        tracing::subscriber::with_default(subscriber, || {
            assert!(
                !tracing::enabled!(target: "entangle_scheduler::transport", tracing::Level::INFO)
            );
            assert!(
                tracing::enabled!(target: "entangle_scheduler::transport", tracing::Level::WARN)
            );
            assert!(tracing::enabled!(target: "entangle_cli", tracing::Level::INFO));
        });
    }

    #[test]
    fn an_error_cannot_control_the_terminal() {
        let e = anyhow::anyhow!("remote says \x1b]52;c;aGk=\x07\u{9b}2J\rdone")
            .context("dispatch failed\n  hint:\ttry again");
        assert_eq!(
            error_report(&e),
            "error: dispatch failed\n  hint:\ttry again\n  caused by: remote says \
             \\u{1b}]52;c;aGk=\\u{7}\\u{9b}2J\\rdone"
        );
    }
}
