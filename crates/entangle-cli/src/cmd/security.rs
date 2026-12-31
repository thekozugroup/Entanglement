//! `entangle security set-max-tier` and `entangle config {reload,validate}` —
//! the safe-lowering workflow for `[security] max_tier_allowed`
//! (spec §9.4.1). `entangle config {set,get,unset}` live in
//! [`crate::cmd::configset`].
//!
//! Lowering the ceiling below the tier of a loaded plugin is never silent:
//! the affected plugins are listed, the operator chooses unload-and-disable
//! (default) or cancel, and every outcome is audited — `ENTANGLE-W0214` per
//! unloaded plugin, `ENTANGLE-I0215` summary, `ENTANGLE-I0216` on cancel.
//! Raising the ceiling never unloads anything and is audited too
//! (`ENTANGLE-I0217`).
//!
//! A running daemon saves the ceiling in config.toml itself, before it
//! applies it; the CLI only asks. With the daemon stopped the CLI writes the
//! file, and the affected plugins are those the daemon would load again at its
//! next start (`plugins.state.toml`).
//!
//! Audit entries go to two places: the running daemon's broker audit log
//! (recorded by the daemon when it applies the change over RPC) and the
//! durable operator trail `~/.entangle/audit.log` (JSON lines, written here,
//! so the record exists even when the daemon is down or restarts).

use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context as _, Result};
use clap::{Args, Subcommand};
use entangle_bin::ownership::{DaemonLock, OwnershipError};
use entangle_bin::{ceiling, plugin_state};
use entangle_rpc::{
    methods::{AffectedPlugin, MaxTierApplied, MaxTierPlan, PluginDrain, MAX_DRAIN_MS},
    Client as RpcClient, RpcError,
};
use entangle_types::tier::Tier;

use crate::config;
use crate::configedit::ConfigDoc;

// ---------------------------------------------------------------------------
// CLI surface
// ---------------------------------------------------------------------------

/// `entangle security` arguments.
#[derive(Args)]
pub struct SecurityArgs {
    #[command(subcommand)]
    cmd: SecurityCmd,
}

#[derive(Subcommand)]
enum SecurityCmd {
    /// Set `[security] max_tier_allowed`, safely unloading plugins above it.
    #[command(long_about = "\
Set `[security] max_tier_allowed` (1..=5) in ~/.entangle/config.toml and in the
running daemon.

Raising the ceiling never unloads anything. Lowering it below the tier of a
loaded plugin lists the affected plugins and, at a terminal, asks whether to
unload-and-disable them (default) or cancel. `--force-unload` is the
non-interactive path: it unloads and disables them without asking, but is never
silent -- the affected list goes to stderr and one ENTANGLE-W0214 audit entry is
written per plugin. `--yes` answers the prompt with its default, at a terminal
only. Without a terminal and without --force-unload (`--yes` included), lowering
over loaded plugins is refused (ENTANGLE-E0753) and nothing changes.

The daemon saves the new ceiling in config.toml before it applies it. Running
calls and streams of the affected plugins may finish within --drain-timeout;
then they are stopped (ENTANGLE-E0874).

If the daemon is not running, config.toml changes and the ceiling applies at the
next daemon start. The affected plugins are then those the daemon would load
again at that start; they are listed, confirmed and disabled in the same way.")]
    SetMaxTier {
        /// New ceiling, 1..=5 (4 forbids tier-5 native plugins, 3 forbids all native).
        tier: u8,
        /// Non-interactive: unload and disable affected plugins without asking.
        #[arg(long)]
        force_unload: bool,
        /// At a terminal, accept the default action (unload-and-disable)
        /// without prompting. Without a terminal it is refused like no flag;
        /// use --force-unload there.
        #[arg(long, short = 'y')]
        yes: bool,
        /// Seconds that running calls and streams of the affected plugins may
        /// take to finish before they are stopped (0 to 3600).
        #[arg(long, value_name = "SECS", default_value_t = 10, value_parser = clap::value_parser!(u64).range(0..=3600))]
        drain_timeout: u64,
    },
}

/// `entangle config` arguments.
#[derive(Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    cmd: ConfigCmd,
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Apply an edited `[security] max_tier_allowed` to the running daemon.
    #[command(long_about = "\
Apply an edited `[security] max_tier_allowed` to the running daemon.

Reads ~/.entangle/config.toml and checks all of it as the daemon does when it
starts; a file it would refuse changes nothing (ENTANGLE-E0882). If the ceiling
there is lower than the daemon's, shows which loaded plugins it would unload and asks (default:
unload-and-disable; cancel reverts your edit of config.toml and writes audit
entry ENTANGLE-I0216). Raising applies immediately and unloads nothing. Only the
ceiling is applied at runtime; every other setting takes effect when the daemon
restarts. Flags behave as for `entangle security set-max-tier`.")]
    Reload {
        /// Non-interactive: unload and disable affected plugins without asking.
        #[arg(long)]
        force_unload: bool,
        /// At a terminal, accept the default action (unload-and-disable)
        /// without prompting. Without a terminal it is refused like no flag;
        /// use --force-unload there.
        #[arg(long, short = 'y')]
        yes: bool,
        /// Seconds that running calls and streams of the affected plugins may
        /// take to finish before they are stopped (0 to 3600).
        #[arg(long, value_name = "SECS", default_value_t = 10, value_parser = clap::value_parser!(u64).range(0..=3600))]
        drain_timeout: u64,
    },
    /// Check config.toml as the daemon loads it, and list plugins the ceiling in it would orphan.
    #[command(long_about = "\
Check ~/.entangle/config.toml without applying anything: exactly as the daemon
loads it (every key and value, and the multi-node start-up rule), then the
tier ceiling against the running daemon or, if none runs, against the plugins it
would load again at its next start (plugins.state.toml). Exits 1 if the file is
invalid or if its `max_tier_allowed` is below the tier of one of these plugins
(for CI: fail fast on a config that would orphan plugins).")]
    Validate,
    /// Set one key in config.toml (checked as the daemon loads it).
    #[command(long_about = "\
Set one key in ~/.entangle/config.toml, e.g.

  entangle config set mesh.tailscale.enabled true
  entangle config set mesh.iroh.enabled true
  entangle config set node.label alice-laptop
  entangle config set mesh.transports local,iroh
  entangle config set mesh.overrides.<peer-id> tailscale,iroh

Keys are dotted paths onto the daemon's schema (`entangle config get` lists
them). `mesh.local.enabled` / `mesh.iroh.enabled` add or remove the transport
in `[mesh] transports`; `mesh.tailscale.enabled` also sets `[mesh.tailscale]
enabled`. The value is checked against the key's type and the edited file
exactly as the daemon loads it (including the multi-node start-up rule) before
anything is written; the write is atomic and keeps comments, key order and the
file mode. `security.max_tier_allowed` applies to a running daemon with
`entangle config reload`; every other key when the daemon restarts.")]
    Set {
        /// Dotted key, e.g. `mesh.tailscale.enabled`.
        key: String,
        /// New value (lists: `a,b` or a TOML array).
        value: String,
    },
    /// Print one key's value (or every key, with `[*]` marking those set in the file).
    Get {
        /// Dotted key; omitted: list every key.
        key: Option<String>,
        /// Emit JSON.
        #[arg(long)]
        json: bool,
    },
    /// Remove one key from config.toml, so the default applies.
    Unset {
        /// Dotted key.
        key: String,
    },
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/// `entangle security ...`; returns the process exit code.
pub async fn run_security(a: SecurityArgs) -> Result<i32> {
    match a.cmd {
        SecurityCmd::SetMaxTier {
            tier,
            force_unload,
            yes,
            drain_timeout,
        } => {
            let new = check_range(tier, "argument")?;
            let flags = Flags {
                force_unload,
                yes,
                drain_timeout,
            };
            lower_or_raise(new, Mode::SetMaxTier, flags).await
        }
    }
}

/// `entangle config ...`; returns the process exit code.
pub async fn run_config(a: ConfigArgs) -> Result<i32> {
    match a.cmd {
        ConfigCmd::Reload {
            force_unload,
            yes,
            drain_timeout,
        } => {
            let new = checked_config()?.security.max_tier_allowed;
            let flags = Flags {
                force_unload,
                yes,
                drain_timeout,
            };
            lower_or_raise(new, Mode::Reload, flags).await
        }
        ConfigCmd::Validate => validate().await,
        ConfigCmd::Set { key, value } => crate::cmd::configset::set(&key, &value),
        ConfigCmd::Get { key, json } => crate::cmd::configset::get(key.as_deref(), json),
        ConfigCmd::Unset { key } => crate::cmd::configset::unset(&key),
    }
}

// ---------------------------------------------------------------------------
// Workflow
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, PartialEq, Eq)]
enum Mode {
    /// config.toml is changed once the operator agrees.
    SetMaxTier,
    /// The operator already edited the file; cancel must revert it.
    Reload,
}

#[derive(Copy, Clone)]
struct Flags {
    force_unload: bool,
    yes: bool,
    drain_timeout: u64,
}

fn check_range(n: u8, what: &str) -> Result<Tier> {
    Tier::try_from(n).map_err(|_| {
        anyhow::anyhow!("ENTANGLE-E0752: invalid max_tier_allowed {n} ({what}): expected 1..=5")
    })
}

/// config.toml, checked exactly as the daemon does when it starts: schema,
/// values, the multi-node rule. No file: the daemon starts on its defaults.
fn checked_config() -> Result<entangle_bin::config::Config> {
    let path = config::config_path();
    let text = entangle_bin::config::read_config_text(&path)
        .with_context(|| format!("reading {}", path.display()))?
        .unwrap_or_default();
    crate::cmd::configset::validate_as_daemon(&text, &config::entangle_dir().join("peers.toml"))
        .with_context(|| format!("checking {}", path.display()))
}

fn rpc_client() -> RpcClient {
    RpcClient::new(RpcClient::default_socket())
}

/// True when the RPC error means that no daemon serves the default socket.
/// Only a missing socket qualifies: a connect timeout means the socket exists
/// and a daemon may be running (busy) with plugins loaded, so it is an error
/// ("did not answer; nothing changed"). A daemon can still use the state
/// directory: one that is starting, or that serves another `--socket`. Its lock
/// tells ([`find_daemon`]).
fn daemon_down(e: &RpcError) -> bool {
    matches!(e, RpcError::DaemonNotRunning(_))
}

/// How long to wait for a daemon that holds the lock of the state directory but
/// has no socket yet, or for another command that holds it for a moment.
const START_WAIT: Duration = Duration::from_secs(5);

enum Daemon {
    /// It answered.
    Running(MaxTierPlan),
    /// None uses the state directory, and none can start while the lock is
    /// held.
    Stopped(DaemonLock),
}

/// The plan of the running daemon, or the proof that none runs. Fails if a
/// daemon runs that cannot be asked: it has read config.toml already, so a
/// change of the file alone would not hold.
async fn find_daemon(client: &RpcClient, new: Tier) -> Result<Daemon> {
    let socket = RpcClient::default_socket();
    let deadline = Instant::now() + START_WAIT;
    loop {
        match client.security_plan_max_tier(new as u8).await {
            Ok(plan) => return Ok(Daemon::Running(plan)),
            Err(e) if daemon_down(&e) => {}
            Err(e) => {
                return Err(e).context(
                    "asking the daemon which plugins the new ceiling affects (nothing was changed)",
                )
            }
        }
        match DaemonLock::for_socket(&socket).await {
            Ok(lock) => return Ok(Daemon::Stopped(lock)),
            Err(OwnershipError::InUse { .. }) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => match e.holder() {
                Some(holder) => bail!(
                    "ENTANGLE-E0879: {} is used by {holder}, but there is no daemon to talk to \
                     at {}. Nothing was changed. If the daemon is starting, run this again when \
                     it is ready. If it was started with another --socket, stop it, run this \
                     again and start it.",
                    config::entangle_dir().display(),
                    socket.display()
                ),
                None => {
                    return Err(e)
                        .context("finding out whether a daemon is running (nothing was changed)")
                }
            },
        }
    }
}

fn audit_path() -> std::path::PathBuf {
    config::entangle_dir().join("audit.log")
}

/// Append one JSON line to `~/.entangle/audit.log` (mode 0600).
fn audit(code: &str, message: &str, extra: serde_json::Value) -> Result<()> {
    let mut rec = serde_json::json!({
        "ts_unix": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        "code": code,
        "message": message,
    });
    if let (Some(o), Some(e)) = (rec.as_object_mut(), extra.as_object()) {
        o.extend(e.clone());
    }
    let path = audit_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&path)
        .with_context(|| format!("opening audit log {}", path.display()))?;
    writeln!(f, "{rec}").with_context(|| format!("writing audit log {}", path.display()))?;
    Ok(())
}

/// Durable audit line for a ceiling change that unloaded nothing: I0215 for
/// a lowering, I0217 for a raise (spec §9.4.1: both are audited).
fn audit_ceiling_change(old: u8, new: u8, applied_to: &str) -> Result<()> {
    let fields = serde_json::json!({
        "old_ceiling": old, "new_ceiling": new, "applied_to": applied_to,
    });
    if new > old {
        audit("ENTANGLE-I0217", "max_tier_allowed raised", fields)
    } else {
        let mut fields = fields;
        fields["unloaded"] = serde_json::json!(0);
        audit(
            "ENTANGLE-I0215",
            "max_tier_allowed lowered; no plugins affected",
            fields,
        )
    }
}

fn fmt_uptime(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs}s uptime"),
        60..=3599 => format!("{}m uptime", secs / 60),
        _ => {
            let (h, m) = (secs / 3600, (secs % 3600) / 60);
            if m == 0 || h >= 10 {
                format!("{h}h uptime")
            } else {
                format!("{h}h{m:02}m uptime")
            }
        }
    }
}

/// One affected plugin, as shown to the operator.
struct Listed {
    id: String,
    tier: u8,
    /// Text after the tier.
    detail: String,
}

impl From<&AffectedPlugin> for Listed {
    fn from(a: &AffectedPlugin) -> Self {
        let kind = if a.native {
            "native subprocess"
        } else {
            "wasm component"
        };
        Self {
            id: a.plugin_id.clone(),
            tier: a.tier,
            detail: format!("{kind}, {}", fmt_uptime(a.uptime_secs)),
        }
    }
}

fn affected_list(affected: &[Listed]) -> String {
    let w = affected.iter().map(|a| a.id.len()).max().unwrap_or(0);
    affected
        .iter()
        .map(|a| format!("  - {:<w$}   (tier {}, {})\n", a.id, a.tier, a.detail))
        .collect()
}

fn ids(affected: &[Listed]) -> Vec<String> {
    affected.iter().map(|a| a.id.clone()).collect()
}

fn s(n: usize) -> &'static str {
    if n == 1 {
        ""
    } else {
        "s"
    }
}

/// The plugins a running daemon would unload (`running`), or a stopped one
/// would no longer load at its next start.
struct Affected {
    plugins: Vec<Listed>,
    running: bool,
}

impl Affected {
    /// `2 running plugins`.
    fn count(&self) -> String {
        let n = self.plugins.len();
        if self.running {
            format!("{n} running plugin{}", s(n))
        } else {
            format!("{n} plugin{} the daemon would load at its next start", s(n))
        }
    }
}

#[derive(PartialEq, Eq)]
enum Decision {
    Unload,
    Cancel,
}

/// Ask on the terminal. EOF or anything unrecognised after three tries is
/// treated as cancel: the safe answer.
fn prompt(current: Tier, new: Tier, affected: &Affected) -> Result<Decision> {
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "Lowering [security] max_tier_allowed from {} to {} will affect {}:\n",
        current as u8,
        new as u8,
        affected.count()
    )?;
    write!(out, "{}", affected_list(&affected.plugins))?;
    writeln!(
        out,
        "\nChoose action:\n  [u] unload-and-disable  (default; plugins are stopped, marked disabled in config)\n  [c] cancel              (config reload aborted; max_tier_allowed unchanged)\n"
    )?;
    let stdin = std::io::stdin();
    for _ in 0..3 {
        write!(out, "Decision [u/c]: ")?;
        out.flush()?;
        let mut line = String::new();
        if stdin.lock().read_line(&mut line)? == 0 {
            writeln!(out)?;
            return Ok(Decision::Cancel);
        }
        match line.trim().to_ascii_lowercase().as_str() {
            "" | "u" | "unload" => return Ok(Decision::Unload),
            "c" | "cancel" => return Ok(Decision::Cancel),
            other => writeln!(out, "Unrecognised answer {other:?}; type u or c.")?,
        }
    }
    Ok(Decision::Cancel)
}

/// What the operator wants done about `affected`, which is never empty. The
/// list is always shown: at the prompt, or on stderr.
///
/// `--yes` only answers a prompt, so it counts only at a terminal; the one
/// non-interactive path is `--force-unload` (spec §9.4.1 step 6). The second
/// value says whether the answer covers exactly the plugins listed (a prompt)
/// or whatever is above the ceiling when it is applied.
fn decide(current: Tier, new: Tier, affected: &Affected, flags: Flags) -> Result<(Decision, bool)> {
    let at_terminal = std::io::stdin().is_terminal();
    let lowering = format!(
        "Lowering [security] max_tier_allowed from {} to {}",
        current as u8, new as u8
    );
    if flags.force_unload || (flags.yes && at_terminal) {
        eprintln!(
            "{lowering}: unloading and disabling {} above the new ceiling:\n{}",
            affected.count(),
            affected_list(&affected.plugins)
        );
        Ok((Decision::Unload, false))
    } else if at_terminal {
        Ok((prompt(current, new, affected)?, true))
    } else {
        eprintln!(
            "{lowering} would affect {}:\n{}",
            affected.count(),
            affected_list(&affected.plugins)
        );
        bail!(
            "ENTANGLE-E0753: refusing to unload plugins without confirmation (no terminal); \
             re-run with --force-unload to unload and disable them, or run interactively. \
             Nothing was changed."
        );
    }
}

async fn lower_or_raise(new: Tier, mode: Mode, flags: Flags) -> Result<i32> {
    let client = rpc_client();
    // Where the daemon stands now. For Reload the file already says `new`, so
    // "current" can only come from the daemon.
    match find_daemon(&client, new).await? {
        Daemon::Running(plan) => with_daemon(&client, plan, new, mode, flags).await,
        Daemon::Stopped(lock) => {
            eprintln!(
                "note: daemon not running at {}; no plugins are loaded.",
                RpcClient::default_socket().display()
            );
            without_daemon(&client, lock, new, mode, flags).await
        }
    }
}

/// The daemon saves the ceiling and the disabled plugins, then applies them.
/// The durable audit lines come last, so a failure there never leaves the
/// daemon and config.toml in disagreement.
async fn with_daemon(
    client: &RpcClient,
    plan: MaxTierPlan,
    new: Tier,
    mode: Mode,
    flags: Flags,
) -> Result<i32> {
    if !plan.saves {
        bail!(
            "ENTANGLE-E0877: the running daemon does not save the ceiling itself (it is older \
             than this `entangle`), so the change would be lost at its next start. Restart the \
             daemon, then run this again. Nothing was changed."
        );
    }
    let current = check_range(plan.current, "daemon")?;
    let drain_ms = Some(flags.drain_timeout.saturating_mul(1000).min(MAX_DRAIN_MS));
    if plan.affected.is_empty() {
        let applied = client
            .security_apply_max_tier(new as u8, false, None, drain_ms)
            .await
            .context("applying the new ceiling to the daemon")?;
        if applied.old < applied.new {
            println!(
                "max_tier_allowed raised {} -> {}; nothing was unloaded. (ENTANGLE-I0217 audited)",
                applied.old, applied.new
            );
        } else if applied.old == applied.new {
            println!("max_tier_allowed already {}; no change.", applied.new);
        } else {
            println!(
                "max_tier_allowed lowered {} -> {}; no loaded plugin is above it.",
                applied.old, applied.new
            );
        }
        report_drains(&applied.drains);
        if applied.old != applied.new {
            audit_ceiling_change(applied.old, applied.new, "daemon")?;
        }
        return Ok(0);
    }

    // Lowering over loaded plugins: never silent. An answer at the prompt
    // covers exactly the plugins listed there; the daemon refuses
    // (ENTANGLE-E0758) to unload any other one, e.g. one loaded while the
    // prompt waited. `--force-unload` consents in advance to whatever is above
    // the ceiling when it is applied (still listed and audited per plugin).
    let affected = Affected {
        plugins: plan.affected.iter().map(Listed::from).collect(),
        running: true,
    };
    let (decision, only_listed) = decide(current, new, &affected, flags)?;
    if decision == Decision::Cancel {
        let cancelled = client
            .security_cancel_max_tier(new as u8, mode == Mode::Reload)
            .await
            .context("cancelling the lowering; no plugin was unloaded")?;
        audit_cancelled(current, new, &affected)?;
        println!(
            "Cancelled: max_tier_allowed stays {}{}. (ENTANGLE-I0216 audited)",
            current as u8,
            if cancelled.reverted {
                format!(" (reverted in {})", config::config_path().display())
            } else {
                String::new()
            }
        );
        return Ok(1);
    }

    let confirmed = only_listed.then(|| ids(&affected.plugins));
    let applied = client
        .security_apply_max_tier(new as u8, true, confirmed, drain_ms)
        .await
        .context(
            "applying the new ceiling to the daemon (re-run to see the plugins it affects now)",
        )?;
    report_unloaded(&applied, &affected.plugins, "daemon")
}

/// Say what was unloaded and disabled — per plugin on stderr
/// (`ENTANGLE-W0214`), then a summary (`ENTANGLE-I0215`) — and write the
/// durable audit lines. A failure of the audit log is reported (exit
/// non-zero) after every line was attempted.
fn report_unloaded(applied: &MaxTierApplied, listed: &[Listed], applied_to: &str) -> Result<i32> {
    let tier_of = |id: &str| listed.iter().find(|l| l.id == id).map(|l| l.tier);
    for id in &applied.unloaded {
        eprintln!(
            "ENTANGLE-W0214: unloaded and disabled {id}{} (max_tier_allowed {} -> {})",
            tier_of(id)
                .map(|t| format!(" (tier {t})"))
                .unwrap_or_default(),
            applied.old,
            applied.new
        );
    }
    report_drains(&applied.drains);
    let mut audit_err = None;
    for id in &applied.unloaded {
        let mut fields = serde_json::json!({
            "plugin": id, "tier": tier_of(id),
            "old_ceiling": applied.old, "new_ceiling": applied.new,
            "applied_to": applied_to,
        });
        if let Some(d) = applied.drains.iter().find(|d| d.plugin_id == *id) {
            fields["calls_finished"] = d.finished.into();
            fields["calls_cancelled"] = d.cancelled.into();
            fields["calls_still_running"] = d.still_running.into();
        }
        if let Err(e) = audit(
            "ENTANGLE-W0214",
            "plugin unloaded and disabled: tier above new max_tier_allowed",
            fields,
        ) {
            audit_err.get_or_insert(e);
        }
    }
    if let Err(e) = audit(
        "ENTANGLE-I0215",
        "max_tier_allowed lowered",
        serde_json::json!({
            "old_ceiling": applied.old, "new_ceiling": applied.new,
            "unloaded": applied.unloaded, "applied_to": applied_to,
        }),
    ) {
        audit_err.get_or_insert(e);
    }
    println!(
        "max_tier_allowed lowered {} -> {}; unloaded and disabled {} plugin{} (ENTANGLE-I0215). \
         Loads above tier {} now fail with ENTANGLE-E0043.",
        applied.old,
        applied.new,
        applied.unloaded.len(),
        s(applied.unloaded.len()),
        applied.new
    );
    match audit_err {
        Some(e) => Err(e),
        None => Ok(0),
    }
}

/// Calls that did not simply finish, on stderr.
pub(crate) fn report_drains(drains: &[PluginDrain]) {
    for d in drains {
        if d.cancelled > 0 {
            eprintln!(
                "{}: {} running call{} stopped when the drain time was over (ENTANGLE-E0874)",
                d.plugin_id,
                d.cancelled,
                s(d.cancelled as usize)
            );
        }
        if d.still_running > 0 {
            eprintln!(
                "{}: {} call{} could not be interrupted yet; the daemon drops them as soon as \
                 the host code they run returns",
                d.plugin_id,
                d.still_running,
                s(d.still_running as usize)
            );
        }
    }
}

fn audit_cancelled(current: Tier, new: Tier, affected: &Affected) -> Result<()> {
    audit(
        "ENTANGLE-I0216",
        "max_tier_allowed lowering cancelled by operator",
        serde_json::json!({
            "current_ceiling": current as u8,
            "requested_ceiling": new as u8,
            "affected": ids(&affected.plugins),
        }),
    )
}

/// The plugins above `new` that the daemon would load at its next start:
/// those it recorded as loaded and `[plugins] disabled` does not name.
fn recorded_above(new: Tier, disabled: &[String]) -> Result<Affected> {
    let path = config::entangle_dir().join(plugin_state::STATE_FILE);
    let file = plugin_state::PluginStateFile::read(&path).with_context(|| {
        format!(
            "ENTANGLE-E0878: cannot tell which plugins the ceiling affects: the daemon is not \
             running and {} cannot be read. The daemon would load no plugin with this file; \
             move it away to go on without it",
            path.display()
        )
    })?;
    let plugins = file
        .plugins
        .iter()
        .filter(|e| e.failed.is_none() && e.tier > new as u8 && !disabled.contains(&e.id))
        .map(|e| Listed {
            id: e.id.clone(),
            tier: e.tier,
            detail: format!("recorded in {}", plugin_state::STATE_FILE),
        })
        .collect();
    Ok(Affected {
        plugins,
        running: false,
    })
}

/// No daemon runs: config.toml holds the ceiling that applies at its next
/// start, so a change of it is audited like a runtime change. `lock` keeps a
/// daemon from reading the old ceiling meanwhile.
async fn without_daemon(
    client: &RpcClient,
    mut lock: DaemonLock,
    new: Tier,
    mode: Mode,
    flags: Flags,
) -> Result<i32> {
    let path = config::config_path();
    let disabled = ConfigDoc::load(&path)?.get_str_array("plugins", "disabled");
    let old = config::load(&path)
        .with_context(|| format!("ENTANGLE-E0754: cannot read {}", path.display()))?
        .security
        .max_tier_allowed;
    // A value out of range is about to be replaced; anything is a lowering
    // from there.
    let old = Tier::try_from(old).unwrap_or(Tier::Native);
    let affected = recorded_above(new, &disabled)?;
    let n = affected.plugins.len();
    if mode == Mode::Reload {
        println!(
            "max_tier_allowed = {} in {}; nothing to reload (daemon not running).",
            new as u8,
            path.display()
        );
        if n > 0 {
            println!(
                "It is below the tier of {}; {} not be loaded then:\n{}\
                 `entangle security set-max-tier {}` disables them and records it.",
                affected.count(),
                if n == 1 { "it will" } else { "they will" },
                affected_list(&affected.plugins),
                new as u8
            );
            return Ok(1);
        }
        return Ok(0);
    }

    let mut disable = Vec::new();
    // Raising disables nothing. A recorded plugin that is above the raised
    // ceiling too was already kept out by the old one.
    if n > 0 && new <= old {
        // The prompt may wait a long time, and the daemon may start then.
        drop(lock);
        let (decision, _) = decide(old, new, &affected, flags)?;
        lock = match find_daemon(client, new).await? {
            Daemon::Stopped(lock) => lock,
            Daemon::Running(_) => {
                bail!("the daemon was started meanwhile; nothing was changed, run this again")
            }
        };
        if decision == Decision::Cancel {
            audit_cancelled(old, new, &affected)?;
            println!(
                "Cancelled: max_tier_allowed stays {}. (ENTANGLE-I0216 audited)",
                old as u8
            );
            return Ok(1);
        }
        disable = ids(&affected.plugins);
    }
    ceiling::save_stopped(&path, new, &disable, ceiling::LOCK_WAIT)
        .with_context(|| format!("{} was not changed", path.display()))?;
    // A daemon that starts from here on reads the new ceiling.
    drop(lock);
    println!(
        "max_tier_allowed = {} written to {}; it applies when the daemon starts.",
        new as u8,
        path.display()
    );
    let applied_to = "config.toml (daemon not running)";
    if !disable.is_empty() {
        let applied = MaxTierApplied {
            old: old as u8,
            new: new as u8,
            unloaded: disable,
            drains: Vec::new(),
        };
        return report_unloaded(&applied, &affected.plugins, applied_to);
    }
    if old != new {
        audit_ceiling_change(old as u8, new as u8, applied_to)?;
    }
    Ok(0)
}

/// Which daemon uses the state directory although it does not serve the default
/// socket. Changes nothing: where no daemon has ever run, there is no lock file.
async fn silent_daemon() -> Option<String> {
    let socket = RpcClient::default_socket();
    if !entangle_fsutil::lock_path(&socket).exists() {
        return None;
    }
    let holder = DaemonLock::for_socket(&socket).await.err()?.holder()?;
    Some(format!("not asked: {holder}"))
}

async fn validate() -> Result<i32> {
    // First the whole file, not just the tier ceiling.
    let cfg = checked_config()?;
    let new = cfg.security.max_tier_allowed;
    let (affected, against) = match rpc_client().security_plan_max_tier(new as u8).await {
        Ok(p) => (
            Affected {
                plugins: p.affected.iter().map(Listed::from).collect(),
                running: true,
            },
            format!("daemon ceiling {}", p.current),
        ),
        Err(e) if daemon_down(&e) => (
            recorded_above(new, &cfg.plugins.disabled)?,
            format!(
                "{}; checked {}",
                silent_daemon()
                    .await
                    .unwrap_or_else(|| "daemon not running".to_owned()),
                plugin_state::STATE_FILE
            ),
        ),
        Err(e) => return Err(e).context("asking the daemon which plugins the ceiling affects"),
    };
    if affected.plugins.is_empty() {
        println!(
            "config ok: max_tier_allowed = {}; no loaded plugin is above it ({against}).",
            new as u8
        );
        return Ok(0);
    }
    println!(
        "max_tier_allowed = {} in {} is below the tier of {} ({against}):\n{}",
        new as u8,
        config::config_path().display(),
        affected.count(),
        affected_list(&affected.plugins)
    );
    Ok(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uptime_formats_like_the_spec_example() {
        assert_eq!(fmt_uptime(5), "5s uptime");
        assert_eq!(fmt_uptime(17 * 60), "17m uptime");
        assert_eq!(fmt_uptime(3600 + 17 * 60), "1h17m uptime");
        assert_eq!(fmt_uptime(22 * 3600 + 5), "22h uptime");
    }

    /// Only a missing socket means "no daemon". A connect timeout means a
    /// socket exists and a daemon may be running (busy) with plugins loaded:
    /// treating it as down would persist a lowered ceiling and report "none
    /// affected" while the daemon keeps its old ceiling and plugins.
    #[test]
    fn only_a_missing_socket_counts_as_no_daemon() {
        let sock = std::path::PathBuf::from("/x/sock");
        assert!(daemon_down(&RpcError::DaemonNotRunning(sock.clone())));
        assert!(!daemon_down(&RpcError::ConnectTimeout {
            socket: sock,
            timeout: std::time::Duration::from_secs(2),
        }));
    }

    #[test]
    fn tier_range_is_enforced() {
        assert!(check_range(0, "t").is_err());
        assert!(check_range(6, "t")
            .unwrap_err()
            .to_string()
            .contains("E0752"));
        assert!(check_range(3, "t").is_ok());
    }
}
