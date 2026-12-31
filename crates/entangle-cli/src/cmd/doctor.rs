//! `entangle doctor` — structured pre-flight health checks (spec §9.2).
//!
//! Prints one line per check with `[ok] / [warn] / [fail] / [skip]`.
//! Exit code 0 if no `fail`; exit code 1 if any `fail`.  `warn` does not fail.

use std::io::IsTerminal as _;
use std::path::Path;

use crate::cmd::trusted_executors;
use crate::config::{self, entangle_dir};
use entangle_peers::{PeerStore, TrustLevel};
use entangle_signing::{IdentityKeyPair, Keyring, RevocationSet};

// ---------------------------------------------------------------------------
// Result types
// ---------------------------------------------------------------------------

/// The outcome of a single doctor check.
pub struct CheckResult {
    /// Short stable name (shown in the output column).
    pub name: &'static str,
    /// Pass/warn/fail/skip, carrying the human-readable reason.
    pub status: Status,
    /// Additional context printed after the status message.
    pub detail: String,
}

/// Status of a single doctor check.
pub enum Status {
    /// Check passed.
    Ok,
    /// Non-fatal issue; printed in yellow.
    Warn(String),
    /// Fatal issue; printed in red; increments exit-code counter.
    Fail(String),
    /// Check was not applicable and was skipped.
    Skip(String),
}

impl CheckResult {
    fn ok(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: Status::Ok,
            detail: detail.into(),
        }
    }
    fn warn(name: &'static str, msg: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: Status::Warn(msg.into()),
            detail: detail.into(),
        }
    }
    fn fail(name: &'static str, msg: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: Status::Fail(msg.into()),
            detail: detail.into(),
        }
    }
    fn skip(name: &'static str, reason: impl Into<String>) -> Self {
        let r = reason.into();
        Self {
            name,
            status: Status::Skip(r.clone()),
            detail: r,
        }
    }
}

// ---------------------------------------------------------------------------
// Check 1 — identity
// ---------------------------------------------------------------------------

fn check_identity() -> CheckResult {
    let path = config::identity_path();
    match std::fs::read_to_string(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => CheckResult::fail(
            "identity",
            "missing",
            format!("{} not found — run `entangle init`", path.display()),
        ),
        Err(e) => CheckResult::fail("identity", "io error", format!("cannot read: {e}")),
        Ok(pem) => match IdentityKeyPair::from_pem(&pem) {
            Err(e) => CheckResult::fail("identity", "corrupt", format!("PEM parse failed: {e}")),
            Ok(kp) => {
                let fp = kp.fingerprint_hex();
                let fp_display = chunks_4(&fp).join("-");
                CheckResult::ok("identity", format!("Ed25519 keypair, fp {fp_display}"))
            }
        },
    }
}

// ---------------------------------------------------------------------------
// Check 2 — identity-perms
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn check_identity_perms() -> CheckResult {
    use std::os::unix::fs::MetadataExt;
    let path = config::identity_path();
    match std::fs::metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            CheckResult::skip("identity-perms", "identity.key absent")
        }
        Err(e) => CheckResult::warn(
            "identity-perms",
            "cannot stat",
            format!("could not stat identity.key: {e}"),
        ),
        Ok(meta) => {
            let mode = meta.mode() & 0o777;
            // Warn if any group/other bit is set (should be 0600).
            if mode & 0o177 != 0 {
                CheckResult::warn(
                    "identity-perms",
                    format!("mode {:04o} — world/group readable", mode),
                    format!("consider: chmod 600 {}", path.display()),
                )
            } else {
                CheckResult::ok("identity-perms", format!("mode {:04o}", mode))
            }
        }
    }
}

#[cfg(not(unix))]
fn check_identity_perms() -> CheckResult {
    CheckResult::skip(
        "identity-perms",
        "permission check not supported on this OS",
    )
}

// ---------------------------------------------------------------------------
// Check 3 — config
// ---------------------------------------------------------------------------

/// The whole file against the daemon's schema and value checks, as the daemon
/// loads it. The multi-node start-up rule is left to the peers check.
fn check_config() -> CheckResult {
    let path = config::config_path();
    let text = match entangle_bin::config::read_config_text(&path) {
        Ok(Some(text)) => text,
        Ok(None) => {
            return CheckResult::warn(
                "config",
                "not present (using defaults)",
                format!("{} absent", path.display()),
            );
        }
        Err(e) => return CheckResult::fail("config", "io error", format!("cannot read: {e}")),
    };
    let checked = toml::from_str::<entangle_bin::config::Config>(&text)
        .map_err(|e| e.to_string().trim_end().to_owned())
        .and_then(|cfg| match cfg.validate() {
            Ok(()) => Ok(cfg.agent),
            Err(e) => Err(format!("{e:#}")),
        });
    match checked {
        Ok(agent) => match crate::cmd::agent::check_config(&agent) {
            Ok(()) => CheckResult::ok("config", path.display().to_string()),
            // The daemon ignores these values.
            Err(e) => CheckResult::fail(
                "config",
                "`entangle agent run` would refuse this file",
                format!("{}: {e:#}", path.display()),
            ),
        },
        Err(e) => CheckResult::fail(
            "config",
            "ENTANGLE-E0882: the daemon would refuse this file",
            format!("{}: {e}", path.display()),
        ),
    }
}

// ---------------------------------------------------------------------------
// Check 4 — keyring
// ---------------------------------------------------------------------------

fn check_keyring() -> CheckResult {
    let path = config::keyring_path();
    // Only counts the entries; `check_revoked_publishers` reports the revoked keys.
    match Keyring::load(&path, &RevocationSet::new()) {
        Err(e) => CheckResult::fail(
            "keyring",
            "unusable: no plugin can be loaded, and the daemon does not start",
            format!("{e}"),
        ),
        Ok(_) if !path.exists() => CheckResult::ok(
            "keyring",
            "0 trusted publishers (absent — ok for single-user)",
        ),
        Ok(kr) => {
            let count = kr.entries().count();
            CheckResult::ok("keyring", format!("{count} trusted publisher(s)"))
        }
    }
}

fn check_revoked_publishers() -> CheckResult {
    let name = "revoked-publishers";
    match config::load_revocations() {
        Err(e) => CheckResult::fail(
            name,
            "unusable: no plugin can be loaded, and the daemon does not start",
            e.to_string(),
        ),
        Ok(set) => CheckResult::ok(name, format!("{} revoked key(s)", set.revoked_keys().len())),
    }
}

// ---------------------------------------------------------------------------
// Check 5 — peers
// ---------------------------------------------------------------------------

fn check_peers() -> CheckResult {
    let peers_path = entangle_dir().join("peers.toml");
    let cfg = config::load(&config::config_path()).unwrap_or_default();

    let multi_node = cfg.mesh.multi_node;

    // Opened first: `exists()` is also false for a link whose target is
    // missing, and that is a file that cannot be used, not an absent one.
    match PeerStore::open(&peers_path) {
        Err(e) => CheckResult::fail(
            "peers",
            "peers.toml cannot be used: every peer is refused",
            format!("fix {}: {}", peers_path.display(), one_line(&e)),
        ),
        Ok(_) if !peers_path.exists() => {
            if multi_node {
                return CheckResult::warn(
                    "peers",
                    "multi_node enabled but peers.toml absent",
                    "daemon will refuse to start — run `entangle pair` to add peers",
                );
            }
            CheckResult::ok("peers", "absent (single-node mode)")
        }
        Ok(store) => {
            let trusted = store.trusted_count();
            let all = store.list();
            let count = |level| all.iter().filter(|p| p.trust == level).count();
            let mut summary = format!("{trusted} trusted peer(s)");
            for (n, level) in [
                (count(TrustLevel::Observer), "observer"),
                (count(TrustLevel::Revoked), "revoked"),
            ] {
                if n > 0 {
                    summary.push_str(&format!(", {n} {level}"));
                }
            }
            if multi_node && trusted == 0 {
                CheckResult::warn(
                    "peers",
                    "multi_node enabled but no peer in peers.toml is trusted",
                    format!(
                        "{summary}: daemon will refuse to start — run `entangle pair` to add peers"
                    ),
                )
            } else {
                CheckResult::ok("peers", summary)
            }
        }
    }
}

/// `[compute.peers] trusted`: entries that do not count. No row without a
/// list, or when another row says why the files cannot be read.
fn check_trusted_executors() -> Option<CheckResult> {
    const NAME: &str = "trusted-executors";
    let found = trusted_executors::usable().ok()?;
    if found.ignored.is_empty() {
        return (!found.peers.is_empty()).then(|| {
            CheckResult::ok(
                NAME,
                format!("{} node(s) in compute.peers.trusted", found.peers.len()),
            )
        });
    }
    let ignored: Vec<String> = found
        .ignored
        .iter()
        .map(|(peer, why)| format!("{} ({why})", peer.to_hex()))
        .collect();
    Some(CheckResult::warn(
        NAME,
        format!(
            "{} entries of compute.peers.trusted are ignored",
            found.ignored.len()
        ),
        format!(
            "{} — pair the node with `entangle pair`, or remove the entry",
            ignored.join(", ")
        ),
    ))
}

/// The capability-token revocation set (`revoked-tokens.toml`).
fn check_revoked_tokens() -> CheckResult {
    const NAME: &str = "revoked-tokens";
    let path = entangle_dir().join(entangle_peers::REVOCATIONS_FILE);
    match entangle_peers::RevocationStore::open(&path).and_then(|set| set.len()) {
        Err(e) => CheckResult::fail(
            NAME,
            "the revocation set cannot be used: every remote request is refused",
            format!("fix {}: {}", path.display(), one_line(&e)),
        ),
        Ok(n) => CheckResult::ok(NAME, format!("{n} revoked capability token id(s)")),
    }
}

/// An error on one line (a TOML error quotes the file on several).
fn one_line(e: &dyn std::fmt::Display) -> String {
    e.to_string()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

// ---------------------------------------------------------------------------
// Check 6 — dir-perms
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn check_dir_perms() -> CheckResult {
    use std::os::unix::fs::MetadataExt;
    let dir = entangle_dir();
    match std::fs::metadata(&dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            CheckResult::skip("dir-perms", "~/.entangle/ absent")
        }
        Err(e) => CheckResult::warn(
            "dir-perms",
            "cannot stat",
            format!("could not stat dir: {e}"),
        ),
        Ok(meta) => {
            let mode = meta.mode() & 0o777;
            if mode & 0o077 != 0 {
                CheckResult::warn(
                    "dir-perms",
                    format!("mode {:04o} — others have access", mode),
                    format!("consider: chmod 700 {}", dir.display()),
                )
            } else {
                CheckResult::ok("dir-perms", format!("mode {:04o}", mode))
            }
        }
    }
}

#[cfg(not(unix))]
fn check_dir_perms() -> CheckResult {
    CheckResult::skip("dir-perms", "permission check not supported on this OS")
}

// ---------------------------------------------------------------------------
// Check 7 — rust-toolchain
// ---------------------------------------------------------------------------

fn check_rust_toolchain() -> CheckResult {
    CheckResult::ok("rust-toolchain", super::version::TOOLCHAIN)
}

// ---------------------------------------------------------------------------
// Check 8 — wasm32-wasip2
// ---------------------------------------------------------------------------

/// A plugin project pins an exact release, and for rustup that is another
/// toolchain than an installed `stable`, with targets of its own.
fn check_wasm_target() -> CheckResult {
    use super::{package::DEFAULT_TARGET, repro, scaffold};
    const NAME: &str = "wasm32-wasip2";
    let release = repro::installed_exact_release();
    let mut rustup = std::process::Command::new("rustup");
    rustup
        .args(["target", "list", "--installed"])
        .env("RUSTUP_AUTO_INSTALL", "0");
    if let Some(release) = &release {
        rustup.args(["--toolchain", release]);
    }
    let Ok(out) = rustup.output() else {
        return CheckResult::warn(
            NAME,
            "rustup not found",
            "install rustup to build Wasm plugins",
        );
    };
    let of = release.as_ref().map_or_else(
        || "the active toolchain".to_owned(),
        |release| format!("Rust {release}"),
    );
    let installed = String::from_utf8_lossy(&out.stdout)
        .lines()
        .any(|line| line.trim() == DEFAULT_TARGET);
    if installed {
        CheckResult::ok(NAME, format!("installed for {of}"))
    } else {
        let command = scaffold::toolchain_command(release.as_deref(), true).unwrap_or_default();
        CheckResult::warn(
            NAME,
            format!("not installed for {of}"),
            format!("run: {command}"),
        )
    }
}

// ---------------------------------------------------------------------------
// Checks 9 & 10 — daemon-reachable + daemon-version-match
// ---------------------------------------------------------------------------

/// The two rows, and whether somebody listens on the socket (`None`: not known).
async fn check_daemon() -> (CheckResult, CheckResult, Option<bool>) {
    let socket = entangle_rpc::Client::default_socket();
    let client = entangle_rpc::Client::new(&socket);
    let cli_version = env!("CARGO_PKG_VERSION");

    let version_result = client.version().await;
    let listens = match &version_result {
        Ok(_) => Some(true),
        Err(e) => crate::daemon::listens(e),
    };
    let (reachable, vm) = match version_result {
        Err(entangle_rpc::RpcError::DaemonNotRunning(_)) => {
            let detail = if socket.exists() {
                format!("nothing listens on {}", socket.display())
            } else {
                format!("socket {} absent", socket.display())
            };
            let reachable = CheckResult::warn(
                "daemon-reachable",
                "not running (start with `entangled run`)",
                detail,
            );
            let vm = CheckResult::skip("daemon-version-match", "skipped (daemon not reachable)");
            (reachable, vm)
        }
        Err(e) => {
            let reachable =
                CheckResult::warn("daemon-reachable", "connection error", format!("{e}"));
            let vm = CheckResult::skip("daemon-version-match", "skipped (daemon not reachable)");
            (reachable, vm)
        }
        Ok(v) => {
            let reachable = CheckResult::ok("daemon-reachable", format!("daemon {}", v.entangled));
            let vm = if v.entangled == cli_version {
                CheckResult::ok("daemon-version-match", format!("both {cli_version}"))
            } else {
                CheckResult::warn(
                    "daemon-version-match",
                    format!("daemon {} vs CLI {cli_version}", v.entangled),
                    "restart daemon after upgrading",
                )
            };
            (reachable, vm)
        }
    };
    (reachable, vm, listens)
}

/// Whether the daemon runs with the `[mesh] transports` of `config.toml`. It
/// reads them once, at its start: after `entangle init` or `entangle config
/// set` a daemon that was already running still uses the earlier ones.
async fn check_daemon_transports(daemon_reachable: bool) -> CheckResult {
    const NAME: &str = "daemon-transports";
    if !daemon_reachable {
        return CheckResult::skip(NAME, "skipped (daemon not reachable)");
    }
    let Ok(config) = config::load(&config::config_path()) else {
        return CheckResult::skip(NAME, "skipped (see the config check)");
    };
    let client = entangle_rpc::Client::new(entangle_rpc::Client::default_socket());
    match client.diag_mesh(Default::default()).await {
        Ok(mesh) => daemon_transports(&mesh.transports_configured, &config.mesh.transports),
        Err(e) => CheckResult::warn(NAME, "the daemon did not report them", e.to_string()),
    }
}

fn daemon_transports(running: &[String], file: &[String]) -> CheckResult {
    const NAME: &str = "daemon-transports";
    let set = |names: &[String]| {
        names
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
    };
    let list = |names: std::collections::BTreeSet<String>| {
        if names.is_empty() {
            "no transport".to_owned()
        } else {
            names.into_iter().collect::<Vec<_>>().join(", ")
        }
    };
    let (running, file) = (set(running), set(file));
    if running == file {
        return CheckResult::ok(NAME, format!("{}, as in config.toml", list(running)));
    }
    CheckResult::warn(
        NAME,
        format!(
            "the daemon runs with {}, config.toml names {}",
            list(running),
            list(file)
        ),
        "restart the daemon to apply config.toml",
    )
}

/// The user that the daemon runs as: the owner of the socket, which the daemon
/// creates. A socket that nobody listens on tells only about a daemon that has
/// ended.
fn check_daemon_user(listens: Option<bool>) -> CheckResult {
    use std::os::unix::fs::MetadataExt as _;
    if listens == Some(false) {
        return CheckResult::skip("daemon-user", "no daemon listens on the socket");
    }
    let socket = entangle_rpc::Client::default_socket();
    // Follows links, as connecting does: the owner of a link does not tell
    // whose socket it leads to.
    let owner = std::fs::metadata(socket).map(|m| m.uid());
    daemon_user(owner, listens.is_some())
}

fn daemon_user(socket_owner: std::io::Result<u32>, running: bool) -> CheckResult {
    match socket_owner {
        Err(e) if running || e.kind() == std::io::ErrorKind::NotFound => {
            CheckResult::skip("daemon-user", "no daemon socket")
        }
        Err(e) => CheckResult::warn(
            "daemon-user",
            "not known whether a daemon runs",
            format!("the socket cannot be looked up: {e}"),
        ),
        Ok(uid) if !running => {
            let owner = match uid {
                0 => "root".to_owned(),
                uid => format!("uid {uid}"),
            };
            CheckResult::warn(
                "daemon-user",
                format!("the socket belongs to {owner}; not known whether a daemon runs"),
                format!(
                    "daemon-reachable names the reason; if it is a missing permission, \
                     run `entangle doctor` as {owner}"
                ),
            )
        }
        Ok(0) => CheckResult::warn(
            "daemon-user",
            "the daemon runs as root and does not drop privileges",
            "run it as a user of its own, as packaging/entangled.service does",
        ),
        Ok(uid) => CheckResult::ok("daemon-user", format!("runs as uid {uid}, not root")),
    }
}

// ---------------------------------------------------------------------------
// Check 11 — OS sandbox: which primitive would be engaged, and does it work
// ---------------------------------------------------------------------------

/// The operator's `[security] allow_unsandboxed_native` setting (default off).
fn sandbox_policy() -> entangle_runtime::os_sandbox::Policy {
    let allow_unsandboxed = config::load(&config::config_path())
        .map(|c| c.security.allow_unsandboxed_native)
        .unwrap_or(false);
    entangle_runtime::os_sandbox::Policy { allow_unsandboxed }
}

/// What a tier-5 plugin without network access would run under here.
fn check_os_sandbox(policy: entangle_runtime::os_sandbox::Policy) -> CheckResult {
    use entangle_runtime::os_sandbox;
    let host = os_sandbox::host_support().describe();
    match os_sandbox::plan_for(false, policy) {
        Ok(plan) if plan.is_degraded() => CheckResult::warn(
            "OS sandbox",
            format!("reduced isolation: {}", plan.describe()),
            format!("host: {host}"),
        ),
        Ok(plan) => CheckResult::ok(
            "OS sandbox",
            format!("would engage {} (host: {host})", plan.describe()),
        ),
        Err(e) => CheckResult::warn(
            "OS sandbox",
            "native (tier 4-5) plugins will be refused on this host",
            format!("{e} (host: {host})"),
        ),
    }
}

/// Whether a tier-5 plugin that was granted some network destinations is
/// limited to them here (spec §4.5).
fn check_plugin_network(policy: entangle_runtime::os_sandbox::Policy) -> CheckResult {
    use entangle_runtime::os_sandbox;
    plugin_network_result(os_sandbox::plan_for(true, policy))
}

fn plugin_network_result(
    plan: std::result::Result<entangle_sandbox::Plan, entangle_sandbox::SandboxError>,
) -> CheckResult {
    const NAME: &str = "plugin network";
    match plan {
        Ok(plan) if plan.is_degraded() => CheckResult::warn(
            NAME,
            "native plugins with network access run with reduced isolation",
            plan.describe(),
        ),
        Ok(plan) => CheckResult::ok(NAME, plan.describe()),
        Err(e) => CheckResult::warn(
            NAME,
            "native plugins with net.lan or net.wan will be refused on this host",
            e.to_string(),
        ),
    }
}

/// Engage the sandbox for real on two trivial children.
fn check_sandbox_trial(policy: entangle_runtime::os_sandbox::Policy) -> CheckResult {
    use entangle_runtime::os_sandbox::{self, TrialOutcome};
    const NAME: &str = "sandbox trial";
    match os_sandbox::trial(policy) {
        TrialOutcome::Enforced { plan } => CheckResult::ok(
            NAME,
            format!(
                "child ran under {}; a read outside its scope was denied",
                plan.describe()
            ),
        ),
        TrialOutcome::Engaged { plan, note } => CheckResult::warn(
            NAME,
            "engaged, but denial not verified",
            format!("{}: {note}", plan.describe()),
        ),
        TrialOutcome::NotEnforcing { plan } => CheckResult::fail(
            NAME,
            "the sandboxed child read a file outside its scope",
            format!("{} is NOT enforcing on this host", plan.describe()),
        ),
        TrialOutcome::Failed {
            plan: Some(plan),
            error,
        } => CheckResult::fail(
            NAME,
            "sandbox engagement failed — native plugins will not start",
            format!("{}: {error}", plan.describe()),
        ),
        TrialOutcome::Failed { plan: None, error } => {
            CheckResult::warn(NAME, "no sandbox can be engaged here", error)
        }
        TrialOutcome::Skipped { reason } => CheckResult::skip(NAME, reason),
    }
}

/// What `entangle agent run` would engage on the agent subprocess here
/// (spec §8.2). A different profile from the native-plugin one above: an
/// agent keeps the terminal and the user's environment.
fn check_agent_sandbox() -> CheckResult {
    const NAME: &str = "agent sandbox";
    agent_sandbox_result(
        NAME,
        &super::agent_sandbox::host_plan(entangle_sandbox::AgentAccess::default()),
    )
}

fn agent_sandbox_result(name: &'static str, plan: &entangle_sandbox::AgentPlan) -> CheckResult {
    let detail = plan.describe();
    if !plan.filesystem_confined() {
        CheckResult::warn(
            name,
            "agents started by `entangle agent run` can read and write every file you can",
            detail,
        )
    } else if plan.is_degraded() {
        CheckResult::warn(name, "reduced isolation", detail)
    } else {
        CheckResult::ok(name, format!("`entangle agent run` engages {detail}"))
    }
}

// ---------------------------------------------------------------------------
// Check 12 — disk-space
// ---------------------------------------------------------------------------

fn check_disk_space() -> CheckResult {
    let dir = entangle_dir();
    let probe = if dir.exists() {
        dir.clone()
    } else {
        std::env::temp_dir()
    };

    match free_bytes_via_df(&probe) {
        None => CheckResult::warn("disk-space", "cannot determine free space", ""),
        Some(free) => {
            let gib = free as f64 / (1024.0 * 1024.0 * 1024.0);
            if free < 1024 * 1024 * 1024 {
                CheckResult::warn(
                    "disk-space",
                    format!("{:.1} GiB free — below 1 GiB recommended", gib),
                    format!("filesystem hosting {}", probe.display()),
                )
            } else {
                CheckResult::ok("disk-space", format!("{:.1} GiB free", gib))
            }
        }
    }
}

/// Use `df -k <path>` to get free disk space — no extra crates required.
fn free_bytes_via_df(path: &Path) -> Option<u64> {
    let out = std::process::Command::new("df")
        .arg("-k")
        .arg(path)
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    // `df -k` output: header line then one data line with fields:
    // Filesystem  1K-blocks  Used  Available  Use%  Mounted (Linux)
    // Filesystem  512-blocks  Used  Available  Cap%  iused  ifree  %iused  Mounted (macOS)
    // The "Available" column is the 4th field (index 3) on both.
    let line = stdout.lines().nth(1)?;
    let avail_kib: u64 = line.split_whitespace().nth(3)?.parse().ok()?;
    Some(avail_kib * 1024)
}

// ---------------------------------------------------------------------------
// Check 13 — clock-skew
// ---------------------------------------------------------------------------

/// Clock-skew check: ask the daemon for its wall-clock time, compare to local.
async fn check_clock_skew(daemon_reachable: bool) -> CheckResult {
    if !daemon_reachable {
        return CheckResult::skip("clock-skew", "skipped (daemon not reachable)");
    }
    let client = entangle_rpc::Client::new(entangle_rpc::Client::default_socket());
    let daemon_ms = match client.time().await {
        Ok(t) => t.unix_millis,
        Err(e) => {
            return CheckResult::warn(
                "clock-skew",
                "time() RPC failed",
                format!("could not read daemon clock: {e}"),
            );
        }
    };
    let local_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let skew_ms = local_ms.abs_diff(daemon_ms);
    if skew_ms <= 2_000 {
        CheckResult::ok("clock-skew", format!("OK — within {skew_ms}ms"))
    } else if skew_ms <= 30_000 {
        CheckResult::warn(
            "clock-skew",
            format!("{skew_ms}ms drift between CLI and daemon"),
            "consider running NTP; biscuit-auth tokens have ±60s allowance",
        )
    } else {
        CheckResult::fail(
            "clock-skew",
            format!("severe drift: {skew_ms}ms"),
            "biscuit-auth and pairing TOFU may reject; sync system clock (NTP / chrony)",
        )
    }
}

// ---------------------------------------------------------------------------
// Check 14 — tailscale liveness (only when `[mesh.tailscale] enabled`)
// ---------------------------------------------------------------------------

/// What the daemon will do with `[mesh.tailscale]`, as far as doctor can tell.
enum TailscaleSettings {
    /// Not enabled: nothing to check.
    Off,
    /// `enabled = true` but `[mesh] transports` does not list `"tailscale"`,
    /// so the daemon does not run the transport.
    Inert,
    /// `config.toml` could not be read or parsed (the config row says why).
    Unreadable(String),
    /// A value the daemon rejects at load time.
    Invalid(String),
    /// The daemon runs the transport with this CLI path.
    On { cli: String },
}

/// Read `[mesh.tailscale]` straight from the TOML: the CLI's typed `Config`
/// intentionally does not carry daemon-only sections. Mirrors the daemon's
/// activation rule (`entangle_bin::tailscale::enabled`: `enabled = true`
/// **and** `"tailscale"` in `[mesh] transports`) and its load-time checks.
fn tailscale_settings(raw: Option<&str>) -> TailscaleSettings {
    let Some(raw) = raw else {
        return TailscaleSettings::Off;
    };
    let v: toml::Value = match toml::from_str(raw) {
        Ok(v) => v,
        Err(e) => return TailscaleSettings::Unreadable(format!("config.toml does not parse: {e}")),
    };
    let mesh = v.get("mesh");
    let Some(ts) = mesh.and_then(|m| m.get("tailscale")) else {
        return TailscaleSettings::Off;
    };
    if ts.get("enabled").and_then(toml::Value::as_bool) != Some(true) {
        return TailscaleSettings::Off;
    }
    if let Some(mode) = ts.get("acl-mode") {
        let ok = mode
            .as_str()
            .is_some_and(|m| m.parse::<entangle_mesh_tailscale::AclMode>().is_ok());
        if !ok {
            return TailscaleSettings::Invalid(format!(
                "invalid [mesh.tailscale] acl-mode {mode} (expected \"entangle-on-top\" or \"trust-tailnet\")"
            ));
        }
    }
    if let Some(ip) = ts.get("bind-ip") {
        if ip
            .as_str()
            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
            .is_none()
        {
            return TailscaleSettings::Invalid(format!(
                "invalid [mesh.tailscale] bind-ip {ip} (expected an IP address)"
            ));
        }
    }
    let listed = mesh
        .and_then(|m| m.get("transports"))
        .and_then(toml::Value::as_array)
        .is_some_and(|a| a.iter().any(|t| t.as_str() == Some("tailscale")));
    if !listed {
        return TailscaleSettings::Inert;
    }
    let cli = ts
        .get("tailscale-cli")
        .and_then(toml::Value::as_str)
        .unwrap_or("")
        .to_owned();
    TailscaleSettings::On { cli }
}

async fn check_tailscale() -> CheckResult {
    use entangle_mesh_tailscale::{MeshTailscaleConfig, StatusSource as _, TailnetState};
    let path = config::config_path();
    let raw = match entangle_bin::config::read_config_text(&path) {
        Ok(raw) => raw,
        Err(e) => {
            return CheckResult::skip("tailscale", format!("cannot read {}: {e}", path.display()))
        }
    };
    let cli = match tailscale_settings(raw.as_deref()) {
        TailscaleSettings::Off => {
            return CheckResult::skip("tailscale", "mesh.tailscale not enabled")
        }
        TailscaleSettings::Unreadable(why) => {
            return CheckResult::skip("tailscale", format!("{why} (see the config row)"))
        }
        TailscaleSettings::Inert => {
            return CheckResult::warn(
                "tailscale",
                "enabled, but [mesh] transports does not list \"tailscale\"",
                "the daemon does not run the transport; add \"tailscale\" to [mesh] transports or set [mesh.tailscale] enabled = false",
            )
        }
        TailscaleSettings::Invalid(why) => {
            return CheckResult::fail(
                "tailscale",
                why,
                "`entangled` refuses to start with this config.toml",
            )
        }
        TailscaleSettings::On { cli } => cli,
    };
    let cfg = MeshTailscaleConfig {
        tailscale_cli: cli,
        ..MeshTailscaleConfig::default()
    };
    let obs = cfg.status_source().observe().await;
    let peers = obs
        .status
        .as_ref()
        .map(|s| s.online_peers().count())
        .unwrap_or(0);
    match obs.state {
        TailnetState::Active => CheckResult::ok(
            "tailscale",
            format!("active, {peers} online tailnet peer(s) (single poll; the daemon applies hysteresis)"),
        ),
        TailnetState::Stopped { reason } => CheckResult::warn(
            "tailscale",
            format!("stopped ({reason})"),
            "run `tailscale up`; peers reachable only via mesh.tailscale are unreachable meanwhile",
        ),
        TailnetState::Uninstalled => CheckResult::warn(
            "tailscale",
            "uninstalled",
            format!(
                "`{}` not found; install Tailscale or set [mesh.tailscale] enabled = false",
                cfg.resolve_cli()
            ),
        ),
    }
}

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

/// Split a hex string into 4-char groups for fingerprint display.
fn chunks_4(s: &str) -> Vec<&str> {
    let b = s.as_bytes();
    (0..b.len())
        .step_by(4)
        .map(|i| std::str::from_utf8(&b[i..std::cmp::min(i + 4, b.len())]).unwrap_or(""))
        .collect()
}

fn status_label(status: &Status, color: bool) -> String {
    match status {
        Status::Ok => {
            if color {
                "\x1b[32m[ok]\x1b[0m  ".into()
            } else {
                "[ok]   ".into()
            }
        }
        Status::Warn(_) => {
            if color {
                "\x1b[33m[warn]\x1b[0m".into()
            } else {
                "[warn] ".into()
            }
        }
        Status::Fail(_) => {
            if color {
                "\x1b[31m[fail]\x1b[0m".into()
            } else {
                "[fail] ".into()
            }
        }
        Status::Skip(_) => {
            if color {
                "\x1b[2m[skip]\x1b[0m".into()
            } else {
                "[skip] ".into()
            }
        }
    }
}

fn status_msg(status: &Status) -> &str {
    match status {
        Status::Ok => "",
        Status::Warn(m) | Status::Fail(m) | Status::Skip(m) => m.as_str(),
    }
}

fn print_check(c: &CheckResult, color: bool) {
    let label = status_label(&c.status, color);
    let msg = status_msg(&c.status);
    let combined = if msg.is_empty() || msg == c.detail.as_str() {
        c.detail.clone()
    } else if c.detail.is_empty() {
        msg.to_string()
    } else {
        format!("{msg} — {}", c.detail)
    };
    println!("{label}  {:<24}  {combined}", c.name);
}

// ---------------------------------------------------------------------------
// Wrapper check (spec §8.3 item 3)
// ---------------------------------------------------------------------------

/// How long the probe shell may take to start, load its rc files and answer
/// (override: `ENTANGLE_DOCTOR_PROBE_TIMEOUT_MS`).
fn wrapper_probe_timeout() -> std::time::Duration {
    std::env::var("ENTANGLE_DOCTOR_PROBE_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(std::time::Duration::from_millis)
        .unwrap_or(std::time::Duration::from_secs(8))
}

/// Is the shell shim in place and not shadowed?
///
/// Opt-in: skipped unless `[wrappers] install = true`. Block missing/damaged
/// is a warning naming `entangle wrapper enable|repair`; shadowing (the
/// user's own shell resolves the name to an alias, another function or a
/// file) is a failure, so `entangle doctor` exits 1 (ATC-WRP-3).
async fn check_wrappers() -> CheckResult {
    use super::rcblock;
    use super::wrapper::{self, Resolution};

    const NAME: &str = "wrapper";
    if !wrapper::wrappers_enabled() {
        return CheckResult::skip(
            NAME,
            "not enabled (opt-in); `entangle wrapper enable` installs the warning shim",
        );
    }
    let hosts = rcblock::hosts_from_adapters();
    let rcs = match wrapper::rc_files() {
        Ok(r) => r,
        Err(e) => return CheckResult::warn(NAME, "cannot locate rc files", format!("{e:#}")),
    };
    let mut problems: Vec<String> = Vec::new();
    let mut missing: Vec<&str> = Vec::new();
    let mut statuses = Vec::new();
    for rc in &rcs {
        match wrapper::rc_status(rc, &hosts) {
            Ok(st) => {
                match &st {
                    wrapper::RcStatus::Missing | wrapper::RcStatus::Absent => {
                        missing.push(rc.label)
                    }
                    wrapper::RcStatus::Duplicated(_) | wrapper::RcStatus::Damaged(_) => {
                        problems.push(format!("{}: {}", rc.label, st.describe()));
                    }
                    wrapper::RcStatus::Outdated => {
                        problems.push(format!("{}: {}", rc.label, st.describe()));
                    }
                    wrapper::RcStatus::Installed => {}
                }
                statuses.push((rc, st));
            }
            Err(e) => problems.push(format!("{e:#}")),
        }
    }
    if !missing.is_empty() {
        problems.push(format!(
            "wrapper block missing from {}; run `entangle wrapper enable`",
            missing.join(", ")
        ));
    }

    // Shadowing: ask the user's own shell how it resolves each name.
    let mut shadows: Vec<String> = Vec::new();
    let mut note = String::new();
    let shell_path = std::env::var_os("SHELL").map(std::path::PathBuf::from);
    let kind = shell_path
        .as_ref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let has_block = |shell: &str| {
        statuses
            .iter()
            .any(|(rc, st)| rc.shell == shell && st.has_block())
    };
    if kind == "bash" || kind == "zsh" {
        if has_block(&kind) {
            let bins: Vec<String> = hosts.iter().map(|h| h.binary.clone()).collect();
            let sp = shell_path.clone().unwrap_or_default();
            match wrapper::probe_shell(&sp, &bins, wrapper_probe_timeout()).await {
                Ok(res) => {
                    // A name the shell never answered for was not checked:
                    // the rc file exec'd or exited before the probe script
                    // ran (`exec tmux`, `exec zsh`). That is "could not
                    // check", never a pass.
                    let unanswered: Vec<&str> = bins
                        .iter()
                        .filter(|b| !res.iter().any(|(r, _)| r == *b))
                        .map(String::as_str)
                        .collect();
                    if !unanswered.is_empty() {
                        problems.push(format!(
                            "shadow check could not run for {}: the {kind} shell exited before \
                             answering (does an rc file `exec` or `exit` in interactive shells?)",
                            unanswered.join(", ")
                        ));
                    }
                    for (bin, r) in res {
                        let advice = format!("Run 'entangle wrapper repair' or 'unalias {bin}'.");
                        match r {
                            Resolution::Wrapper => {}
                            Resolution::File(p) => shadows.push(format!(
                                "'{bin}' is shadowed by {p} (PATH ahead of shell function). {advice}"
                            )),
                            Resolution::Alias(a) => shadows.push(format!(
                                "'{bin}' is shadowed by alias '{a}'. {advice}"
                            )),
                            Resolution::OtherFunction { from } => shadows.push(format!(
                                "'{bin}' is shadowed by a different shell function{}. {advice}",
                                from.map(|f| format!(" defined in {f}")).unwrap_or_default()
                            )),
                            Resolution::NotFound => problems.push(format!(
                                "'{bin}' is neither a function nor on PATH in a new {kind} shell \
                                 (is the wrapper block sourced by interactive shells?)"
                            )),
                            Resolution::Other(l) => {
                                problems.push(format!("'{bin}' resolves unexpectedly: {l}"));
                            }
                        }
                    }
                }
                Err(e) => problems.push(format!(
                    "shadow check could not run ({e:#}); the shell was not probed"
                )),
            }
        } else {
            note = format!("shadow check skipped: no wrapper block in {kind}'s rc file");
        }
    } else {
        note = format!(
            "shadow check skipped: $SHELL is {}; only bash and zsh are probed",
            if kind.is_empty() {
                "unset".to_owned()
            } else {
                kind.clone()
            }
        );
    }

    if !shadows.is_empty() {
        let mut all = shadows;
        all.extend(problems);
        return CheckResult::fail(NAME, "shadowed", all.join("; "));
    }
    if !problems.is_empty() {
        return CheckResult::warn(NAME, "needs attention", problems.join("; "));
    }
    let ok = format!(
        "shim installed for {}{}",
        hosts
            .iter()
            .map(|h| h.binary.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        if note.is_empty() {
            String::new()
        } else {
            format!(" ({note})")
        }
    );
    CheckResult::ok(NAME, ok)
}

// ---------------------------------------------------------------------------
// Shell-history note (spec §8.3 wrapper item 3)
// ---------------------------------------------------------------------------

/// Informational: how many recent shell-history entries started an agent
/// binary directly, outside `entangle agent run`. Never a warning or a
/// failure, and never prints a command — only counts per binary. Skipped
/// (without opening any file) when `ENTANGLE_DOCTOR_NO_HISTORY` is set.
fn check_shell_history() -> CheckResult {
    use super::shell_history as sh;
    const NAME: &str = "shell history";
    if sh::opted_out() {
        return CheckResult::skip(NAME, format!("not read ({} is set)", sh::OPT_OUT_ENV));
    }
    let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) else {
        return CheckResult::skip(NAME, "HOME is not set");
    };
    let files = sh::history_files(&home);
    if files.is_empty() {
        return CheckResult::skip(NAME, "no shell history file found");
    }
    let bins: Vec<String> = super::rcblock::hosts_from_adapters()
        .into_iter()
        .map(|h| h.binary)
        .collect();
    let (count, unreadable) = sh::count_files(&files, &bins);
    if unreadable == files.len() {
        return CheckResult::skip(NAME, "the shell history could not be read");
    }
    if count.total() == 0 {
        return CheckResult::ok(
            NAME,
            format!(
                "no agent was started directly in the last {} history entries",
                count.entries
            ),
        );
    }
    let per: Vec<String> = count
        .direct
        .iter()
        .map(|(bin, n)| format!("{bin}: {n}"))
        .collect();
    // With the wrapper shim installed, a history entry `claude` may have
    // been a wrapped run (the shim only warns), so the count is an upper
    // bound; say so instead of overstating.
    let wrapped = if super::wrapper::wrappers_enabled() {
        " The wrapper shim is enabled, so this count may include runs that went through the \
         shim (history records the command typed, not what ran)."
    } else {
        ""
    };
    CheckResult::ok(
        NAME,
        format!(
            "note: {} of the last {} history entries started an agent directly ({}), outside \
             `entangle agent run`: those runs had no gateway, audit or sandbox.{wrapped} \
             Informational; set {}=1 to skip this check",
            count.total(),
            count.entries,
            per.join(", "),
            sh::OPT_OUT_ENV
        ),
    )
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

pub async fn run() -> anyhow::Result<()> {
    let color = std::io::stdout().is_terminal();
    let mut results: Vec<CheckResult> = vec![
        check_identity(),
        check_identity_perms(),
        check_config(),
        check_keyring(),
        check_revoked_publishers(),
        check_peers(),
        check_revoked_tokens(),
        check_dir_perms(),
        check_rust_toolchain(),
        check_wasm_target(),
    ];
    results.extend(check_trusted_executors());

    let (daemon_reach, daemon_ver, listens) = check_daemon().await;
    let daemon_reachable = matches!(daemon_reach.status, Status::Ok);
    results.push(daemon_reach);
    results.push(daemon_ver);
    results.push(check_daemon_user(listens));
    results.push(check_daemon_transports(daemon_reachable).await);

    let policy = sandbox_policy();
    results.push(check_os_sandbox(policy));
    results.push(check_plugin_network(policy));
    results.push(check_sandbox_trial(policy));
    results.push(check_agent_sandbox());
    results.push(check_disk_space());
    results.push(check_clock_skew(daemon_reachable).await);
    results.push(check_tailscale().await);
    results.push(check_wrappers().await);
    results.push(check_shell_history());

    for r in &results {
        print_check(r, color);
    }

    let mut n_ok = 0usize;
    let mut n_warn = 0usize;
    let mut n_fail = 0usize;
    let mut n_skip = 0usize;
    let mut any_fail = false;

    for r in &results {
        match &r.status {
            Status::Ok => n_ok += 1,
            Status::Warn(_) => n_warn += 1,
            Status::Fail(_) => {
                n_fail += 1;
                any_fail = true;
            }
            Status::Skip(_) => n_skip += 1,
        }
    }

    println!();
    let skip_str = if n_skip > 0 {
        format!(", {n_skip} skip")
    } else {
        String::new()
    };
    println!("Summary: {n_ok} ok, {n_warn} warn, {n_fail} fail{skip_str}");

    if any_fail {
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_network_of_native_plugins_is_reported() {
        use entangle_sandbox::{Network, Platform, Policy, SandboxProfile};
        let host = |net_namespace| entangle_sandbox::HostSupport {
            platform: Platform::Linux,
            landlock_abi: Some(7),
            user_namespaces: net_namespace,
            net_namespace,
            nproc_per_namespace: net_namespace,
            seccomp: true,
            bubblewrap: None,
            bubblewrap_runs: None,
            sandbox_exec: None,
        };
        let result = |net_namespace, allow_unsandboxed| {
            let profile = SandboxProfile::new("/p").network(Network::Scoped);
            let policy = Policy { allow_unsandboxed };
            plugin_network_result(entangle_sandbox::plan(
                &profile,
                &host(net_namespace),
                policy,
            ))
        };
        assert!(matches!(result(true, false).status, Status::Ok));
        for (opt_out, text) in [(false, "will be refused"), (true, "reduced isolation")] {
            let r = result(false, opt_out);
            assert!(
                matches!(&r.status, Status::Warn(m) if m.contains(text)),
                "{text}"
            );
        }
    }

    #[test]
    fn only_a_root_daemon_is_a_warning() {
        assert!(matches!(daemon_user(Ok(0), true).status, Status::Warn(_)));
        assert!(matches!(daemon_user(Ok(1000), true).status, Status::Ok));
        let gone = || Err(std::io::ErrorKind::NotFound.into());
        for running in [true, false] {
            assert!(matches!(
                daemon_user(gone(), running).status,
                Status::Skip(_)
            ));
        }
    }
}
