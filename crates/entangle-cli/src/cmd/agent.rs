//! `entangle agent {run,list}` — launch an AI coding agent behind the MCP
//! gateway (spec §8.3).

use crate::cmd::{
    agent_config_file, agent_consent, agent_limits, agent_network, agent_sandbox, agent_state,
};
use anyhow::{anyhow, bail, Context, Result};
use camino::Utf8PathBuf;
use clap::{Args, Subcommand};
use entangle_agent_host::{
    find_adapter, generate_bearer_token, known_adapter_names, printable, registry, AgentSession,
    AuditFile, AuditOptions, EntangleTools, Gateway, GatewayConfig, Policy, ENTANGLE_SERVER_NAME,
};
use entangle_sandbox::egress::EgressOptions;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Whether `agent run` would accept `[agent]` of config.toml, for the commands
/// that check the file. The daemon ignores the section.
pub(crate) fn check_config(config: &entangle_bin::config::AgentSection) -> Result<()> {
    agent_limits::SessionLimits::check(config)?;
    agent_network::check(config)
}

/// Environment variable carrying the bearer token to the agent.
const TOKEN_ENV: &str = "ENTANGLE_SESSION_TOKEN";

/// [`printable`] for an error of several lines, which stay separate. The names
/// in it are already escaped, so that a name cannot begin a line.
fn printable_lines(text: &str) -> String {
    text.split('\n')
        .map(printable)
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Args)]
pub struct AgentArgs {
    #[command(subcommand)]
    cmd: AgentCmd,
}

#[derive(Subcommand)]
enum AgentCmd {
    /// Run an agent with every MCP server routed through a per-session gateway.
    #[command(long_about = "\
Run an AI coding agent with every MCP server routed through a per-session,
loopback-only, bearer-authenticated gateway that enforces tool policy and
records an audit trail.

On Linux the agent runs in an OS sandbox: it can write only the project
directory (the enclosing git work tree, else the current directory), temporary
directories and its own state directories, and can read only those, the system
directories and its install paths (add more with --sandbox-read and
--sandbox-write). Over the network it reaches the gateway, the API hosts of the
agent, and the hosts that you allow with --allow-host or `[agent] allow_hosts`;
refused hosts are listed when the session ends. It cannot connect to local
Unix sockets (D-Bus, Docker, ssh-agent) or to services on this machine.
--net open and --allow-unix-sockets open these again. --no-sandbox turns the
sandbox off; --require-sandbox refuses to start unless every layer is
engaged. On macOS the agent has a sandbox only with --require-sandbox. The
sandbox is defence in depth, not a containment boundary.

Your own agent config is read but never modified: a rewritten copy is written
to a session directory (removed on exit) and the agent is launched against it.
Arguments after `--` are passed to the agent unchanged.

Example:
  entangle agent run claude-code --deny 'fs/delete_file' -- --model opus")]
    Run(Box<RunArgs>),
    /// List the supported agents and where their MCP config lives.
    List,
    /// Agent-host maintenance (`cleanup`).
    #[command(subcommand)]
    Host(HostCmd),
}

#[derive(Subcommand)]
enum HostCmd {
    /// Remove per-session agent config directories left behind.
    #[command(long_about = "\
Remove per-session agent config directories left behind by sessions that did
not end normally (a session killed with SIGKILL cannot remove its own), and
report each one. A directory whose `entangle agent run` is still alive is kept;
--all removes every session directory, in use or not (what `entangle
uninstall` runs). Only `sess-*` directories under the sessions root are ever
removed: your own agent configs are never touched.")]
    Cleanup {
        /// Remove every session directory, including ones still in use.
        #[arg(long)]
        all: bool,
        /// Emit JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args)]
struct RunArgs {
    /// Agent to run (see `entangle agent list`).
    agent: String,
    /// Read the agent's MCP config from this file instead of its default location.
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
    /// Launch this executable instead of the agent's default binary.
    #[arg(long, value_name = "PATH")]
    bin: Option<PathBuf>,
    /// Allow only these `server/tool` patterns (`server/*` and `*` allowed). Repeatable.
    #[arg(long, value_name = "PATTERN")]
    allow: Vec<String>,
    /// Deny these `server/tool` patterns (wins over --allow). Repeatable.
    #[arg(long, value_name = "PATTERN")]
    deny: Vec<String>,
    /// Start the MCP servers of the project's own config (`.mcp.json`,
    /// `.codex/config.toml`, `opencode.json`) without asking. They are
    /// commands that come with the repository; without this flag they are
    /// listed and need a `y` at a terminal prompt.
    #[arg(long)]
    trust_project_servers: bool,
    /// Start user-level MCP servers that are new or changed since you last
    /// approved them (e.g. added to `~/.claude.json` between sessions,
    /// possibly by the agent itself), or that your configuration no longer
    /// turns off or restricts, without asking. Without this flag they are
    /// listed and need a `y` at a terminal prompt. The same holds for an
    /// agent configuration file that has become a symbolic link to another
    /// file.
    #[arg(long)]
    trust_new_servers: bool,
    /// Also give the agent the plugins loaded in the local daemon as MCP
    /// tools, through a built-in gateway server named `entangle`. Off by
    /// default. Calls go through the same policy (`--allow` / `--deny`
    /// patterns such as `entangle/*`), audit, size caps and timeouts as any
    /// other server, and are run by the daemon (`plugins/invoke`), which
    /// must be running.
    #[arg(long)]
    entangle_tools: bool,
    /// What the agent reaches over the network: `allowlist` is the gateway,
    /// the API hosts of the agent, `[agent] allow_hosts` and --allow-host;
    /// `open` is every host that this machine reaches.
    #[arg(long, value_enum, default_value_t, value_name = "allowlist|open")]
    net: agent_network::Net,
    /// Also let the agent reach this host, e.g. `registry.npmjs.org:443`;
    /// without a port every port. `*.example.com` allows the subdomains.
    /// Repeatable.
    #[arg(long, value_name = "HOST[:PORT]")]
    allow_host: Vec<String>,
    /// Let the agent connect to local Unix sockets, e.g. for the ssh-agent.
    /// Through D-Bus or Docker it can then act outside the sandbox and around
    /// the list of hosts.
    #[arg(long)]
    allow_unix_sockets: bool,
    /// Run the agent WITHOUT the OS sandbox (Linux: Landlock filesystem
    /// allowlist, network namespace, seccomp socket filter, no_new_privs). The
    /// agent can then read and write every file you can and reach every host.
    /// A warning is printed.
    #[arg(long, conflicts_with = "require_sandbox")]
    no_sandbox: bool,
    /// Refuse to start (ENTANGLE-E0680) unless every sandbox layer is
    /// engaged (Landlock ABI 3 or later, seccomp, no_new_privs, a network
    /// namespace unless --net open), instead of starting with a warning.
    #[arg(long)]
    require_sandbox: bool,
    /// Also let the sandboxed agent read (and execute from) this file or
    /// directory, e.g. a toolchain installed under your home directory.
    /// Repeatable.
    #[arg(long, value_name = "PATH")]
    sandbox_read: Vec<PathBuf>,
    /// Also let the sandboxed agent read and write this file or directory,
    /// e.g. a package cache. Repeatable.
    #[arg(long, value_name = "PATH")]
    sandbox_write: Vec<PathBuf>,
    /// Limit the agent's address space (RLIMIT_AS), in MiB. Off by default:
    /// JavaScript runtimes reserve very large virtual regions.
    #[arg(long, value_name = "MIB")]
    sandbox_max_memory_mb: Option<u64>,
    /// Limit the agent's open file descriptors (RLIMIT_NOFILE).
    #[arg(long, value_name = "N")]
    sandbox_max_open_files: Option<u64>,
    /// Limit the CPU time of the session, in seconds. Without --sandbox-cgroup
    /// it counts for each process, and a child starts again at zero. Default:
    /// `[agent] max_cpu_time_secs`, else no limit.
    #[arg(long, value_name = "SECS", value_parser = clap::value_parser!(u64).range(1..=31_536_000))]
    sandbox_max_cpu_secs: Option<u64>,
    /// Limit the processes and threads of the session. Needs --sandbox-cgroup,
    /// or a network namespace in a session that root did not start. Default:
    /// `[agent] max_processes`, else no limit.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..=65_536))]
    sandbox_max_processes: Option<u64>,
    /// Put the agent and everything it starts into a control group, so that
    /// the limits hold for all of it together and nothing outlives the
    /// session. Needs a systemd unit with `Delegate=` and
    /// `DelegateSubgroup=` (docs/agents.md, "Limits of a session"). Also
    /// `[agent] cgroup`.
    #[arg(long)]
    sandbox_cgroup: bool,
    /// Also write the arguments and results of tool calls to the session's
    /// audit file (each cut at 64 KiB). They can hold file contents and
    /// secrets. Off by default: the audit file then names the server, the
    /// tool, the decision, the duration and the sizes only.
    #[arg(long)]
    audit_payloads: bool,
    /// Arguments passed to the agent.
    #[arg(last = true)]
    agent_args: Vec<String>,
}

impl RunArgs {
    fn limits(&self) -> agent_limits::SessionLimits {
        agent_limits::SessionLimits {
            cpu_secs: self.sandbox_max_cpu_secs,
            processes: self.sandbox_max_processes,
            cgroup: self.sandbox_cgroup,
        }
    }

    fn sandbox_options(&self) -> crate::cmd::agent_sandbox::SandboxOptions {
        crate::cmd::agent_sandbox::SandboxOptions {
            disabled: self.no_sandbox,
            required: self.require_sandbox,
            read: self.sandbox_read.clone(),
            write: self.sandbox_write.clone(),
            max_memory_mb: self.sandbox_max_memory_mb,
            max_open_files: self.sandbox_max_open_files,
            limits: self.limits(),
            access: entangle_sandbox::AgentAccess {
                open_network: self.net == agent_network::Net::Open,
                unix_sockets: self.allow_unix_sockets,
            },
        }
    }
}

pub async fn run(a: AgentArgs) -> Result<i32> {
    match a.cmd {
        AgentCmd::List => {
            list();
            Ok(0)
        }
        AgentCmd::Run(r) => run_agent(*r).await,
        AgentCmd::Host(HostCmd::Cleanup { all, json }) => {
            crate::cmd::install::run_cleanup(all, json)?;
            Ok(0)
        }
    }
}

fn list() {
    println!("{:<12} {:<10} CONFIG", "AGENT", "BINARY");
    for ad in registry() {
        let cfg = ad
            .config_path()
            .map_or_else(|_| "-".to_string(), |p| p.to_string());
        println!("{:<12} {:<10} {}", ad.name(), ad.binary(), cfg);
    }
    for d in entangle_agent_host::DEFERRED_ADAPTERS {
        println!(
            "{:<12} {:<10} not supported yet ({}): {}",
            d.name, "-", d.spec_config, d.reason
        );
    }
}

/// Directory holding per-session directories (`entangle agent host
/// cleanup` removes the ones left behind).
pub(crate) fn sessions_root() -> PathBuf {
    if let Some(d) = std::env::var_os("ENTANGLE_SESSIONS_DIR") {
        return PathBuf::from(d);
    }
    if let Some(d) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(d).join("entangle").join("sessions");
    }
    crate::config::entangle_dir().join("sessions")
}

/// The largest reply the session gateway takes from a server (the gateway's
/// default), also the cap on a daemon response read by the built-in
/// `entangle` server's backend.
const GATEWAY_REPLY_CAP: usize = 64 * 1024 * 1024;

fn new_session_id() -> String {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("the operating system supplies random bytes");
    format!("sess-{}", hex::encode(b))
}

fn utf8(p: PathBuf) -> Result<Utf8PathBuf> {
    Utf8PathBuf::from_path_buf(p).map_err(|p| anyhow!("path is not valid UTF-8: {}", p.display()))
}

#[cfg(unix)]
fn exit_code(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

#[cfg(not(unix))]
fn exit_code(status: std::process::ExitStatus) -> i32 {
    status.code().unwrap_or(1)
}

/// How long the agent gets to exit by itself after a stop signal before it
/// is killed.
const STOP_GRACE: Duration = Duration::from_secs(5);

/// How long a signal that ended another process of the terminal can take to
/// become known here.
const SIGNAL_DELAY: Duration = Duration::from_millis(200);

/// A signal asking the session to stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    /// SIGINT (Ctrl-C).
    Interrupt,
    /// SIGTERM.
    Terminate,
    /// SIGHUP (the terminal was closed).
    Hangup,
}

impl Stop {
    /// Conventional exit status for death by this signal (128 + number).
    fn exit_code(self) -> i32 {
        match self {
            Stop::Interrupt => 130,
            Stop::Terminate => 143,
            Stop::Hangup => 129,
        }
    }
}

/// How a session ended.
enum End {
    /// The agent ended by itself.
    Agent(std::io::Result<std::process::ExitStatus>),
    /// The group of the session was ended: at its CPU time or after an error.
    Limit,
    /// After a signal to this process; the exit status.
    Stopped(std::io::Result<i32>),
}

/// Take over SIGINT, SIGTERM and SIGHUP (Ctrl-C only, off unix) and publish
/// every one received (the channel holds the most recent). Once installed,
/// these signals no longer kill the CLI outright, so the gateway shutdown and
/// the session cleanup always run.
fn watch_stop_signals() -> Result<tokio::sync::watch::Receiver<Option<Stop>>> {
    let (tx, rx) = tokio::sync::watch::channel(None);
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut int = signal(SignalKind::interrupt()).context("installing a SIGINT handler")?;
        let mut term = signal(SignalKind::terminate()).context("installing a SIGTERM handler")?;
        let mut hup = signal(SignalKind::hangup()).context("installing a SIGHUP handler")?;
        tokio::spawn(async move {
            loop {
                let stop = tokio::select! {
                    _ = int.recv() => Stop::Interrupt,
                    _ = term.recv() => Stop::Terminate,
                    _ = hup.recv() => Stop::Hangup,
                };
                if tx.send(Some(stop)).is_err() {
                    break;
                }
            }
        });
    }
    #[cfg(not(unix))]
    tokio::spawn(async move {
        while tokio::signal::ctrl_c().await.is_ok() {
            if tx.send(Some(Stop::Interrupt)).is_err() {
                break;
            }
        }
    });
    Ok(rx)
}

/// Resolve with the next signal received after this call starts waiting.
///
/// Values already seen are not returned again, so a SIGINT that was handled
/// once cannot make a caller that loops on this function spin. A signal
/// that arrived before the caller first waits (e.g. while the agent was
/// being spawned) is unseen and is returned at once.
async fn next_signal(rx: &mut tokio::sync::watch::Receiver<Option<Stop>>) -> Stop {
    loop {
        if rx.changed().await.is_err() {
            // The signal task is gone; no further signal can arrive.
            std::future::pending::<()>().await;
        }
        if let Some(stop) = *rx.borrow_and_update() {
            return stop;
        }
    }
}

/// Send the agent the signal the CLI received (best effort).
#[cfg(unix)]
fn forward_signal(child: &tokio::process::Child, stop: Stop) {
    use rustix::process::{kill_process, Pid, Signal};
    let sig = match stop {
        Stop::Interrupt => Signal::INT,
        Stop::Terminate => Signal::TERM,
        Stop::Hangup => Signal::HUP,
    };
    // `id()` is `None` once the child has been reaped, so the pid cannot
    // have been reused by another process here.
    if let Some(pid) = child
        .id()
        .and_then(|id| i32::try_from(id).ok())
        .and_then(Pid::from_raw)
    {
        let _ = kill_process(pid, sig);
    }
}

#[cfg(not(unix))]
fn forward_signal(_child: &tokio::process::Child, _stop: Stop) {}

async fn run_agent(mut args: RunArgs) -> Result<i32> {
    if let Some(d) = entangle_agent_host::find_deferred(&args.agent) {
        bail!(
            "ENTANGLE-E0689: agent '{}' is not supported yet: {}. Supported agents: {}",
            d.name,
            d.reason,
            known_adapter_names()
        );
    }
    let Some(adapter) = find_adapter(&args.agent) else {
        bail!(
            "unknown agent '{}'. Known agents: {}",
            args.agent,
            known_adapter_names()
        );
    };
    // Before anything is asked or started.
    let project = if args.no_sandbox {
        None
    } else {
        Some(agent_sandbox::checked_project_dir(
            &std::env::current_dir().context("resolving the current directory")?,
            agent_sandbox::canonical_home().as_deref(),
            &crate::config::entangle_dir(),
        )?)
    };
    if args.no_sandbox {
        if !args.limits().is_empty() {
            eprintln!(
                "warning: --sandbox-max-cpu-secs, --sandbox-max-processes and --sandbox-cgroup \
                 have no effect with --no-sandbox"
            );
        }
    } else {
        let limits = args.limits().or_configured()?;
        args.sandbox_max_cpu_secs = limits.cpu_secs;
        args.sandbox_max_processes = limits.processes;
        args.sandbox_cgroup = limits.cgroup;
    }
    let egress = if args.no_sandbox || args.net == agent_network::Net::Open {
        if !args.allow_host.is_empty() {
            eprintln!("warning: --allow-host has no effect: the agent reaches every host");
        }
        None
    } else {
        Some(agent_network::options(adapter.as_ref(), &args.allow_host)?)
    };
    let sandbox_paths = adapter.sandbox_paths();
    let link_roots = |project: &Path| -> Result<Vec<PathBuf>> {
        Ok(agent_sandbox::link_roots(
            project,
            &sandbox_paths,
            &agent_sandbox::written_by_others()?,
        ))
    };
    let source = args.config.clone().map(utf8).transpose()?;
    // Before it is opened: a pipe that nobody writes to blocks.
    let source = source
        .as_deref()
        .map(|path| {
            agent_config_file::named(path, || match &project {
                Some(dir) => link_roots(dir),
                None => link_roots(&agent_sandbox::current_project_dir()?),
            })
        })
        .transpose()?;
    // From here on, names and paths can come from the project's files.
    let mut session = AgentSession::with_source(adapter, source)
        .map_err(|e| anyhow!("{}", printable_lines(&format!("{:#}", anyhow!(e)))))
        .with_context(|| format!("reading {} MCP config", args.agent))?;

    confirm_project_servers(&session, args.trust_project_servers)?;
    if let Some(project) = project {
        agent_config_file::confirm(
            session.agent(),
            session.discovery().copied.as_ref(),
            &link_roots(&project)?,
            args.trust_new_servers,
            std::io::stdin().is_terminal(),
        )?;
    }
    agent_consent::confirm_discovered(
        &agent_consent::record_path(),
        session.agent(),
        session.source_path(),
        session.discovery(),
        args.trust_new_servers,
        std::io::stdin().is_terminal(),
    )?;
    for note in &session.discovery().notes {
        eprintln!("note: {}", printable(note));
    }
    for (name, file) in session.unmediated_servers() {
        let (name, file) = (printable(name), printable(file.as_str()));
        eprintln!(
            "warning: MCP server '{name}' is declared in {file}, not in {source}; it is \
             disabled in this session because the gateway only runs the servers of {source} \
             (use --config {file} to run that file's servers through the gateway)",
            source = printable(session.source_path().as_str()),
        );
    }
    // The built-in capability server (opt-in). Checked before anything is
    // started: the daemon must answer, and the name must be free.
    let entangle_tools = if args.entangle_tools {
        let backend = crate::cmd::agent_tools::DaemonPlugins::new(
            crate::cmd::agent_tools::DaemonPlugins::default_socket(),
            GATEWAY_REPLY_CAP,
        );
        let loaded = backend.loaded().await.map_err(|e| {
            anyhow!(
                "ENTANGLE-E0685: --entangle-tools: {e}. Start the daemon (`entangled`) or run \
                 without --entangle-tools"
            )
        })?;
        session
            .add_builtin_server(ENTANGLE_SERVER_NAME)
            .context("--entangle-tools")?;
        eprintln!(
            "entangle tools: {} loaded plugin(s) exposed to the agent as MCP server \
             '{ENTANGLE_SERVER_NAME}' (policy patterns: {ENTANGLE_SERVER_NAME}/<tool>)",
            loaded.len()
        );
        Some(backend)
    } else {
        None
    };
    let servers = session.gateway_servers();
    for (name, spec) in &servers {
        if let Err(why) = entangle_agent_host::gateway::check_downstream(spec) {
            eprintln!(
                "warning: MCP server '{}' is remote but the gateway will refuse it \
                 (ENTANGLE-E0664): {}",
                printable(name),
                printable(&why)
            );
        }
    }

    let session_id = new_session_id();
    let audit = open_audit_file(&session_id, session.agent(), args.audit_payloads)?;

    // From here on, SIGINT/SIGTERM/SIGHUP stop the session through the
    // cleanup below instead of killing the CLI (after the consent prompt,
    // so Ctrl-C at the prompt still simply exits).
    let mut stop = watch_stop_signals()?;

    let token = generate_bearer_token();
    let mut gateway = Gateway::new(GatewayConfig {
        bearer_token: token.clone(),
        ..GatewayConfig::default()
    })
    .with_max_downstream_message_bytes(GATEWAY_REPLY_CAP);
    if let Some(backend) = entangle_tools {
        gateway = gateway.with_builtin_server(
            ENTANGLE_SERVER_NAME,
            std::sync::Arc::new(EntangleTools::new(backend)),
        );
    }
    let server_names = servers.keys().cloned().collect();
    let gateway = gateway
        .with_audit_sink(audit.clone())
        .with_server_settings(session.server_settings())
        .with_servers(servers)
        .with_policy(Policy {
            allow: args.allow.clone(),
            deny: args.deny.clone(),
        })
        .with_durable_config_hint(session.durable_config_hint())
        .with_request_timeout(Duration::from_secs(120));
    let handle = gateway.start().await.context("starting MCP gateway")?;
    let address = handle.base_url();
    audit.started(address, server_names);

    let copy = match agent_state::OriginalCopy::write(&session, &session_id) {
        Ok(c) => Some(c),
        Err(e) => {
            eprintln!("warning: no copy of your original MCP configuration was kept: {e:#}");
            None
        }
    };
    let outcome = launch(
        &mut session,
        &args,
        &session_id,
        &token,
        &handle.base_url(),
        egress,
        &mut stop,
    )
    .await;

    let calls = handle.audit_log();
    handle.shutdown().await;
    audit.ended();
    if let Some(e) = audit.failure() {
        eprintln!(
            "warning: the audit file {} is incomplete: {e}",
            audit.path().display()
        );
    }
    let not_written = audit.not_written();
    if not_written > 0 {
        eprintln!(
            "warning: {not_written} event(s) of this session (denied or refused requests, or \
             tool calls after the audit file was full) are only counted in {}",
            audit.path().display()
        );
    }
    let cleanup = session.cleanup();
    let denied = calls
        .iter()
        .filter(|r| r.decision == entangle_agent_host::AuditDecision::Deny)
        .count();
    tracing::info!(session = %session_id, tool_calls = calls.len(), denied, "agent session ended");

    match (cleanup, copy) {
        (Ok(()), Some(copy)) => copy.remove(),
        (Ok(()), None) => {}
        // The agent's exit status (or launch error) is still the primary
        // result, but a modified original config is something the operator
        // must see either way.
        (Err(e), Some(copy)) => eprintln!(
            "warning: {}. The configuration as it was when the session started is in {} (for \
             30 days)",
            printable(&e.to_string()),
            copy.path().display()
        ),
        (Err(e), None) => eprintln!("warning: {}", printable(&e.to_string())),
    }
    outcome
}

/// Delete old audit files and create the one of this session. Without it
/// there would be no record of what the agent's tools did, so a failure
/// refuses the session.
fn open_audit_file(
    session_id: &str,
    agent: &str,
    include_payloads: bool,
) -> Result<std::sync::Arc<AuditFile>> {
    let dir = crate::cmd::gatewaylog::audit_dir();
    let options = AuditOptions {
        include_payloads,
        ..AuditOptions::default()
    };
    if let Err(e) = entangle_agent_host::audit::prune(&dir, &options.limits) {
        eprintln!(
            "warning: old audit files in {} could not be deleted: {e}",
            dir.display()
        );
    }
    let file = AuditFile::create(&dir, session_id, agent, options).map_err(|e| {
        anyhow!(
            "ENTANGLE-E0691: the audit file of this session cannot be created in {}: {e}. Make \
             that directory writable for you",
            dir.display()
        )
    })?;
    Ok(std::sync::Arc::new(file))
}

/// A project's own MCP config (e.g. `.mcp.json`) ships with the repository,
/// so its stdio servers are commands, and its remote servers hosts, chosen
/// by whoever wrote the repository. The agent would ask before using them,
/// but in a session it only sees gateway URLs and the gateway starts or
/// contacts them, so ask here: list each one and require
/// `--trust-project-servers` or a `y` at a terminal prompt (default No). Env
/// var and header values are never printed. A config named with `--config` is
/// the user's own choice and is not reported here.
fn confirm_project_servers(session: &AgentSession, trusted: bool) -> Result<()> {
    let servers = session.project_stdio_servers();
    let remote = session.project_http_servers();
    if servers.is_empty() && remote.is_empty() {
        return Ok(());
    }
    let files: std::collections::BTreeSet<&str> = servers
        .values()
        .chain(remote.values())
        .map(|s| s.file.as_str())
        .collect();
    let path = files.into_iter().collect::<Vec<_>>().join(", ");
    let path = super::logs::escape_controls(&path);
    if !servers.is_empty() {
        eprintln!(
            "The project config {path} declares {} MCP server(s) that the gateway would start \
             as commands on this machine:",
            servers.len()
        );
    }
    for (name, server) in &servers {
        eprintln!("  {}", agent_consent::describe(name, server));
    }
    if !remote.is_empty() {
        eprintln!(
            "The project config {path} declares {} remote MCP server(s) the gateway would \
             connect to (their tools and results reach the agent):",
            remote.len()
        );
        for (name, server) in &remote {
            eprintln!("  {}", agent_consent::describe(name, server));
        }
    }
    if trusted {
        return Ok(());
    }
    if std::io::stdin().is_terminal() {
        eprint!("Start these servers? [y/N] ");
        let mut answer = String::new();
        std::io::stdin()
            .read_line(&mut answer)
            .context("reading the answer")?;
        if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            return Ok(());
        }
        bail!("not starting the MCP servers of the project config {path}: declined");
    }
    bail!(
        "refusing to start the MCP servers of the project config {path} without consent: \
         re-run with --trust-project-servers to start them, or run in a terminal and answer \
         the prompt"
    )
}

async fn launch(
    session: &mut AgentSession,
    args: &RunArgs,
    session_id: &str,
    token: &str,
    base_url: &str,
    mut egress: Option<EgressOptions>,
    stop: &mut tokio::sync::watch::Receiver<Option<Stop>>,
) -> Result<i32> {
    // `activate` creates the directory (mode 0700, missing parents too) and
    // owns it: it is removed if activation fails and by `cleanup` otherwise.
    let root = sessions_root();
    if let Err(e) = agent_state::record_session_root(&root) {
        eprintln!(
            "warning: {e:#}; `entangle uninstall` will not find the sessions in {}",
            root.display()
        );
    }
    let dir = utf8(root.join(session_id))?;
    let plan = session
        .activate(&dir, base_url, TOKEN_ENV)
        .context("writing session config")?
        .clone();
    // Who owns the directory, so `entangle agent host cleanup` can tell a
    // live session from one a SIGKILL left behind.
    let port = base_url.parse().ok().and_then(|u: url::Url| u.port());
    if let Err(e) =
        crate::cmd::install::write_session_owner(dir.as_std_path(), session.agent(), port)
    {
        tracing::warn!(error = %format!("{e:#}"), "session owner not recorded; `entangle agent host cleanup` will treat this directory as unowned");
    }

    if let Some(egress) = &mut egress {
        egress.gateway_port = port;
    }

    if let Some(stop) = *stop.borrow() {
        // Asked to stop before the agent started: do not start it.
        return Ok(stop.exit_code());
    }
    let bin = args
        .bin
        .clone()
        .unwrap_or_else(|| PathBuf::from(session.binary()));
    let not_found = || {
        format!(
            "launching '{}' (is it installed and on PATH? use --bin to point at it)",
            bin.display()
        )
    };
    // Resolved here, not by the spawn: the sandbox allowlist names the
    // executable and its install tree.
    let program = agent_sandbox::resolve_program(&bin)
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
        .with_context(not_found)?;
    let mut cmd = tokio::process::Command::new(&program);
    cmd.args(&plan.args)
        .args(&args.agent_args)
        .env("ENTANGLE_SESSION_ID", session_id)
        .env(TOKEN_ENV, token)
        .kill_on_drop(true);
    for (k, v) in &plan.env {
        cmd.env(k, v);
    }
    let opts = args.sandbox_options();
    let cwd = std::env::current_dir().context("resolving the current directory")?;
    let profile = if opts.disabled {
        None
    } else {
        let (profile, warnings) = agent_sandbox::build_profile(
            &program,
            &cwd,
            dir.as_std_path(),
            &session.sandbox_paths(),
            &opts,
            &agent_sandbox::written_by_others()?,
        )?;
        for w in warnings {
            eprintln!("{}", printable(&w));
        }
        // Before the agent can write there. The session directory is deleted at
        // the end.
        let written = profile.writable_roots();
        let written = written.iter().filter(|d| !d.starts_with(dir.as_std_path()));
        agent_state::record_writable_dirs(written)?;
        Some(profile)
    };
    match agent_state::check_agent_binary(session.agent(), &program) {
        Ok(None) => {}
        // An earlier session may have chosen the name of the file.
        Ok(Some(notice)) => eprintln!("note: {}", printable(&notice)),
        Err(e) => eprintln!(
            "warning: the agent's executable could not be checked: {}",
            printable(&format!("{e:#}"))
        ),
    }
    let hosts = egress.as_ref().map(|e| agent_network::describe(&e.scope));
    // Lives until the agent has ended.
    let (engaged, proxy, group) =
        agent_sandbox::engage(cmd.as_std_mut(), profile.as_ref(), &opts, egress)?;
    // Before the agent: nothing runs in the group without its guard.
    let mut group = match agent_limits::SessionGroup::start(group).await {
        Ok(group) => group,
        // Until the guard has a session of its own, Ctrl-C ends it as well.
        Err(e) => match tokio::time::timeout(SIGNAL_DELAY, next_signal(stop)).await {
            Ok(stop) => return Ok(stop.exit_code()),
            Err(_) => return Err(e),
        },
    };
    agent_sandbox::report(&engaged);
    if let Some(hosts) = hosts {
        eprintln!("{hosts}");
    }
    if let Some(stop) = *stop.borrow() {
        // Asked to stop since the last look: do not start the agent.
        return Ok(stop.exit_code());
    }
    let mut child = cmd.spawn().with_context(not_found)?;
    if let (Some(group), Some(pid)) = (&mut group, child.id()) {
        group.agent_started(pid).await;
    }

    // Interactive agents use Ctrl-C to interrupt the current turn, not to
    // quit, so SIGINT never ends the session: the agent decides what it means
    // and the session lasts until the agent exits. At a terminal the agent
    // already got the SIGINT (the terminal signals the whole foreground
    // process group), so it is not sent again — many agents treat a second
    // Ctrl-C as "quit now". Without a terminal the signal reached the CLI
    // alone, so it is passed on. SIGTERM and SIGHUP are always passed on,
    // and an agent that ignores them is killed after STOP_GRACE.
    let interactive = std::io::stdin().is_terminal();
    let end = loop {
        tokio::select! {
            status = child.wait() => break End::Agent(status),
            () = agent_limits::ended_early(group.as_mut()) => {
                let _ = child.kill().await;
                break End::Limit;
            }
            stop = next_signal(stop) => {
                if stop == Stop::Interrupt {
                    if !interactive {
                        forward_signal(&child, stop);
                    }
                    continue;
                }
                forward_signal(&child, stop);
                if let Ok(status) = tokio::time::timeout(STOP_GRACE, child.wait()).await {
                    break End::Stopped(status.map(exit_code));
                }
                let _ = child.kill().await;
                break End::Stopped(Ok(stop.exit_code()));
            }
        }
    };
    // First of all, on every way out of the loop: what the agent left running
    // shares the terminal with this process, and a write to it can block.
    // Nothing is written until the group has ended.
    let limit = match &mut group {
        Some(group) => group.end().await,
        None => None,
    };
    let (ended, note) = match (end, limit) {
        // Whichever was seen first.
        (_, Some(text)) => (agent_limits::ENDED, Some(text)),
        (End::Limit, None) => (agent_limits::ENDED, None),
        (End::Agent(status), None) => {
            let code = exit_code(status.context("waiting for agent")?);
            let note = group
                .as_ref()
                .and_then(|group| group.killed_at_cpu_limit(code))
                .or_else(|| {
                    agent_limits::own_limit_note(&opts.limits, group.is_some(), &engaged, code)
                })
                .or_else(|| agent_sandbox::exit_hint(&engaged, code));
            (code, note)
        }
        (End::Stopped(code), None) => (code.context("waiting for agent")?, None),
    };
    // Before the session directory is removed: nothing may still use it.
    let memory = match group {
        Some(group) => group.close().await,
        None => None,
    };
    let network = proxy.and_then(|p| agent_network::summary(&p.refusals()));
    for text in [note, memory, network].into_iter().flatten() {
        eprintln!("{text}");
    }
    Ok(ended)
}
