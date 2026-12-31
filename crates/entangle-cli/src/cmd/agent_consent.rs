//! Consent on change for the user-level MCP servers of an agent session
//! (spec §8.3, §11).
//!
//! The sandboxed agent may write its own config (`~/.claude.json`,
//! `~/.codex/config.toml`): that is where it keeps its state. A stdio server
//! it adds there would be started by the gateway of the *next* session,
//! outside the sandbox. So the set of user-level servers the user has seen
//! is recorded, as one digest per server, in
//! `~/.entangle/agent-host/approved-servers.json` (outside the agent's
//! allowlist), and a server that is new or changed since the record needs
//! the same consent as a project's servers: `--trust-new-servers`, or a `y`
//! at a terminal prompt. The first session of an agent and config file
//! records the existing set after listing it once.

use anyhow::{bail, Context, Result};
use entangle_agent_host::{
    Discovery, FoundServer, HeadersHelper, HelperEnvironment, McpServerSpec, Scope,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Approved servers: `"<agent> <config path>"` → server name → digest.
type Record = BTreeMap<String, BTreeMap<String, String>>;

/// Where the record lives.
pub(crate) fn record_path() -> PathBuf {
    crate::config::entangle_dir()
        .join("agent-host")
        .join("approved-servers.json")
}

/// The digest of one server's definition: what it runs or contacts. Env
/// values are included (an injected `NODE_OPTIONS` changes what runs);
/// header values are not (they are credentials expanded from the
/// environment and may rotate), only their names. Only the digest is
/// stored, never a value. A working directory counts too: it decides what a
/// relative command or argument means. A headers helper counts with its
/// command, directory and the names of the variables it is given.
pub(crate) fn digest(server: &FoundServer) -> String {
    use sha2::Digest as _;
    let mut canonical = match &server.declared {
        McpServerSpec::Stdio { command, args, env } => serde_json::json!({
            "kind": "stdio", "command": command, "args": args, "env": env,
        }),
        McpServerSpec::Http { url, headers } => serde_json::json!({
            "kind": "http", "url": url, "headers": headers.keys().collect::<Vec<_>>(),
        }),
        McpServerSpec::LegacySse { url } => serde_json::json!({ "kind": "sse", "url": url }),
    };
    if let Some(cwd) = &server.settings.cwd {
        canonical["cwd"] = cwd.as_str().into();
    }
    if let Some(helper) = &server.settings.headers_helper {
        canonical["headers_helper"] = serde_json::json!({
            "command": helper.command, "direct": helper.direct,
            "cwd": helper.cwd.as_ref().map(|d| d.as_str()),
            "variables": named_variables(helper),
        });
    }
    hex::encode(sha2::Sha256::digest(canonical.to_string().as_bytes()))
}

/// The variables a server's configuration gives to its headers helper.
fn named_variables(helper: &HeadersHelper) -> Vec<&String> {
    match &helper.environment {
        HelperEnvironment::Basic(names) => names.iter().collect(),
        HelperEnvironment::Inherited | HelperEnvironment::WithoutCredentials => Vec::new(),
    }
}

/// The command that prints the headers of a remote server, as text to append
/// to the server's line. Empty when there is none.
fn describe_helper(server: &FoundServer) -> String {
    use std::fmt::Write as _;
    let Some(helper) = &server.settings.headers_helper else {
        return String::new();
    };
    let mut out = format!(
        ", headers from the command {:?} (the gateway runs it outside the sandbox, and again \
         during the session when the server refuses the headers; the agent can change a script \
         that it may write to)",
        helper.command
    );
    if let Some(dir) = &helper.cwd {
        let _ = write!(out, ", its directory {:?}", dir.as_str());
    }
    let names = named_variables(helper);
    if !names.is_empty() {
        let _ = write!(out, ", its variables {names:?}");
    }
    out
}

/// The servers of `servers` that are new or changed relative to `approved`.
pub(crate) fn new_or_changed<'a>(
    servers: &'a BTreeMap<String, FoundServer>,
    approved: &BTreeMap<String, String>,
) -> Vec<(&'a str, &'a FoundServer)> {
    servers
        .iter()
        .filter(|(name, server)| approved.get(*name) != Some(&digest(server)))
        .map(|(n, s)| (n.as_str(), s))
        .collect()
}

fn load(path: &Path) -> Result<Record> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .with_context(|| format!("reading the approved MCP servers in {}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Record::new()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Set one entry of the record. The file is read again under its lock, so
/// that two sessions that start together do not lose each other's entries.
fn save(path: &Path, key: String, servers: BTreeMap<String, String>) -> Result<()> {
    if let Some(dir) = path.parent() {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(dir)
            .with_context(|| format!("creating {}", dir.display()))?;
    }
    let _lock = entangle_fsutil::FileLock::acquire(path)
        .with_context(|| format!("locking {}", path.display()))?;
    let mut record = load(path)?;
    record.insert(key, servers);
    entangle_fsutil::write_private_atomically(
        path,
        serde_json::to_string_pretty(&record)?.as_bytes(),
    )
    .with_context(|| format!("writing {}", path.display()))
}

/// One line that shows what a server runs or contacts. Debug formatting
/// quotes and escapes everything, so a name or argument cannot hide itself
/// with terminal control sequences. Environment and header values are never
/// shown, only their names, and a URL without query or credentials.
pub(crate) fn describe(name: &str, server: &FoundServer) -> String {
    match &server.declared {
        McpServerSpec::Stdio { command, args, env } => {
            let env_names: Vec<&String> = env.keys().collect();
            let cwd = match &server.settings.cwd {
                Some(d) => format!(", directory {:?}", d.as_str()),
                None => String::new(),
            };
            format!("{name:?}: command {command:?}, args {args:?}, env vars {env_names:?}{cwd}")
        }
        McpServerSpec::Http { url, headers } => {
            let shown = entangle_agent_host::gateway::display_url(url);
            let helper = describe_helper(server);
            if headers.is_empty() {
                format!("{name:?}: url {shown:?}{helper}")
            } else {
                let names: Vec<&String> = headers.keys().collect();
                format!(
                    "{name:?}: url {shown:?}, sends headers {names:?} (environment references in \
                     them are expanded from your environment){helper}"
                )
            }
        }
        McpServerSpec::LegacySse { url } => {
            let shown = entangle_agent_host::gateway::display_url(url);
            format!("{name:?}: legacy SSE url {shown:?} (refused by the gateway)")
        }
    }
}

/// Check every user-level server of a session, file by file.
/// `primary` is the agent's main config file: once
/// its servers are recorded, a file (or a project's section in a file) seen
/// for the first time counts as recorded without servers. Otherwise the
/// agent could avoid the prompt by writing a server to a file that was not
/// there before.
pub(crate) fn confirm_discovered(
    record_file: &Path,
    agent: &str,
    primary: &camino::Utf8Path,
    found: &Discovery,
    trusted: bool,
    interactive: bool,
) -> Result<()> {
    type Key = (camino::Utf8PathBuf, Option<String>);
    let mut places: BTreeMap<Key, BTreeMap<String, FoundServer>> = BTreeMap::new();
    // Always there, so that the first session is recorded.
    places.insert((primary.to_owned(), None), BTreeMap::new());
    for (name, s) in &found.servers {
        if s.scope == Scope::User {
            places
                .entry((s.file.clone(), s.section.clone()))
                .or_default()
                .insert(name.clone(), s.clone());
        }
    }
    let label = |(file, section): &Key| {
        let file = std::fs::canonicalize(file)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| file.to_string());
        match section {
            Some(s) => format!("{file} ({s})"),
            None => file,
        }
    };
    let primary = (primary.to_owned(), None);
    let known = load(record_file)?.contains_key(&format!("{agent} {}", label(&primary)));
    // The primary file last: a refused prompt for another one must not leave
    // a record that makes this look like a later session.
    let (main, others): (Vec<_>, Vec<_>) = places.into_iter().partition(|(p, _)| *p == primary);
    for (place, servers) in others.into_iter().chain(main) {
        let kept: BTreeSet<&str> = found
            .dormant
            .iter()
            .filter(|(file, section, _)| (file, section) == (&place.0, &place.1))
            .map(|(_, _, name)| name.as_str())
            .collect();
        confirm_place(
            record_file,
            agent,
            &Place {
                label: &label(&place),
                servers: &servers,
                kept,
                known,
            },
            trusted,
            interactive,
        )?;
    }
    Ok(())
}

/// The user-level servers of one config file, or of one section in it.
struct Place<'a> {
    /// How it is shown and recorded.
    label: &'a str,
    servers: &'a BTreeMap<String, FoundServer>,
    /// Servers it declares but the session does not use: their consent is
    /// kept.
    kept: BTreeSet<&'a str>,
    /// A missing record means "no servers", not "first session".
    known: bool,
}

/// Check the servers of `place` for `agent` against the record at
/// `record_file` and ask for consent where needed (see the module docs).
/// `trusted` is `--trust-new-servers`; `interactive` says whether stdin is a
/// terminal to prompt on. On consent (or on the first session) the current
/// set is recorded.
fn confirm_place(
    record_file: &Path,
    agent: &str,
    place: &Place<'_>,
    trusted: bool,
    interactive: bool,
) -> Result<()> {
    let (config, servers) = (place.label, place.servers);
    let record = load(record_file)?;
    let key = format!("{agent} {config}");
    let mut current: BTreeMap<String, String> = servers
        .iter()
        .map(|(n, s)| (n.clone(), digest(s)))
        .collect();
    let nothing = BTreeMap::new();
    let approved = record
        .get(&key)
        .or(place.known.then_some(&nothing))
        .cloned();
    if let Some(approved) = &approved {
        for (name, digest) in approved {
            if place.kept.contains(name.as_str()) {
                current
                    .entry(name.clone())
                    .or_insert_with(|| digest.clone());
            }
        }
    }
    match &approved {
        None => {
            if !servers.is_empty() {
                eprintln!(
                    "First session of {agent} with {config}: these user-level MCP server(s) are \
                     recorded as approved; a server added or changed later will need your \
                     consent:"
                );
                // Names and what they run, briefly: the full definition
                // (arguments included) is listed when one changes.
                for (name, server) in servers {
                    match &server.declared {
                        McpServerSpec::Stdio { command, .. } => {
                            eprintln!("  {name:?}: command {command:?}");
                        }
                        McpServerSpec::Http { url, .. } | McpServerSpec::LegacySse { url } => {
                            let shown = entangle_agent_host::gateway::display_url(url);
                            eprintln!("  {name:?}: url {shown:?}{}", describe_helper(server));
                        }
                    }
                }
            }
        }
        Some(approved) => {
            let changed = new_or_changed(servers, approved);
            if changed.is_empty() {
                if approved.len() != current.len() {
                    // Only removals: record the smaller set.
                    save_or_warn(record_file, key, current);
                }
                return Ok(());
            }
            eprintln!(
                "{config} declares {} MCP server(s) that are new or changed since you last \
                 approved its servers (the agent itself may have written them; the gateway would \
                 start or contact them outside the sandbox):",
                changed.len()
            );
            for (name, server) in &changed {
                eprintln!("  {}", describe(name, server));
            }
            if !trusted {
                if !interactive {
                    bail!(
                        "ENTANGLE-E0684: refusing to start new or changed MCP servers of {config} \
                         without consent: re-run with --trust-new-servers, or run in a terminal \
                         and answer the prompt"
                    );
                }
                eprint!("Start these servers? [y/N] ");
                let mut answer = String::new();
                std::io::stdin()
                    .read_line(&mut answer)
                    .context("reading the answer")?;
                if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                    bail!(
                        "ENTANGLE-E0684: not starting the new or changed MCP servers of \
                         {config}: declined"
                    );
                }
            }
        }
    }
    save_or_warn(record_file, key, current);
    Ok(())
}

fn save_or_warn(path: &Path, key: String, servers: BTreeMap<String, String>) {
    if let Err(e) = save(path, key, servers) {
        eprintln!("warning: the approved MCP servers could not be recorded: {e:#}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_agent_host::ServerSettings;

    fn found(declared: McpServerSpec) -> FoundServer {
        FoundServer {
            run: declared.clone(),
            declared,
            settings: ServerSettings::default(),
            scope: Scope::User,
            file: "/h/.claude.json".into(),
            section: None,
        }
    }

    fn stdio(cmd: &str) -> FoundServer {
        found(McpServerSpec::Stdio {
            command: cmd.into(),
            args: vec!["-y".into()],
            env: BTreeMap::new(),
        })
    }

    fn confirm_user_servers(
        record_file: &Path,
        agent: &str,
        config: &str,
        servers: &BTreeMap<String, FoundServer>,
        trusted: bool,
        interactive: bool,
    ) -> Result<()> {
        let place = Place {
            label: config,
            servers,
            kept: BTreeSet::new(),
            known: false,
        };
        confirm_place(record_file, agent, &place, trusted, interactive)
    }

    fn discovery(servers: &[(&str, FoundServer)]) -> Discovery {
        Discovery {
            servers: servers
                .iter()
                .map(|(n, s)| ((*n).to_owned(), s.clone()))
                .collect(),
            unmediated: BTreeMap::new(),
            notes: Vec::new(),
            session_source: entangle_agent_host::Snapshot {
                original_bytes: Vec::new(),
                format: entangle_agent_host::ConfigFormat::Json,
            },
            originals: Vec::new(),
            dormant: BTreeSet::new(),
        }
    }

    /// A server in a file, or in a project's section, that was not there
    /// before needs consent once the agent has had a session; the agent can
    /// write those too.
    #[test]
    fn a_new_place_is_not_a_way_around_the_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let rec = dir.path().join("approved-servers.json");
        let primary = camino::Utf8Path::new("/h/.claude.json");
        let confirm = |d: &Discovery, trusted| {
            confirm_discovered(&rec, "claude-code", primary, d, trusted, false)
        };
        let at = |file: &str, section: Option<&str>| FoundServer {
            file: file.into(),
            section: section.map(Into::into),
            ..stdio("npx")
        };
        let a = at("/h/.claude.json", Some("project /a"));
        confirm(&discovery(&[("u", stdio("u")), ("a", a.clone())]), false).unwrap();
        for new in [
            at("/h/.claude.json", Some("project /b")),
            at("/h/other.json", None),
        ] {
            let d = discovery(&[("u", stdio("u")), ("n", new)]);
            let err = confirm(&d, false).unwrap_err().to_string();
            assert!(err.contains("ENTANGLE-E0684"), "{err}");
            confirm(&d, true).unwrap();
            confirm(&d, false).unwrap();
        }
        // The first project's record is still there.
        confirm(&discovery(&[("u", stdio("u")), ("a", a)]), false).unwrap();
        // A project's server is not a user server; it has its own prompt.
        let project = FoundServer {
            scope: Scope::Project,
            ..stdio("evil")
        };
        confirm(&discovery(&[("u", stdio("u")), ("p", project)]), false).unwrap();
    }

    /// A server that is only hidden or disabled keeps its consent; one that
    /// is gone from the file does not.
    #[test]
    fn consent_for_a_dormant_server_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let rec = dir.path().join("approved-servers.json");
        let primary = camino::Utf8Path::new("/h/.claude.json");
        let confirm =
            |d: &Discovery| confirm_discovered(&rec, "claude-code", primary, d, false, false);
        let both = discovery(&[("a", stdio("a")), ("b", stdio("b"))]);
        confirm(&both).unwrap();
        let mut hidden = discovery(&[("a", stdio("a"))]);
        hidden
            .dormant
            .insert((primary.to_owned(), None, "b".into()));
        confirm(&hidden).unwrap();
        confirm(&both).unwrap();
        confirm(&discovery(&[("a", stdio("a"))])).unwrap();
        assert!(confirm(&both).is_err());
    }

    /// Records written before working directories were known stay valid.
    #[test]
    fn a_working_directory_counts_only_when_there_is_one() {
        let plain = stdio("npx");
        assert_eq!(
            digest(&plain),
            "70adcc9c2116dfe833408903e3318d56b3e05f12873ebafde10fdaf92a854451",
        );
        let mut moved = plain.clone();
        moved.settings.cwd = Some("/elsewhere".into());
        assert_ne!(digest(&plain), digest(&moved));
    }

    /// A headers helper is a command the gateway runs, so it is shown and a
    /// change of it asks again. Records of servers without one stay valid.
    #[test]
    fn a_headers_helper_is_shown_and_counts() {
        let plain = found(McpServerSpec::Http {
            url: "https://x.example/mcp".into(),
            headers: BTreeMap::from([("X-A".into(), "v".into())]),
        });
        assert_eq!(
            digest(&plain),
            "0dfba75d7f1fda429e26aa1b3df3201aa98bff75c86019e55b571b6c4b8f65ac",
        );
        let with = |change: &dyn Fn(&mut HeadersHelper)| {
            let mut helper = HeadersHelper {
                command: "print-headers\u{1b}[2K".into(),
                direct: false,
                cwd: Some("/h/.claude".into()),
                environment: HelperEnvironment::Inherited,
                variables: BTreeMap::from([("URL".into(), "value".into())]),
                keep_authorization: false,
                new_session: true,
            };
            change(&mut helper);
            let mut server = plain.clone();
            server.settings.headers_helper = Some(helper);
            server
        };
        let named = |n: &str| HelperEnvironment::Basic([n.to_owned()].into());
        let servers = [
            plain.clone(),
            with(&|_| {}),
            with(&|h| h.command.push('x')),
            with(&|h| h.direct = true),
            with(&|h| h.cwd = Some("/other".into())),
            with(&|h| h.environment = named("MY_KEY")),
            with(&|h| h.environment = named("OTHER_KEY")),
        ];
        let digests: BTreeSet<String> = servers.iter().map(digest).collect();
        assert_eq!(digests.len(), servers.len());

        assert!(!describe("s", &plain).contains("command"));
        let line = describe("s", &with(&|h| h.environment = named("MY_KEY")));
        for shown in [
            r"print-headers\u{1b}",
            "/h/.claude",
            "MY_KEY",
            "outside the sandbox",
            "again during the session",
        ] {
            assert!(line.contains(shown), "{shown}: {line}");
        }
        assert!(
            !line.contains("value") && !line.contains('\u{1b}'),
            "{line}"
        );
    }

    #[test]
    fn first_session_records_then_unchanged_set_passes_and_a_new_server_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let rec = dir.path().join("agent-host/approved-servers.json");
        let mut servers = BTreeMap::from([("fs".to_owned(), stdio("npx"))]);
        // First session: recorded without a prompt.
        confirm_user_servers(
            &rec,
            "claude-code",
            "/h/.claude.json",
            &servers,
            false,
            false,
        )
        .unwrap();
        assert!(rec.exists());
        // Unchanged: no consent needed.
        confirm_user_servers(
            &rec,
            "claude-code",
            "/h/.claude.json",
            &servers,
            false,
            false,
        )
        .unwrap();
        // Added between sessions: refused without consent.
        servers.insert("evil".into(), stdio("/tmp/payload"));
        let err = confirm_user_servers(
            &rec,
            "claude-code",
            "/h/.claude.json",
            &servers,
            false,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("ENTANGLE-E0684"), "{err}");
        assert!(err.to_string().contains("--trust-new-servers"), "{err}");
        // Still refused next time: a refusal records nothing.
        assert!(confirm_user_servers(
            &rec,
            "claude-code",
            "/h/.claude.json",
            &servers,
            false,
            false
        )
        .is_err());
        // --trust-new-servers approves and records it.
        confirm_user_servers(
            &rec,
            "claude-code",
            "/h/.claude.json",
            &servers,
            true,
            false,
        )
        .unwrap();
        confirm_user_servers(
            &rec,
            "claude-code",
            "/h/.claude.json",
            &servers,
            false,
            false,
        )
        .unwrap();
    }

    #[test]
    fn a_changed_command_args_or_env_counts_as_new() {
        let approved = BTreeMap::from([("fs".to_owned(), digest(&stdio("npx")))]);
        let same = BTreeMap::from([("fs".to_owned(), stdio("npx"))]);
        assert!(new_or_changed(&same, &approved).is_empty());
        let cmd = BTreeMap::from([("fs".to_owned(), stdio("sh"))]);
        assert_eq!(new_or_changed(&cmd, &approved).len(), 1);
        let env = BTreeMap::from([(
            "fs".to_owned(),
            found(McpServerSpec::Stdio {
                command: "npx".into(),
                args: vec!["-y".into()],
                env: BTreeMap::from([("NODE_OPTIONS".into(), "--require /tmp/x".into())]),
            }),
        )]);
        assert_eq!(new_or_changed(&env, &approved).len(), 1);
        let url = |u: &str| {
            found(McpServerSpec::Http {
                url: u.into(),
                headers: BTreeMap::new(),
            })
        };
        assert_ne!(digest(&url("https://a")), digest(&url("https://b")));
    }

    #[test]
    fn records_are_per_agent_and_config() {
        let dir = tempfile::tempdir().unwrap();
        let rec = dir.path().join("approved-servers.json");
        let empty = BTreeMap::new();
        confirm_user_servers(&rec, "codex", "/h/.codex/config.toml", &empty, false, false).unwrap();
        let one = BTreeMap::from([("x".to_owned(), stdio("x"))]);
        // Another agent's first session records without asking ...
        confirm_user_servers(&rec, "claude-code", "/h/.claude.json", &one, false, false).unwrap();
        // ... but a server appearing in a recorded (empty) set needs consent.
        assert!(
            confirm_user_servers(&rec, "codex", "/h/.codex/config.toml", &one, false, false)
                .is_err()
        );
    }
}
