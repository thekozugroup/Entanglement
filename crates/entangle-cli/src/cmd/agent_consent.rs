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
//! at a terminal prompt. The first session of an agent records the existing
//! set after listing it once.
//!
//! What the user's configuration takes away from a server is recorded as
//! well: the tools it may not offer, and that it is turned off. The agent can
//! write those settings too, so giving a server back what it did not have
//! needs the same consent.

use anyhow::{bail, Context, Result};
use entangle_agent_host::{Discovery, FoundServer, McpServerSpec, Scope};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Approved servers: `"<agent> <config path>"` → server name → approval.
/// `"<agent> turned off"`, with ` (<where>)` for a setting that does not hold
/// everywhere, lists the servers that the user's settings turned off.
type Record = BTreeMap<String, BTreeMap<String, Approval>>;

/// What was approved of a server.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
enum Approval {
    /// [`digest`] of a server with all of its tools.
    Digest(String),
    /// The same for a server with some of its tools.
    Limited {
        digest: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enabled_tools: Option<BTreeSet<String>>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        disabled_tools: BTreeSet<String>,
    },
}

impl Approval {
    fn of(server: &FoundServer) -> Self {
        let (digest, s) = (digest(server), &server.settings);
        if s.enabled_tools.is_none() && s.disabled_tools.is_empty() {
            return Self::Digest(digest);
        }
        Self::Limited {
            digest,
            enabled_tools: s.enabled_tools.clone(),
            disabled_tools: s.disabled_tools.clone(),
        }
    }

    /// Whether `server` is the approved one and offers no tool that it did
    /// not offer then.
    fn covers(&self, server: &FoundServer) -> bool {
        let (approved, enabled, disabled) = match self {
            Self::Digest(d) => (d, None, &BTreeSet::new()),
            Self::Limited {
                digest,
                enabled_tools,
                disabled_tools,
            } => (digest, enabled_tools.as_ref(), disabled_tools),
        };
        let had =
            |tool: &String| enabled.is_none_or(|e| e.contains(tool)) && !disabled.contains(tool);
        let now = &server.settings;
        let within = match &now.enabled_tools {
            Some(tools) => tools.difference(&now.disabled_tools).all(had),
            None => enabled.is_none() && disabled.is_subset(&now.disabled_tools),
        };
        *approved == digest(server) && within
    }
}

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
/// relative command or argument means.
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
    hex::encode(sha2::Sha256::digest(canonical.to_string().as_bytes()))
}

/// The servers of `servers` that are new or changed relative to `approved`,
/// or are in `off`, the ones that were turned off.
fn new_or_changed<'a>(
    servers: &'a BTreeMap<String, FoundServer>,
    approved: &BTreeMap<String, Approval>,
    off: &BTreeSet<String>,
) -> Vec<(&'a str, &'a FoundServer)> {
    servers
        .iter()
        .filter(|(name, server)| {
            !approved.get(*name).is_some_and(|a| a.covers(server))
                || off.contains(declared_name(name, server))
        })
        .map(|(n, s)| (n.as_str(), s))
        .collect()
}

/// The name of a server in the agent's configuration.
fn declared_name<'a>(name: &'a str, server: &'a FoundServer) -> &'a str {
    server.settings.declared_name.as_deref().unwrap_or(name)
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
fn save(path: &Path, key: String, servers: BTreeMap<String, Approval>) -> Result<()> {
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

/// The address of a remote server for a consent prompt, without query or
/// credentials. As written when a variable's value decides on the address:
/// the user has to see that, and there is no host to show instead.
fn shown_url(url: &str) -> String {
    use entangle_agent_host::gateway::display_url;
    // A reference can hold `?` and `#` itself, so it counts from its start.
    let address = url.split(['?', '#']).next().unwrap_or(url);
    let refers = ["${", "{env:"].iter().any(|open| address.contains(open));
    if refers || url::Url::parse(url).is_err() {
        format!("{url:?}")
    } else {
        format!("{:?}", display_url(url))
    }
}

/// One line that shows what a server runs or contacts. Debug formatting
/// quotes and escapes everything, so a name or argument cannot hide itself
/// with terminal control sequences. Environment and header values are never
/// shown, only their names, and the variables of the user's environment whose
/// values a remote server gets.
pub(crate) fn describe(name: &str, server: &FoundServer) -> String {
    let settings = &server.settings;
    let mut line = match &server.declared {
        McpServerSpec::Stdio { command, args, env } => {
            let env_names: Vec<&String> = env.keys().collect();
            let cwd = match &settings.cwd {
                Some(d) => format!(", directory {:?}", d.as_str()),
                None => String::new(),
            };
            format!("{name:?}: command {command:?}, args {args:?}, env vars {env_names:?}{cwd}")
        }
        McpServerSpec::Http { url, headers } => {
            let mut line = format!("{name:?}: url {}", shown_url(url));
            if !headers.is_empty() {
                let names: Vec<&String> = headers.keys().collect();
                line += &format!(", sends headers {names:?}");
            }
            if !server.sends_env.is_empty() {
                line += &format!(
                    ", sends the values of these variables of your environment: {:?}",
                    server.sends_env
                );
            }
            line
        }
        McpServerSpec::LegacySse { url } => {
            let shown = shown_url(url);
            format!("{name:?}: legacy SSE url {shown} (refused by the gateway)")
        }
    };
    if let Some(tools) = &settings.enabled_tools {
        line += &format!(", only the tools {tools:?}");
    }
    if !settings.disabled_tools.is_empty() {
        line += &format!(", without the tools {:?}", settings.disabled_tools);
    }
    line
}

/// The key of a place in the record: the path as the agent finds it. A
/// symbolic link is not resolved: replacing a file by a link, or a link by a
/// file, does not make it another place.
fn place_label(file: &str, section: Option<&str>) -> String {
    // `$NAME`: a configuration in an environment variable, not a file.
    let file = match std::path::absolute(file) {
        Ok(path) if !file.starts_with('$') => path.display().to_string(),
        _ => file.to_owned(),
    };
    match section {
        Some(s) => format!("{file} ({s})"),
        None => file,
    }
}

/// Check every user-level server of a session, file by file.
/// `primary` is the agent's main config file. Once the agent has had a
/// session, a file (or a project's section in a file) seen for the first time
/// counts as recorded without servers. Otherwise the agent could avoid the
/// prompt by writing a server to a file that was not there before.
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
    let record = load(record_file)?;
    let own_keys = format!("{agent} ");
    let known = record.keys().any(|k| k.starts_with(&own_keys));
    let off_key = |context: &str| match context {
        "" => format!("{agent} turned off"),
        c => format!("{agent} turned off ({c})"),
    };
    let off: BTreeSet<String> = found
        .disabled
        .keys()
        .filter_map(|context| record.get(&off_key(context)))
        .flat_map(|names| names.keys().cloned())
        .collect();
    let primary = (primary.to_owned(), None);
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
                label: &place_label(place.0.as_str(), place.1.as_deref()),
                resolved: std::fs::canonicalize(&place.0)
                    .ok()
                    .and_then(|p| Some(place_label(p.to_str()?, place.1.as_deref()))),
                servers: &servers,
                kept,
                known,
                off: &off,
            },
            trusted,
            interactive,
        )?;
    }
    // After the prompts: a refusal keeps what was recorded. A server that was
    // off stays recorded until it is served, which is when the user consents.
    let served: BTreeSet<&str> = found
        .servers
        .iter()
        .filter(|(_, s)| s.scope == Scope::User)
        .map(|(name, s)| declared_name(name, s))
        .collect();
    for (context, names) in &found.disabled {
        let key = off_key(context);
        let mut now: BTreeMap<String, Approval> = names
            .iter()
            .map(|n| (n.clone(), Approval::Digest(String::new())))
            .collect();
        for (name, off) in record.get(&key).into_iter().flatten() {
            if !served.contains(name.as_str()) {
                now.entry(name.clone()).or_insert_with(|| off.clone());
            }
        }
        if record
            .get(&key)
            .map_or(!now.is_empty(), |before| *before != now)
        {
            save_or_warn(record_file, key, now);
        }
    }
    Ok(())
}

/// The user-level servers of one config file, or of one section in it.
struct Place<'a> {
    /// How it is shown and recorded.
    label: &'a str,
    /// The label with symbolic links resolved. A record under it applies
    /// while there is none under `label`.
    resolved: Option<String>,
    servers: &'a BTreeMap<String, FoundServer>,
    /// Servers it declares but the session does not use: their consent is
    /// kept.
    kept: BTreeSet<&'a str>,
    /// A missing record means "no servers", not "first session".
    known: bool,
    /// Servers that the user's settings turned off and that were not served
    /// since.
    off: &'a BTreeSet<String>,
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
    let (config, servers) = (super::logs::escape_controls(place.label), place.servers);
    let record = load(record_file)?;
    let key = format!("{agent} {}", place.label);
    let mut current: BTreeMap<String, Approval> = servers
        .iter()
        .map(|(n, s)| (n.clone(), Approval::of(s)))
        .collect();
    let nothing = BTreeMap::new();
    let resolved = place.resolved.as_ref().map(|r| format!("{agent} {r}"));
    let approved = record
        .get(&key)
        .or_else(|| record.get(&resolved?))
        .or(place.known.then_some(&nothing))
        .cloned();
    if let Some(approved) = &approved {
        for (name, approval) in approved {
            if place.kept.contains(name.as_str()) {
                current
                    .entry(name.clone())
                    .or_insert_with(|| approval.clone());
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
                            eprintln!("  {name:?}: url {}", shown_url(url));
                        }
                    }
                }
            }
        }
        Some(approved) => {
            let changed = new_or_changed(servers, approved, place.off);
            if changed.is_empty() {
                if record.get(&key) != Some(&current) {
                    // Removals, fewer tools, or the first record under
                    // this key.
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
                let why = if place.off.contains(declared_name(name, server)) {
                    " (was turned off in your configuration)"
                } else {
                    ""
                };
                eprintln!("  {}{why}", describe(name, server));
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

fn save_or_warn(path: &Path, key: String, servers: BTreeMap<String, Approval>) {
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
            sends_env: BTreeSet::new(),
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
            resolved: None,
            servers,
            kept: BTreeSet::new(),
            known: false,
            off: &BTreeSet::new(),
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
            disabled: BTreeMap::new(),
        }
    }

    /// The path that names the main file decides, not what is there: an
    /// agent can turn the file into a symbolic link, or a link into a file.
    #[cfg(unix)]
    #[test]
    fn a_link_in_place_of_the_config_file_is_not_another_place() {
        let dir = tempfile::tempdir().unwrap();
        // Resolved, so that the record of the older form below is found.
        let dir = std::fs::canonicalize(dir.path()).unwrap();
        let dir = camino::Utf8PathBuf::from_path_buf(dir).unwrap();
        let (main, other) = (dir.join("config.toml"), dir.join("other.toml"));
        let at = |servers: &[&str]| {
            let servers: Vec<_> = servers
                .iter()
                .map(|n| {
                    let file = main.clone();
                    (*n, FoundServer { file, ..stdio(n) })
                })
                .collect();
            discovery(&servers)
        };
        for link_first in [false, true] {
            let rec = dir.join(format!("record-{link_first}.json"));
            let confirm = |servers: &[&str]| {
                confirm_discovered(
                    rec.as_std_path(),
                    "codex",
                    &main,
                    &at(servers),
                    false,
                    false,
                )
            };
            let put = |link: bool| {
                let _ = std::fs::remove_file(&main);
                std::fs::write(&other, "").unwrap();
                if link {
                    std::os::unix::fs::symlink(&other, &main).unwrap();
                } else {
                    std::fs::write(&main, "").unwrap();
                }
            };
            put(link_first);
            confirm(&["a"]).unwrap();
            put(!link_first);
            let err = confirm(&["a", "evil"]).unwrap_err().to_string();
            assert!(err.contains("ENTANGLE-E0684"), "{err}");
            confirm(&["a"]).unwrap();
        }
        // A record under the resolved path of a link is still used.
        std::fs::remove_file(&main).unwrap();
        std::os::unix::fs::symlink(&other, &main).unwrap();
        let rec = dir.join("record.json");
        let approved = BTreeMap::from([("a".to_owned(), digest(&stdio("a")))]);
        let old = BTreeMap::from([(format!("codex {other}"), approved)]);
        std::fs::write(&rec, serde_json::to_vec(&old).unwrap()).unwrap();
        let confirm = |servers: &[&str]| {
            confirm_discovered(
                rec.as_std_path(),
                "codex",
                &main,
                &at(servers),
                false,
                false,
            )
        };
        assert!(confirm(&["a", "evil"]).is_err());
        confirm(&["a"]).unwrap();
        std::fs::remove_file(&main).unwrap();
        confirm(&["a"]).unwrap();
    }

    /// OpenCode's main file is the first one that exists.
    #[test]
    fn another_main_file_is_not_a_first_session() {
        let dir = tempfile::tempdir().unwrap();
        let rec = dir.path().join("approved-servers.json");
        let confirm = |main: &str, servers: &[&str]| {
            let servers: Vec<_> = servers
                .iter()
                .map(|n| {
                    let file = main.into();
                    (*n, FoundServer { file, ..stdio(n) })
                })
                .collect();
            confirm_discovered(
                &rec,
                "opencode",
                main.into(),
                &discovery(&servers),
                false,
                false,
            )
        };
        confirm("/h/opencode.jsonc", &["a"]).unwrap();
        assert!(confirm("/h/opencode.json", &["evil"]).is_err());
        confirm("/h/opencode.jsonc", &["a"]).unwrap();
    }

    #[test]
    fn tools_given_back_need_consent_and_tools_taken_away_do_not() {
        let dir = tempfile::tempdir().unwrap();
        let rec = dir.path().join("approved-servers.json");
        let names = |t: &[&str]| t.iter().map(|t| (*t).to_owned()).collect::<BTreeSet<_>>();
        let confirm = |enabled: Option<&[&str]>, disabled: &[&str], trusted| {
            let mut s = stdio("npx");
            s.settings.enabled_tools = enabled.map(names);
            s.settings.disabled_tools = names(disabled);
            let primary = "/h/.claude.json".into();
            let d = discovery(&[("s", s)]);
            confirm_discovered(&rec, "codex", primary, &d, trusted, false)
        };
        confirm(None, &[], false).unwrap();
        // A record of a server with all tools is only its digest.
        let text = std::fs::read_to_string(&rec).unwrap();
        assert!(text.contains(&format!("\"s\": \"{}\"", digest(&stdio("npx")))));
        confirm(None, &["drop"], false).unwrap();
        assert!(confirm(None, &[], false).is_err());
        assert!(confirm(None, &["other"], false).is_err());
        confirm(None, &["drop", "other"], false).unwrap();
        confirm(Some(&["read", "drop"]), &["drop"], false).unwrap();
        for (enabled, disabled) in [
            (None, &["drop"][..]),
            (Some(&["read", "drop"][..]), &[]),
            (Some(&["read", "list"]), &[]),
        ] {
            assert!(confirm(enabled, disabled, false).is_err(), "{enabled:?}");
        }
        confirm(Some(&["read"]), &[], false).unwrap();
        confirm(None, &[], true).unwrap();
        confirm(None, &[], false).unwrap();
    }

    #[test]
    fn a_server_that_was_turned_off_needs_consent() {
        let dir = tempfile::tempdir().unwrap();
        let rec = dir.path().join("approved-servers.json");
        let primary = camino::Utf8Path::new("/h/.claude.json");
        let confirm = |on: bool, context: &str, trusted| {
            let mut d = discovery(&[("a", stdio("a"))]);
            let mut off = BTreeSet::new();
            if on {
                d.servers.insert("s".into(), stdio("s"));
            } else {
                off.insert("s".to_owned());
                d.dormant.insert((primary.to_owned(), None, "s".into()));
            }
            d.disabled.insert(String::new(), BTreeSet::new());
            d.disabled.insert(context.to_owned(), off);
            confirm_discovered(&rec, "codex", primary, &d, trusted, false)
        };
        for context in ["", "project /a"] {
            confirm(true, context, true).unwrap();
            confirm(false, context, false).unwrap();
            let err = confirm(true, context, false).unwrap_err().to_string();
            assert!(err.contains("ENTANGLE-E0684"), "{err}");
            confirm(true, context, true).unwrap();
            confirm(true, context, false).unwrap();
        }
        // Off in one project only: another one is not concerned.
        confirm(false, "project /a", false).unwrap();
        confirm(true, "project /b", false).unwrap();
        assert!(confirm(true, "project /a", false).is_err());
    }

    /// The setting that turned a server off can go in a session that does not
    /// use the server for another reason. The next one still asks.
    #[test]
    fn a_server_stays_recorded_as_off_until_it_is_served() {
        let dir = tempfile::tempdir().unwrap();
        let rec = dir.path().join("approved-servers.json");
        let primary = camino::Utf8Path::new("/h/.claude.json");
        let confirm = |serves: &[&str], off: &[&str], trusted| {
            let servers: Vec<_> = serves.iter().map(|n| (*n, stdio(n))).collect();
            let mut d = discovery(&servers);
            d.dormant.insert((primary.to_owned(), None, "s".into()));
            let off = off.iter().map(|n| (*n).to_owned()).collect();
            d.disabled.insert(String::new(), off);
            confirm_discovered(&rec, "claude-code", primary, &d, trusted, false)
        };
        confirm(&["a", "s"], &[], false).unwrap();
        confirm(&["a"], &["s"], false).unwrap();
        // Hidden or turned off elsewhere: neither off here nor served.
        confirm(&["a"], &[], false).unwrap();
        let err = confirm(&["a", "s"], &[], false).unwrap_err().to_string();
        assert!(err.contains("ENTANGLE-E0684"), "{err}");
        confirm(&["a", "s"], &[], true).unwrap();
        confirm(&["a", "s"], &[], false).unwrap();
    }

    /// The prompt must show where a remote server is and what it gets.
    #[test]
    fn a_remote_server_is_described_with_the_variables_it_gets() {
        let remote = |url: &str| FoundServer {
            sends_env: BTreeSet::from(["API_KEY".to_owned()]),
            ..found(McpServerSpec::Http {
                url: url.into(),
                headers: BTreeMap::from([("Authorization".into(), "s3cret".into())]),
            })
        };
        let line = describe("r", &remote("https://h.example/mcp?k=${API_KEY}"));
        assert!(
            line.contains(r#"url "https://h.example/mcp", sends"#),
            "{line}"
        );
        assert!(line.contains(r#"your environment: {"API_KEY"}"#), "{line}");
        assert!(!line.contains("s3cret"), "{line}");
        for url in [
            "${BASE:-https://h.example}/mcp",
            "https://${API_KEY}.h.example/",
            "https://h.example/{env:API_KEY}",
            // `?` and `#` in a reference do not start the query.
            "https://${X?:-evil.example/}mcp",
            "https://good.example${X?:-.evil.example}/mcp",
            "https://good.example${X#:-.evil.example}/mcp",
            "https://good.example${X:-.evil.example/?}/mcp",
            "https://good.example{env:X?}/mcp",
            "https://good.example${X#}/mcp?k=${API_KEY}",
        ] {
            let line = describe("r", &remote(url));
            assert!(line.contains(&format!("url {url:?}")), "{line}");
        }
        let mut limited = stdio("npx");
        limited.settings.enabled_tools = Some(BTreeSet::from(["read".into()]));
        limited.settings.disabled_tools = BTreeSet::from(["drop".into()]);
        let line = describe("l", &limited);
        assert!(line.contains(r#"only the tools {"read"}"#), "{line}");
        assert!(line.contains(r#"without the tools {"drop"}"#), "{line}");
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
        let approved = BTreeMap::from([("fs".to_owned(), Approval::of(&stdio("npx")))]);
        let off = BTreeSet::new();
        let same = BTreeMap::from([("fs".to_owned(), stdio("npx"))]);
        assert!(new_or_changed(&same, &approved, &off).is_empty());
        let cmd = BTreeMap::from([("fs".to_owned(), stdio("sh"))]);
        assert_eq!(new_or_changed(&cmd, &approved, &off).len(), 1);
        let env = BTreeMap::from([(
            "fs".to_owned(),
            found(McpServerSpec::Stdio {
                command: "npx".into(),
                args: vec!["-y".into()],
                env: BTreeMap::from([("NODE_OPTIONS".into(), "--require /tmp/x".into())]),
            }),
        )]);
        assert_eq!(new_or_changed(&env, &approved, &off).len(), 1);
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
