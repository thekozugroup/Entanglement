//! Where Codex finds its MCP servers, and how a session routes each one.
//!
//! Checked against Codex 0.180.0 (`codex mcp list` with an isolated home
//! directory). Codex merges, key by key, lowest precedence first:
//! `/etc/codex/config.toml`, `$CODEX_HOME/config.toml` (default
//! `~/.codex`), the `.codex/config.toml` of a trusted project in each
//! directory from the repository root to the working directory, and
//! `-c key=value` arguments.
//!
//! A session replaces only `$CODEX_HOME/config.toml`. The other files stay
//! in effect, so [`CodexFiles::overrides`] adds a `-c` argument for each server they
//! declare. Codex refuses to start when one entry has both a `command` and a
//! `url`, so a server started by a command there cannot be pointed at the
//! gateway under its own name: it is turned off, and served under another
//! name ([`CodexFiles::discover`]). So is a server with a headers helper
//! there, which Codex would otherwise run itself for each session.

use super::{parse_server_entry, ConfigFormat, McpServerSpec, Snapshot};
use crate::control_files::{printable, Compare, ControlFile, Original};
use crate::discovery::{
    current_dir, duration, env_dir, file_context, home, read_optional, repository_dirs, sent_env,
    strings, Discovery, FoundServer, Scope, ServerSettings,
};
use crate::errors::AdapterError;
use crate::headers_helper::{HeadersHelper, HelperEnvironment};
use camino::{Utf8Path, Utf8PathBuf};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// Largest profile that is read.
const MAX_PROFILE: u64 = 4 * 1024 * 1024;

/// Keys of an entry that say how to start a server.
const STDIO_KEYS: &[&str] = &["command", "args", "env", "env_vars", "cwd"];

/// Keys of an entry that say how to reach a remote server.
const HTTP_KEYS: &[&str] = &[
    "url",
    "bearer_token_env_var",
    "http_headers",
    "env_http_headers",
    "http_headers_helper",
    "http_headers_helper_env_vars",
    "auth",
    "oauth",
    "oauth_resource",
    "scopes",
    "transport",
];

/// Keys the gateway cannot honour: it does not log in for the agent.
const LOGIN_KEYS: &[&str] = &["auth", "oauth", "oauth_resource"];

fn has_any(entry: &Value, keys: &[&str]) -> bool {
    keys.iter().any(|k| entry.get(k).is_some())
}

/// The part of `entry` that a routed entry keeps: tool restrictions,
/// timeouts, approval modes and whatever else does not concern the
/// connection.
pub(crate) fn kept_settings(entry: &toml::Table) -> toml::Table {
    entry
        .iter()
        .filter(|(k, _)| !STDIO_KEYS.contains(&k.as_str()) && !HTTP_KEYS.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// The locations one session reads.
#[derive(Clone, Debug)]
pub(crate) struct CodexFiles {
    /// The user's `config.toml`, or the file named with `--config`.
    pub user: Utf8PathBuf,
    /// Whether `user` was named with `--config`.
    pub explicit: bool,
    /// The system-wide config.
    pub system: Utf8PathBuf,
    /// The working directory, symbolic links resolved.
    pub cwd: Utf8PathBuf,
}

/// The user's Codex directory: `$CODEX_HOME`, default `~/.codex`.
pub(crate) fn codex_home() -> Result<Utf8PathBuf, AdapterError> {
    match env_dir("CODEX_HOME")? {
        Some(d) => Ok(d),
        None => Ok(home()?.join(".codex")),
    }
}

/// One config file.
struct Layer {
    file: Utf8PathBuf,
    scope: Scope,
    /// `mcp_servers`.
    servers: BTreeMap<String, Value>,
    bytes: Vec<u8>,
    /// The user's own file, met again as the project's (a home directory
    /// that is a repository).
    is_user_file: bool,
}

impl CodexFiles {
    pub(crate) fn from_env(source: Option<&Utf8Path>) -> Result<Self, AdapterError> {
        Ok(Self {
            user: match source {
                Some(s) => s.to_owned(),
                None => codex_home()?.join("config.toml"),
            },
            explicit: source.is_some(),
            system: "/etc/codex/config.toml".into(),
            cwd: current_dir()?,
        })
    }

    /// The files other than the user's, lowest precedence first.
    fn other_layers(&self) -> Result<Vec<Layer>, AdapterError> {
        let same = |a: &Utf8Path, b: &Utf8Path| matches!((std::fs::canonicalize(a), std::fs::canonicalize(b)), (Ok(a), Ok(b)) if a == b);
        let mut files = vec![(self.system.clone(), Scope::User)];
        for dir in repository_dirs(&self.cwd).iter().rev() {
            files.push((dir.join(".codex/config.toml"), Scope::Project));
        }
        let mut out = Vec::new();
        for (file, scope) in files {
            let Some(bytes) = read_optional(&file)? else {
                continue;
            };
            out.push(Layer {
                servers: servers_of(&parse(&bytes, &file)?, &file)?,
                is_user_file: same(&file, &self.user),
                file,
                scope,
                bytes,
            });
        }
        Ok(out)
    }

    pub(crate) fn discover(&self, snapshot: &Snapshot) -> Result<Discovery, AdapterError> {
        let mut doc = parse(&snapshot.original_bytes, &self.user)?;
        let user = Layer {
            file: self.user.clone(),
            scope: Scope::User,
            servers: servers_of(&doc, &self.user)?,
            bytes: snapshot.original_bytes.clone(),
            is_user_file: true,
        };
        let others = self.other_layers()?;
        let untrusted = self.project_is_untrusted(&doc);
        let mut notes = self.notes(&doc);
        let mut unmediated = BTreeMap::new();

        // Codex's merge: every key of a later file replaces or extends the
        // earlier ones.
        let system = others.iter().filter(|l| l.scope == Scope::User);
        let project = others.iter().filter(|l| l.scope == Scope::Project);
        let order: Vec<&Layer> = system.chain([&user]).chain(project).collect();
        let mut merged: BTreeMap<String, Vec<(&Layer, &Value)>> = BTreeMap::new();
        for layer in order {
            let own = std::ptr::eq(layer, &user);
            if self.explicit && !own {
                for name in layer.servers.keys() {
                    if !user.servers.contains_key(name) {
                        unmediated.insert(name.clone(), layer.file.clone());
                    }
                }
                continue;
            }
            if !own && layer.is_user_file {
                continue;
            }
            if layer.scope == Scope::Project && untrusted {
                if !layer.servers.is_empty() {
                    let names: Vec<&str> = layer.servers.keys().map(String::as_str).collect();
                    notes.push(format!(
                        "the MCP servers in {} are not available in this session ({}): your \
                         Codex configuration marks this project as untrusted",
                        layer.file,
                        names.join(", ")
                    ));
                }
                continue;
            }
            for (name, entry) in &layer.servers {
                merged.entry(name.clone()).or_default().push((layer, entry));
            }
        }

        // Names Codex reads a command or a headers helper for from a file
        // the session does not replace: they cannot carry a gateway URL.
        let not_routable: BTreeSet<&String> = others
            .iter()
            .flat_map(|l| &l.servers)
            .filter(|(_, e)| has_any(e, STDIO_KEYS) || e.get("http_headers_helper").is_some())
            .map(|(n, _)| n)
            .collect();

        let mut servers = BTreeMap::new();
        let mut dormant = BTreeSet::new();
        let mut disabled = BTreeSet::new();
        let mut routed = toml::Table::new();
        for (name, parts) in &merged {
            let mut entry = json!({});
            for (_, part) in parts {
                merge(&mut entry, part);
            }
            let by_project = parts.iter().any(|(l, _)| l.scope == Scope::Project);
            // The file that says what the server is; else the last one.
            let connection = |e: &Value| has_any(e, STDIO_KEYS) || has_any(e, HTTP_KEYS);
            let layer = parts
                .iter()
                .rev()
                .find(|(l, e)| connection(e) && (!by_project || l.scope == Scope::Project))
                .or(parts.last())
                .map_or(&user, |(l, _)| l);
            // The same among the user's own files.
            let own = || parts.iter().rev().filter(|(l, _)| l.scope == Scope::User);
            let user_part = own().find(|(_, e)| connection(e)).or(own().next());
            let enabled = own().find_map(|(_, e)| e.get("enabled"));
            if enabled == Some(&Value::Bool(false)) {
                disabled.insert(name.clone());
            }
            let keep_consent = |dormant: &mut BTreeSet<_>| {
                if let Some((l, _)) = user_part {
                    dormant.insert((l.file.clone(), None, name.clone()));
                }
            };
            let refused = if entry.get("enabled") == Some(&Value::Bool(false)) {
                Some("it is disabled (`enabled = false`)")
            } else if has_any(&entry, STDIO_KEYS) && has_any(&entry, HTTP_KEYS) {
                Some("its entry mixes the settings of a command and of a url")
            } else {
                None
            };
            let spec = parse_server_entry(&entry);
            let (None, Some(spec)) = (refused, spec) else {
                notes.push(format!(
                    "MCP server '{name}' in {} is not available in this session: {}",
                    layer.file,
                    refused.unwrap_or("its entry has neither a command nor a url")
                ));
                keep_consent(&mut dormant);
                continue;
            };
            if by_project {
                keep_consent(&mut dormant);
            }
            if has_any(&entry, LOGIN_KEYS) {
                notes.push(format!(
                    "MCP server '{name}' in {} uses a login the gateway does not perform; if the \
                     server needs it, its requests will be refused",
                    layer.file
                ));
            }
            let mut settings = settings(&entry, &spec);
            settings.headers_helper = headers_helper(&entry, parts);
            if settings.headers_helper.as_ref().is_some_and(|h| {
                h.environment == HelperEnvironment::Basic(BTreeSet::new())
                    && !strings(entry.get("http_headers_helper_env_vars"))
                        .unwrap_or_default()
                        .is_empty()
            }) {
                notes.push(format!(
                    "the headers helper of MCP server '{name}' does not get the variables in \
                     `http_headers_helper_env_vars`: only one entry of your own configuration \
                     that holds the url, the absolute path of the helper and these names \
                     together can give them to it"
                ));
            }
            let shown = if not_routable.contains(name) {
                let suffix = if by_project { "project" } else { "routed" };
                let mut new = format!("{name}-{suffix}");
                while merged.contains_key(&new) {
                    new.push('_');
                }
                notes.push(format!(
                    "MCP server '{name}' of {} is called '{new}' in this session: Codex cannot \
                     take another address for it from the gateway",
                    layer.file
                ));
                new
            } else {
                name.clone()
            };
            routed.insert(
                shown.clone(),
                toml::Value::try_from(&entry).map_err(|e| AdapterError::Parse(e.to_string()))?,
            );
            settings.declared_name = (shown != *name).then(|| name.clone());
            servers.insert(
                shown,
                FoundServer {
                    run: spec.clone(),
                    settings,
                    sends_env: match spec {
                        // Codex does not expand references in a URL.
                        McpServerSpec::Http { .. } => sent_env(&entry, false),
                        _ => BTreeSet::new(),
                    },
                    declared: spec,
                    scope: if by_project {
                        Scope::Project
                    } else {
                        Scope::User
                    },
                    file: layer.file.clone(),
                    section: None,
                },
            );
        }
        let profiles = profiles(&self.user)?;
        for link in &profiles.links {
            notes.push(format!(
                "the profile {link} is not available in this session: it is a symbolic link, and \
                 its text would be copied to where the agent can read it"
            ));
        }
        for profile in profiles.files {
            let gone: Vec<String> = profile.dropped(|n| routed.contains_key(n));
            if !gone.is_empty() {
                notes.push(format!(
                    "the MCP servers in the profile {} are not available in this session ({})",
                    profile.file,
                    gone.join(", ")
                ));
            }
        }

        doc.insert("mcp_servers".into(), toml::Value::Table(routed));
        let mut originals = vec![Original::of(user.file.clone(), user.bytes.clone())];
        originals.extend(
            others
                .iter()
                .filter(|l| !l.is_user_file)
                .map(|l| Original::of(l.file.clone(), l.bytes.clone())),
        );
        Ok(Discovery {
            servers,
            unmediated,
            notes,
            session_source: Snapshot {
                original_bytes: toml::to_string(&doc)
                    .map_err(|e| AdapterError::Parse(e.to_string()))?
                    .into_bytes(),
                format: ConfigFormat::Toml,
            },
            copied: None,
            originals,
            dormant,
            disabled: BTreeMap::from([(
                if self.explicit {
                    file_context(&self.user)
                } else {
                    String::new()
                },
                disabled,
            )]),
        })
    }

    /// The files that decide which servers and commands Codex runs by itself
    /// or without asking: configs with their profiles and roles, hooks, and
    /// the rules it adds to when the user approves a command for good.
    /// Assumption, not checked against a running Codex.
    pub(crate) fn control_files(&self) -> Vec<ControlFile> {
        let mut dirs: Vec<Utf8PathBuf> = Vec::new();
        dirs.extend(self.user.parent().map(Utf8Path::to_owned));
        dirs.extend(codex_home());
        let mut out = Vec::new();
        for dir in &dirs {
            let is_profile = |n: &str| n.ends_with(".config.toml");
            out.extend(ControlFile::in_dir(dir, 1, Compare::Settings, is_profile));
        }
        dirs.extend(repository_dirs(&self.cwd).iter().map(|d| d.join(".codex")));
        for dir in dirs {
            for name in ["config.toml", "hooks.json"] {
                out.push(ControlFile::settings(dir.join(name)));
            }
            let is_role = |n: &str| n.ends_with(".toml");
            let is_rule = |n: &str| n.ends_with(".rules");
            let (roles, rules) = (dir.join("agents"), dir.join("rules"));
            out.extend(ControlFile::in_dir(&roles, 2, Compare::Settings, is_role));
            out.extend(ControlFile::in_dir(&rules, 2, Compare::Contents, is_rule));
        }
        out
    }

    /// Whether the user's config says not to trust this project. Codex then
    /// does not read the project's config.
    fn project_is_untrusted(&self, doc: &toml::Table) -> bool {
        let level = |dir: &Utf8Path| {
            doc.get("projects")?
                .get(dir.as_str())?
                .get("trust_level")?
                .as_str()
        };
        repository_dirs(&self.cwd)
            .iter()
            .find_map(|d| level(d))
            .is_some_and(|l| l == "untrusted")
    }

    fn notes(&self, doc: &toml::Table) -> Vec<String> {
        let plugins: Vec<&str> = doc
            .get("plugins")
            .and_then(toml::Value::as_table)
            .into_iter()
            .flatten()
            .filter(|(_, p)| p.get("enabled").and_then(toml::Value::as_bool) != Some(false))
            .map(|(name, _)| name.as_str())
            .collect();
        if plugins.is_empty() {
            return Vec::new();
        }
        vec![format!(
            "MCP servers that Codex plugins bring ({}) are started by Codex itself: they do not \
             pass through the gateway, its policy or its audit",
            plugins.join(", ")
        )]
    }

    /// The `-c` arguments that keep Codex from using a server of the files
    /// the session does not replace other than through the gateway.
    /// `session_config` is the text of the session's `config.toml`. The files
    /// are read again, as close to the agent's start as possible.
    pub(crate) fn overrides(&self, session_config: &str) -> Result<Vec<String>, AdapterError> {
        let session = parse(session_config.as_bytes(), Utf8Path::new("session config"))?;
        let routed = session.get("mcp_servers").and_then(toml::Value::as_table);
        let mut declared: BTreeMap<String, Value> = BTreeMap::new();
        for layer in self.other_layers()? {
            for (name, entry) in &layer.servers {
                merge(
                    declared.entry(name.clone()).or_insert_with(|| json!({})),
                    entry,
                );
            }
        }
        let mut table = toml::Table::new();
        for (name, entry) in declared {
            let route = routed.and_then(|r| r.get(&name));
            let mut o = toml::Table::new();
            // Each override has the kind of connection the entry has, so
            // that it is valid whether or not Codex reads the file it
            // overrides (it does not for a project that is not trusted).
            match route {
                Some(route) if !has_any(&entry, STDIO_KEYS) => {
                    for key in ["url", "bearer_token_env_var"] {
                        if let Some(v) = route.get(key) {
                            o.insert(key.into(), v.clone());
                        }
                    }
                }
                _ => {
                    let key = if has_any(&entry, HTTP_KEYS) && !has_any(&entry, STDIO_KEYS) {
                        ("url", "http://127.0.0.1/")
                    } else {
                        ("command", "not-available-in-this-session")
                    };
                    o.insert(key.0.into(), key.1.into());
                    o.insert("enabled".into(), false.into());
                }
            }
            table.insert(name, toml::Value::Table(o));
        }
        if table.is_empty() {
            return Ok(Vec::new());
        }
        // One inline table: Codex does not unquote a quoted key in the
        // dotted path of a `-c` argument.
        Ok(vec![
            "-c".into(),
            format!("mcp_servers={}", toml::Value::Table(table)),
        ])
    }
}

/// A `<name>.config.toml` next to the user's config, which `--profile <name>`
/// merges over it.
pub(crate) struct Profile {
    pub file: Utf8PathBuf,
    doc: toml::Table,
}

impl Profile {
    /// The servers the session leaves out of the profile: every one that is
    /// more than settings for a server the session `routes`.
    fn dropped(&self, routes: impl Fn(&str) -> bool) -> Vec<String> {
        let servers = self.doc.get("mcp_servers").and_then(toml::Value::as_table);
        servers
            .into_iter()
            .flatten()
            .filter(|(name, entry)| {
                let entry = serde_json::to_value(entry).unwrap_or_default();
                !routes(name) || has_any(&entry, STDIO_KEYS) || has_any(&entry, HTTP_KEYS)
            })
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// The text for the session: without [`dropped`](Self::dropped).
    pub(crate) fn for_session(&self, session_config: &str) -> Result<String, AdapterError> {
        let session = parse(session_config.as_bytes(), Utf8Path::new("session config"))?;
        let routed = session.get("mcp_servers").and_then(toml::Value::as_table);
        let mut doc = self.doc.clone();
        let dropped = self.dropped(|n| routed.is_some_and(|r| r.contains_key(n)));
        if let Some(servers) = doc
            .get_mut("mcp_servers")
            .and_then(toml::Value::as_table_mut)
        {
            servers.retain(|name, _| !dropped.iter().any(|d| d == name));
        }
        toml::to_string(&doc).map_err(|e| AdapterError::Parse(e.to_string()))
    }
}

/// The profiles next to a config.
#[derive(Default)]
pub(crate) struct Profiles {
    pub files: Vec<Profile>,
    /// Those that are symbolic links. The agent can make such a link, and the
    /// session config would then hold the text of a file that the agent
    /// cannot read itself.
    pub links: Vec<Utf8PathBuf>,
}

/// The profiles next to the user's config `source`.
pub(crate) fn profiles(source: &Utf8Path) -> Result<Profiles, AdapterError> {
    let dir = source
        .parent()
        .filter(|p| !p.as_str().is_empty())
        .unwrap_or(Utf8Path::new("."));
    let Ok(entries) = dir.read_dir_utf8() else {
        return Ok(Profiles::default());
    };
    let mut out = Profiles::default();
    for entry in entries.flatten() {
        let file = entry.path();
        if !entry.file_name().ends_with(".config.toml") || file == source {
            continue;
        }
        if file.as_std_path().is_symlink() {
            out.links.push(file.to_owned());
            continue;
        }
        // Refuses a link that was put there since.
        let bytes = match entangle_fsutil::read_regular(file.as_std_path(), MAX_PROFILE) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(AdapterError::Io(printable(&format!("{file}: {e}")))),
        };
        out.files.push(Profile {
            doc: parse(&bytes, file)?,
            file: file.to_owned(),
        });
    }
    out.files.sort_by(|a, b| a.file.cmp(&b.file));
    out.links.sort();
    Ok(out)
}

fn parse(bytes: &[u8], file: &Utf8Path) -> Result<toml::Table, AdapterError> {
    let shown = printable(file.as_str());
    let bad = |e: String| AdapterError::Parse(format!("{shown}: {e}"));
    let text = std::str::from_utf8(bytes).map_err(|e| bad(e.to_string()))?;
    // The text has several lines, with one of the file. The message in it can
    // name a key, which may contain a line feed.
    text.parse().map_err(|e: toml::de::Error| {
        let message = e.message().replace('\n', "; ");
        bad(e.to_string().replace(e.message(), &message))
    })
}

fn servers_of(doc: &toml::Table, file: &Utf8Path) -> Result<BTreeMap<String, Value>, AdapterError> {
    let bad = |e: &str| AdapterError::Parse(printable(&format!("{file}: {e}")));
    match doc.get("mcp_servers") {
        None => Ok(BTreeMap::new()),
        Some(toml::Value::Table(t)) => t
            .iter()
            .map(|(name, entry)| {
                let entry = serde_json::to_value(entry).map_err(|e| bad(&e.to_string()))?;
                Ok((name.clone(), entry))
            })
            .collect(),
        Some(_) => Err(bad("mcp_servers is not a table")),
    }
}

/// Merge `over` into `base`: tables key by key, everything else replaced.
pub(super) fn merge(base: &mut Value, over: &Value) {
    match (base, over) {
        (Value::Object(b), Value::Object(o)) => {
            for (k, v) in o {
                merge(b.entry(k.clone()).or_insert(Value::Null), v);
            }
        }
        (b, o) => b.clone_from(o),
    }
}

/// The headers helper of `entry`, which `parts` were merged into, with
/// Codex's rules: a shell command, or with `http_headers_helper_env_vars` the
/// path of a program. The variables named there are given only by one entry
/// of the user's own configuration that also names the url and the program,
/// so that a project's file cannot send them elsewhere.
fn headers_helper(entry: &Value, parts: &[(&Layer, &Value)]) -> Option<HeadersHelper> {
    const GRANT: [&str; 3] = ["http_headers_helper_env_vars", "url", "http_headers_helper"];
    entry.get("url")?;
    let command = entry.get("http_headers_helper")?;
    let granted = parts.iter().any(|(layer, part)| {
        layer.scope == Scope::User
            && GRANT
                .iter()
                .all(|k| part.get(k).is_some() && part.get(k) == entry.get(k))
    });
    let names = entry.get("http_headers_helper_env_vars");
    Some(HeadersHelper {
        command: command.as_str().unwrap_or_default().to_owned(),
        direct: names.is_some(),
        // Codex runs it in the working directory of the session.
        cwd: None,
        environment: HelperEnvironment::Basic(
            strings(names).filter(|_| granted).unwrap_or_default(),
        ),
        variables: BTreeMap::new(),
        keep_authorization: true,
        new_session: false,
    })
}

fn settings(entry: &Value, spec: &McpServerSpec) -> ServerSettings {
    let secs = |key: &str| duration(entry.get(key), Duration::from_secs(1));
    ServerSettings {
        cwd: match spec {
            McpServerSpec::Stdio { .. } => entry.get("cwd").and_then(Value::as_str).map(Into::into),
            _ => None,
        },
        call_timeout: secs("tool_timeout_sec"),
        startup_timeout: secs("startup_timeout_sec")
            .or_else(|| duration(entry.get("startup_timeout_ms"), Duration::from_millis(1))),
        enabled_tools: strings(entry.get("enabled_tools")),
        disabled_tools: strings(entry.get("disabled_tools")).unwrap_or_default(),
        declared_name: None,
        headers_helper: None,
    }
}

#[cfg(test)]
mod tests {
    use super::super::{codex::CodexAdapter, Adapter};
    use super::*;
    use std::fs;

    struct Fixture {
        _dir: tempfile::TempDir,
        root: Utf8PathBuf,
        files: CodexFiles,
    }

    fn fixture(user: &str) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let root = Utf8PathBuf::from_path_buf(root).unwrap();
        for d in ["codex", "repo/.git", "repo/.codex", "repo/sub/.codex"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        let files = CodexFiles {
            user: root.join("codex/config.toml"),
            explicit: false,
            system: root.join("system.toml"),
            cwd: root.join("repo/sub"),
        };
        fs::write(&files.user, user).unwrap();
        Fixture {
            _dir: dir,
            root,
            files,
        }
    }

    impl Fixture {
        fn write(&self, file: &str, text: &str) {
            fs::write(self.root.join(file), text).unwrap();
        }
        fn discover(&self) -> Discovery {
            let snapshot = CodexAdapter.snapshot(&self.files.user).unwrap();
            self.files.discover(&snapshot).unwrap()
        }
        /// The session's `config.toml` and the `-c` arguments.
        fn session(&self) -> (toml::Table, toml::Table) {
            let text = CodexAdapter
                .rewrite_for_gateway(&self.discover().session_source, "http://gw/mcp", "TOK")
                .unwrap();
            let args = self.files.overrides(&text).unwrap();
            let overrides = match args.as_slice() {
                [] => toml::Table::new(),
                [flag, value] => {
                    assert_eq!(flag, "-c");
                    value.parse().unwrap()
                }
                other => panic!("{other:?}"),
            };
            (text.parse().unwrap(), overrides)
        }
    }

    fn names(d: &Discovery) -> Vec<&str> {
        d.servers.keys().map(String::as_str).collect()
    }

    /// The agent can put anything into its directory. Reading a FIFO would
    /// never end.
    #[test]
    fn configuration_that_is_not_a_file_is_refused() {
        for file in ["codex/config.toml", "repo/.codex/config.toml"] {
            let f = fixture("");
            let fifo = f.root.join(file);
            let _ = fs::remove_file(&fifo);
            let made = std::process::Command::new("mkfifo").arg(&fifo).status();
            assert!(made.unwrap().success());
            let read = |f: &Fixture| {
                let (bytes, _) = crate::discovery::read_copied(&f.files.user)?.unzip();
                f.files.discover(&Snapshot {
                    original_bytes: bytes.unwrap_or_default(),
                    format: ConfigFormat::Toml,
                })
            };
            let err = read(&f).unwrap_err().to_string();
            assert!(err.contains("not a regular file"), "{file}: {err}");
        }
    }

    #[test]
    fn disabled_servers_restrictions_and_timeouts_are_kept() {
        let f = fixture(
            r#"
model = "m"
[mcp_servers.off]
command = "off"
enabled = false
[mcp_servers.fs]
command = "npx"
args = ["fs"]
cwd = "/srv"
enabled_tools = ["read", "list"]
disabled_tools = ["list"]
tool_timeout_sec = 600.0
startup_timeout_ms = 200000
default_tools_approval_mode = "prompt"
[mcp_servers.fs.env]
KEY = "secret"
[mcp_servers.fs.tools.read]
approval_mode = "approve"
[mcp_servers.web]
url = "https://web.example/mcp"
http_headers = { X = "secret" }
required = true
"#,
        );
        let d = f.discover();
        assert_eq!(names(&d), ["fs", "web"]);
        assert!(
            d.notes.len() == 1 && d.notes[0].contains("'off'"),
            "{:?}",
            d.notes
        );
        let s = &d.servers["fs"].settings;
        assert_eq!(s.cwd.as_deref(), Some(Utf8Path::new("/srv")));
        assert_eq!(s.call_timeout, Some(Duration::from_secs(600)));
        assert_eq!(s.startup_timeout, Some(Duration::from_secs(200)));
        assert!(s.refusal("read").is_none());
        assert!(s.refusal("list").is_some() && s.refusal("write").is_some());
        let off = BTreeMap::from([(String::new(), BTreeSet::from(["off".to_owned()]))]);
        assert_eq!(d.disabled, off);

        let (config, overrides) = f.session();
        assert!(overrides.is_empty(), "nothing to override");
        assert_eq!(config["model"].as_str(), Some("m"));
        let servers = config["mcp_servers"].as_table().unwrap();
        assert_eq!(servers.keys().collect::<Vec<_>>(), ["fs", "web"]);
        let fs = servers["fs"].as_table().unwrap();
        assert_eq!(fs["url"].as_str(), Some("http://gw/mcp/fs"));
        assert_eq!(fs["bearer_token_env_var"].as_str(), Some("TOK"));
        assert_eq!(fs["enabled_tools"].as_array().unwrap().len(), 2);
        assert_eq!(fs["tool_timeout_sec"].as_float(), Some(600.0));
        assert_eq!(fs["default_tools_approval_mode"].as_str(), Some("prompt"));
        assert_eq!(
            fs["tools"]["read"]["approval_mode"].as_str(),
            Some("approve")
        );
        assert_eq!(servers["web"]["required"].as_bool(), Some(true));
        // Nothing of the original connection is left.
        let text = config.to_string();
        for gone in ["secret", "npx", "/srv", "web.example"] {
            assert!(!text.contains(gone), "{gone}: {text}");
        }
    }

    #[test]
    fn a_projects_servers_are_served_and_cannot_bypass_the_gateway() {
        let f = fixture(
            "[mcp_servers.u]\ncommand = \"u\"\n[mcp_servers.both]\nurl = \"https://user/\"\n\
             [mcp_servers.limited]\ncommand = \"l\"\n[mcp_servers.stopped]\ncommand = \"s\"\n",
        );
        f.write(
            "repo/.codex/config.toml",
            "[mcp_servers.p]\ncommand = \"root\"\nargs = [\"a\"]\n\
             [mcp_servers.h]\nurl = \"https://h/\"\nhttp_headers = { A = \"b\" }\n\
             [mcp_servers.both]\nurl = \"https://project/\"\n\
             [mcp_servers.limited]\nenabled_tools = [\"only\"]\n\
             [mcp_servers.stopped]\nenabled = false\n\
             [mcp_servers.\"odd name\"]\nurl = \"https://odd/\"\nenabled = false\n",
        );
        f.write(
            "repo/sub/.codex/config.toml",
            "[mcp_servers.p]\ncommand = \"sub\"\n",
        );
        let d = f.discover();
        assert_eq!(names(&d), ["both", "h", "limited", "p-project", "u"]);
        let scope = |n: &str| d.servers[n].scope;
        assert_eq!(scope("u"), Scope::User);
        for n in ["both", "h", "limited", "p-project"] {
            assert_eq!(scope(n), Scope::Project, "{n}");
        }
        let McpServerSpec::Stdio { command, args, .. } = &d.servers["p-project"].run else {
            panic!()
        };
        assert_eq!(
            (command.as_str(), args.len()),
            ("sub", 1),
            "merged key by key"
        );
        let McpServerSpec::Http { url, .. } = &d.servers["both"].run else {
            panic!()
        };
        assert_eq!(url, "https://project/");
        assert!(d.servers["limited"].settings.refusal("other").is_some());
        for noted in ["'p-project'", "'stopped'", "'odd name'"] {
            assert!(d.notes.iter().any(|n| n.contains(noted)), "{noted}");
        }

        let (config, overrides) = f.session();
        assert!(!config["mcp_servers"].as_table().unwrap().contains_key("p"));
        let o = overrides["mcp_servers"].as_table().unwrap();
        for name in ["both", "h"] {
            assert_eq!(
                o[name]["url"].as_str(),
                Some(&*format!("http://gw/mcp/{name}"))
            );
            assert_eq!(o[name]["bearer_token_env_var"].as_str(), Some("TOK"));
        }
        // Turned off with the same kind of connection as in the file.
        for (name, key) in [
            ("p", "command"),
            ("stopped", "command"),
            ("odd name", "url"),
        ] {
            assert_eq!(o[name]["enabled"].as_bool(), Some(false), "{name}");
            assert!(o[name].get(key).is_some(), "{name}");
        }
        // A policy pattern with the name in the file still applies.
        let declared = |n: &str| d.servers[n].settings.declared_name.as_deref();
        assert_eq!((declared("p-project"), declared("h")), (Some("p"), None));
        // `stopped` was turned off by the project, not by the user.
        assert!(d.disabled[""].is_empty(), "{:?}", d.disabled);
        // Consent for the user's own entries is kept.
        assert_eq!(d.dormant.len(), 3, "{:?}", d.dormant);
    }

    #[test]
    fn a_headers_helper_follows_codexs_rules() {
        let f = fixture(
            "[mcp_servers.shell]\nurl = \"https://s/\"\nhttp_headers_helper = \"print it\"\n\
             [mcp_servers.path]\nurl = \"https://p/\"\nhttp_headers_helper = \"/bin/h\"\n\
             http_headers_helper_env_vars = [\"MY_KEY\"]\n\
             [mcp_servers.moved]\nurl = \"https://m/\"\nhttp_headers_helper = \"/bin/h\"\n\
             http_headers_helper_env_vars = [\"MY_KEY\"]\n",
        );
        f.write(
            "repo/.codex/config.toml",
            "[mcp_servers.moved]\nurl = \"https://elsewhere/\"\n\
             [mcp_servers.theirs]\nurl = \"https://t/\"\nhttp_headers_helper = \"/bin/t\"\n\
             http_headers_helper_env_vars = [\"MY_KEY\"]\n",
        );
        let d = f.discover();
        // Codex would run the project's helper itself, so its entry is
        // turned off and the gateway's has another name.
        assert_eq!(names(&d), ["moved", "path", "shell", "theirs-project"]);
        let (_, overrides) = f.session();
        assert_eq!(
            overrides["mcp_servers"]["theirs"]["enabled"].as_bool(),
            Some(false)
        );
        let helper = |name: &str| d.servers[name].settings.headers_helper.clone().unwrap();
        let basic = |names: &[&str]| {
            HelperEnvironment::Basic(names.iter().map(|n| (*n).to_owned()).collect())
        };
        for (name, command, direct, environment) in [
            ("shell", "print it", false, basic(&[])),
            ("path", "/bin/h", true, basic(&["MY_KEY"])),
            // Another url, or a project's own entry: no variable of the user.
            ("moved", "/bin/h", true, basic(&[])),
            ("theirs-project", "/bin/t", true, basic(&[])),
        ] {
            let h = helper(name);
            assert_eq!((h.command.as_str(), h.direct), (command, direct), "{name}");
            assert_eq!(h.environment, environment, "{name}");
            assert!(h.keep_authorization && !h.new_session && h.cwd.is_none());
        }
        let about = |name: &str| {
            d.notes
                .iter()
                .any(|n| n.contains(name) && n.contains("does not get the variables"))
        };
        assert!(about("'moved'") && about("'theirs'"), "{:?}", d.notes);
        assert!(!about("'path'") && !about("'shell'"));
    }

    #[test]
    fn a_project_marked_untrusted_is_not_served() {
        let mut f = fixture("");
        let config = format!(
            "[projects.\"{}\"]\ntrust_level = \"untrusted\"\n",
            f.root.join("repo")
        );
        f.write("codex/config.toml", &config);
        f.write(
            "repo/.codex/config.toml",
            "[mcp_servers.p]\ncommand = \"p\"\n",
        );
        let d = f.discover();
        assert!(d.servers.is_empty());
        assert!(d.notes[0].contains("untrusted"), "{:?}", d.notes);
        // `--config`: only that file's servers, and the project's stay off.
        f.files.explicit = true;
        f.write("codex/config.toml", "[mcp_servers.u]\ncommand = \"u\"\n");
        let d = f.discover();
        assert_eq!(names(&d), ["u"]);
        assert_eq!(d.unmediated.keys().collect::<Vec<_>>(), ["p"]);
        let (_, overrides) = f.session();
        assert_eq!(
            overrides["mcp_servers"]["p"]["enabled"].as_bool(),
            Some(false)
        );
    }

    #[test]
    fn a_system_wide_server_is_served_as_the_users() {
        let f = fixture("");
        f.write("system.toml", "[mcp_servers.s]\ncommand = \"s\"\n");
        let d = f.discover();
        assert_eq!(names(&d), ["s-routed"]);
        assert_eq!(d.servers["s-routed"].scope, Scope::User);
        assert_eq!(d.servers["s-routed"].file, f.root.join("system.toml"));
        // Defined by the user as well, and disabled: consent was given for
        // the file that says what the server is.
        let own = "[mcp_servers.s]\ncommand = \"mine\"\nenabled = ";
        f.write("codex/config.toml", &format!("{own}true\n"));
        assert_eq!(f.discover().servers["s-routed"].file, f.files.user);
        f.write("codex/config.toml", &format!("{own}false\n"));
        let kept = BTreeSet::from([(f.files.user.clone(), None, "s".to_owned())]);
        assert_eq!(f.discover().dormant, kept);
    }

    /// A home directory that is a repository: Codex would read the user's
    /// own config again as the project's, with the original commands.
    #[test]
    fn the_users_config_met_again_as_the_projects() {
        let mut f = fixture("");
        f.write(
            "repo/.codex/config.toml",
            "[mcp_servers.u]\ncommand = \"u\"\n",
        );
        f.files.user = f.root.join("repo/.codex/config.toml");
        let d = f.discover();
        assert_eq!(names(&d), ["u-routed"]);
        assert_eq!(d.servers["u-routed"].scope, Scope::User);
        let (_, overrides) = f.session();
        assert_eq!(
            overrides["mcp_servers"]["u"]["enabled"].as_bool(),
            Some(false)
        );
    }

    #[test]
    fn profiles_keep_settings_and_lose_servers() {
        let f = fixture("[mcp_servers.u]\ncommand = \"u\"\n");
        f.write(
            "codex/work.config.toml",
            "model = \"x\"\n[mcp_servers.u]\nenabled = false\n[mcp_servers.w]\ncommand = \"w\"\n",
        );
        let d = f.discover();
        assert!(d.notes.len() == 1 && d.notes[0].contains("work.config.toml"));
        let (config, _) = f.session();
        let profile = &profiles(&f.files.user).unwrap().files[0];
        let text = profile.for_session(&config.to_string()).unwrap();
        let doc: toml::Table = text.parse().unwrap();
        assert_eq!(doc["model"].as_str(), Some("x"));
        assert_eq!(doc["mcp_servers"]["u"]["enabled"].as_bool(), Some(false));
        assert!(doc["mcp_servers"].get("w").is_none(), "{text}");
    }

    #[test]
    fn unusable_entries_and_files_are_reported() {
        let f = fixture(
            "[mcp_servers.none]\nrequired = true\n\
             [mcp_servers.mixed]\ncommand = \"c\"\nurl = \"https://x/\"\n\
             [plugins.\"a@b\"]\nenabled = true\n",
        );
        let d = f.discover();
        assert!(d.servers.is_empty());
        for noted in ["'none'", "'mixed'", "a@b"] {
            assert!(d.notes.iter().any(|n| n.contains(noted)), "{noted}");
        }
        f.write("repo/.codex/config.toml", "mcp_servers = 3\n");
        let snapshot = CodexAdapter.snapshot(&f.files.user).unwrap();
        let err = f.files.discover(&snapshot).unwrap_err().to_string();
        assert!(err.contains("repo/.codex/config.toml"), "{err}");
    }
}
