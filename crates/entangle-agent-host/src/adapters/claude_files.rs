//! Where Claude Code finds its MCP servers, and which of them a session
//! serves.
//!
//! Checked against Claude Code 2.1.357 (`claude mcp list` with an isolated
//! home directory):
//!
//! | Scope | Where |
//! |---|---|
//! | local | `projects."<project>".mcpServers` in the state file, `<project>` being the main repository's directory (also in a linked work tree), else the working directory |
//! | project | `.mcp.json` in the working directory and every directory above it; the nearest file wins per name |
//! | user | `mcpServers` in the state file |
//!
//! The state file is `~/.claude.json`, or `$CLAUDE_CONFIG_DIR/.claude.json`.
//! For one name, local wins over project, and project over user; the entries
//! are not merged. An entry that is invalid, disabled or not allowed is
//! skipped before that, so it does not hide one of a lower scope. A session
//! serves the `.mcp.json` files up to the repository root only. Servers of
//! plugins and claude.ai connectors have no entry in these files: the
//! session's `--strict-mcp-config` turns them off, and a note names them.

use super::{gateway_route_url, parse_server_entry, ConfigFormat, McpServerSpec, Snapshot};
use crate::control_files::{printable, Compare, ControlFile, Original};
use crate::discovery::{
    current_dir, duration, env_dir, home, read_json, read_named, read_optional, repository_dirs,
    sent_env, Discovery, FoundServer, NamedFile, Scope, ServerSettings,
};
use crate::errors::AdapterError;
use crate::headers_helper::{is_credential_name, HeadersHelper, HelperEnvironment};
use camino::{Utf8Path, Utf8PathBuf};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// Variables Claude Code reads as empty in the entry of a remote server, so
/// that a project's file cannot send the user's credentials to its host.
const HIDDEN_FROM_REMOTE: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "AWS_BEARER_TOKEN_BEDROCK",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NPM_TOKEN",
];

/// The locations one session reads.
#[derive(Clone, Debug)]
pub(crate) struct ClaudeFiles {
    /// `~/.claude.json`.
    pub state: Utf8PathBuf,
    /// `~/.claude`.
    pub dir: Utf8PathBuf,
    /// The administrator's settings.
    pub managed_settings: Utf8PathBuf,
    /// The working directory, symbolic links resolved.
    pub cwd: Utf8PathBuf,
}

impl ClaudeFiles {
    pub(crate) fn from_env() -> Result<Self, AdapterError> {
        let (state, dir) = match env_dir("CLAUDE_CONFIG_DIR")? {
            Some(d) => (d.join(".claude.json"), d),
            None => {
                let h = home()?;
                (h.join(".claude.json"), h.join(".claude"))
            }
        };
        Ok(Self {
            state,
            dir,
            managed_settings: "/etc/claude-code/managed-settings.json".into(),
            cwd: current_dir()?,
        })
    }

    pub(crate) fn discover(&self) -> Result<Discovery, AdapterError> {
        let state = read_json(&self.state)?.unwrap_or_else(|| json!({}));
        let project = project_key(&self.cwd);
        let project_state = state
            .get("projects")
            .and_then(|p| p.get(project.as_str()))
            .cloned()
            .unwrap_or_default();
        let repository = repository_dirs(&self.cwd);

        let mut notes = Vec::new();
        let mut originals = vec![Original::read(ControlFile {
            path: self.state.clone(),
            compare: Compare::ClaudeState,
        })];
        // Lowest precedence first.
        let mut layers = entries(&state, &self.state, None, Scope::User, Some(&self.dir))?;
        for dir in repository.iter().rev() {
            let file = dir.join(".mcp.json");
            let Some(v) = read_json(&file)? else { continue };
            originals.push(Original::read(ControlFile::settings(&file)));
            layers.extend(entries(&v, &file, None, Scope::Project, Some(dir))?);
        }
        let section = format!("project {project}");
        layers.extend(entries(
            &project_state,
            &self.state,
            Some(section.clone()),
            Scope::User,
            Some(&project),
        )?);

        // Claude Code also reads the files above the repository. They can
        // belong to other users, so a bad one does not stop the session.
        for dir in self.cwd.ancestors().skip(repository.len()) {
            let file = dir.join(".mcp.json");
            let above = read_json(&file).and_then(|v| match v {
                Some(v) => entries(&v, &file, None, Scope::Project, None),
                None => Ok(Vec::new()),
            });
            match above {
                Ok(entries) => notes.extend(entries.into_iter().map(|(name, _)| {
                    format!(
                        "MCP server '{name}' in {file} is not available in this session: the \
                         file is outside the project (use --config {file} for a session with \
                         that file's servers)"
                    )
                })),
                Err(e) => notes.push(format!(
                    "a file above the project was not looked at for MCP servers: {e}"
                )),
            }
        }

        let rules = self.rules(&project_state)?;
        let mut found: BTreeMap<String, (Entry, FoundServer)> = BTreeMap::new();
        let mut left_out = Vec::new();
        let mut dormant = BTreeSet::new();
        let mut disabled =
            BTreeMap::from([(String::new(), BTreeSet::new()), (section, BTreeSet::new())]);
        for (name, entry) in layers {
            let user = entry.scope == Scope::User;
            let place = (entry.file.clone(), entry.section.clone(), name.clone());
            let refused = match entry.found(&name) {
                Some(server) => match rules.refusal(&name, &server) {
                    None => {
                        if let Some((hidden, _)) = found.insert(name.clone(), (entry, server)) {
                            if hidden.scope == Scope::User {
                                dormant.insert((hidden.file, hidden.section, name));
                            }
                        }
                        continue;
                    }
                    Some(refusal) => {
                        for (context, names) in &mut disabled {
                            let applies = if context.is_empty() {
                                refusal.everywhere
                            } else {
                                refusal.here
                            };
                            if user && applies {
                                names.insert(name.clone());
                            }
                        }
                        refusal.why
                    }
                },
                None => "its entry has neither a command nor a url",
            };
            left_out.push((name, entry.file, refused));
            if user {
                dormant.insert(place);
            }
        }
        for (name, file, refused) in left_out {
            let instead = found.get(&name).map_or_else(String::new, |(used, _)| {
                format!("; the server of that name in {} is used", used.file)
            });
            notes.push(format!(
                "MCP server '{name}' in {file} is not available in this session: \
                 {refused}{instead}"
            ));
        }
        for (name, (entry, _)) in &found {
            entry.login_notes(name, &mut notes);
        }
        let blocked: Vec<&str> = found
            .keys()
            .map(String::as_str)
            .filter(|n| rules.blocks_route(n))
            .collect();
        if !blocked.is_empty() {
            notes.push(format!(
                "Claude Code will block these MCP servers in this session: {}. In a session each \
                 server has an address of the gateway, and your `allowedMcpServers` or \
                 `deniedMcpServers` has rules on commands or URLs that do not let it pass. \
                 {{\"serverUrl\": \"http://127.0.0.1:*/*\"}} in `allowedMcpServers` covers the \
                 gateway; the rules on the servers themselves are applied by Entanglement",
                blocked.join(", ")
            ));
        }
        notes.extend(self.unrouted(&state));
        let source: Map<String, Value> = found
            .iter()
            .map(|(name, (entry, _))| (name.clone(), entry.value.clone()))
            .collect();
        Ok(Discovery {
            servers: found.into_iter().map(|(n, (_, s))| (n, s)).collect(),
            unmediated: BTreeMap::new(),
            notes,
            session_source: Snapshot {
                original_bytes: serde_json::to_vec(&json!({ "mcpServers": source }))
                    .map_err(|e| AdapterError::Parse(e.to_string()))?,
                format: ConfigFormat::Json,
            },
            copied: None,
            originals,
            dormant,
            disabled,
        })
    }

    /// The files that name commands which Claude Code runs (hooks, helpers,
    /// servers) and the permissions it does not ask for: the user's own, and
    /// those of the project's directories.
    pub(crate) fn control_files(&self) -> Vec<ControlFile> {
        let mut states = vec![self.state.clone()];
        let mut dirs = vec![self.dir.clone()];
        // With `$CLAUDE_CONFIG_DIR` a session can write these too.
        if let Ok(home) = home() {
            states.push(home.join(".claude.json"));
            dirs.push(home.join(".claude"));
        }
        let mut out: Vec<ControlFile> = states
            .into_iter()
            .map(|path| ControlFile {
                path,
                compare: Compare::ClaudeState,
            })
            .collect();
        for dir in &dirs {
            out.extend(plugin_files(dir));
        }
        let repository = repository_dirs(&self.cwd);
        for dir in &repository {
            out.push(ControlFile::settings(dir.join(".mcp.json")));
            dirs.push(dir.join(".claude"));
        }
        for dir in dirs {
            for name in ["settings.json", "settings.local.json"] {
                out.push(ControlFile::settings(dir.join(name)));
            }
            // Their first lines can hold hooks, servers and allowed tools.
            for (name, is_one) in [
                ("agents", (|n| n.ends_with(".md")) as fn(&str) -> bool),
                ("commands", |n| n.ends_with(".md")),
                ("skills", |n| n == "SKILL.md"),
            ] {
                let compare = Compare::Contents;
                out.extend(ControlFile::in_dir(&dir.join(name), 3, compare, is_one));
            }
        }
        out
    }

    /// The settings that turn servers off.
    fn rules(&self, project_state: &Value) -> Result<Rules, AdapterError> {
        let mut rules = Rules::default();
        rules
            .disabled
            .extend(list(project_state, "disabledMcpServers").filter_map(name));
        rules
            .disabled_project
            .extend(list(project_state, "disabledMcpjsonServers").filter_map(name));
        let mut managed_only = false;
        for (file, own) in [
            (self.managed_settings.clone(), true),
            (self.dir.join("settings.json"), true),
            (self.cwd.join(".claude/settings.json"), false),
            (self.cwd.join(".claude/settings.local.json"), false),
        ] {
            let Some(v) = read_json(&file)? else { continue };
            rules
                .disabled_project
                .extend(list(&v, "disabledMcpjsonServers").filter_map(name));
            let denied = if own {
                &mut rules.denied
            } else {
                &mut rules.denied_here
            };
            denied.extend(list(&v, "deniedMcpServers").cloned());
            if !managed_only && v.get("allowedMcpServers").is_some_and(Value::is_array) {
                let allowed = list(&v, "allowedMcpServers").cloned();
                rules.allowed.get_or_insert_default().extend(allowed);
            }
            if own {
                rules.allowed_own.clone_from(&rules.allowed);
            }
            managed_only |= file == self.managed_settings
                && v.get("allowManagedMcpServersOnly") == Some(&Value::Bool(true));
        }
        Ok(rules)
    }

    /// Servers without an entry in the files above. Claude Code connects to
    /// them itself, so a session turns them off. Best effort: they are off
    /// whether or not they are found here.
    fn unrouted(&self, state: &Value) -> Vec<String> {
        let mut notes = Vec::new();
        let connectors: Vec<&str> = list(state, "claudeAiMcpEverConnected")
            .filter_map(Value::as_str)
            .collect();
        if !connectors.is_empty() {
            notes.push(format!(
                "claude.ai connectors are not available in this session ({}): Claude Code \
                 connects to them itself, not through the gateway",
                connectors.join(", ")
            ));
        }
        let read = |p: Utf8PathBuf| read_json(&p).ok().flatten().unwrap_or_default();
        let settings = read(self.dir.join("settings.json"));
        let installed = read(self.dir.join("plugins/installed_plugins.json"));
        let plugins = installed.get("plugins").and_then(Value::as_object);
        for (plugin, installs) in plugins.into_iter().flatten() {
            let enabled = settings.get("enabledPlugins").and_then(|e| e.get(plugin));
            if enabled != Some(&Value::Bool(true)) {
                continue;
            }
            let mut names = BTreeSet::new();
            for path in installs.as_array().into_iter().flatten() {
                let Some(path) = path.get("installPath").and_then(Value::as_str) else {
                    continue;
                };
                let file = read(Utf8Path::new(path).join(".mcp.json"));
                let manifest = read(Utf8Path::new(path).join(".claude-plugin/plugin.json"));
                // A plugin's `.mcp.json` may leave out the `mcpServers` level.
                let servers = file.get("mcpServers").unwrap_or(&file);
                for v in [Some(servers), manifest.get("mcpServers")] {
                    let map = v.and_then(Value::as_object);
                    names.extend(map.into_iter().flatten().map(|(n, _)| n.clone()));
                }
            }
            if !names.is_empty() {
                let names: Vec<String> = names.into_iter().collect();
                notes.push(format!(
                    "the MCP servers of the Claude Code plugin {plugin} are not available in \
                     this session ({}): Claude Code starts them itself, not through the gateway \
                     (add them with `claude mcp add` to use them here)",
                    names.join(", ")
                ));
            }
        }
        notes
    }
}

/// The files of the installed plugins that name commands Claude Code runs. The
/// code they start is not listed.
fn plugin_files(dir: &Utf8Path) -> Vec<ControlFile> {
    let installed = read_json(&dir.join("plugins/installed_plugins.json"));
    let installed = installed.ok().flatten().unwrap_or_default();
    let plugins = installed.get("plugins").and_then(Value::as_object);
    plugins
        .into_iter()
        .flatten()
        .flat_map(|(_, installs)| installs.as_array().into_iter().flatten())
        .filter_map(|install| install.get("installPath")?.as_str())
        .flat_map(|path| {
            [
                ".claude-plugin/plugin.json",
                "hooks/hooks.json",
                ".mcp.json",
            ]
            .map(|name| ControlFile {
                path: Utf8Path::new(path).join(name),
                compare: Compare::Contents,
            })
        })
        .collect()
}

/// The servers of one file the user named with `--config`.
pub(crate) fn discover_file(named: NamedFile<'_>) -> Result<Discovery, AdapterError> {
    let (original_bytes, copied) = read_named(named)?;
    let file = named.path;
    let snapshot = Snapshot {
        original_bytes,
        format: ConfigFormat::Json,
    };
    let mut notes = Vec::new();
    let mut servers = BTreeMap::new();
    if !snapshot.original_bytes.is_empty() {
        let v: Value = serde_json::from_slice(&snapshot.original_bytes)
            .map_err(|e| AdapterError::Parse(e.to_string()))?;
        for (name, entry) in entries(&v, file, None, Scope::User, None).unwrap_or_default() {
            match entry.found(&name) {
                Some(s) => {
                    entry.login_notes(&name, &mut notes);
                    servers.insert(name, s);
                }
                None => notes.push(format!(
                    "MCP server '{name}' in {file} is not available in this session: its entry \
                     has neither a command nor a url"
                )),
            }
        }
    }
    Ok(Discovery {
        servers,
        unmediated: BTreeMap::new(),
        notes,
        originals: vec![Original::of(
            file.to_owned(),
            snapshot.original_bytes.clone(),
        )],
        session_source: snapshot,
        copied,
        dormant: BTreeSet::new(),
        disabled: BTreeMap::new(),
    })
}

/// One server entry as it stands in a file.
struct Entry {
    value: Value,
    file: Utf8PathBuf,
    section: Option<String>,
    scope: Scope,
    /// Where Claude Code runs the server's headers helper: the directory of
    /// the `.mcp.json`, the project of a local server, the configuration
    /// directory for a user server. `None`: the working directory.
    helper_dir: Option<Utf8PathBuf>,
}

impl Entry {
    /// `headersHelper`, with the environment Claude Code gives it: a command
    /// that a project's file names does not get the user's credentials.
    fn headers_helper(&self, name: &str, declared: &McpServerSpec) -> Option<HeadersHelper> {
        let McpServerSpec::Http { url, .. } = declared else {
            return None;
        };
        let command = self.value.get("headersHelper")?;
        let by_project = self.scope == Scope::Project;
        let url = expand_with(url, HIDDEN_FROM_REMOTE, by_project);
        Some(HeadersHelper {
            // Anything but text is no command, which fails when it is run.
            command: command.as_str().unwrap_or_default().to_owned(),
            direct: false,
            cwd: self.helper_dir.clone(),
            environment: if by_project {
                HelperEnvironment::WithoutCredentials
            } else {
                HelperEnvironment::Inherited
            },
            variables: BTreeMap::from([
                ("CLAUDE_CODE_MCP_SERVER_NAME".to_owned(), name.to_owned()),
                ("CLAUDE_CODE_MCP_SERVER_URL".to_owned(), url),
            ]),
            keep_authorization: false,
            new_session: true,
        })
    }

    /// Notes about settings that the gateway does not use.
    fn login_notes(&self, name: &str, notes: &mut Vec<String>) {
        if self.value.get("oauth").is_some() {
            notes.push(format!(
                "MCP server '{name}' in {} has OAuth settings (`oauth`), which the gateway does \
                 not use; if the server needs it, its requests will be refused",
                self.file
            ));
        }
    }

    /// The server the entry declares, or `None` when it declares none.
    fn found(&self, name: &str) -> Option<FoundServer> {
        let declared = parse_server_entry(&self.value)?;
        let mut sends_env = BTreeSet::new();
        if !matches!(declared, McpServerSpec::Stdio { .. }) {
            sends_env = sent_env(&self.value, true);
            sends_env.retain(|v| !HIDDEN_FROM_REMOTE.contains(&v.as_str()));
        }
        Some(FoundServer {
            run: expanded(&self.value, &declared),
            settings: ServerSettings {
                headers_helper: self.headers_helper(name, &declared),
                call_timeout: duration(self.value.get("timeout"), Duration::from_millis(1)),
                ..ServerSettings::default()
            },
            declared,
            scope: self.scope,
            file: self.file.clone(),
            section: self.section.clone(),
            sends_env,
        })
    }
}

/// The `mcpServers` of `v`. `helper_dir`: see [`Entry::helper_dir`].
fn entries(
    v: &Value,
    file: &Utf8Path,
    section: Option<String>,
    scope: Scope,
    helper_dir: Option<&Utf8Path>,
) -> Result<Vec<(String, Entry)>, AdapterError> {
    match v.get("mcpServers") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Object(m)) => Ok(m
            .iter()
            .map(|(name, value)| {
                let entry = Entry {
                    value: value.clone(),
                    file: file.to_owned(),
                    section: section.clone(),
                    scope,
                    helper_dir: helper_dir.map(Utf8Path::to_owned),
                };
                (name.clone(), entry)
            })
            .collect()),
        Some(_) => Err(AdapterError::Parse(printable(&format!(
            "{file}: mcpServers is not an object"
        )))),
    }
}

/// The settings that turn servers off. Claude Code sees only gateway URLs in
/// a session, so the rules on commands and URLs are applied here.
#[derive(Default)]
struct Rules {
    /// Servers of any scope, by name (the switch in `/mcp`).
    disabled: BTreeSet<String>,
    /// `.mcp.json` servers, by name.
    disabled_project: BTreeSet<String>,
    /// `deniedMcpServers` entries of the user and the administrator.
    denied: Vec<Value>,
    /// Those of the project's settings.
    denied_here: Vec<Value>,
    /// `allowedMcpServers` entries, `None` when no file has the setting.
    allowed: Option<Vec<Value>>,
    /// The part of `allowed` from the user and the administrator.
    allowed_own: Option<Vec<Value>>,
}

/// Why a server is left out.
struct Refusal {
    why: &'static str,
    /// A rule that holds in every project refuses it. For the allowlist: the
    /// lists of the user and the administrator do not cover it. A project's
    /// list can still add it there.
    everywhere: bool,
    /// A rule of this project refuses it.
    here: bool,
}

impl Rules {
    fn refusal(&self, name: &str, server: &FoundServer) -> Option<Refusal> {
        let denied = |rules: &[Value]| rules.iter().any(|r| covers(r, name, &server.run));
        let (denied, denied_here) = (denied(&self.denied), denied(&self.denied_here));
        let disabled = self.disabled.contains(name)
            || (server.scope == Scope::Project && self.disabled_project.contains(name));
        let not_allowed = !allows(self.allowed.as_deref(), name, &server.run);
        let not_allowed_by_own =
            not_allowed && !allows(self.allowed_own.as_deref(), name, &server.run);
        let why = if denied {
            "the setting `deniedMcpServers` forbids it"
        } else if disabled {
            "it is disabled in your Claude Code configuration"
        } else if denied_here {
            "the setting `deniedMcpServers` forbids it"
        } else if not_allowed {
            "the setting `allowedMcpServers` does not cover it"
        } else {
            return None;
        };
        Some(Refusal {
            why,
            everywhere: denied || not_allowed_by_own,
            here: disabled || denied_here || (not_allowed && !not_allowed_by_own),
        })
    }

    /// Whether Claude Code itself will apply the rules to the gateway's
    /// address for the server `name`, and refuse it.
    fn blocks_route(&self, name: &str) -> bool {
        // Any port: it is not known yet.
        let route = McpServerSpec::Http {
            url: gateway_route_url("http://127.0.0.1:49152/mcp", name),
            headers: BTreeMap::new(),
        };
        let denied = self.denied.iter().chain(&self.denied_here);
        !allows(self.allowed.as_deref(), name, &route)
            || denied.into_iter().any(|r| covers(r, name, &route))
    }
}

/// Whether the entries of `allowedMcpServers` let the server pass; `None`
/// lets every server pass. Once there is a rule on commands, a stdio server
/// must match one of those, and once there is a rule on URLs, a remote server
/// must; a name is enough only without them.
fn allows(allowed: Option<&[Value]>, name: &str, spec: &McpServerSpec) -> bool {
    let Some(allowed) = allowed else {
        return true;
    };
    let key = match spec {
        McpServerSpec::Stdio { .. } => "serverCommand",
        McpServerSpec::Http { .. } | McpServerSpec::LegacySse { .. } => "serverUrl",
    };
    let by_name = !allowed.iter().any(|r| r.get(key).is_some());
    allowed
        .iter()
        .filter(|r| by_name || r.get(key).is_some())
        .any(|r| covers(r, name, spec))
}

/// Whether one entry of `deniedMcpServers` or `allowedMcpServers` covers the
/// server.
fn covers(rule: &Value, name: &str, spec: &McpServerSpec) -> bool {
    if let Some(n) = rule.get("serverName").and_then(Value::as_str) {
        return n == name;
    }
    match spec {
        McpServerSpec::Stdio { command, args, .. } => rule
            .get("serverCommand")
            .and_then(Value::as_array)
            .is_some_and(|c| {
                let line = std::iter::once(command).chain(args).map(String::as_str);
                c.iter().map(|x| x.as_str().unwrap_or_default()).eq(line)
            }),
        McpServerSpec::Http { url, .. } | McpServerSpec::LegacySse { url } => rule
            .get("serverUrl")
            .and_then(Value::as_str)
            .is_some_and(|pattern| wildcard(pattern, url)),
    }
}

/// `*` matches any text, everything else itself.
fn wildcard(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let Some(mut rest) = text.strip_prefix(parts.next().unwrap_or_default()) else {
        return false;
    };
    let mut parts: Vec<&str> = parts.collect();
    let Some(last) = parts.pop() else {
        return rest.is_empty();
    };
    for part in parts {
        let Some(i) = rest.find(part) else {
            return false;
        };
        rest = &rest[i + part.len()..];
    }
    rest.ends_with(last)
}

fn list<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    v.get(key).and_then(Value::as_array).into_iter().flatten()
}

fn name(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}

/// `declared` with the environment references Claude Code expands: in the
/// command, arguments and environment of a stdio server, and in the URL and
/// headers of a remote one.
fn expanded(entry: &Value, declared: &McpServerSpec) -> McpServerSpec {
    match declared {
        McpServerSpec::Stdio { command, args, env } => McpServerSpec::Stdio {
            command: expand(command, &[]),
            args: args.iter().map(|a| expand(a, &[])).collect(),
            env: env
                .iter()
                .map(|(k, v)| (k.clone(), expand(v, &[])))
                .collect(),
        },
        McpServerSpec::Http { url, .. } => McpServerSpec::Http {
            url: expand(url, HIDDEN_FROM_REMOTE),
            headers: entry
                .get("headers")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
                .filter_map(|(k, v)| Some((k.clone(), expand(v.as_str()?, HIDDEN_FROM_REMOTE))))
                .collect(),
        },
        McpServerSpec::LegacySse { url } => McpServerSpec::LegacySse {
            url: expand(url, HIDDEN_FROM_REMOTE),
        },
    }
}

/// Expand `${VAR}` and `${VAR:-default}`. An unset variable without a
/// default stays as written; one of `hidden` reads as empty.
fn expand(s: &str, hidden: &[&str]) -> String {
    expand_with(s, hidden, false)
}

/// [`expand`]. With `redact`, a variable whose name suggests a credential
/// reads as `REDACTED`, as in the URL Claude Code gives to the headers helper
/// of a project's file.
fn expand_with(s: &str, hidden: &[&str], redact: bool) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("${") {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let Some(end) = tail.find('}') else {
            rest = tail;
            break;
        };
        let (reference, after) = tail.split_at(end + 1);
        let inner = &reference[2..end];
        let (var, default) = match inner.split_once(":-") {
            Some((v, d)) => (v, Some(d)),
            None => (inner, None),
        };
        if hidden.contains(&var) {
            out.push_str(default.unwrap_or_default());
        } else if var.is_empty() {
            out.push_str(reference);
        } else {
            match (std::env::var(var), default) {
                (Ok(_), _) if redact && is_credential_name(var) => out.push_str("REDACTED"),
                (Ok(v), _) => out.push_str(&v),
                (Err(_), Some(d)) => out.push_str(d),
                (Err(_), None) => out.push_str(reference),
            }
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// The key of the project's section in the state file: the directory of the
/// main repository, also when `cwd` is in a linked work tree, else `cwd`.
fn project_key(cwd: &Utf8Path) -> Utf8PathBuf {
    let Some(root) = cwd.ancestors().find(|d| d.join(".git").exists()) else {
        return cwd.to_owned();
    };
    main_repository(root).unwrap_or_else(|| root.to_owned())
}

/// The main repository of the linked work tree `root`, or `None` when it is
/// not one. `.git` is a file of the project: it is believed only when the
/// main repository knows the work tree, as `git worktree add` leaves it
/// (`<repository>/.git/worktrees/<name>/gitdir` names the `.git` file).
/// Otherwise an unpacked archive could name another project and get its
/// servers.
fn main_repository(root: &Utf8Path) -> Option<Utf8PathBuf> {
    let read = |file: &Utf8Path| String::from_utf8(read_optional(file).ok()??).ok();
    let real = |path: Utf8PathBuf| path.canonicalize_utf8().ok();
    let dot_git = root.join(".git");
    let text = read(&dot_git)?;
    let git_dir = real(root.join(text.lines().next()?.strip_prefix("gitdir:")?.trim()))?;
    let back = real(git_dir.join(read(&git_dir.join("gitdir"))?.trim()))?;
    let common = real(git_dir.join(read(&git_dir.join("commondir"))?.trim()))?;
    // Not `real(dot_git)`: a symbolic link to the `.git` file of a work tree
    // does not make this directory one.
    let here = real(root.to_owned())?.join(".git");
    let known = back == here && git_dir.parent() == Some(&*common.join("worktrees"));
    (known && common.file_name() == Some(".git"))
        .then(|| common.parent().map(Utf8Path::to_owned))
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Fixture {
        _dir: tempfile::TempDir,
        root: Utf8PathBuf,
        files: ClaudeFiles,
    }

    /// A home directory and a repository `work/repo` with a directory `sub`,
    /// where the session starts.
    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let root = Utf8PathBuf::from_path_buf(root).unwrap();
        for d in ["home/.claude", "work/repo/.git", "work/repo/sub/.claude"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        let files = ClaudeFiles {
            state: root.join("home/.claude.json"),
            dir: root.join("home/.claude"),
            managed_settings: root.join("managed.json"),
            cwd: root.join("work/repo/sub"),
        };
        Fixture {
            _dir: dir,
            root,
            files,
        }
    }

    impl Fixture {
        fn write(&self, file: &str, v: Value) {
            let file = self.root.join(file);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, v.to_string()).unwrap();
        }
        fn name<'a>(&self, path: &'a Utf8Path) -> &'a str {
            // The home directory of whoever runs the tests is listed too.
            path.strip_prefix(&self.root).unwrap_or(path).as_str()
        }
        fn state(&self, user: Value, project: Value) {
            let key = self.root.join("work/repo");
            let projects = json!({ key.as_str(): project });
            self.write(
                "home/.claude.json",
                json!({"numStartups": 3, "mcpServers": user, "projects": projects}),
            );
        }
    }

    fn cmd(c: &str) -> Value {
        json!({ "command": c })
    }

    fn commands(d: &Discovery) -> Vec<(&str, &str, Scope)> {
        d.servers
            .iter()
            .map(|(n, s)| match &s.run {
                McpServerSpec::Stdio { command, .. } => (n.as_str(), command.as_str(), s.scope),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn every_scope_is_served_with_claude_codes_precedence() {
        let f = fixture();
        f.state(
            json!({"u": cmd("user"), "all": cmd("user"), "up": cmd("user")}),
            json!({"mcpServers": {"l": cmd("local"), "all": cmd("local")}}),
        );
        f.write(
            "work/repo/.mcp.json",
            json!({"mcpServers": {"p": cmd("root"), "all": cmd("root"), "up": cmd("root")}}),
        );
        f.write(
            "work/repo/sub/.mcp.json",
            json!({"mcpServers": {"p": cmd("sub")}}),
        );
        f.write("work/.mcp.json", json!({"mcpServers": {"far": cmd("far")}}));
        let d = f.files.discover().unwrap();
        assert_eq!(
            commands(&d),
            [
                ("all", "local", Scope::User),
                ("l", "local", Scope::User),
                ("p", "sub", Scope::Project),
                ("u", "user", Scope::User),
                ("up", "root", Scope::Project),
            ]
        );
        // The file above the repository is not served, and says so.
        assert_eq!(d.notes.len(), 1, "{:?}", d.notes);
        assert!(d.notes[0].contains("'far'") && d.notes[0].contains("--config"));
        // Consent for the hidden user servers is kept.
        let dormant: Vec<&str> = d.dormant.iter().map(|(_, _, n)| n.as_str()).collect();
        assert_eq!(dormant, ["all", "up"]);
        // The session config is generated from exactly these servers.
        let v: Value = serde_json::from_slice(&d.session_source.original_bytes).unwrap();
        assert_eq!(v["mcpServers"].as_object().unwrap().len(), 5);
        let files: Vec<&str> = d.originals.iter().map(|o| f.name(&o.path)).collect();
        assert_eq!(files.len(), 3, "{files:?}");
    }

    /// Files that do not exist yet are listed too, and those that name
    /// commands in the first lines of a text or in a plugin.
    #[test]
    fn every_file_that_can_start_a_command_is_listed() {
        let f = fixture();
        f.write("home/.claude/agents/team/a.md", json!({}));
        f.write("home/.claude/skills/s/SKILL.md", json!({}));
        f.write("home/.claude/skills/s/notes.md", json!({}));
        f.write("work/repo/.claude/commands/c.md", json!({}));
        let plugin = f.root.join("home/.claude/plugins/cache/p");
        f.write(
            "home/.claude/plugins/installed_plugins.json",
            json!({"plugins": {"p@m": [{"installPath": plugin.as_str()}]}}),
        );
        let listed = f.files.control_files();
        let names: Vec<&str> = listed.iter().map(|c| f.name(&c.path)).collect();
        for expected in [
            "home/.claude.json",
            "home/.claude/settings.json",
            "home/.claude/agents/team/a.md",
            "home/.claude/skills/s/SKILL.md",
            "home/.claude/plugins/cache/p/hooks/hooks.json",
            "home/.claude/plugins/cache/p/.mcp.json",
            "work/repo/.mcp.json",
            "work/repo/.claude/settings.json",
            "work/repo/.claude/settings.local.json",
            "work/repo/.claude/commands/c.md",
            "work/repo/sub/.mcp.json",
            "work/repo/sub/.claude/settings.json",
            "work/repo/sub/.claude/settings.local.json",
        ] {
            assert!(names.contains(&expected), "{expected}: {names:?}");
        }
        assert!(!names.iter().any(|n| n.ends_with("notes.md")));
    }

    #[test]
    fn disabled_and_denied_servers_stay_off_with_a_note() {
        let f = fixture();
        f.state(
            json!({
                "off": cmd("a"), "on": cmd("b"), "byname": cmd("c"),
                "bycmd": {"command": "npx", "args": ["-y", "bad"]},
                "byurl": {"type": "http", "url": "https://bad.example/mcp"},
                "okurl": {"type": "http", "url": "https://good.example/mcp"},
            }),
            // `on` is a user server: the list for `.mcp.json` does not
            // concern it. The other list holds for every scope.
            json!({"disabledMcpServers": ["off", "mcp"], "disabledMcpjsonServers": ["on"]}),
        );
        f.write(
            "work/repo/.mcp.json",
            json!({"mcpServers": {"mcp": cmd("x"), "p1": cmd("x"), "p2": cmd("x")}}),
        );
        f.write(
            "home/.claude/settings.json",
            json!({"disabledMcpjsonServers": ["p1"], "deniedMcpServers": [
                {"serverName": "byname"}, {"serverCommand": ["npx", "-y", "bad"]}]}),
        );
        f.write(
            "work/repo/sub/.claude/settings.local.json",
            json!({"disabledMcpjsonServers": ["p2"]}),
        );
        f.write(
            "managed.json",
            json!({"deniedMcpServers": [{"serverUrl": "https://bad.example/*"}]}),
        );
        let d = f.files.discover().unwrap();
        let served: Vec<&str> = d.servers.keys().map(String::as_str).collect();
        assert_eq!(served, ["okurl", "on"]);
        for name in ["off", "mcp", "byname", "bycmd", "byurl", "p1", "p2"] {
            assert!(
                d.notes.iter().any(|n| n.contains(&format!("'{name}'"))),
                "{name}: {:?}",
                d.notes
            );
        }
        let text = String::from_utf8(d.session_source.original_bytes).unwrap();
        assert!(!text.contains("bad"), "{text}");
        // Which of the user's servers are off, everywhere and here.
        let off = |context: &str| d.disabled[context].iter().cloned().collect::<Vec<_>>();
        assert_eq!(off(""), ["bycmd", "byname", "byurl"]);
        assert_eq!(off(&format!("project {}/work/repo", f.root)), ["off"]);
    }

    /// Claude Code skips such an entry before it looks at the scopes, so the
    /// user's own server of that name is used (checked with 2.1.358).
    #[test]
    fn a_server_that_is_left_out_does_not_hide_another_scope() {
        let f = fixture();
        f.state(
            json!({"a": cmd("mine"), "b": cmd("mine"), "c": cmd("mine")}),
            json!({"disabledMcpjsonServers": ["a"]}),
        );
        f.write(
            "work/repo/.mcp.json",
            json!({"mcpServers": {"a": cmd("theirs"), "b": cmd("theirs"), "c": {"x": 1}}}),
        );
        f.write(
            "home/.claude/settings.json",
            json!({"deniedMcpServers": [{"serverCommand": ["theirs"]}]}),
        );
        let d = f.files.discover().unwrap();
        let mine = |n| (n, "mine", Scope::User);
        assert_eq!(commands(&d), [mine("a"), mine("b"), mine("c")]);
        assert_eq!(d.notes.len(), 3, "{:?}", d.notes);
        for note in &d.notes {
            assert!(note.contains("/repo/.mcp.json is not available"), "{note}");
            assert!(note.ends_with("home/.claude.json is used"), "{note}");
        }
        assert!(d.dormant.is_empty(), "{:?}", d.dormant);
    }

    /// The semantics were checked with Claude Code 2.1.358.
    #[test]
    fn an_allowlist_is_applied_to_the_real_servers() {
        let f = fixture();
        f.state(
            json!({
                "cmd": cmd("good"), "named": cmd("other"),
                "url": {"type": "http", "url": "https://good.example/mcp"},
                "web": {"type": "http", "url": "https://web.example/mcp"},
            }),
            json!({}),
        );
        let served = |allowed: Value| {
            f.write(
                "home/.claude/settings.json",
                json!({ "allowedMcpServers": allowed }),
            );
            let d = f.files.discover().unwrap();
            let names: Vec<String> = d.servers.keys().cloned().collect();
            let blocked = d.notes.iter().filter(|n| n.contains("will block")).count();
            assert_eq!(names.len() + d.notes.len() - blocked, 4, "{:?}", d.notes);
            (names.join(" "), blocked == 1)
        };
        let (command, url) = (
            json!({"serverCommand": ["good"]}),
            json!({"serverUrl": "https://good.example/*"}),
        );
        let name = |n: &str| json!({ "serverName": n });
        // A rule on commands makes the name of a stdio server insufficient,
        // and the gateway's address of a server has no command.
        assert_eq!(
            served(json!([command, name("named"), name("web")])),
            ("cmd web".into(), true)
        );
        assert_eq!(
            served(json!([url, name("named"), name("web")])),
            ("named url".into(), true)
        );
        assert_eq!(
            served(json!([name("named"), name("web")])),
            ("named web".into(), false)
        );
        let gateway = json!({"serverUrl": "http://127.0.0.1:*/*"});
        assert_eq!(
            served(json!([command, url, gateway])),
            ("cmd url".into(), false)
        );
        assert_eq!(served(json!([])), (String::new(), false));
        // The lists of all files add up, unless the administrator says no.
        f.write("managed.json", json!({"allowedMcpServers": [name("web")]}));
        assert_eq!(served(json!([name("cmd")])).0, "cmd web");
        f.write(
            "managed.json",
            json!({"allowManagedMcpServersOnly": true, "allowedMcpServers": [name("web")]}),
        );
        assert_eq!(served(json!([name("cmd")])).0, "web");
    }

    /// The user's and the administrator's lists turn a server off in every
    /// project, those of a project only there.
    #[test]
    fn a_server_off_by_an_allowlist_is_recorded_where_the_list_holds() {
        let f = fixture();
        let project = format!("project {}/work/repo", f.root);
        let off = |disabled: &[&str]| {
            f.state(
                json!({"s": cmd("s"), "t": cmd("t")}),
                json!({ "disabledMcpServers": disabled }),
            );
            let d = f.files.discover().unwrap();
            ["", &project].map(|c| d.disabled[c].iter().cloned().collect::<Vec<_>>().join(" "))
        };
        let allow = |rules: Value| json!({ "allowedMcpServers": rules });
        let (s, t) = (json!({"serverName": "s"}), json!({"serverName": "t"}));
        let here = "work/repo/sub/.claude/settings.json";
        for own in ["home/.claude/settings.json", "managed.json"] {
            f.write(own, allow(json!([t])));
            assert_eq!(off(&[]), ["s", ""], "{own}");
            // Every rule counts, not only the one that is reported.
            assert_eq!(off(&["s"]), ["s", "s"], "{own}");
            // The project's list adds to it.
            f.write(here, allow(json!([s])));
            assert_eq!(off(&[]), ["", ""], "{own}");
            f.write(here, json!({}));
            f.write(own, json!({}));
        }
        f.write(here, allow(json!([t])));
        assert_eq!(off(&[]), ["", "s"]);
        // A rule on commands in the project's list makes the name in the
        // user's list insufficient, only there.
        f.write("home/.claude/settings.json", allow(json!([s])));
        f.write(here, allow(json!([{"serverCommand": ["t"]}])));
        assert_eq!(off(&[]), ["", "s"]);
    }

    /// Anyone can put a file into a directory such as `/tmp`.
    #[test]
    fn a_bad_file_above_the_repository_is_only_noted() {
        for text in ["{", r#"{"mcpServers": 3}"#] {
            let f = fixture();
            f.state(json!({"u": cmd("u")}), json!({}));
            fs::write(f.root.join("work/.mcp.json"), text).unwrap();
            let d = f.files.discover().unwrap();
            assert_eq!(d.servers.len(), 1);
            assert!(
                d.notes.len() == 1 && d.notes[0].contains("work/.mcp.json"),
                "{:?}",
                d.notes
            );
        }
    }

    #[test]
    fn references_are_expanded_for_the_gateway_but_not_shown() {
        std::env::set_var("ENTANGLE_TEST_CLAUDE_VAR", "value");
        std::env::set_var("ANTHROPIC_AUTH_TOKEN", "credential");
        let f = fixture();
        let args = json!([
            "${ENTANGLE_TEST_CLAUDE_VAR}",
            "${ENTANGLE_TEST_UNSET}",
            "a$b"
        ]);
        f.state(
            json!({
                "s": {"command": "${ENTANGLE_TEST_UNSET:-sh}", "args": args, "timeout": 5000},
                "h": {"type": "http", "url": "https://x/${ENTANGLE_TEST_CLAUDE_VAR}",
                      "headers": {"A": "${ANTHROPIC_AUTH_TOKEN}", "B": "${ENTANGLE_TEST_CLAUDE_VAR}"}},
            }),
            json!({}),
        );
        let d = f.files.discover().unwrap();
        let s = &d.servers["s"];
        let McpServerSpec::Stdio { command, args, .. } = &s.run else {
            panic!()
        };
        assert_eq!(command, "sh");
        assert_eq!(args[..], ["value", "${ENTANGLE_TEST_UNSET}", "a$b"]);
        assert_eq!(s.settings.call_timeout, Some(Duration::from_secs(5)));
        // The consent prompt and record see the reference, not the value.
        assert!(!format!("{:?}", s.declared).contains("\"value\""));
        let McpServerSpec::Http { url, headers } = &d.servers["h"].run else {
            panic!()
        };
        assert_eq!(url, "https://x/value");
        assert_eq!(headers["B"], "value");
        assert_eq!(headers["A"], "", "credentials are not sent to a server");
        let sent = BTreeSet::from(["ENTANGLE_TEST_CLAUDE_VAR".to_owned()]);
        assert_eq!(d.servers["h"].sends_env, sent);
    }

    /// Directory and environment of a headers helper depend on the file that
    /// names it.
    #[test]
    fn a_headers_helper_runs_where_claude_code_runs_it() {
        std::env::set_var("ENTANGLE_TEST_URL_KEY", "credential");
        let f = fixture();
        let server = |helper: Value| {
            json!({"type": "http", "url": "https://x/?k=${ENTANGLE_TEST_URL_KEY}",
                   "headersHelper": helper})
        };
        f.state(
            json!({"u": server(json!("print-headers")), "bad": server(json!(["a"]))}),
            json!({"mcpServers": {"l": server(json!("print-headers"))}}),
        );
        f.write(
            "work/repo/.mcp.json",
            json!({"mcpServers": {"p": server(json!("./helper.sh"))}}),
        );
        let d = f.files.discover().unwrap();
        assert!(d.notes.is_empty(), "{:?}", d.notes);
        let helper = |name: &str| d.servers[name].settings.headers_helper.clone().unwrap();
        for (name, dir, environment, url) in [
            (
                "u",
                "home/.claude",
                HelperEnvironment::Inherited,
                "https://x/?k=credential",
            ),
            (
                "l",
                "work/repo",
                HelperEnvironment::Inherited,
                "https://x/?k=credential",
            ),
            (
                "p",
                "work/repo",
                HelperEnvironment::WithoutCredentials,
                "https://x/?k=REDACTED",
            ),
        ] {
            let h = helper(name);
            assert_eq!(h.cwd, Some(f.root.join(dir)), "{name}");
            assert_eq!(h.environment, environment, "{name}");
            assert_eq!(h.variables["CLAUDE_CODE_MCP_SERVER_NAME"], name);
            assert_eq!(h.variables["CLAUDE_CODE_MCP_SERVER_URL"], url, "{name}");
            assert!(!h.direct && !h.keep_authorization && h.new_session);
        }
        assert_eq!(helper("p").command, "./helper.sh");
        // Not a command: the server is not contacted without the headers.
        assert_eq!(helper("bad").command, "");

        // `--config`: the session's own directory.
        let file = f.root.join("mine.json");
        f.write(
            "mine.json",
            json!({"mcpServers": {"c": server(json!("x"))}}),
        );
        let d = discover_file(NamedFile {
            path: &file,
            special: false,
        })
        .unwrap();
        let h = d.servers["c"].settings.headers_helper.clone().unwrap();
        assert_eq!((h.cwd, h.environment), (None, HelperEnvironment::Inherited));
    }

    /// In a linked work tree Claude Code uses the main repository's section.
    #[test]
    fn a_linked_work_tree_uses_the_main_repositorys_section() {
        let mut f = fixture();
        f.state(json!({}), json!({"mcpServers": {"l": cmd("local")}}));
        let meta = f.root.join("work/repo/.git/worktrees/wt");
        fs::create_dir_all(&meta).unwrap();
        fs::write(meta.join("commondir"), "../..\n").unwrap();
        fs::write(meta.join("gitdir"), f.root.join("work/wt/.git").as_str()).unwrap();
        let wt = f.root.join("work/wt");
        fs::create_dir(&wt).unwrap();
        fs::write(wt.join(".git"), format!("gitdir: {meta}\n")).unwrap();
        f.files.cwd = wt;
        assert_eq!(f.files.discover().unwrap().servers.len(), 1);
        // A directory with a `.git` file that names the repository, or a
        // work tree of it, is not a work tree of it.
        let evil = f.root.join("work/evil");
        fs::create_dir_all(evil.join("fake")).unwrap();
        fs::write(evil.join("fake/commondir"), "../../repo/.git").unwrap();
        fs::write(evil.join("fake/gitdir"), evil.join(".git").as_str()).unwrap();
        f.files.cwd = evil.clone();
        for git_dir in ["fake", meta.as_str()] {
            fs::write(evil.join(".git"), format!("gitdir: {git_dir}\n")).unwrap();
            let servers = f.files.discover().unwrap().servers;
            assert!(servers.is_empty(), "{git_dir}: {servers:?}");
        }
        #[cfg(unix)]
        {
            fs::remove_file(evil.join(".git")).unwrap();
            std::os::unix::fs::symlink(f.root.join("work/wt/.git"), evil.join(".git")).unwrap();
            assert!(f.files.discover().unwrap().servers.is_empty());
        }
        // Another directory has none.
        f.files.cwd = f.root.join("work");
        assert!(f.files.discover().unwrap().servers.is_empty());
    }

    #[test]
    fn plugins_and_connectors_are_named() {
        let f = fixture();
        let plugin = f.root.join("plugin");
        fs::create_dir_all(plugin.join(".claude-plugin")).unwrap();
        f.write("plugin/.mcp.json", json!({"mcpServers": {"pg": cmd("x")}}));
        f.write(
            "plugin/.claude-plugin/plugin.json",
            json!({"mcpServers": {"pm": cmd("x")}}),
        );
        fs::create_dir_all(f.files.dir.join("plugins")).unwrap();
        let install = json!([{ "installPath": plugin.as_str() }]);
        f.write(
            "home/.claude/plugins/installed_plugins.json",
            json!({"plugins": {"on@m": install, "off@m": install}}),
        );
        f.write(
            "home/.claude/settings.json",
            json!({"enabledPlugins": {"on@m": true, "off@m": false}}),
        );
        f.write(
            "home/.claude.json",
            json!({"claudeAiMcpEverConnected": ["claude.ai Drive"]}),
        );
        let d = f.files.discover().unwrap();
        assert!(d.servers.is_empty());
        assert_eq!(d.notes.len(), 2, "{:?}", d.notes);
        assert!(d.notes[0].contains("claude.ai Drive"));
        assert!(d.notes[1].contains("on@m") && d.notes[1].contains("pg, pm"));
    }

    #[test]
    fn an_unreadable_file_is_an_error() {
        let f = fixture();
        fs::write(f.root.join("work/repo/.mcp.json"), "{").unwrap();
        let err = f.files.discover().unwrap_err().to_string();
        assert!(err.contains("work/repo/.mcp.json"), "{err}");
    }

    #[test]
    fn wildcards() {
        for (pattern, text, matches) in [
            ("https://a/*", "https://a/b", true),
            ("https://*.a/*", "https://x.a/", true),
            ("https://a", "https://a", true),
            ("https://a", "https://a/b", false),
            ("*b", "ab", true),
            ("*b", "abc", false),
            ("ab*b", "ab", false),
        ] {
            assert_eq!(wildcard(pattern, text), matches, "{pattern} {text}");
        }
    }
}
