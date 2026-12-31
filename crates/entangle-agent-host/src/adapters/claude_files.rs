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
//! are not merged. A session serves the `.mcp.json` files up to the
//! repository root only. Servers of plugins and claude.ai connectors have no
//! entry in these files: the session's `--strict-mcp-config` turns them off,
//! and a note names them.

use super::{parse_server_entry, ConfigFormat, McpServerSpec, Snapshot};
use crate::control_files::{Compare, ControlFile, Original};
use crate::discovery::{
    current_dir, duration, env_dir, home, read_copied, read_json, repository_dirs, Discovery,
    FoundServer, Scope, ServerSettings,
};
use crate::errors::AdapterError;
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
        let state_file = |path: &Utf8Path| ControlFile {
            path: path.to_owned(),
            compare: Compare::ClaudeState,
        };
        let mut originals = vec![Original::read(state_file(&self.state))];
        let mut found: BTreeMap<String, Entry> = BTreeMap::new();
        let mut dormant = BTreeSet::new();
        let mut add = |entries: Vec<(String, Entry)>| {
            for (name, entry) in entries {
                if let Some(hidden) = found.insert(name.clone(), entry) {
                    if hidden.scope == Scope::User {
                        dormant.insert((hidden.file, hidden.section, name));
                    }
                }
            }
        };

        // Lowest precedence first.
        add(entries(&state, &self.state, None, Scope::User)?);
        for dir in repository.iter().rev() {
            let file = dir.join(".mcp.json");
            let Some(v) = read_json(&file)? else { continue };
            originals.push(Original::read(ControlFile::settings(&file)));
            add(entries(&v, &file, None, Scope::Project)?);
        }
        let section = Some(format!("project {project}"));
        add(entries(&project_state, &self.state, section, Scope::User)?);

        // Claude Code also reads the files above the repository.
        for dir in self.cwd.ancestors().skip(repository.len()) {
            let file = dir.join(".mcp.json");
            let Ok(Some(v)) = read_json(&file) else {
                continue;
            };
            for (name, _) in entries(&v, &file, None, Scope::Project)? {
                notes.push(format!(
                    "MCP server '{name}' in {file} is not available in this session: the file is \
                     outside the project (use --config {file} for a session with that file's \
                     servers)"
                ));
            }
        }

        let rules = self.rules(&project_state)?;
        let mut servers = BTreeMap::new();
        let mut source = Map::new();
        for (name, entry) in found {
            let refused = match entry.found(&name, &mut notes) {
                Some(server) => match rules.refusal(&name, &server) {
                    None => {
                        source.insert(name.clone(), entry.value);
                        servers.insert(name, server);
                        continue;
                    }
                    Some(why) => why.to_owned(),
                },
                None => "its entry has neither a command nor a url".to_owned(),
            };
            notes.push(format!(
                "MCP server '{name}' in {} is not available in this session: {refused}",
                entry.file
            ));
            if entry.scope == Scope::User {
                dormant.insert((entry.file, entry.section, name));
            }
        }
        notes.extend(self.unrouted(&state));
        Ok(Discovery {
            servers,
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
        for file in [
            self.managed_settings.clone(),
            self.dir.join("settings.json"),
            self.cwd.join(".claude/settings.json"),
            self.cwd.join(".claude/settings.local.json"),
        ] {
            let Some(v) = read_json(&file)? else { continue };
            rules
                .disabled_project
                .extend(list(&v, "disabledMcpjsonServers").filter_map(name));
            rules.denied.extend(list(&v, "deniedMcpServers").cloned());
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
pub(crate) fn discover_file(file: &Utf8Path) -> Result<Discovery, AdapterError> {
    let (original_bytes, copied) = read_copied(file)?.unzip();
    let snapshot = Snapshot {
        original_bytes: original_bytes.unwrap_or_default(),
        format: ConfigFormat::Json,
    };
    let mut notes = Vec::new();
    let mut servers = BTreeMap::new();
    if !snapshot.original_bytes.is_empty() {
        let v: Value = serde_json::from_slice(&snapshot.original_bytes)
            .map_err(|e| AdapterError::Parse(e.to_string()))?;
        for (name, entry) in entries(&v, file, None, Scope::User).unwrap_or_default() {
            match entry.found(&name, &mut notes) {
                Some(s) => {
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
    })
}

/// One server entry as it stands in a file.
struct Entry {
    value: Value,
    file: Utf8PathBuf,
    section: Option<String>,
    scope: Scope,
}

impl Entry {
    fn found(&self, name: &str, notes: &mut Vec<String>) -> Option<FoundServer> {
        let declared = parse_server_entry(&self.value)?;
        for (key, what) in [
            ("headersHelper", "a headers helper"),
            ("oauth", "OAuth settings"),
        ] {
            if self.value.get(key).is_some() {
                notes.push(format!(
                    "MCP server '{name}' in {} has {what} (`{key}`), which the gateway does not \
                     use; if the server needs it, its requests will be refused",
                    self.file
                ));
            }
        }
        Some(FoundServer {
            run: expanded(&self.value, &declared),
            declared,
            settings: ServerSettings {
                call_timeout: duration(self.value.get("timeout"), Duration::from_millis(1)),
                ..ServerSettings::default()
            },
            scope: self.scope,
            file: self.file.clone(),
            section: self.section.clone(),
        })
    }
}

/// The `mcpServers` of `v`.
fn entries(
    v: &Value,
    file: &Utf8Path,
    section: Option<String>,
    scope: Scope,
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
                };
                (name.clone(), entry)
            })
            .collect()),
        Some(_) => Err(AdapterError::Parse(format!(
            "{file}: mcpServers is not an object"
        ))),
    }
}

/// The settings that turn servers off.
#[derive(Default)]
struct Rules {
    /// User and local servers, by name.
    disabled: BTreeSet<String>,
    /// `.mcp.json` servers, by name.
    disabled_project: BTreeSet<String>,
    /// `deniedMcpServers` entries. Claude Code sees only gateway URLs in a
    /// session, so the rules on commands and URLs are applied here.
    denied: Vec<Value>,
}

impl Rules {
    fn refusal(&self, name: &str, server: &FoundServer) -> Option<&'static str> {
        let disabled = match server.scope {
            Scope::User => &self.disabled,
            Scope::Project => &self.disabled_project,
        };
        if disabled.contains(name) {
            return Some("it is disabled in your Claude Code configuration");
        }
        self.denied
            .iter()
            .any(|rule| denies(rule, name, &server.run))
            .then_some("the setting `deniedMcpServers` forbids it")
    }
}

/// Whether one `deniedMcpServers` entry covers the server.
fn denies(rule: &Value, name: &str, spec: &McpServerSpec) -> bool {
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
/// not one.
fn main_repository(root: &Utf8Path) -> Option<Utf8PathBuf> {
    let text = std::fs::read_to_string(root.join(".git")).ok()?;
    let git_dir = root.join(text.strip_prefix("gitdir:")?.trim());
    let common = std::fs::read_to_string(git_dir.join("commondir")).ok()?;
    let common = std::fs::canonicalize(git_dir.join(common.trim())).ok()?;
    let common = Utf8PathBuf::from_path_buf(common).ok()?;
    (common.file_name() == Some(".git"))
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
            // concern it.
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
        assert_eq!(served, ["mcp", "okurl", "on"]);
        for name in ["off", "byname", "bycmd", "byurl", "p1", "p2"] {
            assert!(
                d.notes.iter().any(|n| n.contains(&format!("'{name}'"))),
                "{name}: {:?}",
                d.notes
            );
        }
        let text = String::from_utf8(d.session_source.original_bytes).unwrap();
        assert!(!text.contains("bad"), "{text}");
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
    }

    /// In a linked work tree Claude Code uses the main repository's section.
    #[test]
    fn a_linked_work_tree_uses_the_main_repositorys_section() {
        let mut f = fixture();
        f.state(json!({}), json!({"mcpServers": {"l": cmd("local")}}));
        let meta = f.root.join("work/repo/.git/worktrees/wt");
        fs::create_dir_all(&meta).unwrap();
        fs::write(meta.join("commondir"), "../..\n").unwrap();
        let wt = f.root.join("work/wt");
        fs::create_dir(&wt).unwrap();
        fs::write(wt.join(".git"), format!("gitdir: {meta}\n")).unwrap();
        f.files.cwd = wt;
        assert_eq!(f.files.discover().unwrap().servers.len(), 1);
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
