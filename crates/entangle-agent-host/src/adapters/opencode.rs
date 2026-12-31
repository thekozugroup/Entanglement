//! Adapter for OpenCode — reads `opencode.json` / `opencode.jsonc`.
//!
//! OpenCode's MCP schema (checked, like the list of files below, against
//! OpenCode 1.19.6 with `opencode debug config`):
//!
//! ```json
//! { "mcp": {
//!     "fs":  { "type": "local", "command": ["npx", "-y", "server-fs"],
//!              "environment": { "K": "v" }, "enabled": true },
//!     "web": { "type": "remote", "url": "https://example/mcp",
//!              "headers": { "K": "v" }, "enabled": true } } }
//! ```
//!
//! Strings may reference environment variables as `{env:VAR}`. The servers
//! may also stand one level deeper, in `mcp.servers`, with `disabled` in
//! place of `enabled`.
//!
//! OpenCode does not replace one config with another: it deep-merges every
//! config file it finds, lowest precedence first: the global directory
//! (`config.json`, `opencode.json`, `opencode.jsonc`), `$OPENCODE_CONFIG`,
//! the project's `opencode.json(c)` from the repository root to the working
//! directory, the `.opencode/opencode.json(c)` from the working directory to
//! the repository root, `~/.opencode/opencode.json(c)`,
//! `$OPENCODE_CONFIG_DIR/opencode.json(c)` and `$OPENCODE_CONFIG_CONTENT`.
//! An administrator's `/etc/opencode/opencode.json(c)` comes after all of
//! them and cannot be overridden. The session config handed over in `OPENCODE_CONFIG`
//! therefore cannot hide the user's own servers. Instead it carries an entry
//! under the **same name** for every server declared in any config OpenCode
//! merges, so each of the user's entries is overridden by a `remote` entry
//! pointing at the gateway (see [`OpenCodeAdapter`] for the files read).

use super::codex_files::merge;
use super::{
    gateway_route_url, Adapter, ConfigFormat, LaunchPlan, McpServerSpec, SandboxPaths, Snapshot,
};
use crate::control_files::{printable, Compare, ControlFile, Original};
use crate::discovery::{
    duration, env_dir, file_context, home, read_copied, read_named, read_optional, sent_env,
    Discovery, FoundServer, NamedFile, Scope, ServerSettings,
};
use crate::errors::AdapterError;
use camino::{Utf8Path, Utf8PathBuf};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// Global config files OpenCode reads from its config directory, the one
/// that [`Adapter::config_path`] prefers first.
const GLOBAL_FILES: [&str; 3] = ["opencode.json", "opencode.jsonc", "config.json"];

/// The config files of every other directory OpenCode reads, lowest
/// precedence first.
const FILES: [&str; 2] = ["opencode.json", "opencode.jsonc"];

/// The administrator's config directory.
const MANAGED_DIR: &str = "/etc/opencode";

/// Holds a whole config as text; OpenCode merges it over every file.
const INLINE_ENV: &str = "OPENCODE_CONFIG_CONTENT";

/// Adapter for the OpenCode AI coding agent.
///
/// By default the gateway serves the servers of every file OpenCode merges
/// (see the module documentation). With an explicit config file it serves
/// that file's only, and the session config turns off the others. A file
/// that exists but cannot be parsed is an error, so no server can stay
/// outside the gateway unnoticed.
#[derive(Clone, Debug, Default)]
pub struct OpenCodeAdapter {
    global_dir: Option<Utf8PathBuf>,
    project_dir: Option<Utf8PathBuf>,
}

impl OpenCodeAdapter {
    /// Adapter that reads OpenCode's global config from `global_dir` and
    /// starts the project config lookup at `project_dir`, instead of the
    /// global config directory and the current directory. Nothing else is
    /// read: no `~/.opencode` and no environment variable.
    pub fn with_dirs(
        global_dir: impl Into<Utf8PathBuf>,
        project_dir: impl Into<Utf8PathBuf>,
    ) -> Self {
        Self {
            global_dir: Some(global_dir.into()),
            project_dir: Some(project_dir.into()),
        }
    }

    fn global_dir(&self) -> Result<Utf8PathBuf, AdapterError> {
        if let Some(d) = &self.global_dir {
            return Ok(d.clone());
        }
        if let Some(x) = std::env::var_os("XDG_CONFIG_HOME").filter(|x| !x.is_empty()) {
            return Utf8PathBuf::from_path_buf(x.into())
                .map(|d| d.join("opencode"))
                .map_err(|p| {
                    AdapterError::Io(format!("non-UTF-8 XDG_CONFIG_HOME {}", p.display()))
                });
        }
        let home = std::env::var("HOME").map_err(|_| AdapterError::Io("HOME unset".into()))?;
        Ok(Utf8PathBuf::from(home).join(".config/opencode"))
    }

    fn project_dir(&self) -> Result<Utf8PathBuf, AdapterError> {
        if let Some(d) = &self.project_dir {
            return Ok(d.clone());
        }
        let cwd = std::env::current_dir().map_err(|e| AdapterError::Io(e.to_string()))?;
        Utf8PathBuf::from_path_buf(cwd)
            .map_err(|p| AdapterError::Io(format!("non-UTF-8 current directory {}", p.display())))
    }

    /// Whether the adapter was made with [`with_dirs`](Self::with_dirs).
    fn isolated(&self) -> bool {
        self.global_dir.is_some()
    }

    /// The user's directories besides the global one, with their files.
    fn user_dirs(&self) -> Result<Vec<Utf8PathBuf>, AdapterError> {
        if self.isolated() {
            return Ok(Vec::new());
        }
        let own = home().ok().map(|h| h.join(".opencode"));
        Ok(own
            .into_iter()
            .chain(env_dir("OPENCODE_CONFIG_DIR")?)
            .collect())
    }

    /// The file named by `$OPENCODE_CONFIG`.
    fn env_config(&self) -> Result<Option<Utf8PathBuf>, AdapterError> {
        if self.isolated() {
            return Ok(None);
        }
        env_dir("OPENCODE_CONFIG")
    }

    /// `$OPENCODE_CONFIG_CONTENT`.
    fn inline_config(&self) -> Option<String> {
        if self.isolated() {
            return None;
        }
        std::env::var(INLINE_ENV)
            .ok()
            .filter(|c| !c.trim().is_empty())
    }

    /// Every config file OpenCode merges, whether or not it exists, lowest
    /// precedence first.
    fn merged_config_files(&self) -> Result<Vec<(Utf8PathBuf, Scope)>, AdapterError> {
        let global = self.global_dir()?;
        let mut files: Vec<_> = ["config.json"]
            .iter()
            .chain(&FILES)
            .map(|f| (global.join(f), Scope::User))
            .collect();
        files.extend(self.env_config()?.map(|f| (f, Scope::User)));
        let user_dirs = self.user_dirs()?;
        let off = std::env::var("OPENCODE_DISABLE_PROJECT_CONFIG");
        if self.isolated() || !matches!(off.as_deref(), Ok("1" | "true")) {
            let cwd = self.project_dir()?;
            let mut dirs = Vec::new();
            for dir in cwd.ancestors() {
                dirs.push(dir);
                if dir.join(".git").exists() {
                    break;
                }
            }
            for dir in dirs.iter().rev() {
                files.extend(FILES.iter().map(|f| (dir.join(f), Scope::Project)));
            }
            for dir in dirs.iter().map(|d| d.join(".opencode")) {
                // The user's own, met on the way up from a directory in the
                // home directory, follows below.
                if !user_dirs.contains(&dir) {
                    files.extend(FILES.iter().map(|f| (dir.join(f), Scope::Project)));
                }
            }
        }
        for dir in user_dirs {
            files.extend(FILES.iter().map(|f| (dir.join(f), Scope::User)));
        }
        Ok(files)
    }

    /// The configs OpenCode merges that exist.
    fn layers(&self) -> Result<Vec<Layer>, AdapterError> {
        let mut out = Vec::new();
        for (file, scope) in self.merged_config_files()? {
            if let Some(bytes) = read_optional(&file)? {
                out.push(Layer::parse(file, scope, bytes)?);
            }
        }
        if let Some(text) = self.inline_config() {
            out.push(Layer::parse(
                format!("${INLINE_ENV}").into(),
                Scope::User,
                text.into(),
            )?);
        }
        Ok(out)
    }

    /// Server names declared in the merged config files, each with the
    /// first file declaring it.
    fn merged_server_names(&self) -> Result<BTreeMap<String, Utf8PathBuf>, AdapterError> {
        let mut names = BTreeMap::new();
        for layer in self.layers()? {
            for name in layer.servers.keys() {
                names
                    .entry(name.clone())
                    .or_insert_with(|| layer.file.clone());
            }
        }
        Ok(names)
    }

    /// The servers of every file OpenCode merges.
    fn discover_merged(&self) -> Result<Discovery, AdapterError> {
        let layers = self.layers()?;
        let mut merged: BTreeMap<&String, (Value, Vec<&Layer>)> = BTreeMap::new();
        for layer in &layers {
            for (name, entry) in &layer.servers {
                let (value, from) = merged
                    .entry(name)
                    .or_insert_with(|| (json!({}), Vec::new()));
                merge(value, entry);
                from.push(layer);
            }
        }
        let mut notes = Vec::new();
        let mut servers = BTreeMap::new();
        let mut dormant = BTreeSet::new();
        let mut disabled = BTreeSet::new();
        let mut mcp = Map::new();
        for (name, (mut entry, from)) in merged {
            let project = from.iter().rev().find(|l| l.scope == Scope::Project);
            let user = from.iter().rev().find(|l| l.scope == Scope::User);
            let enabled = from
                .iter()
                .rev()
                .filter(|l| l.scope == Scope::User)
                .find_map(|l| l.servers.get(name)?.get("enabled"));
            if enabled == Some(&Value::Bool(false)) {
                disabled.insert(name.clone());
            }
            let scope = project.map_or(Scope::User, |_| Scope::Project);
            let file = project.or(user).map(|l| l.file.clone()).unwrap_or_default();
            let found = found(name, &entry, scope, &file, &mut notes);
            if let Some(user) = user.filter(|_| found.is_none() || project.is_some()) {
                dormant.insert((user.file.clone(), None, name.clone()));
            }
            if found.is_none() {
                entry = json!({"type": "remote", "enabled": false});
            }
            mcp.insert(name.clone(), entry);
            servers.extend(found.map(|f| (name.clone(), f)));
        }
        if !self.isolated() {
            for file in FILES.iter().map(|f| Utf8Path::new(MANAGED_DIR).join(f)) {
                let Ok(Some(bytes)) = read_optional(&file) else {
                    continue;
                };
                let layer = Layer::parse(file, Scope::User, bytes)?;
                if !layer.servers.is_empty() {
                    let names: Vec<&str> = layer.servers.keys().map(String::as_str).collect();
                    notes.push(format!(
                        "the MCP servers in {} ({}) are started by OpenCode itself: a session \
                         cannot override that file, so they do not pass through the gateway, its \
                         policy or its audit",
                        layer.file,
                        names.join(", ")
                    ));
                }
            }
        }
        // `OPENCODE_CONFIG` points at the session config, so what the user's
        // own file of that variable holds has to be in it.
        let env_config = self.env_config()?.map(|f| read_copied(&f)).transpose()?;
        let (mut root, copied) = match env_config.flatten() {
            Some((bytes, copied)) => {
                let layer = Layer::parse(copied.path.clone(), Scope::User, bytes)?;
                (layer.root, Some(copied))
            }
            None => (json!({}), None),
        };
        if let Some(root) = root.as_object_mut() {
            root.insert("mcp".into(), Value::Object(mcp));
        }
        Ok(Discovery {
            servers,
            unmediated: BTreeMap::new(),
            notes,
            session_source: Snapshot {
                original_bytes: serde_json::to_vec(&root)
                    .map_err(|e| AdapterError::Parse(e.to_string()))?,
                format: ConfigFormat::Json,
            },
            copied,
            originals: layers
                .into_iter()
                .filter(|l| !l.file.as_str().starts_with('$'))
                .map(|l| Original::of(l.file, l.bytes))
                .collect(),
            dormant,
            disabled: BTreeMap::from([(String::new(), disabled)]),
        })
    }
}

/// One config OpenCode merges.
struct Layer {
    file: Utf8PathBuf,
    scope: Scope,
    root: Value,
    servers: Map<String, Value>,
    bytes: Vec<u8>,
}

impl Layer {
    fn parse(file: Utf8PathBuf, scope: Scope, bytes: Vec<u8>) -> Result<Self, AdapterError> {
        let bad = |e: String| AdapterError::Parse(printable(&format!("{file}: {e}")));
        let root = if bytes.iter().all(u8::is_ascii_whitespace) {
            json!({})
        } else {
            parse_jsonc(&bytes).map_err(bad)?
        };
        Ok(Self {
            servers: mcp_entries(&root).map_err(bad)?,
            root,
            file,
            scope,
            bytes,
        })
    }
}

/// The server `entry` declares, or a note that says why it is not served.
fn found(
    name: &str,
    entry: &Value,
    scope: Scope,
    file: &Utf8Path,
    notes: &mut Vec<String>,
) -> Option<FoundServer> {
    let Some(spec) = parse_entry(entry, &substitute_env) else {
        let why = if entry.get("enabled") == Some(&Value::Bool(false)) {
            "it is disabled"
        } else {
            "its entry is neither a valid local nor a valid remote server"
        };
        notes.push(format!(
            "MCP server '{name}' in {file} is not available in this session: {why}"
        ));
        return None;
    };
    for (what, present) in [
        (
            "logs in with OAuth",
            entry.get("oauth").is_some_and(Value::is_object),
        ),
        (
            "refers to a file (`{file:...}`)",
            entry.to_string().contains("{file:"),
        ),
    ] {
        if present {
            notes.push(format!(
                "MCP server '{name}' in {file} {what}, which the gateway does not do; the server \
                 may refuse its requests"
            ));
        }
    }
    let timeout = entry.get("timeout");
    let ms = |v: Option<&Value>| duration(v, Duration::from_millis(1));
    let part = |key: &str| ms(timeout.and_then(|t| t.get(key)));
    Some(FoundServer {
        // As written: a variable's value may be a secret and may change.
        declared: parse_entry(entry, &str::to_owned)?,
        sends_env: match spec {
            McpServerSpec::Http { .. } => sent_env(entry, true),
            _ => BTreeSet::new(),
        },
        settings: ServerSettings {
            cwd: match spec {
                McpServerSpec::Stdio { .. } => {
                    entry.get("cwd").and_then(Value::as_str).map(Into::into)
                }
                _ => None,
            },
            // A plain number is a limit OpenCode applies to each request of
            // its own; it matters here only when it is a longer one.
            call_timeout: part("execution")
                .or_else(|| ms(timeout).filter(|t| *t > Duration::from_secs(120))),
            startup_timeout: part("startup").or_else(|| ms(timeout)),
            ..ServerSettings::default()
        },
        run: spec,
        scope,
        file: file.to_owned(),
        section: None,
    })
}

/// The format of a config file, by its name.
fn format_of(path: &Utf8Path) -> ConfigFormat {
    if path.extension() == Some("jsonc") {
        ConfigFormat::Jsonc
    } else {
        ConfigFormat::Json
    }
}

impl Adapter for OpenCodeAdapter {
    fn name(&self) -> &'static str {
        "opencode"
    }

    /// Every global config file OpenCode reads.
    fn user_config_files(&self) -> Vec<Utf8PathBuf> {
        let mut files: Vec<_> = self
            .global_dir()
            .map(|d| GLOBAL_FILES.iter().map(|f| d.join(f)).collect())
            .unwrap_or_default();
        for dir in self.user_dirs().unwrap_or_default() {
            files.extend(FILES.iter().map(|f| dir.join(f)));
        }
        files
    }

    fn discover(&self, source: Option<NamedFile<'_>>) -> Result<Discovery, AdapterError> {
        let Some(named) = source else {
            return self.discover_merged();
        };
        let (original_bytes, copied) = read_named(named)?;
        let source = named.path;
        let snapshot = Snapshot {
            original_bytes,
            format: format_of(source),
        };
        let root = parse_root(&snapshot)?;
        let mut notes = Vec::new();
        let entries = mcp_entries(&root).map_err(AdapterError::Parse)?;
        let disabled = entries
            .iter()
            .filter(|(_, e)| e.get("enabled") == Some(&Value::Bool(false)))
            .map(|(name, _)| name.clone())
            .collect();
        let servers = entries
            .iter()
            .filter_map(|(name, entry)| {
                let server = found(name, entry, Scope::User, source, &mut notes)?;
                Some((name.clone(), server))
            })
            .collect();
        Ok(Discovery {
            servers,
            unmediated: self.unmediated_servers(&snapshot)?,
            notes,
            originals: vec![Original::of(
                source.to_owned(),
                snapshot.original_bytes.clone(),
            )],
            session_source: snapshot,
            copied,
            dormant: BTreeSet::new(),
            disabled: BTreeMap::from([(file_context(source), disabled)]),
        })
    }

    /// Every config OpenCode merges, and the directories next to them from
    /// which it loads code (plugins, tools) and agents with permissions.
    fn control_files(&self, _source: Option<&Utf8Path>) -> Vec<ControlFile> {
        let files = self.merged_config_files().unwrap_or_default();
        let mut dirs: Vec<Utf8PathBuf> = files
            .iter()
            .filter_map(|(f, _)| f.parent())
            .filter(|d| d.file_name() == Some(".opencode"))
            .map(Utf8Path::to_owned)
            .collect();
        dirs.extend(self.global_dir());
        dirs.extend(self.user_dirs().unwrap_or_default());
        dirs.sort();
        dirs.dedup();
        let mut out: Vec<ControlFile> = files
            .into_iter()
            .map(|(f, _)| ControlFile::settings(f))
            .collect();
        for dir in dirs {
            for (names, is_one) in [
                (
                    ["plugin", "plugins", "tool", "tools"].as_slice(),
                    (|n| {
                        [".js", ".ts", ".mjs", ".cjs", ".mts", ".cts"]
                            .iter()
                            .any(|e| n.ends_with(e))
                    }) as fn(&str) -> bool,
                ),
                (
                    &["agent", "agents", "command", "commands", "mode", "modes"],
                    |n| n.ends_with(".md"),
                ),
            ] {
                for name in names {
                    let compare = Compare::Contents;
                    out.extend(ControlFile::in_dir(&dir.join(name), 3, compare, is_one));
                }
            }
        }
        out
    }

    fn config_path(&self) -> Result<Utf8PathBuf, AdapterError> {
        let dir = self.global_dir()?;
        Ok(GLOBAL_FILES
            .iter()
            .map(|f| dir.join(f))
            .find(|p| p.exists())
            .unwrap_or_else(|| dir.join(GLOBAL_FILES[0])))
    }

    fn snapshot(&self, path: &Utf8PathBuf) -> Result<Snapshot, AdapterError> {
        let original_bytes = read_optional(path)?.unwrap_or_default();
        Ok(Snapshot {
            original_bytes,
            format: format_of(path),
        })
    }

    fn rewrite(
        &self,
        original: &Snapshot,
        gateway_url: &str,
        server_name: &str,
    ) -> Result<String, AdapterError> {
        let mut root = parse_root(original)?;
        let mcp = root
            .as_object_mut()
            .ok_or_else(|| AdapterError::Parse("root not an object".into()))?
            .entry("mcp")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| AdapterError::Parse("mcp not an object".into()))?;
        mcp.insert(
            server_name.into(),
            json!({"type": "remote", "url": gateway_url, "enabled": true}),
        );
        serde_json::to_string_pretty(&root).map_err(|e| AdapterError::Parse(e.to_string()))
    }

    fn restore(&self, path: &Utf8PathBuf, snap: &Snapshot) -> Result<(), AdapterError> {
        if snap.original_bytes.is_empty() {
            let _ = std::fs::remove_file(path);
            Ok(())
        } else {
            std::fs::write(path, &snap.original_bytes).map_err(|e| AdapterError::Io(e.to_string()))
        }
    }

    fn binary(&self) -> &'static str {
        "opencode"
    }

    fn servers(&self, snap: &Snapshot) -> Result<BTreeMap<String, McpServerSpec>, AdapterError> {
        let root = parse_root(snap)?;
        Ok(mcp_entries(&root)
            .map_err(AdapterError::Parse)?
            .iter()
            .filter_map(|(k, e)| parse_entry(e, &substitute_env).map(|s| (k.clone(), s)))
            .collect())
    }

    fn unmediated_servers(
        &self,
        original: &Snapshot,
    ) -> Result<BTreeMap<String, Utf8PathBuf>, AdapterError> {
        let root = parse_root(original)?;
        let own = mcp_entries(&root).map_err(AdapterError::Parse)?;
        let mut names = self.merged_server_names()?;
        names.retain(|name, _| !own.contains_key(name));
        Ok(names)
    }

    fn with_extra_server(&self, original: &Snapshot, name: &str) -> Result<Snapshot, AdapterError> {
        let mut root = parse_root(original)?;
        let mut mcp = mcp_entries(&root).map_err(AdapterError::Parse)?;
        // Placeholder: replaced by the gateway route in the rewrite, where
        // only servers the adapter reports (enabled ones) stay enabled.
        mcp.insert(
            name.to_owned(),
            json!({"type": "remote", "url": "http://127.0.0.1/", "enabled": true}),
        );
        root.as_object_mut()
            .ok_or_else(|| AdapterError::Parse("root not an object".into()))?
            .insert("mcp".into(), Value::Object(mcp));
        Ok(Snapshot {
            original_bytes: serde_json::to_vec(&root)
                .map_err(|e| AdapterError::Parse(e.to_string()))?,
            format: original.format,
        })
    }

    fn rewrite_for_gateway(
        &self,
        original: &Snapshot,
        gateway_base_url: &str,
        token_env: &str,
    ) -> Result<String, AdapterError> {
        let served = self.servers(original)?;
        let mut root = parse_root(original)?;
        let entries = mcp_entries(&root).map_err(AdapterError::Parse)?;
        let mut names: Vec<String> = entries.keys().cloned().collect();
        // Re-read the other configs now, as close to the agent's start as
        // possible, so a server added since `prepare` is still overridden.
        names.extend(self.merged_server_names()?.into_keys());
        let mut mcp = Map::new();
        for name in names {
            // Same key as the user's entry, so it overrides it in OpenCode's
            // deep merge. `type: remote` makes OpenCode use `url`; fields
            // this entry does not set (a local entry's `command`,
            // `environment`) may survive the merge but are not used for a
            // remote server. Only servers the gateway runs are enabled; the
            // others (disabled by the user, or declared in a config the
            // gateway does not run) still point at the gateway, which does
            // not serve them.
            let enabled = served.contains_key(&name);
            let mut entry = json!({
                "type": "remote",
                "url": gateway_route_url(gateway_base_url, &name),
                // OpenCode substitutes {env:VAR}: the token never hits disk.
                "headers": {"Authorization": format!("Bearer {{env:{token_env}}}")},
                "enabled": enabled,
            });
            // OpenCode's own limit for its requests. It does not merge the
            // file the entry comes from when that is the one of `--config`
            // or of `$OPENCODE_CONFIG`.
            if let Some(timeout) = entries.get(&name).and_then(|e| e.get("timeout")) {
                entry["timeout"] = timeout.clone();
            }
            mcp.insert(name, entry);
        }
        root.as_object_mut()
            .ok_or_else(|| AdapterError::Parse("root not an object".into()))?
            .insert("mcp".into(), Value::Object(mcp));
        serde_json::to_string_pretty(&root).map_err(|e| AdapterError::Parse(e.to_string()))
    }

    /// The user's config directories (read-only) and OpenCode's XDG data,
    /// cache and state directories (`~/.local/share/opencode`,
    /// `~/.cache/opencode`, `~/.local/state/opencode`). The three data
    /// locations are OpenCode's documented defaults, not verified against a
    /// live OpenCode here; `--sandbox-write` adds any other.
    fn sandbox_paths(&self) -> SandboxPaths {
        SandboxPaths {
            read_only: self
                .global_dir()
                .into_iter()
                .chain(self.user_dirs().unwrap_or_default())
                .collect(),
            read_write: SandboxPaths::under_home(&[
                ".local/share/opencode",
                ".cache/opencode",
                ".local/state/opencode",
            ]),
            session_dir_writable: false,
        }
    }

    /// OpenCode's own service and its list of models, and the two providers
    /// that need no further configuration. Assumption, not checked against a
    /// running OpenCode. Other providers need `[agent] allow_hosts`.
    fn api_hosts(&self) -> &'static [&'static str] {
        &[
            "opencode.ai:443",
            "models.dev:443",
            "api.anthropic.com:443",
            "api.openai.com:443",
        ]
    }

    fn durable_config_hint(&self) -> String {
        "~/.config/opencode/opencode.json or the project's opencode.json".to_owned()
    }

    fn launch_plan(
        &self,
        session_dir: &Utf8Path,
        _source: &Utf8Path,
        config_text: &str,
    ) -> Result<LaunchPlan, AdapterError> {
        let path = session_dir.join("opencode.json");
        std::fs::write(&path, config_text).map_err(|e| AdapterError::Io(e.to_string()))?;
        // OpenCode merges OPENCODE_CONFIG before the project's files and the
        // inline OPENCODE_CONFIG_CONTENT after them. The overrides are passed
        // in both: a version that does not know the inline variable ignores
        // it. The inline copy holds only the `mcp` section, so that the rest
        // of the user's config (which may hold provider keys) is not put in
        // the environment, and what the user's own variable holds.
        let session: Value = serde_json::from_str(config_text)
            .map_err(|e| AdapterError::Parse(format!("session config: {e}")))?;
        let mut inline = match self.inline_config() {
            Some(text) => parse_jsonc(text.as_bytes())
                .map_err(|e| AdapterError::Parse(format!("${INLINE_ENV}: {e}")))?,
            None => json!({}),
        };
        inline
            .as_object_mut()
            .ok_or_else(|| AdapterError::Parse(format!("${INLINE_ENV}: root not an object")))?
            .insert(
                "mcp".into(),
                session.get("mcp").cloned().unwrap_or_else(|| json!({})),
            );
        Ok(LaunchPlan {
            env: vec![
                ("OPENCODE_CONFIG".into(), path.to_string()),
                (INLINE_ENV.into(), inline.to_string()),
            ],
            config_path: path,
            args: Vec::new(),
        })
    }
}

/// Parse a snapshot (empty: an empty config).
fn parse_root(snap: &Snapshot) -> Result<Value, AdapterError> {
    if snap.original_bytes.is_empty() {
        return Ok(json!({}));
    }
    parse_jsonc(&snap.original_bytes).map_err(AdapterError::Parse)
}

/// The server entries of a config (empty when it has none), those of
/// `mcp.servers` in the form of direct ones, as OpenCode reads them.
fn mcp_entries(root: &Value) -> Result<Map<String, Value>, String> {
    let obj = root.as_object().ok_or("root not an object")?;
    let mut entries = match obj.get("mcp") {
        None | Some(Value::Null) => return Ok(Map::new()),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => return Err("mcp not an object".into()),
    };
    // A server that is itself called `servers` has a `type`.
    let nested = match entries.get("servers") {
        Some(Value::Object(m)) if !m.get("type").is_some_and(Value::is_string) => {
            entries.remove("servers")
        }
        _ => None,
    };
    if let Some(Value::Object(nested)) = nested {
        for (name, mut entry) in nested {
            if let Some(e) = entry.as_object_mut() {
                if let Some(Value::Bool(disabled)) = e.remove("disabled") {
                    e.insert("enabled".into(), Value::Bool(!disabled));
                }
            }
            entries.insert(name, entry);
        }
    }
    // `mcp.timeout` and other settings that are not servers.
    entries.retain(|_, v| v.is_object());
    Ok(entries)
}

/// Parse one `mcp.<name>` entry. `None` for a disabled entry or one that is
/// not a valid local or remote server (OpenCode would not start it either).
/// `text` is applied to every string: [`substitute_env`] for the server to
/// run, nothing for the declared one.
fn parse_entry(v: &Value, text: &dyn Fn(&str) -> String) -> Option<McpServerSpec> {
    let obj = v.as_object()?;
    if obj.get("enabled") == Some(&Value::Bool(false)) {
        return None;
    }
    match obj.get("type")?.as_str()? {
        "local" => {
            let mut parts = obj
                .get("command")?
                .as_array()?
                .iter()
                .map(|x| x.as_str().map(text))
                .collect::<Option<Vec<_>>>()?
                .into_iter();
            let command = parts.next()?;
            let mut env = BTreeMap::new();
            if let Some(Value::Object(m)) = obj.get("environment") {
                for (k, val) in m {
                    env.insert(k.clone(), text(val.as_str()?));
                }
            }
            Some(McpServerSpec::Stdio {
                command,
                args: parts.collect(),
                env,
            })
        }
        "remote" => {
            let mut headers = BTreeMap::new();
            if let Some(Value::Object(m)) = obj.get("headers") {
                for (k, val) in m {
                    headers.insert(k.clone(), text(val.as_str()?));
                }
            }
            Some(McpServerSpec::Http {
                url: text(obj.get("url")?.as_str()?),
                headers,
            })
        }
        _ => None,
    }
}

/// Replace each `{env:VAR}` with the variable's value (empty when unset), as
/// OpenCode does.
fn substitute_env(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find("{env:") {
        out.push_str(&rest[..i]);
        let after = &rest[i + "{env:".len()..];
        match after.find('}') {
            Some(j) if j > 0 => {
                out.push_str(&std::env::var(&after[..j]).unwrap_or_default());
                rest = &after[j + 1..];
            }
            _ => {
                out.push_str("{env:");
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Parse JSON with comments (`//`, `/* */`) and trailing commas, which
/// OpenCode accepts in its config files.
pub(crate) fn parse_jsonc(bytes: &[u8]) -> Result<Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    serde_json::from_str(&strip_jsonc(text)).map_err(|e| e.to_string())
}

/// Remove comments and trailing commas outside strings.
fn strip_jsonc(text: &str) -> String {
    // Pass 1: comments become whitespace (newlines kept for error positions).
    let mut plain = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    while let Some(c) = chars.next() {
        if in_string {
            plain.push(c);
            match c {
                '\\' => {
                    if let Some(n) = chars.next() {
                        plain.push(n);
                    }
                }
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match (c, chars.peek()) {
            ('"', _) => {
                in_string = true;
                plain.push(c);
            }
            ('/', Some('/')) => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        plain.push('\n');
                        break;
                    }
                }
            }
            ('/', Some('*')) => {
                chars.next();
                let mut prev = ' ';
                for n in chars.by_ref() {
                    if n == '\n' {
                        plain.push('\n');
                    }
                    if prev == '*' && n == '/' {
                        break;
                    }
                    prev = n;
                }
                plain.push(' ');
            }
            _ => plain.push(c),
        }
    }
    // Pass 2: drop a comma followed only by whitespace and `}` or `]`.
    let mut out = String::with_capacity(plain.len());
    let mut in_string = false;
    let mut escaped = false;
    for (i, c) in plain.char_indices() {
        if in_string {
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => in_string = false,
                _ => {}
            }
        } else if c == '"' {
            in_string = true;
        } else if c == ',' {
            let next = plain[i + 1..].chars().find(|n| !n.is_whitespace());
            if matches!(next, Some('}') | Some(']')) {
                continue;
            }
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write(file: &Utf8Path, v: Value) {
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, v.to_string()).unwrap();
    }

    #[test]
    fn every_merged_file_is_served_with_opencodes_precedence() {
        let dir = tempfile::tempdir().unwrap();
        let root = Utf8Path::from_path(dir.path()).unwrap();
        let (global, repo) = (root.join("global"), root.join("repo"));
        let sub = repo.join("sub");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir_all(&sub).unwrap();
        let local = |c: &str| json!({"type": "local", "command": [c]});
        write(
            &global.join("config.json"),
            json!({"mcp": {"g": local("low"), "x": local("low")}}),
        );
        write(
            &global.join("opencode.jsonc"),
            json!({"mcp": {"g": local("high"), "off": local("o")}}),
        );
        write(
            &repo.join("opencode.json"),
            json!({"mcp": {"p": local("root"), "off": {"enabled": false},
                           "x": {"environment": {"A": "b"}}}}),
        );
        write(
            &sub.join("opencode.json"),
            json!({"mcp": {"p": local("sub"), "d": local("direct")}}),
        );
        // The nested form, and a farther `.opencode` over a nearer one.
        write(
            &sub.join(".opencode/opencode.json"),
            json!({"mcp": {"timeout": 9, "servers": {
                "d": local("near"),
                "n": {"type": "remote", "url": "https://n/", "timeout": 300_000},
                "z": {"type": "local", "command": ["z"], "disabled": true}}}}),
        );
        write(
            &repo.join(".opencode/opencode.json"),
            json!({"mcp": {"d": local("far")}}),
        );
        let adapter = OpenCodeAdapter::with_dirs(&global, &sub);
        let d = adapter.discover(None).unwrap();
        let got: Vec<(&str, &str, Scope)> = d
            .servers
            .iter()
            .map(|(n, s)| match &s.run {
                McpServerSpec::Stdio { command, .. } => (n.as_str(), command.as_str(), s.scope),
                McpServerSpec::Http { url, .. } => (n.as_str(), url.as_str(), s.scope),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            got,
            [
                ("d", "far", Scope::Project),
                ("g", "high", Scope::User),
                ("n", "https://n/", Scope::Project),
                ("p", "sub", Scope::Project),
                // Changed by the project (an environment variable).
                ("x", "low", Scope::Project),
            ]
        );
        assert_eq!(
            d.servers["n"].settings.call_timeout,
            Some(Duration::from_secs(300))
        );
        assert_eq!(d.notes.len(), 2, "{:?}", d.notes);
        assert!(d.notes.iter().all(|n| n.contains("disabled")));
        let dormant: Vec<&str> = d.dormant.iter().map(|(_, _, n)| n.as_str()).collect();
        assert_eq!(dormant, ["x", "off"], "{:?}", d.dormant);

        let text = adapter
            .rewrite_for_gateway(&d.session_source, "http://gw/mcp", "TOK")
            .unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        let mcp = v["mcp"].as_object().unwrap();
        // `servers` is not taken for a server's name.
        let enabled: Vec<(&str, bool)> = mcp
            .iter()
            .map(|(n, e)| (n.as_str(), e["enabled"].as_bool().unwrap()))
            .collect();
        assert_eq!(
            enabled,
            [
                ("d", true),
                ("g", true),
                ("n", true),
                ("off", false),
                ("p", true),
                ("x", true),
                ("z", false)
            ]
        );
        assert!(!text.contains("https://n/"), "{text}");
        assert_eq!(v["mcp"]["n"]["timeout"], 300_000);
        // `off` is turned off by the project, not by the user.
        assert!(d.disabled[""].is_empty(), "{:?}", d.disabled);
    }

    /// What is shown, asked consent for and remembered holds the reference;
    /// only the gateway gets the value.
    #[test]
    fn references_are_substituted_only_in_what_the_gateway_runs() {
        std::env::set_var("ENTANGLE_TEST_OPENCODE_VAR", "s3cret");
        let dir = tempfile::tempdir().unwrap();
        let root = Utf8Path::from_path(dir.path()).unwrap();
        let file = root.join("mine.json");
        write(
            &file,
            json!({"mcp": {
                "l": {"type": "local", "command": ["g", "{env:ENTANGLE_TEST_OPENCODE_VAR}"],
                      "environment": {"T": "{env:ENTANGLE_TEST_OPENCODE_VAR}"}, "timeout": 60_000},
                "r": {"type": "remote", "url": "https://r/?k={env:ENTANGLE_TEST_OPENCODE_VAR}",
                      "headers": {"H": "{env:ENTANGLE_TEST_OTHER_VAR}"}},
                "off": {"type": "local", "command": ["o"], "enabled": false},
            }}),
        );
        let adapter = OpenCodeAdapter::with_dirs(root.join("g"), root.join("p"));
        let d = adapter
            .discover(Some(NamedFile {
                path: &file,
                special: false,
            }))
            .unwrap();
        let McpServerSpec::Stdio { args, env, .. } = &d.servers["l"].run else {
            panic!()
        };
        assert_eq!((args[0].as_str(), env["T"].as_str()), ("s3cret", "s3cret"));
        let McpServerSpec::Http { url, .. } = &d.servers["r"].run else {
            panic!()
        };
        assert_eq!(url, "https://r/?k=s3cret");
        let declared = format!("{:?}{:?}", d.servers["l"].declared, d.servers["r"].declared);
        assert!(!declared.contains("s3cret"), "{declared}");
        let sent: Vec<&str> = d.servers["r"]
            .sends_env
            .iter()
            .map(String::as_str)
            .collect();
        assert_eq!(
            sent,
            ["ENTANGLE_TEST_OPENCODE_VAR", "ENTANGLE_TEST_OTHER_VAR"]
        );
        assert!(d.servers["l"].sends_env.is_empty());
        assert!(d.disabled[file.as_str()].contains("off"));
        // OpenCode does not merge this file, so the session keeps the limit.
        let text = adapter
            .rewrite_for_gateway(&d.session_source, "http://gw/mcp", "TOK")
            .unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["mcp"]["l"]["timeout"], 60_000);
        assert_eq!(v["mcp"]["r"].get("timeout"), None);
    }

    #[test]
    fn strip_jsonc_handles_comments_trailing_commas_and_strings() {
        let text = r#"{
  // line comment with "quotes" and a , }
  "a": "x // not a comment, ]", /* block
  comment */ "b": [1, 2,],
  "c": "esc \" , }",
}"#;
        let v: Value = serde_json::from_str(&strip_jsonc(text)).unwrap();
        assert_eq!(
            v,
            json!({"a": "x // not a comment, ]", "b": [1, 2], "c": "esc \" , }"})
        );
    }

    #[test]
    fn substitute_env_replaces_known_and_empties_unknown() {
        let path = std::env::var("PATH").unwrap_or_default();
        assert_eq!(substitute_env("a{env:PATH}b"), format!("a{path}b"));
        assert_eq!(substitute_env("{env:ENTANGLE_SURELY_UNSET_VAR_X}z"), "z");
        assert_eq!(substitute_env("{env:}{env:open"), "{env:}{env:open");
    }
}
