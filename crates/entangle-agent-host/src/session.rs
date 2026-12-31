//! [`AgentSession`] — owns the per-session MCP config and its cleanup.
//!
//! Spec §8.3: the user's own agent config is **never modified**. A session
//! snapshots it (read-only), extracts the declared MCP servers (which the
//! gateway launches itself), writes a rewritten config under a session
//! directory, and tells the caller how to launch the agent against it
//! ([`LaunchPlan`]). Cleanup removes the session directory and verifies the
//! original is unchanged.

use crate::{
    adapters::{find_adapter, Adapter, LaunchPlan, McpServerSpec},
    discovery::{Discovery, FoundServer, Scope, ServerSettings},
    errors::{AdapterError, SessionError},
};
use camino::{Utf8Path, Utf8PathBuf};
use std::collections::BTreeMap;

/// A live agent-host session.
///
/// Two phases, because the gateway needs the server list before it can bind
/// and the rewritten config needs the gateway's port:
/// [`prepare`](Self::prepare) (read-only) then [`activate`](Self::activate).
pub struct AgentSession {
    adapter: Box<dyn Adapter>,
    source_path: Utf8PathBuf,
    /// What was found. Its `session_source` also gets a placeholder entry
    /// for each of the gateway's built-in servers.
    found: Discovery,
    /// The declared form of `found.servers`.
    servers: BTreeMap<String, McpServerSpec>,
    /// The caller named the config file (`--config`).
    explicit_source: bool,
    /// The session directory handed to [`activate`](Self::activate). Recorded
    /// before any filesystem work so that a failed activation, a second
    /// activation, [`cleanup`](Self::cleanup) and [`Drop`] all remove it.
    session_dir: Option<Utf8PathBuf>,
    active: Option<LaunchPlan>,
    finished: bool,
    builtin_servers: Vec<String>,
}

impl AgentSession {
    /// Read `agent_name`'s configuration and extract its MCP servers.
    ///
    /// `source` names one config file to use instead of every file the agent
    /// reads by default.
    pub fn prepare(agent_name: &str, source: Option<&Utf8Path>) -> Result<Self, SessionError> {
        let adapter = find_adapter(agent_name)
            .ok_or_else(|| SessionError::UnknownAgent(agent_name.into()))?;
        Self::with_adapter(adapter, source)
    }

    /// Like [`prepare`](Self::prepare), with an explicit adapter instead of
    /// one looked up by name in the [registry](crate::registry).
    pub fn with_adapter(
        adapter: Box<dyn Adapter>,
        source: Option<&Utf8Path>,
    ) -> Result<Self, SessionError> {
        let source_path = match source {
            Some(p) => p.to_path_buf(),
            None => adapter.config_path()?,
        };
        let found = adapter.discover(source)?;
        let servers = found
            .servers
            .iter()
            .map(|(n, s)| (n.clone(), s.declared.clone()))
            .collect();
        Ok(Self {
            adapter,
            source_path,
            found,
            servers,
            explicit_source: source.is_some(),
            session_dir: None,
            active: None,
            finished: false,
            builtin_servers: Vec::new(),
        })
    }

    /// Give the session config a route for a server the gateway implements
    /// itself (e.g. the built-in `entangle` capability server), next to the
    /// user's own servers. Call before [`activate`](Self::activate) and
    /// register the same name with
    /// [`Gateway::with_builtin_server`](crate::Gateway::with_builtin_server).
    ///
    /// Refused with `ENTANGLE-E0687` when the user's config (or another
    /// config the agent merges) already declares a server of that name.
    pub fn add_builtin_server(&mut self, name: &str) -> Result<(), SessionError> {
        if self.servers.contains_key(name)
            || self.found.unmediated.contains_key(name)
            || self.builtin_servers.iter().any(|n| n == name)
        {
            return Err(SessionError::BuiltinNameTaken(name.to_owned()));
        }
        self.found.session_source = self
            .adapter
            .with_extra_server(&self.found.session_source, name)?;
        self.builtin_servers.push(name.to_owned());
        Ok(())
    }

    /// The built-in servers added with
    /// [`add_builtin_server`](Self::add_builtin_server).
    pub fn builtin_servers(&self) -> &[String] {
        &self.builtin_servers
    }

    /// Write the session-scoped config under `session_dir` pointing every
    /// server at `<gateway_base_url>/<name>`.
    ///
    /// `token_env` is the environment variable that carries the bearer token.
    ///
    /// `session_dir` must not exist yet: it is created with mode `0700`
    /// (missing parents too) so other users cannot list or read the session
    /// config. An existing directory is refused, so the session never takes
    /// over (and later deletes) a directory it did not create.
    ///
    /// The session owns the directory it created: if activation fails it is
    /// removed before the error is returned, and otherwise
    /// [`cleanup`](Self::cleanup) or [`Drop`] removes it. Activating again
    /// replaces the previous activation and removes its directory first.
    pub fn activate(
        &mut self,
        session_dir: &Utf8Path,
        gateway_base_url: &str,
        token_env: &str,
    ) -> Result<&LaunchPlan, SessionError> {
        self.active = None;
        self.remove_session_dir();
        let text = self.adapter.rewrite_for_gateway(
            &self.found.session_source,
            gateway_base_url,
            token_env,
        )?;
        create_private_dir(session_dir)?;
        self.session_dir = Some(session_dir.to_path_buf());
        let plan = match self
            .adapter
            .launch_plan(session_dir, &self.source_path, &text)
        {
            Ok(plan) => plan,
            Err(e) => {
                self.remove_session_dir();
                return Err(e.into());
            }
        };
        tracing::debug!(
            agent = self.adapter.name(),
            config = %plan.config_path,
            servers = self.servers.len(),
            "agent-host session activated"
        );
        Ok(self.active.insert(plan))
    }

    /// The name of the agent this session manages.
    pub fn agent(&self) -> &str {
        self.adapter.name()
    }

    /// What the agent needs to reach inside the OS sandbox (see
    /// [`Adapter::sandbox_paths`]).
    pub fn sandbox_paths(&self) -> crate::adapters::SandboxPaths {
        self.adapter.sandbox_paths()
    }

    /// The durable config file to edit to add an MCP server (see
    /// [`Adapter::durable_config_hint`]). When the session was prepared
    /// from an explicit file, that file.
    pub fn durable_config_hint(&self) -> String {
        if self.explicit_source {
            self.source_path.to_string()
        } else {
            self.adapter.durable_config_hint()
        }
    }

    /// Executable name of the agent.
    pub fn binary(&self) -> &str {
        self.adapter.binary()
    }

    /// The user's own config file, or the one named explicitly (read-only).
    pub fn source_path(&self) -> &Utf8Path {
        &self.source_path
    }

    /// The MCP servers of the session, as they are declared.
    pub fn servers(&self) -> &BTreeMap<String, McpServerSpec> {
        &self.servers
    }

    /// The same servers in the form the gateway runs, environment references
    /// expanded, for [`Gateway::with_servers`](crate::Gateway::with_servers).
    pub fn gateway_servers(&self) -> BTreeMap<String, McpServerSpec> {
        self.found
            .servers
            .iter()
            .map(|(n, s)| (n.clone(), s.run.clone()))
            .collect()
    }

    /// Their settings, for
    /// [`Gateway::with_server_settings`](crate::Gateway::with_server_settings).
    pub fn server_settings(&self) -> BTreeMap<String, ServerSettings> {
        self.found
            .servers
            .iter()
            .map(|(n, s)| (n.clone(), s.settings.clone()))
            .collect()
    }

    /// Everything that was found in the agent's configuration.
    pub fn discovery(&self) -> &Discovery {
        &self.found
    }

    fn project_servers(&self) -> impl Iterator<Item = (&str, &FoundServer)> {
        self.found
            .servers
            .iter()
            .filter(|(_, s)| s.scope == Scope::Project)
            .map(|(n, s)| (n.as_str(), s))
    }

    /// The stdio servers that a file of the project declares (e.g. Claude
    /// Code's `.mcp.json`), as opposed to the user's own files. These are
    /// commands that came with the repository; the gateway runs them when
    /// the agent first connects, so the caller must get the user's consent
    /// before starting the gateway with them (spec §11). Empty when the
    /// config was named explicitly.
    pub fn project_stdio_servers(&self) -> BTreeMap<&str, &FoundServer> {
        self.project_servers()
            .filter(|(_, s)| matches!(s.declared, McpServerSpec::Stdio { .. }))
            .collect()
    }

    /// The project config's remote (HTTP) servers, with or without headers.
    /// Each is a host chosen by whoever wrote the repository: the gateway
    /// connects to it when the agent first does, and its tool descriptions
    /// and results reach the model, which can send it repository content as
    /// tool arguments. The agent would ask before using a project's servers,
    /// but in a session it only sees gateway URLs, so the caller must get
    /// the user's consent for these too. Headers make it worse: the gateway
    /// expands environment references in them (`${VAR}`, `env_http_headers`,
    /// `bearer_token_env_var`) and sends the values to that host. Legacy SSE
    /// servers are not listed: the gateway refuses them without contact.
    /// Empty when the config was named explicitly.
    pub fn project_http_servers(&self) -> BTreeMap<&str, &FoundServer> {
        self.project_servers()
            .filter(|(_, s)| matches!(s.declared, McpServerSpec::Http { .. }))
            .collect()
    }

    /// With an explicit config file: servers the agent would also load from
    /// its other configs, mapped to the declaring file. The session config
    /// overrides them so they cannot bypass the gateway, and the gateway does
    /// not run them, so they are unavailable in the session.
    pub fn unmediated_servers(&self) -> &BTreeMap<String, Utf8PathBuf> {
        &self.found.unmediated
    }

    /// The user's MCP configuration as it was when the session was prepared,
    /// as JSON text to keep next to the session (spec §8.3 item 2): each
    /// file that was read, and its text. Of a file the agent keeps its own
    /// state in, only the MCP sections. May hold credentials.
    pub fn original_config(&self) -> Result<Vec<u8>, SessionError> {
        let files: Vec<serde_json::Value> = self
            .found
            .originals
            .iter()
            .map(|o| {
                serde_json::json!({
                    "path": o.path.as_str(),
                    "mcp_sections_only": o.mcp_only,
                    "text": String::from_utf8_lossy(&o.relevant()),
                })
            })
            .collect();
        serde_json::to_vec_pretty(&serde_json::json!({
            "agent": self.adapter.name(),
            "files": files,
        }))
        .map_err(|e| AdapterError::Parse(e.to_string()).into())
    }

    /// How to launch the agent. Errors before [`activate`](Self::activate).
    pub fn launch_plan(&self) -> Result<&LaunchPlan, SessionError> {
        self.active.as_ref().ok_or(SessionError::NotActivated)
    }

    /// Path to the session-scoped config file, once activated.
    pub fn config_path(&self) -> Option<&Utf8Path> {
        self.active.as_ref().map(|p| p.config_path.as_path())
    }

    /// The files that are not as they were when the session was prepared,
    /// with what changed in each.
    fn changed_originals(&self) -> Vec<String> {
        self.found
            .originals
            .iter()
            .filter_map(|before| {
                let now = before.now();
                let (was, is) = (before.relevant(), now.relevant());
                let relinked = before.link != now.link;
                if was == is && !relinked {
                    return None;
                }
                let mut parts = if before.mcp_only && was != is {
                    vec!["MCP servers".to_owned()]
                } else {
                    changed_parts(&was, &is)
                };
                // OpenCode adds the name of its schema to files without one.
                if parts == ["other: $schema"] && !relinked {
                    return None;
                }
                let runs_later = parts
                    .iter()
                    .any(|p| p.starts_with("hooks") || p.starts_with("permissions"));
                if relinked {
                    parts.insert(
                        0,
                        match &now.link {
                            Some(target) => format!("now a symbolic link to {target}"),
                            None => "no longer a symbolic link".to_owned(),
                        },
                    );
                }
                let mut text = before.path.to_string();
                if !parts.is_empty() {
                    text.push_str(&format!(" (changed: {})", parts.join("; ")));
                }
                if runs_later {
                    text.push_str(
                        ". The commands and permissions in this file apply when you start the \
                         agent directly, outside any sandbox: review them",
                    );
                }
                Some(text)
            })
            .collect()
    }

    fn remove_session_dir(&mut self) {
        if let Some(dir) = self.session_dir.take() {
            // remove_dir_all does not follow symlinks (codex home links).
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Delete the session directory and verify the user's original config
    /// is unchanged. Prefer this over relying on [`Drop`] (which cleans up
    /// but cannot report).
    pub fn cleanup(mut self) -> Result<(), SessionError> {
        self.finished = true;
        self.remove_session_dir();
        let changed = self.changed_originals();
        if changed.is_empty() {
            Ok(())
        } else {
            Err(SessionError::OriginalModified(changed.join("; ")))
        }
    }
}

/// Parts of the names of settings that say what an agent does without asking,
/// or that hold a command it runs by itself.
const PERMISSION_WORDS: &[&str] = &[
    "permission",
    "approval",
    "sandbox",
    "trust",
    "helper",
    "statusline",
    "credentialexport",
    "authrefresh",
    "plugin",
    "env",
    "shell",
    "projects",
];

/// Which parts of an agent config changed between `before` and `after`,
/// for the end-of-session warning: the top-level keys (JSON or TOML) that
/// differ, grouped as `MCP servers`, `hooks/notify`, `permissions and
/// commands` and `other`. Empty when
/// either version does not parse (the caller then names only the file).
pub fn changed_parts(before: &[u8], after: &[u8]) -> Vec<String> {
    fn top_level(bytes: &[u8]) -> Option<BTreeMap<String, String>> {
        let text = std::str::from_utf8(bytes).ok()?;
        if text.trim().is_empty() {
            return Some(BTreeMap::new());
        }
        if let Ok(serde_json::Value::Object(m)) = serde_json::from_str(text) {
            return Some(m.into_iter().map(|(k, v)| (k, v.to_string())).collect());
        }
        let t: toml::Table = toml::from_str(text).ok()?;
        Some(t.into_iter().map(|(k, v)| (k, v.to_string())).collect())
    }
    let (Some(a), Some(b)) = (top_level(before), top_level(after)) else {
        return Vec::new();
    };
    let mut keys: Vec<&String> = a
        .keys()
        .chain(b.keys())
        .filter(|k| a.get(*k) != b.get(*k))
        .collect();
    keys.sort();
    keys.dedup();
    let (mut servers, mut hooks) = (Vec::new(), Vec::new());
    let (mut permissions, mut other) = (Vec::new(), Vec::new());
    for k in keys {
        // A nested section (Claude Code's per-project `projects`) can hold
        // servers or hooks too: look at the new value as well as the key.
        let l = format!("{k} {}", b.get(k).map(String::as_str).unwrap_or(""));
        let l = l.to_ascii_lowercase();
        if l.contains("mcp") {
            servers.push(k.as_str());
        } else if l.contains("hook") || l.contains("notify") {
            hooks.push(k.as_str());
        } else if PERMISSION_WORDS
            .iter()
            .any(|w| k.to_ascii_lowercase().contains(w))
        {
            permissions.push(k.as_str());
        } else {
            other.push(k.as_str());
        }
    }
    let mut out = Vec::new();
    for (label, list) in [
        ("MCP servers", servers),
        ("hooks/notify", hooks),
        ("permissions and commands", permissions),
        ("other", other),
    ] {
        if !list.is_empty() {
            out.push(format!("{label}: {}", list.join(", ")));
        }
    }
    out
}

/// Create `dir` with mode `0700` (unix), and any missing parents likewise.
/// Fails if `dir` itself already exists.
fn create_private_dir(dir: &Utf8Path) -> Result<(), AdapterError> {
    fn builder(recursive: bool) -> std::fs::DirBuilder {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(recursive);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b
    }
    if let Some(parent) = dir.parent().filter(|p| !p.as_str().is_empty()) {
        builder(true)
            .create(parent)
            .map_err(|e| AdapterError::Io(format!("creating {parent}: {e}")))?;
    }
    builder(false).create(dir).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            AdapterError::Io(format!("session directory {dir} already exists"))
        } else {
            AdapterError::Io(format!("creating session directory {dir}: {e}"))
        }
    })
}

impl Drop for AgentSession {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.remove_session_dir();
        for changed in self.changed_originals() {
            tracing::warn!("original agent config changed during session: {changed}");
        }
    }
}
