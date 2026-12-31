//! What a session finds in the agent's configuration: every MCP server the
//! agent would load, from every file it reads, and what to do with each
//! (spec §8.3).
//!
//! An agent merges several files: the user's own, the project's, sometimes a
//! system-wide one. A server the gateway does not know about would run
//! outside it, or, where the session hides the agent's own configuration,
//! would silently be missing. So each adapter reads the same files as the
//! agent ([`Adapter::discover`](crate::adapters::Adapter::discover)), and
//! every server ends up in [`Discovery::servers`] or in a note that says why
//! it is not available.

use crate::adapters::{McpServerSpec, Snapshot};
use crate::errors::AdapterError;
use camino::{Utf8Path, Utf8PathBuf};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// Whose decision a server is, i.e. which consent it needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Declared in the user's own (or a system-wide) configuration.
    User,
    /// Declared, or changed, by a file of the project: chosen by whoever
    /// wrote the repository.
    Project,
}

/// Settings of one server that the gateway applies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerSettings {
    /// Working directory of a stdio server (default: the CLI's).
    pub cwd: Option<Utf8PathBuf>,
    /// Limit for one `tools/call` (default: the gateway's request timeout).
    pub call_timeout: Option<Duration>,
    /// Limit for starting the server, when longer than the gateway's
    /// request timeout.
    pub startup_timeout: Option<Duration>,
    /// Only these tools may be called.
    pub enabled_tools: Option<BTreeSet<String>>,
    /// These tools may not be called, even when listed in `enabled_tools`.
    pub disabled_tools: BTreeSet<String>,
}

impl ServerSettings {
    /// Why the server's own configuration forbids `tool`, or `None`.
    pub fn refusal(&self, tool: &str) -> Option<&'static str> {
        if self.disabled_tools.contains(tool) {
            Some("the tool is disabled in the server's configuration")
        } else if self
            .enabled_tools
            .as_ref()
            .is_some_and(|e| !e.contains(tool))
        {
            Some("the tool is not among the enabled tools in the server's configuration")
        } else {
            None
        }
    }
}

/// One MCP server the gateway will serve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundServer {
    /// The definition to show, to ask consent for and to remember.
    pub declared: McpServerSpec,
    /// The definition to run: like `declared`, with environment references
    /// expanded where the agent expands them. May hold secrets.
    pub run: McpServerSpec,
    /// See [`ServerSettings`].
    pub settings: ServerSettings,
    /// Who chose it.
    pub scope: Scope,
    /// The file declaring it (the one that wins, when there are several).
    pub file: Utf8PathBuf,
    /// The part of the file, when it holds servers for several projects.
    pub section: Option<String>,
}

/// The file whose settings a session takes over: its text, apart from the MCP
/// servers, goes into the session config, which the agent can read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopiedFile {
    /// Its path as the agent knows it.
    pub path: Utf8PathBuf,
    /// The file that was read: `path` without symbolic links.
    pub target: Utf8PathBuf,
}

/// A configuration file as it was when the session started, to tell at the
/// end whether it changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Original {
    /// Its path.
    pub path: Utf8PathBuf,
    /// Its bytes (empty when it did not exist).
    pub bytes: Vec<u8>,
    /// The agent rewrites this file itself on every run (Claude Code's
    /// `~/.claude.json`): only its MCP servers are compared and kept.
    pub mcp_only: bool,
    /// Where the path led to, when it was a symbolic link.
    pub link: Option<Utf8PathBuf>,
}

impl Original {
    /// Read `path` (a missing file has no bytes).
    pub fn read(path: &Utf8Path, mcp_only: bool) -> Result<Self, AdapterError> {
        Ok(Self::of(
            path.to_owned(),
            read_optional(path)?.unwrap_or_default(),
            mcp_only,
        ))
    }

    /// `path` with the bytes that were read from it.
    pub fn of(path: Utf8PathBuf, bytes: Vec<u8>, mcp_only: bool) -> Self {
        Self {
            link: link_target(&path),
            path,
            bytes,
            mcp_only,
        }
    }

    /// The same file as it is now. One that cannot be read counts as empty.
    pub(crate) fn now(&self) -> Self {
        let bytes = read_optional(&self.path).ok().flatten();
        Self::of(self.path.clone(), bytes.unwrap_or_default(), self.mcp_only)
    }

    /// What of the file is compared and kept: all of it, or its MCP
    /// sections.
    pub fn relevant(&self) -> Vec<u8> {
        if self.mcp_only {
            claude_state_mcp_sections(&self.bytes)
        } else {
            self.bytes.clone()
        }
    }
}

/// Everything found for a session (see the module documentation).
#[derive(Clone, Debug)]
pub struct Discovery {
    /// The servers the gateway serves, by the name the agent sees.
    pub servers: BTreeMap<String, FoundServer>,
    /// Servers the agent would load from files the user did not choose for
    /// this session (`--config`), and those files. The session config
    /// overrides them; they are not served.
    pub unmediated: BTreeMap<String, Utf8PathBuf>,
    /// What the user must know: servers that are not served and why.
    pub notes: Vec<String>,
    /// The configuration the session config is generated from.
    pub session_source: Snapshot,
    /// The user's file of which `session_source` holds more than the MCP
    /// servers, if there is one.
    pub copied: Option<CopiedFile>,
    /// The user's files that were read.
    pub originals: Vec<Original>,
    /// User-level servers that are declared but not served now (disabled, or
    /// hidden by another server of the same name): file, section, name. The
    /// consent given for them is kept.
    pub dormant: BTreeSet<(Utf8PathBuf, Option<String>, String)>,
}

/// Largest configuration file that is read. Claude Code keeps the history of
/// every project in its state file.
const MAX_FILE: u64 = 64 * 1024 * 1024;

/// The bytes of `path`, or `None` when it does not exist. Any other failure
/// is an error: a server in an unreadable file would go unnoticed. The agent
/// can write some of these files, so anything but a regular file is refused:
/// reading a FIFO would never end.
pub(crate) fn read_optional(path: &Utf8Path) -> Result<Option<Vec<u8>>, AdapterError> {
    Ok(read_copied(path)?.map(|(bytes, _)| bytes))
}

/// Like [`read_optional`], for a file whose text goes into the session
/// config.
pub(crate) fn read_copied(path: &Utf8Path) -> Result<Option<(Vec<u8>, CopiedFile)>, AdapterError> {
    let bad = |e: String| AdapterError::Io(format!("{path}: {e}"));
    match entangle_fsutil::read_resolved(path.as_std_path(), MAX_FILE) {
        Ok(None) => Ok(None),
        Ok(Some((contents, target))) => {
            let target = Utf8PathBuf::from_path_buf(target)
                .map_err(|p| bad(format!("leads to the non-UTF-8 path {}", p.display())))?;
            let path = path.to_owned();
            Ok(Some((contents.bytes, CopiedFile { path, target })))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => Ok(None),
        Err(e) => Err(bad(e.to_string())),
    }
}

/// Where `path` leads to, when it is a symbolic link.
fn link_target(path: &Utf8Path) -> Option<Utf8PathBuf> {
    Utf8PathBuf::from_path_buf(std::fs::read_link(path).ok()?).ok()
}

/// The JSON object in `path`, or `None` when the file does not exist or is
/// blank.
pub(crate) fn read_json(path: &Utf8Path) -> Result<Option<Value>, AdapterError> {
    let Some(bytes) = read_optional(path)? else {
        return Ok(None);
    };
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    let v: Value =
        serde_json::from_slice(&bytes).map_err(|e| AdapterError::Parse(format!("{path}: {e}")))?;
    if v.is_object() {
        Ok(Some(v))
    } else {
        Err(AdapterError::Parse(format!("{path}: not a JSON object")))
    }
}

/// A duration given as a number of `unit`s (fractions allowed). `None` for
/// anything else, and for values that are not positive or absurdly large.
pub(crate) fn duration(v: Option<&Value>, unit: Duration) -> Option<Duration> {
    let n = v?.as_f64()?;
    if !(n > 0.0 && n * unit.as_secs_f64() < 1e9) {
        return None;
    }
    Some(unit.mul_f64(n))
}

/// The strings of an array.
pub(crate) fn strings(v: Option<&Value>) -> Option<BTreeSet<String>> {
    let list = v?.as_array()?;
    Some(
        list.iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
    )
}

/// `cwd` and each directory above it, up to the one holding `.git`. Only
/// `cwd` when no directory above it does.
pub(crate) fn repository_dirs(cwd: &Utf8Path) -> Vec<Utf8PathBuf> {
    let mut dirs = Vec::new();
    for dir in cwd.ancestors() {
        dirs.push(dir.to_owned());
        if dir.join(".git").exists() {
            return dirs;
        }
    }
    vec![cwd.to_owned()]
}

/// The current directory with symbolic links resolved.
pub(crate) fn current_dir() -> Result<Utf8PathBuf, AdapterError> {
    let cwd = std::env::current_dir().map_err(|e| AdapterError::Io(e.to_string()))?;
    let cwd = std::fs::canonicalize(&cwd).unwrap_or(cwd);
    Utf8PathBuf::from_path_buf(cwd)
        .map_err(|p| AdapterError::Io(format!("non-UTF-8 current directory {}", p.display())))
}

/// `$HOME`.
pub(crate) fn home() -> Result<Utf8PathBuf, AdapterError> {
    std::env::var("HOME")
        .ok()
        .filter(|h| !h.is_empty())
        .map(Utf8PathBuf::from)
        .ok_or_else(|| AdapterError::Io("HOME unset".into()))
}

/// The directory in the environment variable `var`, when it is set.
pub(crate) fn env_dir(var: &str) -> Result<Option<Utf8PathBuf>, AdapterError> {
    match std::env::var_os(var).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) => Utf8PathBuf::from_path_buf(v.into())
            .map(Some)
            .map_err(|p| AdapterError::Io(format!("non-UTF-8 {var} {}", p.display()))),
    }
}

/// The MCP sections of Claude Code's state file (`mcpServers` of the user
/// and of each project), as JSON text. Empty when there are none.
fn claude_state_mcp_sections(bytes: &[u8]) -> Vec<u8> {
    let Ok(state) = serde_json::from_slice::<Value>(bytes) else {
        return Vec::new();
    };
    let non_empty = |v: &Value| v.as_object().is_some_and(|m| !m.is_empty());
    let mut out = serde_json::Map::new();
    if let Some(m) = state.get("mcpServers").filter(|m| non_empty(m)) {
        out.insert("mcpServers".into(), m.clone());
    }
    let projects: serde_json::Map<String, Value> = state
        .get("projects")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(path, p)| {
            let servers = p.get("mcpServers").filter(|m| non_empty(m))?;
            Some((path.clone(), serde_json::json!({ "mcpServers": servers })))
        })
        .collect();
    if !projects.is_empty() {
        out.insert("projects".into(), Value::Object(projects));
    }
    if out.is_empty() {
        return Vec::new();
    }
    serde_json::to_vec_pretty(&out).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_restrictions() {
        let set = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<BTreeSet<_>>();
        let all = ServerSettings::default();
        assert!(all.refusal("x").is_none());
        let some = ServerSettings {
            enabled_tools: Some(set(&["a", "b"])),
            disabled_tools: set(&["b"]),
            ..ServerSettings::default()
        };
        assert!(some.refusal("a").is_none());
        assert!(some.refusal("b").is_some(), "disabled wins");
        assert!(some.refusal("c").is_some());
        let none = ServerSettings {
            enabled_tools: Some(set(&[])),
            ..ServerSettings::default()
        };
        assert!(none.refusal("a").is_some(), "an empty list allows nothing");
    }

    #[test]
    fn durations() {
        let d = |v: Value, unit| duration(Some(&v), unit);
        let (s, ms) = (Duration::from_secs(1), Duration::from_millis(1));
        assert_eq!(
            d(serde_json::json!(1.5), s),
            Some(Duration::from_millis(1500))
        );
        assert_eq!(
            d(serde_json::json!(30000), ms),
            Some(Duration::from_secs(30))
        );
        for bad in [
            serde_json::json!(0),
            serde_json::json!(-1),
            serde_json::json!(1e300),
        ] {
            assert_eq!(d(bad, s), None);
        }
        assert_eq!(d(serde_json::json!("5"), s), None);
    }

    /// Claude Code rewrites its state file on every run; only a change of
    /// the MCP servers in it counts.
    #[test]
    fn only_the_mcp_sections_of_a_state_file_are_relevant() {
        let original = |text: &str| Original {
            path: "/h/.claude.json".into(),
            bytes: text.into(),
            mcp_only: true,
            link: None,
        };
        let a = original(r#"{"numStartups":1,"projects":{"/p":{"mcpServers":{"x":{}}},"/q":{}}}"#);
        let b = original(r#"{"numStartups":2,"projects":{"/p":{"mcpServers":{"x":{}},"n":1}}}"#);
        assert_eq!(a.relevant(), b.relevant());
        let c = original(r#"{"projects":{"/p":{"mcpServers":{"x":{},"y":{}}}}}"#);
        assert_ne!(a.relevant(), c.relevant());
        assert!(original(r#"{"mcpServers":{}}"#).relevant().is_empty());
        assert!(original("").relevant().is_empty());
    }
}
