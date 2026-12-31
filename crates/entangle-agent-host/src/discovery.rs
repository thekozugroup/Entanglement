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
use crate::control_files::{printable, Original};
use crate::errors::AdapterError;
use crate::headers_helper::HeadersHelper;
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
    /// The name in the agent's configuration, when the session has to serve
    /// the server under another one. Policy patterns with either name apply.
    pub declared_name: Option<String>,
    /// The command that prints the request headers of a remote server.
    pub headers_helper: Option<HeadersHelper>,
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
    /// The environment variables whose values the gateway sends to a remote
    /// server, in its URL or headers.
    pub sends_env: BTreeSet<String>,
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

/// The configuration file that the user named for a session (`--config`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamedFile<'a> {
    /// Its path.
    pub path: &'a Utf8Path,
    /// It may be something other than a regular file, such as a pipe
    /// (`--config <(command)`). Reading one can block, so this is only for a
    /// path at which no agent can have put it. Without it, anything but a
    /// regular file is refused, also if it took the place of one just now.
    pub special: bool,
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
    /// The names of the user-level servers that a setting of the user turns
    /// off, by where the setting applies (`""`: in every session). Each
    /// place looked at has an entry, also an empty one.
    pub disabled: BTreeMap<String, BTreeSet<String>>,
}

/// Largest configuration file that is read. Claude Code keeps the history of
/// every project in its state file.
const MAX_CONFIG: u64 = 64 * 1024 * 1024;

/// The bytes of `path`, or `None` when it does not exist. Any other failure
/// is an error: a server in an unreadable file would go unnoticed. The file
/// can come from a repository or, above it, from another user, and the agent
/// can write some of these files. So its size is limited, and anything but a
/// regular file is refused: reading a FIFO would never end.
pub(crate) fn read_optional(path: &Utf8Path) -> Result<Option<Vec<u8>>, AdapterError> {
    Ok(read_copied(path)?.map(|(bytes, _)| bytes))
}

/// Like [`read_optional`], for a file whose text goes into the session
/// config.
pub(crate) fn read_copied(path: &Utf8Path) -> Result<Option<(Vec<u8>, CopiedFile)>, AdapterError> {
    let bad = |e: String| AdapterError::Io(printable(&format!("{path}: {e}")));
    match entangle_fsutil::read_resolved(path.as_std_path(), MAX_CONFIG) {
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

/// The bytes of a file that the user named, empty when it does not exist. For
/// a regular file also which one it was, as [`read_copied`] says. Of a special
/// one (see [`NamedFile::special`]) only the size is limited.
pub(crate) fn read_named(
    NamedFile { path, special }: NamedFile<'_>,
) -> Result<(Vec<u8>, Option<CopiedFile>), AdapterError> {
    use std::io::Read as _;
    let failed = |e: String| AdapterError::Io(printable(&format!("{path}: {e}")));
    let pipe = special
        .then(|| std::fs::File::open(path).ok())
        .flatten()
        .filter(|f| f.metadata().is_ok_and(|m| !m.is_file()));
    let Some(pipe) = pipe else {
        return Ok(
            read_copied(path)?.map_or_else(Default::default, |(bytes, file)| (bytes, Some(file)))
        );
    };
    let mut bytes = Vec::new();
    pipe.take(MAX_CONFIG + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| failed(e.to_string()))?;
    if bytes.len() as u64 > MAX_CONFIG {
        return Err(failed(format!("larger than {MAX_CONFIG} bytes")));
    }
    Ok((bytes, None))
}

/// The names of the environment variables that `text` refers to, as
/// `${VAR}`, `${VAR:-default}` or `{env:VAR}`.
pub fn env_references(text: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for open in ["${", "{env:"] {
        for (at, _) in text.match_indices(open) {
            let Some((inner, _)) = text[at + open.len()..].split_once('}') else {
                continue;
            };
            let name = inner.split_once(":-").map_or(inner, |(name, _)| name);
            if !name.is_empty() {
                names.insert(name.to_owned());
            }
        }
    }
    names
}

/// The environment variables that the entry of a remote server refers to in
/// its headers, and in its URL for an agent that expands them there.
pub(crate) fn sent_env(entry: &Value, url_is_expanded: bool) -> BTreeSet<String> {
    let texts = |key: &str| {
        let map = entry.get(key).and_then(Value::as_object);
        map.into_iter()
            .flatten()
            .filter_map(|(_, v)| v.as_str())
            .collect::<Vec<_>>()
    };
    let url = entry.get("url").and_then(Value::as_str);
    let mut names: BTreeSet<String> = texts("headers")
        .into_iter()
        .chain(texts("http_headers"))
        .chain(url.filter(|_| url_is_expanded))
        .flat_map(env_references)
        .collect();
    let bearer = entry.get("bearer_token_env_var").and_then(Value::as_str);
    names.extend(
        texts("env_http_headers")
            .into_iter()
            .chain(bearer)
            .map(str::to_owned),
    );
    names
}

/// The key in [`Discovery::disabled`] for a file named with `--config`.
pub(crate) fn file_context(file: &Utf8Path) -> String {
    std::path::absolute(file).map_or_else(|_| file.to_string(), |p| p.display().to_string())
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
    let bad = |e: String| AdapterError::Parse(printable(&format!("{path}: {e}")));
    let v: Value = serde_json::from_slice(&bytes).map_err(|e| bad(e.to_string()))?;
    if v.is_object() {
        Ok(Some(v))
    } else {
        Err(bad("not a JSON object".into()))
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

/// The error for a path, named by `what`, that is not UTF-8.
pub(crate) fn not_utf8(what: &str, path: &std::path::Path) -> AdapterError {
    AdapterError::Io(printable(&format!("non-UTF-8 {what} {}", path.display())))
}

/// The current directory with symbolic links resolved.
pub(crate) fn current_dir() -> Result<Utf8PathBuf, AdapterError> {
    let cwd = std::env::current_dir().map_err(|e| AdapterError::Io(e.to_string()))?;
    let cwd = std::fs::canonicalize(&cwd).unwrap_or(cwd);
    Utf8PathBuf::from_path_buf(cwd).map_err(|p| not_utf8("current directory", &p))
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
            .map_err(|p| not_utf8(var, &p)),
    }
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
    fn references_to_the_environment() {
        let names = |t: &str| env_references(t).into_iter().collect::<Vec<_>>();
        assert_eq!(
            names("https://${A:-x}/{env:B}?k=${C}&${A}"),
            ["A", "B", "C"]
        );
        assert!(names("$A {env:} ${} ${open").is_empty());
        // A default that looks like a reference does not hide the variable.
        assert_eq!(names("${A:-${B}}"), ["A", "B"]);
        let entry = serde_json::json!({
            "url": "https://x/${U}", "headers": {"H": "a ${V}"},
            "env_http_headers": {"K": "W"}, "bearer_token_env_var": "T"
        });
        let sent = |url| sent_env(&entry, url).into_iter().collect::<Vec<_>>();
        assert_eq!(sent(true), ["T", "U", "V", "W"]);
        assert_eq!(sent(false), ["T", "V", "W"]);
    }

    /// A file of the project or of another user must not make the session
    /// hang or use up the memory.
    #[cfg(unix)]
    #[test]
    fn only_regular_files_are_read() {
        let dir = tempfile::tempdir().unwrap();
        let root = Utf8Path::from_path(dir.path()).unwrap();
        let zero = root.join("zero");
        std::os::unix::fs::symlink("/dev/zero", &zero).unwrap();
        let fifo = root.join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        for path in [zero, fifo, root.to_owned()] {
            let err = read_optional(&path).unwrap_err().to_string();
            assert!(err.contains("not a regular file"), "{err}");
        }
        assert_eq!(read_optional(&root.join("none")).unwrap(), None);
        // One that the user names may be a pipe, but not an endless one.
        let named = |name: &str, special| {
            let path = &root.join(name);
            read_named(NamedFile { path, special }).map_err(|e| e.to_string())
        };
        let err = named("zero", true).unwrap_err();
        assert!(err.contains("larger than"), "{err}");
        // Unless it was a regular file when that was checked.
        for name in ["zero", "fifo"] {
            let err = named(name, false).unwrap_err();
            assert!(err.contains("not a regular file"), "{err}");
        }
        // Of a regular file, the one that a link leads to is known.
        std::fs::write(root.join("target"), "text").unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink("target", &link).unwrap();
        let target = root.join("target").canonicalize_utf8().unwrap();
        let file = CopiedFile { path: link, target };
        for special in [false, true] {
            assert_eq!(named("none", special), Ok((Vec::new(), None)));
            let read = (b"text".to_vec(), Some(file.clone()));
            assert_eq!(named("link", special), Ok(read));
        }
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
}
