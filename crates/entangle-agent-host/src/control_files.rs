//! The files that decide what an agent does by itself: which MCP servers it
//! starts, which hooks and helpers it runs, and what it may do without asking.
//!
//! An agent writes in the directories where these files are, and they apply
//! when it is started without a session later. So a session looks at them
//! before the agent starts and when it has ended, and names those that
//! changed. The agent can also make new files, or put a symbolic link in the
//! place of a file or a directory; both count as a change.

use crate::adapters::opencode::parse_jsonc;
use crate::discovery::read_optional;
use camino::{Utf8Path, Utf8PathBuf};
use serde_json::Value;
use std::collections::BTreeMap;

/// What of a file is compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compare {
    /// The settings in it (JSON or TOML), by name.
    Settings,
    /// Claude Code's `~/.claude.json`, which the agent rewrites on every run:
    /// its MCP servers, and what it records as trusted or allowed.
    ClaudeState,
    /// Whether it is the same file. For code, rules and instructions with
    /// settings at the top. Its text is not kept.
    Contents,
    /// Nothing: the path is a directory with more entries than are looked at,
    /// so files in it may be missing from the comparison.
    TooMany,
}

/// One file to look at before and after a session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlFile {
    /// Its path; the file need not exist.
    pub path: Utf8PathBuf,
    /// How to compare it.
    pub compare: Compare,
}

impl ControlFile {
    /// `path`, compared by its settings.
    pub fn settings(path: impl Into<Utf8PathBuf>) -> Self {
        Self {
            path: path.into(),
            compare: Compare::Settings,
        }
    }

    /// The files in `dir` and the directories in it, `depth` levels deep,
    /// that `is_one` accepts by name. At most [`MAX_ENTRIES`] of these are
    /// returned, and in more than one level at most that many entries are
    /// looked at. If there are more, the directory itself is returned with
    /// [`Compare::TooMany`].
    pub(crate) fn in_dir(
        dir: &Utf8Path,
        depth: usize,
        compare: Compare,
        is_one: fn(&str) -> bool,
    ) -> Vec<Self> {
        let mut out = Vec::new();
        let mut left = MAX_ENTRIES;
        // A single level can be a directory of the user with any other files.
        let one_level = depth <= 1;
        let mut dirs = vec![(dir.to_owned(), depth)];
        while let Some((dir, depth)) = dirs.pop() {
            for entry in dir.read_dir_utf8().into_iter().flatten().flatten() {
                if one_level && !is_one(entry.file_name()) {
                    continue;
                }
                left -= 1;
                if left == 0 {
                    out.push(Self {
                        path: dir,
                        compare: Compare::TooMany,
                    });
                    return out;
                }
                let path = entry.into_path();
                if depth > 1 && path.is_dir() {
                    dirs.push((path, depth - 1));
                } else if path.file_name().is_some_and(is_one) {
                    out.push(Self { path, compare });
                }
            }
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        out
    }
}

/// Entries [`ControlFile::in_dir`] looks at.
const MAX_ENTRIES: usize = 2000;

/// Largest file of which a digest is taken.
const MAX_CONTENTS: u64 = 4 * 1024 * 1024;

/// A file as it was when the session started, to tell at the end whether it
/// changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Original {
    /// Its path.
    pub path: Utf8PathBuf,
    /// What is compared.
    pub compare: Compare,
    /// Its bytes, or their digest for [`Compare::Contents`]. Empty when it did
    /// not exist or could not be read.
    pub bytes: Vec<u8>,
    /// Why it could not be read.
    pub unreadable: Option<String>,
    /// Where the path led to, when it was a symbolic link.
    pub link: Option<Utf8PathBuf>,
    /// The directory of the file without symbolic links.
    pub dir: Option<Utf8PathBuf>,
}

impl Original {
    /// `file` as it is now.
    pub fn read(file: ControlFile) -> Self {
        let ControlFile { path, compare } = file;
        let read = match compare {
            Compare::Settings | Compare::ClaudeState => {
                read_optional(&path).map_err(|e| e.to_string())
            }
            Compare::Contents => digest(&path).map_err(|e| e.to_string()),
            Compare::TooMany => Err(format!("it has more than {MAX_ENTRIES} entries")),
        };
        let (bytes, unreadable) = match read {
            Ok(bytes) => (bytes.unwrap_or_default(), None),
            Err(e) => (Vec::new(), Some(e)),
        };
        Self {
            unreadable,
            compare,
            ..Self::of(path, bytes)
        }
    }

    /// The settings file `path` with the bytes that were read from it.
    pub fn of(path: Utf8PathBuf, bytes: Vec<u8>) -> Self {
        Self {
            link: std::fs::read_link(&path)
                .ok()
                .and_then(|p| Utf8PathBuf::from_path_buf(p).ok()),
            dir: path.parent().and_then(resolved),
            path,
            compare: Compare::Settings,
            bytes,
            unreadable: None,
        }
    }

    /// The state before the session of a file that was not there.
    pub(crate) fn absent(file: ControlFile) -> Self {
        Self {
            dir: file.path.parent().and_then(resolved),
            path: file.path,
            compare: file.compare,
            bytes: Vec::new(),
            unreadable: None,
            link: None,
        }
    }

    /// The text to keep for the user while the session runs: all of it, or
    /// the MCP servers of a state file.
    pub(crate) fn kept(&self) -> Option<Vec<u8>> {
        match self.compare {
            Compare::Settings => Some(self.bytes.clone()),
            Compare::ClaudeState => Some(sections(&self.bytes, MCP_SECTIONS)),
            Compare::Contents | Compare::TooMany => None,
        }
    }

    /// What changed since, as one line, or `None`.
    pub(crate) fn change(&self) -> Option<String> {
        let now = Self::read(ControlFile {
            path: self.path.clone(),
            compare: self.compare,
        });
        let relinked = self.link != now.link;
        let moved = self.dir != now.dir && now.dir.is_some();
        let mut parts = Vec::new();
        // Whether it can make a later start of the agent run something.
        let mut review = false;
        if relinked {
            parts.push(match &now.link {
                Some(target) => format!("now a symbolic link to {target}"),
                None => "no longer a symbolic link".to_owned(),
            });
        }
        if let Some(dir) = now.dir.as_ref().filter(|_| moved) {
            parts.push(format!("its directory now leads to {dir}"));
        }
        if let Some(e) = now
            .unreadable
            .as_ref()
            .filter(|_| self.unreadable.is_none())
        {
            parts.push(format!("cannot be read: {e}"));
            review = true;
        } else if self.compare == Compare::ClaudeState {
            let mut differs = |keys, what: &str| {
                if sections(&self.bytes, keys) != sections(&now.bytes, keys) {
                    parts.push(what.to_owned());
                    review = true;
                }
            };
            differs(MCP_SECTIONS, "MCP servers");
            differs(TRUST_SECTIONS, "trusted projects and allowed tools");
        } else if self.compare == Compare::Contents {
            if self.bytes != now.bytes {
                review = !now.bytes.is_empty();
                parts.push(
                    match (self.bytes.is_empty(), now.bytes.is_empty()) {
                        (true, _) => "new",
                        (_, true) => "deleted",
                        _ => "contents",
                    }
                    .to_owned(),
                );
            }
        } else if self.bytes != now.bytes {
            let changed = changed_parts(&self.bytes, &now.bytes);
            // OpenCode adds the name of its schema to files without one.
            if changed == ["other: $schema"] && parts.is_empty() {
                return None;
            }
            review = changed.iter().any(|p| !p.starts_with("other"));
            if changed.is_empty() && parts.is_empty() {
                return Some(self.path.to_string());
            }
            parts.extend(changed);
        }
        if parts.is_empty() {
            return None;
        }
        let mut text = format!("{} (changed: {})", self.path, parts.join("; "));
        if review {
            text.push_str(
                ". What this file starts or permits applies when you start the agent directly, \
                 outside any sandbox: review it",
            );
        }
        Some(text)
    }
}

/// `dir` without symbolic links, also when only a part of it exists.
fn resolved(dir: &Utf8Path) -> Option<Utf8PathBuf> {
    for existing in dir.ancestors() {
        if let Ok(real) = existing.canonicalize_utf8() {
            return Some(match dir.strip_prefix(existing) {
                Ok(rest) if !rest.as_str().is_empty() => real.join(rest),
                _ => real,
            });
        }
        // A link to something that does not exist (yet).
        if let Ok(target) = existing.read_link_utf8() {
            return Some(target);
        }
    }
    None
}

/// The digest of a file, or `None` when it does not exist.
fn digest(path: &Utf8Path) -> std::io::Result<Option<Vec<u8>>> {
    use sha2::Digest as _;
    match entangle_fsutil::read_resolved(path.as_std_path(), MAX_CONTENTS) {
        Ok(found) => Ok(found.map(|(c, _)| sha2::Sha256::digest(&c.bytes).to_vec())),
        Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => Ok(None),
        Err(e) => Err(e),
    }
}

/// Keys of Claude Code's state file, for the user and for each project.
const MCP_SECTIONS: &[&str] = &["mcpServers"];

/// Keys of a project in it. Claude Code runs the hooks of a project that is
/// trusted, and the tools and servers that are listed, without asking.
const TRUST_SECTIONS: &[&str] = &[
    "hasTrustDialogAccepted",
    "allowedTools",
    "enabledMcpjsonServers",
];

/// The sections `keys` of Claude Code's state file, of the user and of each
/// project, as JSON text. Empty when there are none.
fn sections(bytes: &[u8], keys: &[&str]) -> Vec<u8> {
    let Ok(state) = serde_json::from_slice::<Value>(bytes) else {
        return Vec::new();
    };
    let of = |v: &Value| {
        let mut out = serde_json::Map::new();
        for key in keys {
            let set = v.get(key).filter(|v| match v {
                Value::Null => false,
                Value::Bool(b) => *b,
                Value::Array(a) => !a.is_empty(),
                Value::Object(m) => !m.is_empty(),
                _ => true,
            });
            out.extend(set.map(|v| ((*key).to_owned(), v.clone())));
        }
        out
    };
    let mut out = of(&state);
    let projects: serde_json::Map<String, Value> = state
        .get("projects")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .map(|(path, p)| (path.clone(), Value::Object(of(p))))
        .filter(|(_, p)| p.as_object().is_some_and(|m| !m.is_empty()))
        .collect();
    if !projects.is_empty() {
        out.insert("projects".into(), Value::Object(projects));
    }
    if out.is_empty() {
        return Vec::new();
    }
    serde_json::to_vec_pretty(&out).unwrap_or_default()
}

/// `text` with everything escaped that a terminal does not show as it is. The
/// agent chooses the names of files and settings.
pub fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let hidden = matches!(c,
            '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
        if c.is_control() || hidden {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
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
        if let Ok(Value::Object(m)) = parse_jsonc(bytes) {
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    fn state(text: &str, keys: &[&str]) -> Vec<u8> {
        sections(text.as_bytes(), keys)
    }

    /// Claude Code rewrites its state file on every run; only a change of
    /// the servers, the trusted projects and the allowed tools counts.
    #[test]
    fn only_some_sections_of_a_state_file_are_compared() {
        let a = r#"{"numStartups":1,"projects":{"/p":{"mcpServers":{"x":{}}},"/q":{}}}"#;
        let b = r#"{"numStartups":2,"projects":{"/p":{"mcpServers":{"x":{}},"n":1}}}"#;
        assert_eq!(state(a, MCP_SECTIONS), state(b, MCP_SECTIONS));
        let c = r#"{"projects":{"/p":{"mcpServers":{"x":{},"y":{}}}}}"#;
        assert_ne!(state(a, MCP_SECTIONS), state(c, MCP_SECTIONS));
        assert!(state(r#"{"mcpServers":{}}"#, MCP_SECTIONS).is_empty());
        assert!(state("", MCP_SECTIONS).is_empty());
        let new = r#"{"projects":{"/q":{"allowedTools":[],"hasTrustDialogAccepted":false}}}"#;
        assert!(state(new, TRUST_SECTIONS).is_empty());
        for set in [
            r#""hasTrustDialogAccepted":true"#,
            r#""allowedTools":["Bash"]"#,
        ] {
            let text = format!(r#"{{"projects":{{"/q":{{{set}}}}}}}"#);
            assert!(!state(&text, TRUST_SECTIONS).is_empty(), "{text}");
        }
    }

    #[test]
    fn every_way_to_change_a_file_is_noticed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().canonicalize().unwrap()).unwrap();
        let dir = root.join("proj/.x");
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir(root.join("other")).unwrap();
        let settings = dir.join("settings.json");
        let read = |path: &Utf8Path, compare| {
            let path = path.to_owned();
            Original::read(ControlFile { path, compare })
        };
        let restore = || {
            let _ = fs::remove_file(&settings);
            fs::write(&settings, r#"{"model":"m"}"#).unwrap();
        };
        restore();
        let before = read(&settings, Compare::Settings);
        assert_eq!(before.change(), None);

        fs::write(&settings, r#"{"model":"n"}"#).unwrap();
        let text = before.change().unwrap();
        assert!(text.ends_with("(changed: other: model)"), "{text}");
        // With comments, as OpenCode takes them.
        fs::write(&settings, "{\"model\":\"m\", // x\n\"hooks\":{},}").unwrap();
        let text = before.change().unwrap();
        assert!(text.contains("(changed: hooks/notify: hooks)"), "{text}");
        assert!(text.contains("review it"), "{text}");
        // The same text through a link.
        restore();
        fs::copy(&settings, root.join("other/settings.json")).unwrap();
        fs::remove_file(&settings).unwrap();
        symlink(root.join("other/settings.json"), &settings).unwrap();
        let text = before.change().unwrap();
        assert!(text.contains("now a symbolic link to"), "{text}");
        // Not a file at all.
        fs::remove_file(&settings).unwrap();
        fs::create_dir(&settings).unwrap();
        let text = before.change().unwrap();
        assert!(text.contains("cannot be read"), "{text}");
        fs::remove_dir(&settings).unwrap();
        restore();
        assert_eq!(before.change(), None);
        // The directory is a link, to one with the same file or to nothing.
        fs::rename(&dir, root.join("away")).unwrap();
        for target in [root.join("other"), root.join("nothing-yet")] {
            let _ = fs::remove_file(&dir);
            symlink(&target, &dir).unwrap();
            let text = before.change().unwrap();
            let leads = format!("its directory now leads to {target}");
            assert!(text.contains(&leads), "{text}");
        }
        fs::remove_file(&dir).unwrap();

        // A directory that is made in the session is not a link.
        let new = dir.join("rules/a.rules");
        let before = read(&new, Compare::Contents);
        assert_eq!(before.change(), None);
        fs::create_dir_all(new.parent().unwrap()).unwrap();
        assert_eq!(before.change(), None);
        fs::write(&new, "allow").unwrap();
        let text = before.change().unwrap();
        assert!(text.contains("(changed: new)"), "{text}");
        let before = read(&new, Compare::Contents);
        assert_eq!(before.kept(), None);
        fs::write(&new, "more").unwrap();
        assert!(before.change().unwrap().contains("(changed: contents)"));
        fs::remove_file(&new).unwrap();
        assert!(before.change().unwrap().contains("(changed: deleted)"));
    }

    #[test]
    fn a_directory_is_listed_to_a_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let root = Utf8PathBuf::from_path_buf(tmp.path().to_owned()).unwrap();
        fs::create_dir_all(root.join("a/b/c")).unwrap();
        for f in ["x.md", "x.txt", "a/y.md", "a/b/c/z.md"] {
            fs::write(root.join(f), "").unwrap();
        }
        // A directory that contains itself.
        symlink("..", root.join("a/loop")).unwrap();
        let is_one = |n: &str| n.ends_with(".md");
        let list = |depth| ControlFile::in_dir(&root, depth, Compare::Contents, is_one);
        assert_eq!(list(1).len(), 1);
        assert_eq!(list(2).len(), 2);
        for i in 0..MAX_ENTRIES {
            fs::write(root.join(format!("a/{i}.txt")), "").unwrap();
        }
        // Reported as a file that cannot be read.
        let last = list(2).pop().unwrap();
        assert_eq!(last.path, root.join("a"));
        assert!(Original::absent(last.clone()).change().is_some());
        assert_eq!(Original::read(last).change(), None, "it was so before");
        // Other files do not count in a single level.
        let list = || ControlFile::in_dir(&root.join("a"), 1, Compare::Settings, is_one);
        let files = list();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, root.join("a/y.md"));
        for i in 0..MAX_ENTRIES {
            fs::write(root.join(format!("a/{i}.md")), "").unwrap();
        }
        let files = list();
        assert!(files.len() <= MAX_ENTRIES);
        assert_eq!(files.last().unwrap().compare, Compare::TooMany);
    }

    #[test]
    fn names_that_an_agent_chose_are_shown_as_they_are() {
        assert_eq!(
            printable("a/\u{1b}[2Kb\n\u{202e}c é"),
            "a/\\u{1b}[2Kb\\n\\u{202e}c é"
        );
    }
}
