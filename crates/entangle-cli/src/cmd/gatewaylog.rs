//! `entangle logs gateway`: the audit files of agent sessions (spec §8.3).
//!
//! The MCP gateway runs inside `entangle agent run`, not inside the daemon,
//! so its log is not in the daemon's buffers. Each session writes one file
//! (`~/.entangle/agent-host/audit/<session>.jsonl`, see
//! [`entangle_agent_host::audit`]); this command reads them directly. It
//! needs no daemon, and works while a session runs and after it.

use super::logs::{print_lines, LogsArgs};
use anyhow::{Context, Result};
use entangle_agent_host::audit::{self, AuditEvent, AuditLine};
use entangle_agent_host::AuditDecision;
use entangle_observability::logs::{LogLevel, LogLine};
use entangle_rpc::methods::LogLineWire;
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How often `--follow` looks for new lines.
const POLL: Duration = Duration::from_millis(500);

/// Directory of the audit files.
pub(crate) fn audit_dir() -> PathBuf {
    crate::config::entangle_dir()
        .join("agent-host")
        .join("audit")
}

/// Which lines to show.
struct Query {
    level: LogLevel,
    filter: Option<String>,
    since_unix_ms: Option<u64>,
}

impl Query {
    fn matches(&self, l: &LogLine) -> bool {
        l.level >= self.level
            && self.since_unix_ms.is_none_or(|s| l.unix_ms >= s)
            && self.filter.as_deref().is_none_or(|f| l.matches_filter(f))
    }
}

/// An audit line in the shape of every other `entangle logs` line.
fn log_line(a: AuditLine) -> LogLine {
    let event = a.event.name().to_owned();
    let mut fields = vec![
        ("session".to_owned(), a.session),
        ("agent".to_owned(), a.agent),
    ];
    let mut add = |k: &str, v: String| fields.push((k.to_owned(), v));
    let (level, message) = match a.event {
        AuditEvent::SessionStarted {
            pid,
            gateway,
            servers,
        } => {
            add("pid", pid.to_string());
            add("gateway", gateway);
            add("servers", servers.join(","));
            (LogLevel::Info, "agent session started".to_owned())
        }
        AuditEvent::ToolCall {
            server,
            tool,
            decision,
            result,
            code,
            reason,
            duration_ms,
            request_bytes,
            reply_bytes,
            arguments,
            reply,
        } => {
            let level = match result.as_str() {
                "ok" => LogLevel::Info,
                "transport_error" => LogLevel::Error,
                _ => LogLevel::Warn,
            };
            let message = format!("{server}/{tool}: {result}");
            let decision = match decision {
                AuditDecision::Allow => "allow",
                AuditDecision::Deny => "deny",
            };
            add("decision", decision.to_owned());
            add("duration_ms", duration_ms.to_string());
            add("request_bytes", request_bytes.to_string());
            add("reply_bytes", reply_bytes.to_string());
            for (k, v) in [
                ("code", code.map(|c| c.to_string())),
                ("reason", reason),
                ("arguments", arguments),
                ("reply", reply),
            ] {
                if let Some(v) = v {
                    add(k, v);
                }
            }
            (level, message)
        }
        AuditEvent::RequestRefused {
            server,
            status,
            code,
            reason,
        } => {
            if let Some(s) = server {
                add("server", s);
            }
            add("status", status.to_string());
            add("code", code);
            add("reason", reason);
            (LogLevel::Warn, "request refused".to_owned())
        }
        AuditEvent::LimitReached { max_bytes } => {
            add("max_bytes", max_bytes.to_string());
            (
                LogLevel::Warn,
                "the audit file is full; further tool calls are denied and only counted".to_owned(),
            )
        }
        AuditEvent::SessionEnded {
            tool_calls,
            denied,
            refused,
            not_written,
        } => {
            add("tool_calls", tool_calls.to_string());
            add("denied", denied.to_string());
            add("refused", refused.to_string());
            add("not_written", not_written.to_string());
            (LogLevel::Info, "agent session ended".to_owned())
        }
    };
    LogLine {
        seq: a.seq,
        unix_ms: a.unix_ms,
        level,
        target: "entangle::audit".to_owned(),
        event: Some(event),
        message,
        fields,
    }
}

fn to_wire(l: LogLine) -> LogLineWire {
    LogLineWire {
        seq: l.seq,
        unix_ms: l.unix_ms,
        level: l.level.as_str().to_owned(),
        target: l.target,
        event: l.event,
        message: l.message,
        fields: l.fields,
    }
}

/// Oldest first across sessions; within one session in the order written.
fn sort(lines: &mut [LogLine]) {
    lines.sort_by(|a, b| {
        let key = |l: &LogLine| l.fields.first().map(|(_, session)| session.clone());
        (a.unix_ms, key(a), a.seq).cmp(&(b.unix_ms, key(b), b.seq))
    });
}

/// How far each file has been read.
type Offsets = BTreeMap<PathBuf, u64>;

/// The newest `tail` matching lines of all sessions, and where to continue.
fn tail(dir: &Path, query: &Query, tail: usize) -> Result<(Vec<LogLine>, Offsets)> {
    let mut offsets = Offsets::new();
    let mut lines: Vec<LogLine> = Vec::new();
    // Newest file first, so that old ones can be skipped unread.
    for f in audit::list(dir).with_context(|| format!("reading {}", dir.display()))? {
        let oldest_shown = (lines.len() >= tail).then(|| lines[0].unix_ms);
        let skip = query.since_unix_ms.is_some_and(|s| f.modified_ms < s)
            || oldest_shown.is_some_and(|t| f.modified_ms < t);
        if skip {
            offsets.insert(f.path, f.len);
            continue;
        }
        let mut newest = VecDeque::new();
        let read = audit::read_from(&f.path, 0, |l| {
            let l = log_line(l);
            if query.matches(&l) {
                if newest.len() == tail {
                    newest.pop_front();
                }
                newest.push_back(l);
            }
        });
        match read {
            Ok(at) => offsets.insert(f.path, at),
            // Deleted by another session's retention meanwhile.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("reading {}", f.path.display())),
        };
        lines.extend(newest);
        sort(&mut lines);
        lines.drain(..lines.len().saturating_sub(tail));
    }
    Ok((lines, offsets))
}

/// Matching lines written since `offsets`, in every session file (also new
/// ones), and move `offsets` on.
fn news(dir: &Path, query: &Query, offsets: &mut Offsets) -> Result<Vec<LogLine>> {
    let mut lines = Vec::new();
    let files = audit::list(dir).with_context(|| format!("reading {}", dir.display()))?;
    offsets.retain(|p, _| files.iter().any(|f| f.path == *p));
    for f in files {
        let from = offsets.get(&f.path).copied().unwrap_or(0);
        if f.len <= from {
            continue;
        }
        let read = audit::read_from(&f.path, from, |l| {
            let l = log_line(l);
            if query.matches(&l) {
                lines.push(l);
            }
        });
        match read {
            Ok(at) => offsets.insert(f.path, at),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("reading {}", f.path.display())),
        };
    }
    sort(&mut lines);
    Ok(lines)
}

/// Run `entangle logs gateway`.
pub(crate) async fn run(a: LogsArgs, dir: &Path) -> Result<()> {
    if a.tail == 0 {
        anyhow::bail!("--tail must be at least 1");
    }
    let level = match a.level.as_deref() {
        None => LogLevel::Trace,
        Some(l) => LogLevel::parse(l).ok_or_else(|| {
            anyhow::anyhow!("invalid --level '{l}': use trace, debug, info, warn or error")
        })?,
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    let mut query = Query {
        level,
        filter: a.filter.clone(),
        since_unix_ms: a
            .since
            .as_deref()
            .map(|s| {
                super::logs::parse_duration(s).map(|d| now.saturating_sub(d.as_millis() as u64))
            })
            .transpose()?,
    };
    let (lines, mut offsets) = tail(dir, &query, a.tail)?;
    if offsets.is_empty() {
        eprintln!(
            "no agent session has been recorded in {} (`entangle agent run` writes there)",
            dir.display()
        );
    }
    let print = |lines: Vec<LogLine>| {
        print_lines(&lines.into_iter().map(to_wire).collect::<Vec<_>>(), a.json)
    };
    if !print(lines)? || !a.follow {
        return Ok(());
    }
    // `--since` bounds the first page only.
    query.since_unix_ms = None;
    let follow = async {
        loop {
            tokio::time::sleep(POLL).await;
            if !print(news(dir, &query, &mut offsets)?)? {
                return Ok(());
            }
        }
    };
    tokio::select! {
        r = follow => r,
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_agent_host::{AuditFile, AuditOptions, AuditOutcome, AuditRecord, AuditSink as _};
    use serde_json::Value;

    fn call(f: &AuditFile, tool: &str, outcome: AuditOutcome) {
        let decision = match outcome {
            AuditOutcome::Denied { .. } => AuditDecision::Deny,
            _ => AuditDecision::Allow,
        };
        f.tool_call(
            &AuditRecord {
                seq: 0,
                timestamp_ms: 0,
                server: "fs".into(),
                tool: tool.into(),
                decision,
                duration_ms: 1,
                request_bytes: 2,
                reply_bytes: 3,
                outcome,
            },
            &Value::Null,
            None,
        );
        // Lines of different sessions are ordered by their time.
        std::thread::sleep(Duration::from_millis(2));
    }

    fn query() -> Query {
        Query {
            level: LogLevel::Trace,
            filter: None,
            since_unix_ms: None,
        }
    }

    fn messages(lines: &[LogLine]) -> Vec<&str> {
        lines.iter().map(|l| l.message.as_str()).collect()
    }

    #[test]
    fn the_newest_lines_of_all_sessions_then_what_is_new() {
        let dir = tempfile::tempdir().unwrap();
        let create = |id| AuditFile::create(dir.path(), id, "codex", AuditOptions::default());
        let (a, b) = (create("sess-a").unwrap(), create("sess-b").unwrap());
        call(&a, "one", AuditOutcome::Ok);
        call(&b, "two", AuditOutcome::Ok);
        let denied = AuditOutcome::Denied {
            reason: "deny pattern 'fs/*'".into(),
        };
        call(&a, "three", denied);
        let (lines, mut offsets) = tail(dir.path(), &query(), 2).unwrap();
        assert_eq!(messages(&lines), ["fs/two: ok", "fs/three: denied"]);
        assert_eq!(lines[1].level, LogLevel::Warn);
        assert!(lines[1]
            .fields
            .contains(&("reason".into(), "deny pattern 'fs/*'".into())));

        assert!(news(dir.path(), &query(), &mut offsets).unwrap().is_empty());
        let c = create("sess-c").unwrap();
        call(&c, "four", AuditOutcome::Ok);
        call(&a, "five", AuditOutcome::Ok);
        let new = news(dir.path(), &query(), &mut offsets).unwrap();
        assert_eq!(messages(&new), ["fs/four: ok", "fs/five: ok"]);
        assert!(news(dir.path(), &query(), &mut offsets).unwrap().is_empty());
    }

    #[test]
    fn level_filter_and_since() {
        let dir = tempfile::tempdir().unwrap();
        let f = AuditFile::create(dir.path(), "sess-x", "codex", AuditOptions::default()).unwrap();
        call(&f, "read", AuditOutcome::Ok);
        let failed = AuditOutcome::TransportError {
            message: "gone".into(),
        };
        call(&f, "write", failed);
        let get = |q: Query| tail(dir.path(), &q, 10).unwrap().0.len();
        assert_eq!(get(query()), 2);
        let level = LogLevel::Error;
        assert_eq!(get(Query { level, ..query() }), 1);
        for (filter, n) in [("sess-x", 2), ("WRITE", 1), ("tool_call", 2), ("nope", 0)] {
            let filter = Some(filter.to_owned());
            assert_eq!(get(Query { filter, ..query() }), n);
        }
        let since_unix_ms = Some(u64::MAX);
        assert_eq!(
            get(Query {
                since_unix_ms,
                ..query()
            }),
            0
        );
        assert!(tail(&dir.path().join("none"), &query(), 1)
            .unwrap()
            .1
            .is_empty());
    }
}
