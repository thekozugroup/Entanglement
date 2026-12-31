//! The audit file of an agent session (spec §8.3): one append-only file of
//! JSON lines per session, readable while the session runs and after it.
//!
//! What is written: when the session started and ended, every `tools/call`
//! (server, tool, decision, result, duration, sizes) and every request the
//! gateway refused. Tool arguments and results are **not** written unless
//! [`AuditOptions::include_payloads`] is set; the text of a server's error is
//! part of its result and is left out too.
//!
//! Bounds: a file stops growing at [`AuditLimits::max_session_bytes`]. Before
//! that, a `limit_reached` line is written and the gateway denies all further
//! tool calls, so none runs without a record; the last line counts what was
//! not written. What an agent can cause without a tool running has a smaller
//! share: at most [`MAX_REFUSED_LINES`] refused requests are written one by
//! one, and denied calls up to a quarter of the file. Payloads are written
//! only in the first half. [`prune`] deletes files that are too old or too
//! many; the file of a running session is locked and never deleted.

use crate::gateway::{AuditDecision, AuditOutcome, AuditRecord, AuditSink, RefusedRequest};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, Read as _, Seek, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Refused requests written one by one; later ones are only counted. They
/// need no valid token, so any local process can cause them.
pub const MAX_REFUSED_LINES: u64 = 1_000;

/// Longest arguments or result text kept with
/// [`AuditOptions::include_payloads`].
const PAYLOAD_CAP: usize = 64 * 1024;

/// Room kept for the `limit_reached` and `session_ended` lines.
const CLOSING_RESERVE: u64 = 4 * 1024;

/// Largest room kept for the calls that run when the file becomes full.
const RUNNING_RESERVE: u64 = 256 * 1024;

/// How much audit data is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditLimits {
    /// Largest file of one session.
    pub max_session_bytes: u64,
    /// Largest total of all session files; the oldest are deleted first.
    pub max_total_bytes: u64,
    /// Files last written longer ago are deleted.
    pub max_age: Duration,
}

impl Default for AuditLimits {
    fn default() -> Self {
        Self {
            max_session_bytes: 32 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_age: Duration::from_secs(30 * 24 * 3600),
        }
    }
}

/// What to write.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuditOptions {
    /// Also write tool arguments and results (each cut at 64 KiB).
    pub include_payloads: bool,
    /// See [`AuditLimits`].
    pub limits: AuditLimits,
}

/// One line of an audit file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuditLine {
    /// Position within the session, from 0.
    pub seq: u64,
    /// When it was written, in milliseconds since the Unix epoch.
    pub unix_ms: u64,
    /// Session id (`sess-…`, also `ENTANGLE_SESSION_ID` of the agent).
    pub session: String,
    /// Agent name.
    pub agent: String,
    /// What happened.
    #[serde(flatten)]
    pub event: AuditEvent,
}

/// What an [`AuditLine`] reports.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum AuditEvent {
    /// The gateway is up and the agent is about to start.
    SessionStarted {
        /// Process id of `entangle agent run`.
        pid: u32,
        /// Base URL of the session's gateway.
        gateway: String,
        /// Names of the MCP servers the gateway serves.
        servers: Vec<String>,
    },
    /// A `tools/call`, allowed or denied.
    ToolCall {
        /// Server (gateway route) name.
        server: String,
        /// Tool name, cut at 256 bytes.
        tool: String,
        /// Policy decision.
        decision: AuditDecision,
        /// `ok`, `tool_error`, `rpc_error`, `denied` or `transport_error`.
        result: String,
        /// JSON-RPC error code of an `rpc_error`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<i64>,
        /// Why the gateway denied the call or could not complete it. Never
        /// text from the server's reply.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
        /// From receipt to reply.
        duration_ms: u64,
        /// Size of the JSON-RPC request.
        request_bytes: u64,
        /// Size of the JSON-RPC reply (0: none).
        reply_bytes: u64,
        /// The arguments as JSON text, when payloads are recorded.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        arguments: Option<String>,
        /// The reply as JSON text, when payloads are recorded.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply: Option<String>,
    },
    /// A request the gateway refused before it became a tool call.
    RequestRefused {
        /// The server name in the request path, when there is one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server: Option<String>,
        /// HTTP status of the answer.
        status: u16,
        /// Stable code (`ENTANGLE-E0670`, …).
        code: String,
        /// Why.
        reason: String,
    },
    /// The file is full. Tool calls that were running are still written;
    /// later ones are denied and, like all other events, counted only.
    LimitReached {
        /// The limit in bytes.
        max_bytes: u64,
    },
    /// The session ended normally.
    SessionEnded {
        /// Tool calls, allowed and denied, written or not.
        tool_calls: u64,
        /// Tool calls the policy denied.
        denied: u64,
        /// Refused requests, written or not.
        refused: u64,
        /// Events that were not written (limits, failed writes).
        not_written: u64,
    },
}

impl AuditEvent {
    /// The event name as in the file.
    pub fn name(&self) -> &'static str {
        match self {
            Self::SessionStarted { .. } => "session_started",
            Self::ToolCall { .. } => "tool_call",
            Self::RequestRefused { .. } => "request_refused",
            Self::LimitReached { .. } => "limit_reached",
            Self::SessionEnded { .. } => "session_ended",
        }
    }
}

#[derive(Debug)]
struct Inner {
    file: File,
    written: u64,
    seq: u64,
    tool_calls: u64,
    denied: u64,
    refused: u64,
    not_written: u64,
    /// The bytes of the lines about denied calls.
    denied_bytes: u64,
    /// Denied calls are no longer written.
    denied_full: bool,
    /// The `limit_reached` line is written.
    limit_reached: bool,
    failure: Option<String>,
}

/// The audit file of a running session. An [`AuditSink`] for
/// [`Gateway::with_audit_sink`](crate::Gateway::with_audit_sink).
#[derive(Debug)]
pub struct AuditFile {
    path: PathBuf,
    session: String,
    agent: String,
    options: AuditOptions,
    inner: Mutex<Inner>,
}

impl AuditFile {
    /// Create `<dir>/<session>.jsonl` (mode 0600; `dir` 0700 when it is
    /// created) and lock it for as long as the value lives. An existing file
    /// is refused.
    pub fn create(
        dir: &Path,
        session: &str,
        agent: &str,
        options: AuditOptions,
    ) -> io::Result<Self> {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        let mut o = OpenOptions::new();
        o.append(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
            b.mode(0o700);
            o.mode(0o600);
        }
        b.create(dir)?;
        let path = dir.join(format!("{session}.jsonl"));
        let file = o.open(&path)?;
        // Only [`prune`] of another session looks at this lock.
        file.try_lock().map_err(io::Error::from)?;
        Ok(Self {
            path,
            session: session.to_owned(),
            agent: agent.to_owned(),
            options,
            inner: Mutex::new(Inner {
                file,
                written: 0,
                seq: 0,
                tool_calls: 0,
                denied: 0,
                refused: 0,
                not_written: 0,
                denied_bytes: 0,
                denied_full: false,
                limit_reached: false,
                failure: None,
            }),
        })
    }

    /// Where the file is.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The first write that failed, if any.
    pub fn failure(&self) -> Option<String> {
        self.inner.lock().failure.clone()
    }

    /// How many events were only counted, see
    /// [`AuditEvent::SessionEnded::not_written`].
    pub fn not_written(&self) -> u64 {
        self.inner.lock().not_written
    }

    /// Write the `session_started` line.
    pub fn started(&self, gateway: String, servers: Vec<String>) {
        self.append(
            &mut self.inner.lock(),
            AuditEvent::SessionStarted {
                pid: std::process::id(),
                gateway,
                servers,
            },
        );
    }

    /// Write the `session_ended` line.
    pub fn ended(&self) {
        let mut inner = self.inner.lock();
        let event = AuditEvent::SessionEnded {
            tool_calls: inner.tool_calls,
            denied: inner.denied,
            refused: inner.refused,
            not_written: inner.not_written,
        };
        self.append(&mut inner, event);
    }

    fn line(&self, seq: u64, event: AuditEvent) -> Vec<u8> {
        let mut line = serde_json::to_vec(&AuditLine {
            seq,
            unix_ms: now_ms(),
            session: self.session.clone(),
            agent: self.agent.clone(),
            event,
        })
        .unwrap_or_default();
        line.push(b'\n');
        line
    }

    fn append(&self, inner: &mut Inner, event: AuditEvent) {
        let last = matches!(event, AuditEvent::SessionEnded { .. });
        let allowed_call = matches!(
            event,
            AuditEvent::ToolCall {
                decision: AuditDecision::Allow,
                ..
            }
        );
        let max = self.options.limits.max_session_bytes;
        let line = self.line(inner.seq, event);
        let fits = inner.written + line.len() as u64 + CLOSING_RESERVE <= max;
        if last || (fits && (allowed_call || !inner.limit_reached)) {
            self.write(inner, &line);
            return;
        }
        inner.not_written += 1;
        self.limit_reached(inner);
    }

    /// Say once that the file is full.
    fn limit_reached(&self, inner: &mut Inner) {
        if std::mem::replace(&mut inner.limit_reached, true) {
            return;
        }
        let max = self.options.limits.max_session_bytes;
        tracing::warn!(
            file = %self.path.display(),
            max_bytes = max,
            "the audit file of this session is full; further tool calls are denied"
        );
        let line = self.line(inner.seq, AuditEvent::LimitReached { max_bytes: max });
        self.write(inner, &line);
    }

    /// One `write` per line on a file opened for appending: a reader never
    /// sees two lines mixed, at most an unfinished last one.
    fn write(&self, inner: &mut Inner, line: &[u8]) {
        match inner.file.write_all(line) {
            Ok(()) => {
                inner.written += line.len() as u64;
                inner.seq += 1;
            }
            Err(e) => {
                inner.not_written += 1;
                if inner.failure.is_none() {
                    tracing::error!(file = %self.path.display(), error = %e, "audit write failed");
                    inner.failure = Some(e.to_string());
                }
            }
        }
    }
}

impl AuditSink for AuditFile {
    fn tool_call(&self, record: &AuditRecord, arguments: &Value, reply: Option<&Value>) {
        let (result, code, reason) = match &record.outcome {
            AuditOutcome::Ok => ("ok", None, None),
            AuditOutcome::ToolError => ("tool_error", None, None),
            // The message is the server's own text: part of the result.
            AuditOutcome::RpcError { code, .. } => ("rpc_error", Some(*code), None),
            AuditOutcome::Denied { reason } => ("denied", None, Some(reason.clone())),
            AuditOutcome::TransportError { message } => {
                ("transport_error", None, Some(message.clone()))
            }
        };
        let max = self.options.limits.max_session_bytes;
        let include = self.options.include_payloads && self.inner.lock().written < max / 2;
        let payload = |v: &Value| include.then(|| crate::gateway::clip(v.to_string(), PAYLOAD_CAP));
        let event = AuditEvent::ToolCall {
            server: record.server.clone(),
            tool: record.tool.clone(),
            decision: record.decision,
            result: result.to_owned(),
            code,
            reason,
            duration_ms: record.duration_ms,
            request_bytes: record.request_bytes,
            reply_bytes: record.reply_bytes,
            arguments: payload(arguments),
            reply: reply.and_then(payload),
        };
        let mut inner = self.inner.lock();
        inner.tool_calls += 1;
        if record.decision == AuditDecision::Allow {
            self.append(&mut inner, event);
            return;
        }
        inner.denied += 1;
        if inner.denied_full || inner.denied_bytes >= max / 4 {
            inner.not_written += 1;
            if !std::mem::replace(&mut inner.denied_full, true) {
                tracing::warn!(
                    file = %self.path.display(),
                    "the agent made very many calls that were denied; further ones are only \
                     counted in the audit file"
                );
            }
            return;
        }
        let before = inner.written;
        self.append(&mut inner, event);
        inner.denied_bytes += inner.written - before;
    }

    fn full(&self) -> bool {
        let max = self.options.limits.max_session_bytes;
        let mut inner = self.inner.lock();
        let kept = CLOSING_RESERVE + RUNNING_RESERVE.min(max / 8);
        if !inner.limit_reached && inner.written + kept > max {
            self.limit_reached(&mut inner);
        }
        inner.limit_reached
    }

    fn refused(&self, request: &RefusedRequest) {
        let mut inner = self.inner.lock();
        inner.refused += 1;
        if inner.refused > MAX_REFUSED_LINES {
            inner.not_written += 1;
            return;
        }
        self.append(
            &mut inner,
            AuditEvent::RequestRefused {
                server: request.server.clone(),
                status: request.status,
                code: request.code.to_owned(),
                reason: request.reason.clone(),
            },
        );
    }
}

fn now_ms() -> u64 {
    unix_ms(SystemTime::now())
}

fn unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// An audit file in a directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditFileInfo {
    /// Its path.
    pub path: PathBuf,
    /// Its size.
    pub len: u64,
    /// When it was last written, in milliseconds since the Unix epoch.
    pub modified_ms: u64,
}

/// The audit files in `dir`, the one written last first. Empty when the
/// directory does not exist.
pub fn list(dir: &Path) -> io::Result<Vec<AuditFileInfo>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if path.extension().is_none_or(|e| e != "jsonl") {
            continue;
        }
        // One deleted meanwhile is skipped; a link is not followed.
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_file() {
            out.push(AuditFileInfo {
                path,
                len: meta.len(),
                modified_ms: meta.modified().map_or(0, unix_ms),
            });
        }
    }
    out.sort_by(|a, b| {
        b.modified_ms
            .cmp(&a.modified_ms)
            .then_with(|| a.path.cmp(&b.path))
    });
    Ok(out)
}

/// Read the complete lines of `path` from byte `offset` on, handing each to
/// `each`, and return the offset to continue from. An unfinished last line
/// (being written right now) is left for the next call; a line that does not
/// parse is skipped.
pub fn read_from(path: &Path, offset: u64, mut each: impl FnMut(AuditLine)) -> io::Result<u64> {
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut reader = io::BufReader::new(file);
    let mut at = offset;
    let mut line = Vec::new();
    loop {
        line.clear();
        // The longest line this module writes is far below this.
        let n = (&mut reader)
            .take(16 * PAYLOAD_CAP as u64)
            .read_until(b'\n', &mut line)?;
        if n == 0 || line.last() != Some(&b'\n') {
            return Ok(at);
        }
        at += n as u64;
        if let Ok(l) = serde_json::from_slice(&line) {
            each(l);
        }
    }
}

// ---------------------------------------------------------------------------
// Retention
// ---------------------------------------------------------------------------

/// Delete audit files in `dir` older than `limits.max_age`, then the oldest
/// ones until the rest is at most `limits.max_total_bytes`. The file of a
/// running session is never deleted. Returns how many were deleted; a file
/// that cannot be deleted is an error after the others were tried.
pub fn prune(dir: &Path, limits: &AuditLimits) -> io::Result<usize> {
    let files = list(dir)?;
    let now = now_ms();
    let max_age = u64::try_from(limits.max_age.as_millis()).unwrap_or(u64::MAX);
    let (mut kept, mut deleted, mut failed) = (0u64, 0, None);
    for f in files {
        let too_old = now.saturating_sub(f.modified_ms) > max_age;
        if !too_old && kept.saturating_add(f.len) <= limits.max_total_bytes {
            kept += f.len;
            continue;
        }
        let in_use = File::open(&f.path).is_ok_and(|file| file.try_lock().is_err());
        if in_use {
            kept = kept.saturating_add(f.len);
            continue;
        }
        match std::fs::remove_file(&f.path) {
            Ok(()) => deleted += 1,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => failed = Some(e),
        }
    }
    failed.map_or(Ok(deleted), Err)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(outcome: AuditOutcome) -> AuditRecord {
        AuditRecord {
            seq: 0,
            timestamp_ms: 0,
            server: "fs".into(),
            tool: "read".into(),
            decision: if matches!(outcome, AuditOutcome::Denied { .. }) {
                AuditDecision::Deny
            } else {
                AuditDecision::Allow
            },
            duration_ms: 3,
            request_bytes: 10,
            reply_bytes: 20,
            outcome,
        }
    }

    fn lines(path: &Path) -> Vec<AuditLine> {
        let mut out = Vec::new();
        read_from(path, 0, |l| out.push(l)).unwrap();
        out
    }

    fn with_limit(max_session_bytes: u64) -> AuditOptions {
        AuditOptions {
            limits: AuditLimits {
                max_session_bytes,
                ..AuditLimits::default()
            },
            ..AuditOptions::default()
        }
    }

    #[test]
    fn a_session_is_written_without_arguments_or_results() {
        let dir = tempfile::tempdir().unwrap();
        let audit = dir.path().join("agent-host/audit");
        let f = AuditFile::create(&audit, "sess-1", "codex", AuditOptions::default()).unwrap();
        f.started("127.0.0.1:1".into(), vec!["fs".into()]);
        let (args, reply) = (
            serde_json::json!({"path": "/secret-path"}),
            serde_json::json!({"result": "secret-content"}),
        );
        f.tool_call(&record(AuditOutcome::Ok), &args, Some(&reply));
        let error = AuditOutcome::RpcError {
            code: -5,
            message: "secret-error".into(),
        };
        f.tool_call(&record(error), &args, Some(&reply));
        f.refused(&RefusedRequest {
            server: None,
            status: 401,
            code: "ENTANGLE-E0670",
            reason: "missing or invalid bearer token".into(),
        });
        // Readable while the session runs.
        assert_eq!(lines(f.path()).len(), 4);
        f.ended();
        let text = std::fs::read_to_string(f.path()).unwrap();
        assert!(!text.contains("secret"), "{text}");
        let all = lines(f.path());
        assert!(all
            .iter()
            .all(|l| l.session == "sess-1" && l.agent == "codex"));
        assert_eq!(
            all.iter().map(|l| l.seq).collect::<Vec<_>>(),
            [0, 1, 2, 3, 4]
        );
        assert!(matches!(
            &all[2].event,
            AuditEvent::ToolCall { result, code: Some(-5), request_bytes: 10, reply_bytes: 20, .. }
                if result == "rpc_error"
        ));
        assert_eq!(
            all[4].event,
            AuditEvent::SessionEnded {
                tool_calls: 2,
                denied: 0,
                refused: 1,
                not_written: 0
            }
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(f.path()), 0o600);
            assert_eq!(mode(&audit), 0o700);
        }
        assert!(
            AuditFile::create(&audit, "sess-1", "codex", AuditOptions::default()).is_err(),
            "a file is never taken over"
        );
    }

    #[test]
    fn payloads_are_written_on_request_and_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let options = AuditOptions {
            include_payloads: true,
            ..AuditOptions::default()
        };
        let f = AuditFile::create(dir.path(), "sess-2", "codex", options).unwrap();
        let big = serde_json::json!({ "x": "y".repeat(3 * PAYLOAD_CAP) });
        f.tool_call(
            &record(AuditOutcome::Ok),
            &serde_json::json!({"path": "a"}),
            Some(&big),
        );
        let AuditEvent::ToolCall {
            arguments, reply, ..
        } = lines(f.path()).remove(0).event
        else {
            panic!()
        };
        assert_eq!(arguments.unwrap(), r#"{"path":"a"}"#);
        let reply = reply.unwrap();
        assert!(reply.len() < PAYLOAD_CAP + 100 && reply.contains("truncated"));
    }

    #[test]
    fn a_full_file_says_so_and_the_last_line_counts_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let max = 8 * 1024;
        let f = AuditFile::create(dir.path(), "sess-3", "codex", with_limit(max)).unwrap();
        for _ in 0..200 {
            f.tool_call(&record(AuditOutcome::Ok), &Value::Null, None);
        }
        f.ended();
        assert!(std::fs::metadata(f.path()).unwrap().len() <= max);
        let all = lines(f.path());
        let written = all.iter().filter(|l| l.event.name() == "tool_call").count() as u64;
        assert!(written > 0 && written < 200);
        assert_eq!(
            all[all.len() - 2].event,
            AuditEvent::LimitReached { max_bytes: max }
        );
        assert_eq!(
            all[all.len() - 1].event,
            AuditEvent::SessionEnded {
                tool_calls: 200,
                denied: 0,
                refused: 0,
                not_written: 200 - written
            }
        );
    }

    /// An agent can cause denied calls at will; they must not use up the
    /// room for the calls that run.
    #[test]
    fn a_flood_of_denied_calls_leaves_room_for_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let max = 256 * 1024;
        let f = AuditFile::create(dir.path(), "sess-6", "codex", with_limit(max)).unwrap();
        let mut denied = record(AuditOutcome::Denied {
            reason: "x".repeat(500),
        });
        denied.decision = AuditDecision::Deny;
        for _ in 0..2_000 {
            f.tool_call(&denied, &Value::Null, None);
        }
        assert!(!f.full());
        f.tool_call(&record(AuditOutcome::Ok), &Value::Null, None);
        f.ended();
        let all = lines(f.path());
        assert!(std::fs::metadata(f.path()).unwrap().len() < max / 2);
        let AuditEvent::ToolCall { result, .. } = &all[all.len() - 2].event else {
            panic!("{all:?}")
        };
        assert_eq!(result, "ok");
        let written = all.len() as u64 - 1;
        assert_eq!(f.not_written(), 2_001 - written);
        assert!(matches!(
            all[all.len() - 1].event,
            AuditEvent::SessionEnded { tool_calls: 2_001, denied: 2_000, not_written, .. }
                if not_written == f.not_written()
        ));
    }

    /// `full` comes early enough that the calls running then are recorded.
    #[test]
    fn running_calls_are_written_after_the_limit_line() {
        let dir = tempfile::tempdir().unwrap();
        let max = 64 * 1024;
        let options = AuditOptions {
            include_payloads: true,
            ..with_limit(max)
        };
        let f = AuditFile::create(dir.path(), "sess-7", "codex", options).unwrap();
        let big = serde_json::json!("y".repeat(2_000));
        let mut calls = 0;
        while !f.full() {
            f.tool_call(&record(AuditOutcome::Ok), &big, None);
            calls += 1;
            assert!(calls < 1_000);
        }
        f.tool_call(&record(AuditOutcome::Ok), &big, None);
        f.ended();
        let all = lines(f.path());
        let tail: Vec<&str> = all.iter().rev().take(3).map(|l| l.event.name()).collect();
        assert_eq!(tail, ["session_ended", "tool_call", "limit_reached"]);
        assert_eq!((all.len(), f.not_written()), (calls + 3, 0));
        // Payloads stop at half of the file.
        let with = |l: &&AuditLine| {
            matches!(
                &l.event,
                AuditEvent::ToolCall {
                    arguments: Some(_),
                    ..
                }
            )
        };
        let payloads = all.iter().filter(with).count();
        assert!(payloads > 10 && payloads < 20, "{payloads} of {calls}");
    }

    /// Refused requests need no token: a flood of them must not fill the
    /// file, so that tool calls are still recorded.
    #[test]
    fn a_flood_of_refused_requests_is_counted() {
        let dir = tempfile::tempdir().unwrap();
        let f = AuditFile::create(dir.path(), "sess-4", "codex", AuditOptions::default()).unwrap();
        for _ in 0..MAX_REFUSED_LINES + 5 {
            f.refused(&RefusedRequest {
                server: Some("x".into()),
                status: 404,
                code: "ENTANGLE-E0668",
                reason: "unknown".into(),
            });
        }
        f.tool_call(&record(AuditOutcome::Ok), &Value::Null, None);
        f.ended();
        let all = lines(f.path());
        assert_eq!(all.len() as u64, MAX_REFUSED_LINES + 2);
        assert_eq!(all[all.len() - 2].event.name(), "tool_call");
        assert!(matches!(
            all[all.len() - 1].event,
            AuditEvent::SessionEnded {
                refused: 1005,
                not_written: 5,
                ..
            }
        ));
    }

    #[test]
    fn reading_continues_at_an_offset_and_waits_for_a_complete_line() {
        let dir = tempfile::tempdir().unwrap();
        let f = AuditFile::create(dir.path(), "sess-5", "codex", AuditOptions::default()).unwrap();
        f.ended();
        let mut n = 0;
        let at = read_from(f.path(), 0, |_| n += 1).unwrap();
        assert_eq!(n, 1);
        let mut raw = OpenOptions::new().append(true).open(f.path()).unwrap();
        raw.write_all(b"not json\n{\"seq\":").unwrap();
        let at = read_from(f.path(), at, |_| n += 1).unwrap();
        assert_eq!(n, 1, "neither the bad nor the unfinished line");
        let rest = String::from_utf8(f.line(7, AuditEvent::LimitReached { max_bytes: 1 })).unwrap();
        raw.write_all(rest.strip_prefix("{\"seq\":").unwrap().as_bytes())
            .unwrap();
        read_from(f.path(), at, |l| {
            assert_eq!(l.seq, 7);
            n += 1;
        })
        .unwrap();
        assert_eq!(n, 2);
    }

    #[test]
    fn prune_deletes_by_age_and_total_but_never_a_running_session() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str, age_secs: u64, len: usize| {
            let path = dir.path().join(format!("{name}.jsonl"));
            std::fs::write(&path, vec![b'x'; len]).unwrap();
            let t = SystemTime::now() - Duration::from_secs(age_secs);
            File::options()
                .append(true)
                .open(&path)
                .unwrap()
                .set_modified(t)
                .unwrap();
            path
        };
        let new = file("new", 10, 100);
        let mid = file("mid", 20, 100);
        let big = file("big", 30, 100);
        let old = file("old", 5_000, 1);
        let live = file("live", 9_000, 1);
        let held = File::open(&live).unwrap();
        held.lock().unwrap();
        std::fs::write(dir.path().join("other.txt"), "x").unwrap();
        let limits = AuditLimits {
            max_total_bytes: 250,
            max_age: Duration::from_secs(1_000),
            ..AuditLimits::default()
        };
        assert_eq!(prune(dir.path(), &limits).unwrap(), 2);
        assert!(new.exists() && mid.exists() && live.exists());
        assert!(!big.exists() && !old.exists());
        assert!(dir.path().join("other.txt").exists());
        assert_eq!(prune(&dir.path().join("missing"), &limits).unwrap(), 0);
    }
}
