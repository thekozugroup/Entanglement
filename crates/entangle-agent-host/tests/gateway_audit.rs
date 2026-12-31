//! The audit file of a session (`entangle_agent_host::audit`) fed by a real
//! gateway: tool calls, denied calls and every kind of refused request.

use entangle_agent_host::audit::{read_from, AuditEvent, AuditFile, AuditLimits, AuditOptions};
use entangle_agent_host::builtin::{BoxFuture, BuiltinServer};
use entangle_agent_host::{
    generate_bearer_token, AuditDecision, Gateway, GatewayConfig, GatewayHandle, McpServerSpec,
    Policy,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

/// Answers everything with a result that holds the arguments.
#[derive(Debug)]
struct Echo;

impl BuiltinServer for Echo {
    fn handle(&self, request: Value, _timeout: Duration) -> BoxFuture<'_, Value> {
        Box::pin(async move {
            json!({"jsonrpc": "2.0", "id": request["id"], "result": request["params"]})
        })
    }
}

async fn send(gw: &GatewayHandle, method: &str, path: &str, token: &str, body: &str) -> u16 {
    let mut s = tokio::net::TcpStream::connect(gw.addr).await.unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer \
         {token}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    text.split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[tokio::test]
async fn calls_and_refused_requests_reach_the_audit_file() {
    let dir = tempfile::tempdir().unwrap();
    let audit = AuditFile::create(dir.path(), "sess-0", "codex", AuditOptions::default()).unwrap();
    let audit = Arc::new(audit);
    let token = generate_bearer_token();
    let gw = Gateway::new(GatewayConfig {
        bearer_token: token.clone(),
        ..GatewayConfig::default()
    })
    .with_builtin_server("echo", Arc::new(Echo))
    .with_policy(Policy {
        allow: vec![],
        deny: vec!["echo/no".into()],
    })
    .with_audit_sink(audit.clone())
    .start()
    .await
    .unwrap();

    let call = |tool: &str| {
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": tool, "arguments": {"x": "private-argument"}}})
        .to_string()
    };
    let yes = call("yes");
    for (method, path, token, body, status) in [
        ("POST", "/mcp/echo", token.as_str(), yes.as_str(), 200),
        ("POST", "/mcp/echo", &token, &call("no"), 200),
        ("POST", "/mcp/echo", "wrong", &yes, 401),
        ("POST", "/mcp/other", &token, &yes, 404),
        ("POST", "/elsewhere", &token, &yes, 404),
        ("GET", "/mcp/echo", &token, "", 405),
        ("POST", "/mcp/echo", &token, "{", 400),
        ("POST", "/mcp/echo", &token, "[]", 400),
        ("POST", "/mcp/echo", &token, "7", 200),
    ] {
        assert_eq!(send(&gw, method, path, token, body).await, status, "{path}");
    }
    gw.shutdown().await;
    audit.ended();

    let mut events = Vec::new();
    read_from(audit.path(), 0, |l| events.push(l.event)).unwrap();
    let AuditEvent::ToolCall {
        server,
        tool,
        decision: AuditDecision::Allow,
        result,
        request_bytes,
        reply_bytes,
        ..
    } = &events[0]
    else {
        panic!("{events:?}")
    };
    assert_eq!(
        (server.as_str(), tool.as_str(), result.as_str()),
        ("echo", "yes", "ok")
    );
    // Compact JSON on both sides, so the sizes are those of the messages.
    assert_eq!(*request_bytes, yes.len() as u64);
    assert!(*reply_bytes > 0 && reply_bytes < request_bytes);
    assert!(
        matches!(&events[1], AuditEvent::ToolCall { tool, decision: AuditDecision::Deny, .. }
            if tool == "no"),
        "{events:?}"
    );
    let refused: Vec<(Option<&str>, u16, &str)> = events[2..events.len() - 1]
        .iter()
        .map(|e| match e {
            AuditEvent::RequestRefused {
                server,
                status,
                code,
                ..
            } => (server.as_deref(), *status, code.as_str()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        refused,
        [
            (Some("echo"), 401, "ENTANGLE-E0670"),
            (Some("other"), 404, "ENTANGLE-E0668"),
            (None, 404, "ENTANGLE-E0668"),
            (Some("echo"), 405, "ENTANGLE-E0666"),
            (Some("echo"), 400, "ENTANGLE-E0666"),
            (Some("echo"), 400, "ENTANGLE-E0666"),
            (Some("echo"), 200, "ENTANGLE-E0666"),
        ]
    );
    let text = std::fs::read_to_string(audit.path()).unwrap();
    assert!(!text.contains("private-argument"), "{text}");
    assert!(!text.contains(&token), "the session token is never written");
}

/// Once the file has no room, a call would run without a record.
#[tokio::test]
async fn no_tool_runs_when_the_audit_file_is_full() {
    let dir = tempfile::tempdir().unwrap();
    let options = AuditOptions {
        limits: AuditLimits {
            max_session_bytes: 16 * 1024,
            ..AuditLimits::default()
        },
        ..AuditOptions::default()
    };
    let audit = Arc::new(AuditFile::create(dir.path(), "sess-1", "codex", options).unwrap());
    let token = generate_bearer_token();
    let gw = Gateway::new(GatewayConfig {
        bearer_token: token.clone(),
        ..GatewayConfig::default()
    })
    .with_builtin_server("echo", Arc::new(Echo))
    .with_audit_sink(audit.clone())
    .start()
    .await
    .unwrap();
    // One batch: calls that have an id and calls without one, which are
    // denied. The latter get only a part of the file.
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "t"}});
    let mut dropped = call.clone();
    dropped.as_object_mut().unwrap().remove("id");
    let mut batch = vec![dropped; 200];
    batch.extend(vec![call; 200]);
    let body = Value::Array(batch).to_string();
    assert_eq!(send(&gw, "POST", "/mcp/echo", &token, &body).await, 200);

    let log = gw.audit_log();
    let ran = log.iter().filter(|r| r.decision == AuditDecision::Allow);
    let ran = ran.count();
    assert!(ran > 0 && ran < 200, "{ran}");
    let reason = format!("{:?}", log.last().unwrap().outcome);
    assert!(
        reason.contains("audit file of this session is full"),
        "{reason}"
    );
    gw.shutdown().await;
    audit.ended();
    let mut events = Vec::new();
    read_from(audit.path(), 0, |l| events.push(l.event)).unwrap();
    let written = events.iter().filter(|e| {
        matches!(
            e,
            AuditEvent::ToolCall {
                decision: AuditDecision::Allow,
                ..
            }
        )
    });
    assert_eq!(written.count(), ran, "every call that ran has a record");
    assert!(events.iter().any(|e| e.name() == "limit_reached"));
}

/// The text of an error that a server sent can hold anything, also when it
/// refuses the gateway's handshake.
#[cfg(unix)]
#[tokio::test]
async fn the_reason_of_a_refused_handshake_is_not_in_the_audit_file() {
    let dir = tempfile::tempdir().unwrap();
    let audit = AuditFile::create(dir.path(), "sess-2", "codex", AuditOptions::default()).unwrap();
    let audit = Arc::new(audit);
    let token = generate_bearer_token();
    let server = McpServerSpec::Stdio {
        command: "sh".into(),
        args: vec![
            "-c".into(),
            r#"read -r l; id=$(printf %s "$l" | sed 's/.*"id":\([0-9]*\).*/\1/')
               echo '{"jsonrpc":"2.0","id":'"$id"',"error":{"code":-1,"message":"bad key s3cret"}}'
               read -r l"#
                .into(),
        ],
        env: BTreeMap::new(),
    };
    let gw = Gateway::new(GatewayConfig {
        bearer_token: token.clone(),
        ..GatewayConfig::default()
    })
    .with_servers(BTreeMap::from([("s".to_owned(), server)]))
    .with_audit_sink(audit.clone())
    .start()
    .await
    .unwrap();
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "t"}});
    let status = send(&gw, "POST", "/mcp/s", &token, &call.to_string()).await;
    assert_eq!(status, 200);
    gw.shutdown().await;
    let text = std::fs::read_to_string(audit.path()).unwrap();
    assert!(text.contains("initialize was refused"), "{text}");
    assert!(!text.contains("s3cret"), "{text}");
}

/// The same for a remote server: neither the text of its refusal nor an
/// unexpected content type gets into the file.
#[tokio::test]
async fn the_text_of_a_remote_server_is_not_in_the_audit_file() {
    let refusal = |id: &Value| {
        let error = json!({"code": -1, "message": "bad key s3cret"});
        json!({"jsonrpc": "2.0", "id": id, "error": error}).to_string()
    };
    let page = |_: &Value| "<html>".to_owned();
    let refusal: (&str, fn(&Value) -> String) = ("application/json", refusal);
    let page: (&str, fn(&Value) -> String) = ("text/html; s3cret", page);
    for ((content_type, body), recorded) in [
        (refusal, "initialize was refused"),
        (page, "unexpected content-type"),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            loop {
                let (s, _) = listener.accept().await.unwrap();
                let mut s = tokio::io::BufReader::new(s);
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    s.read_line(&mut line).await.unwrap();
                    let line = line.trim().to_ascii_lowercase();
                    if let Some(n) = line.strip_prefix("content-length:") {
                        length = n.trim().parse().unwrap();
                    }
                    if line.is_empty() {
                        break;
                    }
                }
                let mut request = vec![0; length];
                s.read_exact(&mut request).await.unwrap();
                let request: Value = serde_json::from_slice(&request).unwrap_or_default();
                let body = body(&request["id"]);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nConnection: close\r\n\
                     Content-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                s.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let audit = AuditFile::create(dir.path(), "sess-3", "codex", AuditOptions::default());
        let audit = Arc::new(audit.unwrap());
        let token = generate_bearer_token();
        let remote = McpServerSpec::Http {
            url,
            headers: BTreeMap::new(),
        };
        let gw = Gateway::new(GatewayConfig {
            bearer_token: token.clone(),
            ..GatewayConfig::default()
        })
        .with_servers(BTreeMap::from([("r".to_owned(), remote)]))
        .with_audit_sink(audit.clone())
        .start()
        .await
        .unwrap();
        let call =
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "t"}});
        let status = send(&gw, "POST", "/mcp/r", &token, &call.to_string()).await;
        assert_eq!(status, 200);
        gw.shutdown().await;
        server.abort();
        let text = std::fs::read_to_string(audit.path()).unwrap();
        assert!(text.contains(recorded), "{text}");
        assert!(!text.contains("s3cret"), "{text}");
    }
}
