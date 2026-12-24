//! The audit file of a session (`entangle_agent_host::audit`) fed by a real
//! gateway: tool calls, denied calls and every kind of refused request.

use entangle_agent_host::audit::{read_from, AuditEvent, AuditFile, AuditOptions};
use entangle_agent_host::builtin::{BoxFuture, BuiltinServer};
use entangle_agent_host::{
    generate_bearer_token, AuditDecision, Gateway, GatewayConfig, GatewayHandle, Policy,
};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
