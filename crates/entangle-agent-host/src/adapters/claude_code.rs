//! Adapter for Claude Code. Which files it reads: `claude_files`.

use super::claude_files::{discover_file, ClaudeFiles};
use super::{
    gateway_route_url, parse_server_entry, Adapter, ConfigFormat, LaunchPlan, McpServerSpec,
    SandboxPaths, Snapshot,
};
use crate::control_files::ControlFile;
use crate::discovery::{env_dir, read_optional, Discovery, NamedFile};
use crate::errors::AdapterError;
use camino::{Utf8Path, Utf8PathBuf};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Adapter for the Claude Code AI coding agent.
///
/// MCP servers: `mcpServers` of `~/.claude.json` (the user's, and per
/// project) and the project's `.mcp.json` files.
pub struct ClaudeCodeAdapter;

impl Adapter for ClaudeCodeAdapter {
    fn name(&self) -> &'static str {
        "claude-code"
    }

    fn config_path(&self) -> Result<Utf8PathBuf, AdapterError> {
        Ok(ClaudeFiles::from_env()?.state)
    }

    fn discover(&self, source: Option<NamedFile<'_>>) -> Result<Discovery, AdapterError> {
        match source {
            Some(s) => discover_file(s),
            None => ClaudeFiles::from_env()?.discover(),
        }
    }

    fn control_files(&self, _source: Option<&Utf8Path>) -> Vec<ControlFile> {
        ClaudeFiles::from_env()
            .map(|f| f.control_files())
            .unwrap_or_default()
    }

    /// `~/.claude/settings.json` (spec §8.3): the user's own config, which a
    /// session never touches. Not `~/.claude.json`: that is Claude Code's
    /// mutable app state (start-up counters, per-project history), which it
    /// rewrites on every run — sessions launched by `entangle agent run`
    /// included — so a checksum of it would report a change after any use.
    fn user_config_files(&self) -> Vec<Utf8PathBuf> {
        let Ok(home) = std::env::var("HOME") else {
            return Vec::new();
        };
        vec![Utf8PathBuf::from(home).join(".claude/settings.json")]
    }

    /// `~/.claude` (settings, credentials, history, per-project memory) and
    /// `~/.claude.json` (the app state Claude Code rewrites on every run),
    /// and `$CLAUDE_CONFIG_DIR`, which takes the place of both.
    fn sandbox_paths(&self) -> SandboxPaths {
        let mut read_write = SandboxPaths::under_home(&[".claude", ".claude.json"]);
        read_write.extend(env_dir("CLAUDE_CONFIG_DIR").ok().flatten());
        SandboxPaths {
            read_write,
            ..SandboxPaths::default()
        }
    }

    /// From the vendor's list of required hosts. `mcp-proxy.anthropic.com` is
    /// left out: connectors through it would not go through the gateway.
    fn api_hosts(&self) -> &'static [&'static str] {
        &[
            "api.anthropic.com:443",
            "claude.ai:443",
            "platform.claude.com:443",
        ]
    }

    /// Not `~/.claude/settings.json`, which spec §8.3 names: Claude Code
    /// reads no MCP servers from it.
    fn durable_config_hint(&self) -> String {
        "~/.claude.json (`claude mcp add`) or the project's .mcp.json".to_owned()
    }

    fn snapshot(&self, path: &Utf8PathBuf) -> Result<Snapshot, AdapterError> {
        let original_bytes = read_optional(path)?.unwrap_or_default();
        Ok(Snapshot {
            original_bytes,
            format: ConfigFormat::Json,
        })
    }

    fn rewrite(
        &self,
        original: &Snapshot,
        gateway_url: &str,
        server_name: &str,
    ) -> Result<String, AdapterError> {
        let mut json: Value = if original.original_bytes.is_empty() {
            json!({"mcpServers": {}})
        } else {
            serde_json::from_slice(&original.original_bytes)
                .map_err(|e| AdapterError::Parse(e.to_string()))?
        };

        let servers = json
            .as_object_mut()
            .ok_or_else(|| AdapterError::Parse("root not an object".into()))?
            .entry("mcpServers")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| AdapterError::Parse("mcpServers not an object".into()))?;

        servers.insert(
            server_name.to_string(),
            json!({
                "type": "http",
                "url": gateway_url,
                "headers": {
                    "X-Entangle-Session": "managed"
                }
            }),
        );

        serde_json::to_string_pretty(&json).map_err(|e| AdapterError::Parse(e.to_string()))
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
        "claude"
    }

    fn servers(&self, snap: &Snapshot) -> Result<BTreeMap<String, McpServerSpec>, AdapterError> {
        if snap.original_bytes.is_empty() {
            return Ok(BTreeMap::new());
        }
        let v: Value = serde_json::from_slice(&snap.original_bytes)
            .map_err(|e| AdapterError::Parse(e.to_string()))?;
        Ok(v.get("mcpServers")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, e)| parse_server_entry(e).map(|s| (k.clone(), s)))
                    .collect()
            })
            .unwrap_or_default())
    }

    fn with_extra_server(&self, original: &Snapshot, name: &str) -> Result<Snapshot, AdapterError> {
        let mut root: Value = if original.original_bytes.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(&original.original_bytes)
                .map_err(|e| AdapterError::Parse(e.to_string()))?
        };
        root.as_object_mut()
            .ok_or_else(|| AdapterError::Parse("root not an object".into()))?
            .entry("mcpServers")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or_else(|| AdapterError::Parse("mcpServers not an object".into()))?
            // Placeholder: replaced by the gateway route in the rewrite.
            .insert(
                name.to_owned(),
                json!({"type": "http", "url": "http://127.0.0.1/"}),
            );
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
        let mut root: Value = if original.original_bytes.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(&original.original_bytes)
                .map_err(|e| AdapterError::Parse(e.to_string()))?
        };
        let obj = root
            .as_object_mut()
            .ok_or_else(|| AdapterError::Parse("root not an object".into()))?;
        let declared = obj.get("mcpServers").and_then(Value::as_object).cloned();
        let mut servers = serde_json::Map::new();
        for (name, original) in declared.unwrap_or_default() {
            let mut entry = json!({
                "type": "http",
                "url": gateway_route_url(gateway_base_url, &name),
                // Claude Code expands ${VAR} in headers: the token never hits disk.
                "headers": {"Authorization": format!("Bearer ${{{token_env}}}")}
            });
            // Settings that concern the agent's side of the connection.
            for key in ["timeout", "alwaysLoad"] {
                if let Some(v) = original.get(key) {
                    entry[key] = v.clone();
                }
            }
            servers.insert(name, entry);
        }
        obj.insert("mcpServers".into(), Value::Object(servers));
        serde_json::to_string_pretty(&root).map_err(|e| AdapterError::Parse(e.to_string()))
    }

    fn launch_plan(
        &self,
        session_dir: &Utf8Path,
        _source: &Utf8Path,
        config_text: &str,
    ) -> Result<LaunchPlan, AdapterError> {
        let path = session_dir.join("claude-mcp.json");
        std::fs::write(&path, config_text).map_err(|e| AdapterError::Io(e.to_string()))?;
        Ok(LaunchPlan {
            args: vec![
                "--mcp-config".into(),
                path.to_string(),
                // Ignore the user's own MCP config so nothing bypasses the gateway.
                "--strict-mcp-config".into(),
            ],
            config_path: path,
            env: Vec::new(),
        })
    }
}
