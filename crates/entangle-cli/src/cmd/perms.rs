//! `entangle perms` — inspect and revoke plugins' capability grants
//! (spec §4.6).
//!
//! `entangle perms list [<plugin>]` shows every declared capability of the
//! daemon's loaded plugins with its broker state: `granted` (with the
//! outstanding grant ids and how each grant was given), `denied` (operator `[security]
//! deny_capabilities` or the tier ceiling, with the reason), `revoked`, or
//! `not-granted`. `entangle perms revoke <plugin> <capability>` withdraws a
//! capability until the plugin is reloaded: `capability.fetch` answers
//! `revoked` at once, network access stops at once, and storage is gone from
//! the next invocation.
//!
//! Both talk to the daemon; an in-process kernel has no loaded plugins to
//! report on, so there is no `--allow-local` fallback.

use clap::{Args, Subcommand};
use entangle_rpc::methods::{CapabilityGrantInfo, PermsListResult};
use entangle_rpc::{Client as RpcClient, RpcError};
use std::fmt::Write as _;

use crate::cmd::plugin_ref;
use crate::daemon_not_running_error;

/// Arguments for the `perms` top-level subcommand.
#[derive(Args)]
pub struct PermsArgs {
    #[command(subcommand)]
    pub cmd: PermsCmd,
}

/// `entangle perms` subcommands.
#[derive(Subcommand)]
pub enum PermsCmd {
    /// Show each loaded plugin's declared capabilities and whether they are granted.
    List {
        /// Only this plugin: `<publisher>/<name>@<version>`, or without the
        /// version (or the publisher) when one loaded plugin matches.
        plugin: Option<String>,
        /// Emit machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Revoke a capability from a loaded plugin until it is reloaded.
    Revoke {
        /// Loaded plugin: `<publisher>/<name>@<version>`, or without the
        /// version (or the publisher) when one loaded plugin matches.
        plugin: String,
        /// Capability key as declared in the manifest, e.g. `net.wan`,
        /// `storage.local`, `storage.share.photos`.
        capability: String,
    },
}

pub async fn run(args: PermsArgs) -> anyhow::Result<()> {
    let client = RpcClient::new(RpcClient::default_socket());
    let not_running = |e: RpcError| match e {
        RpcError::DaemonNotRunning(_) => daemon_not_running_error(),
        e => e.into(),
    };
    match args.cmd {
        PermsCmd::List { plugin, json } => {
            let plugin = match plugin {
                Some(p) => Some(plugin_ref::resolve_on_daemon(&client, &p).await?),
                None => None,
            };
            let mut r = client
                .perms_list(plugin.as_deref())
                .await
                .map_err(not_running)?;
            if json {
                for c in r.plugins.iter_mut().flat_map(|p| &mut p.capabilities) {
                    c.fill_scopes();
                }
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                print!("{}", render_text(&r));
            }
            Ok(())
        }
        PermsCmd::Revoke { plugin, capability } => {
            let plugin = plugin_ref::resolve_on_daemon(&client, &plugin).await?;
            let r = client
                .perms_revoke(&plugin, &capability)
                .await
                .map_err(not_running)?;
            // The daemon revokes through a replaced version's id on the
            // version answering for it: name that one.
            let revoked_from = match r.plugin_id.as_deref() {
                Some(current) if current != plugin => {
                    format!("{current} (which answers for {plugin} since a hot reload)")
                }
                _ => plugin.clone(),
            };
            let plugin = revoked_from;
            if r.withdrawn.is_empty() {
                println!("{capability} revoked from {plugin} (no grant was outstanding)");
            } else {
                let ids: Vec<String> = r.withdrawn.iter().map(ToString::to_string).collect();
                println!(
                    "{capability} revoked from {plugin}; withdrew grant(s) {}",
                    ids.join(", ")
                );
            }
            println!("{REVOKE_CAVEAT}");
            Ok(())
        }
    }
}

/// What an operator must know about how long a revocation lasts: the
/// daemon's plugin-state file keeps it across a restart, but loading the
/// plugin again (or another version of it) restores its declared grants.
pub const REVOKE_CAVEAT: &str =
    "It survives a daemon restart, but the plugin gets this capability back when it is \
unloaded and loaded again, or reloaded to another version. To keep a capability away \
for good, add it to [security] deny_capabilities.";

/// Render `perms list` for a terminal.
pub fn render_text(r: &PermsListResult) -> String {
    let mut out = String::new();
    if r.plugins.is_empty() {
        out.push_str("no plugins loaded\n");
        return out;
    }
    for p in &r.plugins {
        // Writing to a String cannot fail.
        let _ = writeln!(out, "{} (tier {})", p.plugin_id, p.effective_tier);
        if p.capabilities.is_empty() {
            out.push_str("  (no capabilities declared)\n");
        }
        for c in &p.capabilities {
            let cap = if c.params.is_empty() {
                c.capability.clone()
            } else {
                format!("{} [{}]", c.capability, c.params)
            };
            let detail = match (c.state.as_str(), &c.reason) {
                ("granted", _) => format!("granted ({})", grants_text(c)),
                (state, Some(reason)) => format!("{state}: {reason}"),
                (state, None) => state.to_owned(),
            };
            let _ = writeln!(out, "  {cap:<48} {detail}");
        }
    }
    out
}

/// `grant 4 by load, grant 9 by fetch`; the scope of a grant only when it
/// differs from the declared one, which the line shows already. A daemon that
/// does not send the method gives the plain list of ids.
fn grants_text(c: &CapabilityGrantInfo) -> String {
    if c.grants.is_empty() {
        let ids: Vec<String> = c.grant_ids.iter().map(ToString::to_string).collect();
        return format!("grant {}", ids.join(", "));
    }
    let grants: Vec<String> = c
        .grants
        .iter()
        .map(|g| match &g.scope {
            Some(scope) if *scope != c.params => {
                format!("grant {} by {} [{scope}]", g.grant_id, g.method)
            }
            _ => format!("grant {} by {}", g.grant_id, g.method),
        })
        .collect();
    grants.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_rpc::methods::{GrantDetail, PluginPerms};

    #[test]
    fn revoke_caveat_names_what_undoes_it_and_the_permanent_remedy() {
        assert!(
            REVOKE_CAVEAT.contains("survives a daemon restart"),
            "{REVOKE_CAVEAT}"
        );
        assert!(
            REVOKE_CAVEAT.contains("unloaded and loaded again"),
            "{REVOKE_CAVEAT}"
        );
        assert!(
            REVOKE_CAVEAT.contains("deny_capabilities"),
            "{REVOKE_CAVEAT}"
        );
    }

    fn detail(grant_id: u64, method: &str, scope: Option<&str>) -> GrantDetail {
        GrantDetail {
            grant_id,
            method: method.into(),
            scope: scope.map(Into::into),
        }
    }

    /// A daemon that does not know the field `grants` is still shown.
    #[test]
    fn an_answer_without_methods_shows_the_grant_ids() {
        let r: PermsListResult = serde_json::from_str(
            r#"{"plugins":[{"plugin_id":"p/x@0.1.0","effective_tier":3,"capabilities":[
                {"capability":"compute.cpu","params":"","state":"granted","grant_ids":[4,9]}]}]}"#,
        )
        .unwrap();
        assert!(render_text(&r).contains("granted (grant 4, 9)"));
    }

    /// The wire leaves out a scope that equals the declared parameters; the
    /// JSON output names it for every grant.
    #[test]
    fn scopes_left_out_on_the_wire_are_filled_in() {
        let mut c = CapabilityGrantInfo {
            capability: "storage.local".into(),
            params: "scope=plugin mode=rw".into(),
            state: "granted".into(),
            grant_ids: vec![4, 5],
            grants: vec![
                detail(4, "load", None),
                detail(5, "fetch", Some("scope=plugin mode=ro")),
            ],
            reason: None,
        };
        c.fill_scopes();
        let json = serde_json::to_value(&c).unwrap();
        assert_eq!(json["grant_ids"], serde_json::json!([4, 5]));
        assert_eq!(
            json["grants"],
            serde_json::json!([
                {"grant_id": 4, "method": "load", "scope": "scope=plugin mode=rw"},
                {"grant_id": 5, "method": "fetch", "scope": "scope=plugin mode=ro"},
            ])
        );
    }

    #[test]
    fn renders_each_state() {
        let r = PermsListResult {
            plugins: vec![PluginPerms {
                plugin_id: "aabbccddeeff00112233445566778899/probe@0.1.0".into(),
                effective_tier: 3,
                capabilities: vec![
                    CapabilityGrantInfo {
                        capability: "storage.local".into(),
                        params: "scope=plugin mode=rw".into(),
                        state: "granted".into(),
                        grant_ids: vec![4, 9, 12],
                        grants: vec![
                            detail(4, "load", None),
                            detail(9, "fetch", Some("scope=plugin mode=rw")),
                            detail(12, "fetch", Some("scope=plugin mode=ro")),
                        ],
                        reason: None,
                    },
                    CapabilityGrantInfo {
                        capability: "net.wan".into(),
                        params: "hosts=api.example.com:443".into(),
                        state: "denied".into(),
                        grant_ids: vec![],
                        grants: vec![],
                        reason: Some("operator policy".into()),
                    },
                    CapabilityGrantInfo {
                        capability: "net.lan".into(),
                        params: String::new(),
                        state: "revoked".into(),
                        grant_ids: vec![],
                        grants: vec![],
                        reason: None,
                    },
                ],
            }],
        };
        let text = render_text(&r);
        assert!(text.contains("probe@0.1.0 (tier 3)"), "{text}");
        assert!(
            text.contains("storage.local [scope=plugin mode=rw]"),
            "{text}"
        );
        assert!(
            text.contains(
                "granted (grant 4 by load, grant 9 by fetch, \
                 grant 12 by fetch [scope=plugin mode=ro])"
            ),
            "{text}"
        );
        assert!(text.contains("denied: operator policy"), "{text}");
        assert!(text.contains("net.lan"), "{text}");
        assert!(text.contains("revoked"), "{text}");
        assert_eq!(
            render_text(&PermsListResult { plugins: vec![] }),
            "no plugins loaded\n"
        );
    }
}
