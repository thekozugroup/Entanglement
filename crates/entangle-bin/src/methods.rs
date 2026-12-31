//! JSON-RPC 2.0 method dispatch for the `entangled` daemon.
//!
//! Every handler speaks the shared wire types from [`entangle_rpc::methods`]
//! so the typed [`entangle_rpc::Client`] can decode each response — the result
//! and param shapes below are contract, not internal detail.
//!
//! Supported Phase-1 methods:
//! - `version`         → `{ "entangled": "0.1.0", "runtime": "0.1.0", "types": "0.1.0" }`
//! - `plugins/list`    → `{ "plugins": ["<plugin_id>", …] }`  (`PluginsListResult`)
//! - `plugins/load`    → params `{ "dir": "<path>" }` → `{ "plugin_id": "<id>" }`  (`PluginsLoadResult`)
//! - `plugins/unload`  → params `{ "plugin_id": "<plugin_id>" }` → null  (`PluginsUnloadParams`)
//! - `plugins/invoke`  → params `{ "plugin_id": "<id>", "input": […], "timeout_ms": N }` → `{ "output": […] }`
//! - `compute/dispatch` → params `ComputeDispatchParams` → `ComputeDispatchResult`
//! - `mesh/peers`   → sighted peers overlaid with the PeerStore (`trusted` comes
//!   only from the store, never from an unauthenticated sighting)
//! - `mesh/status`  → local_peer_id (identity-derived), display_name, real transport list, counts
//! - `metrics/export` → `{ "text": "<Prometheus exposition>" }` (what `GET /metrics` serves)
//! - `diag/mesh`    → mesh triage report, optionally with per-peer round-trip probes
//! - `security/plan-max-tier` → params `MaxTierParams` → `MaxTierPlan` (dry run)
//! - `security/apply-max-tier` → params `MaxTierApplyParams` → `MaxTierApplied`
//! - `security/cancel-max-tier` → params `MaxTierCancelParams` → `MaxTierCancelled`
//! - `perms/list`   → params `{ "plugin_id"?: "<id>" }` → `PermsListResult`: each
//!   plugin's declared capabilities and their grant state (granted / denied /
//!   revoked / not-granted)
//! - `perms/revoke` → params `{ "plugin_id", "capability" }` → `{ "withdrawn": [ids], "plugin_id" }`
//! - `trust/apply-revocations` → `TrustApplyRevocationsResult`: read the set of
//!   revoked publishers again and unload their plugins (see [`crate::trust`])
//! - `logs/read`    → params `LogsReadParams` → `LogsReadResult` (see [`crate::obs`])
//! - `trace/get`    → params `TraceGetParams` → `TraceGetResult` (see [`crate::obs`])
//!
//! An error carries `error.data.code`, its `ENTANGLE-Exxxx` code, when it
//! has one, and a `compute/dispatch` refused by another node also
//! `error.data.remote_code` ([`ErrorData`]).
//!
//! A request line longer than its method's limit
//! ([`entangle_rpc::limits`]) is refused with `ENTANGLE-E0604` before its
//! parameters are decoded.
//!
//! Every request is counted in `entangle_rpc_requests_total{method,outcome}`
//! and timed in `entangle_rpc_request_duration_seconds{method}`; the `method`
//! label is normalised to the implemented set, so clients cannot mint labels.

mod envelope;

use crate::audit_trail;
use crate::state::DaemonState;
use anyhow::Context as _;
use entangle_rpc::methods::{
    method, AffectedPlugin, ComputeDispatchParams, ComputeDispatchResult, ComputeIntegrity,
    DiagMeshParams, ErrorData, MaxTierApplied, MaxTierApplyParams, MaxTierCancelParams,
    MaxTierCancelled, MaxTierParams, MaxTierPlan, MeshStatusResult, MetricsExportResult,
    PermsListParams, PermsRevokeParams, PermsRevokeResult, PluginDrain, PluginsInvokeParams,
    PluginsInvokeResult, PluginsListResult, PluginsLoadParams, PluginsLoadResult,
    PluginsUnloadParams,
};
use entangle_runtime::MaxTierRefusal;
use entangle_scheduler::DispatchError;
use serde::{de::DeserializeOwned, Serialize};
use std::sync::Arc;
use tracing::Instrument as _;

/// Upper bound (5 minutes) applied to any client-supplied `timeout_ms` before
/// it reaches the kernel. Client input is untrusted: without a clamp a caller
/// could pin a worker on a single invocation indefinitely. Values above this
/// are clamped down; applies to both `plugins/invoke` and `compute/dispatch`.
const MAX_INVOKE_TIMEOUT_MS: u64 = 5 * 60 * 1_000;

// ── JSON-RPC envelope types ──────────────────────────────────────────────────

/// A request whose envelope was accepted.
struct Req {
    id: serde_json::Value,
    method: String,
    /// Read by [`route`]; stays null for the methods that carry task input.
    params: serde_json::Value,
}

#[derive(Serialize)]
struct Resp<T: Serialize> {
    jsonrpc: &'static str,
    id: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<RpcError>,
}

#[derive(Serialize)]
struct RpcError {
    code: i32,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<ErrorData>,
}

// ── error helpers ────────────────────────────────────────────────────────────

/// An error response. `error.data.code` is the message's own
/// `ENTANGLE-Exxxx` code, when it has one.
pub(crate) fn error_resp(id: serde_json::Value, code: i32, message: impl Into<String>) -> String {
    let message = message.into();
    let data = envelope::error_code(&message).map(|c| ErrorData {
        code: Some(c.to_owned()),
        remote_code: None,
    });
    error_with_data(id, code, message, data)
}

/// The error response for a failed `compute/dispatch`: a refusal by another
/// node also carries that node's reason as `error.data.remote_code`.
fn dispatch_error_resp(id: serde_json::Value, error: &DispatchError) -> String {
    let message = format!("dispatch error: {error}");
    match error {
        DispatchError::RemoteRejected { code, .. } => {
            let data = ErrorData {
                code: envelope::error_code(&message).map(str::to_owned),
                remote_code: Some(code.as_str().to_owned()),
            };
            error_with_data(id, -32000, message, Some(data))
        }
        _ => error_resp(id, -32000, message),
    }
}

fn error_with_data(
    id: serde_json::Value,
    code: i32,
    message: String,
    data: Option<ErrorData>,
) -> String {
    let resp: Resp<serde_json::Value> = Resp {
        jsonrpc: "2.0",
        id,
        result: None,
        error: Some(RpcError {
            code,
            message,
            data,
        }),
    };
    serde_json::to_string(&resp).unwrap_or_else(|_| r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"internal serialization error"}}"#.to_owned())
}

fn ok_resp<T: Serialize>(id: serde_json::Value, result: T) -> String {
    let resp = Resp {
        jsonrpc: "2.0",
        id,
        result: Some(result),
        error: None,
    };
    serde_json::to_string(&resp).unwrap_or_else(|_| r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"internal serialization error"}}"#.to_owned())
}

// ── dispatch ─────────────────────────────────────────────────────────────────

/// Parse `line` as a JSON-RPC 2.0 request, dispatch to the appropriate handler,
/// and return a serialized JSON-RPC 2.0 response string.
///
/// `line` is dropped as soon as the parameters are decoded, before the method
/// runs: a caller that passes an owned line does not hold it for the time of
/// a task.
pub async fn dispatch(line: impl AsRef<str>, state: &Arc<DaemonState>) -> String {
    let started = std::time::Instant::now();
    let record = |method: &str, resp: &str, id_json: &str| {
        entangle_observability::catalog::rpc_request(
            &state.metrics,
            method,
            !is_error_response(resp, id_json),
            started.elapsed().as_secs_f64(),
        );
    };

    // -32700: Parse error
    let head: envelope::Head = match serde_json::from_str(line.as_ref()) {
        Ok(h) => h,
        Err(e) => {
            let resp = parse_error(serde_json::Value::Null, &e);
            record("unknown", &resp, "null");
            return resp;
        }
    };
    let Some(id) = head.id.0 else {
        let resp = error_resp(
            serde_json::Value::Null,
            -32600,
            format!(
                "invalid request: the id must be a string of at most {} bytes, a number or null",
                envelope::MAX_ID_BYTES
            ),
        );
        record("unknown", &resp, "null");
        return resp;
    };
    let req = Req {
        id,
        method: head.method,
        params: serde_json::Value::Null,
    };
    let id_json = serde_json::to_string(&req.id).unwrap_or_default();

    let limit = entangle_rpc::limits::max_request_bytes(&req.method);
    let size = line.as_ref().len();
    if size > limit {
        let resp = error_resp(
            req.id,
            -32600,
            format!(
                "ENTANGLE-E0604: invalid request: {size} bytes, over the {limit} byte limit of \
                 this method"
            ),
        );
        record(&req.method, &resp, &id_json);
        return resp;
    }

    // -32600: Invalid Request (jsonrpc field must be "2.0")
    if head.jsonrpc != "2.0" {
        let resp = error_resp(req.id, -32600, "invalid request: jsonrpc must be \"2.0\"");
        record("unknown", &resp, &id_json);
        return resp;
    }

    tracing::debug!(method = %req.method, "RPC dispatch");
    let method_name = req.method.clone();
    // The span's `method` is normalised like the metric label, so a client
    // cannot inject arbitrary text into traces either.
    let known = entangle_observability::catalog::RPC_METHODS.contains(&method_name.as_str());
    let span = tracing::info_span!(
        "rpc.request",
        otel.kind = "server",
        method = if known {
            method_name.as_str()
        } else {
            "unknown"
        },
    );
    let resp = route(req, line, state).instrument(span).await;
    record(&method_name, &resp, &id_json);
    resp
}

/// `true` when `resp` (a response this module built for a request whose id
/// serialises to `id_json`) is a JSON-RPC error.
///
/// Responses are serialised as `{"jsonrpc":"2.0","id":<id>,` followed by
/// `"result"` or `"error"`, so the discriminating key sits right after the id
/// prefix we know exactly; nothing inside a result can be mistaken for it.
fn is_error_response(resp: &str, id_json: &str) -> bool {
    let prefix = format!(r#"{{"jsonrpc":"2.0","id":{id_json},"#);
    resp.strip_prefix(&prefix)
        .is_some_and(|rest| rest.starts_with(r#""error":"#))
        // A response that does not have our shape (serialisation fallback).
        || !resp.starts_with(&prefix)
}

fn parse_error(id: serde_json::Value, error: &serde_json::Error) -> String {
    tracing::debug!(%error, "JSON parse error");
    error_resp(id, -32700, format!("parse error: {error}"))
}

/// The parameters of a method that carries task input, decoded straight into
/// its type; the error response when they do not fit it. Consumes the line.
fn typed_params<P: DeserializeOwned>(
    id: &serde_json::Value,
    line: impl AsRef<str>,
) -> Result<P, String> {
    envelope::params(line.as_ref()).map_err(|e| {
        if e.is_data() {
            error_resp(id.clone(), -32602, format!("invalid params: {e}"))
        } else {
            parse_error(id.clone(), &e)
        }
    })
}

async fn route(mut req: Req, line: impl AsRef<str>, state: &Arc<DaemonState>) -> String {
    // Debug-build fault point: a panic in the RPC server (spec §2.1).
    entangle_core::fault::inject("rpc");
    // The methods with task input decode their parameters into their own type;
    // a JSON value of them would hold one node for every input byte.
    match req.method.as_str() {
        method::PLUGINS_INVOKE => {
            return match typed_params(&req.id, line) {
                Ok(p) => handle_plugins_invoke(req.id, p, state).await,
                Err(resp) => resp,
            }
        }
        method::COMPUTE_DISPATCH => {
            return match typed_params(&req.id, line) {
                Ok(p) => handle_compute_dispatch(req.id, p, state).await,
                Err(resp) => resp,
            }
        }
        _ => {}
    }
    req.params = match envelope::params(line.as_ref()) {
        Ok(params) => params,
        Err(e) => return parse_error(req.id, &e),
    };
    drop(line);
    match req.method.as_str() {
        m if m == method::VERSION => handle_version(req.id),
        m if m == method::TIME => handle_time(req.id),
        m if m == method::PLUGINS_LIST => handle_plugins_list(req.id, state),
        m if m == method::PLUGINS_LOAD => handle_plugins_load(req.id, req.params, state).await,
        m if m == method::PLUGINS_UNLOAD => handle_plugins_unload(req.id, req.params, state).await,
        m if m == method::MESH_PEERS => handle_mesh_peers(req.id, state).await,
        m if m == method::MESH_STATUS => handle_mesh_status(req.id, state).await,
        m if m == method::SECURITY_PLAN_MAX_TIER => handle_security_plan(req.id, req.params, state),
        m if m == method::SECURITY_APPLY_MAX_TIER => {
            handle_security_apply(req.id, req.params, state).await
        }
        m if m == method::SECURITY_CANCEL_MAX_TIER => {
            handle_security_cancel(req.id, req.params, state).await
        }
        m if m == method::METRICS_EXPORT => ok_resp(
            req.id,
            MetricsExportResult {
                text: state.metrics.render(),
            },
        ),
        m if m == method::DIAG_MESH => handle_diag_mesh(req.id, req.params, state).await,
        m if m == method::PERMS_LIST => handle_perms_list(req.id, req.params, state),
        m if m == method::PERMS_REVOKE => handle_perms_revoke(req.id, req.params, state),
        m if m == method::TRUST_APPLY_REVOCATIONS => {
            match crate::trust::apply_revocations(state).await {
                Ok(applied) => ok_resp(req.id, applied),
                Err(e) => error_resp(req.id, -32000, format!("server error: {e}")),
            }
        }
        m if m == method::LOGS_READ => {
            crate::obs::handle_logs_read(req.id, req.params, state).await
        }
        m if m == method::TRACE_GET => crate::obs::handle_trace_get(req.id, req.params, state),
        _ => error_resp(req.id, -32601, format!("method not found: {}", req.method)),
    }
}

// ── method handlers ───────────────────────────────────────────────────────────

fn handle_version(id: serde_json::Value) -> String {
    #[derive(Serialize)]
    struct VersionResult {
        entangled: &'static str,
        runtime: &'static str,
        types: &'static str,
    }
    ok_resp(
        id,
        VersionResult {
            entangled: env!("CARGO_PKG_VERSION"),
            runtime: env!("CARGO_PKG_VERSION"),
            types: env!("CARGO_PKG_VERSION"),
        },
    )
}

fn handle_time(id: serde_json::Value) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let unix_millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    ok_resp(id, entangle_rpc::TimeResult { unix_millis })
}

fn handle_plugins_list(id: serde_json::Value, state: &Arc<DaemonState>) -> String {
    let plugins: Vec<String> = state
        .kernel
        .list_plugins()
        .iter()
        .map(|p| p.to_string())
        .collect();
    // Wire contract: a JSON object `{ "plugins": [...] }`, not a bare array —
    // the typed client decodes `PluginsListResult`.
    ok_resp(id, PluginsListResult { plugins })
}

async fn handle_plugins_load(
    id: serde_json::Value,
    params: serde_json::Value,
    state: &Arc<DaemonState>,
) -> String {
    let p: PluginsLoadParams = match serde_json::from_value(params) {
        Ok(v) => v,
        Err(e) => return error_resp(id, -32602, format!("invalid params: {e}")),
    };
    let dir = std::path::PathBuf::from(&p.dir);
    state.refresh_disabled_plugins();
    let opts = entangle_runtime::LoadOptions {
        accept_new_capabilities: p.accept_new_capabilities,
        allow_downgrade: p.allow_downgrade,
    };
    // The plugin can be disabled while its cosign signature is checked.
    let still_wanted = || {
        state.refresh_disabled_plugins();
        Ok(())
    };
    match state
        .kernel
        .load_plugin_if(&dir, opts, None, &still_wanted)
        .await
    {
        // Wire contract: `{ "plugin_id": "<id>" }`, not a bare string; a hot
        // reload adds `replaced` (and `migrated`).
        Ok(outcome) => {
            state.persist_plugins();
            ok_resp(
                id,
                PluginsLoadResult {
                    plugin_id: outcome.plugin_id.to_string(),
                    migrated: outcome.replaced.as_ref().is_some_and(|r| r.migrated),
                    replaced: outcome.replaced.map(|r| r.previous.to_string()),
                },
            )
        }
        Err(e) => {
            // The operator is asked for consent, and the command loads again.
            if !matches!(e, entangle_runtime::RuntimeError::ReloadNeedsConsent(_)) {
                tracing::warn!(dir = %dir.display(), error = %e, "refused to load a plugin");
            }
            error_resp(id, -32000, format!("server error: {e}"))
        }
    }
}

async fn handle_plugins_unload(
    id: serde_json::Value,
    params: serde_json::Value,
    state: &Arc<DaemonState>,
) -> String {
    // Wire contract: params are `{ "plugin_id": "<id>" }` (`PluginsUnloadParams`);
    // the former local `{ "id": ... }` shape the typed client never sent.
    let p: PluginsUnloadParams = match serde_json::from_value(params) {
        Ok(v) => v,
        Err(e) => return error_resp(id, -32602, format!("invalid params: {e}")),
    };
    let plugin_id: entangle_types::plugin_id::PluginId = match p.plugin_id.parse() {
        Ok(pid) => pid,
        Err(e) => return error_resp(id, -32602, format!("invalid plugin id: {e}")),
    };
    let drain = drain_time(p.drain_ms);
    // Recorded before the running calls are waited for: a restart in that time
    // must not bring the plugin back.
    let taken_out = || state.persist_plugins();
    match state.kernel.unload_with(&plugin_id, drain, taken_out).await {
        Ok(report) => ok_resp(id, drain_wire(&report)),
        // An entry that failed to restore at startup is not loaded; unloading
        // its id forgets it (see `plugin_state`).
        Err(entangle_runtime::RuntimeError::NotLoaded(_))
            if state
                .plugin_state
                .as_ref()
                .is_some_and(|s| s.has_failed_entry(&plugin_id)) =>
        {
            if let Some(store) = &state.plugin_state {
                store.record(&state.kernel, Some(&plugin_id));
            }
            ok_resp(
                id,
                PluginDrain {
                    plugin_id: p.plugin_id,
                    ..PluginDrain::default()
                },
            )
        }
        Err(e) => error_resp(id, -32000, format!("server error: {e}")),
    }
}

async fn handle_plugins_invoke(
    id: serde_json::Value,
    p: PluginsInvokeParams,
    state: &Arc<DaemonState>,
) -> String {
    let plugin_id: entangle_types::plugin_id::PluginId = match p.plugin_id.parse() {
        Ok(pid) => pid,
        Err(e) => return error_resp(id, -32602, format!("invalid plugin id: {e}")),
    };
    // Clamp the client-supplied timeout before it reaches the kernel.
    let timeout_ms = p.timeout_ms.min(MAX_INVOKE_TIMEOUT_MS);
    match state.kernel.invoke(&plugin_id, &p.input, timeout_ms).await {
        Ok(output) => ok_resp(id, PluginsInvokeResult { output }),
        Err(e) => error_resp(id, -32000, format!("server error: {e}")),
    }
}

// ── security/*-max-tier ───────────────────────────────────────────────────────

fn parse_tier(id: &serde_json::Value, n: u8) -> Result<entangle_types::tier::Tier, String> {
    entangle_types::tier::Tier::try_from(n)
        .map_err(|e| error_resp(id.clone(), -32602, format!("invalid max_tier {n}: {e}")))
}

/// The drain time a client asked for, or the default.
fn drain_time(drain_ms: Option<u64>) -> std::time::Duration {
    drain_ms.map_or(entangle_runtime::DEFAULT_DRAIN, |ms| {
        std::time::Duration::from_millis(ms.min(entangle_rpc::methods::MAX_DRAIN_MS))
    })
}

fn drain_wire(report: &entangle_runtime::DrainReport) -> PluginDrain {
    PluginDrain {
        plugin_id: report.plugin.to_string(),
        finished: report.finished,
        cancelled: report.cancelled,
        still_running: report.still_running,
    }
}

fn affected_wire(infos: &[entangle_runtime::LoadedPluginInfo]) -> Vec<AffectedPlugin> {
    infos
        .iter()
        .map(|i| AffectedPlugin {
            plugin_id: i.plugin.to_string(),
            tier: i.tier as u8,
            native: i.native,
            uptime_secs: i.uptime.as_secs(),
            draining: i.draining,
        })
        .collect()
}

/// `security/plan-max-tier`: read-only delta set (spec §9.4.1 step 1).
fn handle_security_plan(
    id: serde_json::Value,
    params: serde_json::Value,
    state: &Arc<DaemonState>,
) -> String {
    let p: MaxTierParams = match serde_json::from_value(params) {
        Ok(v) => v,
        Err(e) => return error_resp(id, -32602, format!("invalid params: {e}")),
    };
    let requested = match parse_tier(&id, p.max_tier) {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let current = state.kernel.max_tier_allowed();
    let affected = affected_wire(&state.kernel.affected_by(requested));
    ok_resp(
        id,
        MaxTierPlan {
            current: current as u8,
            requested: requested as u8,
            affected,
            saves: state.config_path.is_some(),
        },
    )
}

/// `security/apply-max-tier`: save the ceiling in `config.toml`, together
/// with the plugins to disable, then change it at runtime. Never unloads
/// unless `unload` is set; the CLI sets it only after the operator chose
/// unload-and-disable or passed `--force-unload`. A state without a config
/// path (tests, embedders) saves nothing, which the plan says.
async fn handle_security_apply(
    id: serde_json::Value,
    params: serde_json::Value,
    state: &Arc<DaemonState>,
) -> String {
    let p: MaxTierApplyParams = match serde_json::from_value(params) {
        Ok(v) => v,
        Err(e) => return error_resp(id, -32602, format!("invalid params: {e}")),
    };
    let new = match parse_tier(&id, p.max_tier) {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    let confirmed: Option<Vec<entangle_types::plugin_id::PluginId>> = match p
        .confirmed
        .map(|ids| ids.iter().map(|s| s.parse()).collect::<Result<Vec<_>, _>>())
        .transpose()
    {
        Ok(c) => c,
        Err(e) => return error_resp(id, -32602, format!("invalid confirmed plugin id: {e}")),
    };
    let ids = |v: &[entangle_runtime::LoadedPluginInfo]| {
        v.iter()
            .map(|a| match a.draining {
                true => format!("{} (calls still running)", a.plugin),
                false => a.plugin.to_string(),
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let change = entangle_runtime::MaxTierChange {
        new,
        unload: p.unload,
        confirmed: confirmed.as_deref(),
        drain: drain_time(p.drain_ms),
    };
    let path = state.config_path.clone();
    // The change is recorded in the durable trail as soon as it is saved: the
    // calls still running can take long to end.
    let audited = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (kernel, recorded) = (Arc::clone(&state.kernel), Arc::clone(&audited));
    let save = |unloaded: Vec<entangle_types::plugin_id::PluginId>| async move {
        let Some(path) = path else { return Ok(()) };
        // No other change of the ceiling runs at the same time.
        let old = kernel.max_tier_allowed();
        let mut affected = affected_wire(&kernel.affected_by(new));
        config_change(move || {
            let disabled: Vec<String> = unloaded.iter().map(ToString::to_string).collect();
            affected.retain(|a| a.draining || disabled.contains(&a.plugin_id));
            crate::ceiling::save(&path, new, &disabled, crate::ceiling::LOCK_WAIT)?;
            match trail_dir(&path).and_then(|dir| {
                audit_trail::ceiling_changed(dir, old as u8, new as u8, &affected, "daemon")
            }) {
                Ok(()) => recorded.store(true, std::sync::atomic::Ordering::Release),
                Err(e) => tracing::warn!(
                    error = format!("{e:#}"),
                    "cannot record the change of the tier ceiling in the audit trail"
                ),
            }
            Ok(())
        })
        .await
    };
    match state.kernel.change_max_tier(change, save).await {
        Ok(o) => {
            if !o.unloaded.is_empty() {
                state.persist_plugins();
            }
            let drains: Vec<PluginDrain> = o.drains.iter().map(drain_wire).collect();
            if let Some(path) = state.config_path.clone() {
                let drains = drains.clone();
                let recorded =
                    config_change(move || audit_trail::calls_stopped(trail_dir(&path)?, &drains));
                if let Err(e) = recorded.await {
                    tracing::warn!(
                        error = e,
                        "cannot record the stopped calls in the audit trail"
                    );
                }
            }
            ok_resp(
                id,
                MaxTierApplied {
                    old: o.old as u8,
                    new: o.new as u8,
                    unloaded: o.unloaded.iter().map(|p| p.to_string()).collect(),
                    drains,
                    audited: audited.load(std::sync::atomic::Ordering::Acquire),
                },
            )
        }
        Err(MaxTierRefusal::NeedsUnload(affected)) => error_resp(
            id,
            -32001,
            format!(
                "ENTANGLE-E0750: lowering max_tier_allowed to {} would unload, or stop calls of, \
                 {} plugin(s): {}",
                p.max_tier,
                affected.len(),
                ids(&affected)
            ),
        ),
        Err(MaxTierRefusal::Unconfirmed(unseen)) => error_resp(
            id,
            -32001,
            format!(
                "ENTANGLE-E0758: lowering max_tier_allowed to {} would also unload, or stop calls \
                 of, {} plugin(s) that were not on the confirmed list (loaded since it was shown): \
                 {}; nothing was changed",
                p.max_tier,
                unseen.len(),
                ids(&unseen)
            ),
        ),
        Err(MaxTierRefusal::ReloadInProgress) => error_resp(
            id,
            -32001,
            "ENTANGLE-E0876: a hot reload or another change of the ceiling is in progress and \
             did not finish in time; nothing was changed, retry",
        ),
        Err(MaxTierRefusal::NotSaved(why)) => error_resp(
            id,
            -32001,
            format!(
                "ENTANGLE-E0875: the new ceiling could not be saved; nothing was changed: {why}"
            ),
        ),
    }
}

/// The directory of the durable audit trail: the one of `config.toml`.
fn trail_dir(config: &std::path::Path) -> anyhow::Result<&std::path::Path> {
    config.parent().context("config.toml has no directory")
}

/// Run a change of `config.toml` on a blocking thread; the error is the
/// whole chain in one line.
async fn config_change<T: Send + 'static>(
    change: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> Result<T, String> {
    match tokio::task::spawn_blocking(change).await {
        Ok(result) => result.map_err(|e| format!("{e:#}")),
        Err(e) => Err(e.to_string()),
    }
}

/// `security/cancel-max-tier`: audit a cancelled lowering (`ENTANGLE-I0216`)
/// and, on request, take the operator's edit back out of `config.toml`.
async fn handle_security_cancel(
    id: serde_json::Value,
    params: serde_json::Value,
    state: &Arc<DaemonState>,
) -> String {
    let p: MaxTierCancelParams = match serde_json::from_value(params) {
        Ok(v) => v,
        Err(e) => return error_resp(id, -32602, format!("invalid params: {e}")),
    };
    let requested = match parse_tier(&id, p.max_tier) {
        Ok(t) => t,
        Err(resp) => return resp,
    };
    state.kernel.record_lowering_cancelled(requested);
    let current = state.kernel.max_tier_allowed();
    let reverted = match &state.config_path {
        Some(path) if p.revert => {
            let path = path.clone();
            let undo = config_change(move || {
                crate::ceiling::revert(&path, requested, current, crate::ceiling::LOCK_WAIT)
            });
            match undo.await {
                Ok(reverted) => reverted,
                Err(why) => {
                    return error_resp(
                        id,
                        -32001,
                        format!(
                            "ENTANGLE-E0875: the ceiling stays {}, but config.toml could not be \
                             changed back and still asks for {}: {why}",
                            current as u8, p.max_tier
                        ),
                    )
                }
            }
        }
        _ => false,
    };
    ok_resp(id, MaxTierCancelled { reverted })
}

// ── perms/* ───────────────────────────────────────────────────────────────────

fn perms_error(id: serde_json::Value, e: crate::perms::PermsError) -> String {
    let code = match e {
        crate::perms::PermsError::InvalidId(_) => -32602,
        _ => -32000,
    };
    error_resp(id, code, e.to_string())
}

fn handle_perms_list(
    id: serde_json::Value,
    params: serde_json::Value,
    state: &Arc<DaemonState>,
) -> String {
    // `params` may be omitted entirely (`null`): list every plugin.
    let p: PermsListParams = if params.is_null() {
        PermsListParams::default()
    } else {
        match serde_json::from_value(params) {
            Ok(v) => v,
            Err(e) => return error_resp(id, -32602, format!("invalid params: {e}")),
        }
    };
    match crate::perms::list(&state.kernel, p.plugin_id.as_deref()) {
        Ok(r) => ok_resp(id, r),
        Err(e) => perms_error(id, e),
    }
}

fn handle_perms_revoke(
    id: serde_json::Value,
    params: serde_json::Value,
    state: &Arc<DaemonState>,
) -> String {
    let p: PermsRevokeParams = match serde_json::from_value(params) {
        Ok(v) => v,
        Err(e) => return error_resp(id, -32602, format!("invalid params: {e}")),
    };
    match crate::perms::revoke(&state.kernel, &p.plugin_id, &p.capability) {
        Ok(revoked) => {
            // A revocation survives a restart (`plugin_state`).
            state.persist_plugins();
            ok_resp(
                id,
                PermsRevokeResult {
                    withdrawn: revoked.withdrawn,
                    plugin_id: Some(revoked.plugin.to_string()),
                },
            )
        }
        Err(e) => perms_error(id, e),
    }
}

// ── compute/dispatch ──────────────────────────────────────────────────────────

/// `ENTANGLE-E0293`: the plugin of a task is not loaded on this node, and
/// there is no other node to ask.
#[derive(Debug, thiserror::Error)]
#[error(
    "ENTANGLE-E0293: plugin not loaded on this node: {0}, and this node has no transport to \
     another one. Load it here with `entangle plugins load <directory>`."
)]
struct NotLoadedHere(entangle_types::plugin_id::PluginId);

/// Handle `compute/dispatch`.
///
/// Uses the shared `Dispatcher` from `DaemonState` rather than building an
/// ephemeral instance per call. The real `local_peer_id` comes from the
/// identity keypair loaded at startup.
async fn handle_compute_dispatch(
    id: serde_json::Value,
    p: ComputeDispatchParams,
    state: &Arc<DaemonState>,
) -> String {
    use entangle_types::{
        peer_id::PeerId,
        plugin_id::PluginId,
        resource::{GpuBackend, GpuRequirement, ResourceSpec},
        task::{IntegrityPolicy, OneShotTask},
    };

    // Checked here because not every client is the CLI: a negative number
    // passes placement as no requirement at all, and a number too large for
    // the type decodes as infinity.
    if !p.cpu_cores.is_finite() || p.cpu_cores < 0.0 {
        return error_resp(
            id,
            -32602,
            format!(
                "ENTANGLE-E0605: invalid params: cpu_cores must be a finite number, 0 or \
                 more, got {}",
                p.cpu_cores
            ),
        );
    }

    // Parse plugin id.
    let plugin_id: PluginId = match p.plugin_id.parse() {
        Ok(pid) => pid,
        Err(e) => return error_resp(id, -32602, format!("invalid plugin id: {e}")),
    };

    // With peers to send it to, the dispatcher decides who has the plugin.
    // Without, say at once that it is not loaded (an id replaced by a hot
    // reload counts: its calls run on the version that replaced it).
    if !state.dispatcher.has_remote() && state.kernel.resolve(&plugin_id).is_none() {
        return error_resp(id, -32000, NotLoadedHere(plugin_id).to_string());
    }

    // Build ResourceSpec from flat params.
    let gpu = if p.gpu_required || p.gpu_vram_min_bytes > 0 {
        Some(GpuRequirement {
            vram_min_bytes: p.gpu_vram_min_bytes,
            backend: GpuBackend::Any,
        })
    } else {
        None
    };
    let resources = ResourceSpec {
        cpu_cores: p.cpu_cores,
        memory_bytes: p.memory_bytes,
        gpu,
        ..ResourceSpec::default()
    };

    // Map ComputeIntegrity → IntegrityPolicy.
    //
    // A malformed peer hex in a TrustedExecutor allowlist is a hard error, not
    // a silently-dropped entry: swallowing it (the old `.unwrap_or_default()`)
    // could collapse the allowlist to empty and admit an unintended executor.
    let integrity = match p.integrity {
        ComputeIntegrity::None => IntegrityPolicy::None,
        ComputeIntegrity::Deterministic { replicas } => IntegrityPolicy::Deterministic { replicas },
        ComputeIntegrity::TrustedExecutor { ref allowlist } => {
            let mut peers: Vec<PeerId> = Vec::with_capacity(allowlist.len());
            for h in allowlist {
                match PeerId::from_hex(h) {
                    Ok(pid) => peers.push(pid),
                    Err(e) => {
                        return error_resp(
                            id,
                            -32602,
                            format!("invalid trusted-executor peer id {h:?}: {e}"),
                        )
                    }
                }
            }
            IntegrityPolicy::TrustedExecutor { allowlist: peers }
        }
        ComputeIntegrity::SemanticEquivalent {
            replicas,
            quorum,
            ref metric,
            ref metric_dir,
            threshold,
        } => match resolve_metric(state, metric, metric_dir.as_deref()).await {
            Ok(metric) => IntegrityPolicy::SemanticEquivalent {
                replicas,
                quorum,
                metric,
                threshold,
            },
            Err((code, msg)) => return error_resp(id, code, msg),
        },
    };

    // Build the OneShotTask using the identity-derived local_peer_id.
    let mut task = OneShotTask::with_defaults(plugin_id, p.input);
    task.resources = resources;
    task.integrity = integrity;
    // Clamp the client-supplied timeout before it flows into the kernel.
    task.timeout_ms = p.timeout_ms.min(MAX_INVOKE_TIMEOUT_MS);
    // A workload preset may lower the output cap (spec §7.1: workload A's
    // 1 MiB); it never raises it above the default.
    if let Some(n) = p.max_output_bytes {
        task.max_output_bytes = n.min(OneShotTask::DEFAULT_MAX_OUTPUT_BYTES);
    }
    if let Some(n) = p.max_attempts {
        task.retry.max_attempts = n;
    }

    // Use the shared Dispatcher — no ephemeral construction per call.
    let dispatcher = state.dispatcher.clone();

    let task_id = task.id;
    match dispatcher.dispatch_one_shot(task).await {
        Ok(result) => {
            let mut wire = compute_result(result);
            wire.task_id = Some(task_id.to_string());
            ok_resp(id, wire)
        }
        Err(e) => dispatch_error_resp(id, &e),
    }
}

/// Resolve a `semantic-equivalent` metric to a pinned, verified reference on
/// this daemon (the submitter). Loads the signed package from `metric_dir`
/// when given (idempotent), otherwise requires it to be loaded already.
async fn resolve_metric(
    state: &Arc<DaemonState>,
    metric: &str,
    metric_dir: Option<&str>,
) -> Result<entangle_types::task::MetricRef, (i32, String)> {
    let wanted: entangle_types::plugin_id::PluginId = metric
        .parse()
        .map_err(|e| (-32602, format!("invalid metric plugin id: {e}")))?;
    let registry = Arc::clone(state.dispatcher.verifier().metrics());
    let reference = match metric_dir {
        Some(dir) => {
            // `[plugins] disabled` applies to metric packages too; pick up an
            // `entangle plugins disable/enable` made since the last load or
            // during this one.
            let (state, dir) = (Arc::clone(state), std::path::PathBuf::from(dir));
            let load =
                move || registry.load_from_dir_if(&dir, &|| state.refresh_disabled_plugins());
            tokio::task::spawn_blocking(load)
                .await
                .map_err(|e| (-32000, format!("loading metric: {e}")))?
                .map_err(|e| (-32000, format!("dispatch error: {e}")))?
        }
        None => registry.find_by_plugin(&wanted).ok_or_else(|| {
            (
                -32000,
                format!(
                    "metric {wanted} is not loaded on the daemon; pass its signed package \
                     directory (--metric-dir)"
                ),
            )
        })?,
    };
    if reference.plugin != wanted {
        return Err((
            -32602,
            format!(
                "the metric package holds {}, not the requested {wanted}",
                reference.plugin
            ),
        ));
    }
    Ok(reference)
}

/// The scheduler's attempt records in RPC form.
fn rpc_attempts(
    attempts: &[entangle_scheduler::Attempt],
) -> Vec<entangle_rpc::methods::ComputeAttempt> {
    attempts
        .iter()
        .map(|a| entangle_rpc::methods::ComputeAttempt {
            replica: a.replica,
            peer: a.peer.to_hex(),
            remote: a.remote,
            kind: a.kind.label().to_owned(),
            cause: match a.kind {
                entangle_scheduler::AttemptKind::Retry(cause) => Some(cause.label().to_owned()),
                _ => None,
            },
            outcome: a.outcome.label().to_owned(),
            error: match &a.outcome {
                entangle_scheduler::AttemptOutcome::Failed(why) => Some(why.clone()),
                _ => None,
            },
            elapsed_ms: u64::try_from(a.elapsed.as_millis()).unwrap_or(u64::MAX),
        })
        .collect()
}

/// Render a dispatch result for the wire, including the integrity audit.
pub(crate) fn compute_result(result: entangle_scheduler::DispatchResult) -> ComputeDispatchResult {
    ComputeDispatchResult {
        chosen_peer: result.chosen.peer_id.to_hex(),
        score: result.chosen.score,
        reason: result.chosen.reason,
        output: result.output,
        task_id: None,
        policy_hash: Some(result.policy_hash.to_hex()),
        replicas: result
            .replicas
            .iter()
            .map(|r| entangle_rpc::methods::ComputeReplica {
                peer: r.peer.to_hex(),
                remote: r.remote,
                status: r.status.label().to_owned(),
                error: r.status.error().map(str::to_owned),
                observed_policy_hash: r.observed_policy_hash.map(|h| h.to_hex()),
                output_bytes: r.output_bytes,
            })
            .collect(),
        pair_agreement: result.pair_agreement,
        spot_check: Some(result.spot_check.label().to_owned()),
        attempts: rpc_attempts(&result.attempts),
        executed_component: result
            .executed_component
            .map(|d| d.iter().map(|b| format!("{b:02x}")).collect()),
    }
}

// ── diag/mesh ─────────────────────────────────────────────────────────────────

async fn handle_diag_mesh(
    id: serde_json::Value,
    params: serde_json::Value,
    state: &Arc<DaemonState>,
) -> String {
    // `null` (no params) means "no probe".
    let p: DiagMeshParams = if params.is_null() {
        DiagMeshParams::default()
    } else {
        match serde_json::from_value(params) {
            Ok(v) => v,
            Err(e) => return error_resp(id, -32602, format!("invalid params: {e}")),
        }
    };
    let report = crate::diag::mesh_report(
        state,
        p.probe,
        std::time::Duration::from_millis(p.probe_timeout_ms),
    )
    .await;
    ok_resp(id, report)
}

// ── mesh/peers ────────────────────────────────────────────────────────────────

/// A single peer entry on the `mesh/peers` wire.
///
/// This is a strict superset of [`entangle_rpc::methods::MeshPeer`]: it adds
/// `addresses_verified` (which that shared type does not yet carry) while
/// keeping every existing field, so the typed client still decodes it — serde
/// ignores the extra field. When `entangle-rpc` grows the field this local
/// struct collapses back into the shared type.
#[derive(Serialize)]
struct MeshPeerView {
    peer_id: String,
    display_name: String,
    addresses: Vec<String>,
    port: u16,
    version: String,
    last_seen_secs_ago: u64,
    /// The local PeerStore trusts the peer to run work. Never inferred from a
    /// sighting.
    trusted: bool,
    /// Paired in the local PeerStore, but only as an observer.
    observer: bool,
    /// See [`entangle_rpc::MeshPeer::trust`].
    trust: &'static str,
    /// Whether the peer's advertised addresses have been cryptographically
    /// proven to belong to it. Always `false` in Phase 1 — mDNS sightings are
    /// unauthenticated, so no address ownership is verified.
    addresses_verified: bool,
}

/// Result envelope for `mesh/peers` — superset of `MeshPeersResult`.
#[derive(Serialize)]
struct MeshPeersView {
    peers: Vec<MeshPeerView>,
}

/// Return the merged view of sighted (mDNS) and trusted (PeerStore) peers.
///
/// Trust is authoritative from the PeerStore, never from a sighting: an
/// unauthenticated mDNS record can claim any `peer_id`, so being sighted alone
/// never sets `trusted`. `addresses_verified` is always `false` in Phase 1.
///
/// Merge rules:
/// - Sighted peers seed the list with `trusted=false` and their live
///   addresses/version.
/// - Each non-revoked PeerStore entry is overlaid: it sets `trusted=true` if
///   the peer may run work (not for an observer) and supplies the
///   authoritative display name; a matching sighting keeps its
///   live (still-unverified) addresses.
/// - A sighted peer that the store has revoked is shown as `revoked`; one that
///   was not sighted is left out, like every revoked peer elsewhere.
/// - Paired-but-not-sighted peers appear with empty `addresses` and
///   `last_seen_secs_ago` derived from [`entangle_peers::PeerStore::last_seen`].
fn mesh_peers(
    store: &entangle_peers::PeerStore,
    sighted: &[entangle_mesh_local::PeerSeen],
) -> MeshPeersView {
    use entangle_types::peer_id::PeerId;
    use std::collections::{HashMap, HashSet};
    use std::time::SystemTime;

    // ── 1. Collect the records of the PeerStore ───────────────────────────
    let (trusted, revoked): (Vec<_>, Vec<_>) = store
        .list()
        .into_iter()
        .partition(|p| p.trust.may_connect());
    let trusted_map: HashMap<PeerId, _> = trusted.into_iter().map(|p| (p.peer_id, p)).collect();
    let revoked: HashSet<PeerId> = revoked.into_iter().map(|p| p.peer_id).collect();
    // An unusable peers.toml has no records: nobody can say then who is paired.
    let no_record = match store.check() {
        Ok(()) => "unpaired",
        Err(_) => "unknown",
    };

    // ── 2. Build merged peer list ─────────────────────────────────────────
    let now = SystemTime::now();
    let now_secs = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let answered = store.last_seen(now_secs);
    let mut result: HashMap<PeerId, MeshPeerView> = HashMap::new();

    // Insert sighted peers first — trusted stays false here; it is set only by
    // the PeerStore overlay below.
    for p in sighted {
        let last_seen_secs_ago = p.last_seen.elapsed().map(|d| d.as_secs()).unwrap_or(0);
        result.insert(
            p.peer_id,
            MeshPeerView {
                peer_id: p.peer_id.to_hex(),
                display_name: p.display_name.clone(),
                addresses: p.addresses.iter().map(|a| a.to_string()).collect(),
                port: p.port,
                version: p.version.clone(),
                last_seen_secs_ago,
                trusted: false,
                observer: false,
                trust: if revoked.contains(&p.peer_id) {
                    "revoked"
                } else {
                    no_record
                },
                addresses_verified: false,
            },
        );
    }

    // Overlay PeerStore records — the sole source of `trusted=true`.
    for (peer_id, tp) in &trusted_map {
        let trust = if tp.trust.may_execute() {
            "trusted"
        } else {
            "observer"
        };
        match result.get_mut(peer_id) {
            Some(view) => {
                // Both sighted and trusted: keep the live (unverified) addresses
                // but take trust + authoritative display name from the store.
                view.trusted = tp.trust.may_execute();
                view.observer = !tp.trust.may_execute();
                view.trust = trust;
                view.display_name = tp.display_name.clone();
            }
            None => {
                let last_seen_secs_ago = answered
                    .get(peer_id)
                    .map_or(0, |at| now_secs.saturating_sub(*at));
                result.insert(
                    *peer_id,
                    MeshPeerView {
                        peer_id: peer_id.to_hex(),
                        display_name: tp.display_name.clone(),
                        addresses: vec![],
                        port: 0,
                        version: String::new(),
                        last_seen_secs_ago,
                        trusted: tp.trust.may_execute(),
                        observer: !tp.trust.may_execute(),
                        trust,
                        addresses_verified: false,
                    },
                );
            }
        }
    }

    MeshPeersView {
        peers: result.into_values().collect(),
    }
}

async fn handle_mesh_peers(id: serde_json::Value, state: &Arc<DaemonState>) -> String {
    let sighted = match &state.discovery {
        Some(d) => d.snapshot_peers().await,
        None => Vec::new(),
    };
    ok_resp(id, mesh_peers(&state.peer_store, &sighted))
}

// ── mesh/status ───────────────────────────────────────────────────────────────

/// Return this node's mesh status.
///
/// `local_peer_id` is the real identity-derived hex. `trusted_peer_count` is
/// the live count of peers that may run work from the PeerStore, while `seen_peer_count` is
/// the live count of discovery sightings (which may include untrusted peers) —
/// the two are distinct and must not be conflated. `transports_active` is the
/// list `diag/mesh` reports ([`crate::diag::active_transports`]).
async fn handle_mesh_status(id: serde_json::Value, state: &Arc<DaemonState>) -> String {
    use entangle_mesh_iroh::MeshTransport as _;

    let trusted_peer_count = state.peer_store.trusted_count();

    let endpoint = state.diag.iroh.get();

    let seen_peer_count = match &state.discovery {
        Some(d) => d.snapshot_peers().await.len(),
        None => 0,
    };

    ok_resp(
        id,
        MeshStatusResult {
            local_peer_id: state.local_peer_id.to_hex(),
            local_display_name: state.local_display_name.clone(),
            transports_active: crate::diag::active_transports(state),
            endpoint: endpoint
                .iter()
                .flat_map(|t| t.local_addrs())
                .map(|a| a.to_string())
                .collect(),
            port_mapping: endpoint.map(|t| t.config().port_mapping),
            seen_peer_count,
            trusted_peer_count,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_scheduler::RemoteErrorCode;
    use entangle_types::peer_id::PeerId;
    use serde_json::{json, Value};

    fn data_of(response: &str) -> Value {
        serde_json::from_str::<Value>(response).unwrap()["error"]["data"].clone()
    }

    /// A sighted peer shows what the store says about it, and `unknown` while
    /// the store cannot be read.
    #[test]
    fn mesh_peers_tells_a_revoked_peer_from_an_unpaired_one() {
        use entangle_peers::{PeerStore, TrustLevel, TrustedPeer};
        use std::collections::BTreeMap;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.toml");
        let store = PeerStore::open(&path).unwrap();
        let mut expected = BTreeMap::new();
        let mut sighted = Vec::new();
        for (byte, level) in [
            (1, Some(TrustLevel::Trusted)),
            (2, Some(TrustLevel::Observer)),
            (3, Some(TrustLevel::Revoked)),
            (4, None),
        ] {
            let key = entangle_signing::IdentityKeyPair::generate();
            let key = *key.public().as_bytes();
            let peer_id = PeerId::from_public_key_bytes(&key);
            if let Some(level) = level {
                let mut peer = TrustedPeer::new(peer_id, hex::encode(key), "stored".into());
                peer.trust = level;
                store.add(peer).unwrap();
            }
            let label = ["trusted", "observer", "revoked", "unpaired"][byte - 1];
            expected.insert(peer_id.to_hex(), label);
            sighted.push(entangle_mesh_local::PeerSeen {
                peer_id,
                display_name: "announced".into(),
                addresses: Vec::new(),
                port: 7001,
                version: String::new(),
                hardware: None,
                public_key: None,
                mesh_port: None,
                last_seen: std::time::SystemTime::now(),
            });
        }
        let shown = |sighted| {
            let view = mesh_peers(&store, sighted);
            for p in &view.peers {
                assert_eq!(p.trusted, p.trust == "trusted");
                assert_eq!(p.observer, p.trust == "observer");
            }
            let shown = view.peers.into_iter().map(|p| (p.peer_id, p.trust));
            shown.collect::<BTreeMap<_, _>>()
        };
        assert_eq!(shown(&sighted), expected);
        // Not sighted: a revoked peer is left out.
        expected.retain(|_, trust| matches!(*trust, "trusted" | "observer"));
        assert_eq!(shown(&[]), expected);

        std::fs::write(&path, "[[peer").unwrap();
        assert!(shown(&sighted).values().all(|trust| *trust == "unknown"));
    }

    /// A peer that is sighted and paired is listed once: the addresses, port
    /// and version of the sighting, the name and trust of the store. A sighting
    /// alone never makes a peer trusted.
    #[test]
    fn mesh_peers_merges_sighted_and_trusted() {
        use entangle_peers::{PeerStore, TrustedPeer};
        let id = |byte| PeerId::from_public_key_bytes(&[byte; 32]);
        let sighting = |byte: u8| entangle_mesh_local::PeerSeen {
            peer_id: id(byte),
            display_name: format!("announced-{byte}"),
            addresses: vec![std::net::Ipv4Addr::new(192, 0, 2, byte).into()],
            port: 7000 + u16::from(byte),
            version: format!("0.0.{byte}"),
            hardware: None,
            public_key: None,
            mesh_port: None,
            last_seen: std::time::SystemTime::now(),
        };
        let store = PeerStore::new();
        for byte in [1, 3] {
            let key = hex::encode([byte; 32]);
            let name = format!("stored-{byte}");
            store.add(TrustedPeer::new(id(byte), key, name)).unwrap();
        }

        // 1 is sighted and paired, 2 is only sighted, 3 is only paired.
        let mut peers = mesh_peers(&store, &[sighting(1), sighting(2)]).peers;
        peers.sort_by(|a, b| a.display_name.cmp(&b.display_name));
        let shown: Vec<_> = peers
            .iter()
            .map(|p| {
                (
                    p.peer_id.clone(),
                    p.display_name.as_str(),
                    p.addresses.join(","),
                    p.port,
                    p.version.as_str(),
                    p.trusted,
                )
            })
            .collect();
        let row = |byte, name, addresses: &str, port, version, trusted| {
            let id = id(byte).to_hex();
            (id, name, addresses.to_owned(), port, version, trusted)
        };
        assert_eq!(
            shown,
            [
                row(2, "announced-2", "192.0.2.2", 7002, "0.0.2", false),
                row(1, "stored-1", "192.0.2.1", 7001, "0.0.1", true),
                row(3, "stored-3", "", 0, "", true),
            ]
        );
    }

    #[test]
    fn every_remote_code_reaches_the_error_data() {
        use RemoteErrorCode::*;
        let all = [
            NotAuthorized,
            UnsupportedVersion,
            MalformedRequest,
            PluginNotLoaded,
            InputTooLarge,
            OutputTooLarge,
            Execution,
            Internal,
            PolicyHashMismatch,
            PolicyMutation,
            UnknownTask,
            DuplicateTask,
            CapabilityRequired,
            CapabilityRejected,
            Cancelled,
            Nondeterministic,
        ];
        let labels: std::collections::BTreeSet<_> = all.iter().map(|c| c.as_str()).collect();
        assert_eq!(labels.len(), 16);
        for code in all {
            let error = DispatchError::RemoteRejected {
                peer: PeerId::from_public_key_bytes(&[7; 32]),
                code,
                // The peer's text names another code; it is not taken.
                message: "ENTANGLE-E0001: (internal)".to_owned(),
            };
            assert_eq!(
                data_of(&dispatch_error_resp(json!(1), &error)),
                json!({ "code": "ENTANGLE-E0403", "remote_code": code.as_str() })
            );
        }
    }

    #[test]
    fn the_code_of_a_wrapped_error_is_found_and_a_quoted_one_is_not() {
        let error = DispatchError::RemoteTransport {
            peer: PeerId::from_public_key_bytes(&[7; 32]),
            reason: "ENTANGLE-E0001".to_owned(),
        };
        assert_eq!(
            data_of(&dispatch_error_resp(json!(1), &error)),
            json!({ "code": "ENTANGLE-E0402" })
        );
        for (message, code) in [
            ("ENTANGLE-E0750: would unload", Some("ENTANGLE-E0750")),
            (
                "server error: host: ENTANGLE-E0508: x",
                Some("ENTANGLE-E0508"),
            ),
            (
                "dispatch error: local kernel error: broker: policy: ENTANGLE-E0043: x",
                Some("ENTANGLE-E0043"),
            ),
            (
                "invalid metric plugin id: ENTANGLE-E0201: x",
                Some("ENTANGLE-E0201"),
            ),
            (
                "server error: manifest: validation: ENTANGLE-E0042: x",
                Some("ENTANGLE-E0042"),
            ),
            ("method not found: ENTANGLE-E0001", None),
            ("invalid plugin id: bad id ENTANGLE-E0001: x", None),
            ("server error: plugin not loaded: x", None),
        ] {
            let data = data_of(&error_resp(json!(1), -32000, message));
            assert_eq!(data["code"].as_str(), code, "{message}");
        }
    }
}
