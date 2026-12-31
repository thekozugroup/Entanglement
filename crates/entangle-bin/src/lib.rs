//! Library surface of the `entangled` daemon binary.
//!
//! See spec §9.1 (daemon install path) in
//! `docs/architecture.md`.
//!
//! **Phase**: 1 (Unix-domain-socket JSON-RPC 2.0 server; foreground-only).
//!
//! Exposes internal modules for integration tests and potential future embedding.
//!
//! # Key modules
//! - [`audit_trail`] — `~/.entangle/audit.log`, the durable record of ceiling
//!   changes.
//! - [`capabilities`] — this node and its peers as places for tasks.
//! - [`ceiling`] — saves the tier ceiling in `config.toml` (spec §9.4.1).
//! - [`config`] — daemon config schema and `~/.entangle/config.toml` loader.
//! - [`configedit`] — format-preserving edits of `config.toml`.
//! - [`diag`] — the `diag/mesh` triage report.
//! - [`metrics_server`] — the Prometheus `/metrics` scrape endpoint.
//! - [`perms`] — `perms/list` and `perms/revoke`: plugins' capability grants.
//! - [`plugin_state`] — the plugin-state file: loaded plugins come back
//!   after a restart (spec §2.1).
//! - [`maintenance`] — built-in tier-2 maintenance loop (log rotation, GC, nags).
//! - [`mesh`] — multi-transport scheduling: shared task/stream servers,
//!   the per-peer transport router, mDNS sightings as `local` routes.
//! - [`obs`] — `logs/read` and `trace/get`: the operator read paths over the
//!   in-memory log buffers and span store.
//! - [`methods`] — JSON-RPC 2.0 method dispatch (`version`, `plugins/*`).
//! - [`ownership`] — the locks that keep a second daemon away from the socket
//!   and the state directory.
//! - [`reputation_file`] — keeps the reputation of peers over a restart.
//! - [`remote`] — cross-node scheduler transport: serving work to trusted
//!   peers and dispatching work to them. Off unless configured.
//! - [`server`] — Unix-domain-socket listener that drives `methods::dispatch`.
//! - [`status`] — the request behind `entangled status`, with its time limit.
//! - [`state`] — shared `DaemonState` constructed once at startup.
//! - [`worker_feed`] — keeps the scheduler's worker pool filled with the
//!   trusted peers from mDNS, the tailnet and `[scheduler] peers`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod audit_trail;
pub mod capabilities;
pub mod ceiling;
pub mod compute_config;
pub mod compute_rpc;
pub mod config;
pub mod configedit;
pub mod diag;
pub mod last_seen;
pub mod log_rotation;
pub mod maintenance;
pub mod mesh;
pub mod mesh_iroh;
pub mod mesh_tailnet;
pub mod methods;
pub mod metrics_server;
pub mod native_limits;
pub mod obs;
pub mod ownership;
pub mod perms;
pub mod plugin_state;
pub mod precompile;
pub mod remote;
pub mod reputation_file;
pub mod server;
pub mod state;
pub mod status;
pub mod tailscale;
pub mod trust;
pub mod worker_feed;
