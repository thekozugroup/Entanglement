//! `entangle-types` — foundational domain types for the Entanglement architecture.
//!
//! This crate is intentionally pure: no I/O, no async, no runtime dependencies.
//! All other crates in the workspace may depend on this crate.
//!
//! See spec §4 (capability tiers), §7 (task model), §4.1 (plugin identifiers) in
//! `docs/architecture.md`.
//!
//! **Phase**: 1 (foundational; extended in Phase 2 for mesh task scheduling).
//!
//! # Key types
//! - [`plugin_id::PluginId`] — `"<publisher-hex>/<name>@<version>"` identifier.
//! - [`tier::Tier`] — capability tier 1–5 (Pure … Native).
//! - [`capability::CapabilityKind`] — enumeration of all declarable capabilities.
//!
//! Small pure functions that several crates use for security decisions:
//! - [`net`] — address classes (LAN, loopback, public, never reachable).
//! - [`proxy`] — the values of `https_proxy` and `no_proxy`.
//! - [`text`] — cleaning of untrusted text before it is shown.
//! - [`token`] — the bytes of a capability token, with their limit.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod capability;
pub mod errors;
pub mod net;
pub mod peer_id;
pub mod plugin_id;
pub mod proxy;
pub mod resource;
pub mod task;
pub mod text;
pub mod tier;
pub mod token;
