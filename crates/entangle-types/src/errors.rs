//! Structured error types for the Entanglement architecture.
//!
//! Each variant carries a unique error code in the format `ENTANGLE-Exxxx`.
//!
//! # Error code ranges
//! | Range       | Domain                         |
//! |-------------|--------------------------------|
//! | E0042–E0043 | Tier violations                |
//! | E0100–E0122 | Authentication / authorisation |
//! | E0128–E0140 | Bridge tokens and strict token content (`entangle_biscuits::bridge::BridgeError` E0128, E0129, E0133–E0136; `entangle_biscuits::ContentError` E0130–E0132) |
//! | E0200–E0203 | Manifest / plugin id; capability parameters (E0202 malformed, E0203 unknown; see `entangle-manifest`) |
//! | E0214–E0229 | What a task asks for and what a node offers: the component digest, resources, the trusted executors, the determinism of the imports, `[compute]` settings |
//! | E0230–E0239 | Cosign requirement for plugins (`entangle-signing`) |
//! | E0250–E0259 | The Docker plugin (`plugins/docker`) |
//! | E0290–E0293 | Changes of the peer trust files (E0290, `entangle-peers`); a task for a plugin that the daemon has not loaded (E0293, `entangle-bin`) |
//! | E0300–E0301 | Task execution                 |
//! | E0302–E0305 | Integrity policy (see `entangle-runtime`) |
//! | E0306–E0349 | Integrity verification: metrics, policy envelope, quorum, Layer-2 spot-check attestation failure (`entangle_runtime::IntegrityError`; E0306–E0319 in use) |
//! | E0350–E0399 | Streaming tasks: submit-time validation, credit, heartbeat, chunk signing, size caps (`entangle_scheduler::stream::StreamError`; E0350–E0373 in use) |
//! | E0400–E0429 | Broker / biscuits cross-node verification (`entangle-broker`, `entangle_biscuits::BiscuitError`; E0420–E0425 bridge tokens in `entangle_biscuits::bridge`; E0411 build and E0412 expiry are shared with `entangle_biscuits::templates::TokenError`, where they mean the same thing) |
//! | E0430–E0435 | Scheduler transport selection: no route, every candidate unreachable, failure after send, frame cap, transport-name and per-peer override config (`entangle_scheduler::transport::RouteError`; E0430–E0435 in use) |
//! | E0436–E0449 | Keyring files (`entangle_signing::KeyringError`, E0436–E0439) and the files of a package directory (`entangle_signing::PackageFileError`, E0440–E0441) |
//! | E0450–E0469 | Remote capability tokens: the `mesh.peer` / `compute.gpu-job` / `agent.session` templates and the per-request token check on `entangle/scheduler/1` and `entangle/stream/1` (`entangle_biscuits::templates::TokenError`; E0450–E0463 in use) |
//! | E0470–E0489 | Scheduler failure handling and submit-time checks: a `Deterministic` task for a plugin that declares non-determinism, workload presets (`entangle_scheduler::submit::SubmitError`, E0470–E0473), stalled-stream preemption and stream restarts (`entangle_scheduler::stream::StreamError`, E0474–E0476) |
//! | E0500–E0506 | Wasm host (see `entangle-host`) |
//! | E0507       | Host artifact checks: runtime-kind sniffing (see `entangle-host`) |
//! | E0508–E0519 | Host: realising capability grants in a wasm instance (storage root, scope directories, unsafe paths; E0508–E0510 in use, and E0511 for an invocation stopped because a network grant was withdrawn while it ran; see `entangle-host`) |
//! | E0560–E0579 | `entangle image`: files, plugin choice, RAW converter, tiles (`entangle-cli/src/cmd/image/error.rs`) |
//! | E0580–E0599 | Local inference server: `[runtime.inference]` settings, refused requests, unusable responses (`entangle_inference::InferenceError`; E0580–E0594 in use) |
//! | E0600–E0602 | Agent host: adapters (see `entangle-agent-host`) |
//! | E0603–E0609 | Local RPC: the response envelope (`entangle_rpc::RpcError`), request limits and parameter checks (`entangle-bin`) |
//! | E0610–E0629 | Agent host: adapters, MCP gateway (see `entangle-agent-host`) |
//! | E0630–E0639 | `mesh.iroh` transport (see `entangle-mesh-iroh`) |
//! | E0640–E0649 | `mesh.tailscale` transport (see `entangle-mesh-tailscale`) |
//! | E0650–E0659 | Observability: OTLP exporter, metrics endpoint, diag (see `entangle-observability`, `entangle-bin`); E0650 retired |
//! | E0660–E0671, E0679 | Agent sessions and `entangle agent run` (see `entangle-agent-host`) |
//! | E0672–E0678 | The network scope of native plugins and agents (`entangle_sandbox::egress`, `entangle_sandbox::SandboxError`) |
//! | E0680–E0699 | Agent sessions, continued: the OS sandbox of the agent subprocess (`entangle_sandbox::agent::AgentSandboxError`, `entangle-cli` `cmd::agent`), the gateway's built-in `entangle` capability server and deferred adapters (see `entangle-agent-host`) |
//! | E0700–E0706 | OS-sandbox engagement (see `entangle-sandbox`); E0719 is reserved for it too |
//! | E0707–E0718 | Pairing, once both devices proved the code: another protocol version, rejection, time limit, broken off, not stored (`entangle_pairing::ConfirmError`; E0707–E0712 in use) |
//! | E0720–E0739 | Native-plugin supervisor (see `entangle-sandbox`) |
//! | E0740–E0743 | Native-plugin runtime glue (see `entangle-runtime::native`) |
//! | E0744–E0749 | Headers helpers of remote MCP servers (see `entangle-agent-host`) |
//! | E0750–E0779 | Operator safety UX: shell wrappers, `max_tier_allowed` lowering (see `entangle-cli` `cmd::wrapper`, `cmd::security`; `entangle-bin` RPC `security/*`) |
//! | E0780–E0799 | Runtime lifecycle: manifest `[lifecycle]`, hot reload, plugin-state restore, AOT compilation cache, fault isolation (`entangle-manifest`, `entangle-runtime`, `entangle-aot`, `entangle-bin`, `entangle-core::fault`; E0780–E0791 in use) |
//! | E0800–E0829 | Plugin distribution (see `entangle-oci`): OCI registries and mirror listings (E0800–E0819); listing rollback and its state file (E0820, E0821), plain-HTTPS download URLs (E0822), detached archive signatures (E0823), `.entanglepack` files (E0824), mirror URLs (E0825) |
//! | E0830–E0859 | Packaging reproducibility, release verification, release-key ceremony (E0830–E0839 packaging in `entangle-cli` `cmd::package`; E0840–E0849 release signatures in `entangle-signing::release` and `entangle-cli` `cmd::release`; E0850–E0859 Shamir sharing in `entangle-signing::shamir`) |
//! | E0860–E0873 | Operator backup / restore archive (`entangle-cli` `cmd::backup`; E0860–E0867 in use) |
//! | E0874–E0879 | Unloading and tier-ceiling changes: a call stopped at the drain deadline (`entangle-runtime`, E0874); a ceiling change refused because config.toml could not be saved (E0875) or a hot reload was in progress (E0876); a running daemon that does not save the ceiling itself (E0877); a plugin-state file that cannot be read while the daemon is stopped (E0878, `entangle-cli`); a daemon that uses the state directory but cannot be asked (E0879, `entangle-cli`) |
//! | E0880–E0899 | Operator CLI flows: `config set/get/unset`, the `init` wizard and Tailscale detection (E0891 is the 1.62.0 Tailscale version floor and E0893 a Tailscale version that cannot be read, both also enforced by the daemon; `entangle_mesh_tailscale::MeshTailscaleError::UnsupportedVersion` / `VersionUnknown`), `keys gen`, pairing UX (`entangle_pairing::PairingError`), `install` / `uninstall` / `agent host cleanup` (see `entangle-cli` `cmd::configset`, `cmd::init`, `cmd::keys`, `cmd::pair`, `cmd::install`) |
//! | E0900       | I/O                            |
//! | E0920–E0939 | Operator log and trace stores: `entangle logs`, `entangle trace` (`entangle_observability::QueryError`, `entangle-bin` RPC `logs/read`, `trace/get`; E0920–E0924 in use) |
//! | E0940–E0949 | Plugin distribution, CLI side (`entangle-cli` `cmd::dist`, `cmd::pack`, `cmd::mirror`, `cmd::repro`): untrusted publisher keys in a pack (E0940), `entangle pack` inputs and output (E0941), floating WIT imports (E0942), unpinned or overridden Rust toolchain (E0943), damaged mirror setting (E0944), a package that is not what was asked for (E0945), a refused downgrade (E0946), an OCI publisher pin mismatch or damaged pin file (E0947), a `--trust-pack-keys` list that is not the pack's unknown keys (E0948), an `--out` that is not a package directory (E0949) |
//! | E0950–E0957 | Revoked publisher keys (`entangle_signing::RevocationError`, `RevokedKey`; `entangle-cli` `cmd::trust` for E0955 and E0956) |
//! | E0967–E0969 | Limits of plugins: the manifest's `[limits]` (`entangle-manifest`, E0967), CPU time and cgroups of native plugins (`entangle_sandbox::SupervisorError`, E0968; `SandboxError`, E0969) |
//! | E0990–E0994 | Limits, continued: `[native]` and `[agent]` in config.toml (E0990), memory of native plugins (`entangle_sandbox::SupervisorError`, E0991), CPU time of wasm plugins (E0992, reserved) and of agent sessions (`entangle-cli`, E0993) |
//! | E9999       | Internal / unexpected          |
//!
//! Other crates layer their own codes into the gaps between these ranges —
//! `entangle-broker` owns E0050 and E0123–E0127 (E0124 operator
//! `deny_capabilities` refusal, E0125 revoked capability, E0126 invalid deny
//! pattern, E0127 tier ceiling on a grant). The table above is therefore
//! *this crate's* view, not a workspace-wide registry; every code emitted by
//! an enum that `tests/error_codes.rs` covers must still fall in one of its
//! rows (`every_covered_code_is_in_a_registered_range`).
//!
//! **Uniqueness.** Within the enums covered by `tests/error_codes.rs`
//! ([`EntangleError`], `entangle_runtime::IntegrityError`,
//! `entangle_host::HostError`, `entangle_sandbox::{SandboxError,
//! SupervisorError}`, `entangle_runtime::native::NativeError` and
//! `entangle_biscuits::templates::TokenError`, among others) a code
//! identifies exactly one variant, and the test enforces that mechanically. Workspace-wide uniqueness is the *intent*
//! but is not yet mechanically enforced: a handful of codes outside those
//! three enums are still claimed by more than one variant. Widening the test
//! to every crate is tracked as follow-up work.
//!
//! Codes are stable across patch releases and only ever appended in the
//! workspace; renaming or recycling a code is a breaking change.
//!
//! ## Reassigned codes
//! | Code  | Was                   | Now                                     |
//! |-------|-----------------------|-----------------------------------------|
//! | E0301 | `IntegrityError::ReplicaHashMismatch` | [`EntangleError::TaskTimeout`] only; the replica mismatch moved to E0305 |
//! | E0500 | [`EntangleError::Io`] | `entangle_host::HostError::Compile` — **still live**; I/O moved to E0900 |
//!
//! A reassigned code stays in service under its new owner: grepping logs for
//! E0500 still surfaces Wasm compile failures. Codes are never retired to
//! nothing, and a code is never pointed at a second variant without a row
//! here recording the move.

use crate::tier::Tier;

/// All structured errors produced by the Entanglement stack.
#[derive(Debug, thiserror::Error)]
pub enum EntangleError {
    /// `ENTANGLE-E0042` — plugin declared a tier that is below the minimum
    /// required by one of its requested capabilities.
    #[error(
        "ENTANGLE-E0042: declared tier {declared:?} below implied tier {implied:?} \
         (capability {capability})"
    )]
    TierBelowCapability {
        /// The tier declared in the plugin manifest.
        declared: Tier,
        /// The minimum tier implied by the capability.
        implied: Tier,
        /// Human-readable capability identifier.
        capability: String,
    },

    /// `ENTANGLE-E0043` — plugin's tier exceeds the daemon's configured ceiling.
    #[error("ENTANGLE-E0043: tier {0:?} exceeds daemon max_tier_allowed {1:?}")]
    TierAboveDaemonCeiling(Tier, Tier),

    /// `ENTANGLE-E0100` — cryptographic signature verification failed.
    #[error("ENTANGLE-E0100: signature verification failed: {0}")]
    SignatureInvalid(String),

    /// `ENTANGLE-E0101` — the plugin publisher key is not in the daemon's trust roots.
    #[error("ENTANGLE-E0101: publisher key not in trust roots")]
    UntrustedPublisher,

    /// `ENTANGLE-E0120` — the plugin requested a capability it was not granted.
    #[error("ENTANGLE-E0120: capability {capability} not granted to plugin {plugin}")]
    CapabilityDenied {
        /// The denied capability surface string.
        capability: String,
        /// The plugin that made the request.
        plugin: String,
    },

    /// `ENTANGLE-E0122` — a bridge biscuit is missing a required attenuation caveat.
    #[error("ENTANGLE-E0122: bridge biscuit missing required attenuation: {0}")]
    BridgeAttenuationMissing(String),

    /// `ENTANGLE-E0200` — the plugin manifest could not be parsed or validated.
    #[error("ENTANGLE-E0200: manifest invalid: {0}")]
    ManifestInvalid(String),

    /// `ENTANGLE-E0201` — a plugin id string is not well-formed.
    #[error("ENTANGLE-E0201: plugin id format invalid: {0}")]
    PluginIdInvalid(String),

    /// `ENTANGLE-E0300` — a peer returned an output that exceeds the declared
    /// `max_output_bytes` limit.
    #[error(
        "ENTANGLE-E0300: output exceeds max_output_bytes \
         (declared {declared}, actual {actual}) from peer {peer}"
    )]
    OutputSizeExceeded {
        /// The limit declared in the task.
        declared: u64,
        /// The actual output size received.
        actual: u64,
        /// The peer that sent the oversized output.
        peer: String,
    },

    /// `ENTANGLE-E0301` — a task exceeded its configured wall-clock timeout.
    #[error("ENTANGLE-E0301: task timeout after {0}ms")]
    TaskTimeout(u64),

    /// `ENTANGLE-E0900` — an I/O error propagated from the standard library.
    ///
    /// Previously `E0500`; that code is reserved for the Wasm host's
    /// `HostError::Compile` (see the retired-codes table above).
    #[error("ENTANGLE-E0900: io error: {0}")]
    Io(#[from] std::io::Error),

    /// `ENTANGLE-E9999` — an unexpected internal error.
    #[error("ENTANGLE-E9999: internal: {0}")]
    Internal(String),
}

/// Convenience alias: `Result<T>` using [`EntangleError`].
pub type Result<T> = std::result::Result<T, EntangleError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_messages_contain_code() {
        let e = EntangleError::TaskTimeout(5000);
        assert!(e.to_string().contains("ENTANGLE-E0301"));

        let e = EntangleError::UntrustedPublisher;
        assert!(e.to_string().contains("ENTANGLE-E0101"));

        let e = EntangleError::Internal("oops".into());
        assert!(e.to_string().contains("ENTANGLE-E9999"));
    }

    #[test]
    fn tier_below_capability_message() {
        let e = EntangleError::TierBelowCapability {
            declared: Tier::Pure,
            implied: Tier::Networked,
            capability: "net.wan".into(),
        };
        let msg = e.to_string();
        assert!(msg.contains("ENTANGLE-E0042"));
        assert!(msg.contains("net.wan"));
    }

    /// Every variant must emit its declared `ENTANGLE-Exxxx` code in `Display`.
    #[test]
    fn every_variant_carries_code() {
        let samples: Vec<(EntangleError, &str)> = vec![
            (
                EntangleError::TierBelowCapability {
                    declared: Tier::Pure,
                    implied: Tier::Networked,
                    capability: "net.wan".into(),
                },
                "ENTANGLE-E0042",
            ),
            (
                EntangleError::TierAboveDaemonCeiling(Tier::Native, Tier::Networked),
                "ENTANGLE-E0043",
            ),
            (
                EntangleError::SignatureInvalid("bad".into()),
                "ENTANGLE-E0100",
            ),
            (EntangleError::UntrustedPublisher, "ENTANGLE-E0101"),
            (
                EntangleError::CapabilityDenied {
                    capability: "fs.read".into(),
                    plugin: "p".into(),
                },
                "ENTANGLE-E0120",
            ),
            (
                EntangleError::BridgeAttenuationMissing("dest_pin".into()),
                "ENTANGLE-E0122",
            ),
            (
                EntangleError::ManifestInvalid("bad".into()),
                "ENTANGLE-E0200",
            ),
            (
                EntangleError::PluginIdInvalid("nope".into()),
                "ENTANGLE-E0201",
            ),
            (
                EntangleError::OutputSizeExceeded {
                    declared: 100,
                    actual: 200,
                    peer: "bob".into(),
                },
                "ENTANGLE-E0300",
            ),
            (EntangleError::TaskTimeout(1234), "ENTANGLE-E0301"),
            (
                EntangleError::Io(std::io::Error::other("x")),
                "ENTANGLE-E0900",
            ),
            (EntangleError::Internal("x".into()), "ENTANGLE-E9999"),
        ];
        for (e, code) in samples {
            let msg = e.to_string();
            assert!(
                msg.contains(code),
                "variant {e:?} does not carry code {code}: {msg}"
            );
        }
    }
}
