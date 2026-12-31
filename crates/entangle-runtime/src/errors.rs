//! Error types for entangle-runtime.

use entangle_types::plugin_id::PluginId;

/// Top-level error type for runtime operations.
#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    /// Manifest could not be loaded from disk.
    #[error("manifest: {0}")]
    Manifest(#[from] entangle_manifest::loader::LoadError),

    /// Manifest failed semantic validation.
    #[error("manifest validation: {0}")]
    ManifestValidate(#[from] entangle_manifest::ValidationError),

    /// Artifact signature verification failed.
    #[error("signature: {0}")]
    Signing(#[from] entangle_signing::VerificationError),

    /// The cosign signature that `[trust] require_cosign` asks for is
    /// missing, not acceptable or could not be checked.
    #[error("signature: {0}")]
    Cosign(#[from] entangle_signing::CosignError),

    /// Broker refused to register the plugin (policy or duplicate).
    #[error("broker: {0}")]
    Broker(#[from] entangle_broker::BrokerError),

    /// Host engine failed to compile or prepare the plugin.
    #[error("host: {0}")]
    Host(#[from] entangle_host::HostError),

    /// A plugin with this id is already loaded.
    #[error("plugin already loaded: {0}")]
    AlreadyLoaded(PluginId),

    /// The operator disabled this plugin id (`[plugins] disabled` in config.toml).
    #[error(
        "ENTANGLE-E0759: plugin {0} is disabled in config.toml ([plugins] disabled); \
         run `entangle plugins enable {0}` to allow it to load again"
    )]
    PluginDisabled(PluginId),

    /// The artifact loaded under this id is not the one the call asks for.
    /// Nothing ran.
    #[error(
        "ENTANGLE-E0214: the artifact loaded here for {plugin} is not the component the call \
         asks for ({}...)",
        &hex::encode(expected)[..16]
    )]
    ComponentMismatch {
        /// The plugin that was invoked.
        plugin: PluginId,
        /// The BLAKE3 digest the call asks for.
        expected: [u8; 32],
    },

    /// No plugin with this id is currently loaded.
    #[error("plugin not loaded: {0}")]
    NotLoaded(PluginId),

    /// The plugin is loaded but implements the other `entangle:plugin`
    /// world: a one-shot invoke of a stream plugin, or a stream of a
    /// one-shot plugin.
    #[error("plugin {plugin} implements the `{actual}` world, not `{expected}`")]
    WrongWorld {
        /// The plugin that was invoked.
        plugin: PluginId,
        /// The world the call needs (`"plugin"` or `"stream-plugin"`).
        expected: &'static str,
        /// The world the plugin implements.
        actual: &'static str,
    },

    /// The publisher keyring file cannot be used, so no signature can be
    /// judged and every load is refused.
    #[error(transparent)]
    Keyring(#[from] entangle_signing::KeyringError),

    /// The publisher's key is revoked on this node (`ENTANGLE-E0951`): a load
    /// that a revocation overtook, or a call that was still running on a
    /// plugin of the publisher when the grace time was over.
    #[error(transparent)]
    PublisherRevoked(#[from] entangle_signing::RevokedKey),

    /// A file of the package cannot be read or was refused.
    #[error(transparent)]
    PackageFile(#[from] entangle_signing::PackageFileError),

    /// Another I/O error occurred.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    /// An integrity-policy check failed (spec §7.5).
    #[error("integrity: {0}")]
    Integrity(#[from] crate::integrity::IntegrityError),

    /// A native (tier 4–5) plugin could not be sandboxed, staged, or run.
    #[error("native: {0}")]
    Native(#[from] crate::native::NativeError),

    /// A hot reload would widen what the plugin may do and the operator has
    /// not accepted that (spec §4.4.1 case B).
    #[error(
        "ENTANGLE-E0781: reloading {} as {} needs consent: the new version declares more \
         than the loaded one; re-run with --accept-new-capabilities to accept:\n{}",
        .0.from, .0.to, .0.diff
    )]
    ReloadNeedsConsent(Box<crate::kernel::ConsentRequired>),

    /// A hot reload to a lower version, not explicitly allowed.
    #[error(
        "ENTANGLE-E0782: reloading {from} as {to} is a downgrade; re-run with \
         --allow-downgrade to accept"
    )]
    ReloadDowngrade {
        /// The loaded version.
        from: Box<PluginId>,
        /// The lower version offered.
        to: Box<PluginId>,
    },

    /// The new version's `migrate` hook failed: the reload was refused and
    /// the loaded version keeps running.
    #[error("ENTANGLE-E0783: the migrate hook of {to} failed ({message}); {from} keeps running")]
    MigrateFailed {
        /// The version that keeps running.
        from: Box<PluginId>,
        /// The version whose hook failed.
        to: Box<PluginId>,
        /// What the hook (or the host) reported.
        message: String,
    },

    /// Another version of the plugin was loaded, reloaded or unloaded while
    /// this one was being verified: nothing changed (the new version was
    /// rolled back); retry.
    #[error(
        "ENTANGLE-E0789: another version of {0} was loaded or unloaded while this one was \
         being verified; nothing changed, retry"
    )]
    ReloadRaced(Box<PluginId>),

    /// This exact version was replaced by a hot reload, or unloaded, and
    /// calls or streams that started on it are still running: it stays
    /// registered (holding its grants) until they end, so it cannot be
    /// loaded again yet.
    #[error(
        "ENTANGLE-E0790: {0} is still draining: calls or streams that started on it before it \
         was replaced or unloaded are still running; retry once they end"
    )]
    StillDraining(Box<PluginId>),

    /// The package is not the one the load expected
    /// (`Kernel::load_plugin_expecting`: another plugin id, or other
    /// artifact or manifest bytes than recorded); nothing of it was loaded.
    #[error(
        "ENTANGLE-E0791: the package in {} is not the one recorded for {expected} (it holds \
         {found}{}); it was not loaded",
        dir.display(),
        if expected == found { " with different bytes" } else { "" }
    )]
    PackageChanged {
        /// The package directory.
        dir: std::path::PathBuf,
        /// The plugin expected there.
        expected: Box<PluginId>,
        /// The plugin its manifest declares.
        found: Box<PluginId>,
    },

    /// Host code panicked during this plugin call and the panic was
    /// contained (spec §2.1): the call's instance is discarded, the plugin
    /// stays loaded and the daemon keeps running. See
    /// `entangle_core::fault`.
    #[error(
        "ENTANGLE-E0788: plugin {plugin} call panicked inside the host and was contained \
         (the call failed; the daemon keeps running): {message}"
    )]
    HostPanicked {
        /// The plugin whose call panicked.
        plugin: PluginId,
        /// The panic message.
        message: String,
    },

    /// The call or stream was stopped because its plugin was unloaded, or
    /// was above a lowered tier ceiling, and the call was still running when
    /// the drain deadline passed (spec §9.4.1).
    #[error(
        "ENTANGLE-E0874: the call was stopped: plugin {0} was unloaded and the call had not \
         finished when the drain time was over"
    )]
    Stopped(PluginId),
}

impl RuntimeError {
    /// Whether the plugin itself failed: it returned an error, trapped, or
    /// ended without an answer. A timeout, a resource limit, a call that was
    /// stopped or refused, and a fault of the host are not its failure.
    pub fn is_plugin_failure(&self) -> bool {
        use crate::native::NativeError;
        use entangle_host::HostError;
        use entangle_sandbox::SupervisorError;
        matches!(
            self,
            Self::Host(HostError::Trap(_) | HostError::PluginReturnedError(_))
                | Self::Native(NativeError::Supervisor(
                    SupervisorError::PluginError(_) | SupervisorError::NoResponse { .. }
                ))
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_host::HostError;
    use entangle_sandbox::SupervisorError;

    #[test]
    fn only_an_error_or_a_crash_is_a_failure_of_the_plugin() {
        let native = |e: SupervisorError| RuntimeError::Native(e.into());
        for (error, expected) in [
            (HostError::PluginReturnedError("no".into()).into(), true),
            (HostError::Trap(anyhow::anyhow!("unreachable")).into(), true),
            (native(SupervisorError::PluginError("no".into())), true),
            (
                native(SupervisorError::NoResponse {
                    status: "exit 1".into(),
                    stderr_tail: String::new(),
                }),
                true,
            ),
            (HostError::Timeout(5).into(), false),
            (
                HostError::ResourceExhausted(anyhow::anyhow!("memory")).into(),
                false,
            ),
            (
                native(SupervisorError::Spawn(std::io::Error::other("no"))),
                false,
            ),
            (native(SupervisorError::Protocol("no".into())), false),
        ] {
            let error: RuntimeError = error;
            assert_eq!(error.is_plugin_failure(), expected, "{error}");
        }
    }
}
