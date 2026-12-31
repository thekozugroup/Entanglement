//! What a remote peer is told about a failed call.

use entangle_host::HostError;
use entangle_sandbox::SupervisorError;

use crate::errors::RuntimeError;
use crate::native::NativeError;

impl RuntimeError {
    /// The text of this error for the peer that asked for the call.
    ///
    /// It keeps the `ENTANGLE-` code, the limits of the call and what the
    /// plugin itself answered. Everything else that the error quotes (paths of
    /// this node, output of the plugin on stderr, system errors, texts of
    /// libraries, the setup of the sandbox) is replaced by a fixed sentence.
    /// The complete text ([`std::fmt::Display`]) is for the log of this node.
    ///
    /// There is no catch-all arm, so that a new variant has to be judged here.
    pub fn peer_text(&self) -> String {
        match self {
            // The call names the plugin, and these say no more than that.
            Self::NotLoaded(_)
            | Self::ComponentMismatch { .. }
            | Self::WrongWorld { .. }
            | Self::Stopped(_) => self.to_string(),
            Self::Host(e) => match e {
                HostError::Timeout(_)
                | HostError::PluginReturnedError(_)
                | HostError::RuntimeKindMismatch { .. }
                | HostError::CapabilityRevoked { .. } => self.to_string(),
                HostError::Trap(_) => self.fixed("the plugin trapped"),
                HostError::ResourceExhausted(_) => {
                    self.fixed("the plugin reached a resource limit of the node")
                }
                HostError::Compile(_)
                | HostError::LinkerSetup(_)
                | HostError::Instantiate(_)
                | HostError::NoStorageRoot { .. }
                | HostError::StorageScope { .. }
                | HostError::UnsafeStoragePath(_) => self.fixed("the plugin could not be started"),
            },
            Self::Native(e) => match e {
                NativeError::Supervisor(e) => match e {
                    SupervisorError::Timeout { .. }
                    | SupervisorError::CpuTime { .. }
                    | SupervisorError::Memory { .. }
                    | SupervisorError::OutputTooLarge { .. }
                    | SupervisorError::InputTooLarge { .. }
                    | SupervisorError::PluginError(_) => self.to_string(),
                    SupervisorError::NoResponse { .. } => {
                        self.fixed("the plugin ended without an answer")
                    }
                    SupervisorError::Protocol(_) | SupervisorError::Io(_) => {
                        self.fixed("the exchange with the plugin failed")
                    }
                    SupervisorError::Spawn(_) | SupervisorError::Sandbox(_) => {
                        self.fixed("the plugin could not be started")
                    }
                },
                NativeError::Staging(_)
                | NativeError::NoDataDir { .. }
                | NativeError::StorageScope { .. }
                | NativeError::InvalidShareName { .. }
                | NativeError::Sandbox(_) => self.fixed("the plugin could not be started"),
            },
            Self::Broker(_) => self.fixed("the policy of the node refused the call"),
            Self::PublisherRevoked(_) => self.fixed("the publisher of the plugin is revoked"),
            Self::Integrity(_) => self.fixed("a check of the integrity policy failed"),
            Self::HostPanicked { .. } => self.fixed("the call panicked inside the host"),
            Self::Manifest(_)
            | Self::ManifestValidate(_)
            | Self::Signing(_)
            | Self::Cosign(_)
            | Self::AlreadyLoaded(_)
            | Self::PluginDisabled(_)
            | Self::Keyring(_)
            | Self::PackageFile(_)
            | Self::ReloadNeedsConsent(_)
            | Self::ReloadDowngrade { .. }
            | Self::MigrateFailed { .. }
            | Self::ReloadRaced(_)
            | Self::StillDraining(_)
            | Self::PackageChanged { .. } => self.fixed("the plugin could not be loaded"),
            Self::Io(_) => self.fixed("an operation of the operating system failed"),
        }
    }

    /// `sentence` behind the code of this error, if it has one.
    fn fixed(&self, sentence: &str) -> String {
        const WHERE: &str = "the log of the node that ran it has the details";
        match entangle_observability::export::error_code(&self.to_string()) {
            Some(code) => format!("{code}: {sentence}; {WHERE}"),
            None => format!("{sentence}; {WHERE}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use entangle_broker::BrokerError;
    use entangle_sandbox::SandboxError;
    use entangle_types::plugin_id::PluginId;
    use std::io;

    /// Stands for a path, stderr or environment value of this node.
    const LOCAL: &str = "/home/operator/.entangle/data TOKEN=abc";

    fn os() -> io::Error {
        io::Error::other(LOCAL)
    }

    fn id() -> PluginId {
        "aabbccddeeff00112233445566778899/p@1.0.0".parse().unwrap()
    }

    fn native(e: SupervisorError) -> RuntimeError {
        NativeError::from(e).into()
    }

    #[test]
    fn local_details_stay_on_this_node() {
        let text = || LOCAL.to_owned();
        let sandbox: [fn() -> SandboxError; 10] = [
            || SandboxError::Unavailable {
                reason: LOCAL.into(),
            },
            || SandboxError::NetworkIsolationUnavailable {
                reason: LOCAL.into(),
            },
            || SandboxError::Ruleset(os()),
            || SandboxError::PathRule {
                path: LOCAL.into(),
                source: os(),
            },
            || SandboxError::InvalidProfile(LOCAL.into()),
            || SandboxError::UnsupportedPlatform {
                reason: LOCAL.into(),
            },
            || SandboxError::NetworkScopeUnavailable {
                missing: LOCAL.into(),
            },
            || entangle_sandbox::egress::EgressError::Setup(LOCAL.into()).into(),
            || SandboxError::Cgroup {
                step: "cannot write /sys/fs/cgroup/x",
                source: os(),
            },
            || SandboxError::Seccomp(LOCAL.into()),
        ];
        let mut errors: Vec<RuntimeError> = vec![
            HostError::Compile(anyhow::anyhow!(LOCAL)).into(),
            HostError::LinkerSetup(anyhow::anyhow!(LOCAL)).into(),
            HostError::Instantiate(anyhow::anyhow!(LOCAL)).into(),
            HostError::Trap(anyhow::anyhow!(LOCAL)).into(),
            HostError::ResourceExhausted(anyhow::anyhow!(LOCAL)).into(),
            HostError::StorageScope {
                path: LOCAL.into(),
                source: os(),
            }
            .into(),
            HostError::UnsafeStoragePath(text()).into(),
            native(SupervisorError::Protocol(text())),
            native(SupervisorError::NoResponse {
                status: "exit status: 1".into(),
                stderr_tail: text(),
            }),
            native(SupervisorError::Spawn(os())),
            native(SupervisorError::Io(os())),
            NativeError::Staging(os()).into(),
            NativeError::StorageScope {
                path: LOCAL.into(),
                source: os(),
            }
            .into(),
            BrokerError::BiscuitVerify(text()).into(),
            crate::IntegrityError::MetricLoad {
                source_path: text(),
                reason: text(),
            }
            .into(),
            RuntimeError::HostPanicked {
                plugin: id(),
                message: text(),
            },
            RuntimeError::MigrateFailed {
                from: Box::new(id()),
                to: Box::new(id()),
                message: text(),
            },
            RuntimeError::PackageChanged {
                dir: LOCAL.into(),
                expected: Box::new(id()),
                found: Box::new(id()),
            },
            RuntimeError::Io(os()),
        ];
        for make in sandbox {
            errors.push(NativeError::Sandbox(make()).into());
            errors.push(native(SupervisorError::Sandbox(make())));
        }
        let code = |text: &str| entangle_observability::export::error_code(text).map(str::to_owned);
        for e in errors {
            let (full, peer) = (e.to_string(), e.peer_text());
            for word in ["operator", "TOKEN", "/", "exit status"] {
                assert!(!peer.contains(word), "{full:?} gives {peer:?}");
            }
            assert_eq!(code(&peer), code(&full), "{peer}");
            assert_eq!(code(&peer).is_none(), matches!(e, RuntimeError::Io(_)));
        }
    }

    #[test]
    fn a_peer_learns_the_limits_and_the_answer_of_the_plugin() {
        for e in [
            RuntimeError::NotLoaded(id()),
            RuntimeError::Stopped(id()),
            HostError::Timeout(50).into(),
            HostError::PluginReturnedError("no such city".into()).into(),
            native(SupervisorError::PluginError("no such city".into())),
            native(SupervisorError::Timeout { timeout_ms: 50 }),
            native(SupervisorError::OutputTooLarge {
                limit: 1,
                announced: 2,
            }),
        ] {
            assert_eq!(e.peer_text(), e.to_string());
        }
    }
}
