//! The egress proxy: lets a sandboxed subprocess reach the destinations it
//! was granted and no others (spec §4.5, §8.3).
//!
//! The subprocess itself has no way to the network. It gets the address of a
//! small proxy that runs in this process, outside the sandbox, and checks
//! every destination against an [`EgressScope`] before it resolves a name or
//! opens a connection. The proxy speaks HTTP (`CONNECT` and absolute-form
//! requests) and SOCKS5 (`CONNECT`) on one port, and the usual proxy variables
//! are set for the child ([`EgressChild::env`]).
//!
//! Where the proxy listens depends on the [`EgressMode`]:
//! - `Namespace` (Linux): on the loopback interface of the child's own
//!   network namespace. The child opens the listener before it executes the
//!   program and passes it out through a socket pair; nothing else leads out of
//!   the namespace.
//! - `HostLoopback`: on `127.0.0.1` of this host, with a password that only
//!   the child is told, because every local user can connect to that address.
//!   Another layer (Seatbelt, Landlock TCP rules) has to keep the child from
//!   connecting elsewhere; [`EgressEnforcement`] says which one does.
//!
//! # What the proxy does not do
//! It does not look into TLS connections: a server behind a shared address
//! can be asked for another name than the one that was checked. A host that is
//! allowed can be used to carry data out. There is no UDP. With an upstream
//! proxy the names are checked here and the addresses are chosen by that
//! proxy.

mod http;
mod proxy;
mod scope;
mod socks;
#[cfg(test)]
mod tests;
mod upstream;

use std::time::Duration;

pub use proxy::EgressProxy;
pub(crate) use scope::Rules;
pub use scope::{EgressHost, EgressScope, RefusalReason, Refusals, Refused, Resolver};
pub use upstream::UpstreamProxy;

/// Errors of the egress proxy.
#[derive(Debug, thiserror::Error)]
pub enum EgressError {
    /// ENTANGLE-E0673: the proxy or its listener could not be set up. Nothing
    /// was started.
    #[error("ENTANGLE-E0673: cannot set up the egress proxy of the sandbox: {0}")]
    Setup(String),

    /// ENTANGLE-E0674: an entry of `--allow-host` or `[agent] allow_hosts` that
    /// cannot be used.
    #[error("ENTANGLE-E0674: invalid allowed host {entry:?}: {reason}")]
    InvalidEntry {
        /// The entry.
        entry: String,
        /// Why it is refused.
        reason: String,
    },

    /// ENTANGLE-E0675: the user's own proxy cannot be used.
    #[error("ENTANGLE-E0675: the proxy named by the variable {variable} cannot be used: {reason}")]
    UpstreamProxy {
        /// The environment variable.
        variable: String,
        /// Why; never contains the value.
        reason: String,
    },

    /// ENTANGLE-E0676: the destination is not in the scope. This text reaches
    /// the sandboxed program and the log.
    #[error("ENTANGLE-E0676: connection to {destination} refused: {reason}")]
    Refused {
        /// `host:port`, or `<malformed>`.
        destination: String,
        /// Why.
        reason: RefusalReason,
    },

    /// ENTANGLE-E0677: the destination is allowed, but its name was not
    /// resolved or no connection was made.
    #[error("ENTANGLE-E0677: {destination} is allowed but cannot be reached: {reason}")]
    Unreachable {
        /// `host:port`.
        destination: String,
        /// What failed.
        reason: String,
    },
}

/// Where the proxy listens. See the module docs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EgressMode {
    /// On the loopback interface of the child's network namespace.
    Namespace,
    /// On the loopback interface of this host, with a password.
    HostLoopback,
}

/// What keeps the child from going around the proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EgressEnforcement {
    /// A network namespace without any other way out.
    Namespace,
    /// The Seatbelt profile allows the proxy's port only.
    Seatbelt,
    /// Landlock allows TCP connections to the proxy's port number only, on
    /// any host. See [`EgressEnforcement::gaps`].
    LandlockPort,
    /// Nothing: the child is told about the proxy and can ignore it.
    Advisory,
    /// No proxy: the network was granted as a whole.
    Open,
}

impl EgressEnforcement {
    /// The mode of the proxy, or `None` when there is none.
    pub fn mode(self) -> Option<EgressMode> {
        match self {
            Self::Namespace => Some(EgressMode::Namespace),
            Self::Seatbelt | Self::LandlockPort | Self::Advisory => Some(EgressMode::HostLoopback),
            Self::Open => None,
        }
    }

    /// `true` when the child can reach nothing but the proxy.
    pub fn is_enforced(self) -> bool {
        matches!(self, Self::Namespace | Self::Seatbelt)
    }

    /// What is not enforced, for the operator.
    pub fn gaps(self) -> &'static [&'static str] {
        match self {
            Self::Namespace | Self::Seatbelt | Self::Open => &[],
            Self::LandlockPort => &[
                "the network rules name ports, not hosts: a server anywhere that listens on the \
                 port number of the proxy or the gateway is reachable directly",
                "a program can still listen on a random port of all interfaces",
            ],
            Self::Advisory => {
                &["nothing keeps a program that ignores the proxy variables from any host"]
            }
        }
    }
}

/// Limits of one proxy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressLimits {
    /// Connections at the same time. One more is closed. In `HostLoopback` mode
    /// a connection counts once it has given the password; there is a separate
    /// limit for those that have not, and the oldest of them is closed for a
    /// new one.
    pub connections: usize,
    /// Whether the connections also count towards the limit that all proxies
    /// of native plugins in this process share.
    pub shared: bool,
    /// Time for the whole request to the proxy.
    pub handshake: Duration,
    /// Time to resolve a name, and again to connect.
    pub connect: Duration,
    /// Refused destinations that are logged one by one, each at its first
    /// refusal. When there are more, a last line gives the total.
    pub logged_refusals: usize,
}

impl EgressLimits {
    /// For one invocation of a native plugin.
    pub fn plugin() -> Self {
        Self {
            connections: 32,
            shared: true,
            handshake: Duration::from_secs(10),
            connect: Duration::from_secs(10),
            logged_refusals: 10,
        }
    }

    /// For an agent session. Nothing is logged: the caller shows
    /// [`EgressProxy::refusals`] when the session ends.
    pub fn agent() -> Self {
        Self {
            connections: 256,
            shared: false,
            logged_refusals: 0,
            ..Self::plugin()
        }
    }
}

/// How to start a proxy.
#[derive(Clone, Debug)]
pub struct EgressOptions {
    /// Names the child in log records (the plugin id).
    pub label: String,
    /// The allowed destinations.
    pub scope: EgressScope,
    /// A port on this host's `127.0.0.1` that the child reaches at the same
    /// address: the MCP gateway of an agent session.
    pub gateway_port: Option<u16>,
    /// The proxy through which this host itself reaches the network.
    pub upstream: Option<UpstreamProxy>,
    /// Limits.
    pub limits: EgressLimits,
    /// How long a name keeps the addresses it was resolved to. `None`: as long
    /// as the proxy lives.
    pub pin_ttl: Option<Duration>,
    pub(crate) rules: Rules,
}

impl EgressOptions {
    /// Options with the limits of a native plugin, without gateway and
    /// upstream proxy.
    pub fn new(label: impl Into<String>, scope: EgressScope) -> Self {
        Self {
            label: label.into(),
            scope,
            gateway_port: None,
            upstream: None,
            limits: EgressLimits::plugin(),
            pin_ttl: None,
            rules: Rules::default(),
        }
    }

    /// Replace how addresses are classified and names are resolved. Test
    /// hook: with it a listener on loopback can stand for a public host.
    #[doc(hidden)]
    #[must_use]
    pub fn with_test_rules(
        mut self,
        classify: fn(std::net::IpAddr) -> crate::net::AddrClass,
        own_address: fn(std::net::SocketAddr) -> bool,
        resolver: Resolver,
    ) -> Self {
        self.rules = Rules {
            classify,
            own_address,
            resolver,
        };
        self
    }
}

/// What the child needs to use the proxy. Pass it to
/// [`crate::sandboxed_command_with`] or [`crate::confine_agent_command`].
pub struct EgressChild {
    pub(crate) mode: EgressMode,
    pub(crate) proxy_port: u16,
    pub(crate) gateway_port: Option<u16>,
    /// The password of the proxy, in `HostLoopback` mode.
    password: Option<String>,
    /// What the child opens in its namespace, in `Namespace` mode.
    #[cfg(target_os = "linux")]
    pub(crate) listeners: Option<crate::linux::listener::Listeners>,
}

/// The user name in the proxy URL of the `HostLoopback` mode.
pub(crate) const PROXY_USER: &str = "entangle";

impl EgressChild {
    /// Where the proxy listens.
    pub fn mode(&self) -> EgressMode {
        self.mode
    }

    /// The variables to set for the child, in place of any it would inherit.
    ///
    /// `ALL_PROXY` is an `http://` URL too: several common HTTP clients fail
    /// at start on a SOCKS URL. The same port speaks SOCKS5 for programs that
    /// are configured for it.
    pub fn env(&self) -> Vec<(&'static str, String)> {
        let login = match &self.password {
            Some(p) => format!("{PROXY_USER}:{p}@"),
            None => String::new(),
        };
        let url = format!("http://{login}127.0.0.1:{}", self.proxy_port);
        let direct = "localhost,127.0.0.1,::1";
        let mut env: Vec<(&'static str, String)> = [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ]
        .map(|name| (name, url.clone()))
        .to_vec();
        env.push(("NO_PROXY", direct.to_owned()));
        env.push(("no_proxy", direct.to_owned()));
        // Node.js reads the variables only when it is asked to.
        env.push(("NODE_USE_ENV_PROXY", "1".to_owned()));
        env
    }
}

impl std::fmt::Debug for EgressChild {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressChild")
            .field("mode", &self.mode)
            .field("proxy_port", &self.proxy_port)
            .field("gateway_port", &self.gateway_port)
            .finish_non_exhaustive()
    }
}

/// Refuse (`ENTANGLE-E0673`) a child that has no proxy although its plan
/// needs one, or one of the wrong kind: a mistake must not open the network.
pub(crate) fn check(
    expected: Option<EgressMode>,
    egress: Option<&EgressChild>,
) -> Result<(), EgressError> {
    let mode = egress.map(EgressChild::mode);
    if mode == expected {
        return Ok(());
    }
    Err(EgressError::Setup(format!(
        "the plan needs a proxy in mode {expected:?} and got {mode:?}"
    )))
}

/// Start a proxy. Call it inside a tokio runtime. The proxy ends when the
/// returned [`EgressProxy`] is dropped.
pub fn start(
    options: EgressOptions,
    mode: EgressMode,
) -> Result<(EgressProxy, EgressChild), EgressError> {
    proxy::start(options, mode)
}
