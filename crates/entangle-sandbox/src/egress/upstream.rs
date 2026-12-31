//! The user's own proxy: the way out for agents on a network where only a
//! proxy reaches the internet.

use base64::Engine as _;
use entangle_types::proxy::{IgnoredEntry, NoProxy, ProxyUrl, ProxyUrlError};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpStream;

use super::http::{self, Buffered};
use super::scope::Destination;
use super::EgressError;

/// An HTTP proxy that allowed destinations are reached through, with the
/// destinations that do not use it. Its credentials are never given to the
/// sandboxed program.
#[derive(Clone, Debug)]
pub struct UpstreamProxy {
    proxy: ProxyUrl,
    direct: NoProxy,
}

/// The variables that name a proxy, in the order in which they are used.
const VARIABLES: [&str; 6] = [
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "http_proxy",
    "HTTP_PROXY",
];

impl UpstreamProxy {
    /// Read the proxy from the environment; `var` returns the value of a
    /// variable. The second value holds the entries of `no_proxy` that are not
    /// understood and have no effect.
    ///
    /// One proxy is used for every destination: the first variable that is
    /// not empty of `https_proxy`, `all_proxy` and `http_proxy`, lower case
    /// before upper case.
    pub fn from_env(
        var: impl Fn(&str) -> Option<String>,
    ) -> Result<(Option<Self>, Vec<IgnoredEntry>), EgressError> {
        for variable in VARIABLES {
            let Some(value) = var(variable) else { continue };
            let proxy = match value.parse::<ProxyUrl>() {
                Ok(proxy) => proxy,
                Err(ProxyUrlError::Empty) => continue,
                Err(e) => {
                    return Err(EgressError::UpstreamProxy {
                        variable: variable.to_owned(),
                        reason: e.to_string(),
                    })
                }
            };
            let list = var("no_proxy").or_else(|| var("NO_PROXY"));
            let (direct, ignored) = NoProxy::parse(&list.unwrap_or_default());
            return Ok((Some(Self { proxy, direct }), ignored));
        }
        Ok((None, Vec::new()))
    }

    /// Whether `dest` is reached through the proxy.
    pub(super) fn applies_to(&self, dest: &Destination) -> bool {
        !self.direct.matches(dest.host(), dest.port())
    }

    /// Open a tunnel to `dest`. Always with `CONNECT`, also for plain HTTP: on
    /// a connection for forwarded requests the client could ask for another
    /// host in a later request. The reply of the proxy is not passed on.
    ///
    /// Returns the tunnel and the bytes that arrived with the reply.
    pub(super) async fn connect(&self, dest: &Destination) -> Result<(TcpStream, Vec<u8>), String> {
        let mut stream = TcpStream::connect((self.proxy.host(), self.proxy.port()))
            .await
            .map_err(|e| format!("your proxy does not answer: {e}"))?;
        let _ = stream.set_nodelay(true);
        let mut request = format!("CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n");
        if let Some(login) = self.proxy.basic_credentials() {
            let login = base64::engine::general_purpose::STANDARD.encode(login);
            request.push_str(&format!("Proxy-Authorization: Basic {login}\r\n"));
        }
        request.push_str("\r\n");
        let io = |e: std::io::Error| format!("your proxy closed the connection: {e}");
        stream.write_all(request.as_bytes()).await.map_err(io)?;
        let mut reply = Buffered::new(stream);
        let head = reply.head().await.map_err(io)?;
        match http::status(&head) {
            Some(200..=299) => Ok(reply.into_parts()),
            Some(code) => Err(format!("your proxy answered with status {code}")),
            None => Err("your proxy sent no HTTP reply".to_owned()),
        }
    }
}
