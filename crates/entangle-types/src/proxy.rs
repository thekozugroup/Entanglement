//! The proxy settings of the environment: `https_proxy` and `no_proxy`.
//!
//! Downloads and agent sessions read the same variables through this one
//! parser, so a value has one meaning. Nothing here reads the environment:
//! the caller chooses the variables and passes their values.
//!
//! A proxy URL often contains a password. No `Debug` output, no error and no
//! [`IgnoredEntry`] of this module contains a user name or a password.

use std::net::IpAddr;

use crate::capability::NetHost;
use crate::net::canonical;

/// The port of a proxy URL that names none.
pub const DEFAULT_PROXY_PORT: u16 = 80;

/// An HTTP proxy: `http://[user[:password]@]host[:port][/]`, or a bare
/// `host:port`.
///
/// `host` is a DNS name, an IPv4 address or an IPv6 address in brackets. It
/// may be a loopback or private address: whoever sets the variable chooses
/// the proxy. Unlike a name in a manifest, a name may contain `_` (container
/// services) and may end with one dot, which is kept because resolvers then
/// add no search domain. The port is [`DEFAULT_PROXY_PORT`] when a URL has
/// none; a bare host needs one. User name and password are percent-decoded.
/// Blanks around the value are ignored.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyUrl {
    host: String,
    port: u16,
    credentials: Option<Vec<u8>>,
}

/// A value that is not a usable proxy. The text never quotes the value,
/// because it can contain a password.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProxyUrlError {
    /// The value is empty or blank. An empty variable usually means "no
    /// proxy", which the caller decides.
    #[error("the proxy setting is empty")]
    Empty,
    /// A scheme other than `http`, named when it is a known proxy scheme.
    #[error("only http:// proxies are supported, not {}", .0.unwrap_or("this scheme"))]
    UnsupportedScheme(Option<&'static str>),
    /// `host` without `http://` and without a port.
    #[error("a proxy without `http://` must be written as host:port")]
    MissingPort,
    /// The part before `@` cannot be used as user name and password.
    #[error(
        "the user name or password of the proxy is not usable: \
         write blanks, `@`, `/`, `?`, `#`, `\\` and `%` percent-encoded"
    )]
    Credentials,
    /// Host or port are malformed.
    #[error(
        "the proxy address must be a DNS name, an IPv4 address or an IPv6 address \
         in brackets, with a port from 1 to 65535"
    )]
    Address,
    /// Something follows the address.
    #[error("a proxy URL ends after the port: it has no path, query or fragment")]
    Path,
}

impl ProxyUrl {
    /// The host: a lowercase DNS name or an IP address, IPv6 without
    /// brackets.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// `user:password`, percent-decoded: the bytes that
    /// `Proxy-Authorization: Basic` carries in base64. The user name
    /// contains no `:`, and there are no control characters. Secret: do not
    /// print it.
    pub fn basic_credentials(&self) -> Option<&[u8]> {
        self.credentials.as_deref()
    }
}

impl std::fmt::Debug for ProxyUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyUrl")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("credentials", &self.credentials.as_ref().map(|_| "hidden"))
            .finish()
    }
}

impl std::str::FromStr for ProxyUrl {
    type Err = ProxyUrlError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();
        if value.is_empty() {
            return Err(ProxyUrlError::Empty);
        }
        let Some((scheme, rest)) = value.split_once("://") else {
            // A bare `host:port`. With an `@` it is neither form.
            let (host, port) = address(value).ok_or(ProxyUrlError::Address)?;
            return Ok(Self {
                host,
                port: port.ok_or(ProxyUrlError::MissingPort)?,
                credentials: None,
            });
        };
        if !scheme.eq_ignore_ascii_case("http") {
            return Err(ProxyUrlError::UnsupportedScheme(known_scheme(scheme)));
        }
        // The authority ends at the first of these, as in every URL. A
        // password with an unencoded `/` therefore leaves a path, which is
        // refused, instead of a connection to a host the user did not name.
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, after) = rest.split_at(end);
        if !matches!(after, "" | "/") {
            // With an `@` in it, the rest is probably the end of a password.
            return Err(if after.contains('@') {
                ProxyUrlError::Credentials
            } else {
                ProxyUrlError::Path
            });
        }
        let (credentials, host_port) = match authority.rsplit_once('@') {
            Some((userinfo, host_port)) => (Some(decode_userinfo(userinfo)?), host_port),
            None => (None, authority),
        };
        let (host, port) = address(host_port).ok_or(ProxyUrlError::Address)?;
        Ok(Self {
            host,
            port: port.unwrap_or(DEFAULT_PROXY_PORT),
            credentials,
        })
    }
}

/// The name of a proxy scheme that users write. Any other text is not
/// repeated in the error: it can be the start of a password.
fn known_scheme(scheme: &str) -> Option<&'static str> {
    ["https", "socks", "socks4", "socks4a", "socks5", "socks5h"]
        .into_iter()
        .find(|known| scheme.eq_ignore_ascii_case(known))
}

/// `host[:port]` with an IPv6 address in brackets.
fn address(text: &str) -> Option<(String, Option<u16>)> {
    // `_` is no part of the grammar; `x` stands for it in the check.
    let checked = without_final_dot(text).replace('_', "x");
    let entry = net_host(&checked)?;
    // Without brackets the last group of an IPv6 address and a port look
    // the same.
    let bracketed = text.starts_with('[');
    if entry.is_wildcard() || (entry.host().contains(':') && !bracketed) {
        return None;
    }
    let host = match entry.ip() {
        // Only names end with a dot.
        Some(_) if checked.len() != text.len() => return None,
        Some(_) => entry.host().to_owned(),
        None => text.split(':').next()?.to_ascii_lowercase(),
    };
    Some((host, entry.port()))
}

/// `host[:port]` without one dot at the end of the host.
fn without_final_dot(text: &str) -> String {
    match text.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            format!("{}:{port}", host.strip_suffix('.').unwrap_or(host))
        }
        Some(_) => text.to_owned(),
        None => text.strip_suffix('.').unwrap_or(text).to_owned(),
    }
}

/// `text` in the grammar of [`NetHost`], without two forms that it lets
/// through: a port with a sign, and a name whose last label is a number.
/// Such a name is a shortened or misspelled address (`10.0.0`, `127.1`).
fn net_host(text: &str) -> Option<NetHost> {
    if text.contains('+') {
        return None;
    }
    let entry: NetHost = text.parse().ok()?;
    let last_label = entry.host().rsplit('.').next().unwrap_or_default();
    let numeric = last_label.bytes().all(|b| b.is_ascii_digit());
    if entry.ip().is_none() && numeric {
        return None;
    }
    Some(entry)
}

/// `user[:password]` as `user:password`, percent-decoded.
fn decode_userinfo(userinfo: &str) -> Result<Vec<u8>, ProxyUrlError> {
    let bad = ProxyUrlError::Credentials;
    // An unencoded `@` or `\` ends the user name for some URL parsers and
    // not for others.
    if userinfo.contains(|c: char| c == '@' || c == '\\' || c.is_whitespace() || c.is_control()) {
        return Err(bad);
    }
    let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
    let mut decoded = percent_decode(user).ok_or(bad)?;
    let password = percent_decode(password).ok_or(bad)?;
    // The header separates the two at the first `:`.
    if decoded.contains(&b':') || (decoded.is_empty() && password.is_empty()) {
        return Err(bad);
    }
    decoded.push(b':');
    decoded.extend(password);
    if decoded.iter().any(u8::is_ascii_control) {
        return Err(bad);
    }
    Ok(decoded)
}

/// `None` when a `%` is not followed by two hexadecimal digits.
fn percent_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            out.push(byte);
            continue;
        }
        let mut digit = || char::from(bytes.next()?).to_digit(16);
        let (high, low) = (digit()?, digit()?);
        out.push(u8::try_from(high * 16 + low).ok()?);
    }
    Some(out)
}

/// The destinations that are reached without the proxy (`no_proxy`): a list
/// separated by commas. Each entry has an optional `:port`; without one it
/// holds for every port. The entries are
///
/// - `*`: every destination;
/// - a DNS name, with or without a leading dot: this name and its
///   subdomains;
/// - an IP address: this address. IPv6 needs brackets only before a port. An
///   IPv4 address and its IPv4-mapped IPv6 form are the same address.
///
/// Names and letter case are compared as in DNS; one trailing dot does not
/// count. An address never matches a name entry, and names are not resolved.
/// Address ranges (`10.0.0.0/8`), `*.name` and names with `_` are not
/// understood.
///
/// Loopback destinations are not in the list by themselves: a caller that
/// never sends them to a proxy checks that itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NoProxy {
    entries: Vec<Entry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    target: Target,
    port: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Target {
    Any,
    /// Lowercase, without a leading or trailing dot.
    Name(String),
    /// In canonical form.
    Ip(IpAddr),
}

/// An entry of a [`NoProxy`] list that is not understood. It has no effect,
/// so its destinations use the proxy; the caller warns about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IgnoredEntry {
    /// The position in the list, counted from 1.
    pub position: usize,
    /// The entry, cleaned and cut for display. `None` when the list contains
    /// an `@`: then somebody may have put a URL with a password into it.
    pub text: Option<String>,
}

impl IgnoredEntry {
    /// Longest [`IgnoredEntry::text`], in characters.
    pub const MAX_TEXT_CHARS: usize = 80;
}

impl std::fmt::Display for IgnoredEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "entry {}", self.position)?;
        match &self.text {
            Some(text) => write!(f, " ({text:?})"),
            None => Ok(()),
        }
    }
}

impl NoProxy {
    /// Parse a list. The second value holds every entry that is not
    /// understood; empty entries are skipped and not reported.
    ///
    /// No valid entry contains an `@`. A list with one probably holds a URL
    /// with a password, and a comma in the password makes a part of it look
    /// like a name. No entry of such a list is understood.
    #[must_use]
    pub fn parse(list: &str) -> (Self, Vec<IgnoredEntry>) {
        let mut entries = Vec::new();
        let mut ignored = Vec::new();
        let secret = list.contains('@');
        for (index, text) in list.split(',').enumerate() {
            let text = text.trim();
            if text.is_empty() {
                continue;
            }
            match Entry::parse(text).filter(|_| !secret) {
                Some(entry) => entries.push(entry),
                None => ignored.push(IgnoredEntry {
                    position: index + 1,
                    text: (!secret).then(|| {
                        crate::text::clean_text(text)
                            .chars()
                            .take(IgnoredEntry::MAX_TEXT_CHARS)
                            .collect()
                    }),
                }),
            }
        }
        (Self { entries }, ignored)
    }

    /// `true` when a connection to `host` and `port` does not use the proxy.
    ///
    /// `host` is a DNS name or an IP address, IPv6 with or without brackets.
    pub fn matches(&self, host: &str, port: u16) -> bool {
        let unbracketed = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let ip = unbracketed.parse::<IpAddr>().ok().map(canonical);
        let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        self.entries.iter().any(|entry| {
            entry.port.is_none_or(|p| p == port)
                && match &entry.target {
                    Target::Any => true,
                    Target::Ip(want) => ip == Some(*want),
                    Target::Name(want) => {
                        ip.is_none()
                            && name.strip_suffix(want.as_str()).is_some_and(|before| {
                                before.is_empty() || (before.len() > 1 && before.ends_with('.'))
                            })
                    }
                }
        })
    }
}

impl Entry {
    fn parse(text: &str) -> Option<Self> {
        let rest = text.strip_prefix('.').unwrap_or(text);
        let undotted = without_final_dot(rest);
        let parsed = net_host(&undotted)?;
        // Only names have these dots.
        let dotted = undotted != text;
        let target = match (parsed.ip(), parsed.host()) {
            (Some(ip), _) if !dotted => Target::Ip(canonical(ip)),
            (None, "*") if !dotted => Target::Any,
            (None, name) if !parsed.is_wildcard() => Target::Name(name.to_owned()),
            _ => return None,
        };
        Some(Self {
            target,
            port: parsed.port(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy(value: &str) -> Result<ProxyUrl, ProxyUrlError> {
        value.parse()
    }

    #[test]
    fn proxy_urls_that_are_understood() {
        let cases: &[(&str, &str, u16, Option<&[u8]>)] = &[
            ("http://proxy.corp:3128", "proxy.corp", 3128, None),
            ("http://proxy.corp:3128/", "proxy.corp", 3128, None),
            ("http://proxy.corp", "proxy.corp", 80, None),
            ("HTTP://Proxy.Corp", "proxy.corp", 80, None),
            (" \thttp://proxy.corp \n", "proxy.corp", 80, None),
            ("proxy.corp:3128", "proxy.corp", 3128, None),
            ("localhost:8080", "localhost", 8080, None),
            ("127.0.0.1:8080", "127.0.0.1", 8080, None),
            ("http://10.0.0.1", "10.0.0.1", 80, None),
            ("[::1]:8080", "::1", 8080, None),
            ("http://[2001:db8::1]:3128", "2001:db8::1", 3128, None),
            ("http://[2001:DB8:0::1]", "2001:db8::1", 80, None),
            // Names that a manifest does not allow.
            ("http://Squid_Proxy:3128", "squid_proxy", 3128, None),
            ("squid_proxy:3128", "squid_proxy", 3128, None),
            ("http://_a._b_", "_a._b_", 80, None),
            ("http://proxy.corp.:3128", "proxy.corp.", 3128, None),
            ("http://proxy.corp./", "proxy.corp.", 80, None),
            ("http://u:p@proxy:1", "proxy", 1, Some(b"u:p")),
            ("http://u:p@[::1]:1", "::1", 1, Some(b"u:p")),
            ("http://token@proxy:1", "proxy", 1, Some(b"token:")),
            ("http://:token@proxy:1", "proxy", 1, Some(b":token")),
            ("http://u:a:b@proxy:1", "proxy", 1, Some(b"u:a:b")),
            (
                "http://corp%5Cu:p%40%2f%25%3A@proxy:1",
                "proxy",
                1,
                Some(b"corp\\u:p@/%:"),
            ),
            (
                "http://u:caf%C3%A9@proxy",
                "proxy",
                80,
                Some("u:café".as_bytes()),
            ),
            ("http://u:%E9@proxy", "proxy", 80, Some(b"u:\xe9")),
            // Not a second encoding, and `+` is no blank.
            ("http://u:%2541+b@proxy", "proxy", 80, Some(b"u:%41+b")),
        ];
        for (value, host, port, credentials) in cases {
            let got = proxy(value).unwrap_or_else(|e| panic!("{value}: {e}"));
            assert_eq!(got.host(), *host, "{value}");
            assert_eq!(got.port(), *port, "{value}");
            assert_eq!(got.basic_credentials(), *credentials, "{value}");
        }
    }

    #[test]
    fn proxy_urls_that_are_refused() {
        use ProxyUrlError::*;
        let cases: &[(&str, ProxyUrlError)] = &[
            ("", Empty),
            (" \t\n", Empty),
            ("https://proxy:3128", UnsupportedScheme(Some("https"))),
            ("socks5://proxy:1080", UnsupportedScheme(Some("socks5"))),
            ("SOCKS5H://proxy:1080", UnsupportedScheme(Some("socks5h"))),
            ("ftp://proxy:21", UnsupportedScheme(None)),
            ("://proxy:21", UnsupportedScheme(None)),
            (" http ://proxy:21", UnsupportedScheme(None)),
            ("proxy.corp", MissingPort),
            ("[::1]", MissingPort),
            ("10.0.0.1", MissingPort),
            // Unencoded or undecodable user names and passwords.
            ("http://@proxy:1", Credentials),
            ("http://:@proxy:1", Credentials),
            ("http://u:p@q@proxy:1", Credentials),
            ("http://evil:80@x@proxy:1", Credentials),
            ("http://corp\\u:p@proxy:1", Credentials),
            ("http://u:a b@proxy:1", Credentials),
            ("http://u:a\r\nb@proxy:1", Credentials),
            ("http://u:%zz@proxy:1", Credentials),
            ("http://u:100%@proxy:1", Credentials),
            ("http://u:%4@proxy:1", Credentials),
            ("http://u:%+4@proxy:1", Credentials),
            ("http://u:%é@proxy:1", Credentials),
            ("http://u%3Av:p@proxy:1", Credentials),
            ("http://u:a%0d%0aX-Evil:1@proxy:1", Credentials),
            ("http://u:%00@proxy:1", Credentials),
            ("http://u:%7f@proxy:1", Credentials),
            // Addresses.
            ("http://", Address),
            ("http:///", Address),
            ("http://u:p@", Address),
            ("http://:3128", Address),
            (":3128", Address),
            ("http://proxy:", Address),
            ("http://proxy:0", Address),
            ("http://proxy:65536", Address),
            ("http://proxy:+80", Address),
            ("http://proxy:80:80", Address),
            ("http://proxy:http", Address),
            ("http://pro xy:80", Address),
            ("http://proxy\\evil:80", Address),
            ("http://proxy\0:80", Address),
            ("http://pröxy:80", Address),
            ("http://*:80", Address),
            ("http://*.corp:80", Address),
            ("http://10.0.0:80", Address),
            ("http://10.0.0.1.:80", Address),
            ("http://1_0.0.0.1:80", Address),
            ("http://[::1].:80", Address),
            ("http://[::_1]:80", Address),
            ("http://proxy..:80", Address),
            ("http://.:80", Address),
            ("http://.", Address),
            ("http://*_:80", Address),
            ("http://proxy:80_", Address),
            ("http://proxy:80.", Address),
            ("http://256.0.0.1:80", Address),
            ("http://::1:3128", Address),
            ("http://2001:db8::1", Address),
            ("2001:db8::1", Address),
            ("http://[::1:3128", Address),
            ("http://[::1]3128", Address),
            ("http://[10.0.0.1]:80", Address),
            ("http://[fe80::1%25eth0]:80", Address),
            ("u:p@proxy:3128", Address),
            ("//proxy:3128", Address),
            ("http:proxy:3128", Address),
            ("http://http://proxy:3128", Path),
            // Anything after the address, also from an unencoded password.
            ("http://proxy:3128/path", Path),
            ("http://proxy:3128//", Path),
            ("http://proxy:3128?x", Path),
            ("http://proxy:3128#x", Path),
            ("proxy:3128/", Address),
            ("http://evil:80/s@proxy:3128", Credentials),
            ("http://evil:80?s@proxy:3128", Credentials),
            ("http://evil:80#s@proxy:3128", Credentials),
        ];
        for (value, want) in cases {
            assert_eq!(proxy(value), Err(*want), "{value:?}");
        }
    }

    /// Wherever a password stands in a value, no text of this module shows
    /// it.
    #[test]
    fn no_text_shows_the_password() {
        const SECRET: &str = "hunter2";
        let values = [
            "http://admin:hunter2@proxy:3128",
            "http://hunter2@proxy:3128",
            "https://admin:hunter2@proxy:3128",
            "hunter2://proxy:3128",
            "admin:hunter2@proxy:3128",
            "http://admin:hunter2@x@proxy:3128",
            "http://admin:hunter2/x@proxy:3128",
            "http://admin:/hunter2@proxy:3128",
            "http://admin:hunter2%@proxy:3128",
            "http://admin:hunter2@",
            "http://admin:hunter2@proxy:x",
            "http://admin:hunter2@proxy/x",
            "http://proxy:hunter2",
            "proxy:hunter2",
        ];
        for value in values {
            let shown = match proxy(value) {
                Ok(p) => format!("{p:?} {p:#?}"),
                Err(e) => format!("{e:?} {e}"),
            };
            assert!(!shown.contains(SECRET), "{value}: {shown}");
            assert!(!shown.contains("admin"), "{value}: {shown}");
        }
        // The same mistake in the other variable, also when the password
        // contains the separator.
        for list in [
            "http://admin:hunter2@proxy",
            "u:hunter2,x@proxy",
            "u:x,hunter2@p",
            "http://u:pw,hunter2,x@proxy",
            "ok.com,http://u:pw,hunter2:443,x@proxy,*",
        ] {
            let (parsed, ignored) = NoProxy::parse(list);
            assert_eq!(parsed, NoProxy::default(), "{list}");
            assert!(!ignored.is_empty(), "{list}");
            let shown = format!("{parsed:?} {ignored:?} {}", ignored[0]);
            assert!(!shown.contains(SECRET), "{list}: {shown}");
        }
    }

    #[test]
    fn debug_shows_the_address_and_that_there_are_credentials() {
        assert_eq!(
            format!("{:?}", proxy("http://u:p@proxy:3128").unwrap()),
            r#"ProxyUrl { host: "proxy", port: 3128, credentials: Some("hidden") }"#
        );
        assert_eq!(
            format!("{:?}", proxy("proxy:3128").unwrap()),
            r#"ProxyUrl { host: "proxy", port: 3128, credentials: None }"#
        );
    }

    fn understood(list: &str) -> NoProxy {
        let (parsed, ignored) = NoProxy::parse(list);
        assert_eq!(ignored, [], "{list}");
        parsed
    }

    #[test]
    fn no_proxy_matches() {
        let cases: &[(&str, &str, u16, bool)] = &[
            // Nothing, and everything.
            ("", "example.com", 443, false),
            (" , ,, ", "example.com", 443, false),
            ("*", "example.com", 443, true),
            ("*", "10.0.0.1", 443, true),
            ("*", "[::1]", 443, true),
            ("*", "under_score", 443, true),
            ("*:443", "example.com", 443, true),
            ("*:443", "example.com", 80, false),
            // A name and its subdomains.
            ("x.com", "x.com", 443, true),
            ("x.com", "X.COM", 443, true),
            ("X.Com", "x.com", 443, true),
            ("x.com", "a.x.com", 443, true),
            ("x.com", "a.b.x.com", 443, true),
            ("x.com", "x.com.", 443, true),
            ("x.com.", "x.com", 443, true),
            (".x.com", "x.com", 443, true),
            (".x.com", "a.x.com", 443, true),
            ("x.com", "evilx.com", 443, false),
            (".x.com", "evilx.com", 443, false),
            ("x", "evilx", 443, false),
            ("x", "evil.x", 443, true),
            ("x.com", "x.com.evil.org", 443, false),
            ("x.com", "com", 443, false),
            ("x.com", "", 443, false),
            ("x.com", ".x.com", 443, false),
            ("x.com", "x.com..", 443, false),
            ("a.x.com", "x.com", 443, false),
            // Ports.
            ("x.com:8443", "x.com", 8443, true),
            ("x.com:8443", "a.x.com", 8443, true),
            ("x.com:8443", "x.com", 443, false),
            (".x.com.:8443", "x.com", 8443, true),
            // Addresses.
            ("10.0.0.1", "10.0.0.1", 80, true),
            ("10.0.0.1", "10.0.0.10", 80, false),
            ("10.0.0.1", "110.0.0.1", 80, false),
            ("10.0.0.1", "a.10.0.0.1", 80, false),
            ("10.0.0.1", "10.0.0.1.", 80, false),
            ("10.0.0.1", "::ffff:10.0.0.1", 80, true),
            ("::ffff:10.0.0.1", "10.0.0.1", 80, true),
            ("10.0.0.1:80", "10.0.0.1", 80, true),
            ("10.0.0.1:80", "10.0.0.1", 81, false),
            ("::1", "::1", 80, true),
            ("::1", "[::1]", 80, true),
            ("[::1]", "::1", 80, true),
            ("2001:DB8:0:0::1", "2001:db8::1", 80, true),
            ("[2001:db8::1]:443", "2001:db8::1", 443, true),
            ("[2001:db8::1]:443", "2001:db8::1", 80, false),
            // Without brackets this is one address, not an address and a
            // port.
            ("2001:db8::1:443", "2001:db8::1", 443, false),
            ("2001:db8::1:443", "2001:db8::1:443", 80, true),
            // Lists.
            ("a.com,b.com", "b.com", 443, true),
            (" a.com ,\tb.com ", "b.com", 443, true),
            (",a.com,,b.com,", "a.com", 443, true),
            ("a.com:80,a.com:443", "a.com", 443, true),
            ("a.com,b.com", "c.com", 443, false),
        ];
        for (list, host, port, want) in cases {
            assert_eq!(
                understood(list).matches(host, *port),
                *want,
                "{list:?} {host} {port}"
            );
        }
        assert!(!NoProxy::default().matches("example.com", 443));
    }

    #[test]
    fn entries_that_are_not_understood_are_reported_and_have_no_effect() {
        for bad in [
            "10.0.0.0/8",
            "2001:db8::/32",
            "10.0.0",
            "10.",
            "127.1",
            "256.0.0.1",
            "*.x.com",
            ".*",
            "x*",
            "**",
            ".",
            "..",
            "..x.com",
            "x..com",
            "x.com..",
            "http://x.com",
            "x.com/path",
            "x.com:",
            "x.com:0",
            "x.com:+443",
            "x.com:65536",
            "x.com:443:443",
            ":443",
            "a.com b.com",
            "a.com;b.com",
            "under_score",
            "bücher.example",
            ".10.0.0.1",
            "10.0.0.1.",
            "10.0.0.1.:80",
            "*.",
            ".::1",
            "[::1",
            "[::1].",
            "[10.0.0.1]",
            "fe80::1%eth0",
        ] {
            let (parsed, ignored) = NoProxy::parse(&format!("ok.com,, {bad} ,ok.org"));
            assert_eq!(
                ignored,
                [IgnoredEntry {
                    position: 3,
                    text: Some(bad.to_owned())
                }],
                "{bad}"
            );
            assert_eq!(parsed, understood("ok.com,ok.org"), "{bad}");
        }
    }

    #[test]
    fn an_ignored_entry_is_safe_to_print() {
        let (_, ignored) = NoProxy::parse("\u{1b}[2Jx\ny,a_b");
        assert_eq!(ignored[0].to_string(), r#"entry 1 ("[2Jxy")"#);
        assert_eq!(ignored[1].to_string(), r#"entry 2 ("a_b")"#);
        let (_, ignored) = NoProxy::parse(&"é/".repeat(500));
        let text = ignored[0].text.as_ref().unwrap();
        assert_eq!(text.chars().count(), IgnoredEntry::MAX_TEXT_CHARS);
        let (_, ignored) = NoProxy::parse("x.com,u:p@y.com");
        let shown: Vec<String> = ignored.iter().map(ToString::to_string).collect();
        assert_eq!(shown, ["entry 1", "entry 2"]);
    }
}
