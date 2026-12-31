//! The proxy as its clients see it. Names are resolved by the test, and
//! `127.0.0.1` stands for a public host, so nothing here needs a network.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

use super::scope::{Allowed, Destination};
use super::*;
use crate::net::{classify, AddrClass};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// `127.0.0.1` and `127.0.0.3` are public hosts, `127.0.0.2` is a host of
/// the LAN, and `127.0.0.9` is this host.
fn test_classify(ip: IpAddr) -> AddrClass {
    match ip.to_string().as_str() {
        "127.0.0.1" | "127.0.0.3" | "127.0.0.9" => AddrClass::Wan,
        "127.0.0.2" => AddrClass::Lan,
        _ => classify(ip),
    }
}

fn test_own(addr: SocketAddr) -> bool {
    addr.ip() == ip("127.0.0.9")
}

/// A name server whose answers the test changes; it counts the questions.
#[derive(Clone, Default)]
struct Names {
    answers: Arc<Mutex<HashMap<String, Vec<IpAddr>>>>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Names {
    fn with(entries: &[(&str, &[&str])]) -> Self {
        let names = Self::default();
        for (name, addrs) in entries {
            names.set(name, addrs);
        }
        names
    }

    fn set(&self, name: &str, addrs: &[&str]) {
        let addrs = addrs.iter().map(|a| ip(a)).collect();
        self.answers.lock().unwrap().insert(name.to_owned(), addrs);
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    fn resolver(&self) -> Resolver {
        let names = self.clone();
        Arc::new(move |name| {
            names.asked.lock().unwrap().push(name.to_owned());
            let answers = names.answers.lock().unwrap();
            answers
                .get(name)
                .cloned()
                .ok_or_else(|| std::io::Error::other("no such name"))
        })
    }
}

fn granted(hosts: &[&str]) -> EgressScope {
    EgressScope {
        lan: false,
        hosts: hosts
            .iter()
            .map(|h| EgressHost::public(h.parse().unwrap()))
            .collect(),
    }
}

fn by_user(hosts: &[&str]) -> EgressScope {
    EgressScope {
        lan: false,
        hosts: hosts
            .iter()
            .map(|h| EgressHost::for_user(h).unwrap())
            .collect(),
    }
}

fn options(scope: EgressScope, names: &Names) -> EgressOptions {
    EgressOptions {
        limits: EgressLimits {
            shared: false,
            ..EgressLimits::plugin()
        },
        ..EgressOptions::new("test", scope).with_test_rules(
            test_classify,
            test_own,
            names.resolver(),
        )
    }
}

struct Proxy {
    proxy: EgressProxy,
    child: EgressChild,
}

impl Proxy {
    fn start(options: EgressOptions) -> Self {
        let (proxy, child) = start(options, EgressMode::HostLoopback).unwrap();
        Self { proxy, child }
    }

    async fn open(&self) -> TcpStream {
        TcpStream::connect(("127.0.0.1", self.child.proxy_port))
            .await
            .unwrap()
    }

    fn login(&self) -> String {
        use base64::Engine as _;
        let password = self.child.password.as_ref().unwrap();
        let login =
            base64::engine::general_purpose::STANDARD.encode(format!("{PROXY_USER}:{password}"));
        format!("Proxy-Authorization: Basic {login}\r\n")
    }

    /// Send `CONNECT target` and return the connection and the reply head.
    async fn connect(&self, target: &str) -> (TcpStream, String) {
        let mut s = self.open().await;
        let request = format!("CONNECT {target} HTTP/1.1\r\n{}\r\n", self.login());
        s.write_all(request.as_bytes()).await.unwrap();
        let head = read_head(&mut s).await;
        (s, head)
    }

    async fn status(&self, target: &str) -> String {
        let (_, head) = self.connect(target).await;
        head.split(' ').nth(1).unwrap_or_default().to_owned()
    }
}

async fn read_head(s: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 1];
        if s.read(&mut b).await.unwrap_or(0) == 0 {
            break;
        }
        head.push(b[0]);
    }
    String::from_utf8(head).unwrap()
}

async fn read_all(s: &mut TcpStream) -> String {
    let mut all = Vec::new();
    let _ = s.read_to_end(&mut all).await;
    String::from_utf8_lossy(&all).into_owned()
}

/// A server that sends back what it gets, and its port.
async fn echo() -> u16 {
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

/// A server that keeps the head of each request and answers with `reply`.
async fn record(reply: &'static str) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let heads: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = Arc::clone(&heads);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let head = read_head(&mut s).await;
            seen.lock().unwrap().push(head);
            let _ = s.write_all(reply.as_bytes()).await;
            let _ = s.shutdown().await;
        }
    });
    (port, heads)
}

async fn echoes(mut s: TcpStream) -> bool {
    if s.write_all(b"ping").await.is_err() {
        return false;
    }
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).await.is_ok() && &buf == b"ping"
}

// ── scope ────────────────────────────────────────────────────────────────────

#[test]
fn destinations_are_read_in_one_way_only() {
    let shown = |text: &str| Destination::parse(text, None).map(|d| d.to_string());
    for (text, want) in [
        ("example.com:443", "example.com:443"),
        ("EXAMPLE.com:443", "example.com:443"),
        ("example.com.:443", "example.com:443"),
        ("10.0.0.1:80", "10.0.0.1:80"),
        ("[2001:DB8::1]:443", "[2001:db8::1]:443"),
        ("[::ffff:10.0.0.1]:443", "[::ffff:10.0.0.1]:443"),
    ] {
        assert_eq!(shown(text).as_deref(), Some(want), "{text}");
    }
    for bad in [
        "",
        ":443",
        "example.com",
        "example.com:",
        "example.com:0",
        "example.com:+443",
        "example.com:443:443",
        "example.com..:443",
        "user@example.com:443",
        "example.com:443@evil.org:443",
        "example.com%00:443",
        "exa mple.com:443",
        "ex_ample.com:443",
        "*:443",
        "*.example.com:443",
        "2001:db8::1:443",
        "::1",
        "[::1",
        "[::1]",
        "[::1]:",
        "[fe80::1%25eth0]:80",
        "[10.0.0.1]:80",
        // The C library reads these as addresses.
        "127.1:80",
        "0x7f.1:80",
        "2130706433:80",
        "10.0.0:80",
        "10.0.0.1.:80x",
    ] {
        assert_eq!(shown(bad), None, "{bad:?}");
    }
    let d = Destination::parse("example.com", Some(80)).unwrap();
    assert_eq!((d.to_string(), d.port()), ("example.com:80".into(), 80));
    assert_eq!(d.http_host(), "example.com");
    let d = Destination::parse("[::1]:8080", Some(80)).unwrap();
    assert_eq!(d.http_host(), "[::1]:8080");
}

#[test]
fn a_scope_allows_what_it_names_and_nothing_else() {
    use RefusalReason::*;
    let private = Ok(Allowed::Name { private: true });
    let public = Ok(Allowed::Name { private: false });
    let addr = |a: &str| Ok(Allowed::Address(ip(a)));
    let lan = EgressScope {
        lan: true,
        hosts: Vec::new(),
    };
    let both = EgressScope {
        lan: true,
        ..granted(&["nas.example"])
    };
    let cases: Vec<(EgressScope, &str, Result<Allowed, RefusalReason>)> = vec![
        // Nothing granted.
        (EgressScope::default(), "example.com:443", Err(NotAllowed)),
        (EgressScope::default(), "8.8.8.8:443", Err(NotAllowed)),
        (EgressScope::default(), "10.0.0.1:443", Err(NotAllowed)),
        // Names, with and without a port.
        (granted(&["x.com:443"]), "x.com:443", public),
        (granted(&["x.com:443"]), "X.COM:443", public),
        (granted(&["x.com:443"]), "x.com:80", Err(NotAllowed)),
        (granted(&["x.com:443"]), "a.x.com:443", Err(NotAllowed)),
        (granted(&["x.com:443"]), "evilx.com:443", Err(NotAllowed)),
        (granted(&["x.com"]), "x.com:8443", public),
        // A wildcard covers subdomains, not the name itself.
        (granted(&["*.x.com:443"]), "a.x.com:443", public),
        (granted(&["*.x.com:443"]), "a.b.x.com:443", public),
        (granted(&["*.x.com:443"]), "x.com:443", Err(NotAllowed)),
        (granted(&["*.x.com:443"]), "evilx.com:443", Err(NotAllowed)),
        (granted(&["*"]), "any.org:1", public),
        (granted(&["*"]), "8.8.8.8:1", addr("8.8.8.8")),
        (granted(&["*"]), "10.0.0.1:1", Err(NotAllowed)),
        (granted(&["*.x.com"]), "8.8.8.8:1", Err(NotAllowed)),
        // Addresses.
        (granted(&["8.8.8.8:53"]), "8.8.8.8:53", addr("8.8.8.8")),
        (granted(&["8.8.8.8:53"]), "8.8.8.8:54", Err(NotAllowed)),
        (
            granted(&["8.8.8.8"]),
            "[::ffff:8.8.8.8]:53",
            addr("::ffff:8.8.8.8"),
        ),
        // A manifest cannot name a private address in `net.wan`.
        (granted(&["10.0.0.5"]), "10.0.0.5:80", Err(NotAllowed)),
        (by_user(&["10.0.0.5"]), "10.0.0.5:80", addr("10.0.0.5")),
        (by_user(&["10.0.0.5"]), "10.0.0.6:80", Err(NotAllowed)),
        // `net.lan`: addresses, never a name by itself.
        (lan.clone(), "192.168.1.9:22", addr("192.168.1.9")),
        (lan.clone(), "[fd00::9]:22", addr("fd00::9")),
        (lan.clone(), "8.8.8.8:22", Err(NotAllowed)),
        (lan.clone(), "nas.example:22", Err(NotAllowed)),
        (both, "nas.example:22", private),
        // The user wrote the name, so it may be a host of the LAN.
        (by_user(&["git.corp"]), "git.corp:22", private),
        (by_user(&["*.corp"]), "git.corp:22", public),
        // Refused whatever the scope says.
        (lan.clone(), "127.0.0.1:80", Err(Loopback)),
        (lan.clone(), "[::1]:80", Err(Loopback)),
        (lan.clone(), "[::ffff:127.0.0.1]:80", Err(Loopback)),
        (lan.clone(), "169.254.169.254:80", Err(Metadata)),
        (lan.clone(), "[fd00:ec2::254]:80", Err(Metadata)),
        (lan.clone(), "169.254.1.1:80", Err(LinkLocal)),
        (lan.clone(), "[fe80::1]:80", Err(LinkLocal)),
        (lan.clone(), "0.0.0.0:80", Err(Reserved)),
        (lan, "224.0.0.1:80", Err(Reserved)),
        (granted(&["127.0.0.1"]), "127.0.0.1:80", Err(Loopback)),
        (granted(&["*"]), "169.254.169.254:80", Err(Metadata)),
        (granted(&["*"]), "localhost:80", Err(Loopback)),
        (granted(&["*"]), "a.localhost:80", Err(Loopback)),
    ];
    for (scope, dest, want) in cases {
        let parsed = Destination::parse(dest, None).unwrap();
        assert_eq!(scope.check(&parsed, classify), want, "{dest} in {scope:?}");
    }
}

#[test]
fn entries_of_the_user() {
    for (ok, private) in [
        ("example.com", true),
        ("example.com:443", true),
        ("git.corp", true),
        ("*.example.com", false),
        ("10.0.0.5:5432", true),
        ("8.8.8.8", true),
        ("[fd12::1]:80", true),
    ] {
        let host = EgressHost::for_user(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        assert_eq!(host.allow_private, private, "{ok}");
    }
    for (bad, why) in [
        ("*", "--net open"),
        ("*:443", "--net open"),
        ("", "empty"),
        ("https://example.com", "without a scheme"),
        ("ex_ample.com", "DNS name"),
        ("example.com:+443", "1..=65535"),
        ("example.com:99999", "1..=65535"),
        ("localhost", "loopback"),
        ("localhost:8080", "loopback"),
        ("db.localhost", "loopback"),
        ("127.0.0.1:5432", "loopback"),
        ("[::1]:5432", "loopback"),
        ("[::ffff:127.0.0.1]", "loopback"),
        ("0.0.0.0", "reserved"),
        ("224.0.0.1", "reserved"),
        ("169.254.1.1", "link-local"),
        ("fe80::1", "link-local"),
        ("169.254.169.254", "metadata"),
        ("127.1", "complete address"),
        ("10.0.0", "complete address"),
    ] {
        let err = EgressHost::for_user(bad).unwrap_err().to_string();
        assert!(err.starts_with("ENTANGLE-E0674"), "{bad}: {err}");
        assert!(err.contains(why), "{bad}: {err}");
    }
}

// ── proxy ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_name_that_is_not_allowed_is_never_looked_up() {
    let names = Names::with(&[("evil.org", &["127.0.0.1"])]);
    let p = Proxy::start(options(granted(&["good.org:443"]), &names));
    for target in ["evil.org:443", "secret-data.evil.org:443", "good.org:80"] {
        let (mut s, head) = p.connect(target).await;
        assert!(head.starts_with("HTTP/1.1 403 "), "{target}: {head}");
        let body = read_all(&mut s).await;
        assert!(body.starts_with("ENTANGLE-E0676: "), "{body}");
        assert!(body.contains(target), "{body}");
    }
    assert_eq!(names.asked(), Vec::<String>::new());
    let refusals = p.proxy.refusals();
    assert_eq!(refusals.total, 3);
    assert_eq!(refusals.entries[0].destination, "evil.org:443");
    assert_eq!(refusals.entries[0].remedy(), Some("evil.org:443"));
}

#[tokio::test]
async fn an_allowed_name_reaches_its_server() {
    let port = echo().await;
    let names = Names::with(&[("good.org", &["127.0.0.1"])]);
    let p = Proxy::start(options(granted(&["good.org"]), &names));
    let (s, head) = p.connect(&format!("Good.ORG.:{port}")).await;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    assert!(echoes(s).await);
    // Bytes sent together with the request reach the server.
    let mut s = p.open().await;
    let request = format!("CONNECT good.org:{port} HTTP/1.1\r\n{}\r\nearly", p.login());
    s.write_all(request.as_bytes()).await.unwrap();
    read_head(&mut s).await;
    let mut buf = [0u8; 5];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"early");
    assert_eq!(p.proxy.refusals().total, 0);
}

/// An allowed name whose DNS answer is an address that no name may lead to.
#[tokio::test]
async fn names_cannot_lead_to_refused_addresses() {
    let port = echo().await;
    let cases = [
        ("127.0.0.4", "loopback"),
        ("::1", "loopback"),
        ("169.254.169.254", "metadata"),
        ("169.254.7.7", "link-local"),
        ("127.0.0.9", "this machine"),
        ("0.0.0.0", "reserved"),
        ("::ffff:10.0.0.1", "private"),
        ("127.0.0.2", "private"),
    ];
    for (address, why) in cases {
        let names = Names::with(&[("x.org", &[address])]);
        let p = Proxy::start(options(granted(&["x.org"]), &names));
        let (mut s, head) = p.connect(&format!("x.org:{port}")).await;
        let body = read_all(&mut s).await;
        assert!(head.starts_with("HTTP/1.1 403 "), "{address}: {head}");
        assert!(body.contains(why), "{address}: {body}");
        assert_eq!(p.proxy.refusals().entries[0].remedy(), None, "{address}");
    }
    // The LAN address passes for a name that the user wrote, and only that.
    let names = Names::with(&[("nas.home", &["127.0.0.2"]), ("a.home", &["127.0.0.2"])]);
    let p = Proxy::start(options(by_user(&["nas.home", "*.home"]), &names));
    assert_eq!(p.status(&format!("nas.home:{port}")).await, "200");
    assert_eq!(p.status(&format!("a.home:{port}")).await, "403");
    // Of several addresses the refused ones are left out.
    let names = Names::with(&[("x.org", &["127.0.0.2", "127.0.0.9", "127.0.0.1"])]);
    let p = Proxy::start(options(granted(&["x.org"]), &names));
    assert_eq!(p.status(&format!("x.org:{port}")).await, "200");
}

/// The first answer holds, so a name cannot be pointed elsewhere after it
/// was checked; after the lifetime it is asked for again.
#[tokio::test]
async fn addresses_are_pinned() {
    let port = echo().await;
    let names = Names::with(&[("x.org", &["127.0.0.1"])]);
    let p = Proxy::start(options(granted(&["x.org"]), &names));
    assert_eq!(p.status(&format!("x.org:{port}")).await, "200");
    names.set("x.org", &["127.0.0.2"]);
    assert_eq!(p.status(&format!("x.org:{port}")).await, "200");
    assert_eq!(names.asked().len(), 1);

    names.set("x.org", &["127.0.0.1"]);
    let p = Proxy::start(EgressOptions {
        pin_ttl: Some(Duration::ZERO),
        ..options(granted(&["x.org"]), &names)
    });
    assert_eq!(p.status(&format!("x.org:{port}")).await, "200");
    names.set("x.org", &["127.0.0.2"]);
    assert_eq!(p.status(&format!("x.org:{port}")).await, "403");
}

#[tokio::test]
async fn failures_behind_the_scope_are_e0677() {
    // A port on which nothing listens.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let names = Names::with(&[("x.org", &["127.0.0.1"])]);
    let p = Proxy::start(options(granted(&["x.org", "gone.org"]), &names));
    for target in [format!("x.org:{closed}"), "gone.org:443".to_owned()] {
        let (mut s, head) = p.connect(&target).await;
        assert!(head.starts_with("HTTP/1.1 502 "), "{target}: {head}");
        let body = read_all(&mut s).await;
        assert!(body.starts_with("ENTANGLE-E0677: "), "{body}");
    }
    assert_eq!(p.proxy.refusals().total, 0, "nothing was refused");
}

/// A plain HTTP request is sent on in the form for the server, with the host
/// that was checked and without anything meant for the proxy.
#[tokio::test]
async fn absolute_form_requests_are_rewritten() {
    let (port, heads) = record("HTTP/1.1 204 No Content\r\n\r\n").await;
    let names = Names::with(&[("x.org", &["127.0.0.1"])]);
    let p = Proxy::start(options(granted(&["x.org"]), &names));
    let mut s = p.open().await;
    let request = format!(
        "POST http://X.org:{port}/a?b=1 HTTP/1.1\r\nHost: evil.org\r\n{}Proxy-Connection: \
         keep-alive\r\nConnection: keep-alive, X-Hop\r\nX-Hop: 1\r\nAccept: */*\r\nhost: \
         evil.org\r\n\r\n",
        p.login()
    );
    s.write_all(request.as_bytes()).await.unwrap();
    assert!(read_all(&mut s).await.starts_with("HTTP/1.1 204 "));
    assert_eq!(
        heads.lock().unwrap().as_slice(),
        [format!(
            "POST /a?b=1 HTTP/1.1\r\nHost: x.org:{port}\r\nAccept: */*\r\nConnection: \
             close\r\n\r\n"
        )]
    );
}

#[tokio::test]
async fn malformed_requests() {
    let names = Names::default();
    let p = Proxy::start(options(granted(&["x.org"]), &names));
    let login = p.login();
    for (request, status) in [
        (format!("GET / HTTP/1.1\r\n{login}\r\n"), "400"),
        (format!("GET https://x.org/ HTTP/1.1\r\n{login}\r\n"), "400"),
        (format!("GET http://x.org/ HTTP/2\r\n{login}\r\n"), "400"),
        (format!("GET  http://x.org/ HTTP/1.1\r\n{login}\r\n"), "400"),
        (
            format!("GET http://x.org/ HTTP/1.1\r\n{login}A : b\r\n\r\n"),
            "400",
        ),
        (
            format!("GET http://x.org/ HTTP/1.1\r\n{login} fold\r\n\r\n"),
            "400",
        ),
        (
            format!("GET http://x.org/ HTTP/1.1\r\n{login}A: b\nC: d\r\n\r\n"),
            "400",
        ),
        (
            format!("GET http://x.org@evil.org/ HTTP/1.1\r\n{login}\r\n"),
            "403",
        ),
        (format!("GET http://:80/ HTTP/1.1\r\n{login}\r\n"), "403"),
        (format!("CONNECT x.org HTTP/1.1\r\n{login}\r\n"), "403"),
        (
            format!("CONNECT x.org@evil.org:443 HTTP/1.1\r\n{login}\r\n"),
            "403",
        ),
    ] {
        let mut s = p.open().await;
        s.write_all(request.as_bytes()).await.unwrap();
        let reply = read_all(&mut s).await;
        assert_eq!(
            reply.split(' ').nth(1),
            Some(status),
            "{request:?}: {reply}"
        );
    }
    let refusals = p.proxy.refusals();
    assert_eq!(refusals.entries.len(), 1);
    assert_eq!(refusals.entries[0].destination, "<malformed>");
    assert_eq!(refusals.entries[0].count, 4);
    assert_eq!(names.asked(), Vec::<String>::new());
}

/// Every local user can connect to the host's loopback address.
#[tokio::test]
async fn on_the_host_a_password_is_needed() {
    let port = echo().await;
    let names = Names::with(&[("x.org", &["127.0.0.1"])]);
    let p = Proxy::start(options(granted(&["x.org"]), &names));
    let wrong = "Proxy-Authorization: Basic ZW50YW5nbGU6eA==\r\n";
    let right = p.login();
    let twice = format!("{right}{wrong}");
    for login in ["", wrong, twice.as_str(), "Proxy-Authorization: Basic\r\n"] {
        for request in [
            format!("CONNECT x.org:{port} HTTP/1.1\r\n{login}\r\n"),
            format!("GET http://x.org:{port}/ HTTP/1.1\r\n{login}\r\n"),
        ] {
            let mut s = p.open().await;
            s.write_all(request.as_bytes()).await.unwrap();
            let reply = read_all(&mut s).await;
            assert!(reply.starts_with("HTTP/1.1 407 "), "{login:?}: {reply}");
        }
    }
    // SOCKS5: no login offered, and a wrong one.
    let mut s = p.open().await;
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut buf = [0u8; 2];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(buf, [5, 0xff]);
    let mut s = p.open().await;
    s.write_all(b"\x05\x01\x02\x01\x08entangle\x01x")
        .await
        .unwrap();
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(buf, [5, 2, 1, 1]);

    assert_eq!(names.asked(), Vec::<String>::new());
    assert_eq!(p.proxy.refusals().total, 0);
    let shown = format!("{:?} {:?}", p.child, p.proxy);
    assert!(
        !shown.contains(p.child.password.as_ref().unwrap()),
        "{shown}"
    );
}

async fn socks(p: &Proxy, request: &[u8]) -> (TcpStream, u8) {
    let mut s = p.open().await;
    let password = p.child.password.as_ref().unwrap();
    let mut hello = vec![5, 2, 0, 2, 1, 8];
    hello.extend_from_slice(b"entangle");
    hello.push(u8::try_from(password.len()).unwrap());
    hello.extend_from_slice(password.as_bytes());
    s.write_all(&hello).await.unwrap();
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(buf, [5, 2, 1, 0]);
    s.write_all(request).await.unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], 5);
    (s, reply[1])
}

fn socks_name(command: u8, name: &str, port: u16) -> Vec<u8> {
    let mut r = vec![5, command, 0, 3, u8::try_from(name.len()).unwrap()];
    r.extend_from_slice(name.as_bytes());
    r.extend_from_slice(&port.to_be_bytes());
    r
}

#[tokio::test]
async fn socks5_uses_the_same_scope() {
    let port = echo().await;
    let names = Names::with(&[("x.org", &["127.0.0.1"])]);
    let p = Proxy::start(options(granted(&["x.org", "127.0.0.3"]), &names));
    let (s, code) = socks(&p, &socks_name(1, "x.org", port)).await;
    assert_eq!(code, 0);
    assert!(echoes(s).await);
    let mut by_ip = vec![5, 1, 0, 1, 127, 0, 0, 3];
    by_ip.extend_from_slice(&port.to_be_bytes());
    let (s, code) = socks(&p, &by_ip).await;
    assert_eq!(code, 0);
    assert!(echoes(s).await);

    for (request, want) in [
        (socks_name(1, "evil.org", 443), 2),
        // An address in the field for a name is still an address.
        (socks_name(1, "10.0.0.1", 443), 2),
        (socks_name(1, "::1", 443), 2),
        (socks_name(1, "a@x.org", 443), 2),
        (socks_name(1, "x.org", 0), 2),
        (vec![5, 1, 0, 1, 169, 254, 169, 254, 0, 80], 2),
        // BIND, UDP ASSOCIATE, an unknown kind of address.
        (socks_name(2, "x.org", 443), 7),
        (socks_name(3, "x.org", 443), 7),
        (vec![5, 1, 0, 9, 0, 0], 8),
    ] {
        let (_, code) = socks(&p, &request).await;
        assert_eq!(code, want, "{request:?}");
    }
    assert_eq!(names.asked(), ["x.org"]);
}

#[tokio::test]
async fn requests_that_are_too_long_or_never_end() {
    let names = Names::default();
    let p = Proxy::start(EgressOptions {
        limits: EgressLimits {
            handshake: Duration::from_secs(1),
            ..EgressLimits::agent()
        },
        ..options(granted(&["x.org"]), &names)
    });
    let mut s = p.open().await;
    let long = format!("GET http://x.org/{} HTTP/1.1\r\n", "a".repeat(17 * 1024));
    s.write_all(long.as_bytes()).await.unwrap();
    assert!(read_all(&mut s).await.starts_with("HTTP/1.1 400 "));
    // The connection is closed without an answer.
    let mut s = p.open().await;
    s.write_all(b"GET http://x.org/ HTTP/1.1\r\n")
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(20), read_all(&mut s))
        .await
        .expect("an unfinished request must not hold the connection");
    assert_eq!(reply, "");
}

/// A server that answers and closes while the client is still sending: the
/// client reads the answer, not a reset.
#[tokio::test]
async fn an_early_answer_arrives() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut some = [0u8; 1024];
            s.read_exact(&mut some).await.unwrap();
            s.write_all(b"too large").await.unwrap();
        }
    });
    let names = Names::with(&[("x.org", &["127.0.0.1"])]);
    let p = Proxy::start(options(granted(&["x.org"]), &names));
    for _ in 0..20 {
        let (mut s, _) = p.connect(&format!("x.org:{port}")).await;
        // It may fail once the server has closed.
        let _ = s.write_all(&vec![0u8; 1024 * 1024]).await;
        let mut answer = Vec::new();
        s.read_to_end(&mut answer).await.expect("no reset");
        assert_eq!(answer, b"too large");
    }
}

/// Each side can end its direction first.
#[tokio::test]
async fn a_half_closed_connection_stays_open_the_other_way() {
    let port = echo().await;
    let names = Names::with(&[("x.org", &["127.0.0.1"])]);
    let p = Proxy::start(options(granted(&["x.org"]), &names));
    let (mut s, _) = p.connect(&format!("x.org:{port}")).await;
    s.write_all(b"all of it").await.unwrap();
    s.shutdown().await.unwrap();
    assert_eq!(read_all(&mut s).await, "all of it");
}

#[tokio::test]
async fn one_connection_over_the_limit_is_closed_and_the_place_is_given_back() {
    let port = echo().await;
    let names = Names::with(&[("x.org", &["127.0.0.1"])]);
    let p = Proxy::start(EgressOptions {
        limits: EgressLimits {
            connections: 2,
            ..EgressLimits::agent()
        },
        ..options(granted(&["x.org"]), &names)
    });
    let target = format!("x.org:{port}");
    let (first, _) = p.connect(&target).await;
    let (second, _) = p.connect(&target).await;
    let (_, third) = p.connect(&target).await;
    assert_eq!(third, "", "closed without an answer");
    drop(first);
    // The proxy notices the end of the first connection a moment later.
    for _ in 0..500 {
        let mut s = p.open().await;
        let request = format!("CONNECT {target} HTTP/1.1\r\n{}\r\n", p.login());
        if s.write_all(request.as_bytes()).await.is_ok()
            && read_head(&mut s).await.starts_with("HTTP/1.1 200 ")
        {
            assert!(echoes(second).await);
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the place of a closed connection was not given back");
}

/// Every local user can connect to the host's loopback address, so connections
/// without the password must not keep those with it out.
#[tokio::test]
async fn silent_connections_take_no_places() {
    let port = echo().await;
    let names = Names::with(&[("x.org", &["127.0.0.1"])]);
    let p = Proxy::start(EgressOptions {
        limits: EgressLimits {
            connections: 4,
            // Longer than the test: nothing here waits for the limit.
            handshake: Duration::from_secs(600),
            ..EgressLimits::agent()
        },
        ..options(granted(&["x.org"]), &names)
    });
    let target = format!("x.org:{port}");
    let mut served = Vec::new();
    let mut silent = Vec::new();
    for _ in 0..4 {
        for _ in 0..10 {
            silent.push(p.open().await);
        }
        let (s, head) = p.connect(&target).await;
        assert!(head.starts_with("HTTP/1.1 200 "), "{head:?}");
        served.push(s);
    }
    // The oldest ones were closed, so they cannot use up the descriptors.
    for s in &mut silent[..30] {
        let closed = tokio::time::timeout(Duration::from_secs(20), read_all(s)).await;
        assert_eq!(closed.expect("closed"), "");
    }
    for s in served {
        assert!(echoes(s).await);
    }
}

#[tokio::test]
async fn refusals_are_counted_and_bounded() {
    let names = Names::default();
    let p = Proxy::start(options(granted(&["x.org"]), &names));
    for i in 0..150 {
        assert_eq!(p.status(&format!("h{i}.org:443")).await, "403");
    }
    assert_eq!(p.status("h0.org:443").await, "403");
    let refusals = p.proxy.refusals();
    assert_eq!(refusals.entries.len(), Refusals::MAX_ENTRIES);
    assert_eq!(refusals.total, 151);
    assert_eq!(refusals.entries[0].count, 2);
    assert!(refusals.truncated());
}

#[tokio::test]
async fn dropping_the_proxy_closes_its_connections() {
    let port = echo().await;
    let names = Names::with(&[("x.org", &["127.0.0.1"])]);
    let p = Proxy::start(options(granted(&["x.org"]), &names));
    let (mut s, head) = p.connect(&format!("x.org:{port}")).await;
    assert!(head.starts_with("HTTP/1.1 200 "));
    let proxy_port = p.child.proxy_port;
    drop(p);
    let end = tokio::time::timeout(Duration::from_secs(20), read_all(&mut s)).await;
    assert_eq!(end.expect("the connection must end"), "");
    assert!(TcpStream::connect(("127.0.0.1", proxy_port)).await.is_err());
}

/// Nothing may keep waiting for a child that never opens its listener.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_proxy_ends_with_a_child_that_does_not_start() {
    let options = options(granted(&["x.org"]), &Names::default());
    let (proxy, child) = start(options, EgressMode::Namespace).unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!proxy.is_finished(), "waits for the child");
    drop(child);
    for _ in 0..1000 {
        if proxy.is_finished() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the proxy still waits for a child that is gone");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn in_a_namespace_the_gateway_keeps_its_port() {
    for (gateway, proxy) in [(None, 15128), (Some(40000), 15128), (Some(15128), 15129)] {
        let options = EgressOptions {
            gateway_port: gateway,
            ..options(EgressScope::default(), &Names::default())
        };
        let (_proxy, child) = start(options, EgressMode::Namespace).unwrap();
        let url = format!("http://127.0.0.1:{proxy}");
        let env: HashMap<_, _> = child.env().into_iter().collect();
        for name in ["HTTP_PROXY", "https_proxy", "ALL_PROXY"] {
            assert_eq!(env[name], url, "{name}");
        }
        assert_eq!(env["NO_PROXY"], "localhost,127.0.0.1,::1");
    }
}

// ── the user's own proxy ─────────────────────────────────────────────────────

fn upstream(vars: &[(&str, String)]) -> Result<Option<UpstreamProxy>, EgressError> {
    UpstreamProxy::from_env(|name| {
        vars.iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.clone())
    })
    .map(|(proxy, _)| proxy)
}

/// The names of the scope decide, the user's proxy resolves them, and its
/// password goes to that proxy alone.
#[tokio::test]
async fn allowed_destinations_go_through_the_users_proxy() {
    let (port, heads) = record("HTTP/1.1 200 OK\r\n\r\nhello").await;
    let names = Names::with(&[("direct.org", &["127.0.0.1"])]);
    let upstream = upstream(&[
        (
            "https_proxy",
            format!("http://me:s%40cret@127.0.0.1:{port}"),
        ),
        ("no_proxy", "direct.org".to_owned()),
    ])
    .unwrap();
    assert!(!format!("{upstream:?}").contains("cret"));
    let p = Proxy::start(EgressOptions {
        upstream,
        ..options(granted(&["x.org", "direct.org", "*"]), &names)
    });
    let (mut s, head) = p.connect("x.org:443").await;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    // What came with the reply of the proxy belongs to the tunnel.
    assert_eq!(read_all(&mut s).await, "hello");
    // Plain HTTP goes through a tunnel too.
    let mut s = p.open().await;
    let request = format!("GET http://x.org/ HTTP/1.1\r\n{}\r\n", p.login());
    s.write_all(request.as_bytes()).await.unwrap();
    assert_eq!(read_all(&mut s).await, "hello");
    // Addresses are judged here, whatever the proxy would do.
    assert_eq!(p.status("169.254.169.254:80").await, "403");
    assert_eq!(p.status("127.0.0.9:80").await, "403");
    let login = "Proxy-Authorization: Basic bWU6c0BjcmV0\r\n";
    assert_eq!(
        heads.lock().unwrap().as_slice(),
        [
            format!("CONNECT x.org:443 HTTP/1.1\r\nHost: x.org:443\r\n{login}\r\n"),
            format!("CONNECT x.org:80 HTTP/1.1\r\nHost: x.org:80\r\n{login}\r\n"),
        ]
    );
    assert_eq!(names.asked(), Vec::<String>::new());
    // `no_proxy`.
    let direct = echo().await;
    let (s, _) = p.connect(&format!("direct.org:{direct}")).await;
    assert!(echoes(s).await);
    assert_eq!(names.asked(), ["direct.org"]);
}

#[tokio::test]
async fn a_refusal_of_the_users_proxy_is_not_passed_on() {
    let (port, _) = record("HTTP/1.1 407 Proxy Authentication Required\r\n\r\nsecret").await;
    let p = Proxy::start(EgressOptions {
        upstream: upstream(&[("ALL_PROXY", format!("127.0.0.1:{port}"))]).unwrap(),
        ..options(granted(&["x.org"]), &Names::default())
    });
    let (mut s, head) = p.connect("x.org:443").await;
    assert!(head.starts_with("HTTP/1.1 502 "), "{head}");
    let body = read_all(&mut s).await;
    assert!(
        body.contains("ENTANGLE-E0677") && body.contains("407"),
        "{body}"
    );
    assert!(!body.contains("secret"), "{body}");
}

#[test]
fn which_variable_names_the_proxy() {
    let v = |s: &str| s.to_owned();
    assert!(upstream(&[]).unwrap().is_none());
    assert!(upstream(&[("https_proxy", v(""))]).unwrap().is_none());
    for (vars, want) in [
        (
            vec![
                ("http_proxy", v("http://c:1")),
                ("ALL_PROXY", v("http://b:1")),
            ],
            "\"b\"",
        ),
        (
            vec![
                ("HTTPS_PROXY", v("http://a:1")),
                ("all_proxy", v("http://b:1")),
            ],
            "\"a\"",
        ),
        (
            vec![
                ("HTTPS_PROXY", v("http://a:1")),
                ("https_proxy", v("http://b:1")),
            ],
            "\"b\"",
        ),
        (
            vec![("HTTPS_PROXY", v(" ")), ("HTTP_PROXY", v("c:1"))],
            "\"c\"",
        ),
    ] {
        let shown = format!("{:?}", upstream(&vars).unwrap().unwrap());
        assert!(shown.contains(want), "{vars:?}: {shown}");
    }
    let err = upstream(&[("HTTPS_PROXY", v("socks5://me:hunter2@p:1"))]).unwrap_err();
    let text = err.to_string();
    assert!(
        text.starts_with("ENTANGLE-E0675") && text.contains("HTTPS_PROXY"),
        "{text}"
    );
    assert!(
        text.contains("socks5") && !text.contains("hunter2"),
        "{text}"
    );
}
