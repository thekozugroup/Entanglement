//! The HTTP side of the proxy: request heads and replies.

use std::io;

use tokio::io::AsyncReadExt as _;
use tokio::net::TcpStream;

use super::scope::Destination;

/// Longest head of a request or reply.
pub(super) const MAX_HEAD: usize = 16 * 1024;

/// A connection with the bytes that were read ahead.
pub(super) struct Buffered {
    pub(super) stream: TcpStream,
    buf: Vec<u8>,
}

impl Buffered {
    pub(super) fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            buf: Vec::new(),
        }
    }

    /// The connection and the bytes read but not used yet.
    pub(super) fn into_parts(self) -> (TcpStream, Vec<u8>) {
        (self.stream, self.buf)
    }

    async fn fill(&mut self) -> io::Result<()> {
        let mut chunk = [0u8; 4096];
        let n = self.stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(())
    }

    /// The first byte, which stays in the buffer.
    pub(super) async fn peek(&mut self) -> io::Result<u8> {
        while self.buf.is_empty() {
            self.fill().await?;
        }
        Ok(self.buf[0])
    }

    /// Exactly `n` bytes.
    pub(super) async fn take(&mut self, n: usize) -> io::Result<Vec<u8>> {
        while self.buf.len() < n {
            self.fill().await?;
        }
        Ok(self.buf.drain(..n).collect())
    }

    /// Everything up to and including the first empty line. An error of the
    /// kind `InvalidData` when that takes more than [`MAX_HEAD`] bytes.
    pub(super) async fn head(&mut self) -> io::Result<Vec<u8>> {
        let mut searched = 0;
        loop {
            let from = usize::saturating_sub(searched, 3);
            if let Some(at) = self.buf[from..].windows(4).position(|w| w == b"\r\n\r\n") {
                let end = from + at + 4;
                if end > MAX_HEAD {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                return Ok(self.buf.drain(..end).collect());
            }
            if self.buf.len() > MAX_HEAD {
                return Err(io::ErrorKind::InvalidData.into());
            }
            searched = self.buf.len();
            self.fill().await?;
        }
    }
}

/// A parsed request head. Names and values are the bytes the client sent.
pub(super) struct Request<'a> {
    method: &'a str,
    target: &'a str,
    version: &'a str,
    headers: Vec<(&'a str, &'a [u8])>,
}

/// What the client asks for.
pub(super) enum Asked {
    /// `CONNECT`: a tunnel.
    Tunnel(Option<Destination>),
    /// A request with an absolute `http://` URI, and the head to send to the
    /// server.
    Forward(Option<Destination>, Vec<u8>),
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

impl<'a> Request<'a> {
    /// Parse a head that ends with an empty line. Strict: lines end with
    /// CR LF, no line is folded, and no control character is accepted, so the
    /// server cannot read the head in another way than this function does.
    pub(super) fn parse(head: &'a [u8]) -> Option<Self> {
        let mut lines = split_crlf(head.strip_suffix(b"\r\n\r\n")?);
        let first = std::str::from_utf8(lines.next()?).ok()?;
        let mut parts = first.split(' ');
        let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some()
            || !is_token(method)
            || target.is_empty()
            || !target.bytes().all(|b| b.is_ascii_graphic())
            || !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        {
            return None;
        }
        let mut headers = Vec::new();
        for line in lines {
            let colon = line.iter().position(|b| *b == b':')?;
            let name = std::str::from_utf8(&line[..colon]).ok()?;
            let value = line[colon + 1..].trim_ascii();
            if !is_token(name) || value.iter().any(|b| b.is_ascii_control() && *b != b'\t') {
                return None;
            }
            headers.push((name, value));
        }
        Some(Self {
            method,
            target,
            version,
            headers,
        })
    }

    /// The value of the header `name`, if it is there exactly once.
    pub(super) fn header(&self, name: &str) -> Option<&'a [u8]> {
        let mut found = self
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name));
        match (found.next(), found.next()) {
            (Some((_, value)), None) => Some(value),
            _ => None,
        }
    }

    /// `None` for a target that is neither a `CONNECT` authority nor an
    /// absolute `http://` URI. The inner `None` is a malformed destination.
    pub(super) fn asked(&self) -> Option<Asked> {
        if self.method == "CONNECT" {
            return Some(Asked::Tunnel(Destination::parse(self.target, None)));
        }
        let scheme = self.target.get(..7)?;
        if !scheme.eq_ignore_ascii_case("http://") {
            return None;
        }
        let rest = &self.target[7..];
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(end);
        // `Destination` refuses user information (`@`).
        let destination = Destination::parse(authority, Some(80));
        let head = destination
            .as_ref()
            .map(|d| self.origin_form(d, path))
            .unwrap_or_default();
        Some(Asked::Forward(destination, head))
    }

    /// The head for the server itself: the path as target, the `Host` of the
    /// URI that was checked, and nothing that was meant for the proxy.
    fn origin_form(&self, dest: &Destination, path: &str) -> Vec<u8> {
        let slash = if path.starts_with('/') { "" } else { "/" };
        let mut head = format!(
            "{} {slash}{path} {}\r\nHost: {}\r\n",
            self.method,
            self.version,
            dest.http_host()
        )
        .into_bytes();
        // Headers that `Connection` names are for this connection only.
        let hop: Vec<String> = self
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("connection"))
            .flat_map(|(_, v)| v.split(|b| *b == b','))
            .map(|t| String::from_utf8_lossy(t.trim_ascii()).to_ascii_lowercase())
            // These frame the body.
            .filter(|t| t != "content-length" && t != "transfer-encoding")
            .collect();
        for (name, value) in &self.headers {
            let lower = name.to_ascii_lowercase();
            if matches!(lower.as_str(), "host" | "connection" | "keep-alive")
                || lower.starts_with("proxy-")
                || hop.contains(&lower)
            {
                continue;
            }
            head.extend_from_slice(name.as_bytes());
            head.extend_from_slice(b": ");
            head.extend_from_slice(value);
            head.extend_from_slice(b"\r\n");
        }
        head.extend_from_slice(b"Connection: close\r\n\r\n");
        head
    }
}

/// The lines of `text`. A CR or LF that is not part of a line end stays in
/// its line, where it is refused as a control character.
fn split_crlf(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = Some(text);
    std::iter::from_fn(move || {
        let text = rest?;
        match text.windows(2).position(|w| w == b"\r\n") {
            Some(at) => {
                rest = Some(&text[at + 2..]);
                Some(&text[..at])
            }
            None => {
                rest = None;
                Some(text)
            }
        }
    })
}

/// The status code of a reply head.
pub(super) fn status(head: &[u8]) -> Option<u16> {
    let line = std::str::from_utf8(split_crlf(head).next()?).ok()?;
    let mut parts = line.split(' ');
    if !matches!(parts.next()?, "HTTP/1.1" | "HTTP/1.0") {
        return None;
    }
    let code = parts.next()?;
    (code.len() == 3).then(|| code.parse().ok()).flatten()
}

/// A complete reply with a text body; the connection is closed after it.
pub(super) fn reply(status: &str, extra: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}\n",
        body.len() + 1
    )
    .into_bytes()
}
