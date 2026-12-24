//! A minimal HTTP/1.1 client over a Unix socket.
//!
//! One connection per request, and every part of the answer is bounded: the
//! head by [`MAX_HEAD`], the body by the caller's limit, and the whole
//! exchange by a deadline. Anything the parser does not understand is an
//! error, never a guess.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::error::Error;

/// Longest status line plus headers accepted.
const MAX_HEAD: usize = 16 * 1024;

/// Longest chunk-size line accepted (extensions included).
const MAX_CHUNK_LINE: usize = 256;

/// A complete HTTP answer.
#[derive(Debug)]
pub struct Response {
    /// Status code.
    pub status: u16,
    /// Header names (lowercase) and values, in order.
    headers: Vec<(String, String)>,
    /// The decoded body.
    pub body: Vec<u8>,
}

impl Response {
    /// The value of header `name` (lowercase), if present.
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// Sends requests to one Unix socket.
#[derive(Debug, Clone)]
pub struct Client {
    socket: PathBuf,
}

/// The connection with an absolute deadline: each read and write gets only
/// the time that is left, so an answer that trickles in cannot outlast it.
struct Timed {
    stream: UnixStream,
    deadline: Instant,
}

impl Timed {
    fn left(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        self.stream.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        self.stream.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl Client {
    /// A client for the server at `socket`.
    pub fn new(socket: PathBuf) -> Self {
        Self { socket }
    }

    /// Send one request and read the whole answer.
    ///
    /// `path` must already be encoded. A body longer than `limit` bytes is
    /// an error.
    pub fn request(
        &self,
        method: &str,
        path: &str,
        json: Option<&[u8]>,
        limit: usize,
        timeout: Duration,
    ) -> Result<Response, Error> {
        debug_assert!(path.starts_with('/') && path.bytes().all(|b| b.is_ascii_graphic()));
        let unreachable = |e: io::Error| Error::Unreachable {
            socket: self.socket.clone(),
            reason: match e.kind() {
                // What a socket timeout reports as depends on the platform.
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
                    format!("no complete answer within {} s", timeout.as_secs())
                }
                _ => e.to_string(),
            },
        };
        let mut conn = Timed {
            stream: UnixStream::connect(&self.socket).map_err(unreachable)?,
            deadline: Instant::now() + timeout,
        };
        let mut request =
            format!("{method} {path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n");
        if let Some(body) = json {
            request.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            ));
        } else if method == "POST" {
            request.push_str("Content-Length: 0\r\n");
        }
        request.push_str("\r\n");
        let mut bytes = request.into_bytes();
        bytes.extend_from_slice(json.unwrap_or_default());
        conn.write_all(&bytes).map_err(unreachable)?;
        read_response(conn, limit).map_err(|e| match e {
            ReadError::Io(e) => unreachable(e),
            ReadError::Bad(why) => Error::BadResponse(why),
        })
    }
}

/// Why an answer could not be read.
#[derive(Debug)]
enum ReadError {
    Io(io::Error),
    Bad(String),
}

impl From<io::Error> for ReadError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

fn bad<T>(why: impl Into<String>) -> Result<T, ReadError> {
    Err(ReadError::Bad(why.into()))
}

/// Bytes received and not consumed yet.
struct Input<R> {
    inner: R,
    buf: Vec<u8>,
}

impl<R: Read> Input<R> {
    /// Receive more bytes; `false` at the end of the stream.
    fn fill(&mut self) -> io::Result<bool> {
        let mut chunk = [0u8; 16 * 1024];
        loop {
            match self.inner.read(&mut chunk) {
                Ok(n) => {
                    self.buf.extend_from_slice(&chunk[..n]);
                    return Ok(n > 0);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// Everything up to and including `end`, which must appear within `max`
    /// bytes; returned without `end`.
    fn until(&mut self, end: &[u8], max: usize, what: &str) -> Result<Vec<u8>, ReadError> {
        // Where the search starts: earlier positions were seen already.
        let mut from = 0;
        loop {
            let found = self.buf[from..].windows(end.len()).position(|w| w == end);
            if let Some(at) = found.map(|at| from + at) {
                if at > max {
                    return bad(format!("{what} longer than {max} bytes"));
                }
                let mut head: Vec<u8> = self.buf.drain(..at + end.len()).collect();
                head.truncate(at);
                return Ok(head);
            }
            if self.buf.len() >= max + end.len() {
                return bad(format!("{what} longer than {max} bytes"));
            }
            from = (self.buf.len() + 1).saturating_sub(end.len());
            if !self.fill()? {
                return bad(format!("the connection closed inside {what}"));
            }
        }
    }

    /// Move exactly `n` bytes to `out`.
    fn exact(&mut self, mut n: usize, out: &mut Vec<u8>) -> Result<(), ReadError> {
        loop {
            let take = n.min(self.buf.len());
            out.extend(self.buf.drain(..take));
            n -= take;
            if n == 0 {
                return Ok(());
            }
            if !self.fill()? {
                return bad("the connection closed inside the body");
            }
        }
    }
}

fn read_response(stream: impl Read, limit: usize) -> Result<Response, ReadError> {
    let mut input = Input {
        inner: stream,
        buf: Vec::new(),
    };
    let head = input.until(b"\r\n\r\n", MAX_HEAD, "the response head")?;
    let (status, headers) = parse_head(&head)?;
    let mut body = Vec::new();
    let too_long = || bad(format!("a body longer than {limit} bytes"));

    let lengths: Vec<&str> = headers
        .iter()
        .filter(|(n, _)| n == "content-length")
        .map(|(_, v)| v.as_str())
        .collect();
    let encoding = header(&headers, "transfer-encoding");
    if matches!(status, 204 | 304) {
        // These statuses never carry a body.
    } else if let Some(encoding) = encoding {
        if !encoding.eq_ignore_ascii_case("chunked") || !lengths.is_empty() {
            return bad(format!("unsupported transfer encoding {encoding:?}"));
        }
        loop {
            let line = input.until(b"\r\n", MAX_CHUNK_LINE, "a chunk size")?;
            let size = std::str::from_utf8(&line)
                .ok()
                .and_then(|l| l.split(';').next())
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .and_then(|s| usize::from_str_radix(s, 16).ok());
            let Some(size) = size else {
                return bad("a chunk size that is not a hexadecimal number");
            };
            if size == 0 {
                // Trailers, if any, are not needed: the connection is
                // dropped after this answer.
                break;
            }
            if size > limit - body.len() {
                return too_long();
            }
            input.exact(size, &mut body)?;
            if !input.until(b"\r\n", 0, "a chunk end")?.is_empty() {
                return bad("a chunk that does not end where its size says");
            }
        }
    } else if let [length] = lengths[..] {
        let length = Some(length)
            .filter(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|l| l.parse::<usize>().ok());
        match length {
            None => return bad("an invalid Content-Length"),
            Some(n) if n > limit => return too_long(),
            Some(n) => input.exact(n, &mut body)?,
        }
    } else if !lengths.is_empty() {
        return bad("more than one Content-Length");
    } else {
        // Neither length nor chunks: the body ends with the connection.
        loop {
            body.append(&mut input.buf);
            if body.len() > limit {
                return too_long();
            }
            if !input.fill()? {
                break;
            }
        }
    }
    Ok(Response {
        status,
        headers,
        body,
    })
}

/// A status code and the headers of a response, names in lowercase.
type Head = (u16, Vec<(String, String)>);

fn parse_head(head: &[u8]) -> Result<Head, ReadError> {
    let Ok(text) = std::str::from_utf8(head) else {
        return bad("a response head that is not UTF-8");
    };
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.strip_prefix("HTTP/1.1 ").or(l.strip_prefix("HTTP/1.0 ")))
        .and_then(|l| l.get(..3))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|s| (200..600).contains(s));
    let Some(status) = status else {
        return bad("no valid HTTP status line");
    };
    let mut headers = Vec::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return bad("a header line without a colon");
        };
        headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
    }
    Ok((status, headers))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gives out one byte per read, so every split point is exercised.
    struct OneByte<'a>(&'a [u8]);

    impl Read for OneByte<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.0.len().min(1);
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    fn read(raw: &str, limit: usize) -> Result<Response, String> {
        let whole = read_response(raw.as_bytes(), limit);
        let split = read_response(OneByte(raw.as_bytes()), limit);
        let show = |r: Result<Response, ReadError>| {
            r.map_err(|e| match e {
                ReadError::Bad(why) => why,
                ReadError::Io(e) => panic!("{e}"),
            })
        };
        let (whole, split) = (show(whole), show(split));
        assert_eq!(format!("{whole:?}"), format!("{split:?}"));
        whole
    }

    #[test]
    fn reads_bodies_by_length_by_chunks_and_to_the_end() {
        let r = read(
            "HTTP/1.1 200 OK\r\nApi-Version: 1.51\r\nContent-Length: 5\r\n\r\nhelloEXTRA",
            5,
        )
        .unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"hello"[..]));
        assert_eq!(r.header("api-version"), Some("1.51"));

        let r = read(
            "HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n\
             3\r\nabc\r\nA;x=y\r\n0123456789\r\n0\r\n\r\n",
            13,
        )
        .unwrap();
        assert_eq!((r.status, r.body.as_slice()), (201, &b"abc0123456789"[..]));

        let r = read("HTTP/1.0 200 OK\r\n\r\nto the end", 10).unwrap();
        assert_eq!(r.body, b"to the end");

        let r = read("HTTP/1.1 304 Not Modified\r\n\r\n", 0).unwrap();
        assert_eq!((r.status, r.body.len()), (304, 0));
    }

    #[test]
    fn refuses_bodies_over_the_limit() {
        for raw in [
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nabcdef",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n",
            "HTTP/1.1 200 OK\r\n\r\nabcdef",
        ] {
            let e = read(raw, 5).unwrap_err();
            assert!(e.contains("longer than 5 bytes"), "{raw:?}: {e}");
        }
        let head = format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD));
        assert!(read(&head, 5).unwrap_err().contains("response head"));
    }

    #[test]
    fn refuses_malformed_answers() {
        for raw in [
            "",
            "SSH-2.0-OpenSSH\r\n\r\n",
            "HTTP/1.1 abc\r\n\r\n",
            "HTTP/1.1 101 Switching Protocols\r\n\r\n",
            "HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcd\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc",
        ] {
            assert!(read(raw, 100).is_err(), "{raw:?}");
        }
    }

    /// The deadline covers the whole exchange: a server that keeps sending a
    /// little does not extend it, and neither does one that sends nothing.
    #[test]
    fn a_slow_server_does_not_hold_the_plugin() {
        use std::os::unix::net::UnixListener;
        let socket =
            std::env::temp_dir().join(format!("ent-docker-slow-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || {
            for (i, stream) in listener.incoming().flatten().enumerate() {
                std::thread::spawn(move || {
                    let mut stream = stream;
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nX: ");
                    while i > 0 && stream.write_all(b"a").is_ok() {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    std::thread::sleep(Duration::from_secs(30));
                });
            }
        });
        let client = Client::new(socket.clone());
        for _ in 0..2 {
            let start = Instant::now();
            let e = client
                .request("GET", "/x", None, 100, Duration::from_millis(200))
                .unwrap_err()
                .to_string();
            assert!(e.starts_with("ENTANGLE-E0255"), "{e}");
            assert!(e.contains("no complete answer"), "{e}");
            assert!(start.elapsed() < Duration::from_secs(10));
        }
        std::fs::remove_file(&socket).unwrap();
    }
}
