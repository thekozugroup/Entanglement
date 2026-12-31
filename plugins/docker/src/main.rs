//! `docker` — a tier-5 native Entanglement plugin that manages containers
//! through a small fixed set of operations. See `lib.rs` and README.md.
//!
//! The host speaks length-prefixed frames over stdin/stdout:
//!
//! ```text
//! request  (stdin):  u32 big-endian length | input bytes
//! response (stdout): u32 big-endian length | tag | body
//!                    tag 0 = ok (body = output), tag 1 = err (body = UTF-8 message)
//! ```

use std::io::{self, Read, Write};

use entangle_docker::error::Error;
use entangle_docker::{handle, Context, MAX_REQUEST_BYTES};

/// The next request, `None` at the end of input. One byte more than the
/// largest accepted request is kept, so that `handle` reports the size
/// error; the rest of a longer request is read and dropped.
fn read_request(input: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    match input.read_exact(&mut header) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u64::from(u32::from_be_bytes(header));
    let keep = len.min(MAX_REQUEST_BYTES as u64 + 1);
    let mut body = Vec::new();
    input.by_ref().take(keep).read_to_end(&mut body)?;
    let dropped = io::copy(&mut input.by_ref().take(len - keep), &mut io::sink())?;
    if body.len() as u64 + dropped != len {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(Some(body))
}

fn write_response(out: &mut impl Write, tag: u8, body: &[u8]) -> io::Result<()> {
    let len = u32::try_from(body.len() + 1)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "response too large"))?;
    out.write_all(&len.to_be_bytes())?;
    out.write_all(&[tag])?;
    out.write_all(body)?;
    out.flush()
}

fn main() {
    let (mut input, mut out) = (io::stdin().lock(), io::stdout().lock());
    let context = Context::from_env();
    loop {
        let request = match read_request(&mut input) {
            Ok(Some(r)) => r,
            Ok(None) => return,
            Err(e) => {
                eprintln!("docker: bad request frame: {e}");
                std::process::exit(2);
            }
        };
        let report = |e: &Error| {
            eprintln!("docker: {}", e.log_line());
            e.to_string()
        };
        let answer = match &context {
            Ok(cx) => handle(cx, &request).map_err(|e| report(&e)),
            Err(e) => Err(report(e)),
        };
        let written = match answer {
            Ok(output) => write_response(&mut out, 0, &output),
            Err(text) => write_response(&mut out, 1, text.as_bytes()),
        };
        if written.is_err() {
            return;
        }
    }
}
