//! Splits a `text/event-stream` response into events.

/// Largest accepted line and event of the response.
pub const MAX_EVENT_BYTES: usize = 64 * 1024;

/// A line or an event is longer than [`MAX_EVENT_BYTES`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct EventTooLong;

/// Works on bytes, because a chunk of the HTTP body can end in the middle of
/// a UTF-8 character or between `\r` and `\n`.
#[derive(Default)]
pub(crate) struct Sse {
    line: Vec<u8>,
    data: Vec<u8>,
    past_first_line: bool,
    skip_lf: bool,
}

impl Sse {
    /// Add one byte. Returns the data of an event when this byte completes
    /// one.
    pub(crate) fn feed(&mut self, byte: u8) -> Result<Option<Vec<u8>>, EventTooLong> {
        let after_cr = std::mem::take(&mut self.skip_lf);
        match byte {
            b'\n' if after_cr => Ok(None),
            b'\n' | b'\r' => {
                self.skip_lf = byte == b'\r';
                self.end_line()
            }
            _ => {
                if self.line.len() == MAX_EVENT_BYTES {
                    return Err(EventTooLong);
                }
                self.line.push(byte);
                Ok(None)
            }
        }
    }

    fn end_line(&mut self) -> Result<Option<Vec<u8>>, EventTooLong> {
        let mut line = self.line.as_slice();
        if !std::mem::replace(&mut self.past_first_line, true) {
            line = line.strip_prefix(b"\xef\xbb\xbf").unwrap_or(line);
        }
        let mut event = None;
        if line.is_empty() {
            let mut data = std::mem::take(&mut self.data);
            data.pop(); // the newline after the last `data` line
            if !data.is_empty() {
                event = Some(data);
            }
        } else if let Some(value) = line.strip_prefix(b"data:") {
            let value = value.strip_prefix(b" ").unwrap_or(value);
            if self.data.len() + value.len() >= MAX_EVENT_BYTES {
                return Err(EventTooLong);
            }
            self.data.extend_from_slice(value);
            self.data.push(b'\n');
        }
        // Other fields and comments carry nothing the adapter uses.
        self.line.clear();
        Ok(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(wire: &str) -> Vec<String> {
        let mut sse = Sse::default();
        wire.bytes()
            .filter_map(|b| sse.feed(b).unwrap())
            .map(|e| String::from_utf8(e).unwrap())
            .collect()
    }

    #[test]
    fn events_are_split_at_empty_lines_with_any_line_ending() {
        for eol in ["\n", "\r\n", "\r"] {
            let wire = [
                "data: a",
                "",
                ": comment",
                "event: x",
                "data:é",
                "data: c",
                "",
                "",
            ]
            .join(eol);
            assert_eq!(events(&wire), ["a", "é\nc"], "{eol:?}");
        }
        assert_eq!(events("\u{feff}data: a\n\n"), ["a"]);
        assert_eq!(events("data:\n\n\n\ndata: a\n\n"), ["a"]);
        assert!(events("data: a\n").is_empty(), "not complete yet");
    }

    #[test]
    fn lines_and_events_have_a_size_limit() {
        let mut sse = Sse::default();
        for _ in 0..MAX_EVENT_BYTES {
            assert_eq!(sse.feed(b'x'), Ok(None));
        }
        assert_eq!(sse.feed(b'x'), Err(EventTooLong));

        // Many short `data` lines without an empty line between them.
        let mut sse = Sse::default();
        let refused = b"data:xxxxxxx\n"
            .iter()
            .cycle()
            .take(2 * MAX_EVENT_BYTES)
            .any(|b| sse.feed(*b).is_err());
        assert!(refused);
        assert!(sse.data.len() <= MAX_EVENT_BYTES);
    }
}
