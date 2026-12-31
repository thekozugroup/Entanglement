//! Quoting token content in error messages.

/// Upper bound for the length of [`quoted`] text, in bytes. The note about
/// the original length comes on top.
const MAX_QUOTED_BYTES: usize = 160;

/// The start of `text`, on one line and without control characters.
///
/// The holder of a token chooses the content of the blocks it appends, and
/// error messages go to logs, terminals and the remote side. The length of the
/// token is no bound for the length of its printed content, so the bound is
/// applied here.
pub(crate) fn quoted(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let start = out.len();
        match c {
            // `escape_debug` escapes them too, which only makes Datalog harder
            // to read.
            '"' | '\'' => out.push(c),
            _ => out.extend(c.escape_debug()),
        }
        if out.len() > MAX_QUOTED_BYTES {
            out.truncate(start);
            out.push_str(&format!("... ({} bytes)", text.len()));
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_text_stays_readable() {
        assert_eq!(quoted("colour(\"red\");"), "colour(\"red\");");
        assert_eq!(quoted("größe('x')"), "größe('x')");
        let full = "a".repeat(MAX_QUOTED_BYTES);
        assert_eq!(quoted(&full), full);
    }

    #[test]
    fn long_text_is_cut() {
        let long = "a".repeat(MAX_QUOTED_BYTES + 1);
        assert_eq!(
            quoted(&long),
            format!("{}... (161 bytes)", "a".repeat(MAX_QUOTED_BYTES))
        );
        // The bound holds for the escaped form.
        assert!(quoted(&"\u{202e}".repeat(1_000)).len() < MAX_QUOTED_BYTES + 32);
    }

    #[test]
    fn control_and_invisible_characters_are_escaped() {
        assert_eq!(
            quoted("a\nb\r\x1b[2K\u{202e}\\n"),
            "a\\nb\\r\\u{1b}[2K\\u{202e}\\\\n"
        );
    }
}
