//! Cleaning of untrusted text before it is shown.
//!
//! Text from a package, a plugin or a peer ends up in questions, logs and
//! error messages. A terminal acts on control characters in it, and invisible
//! or bidirectional characters can make it look like something else.

/// `text` without the characters that change how the text around them looks,
/// or that are not visible at all:
///
/// - control characters (`Cc`), so also line breaks, tabs and the escape
///   character that starts terminal sequences, and the line and paragraph
///   separators U+2028 and U+2029;
/// - the bidirectional marks U+061C, U+200E, U+200F, U+202A–202E and
///   U+2066–2069;
/// - zero-width characters: everything Unicode lists as
///   `Default_Ignorable_Code_Point` (a renderer shows nothing for it, for
///   example zero-width spaces and joiners, U+FEFF, the soft hyphen,
///   variation selectors and tag characters), and the interlinear annotation
///   marks U+FFF9–FFFB.
///
/// The characters are removed, not replaced, so two lines become one: clean
/// each line for itself to keep line breaks. Emoji that are joined with
/// U+200D fall apart into their parts.
///
/// Not covered: letters that only look like others, stacked combining marks,
/// quotation marks in the text, and its length. The caller limits the length
/// after cleaning.
pub fn clean_text(text: &str) -> String {
    text.chars().filter(|c| !is_hidden(*c)).collect()
}

/// [`clean_text`], cut to at most `max` characters, the last of which is then
/// an ellipsis: for text of another device inside an error message.
pub fn clean_line(text: &str, max: usize) -> String {
    let clean = clean_text(text);
    if clean.chars().count() <= max {
        return clean;
    }
    let kept = clean.chars().take(max.saturating_sub(1));
    kept.chain(std::iter::once('…')).collect()
}

fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            // Line and paragraph separator.
            '\u{2028}' | '\u{2029}'
            // Interlinear annotation.
            | '\u{fff9}'..='\u{fffb}'
            // Default_Ignorable_Code_Point (DerivedCoreProperties.txt),
            // which contains all bidirectional marks.
            | '\u{ad}'
            | '\u{34f}'
            | '\u{61c}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visible_text_is_unchanged() {
        for text in [
            "",
            "Reads the weather from api.example.com.",
            "two  spaces, \"quotes\" and \\ stay",
            "Grüße, Überweisung 5 €",
            "日本語のテキスト",
            "한국어",
            "שלום עולם",
            "e\u{301}",
            "🙂",
            "no\u{a0}break",
        ] {
            assert_eq!(clean_text(text), text, "{text:?}");
        }
    }

    #[test]
    fn hostile_text_is_cleaned() {
        for (text, want) in [
            ("a\nb", "ab"),
            ("a\r\nAllow? yes\tb", "aAllow? yesb"),
            ("\u{1b}[2J\u{1b}[31mred\u{7}", "[2J[31mred"),
            ("nul\0 del\u{7f} c1\u{9b}31m", "nul del c131m"),
            ("a\u{85}b\u{2028}c\u{2029}d", "abcd"),
            // Shown as "exe.txt" by a bidirectional renderer.
            ("\u{202e}txt.exe\u{202c}", "txt.exe"),
            ("\u{2067}x\u{2069}\u{61c}y\u{200e}\u{200f}", "xy"),
            ("a\u{200b}p\u{200c}i\u{200d}.\u{2060}x\u{feff}", "api.x"),
            // Tag characters carry hidden ASCII.
            ("ok\u{e0001}\u{e0069}\u{e0067}\u{e007f}", "ok"),
            ("a\u{ad}b\u{fe0f}c\u{e0100}d\u{3164}e", "abcde"),
            ("\u{fff9}a\u{fffa}b\u{fffb}", "ab"),
            ("\u{200b}\n\u{202e}", ""),
        ] {
            assert_eq!(clean_text(text), want, "{text:?}");
        }
    }

    #[test]
    fn a_long_line_is_cut_after_cleaning() {
        assert_eq!(clean_line("\u{1b}abc", 3), "abc");
        assert_eq!(clean_line("ab\u{7}cd", 3), "ab…");
        assert_eq!(clean_line("ééé", 3), "ééé");
        assert_eq!(clean_line("éééé", 3), "éé…");
    }

    /// Every character that the design names is removed, each one alone, and
    /// the characters next to the ranges stay.
    #[test]
    fn named_ranges_are_complete() {
        let named = ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain(['\u{61c}', '\u{200e}', '\u{200f}', '\u{feff}'])
            .chain('\u{200b}'..='\u{200d}')
            .chain('\u{2028}'..='\u{202e}')
            .chain('\u{2060}'..='\u{2064}')
            .chain('\u{2066}'..='\u{2069}');
        for c in named {
            assert_eq!(clean_text(&format!("a{c}b")), "ab", "U+{:04X}", c as u32);
        }
        for c in [
            ' ', '~', '\u{a0}', '\u{61b}', '\u{61d}', '\u{200a}', '\u{2010}', '\u{2027}',
            '\u{202f}', '\u{205f}', '\u{2070}', '\u{fffc}', '\u{fffd}',
        ] {
            assert_eq!(
                clean_text(&c.to_string()),
                c.to_string(),
                "{:04X}",
                c as u32
            );
        }
    }
}
