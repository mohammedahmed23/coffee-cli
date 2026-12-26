//! Terminal output sanitization for untrusted strings.
//!
//! Command text, filenames, environment values, and optional AI responses must
//! never inject raw ANSI escape sequences, C0/C1 control characters, or Unicode
//! bidirectional override characters into the user's terminal.

/// Returns `true` if `ch` is a Unicode bidirectional control character that
/// could visually disguise command text (Trojan Source / spoofing).
#[inline]
pub fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// Returns `true` if the string contains terminal escape sequences, control
/// characters (other than ordinary space/tab/newline), or bidirectional
/// override characters.
pub fn contains_suspicious_controls(input: &str) -> bool {
    input.chars().any(|ch| {
        if is_bidi_control(ch) {
            return true;
        }
        if ch == '\x1b' || ch == '\u{007F}' || ('\u{0080}'..='\u{009F}').contains(&ch) {
            return true;
        }
        ch.is_control() && !matches!(ch, '\n' | '\t')
    })
}

/// Sanitizes an untrusted string for single-line terminal display.
///
/// Escapes ANSI/ESC bytes, C0/C1 control characters, newlines, carriage
/// returns, tabs, DEL, and Unicode bidirectional override characters into
/// safe ASCII escape notation.
pub fn sanitize_inline(input: &str) -> String {
    sanitize_inner(input, false)
}

/// Sanitizes an untrusted string for multi-line terminal display.
///
/// Preserves literal `\n` line breaks while escaping ESC, carriage returns,
/// other C0/C1 control characters, and Unicode bidirectional control chars.
pub fn sanitize_multiline(input: &str) -> String {
    sanitize_inner(input, true)
}

fn sanitize_inner(input: &str, allow_newlines: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\n' if allow_newlines => out.push('\n'),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' if allow_newlines => out.push_str("    "),
            '\t' => out.push_str("\\t"),
            '\x1b' => out.push_str("\\x1b"),
            '\x07' => out.push_str("\\x07"),
            '\x08' => out.push_str("\\x08"),
            '\0' => out.push_str("\\0"),
            c if is_bidi_control(c) => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{{{:04X}}}", c as u32);
            }
            c if c.is_control() || ('\u{0080}'..='\u{009F}').contains(&c) => {
                use std::fmt::Write;
                let code = c as u32;
                if code <= 0xFF {
                    let _ = write!(out, "\\x{code:02x}");
                } else {
                    let _ = write!(out, "\\u{{{code:04X}}}");
                }
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_ansi_csi_and_osc_sequences() {
        let malicious = "ls \x1b[31mred\x1b[0m \x1b]2;pwned\x07";
        let clean = sanitize_inline(malicious);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\x07'));
        assert!(clean.contains("\\x1b[31m"));
        assert!(contains_suspicious_controls(malicious));
    }

    #[test]
    fn escapes_c1_csi_and_bidi_overrides() {
        let malicious = "echo \u{009B}31m \u{202E}txt.exe";
        let clean = sanitize_inline(malicious);
        assert!(!clean.contains('\u{009B}'));
        assert!(!clean.contains('\u{202E}'));
        assert!(clean.contains("\\x9b"));
        assert!(clean.contains("\\u{202E}"));
        assert!(contains_suspicious_controls(malicious));
    }

    #[test]
    fn preserves_plain_text_and_optional_newlines() {
        let safe = "line one\nline two";
        assert!(!contains_suspicious_controls(safe));
        assert_eq!(sanitize_multiline(safe), "line one\nline two");
        assert_eq!(sanitize_inline(safe), "line one\\nline two");
    }
}
