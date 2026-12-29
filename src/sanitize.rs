//! Terminal output sanitization for untrusted strings.
//!
//! Command text, filenames, environment values, JSON fields, and optional AI
//! responses must never inject raw ANSI escape sequences, C0/C1 control
//! characters, Unicode bidirectional override characters, or invisible
//! zero-width/tag spoofing characters into the user's terminal.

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

/// Returns `true` if `ch` is an invisible formatting, zero-width, line/paragraph
/// separator, or Unicode Tag character that can hide or spoof text visually.
#[inline]
pub fn is_invisible_spoof_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{2060}'..='\u{2064}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Returns `true` if `ch` is a suspicious control, bidi, or invisible character
/// that should be escaped before terminal display.
#[inline]
pub fn is_dangerous_char(ch: char, allow_newline: bool) -> bool {
    if ch == '\n' && allow_newline {
        return false;
    }
    if is_bidi_control(ch) || is_invisible_spoof_char(ch) {
        return true;
    }
    ch == '\x1b' || ch == '\u{007F}' || ('\u{0080}'..='\u{009F}').contains(&ch) || ch.is_control()
}

/// Returns `true` if the string contains terminal escape sequences, control
/// characters (other than ordinary space/tab/newline), bidirectional override
/// characters, or invisible zero-width/tag characters.
pub fn contains_suspicious_controls(input: &str) -> bool {
    input.chars().any(|ch| {
        if is_bidi_control(ch) || is_invisible_spoof_char(ch) {
            return true;
        }
        if ch == '\x1b' || ch == '\u{007F}' || ('\u{0080}'..='\u{009F}').contains(&ch) {
            return true;
        }
        ch.is_control() && !matches!(ch, '\n' | '\t')
    })
}

/// Returns `true` if a URL or `user@host` authority contains non-ASCII letters
/// (which can be used for IDN homograph / look-alike domain spoofing).
pub fn url_has_non_ascii_host(val: &str) -> bool {
    let authority = if let Some(idx) = val.find("://") {
        let rest = &val[idx + 3..];
        let auth = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        auth.rsplit('@').next().unwrap_or(auth)
    } else {
        return false;
    };
    let host = authority.split(':').next().unwrap_or(authority);
    !host.is_empty() && !host.is_ascii()
}

/// Sanitizes an untrusted string for single-line terminal display.
///
/// Escapes ANSI/ESC bytes, C0/C1 control characters, newlines, carriage
/// returns, tabs, DEL, Unicode bidirectional override characters, and invisible
/// zero-width/tag characters into safe ASCII escape notation.
pub fn sanitize_inline(input: &str) -> String {
    sanitize_inner(input, false)
}

/// Sanitizes an untrusted string for multi-line terminal display.
///
/// Preserves literal `\n` line breaks while escaping ESC, carriage returns,
/// other C0/C1 control characters, Unicode bidirectional control chars, and
/// invisible zero-width/tag characters.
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
            c if is_bidi_control(c) || is_invisible_spoof_char(c) => {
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
    fn escapes_c1_csi_bidi_and_invisible_characters() {
        let malicious = "echo \u{009B}31m \u{202E}txt.exe \u{200B}\u{FEFF}\u{00AD}\u{E0001}";
        let clean = sanitize_inline(malicious);
        assert!(!clean.contains('\u{009B}'));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains('\u{200B}'));
        assert!(!clean.contains('\u{FEFF}'));
        assert!(!clean.contains('\u{00AD}'));
        assert!(!clean.contains('\u{E0001}'));
        assert!(clean.contains("\\x9b"));
        assert!(clean.contains("\\u{202E}"));
        assert!(clean.contains("\\u{200B}"));
        assert!(clean.contains("\\u{E0001}"));
        assert!(contains_suspicious_controls(malicious));
    }

    #[test]
    fn detects_non_ascii_url_hostnames() {
        assert!(url_has_non_ascii_host(
            "https://g\u{043E}ogle.com/install.sh"
        ));
        assert!(!url_has_non_ascii_host(
            "https://example.com/install.sh?q=caf\u{00E9}"
        ));
    }

    #[test]
    fn preserves_plain_text_and_optional_newlines() {
        let safe = "line one\nline two";
        assert!(!contains_suspicious_controls(safe));
        assert_eq!(sanitize_multiline(safe), "line one\nline two");
        assert_eq!(sanitize_inline(safe), "line one\\nline two");
    }
}
