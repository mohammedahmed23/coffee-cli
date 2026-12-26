//! Deterministic secret and credential redaction prior to optional AI requests.
//!
//! Runs locally before any prompt is serialized for an AI provider. Replaces
//! likely credentials with explicit `[REDACTED:...]` placeholders so secrets
//! do not leave the user's device.

use serde::{Deserialize, Serialize};

/// Result of redacting likely credentials from a shell command string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionResult {
    pub redacted: String,
    pub redaction_count: usize,
    pub categories: Vec<String>,
}

const KNOWN_TOKEN_PREFIXES: &[&str] = &[
    "sk-proj-",
    "sk-ant-",
    "sk_live_",
    "sk_test_",
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "glpat-",
    "AKIA",
    "ASIA",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "AIza",
    "npm_",
    "pypi-",
];

const SECRET_KEY_KEYWORDS: &[&str] = &[
    "PASSWORD",
    "PASSWD",
    "SECRET",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "TOKEN",
    "AUTH",
    "CREDENTIAL",
    "BEARER",
];

/// Redacts likely passwords, tokens, URL credentials, authorization headers,
/// and secret assignments from `input`.
pub fn redact_secrets(input: &str) -> RedactionResult {
    let mut text = input.to_string();
    let mut count = 0usize;
    let mut categories: Vec<String> = Vec::new();

    let mut record = |cat: &str, n: usize| {
        if n > 0 {
            count += n;
            if !categories.iter().any(|c| c == cat) {
                categories.push(cat.to_string());
            }
        }
    };

    // 1. PEM private key blocks.
    let (next, n) = redact_pem_blocks(&text);
    text = next;
    record("private_key", n);

    // 2. Embedded URL credentials (`scheme://user:pass@host`).
    let (next, n) = redact_url_credentials(&text);
    text = next;
    record("url_credentials", n);

    // 3. Authorization / API key headers (`Bearer <token>`, `Basic <b64>`, `X-Api-Key: <val>`).
    let (next, n) = redact_auth_headers(&text);
    text = next;
    record("auth_header", n);

    // 4. Token-level scan for CLI flags (`-u user:pass`, `--password=...`), env assignments,
    //    known token prefixes, and JWTs.
    let (next, n_flags, n_env, n_tokens) = redact_word_patterns(&text);
    text = next;
    record("cli_secret_flag", n_flags);
    record("secret_env_assignment", n_env);
    record("api_token", n_tokens);

    RedactionResult {
        redacted: text,
        redaction_count: count,
        categories,
    }
}

fn redact_pem_blocks(input: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut count = 0;

    while let Some(begin) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..begin]);
        let after_begin = &rest[begin..];
        if let Some(end_marker) = after_begin.find("-----END ") {
            let tail = &after_begin[end_marker..];
            let end_len = tail
                .find("-----")
                .and_then(|first| {
                    tail[first + 5..]
                        .find("-----")
                        .map(|second| first + 5 + second + 5)
                })
                .unwrap_or(tail.len());
            out.push_str("[REDACTED:PRIVATE_KEY]");
            rest = &after_begin[end_marker + end_len..];
            count += 1;
        } else {
            out.push_str("[REDACTED:PRIVATE_KEY]");
            rest = "";
            count += 1;
        }
    }
    out.push_str(rest);
    (out, count)
}

fn redact_url_credentials(input: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    let mut count = 0usize;

    while let Some(rel) = input[pos..].find("://") {
        let scheme_end = pos + rel + 3;
        out.push_str(&input[pos..scheme_end]);

        let rest = &input[scheme_end..];
        let end_of_token = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ';' | '|' | '&'))
            .unwrap_or(rest.len());
        let url_tail = &rest[..end_of_token];
        let authority_end = url_tail.find('/').unwrap_or(url_tail.len());
        let authority = &url_tail[..authority_end];

        if let Some(at_idx) = authority.rfind('@') {
            let userinfo = &authority[..at_idx];
            if !userinfo.is_empty() && !userinfo.contains("[REDACTED") {
                out.push_str("[REDACTED:URL_CREDENTIALS]@");
                out.push_str(&url_tail[at_idx + 1..]);
                pos = scheme_end + end_of_token;
                count += 1;
                continue;
            }
        }
        pos = scheme_end;
    }

    out.push_str(&input[pos..]);
    (out, count)
}

fn redact_auth_headers(input: &str) -> (String, usize) {
    let mut text = input.to_string();
    let mut count = 0usize;

    for scheme in ["bearer ", "basic ", "token "] {
        let lower = text.to_ascii_lowercase();
        let mut out = String::with_capacity(text.len());
        let mut pos = 0usize;
        while let Some(rel) = lower[pos..].find(scheme) {
            let start = pos + rel;
            let val_start = start + scheme.len();
            out.push_str(&text[pos..val_start]);

            let rest = &text[val_start..];
            let val_len = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ';' | '\r' | '\n'))
                .unwrap_or(rest.len());
            let val = &rest[..val_len];
            if !val.is_empty() && !val.starts_with("[REDACTED") {
                out.push_str("[REDACTED:AUTH_TOKEN]");
                count += 1;
            } else {
                out.push_str(val);
            }
            pos = val_start + val_len;
        }
        out.push_str(&text[pos..]);
        text = out;
    }

    // `X-Api-Key: <value>` or `Api-Key: <value>`
    for header in ["x-api-key:", "api-key:"] {
        let lower = text.to_ascii_lowercase();
        let mut out = String::with_capacity(text.len());
        let mut pos = 0usize;
        while let Some(rel) = lower[pos..].find(header) {
            let start = pos + rel;
            let after_colon = start + header.len();
            let ws_len = text[after_colon..]
                .chars()
                .take_while(|c| *c == ' ' || *c == '\t')
                .map(char::len_utf8)
                .sum::<usize>();
            let val_start = after_colon + ws_len;
            out.push_str(&text[pos..val_start]);

            let rest = &text[val_start..];
            let val_len = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ';'))
                .unwrap_or(rest.len());
            let val = &rest[..val_len];
            if !val.is_empty() && !val.starts_with("[REDACTED") {
                out.push_str("[REDACTED:API_KEY]");
                count += 1;
            } else {
                out.push_str(val);
            }
            pos = val_start + val_len;
        }
        out.push_str(&text[pos..]);
        text = out;
    }

    (text, count)
}

fn redact_word_patterns(input: &str) -> (String, usize, usize, usize) {
    let mut out = String::with_capacity(input.len());
    let mut n_flags = 0usize;
    let mut n_env = 0usize;
    let mut n_tokens = 0usize;
    let mut expect_secret_next: Option<&'static str> = None;

    let mut pos = 0usize;
    let bytes = input.as_bytes();
    while pos < bytes.len() {
        // Copy whitespace verbatim.
        if bytes[pos].is_ascii_whitespace() {
            out.push(bytes[pos] as char);
            pos += 1;
            continue;
        }

        // Read next non-whitespace segment (preserving quotes inside segment).
        let start = pos;
        let mut in_single = false;
        let mut in_double = false;
        while pos < bytes.len() {
            let b = bytes[pos];
            if b == b'\\' && !in_single && pos + 1 < bytes.len() {
                pos += 2;
                continue;
            }
            if b == b'\'' && !in_double {
                in_single = !in_single;
                pos += 1;
                continue;
            }
            if b == b'"' && !in_single {
                in_double = !in_double;
                pos += 1;
                continue;
            }
            if !in_single && !in_double && b.is_ascii_whitespace() {
                break;
            }
            pos += 1;
        }
        let seg = &input[start..pos];
        let unquoted = trim_quotes(seg);

        // If previous flag expected a secret argument (`-u`, `--password`, `--token`, `--api-key`).
        if let Some(kind) = expect_secret_next.take() {
            if !unquoted.starts_with("[REDACTED") {
                if kind == "USER_PASS" {
                    if let Some((user, _pass)) = unquoted.split_once(':') {
                        use std::fmt::Write;
                        let _ = write!(out, "{user}:[REDACTED:PASSWORD]");
                        n_flags += 1;
                        continue;
                    }
                } else {
                    out.push_str("[REDACTED:SECRET]");
                    n_flags += 1;
                    continue;
                }
            }
        }

        if unquoted.starts_with("-u") && unquoted.contains(':') {
            out.push_str("-u[REDACTED:PASSWORD]");
            n_flags += 1;
            continue;
        }

        // Detect flags whose next token holds a secret.
        if matches!(unquoted, "-u" | "--user") {
            expect_secret_next = Some("USER_PASS");
            out.push_str(seg);
            continue;
        }
        if matches!(
            unquoted,
            "--password" | "--passwd" | "--token" | "--api-key" | "--secret"
        ) {
            expect_secret_next = Some("SECRET");
            out.push_str(seg);
            continue;
        }

        // Inline `--password=VALUE`, `--token=VALUE`, `--api-key=VALUE`, `-u=user:pass`.
        if let Some((flag, rhs)) = seg.split_once('=') {
            let flag_clean = trim_quotes(flag);
            let flag_lower = flag_clean.to_ascii_lowercase();
            let rhs_clean = trim_quotes(rhs);
            if matches!(
                flag_lower.as_str(),
                "--password" | "--passwd" | "--token" | "--api-key" | "--secret"
            ) && !rhs_clean.starts_with("[REDACTED")
            {
                out.push_str(flag);
                out.push_str("=[REDACTED:SECRET]");
                n_flags += 1;
                continue;
            }
            if matches!(flag_lower.as_str(), "-u" | "--user") && rhs_clean.contains(':') {
                if let Some((user, _)) = rhs_clean.split_once(':') {
                    out.push_str(flag);
                    out.push('=');
                    out.push_str(user);
                    out.push_str(":[REDACTED:PASSWORD]");
                    n_flags += 1;
                    continue;
                }
            }

            // Environment variable assignment `SECRET_NAME=value`
            if is_secret_assignment_key(flag_clean)
                && !rhs_clean.is_empty()
                && !rhs_clean.starts_with("[REDACTED")
            {
                out.push_str(flag);
                out.push_str("=[REDACTED:SECRET]");
                n_env += 1;
                continue;
            }
        }

        // Known secret token prefixes or JWTs anywhere in the token.
        if looks_like_secret_token(unquoted) {
            let had_single = seg.starts_with('\'') && seg.ends_with('\'');
            let had_double = seg.starts_with('"') && seg.ends_with('"');
            if had_single {
                out.push_str("'[REDACTED:TOKEN]'");
            } else if had_double {
                out.push_str("\"[REDACTED:TOKEN]\"");
            } else {
                out.push_str("[REDACTED:TOKEN]");
            }
            n_tokens += 1;
            continue;
        }

        out.push_str(seg);
    }

    (out, n_flags, n_env, n_tokens)
}

fn trim_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('\'') && s.ends_with('\'')) || (s.starts_with('"') && s.ends_with('"')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn is_secret_assignment_key(key: &str) -> bool {
    if key.is_empty() || key.starts_with('-') {
        return false;
    }
    if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    let upper = key.to_ascii_uppercase();
    SECRET_KEY_KEYWORDS.iter().any(|kw| upper.contains(kw))
}

fn looks_like_secret_token(val: &str) -> bool {
    if val.starts_with("[REDACTED") || val.starts_with('$') {
        return false;
    }
    if KNOWN_TOKEN_PREFIXES
        .iter()
        .any(|p| val.contains(p) && val.len() >= p.len() + 10)
    {
        return true;
    }
    // JWT format: three base64url segments starting with `eyJ`.
    if val.starts_with("eyJ") && val.len() >= 30 && val.matches('.').count() == 2 {
        return true;
    }
    false
}
