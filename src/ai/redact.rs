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

const SECRET_KEY_SUBSTRINGS: &[&str] = &[
    "pass", "pwd", "secret", "token", "key", "auth", "cred", "session", "bearer",
];

/// Redacts likely passwords, tokens, URL credentials, query/form/JSON secrets,
/// HTTP auth/cookie/key headers, short/long secret CLI flags, and secret env
/// assignments from `input`.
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

    // 3. HTTP headers (`Authorization: ...`, `Proxy-Authorization: ...`, `Cookie: ...`, `*-Key: ...`, `*-Token: ...`).
    let (next, n) = redact_http_headers(&text);
    text = next;
    record("auth_header", n);

    // 4. JSON secret string properties (`{"password": "SECRET"}`, `{"api_key":"SECRET"}`).
    let (next, n) = redact_json_secrets(&text);
    text = next;
    record("json_secret", n);

    // 5. URL query & form-encoded key=value secrets (`?api_key=SECRET`, `password=SECRET&a=1`).
    let (next, n) = redact_kv_query_and_form(&text);
    text = next;
    record("query_or_form_secret", n);

    // 6. Token-level scan for CLI flags (`-u user:pass`, `-pSECRET`, `-p SECRET`,
    //    `--client-secret SECRET`, `--access-token=SECRET`), env assignments (`DB_PASS=SECRET`,
    //    `MYSQL_PWD=SECRET`), known token prefixes, and JWTs.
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

/// Redacts the ENTIRE value of any `Authorization:`, `Proxy-Authorization:`,
/// `Cookie:`, `Set-Cookie:`, `*-Key:`, `*-Token:`, `*-Secret:`, or `*-Auth:` header,
/// regardless of scheme (`Bearer`, `Basic`, `ApiKey`, `Digest`, raw cookie pairs, etc.).
fn redact_http_headers(input: &str) -> (String, usize) {
    let mut text = input.to_string();
    let mut count = 0usize;

    // 1. Scan for `<Header-Name>: <value>` inside quotes or line boundaries.
    let mut out = String::with_capacity(text.len());
    let mut pos = 0usize;
    let bytes = text.as_bytes();

    while pos < bytes.len() {
        // Potential header start: after start-of-string, quote, or whitespace.
        let at_boundary =
            pos == 0 || matches!(bytes[pos - 1], b' ' | b'\t' | b'\n' | b'\r' | b'\'' | b'"');
        if at_boundary && bytes[pos].is_ascii_alphabetic() {
            let name_start = pos;
            let mut cur = pos;
            while cur < bytes.len()
                && (bytes[cur].is_ascii_alphanumeric() || bytes[cur] == b'-' || bytes[cur] == b'_')
            {
                cur += 1;
            }
            if cur > name_start && cur < bytes.len() && bytes[cur] == b':' {
                let header_name = &text[name_start..cur];
                let lower = header_name.to_ascii_lowercase();
                let is_sensitive_header = matches!(
                    lower.as_str(),
                    "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
                ) || lower.ends_with("-key")
                    || lower.ends_with("-token")
                    || lower.ends_with("-secret")
                    || lower.ends_with("-auth")
                    || lower == "api-key";

                if is_sensitive_header {
                    // Preserve header name + `:` + following spaces.
                    let after_colon = cur + 1;
                    let mut val_start = after_colon;
                    while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
                        val_start += 1;
                    }
                    // Determine header value boundary: if preceded by `'` or `"`, read until matching quote;
                    // otherwise read until newline or quote.
                    let quote_delim =
                        if name_start > 0 && matches!(bytes[name_start - 1], b'\'' | b'"') {
                            Some(bytes[name_start - 1])
                        } else {
                            None
                        };
                    let mut val_end = val_start;
                    while val_end < bytes.len() {
                        let b = bytes[val_end];
                        if let Some(q) = quote_delim {
                            if b == q {
                                break;
                            }
                        } else if matches!(b, b'\r' | b'\n' | b'\'' | b'"') {
                            break;
                        }
                        val_end += 1;
                    }

                    let val = text[val_start..val_end].trim();
                    out.push_str(&text[name_start..val_start]);
                    if !val.is_empty() && !val.starts_with("[REDACTED") {
                        out.push_str("[REDACTED:HEADER]");
                        count += 1;
                    } else {
                        out.push_str(&text[val_start..val_end]);
                    }
                    pos = val_end;
                    continue;
                }
            }
        }

        let ch = text[pos..].chars().next().unwrap();
        out.push(ch);
        pos += ch.len_utf8();
    }
    text = out;

    // 2. Also catch standalone `Bearer <tok>` / `Basic <tok>` / `ApiKey <tok>` even without header name.
    for scheme in ["bearer ", "basic ", "apikey ", "token "] {
        let lower = text.to_ascii_lowercase();
        let mut next = String::with_capacity(text.len());
        let mut idx = 0usize;
        while let Some(rel) = lower[idx..].find(scheme) {
            let start = idx + rel;
            let val_start = start + scheme.len();
            next.push_str(&text[idx..val_start]);

            let rest = &text[val_start..];
            let val_len = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ';' | '\r' | '\n'))
                .unwrap_or(rest.len());
            let val = &rest[..val_len];
            if !val.is_empty() && !val.starts_with("[REDACTED") {
                next.push_str("[REDACTED:AUTH_TOKEN]");
                count += 1;
            } else {
                next.push_str(val);
            }
            idx = val_start + val_len;
        }
        next.push_str(&text[idx..]);
        text = next;
    }

    (text, count)
}

/// Redacts `"<secret_key>": "<value>"` JSON string fields inside command arguments.
fn redact_json_secrets(input: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let bytes = input.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        if bytes[pos] == b'"' {
            let key_open = pos;
            let mut cur = pos + 1;
            while cur < bytes.len() && bytes[cur] != b'"' {
                if bytes[cur] == b'\\' && cur + 1 < bytes.len() {
                    cur += 2;
                    continue;
                }
                cur += 1;
            }
            if cur < bytes.len() && bytes[cur] == b'"' {
                let key_name = &input[key_open + 1..cur];
                let mut after = cur + 1;
                while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                    after += 1;
                }
                if after < bytes.len() && bytes[after] == b':' && is_secret_key_name(key_name) {
                    after += 1;
                    while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                        after += 1;
                    }
                    if after < bytes.len() && bytes[after] == b'"' {
                        let val_open = after;
                        let mut val_end = val_open + 1;
                        while val_end < bytes.len() && bytes[val_end] != b'"' {
                            if bytes[val_end] == b'\\' && val_end + 1 < bytes.len() {
                                val_end += 2;
                                continue;
                            }
                            val_end += 1;
                        }
                        if val_end < bytes.len() && bytes[val_end] == b'"' {
                            let val = &input[val_open + 1..val_end];
                            out.push_str(&input[key_open..=val_open]);
                            if !val.is_empty() && !val.starts_with("[REDACTED") {
                                out.push_str("[REDACTED:SECRET]");
                                count += 1;
                            } else {
                                out.push_str(val);
                            }
                            out.push('"');
                            pos = val_end + 1;
                            continue;
                        }
                    }
                }
            }
        }
        let ch = input[pos..].chars().next().unwrap();
        out.push(ch);
        pos += ch.len_utf8();
    }

    (out, count)
}

/// Redacts URL query parameters (`?api_key=SECRET&...`) and form-encoded bodies (`password=SECRET&...`).
fn redact_kv_query_and_form(input: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let bytes = input.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        // Trigger after `?`, `&`, `'`, `"`, or whitespace for `<key>=<value>` patterns.
        let at_kv_start = pos == 0
            || matches!(
                bytes[pos - 1],
                b'?' | b'&' | b'\'' | b'"' | b' ' | b'\t' | b';'
            );
        if at_kv_start && (bytes[pos].is_ascii_alphabetic() || bytes[pos] == b'_') {
            let key_start = pos;
            let mut cur = pos;
            while cur < bytes.len()
                && (bytes[cur].is_ascii_alphanumeric() || matches!(bytes[cur], b'_' | b'-' | b'.'))
            {
                cur += 1;
            }
            if cur > key_start && cur < bytes.len() && bytes[cur] == b'=' {
                let key = &input[key_start..cur];
                if is_secret_key_name(key) {
                    let val_start = cur + 1;
                    let mut val_end = val_start;
                    while val_end < bytes.len()
                        && !matches!(
                            bytes[val_end],
                            b'&' | b'#' | b' ' | b'\t' | b'\r' | b'\n' | b'\'' | b'"' | b';' | b'|'
                        )
                    {
                        val_end += 1;
                    }
                    let val = &input[val_start..val_end];
                    out.push_str(&input[key_start..=cur]);
                    if !val.is_empty() && !val.starts_with("[REDACTED") {
                        out.push_str("[REDACTED:SECRET]");
                        count += 1;
                    } else {
                        out.push_str(val);
                    }
                    pos = val_end;
                    continue;
                }
            }
        }
        let ch = input[pos..].chars().next().unwrap();
        out.push(ch);
        pos += ch.len_utf8();
    }

    (out, count)
}

fn redact_word_patterns(input: &str) -> (String, usize, usize, usize) {
    let mut out = String::with_capacity(input.len());
    let mut n_flags = 0usize;
    let mut n_env = 0usize;
    let mut n_tokens = 0usize;
    let mut expect_secret_next: Option<&'static str> = None;
    let mut current_tool: Option<String> = None;
    let mut docker_subcmd_is_login = false;

    let mut pos = 0usize;
    let bytes = input.as_bytes();
    while pos < bytes.len() {
        if bytes[pos].is_ascii_whitespace() {
            out.push(bytes[pos] as char);
            pos += 1;
            continue;
        }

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

        // Reset current tool on shell command separators.
        if matches!(unquoted, "|" | "&&" | "||" | ";") {
            current_tool = None;
            docker_subcmd_is_login = false;
            expect_secret_next = None;
            out.push_str(seg);
            continue;
        }

        // Track active command name for context-sensitive short password flags (`-p` on mysql/sshpass/docker login).
        if current_tool.is_none() && !unquoted.starts_with('-') && !unquoted.contains('=') {
            let base = unquoted
                .rsplit('/')
                .next()
                .unwrap_or(unquoted)
                .to_ascii_lowercase();
            if !matches!(
                base.as_str(),
                "sudo"
                    | "doas"
                    | "pkexec"
                    | "env"
                    | "nohup"
                    | "command"
                    | "exec"
                    | "time"
                    | "timeout"
                    | "nice"
                    | "ionice"
                    | "stdbuf"
                    | "setsid"
            ) {
                current_tool = Some(base);
            }
        } else if matches!(current_tool.as_deref(), Some("docker" | "podman"))
            && !docker_subcmd_is_login
            && unquoted == "login"
        {
            docker_subcmd_is_login = true;
        }

        // Consume value for a prior secret-taking flag.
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

        // Attached `-uuser:pass`
        if unquoted.starts_with("-u") && unquoted.contains(':') {
            out.push_str("-u[REDACTED:PASSWORD]");
            n_flags += 1;
            continue;
        }

        // Attached `-pSECRET` (e.g., `mysql -u root -pSECRET`, `sshpass -pSECRET`, `docker login -pSECRET`)
        let tool_uses_short_p_password =
            matches!(
                current_tool.as_deref(),
                Some("mysql" | "mariadb" | "mysqldump" | "sshpass" | "htpasswd")
            ) || (matches!(current_tool.as_deref(), Some("docker" | "podman"))
                && docker_subcmd_is_login);
        if tool_uses_short_p_password && unquoted.starts_with("-p") && unquoted.len() > 2 {
            out.push_str("-p[REDACTED:PASSWORD]");
            n_flags += 1;
            continue;
        }
        if tool_uses_short_p_password && unquoted == "-p" {
            expect_secret_next = Some("SECRET");
            out.push_str(seg);
            continue;
        }
        if current_tool.as_deref() == Some("redis-cli") && unquoted == "-a" {
            expect_secret_next = Some("SECRET");
            out.push_str(seg);
            continue;
        }
        if unquoted.starts_with("pass:") && unquoted.len() > 5 {
            out.push_str("pass:[REDACTED:PASSWORD]");
            n_flags += 1;
            continue;
        }

        // Inline `--<secret-flag>=VALUE`, `-u=user:pass`, or `SECRET_ENV=value`.
        // Must be checked BEFORE standalone `--<secret-flag>` so `--password=VALUE`
        // does not fall into the separate-value branch.
        if let Some((flag, rhs)) = seg.split_once('=') {
            let flag_clean = trim_quotes(flag);
            let flag_lower = flag_clean.to_ascii_lowercase();
            let rhs_clean = trim_quotes(rhs);
            if is_secret_long_flag(&flag_lower) && !rhs_clean.starts_with("[REDACTED") {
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

        // Detect flags whose next token holds a secret.
        if matches!(unquoted, "-u" | "--user") {
            expect_secret_next = Some("USER_PASS");
            out.push_str(seg);
            continue;
        }
        if is_secret_long_flag(unquoted) {
            expect_secret_next = Some("SECRET");
            out.push_str(seg);
            continue;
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

fn is_secret_key_name(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    if lower.is_empty()
        || matches!(
            lower.as_str(),
            "pwd" | "oldpwd" | "public_key" | "public-key" | "pubkey" | "ssh_public_key"
        )
    {
        return false;
    }
    SECRET_KEY_SUBSTRINGS.iter().any(|kw| lower.contains(kw))
}

fn is_secret_long_flag(flag: &str) -> bool {
    if flag.contains('=') {
        return false;
    }
    let lower = flag.to_ascii_lowercase();
    if let Some(name) = lower.strip_prefix("--") {
        if matches!(name, "public-key" | "pubkey") {
            return false;
        }
        return SECRET_KEY_SUBSTRINGS.iter().any(|kw| name.contains(kw));
    }
    false
}

fn is_secret_assignment_key(key: &str) -> bool {
    if key.is_empty() || key.starts_with('-') {
        return false;
    }
    if !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    is_secret_key_name(key)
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
