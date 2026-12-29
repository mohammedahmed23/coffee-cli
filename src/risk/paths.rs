//! Lexical path normalization, whole-component path matching, glob matching,
//! bounded brace expansion, and special device/path classification.

use crate::knowledge::basename;

const MAX_BRACE_EXPANSIONS: usize = 32;

const BROAD_DELETION_EXACT: &[&str] = &[
    "/",
    "/*",
    "~",
    "~/*",
    "$HOME",
    "${HOME}",
    "$HOME/*",
    "${HOME}/*",
    ".",
    "./*",
    "..",
    "../*",
    "*",
    "/etc",
    "/etc/*",
    "/usr",
    "/usr/*",
    "/var",
    "/var/*",
    "/bin",
    "/bin/*",
    "/sbin",
    "/sbin/*",
    "/lib",
    "/lib/*",
    "/lib64",
    "/lib64/*",
    "/boot",
    "/boot/*",
    "/dev",
    "/dev/*",
    "/proc",
    "/sys",
    "/root",
    "/root/*",
    "/home",
    "/home/*",
    "/Users",
    "/Users/*",
    "/System",
    "/System/*",
    "/Library",
    "/Library/*",
    "/Applications",
    "/Applications/*",
];

const CRITICAL_SYSTEM_ROOTS: &[&str] = &[
    "/etc",
    "/boot",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/System",
    "/Library",
    "/var/spool",
];

const SHELL_STARTUP_FILES: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".profile",
    "/etc/profile",
    "/etc/bash.bashrc",
    "/etc/bashrc",
    "/etc/zshrc",
    "/etc/zprofile",
];

const PERSISTENCE_PATHS: &[&str] = &[
    "/etc/cron",
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/etc/crontab",
    "/var/spool/cron",
    "/etc/systemd/system",
    "/etc/init.d",
    "/etc/rc.local",
    "LaunchAgents",
    "LaunchDaemons",
    "authorized_keys",
];

const SENSITIVE_EXACT_PATHS: &[&str] = &[
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/passwd",
    "/etc/master.passwd",
    "/proc/self/environ",
];

const SENSITIVE_SUFFIXES: &[&str] = &[
    ".ssh/id_rsa",
    ".ssh/id_ed25519",
    ".ssh/id_ecdsa",
    ".ssh/id_dsa",
    ".ssh/authorized_keys",
    ".aws/credentials",
    ".kube/config",
    ".gnupg",
    ".netrc",
    ".npmrc",
    ".pypirc",
];

/// Lexically normalizes a POSIX path (`//` -> `/`, removes `.`, collapses `dir/..`
/// without hitting the filesystem). Preserves leading `~`, `$HOME`, `${HOME}`,
/// and leading `..` on relative paths.
pub fn normalize_path(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }

    let (prefix, rest) = if let Some(after) = raw.strip_prefix('/') {
        ("/", after)
    } else if raw == "~" {
        return "~".to_string();
    } else if let Some(after) = raw.strip_prefix("~/") {
        ("~/", after)
    } else if raw == "$HOME" || raw == "${HOME}" {
        return raw.to_string();
    } else if let Some(after) = raw.strip_prefix("$HOME/") {
        ("$HOME/", after)
    } else if let Some(after) = raw.strip_prefix("${HOME}/") {
        ("${HOME}/", after)
    } else {
        ("", raw)
    };

    let mut stack: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(&last) = stack.last() {
                    if last != ".." {
                        stack.pop();
                        continue;
                    }
                }
                if prefix.is_empty() {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }

    if prefix == "/" {
        if stack.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", stack.join("/"))
        }
    } else if !prefix.is_empty() {
        if stack.is_empty() {
            prefix.trim_end_matches('/').to_string()
        } else {
            format!("{prefix}{}", stack.join("/"))
        }
    } else if stack.is_empty() {
        ".".to_string()
    } else {
        stack.join("/")
    }
}

/// Returns `true` if `path` equals `dir` or is strictly inside `dir` by whole
/// path components (e.g., `/usr/bin` matches `/usr`, whereas `/usrdata` does NOT).
pub fn path_is_under(normalized_path: &str, dir: &str) -> bool {
    let dir = dir.trim_end_matches('/');
    if dir.is_empty() {
        return normalized_path.starts_with('/');
    }
    normalized_path == dir
        || normalized_path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Expands simple shell brace patterns like `/etc/{shadow,hosts}` into up to
/// `MAX_BRACE_EXPANSIONS` normalized candidate paths for static security checks.
pub fn expand_path_candidates(raw: &str) -> Vec<String> {
    let mut work = vec![raw.to_string()];
    let mut rounds = 0;

    while rounds < 4 {
        let mut next = Vec::new();
        let mut expanded_any = false;
        for item in &work {
            if let Some((prefix, options, suffix)) = find_first_brace_group(item) {
                expanded_any = true;
                for opt in options {
                    if next.len() >= MAX_BRACE_EXPANSIONS {
                        break;
                    }
                    next.push(format!("{prefix}{opt}{suffix}"));
                }
            } else if next.len() < MAX_BRACE_EXPANSIONS {
                next.push(item.clone());
            }
        }
        work = next;
        if !expanded_any {
            break;
        }
        rounds += 1;
    }

    work.into_iter().map(|p| normalize_path(&p)).collect()
}

fn find_first_brace_group(s: &str) -> Option<(&str, Vec<&str>, &str)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' && (i == 0 || bytes[i - 1] != b'$') {
            if let Some(close_rel) = s[i + 1..].find('}') {
                let close = i + 1 + close_rel;
                let inner = &s[i + 1..close];
                if inner.contains(',') && !inner.contains('{') {
                    let opts: Vec<&str> = inner.split(',').collect();
                    return Some((&s[..i], opts, &s[close + 1..]));
                }
            }
        }
        i += 1;
    }
    None
}

/// Returns `true` if `pattern` (supporting `*`, `?`, and `[...]` character classes)
/// matches `text` completely.
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_slice(&p, &t, 0)
}

fn glob_match_slice(p: &[char], t: &[char], depth: usize) -> bool {
    if depth > 64 {
        return false;
    }
    if p.is_empty() {
        return t.is_empty();
    }
    match p[0] {
        '*' => {
            // Collapse consecutive `*`
            let mut next_p = 1;
            while next_p < p.len() && p[next_p] == '*' {
                next_p += 1;
            }
            if next_p == p.len() {
                return true;
            }
            for i in 0..=t.len() {
                if glob_match_slice(&p[next_p..], &t[i..], depth + 1) {
                    return true;
                }
            }
            false
        }
        '?' => !t.is_empty() && glob_match_slice(&p[1..], &t[1..], depth + 1),
        '[' => {
            if t.is_empty() {
                return false;
            }
            if let Some(end) = p[1..].iter().position(|&c| c == ']') {
                let class = &p[1..=end];
                if !class.is_empty() && char_in_class(t[0], class) {
                    return glob_match_slice(&p[end + 2..], &t[1..], depth + 1);
                }
                return false;
            }
            t[0] == '[' && glob_match_slice(&p[1..], &t[1..], depth + 1)
        }
        c => !t.is_empty() && t[0] == c && glob_match_slice(&p[1..], &t[1..], depth + 1),
    }
}

fn char_in_class(ch: char, class: &[char]) -> bool {
    let (negated, body) = if matches!(class.first(), Some('!' | '^')) {
        (true, &class[1..])
    } else {
        (false, class)
    };
    let mut matched = false;
    let mut i = 0;
    while i < body.len() {
        if i + 2 < body.len() && body[i + 1] == '-' {
            if ch >= body[i] && ch <= body[i + 2] {
                matched = true;
                break;
            }
            i += 3;
        } else {
            if ch == body[i] {
                matched = true;
                break;
            }
            i += 1;
        }
    }
    if negated {
        !matched
    } else {
        matched
    }
}

fn has_glob_meta(s: &str) -> bool {
    s.contains('*') || s.contains('?') || (s.contains('[') && s.contains(']'))
}

/// Returns `true` if `raw` targets bash's `/dev/tcp/...` or `/dev/udp/...` pseudo-device.
pub fn is_net_pseudo_device(raw: &str) -> bool {
    expand_path_candidates(raw).iter().any(|p| {
        path_is_under(p, "/dev/tcp")
            || path_is_under(p, "/dev/udp")
            || (has_glob_meta(p)
                && (glob_matches(p, "/dev/tcp/1/1") || glob_matches(p, "/dev/udp/1/1")))
    })
}

/// Returns `true` if `raw` targets a broad or critical OS/user root directory
/// (including `~/*`, `/home/*`, `/etc`, `/usr`, `/System`, `/`, etc.), while NOT
/// false-positiving on unrelated paths like `/usrdata`.
pub fn is_broad_deletion_path(raw: &str) -> bool {
    for p in expand_path_candidates(raw) {
        if BROAD_DELETION_EXACT.contains(&p.as_str()) {
            return true;
        }
        if path_is_under(&p, "/etc")
            || path_is_under(&p, "/usr")
            || path_is_under(&p, "/System")
            || path_is_under(&p, "/boot")
            || path_is_under(&p, "/bin")
            || path_is_under(&p, "/sbin")
        {
            return true;
        }
        if has_glob_meta(&p)
            && ["/", "/etc", "/usr", "/home", "/Users", "/System"]
                .iter()
                .any(|crit| glob_matches(&p, crit))
        {
            return true;
        }
    }
    false
}

/// Returns `true` if `raw` is inside a system directory using whole-component matching.
pub fn is_system_path(raw: &str) -> bool {
    expand_path_candidates(raw).iter().any(|p| {
        CRITICAL_SYSTEM_ROOTS
            .iter()
            .any(|root| path_is_under(p, root))
            || (has_glob_meta(p)
                && CRITICAL_SYSTEM_ROOTS
                    .iter()
                    .any(|root| glob_matches(p, &format!("{root}/file"))))
    })
}

/// Returns `true` if `raw` targets a shell startup file (`~/.bashrc`, `/etc/profile`, etc.).
pub fn is_shell_startup_file(raw: &str) -> bool {
    for p in expand_path_candidates(raw) {
        let base = basename(&p);
        for m in SHELL_STARTUP_FILES {
            if m.starts_with('/') {
                if p == *m || (has_glob_meta(&p) && glob_matches(&p, m)) {
                    return true;
                }
            } else if base == *m || (has_glob_meta(base) && glob_matches(base, m)) {
                return true;
            }
        }
    }
    false
}

/// Returns `true` if `raw` targets a persistence location (cron, systemd, `LaunchAgents`, `authorized_keys`).
pub fn is_persistence_path(raw: &str) -> bool {
    for p in expand_path_candidates(raw) {
        for marker in PERSISTENCE_PATHS {
            if marker.starts_with('/') {
                if path_is_under(&p, marker)
                    || (has_glob_meta(&p)
                        && (glob_matches(&p, marker) || glob_matches(&p, &format!("{marker}/job"))))
                {
                    return true;
                }
            } else {
                let base = basename(&p);
                if p.contains(marker)
                    || base == *marker
                    || (has_glob_meta(base) && glob_matches(base, marker))
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Returns `true` if `raw` (or its normalized/brace-expanded/glob-matched form)
/// accesses a sensitive credential or system authentication file.
pub fn is_sensitive_path(raw: &str) -> bool {
    for p in expand_path_candidates(raw) {
        // Exact system sensitive files + glob matches (e.g., `/etc/shad?w`, `/etc//shadow`).
        for exact in SENSITIVE_EXACT_PATHS {
            if p == *exact
                || path_is_under(&p, exact)
                || (has_glob_meta(&p) && glob_matches(&p, exact))
            {
                return true;
            }
        }

        // User home credential paths + glob matches (e.g., `~/.ssh/id_*`, `~/.aws/cred*`).
        for suffix in SENSITIVE_SUFFIXES {
            if p == *suffix
                || p.ends_with(&format!("/{suffix}"))
                || p.contains(&format!("/{suffix}/"))
                || p.starts_with(&format!("{suffix}/"))
            {
                return true;
            }
            if has_glob_meta(&p) {
                let candidates = [
                    format!("~/{suffix}"),
                    format!("/home/user/{suffix}"),
                    format!("/root/{suffix}"),
                    (*suffix).to_string(),
                ];
                if candidates.iter().any(|c| glob_matches(&p, c)) {
                    return true;
                }
            }
        }

        // SSH private key prefixes (`id_rsa`, `id_ed25519`, `id_ecdsa`)
        let base = basename(&p);
        if base.starts_with("id_rsa")
            || base.starts_with("id_ed25519")
            || base.starts_with("id_ecdsa")
            || (has_glob_meta(base)
                && (glob_matches(base, "id_rsa") || glob_matches(base, "id_ed25519")))
        {
            return true;
        }

        // Secret key / certificate extensions
        if has_extension_ci(&p, "pem") || has_extension_ci(&p, "key") || has_extension_ci(&p, "p12")
        {
            return true;
        }
    }
    false
}

/// Returns `true` if `raw` references a `.env` file (e.g., `.env`, `.env.local`, `/app/.env`).
pub fn is_env_file_path(raw: &str) -> bool {
    expand_path_candidates(raw).iter().any(|p| {
        let base = basename(p);
        base == ".env"
            || base.starts_with(".env.")
            || (has_glob_meta(base) && glob_matches(base, ".env"))
    })
}

/// Returns `true` if `raw` is a high-severity sensitive file (shadow, sudoers, SSH private keys, AWS creds).
pub fn is_high_severity_sensitive_path(raw: &str) -> bool {
    for p in expand_path_candidates(raw) {
        let high_exact = [
            "/etc/shadow",
            "/etc/gshadow",
            "/etc/sudoers",
            "/etc/master.passwd",
        ];
        if high_exact
            .iter()
            .any(|e| p == *e || (has_glob_meta(&p) && glob_matches(&p, e)))
        {
            return true;
        }
        let high_markers = [
            "id_rsa",
            "id_ed25519",
            "id_ecdsa",
            "aws/credentials",
            "authorized_keys",
        ];
        if high_markers.iter().any(|m| {
            p.contains(m)
                || (has_glob_meta(&p)
                    && (glob_matches(&p, &format!("~/.ssh/{m}"))
                        || glob_matches(&p, &format!("~/.{m}"))))
        }) {
            return true;
        }
    }
    false
}

fn has_extension_ci(path: &str, ext: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(ext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_slashes_and_dots() {
        assert_eq!(normalize_path("/etc//shadow"), "/etc/shadow");
        assert_eq!(normalize_path("/etc/./shadow"), "/etc/shadow");
        assert_eq!(normalize_path("/etc/foo/../shadow"), "/etc/shadow");
        assert_eq!(normalize_path("~//*"), "~/*");
    }

    #[test]
    fn whole_component_prefix_avoids_usrdata_false_positive() {
        assert!(path_is_under("/usr/bin", "/usr"));
        assert!(path_is_under("/usr", "/usr"));
        assert!(!path_is_under("/usrdata", "/usr"));
        assert!(!is_broad_deletion_path("/usrdata"));
        assert!(is_broad_deletion_path("/usr"));
        assert!(is_broad_deletion_path("~/*"));
        assert!(is_broad_deletion_path("/home/*"));
    }

    #[test]
    fn detects_glob_and_brace_sensitive_paths() {
        assert!(is_sensitive_path("/etc//shadow"));
        assert!(is_sensitive_path("/etc/./shadow"));
        assert!(is_sensitive_path("/etc/shad?w"));
        assert!(is_sensitive_path("/etc/{shadow,hosts}"));
        assert!(is_high_severity_sensitive_path("/etc/shad?w"));
        assert!(is_high_severity_sensitive_path("/etc/{shadow,hosts}"));
    }

    #[test]
    fn detects_dev_tcp_and_udp() {
        assert!(is_net_pseudo_device("/dev/tcp/192.0.2.1/4444"));
        assert!(is_net_pseudo_device("/dev//udp/10.0.0.1/53"));
        assert!(!is_net_pseudo_device("/dev/null"));
    }
}
