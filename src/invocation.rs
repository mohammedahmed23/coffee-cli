//! Shared command-wrapper unwrapping (`resolve_invocation`) and normalized
//! CLI option parsing (`NormalizedArgs`) used by both the explanation engine
//! and the deterministic security risk engine.

use crate::knowledge::schema::{CommandSpec, SubcommandSpec};
use crate::knowledge::{basename, KnowledgeBase};
use crate::parser::ast::{Span, Word};

const MAX_WRAPPER_LAYERS: usize = 32;

/// One unwrapped wrapper layer preceding the real command (e.g., `sudo`, `env`, `nohup`, `xargs`).
#[derive(Debug, Clone)]
pub struct WrapperLayer<'a> {
    pub name: String,
    pub raw_program: String,
    pub words: &'a [Word],
    pub is_privilege: bool,
    pub span: Span,
}

/// An inline `NAME=VALUE` environment override discovered inside a wrapper such as `sudo` or `env`.
#[derive(Debug, Clone)]
pub struct WrapperEnvAssignment<'a> {
    pub name: String,
    pub value: String,
    pub word: &'a Word,
}

/// Result of iteratively unwrapping command-launching wrappers from a word slice.
#[derive(Debug, Clone)]
pub struct ResolvedInvocation<'a> {
    pub wrappers: Vec<WrapperLayer<'a>>,
    pub env_assignments: Vec<WrapperEnvAssignment<'a>>,
    pub via_privilege: bool,
    pub privilege_shell: bool,
    pub via_xargs: bool,
    pub su_inline_script: Option<&'a Word>,
    pub uncertain: bool,
    pub target_words: &'a [Word],
}

/// Iteratively unwraps command-launching wrappers (`sudo`, `doas`, `pkexec`, `su`,
/// `env`, `command`, `exec`, `nohup`, `time`, `timeout`, `nice`, `ionice`,
/// `stdbuf`, `setsid`, `busybox`, `xargs`) up to a bounded depth.
pub fn resolve_invocation(words: &[Word]) -> ResolvedInvocation<'_> {
    let mut wrappers = Vec::new();
    let mut env_assignments = Vec::new();
    let mut via_privilege = false;
    let mut privilege_shell = false;
    let mut via_xargs = false;
    let mut su_inline_script = None;
    let mut uncertain = false;
    let mut slice = words;

    for _ in 0..MAX_WRAPPER_LAYERS {
        let Some(first) = slice.first() else {
            break;
        };
        if first.has_variables() || first.has_command_substitution() {
            break;
        }
        let raw_prog = first.display_value();
        let base = basename(&raw_prog);

        match base {
            "sudo" => {
                via_privilege = true;
                let parsed = unwrap_sudo(slice, &mut env_assignments);
                if parsed.root_shell {
                    privilege_shell = true;
                }
                if parsed.uncertain {
                    uncertain = true;
                }
                if let Some(next_idx) = parsed.next_idx {
                    let layer_words = &slice[..next_idx];
                    let span = span_of_slice(layer_words);
                    wrappers.push(WrapperLayer {
                        name: "sudo".to_string(),
                        raw_program: raw_prog,
                        words: layer_words,
                        is_privilege: true,
                        span,
                    });
                    slice = &slice[next_idx..];
                    continue;
                }
                break;
            }
            "doas" => {
                via_privilege = true;
                let parsed = unwrap_doas(slice);
                if parsed.root_shell {
                    privilege_shell = true;
                }
                if parsed.uncertain {
                    uncertain = true;
                }
                if let Some(next_idx) = parsed.next_idx {
                    let layer_words = &slice[..next_idx];
                    let span = span_of_slice(layer_words);
                    wrappers.push(WrapperLayer {
                        name: "doas".to_string(),
                        raw_program: raw_prog,
                        words: layer_words,
                        is_privilege: true,
                        span,
                    });
                    slice = &slice[next_idx..];
                    continue;
                }
                break;
            }
            "pkexec" => {
                via_privilege = true;
                let parsed = unwrap_pkexec(slice);
                if parsed.uncertain {
                    uncertain = true;
                }
                if let Some(next_idx) = parsed.next_idx {
                    let layer_words = &slice[..next_idx];
                    let span = span_of_slice(layer_words);
                    wrappers.push(WrapperLayer {
                        name: "pkexec".to_string(),
                        raw_program: raw_prog,
                        words: layer_words,
                        is_privilege: true,
                        span,
                    });
                    slice = &slice[next_idx..];
                    continue;
                }
                break;
            }
            "su" => {
                via_privilege = true;
                let (inline_cmd, root_shell, is_uncertain) = inspect_su(slice);
                if root_shell {
                    privilege_shell = true;
                }
                if is_uncertain {
                    uncertain = true;
                }
                su_inline_script = inline_cmd;
                break;
            }
            "env" => {
                let parsed = unwrap_env(slice, &mut env_assignments);
                if parsed.uncertain {
                    uncertain = true;
                }
                if let Some(next_idx) = parsed.next_idx {
                    let layer_words = &slice[..next_idx];
                    let span = span_of_slice(layer_words);
                    wrappers.push(WrapperLayer {
                        name: "env".to_string(),
                        raw_program: raw_prog,
                        words: layer_words,
                        is_privilege: false,
                        span,
                    });
                    slice = &slice[next_idx..];
                    continue;
                }
                break;
            }
            "command" => {
                let parsed = unwrap_command_builtin(slice);
                if parsed.uncertain {
                    uncertain = true;
                }
                if let Some(next_idx) = parsed.next_idx {
                    let layer_words = &slice[..next_idx];
                    let span = span_of_slice(layer_words);
                    wrappers.push(WrapperLayer {
                        name: "command".to_string(),
                        raw_program: raw_prog,
                        words: layer_words,
                        is_privilege: false,
                        span,
                    });
                    slice = &slice[next_idx..];
                    continue;
                }
                break;
            }
            "exec" => {
                let parsed = unwrap_simple_wrapper(slice, &['a'], &[], &['c', 'l'], &[]);
                if parsed.uncertain {
                    uncertain = true;
                }
                if let Some(next_idx) = parsed.next_idx {
                    let layer_words = &slice[..next_idx];
                    let span = span_of_slice(layer_words);
                    wrappers.push(WrapperLayer {
                        name: "exec".to_string(),
                        raw_program: raw_prog,
                        words: layer_words,
                        is_privilege: false,
                        span,
                    });
                    slice = &slice[next_idx..];
                    continue;
                }
                break;
            }
            "nohup" => {
                let parsed = unwrap_simple_wrapper(slice, &[], &[], &[], &[]);
                if parsed.uncertain {
                    uncertain = true;
                }
                if let Some(next_idx) = parsed.next_idx {
                    let layer_words = &slice[..next_idx];
                    let span = span_of_slice(layer_words);
                    wrappers.push(WrapperLayer {
                        name: "nohup".to_string(),
                        raw_program: raw_prog,
                        words: layer_words,
                        is_privilege: false,
                        span,
                    });
                    slice = &slice[next_idx..];
                    continue;
                }
                break;
            }
            "time" => {
                let parsed = unwrap_simple_wrapper(
                    slice,
                    &['f', 'o'],
                    &["format", "output"],
                    &['p', 'v', 'a', 'q'],
                    &["portability", "verbose", "append", "quiet"],
                );
                if parsed.uncertain {
                    uncertain = true;
                }
                if let Some(next_idx) = parsed.next_idx {
                    let layer_words = &slice[..next_idx];
                    let span = span_of_slice(layer_words);
                    wrappers.push(WrapperLayer {
                        name: "time".to_string(),
                        raw_program: raw_prog,
                        words: layer_words,
                        is_privilege: false,
                        span,
                    });
                    slice = &slice[next_idx..];
                    continue;
                }
                break;
            }
            "timeout" => {
                let parsed = unwrap_timeout(slice);
                if parsed.uncertain {
                    uncertain = true;
                }
                if let Some(next_idx) = parsed.next_idx {
                    let layer_words = &slice[..next_idx];
                    let span = span_of_slice(layer_words);
                    wrappers.push(WrapperLayer {
                        name: "timeout".to_string(),
                        raw_program: raw_prog,
                        words: layer_words,
                        is_privilege: false,
                        span,
                    });
                    slice = &slice[next_idx..];
                    continue;
                }
                break;
            }
            "nice" => {
                let parsed = unwrap_nice(slice);
                if parsed.uncertain {
                    uncertain = true;
                }
                if let Some(next_idx) = parsed.next_idx {
                    let layer_words = &slice[..next_idx];
                    let span = span_of_slice(layer_words);
                    wrappers.push(WrapperLayer {
                        name: "nice".to_string(),
                        raw_program: raw_prog,
                        words: layer_words,
                        is_privilege: false,
                        span,
                    });
                    slice = &slice[next_idx..];
                    continue;
                }
                break;
            }
            "ionice" => {
                let parsed = unwrap_simple_wrapper(
                    slice,
                    &['c', 'n'],
                    &["class", "classdata"],
                    &['t'],
                    &["ignore"],
                );
                if parsed.uncertain {
                    uncertain = true;
                }
                if let Some(next_idx) = parsed.next_idx {
                    let layer_words = &slice[..next_idx];
                    let span = span_of_slice(layer_words);
                    wrappers.push(WrapperLayer {
                        name: "ionice".to_string(),
                        raw_program: raw_prog,
                        words: layer_words,
                        is_privilege: false,
                        span,
                    });
                    slice = &slice[next_idx..];
                    continue;
                }
                break;
            }
            "stdbuf" => {
                let parsed = unwrap_simple_wrapper(
                    slice,
                    &['i', 'o', 'e'],
                    &["input", "output", "error"],
                    &[],
                    &[],
                );
                if parsed.uncertain {
                    uncertain = true;
                }
                if let Some(next_idx) = parsed.next_idx {
                    let layer_words = &slice[..next_idx];
                    let span = span_of_slice(layer_words);
                    wrappers.push(WrapperLayer {
                        name: "stdbuf".to_string(),
                        raw_program: raw_prog,
                        words: layer_words,
                        is_privilege: false,
                        span,
                    });
                    slice = &slice[next_idx..];
                    continue;
                }
                break;
            }
            "setsid" => {
                let parsed = unwrap_simple_wrapper(
                    slice,
                    &[],
                    &[],
                    &['c', 'f', 'w'],
                    &["ctty", "fork", "wait"],
                );
                if parsed.uncertain {
                    uncertain = true;
                }
                if let Some(next_idx) = parsed.next_idx {
                    let layer_words = &slice[..next_idx];
                    let span = span_of_slice(layer_words);
                    wrappers.push(WrapperLayer {
                        name: "setsid".to_string(),
                        raw_program: raw_prog,
                        words: layer_words,
                        is_privilege: false,
                        span,
                    });
                    slice = &slice[next_idx..];
                    continue;
                }
                break;
            }
            "busybox" => {
                let parsed = unwrap_busybox(slice);
                if parsed.uncertain {
                    uncertain = true;
                }
                if let Some(next_idx) = parsed.next_idx {
                    let layer_words = &slice[..next_idx];
                    let span = span_of_slice(layer_words);
                    wrappers.push(WrapperLayer {
                        name: "busybox".to_string(),
                        raw_program: raw_prog,
                        words: layer_words,
                        is_privilege: false,
                        span,
                    });
                    slice = &slice[next_idx..];
                    continue;
                }
                break;
            }
            "xargs" => {
                via_xargs = true;
                let parsed = unwrap_simple_wrapper(
                    slice,
                    &['n', 'L', 'P', 'I', 'd', 'E', 's', 'a'],
                    &[
                        "max-args",
                        "max-lines",
                        "max-procs",
                        "replace",
                        "delimiter",
                        "eof",
                        "max-chars",
                        "arg-file",
                    ],
                    &['0', 'r', 't', 'p', 'x', 'o'],
                    &[
                        "null",
                        "no-run-if-empty",
                        "verbose",
                        "interactive",
                        "exit",
                        "open-tty",
                    ],
                );
                if parsed.uncertain {
                    uncertain = true;
                }
                if let Some(next_idx) = parsed.next_idx {
                    let layer_words = &slice[..next_idx];
                    let span = span_of_slice(layer_words);
                    wrappers.push(WrapperLayer {
                        name: "xargs".to_string(),
                        raw_program: raw_prog,
                        words: layer_words,
                        is_privilege: false,
                        span,
                    });
                    slice = &slice[next_idx..];
                    continue;
                }
                break;
            }
            _ => break,
        }
    }

    ResolvedInvocation {
        wrappers,
        env_assignments,
        via_privilege,
        privilege_shell,
        via_xargs,
        su_inline_script,
        uncertain,
        target_words: slice,
    }
}

struct UnwrapOutcome {
    next_idx: Option<usize>,
    root_shell: bool,
    uncertain: bool,
}

fn unwrap_sudo<'a>(
    words: &'a [Word],
    env_out: &mut Vec<WrapperEnvAssignment<'a>>,
) -> UnwrapOutcome {
    const VALUE_SHORT: &[char] = &['u', 'g', 'h', 'p', 'C', 'T', 'r', 't', 'U', 'D', 'R'];
    const VALUE_LONG: &[&str] = &[
        "user",
        "group",
        "host",
        "prompt",
        "close-from",
        "command-timeout",
        "role",
        "type",
        "other-user",
        "chdir",
        "chroot",
        "preserve-env",
    ];
    const BOOL_SHORT: &[char] = &[
        'E', 'H', 'P', 'S', 'A', 'b', 'e', 'i', 'k', 'K', 'l', 'n', 's', 'v', 'V',
    ];
    const BOOL_LONG: &[&str] = &[
        "preserve-env",
        "set-home",
        "preserve-groups",
        "stdin",
        "askpass",
        "background",
        "edit",
        "login",
        "reset-timestamp",
        "remove-timestamp",
        "list",
        "non-interactive",
        "shell",
        "validate",
        "version",
    ];

    let mut idx = 1;
    let mut root_shell = false;
    let mut uncertain = false;

    while idx < words.len() {
        let val = words[idx].display_value();
        if val == "--" {
            idx += 1;
            break;
        }
        if let Some((name, rhs)) = split_env_override(&val) {
            env_out.push(WrapperEnvAssignment {
                name: name.to_string(),
                value: rhs.to_string(),
                word: &words[idx],
            });
            idx += 1;
            continue;
        }
        if !val.starts_with('-') || val == "-" {
            break;
        }
        if let Some(long_raw) = val.strip_prefix("--") {
            let (name, has_eq) = match long_raw.split_once('=') {
                Some((k, _)) => (k, true),
                None => (long_raw, false),
            };
            if matches!(name, "login" | "shell") {
                root_shell = true;
            }
            if name == "preserve-env" {
                idx += 1;
                continue;
            }
            if VALUE_LONG.contains(&name) {
                idx += if has_eq { 1 } else { 2 };
            } else if BOOL_LONG.contains(&name) {
                idx += 1;
            } else {
                uncertain = true;
                idx += 1;
            }
            continue;
        }

        // Short flag cluster (`-u`, `-Eu`, `-i`, `-s`, etc.)
        let cluster = &val[1..];
        let mut consumed_next = false;
        for (pos, ch) in cluster.char_indices() {
            if matches!(ch, 'i' | 's') {
                root_shell = true;
            }
            if VALUE_SHORT.contains(&ch) {
                if pos + ch.len_utf8() == cluster.len() {
                    consumed_next = true;
                }
                break;
            }
            if !BOOL_SHORT.contains(&ch) {
                uncertain = true;
            }
        }
        idx += if consumed_next { 2 } else { 1 };
    }

    // Also allow `VAR=val` right after `--` is NOT treated as env, only before command.
    UnwrapOutcome {
        next_idx: (idx < words.len()).then_some(idx),
        root_shell,
        uncertain,
    }
}

fn unwrap_doas(words: &[Word]) -> UnwrapOutcome {
    let mut idx = 1;
    let mut root_shell = false;
    let mut uncertain = false;

    while idx < words.len() {
        let val = words[idx].display_value();
        if val == "--" {
            idx += 1;
            break;
        }
        if !val.starts_with('-') || val == "-" {
            break;
        }
        let cluster = &val[1..];
        let mut consumed_next = false;
        for (pos, ch) in cluster.char_indices() {
            if ch == 's' {
                root_shell = true;
            }
            if matches!(ch, 'u' | 'C') {
                if pos + ch.len_utf8() == cluster.len() {
                    consumed_next = true;
                }
                break;
            }
            if !matches!(ch, 'n' | 's' | 'L') {
                uncertain = true;
            }
        }
        idx += if consumed_next { 2 } else { 1 };
    }

    UnwrapOutcome {
        next_idx: (idx < words.len()).then_some(idx),
        root_shell,
        uncertain,
    }
}

fn unwrap_pkexec(words: &[Word]) -> UnwrapOutcome {
    let mut idx = 1;
    let mut uncertain = false;
    while idx < words.len() {
        let val = words[idx].display_value();
        if val == "--" {
            idx += 1;
            break;
        }
        if !val.starts_with('-') || val == "-" {
            break;
        }
        if val == "--user" {
            idx += 2;
        } else if val.starts_with("--user=")
            || matches!(
                val.as_str(),
                "--keep-cwd" | "--disable-internal-agent" | "--version" | "--help"
            )
        {
            idx += 1;
        } else {
            uncertain = true;
            idx += 1;
        }
    }
    UnwrapOutcome {
        next_idx: (idx < words.len()).then_some(idx),
        root_shell: false,
        uncertain,
    }
}

fn inspect_su(words: &[Word]) -> (Option<&Word>, bool, bool) {
    let mut idx = 1;
    let mut inline_cmd = None;
    let mut uncertain = false;
    while idx < words.len() {
        let val = words[idx].display_value();
        if val == "-" || val == "-l" || val == "--login" || val == "-m" || val == "-p" {
            idx += 1;
            continue;
        }
        if val == "-c" || val == "--command" {
            inline_cmd = words.get(idx + 1);
            idx += 2;
            continue;
        }
        if val == "-s" || val == "--shell" || val == "-g" || val == "--group" {
            idx += 2;
            continue;
        }
        if val.starts_with('-') && val.len() > 1 {
            if !val.starts_with("--") && val.contains('c') {
                inline_cmd = words.get(idx + 1);
                idx += 2;
                continue;
            }
            uncertain = true;
        }
        idx += 1;
    }
    let root_shell = inline_cmd.is_none();
    (inline_cmd, root_shell, uncertain)
}

fn unwrap_env<'a>(words: &'a [Word], env_out: &mut Vec<WrapperEnvAssignment<'a>>) -> UnwrapOutcome {
    const VALUE_SHORT: &[char] = &['u', 'C', 'S'];
    const VALUE_LONG: &[&str] = &[
        "unset",
        "chdir",
        "split-string",
        "default-signal",
        "ignore-signal",
        "block-signal",
        "argv0",
    ];
    const BOOL_SHORT: &[char] = &['i', '0', 'v'];
    const BOOL_LONG: &[&str] = &["ignore-environment", "null", "debug", "version", "help"];

    let mut idx = 1;
    let mut uncertain = false;
    let mut saw_double_dash = false;

    while idx < words.len() {
        let val = words[idx].display_value();
        if !saw_double_dash && val == "--" {
            saw_double_dash = true;
            idx += 1;
            continue;
        }
        if !saw_double_dash && val == "-" {
            // POSIX `env -` clears environment like `-i`.
            idx += 1;
            continue;
        }
        if let Some((name, rhs)) = split_env_override(&val) {
            env_out.push(WrapperEnvAssignment {
                name: name.to_string(),
                value: rhs.to_string(),
                word: &words[idx],
            });
            idx += 1;
            continue;
        }
        if saw_double_dash || !val.starts_with('-') {
            break;
        }
        if let Some(long_raw) = val.strip_prefix("--") {
            let (name, has_eq) = match long_raw.split_once('=') {
                Some((k, _)) => (k, true),
                None => (long_raw, false),
            };
            if name == "split-string" {
                uncertain = true;
            }
            if VALUE_LONG.contains(&name) {
                idx += if has_eq { 1 } else { 2 };
            } else if BOOL_LONG.contains(&name) {
                idx += 1;
            } else {
                uncertain = true;
                idx += 1;
            }
            continue;
        }

        let cluster = &val[1..];
        let mut consumed_next = false;
        for (pos, ch) in cluster.char_indices() {
            if ch == 'S' {
                uncertain = true;
            }
            if VALUE_SHORT.contains(&ch) {
                if pos + ch.len_utf8() == cluster.len() {
                    consumed_next = true;
                }
                break;
            }
            if !BOOL_SHORT.contains(&ch) {
                uncertain = true;
            }
        }
        idx += if consumed_next { 2 } else { 1 };
    }

    UnwrapOutcome {
        next_idx: (idx < words.len()).then_some(idx),
        root_shell: false,
        uncertain,
    }
}

fn unwrap_command_builtin(words: &[Word]) -> UnwrapOutcome {
    let mut idx = 1;
    let mut uncertain = false;
    while idx < words.len() {
        let val = words[idx].display_value();
        if val == "--" {
            idx += 1;
            break;
        }
        if !val.starts_with('-') || val == "-" {
            break;
        }
        let cluster = &val[1..];
        for ch in cluster.chars() {
            if matches!(ch, 'v' | 'V') {
                // `command -v foo` only inspects PATH, does not execute `foo`.
                return UnwrapOutcome {
                    next_idx: None,
                    root_shell: false,
                    uncertain: false,
                };
            }
            if ch != 'p' {
                uncertain = true;
            }
        }
        idx += 1;
    }
    UnwrapOutcome {
        next_idx: (idx < words.len()).then_some(idx),
        root_shell: false,
        uncertain,
    }
}

fn unwrap_timeout(words: &[Word]) -> UnwrapOutcome {
    let mut outcome = unwrap_simple_wrapper(
        words,
        &['k', 's'],
        &["kill-after", "signal"],
        &['v'],
        &["preserve-status", "foreground", "verbose"],
    );
    // `timeout` requires one `<DURATION>` positional before the target command.
    if let Some(dur_idx) = outcome.next_idx {
        let cmd_idx = dur_idx + 1;
        outcome.next_idx = (cmd_idx < words.len()).then_some(cmd_idx);
    }
    outcome
}

fn unwrap_nice(words: &[Word]) -> UnwrapOutcome {
    let mut idx = 1;
    let mut uncertain = false;
    while idx < words.len() {
        let val = words[idx].display_value();
        if val == "--" {
            idx += 1;
            break;
        }
        if !val.starts_with('-') || val == "-" {
            break;
        }
        if val == "-n" || val == "--adjustment" {
            idx += 2;
        } else if val.starts_with("--adjustment=")
            || val.starts_with("-n")
            || val[1..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
        {
            idx += 1;
        } else {
            uncertain = true;
            idx += 1;
        }
    }
    UnwrapOutcome {
        next_idx: (idx < words.len()).then_some(idx),
        root_shell: false,
        uncertain,
    }
}

fn unwrap_busybox(words: &[Word]) -> UnwrapOutcome {
    let mut idx = 1;
    if let Some(first_arg) = words.get(idx) {
        let val = first_arg.display_value();
        if val == "--" {
            idx += 1;
        } else if val.starts_with("--") {
            return UnwrapOutcome {
                next_idx: None,
                root_shell: false,
                uncertain: true,
            };
        }
    }
    UnwrapOutcome {
        next_idx: (idx < words.len()).then_some(idx),
        root_shell: false,
        uncertain: false,
    }
}

fn unwrap_simple_wrapper(
    words: &[Word],
    value_short: &[char],
    value_long: &[&str],
    bool_short: &[char],
    bool_long: &[&str],
) -> UnwrapOutcome {
    let mut idx = 1;
    let mut uncertain = false;

    while idx < words.len() {
        let val = words[idx].display_value();
        if val == "--" {
            idx += 1;
            break;
        }
        if !val.starts_with('-') || val == "-" {
            break;
        }
        if let Some(long_raw) = val.strip_prefix("--") {
            let (name, has_eq) = match long_raw.split_once('=') {
                Some((k, _)) => (k, true),
                None => (long_raw, false),
            };
            if value_long.contains(&name) {
                idx += if has_eq { 1 } else { 2 };
            } else if bool_long.contains(&name) {
                idx += 1;
            } else {
                uncertain = true;
                idx += 1;
            }
            continue;
        }

        let cluster = &val[1..];
        let mut consumed_next = false;
        for (pos, ch) in cluster.char_indices() {
            if value_short.contains(&ch) {
                if pos + ch.len_utf8() == cluster.len() {
                    consumed_next = true;
                }
                break;
            }
            if !bool_short.contains(&ch) {
                uncertain = true;
            }
        }
        idx += if consumed_next { 2 } else { 1 };
    }

    UnwrapOutcome {
        next_idx: (idx < words.len()).then_some(idx),
        root_shell: false,
        uncertain,
    }
}

fn split_env_override(val: &str) -> Option<(&str, &str)> {
    let (name, rhs) = val.split_once('=')?;
    let mut chars = name.chars();
    let first = chars.next()?;
    if (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        Some((name, rhs))
    } else {
        None
    }
}

fn span_of_slice(words: &[Word]) -> Span {
    let start = words.first().map_or(0, |w| w.span.start);
    let end = words.last().map_or(start, |w| w.span.end);
    Span::new(start, end)
}

/// Value attached to a normalized CLI option.
#[derive(Debug, Clone)]
pub enum FlagValue<'a> {
    /// Separate argument word following the option (e.g., `-o file.sh`).
    Word(&'a Word),
    /// Value attached inline (e.g., `-v/:/host`, `-fsSLofile.sh`, `--privileged=true`).
    Inline { text: String, word: &'a Word },
}

impl<'a> FlagValue<'a> {
    pub fn as_str(&self) -> String {
        match self {
            Self::Word(w) => w.display_value(),
            Self::Inline { text, .. } => text.clone(),
        }
    }

    pub const fn word(&self) -> &'a Word {
        match self {
            Self::Word(w) | Self::Inline { word: w, .. } => w,
        }
    }

    pub const fn span(&self) -> Span {
        self.word().span
    }
}

/// One normalized option parsed from command arguments.
#[derive(Debug, Clone)]
pub struct ParsedFlag<'a> {
    pub short: Option<char>,
    pub long: Option<String>,
    pub value: Option<FlagValue<'a>>,
    pub word: &'a Word,
}

/// Normalized view of a command's options and positional arguments.
///
/// Splits clustered short flags (`-fsSLo`, `-Rf`, `-itv`, `-fu`, `-sk`),
/// separates inline/attached values (`-v/:/host`, `--privileged=true`,
/// `--mount=...`), respects `--`, and treats quoted options identically to
/// unquoted ones (matching how shells construct `argv`).
#[derive(Debug, Clone)]
pub struct NormalizedArgs<'a> {
    pub flags: Vec<ParsedFlag<'a>>,
    pub positionals: Vec<&'a Word>,
    pub saw_double_dash: bool,
}

impl<'a> NormalizedArgs<'a> {
    pub fn parse(
        prog: &str,
        args: &'a [Word],
        kb: &KnowledgeBase,
        sub: Option<&SubcommandSpec>,
    ) -> Self {
        let spec = kb.lookup(prog);
        let mut flags = Vec::new();
        let mut positionals = Vec::new();
        let mut saw_double_dash = false;
        let mut i = 0;

        while i < args.len() {
            let word = &args[i];
            let val = word.display_value();

            if saw_double_dash {
                positionals.push(word);
                i += 1;
                continue;
            }

            if val == "--" {
                saw_double_dash = true;
                i += 1;
                continue;
            }

            // Long option: `--name` or `--name=value`
            if let Some(long_raw) = val.strip_prefix("--") {
                if !long_raw.is_empty() {
                    let (name, inline_val) = match long_raw.split_once('=') {
                        Some((k, v)) => (k, Some(v)),
                        None => (long_raw, None),
                    };
                    let takes_val = long_takes_value(prog, spec, sub, name);
                    let value = if let Some(iv) = inline_val {
                        Some(FlagValue::Inline {
                            text: iv.to_string(),
                            word,
                        })
                    } else if takes_val && i + 1 < args.len() {
                        i += 1;
                        Some(FlagValue::Word(&args[i]))
                    } else {
                        None
                    };
                    flags.push(ParsedFlag {
                        short: None,
                        long: Some(name.to_string()),
                        value,
                        word,
                    });
                    i += 1;
                    continue;
                }
            }

            // Short option(s) or single-dash long option (e.g., `find -name`, `find -exec`)
            if let Some(cluster) = val.strip_prefix('-') {
                if !cluster.is_empty() {
                    // Single-dash long option (e.g., `find -delete`, `find -exec`, `ip -br`)
                    if cluster.len() > 1 {
                        if let Some(sp) = spec {
                            if let Some(fs) = sp.find_long_flag(sub, cluster) {
                                let value = if fs.takes_value && i + 1 < args.len() {
                                    i += 1;
                                    Some(FlagValue::Word(&args[i]))
                                } else {
                                    None
                                };
                                flags.push(ParsedFlag {
                                    short: None,
                                    long: Some(cluster.to_string()),
                                    value,
                                    word,
                                });
                                i += 1;
                                continue;
                            }
                        }
                    }

                    // Expand clustered short flags (`-fsSLo`, `-Rf`, `-itv`, `-v/:/host`).
                    let mut consumed_next = false;
                    for (pos, ch) in cluster.char_indices() {
                        let takes_val = short_takes_value(prog, spec, sub, ch);
                        let rest_start = pos + ch.len_utf8();
                        if takes_val {
                            let value = if rest_start < cluster.len() {
                                let attached = &cluster[rest_start..];
                                let stripped = attached.strip_prefix('=').unwrap_or(attached);
                                Some(FlagValue::Inline {
                                    text: stripped.to_string(),
                                    word,
                                })
                            } else if i + 1 < args.len() {
                                consumed_next = true;
                                Some(FlagValue::Word(&args[i + 1]))
                            } else {
                                None
                            };
                            flags.push(ParsedFlag {
                                short: Some(ch),
                                long: None,
                                value,
                                word,
                            });
                            break;
                        }
                        flags.push(ParsedFlag {
                            short: Some(ch),
                            long: None,
                            value: None,
                            word,
                        });
                    }
                    i += if consumed_next { 2 } else { 1 };
                    continue;
                }
            }

            positionals.push(word);
            i += 1;
        }

        Self {
            flags,
            positionals,
            saw_double_dash,
        }
    }

    pub fn has_short(&self, ch: char) -> bool {
        self.flags.iter().any(|f| f.short == Some(ch))
    }

    pub fn has_long(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f.long.as_deref() == Some(name))
    }

    pub fn has_flag(&self, short: Option<char>, long: Option<&str>) -> bool {
        self.flags.iter().any(|f| {
            (short.is_some() && f.short == short) || (long.is_some() && f.long.as_deref() == long)
        })
    }

    /// Evaluates a boolean long option (`--privileged`, `--privileged=true`, `--privileged=false`).
    pub fn bool_long(&self, name: &str) -> Option<bool> {
        let mut state = None;
        for f in &self.flags {
            if f.long.as_deref() == Some(name) {
                state = Some(match &f.value {
                    None => true,
                    Some(v) => !matches!(
                        v.as_str().trim().to_ascii_lowercase().as_str(),
                        "false" | "0" | "no" | "off"
                    ),
                });
            }
        }
        state
    }

    /// Returns all values supplied to a short and/or long option.
    pub fn values(&self, short: Option<char>, long: Option<&str>) -> Vec<FlagValue<'a>> {
        self.flags
            .iter()
            .filter(|f| {
                (short.is_some() && f.short == short)
                    || (long.is_some() && f.long.as_deref() == long)
            })
            .filter_map(|f| f.value.clone())
            .collect()
    }
}

fn short_takes_value(
    prog: &str,
    spec: Option<&CommandSpec>,
    sub: Option<&SubcommandSpec>,
    ch: char,
) -> bool {
    if let Some(sp) = spec {
        if let Some(f) = sp.find_short_flag(sub, ch) {
            return f.takes_value;
        }
    }
    match prog {
        "curl" => matches!(
            ch,
            'o' | 'd' | 'F' | 'T' | 'H' | 'u' | 'X' | 'm' | 'A' | 'e' | 'b' | 'c' | 'K'
        ),
        "wget" => matches!(ch, 'O' | 'P' | 'U' | 'T' | 't'),
        "docker" | "docker-compose" => {
            matches!(ch, 'v' | 'e' | 'p' | 'u' | 'w' | 'h' | 'l' | 'f' | 'm')
        }
        "ssh" => matches!(
            ch,
            'i' | 'p' | 'L' | 'R' | 'D' | 'o' | 'J' | 'l' | 'F' | 'b' | 'c' | 'm' | 'W'
        ),
        "scp" => matches!(ch, 'P' | 'i' | 'F' | 'o' | 'J' | 'l' | 'c'),
        "git" => matches!(ch, 'C' | 'c' | 'm' | 'b'),
        "python" | "python3" | "perl" | "ruby" | "node" | "php" => {
            matches!(ch, 'c' | 'e' | 'm' | 'r')
        }
        "sh" | "bash" | "zsh" | "dash" => matches!(ch, 'c' | 'o'),
        "awk" => matches!(ch, 'F' | 'v' | 'f'),
        "sed" => matches!(ch, 'e' | 'f'),
        "nc" | "netcat" | "ncat" => matches!(ch, 'p' | 'e' | 'c' | 'w' | 's'),
        _ => false,
    }
}

fn long_takes_value(
    prog: &str,
    spec: Option<&CommandSpec>,
    sub: Option<&SubcommandSpec>,
    name: &str,
) -> bool {
    if let Some(sp) = spec {
        if let Some(f) = sp.find_long_flag(sub, name) {
            return f.takes_value;
        }
    }
    match prog {
        "docker" | "docker-compose" => matches!(
            name,
            "volume"
                | "mount"
                | "env"
                | "publish"
                | "name"
                | "network"
                | "net"
                | "pid"
                | "cap-add"
                | "user"
                | "workdir"
                | "entrypoint"
        ),
        "curl" => matches!(
            name,
            "output"
                | "data"
                | "data-binary"
                | "data-raw"
                | "data-urlencode"
                | "form"
                | "upload-file"
                | "header"
                | "user"
                | "request"
                | "max-time"
                | "config"
        ),
        "wget" => matches!(
            name,
            "output-document" | "directory-prefix" | "post-file" | "post-data" | "header"
        ),
        "git" => matches!(name, "git-dir" | "work-tree" | "message"),
        "kubectl" => matches!(
            name,
            "namespace" | "filename" | "output" | "context" | "kubeconfig"
        ),
        _ => false,
    }
}
