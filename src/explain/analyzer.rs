//! AST traversal and semantic argument/flag/operator explanation logic.

use std::collections::BTreeSet;

use crate::explain::{BreakdownItem, BreakdownKind, Explanation};
use crate::invocation::resolve_invocation;
use crate::knowledge::schema::{CommandSpec, FlagSpec, SubcommandSpec};
use crate::knowledge::{basename, KnowledgeBase};
use crate::parser::ast::{
    CommandNode, ListOperator, ParsedScript, PipeOperator, QuoteStyle, Redirect, RedirectKind,
    SimpleCommand, Span, Word, WordPart,
};
use crate::sanitize::sanitize_inline;

/// Unwraps `sudo` (and its own flags) to locate the index of the wrapped command word.
pub fn unwrap_sudo_index(words: &[Word]) -> Option<usize> {
    let first = words.first()?.static_value()?;
    if basename(&first) != "sudo" {
        return None;
    }
    let mut idx = 1;
    while idx < words.len() {
        let val = words[idx].display_value();
        if val == "--" {
            idx += 1;
            break;
        }
        if !val.starts_with('-') || val == "-" {
            break;
        }
        // Sudo flags that consume the following argument.
        if matches!(
            val.as_str(),
            "-u" | "--user"
                | "-g"
                | "--group"
                | "-h"
                | "--host"
                | "-p"
                | "--prompt"
                | "-C"
                | "-T"
                | "-r"
                | "-t"
                | "-U"
        ) {
            idx += 2;
            continue;
        }
        idx += 1;
    }
    if idx < words.len() {
        Some(idx)
    } else {
        None
    }
}

pub fn explain(script: &ParsedScript, input: &str, kb: &KnowledgeBase) -> Explanation {
    let mut ctx = ExplainCtx {
        input,
        kb,
        items: Vec::new(),
        platform_notes: BTreeSet::new(),
        unknown_commands: BTreeSet::new(),
        unknown_flags: Vec::new(),
        has_unsupported_syntax: !script.is_fully_supported(),
        command_summaries: Vec::new(),
    };

    ctx.visit_script(script, false);

    let summary = build_summary(&ctx);

    Explanation {
        summary,
        items: ctx.items,
        platform_notes: ctx.platform_notes.into_iter().collect(),
        unknown_commands: ctx.unknown_commands.into_iter().collect(),
        unknown_flags: ctx.unknown_flags,
        has_unsupported_syntax: ctx.has_unsupported_syntax,
    }
}

struct ExplainCtx<'a> {
    input: &'a str,
    kb: &'a KnowledgeBase,
    items: Vec<BreakdownItem>,
    platform_notes: BTreeSet<String>,
    unknown_commands: BTreeSet<String>,
    unknown_flags: Vec<(String, String)>,
    has_unsupported_syntax: bool,
    command_summaries: Vec<String>,
}

impl ExplainCtx<'_> {
    fn visit_script(&mut self, script: &ParsedScript, piped_context: bool) {
        for (comment, span) in &script.comments {
            self.items.push(BreakdownItem {
                kind: BreakdownKind::Comment,
                token: sanitize_inline(comment),
                description: "Shell comment (ignored at runtime).".to_string(),
                span: *span,
                known: true,
                notes: Vec::new(),
            });
        }

        for entry in &script.entries {
            let pipeline = &entry.pipeline;
            if pipeline.negated {
                self.items.push(BreakdownItem {
                    kind: BreakdownKind::Operator,
                    token: "!".to_string(),
                    description: "Negates the exit status of the pipeline.".to_string(),
                    span: Span::new(pipeline.span.start, pipeline.span.start + 1),
                    known: true,
                    notes: Vec::new(),
                });
            }

            for (i, node) in pipeline.commands.iter().enumerate() {
                let receives_pipe = piped_context || i > 0;
                self.visit_command_node(node, receives_pipe);

                if let Some((pipe_op, pipe_span)) = pipeline.pipes.get(i) {
                    let desc = match pipe_op {
                        PipeOperator::Pipe => {
                            "Passes standard output of the previous command to the next command."
                        }
                        PipeOperator::PipeBoth => {
                            "Passes both standard output and standard error to the next command."
                        }
                    };
                    self.items.push(BreakdownItem {
                        kind: BreakdownKind::Pipe,
                        token: pipe_op.symbol().to_string(),
                        description: desc.to_string(),
                        span: *pipe_span,
                        known: true,
                        notes: Vec::new(),
                    });
                }
            }

            if let Some((op, op_span)) = entry.operator {
                let desc = match op {
                    ListOperator::And => {
                        "Runs the next command only if the previous command succeeded (exit code 0)."
                    }
                    ListOperator::Or => {
                        "Runs the next command only if the previous command failed (non-zero exit code)."
                    }
                    ListOperator::Sequence => {
                        "Separates sequential commands; runs the next command regardless of previous exit code."
                    }
                    ListOperator::Background => {
                        "Runs the preceding command asynchronously in the background."
                    }
                    ListOperator::Newline => {
                        "Starts the next command on a new line."
                    }
                };
                self.items.push(BreakdownItem {
                    kind: BreakdownKind::Operator,
                    token: op.symbol().to_string(),
                    description: desc.to_string(),
                    span: op_span,
                    known: true,
                    notes: Vec::new(),
                });
            }
        }
    }

    fn visit_command_node(&mut self, node: &CommandNode, receives_pipe: bool) {
        match node {
            CommandNode::Simple(simple) => self.visit_simple(simple, receives_pipe),
            CommandNode::Subshell {
                body,
                redirects,
                span,
            } => {
                self.items.push(BreakdownItem {
                    kind: BreakdownKind::Subshell,
                    token: "( ... )".to_string(),
                    description: "Executes the enclosed commands inside a child subshell (directory and variable changes stay isolated to the subshell).".to_string(),
                    span: *span,
                    known: true,
                    notes: Vec::new(),
                });
                self.visit_script(body, receives_pipe);
                for redir in redirects {
                    self.visit_redirect(redir);
                }
            }
            CommandNode::Group {
                body,
                redirects,
                span,
            } => {
                self.items.push(BreakdownItem {
                    kind: BreakdownKind::Group,
                    token: "{ ...; }".to_string(),
                    description: "Groups commands to execute together in the current shell environment (sharing redirections).".to_string(),
                    span: *span,
                    known: true,
                    notes: Vec::new(),
                });
                self.visit_script(body, receives_pipe);
                for redir in redirects {
                    self.visit_redirect(redir);
                }
            }
            CommandNode::Unsupported {
                construct,
                raw,
                reason,
                span,
            } => {
                self.has_unsupported_syntax = true;
                self.items.push(BreakdownItem {
                    kind: BreakdownKind::Unsupported,
                    token: sanitize_inline(raw),
                    description: format!("Unsupported syntax ({construct}): {reason}"),
                    span: *span,
                    known: false,
                    notes: vec![
                        "Coffee cannot guarantee complete static analysis of this construct."
                            .to_string(),
                    ],
                });
            }
        }
    }

    fn visit_simple(&mut self, simple: &SimpleCommand, receives_pipe: bool) {
        // Prefix or standalone environment variable assignments.
        for assign in &simple.assignments {
            let val_display = sanitize_inline(&assign.value.raw);
            let mut notes = word_syntax_notes(&assign.value);
            let desc = if simple.words.is_empty() {
                format!(
                    "Sets shell variable `{}` to `{}`.",
                    sanitize_inline(&assign.name),
                    val_display
                )
            } else {
                format!(
                    "Sets environment variable `{}` to `{}` for this command invocation.",
                    sanitize_inline(&assign.name),
                    val_display
                )
            };
            self.items.push(BreakdownItem {
                kind: BreakdownKind::EnvAssignment,
                token: sanitize_inline(&format!("{}={}", assign.name, assign.value.raw)),
                description: desc,
                span: assign.span,
                known: true,
                notes: std::mem::take(&mut notes),
            });
            self.explain_embedded_parts(&assign.value);
        }

        if !simple.words.is_empty() {
            self.explain_command_words(&simple.words, receives_pipe);
        }

        for redir in &simple.redirects {
            self.visit_redirect(redir);
        }
    }

    fn explain_command_words(&mut self, words: &[Word], receives_pipe: bool) {
        let resolved = resolve_invocation(words);
        for layer in &resolved.wrappers {
            self.explain_single_invocation(layer.words, self.kb.lookup(&layer.name), false);
            if layer.raw_program.contains('/')
                && !matches!(
                    layer.raw_program.rsplit_once('/'),
                    Some(("/bin" | "/usr/bin" | "/sbin" | "/usr/sbin", _))
                )
            {
                self.unknown_commands.insert(layer.raw_program.clone());
            }
        }
        let words = resolved.target_words;
        let Some(prog_word) = words.first() else {
            return;
        };

        // Dynamic executable (e.g., `$CMD arg` or `$(which foo)`).
        if prog_word.has_variables() || prog_word.has_command_substitution() {
            self.unknown_commands.insert(prog_word.display_value());
            self.items.push(BreakdownItem {
                kind: BreakdownKind::Command,
                token: sanitize_inline(&prog_word.raw),
                description: "Dynamic command name resolved at runtime from a variable or substitution (exact executable cannot be determined statically).".to_string(),
                span: prog_word.span,
                known: false,
                notes: word_syntax_notes(prog_word),
            });
            self.explain_embedded_parts(prog_word);
            for arg in &words[1..] {
                self.explain_generic_arg(arg, None, None);
            }
            return;
        }

        let prog_name = prog_word.display_value();
        let spec = self.kb.lookup(&prog_name);
        if prog_name.contains('/')
            && !matches!(
                prog_name.rsplit_once('/'),
                Some(("/bin" | "/usr/bin" | "/sbin" | "/usr/sbin", _))
            )
        {
            self.unknown_commands.insert(prog_name);
        }
        self.explain_single_invocation(words, spec, receives_pipe);
    }

    fn explain_single_invocation(
        &mut self,
        words: &[Word],
        spec: Option<&CommandSpec>,
        receives_pipe: bool,
    ) {
        let prog_word = &words[0];
        let prog_name = prog_word.display_value();
        let base_name = basename(&prog_name).to_string();

        let mut cmd_notes = word_syntax_notes(prog_word);
        if let Some(sp) = spec {
            if let Some(pn) = &sp.platform_notes {
                self.platform_notes.insert(format!("{}: {}", sp.name, pn));
            }
            let mut desc = sp.summary.clone();
            if receives_pipe
                && matches!(sp.name.as_str(), "bash" | "sh" | "zsh")
                && words.len() == 1
            {
                desc = format!(
                    "Executes the script received on standard input using `{}`.",
                    sp.name
                );
            }
            self.command_summaries
                .push(format!("{}: {}", sp.name, sp.summary));
            self.items.push(BreakdownItem {
                kind: BreakdownKind::Command,
                token: sanitize_inline(&prog_word.raw),
                description: desc,
                span: prog_word.span,
                known: true,
                notes: std::mem::take(&mut cmd_notes),
            });
        } else {
            self.unknown_commands.insert(base_name.clone());
            self.command_summaries
                .push(format!("`{base_name}` (unknown command)"));
            self.items.push(BreakdownItem {
                kind: BreakdownKind::Command,
                token: sanitize_inline(&prog_word.raw),
                description: "Unknown command (not in Coffee's local knowledge database; behavior cannot be verified offline).".to_string(),
                span: prog_word.span,
                known: false,
                notes: std::mem::take(&mut cmd_notes),
            });
        }

        let mut active_subcommand: Option<&SubcommandSpec> = None;
        let mut after_double_dash = false;
        let mut pending_flag_value: Option<(String, Option<String>)> = None;
        let mut positional_index: usize = 0;

        for (arg_pos, word) in words[1..].iter().enumerate() {
            let val = word.display_value();

            // Consume value for a prior flag that takes an argument (e.g., `-o file.txt`).
            if let Some((flag_label, value_name)) = pending_flag_value.take() {
                let mut desc = match value_name {
                    Some(vn) => format!("Value ({vn}) for `{flag_label}`."),
                    None => format!("Value for `{flag_label}`."),
                };
                if let Some(extra) = classify_special_arg(&val) {
                    desc.push(' ');
                    desc.push_str(&extra);
                }
                let kind = infer_arg_kind(&val);
                self.items.push(BreakdownItem {
                    kind,
                    token: sanitize_inline(&word.raw),
                    description: desc,
                    span: word.span,
                    known: true,
                    notes: word_syntax_notes(word),
                });
                self.explain_embedded_parts(word);
                continue;
            }

            // `--` ends option parsing.
            if !after_double_dash && val == "--" && !word.has_quoting() {
                after_double_dash = true;
                self.items.push(BreakdownItem {
                    kind: BreakdownKind::Operator,
                    token: "--".to_string(),
                    description: "Marks the end of command options; all following arguments are treated as literal positional values.".to_string(),
                    span: word.span,
                    known: true,
                    notes: Vec::new(),
                });
                continue;
            }

            // Detect subcommands on commands that define them (e.g. `git status`, `docker compose`).
            if !after_double_dash && active_subcommand.is_none() && !val.starts_with('-') {
                if let Some(sp) = spec {
                    if let Some(sc) = sp.find_subcommand(&val) {
                        active_subcommand = Some(sc);
                        self.items.push(BreakdownItem {
                            kind: BreakdownKind::Subcommand,
                            token: sanitize_inline(&word.raw),
                            description: sc.summary.clone(),
                            span: word.span,
                            known: true,
                            notes: word_syntax_notes(word),
                        });
                        continue;
                    }
                }
            }

            // Legacy BSD bundled flags without leading `-` for `ps aux` or `tar xzvf`.
            if !after_double_dash && arg_pos == 0 && !val.starts_with('-') {
                if let Some(sp) = spec {
                    if matches!(sp.name.as_str(), "ps" | "tar")
                        && !val.is_empty()
                        && val.chars().all(|c| c.is_ascii_alphanumeric())
                        && val.chars().all(|c| sp.find_short_flag(None, c).is_some())
                    {
                        for ch in val.chars() {
                            let flag = sp.find_short_flag(None, ch).expect("verified");
                            self.items.push(BreakdownItem {
                                kind: BreakdownKind::Flag,
                                token: ch.to_string(),
                                description: flag.description.clone(),
                                span: word.span,
                                known: true,
                                notes: vec![format!(
                                    "Bundled legacy flag from `{}`.",
                                    sanitize_inline(&val)
                                )],
                            });
                            if flag.takes_value {
                                pending_flag_value =
                                    Some((format!("-{ch}"), flag.value_name.clone()));
                            }
                        }
                        continue;
                    }
                }
            }

            // Long flags `--flag` or `--flag=value` (do not skip quoted flags: shells pass them identically).
            if !after_double_dash && val.starts_with("--") && val.len() > 2 {
                let raw_long = &val[2..];
                let (flag_name, inline_val) = match raw_long.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (raw_long, None),
                };

                if let Some(sp) = spec {
                    if let Some(flag_spec) = sp.find_long_flag(active_subcommand, flag_name) {
                        self.record_flag_platform_note(sp, flag_spec);
                        let desc = if let Some(iv) = inline_val {
                            format!(
                                "{} (set to `{}`).",
                                flag_spec.description.trim_end_matches('.'),
                                sanitize_inline(iv)
                            )
                        } else {
                            flag_spec.description.clone()
                        };
                        self.items.push(BreakdownItem {
                            kind: BreakdownKind::Flag,
                            token: sanitize_inline(&word.raw),
                            description: desc,
                            span: word.span,
                            known: true,
                            notes: word_syntax_notes(word),
                        });
                        if flag_spec.takes_value && inline_val.is_none() {
                            pending_flag_value =
                                Some((format!("--{flag_name}"), flag_spec.value_name.clone()));
                        }
                        self.explain_embedded_parts(word);
                        continue;
                    }
                }

                // Unknown long flag — never invent an explanation!
                self.unknown_flags
                    .push((base_name.clone(), format!("--{flag_name}")));
                self.items.push(BreakdownItem {
                    kind: BreakdownKind::UnknownFlag,
                    token: sanitize_inline(&word.raw),
                    description: format!(
                        "Unknown option for `{}` (not in local knowledge database).",
                        sanitize_inline(&base_name)
                    ),
                    span: word.span,
                    known: false,
                    notes: word_syntax_notes(word),
                });
                self.explain_embedded_parts(word);
                continue;
            }

            // Short flags (`-a`, `-fsSL`, `-9`, `-KILL`, or single-dash long flags like `find -name`).
            if !after_double_dash && val.starts_with('-') && val.len() > 1 {
                // Signal flags on kill / pkill (`-9`, `-KILL`, `-TERM`, `-HUP`, `-15`).
                if matches!(base_name.as_str(), "kill" | "pkill") {
                    if let Some(sig_desc) = explain_signal_flag(&val) {
                        self.items.push(BreakdownItem {
                            kind: BreakdownKind::Flag,
                            token: sanitize_inline(&word.raw),
                            description: sig_desc,
                            span: word.span,
                            known: true,
                            notes: Vec::new(),
                        });
                        continue;
                    }
                }

                // Single-dash long options (e.g., `find -name`, `find -delete`, `ip -br`).
                if let Some(sp) = spec {
                    let trimmed = &val[1..];
                    if trimmed.len() > 1 {
                        if let Some(flag_spec) =
                            sp.find_long_flag(active_subcommand, trimmed).or_else(|| {
                                sp.flags
                                    .iter()
                                    .find(|f| f.short.as_deref() == Some(trimmed))
                            })
                        {
                            self.record_flag_platform_note(sp, flag_spec);
                            self.items.push(BreakdownItem {
                                kind: BreakdownKind::Flag,
                                token: sanitize_inline(&word.raw),
                                description: flag_spec.description.clone(),
                                span: word.span,
                                known: true,
                                notes: word_syntax_notes(word),
                            });
                            if flag_spec.takes_value {
                                pending_flag_value =
                                    Some((val.clone(), flag_spec.value_name.clone()));
                            }
                            continue;
                        }
                    }
                }

                // Expand clustered short flags (e.g. `-fsSL` -> `-f`, `-s`, `-S`, `-L`).
                let cluster = &val[1..];
                for (byte_idx, ch) in cluster.char_indices() {
                    if let Some(sp) = spec {
                        if let Some(flag_spec) = sp.find_short_flag(active_subcommand, ch) {
                            self.record_flag_platform_note(sp, flag_spec);
                            let mut notes = Vec::new();
                            if flag_spec.takes_value {
                                let rest_start = byte_idx + ch.len_utf8();
                                if rest_start < cluster.len() {
                                    let attached = &cluster[rest_start..];
                                    notes.push(format!(
                                        "Attached value: `{}`.",
                                        sanitize_inline(attached)
                                    ));
                                    self.items.push(BreakdownItem {
                                        kind: BreakdownKind::Flag,
                                        token: format!("-{ch}"),
                                        description: flag_spec.description.clone(),
                                        span: word.span,
                                        known: true,
                                        notes,
                                    });
                                    break;
                                }
                                pending_flag_value =
                                    Some((format!("-{ch}"), flag_spec.value_name.clone()));
                            }
                            self.items.push(BreakdownItem {
                                kind: BreakdownKind::Flag,
                                token: format!("-{ch}"),
                                description: flag_spec.description.clone(),
                                span: word.span,
                                known: true,
                                notes,
                            });
                            continue;
                        }
                    }

                    // Unknown short flag.
                    self.unknown_flags
                        .push((base_name.clone(), format!("-{ch}")));
                    self.items.push(BreakdownItem {
                        kind: BreakdownKind::UnknownFlag,
                        token: format!("-{ch}"),
                        description: format!(
                            "Unknown flag for `{}` (not in local knowledge database).",
                            sanitize_inline(&base_name)
                        ),
                        span: word.span,
                        known: false,
                        notes: Vec::new(),
                    });
                }
                self.explain_embedded_parts(word);
                continue;
            }

            // Special semantic positional arguments!
            if base_name == "chmod" && positional_index == 0 {
                if let Some(mode_desc) = explain_chmod_mode(&val) {
                    positional_index += 1;
                    self.items.push(BreakdownItem {
                        kind: BreakdownKind::PermissionMode,
                        token: sanitize_inline(&word.raw),
                        description: mode_desc,
                        span: word.span,
                        known: true,
                        notes: word_syntax_notes(word),
                    });
                    continue;
                }
            }

            if base_name == "dd" {
                if let Some(dd_desc) = explain_dd_operand(&val) {
                    positional_index += 1;
                    self.items.push(BreakdownItem {
                        kind: BreakdownKind::Argument,
                        token: sanitize_inline(&word.raw),
                        description: dd_desc,
                        span: word.span,
                        known: true,
                        notes: word_syntax_notes(word),
                    });
                    self.explain_embedded_parts(word);
                    continue;
                }
            }

            positional_index += 1;
            self.explain_generic_arg(word, spec, active_subcommand);
        }
    }

    fn explain_generic_arg(
        &mut self,
        word: &Word,
        spec: Option<&CommandSpec>,
        _sub: Option<&SubcommandSpec>,
    ) {
        let val = word.display_value();
        let kind = infer_arg_kind(&val);

        let description = if let Some(special) = classify_special_arg(&val) {
            special
        } else if let Some(sp) = spec {
            if let Some(hint) = &sp.positional_hint {
                format!("Positional argument ({hint}).")
            } else {
                "Positional argument.".to_string()
            }
        } else {
            "Positional argument.".to_string()
        };

        self.items.push(BreakdownItem {
            kind,
            token: sanitize_inline(&word.raw),
            description,
            span: word.span,
            known: true,
            notes: word_syntax_notes(word),
        });
        self.explain_embedded_parts(word);
    }

    fn explain_embedded_parts(&mut self, word: &Word) {
        for part in &word.parts {
            match part {
                WordPart::Variable {
                    name,
                    raw,
                    has_modifier,
                    quote,
                    span,
                    ..
                } => {
                    let quote_note = match quote {
                        QuoteStyle::Double => {
                            "Inside double quotes: expanded at runtime without word splitting."
                        }
                        QuoteStyle::Unquoted => {
                            "Unquoted: expanded at runtime and subject to shell word splitting and globbing."
                        }
                        _ => "Expanded at runtime.",
                    };
                    let desc = if *has_modifier {
                        format!(
                            "References environment/shell variable `{}` with parameter expansion modifier (not resolved statically).",
                            sanitize_inline(name)
                        )
                    } else {
                        format!(
                            "References environment/shell variable `{}` (value is not resolved statically).",
                            sanitize_inline(name)
                        )
                    };
                    self.items.push(BreakdownItem {
                        kind: BreakdownKind::EnvReference,
                        token: sanitize_inline(raw),
                        description: desc,
                        span: *span,
                        known: true,
                        notes: vec![quote_note.to_string()],
                    });
                }
                WordPart::CommandSubstitution {
                    raw,
                    backtick,
                    parsed,
                    span,
                    ..
                } => {
                    let style = if *backtick {
                        "Legacy backtick command substitution"
                    } else {
                        "Command substitution"
                    };
                    let desc = format!(
                        "{style}: executes the inner command at runtime and substitutes its standard output here (never executed during analysis)."
                    );
                    self.items.push(BreakdownItem {
                        kind: BreakdownKind::CommandSubstitution,
                        token: sanitize_inline(raw),
                        description: desc,
                        span: *span,
                        known: parsed.is_some(),
                        notes: Vec::new(),
                    });
                    if let Some(inner_script) = parsed {
                        let start = self.items.len();
                        self.visit_script(inner_script, false);
                        let offset = span.start + if *backtick { 1 } else { 2 };
                        for item in &mut self.items[start..] {
                            item.span.start += offset;
                            item.span.end += offset;
                        }
                    }
                }
                WordPart::Arithmetic { raw, span, .. } => {
                    self.items.push(BreakdownItem {
                        kind: BreakdownKind::Arithmetic,
                        token: sanitize_inline(raw),
                        description: "Shell arithmetic expansion evaluated at runtime.".to_string(),
                        span: *span,
                        known: true,
                        notes: Vec::new(),
                    });
                }
                WordPart::Unsupported {
                    kind,
                    raw,
                    reason,
                    span,
                } => {
                    self.has_unsupported_syntax = true;
                    self.items.push(BreakdownItem {
                        kind: BreakdownKind::Unsupported,
                        token: sanitize_inline(raw),
                        description: format!("Unsupported syntax ({kind}): {reason}"),
                        span: *span,
                        known: false,
                        notes: Vec::new(),
                    });
                }
                _ => {}
            }
        }
    }

    fn visit_redirect(&mut self, redir: &Redirect) {
        let fd_label = match (redir.fd, redir.kind) {
            (Some(0), _) => "standard input (fd 0)".to_string(),
            (Some(1), _) => "standard output (fd 1)".to_string(),
            (Some(2), _) => "standard error (fd 2)".to_string(),
            (Some(fd), _) => format!("file descriptor {fd}"),
            (None, RedirectKind::Input | RedirectKind::HereString | RedirectKind::HereDoc) => {
                "standard input".to_string()
            }
            (None, RedirectKind::OutputAndErrorOverwrite | RedirectKind::OutputAndErrorAppend) => {
                "both standard output and standard error".to_string()
            }
            (None, _) => "standard output".to_string(),
        };

        let target_disp = sanitize_inline(&redir.target.display_value());
        let desc = match redir.kind {
            RedirectKind::OutputOverwrite | RedirectKind::OutputAndErrorOverwrite => {
                format!("Redirects {fd_label} to `{target_disp}`, overwriting any existing file.")
            }
            RedirectKind::OutputClobber => {
                format!(
                    "Force-redirects {fd_label} to `{target_disp}`, overwriting even if noclobber is set."
                )
            }
            RedirectKind::OutputAppend | RedirectKind::OutputAndErrorAppend => {
                format!("Appends {fd_label} to the end of `{target_disp}`.")
            }
            RedirectKind::Input => {
                format!("Reads {fd_label} from `{target_disp}`.")
            }
            RedirectKind::InputOutput => {
                format!("Opens `{target_disp}` for both reading and writing on {fd_label}.")
            }
            RedirectKind::DupOutput => {
                let raw_t = redir.target.display_value();
                let is_fd = raw_t == "-"
                    || (!raw_t.is_empty() && raw_t.bytes().all(|b| b.is_ascii_digit()));
                if redir.fd.is_none() && !is_fd {
                    format!(
                        "Redirects both standard output and standard error to `{target_disp}` (bash/zsh shorthand for `&>`), overwriting any existing file."
                    )
                } else {
                    format!("Duplicates {fd_label} to file descriptor `{target_disp}`.")
                }
            }
            RedirectKind::DupInput => {
                format!("Duplicates {fd_label} from file descriptor `{target_disp}`.")
            }
            RedirectKind::HereString => {
                format!("Supplies `{target_disp}` directly as {fd_label} (here-string).")
            }
            RedirectKind::HereDoc => {
                format!(
                    "Starts a here-document delimited by `{target_disp}` (unsupported for complete static analysis)."
                )
            }
        };

        let raw_slice = sanitize_inline(redir.span.slice(self.input));
        let token = if raw_slice.is_empty() {
            format!("{} {}", redir.kind.symbol(), target_disp)
        } else {
            raw_slice
        };

        self.items.push(BreakdownItem {
            kind: BreakdownKind::Redirect,
            token,
            description: desc,
            span: redir.span,
            known: redir.kind != RedirectKind::HereDoc,
            notes: word_syntax_notes(&redir.target),
        });
        self.explain_embedded_parts(&redir.target);
    }

    fn record_flag_platform_note(&mut self, sp: &CommandSpec, flag: &FlagSpec) {
        if let Some(note) = &flag.platform_notes {
            let label = flag
                .short
                .as_ref()
                .map(|s| format!("-{s}"))
                .or_else(|| flag.long.as_ref().map(|l| format!("--{l}")))
                .unwrap_or_default();
            self.platform_notes
                .insert(format!("{} {}: {}", sp.name, label, note));
        }
    }
}

fn build_summary(ctx: &ExplainCtx<'_>) -> String {
    if ctx.has_unsupported_syntax {
        return "Contains shell syntax that Coffee does not fully evaluate statically; review each part carefully.".to_string();
    }
    if ctx.command_summaries.is_empty() {
        return "Evaluates shell variable assignments or redirections.".to_string();
    }
    if ctx.command_summaries.len() == 1 {
        return ctx.command_summaries[0].clone();
    }
    format!(
        "Compound command involving {} stages: {}",
        ctx.command_summaries.len(),
        ctx.command_summaries
            .iter()
            .map(|s| s.split(':').next().unwrap_or(s))
            .collect::<Vec<_>>()
            .join(" -> ")
    )
}

fn word_syntax_notes(word: &Word) -> Vec<String> {
    let mut notes = Vec::new();
    if word.is_single_quoted() {
        notes.push(
            "Single-quoted: treated literally without variable or glob expansion.".to_string(),
        );
    } else if word.has_double_quotes() {
        notes.push(
            "Double-quoted: preserves spaces and prevents globbing while allowing variable/command expansion."
                .to_string(),
        );
    }
    if word.has_globs() {
        notes.push("Contains unquoted wildcard glob pattern expanded by the shell.".to_string());
    }
    if word.has_tilde() {
        notes.push("Leading `~` expands to a user's home directory at runtime.".to_string());
    }
    notes
}

fn infer_arg_kind(val: &str) -> BreakdownKind {
    if val.starts_with("http://")
        || val.starts_with("https://")
        || val.starts_with("ftp://")
        || val.starts_with("ssh://")
    {
        return BreakdownKind::Url;
    }
    if val.starts_with('/')
        || val.starts_with("./")
        || val.starts_with("../")
        || val.starts_with("~/")
        || val == "~"
        || val == "."
        || val == ".."
    {
        return BreakdownKind::Path;
    }
    BreakdownKind::Argument
}

fn classify_special_arg(val: &str) -> Option<String> {
    if val.starts_with("https://") {
        return Some("Remote HTTPS URL target.".to_string());
    }
    if val.starts_with("http://") {
        return Some("Remote unencrypted HTTP URL target (data travels in cleartext).".to_string());
    }
    if val.starts_with("ftp://") || val.starts_with("ssh://") {
        return Some("Remote URL target.".to_string());
    }
    if val == "/dev/null" {
        return Some("Null device (discards written data; reads empty EOF).".to_string());
    }
    if is_raw_block_device(val) {
        return Some("Raw system disk/block device path.".to_string());
    }
    if val == "/" {
        return Some(
            "Filesystem root directory (contains the entire operating system).".to_string(),
        );
    }
    if val == "~" || val.starts_with("~/") {
        return Some("Path inside the current user's home directory.".to_string());
    }
    if val.starts_with('/') {
        return Some("Absolute filesystem path.".to_string());
    }
    if val.starts_with("./") || val.starts_with("../") || val == "." || val == ".." {
        return Some("Relative filesystem path.".to_string());
    }
    None
}

/// Returns `true` if `path` looks like a raw disk/partition block device on Linux or macOS.
pub fn is_raw_block_device(path: &str) -> bool {
    let prefixes = [
        "/dev/sd",
        "/dev/hd",
        "/dev/vd",
        "/dev/xvd",
        "/dev/nvme",
        "/dev/mmcblk",
        "/dev/disk",
        "/dev/rdisk",
        "/dev/md",
        "/dev/dm-",
    ];
    prefixes.iter().any(|p| path.starts_with(p))
}

fn explain_signal_flag(flag: &str) -> Option<String> {
    let raw = flag.strip_prefix('-')?.trim_start_matches("SIG");
    match raw.to_ascii_uppercase().as_str() {
        "9" | "KILL" => Some(
            "Sends SIGKILL (9), forcefully terminating the target process immediately without cleanup."
                .to_string(),
        ),
        "15" | "TERM" => {
            Some("Sends SIGTERM (15), requesting graceful process termination.".to_string())
        }
        "2" | "INT" => Some("Sends SIGINT (2), interrupting the process (like Ctrl+C).".to_string()),
        "1" | "HUP" => {
            Some("Sends SIGHUP (1), often instructing daemons to reload configuration.".to_string())
        }
        "19" | "STOP" => Some("Sends SIGSTOP, pausing process execution.".to_string()),
        "18" | "CONT" => Some("Sends SIGCONT, resuming a stopped process.".to_string()),
        _ => None,
    }
}

/// Decodes octal or symbolic `chmod` permission modes into plain language.
pub fn explain_chmod_mode(mode: &str) -> Option<String> {
    // Octal mode: 3 or 4 octal digits (e.g., 777, 0755, 4755, 600).
    if (mode.len() == 3 || mode.len() == 4) && mode.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        let digits: Vec<u8> = mode.bytes().map(|b| b - b'0').collect();
        let (special, u, g, o) = if digits.len() == 4 {
            (digits[0], digits[1], digits[2], digits[3])
        } else {
            (0, digits[0], digits[1], digits[2])
        };

        let mut parts = Vec::new();
        if u == g && g == o {
            parts.push(format!(
                "Grants {} permissions to owner, group, and others.",
                describe_rwx(u)
            ));
        } else {
            parts.push(format!(
                "Sets permissions: owner ({}), group ({}), others ({}).",
                describe_rwx(u),
                describe_rwx(g),
                describe_rwx(o)
            ));
        }

        if special & 4 != 0 {
            parts.push("Enables setuid (executes with file owner's privileges).".to_string());
        }
        if special & 2 != 0 {
            parts.push("Enables setgid (executes with file group's privileges or inherits group on directories).".to_string());
        }
        if special & 1 != 0 {
            parts.push(
                "Enables sticky bit (restricts file deletion inside shared directories)."
                    .to_string(),
            );
        }
        return Some(parts.join(" "));
    }

    // Symbolic mode (e.g. `+x`, `u+x`, `a+rwx`, `go-w`, `u+s`, `o=r`).
    let mut clauses = Vec::new();
    for clause in mode.split(',') {
        let op_pos = clause.find(['+', '-', '='])?;
        let who = &clause[..op_pos];
        let op = clause.as_bytes()[op_pos] as char;
        let perms = &clause[op_pos + 1..];
        if perms.is_empty()
            || !who.chars().all(|c| matches!(c, 'u' | 'g' | 'o' | 'a'))
            || !perms
                .chars()
                .all(|c| matches!(c, 'r' | 'w' | 'x' | 'X' | 's' | 't'))
        {
            return None;
        }
        let who_label = match who {
            "" | "a" => "all users (owner, group, others)".to_string(),
            _ => {
                let mut labels = Vec::new();
                if who.contains('u') {
                    labels.push("owner");
                }
                if who.contains('g') {
                    labels.push("group");
                }
                if who.contains('o') {
                    labels.push("others");
                }
                labels.join(", ")
            }
        };
        let op_label = match op {
            '+' => "Adds",
            '-' => "Removes",
            '=' => "Sets exact",
            _ => unreachable!(),
        };
        let mut perm_labels = Vec::new();
        if perms.contains('r') {
            perm_labels.push("read");
        }
        if perms.contains('w') {
            perm_labels.push("write");
        }
        if perms.contains('x') {
            perm_labels.push("execute");
        }
        if perms.contains('X') {
            perm_labels.push("conditional execute");
        }
        if perms.contains('s') {
            perm_labels.push("setuid/setgid");
        }
        if perms.contains('t') {
            perm_labels.push("sticky bit");
        }
        clauses.push(format!(
            "{op_label} {} permission(s) for {who_label}.",
            perm_labels.join(", ")
        ));
    }

    if clauses.is_empty() {
        None
    } else {
        Some(clauses.join(" "))
    }
}

fn describe_rwx(digit: u8) -> String {
    let mut p = Vec::new();
    if digit & 4 != 0 {
        p.push("read");
    }
    if digit & 2 != 0 {
        p.push("write");
    }
    if digit & 1 != 0 {
        p.push("execute");
    }
    match p.len() {
        0 => "no".to_string(),
        1 => p[0].to_string(),
        2 => format!("{} and {}", p[0], p[1]),
        _ => format!("{}, {}, and {}", p[0], p[1], p[2]),
    }
}

fn explain_dd_operand(val: &str) -> Option<String> {
    let (key, rhs) = val.split_once('=')?;
    let rhs_clean = sanitize_inline(rhs);
    match key {
        "if" => Some(format!(
            "Input file or device to read raw bytes from (`{rhs_clean}`)."
        )),
        "of" => Some(format!(
            "Output file or raw device to write bytes to (`{rhs_clean}`)."
        )),
        "bs" => Some(format!("Block size for reads and writes (`{rhs_clean}`).")),
        "count" => Some(format!("Number of input blocks to copy (`{rhs_clean}`).")),
        "status" => Some(format!("Controls progress output (`{rhs_clean}`).")),
        "conv" => Some(format!("Data conversion options (`{rhs_clean}`).")),
        _ => None,
    }
}
