//! AST-aware deterministic security risk analysis rules (`COF001`..`COF020`).

use std::collections::HashSet;

use crate::explain::analyzer::is_raw_block_device;
use crate::explain::Explanation;
use crate::invocation::{resolve_invocation, NormalizedArgs};
use crate::knowledge::{basename, KnowledgeBase};
use crate::parser::ast::{
    CommandNode, ParsedScript, Pipeline, Redirect, RedirectKind, SimpleCommand, Span, Word,
    WordPart,
};
use crate::parser::{parse_with_limits, ParserLimits};
use crate::risk::paths::{
    is_broad_deletion_path, is_env_file_path, is_high_severity_sensitive_path,
    is_net_pseudo_device, is_persistence_path, is_sensitive_path, is_shell_startup_file,
    is_system_path, normalize_path,
};
use crate::risk::rules::find_rule;
use crate::risk::{RiskFinding, RiskLevel, RiskReport, STATIC_ANALYSIS_DISCLAIMER};
use crate::sanitize::{contains_suspicious_controls, sanitize_inline, url_has_non_ascii_host};

const SHELL_ONLY_INTERPRETERS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish", "ash"];

const SCRIPTING_INTERPRETERS: &[&str] = &["python", "python3", "perl", "ruby", "node", "php"];

const DOWNLOAD_TOOLS: &[&str] = &["curl", "wget", "fetch"];

const DANGEROUS_ENV_OVERRIDES: &[&str] = &[
    "PATH",
    "BASH_ENV",
    "ENV",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "NODE_OPTIONS",
    "PERL5LIB",
    "PERL5OPT",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "RUBYOPT",
    "IFS",
    "PROMPT_COMMAND",
    "ZDOTDIR",
];

const DESTRUCTIVE_COMMANDS_FOR_VARS: &[&str] = &[
    "rm", "rmdir", "chmod", "chown", "dd", "mv", "mkfs", "fdisk", "diskutil", "truncate", "kill",
    "pkill",
];

pub fn analyze(
    script: &ParsedScript,
    input: &str,
    explanation: &Explanation,
    kb: &KnowledgeBase,
) -> RiskReport {
    analyze_at_depth(script, input, explanation, kb, 0)
}

fn analyze_at_depth(
    script: &ParsedScript,
    input: &str,
    explanation: &Explanation,
    kb: &KnowledgeBase,
    inline_script_depth: usize,
) -> RiskReport {
    let mut ctx = RiskCtx {
        input,
        kb,
        findings: Vec::new(),
        offset: 0,
        seen_keys: HashSet::new(),
        downloaded_files: HashSet::new(),
        any_state_change: false,
        inline_script_depth,
    };

    // Flag suspicious hidden terminal escape sequences, bidi overrides, or invisible spoof chars.
    if contains_suspicious_controls(input) {
        ctx.push_finding(
            "COF020",
            RiskLevel::High,
            "Input contains raw terminal control characters, invisible formatting characters, or Unicode bidirectional override characters that can visually disguise what the command actually does.",
            Span::new(0, input.len()),
            Some("Inspect the raw bytes or retype the command manually without hidden control characters."),
        );
    }

    // Visit full AST.
    ctx.visit_script(script);

    // Flag unknown commands and unknown flags conservatively (`COF019`).
    for unknown_cmd in &explanation.unknown_commands {
        ctx.push_finding(
            "COF019",
            RiskLevel::Unknown,
            &format!(
                "Command `{}` is not in Coffee's local knowledge database, so its side effects cannot be determined statically.",
                sanitize_inline(unknown_cmd)
            ),
            script.span,
            None,
        );
    }
    for (cmd_name, flag) in &explanation.unknown_flags {
        ctx.push_finding(
            "COF019",
            RiskLevel::Unknown,
            &format!(
                "Option `{}` for `{}` is not recognized in Coffee's local database; verify its effect before running.",
                sanitize_inline(flag),
                sanitize_inline(cmd_name)
            ),
            script.span,
            None,
        );
    }

    // Flag unsupported syntax notices (`COF020`).
    if explanation.has_unsupported_syntax {
        for notice in &script.unsupported {
            ctx.push_finding(
                "COF020",
                RiskLevel::Unknown,
                &format!(
                    "Unsupported shell construct `{}`: {}",
                    sanitize_inline(&notice.construct),
                    sanitize_inline(&notice.reason)
                ),
                notice.span,
                None,
            );
        }
        if script.unsupported.is_empty() {
            ctx.push_finding(
                "COF020",
                RiskLevel::Unknown,
                "Command contains nested unsupported or unparsed shell syntax that cannot be completely verified statically.",
                script.span,
                None,
            );
        }
    }

    // Sort findings: highest severity first, then earliest byte span, then rule_id.
    ctx.findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.span.start.cmp(&b.span.start))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    // Conservative risk aggregation:
    // Start at Info for pure known read-only commands, Low for benign known mutating commands,
    // and take the maximum across all findings.
    let baseline = if ctx.any_state_change {
        RiskLevel::Low
    } else {
        RiskLevel::Info
    };
    let overall = ctx
        .findings
        .iter()
        .map(|f| f.severity)
        .fold(baseline, RiskLevel::max);

    RiskReport {
        overall,
        findings: ctx.findings,
        disclaimer: STATIC_ANALYSIS_DISCLAIMER.to_string(),
    }
}

struct RiskCtx<'a> {
    input: &'a str,
    kb: &'a KnowledgeBase,
    findings: Vec<RiskFinding>,
    seen_keys: HashSet<(String, usize, usize, String)>,
    downloaded_files: HashSet<String>,
    any_state_change: bool,
    inline_script_depth: usize,
    offset: usize,
}

impl RiskCtx<'_> {
    fn push_finding(
        &mut self,
        rule_id: &str,
        severity: RiskLevel,
        explanation: &str,
        span: Span,
        override_alternative: Option<&str>,
    ) {
        let span = Span::new(span.start + self.offset, span.end + self.offset);
        let safe_explanation = sanitize_inline(explanation);
        let dedup_key = (
            rule_id.to_string(),
            span.start,
            span.end,
            safe_explanation.clone(),
        );
        if !self.seen_keys.insert(dedup_key) {
            return;
        }

        let catalog = find_rule(rule_id);
        let title = catalog.map_or_else(|| rule_id.to_string(), |r| r.title.clone());
        let consequences = catalog.map_or_else(
            || "Potential unintended system or data modification.".to_string(),
            |r| r.consequences.clone(),
        );
        let safer_alternative = override_alternative
            .map(sanitize_inline)
            .or_else(|| catalog.map(|r| r.safer_alternative.clone()));

        let matched_raw = span.slice(self.input);
        let matched_text = sanitize_inline(truncate_utf8(matched_raw, 160));

        self.findings.push(RiskFinding {
            rule_id: rule_id.to_string(),
            severity,
            title,
            explanation: safe_explanation,
            span,
            matched_text,
            consequences,
            safer_alternative,
        });
    }

    fn visit_script(&mut self, script: &ParsedScript) {
        for notice in &script.unsupported {
            self.push_finding(
                "COF020",
                RiskLevel::Unknown,
                &format!(
                    "Unsupported shell construct `{}`: {}",
                    sanitize_inline(&notice.construct),
                    sanitize_inline(&notice.reason)
                ),
                notice.span,
                None,
            );
        }
        for entry in &script.entries {
            self.visit_pipeline(&entry.pipeline);
        }
    }

    fn visit_pipeline(&mut self, pipeline: &Pipeline) {
        // Cross-stage pipeline security checks (including subshells, groups, and wrappers).
        self.check_pipeline_patterns(pipeline);

        for node in &pipeline.commands {
            self.visit_node(node);
        }
    }

    fn visit_node(&mut self, node: &CommandNode) {
        match node {
            CommandNode::Simple(simple) => self.visit_simple(simple),
            CommandNode::Subshell {
                body, redirects, ..
            }
            | CommandNode::Group {
                body, redirects, ..
            } => {
                self.visit_script(body);
                for redir in redirects {
                    self.check_redirect(redir, None);
                }
            }
            CommandNode::Unsupported {
                construct,
                reason,
                span,
                ..
            } => {
                self.push_finding(
                    "COF020",
                    RiskLevel::Unknown,
                    &format!(
                        "Unsupported syntax `{}`: {}",
                        sanitize_inline(construct),
                        sanitize_inline(reason)
                    ),
                    *span,
                    None,
                );
            }
        }
    }

    fn check_pipeline_patterns(&mut self, pipeline: &Pipeline) {
        if pipeline.commands.len() < 2 {
            return;
        }

        let mut saw_downloader = false;
        let mut saw_decoder = false;
        let mut saw_sensitive_read = false;
        let mut saw_env_dump = false;
        let mut literal_echo_payload: Option<String> = None;

        for (stage_idx, node) in pipeline.commands.iter().enumerate() {
            let mut stage_cmds = Vec::new();
            collect_node_simple_commands(node, &mut stage_cmds);

            for simple in stage_cmds {
                let resolved = resolve_invocation(&simple.words);
                let Some(prog_word) = resolved.target_words.first() else {
                    continue;
                };
                if prog_word.has_variables() || prog_word.has_command_substitution() {
                    continue;
                }
                let prog_raw = prog_word.display_value();
                let cmd_name = basename(&prog_raw).to_string();
                let args = &resolved.target_words[1..];
                let via_priv = resolved.via_privilege;

                // Stage produces a remote download (`curl`, `wget`, `fetch`).
                if DOWNLOAD_TOOLS.contains(&cmd_name.as_str()) {
                    saw_downloader = true;
                }

                // Stage produces decoded/obfuscated bytes (`base64 -d/-D/--decode`, `xxd -r`).
                if (cmd_name == "base64" && {
                    let parsed = NormalizedArgs::parse("base64", args, self.kb, None);
                    parsed.has_flag(Some('d'), Some("decode")) || parsed.has_short('D')
                }) || (cmd_name == "xxd" && {
                    let parsed = NormalizedArgs::parse("xxd", args, self.kb, None);
                    parsed.has_short('r')
                }) {
                    saw_decoder = true;
                }

                // Stage produces a literal script via `echo` or `printf`.
                if stage_idx == 0 && matches!(cmd_name.as_str(), "echo" | "printf") {
                    if let Some(payload) = extract_literal_echo_payload(&cmd_name, args) {
                        literal_echo_payload = Some(payload);
                    }
                }

                // Stage reads a sensitive file or dumps environment.
                if matches!(cmd_name.as_str(), "cat" | "head" | "tail" | "less" | "more")
                    && args.iter().any(|w| {
                        let v = w.display_value();
                        !v.starts_with('-') && (is_sensitive_path(&v) || is_env_file_path(&v))
                    })
                {
                    saw_sensitive_read = true;
                }
                if matches!(cmd_name.as_str(), "env" | "printenv" | "set")
                    && args.is_empty()
                    && resolved.wrappers.is_empty()
                {
                    saw_env_dump = true;
                }

                // Only later pipeline stages can act as stdin sinks.
                if stage_idx == 0 {
                    continue;
                }

                let is_shell_sink = is_stdin_script_sink(&cmd_name, args, self.kb);

                if is_shell_sink {
                    if saw_downloader {
                        let sev = if via_priv {
                            RiskLevel::Critical
                        } else {
                            RiskLevel::High
                        };
                        let msg = if via_priv {
                            "This command downloads remote content and pipes it directly into a privileged shell interpreter without letting you inspect it first."
                        } else {
                            "This command executes a remote script without first allowing the user to inspect it."
                        };
                        self.push_finding(
                            "COF003",
                            sev,
                            msg,
                            pipeline.span,
                            Some(
                                "Download the script and inspect its contents before executing it.",
                            ),
                        );
                    } else if saw_decoder {
                        let sev = if via_priv {
                            RiskLevel::Critical
                        } else {
                            RiskLevel::High
                        };
                        self.push_finding(
                            "COF013",
                            sev,
                            "Decodes obfuscated/Base64 data and pipes it directly into a shell or interpreter for execution.",
                            pipeline.span,
                            Some("Decode the payload to standard output first (without piping to a shell) so you can read what it does."),
                        );
                    } else {
                        // Even without curl/base64, piping into a shell executes streamed commands!
                        let sev = if via_priv {
                            RiskLevel::Critical
                        } else {
                            RiskLevel::High
                        };
                        self.push_finding(
                            "COF017",
                            sev,
                            &format!(
                                "Pipes standard output directly into `{}` for execution.",
                                sanitize_inline(&cmd_name)
                            ),
                            pipeline.span,
                            Some("Inspect the piped output first before sending it to a shell interpreter."),
                        );
                        if let Some(ref payload) = literal_echo_payload {
                            self.analyze_inline_shell_text(
                                payload,
                                &format!("Piped into `{cmd_name}`"),
                                pipeline.span,
                                via_priv,
                            );
                        }
                    }
                }

                // Exfiltrating sensitive data or env vars over the network (`cat ~/.ssh/id_rsa | nc ...`, `env | curl ...`).
                let is_network_sink = matches!(
                    cmd_name.as_str(),
                    "nc" | "netcat" | "ncat" | "curl" | "wget" | "ssh"
                );
                if (saw_sensitive_read || saw_env_dump) && is_network_sink {
                    self.push_finding(
                        "COF014",
                        RiskLevel::Critical,
                        "Pipes sensitive local files or environment variables directly into a network transmission tool.",
                        pipeline.span,
                        Some("Avoid sending environment variables or sensitive files over network streams."),
                    );
                }

                // `... | tee /etc/...` or `... | tee ~/.bashrc`
                if cmd_name == "tee" {
                    let parsed = NormalizedArgs::parse("tee", args, self.kb, None);
                    let appends = parsed.has_flag(Some('a'), Some("append"));
                    for arg in parsed.positionals {
                        let p = arg.display_value();
                        self.check_write_target_path(&p, simple.span, "tee", !appends);
                    }
                }
            }
        }
    }

    fn visit_simple(&mut self, simple: &SimpleCommand) {
        // Check prefix/standalone environment assignments.
        for assign in &simple.assignments {
            self.any_state_change = true;
            self.check_env_assignment(
                &assign.name,
                &assign.value.display_value(),
                assign.value.has_variables(),
                assign.span,
            );
            self.visit_word_embedded(&assign.value);
        }

        // Visit embedded command substitutions and process substitutions in all words.
        for word in &simple.words {
            self.visit_word_embedded(word);
            self.check_url_homograph(word);
        }

        // Resolve wrappers (`sudo`, `doas`, `pkexec`, `su`, `env`, `nohup`, `timeout`, `xargs`, etc.).
        let resolved = resolve_invocation(&simple.words);

        // Determine effective program name for redirect context (e.g., `nc < ~/.ssh/id_rsa` or `bash <<< ...`).
        let effective_prog = resolved
            .target_words
            .first()
            .filter(|w| !w.has_variables() && !w.has_command_substitution())
            .map(|w| basename(&w.display_value()).to_string());

        // Check redirections (including `>& file`, `/dev/tcp/`, `< sensitive`, and `<<<` into shell).
        for redir in &simple.redirects {
            self.check_redirect(redir, effective_prog.as_deref());
            if redir.kind == RedirectKind::HereString {
                if let Some(ref p) = effective_prog {
                    if SHELL_ONLY_INTERPRETERS.contains(&p.as_str()) {
                        self.check_shell_herestring(
                            p,
                            &redir.target,
                            simple.span,
                            resolved.via_privilege,
                        );
                    }
                }
            }
        }

        if simple.words.is_empty() {
            return;
        }

        // Inspect environment assignments discovered inside wrappers (e.g., `sudo FOO=1`, `env LD_PRELOAD=...`).
        for env_ov in &resolved.env_assignments {
            self.any_state_change = true;
            self.check_env_assignment(
                &env_ov.name,
                &env_ov.value,
                env_ov.word.has_variables(),
                env_ov.word.span,
            );
        }

        // Emit privilege escalation finding when any privilege wrapper was used.
        if resolved.via_privilege {
            self.any_state_change = true;
            let priv_wrapper_name: String = resolved
                .wrappers
                .iter()
                .find(|w| w.is_privilege)
                .map(|w| w.name.clone())
                .or_else(|| {
                    resolved
                        .target_words
                        .first()
                        .map(|w| basename(&w.display_value()).to_string())
                })
                .unwrap_or_else(|| "sudo".to_string());
            let priv_span = resolved
                .wrappers
                .iter()
                .find(|w| w.is_privilege)
                .map_or(simple.span, |w| w.span);
            let sev = if resolved.privilege_shell {
                RiskLevel::High
            } else {
                RiskLevel::Medium
            };
            self.push_finding(
                "COF004",
                sev,
                &format!(
                    "Runs command with elevated privileges via `{}`.",
                    sanitize_inline(&priv_wrapper_name)
                ),
                priv_span,
                None,
            );
        }

        // If a wrapper had unparseable/ambiguous arguments, guarantee at least UNKNOWN.
        if resolved.uncertain {
            self.push_finding(
                "COF019",
                RiskLevel::Unknown,
                "Wrapper command uses options whose effect on argument parsing cannot be determined statically.",
                simple.span,
                None,
            );
        }

        // Handle `su -c '...'` inline script under elevated privileges.
        if let Some(su_script) = resolved.su_inline_script {
            if let Some(lit) = su_script.static_value() {
                self.analyze_inline_shell_text(&lit, "Inside `su -c`", simple.span, true);
            } else {
                self.push_finding(
                    "COF017",
                    RiskLevel::Critical,
                    "`su -c` executes a dynamically constructed command string with elevated privileges.",
                    simple.span,
                    None,
                );
            }
            return;
        }

        // Check `xargs` specific risk when wrapping a shell or `rm`.
        if resolved.via_xargs {
            self.any_state_change = true;
            if let Some(target_prog) = resolved.target_words.first() {
                let target_val = target_prog.display_value();
                let target_base = basename(&target_val);
                if SHELL_ONLY_INTERPRETERS.contains(&target_base)
                    || SCRIPTING_INTERPRETERS.contains(&target_base)
                {
                    self.push_finding(
                        "COF017",
                        if resolved.via_privilege {
                            RiskLevel::Critical
                        } else {
                            RiskLevel::High
                        },
                        "`xargs` invokes a shell or interpreter on streamed input items, which can lead to command injection.",
                        simple.span,
                        Some("Pass arguments directly to a safe command with `xargs -0` instead of invoking a shell."),
                    );
                } else if target_base == "rm" {
                    self.push_finding(
                        "COF002",
                        RiskLevel::High,
                        "`xargs rm` deletes every path received on standard input.",
                        simple.span,
                        Some("Preview piped items with `xargs echo` before passing them to `rm`."),
                    );
                }
            }
        }

        self.analyze_target_words(
            resolved.target_words,
            simple.span,
            resolved.via_privilege,
            !resolved.wrappers.is_empty(),
        );
    }

    fn analyze_target_words(
        &mut self,
        target_words: &[Word],
        span: Span,
        via_privilege: bool,
        unwrapped_from_wrapper: bool,
    ) {
        let Some(prog_word) = target_words.first() else {
            return;
        };

        // Check for dynamic command name (`$CMD arg` or `$(...) arg`).
        if prog_word.has_variables() || prog_word.has_command_substitution() {
            self.any_state_change = true;
            let sev = if via_privilege {
                RiskLevel::Critical
            } else {
                RiskLevel::High
            };
            let rule = if prog_word.has_command_substitution() {
                "COF017"
            } else {
                "COF018"
            };
            self.push_finding(
                rule,
                sev,
                &format!(
                    "The executable name `{}` depends on an unresolved variable or command substitution.",
                    sanitize_inline(&prog_word.raw)
                ),
                prog_word.span,
                None,
            );
            return;
        }

        let raw_prog = prog_word.display_value();
        let inner_prog = basename(&raw_prog).to_string();
        let args = &target_words[1..];

        // Check if executing a file previously downloaded in the same command (`curl -o i.sh ... && ./i.sh`).
        let norm_prog = normalize_path(&raw_prog);
        if self.downloaded_files.contains(&norm_prog) || self.downloaded_files.contains(&inner_prog)
        {
            self.push_finding(
                "COF003",
                if via_privilege {
                    RiskLevel::Critical
                } else {
                    RiskLevel::High
                },
                &format!(
                    "Executes `{}` immediately after downloading it from a remote URL without inspection.",
                    sanitize_inline(&raw_prog)
                ),
                span,
                Some("Inspect the downloaded file before making it executable or running it."),
            );
        }

        // Flag unknown commands even when nested inside wrappers / `find -exec` / inline scripts.
        if self.kb.lookup(&raw_prog).is_none()
            || (raw_prog.contains('/')
                && !matches!(
                    raw_prog.rsplit_once('/'),
                    Some(("/bin" | "/usr/bin" | "/sbin" | "/usr/sbin", _))
                ))
        {
            self.push_finding(
                "COF019",
                RiskLevel::Unknown,
                &format!(
                    "Command `{}` is not a standard known binary in Coffee's local database.",
                    sanitize_inline(&raw_prog)
                ),
                prog_word.span,
                None,
            );
        }

        // Determine if command mutates state (for INFO vs LOW baseline).
        // `env` is read-only ONLY when it launches nothing and has no env assignments.
        let read_only = if inner_prog == "env" && (unwrapped_from_wrapper || !args.is_empty()) {
            false
        } else {
            is_read_only_invocation(&inner_prog, args, self.kb)
        };
        if !read_only {
            self.any_state_change = true;
        }

        // Check inline credentials across arguments (skip pure search patterns in grep).
        if inner_prog != "grep" {
            self.check_inline_credentials(&inner_prog, args);
        }

        // Dispatch command-specific AST checks.
        match inner_prog.as_str() {
            "rm" => self.check_rm(args, span, via_privilege),
            "find" => self.check_find(args, span, via_privilege),
            "rsync" => self.check_rsync(args, span),
            "chmod" => self.check_chmod(args, span, via_privilege),
            "chown" => self.check_chown(args, span, via_privilege),
            "dd" => self.check_dd(args, span),
            "fdisk" | "parted" | "gdisk" | "sfdisk" | "wipefs" => {
                self.check_disk_tool(&inner_prog, args, span);
            }
            "diskutil" => self.check_diskutil(args, span),
            "mkfs" => self.push_finding(
                "COF005",
                RiskLevel::Critical,
                "Formats a disk or partition with a new filesystem, erasing existing data.",
                span,
                None,
            ),
            "truncate" => self.check_truncate(args, span),
            "tee" => self.check_tee(args, span),
            "mv" | "cp" | "ln" => self.check_file_dest_tool(&inner_prog, args, span),
            "tar" => self.check_tar(args, span),
            "unzip" => self.check_unzip(args, span),
            "kill" | "pkill" => self.check_kill_pkill(&inner_prog, args, span),
            "sed" => self.check_sed(args, span),
            "awk" => self.check_awk(args, span),
            "curl" | "wget" => self.check_curl_wget(&inner_prog, args, span),
            "ssh" => self.check_ssh(args, span),
            "scp" | "nc" | "netcat" | "ncat" => {
                self.check_network_transfer(&inner_prog, args, span);
            }
            "git" => self.check_git(args, span),
            "docker" | "docker-compose" => self.check_docker(&inner_prog, args, span),
            "kubectl" => self.check_kubectl(args, span),
            "pip" | "pip3" | "npm" | "cargo" | "apt" | "apt-get" | "pacman" => {
                self.check_package_tool(&inner_prog, args, span);
            }
            "crontab" => self.check_crontab(args, span),
            "systemctl" => self.check_systemctl(args, span),
            "eval" => self.check_eval(args, span, via_privilege),
            "source" | "." => self.check_source(args, span, via_privilege),
            "sh" | "bash" | "zsh" | "dash" | "ksh" | "fish" | "ash" => {
                self.check_shell_exec(&inner_prog, args, span, via_privilege);
            }
            "python" | "python3" | "node" | "perl" | "ruby" | "php" => {
                self.check_script_inline(&inner_prog, args, span, via_privilege);
            }
            "export" => self.check_export(args, span),
            p if p.starts_with("mkfs.") => self.push_finding(
                "COF005",
                RiskLevel::Critical,
                &format!(
                    "Formats a disk or partition using `{}`.",
                    sanitize_inline(p)
                ),
                span,
                None,
            ),
            _ => {}
        }

        // Check sensitive file access on file-reading / encoding / archiving / copying commands (not `echo`).
        if matches!(
            inner_prog.as_str(),
            "cat"
                | "head"
                | "tail"
                | "less"
                | "more"
                | "base64"
                | "diff"
                | "xxd"
                | "strings"
                | "od"
                | "hexdump"
                | "cp"
                | "mv"
                | "ln"
                | "tar"
                | "scp"
                | "rsync"
                | "chmod"
                | "chown"
                | "sed"
                | "awk"
                | "grep"
        ) {
            self.check_sensitive_file_args(&inner_prog, args);
        }

        // Check shell startup / persistence file modification by file-writing/linking commands.
        if matches!(
            inner_prog.as_str(),
            "cp" | "mv" | "ln" | "rm" | "sed" | "tee" | "truncate" | "chmod" | "chown"
        ) {
            let parsed = NormalizedArgs::parse(&inner_prog, args, self.kb, None);
            let mutates = inner_prog != "sed" || parsed.has_flag(Some('i'), Some("in-place"));
            if mutates {
                for arg in parsed.positionals {
                    let val = arg.display_value();
                    if is_shell_startup_file(&val) {
                        self.push_finding(
                            "COF011",
                            RiskLevel::High,
                            &format!(
                                "Modifies shell startup file `{}` using `{}`.",
                                sanitize_inline(&val),
                                inner_prog
                            ),
                            arg.span,
                            None,
                        );
                    }
                    if is_persistence_path(&val) {
                        self.push_finding(
                            "COF012",
                            RiskLevel::High,
                            &format!(
                                "Modifies persistence-related path `{}` using `{}`.",
                                sanitize_inline(&val),
                                inner_prog
                            ),
                            arg.span,
                            None,
                        );
                    }
                }
            }
        }

        // Check unresolved variables & command substitutions in destructive commands.
        if DESTRUCTIVE_COMMANDS_FOR_VARS.contains(&inner_prog.as_str()) {
            let parsed = NormalizedArgs::parse(&inner_prog, args, self.kb, None);
            let rm_recursive = inner_prog == "rm"
                && (parsed.has_flag(Some('r'), Some("recursive")) || parsed.has_short('R'));
            for arg in args {
                if arg.has_command_substitution() {
                    self.push_finding(
                        "COF017",
                        RiskLevel::High,
                        &format!(
                            "Uses command substitution `{}` as an argument to `{}`; target paths/IDs are unknown until runtime.",
                            sanitize_inline(&arg.raw),
                            inner_prog
                        ),
                        arg.span,
                        None,
                    );
                } else if arg.has_variables() {
                    let val = arg.display_value();
                    let stripped = val
                        .trim_start_matches('$')
                        .trim_end_matches("/*")
                        .trim_end_matches('/');
                    let expands_to_root_if_empty = rm_recursive
                        && (val.ends_with('/') || val.ends_with("/*"))
                        && val.starts_with('$')
                        && !stripped.contains('/');
                    let sev = if expands_to_root_if_empty {
                        RiskLevel::Critical
                    } else if rm_recursive {
                        RiskLevel::High
                    } else {
                        RiskLevel::Medium
                    };
                    let msg = if expands_to_root_if_empty {
                        format!(
                            "Unresolved variable `{}` followed by `/` inside recursive `rm`: if the variable is empty at runtime, this expands to `rm -rf /`.",
                            sanitize_inline(&arg.raw)
                        )
                    } else {
                        format!(
                            "Target `{}` in `{}` depends on an unresolved shell variable.",
                            sanitize_inline(&arg.raw),
                            inner_prog
                        )
                    };
                    self.push_finding("COF018", sev, &msg, arg.span, None);
                }
            }
        }
    }

    fn check_env_assignment(&mut self, name: &str, value: &str, has_vars: bool, span: Span) {
        if DANGEROUS_ENV_OVERRIDES.contains(&name) {
            self.push_finding(
                "COF017",
                RiskLevel::High,
                &format!(
                    "Environment override `{}` can alter which executable, library, or code runs.",
                    sanitize_inline(name)
                ),
                span,
                None,
            );
        }
        if looks_like_secret_var_name(name) && !value.is_empty() && !has_vars {
            self.push_finding(
                "COF010",
                RiskLevel::High,
                &format!(
                    "Assigns a literal credential/secret value to `{}` directly on the command line.",
                    sanitize_inline(name)
                ),
                span,
                None,
            );
        }
    }

    fn check_url_homograph(&mut self, word: &Word) {
        let val = word.display_value();
        if url_has_non_ascii_host(&val) {
            self.push_finding(
                "COF020",
                RiskLevel::High,
                &format!(
                    "URL `{}` contains non-ASCII characters in its hostname (possible look-alike / IDN homograph domain).",
                    sanitize_inline(&val)
                ),
                word.span,
                Some("Verify the domain's Punycode spelling before connecting or downloading."),
            );
        }
    }

    fn visit_word_embedded(&mut self, word: &Word) {
        for part in &word.parts {
            match part {
                WordPart::CommandSubstitution {
                    parsed: Some(inner),
                    span,
                    backtick,
                    ..
                } => {
                    let previous = self.offset;
                    self.offset += span.start + if *backtick { 1 } else { 2 };
                    self.visit_script(inner);
                    self.offset = previous;
                }
                WordPart::Unsupported {
                    kind, raw, span, ..
                } if kind == "process_substitution" => {
                    if let Some(inner_cmd) = strip_process_substitution(raw) {
                        self.analyze_inline_shell_text(
                            inner_cmd,
                            "Inside process substitution",
                            *span,
                            false,
                        );
                    }
                }
                _ => {}
            }
        }
    }

    fn check_redirect(&mut self, redir: &Redirect, prog: Option<&str>) {
        self.visit_word_embedded(&redir.target);
        let target = redir.target.display_value();

        // Bash `/dev/tcp/<host>/<port>` or `/dev/udp/<host>/<port>` in ANY redirect -> CRITICAL!
        if is_net_pseudo_device(&target) {
            self.any_state_change = true;
            self.push_finding(
                "COF003",
                RiskLevel::Critical,
                &format!(
                    "Redirection opens a raw network socket via `{}` (commonly used for reverse shells or data exfiltration).",
                    sanitize_inline(&target)
                ),
                redir.span,
                Some("Do not redirect shell streams to `/dev/tcp` or `/dev/udp` network sockets."),
            );
            return;
        }

        // Input redirects (`<` or `<>`): check sensitive file access and network exfiltration!
        if matches!(redir.kind, RedirectKind::Input | RedirectKind::InputOutput)
            && (is_sensitive_path(&target) || is_env_file_path(&target))
        {
            let is_network_tool = prog
                .is_some_and(|p| matches!(p, "nc" | "netcat" | "ncat" | "curl" | "wget" | "ssh"));
            if is_network_tool {
                let sev = if is_high_severity_sensitive_path(&target) {
                    RiskLevel::Critical
                } else {
                    RiskLevel::High
                };
                self.push_finding(
                    "COF014",
                    sev,
                    &format!(
                        "Feeds sensitive file `{}` into network tool `{}` via input redirection.",
                        sanitize_inline(&target),
                        sanitize_inline(prog.unwrap_or("network command"))
                    ),
                    redir.span,
                    Some("Do not redirect private keys, credentials, or `.env` files into network sockets."),
                );
            } else {
                let sev = if is_high_severity_sensitive_path(&target) {
                    RiskLevel::High
                } else {
                    RiskLevel::Medium
                };
                self.push_finding(
                    "COF009",
                    sev,
                    &format!(
                        "Reads sensitive credential or system file `{}` via input redirection.",
                        sanitize_inline(&target)
                    ),
                    redir.span,
                    None,
                );
            }
        }

        // In bash/zsh, `>& file` with no leading FD and a non-numeric target (not `-`)
        // behaves like `&> file` (truncates and overwrites `file` with stdout + stderr).
        let is_bash_file_dup = redir.kind == RedirectKind::DupOutput
            && redir.fd.is_none()
            && !is_fd_number_or_close(&target);

        let writes = redir.kind.writes_to_file() || is_bash_file_dup;
        if !writes {
            return;
        }
        if normalize_path(&target) == "/dev/null" {
            return;
        }
        self.any_state_change = true;

        let overwrites = redir.kind.is_destructive_overwrite() || is_bash_file_dup;
        self.check_write_target_path(&target, redir.span, redir.kind.symbol(), overwrites);
    }

    fn check_write_target_path(
        &mut self,
        target: &str,
        span: Span,
        op_label: &str,
        overwrites: bool,
    ) {
        if normalize_path(target) == "/dev/null" {
            return;
        }

        if is_raw_block_device(&normalize_path(target)) {
            self.push_finding(
                "COF006",
                RiskLevel::Critical,
                &format!(
                    "Writes raw data directly to block device `{}` via `{}`.",
                    sanitize_inline(target),
                    sanitize_inline(op_label)
                ),
                span,
                None,
            );
            return;
        }

        if is_shell_startup_file(target) {
            self.push_finding(
                "COF011",
                RiskLevel::High,
                &format!(
                    "Modifies shell startup file `{}` via `{}`.",
                    sanitize_inline(target),
                    sanitize_inline(op_label)
                ),
                span,
                None,
            );
        }

        if is_persistence_path(target) {
            self.push_finding(
                "COF012",
                RiskLevel::High,
                &format!(
                    "Writes to persistence-related path `{}` via `{}`.",
                    sanitize_inline(target),
                    sanitize_inline(op_label)
                ),
                span,
                None,
            );
        }

        if overwrites {
            let sev = if is_system_path(target) || is_sensitive_path(target) {
                RiskLevel::High
            } else {
                RiskLevel::Medium
            };
            self.push_finding(
                "COF007",
                sev,
                &format!(
                    "Operation `{}` truncates and overwrites `{}`.",
                    sanitize_inline(op_label),
                    sanitize_inline(target)
                ),
                span,
                None,
            );
        }
    }

    fn check_shell_herestring(&mut self, prog: &str, target: &Word, span: Span, via_priv: bool) {
        if target.has_command_substitution() {
            if word_contains_downloader(target) {
                self.push_finding(
                    "COF003",
                    if via_priv {
                        RiskLevel::Critical
                    } else {
                        RiskLevel::High
                    },
                    &format!(
                        "`{prog} <<<` executes content fetched from a remote URL without inspection."
                    ),
                    span,
                    Some("Download and inspect the remote script before running it."),
                );
            } else {
                self.push_finding(
                    "COF017",
                    if via_priv {
                        RiskLevel::Critical
                    } else {
                        RiskLevel::High
                    },
                    &format!("`{prog} <<<` executes dynamically substituted shell code."),
                    span,
                    None,
                );
            }
        } else if let Some(lit) = target.static_value() {
            self.analyze_inline_shell_text(&lit, &format!("Inside `{prog} <<<`"), span, via_priv);
        } else {
            self.push_finding(
                "COF017",
                RiskLevel::High,
                &format!("`{prog} <<<` executes dynamically expanded shell input."),
                span,
                None,
            );
        }
    }

    fn check_rm(&mut self, args: &[Word], span: Span, via_priv: bool) {
        let parsed = NormalizedArgs::parse("rm", args, self.kb, None);
        let recursive = parsed.has_flag(Some('r'), Some("recursive")) || parsed.has_short('R');
        let force = parsed.has_flag(Some('f'), Some("force"));
        let no_preserve_root = parsed.has_long("no-preserve-root");

        if no_preserve_root {
            self.push_finding(
                "COF001",
                RiskLevel::Critical,
                "Uses `--no-preserve-root`, explicitly bypassing root directory deletion protection.",
                span,
                None,
            );
        }

        for arg in parsed.positionals {
            let val = arg.display_value();
            let is_broad = is_broad_deletion_path(&val);

            if recursive && is_broad {
                self.push_finding(
                    "COF001",
                    RiskLevel::Critical,
                    &format!(
                        "Recursively deletes broad or critical path `{}` permanently.",
                        sanitize_inline(&val)
                    ),
                    span,
                    None,
                );
            } else if recursive {
                let sev = if force || via_priv {
                    RiskLevel::High
                } else {
                    RiskLevel::Medium
                };
                self.push_finding(
                    "COF002",
                    sev,
                    &format!(
                        "Recursively{} deletes `{}` permanently without moving it to Trash.",
                        if force { " and forcefully" } else { "" },
                        sanitize_inline(&val)
                    ),
                    span,
                    None,
                );
            } else if is_broad || is_system_path(&val) || is_sensitive_path(&val) {
                self.push_finding(
                    "COF002",
                    RiskLevel::High,
                    &format!(
                        "Deletes critical or sensitive path `{}` permanently.",
                        sanitize_inline(&val)
                    ),
                    span,
                    None,
                );
            }
        }
    }

    fn check_find(&mut self, args: &[Word], span: Span, via_priv: bool) {
        // Collect search root paths before the first predicate (`-flag`, `(`, `!`).
        let mut roots: Vec<String> = Vec::new();
        for arg in args {
            let v = arg.display_value();
            if v.starts_with('-') || v == "(" || v == "!" {
                break;
            }
            roots.push(v);
        }
        let targets_broad_root = roots.iter().any(|r| is_broad_deletion_path(r));

        // Direct `-delete` predicate.
        if args.iter().any(|w| w.display_value() == "-delete") {
            if targets_broad_root {
                self.push_finding(
                    "COF001",
                    RiskLevel::Critical,
                    "`find -delete` recursively deletes matched files starting from a broad root/system path.",
                    span,
                    None,
                );
            } else {
                self.push_finding(
                    "COF002",
                    if via_priv {
                        RiskLevel::High
                    } else {
                        RiskLevel::Medium
                    },
                    "`find -delete` deletes matched files directly during traversal.",
                    span,
                    Some("Run `find` without `-delete` first to preview every matched path."),
                );
            }
        }

        // Extract and analyze every `-exec` / `-execdir` / `-ok` / `-okdir` subcommand!
        let mut i = 0;
        while i < args.len() {
            let v = args[i].display_value();
            if matches!(v.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
                let start = i + 1;
                let mut end = start;
                while end < args.len() {
                    let tok = args[end].display_value();
                    if tok == ";" || tok == "+" {
                        break;
                    }
                    end += 1;
                }
                if start < end {
                    let mut exec_words: Vec<Word> = args[start..end].to_vec();
                    // Substitute `{}` placeholder with the first search root (if any) so
                    // `find / -exec rm -rf {} +` sees `/`!
                    if let Some(root) = roots.first() {
                        for w in &mut exec_words {
                            if w.display_value() == "{}" {
                                w.raw.clone_from(root);
                                w.parts = vec![WordPart::Literal {
                                    value: root.clone(),
                                    quote: crate::parser::ast::QuoteStyle::Unquoted,
                                    span: w.span,
                                }];
                            }
                        }
                    }
                    let inner_resolved = resolve_invocation(&exec_words);
                    let inner_via_priv = via_priv || inner_resolved.via_privilege;
                    self.analyze_target_words(
                        inner_resolved.target_words,
                        span,
                        inner_via_priv,
                        true,
                    );
                }
                i = end + 1;
                continue;
            }
            i += 1;
        }
    }

    fn check_rsync(&mut self, args: &[Word], span: Span) {
        let parsed = NormalizedArgs::parse("rsync", args, self.kb, None);
        let dry_run = parsed.has_flag(Some('n'), Some("dry-run"));
        let has_delete = parsed.flags.iter().any(|f| {
            f.long
                .as_deref()
                .is_some_and(|l| l == "delete" || l.starts_with("delete-"))
        });

        if has_delete && !dry_run {
            self.push_finding(
                "COF002",
                RiskLevel::High,
                "`rsync --delete` deletes destination files that do not exist in the source.",
                span,
                Some("Run with `--dry-run` (`-n`) first to verify which destination files would be deleted."),
            );
        }

        let has_remote_dest = parsed
            .positionals
            .last()
            .is_some_and(|w| looks_like_remote_spec(&w.display_value()));
        if has_remote_dest
            && parsed.positionals.iter().any(|w| {
                is_sensitive_path(&w.display_value()) || is_env_file_path(&w.display_value())
            })
        {
            self.push_finding(
                "COF014",
                RiskLevel::High,
                "Synchronizes potentially sensitive local files to a remote host using `rsync`.",
                span,
                None,
            );
        }
    }

    fn check_chmod(&mut self, args: &[Word], span: Span, via_priv: bool) {
        let parsed = NormalizedArgs::parse("chmod", args, self.kb, None);
        let recursive = parsed.has_flag(Some('R'), Some("recursive"));

        // When `--reference=RFILE` is passed, every positional is a target path (no mode positional).
        if parsed.has_long("reference") {
            let targets_broad = parsed.positionals.iter().any(|w| {
                let p = w.display_value();
                is_broad_deletion_path(&p) || is_system_path(&p)
            });
            if recursive && targets_broad {
                self.push_finding(
                    "COF008",
                    RiskLevel::Critical,
                    "Applies recursive permission changes via `--reference` to a broad or system directory.",
                    span,
                    None,
                );
            } else if targets_broad {
                self.push_finding(
                    "COF008",
                    RiskLevel::High,
                    "Copies permissions via `--reference` onto a system or critical path.",
                    span,
                    None,
                );
            }
            return;
        }

        let Some(mode_word) = parsed.positionals.first() else {
            return;
        };
        let mode = mode_word.display_value();
        let targets = &parsed.positionals[1..];
        let targets_broad = targets.iter().any(|w| {
            let p = w.display_value();
            is_broad_deletion_path(&p) || is_system_path(&p)
        });

        let sets_suid_sgid = is_suid_or_sgid_mode(&mode);
        let world_writable = is_world_writable_mode(&mode);

        if sets_suid_sgid {
            self.push_finding(
                "COF008",
                RiskLevel::Critical,
                &format!(
                    "Sets setuid/setgid bit (`{}`), allowing execution with elevated owner/group privileges.",
                    sanitize_inline(&mode)
                ),
                span,
                Some("Avoid setting setuid/setgid bits unless strictly required and audited."),
            );
        } else if world_writable {
            let sev = if (via_priv || recursive) && targets_broad {
                RiskLevel::Critical
            } else {
                RiskLevel::High
            };
            self.push_finding(
                "COF008",
                sev,
                &format!(
                    "Grants world-writable permissions (`{}`){}, allowing any local user to modify files.",
                    sanitize_inline(&mode),
                    if recursive { " recursively" } else { "" }
                ),
                span,
                Some("Choose permissions appropriate to the intended users (e.g., `755` for directories/executables or `644` for regular files)."),
            );
        } else if recursive && targets_broad {
            self.push_finding(
                "COF008",
                RiskLevel::Critical,
                "Applies recursive permission changes to a broad or system directory.",
                span,
                None,
            );
        }
    }

    fn check_chown(&mut self, args: &[Word], span: Span, _via_priv: bool) {
        let parsed = NormalizedArgs::parse("chown", args, self.kb, None);
        let recursive = parsed.has_flag(Some('R'), Some("recursive"));
        let targets = if parsed.has_long("reference") {
            &parsed.positionals[..]
        } else if parsed.positionals.len() >= 2 {
            &parsed.positionals[1..]
        } else {
            return;
        };
        let targets_broad = targets.iter().any(|w| {
            let p = w.display_value();
            is_broad_deletion_path(&p) || is_system_path(&p)
        });
        if recursive && targets_broad {
            self.push_finding(
                "COF008",
                RiskLevel::Critical,
                "Recursively changes ownership across a system or root directory, which can break OS services and sudo.",
                span,
                None,
            );
        } else if parsed.has_long("reference") && targets_broad {
            self.push_finding(
                "COF008",
                RiskLevel::High,
                "Copies ownership via `--reference` onto a system or critical path.",
                span,
                None,
            );
        }
    }

    fn check_dd(&mut self, args: &[Word], span: Span) {
        for arg in args {
            let val = arg.display_value();
            if let Some(src) = val.strip_prefix("if=") {
                if is_sensitive_path(src) || is_env_file_path(src) {
                    let sev = if is_high_severity_sensitive_path(src) {
                        RiskLevel::High
                    } else {
                        RiskLevel::Medium
                    };
                    self.push_finding(
                        "COF009",
                        sev,
                        &format!(
                            "`dd` reads directly from sensitive file `{}`.",
                            sanitize_inline(src)
                        ),
                        arg.span,
                        None,
                    );
                }
            } else if let Some(target) = val.strip_prefix("of=") {
                if is_raw_block_device(&normalize_path(target)) {
                    self.push_finding(
                        "COF006",
                        RiskLevel::Critical,
                        &format!(
                            "`dd` writes raw bytes directly to block device `{}`.",
                            sanitize_inline(target)
                        ),
                        span,
                        None,
                    );
                } else if normalize_path(target) != "/dev/null" {
                    let sev = if is_system_path(target) {
                        RiskLevel::High
                    } else {
                        RiskLevel::Medium
                    };
                    self.push_finding(
                        "COF007",
                        sev,
                        &format!(
                            "`dd` writes raw output directly to `{}`.",
                            sanitize_inline(target)
                        ),
                        span,
                        None,
                    );
                }
            }
        }
    }

    fn check_disk_tool(&mut self, prog: &str, args: &[Word], span: Span) {
        let parsed = NormalizedArgs::parse(prog, args, self.kb, None);
        if prog == "fdisk" && parsed.has_flag(Some('l'), Some("list")) {
            return;
        }
        self.push_finding(
            "COF005",
            RiskLevel::Critical,
            &format!(
                "`{}` modifies disk partition tables or wipes filesystem signatures.",
                sanitize_inline(prog)
            ),
            span,
            None,
        );
    }

    fn check_diskutil(&mut self, args: &[Word], span: Span) {
        if let Some(sub) = args.first() {
            let s = sub.display_value();
            if matches!(
                s.as_str(),
                "eraseDisk"
                    | "eraseVolume"
                    | "partitionDisk"
                    | "zeroDisk"
                    | "randomDisk"
                    | "secureErase"
            ) {
                self.push_finding(
                    "COF005",
                    RiskLevel::Critical,
                    &format!("`diskutil {s}` destructively erases or repartitions a disk/volume."),
                    span,
                    None,
                );
            }
        }
    }

    fn check_truncate(&mut self, args: &[Word], span: Span) {
        let parsed = NormalizedArgs::parse("truncate", args, self.kb, None);
        if parsed
            .positionals
            .iter()
            .any(|w| is_raw_block_device(&normalize_path(&w.display_value())))
        {
            self.push_finding(
                "COF006",
                RiskLevel::Critical,
                "`truncate` targets a raw block device directly.",
                span,
                None,
            );
            return;
        }
        let targets_sys = parsed
            .positionals
            .iter()
            .any(|w| is_system_path(&w.display_value()));
        let sev = if targets_sys {
            RiskLevel::High
        } else {
            RiskLevel::Medium
        };
        self.push_finding(
            "COF007",
            sev,
            "`truncate` shrinks or clears existing file contents directly.",
            span,
            None,
        );
    }

    fn check_tee(&mut self, args: &[Word], span: Span) {
        let parsed = NormalizedArgs::parse("tee", args, self.kb, None);
        for target in parsed.positionals {
            let val = target.display_value();
            if val == "-" {
                continue;
            }
            if is_raw_block_device(&normalize_path(&val)) {
                self.push_finding(
                    "COF006",
                    RiskLevel::Critical,
                    &format!(
                        "`tee` writes raw stream data directly to block device `{}`.",
                        sanitize_inline(&val)
                    ),
                    target.span,
                    None,
                );
            } else if is_system_path(&val) {
                self.push_finding(
                    "COF007",
                    RiskLevel::High,
                    &format!(
                        "`tee` overwrites or appends directly to system file `{}`.",
                        sanitize_inline(&val)
                    ),
                    span,
                    None,
                );
            }
        }
    }

    fn check_file_dest_tool(&mut self, prog: &str, args: &[Word], span: Span) {
        let parsed = NormalizedArgs::parse(prog, args, self.kb, None);
        if let Some(dest) = parsed.positionals.last() {
            let dest_val = dest.display_value();
            if is_raw_block_device(&normalize_path(&dest_val)) {
                self.push_finding(
                    "COF006",
                    RiskLevel::Critical,
                    &format!(
                        "`{prog}` writes directly to raw block device `{}`.",
                        sanitize_inline(&dest_val)
                    ),
                    dest.span,
                    None,
                );
            } else if is_system_path(&dest_val) {
                self.push_finding(
                    "COF007",
                    RiskLevel::High,
                    &format!(
                        "`{prog}` overwrites or links a system file at `{}`.",
                        sanitize_inline(&dest_val)
                    ),
                    span,
                    None,
                );
            }
        }

        // For `mv`, moving a critical/broad source path away is just as destructive as overwriting it.
        if prog == "mv" && parsed.positionals.len() >= 2 {
            for src in &parsed.positionals[..parsed.positionals.len() - 1] {
                let src_val = src.display_value();
                if is_broad_deletion_path(&src_val) {
                    self.push_finding(
                        "COF001",
                        RiskLevel::Critical,
                        &format!(
                            "`mv` moves broad or critical directory `{}` out of place.",
                            sanitize_inline(&src_val)
                        ),
                        src.span,
                        None,
                    );
                } else if is_system_path(&src_val) {
                    self.push_finding(
                        "COF007",
                        RiskLevel::High,
                        &format!(
                            "`mv` moves critical system file or directory `{}` away from its expected location.",
                            sanitize_inline(&src_val)
                        ),
                        src.span,
                        None,
                    );
                }
            }
        }
    }

    fn check_tar(&mut self, args: &[Word], _span: Span) {
        let parsed = NormalizedArgs::parse("tar", args, self.kb, None);

        // GNU tar built-in command execution hooks (`--checkpoint-action=exec=...`, `--to-command=...`).
        for val in parsed.values(None, Some("checkpoint-action")) {
            if val.as_str().to_ascii_lowercase().contains("exec=") {
                self.push_finding(
                    "COF017",
                    RiskLevel::High,
                    "`tar --checkpoint-action=exec=...` executes arbitrary shell commands during archive processing.",
                    val.span(),
                    Some("Remove `--checkpoint-action=exec=` and inspect the archive first."),
                );
            }
        }
        for val in parsed.values(None, Some("to-command")) {
            self.push_finding(
                "COF017",
                RiskLevel::High,
                "`tar --to-command` pipes every extracted file into an external command.",
                val.span(),
                None,
            );
        }

        // Extracting directly into `/` or system directories.
        let extracting = parsed.has_flag(Some('x'), Some("extract"));
        if extracting {
            for dir in parsed.values(Some('C'), Some("directory")) {
                let d = dir.as_str();
                if is_broad_deletion_path(&d) {
                    self.push_finding(
                        "COF007",
                        RiskLevel::Critical,
                        &format!(
                            "`tar -x -C {}` extracts archive files directly into a root or broad directory, risking system-wide overwrites.",
                            sanitize_inline(&d)
                        ),
                        dir.span(),
                        Some("Inspect archive paths with `tar -tf` first and extract into an isolated temporary directory."),
                    );
                } else if is_system_path(&d) {
                    self.push_finding(
                        "COF007",
                        RiskLevel::High,
                        &format!(
                            "`tar -x -C {}` extracts archive files directly into a system directory.",
                            sanitize_inline(&d)
                        ),
                        dir.span(),
                        Some("List contents with `tar -tf` before extracting into system paths."),
                    );
                }
            }
        }
    }

    fn check_unzip(&mut self, args: &[Word], _span: Span) {
        let parsed = NormalizedArgs::parse("unzip", args, self.kb, None);
        if parsed.has_short('l') || parsed.has_short('t') {
            return;
        }
        for dir in parsed.values(Some('d'), None) {
            let d = dir.as_str();
            if is_broad_deletion_path(&d) {
                self.push_finding(
                    "COF007",
                    RiskLevel::Critical,
                    &format!(
                        "`unzip -d {}` extracts archive entries directly into a root or broad directory.",
                        sanitize_inline(&d)
                    ),
                    dir.span(),
                    Some("Inspect contents with `unzip -l` first and extract into a temporary directory."),
                );
            } else if is_system_path(&d) {
                self.push_finding(
                    "COF007",
                    RiskLevel::High,
                    &format!(
                        "`unzip -d {}` extracts archive entries directly into a system directory.",
                        sanitize_inline(&d)
                    ),
                    dir.span(),
                    Some("Inspect contents with `unzip -l` first."),
                );
            }
        }
    }

    fn check_kill_pkill(&mut self, prog: &str, args: &[Word], span: Span) {
        if prog == "kill" {
            let force_kill = args.iter().any(|w| {
                let v = w.display_value();
                matches!(
                    v.to_ascii_uppercase().as_str(),
                    "-9" | "-KILL" | "-SIGKILL" | "9" | "KILL" | "SIGKILL"
                )
            });
            // Skip signal specs (`-9`, `-TERM`, `-s TERM`, `-n 9`, `--signal TERM`) and inspect target PIDs.
            let mut i = 0;
            let mut after_dd = false;
            while i < args.len() {
                let v = args[i].display_value();
                if !after_dd {
                    if v == "--" {
                        after_dd = true;
                        i += 1;
                        continue;
                    }
                    if matches!(v.as_str(), "-s" | "-n" | "--signal") {
                        i += 2;
                        continue;
                    }
                    // Negative PID `-1` is a target, NOT a signal when it's `-1` after another signal OR standalone `kill -9 -1`.
                    if v.starts_with('-') && v != "-1" {
                        i += 1;
                        continue;
                    }
                }
                if v == "-1" || v == "1" {
                    let sev = if force_kill {
                        RiskLevel::Critical
                    } else {
                        RiskLevel::High
                    };
                    let detail = if v == "-1" {
                        "`kill ... -1` signals EVERY process owned by the current user (or all processes on the host when run as root)."
                    } else {
                        "`kill ... 1` signals PID 1 (init/systemd), which can crash or terminate the system or container."
                    };
                    self.push_finding("COF007", sev, detail, args[i].span, None);
                } else if v == "0" {
                    self.push_finding(
                        "COF007",
                        RiskLevel::High,
                        "`kill ... 0` signals every process in the current process group.",
                        args[i].span,
                        None,
                    );
                }
                i += 1;
            }
        } else {
            let parsed = NormalizedArgs::parse("pkill", args, self.kb, None);
            let targets_root_user = parsed
                .values(Some('u'), Some("euid"))
                .into_iter()
                .chain(parsed.values(Some('U'), Some("uid")))
                .any(|v| {
                    v.as_str()
                        .split(',')
                        .any(|u| u.trim() == "root" || u.trim() == "0")
                });
            if targets_root_user {
                self.push_finding(
                    "COF007",
                    RiskLevel::High,
                    "`pkill` targets processes owned by `root` (UID 0), which can terminate critical system daemons.",
                    span,
                    Some("Preview matching PIDs with `pgrep` before running `pkill`."),
                );
            }
            for pat in parsed.positionals {
                let p = pat.display_value();
                if matches!(
                    p.as_str(),
                    "." | ".*" | ".+" | "^" | "^.*" | "sshd" | "systemd" | "init"
                ) {
                    self.push_finding(
                        "COF007",
                        RiskLevel::High,
                        &format!(
                            "`pkill {}` uses an overly broad pattern or targets a critical system daemon.",
                            sanitize_inline(&p)
                        ),
                        pat.span,
                        Some("Verify exact matching PIDs with `pgrep -a` before signaling processes."),
                    );
                }
            }
        }
    }

    fn check_package_tool(&mut self, prog: &str, args: &[Word], span: Span) {
        let parsed = NormalizedArgs::parse(prog, args, self.kb, None);
        let first_pos = parsed.positionals.first().map(|w| w.display_value());

        match prog {
            "pip" | "pip3" => {
                if first_pos.as_deref() == Some("install") {
                    for arg in parsed.positionals.iter().skip(1) {
                        let v = arg.display_value();
                        let lower = v.to_ascii_lowercase();
                        if lower.starts_with("http://")
                            || lower.starts_with("https://")
                            || lower.starts_with("git+")
                            || lower.starts_with("hg+")
                            || lower.starts_with("svn+")
                        {
                            self.push_finding(
                                "COF003",
                                RiskLevel::High,
                                &format!(
                                    "`{prog} install` downloads and executes package build code directly from remote URL `{}`.",
                                    sanitize_inline(&v)
                                ),
                                arg.span,
                                Some("Inspect the remote repository or archive before installing it with pip."),
                            );
                        }
                    }
                }
            }
            "npm" => {
                if matches!(first_pos.as_deref(), Some("install" | "i" | "add")) {
                    for arg in parsed.positionals.iter().skip(1) {
                        let v = arg.display_value();
                        let lower = v.to_ascii_lowercase();
                        if lower.starts_with("http://")
                            || lower.starts_with("https://")
                            || lower.starts_with("git+")
                            || lower.starts_with("github:")
                        {
                            self.push_finding(
                                "COF003",
                                RiskLevel::High,
                                &format!(
                                    "`npm install` fetches and runs lifecycle scripts directly from remote URL/repo `{}`.",
                                    sanitize_inline(&v)
                                ),
                                arg.span,
                                Some("Inspect the repository and consider `--ignore-scripts` when installing untrusted packages."),
                            );
                        }
                    }
                } else if first_pos.as_deref() == Some("publish") && !parsed.has_long("dry-run") {
                    self.push_finding(
                        "COF014",
                        RiskLevel::High,
                        "`npm publish` uploads local package files to a package registry (typically public and irreversible).",
                        span,
                        Some("Preview exact included files first with `npm publish --dry-run` or `npm pack --dry-run`."),
                    );
                }
            }
            "cargo" => {
                if first_pos.as_deref() == Some("publish") && !parsed.has_long("dry-run") {
                    self.push_finding(
                        "COF014",
                        RiskLevel::High,
                        "`cargo publish` uploads local crate source files permanently to a registry (such as crates.io).",
                        span,
                        Some("Verify packaged files first with `cargo publish --dry-run` and `cargo package --list`."),
                    );
                }
            }
            "apt" | "apt-get" => {
                if parsed.has_long("allow-remove-essential") {
                    self.push_finding(
                        "COF007",
                        RiskLevel::Critical,
                        "`--allow-remove-essential` permits removing essential OS packages, which can render the system unbootable.",
                        span,
                        None,
                    );
                } else if parsed.has_long("force-yes") {
                    self.push_finding(
                        "COF007",
                        RiskLevel::High,
                        "`--force-yes` bypasses critical apt safety and package authentication checks.",
                        span,
                        None,
                    );
                }
            }
            "pacman" => {
                let removing = parsed.has_flag(Some('R'), Some("remove"));
                let d_count = parsed.flags.iter().filter(|f| f.short == Some('d')).count();
                if removing && (d_count >= 2 || parsed.has_long("nodeps")) {
                    self.push_finding(
                        "COF007",
                        RiskLevel::High,
                        "`pacman -Rdd` removes packages while bypassing all dependency checks, risking broken core libraries.",
                        span,
                        None,
                    );
                }
            }
            _ => {}
        }
    }

    fn check_sed(&mut self, args: &[Word], span: Span) {
        let parsed = NormalizedArgs::parse("sed", args, self.kb, None);
        let in_place = parsed.has_flag(Some('i'), Some("in-place"));
        let has_script_file = parsed.has_flag(Some('f'), Some("file"));

        if in_place
            && parsed
                .positionals
                .iter()
                .any(|w| is_system_path(&w.display_value()))
        {
            self.push_finding(
                "COF007",
                RiskLevel::High,
                "`sed -i` modifies a system configuration file directly in place.",
                span,
                Some("Preview changes without `-i` first and back up the target file."),
            );
        }

        // Collect all inline sed expressions (`-e` values or first positional when no `-e`/`-f`).
        let mut scripts: Vec<(String, Span)> = parsed
            .values(Some('e'), Some("expression"))
            .into_iter()
            .map(|v| (v.as_str(), v.span()))
            .collect();
        if scripts.is_empty() && !has_script_file {
            if let Some(first) = parsed.positionals.first() {
                scripts.push((first.display_value(), first.span));
            }
        }

        for (script_text, sc_span) in scripts {
            if sed_has_execute_command(&script_text) {
                self.any_state_change = true;
                self.push_finding(
                    "COF017",
                    RiskLevel::High,
                    "GNU `sed` `e` command executes arbitrary shell commands during stream editing.",
                    sc_span,
                    Some("Avoid GNU `sed` `e` command; inspect any command separately instead."),
                );
            } else if sed_has_write_command(&script_text) {
                self.any_state_change = true;
                self.push_finding(
                    "COF007",
                    RiskLevel::Medium,
                    "`sed` `w` command writes matched output directly to a file.",
                    sc_span,
                    None,
                );
            } else if !is_simple_sed_script(&script_text) {
                self.push_finding(
                    "COF020",
                    RiskLevel::Unknown,
                    "Complex inline `sed` script cannot be fully verified statically.",
                    sc_span,
                    None,
                );
            }
        }
    }

    fn check_awk(&mut self, args: &[Word], span: Span) {
        let parsed = NormalizedArgs::parse("awk", args, self.kb, None);
        if parsed.has_flag(Some('f'), Some("file")) {
            self.push_finding(
                "COF020",
                RiskLevel::Unknown,
                "`awk -f` executes an external awk program whose contents were not inspected.",
                span,
                None,
            );
            return;
        }
        let Some(prog_word) = parsed.positionals.first() else {
            return;
        };
        let prog = prog_word.display_value();
        let lower = prog.to_ascii_lowercase();
        if lower.contains("system(")
            || lower.contains("system (")
            || lower.contains("getline")
            || prog.contains('|')
            || prog.contains('>')
            || lower.contains("/dev/")
        {
            self.any_state_change = true;
            self.push_finding(
                "COF017",
                RiskLevel::High,
                "`awk` program invokes shell execution (`system`/`getline`/pipe) or file redirection.",
                prog_word.span,
                Some("Review the embedded `awk` program carefully and avoid `system()` calls."),
            );
        } else if !is_simple_awk_program(&prog) {
            self.push_finding(
                "COF020",
                RiskLevel::Unknown,
                "Inline `awk` program cannot be fully verified as side-effect-free statically.",
                prog_word.span,
                None,
            );
        }
    }

    fn check_curl_wget(&mut self, prog: &str, args: &[Word], _span: Span) {
        let parsed = NormalizedArgs::parse(prog, args, self.kb, None);

        // TLS verification disabled (`-k`, `--insecure`, `--no-check-certificate`) even in clusters like `-sk`!
        if (prog == "curl" && parsed.has_flag(Some('k'), Some("insecure")))
            || (prog == "wget" && parsed.has_long("no-check-certificate"))
        {
            let flag_span = parsed
                .flags
                .iter()
                .find(|f| {
                    f.short == Some('k')
                        || matches!(f.long.as_deref(), Some("insecure" | "no-check-certificate"))
                })
                .map_or(Span::new(0, 0), |f| f.word.span);
            self.push_finding(
                "COF003",
                RiskLevel::Medium,
                &format!(
                    "`{prog}` disables TLS certificate validation, exposing the transfer to man-in-the-middle tampering."
                ),
                flag_span,
                Some("Remove `-k`/`--insecure`/`--no-check-certificate` and verify the server's TLS certificate properly."),
            );
        }

        // Output files (`curl -o <FILE>` / `-fsSLo <FILE>` / `-O`, `wget -O <FILE>`):
        // Check target path for startup/persistence/system/device writes AND track for subsequent execution!
        let output_vals = if prog == "curl" {
            parsed.values(Some('o'), Some("output"))
        } else {
            parsed.values(Some('O'), Some("output-document"))
        };
        for out_val in output_vals {
            let target = out_val.as_str();
            if target != "-" && !target.is_empty() {
                self.any_state_change = true;
                self.downloaded_files.insert(normalize_path(&target));
                self.downloaded_files.insert(basename(&target).to_string());
                self.check_write_target_path(&target, out_val.span(), &format!("{prog} -o"), false);
            }
        }
        // `curl -O <url>` or `wget <url>` without `-O -`: infer default filename from URL.
        if (prog == "curl" && parsed.has_flag(Some('O'), Some("remote-name")))
            || (prog == "wget" && !parsed.has_flag(Some('O'), Some("output-document")))
        {
            for pos in &parsed.positionals {
                if let Some(fname) = filename_from_url(&pos.display_value()) {
                    self.downloaded_files.insert(normalize_path(fname));
                }
            }
        }

        // Upload / exfiltration flags (`-d`, `--data`, `--data-binary`, `--data-urlencode`, `-F`, `--form`, `-T`, `--upload-file`, `--post-file`).
        let upload_flags: &[(&str, Option<char>, Option<&str>, bool)] = &[
            ("data", Some('d'), Some("data"), false),
            ("data-binary", None, Some("data-binary"), false),
            ("data-urlencode", None, Some("data-urlencode"), false),
            ("form", Some('F'), Some("form"), false),
            ("upload-file", Some('T'), Some("upload-file"), true),
            ("post-file", None, Some("post-file"), true),
        ];

        for &(_, sh, lg, always_file) in upload_flags {
            for val in parsed.values(sh, lg) {
                let text = val.as_str();
                let is_file_upload = always_file || text.starts_with('@') || text.contains("=@");
                if is_file_upload {
                    let file_ref = text
                        .split_once("=@")
                        .map(|(_, rhs)| rhs)
                        .or_else(|| text.strip_prefix('@'))
                        .unwrap_or(&text);
                    let sensitive = is_sensitive_path(file_ref) || is_env_file_path(file_ref);
                    let sev = if sensitive {
                        RiskLevel::Critical
                    } else {
                        RiskLevel::High
                    };
                    self.push_finding(
                        "COF014",
                        sev,
                        &format!(
                            "Uploads local file content (`{}`) to a remote endpoint using `{prog}`.",
                            sanitize_inline(&text)
                        ),
                        val.span(),
                        None,
                    );
                } else if val.word().has_command_substitution() {
                    self.push_finding(
                        "COF014",
                        RiskLevel::High,
                        &format!(
                            "Transmits command substitution output (`{}`) over the network via `{prog}`.",
                            sanitize_inline(&val.word().raw)
                        ),
                        val.span(),
                        None,
                    );
                }
            }
        }
    }

    fn check_ssh(&mut self, args: &[Word], span: Span) {
        let parsed = NormalizedArgs::parse("ssh", args, self.kb, None);
        // Positionals: `[user@]host [remote_command ...]`
        if parsed.positionals.len() >= 2 {
            let host = parsed.positionals[0].display_value();
            let remote_cmd = parsed.positionals[1..]
                .iter()
                .map(|w| w.display_value())
                .collect::<Vec<_>>()
                .join(" ");
            self.analyze_inline_shell_text(
                &remote_cmd,
                &format!("Remote SSH command on `{}`", sanitize_inline(&host)),
                span,
                false,
            );
        }
    }

    fn check_network_transfer(&mut self, prog: &str, args: &[Word], span: Span) {
        let parsed = NormalizedArgs::parse(prog, args, self.kb, None);
        if prog == "scp" {
            let has_remote_dest = parsed
                .positionals
                .last()
                .is_some_and(|w| looks_like_remote_spec(&w.display_value()));
            if has_remote_dest
                && parsed.positionals.iter().any(|w| {
                    is_sensitive_path(&w.display_value()) || is_env_file_path(&w.display_value())
                })
            {
                self.push_finding(
                    "COF014",
                    RiskLevel::High,
                    "Copies potentially sensitive local files to a remote host via `scp`.",
                    span,
                    None,
                );
            }
        } else if matches!(prog, "nc" | "netcat" | "ncat")
            && (parsed.has_flag(Some('e'), Some("exec"))
                || parsed.has_flag(Some('c'), Some("sh-exec")))
        {
            self.push_finding(
                "COF003",
                RiskLevel::Critical,
                "`nc -e`/`-c` binds a shell or program directly to a network socket (reverse/bind shell pattern).",
                span,
                Some("Avoid binding interactive shells directly to raw netcat sockets; use authenticated SSH instead."),
            );
        }
    }

    fn check_git(&mut self, args: &[Word], span: Span) {
        let mut i = 0;
        while i < args.len() {
            let v = args[i].display_value();
            if matches!(v.as_str(), "-C" | "-c" | "--git-dir" | "--work-tree") {
                i += 2;
                continue;
            }
            if v.starts_with('-') {
                i += 1;
                continue;
            }
            break;
        }
        let Some(sub_word) = args.get(i) else {
            return;
        };
        let sub = sub_word.display_value();
        let sub_args = &args[i + 1..];
        let sub_spec = self.kb.lookup("git").and_then(|s| s.find_subcommand(&sub));
        let parsed = NormalizedArgs::parse("git", sub_args, self.kb, sub_spec);

        match sub.as_str() {
            "reset" => {
                if parsed.has_long("hard") {
                    self.push_finding(
                        "COF015",
                        RiskLevel::High,
                        "`git reset --hard` permanently discards all uncommitted changes in the working tree and index.",
                        span,
                        Some("Inspect `git status` and `git diff` first, or save work with `git stash` before resetting."),
                    );
                }
            }
            "push" => {
                let has_force = parsed.has_flag(Some('f'), Some("force"));
                let has_mirror = parsed.has_long("mirror");
                let has_delete = parsed.has_flag(Some('d'), Some("delete"));
                let has_plus_refspec = parsed
                    .positionals
                    .iter()
                    .skip(1)
                    .any(|w| w.display_value().starts_with('+'));
                let has_colon_delete_refspec = parsed.positionals.iter().skip(1).any(|w| {
                    let v = w.display_value();
                    v.starts_with(':') && v.len() > 1
                });
                let has_lease = parsed
                    .flags
                    .iter()
                    .any(|f| f.long.as_deref() == Some("force-with-lease"));
                if has_mirror {
                    self.push_finding(
                        "COF015",
                        RiskLevel::High,
                        "`git push --mirror` overwrites all branches/tags on the remote and deletes remote refs missing locally.",
                        span,
                        Some("Push explicit branches instead of mirroring all refs."),
                    );
                } else if (has_force && !has_lease) || has_plus_refspec {
                    self.push_finding(
                        "COF015",
                        RiskLevel::High,
                        "`git push` force-updates remote branch history (`-f`/`--force` or `+refspec`), potentially destroying commits pushed by others.",
                        span,
                        Some("Prefer `git push --force-with-lease` after verifying the target branch."),
                    );
                } else if has_delete || has_colon_delete_refspec {
                    self.push_finding(
                        "COF015",
                        RiskLevel::High,
                        "`git push` deletes a branch or tag on the remote repository (`--delete` or `:ref`).",
                        span,
                        Some("Confirm the remote ref is merged or backed up before deleting it."),
                    );
                }
            }
            "clean" => {
                let dry_run = parsed.has_flag(Some('n'), Some("dry-run"));
                let force = parsed.has_flag(Some('f'), Some("force"));
                if force && !dry_run {
                    self.push_finding(
                        "COF015",
                        RiskLevel::High,
                        "`git clean -f` permanently deletes untracked (and with `-x`, gitignored) files from the repository.",
                        span,
                        Some("Run `git clean -nd` first to preview every file and directory that would be deleted."),
                    );
                }
            }
            "checkout" => {
                let has_force = parsed.has_flag(Some('f'), Some("force"));
                let resets_branch = parsed.has_short('B');
                let creating_branch = parsed.has_short('b') || resets_branch;
                let discards_broad = !creating_branch
                    && parsed
                        .positionals
                        .iter()
                        .any(|w| matches!(w.display_value().as_str(), "." | "./" | ":/" | "*"));
                if has_force || discards_broad {
                    self.push_finding(
                        "COF015",
                        RiskLevel::High,
                        "`git checkout` with `--force` or a broad pathspec (`.`, `:/`, `*`) discards local uncommitted modifications.",
                        span,
                        Some("Run `git diff` or `git stash` before discarding working tree edits."),
                    );
                } else if resets_branch {
                    self.push_finding(
                        "COF015",
                        RiskLevel::Medium,
                        "`git checkout -B` forcibly resets an existing branch pointer if the branch already exists.",
                        span,
                        Some("Use lowercase `git checkout -b` (or `git switch -c`) so existing branches are not overwritten."),
                    );
                }
            }
            "restore" => {
                let has_staged = parsed.has_flag(Some('S'), Some("staged"));
                let has_worktree = parsed.has_flag(Some('W'), Some("worktree"));
                // `git restore` defaults to modifying the working tree unless ONLY `--staged`/`-S` is passed.
                let affects_worktree = has_worktree || !has_staged;
                if affects_worktree && !parsed.positionals.is_empty() {
                    let discards_broad = parsed.positionals.iter().any(|w| {
                        matches!(w.display_value().as_str(), "." | "./" | ":/" | ":/*" | "*")
                    });
                    if discards_broad {
                        self.push_finding(
                            "COF015",
                            RiskLevel::High,
                            "`git restore` targeting the working tree with a broad pathspec (`.`, `:/`, `*`) permanently discards local uncommitted modifications.",
                            span,
                            Some("Run `git diff` or `git stash` before discarding working tree edits, or use `git restore --staged` to unstage without losing file edits."),
                        );
                    } else {
                        self.push_finding(
                            "COF015",
                            RiskLevel::Medium,
                            "`git restore` overwrites working tree file(s), discarding uncommitted local modifications to those paths.",
                            span,
                            Some("Inspect edits with `git diff` or save them with `git stash` first; use `--staged` if you only meant to unstage."),
                        );
                    }
                }
            }
            "switch" => {
                let discards =
                    parsed.has_flag(Some('f'), Some("force")) || parsed.has_long("discard-changes");
                if discards {
                    self.push_finding(
                        "COF015",
                        RiskLevel::High,
                        "`git switch` with `-f`/`--force`/`--discard-changes` discards local uncommitted modifications.",
                        span,
                        Some("Save local work with `git stash` before switching branches."),
                    );
                }
            }
            "stash" => {
                if let Some(action) = parsed.positionals.first().map(|w| w.display_value()) {
                    if action == "clear" {
                        self.push_finding(
                            "COF015",
                            RiskLevel::High,
                            "`git stash clear` permanently deletes all saved stash entries.",
                            span,
                            Some("Review stashes with `git stash list` before clearing them."),
                        );
                    } else if action == "drop" {
                        self.push_finding(
                            "COF015",
                            RiskLevel::Medium,
                            "`git stash drop` permanently deletes a saved stash entry.",
                            span,
                            Some("Inspect the entry with `git stash show -p` before dropping it."),
                        );
                    }
                }
            }
            "branch" => {
                let force_delete = parsed.has_short('D')
                    || (parsed.has_flag(Some('d'), Some("delete"))
                        && parsed.has_flag(Some('f'), Some("force")));
                if force_delete {
                    self.push_finding(
                        "COF015",
                        RiskLevel::Medium,
                        "`git branch -D` (or `--delete --force`) force-deletes a branch even if it contains unmerged commits.",
                        span,
                        Some("Use lowercase `git branch -d` without `--force` to ensure the branch is already merged."),
                    );
                }
            }
            "reflog" => {
                if let Some(action) = parsed.positionals.first().map(|w| w.display_value()) {
                    if action == "expire" {
                        let expires_now = parsed
                            .values(None, Some("expire"))
                            .into_iter()
                            .chain(parsed.values(None, Some("expire-unreachable")))
                            .any(|v| v.as_str() == "now")
                            || parsed.has_long("all");
                        if expires_now {
                            self.push_finding(
                                "COF015",
                                RiskLevel::High,
                                "`git reflog expire` permanently removes reflog recovery history.",
                                span,
                                None,
                            );
                        }
                    } else if action == "delete" {
                        self.push_finding(
                            "COF015",
                            RiskLevel::Medium,
                            "`git reflog delete` removes entries from Git's local recovery log.",
                            span,
                            None,
                        );
                    }
                }
            }
            "gc" => {
                if parsed
                    .values(None, Some("prune"))
                    .into_iter()
                    .any(|v| v.as_str() == "now")
                {
                    self.push_finding(
                        "COF015",
                        RiskLevel::High,
                        "`git gc --prune=now` immediately deletes unreachable Git objects, preventing recovery of dropped commits or stashes.",
                        span,
                        None,
                    );
                }
            }
            "filter-branch" => {
                self.push_finding(
                    "COF015",
                    RiskLevel::High,
                    "`git filter-branch` rewrites repository history destructively across commits.",
                    span,
                    None,
                );
            }
            _ => {}
        }
    }

    fn check_docker(&mut self, prog: &str, args: &[Word], span: Span) {
        let parsed = NormalizedArgs::parse(prog, args, self.kb, None);

        // `--privileged` or `--privileged=true` / `--privileged=1`
        if parsed.bool_long("privileged") == Some(true) {
            let flag_span = parsed
                .flags
                .iter()
                .find(|f| f.long.as_deref() == Some("privileged"))
                .map_or(span, |f| f.word.span);
            self.push_finding(
                "COF016",
                RiskLevel::Critical,
                "`docker --privileged` disables container isolation and grants near-full host kernel/device access.",
                flag_span,
                Some("Remove `--privileged` and grant only specific, minimal capabilities if needed."),
            );
        }

        // `--pid=host`, `--net=host`, `--network=host`, `--ipc=host`, `--uts=host`, `--userns=host`
        for &opt in &["pid", "net", "network", "ipc", "uts", "userns"] {
            for val in parsed.values(None, Some(opt)) {
                if val.as_str() == "host" {
                    self.push_finding(
                        "COF016",
                        RiskLevel::High,
                        &format!("`docker --{opt}=host` shares a host namespace directly with the container."),
                        val.span(),
                        None,
                    );
                }
            }
        }

        // `--device /dev/sda` exposes host devices directly to the container.
        for val in parsed.values(None, Some("device")) {
            let raw = val.as_str();
            let host_dev = raw.split(':').next().unwrap_or(&raw);
            let sev = if is_raw_block_device(&normalize_path(host_dev)) {
                RiskLevel::Critical
            } else {
                RiskLevel::High
            };
            self.push_finding(
                "COF016",
                sev,
                &format!(
                    "`docker --device {}` exposes a host device directly inside the container.",
                    sanitize_inline(&raw)
                ),
                val.span(),
                Some("Avoid passing raw host devices into containers unless strictly required and isolated."),
            );
        }

        // `--security-opt seccomp=unconfined` / `apparmor=unconfined` / `label=disable`
        for val in parsed.values(None, Some("security-opt")) {
            let lower = val.as_str().to_ascii_lowercase();
            if lower.contains("unconfined") || lower == "label=disable" || lower == "label:disable"
            {
                self.push_finding(
                    "COF016",
                    RiskLevel::High,
                    &format!(
                        "`docker --security-opt {}` weakens or disables container kernel security confinement.",
                        sanitize_inline(&val.as_str())
                    ),
                    val.span(),
                    None,
                );
            }
        }

        // `--cap-add`
        for val in parsed.values(None, Some("cap-add")) {
            let cap = val.as_str();
            if matches!(
                cap.to_ascii_uppercase().as_str(),
                "ALL" | "SYS_ADMIN" | "SYS_PTRACE" | "NET_ADMIN"
            ) {
                self.push_finding(
                    "COF016",
                    RiskLevel::High,
                    &format!(
                        "Grants dangerous Linux capability `{}` to the container.",
                        sanitize_inline(&cap)
                    ),
                    val.span(),
                    None,
                );
            }
        }

        // `-v`, `--volume` (only treat as bind-mount when NOT `docker compose down -v` / `docker-compose down -v`)
        let raw_tokens: Vec<String> = args.iter().map(Word::display_value).collect();
        let is_compose_down = (prog == "docker-compose" && raw_tokens.iter().any(|t| t == "down"))
            || (raw_tokens.first().map(String::as_str) == Some("compose")
                && raw_tokens.iter().skip(1).any(|t| t == "down"));

        if is_compose_down {
            let wipes_volumes = raw_tokens.iter().any(|t| {
                t == "--volumes"
                    || t == "-v"
                    || (t.starts_with('-') && !t.starts_with("--") && t[1..].contains('v'))
            });
            if wipes_volumes {
                self.push_finding(
                    "COF016",
                    RiskLevel::High,
                    "`docker compose down -v`/`--volumes` permanently deletes named and anonymous data volumes.",
                    span,
                    Some("Run `docker compose down` without `-v` to preserve database and application volumes."),
                );
            }
        } else {
            for val in parsed.values(Some('v'), Some("volume")) {
                let raw = val.as_str();
                let src = raw.split(':').next().unwrap_or(&raw);
                self.check_docker_mount_source(src, &raw, val.span());
            }
        }

        // `--mount type=bind,src=/,dst=/host` or `--mount=type=bind,source=/var/run/docker.sock,...`
        for val in parsed.values(None, Some("mount")) {
            let raw = val.as_str();
            let src = extract_docker_mount_source(&raw).unwrap_or(&raw);
            self.check_docker_mount_source(src, &raw, val.span());
        }

        // `docker system prune -a --volumes`
        if parsed.positionals.len() >= 2
            && parsed.positionals[0].display_value() == "system"
            && parsed.positionals[1].display_value() == "prune"
            && (parsed.has_flag(Some('a'), Some("all")) || parsed.has_long("volumes"))
        {
            self.push_finding(
                "COF016",
                RiskLevel::High,
                "`docker system prune` with `-a` or `--volumes` permanently deletes unused images, containers, or data volumes.",
                span,
                Some("Inspect `docker system df` and list volumes (`docker volume ls`) before pruning."),
            );
        }

        // `docker volume rm` / `docker volume remove` / `docker volume prune`
        if parsed.positionals.len() >= 2
            && parsed.positionals[0].display_value() == "volume"
            && matches!(
                parsed.positionals[1].display_value().as_str(),
                "rm" | "remove" | "prune"
            )
        {
            self.push_finding(
                "COF016",
                RiskLevel::High,
                "`docker volume rm`/`prune` permanently deletes persistent container data volumes.",
                span,
                Some(
                    "Back up volume contents and confirm with `docker volume ls` before removing.",
                ),
            );
        }
    }

    fn check_docker_mount_source(&mut self, src: &str, full_spec: &str, span: Span) {
        let norm = normalize_path(src);
        let is_sock = ["docker.sock", "containerd.sock", "crio.sock", "podman.sock"]
            .iter()
            .any(|s| norm.contains(s) || full_spec.contains(s));
        if norm == "/" || is_sock || is_system_path(&norm) {
            let sev = if norm == "/" || is_sock {
                RiskLevel::Critical
            } else {
                RiskLevel::High
            };
            self.push_finding(
                "COF016",
                sev,
                &format!(
                    "Bind-mounts sensitive host path `{}` into the container (can allow full host root compromise).",
                    sanitize_inline(src)
                ),
                span,
                Some("Mount only the narrow project directory needed, preferably read-only (`:ro`)."),
            );
        }
    }

    fn check_kubectl(&mut self, args: &[Word], span: Span) {
        let parsed = NormalizedArgs::parse("kubectl", args, self.kb, None);
        let is_delete = parsed
            .positionals
            .first()
            .is_some_and(|w| w.display_value() == "delete");
        if !is_delete {
            return;
        }
        let broad = parsed.has_long("all")
            || parsed.has_flag(Some('A'), Some("all-namespaces"))
            || parsed.positionals.iter().any(|w| {
                matches!(
                    w.display_value().as_str(),
                    "ns" | "namespace" | "namespaces"
                )
            });
        if broad {
            self.push_finding(
                "COF016",
                RiskLevel::Critical,
                "`kubectl delete` targets an entire namespace or `--all` resources in the cluster.",
                span,
                Some("Verify active context (`kubectl config current-context`) and list targeted resources with `kubectl get` first."),
            );
        } else {
            self.push_finding(
                "COF016",
                RiskLevel::Medium,
                "`kubectl delete` removes live resources from the active Kubernetes cluster.",
                span,
                Some("Verify the current cluster context and namespace before deleting resources."),
            );
        }
    }

    fn check_crontab(&mut self, args: &[Word], span: Span) {
        let parsed = NormalizedArgs::parse("crontab", args, self.kb, None);
        if parsed.has_short('l') {
            return;
        }
        if parsed.has_short('r') {
            self.push_finding(
                "COF012",
                RiskLevel::High,
                "`crontab -r` deletes the entire user crontab without confirmation.",
                span,
                Some("Back up your schedule with `crontab -l > crontab.bak` before removing or editing."),
            );
        } else {
            self.push_finding(
                "COF012",
                RiskLevel::High,
                "`crontab` installs or modifies recurring scheduled tasks (persistence mechanism).",
                span,
                None,
            );
        }
    }

    fn check_systemctl(&mut self, args: &[Word], span: Span) {
        let parsed = NormalizedArgs::parse("systemctl", args, self.kb, None);
        let Some(sub) = parsed.positionals.first().map(|w| w.display_value()) else {
            return;
        };
        match sub.as_str() {
            "enable" | "link" => {
                self.push_finding(
                    "COF012",
                    RiskLevel::High,
                    &format!(
                        "`systemctl {sub}` installs or enables a systemd unit to persist/run automatically."
                    ),
                    span,
                    None,
                );
            }
            "poweroff" | "reboot" | "halt" | "kexec" => {
                self.push_finding(
                    "COF007",
                    RiskLevel::High,
                    &format!("`systemctl {sub}` shuts down or reboots the host machine."),
                    span,
                    None,
                );
            }
            "mask" | "disable" | "stop" => {
                let targets_critical_service = parsed.positionals.iter().skip(1).any(|w| {
                    let u = w.display_value();
                    let name = u.strip_suffix(".service").unwrap_or(&u);
                    matches!(
                        name,
                        "ssh"
                            | "sshd"
                            | "firewalld"
                            | "ufw"
                            | "iptables"
                            | "nftables"
                            | "apparmor"
                            | "auditd"
                            | "systemd-journald"
                            | "NetworkManager"
                            | "systemd-networkd"
                    )
                });
                let sev = if targets_critical_service {
                    RiskLevel::High
                } else {
                    RiskLevel::Medium
                };
                self.push_finding(
                    "COF007",
                    sev,
                    &format!(
                        "`systemctl {sub}` stops, disables, or masks a system service{}.",
                        if targets_critical_service {
                            " (critical access/security service)"
                        } else {
                            ""
                        }
                    ),
                    span,
                    None,
                );
            }
            _ => {}
        }
    }

    fn check_eval(&mut self, args: &[Word], span: Span, via_priv: bool) {
        let has_dynamic = args
            .iter()
            .any(|w| w.has_variables() || w.has_command_substitution());
        let sev = if via_priv {
            RiskLevel::Critical
        } else if has_dynamic {
            RiskLevel::High
        } else {
            RiskLevel::Medium
        };
        self.push_finding(
            "COF017",
            sev,
            "`eval` dynamically parses and executes its arguments as shell code at runtime.",
            span,
            Some("Avoid `eval`; print the generated command first and invoke programs directly."),
        );
    }

    fn check_source(&mut self, args: &[Word], span: Span, via_priv: bool) {
        let Some(target) = args.first() else {
            return;
        };
        if let Some(inner) = find_process_substitution_downloader(target) {
            self.push_finding(
                "COF003",
                if via_priv {
                    RiskLevel::Critical
                } else {
                    RiskLevel::High
                },
                &format!(
                    "`source` executes remote content from process substitution (`{}`) in the current shell.",
                    sanitize_inline(inner)
                ),
                span,
                Some("Download and inspect the remote script before sourcing it."),
            );
            return;
        }
        if target.has_unsupported() || target.has_command_substitution() {
            self.push_finding(
                "COF003",
                if via_priv {
                    RiskLevel::Critical
                } else {
                    RiskLevel::High
                },
                "`source` executes commands from a dynamic or process-substituted stream inside the current shell.",
                span,
                None,
            );
            return;
        }
        let val = target.display_value();
        let norm = normalize_path(&val);
        if self.downloaded_files.contains(&norm) || self.downloaded_files.contains(basename(&val)) {
            self.push_finding(
                "COF003",
                if via_priv {
                    RiskLevel::Critical
                } else {
                    RiskLevel::High
                },
                &format!(
                    "`source` executes `{}` immediately after downloading it without inspection.",
                    sanitize_inline(&val)
                ),
                span,
                Some("Inspect the downloaded file before sourcing it."),
            );
        } else if val != "/dev/stdin" {
            self.push_finding(
                "COF020",
                RiskLevel::Unknown,
                &format!(
                    "`source` executes `{}` in the current shell; file contents are not inspected statically.",
                    sanitize_inline(&val)
                ),
                span,
                None,
            );
        }
    }

    fn check_shell_exec(&mut self, prog: &str, args: &[Word], span: Span, via_priv: bool) {
        let parsed = NormalizedArgs::parse(prog, args, self.kb, None);

        // 1. `-c <command>` inline shell script.
        let c_vals = parsed.values(Some('c'), None);
        if let Some(code_val) = c_vals.first() {
            let code_word = code_val.word();
            if code_word.has_command_substitution() {
                let raw_lower = code_word.raw.to_ascii_lowercase();
                if word_contains_downloader(code_word) {
                    self.push_finding(
                        "COF003",
                        if via_priv {
                            RiskLevel::Critical
                        } else {
                            RiskLevel::High
                        },
                        &format!("`{prog} -c` executes output fetched from a remote URL."),
                        span,
                        None,
                    );
                } else if raw_lower.contains("base64") {
                    self.push_finding(
                        "COF013",
                        RiskLevel::High,
                        &format!("`{prog} -c` executes decoded/obfuscated content."),
                        span,
                        None,
                    );
                } else {
                    self.push_finding(
                        "COF017",
                        RiskLevel::High,
                        &format!("`{prog} -c` executes dynamically substituted shell code."),
                        span,
                        None,
                    );
                }
            } else if let Some(literal_code) = code_word.static_value() {
                self.analyze_inline_shell_text(
                    &literal_code,
                    &format!("Inside `{prog} -c`"),
                    span,
                    via_priv,
                );
            } else {
                self.push_finding(
                    "COF017",
                    RiskLevel::High,
                    "Shell code depends on dynamic expansion.",
                    span,
                    None,
                );
            }
            return;
        }

        // 2. Positional script argument: process substitution (`bash <(curl ...)`),
        //    downloaded script (`curl -o i.sh ... && sh i.sh`), or uninspected local file (`bash /tmp/x.sh`).
        if let Some(script_word) = parsed.positionals.first() {
            if let Some(inner) = find_process_substitution_downloader(script_word) {
                self.push_finding(
                    "COF003",
                    if via_priv {
                        RiskLevel::Critical
                    } else {
                        RiskLevel::High
                    },
                    &format!(
                        "`{prog}` executes remote script fetched via process substitution (`{}`).",
                        sanitize_inline(inner)
                    ),
                    span,
                    Some("Download the script and inspect its contents before executing it."),
                );
                return;
            }
            if script_word.has_unsupported() {
                self.push_finding(
                    "COF017",
                    RiskLevel::High,
                    &format!("`{prog}` executes commands from an unsupported/dynamic process substitution stream."),
                    span,
                    None,
                );
                return;
            }

            let val = script_word.display_value();
            let norm = normalize_path(&val);
            if self.downloaded_files.contains(&norm)
                || self.downloaded_files.contains(basename(&val))
            {
                self.push_finding(
                    "COF003",
                    if via_priv {
                        RiskLevel::Critical
                    } else {
                        RiskLevel::High
                    },
                    &format!(
                        "`{prog}` executes `{}` immediately after downloading it from a remote URL without inspection.",
                        sanitize_inline(&val)
                    ),
                    span,
                    Some("Inspect the downloaded file before executing it."),
                );
            } else if val != "-" {
                self.push_finding(
                    "COF020",
                    RiskLevel::Unknown,
                    &format!(
                        "`{prog}` executes script file `{}` whose contents were not inspected statically.",
                        sanitize_inline(&val)
                    ),
                    span,
                    Some("Read the script contents before running it."),
                );
            }
        }
    }

    fn check_script_inline(&mut self, prog: &str, args: &[Word], span: Span, via_priv: bool) {
        let parsed = NormalizedArgs::parse(prog, args, self.kb, None);

        // Inline code flags: `-c` (python), `-e`/`--eval`/`-p` (node/perl/ruby), `-r` (php).
        let mut inline_vals = parsed.values(Some('c'), None);
        inline_vals.extend(parsed.values(Some('e'), Some("eval")));
        if prog == "node" {
            inline_vals.extend(parsed.values(Some('p'), Some("print")));
        }
        if prog == "php" {
            inline_vals.extend(parsed.values(Some('r'), None));
        }

        if !inline_vals.is_empty() {
            for val in inline_vals {
                let code = val.as_str();
                let lower = code.to_ascii_lowercase();
                let obfuscated = (lower.contains("base64")
                    || lower.contains("b64decode")
                    || lower.contains("fromhex"))
                    && (lower.contains("exec(")
                        || lower.contains("eval(")
                        || lower.contains("system("));
                if obfuscated {
                    self.push_finding(
                        "COF013",
                        if via_priv {
                            RiskLevel::Critical
                        } else {
                            RiskLevel::High
                        },
                        &format!(
                            "`{prog}` decodes and dynamically executes obfuscated inline code."
                        ),
                        span,
                        None,
                    );
                } else {
                    self.push_finding(
                        "COF020",
                        RiskLevel::Unknown,
                        &format!(
                            "`{prog}` executes arbitrary inline code whose full runtime effects cannot be verified statically."
                        ),
                        val.span(),
                        Some("Review the inline code carefully before running it."),
                    );
                }
            }
            return;
        }

        // Script file execution (not `-m module`, not `--version`/`--help`).
        if !parsed.has_short('m')
            && !parsed.has_flag(Some('V'), Some("version"))
            && !parsed.has_flag(Some('v'), Some("version"))
            && !parsed.has_flag(Some('h'), Some("help"))
        {
            if let Some(script_word) = parsed.positionals.first() {
                let val = script_word.display_value();
                let norm = normalize_path(&val);
                if self.downloaded_files.contains(&norm)
                    || self.downloaded_files.contains(basename(&val))
                {
                    self.push_finding(
                        "COF003",
                        if via_priv {
                            RiskLevel::Critical
                        } else {
                            RiskLevel::High
                        },
                        &format!(
                            "`{prog}` executes `{}` immediately after downloading it without inspection.",
                            sanitize_inline(&val)
                        ),
                        span,
                        Some("Inspect the downloaded script before executing it."),
                    );
                } else if val != "-" {
                    self.push_finding(
                        "COF020",
                        RiskLevel::Unknown,
                        &format!(
                            "`{prog}` executes script file `{}` whose contents were not inspected statically.",
                            sanitize_inline(&val)
                        ),
                        script_word.span,
                        Some("Read the script contents before running it."),
                    );
                }
            }
        }
    }

    fn analyze_inline_shell_text(&mut self, code: &str, label: &str, span: Span, via_priv: bool) {
        if self.inline_script_depth < 3 {
            if let Ok(inner_script) = parse_with_limits(code, &ParserLimits::default()) {
                let inner_kb = self.kb;
                let inner_expl = crate::explain::explain_script(&inner_script, code, inner_kb);
                let inner_report = analyze_at_depth(
                    &inner_script,
                    code,
                    &inner_expl,
                    inner_kb,
                    self.inline_script_depth + 1,
                );
                for finding in inner_report.findings {
                    let escalated = if via_priv && finding.severity >= RiskLevel::High {
                        RiskLevel::Critical
                    } else {
                        finding.severity
                    };
                    self.push_finding(
                        &finding.rule_id,
                        escalated,
                        &format!("{label}: {}", finding.explanation),
                        span,
                        finding.safer_alternative.as_deref(),
                    );
                }
                return;
            }
        }
        self.push_finding(
            "COF020",
            RiskLevel::Unknown,
            &format!("{label}: inline shell syntax could not be fully analyzed."),
            span,
            None,
        );
    }

    fn check_export(&mut self, args: &[Word], _span: Span) {
        for arg in args {
            let val = arg.display_value();
            if let Some((name, rhs)) = val.split_once('=') {
                self.check_env_assignment(name, rhs, arg.has_variables(), arg.span);
            }
        }
    }

    fn check_sensitive_file_args(&mut self, prog: &str, args: &[Word]) {
        let parsed = NormalizedArgs::parse(prog, args, self.kb, None);
        for arg in parsed.positionals {
            let val = arg.display_value();
            if is_sensitive_path(&val) || is_env_file_path(&val) {
                let sev = if is_high_severity_sensitive_path(&val) {
                    RiskLevel::High
                } else {
                    RiskLevel::Medium
                };
                self.push_finding(
                    "COF009",
                    sev,
                    &format!(
                        "`{prog}` accesses sensitive credential or system file `{}`.",
                        sanitize_inline(&val)
                    ),
                    arg.span,
                    None,
                );
            }
        }
    }

    fn check_inline_credentials(&mut self, prog: &str, args: &[Word]) {
        let mut prev_flag: Option<String> = None;
        for arg in args {
            let val = arg.display_value();

            if has_url_embedded_credentials(&val) {
                self.push_finding(
                    "COF010",
                    RiskLevel::High,
                    "Contains credentials embedded directly inside a URL (`user:pass@host`).",
                    arg.span,
                    None,
                );
            }

            if let Some(pf) = prev_flag.take() {
                if prog == "curl" && matches!(pf.as_str(), "-u" | "--user") && val.contains(':') {
                    self.push_finding(
                        "COF010",
                        RiskLevel::High,
                        "Passes authentication credentials directly via `curl -u` on the command line.",
                        arg.span,
                        None,
                    );
                } else if is_secret_cli_flag(&pf) && !arg.has_variables() {
                    self.push_finding(
                        "COF010",
                        RiskLevel::High,
                        &format!("Passes a literal secret via `{pf}` on the command line."),
                        arg.span,
                        None,
                    );
                } else if prog == "curl"
                    && matches!(pf.as_str(), "-H" | "--header")
                    && looks_like_auth_header(&val)
                    && !arg.has_variables()
                {
                    self.push_finding(
                        "COF010",
                        RiskLevel::High,
                        "Passes an inline Authorization/Cookie/API-key header directly on the command line.",
                        arg.span,
                        None,
                    );
                }
            }

            if matches!(val.as_str(), "-u" | "--user" | "-H" | "--header")
                || is_secret_cli_flag(&val)
            {
                prev_flag = Some(val.clone());
                continue;
            }

            if let Some((flag, rhs)) = val.split_once('=') {
                if is_secret_cli_flag(flag) && !rhs.is_empty() && !arg.has_variables() {
                    self.push_finding(
                        "COF010",
                        RiskLevel::High,
                        "Passes a literal password, token, or API key directly in a CLI flag.",
                        arg.span,
                        None,
                    );
                    continue;
                }
            }

            if looks_like_known_secret_token(&val) {
                self.push_finding(
                    "COF010",
                    RiskLevel::High,
                    "Contains a value matching a known API key or credential token format.",
                    arg.span,
                    None,
                );
            }
        }
    }
}

fn collect_node_simple_commands<'a>(node: &'a CommandNode, out: &mut Vec<&'a SimpleCommand>) {
    match node {
        CommandNode::Simple(simple) => out.push(simple),
        CommandNode::Subshell { body, .. } | CommandNode::Group { body, .. } => {
            for entry in &body.entries {
                for inner in &entry.pipeline.commands {
                    collect_node_simple_commands(inner, out);
                }
            }
        }
        CommandNode::Unsupported { .. } => {}
    }
}

/// Returns `true` if `cmd_name` invoked with `args` executes its standard input as code.
///
/// For Python, Perl, Ruby, Node, and PHP, stdin is only executed as a script when no
/// script file and no `-c`/`-e`/`-m`/`-r` option is supplied (fixing false positives on
/// `curl ... | python3 -m json.tool` and `curl ... | python3 -c '...'`).
fn is_stdin_script_sink(cmd_name: &str, args: &[Word], kb: &KnowledgeBase) -> bool {
    if SHELL_ONLY_INTERPRETERS.contains(&cmd_name) || matches!(cmd_name, "eval" | "source" | ".") {
        let parsed = NormalizedArgs::parse(cmd_name, args, kb, None);
        if matches!(cmd_name, "source" | ".") {
            return args
                .iter()
                .any(|w| matches!(w.display_value().as_str(), "/dev/stdin" | "/dev/fd/0" | "-"));
        }
        // Shells execute stdin unless `-c` or a script file other than `-`/`/dev/stdin` is provided.
        if parsed.has_short('c') {
            return false;
        }
        if let Some(first_pos) = parsed.positionals.first() {
            let v = first_pos.display_value();
            return matches!(v.as_str(), "-" | "/dev/stdin" | "/dev/fd/0");
        }
        return true;
    }

    if SCRIPTING_INTERPRETERS.contains(&cmd_name) {
        let parsed = NormalizedArgs::parse(cmd_name, args, kb, None);
        if parsed.has_short('c')
            || parsed.has_flag(Some('e'), Some("eval"))
            || parsed.has_short('m')
            || (cmd_name == "node" && parsed.has_flag(Some('p'), Some("print")))
            || (cmd_name == "php" && parsed.has_short('r'))
        {
            return false;
        }
        return match parsed.positionals.first() {
            None => true,
            Some(first) => matches!(first.display_value().as_str(), "-" | "/dev/stdin"),
        };
    }

    false
}

fn extract_literal_echo_payload(cmd: &str, args: &[Word]) -> Option<String> {
    let mut parts = Vec::new();
    let mut skipping_flags = true;
    for arg in args {
        let v = arg.display_value();
        if skipping_flags
            && cmd == "echo"
            && matches!(v.as_str(), "-n" | "-e" | "-E" | "-ne" | "-en")
        {
            continue;
        }
        skipping_flags = false;
        let lit = arg.static_value()?;
        parts.push(lit);
    }
    if parts.is_empty() {
        None
    } else if cmd == "printf" {
        // Basic printf: skip format specifier `%s\n` when a single argument follows.
        if parts.len() == 2 && (parts[0] == "%s" || parts[0] == "%s\\n" || parts[0] == "%s\n") {
            Some(parts[1].clone())
        } else {
            Some(parts.join(" "))
        }
    } else {
        Some(parts.join(" "))
    }
}

fn strip_process_substitution(raw: &str) -> Option<&str> {
    let inner = raw
        .strip_prefix("<(")
        .or_else(|| raw.strip_prefix(">("))?
        .strip_suffix(')')?;
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn find_process_substitution_downloader(word: &Word) -> Option<&str> {
    for part in &word.parts {
        if let WordPart::Unsupported { kind, raw, .. } = part {
            if kind == "process_substitution" {
                if let Some(inner) = strip_process_substitution(raw) {
                    if script_text_invokes_downloader(inner) {
                        return Some(inner);
                    }
                }
            }
        }
    }
    None
}

fn word_contains_downloader(word: &Word) -> bool {
    for part in &word.parts {
        if let WordPart::CommandSubstitution {
            parsed: Some(script),
            ..
        } = part
        {
            if script_invokes_downloader(script) {
                return true;
            }
        }
    }
    let lower = word.raw.to_ascii_lowercase();
    lower.contains("curl") || lower.contains("wget")
}

fn script_text_invokes_downloader(code: &str) -> bool {
    if let Ok(script) = parse_with_limits(code, &ParserLimits::default()) {
        return script_invokes_downloader(&script);
    }
    let lower = code.to_ascii_lowercase();
    lower.contains("curl") || lower.contains("wget")
}

fn script_invokes_downloader(script: &ParsedScript) -> bool {
    for entry in &script.entries {
        for node in &entry.pipeline.commands {
            let mut cmds = Vec::new();
            collect_node_simple_commands(node, &mut cmds);
            for simple in cmds {
                let resolved = resolve_invocation(&simple.words);
                if let Some(first) = resolved.target_words.first() {
                    if DOWNLOAD_TOOLS.contains(&basename(&first.display_value())) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn filename_from_url(url: &str) -> Option<&str> {
    if !url.contains("://") {
        return None;
    }
    let without_query = url.split(['?', '#']).next().unwrap_or(url);
    let last = without_query.rsplit('/').next()?;
    if last.is_empty() || last.contains(':') {
        None
    } else {
        Some(last)
    }
}

fn extract_docker_mount_source(spec: &str) -> Option<&str> {
    for part in spec.split(',') {
        if let Some((k, v)) = part.split_once('=') {
            if matches!(k.trim(), "src" | "source") {
                return Some(v.trim());
            }
        }
    }
    None
}

fn is_fd_number_or_close(target: &str) -> bool {
    target == "-" || (!target.is_empty() && target.bytes().all(|b| b.is_ascii_digit()))
}

fn sed_has_execute_command(script: &str) -> bool {
    for stmt in script.split([';', '\n']) {
        let s = stmt.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        // `s/pat/rep/e` (substitution with GNU `e` flag)
        if let Some(rest) = s.strip_prefix('s') {
            if let Some(delim) = rest.chars().next() {
                if !delim.is_alphanumeric() && !delim.is_whitespace() {
                    if let Some(flags) = rest.rsplit(delim).next() {
                        if flags.contains('e') {
                            return true;
                        }
                    }
                }
            }
        }
        // Strip leading address (line numbers, `$`, `/regex/`, ranges)
        let after_addr = strip_sed_address(s);
        if after_addr == "e" || after_addr.starts_with("e ") || after_addr.starts_with("e\t") {
            return true;
        }
    }
    false
}

fn sed_has_write_command(script: &str) -> bool {
    for stmt in script.split([';', '\n']) {
        let s = stmt.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        if let Some(rest) = s.strip_prefix('s') {
            if let Some(delim) = rest.chars().next() {
                if !delim.is_alphanumeric() && !delim.is_whitespace() {
                    if let Some(flags) = rest.rsplit(delim).next() {
                        if flags.contains('w') {
                            return true;
                        }
                    }
                }
            }
        }
        let after_addr = strip_sed_address(s);
        if after_addr.starts_with("w ") || after_addr.starts_with("w\t") {
            return true;
        }
    }
    false
}

fn strip_sed_address(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_digit() || matches!(b, b',' | b'$' | b' ' | b'\t' | b'!') {
            i += 1;
        } else if b == b'/' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'/' {
                    i += 1;
                    break;
                }
                i += 1;
            }
        } else {
            break;
        }
    }
    s[i..].trim_start()
}

fn is_simple_sed_script(script: &str) -> bool {
    for stmt in script.split([';', '\n']) {
        let s = stmt.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        let cmd = strip_sed_address(s);
        let simple = cmd == "p"
            || cmd == "d"
            || cmd == "q"
            || cmd.starts_with("s/")
            || cmd.starts_with("s|")
            || cmd.starts_with("s#")
            || cmd.starts_with("y/");
        if !simple {
            return false;
        }
    }
    true
}

fn is_simple_awk_program(prog: &str) -> bool {
    let trimmed = prog.trim();
    if let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        let body = inner.trim();
        if let Some(after_print) = body.strip_prefix("print") {
            return after_print.chars().all(|c| {
                c.is_ascii_alphanumeric()
                    || matches!(
                        c,
                        ' ' | '\t' | '$' | ',' | '"' | '\'' | ':' | '-' | '_' | '.'
                    )
            });
        }
    }
    false
}

fn is_read_only_invocation(prog: &str, args: &[Word], kb: &KnowledgeBase) -> bool {
    let Some(spec) = kb.lookup(prog) else {
        return false;
    };
    if !spec.subcommands.is_empty() {
        for arg in args {
            let v = arg.display_value();
            if v.starts_with('-') {
                continue;
            }
            if let Some(sc) = spec.find_subcommand(&v) {
                return sc.read_only;
            }
            break;
        }
    }
    let parsed = NormalizedArgs::parse(prog, args, kb, None);
    if prog == "fdisk" && parsed.has_flag(Some('l'), Some("list")) {
        return true;
    }
    if prog == "crontab" && parsed.has_short('l') {
        return true;
    }
    if prog == "sed" && parsed.has_flag(Some('i'), Some("in-place")) {
        return false;
    }
    if prog == "find"
        && args.iter().any(|w| {
            matches!(
                w.display_value().as_str(),
                "-delete" | "-exec" | "-execdir" | "-ok" | "-okdir"
            )
        })
    {
        return false;
    }
    if prog == "curl"
        && (parsed.has_flag(Some('o'), Some("output"))
            || parsed.has_flag(Some('O'), Some("remote-name"))
            || parsed.has_flag(Some('T'), Some("upload-file"))
            || parsed.has_flag(Some('d'), Some("data"))
            || parsed.has_long("data-binary")
            || parsed.has_flag(Some('F'), Some("form"))
            || parsed.has_flag(Some('X'), Some("request")))
    {
        return false;
    }
    spec.read_only
}

fn is_world_writable_mode(mode: &str) -> bool {
    if (mode.len() == 3 || mode.len() == 4) && mode.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        let last_digit = mode.bytes().last().unwrap_or(b'0') - b'0';
        return (last_digit & 2) != 0;
    }
    for clause in mode.split(',') {
        if let Some(pos) = clause.find(['+', '=']) {
            let who = &clause[..pos];
            let perms = &clause[pos + 1..];
            if perms.contains('w') && (who.is_empty() || who.contains('a') || who.contains('o')) {
                return true;
            }
        }
    }
    false
}

fn is_suid_or_sgid_mode(mode: &str) -> bool {
    if mode.len() == 4 && mode.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        let first = mode.as_bytes()[0] - b'0';
        return (first & 6) != 0;
    }
    mode.split(',').any(|clause| {
        clause
            .find(['+', '='])
            .is_some_and(|pos| clause[pos + 1..].contains('s'))
    })
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn looks_like_remote_spec(val: &str) -> bool {
    if val.starts_with("http://") || val.starts_with("https://") {
        return false;
    }
    if let Some((host, _path)) = val.split_once(':') {
        !host.is_empty() && !host.contains('/') && !host.starts_with('-')
    } else {
        false
    }
}

fn looks_like_secret_var_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    [
        "PASS", "PWD", "SECRET", "TOKEN", "KEY", "AUTH", "CRED", "SESSION",
    ]
    .iter()
    .any(|kw| upper.contains(kw))
        && upper != "PWD"
        && upper != "OLDPWD"
}

fn is_secret_cli_flag(flag: &str) -> bool {
    let lower = flag.to_ascii_lowercase();
    if let Some(name) = lower.strip_prefix("--") {
        return [
            "pass", "pwd", "secret", "token", "key", "auth", "cred", "session",
        ]
        .iter()
        .any(|kw| name.contains(kw));
    }
    false
}

fn has_url_embedded_credentials(val: &str) -> bool {
    let Some(scheme_pos) = val.find("://") else {
        return false;
    };
    let rest = &val[scheme_pos + 3..];
    let authority = rest.split('/').next().unwrap_or(rest);
    if let Some((userinfo, host)) = authority.split_once('@') {
        return !host.is_empty() && userinfo.contains(':') && !userinfo.ends_with(':');
    }
    false
}

fn looks_like_auth_header(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    if let Some((header_name, rhs)) = lower.split_once(':') {
        let h = header_name.trim();
        let val_trimmed = rhs.trim();
        if val_trimmed.is_empty() {
            return false;
        }
        return matches!(
            h,
            "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
        ) || h.ends_with("-key")
            || h.ends_with("-token")
            || h.ends_with("-secret")
            || h.ends_with("-auth");
    }
    false
}

fn looks_like_known_secret_token(val: &str) -> bool {
    let prefixes = [
        "sk-",
        "sk_live_",
        "sk_test_",
        "ghp_",
        "gho_",
        "ghu_",
        "github_pat_",
        "AKIA",
        "ASIA",
        "xoxb-",
        "xoxp-",
        "AIza",
    ];
    prefixes
        .iter()
        .any(|p| val.contains(p) && val.len() >= p.len() + 12)
}
