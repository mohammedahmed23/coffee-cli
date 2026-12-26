//! AST-aware deterministic security risk analysis rules (`COF001`..`COF020`).

use std::collections::HashSet;

use crate::explain::analyzer::{is_raw_block_device, unwrap_sudo_index};
use crate::explain::Explanation;
use crate::knowledge::{basename, KnowledgeBase};
use crate::parser::ast::{
    CommandNode, ParsedScript, Pipeline, Redirect, SimpleCommand, Span, Word, WordPart,
};
use crate::parser::{parse_with_limits, ParserLimits};
use crate::risk::rules::find_rule;
use crate::risk::{RiskFinding, RiskLevel, RiskReport, STATIC_ANALYSIS_DISCLAIMER};
use crate::sanitize::{contains_suspicious_controls, sanitize_inline};

const SHELL_INTERPRETERS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "python", "python3", "perl", "ruby", "node",
    "php",
];

const DOWNLOAD_TOOLS: &[&str] = &["curl", "wget", "fetch"];

const PRIVILEGE_WRAPPERS: &[&str] = &["sudo", "su", "doas", "pkexec"];

const BROAD_DELETION_PATHS: &[&str] = &[
    "/",
    "/*",
    "/.",
    "/..",
    "~",
    "~/",
    "$HOME",
    "${HOME}",
    "$HOME/",
    "${HOME}/",
    ".",
    "./",
    "..",
    "../",
    "*",
    "/etc",
    "/usr",
    "/var",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/boot",
    "/dev",
    "/proc",
    "/sys",
    "/root",
    "/home",
    "/Users",
    "/System",
    "/Library",
    "/Applications",
];

const SYSTEM_DIRS: &[&str] = &[
    "/etc/",
    "/boot/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/System/",
    "/Library/",
    "/var/spool/",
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

const PERSISTENCE_PATH_MARKERS: &[&str] = &[
    "/etc/cron",
    "/var/spool/cron",
    "LaunchAgents",
    "LaunchDaemons",
    "/etc/systemd/system",
    "authorized_keys",
    "/etc/init.d/",
    "/etc/rc.local",
];

const SENSITIVE_PATH_MARKERS: &[&str] = &[
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/passwd",
    "/etc/master.passwd",
    "/.ssh/id_",
    ".ssh/id_",
    "/.ssh/authorized_keys",
    ".ssh/authorized_keys",
    "/.aws/credentials",
    ".aws/credentials",
    "/.kube/config",
    ".kube/config",
    "/.gnupg/",
    ".gnupg/",
    "/.netrc",
    ".netrc",
    "/.npmrc",
    "/.pypirc",
    "/proc/self/environ",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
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
        any_state_change: false,
        inline_script_depth,
    };

    // Flag suspicious hidden terminal escape sequences or Unicode bidi overrides.
    if contains_suspicious_controls(input) {
        ctx.push_finding(
            "COF020",
            RiskLevel::High,
            "Input contains raw terminal control characters or Unicode bidirectional override characters that can visually disguise what the command actually does.",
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
                    notice.reason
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
        let dedup_key = (
            rule_id.to_string(),
            span.start,
            span.end,
            explanation.to_string(),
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
            .map(ToString::to_string)
            .or_else(|| catalog.map(|r| r.safer_alternative.clone()));

        let matched_raw = span.slice(self.input);
        let matched_text = sanitize_inline(truncate_utf8(matched_raw, 160));

        self.findings.push(RiskFinding {
            rule_id: rule_id.to_string(),
            severity,
            title,
            explanation: explanation.to_string(),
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
                    notice.reason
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
        // Cross-stage pipeline security checks (e.g., `curl ... | bash`, `base64 -d | sh`, `cat /etc/shadow | nc ...`).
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
                    self.check_redirect(redir);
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
                    &format!("Unsupported syntax `{construct}`: {reason}"),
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

        for node in &pipeline.commands {
            let CommandNode::Simple(simple) = node else {
                continue;
            };
            let Some((cmd_name, args, via_sudo)) = effective_command(&simple.words) else {
                continue;
            };

            // Remote download stage (`curl`, `wget`).
            if DOWNLOAD_TOOLS.contains(&cmd_name.as_str()) {
                saw_downloader = true;
            }

            // Decoding / obfuscation stage (`base64 -d`/`-D`/`--decode`, `xxd -r`, `rev`).
            if (cmd_name == "base64"
                && args
                    .iter()
                    .any(|w| matches!(w.display_value().as_str(), "-d" | "-D" | "--decode")))
                || (cmd_name == "xxd" && args.iter().any(|w| w.display_value() == "-r"))
            {
                saw_decoder = true;
            }

            // Reading sensitive file or dumping environment.
            if matches!(cmd_name.as_str(), "cat" | "head" | "tail" | "less" | "more")
                && args.iter().any(|w| is_sensitive_path(&w.display_value()))
            {
                saw_sensitive_read = true;
            }
            if matches!(cmd_name.as_str(), "env" | "printenv" | "set") && args.is_empty() {
                saw_env_dump = true;
            }

            // Sink 1: Remote script execution (`curl ... | bash`, `wget ... | sudo sh`).
            let is_shell_sink = SHELL_INTERPRETERS.contains(&cmd_name.as_str())
                || cmd_name == "eval"
                || (cmd_name == "xargs"
                    && args
                        .iter()
                        .any(|w| SHELL_INTERPRETERS.contains(&basename(&w.display_value()))));

            if saw_downloader && is_shell_sink {
                let sev = if via_sudo {
                    RiskLevel::Critical
                } else {
                    RiskLevel::High
                };
                let msg = if via_sudo {
                    "This command downloads remote content and pipes it directly into a privileged shell interpreter (`sudo`) without letting you inspect it first."
                } else {
                    "This command executes a remote script without first allowing the user to inspect it."
                };
                self.push_finding(
                    "COF003",
                    sev,
                    msg,
                    pipeline.span,
                    Some("Download the script and inspect its contents before executing it."),
                );
            }

            // Sink 2: Encoded/obfuscated execution (`... | base64 -d | bash`).
            if saw_decoder && is_shell_sink {
                let sev = if via_sudo {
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
            }

            // Sink 3: Exfiltrating sensitive data or env vars over the network (`cat ~/.ssh/id_rsa | nc ...`, `env | curl ...`).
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

            // Sink 4: `... | tee /etc/...` or `... | tee ~/.bashrc`
            if cmd_name == "tee" {
                let appends = args
                    .iter()
                    .any(|w| matches!(w.display_value().as_str(), "-a" | "--append"));
                for arg in args {
                    let p = arg.display_value();
                    if p.starts_with('-') {
                        continue;
                    }
                    if is_shell_startup_file(&p) {
                        self.push_finding(
                            "COF011",
                            RiskLevel::High,
                            &format!(
                                "Writes piped content to shell startup file `{}`.",
                                sanitize_inline(&p)
                            ),
                            simple.span,
                            None,
                        );
                    }
                    if is_persistence_path(&p) {
                        self.push_finding(
                            "COF012",
                            RiskLevel::High,
                            &format!(
                                "Writes piped content to persistence path `{}`.",
                                sanitize_inline(&p)
                            ),
                            simple.span,
                            None,
                        );
                    }
                    if is_raw_block_device(&p) {
                        self.push_finding(
                            "COF006",
                            RiskLevel::Critical,
                            &format!(
                                "Writes raw data to block device `{}` via `tee`.",
                                sanitize_inline(&p)
                            ),
                            simple.span,
                            None,
                        );
                    } else if !appends && is_system_path(&p) {
                        self.push_finding(
                            "COF007",
                            RiskLevel::High,
                            &format!(
                                "Overwrites system file `{}` via `tee` without `-a`.",
                                sanitize_inline(&p)
                            ),
                            simple.span,
                            None,
                        );
                    }
                }
            }
        }
    }

    fn visit_simple(&mut self, simple: &SimpleCommand) {
        // Check assignments for inline secrets and embedded command substitutions.
        for assign in &simple.assignments {
            self.any_state_change = true;
            if matches!(
                assign.name.as_str(),
                "PATH"
                    | "BASH_ENV"
                    | "ENV"
                    | "LD_PRELOAD"
                    | "LD_LIBRARY_PATH"
                    | "DYLD_INSERT_LIBRARIES"
                    | "DYLD_LIBRARY_PATH"
            ) {
                self.push_finding(
                    "COF017",
                    RiskLevel::High,
                    "This environment override can change which executable or code runs.",
                    assign.span,
                    None,
                );
            }
            if looks_like_secret_var_name(&assign.name)
                && !assign.value.display_value().is_empty()
                && !assign.value.has_variables()
            {
                self.push_finding(
                    "COF010",
                    RiskLevel::High,
                    &format!(
                        "Assigns a literal credential/secret value to `{}` directly on the command line.",
                        sanitize_inline(&assign.name)
                    ),
                    assign.span,
                    None,
                );
            }
            self.visit_word_embedded(&assign.value);
        }

        // Check redirections.
        for redir in &simple.redirects {
            self.check_redirect(redir);
        }

        // Visit embedded command substitutions in all words.
        for word in &simple.words {
            self.visit_word_embedded(word);
        }

        let Some(first_word) = simple.words.first() else {
            return;
        };

        // Check for dynamic command name (`$CMD arg` or `$(...) arg`).
        if first_word.has_variables() || first_word.has_command_substitution() {
            self.any_state_change = true;
            self.push_finding(
                "COF018",
                RiskLevel::High,
                &format!(
                    "The executable name `{}` depends on an unresolved variable or command substitution.",
                    sanitize_inline(&first_word.raw)
                ),
                first_word.span,
                None,
            );
            return;
        }

        let raw_prog = first_word.display_value();
        let prog = basename(&raw_prog);

        // Privilege escalation wrapper (`sudo`, `su`, `doas`, `pkexec`).
        let mut via_sudo = false;
        let mut cmd_slice = simple.words.as_slice();
        if PRIVILEGE_WRAPPERS.contains(&prog) {
            via_sudo = true;
            self.any_state_change = true;
            let is_root_shell = (prog == "sudo"
                && simple.arg_words().iter().any(|w| {
                    matches!(
                        w.display_value().as_str(),
                        "-i" | "-s" | "--login" | "--shell"
                    )
                }))
                || prog == "su";
            let sev = if is_root_shell {
                RiskLevel::High
            } else {
                RiskLevel::Medium
            };
            self.push_finding(
                "COF004",
                sev,
                &format!(
                    "Runs command with elevated privileges via `{}`.",
                    sanitize_inline(prog)
                ),
                first_word.span,
                None,
            );

            if prog == "sudo" {
                while let Some(idx) = unwrap_sudo_index(cmd_slice) {
                    cmd_slice = &cmd_slice[idx..];
                }
                if cmd_slice.len() == simple.words.len() {
                    return;
                }
            } else {
                return;
            }
        }

        if cmd_slice.is_empty() {
            return;
        }

        let inner_prog_word = &cmd_slice[0];
        if inner_prog_word.has_variables() || inner_prog_word.has_command_substitution() {
            self.any_state_change = true;
            let rule = if inner_prog_word.has_command_substitution() {
                "COF017"
            } else {
                "COF018"
            };
            self.push_finding(
                rule,
                RiskLevel::Critical,
                "Invokes an unresolved variable or command substitution under elevated privileges.",
                simple.span,
                None,
            );
            return;
        }

        let inner_prog = basename(&inner_prog_word.display_value()).to_string();
        let args = &cmd_slice[1..];

        // Determine if command mutates state (for INFO vs LOW baseline).
        if !is_read_only_invocation(&inner_prog, args, self.kb) {
            self.any_state_change = true;
        }

        // Check inline credentials across arguments (context-aware: skip pure search patterns in grep).
        if inner_prog != "grep" {
            self.check_inline_credentials(&inner_prog, args);
        }

        // Dispatch command-specific AST checks.
        match inner_prog.as_str() {
            "rm" => self.check_rm(args, simple.span, via_sudo),
            "find" => self.check_find(args, simple.span, via_sudo),
            "rsync" => self.check_rsync(args, simple.span),
            "chmod" => self.check_chmod(args, simple.span, via_sudo),
            "chown" => self.check_chown(args, simple.span, via_sudo),
            "dd" => self.check_dd(args, simple.span),
            "fdisk" | "parted" | "gdisk" | "sfdisk" | "wipefs" => {
                self.check_disk_tool(&inner_prog, args, simple.span);
            }
            "diskutil" => self.check_diskutil(args, simple.span),
            "mkfs" => self.push_finding(
                "COF005",
                RiskLevel::Critical,
                "Formats a disk or partition with a new filesystem, erasing existing data.",
                simple.span,
                None,
            ),
            "truncate" => self.check_truncate(args, simple.span),
            "mv" | "cp" => self.check_mv_cp(&inner_prog, args, simple.span),
            "sed" => self.check_sed(args, simple.span),
            "curl" | "wget" => self.check_curl_wget(&inner_prog, args, simple.span),
            "scp" | "nc" | "netcat" | "ncat" => {
                self.check_network_transfer(&inner_prog, args, simple.span);
            }
            "git" => self.check_git(args, simple.span),
            "docker" | "docker-compose" => self.check_docker(&inner_prog, args, simple.span),
            "kubectl" => self.check_kubectl(args, simple.span),
            "crontab" => self.check_crontab(args, simple.span),
            "systemctl" => self.check_systemctl(args, simple.span),
            "eval" => self.check_eval(args, simple.span, via_sudo),
            "source" | "." => self.check_source(args, simple.span),
            "sh" | "bash" | "zsh" | "dash" => {
                self.check_shell_exec(&inner_prog, args, simple.span, via_sudo);
            }
            "python" | "python3" | "node" => {
                self.check_script_inline(&inner_prog, args, simple.span);
            }
            "xargs" => self.check_xargs(args, simple.span),
            "export" => self.check_export(args, simple.span),
            p if p.starts_with("mkfs.") => self.push_finding(
                "COF005",
                RiskLevel::Critical,
                &format!(
                    "Formats a disk or partition using `{}`.",
                    sanitize_inline(p)
                ),
                simple.span,
                None,
            ),
            _ => {}
        }

        // Check sensitive file access on file-reading / archiving / copying commands (not `echo`!).
        if matches!(
            inner_prog.as_str(),
            "cat"
                | "head"
                | "tail"
                | "less"
                | "more"
                | "cp"
                | "mv"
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

        // Check shell startup / persistence file modification by file-writing commands.
        if matches!(
            inner_prog.as_str(),
            "cp" | "mv" | "rm" | "sed" | "tee" | "chmod" | "chown"
        ) {
            let mutates = inner_prog != "sed"
                || args.iter().any(|w| {
                    w.display_value() == "-i"
                        || w.display_value().starts_with("-i")
                        || w.display_value() == "--in-place"
                });
            if mutates {
                for arg in args {
                    let val = arg.display_value();
                    if val.starts_with('-') {
                        continue;
                    }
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
                    // `rm -rf $VAR/` or `rm -rf ${VAR}/` is especially dangerous: if empty, becomes `/`!
                    let stripped = val
                        .trim_start_matches('$')
                        .trim_end_matches("/*")
                        .trim_end_matches('/');
                    let expands_to_root_if_empty = inner_prog == "rm"
                        && has_rm_recursive(args)
                        && (val.ends_with('/') || val.ends_with("/*"))
                        && val.starts_with('$')
                        && !stripped.contains('/');
                    let sev = if expands_to_root_if_empty {
                        RiskLevel::Critical
                    } else if inner_prog == "rm" && has_rm_recursive(args) {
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

    fn visit_word_embedded(&mut self, word: &Word) {
        for part in &word.parts {
            if let WordPart::CommandSubstitution {
                parsed: Some(inner),
                span,
                backtick,
                ..
            } = part
            {
                let previous = self.offset;
                self.offset += span.start + if *backtick { 1 } else { 2 };
                self.visit_script(inner);
                self.offset = previous;
            }
        }
    }

    fn check_redirect(&mut self, redir: &Redirect) {
        self.visit_word_embedded(&redir.target);
        if !redir.kind.writes_to_file() {
            return;
        }
        let target = redir.target.display_value();
        if target == "/dev/null" {
            return;
        }
        self.any_state_change = true;

        // Writing to raw block device (`> /dev/sda`, `> /dev/disk0`).
        if is_raw_block_device(&target) {
            self.push_finding(
                "COF006",
                RiskLevel::Critical,
                &format!(
                    "Redirects output directly to raw block device `{}`.",
                    sanitize_inline(&target)
                ),
                redir.span,
                None,
            );
            return;
        }

        // Shell startup file modification (`>> ~/.bashrc`, `> ~/.zshrc`).
        if is_shell_startup_file(&target) {
            self.push_finding(
                "COF011",
                RiskLevel::High,
                &format!(
                    "Modifies shell startup file `{}` via redirection (`{}`).",
                    sanitize_inline(&target),
                    redir.kind.symbol()
                ),
                redir.span,
                None,
            );
        }

        // Persistence path modification (`>> ~/.ssh/authorized_keys`, `> /etc/cron.d/job`).
        if is_persistence_path(&target) {
            self.push_finding(
                "COF012",
                RiskLevel::High,
                &format!(
                    "Writes to persistence-related path `{}` via redirection.",
                    sanitize_inline(&target)
                ),
                redir.span,
                None,
            );
        }

        // Destructive overwrite `>` / `>|` / `&>`.
        if redir.kind.is_destructive_overwrite() {
            let sev = if is_system_path(&target) || is_sensitive_path(&target) {
                RiskLevel::High
            } else {
                RiskLevel::Medium
            };
            self.push_finding(
                "COF007",
                sev,
                &format!(
                    "Redirection `{}` truncates and overwrites `{}` before writing new output.",
                    redir.kind.symbol(),
                    sanitize_inline(&target)
                ),
                redir.span,
                None,
            );
        }
    }

    fn check_rm(&mut self, args: &[Word], span: Span, via_sudo: bool) {
        let options = &args[..args
            .iter()
            .position(|w| w.display_value() == "--")
            .unwrap_or(args.len())];
        let recursive = has_rm_recursive(options);
        let force = has_rm_force(options);
        let no_preserve_root = options
            .iter()
            .any(|w| w.display_value() == "--no-preserve-root");

        if no_preserve_root {
            self.push_finding(
                "COF001",
                RiskLevel::Critical,
                "Uses `--no-preserve-root`, explicitly bypassing root directory deletion protection.",
                span,
                None,
            );
        }

        let mut after_dd = false;
        for arg in args {
            let val = arg.display_value();
            if !after_dd && val == "--" {
                after_dd = true;
                continue;
            }
            if !after_dd && val.starts_with('-') {
                continue;
            }

            let trimmed = val.trim_end_matches('/');
            let normalized = if trimmed.is_empty() && val.starts_with('/') {
                "/"
            } else {
                val.as_str()
            };

            let is_broad = BROAD_DELETION_PATHS.contains(&normalized)
                || BROAD_DELETION_PATHS.contains(&trimmed)
                || normalized == "/*"
                || normalized.starts_with("/etc")
                || normalized.starts_with("/usr")
                || normalized.starts_with("/System");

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
                let sev = if force || via_sudo {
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

    fn check_find(&mut self, args: &[Word], span: Span, via_sudo: bool) {
        let has_delete = args.iter().any(|w| w.display_value() == "-delete");
        let has_exec_rm = args.windows(2).any(|pair| {
            matches!(pair[0].display_value().as_str(), "-exec" | "-execdir")
                && basename(&pair[1].display_value()) == "rm"
        });
        if has_delete || has_exec_rm {
            let targets_root = args
                .first()
                .is_some_and(|w| matches!(w.display_value().as_str(), "/" | "~" | "/etc" | "/usr"));
            if targets_root {
                self.push_finding(
                    "COF001",
                    RiskLevel::Critical,
                    "`find` recursively deletes matched files starting from a broad root/system path.",
                    span,
                    None,
                );
            } else {
                let sev = if via_sudo {
                    RiskLevel::High
                } else {
                    RiskLevel::Medium
                };
                self.push_finding(
                    "COF002",
                    sev,
                    "`find` deletes matched files directly during traversal.",
                    span,
                    Some("Run the `find` command without `-delete` / `-exec rm` first to preview every matched path."),
                );
            }
        }
    }

    fn check_rsync(&mut self, args: &[Word], span: Span) {
        let dry_run = args.iter().any(|w| {
            let v = w.display_value();
            v == "--dry-run" || (v.starts_with('-') && !v.starts_with("--") && v.contains('n'))
        });
        let has_delete = args
            .iter()
            .any(|w| w.display_value() == "--delete" || w.display_value().starts_with("--delete-"));
        if has_delete && !dry_run {
            self.push_finding(
                "COF002",
                RiskLevel::High,
                "`rsync --delete` deletes destination files that do not exist in the source.",
                span,
                Some("Run with `--dry-run` (`-n`) first to verify which destination files would be deleted."),
            );
        }

        // Check pushing sensitive files to a remote `host:path`.
        let has_remote_dest = args
            .last()
            .is_some_and(|w| looks_like_remote_spec(&w.display_value()));
        if has_remote_dest && args.iter().any(|w| is_sensitive_path(&w.display_value())) {
            self.push_finding(
                "COF014",
                RiskLevel::High,
                "Synchronizes potentially sensitive local files to a remote host using `rsync`.",
                span,
                None,
            );
        }
    }

    fn check_chmod(&mut self, args: &[Word], span: Span, via_sudo: bool) {
        let recursive = args.iter().any(|w| {
            let v = w.display_value();
            v == "-R" || v == "--recursive"
        });
        let positionals: Vec<&Word> = args
            .iter()
            .filter(|w| !w.display_value().starts_with('-'))
            .collect();
        let Some(mode_word) = positionals.first() else {
            return;
        };
        let mode = mode_word.display_value();
        let targets = &positionals[1..];
        let targets_broad = targets.iter().any(|w| {
            let p = w.display_value();
            matches!(p.as_str(), "/" | "/etc" | "/usr" | "/var" | "~" | "$HOME")
                || is_system_path(&p)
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
            let sev = if (via_sudo || recursive) && targets_broad {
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

    fn check_chown(&mut self, args: &[Word], span: Span, _via_sudo: bool) {
        let recursive = args.iter().any(|w| {
            let v = w.display_value();
            v == "-R" || v == "--recursive"
        });
        let positionals: Vec<&Word> = args
            .iter()
            .filter(|w| !w.display_value().starts_with('-'))
            .collect();
        if positionals.len() < 2 {
            return;
        }
        let targets_broad = positionals[1..].iter().any(|w| {
            let p = w.display_value();
            matches!(p.as_str(), "/" | "/etc" | "/usr" | "/var" | "/System") || is_system_path(&p)
        });
        if recursive && targets_broad {
            self.push_finding(
                "COF008",
                RiskLevel::Critical,
                "Recursively changes ownership across a system or root directory, which can break OS services and sudo.",
                span,
                None,
            );
        }
    }

    fn check_dd(&mut self, args: &[Word], span: Span) {
        for arg in args {
            let val = arg.display_value();
            if let Some(target) = val.strip_prefix("of=") {
                if is_raw_block_device(target) {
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
                } else if target != "/dev/null" {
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
        // `fdisk -l` is read-only listing; do not flag as formatting!
        if prog == "fdisk"
            && args
                .iter()
                .any(|w| matches!(w.display_value().as_str(), "-l" | "--list"))
        {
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
        let targets_sys = args.iter().any(|w| is_system_path(&w.display_value()));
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

    fn check_mv_cp(&mut self, prog: &str, args: &[Word], span: Span) {
        let positionals: Vec<&Word> = args
            .iter()
            .filter(|w| !w.display_value().starts_with('-'))
            .collect();
        if let Some(dest) = positionals.last() {
            let dest_val = dest.display_value();
            if is_system_path(&dest_val) {
                self.push_finding(
                    "COF007",
                    RiskLevel::High,
                    &format!(
                        "`{prog}` overwrites or replaces a system file at `{}`.",
                        sanitize_inline(&dest_val)
                    ),
                    span,
                    None,
                );
            }
        }
    }

    fn check_sed(&mut self, args: &[Word], span: Span) {
        let in_place = args.iter().any(|w| {
            let v = w.display_value();
            v == "-i" || v.starts_with("-i") || v == "--in-place"
        });
        if in_place && args.iter().any(|w| is_system_path(&w.display_value())) {
            self.push_finding(
                "COF007",
                RiskLevel::High,
                "`sed -i` modifies a system configuration file directly in place.",
                span,
                Some("Preview changes without `-i` first and back up the target file."),
            );
        }
    }

    fn check_curl_wget(&mut self, prog: &str, args: &[Word], _span: Span) {
        let mut expect_upload_target = false;
        for arg in args {
            let val = arg.display_value();

            // TLS verification disabled (`-k`, `--insecure`, `--no-check-certificate`).
            if matches!(val.as_str(), "-k" | "--insecure" | "--no-check-certificate") {
                self.push_finding(
                    "COF003",
                    RiskLevel::Medium,
                    &format!(
                        "`{prog} {val}` disables TLS certificate validation, exposing the transfer to man-in-the-middle tampering."
                    ),
                    arg.span,
                    Some("Remove `-k`/`--insecure` and verify the server's TLS certificate properly."),
                );
            }

            if expect_upload_target {
                expect_upload_target = false;
                let file_ref = val.strip_prefix('@').unwrap_or(&val);
                let is_file_upload = val.starts_with('@')
                    || val.contains("=@")
                    || prog == "wget"
                    || args
                        .iter()
                        .any(|w| matches!(w.display_value().as_str(), "-T" | "--upload-file"));
                if is_file_upload {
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
                            sanitize_inline(&val)
                        ),
                        arg.span,
                        None,
                    );
                } else if arg.has_command_substitution() {
                    self.push_finding(
                        "COF014",
                        RiskLevel::High,
                        &format!(
                            "Transmits command substitution output (`{}`) over the network via `{prog}`.",
                            sanitize_inline(&arg.raw)
                        ),
                        arg.span,
                        None,
                    );
                }
                continue;
            }

            if matches!(
                val.as_str(),
                "-d" | "--data"
                    | "--data-binary"
                    | "--data-urlencode"
                    | "-F"
                    | "--form"
                    | "-T"
                    | "--upload-file"
                    | "--post-file"
            ) {
                expect_upload_target = true;
                continue;
            }

            // Inline `--data=@.env` or `-d@.env` or `-Tfile`
            if let Some(rhs) = val
                .strip_prefix("--data=@")
                .or_else(|| val.strip_prefix("--data-binary=@"))
                .or_else(|| val.strip_prefix("-d@"))
                .or_else(|| val.strip_prefix("--upload-file="))
                .or_else(|| val.strip_prefix("--post-file="))
            {
                let sev = if is_sensitive_path(rhs) || is_env_file_path(rhs) {
                    RiskLevel::Critical
                } else {
                    RiskLevel::High
                };
                self.push_finding(
                    "COF014",
                    sev,
                    &format!(
                        "Uploads local file `{}` over the network via `{prog}`.",
                        sanitize_inline(rhs)
                    ),
                    arg.span,
                    None,
                );
            }
        }
    }

    fn check_network_transfer(&mut self, prog: &str, args: &[Word], span: Span) {
        if prog == "scp" {
            let has_remote_dest = args
                .last()
                .is_some_and(|w| looks_like_remote_spec(&w.display_value()));
            if has_remote_dest && args.iter().any(|w| is_sensitive_path(&w.display_value())) {
                self.push_finding(
                    "COF014",
                    RiskLevel::High,
                    "Copies potentially sensitive local files to a remote host via `scp`.",
                    span,
                    None,
                );
            }
        } else if matches!(prog, "nc" | "netcat" | "ncat")
            && args.iter().any(|w| {
                let v = w.display_value();
                v == "-e" || v == "-c" || v == "--exec" || v == "--sh-exec"
            })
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
        // Locate git subcommand (skipping global options like `-C <path>`).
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

        match sub.as_str() {
            "reset" => {
                if sub_args.iter().any(|w| w.display_value() == "--hard") {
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
                let has_force = sub_args
                    .iter()
                    .any(|w| matches!(w.display_value().as_str(), "-f" | "--force"));
                let has_lease = sub_args
                    .iter()
                    .any(|w| w.display_value().starts_with("--force-with-lease"));
                if has_force && !has_lease {
                    self.push_finding(
                        "COF015",
                        RiskLevel::High,
                        "`git push --force` overwrites remote branch history and can destroy commits pushed by others.",
                        span,
                        Some("Prefer `git push --force-with-lease` after verifying the target branch."),
                    );
                }
            }
            "clean" => {
                let dry_run = sub_args.iter().any(|w| {
                    let v = w.display_value();
                    v == "--dry-run"
                        || (v.starts_with('-') && !v.starts_with("--") && v.contains('n'))
                });
                let force = sub_args.iter().any(|w| {
                    let v = w.display_value();
                    v == "--force"
                        || (v.starts_with('-') && !v.starts_with("--") && v.contains('f'))
                });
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
                let has_force = sub_args
                    .iter()
                    .any(|w| matches!(w.display_value().as_str(), "-f" | "--force"));
                let discards_all = sub_args
                    .windows(2)
                    .any(|pair| pair[0].display_value() == "--" && pair[1].display_value() == ".");
                if has_force || discards_all {
                    self.push_finding(
                        "COF015",
                        RiskLevel::High,
                        "`git checkout` with `--force` or `-- .` discards local uncommitted modifications.",
                        span,
                        Some("Run `git diff` or `git stash` before discarding working tree edits."),
                    );
                }
            }
            "branch" => {
                if sub_args.iter().any(|w| w.display_value() == "-D") {
                    self.push_finding(
                        "COF015",
                        RiskLevel::Medium,
                        "`git branch -D` force-deletes a branch even if it contains unmerged commits.",
                        span,
                        Some("Use lowercase `git branch -d` to ensure the branch is already merged."),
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

    fn check_docker(&mut self, _prog: &str, args: &[Word], span: Span) {
        let mut expect_vol = false;
        let mut expect_cap = false;
        let mut expect_net_or_pid = false;

        for (idx, arg) in args.iter().enumerate() {
            let val = arg.display_value();

            if val == "--privileged" {
                self.push_finding(
                    "COF016",
                    RiskLevel::Critical,
                    "`docker --privileged` disables container isolation and grants near-full host kernel/device access.",
                    arg.span,
                    Some("Remove `--privileged` and grant only specific, minimal capabilities if needed."),
                );
                continue;
            }

            if val == "--pid=host" || val == "--net=host" || val == "--network=host" {
                self.push_finding(
                    "COF016",
                    RiskLevel::High,
                    &format!("`docker {val}` shares a host namespace directly with the container."),
                    arg.span,
                    None,
                );
                continue;
            }

            if let Some(cap) = val.strip_prefix("--cap-add=") {
                if matches!(
                    cap.to_ascii_uppercase().as_str(),
                    "ALL" | "SYS_ADMIN" | "SYS_PTRACE" | "NET_ADMIN"
                ) {
                    self.push_finding(
                        "COF016",
                        RiskLevel::High,
                        &format!(
                            "Grants dangerous Linux capability `{}` to the container.",
                            sanitize_inline(cap)
                        ),
                        arg.span,
                        None,
                    );
                }
                continue;
            }

            if let Some(mount) = val
                .strip_prefix("--volume=")
                .or_else(|| val.strip_prefix("-v="))
            {
                self.check_docker_mount(mount, arg.span);
                continue;
            }

            if expect_vol {
                expect_vol = false;
                self.check_docker_mount(&val, arg.span);
                continue;
            }
            if expect_cap {
                expect_cap = false;
                if matches!(
                    val.to_ascii_uppercase().as_str(),
                    "ALL" | "SYS_ADMIN" | "SYS_PTRACE" | "NET_ADMIN"
                ) {
                    self.push_finding(
                        "COF016",
                        RiskLevel::High,
                        &format!(
                            "Grants dangerous Linux capability `{}` to the container.",
                            sanitize_inline(&val)
                        ),
                        arg.span,
                        None,
                    );
                }
                continue;
            }
            if expect_net_or_pid {
                expect_net_or_pid = false;
                if val == "host" {
                    self.push_finding(
                        "COF016",
                        RiskLevel::High,
                        "Shares a host namespace (`host`) directly with the container.",
                        arg.span,
                        None,
                    );
                }
                continue;
            }

            if matches!(val.as_str(), "-v" | "--volume" | "--mount") {
                expect_vol = true;
            } else if val == "--cap-add" {
                expect_cap = true;
            } else if matches!(val.as_str(), "--pid" | "--net" | "--network") {
                expect_net_or_pid = true;
            }

            // `docker system prune -a --volumes`
            if val == "prune"
                && idx > 0
                && args[idx - 1].display_value() == "system"
                && args
                    .iter()
                    .any(|w| matches!(w.display_value().as_str(), "--volumes" | "-a" | "--all"))
            {
                self.push_finding(
                    "COF016",
                    RiskLevel::High,
                    "`docker system prune` with `-a` or `--volumes` permanently deletes unused images, containers, or data volumes.",
                    span,
                    Some("Inspect `docker system df` and list volumes (`docker volume ls`) before pruning."),
                );
            }
        }
    }

    fn check_docker_mount(&mut self, mount: &str, span: Span) {
        let src = mount.split(':').next().unwrap_or(mount);
        if src == "/"
            || src == "/etc"
            || src == "/var/run/docker.sock"
            || mount.contains("docker.sock")
        {
            let sev = if src == "/" || mount.contains("docker.sock") {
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
        let is_delete = args.iter().any(|w| w.display_value() == "delete");
        if !is_delete {
            return;
        }
        let broad = args.iter().any(|w| {
            matches!(
                w.display_value().as_str(),
                "--all" | "-A" | "--all-namespaces" | "ns" | "namespace" | "namespaces"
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
        let list_only = args.iter().any(|w| w.display_value() == "-l");
        if list_only {
            return;
        }
        if args.iter().any(|w| w.display_value() == "-r") {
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
        if args.iter().any(|w| w.display_value() == "enable") {
            self.push_finding(
                "COF012",
                RiskLevel::High,
                "`systemctl enable` configures a service unit to start automatically on system boot.",
                span,
                None,
            );
        }
    }

    fn check_eval(&mut self, args: &[Word], span: Span, via_sudo: bool) {
        let has_dynamic = args
            .iter()
            .any(|w| w.has_variables() || w.has_command_substitution());
        let sev = if via_sudo {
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

    fn check_source(&mut self, args: &[Word], span: Span) {
        if let Some(target) = args.first() {
            if target.has_unsupported() || target.has_command_substitution() {
                self.push_finding(
                    "COF003",
                    RiskLevel::High,
                    "`source` executes commands from a dynamic or process-substituted stream inside the current shell.",
                    span,
                    None,
                );
            }
        }
    }

    fn check_shell_exec(&mut self, prog: &str, args: &[Word], span: Span, via_sudo: bool) {
        // Detect `sh -c '...'` / `bash -c "$(curl ...)"` and statically analyze literal inner code!
        let mut idx = 0;
        while idx < args.len() {
            let v = args[idx].display_value();
            if v == "-c" || (v.starts_with('-') && !v.starts_with("--") && v.contains('c')) {
                if let Some(code_word) = args.get(idx + 1) {
                    if code_word.has_command_substitution() {
                        let raw_lower = code_word.raw.to_ascii_lowercase();
                        if raw_lower.contains("curl") || raw_lower.contains("wget") {
                            self.push_finding(
                                "COF003",
                                if via_sudo {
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
                                &format!(
                                    "`{prog} -c` executes dynamically substituted shell code."
                                ),
                                span,
                                None,
                            );
                        }
                    } else if let Some(literal_code) = code_word.static_value() {
                        // Recursively parse the static inline string without ever executing it!
                        if self.inline_script_depth < 3 {
                            if let Ok(inner_script) =
                                parse_with_limits(&literal_code, &ParserLimits::default())
                            {
                                let inner_kb = self.kb;
                                let inner_expl = crate::explain::explain_script(
                                    &inner_script,
                                    &literal_code,
                                    inner_kb,
                                );
                                let inner_report = analyze_at_depth(
                                    &inner_script,
                                    &literal_code,
                                    &inner_expl,
                                    inner_kb,
                                    self.inline_script_depth + 1,
                                );
                                for finding in inner_report.findings {
                                    let escalated =
                                        if via_sudo && finding.severity >= RiskLevel::High {
                                            RiskLevel::Critical
                                        } else {
                                            finding.severity
                                        };
                                    self.push_finding(
                                        &finding.rule_id,
                                        escalated,
                                        &format!("Inside `{prog} -c`: {}", finding.explanation),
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
                            "Inline shell syntax could not be fully analyzed.",
                            span,
                            None,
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
                }
                break;
            }
            idx += 1;
        }
    }

    fn check_script_inline(&mut self, prog: &str, args: &[Word], span: Span) {
        let mut idx = 0;
        while idx < args.len() {
            let v = args[idx].display_value();
            if matches!(v.as_str(), "-c" | "-e" | "--eval") {
                if let Some(code_word) = args.get(idx + 1) {
                    let code = code_word.display_value();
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
                            RiskLevel::High,
                            &format!(
                                "`{prog}` decodes and dynamically executes obfuscated inline code."
                            ),
                            span,
                            None,
                        );
                    }
                }
                break;
            }
            idx += 1;
        }
    }

    fn check_xargs(&mut self, args: &[Word], span: Span) {
        for arg in args {
            let val = arg.display_value();
            let v = basename(&val);
            if SHELL_INTERPRETERS.contains(&v) {
                self.push_finding(
                    "COF017",
                    RiskLevel::High,
                    "`xargs` invokes a shell interpreter on streamed input items, which can lead to command injection if inputs contain special characters.",
                    span,
                    Some("Pass arguments directly to a safe command with `xargs -0` instead of invoking a shell."),
                );
                return;
            }
            if v == "rm" {
                self.push_finding(
                    "COF002",
                    RiskLevel::High,
                    "`xargs rm` deletes every path received on standard input.",
                    span,
                    Some("Preview piped items with `xargs echo` before passing them to `rm`."),
                );
                return;
            }
        }
    }

    fn check_export(&mut self, args: &[Word], _span: Span) {
        for arg in args {
            let val = arg.display_value();
            if let Some((name, rhs)) = val.split_once('=') {
                if looks_like_secret_var_name(name) && !rhs.is_empty() && !arg.has_variables() {
                    self.push_finding(
                        "COF010",
                        RiskLevel::High,
                        &format!(
                            "Exports literal secret variable `{}` on the command line (may be saved in shell history).",
                            sanitize_inline(name)
                        ),
                        arg.span,
                        None,
                    );
                }
            }
        }
    }

    fn check_sensitive_file_args(&mut self, prog: &str, args: &[Word]) {
        for arg in args {
            let val = arg.display_value();
            if val.starts_with('-') {
                continue;
            }
            if is_sensitive_path(&val) || is_env_file_path(&val) {
                let sev = if val.contains("shadow")
                    || val.contains("sudoers")
                    || val.contains("id_rsa")
                    || val.contains("id_ed25519")
                    || val.contains("aws/credentials")
                {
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

            // Check credential URL `https://user:pass@host`
            if has_url_embedded_credentials(&val) {
                self.push_finding(
                    "COF010",
                    RiskLevel::High,
                    "Contains credentials embedded directly inside a URL (`user:pass@host`).",
                    arg.span,
                    None,
                );
            }

            // Check `curl -u user:pass`
            if let Some(pf) = prev_flag.take() {
                if prog == "curl" && matches!(pf.as_str(), "-u" | "--user") && val.contains(':') {
                    self.push_finding(
                        "COF010",
                        RiskLevel::High,
                        "Passes authentication credentials directly via `curl -u` on the command line.",
                        arg.span,
                        None,
                    );
                } else if matches!(pf.as_str(), "--password" | "--token" | "--api-key")
                    && !arg.has_variables()
                {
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
                        "Passes an inline Authorization/API-key header directly on the command line.",
                        arg.span,
                        None,
                    );
                }
            }

            if matches!(
                val.as_str(),
                "-u" | "--user" | "-H" | "--header" | "--password" | "--token" | "--api-key"
            ) {
                prev_flag = Some(val.clone());
                continue;
            }

            // Inline `--password=...`, `--token=...`, or known high-confidence token prefixes.
            let lower = val.to_ascii_lowercase();
            if (lower.starts_with("--password=")
                || lower.starts_with("--token=")
                || lower.starts_with("--api-key=")
                || lower.starts_with("--secret="))
                && !arg.has_variables()
            {
                self.push_finding(
                    "COF010",
                    RiskLevel::High,
                    "Passes a literal password, token, or API key directly in a CLI flag.",
                    arg.span,
                    None,
                );
            } else if looks_like_known_secret_token(&val) {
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

fn effective_command(words: &[Word]) -> Option<(String, &[Word], bool)> {
    let first = words.first()?;
    let first_val = first.display_value();
    let base = basename(&first_val);
    if base == "sudo" {
        let mut inner = &words[unwrap_sudo_index(words)?..];
        while let Some(idx) = unwrap_sudo_index(inner) {
            inner = &inner[idx..];
        }
        return Some((
            basename(&inner.first()?.display_value()).to_string(),
            &inner[1..],
            true,
        ));
    }
    Some((base.to_string(), &words[1..], false))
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
    // Read-only query flags on otherwise mutating tools.
    if prog == "fdisk"
        && args
            .iter()
            .any(|w| matches!(w.display_value().as_str(), "-l" | "--list"))
    {
        return true;
    }
    if prog == "crontab" && args.iter().any(|w| w.display_value() == "-l") {
        return true;
    }
    // Special flag overrides that turn an otherwise read-only tool into a mutating one.
    if prog == "sed"
        && args.iter().any(|w| {
            w.display_value() == "-i"
                || w.display_value().starts_with("-i")
                || w.display_value() == "--in-place"
        })
    {
        return false;
    }
    if prog == "find"
        && args
            .iter()
            .any(|w| matches!(w.display_value().as_str(), "-delete" | "-exec" | "-execdir"))
    {
        return false;
    }
    if prog == "curl"
        && args.iter().any(|w| {
            matches!(
                w.display_value().as_str(),
                "-o" | "--output"
                    | "-O"
                    | "--remote-name"
                    | "-T"
                    | "--upload-file"
                    | "-d"
                    | "--data"
                    | "-F"
                    | "--form"
                    | "-X"
                    | "--request"
            )
        })
    {
        return false;
    }
    spec.read_only
}

fn has_rm_recursive(args: &[Word]) -> bool {
    args.iter().any(|w| {
        let v = w.display_value();
        v == "--recursive"
            || (v.starts_with('-') && !v.starts_with("--") && (v.contains('r') || v.contains('R')))
    })
}

fn has_rm_force(args: &[Word]) -> bool {
    args.iter().any(|w| {
        let v = w.display_value();
        v == "--force" || (v.starts_with('-') && !v.starts_with("--") && v.contains('f'))
    })
}

fn is_world_writable_mode(mode: &str) -> bool {
    if (mode.len() == 3 || mode.len() == 4) && mode.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        let last_digit = mode.bytes().last().unwrap_or(b'0') - b'0';
        return (last_digit & 2) != 0; // "others" write bit set (e.g. 777, 666, 776, 757)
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
        return (first & 6) != 0; // setuid (4) or setgid (2)
    }
    mode.split(',').any(|clause| {
        clause
            .find(['+', '='])
            .is_some_and(|pos| clause[pos + 1..].contains('s'))
    })
}

fn is_system_path(path: &str) -> bool {
    SYSTEM_DIRS.iter().any(|prefix| path.starts_with(prefix))
}

fn is_shell_startup_file(path: &str) -> bool {
    let file_name = basename(path);
    SHELL_STARTUP_FILES
        .iter()
        .any(|m| path == *m || file_name == *m || path.ends_with(&format!("/{m}")))
}

fn is_persistence_path(path: &str) -> bool {
    PERSISTENCE_PATH_MARKERS.iter().any(|m| path.contains(m))
}

fn is_sensitive_path(path: &str) -> bool {
    SENSITIVE_PATH_MARKERS.iter().any(|m| path.contains(m))
        || has_extension_ci(path, "pem")
        || has_extension_ci(path, "key")
        || has_extension_ci(path, "p12")
}

fn has_extension_ci(path: &str, ext: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(ext))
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

fn is_env_file_path(path: &str) -> bool {
    let base = basename(path);
    base == ".env" || base.starts_with(".env.")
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
        "PASSWORD",
        "PASSWD",
        "SECRET",
        "API_KEY",
        "APIKEY",
        "ACCESS_KEY",
        "TOKEN",
        "PRIVATE_KEY",
        "AUTH",
        "CREDENTIAL",
    ]
    .iter()
    .any(|kw| upper.contains(kw))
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
    (lower.starts_with("authorization:")
        || lower.starts_with("x-api-key:")
        || lower.starts_with("api-key:"))
        && val.len() > 20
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
