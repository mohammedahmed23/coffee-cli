//! Execution eligibility and direct-vs-compound execution policy.
//!
//! Coffee never sandboxes arbitrary commands and never uses `eval`. Simple,
//! statically resolved commands are executed directly via `std::process::Command`
//! with explicit executable and argument vectors derived from the exact analyzed
//! AST. Compound shell constructs are refused by default.

use thiserror::Error;

use crate::config::ExecutionConfig;
use crate::parser::ast::ParsedScript;
use crate::risk::{RiskLevel, RiskReport};

/// Shell builtins that cannot take meaningful effect when spawned as child binaries.
const SHELL_ONLY_BUILTINS: &[&str] = &[
    "cd", "export", "unset", "source", ".", "eval", "alias", "unalias", "history", "jobs", "fg",
    "bg", "exit", "return", "shift", "trap", "ulimit", "umask",
];

/// Concrete execution plan derived directly from the analyzed AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionPlan {
    /// Direct OS process execution (`std::process::Command`) with zero shell involvement.
    Direct {
        program: String,
        args: Vec<String>,
        env_overrides: Vec<(String, String)>,
    },
    /// Opt-in shell execution for compound syntax (only when explicitly enabled in
    /// config AND requested on the CLI, never via `eval`).
    ShellCompound { raw_command: String },
}

/// Reasons Coffee refuses to execute a command before prompting or spawning anything.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ExecutionRefusal {
    #[error("execution is disabled in Coffee configuration (`execution.enabled = false`)")]
    ExecutionDisabled,

    #[error(
        "refused to execute command with unsupported, incomplete, or ambiguously parsed syntax"
    )]
    UnsupportedSyntax,

    #[error(
        "refused to execute CRITICAL-risk command (`execution.block_critical = true`); inspect the findings before running manually"
    )]
    CriticalRiskBlocked,

    #[error(
        "`{builtin}` is a shell builtin that affects the interactive shell session and cannot run meaningfully via direct subprocess execution"
    )]
    ShellBuiltin { builtin: String },

    #[error("nothing to execute (command contains only variable assignments or comments)")]
    NoExecutableCommand,

    #[error(
        "refused to execute compound or dynamically expanded shell syntax ({reason}); Coffee does not implicitly invoke a shell by default. Run it manually after review, or explicitly enable `execution.allow_shell_compound = true` and pass `--allow-shell`"
    )]
    CompoundSyntaxRefused { reason: String },

    #[error("execution requires an interactive terminal for explicit confirmation")]
    NonInteractiveTerminal,

    #[error("execution cancelled by user")]
    UserCancelled,
}

/// Evaluates whether `script` is eligible for execution under `config` and builds
/// an exact execution plan matching the analyzed command representation.
pub fn plan_execution(
    script: &ParsedScript,
    raw_input: &str,
    risk: &RiskReport,
    config: &ExecutionConfig,
    allow_shell_flag: bool,
) -> Result<ExecutionPlan, ExecutionRefusal> {
    if !config.enabled {
        return Err(ExecutionRefusal::ExecutionDisabled);
    }

    if !script.is_fully_supported() || risk.findings.iter().any(|f| f.rule_id == "COF020") {
        return Err(ExecutionRefusal::UnsupportedSyntax);
    }

    if risk.overall == RiskLevel::Critical && config.block_critical {
        return Err(ExecutionRefusal::CriticalRiskBlocked);
    }

    // Attempt direct execution for a single, statically literal simple command.
    if let Some(simple) = script.as_single_simple_command() {
        if simple.words.is_empty() {
            return Err(ExecutionRefusal::NoExecutableCommand);
        }

        if simple.redirects.is_empty() {
            let mut env_overrides = Vec::new();
            let mut all_static = true;
            let mut dynamic_reason = String::new();

            for assign in &simple.assignments {
                if let Some(val) = assign.value.static_value() {
                    env_overrides.push((assign.name.clone(), val));
                } else {
                    all_static = false;
                    dynamic_reason = format!(
                        "environment assignment `{}` requires shell expansion",
                        assign.name
                    );
                    break;
                }
            }

            if all_static {
                let mut resolved_words = Vec::with_capacity(simple.words.len());
                for word in &simple.words {
                    if let Some(val) = word.static_value() {
                        resolved_words.push(val);
                    } else {
                        all_static = false;
                        dynamic_reason = describe_dynamic_reason(word);
                        break;
                    }
                }

                if all_static {
                    let program = resolved_words.remove(0);
                    if program.is_empty()
                        || program.contains('\0')
                        || resolved_words.iter().any(|s| s.contains('\0'))
                        || env_overrides.iter().any(|(_, s)| s.contains('\0'))
                    {
                        return Err(ExecutionRefusal::UnsupportedSyntax);
                    }
                    if SHELL_ONLY_BUILTINS.contains(&program.as_str()) {
                        return Err(ExecutionRefusal::ShellBuiltin { builtin: program });
                    }
                    return Ok(ExecutionPlan::Direct {
                        program,
                        args: resolved_words,
                        env_overrides,
                    });
                }
            }

            return allow_or_refuse_compound(
                raw_input,
                &dynamic_reason,
                config.allow_shell_compound,
                allow_shell_flag,
            );
        }

        return allow_or_refuse_compound(
            raw_input,
            "I/O redirections require shell handling",
            config.allow_shell_compound,
            allow_shell_flag,
        );
    }

    allow_or_refuse_compound(
        raw_input,
        "pipelines, logical operators, subshells, or command groups require shell orchestration",
        config.allow_shell_compound,
        allow_shell_flag,
    )
}

fn allow_or_refuse_compound(
    raw_input: &str,
    reason: &str,
    config_allows: bool,
    cli_allows: bool,
) -> Result<ExecutionPlan, ExecutionRefusal> {
    if config_allows && cli_allows {
        Ok(ExecutionPlan::ShellCompound {
            raw_command: raw_input.to_string(),
        })
    } else {
        Err(ExecutionRefusal::CompoundSyntaxRefused {
            reason: reason.to_string(),
        })
    }
}

fn describe_dynamic_reason(word: &crate::parser::ast::Word) -> String {
    if word.has_command_substitution() {
        "command substitution requires shell evaluation".to_string()
    } else if word.has_variables() {
        "variable expansion requires shell evaluation".to_string()
    } else if word.has_globs() {
        "wildcard globbing requires shell expansion".to_string()
    } else if word.has_tilde() {
        "tilde (`~`) expansion requires shell resolution".to_string()
    } else {
        "word requires shell expansion".to_string()
    }
}
