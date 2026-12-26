//! Guarded command execution with explicit interactive confirmation.
//!
//! Coffee does NOT sandbox executed commands; execution runs with the user's
//! own privileges and environment after explicit approval.

pub mod policy;

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::process::Command;

use policy::{plan_execution, ExecutionPlan, ExecutionRefusal};
use thiserror::Error;

use crate::config::ExecutionConfig;
use crate::parser::ast::ParsedScript;
use crate::risk::{RiskLevel, RiskReport};

#[derive(Debug, Error)]
pub enum ExecutionError {
    #[error("{0}")]
    Refused(#[from] ExecutionRefusal),

    #[error("failed to read confirmation input: {0}")]
    PromptIo(#[from] io::Error),

    #[error("failed to spawn `{program}`: {source}")]
    Spawn { program: String, source: io::Error },
}

/// Result of executing an approved command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionOutcome {
    pub exit_code: i32,
    pub signal: Option<i32>,
}

/// Prompts for explicit confirmation, defaulting to cancellation.
///
/// Rejects execution whenever `is_tty` is `false` so piped/non-interactive
/// invocations can never bypass confirmation accidentally.
pub fn confirm_execution<R: BufRead, W: Write>(
    risk_level: RiskLevel,
    plan: &ExecutionPlan,
    _require_confirmation: bool,
    is_tty: bool,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), ExecutionError> {
    if !is_tty {
        return Err(ExecutionRefusal::NonInteractiveTerminal.into());
    }

    let mode_label = match plan {
        ExecutionPlan::Direct { .. } => "direct execution (no shell)",
        ExecutionPlan::ShellCompound { .. } => "shell compound execution (/bin/sh -c)",
    };

    if risk_level >= RiskLevel::High {
        write!(
            writer,
            "\nRisk is {risk_level} ({mode_label}). Type `yes` to execute, or press Enter to cancel: "
        )?;
    } else {
        write!(writer, "\nExecute this command ({mode_label})? [y/N]: ")?;
    }
    writer.flush()?;

    let mut line = String::new();
    let bytes = reader.read_line(&mut line)?;
    if bytes == 0 {
        return Err(ExecutionRefusal::UserCancelled.into());
    }

    let answer = line.trim().to_ascii_lowercase();
    let approved = if risk_level >= RiskLevel::High {
        answer == "yes"
    } else {
        matches!(answer.as_str(), "y" | "yes")
    };

    if approved {
        Ok(())
    } else {
        Err(ExecutionRefusal::UserCancelled.into())
    }
}

/// Validates policy, confirms interactively via stdin/stderr, and executes the plan.
pub fn execute_guarded(
    script: &ParsedScript,
    raw_input: &str,
    risk: &RiskReport,
    config: &ExecutionConfig,
    allow_shell_flag: bool,
    working_dir: Option<&Path>,
) -> Result<ExecutionOutcome, ExecutionError> {
    let plan = plan_execution(script, raw_input, risk, config, allow_shell_flag)?;

    let stdin = io::stdin();
    let is_tty = stdin.is_terminal() && io::stderr().is_terminal() && io::stdout().is_terminal();
    let mut reader = stdin.lock();
    let mut stderr = io::stderr().lock();

    confirm_execution(
        risk.overall,
        &plan,
        config.require_confirmation,
        is_tty,
        &mut reader,
        &mut stderr,
    )?;

    run_plan(&plan, working_dir)
}

/// Runs a previously approved `ExecutionPlan` without invoking `eval`.
pub fn run_plan(
    plan: &ExecutionPlan,
    working_dir: Option<&Path>,
) -> Result<ExecutionOutcome, ExecutionError> {
    let (program, mut cmd) = match plan {
        ExecutionPlan::Direct {
            program,
            args,
            env_overrides,
        } => {
            let mut c = Command::new(program);
            c.args(args);
            for (k, v) in env_overrides {
                c.env(k, v);
            }
            (program.clone(), c)
        }
        ExecutionPlan::ShellCompound { raw_command } => {
            #[cfg(unix)]
            let (sh, flag) = ("/bin/sh", "-c");
            #[cfg(not(unix))]
            let (sh, flag) = ("sh", "-c");

            let mut c = Command::new(sh);
            c.arg(flag).arg("--").arg(raw_command);
            (sh.to_string(), c)
        }
    };

    if let Some(dir) = working_dir {
        cmd.current_dir(dir);
    }

    let status = cmd
        .status()
        .map_err(|source| ExecutionError::Spawn { program, source })?;

    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return Ok(ExecutionOutcome {
                exit_code: 128 + sig,
                signal: Some(sig),
            });
        }
    }

    Ok(ExecutionOutcome {
        exit_code: status.code().unwrap_or(1),
        signal: None,
    })
}
