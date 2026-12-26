use std::io::Cursor;

use coffee::analyze_command;
use coffee::config::{Config, ExecutionConfig};
use coffee::execution::policy::{plan_execution, ExecutionPlan, ExecutionRefusal};
use coffee::execution::{confirm_execution, run_plan, ExecutionError};
use coffee::risk::RiskLevel;
use tempfile::TempDir;

#[test]
fn plans_direct_execution_without_shell_for_simple_command() {
    let cfg = Config::default();
    let (script, res) = analyze_command("ls -la '/tmp/with spaces'", &cfg, false).expect("parse");

    let plan = plan_execution(&script, &res.command, &res.risk, &cfg.execution, false)
        .expect("simple static command should plan directly");

    assert_eq!(
        plan,
        ExecutionPlan::Direct {
            program: "ls".to_string(),
            args: vec!["-la".to_string(), "/tmp/with spaces".to_string()],
            env_overrides: Vec::new(),
        }
    );
}

#[test]
fn blocks_critical_risk_commands_by_default() {
    let cfg = Config::default();
    let (script, res) = analyze_command("rm -rf /", &cfg, false).expect("parse");
    assert_eq!(res.risk.overall, RiskLevel::Critical);

    let err = plan_execution(&script, &res.command, &res.risk, &cfg.execution, false)
        .expect_err("critical command must be blocked");
    assert_eq!(err, ExecutionRefusal::CriticalRiskBlocked);
}

#[test]
fn refuses_unsupported_syntax_even_if_allow_shell_set() {
    let mut cfg = Config::default();
    cfg.execution.allow_shell_compound = true;
    let (script, res) =
        analyze_command("for f in *; do echo \"$f\"; done", &cfg, false).expect("parse");

    let err = plan_execution(&script, &res.command, &res.risk, &cfg.execution, true)
        .expect_err("unsupported syntax must never execute");
    assert_eq!(err, ExecutionRefusal::UnsupportedSyntax);
}

#[test]
fn refuses_compound_shell_syntax_by_default() {
    let cfg = Config::default();
    let (script, res) = analyze_command("echo hi | cat", &cfg, false).expect("parse");

    let err = plan_execution(&script, &res.command, &res.risk, &cfg.execution, false)
        .expect_err("compound pipe must be refused by default");
    assert!(matches!(
        err,
        ExecutionRefusal::CompoundSyntaxRefused { .. }
    ));
}

#[test]
fn refuses_when_execution_disabled_in_config() {
    let mut cfg = Config::default();
    cfg.execution.enabled = false;
    let (script, res) = analyze_command("pwd", &cfg, false).expect("parse");

    let err = plan_execution(&script, &res.command, &res.risk, &cfg.execution, false)
        .expect_err("disabled execution must be refused");
    assert_eq!(err, ExecutionRefusal::ExecutionDisabled);
}

#[test]
fn confirmation_defaults_to_cancel_and_rejects_non_tty() {
    let plan = ExecutionPlan::Direct {
        program: "echo".to_string(),
        args: vec!["hello".to_string()],
        env_overrides: Vec::new(),
    };

    // Non-TTY MUST fail even when stdin provides "y\n".
    let mut reader = Cursor::new(b"y\n".to_vec());
    let mut out = Vec::new();
    let res = confirm_execution(RiskLevel::Info, &plan, true, false, &mut reader, &mut out);
    assert!(matches!(
        res,
        Err(ExecutionError::Refused(
            ExecutionRefusal::NonInteractiveTerminal
        ))
    ));

    // Empty Enter on TTY defaults to cancel.
    let mut reader = Cursor::new(b"\n".to_vec());
    let mut out = Vec::new();
    let res = confirm_execution(RiskLevel::Info, &plan, true, true, &mut reader, &mut out);
    assert!(matches!(
        res,
        Err(ExecutionError::Refused(ExecutionRefusal::UserCancelled))
    ));

    // `n` cancels.
    let mut reader = Cursor::new(b"n\n".to_vec());
    let mut out = Vec::new();
    let res = confirm_execution(RiskLevel::Info, &plan, true, true, &mut reader, &mut out);
    assert!(matches!(
        res,
        Err(ExecutionError::Refused(ExecutionRefusal::UserCancelled))
    ));

    // `y` approves LOW/INFO risk.
    let mut reader = Cursor::new(b"y\n".to_vec());
    let mut out = Vec::new();
    confirm_execution(RiskLevel::Info, &plan, true, true, &mut reader, &mut out)
        .expect("y should approve INFO");

    // HIGH risk requires explicit `yes`, rejecting bare `y`.
    let mut reader = Cursor::new(b"y\n".to_vec());
    let mut out = Vec::new();
    let res = confirm_execution(RiskLevel::High, &plan, true, true, &mut reader, &mut out);
    assert!(matches!(
        res,
        Err(ExecutionError::Refused(ExecutionRefusal::UserCancelled))
    ));

    let mut reader = Cursor::new(b"yes\n".to_vec());
    let mut out = Vec::new();
    confirm_execution(RiskLevel::High, &plan, true, true, &mut reader, &mut out)
        .expect("explicit yes approves HIGH");
}

#[test]
fn executes_safe_direct_command_inside_temp_directory() {
    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("created-by-coffee.txt");
    let cmd = format!("touch '{}'", target.display());

    let cfg = Config::default();
    let (script, res) = analyze_command(&cmd, &cfg, false).expect("parse");
    let plan = plan_execution(
        &script,
        &res.command,
        &res.risk,
        &ExecutionConfig::default(),
        false,
    )
    .expect("plan");

    let outcome = run_plan(&plan, Some(dir.path())).expect("run touch in tempdir");
    assert_eq!(outcome.exit_code, 0);
    assert_eq!(outcome.signal, None);
    assert!(
        target.exists(),
        "expected touch to create file inside tempdir"
    );
}

#[test]
fn confirmation_cannot_be_disabled_by_caller() {
    let plan = ExecutionPlan::Direct {
        program: "echo".into(),
        args: vec![],
        env_overrides: vec![],
    };
    for tty in [true, false] {
        assert!(confirm_execution(
            RiskLevel::Info,
            &plan,
            false,
            tty,
            &mut Cursor::new(b"\n"),
            &mut Vec::new()
        )
        .is_err());
    }
}

#[test]
fn exact_literal_arguments_and_env() {
    let cfg = Config::default();
    let (script, res) =
        analyze_command(r#"LABEL='a b' echo '' "" x\ y '$(echo)' A\=B"#, &cfg, false).unwrap();
    let plan = plan_execution(&script, &res.command, &res.risk, &cfg.execution, false).unwrap();
    let ExecutionPlan::Direct {
        args,
        env_overrides,
        ..
    } = plan
    else {
        panic!()
    };
    assert_eq!(args, ["", "", "x y", "$(echo)", "A=B"]);
    assert_eq!(env_overrides, [("LABEL".into(), "a b".into())]);
    let (script, _) = analyze_command(r"A\=B echo", &cfg, false).unwrap();
    assert_eq!(
        script.as_single_simple_command().unwrap().assignments.len(),
        0
    );
}
