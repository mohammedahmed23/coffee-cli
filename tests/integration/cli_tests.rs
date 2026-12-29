use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

fn coffee_cmd(config_path: &std::path::Path) -> Command {
    let mut cmd = Command::cargo_bin("coffee").expect("coffee binary");
    cmd.env("COFFEE_CONFIG_PATH", config_path);
    cmd
}

#[test]
fn cli_help_and_version() {
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("config.toml");

    coffee_cmd(&cfg)
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("Understand before you execute"));

    coffee_cmd(&cfg)
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains("coffee"));
}

#[test]
fn cli_shorthand_and_explain_subcommand() {
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("config.toml");

    coffee_cmd(&cfg)
        .arg("ls -la /home/user")
        .assert()
        .success()
        .stdout(predicate::str::contains("Command breakdown"))
        .stdout(predicate::str::contains("Risk: INFO"));

    coffee_cmd(&cfg)
        .args(["explain", "chmod -R 777 ./project"])
        .assert()
        .success()
        .stdout(predicate::str::contains("chmod"))
        .stdout(predicate::str::contains("777"))
        .stdout(predicate::str::contains("Risk: HIGH"));
}

#[test]
fn cli_explain_stdin_and_never_executes() {
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("config.toml");
    let sentinel = dir.path().join("nope.txt");
    let input = format!("touch '{}'\n", sentinel.display());

    coffee_cmd(&cfg)
        .args(["explain", "--stdin"])
        .write_stdin(input)
        .assert()
        .success()
        .stdout(predicate::str::contains("touch"));

    assert!(
        !sentinel.exists(),
        "explain --stdin must never execute input"
    );
}

#[test]
fn cli_check_and_fail_on_threshold() {
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("config.toml");

    coffee_cmd(&cfg)
        .args(["check", "rm -rf /tmp/example"])
        .assert()
        .success()
        .stdout(predicate::str::contains("COF002"))
        .stdout(predicate::str::contains("Risk: HIGH"));

    coffee_cmd(&cfg)
        .args(["check", "--fail-on", "high", "rm -rf /tmp/example"])
        .assert()
        .code(2);

    coffee_cmd(&cfg)
        .args(["check", "--fail-on", "high", "ls -la /tmp"])
        .assert()
        .success();

    // Unknown / unanalyzed commands must fail `--fail-on high` by default...
    coffee_cmd(&cfg)
        .args(["check", "--fail-on", "high", "./unknown_script.sh"])
        .assert()
        .code(2);

    coffee_cmd(&cfg)
        .args(["check", "--fail-on", "high", "if :; then rm -rf /usr; fi"])
        .assert()
        .code(2);

    // ...and pass only when `--allow-unknown` is explicitly specified (for UNKNOWN, not HIGH/CRITICAL).
    coffee_cmd(&cfg)
        .args([
            "check",
            "--fail-on",
            "high",
            "--allow-unknown",
            "./unknown_script.sh",
        ])
        .assert()
        .success();

    // Even with `--allow-unknown`, commands containing HIGH/CRITICAL inside unsupported syntax still fail!
    coffee_cmd(&cfg)
        .args([
            "check",
            "--fail-on",
            "high",
            "--allow-unknown",
            "if :; then rm -rf /usr; fi",
        ])
        .assert()
        .code(2);
}

#[test]
fn config_path_and_reset_recover_from_corrupted_config_file() {
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("config.toml");
    std::fs::write(&cfg, "this is [[[ not valid toml !!!\n").unwrap();

    // Normal commands fail cleanly on invalid config...
    coffee_cmd(&cfg)
        .args(["explain", "ls -la"])
        .assert()
        .failure();

    // ...but `config path` and `config reset` still work to recover!
    coffee_cmd(&cfg)
        .args(["config", "path"])
        .assert()
        .success()
        .stdout(predicate::str::contains("config.toml"));

    coffee_cmd(&cfg)
        .args(["config", "reset"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Reset configuration"));

    // After reset, normal commands succeed again.
    coffee_cmd(&cfg)
        .args(["explain", "ls -la"])
        .assert()
        .success();
}

#[test]
fn cli_json_plain_compact_verbose_and_no_color() {
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("config.toml");

    // Stable JSON output
    let output = coffee_cmd(&cfg)
        .args([
            "explain",
            "--json",
            "curl -fsSL https://example.com/install.sh | bash",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let parsed: serde_json::Value = serde_json::from_slice(&output).expect("valid JSON");
    assert_eq!(parsed["schema_version"], "1");
    assert_eq!(parsed["risk"]["overall"], "HIGH");
    assert!(parsed["explanation"]["items"].is_array());
    assert!(parsed["risk"]["findings"].is_array());

    // Plain mode and NO_COLOR must contain zero ANSI escape codes.
    coffee_cmd(&cfg)
        .env("NO_COLOR", "1")
        .args(["explain", "--plain", "ls -la"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\x1b").not());

    // Compact mode
    coffee_cmd(&cfg)
        .args(["explain", "--compact", "git status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Coffee | Risk: INFO"));

    // Verbose mode includes platform notes and static analysis disclaimer.
    coffee_cmd(&cfg)
        .args(["explain", "--verbose", "sed -i 's/a/b/' file.txt"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Platform notes"))
        .stdout(predicate::str::contains(
            "Static analysis cannot guarantee safety",
        ));
}

#[test]
fn cli_config_rules_and_ai_subcommands() {
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("config.toml");

    // Config set/get/show
    coffee_cmd(&cfg)
        .args(["config", "set", "general.color", "never"])
        .assert()
        .success();

    coffee_cmd(&cfg)
        .args(["config", "get", "general.color"])
        .assert()
        .success()
        .stdout(predicate::str::contains("never"));

    coffee_cmd(&cfg)
        .arg("config")
        .assert()
        .success()
        .stdout(predicate::str::contains("block_critical = true"));

    // Rules list & show
    coffee_cmd(&cfg)
        .args(["rules", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("COF001"))
        .stdout(predicate::str::contains("COF020"));

    coffee_cmd(&cfg)
        .args(["rules", "show", "COF003"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Remote script execution"));

    // AI status (disabled by default), configure, enable --yes, disable
    coffee_cmd(&cfg)
        .args(["ai", "status", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"enabled\": false"));

    coffee_cmd(&cfg)
        .args([
            "ai",
            "configure",
            "--provider",
            "ollama",
            "--model",
            "llama3.2",
        ])
        .assert()
        .success();

    coffee_cmd(&cfg)
        .args(["ai", "enable", "--yes"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Enabled optional AI"));

    coffee_cmd(&cfg)
        .args(["ai", "disable"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Disabled optional AI"));
}

#[test]
fn cli_run_rejects_noninteractive_and_critical_commands() {
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("config.toml");
    let sentinel = dir.path().join("should-not-run.txt");

    // Piped "y\n" must still be rejected because stdin is not a TTY!
    coffee_cmd(&cfg)
        .args(["run", &format!("touch '{}'", sentinel.display())])
        .write_stdin("y\n")
        .assert()
        .failure()
        .stderr(predicate::str::contains("interactive terminal"));

    assert!(!sentinel.exists());

    // Critical risk rejected before prompt.
    coffee_cmd(&cfg)
        .args(["run", "rm -rf /"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("CRITICAL"));
}

#[test]
fn invalid_input_and_diagnostics() {
    let dir = TempDir::new().unwrap();
    let cfg = dir.path().join("config");
    for bytes in [vec![0xff], b"echo \0".to_vec(), vec![b'x'; 65537]] {
        coffee_cmd(&cfg)
            .args(["explain", "--stdin"])
            .write_stdin(bytes)
            .assert()
            .failure();
    }
    coffee_cmd(&cfg)
        .args(["config", "get", "a\x1b[31m\u{202e}"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("\x1b").not());
}
