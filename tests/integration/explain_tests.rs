use coffee::analyze_command;
use coffee::config::Config;
use coffee::explain::BreakdownKind;
use coffee::knowledge::KnowledgeBase;
use coffee::parser::{parse, ParseError};
use coffee::risk::RiskLevel;

#[test]
fn knowledge_base_contains_all_required_commands() {
    let kb = KnowledgeBase::load_embedded().expect("embedded TOML packs must parse cleanly");
    let required = [
        // Filesystem
        "ls",
        "cp",
        "mv",
        "rm",
        "mkdir",
        "rmdir",
        "touch",
        "cat",
        "head",
        "tail",
        "find",
        "grep",
        "sed",
        "awk",
        "tee",
        "tar",
        "unzip",
        "chmod",
        "chown",
        "ln",
        // System
        "ps",
        "top",
        "kill",
        "pkill",
        "df",
        "du",
        "uname",
        "whoami",
        "id",
        "env",
        "export",
        "sudo",
        "systemctl",
        "journalctl",
        // Networking
        "curl",
        "wget",
        "ssh",
        "scp",
        "rsync",
        "ping",
        "dig",
        "nslookup",
        "ip",
        "ifconfig",
        // Development
        "git",
        "cargo",
        "rustc",
        "python",
        "python3",
        "pip",
        "npm",
        "node",
        "docker",
        "docker-compose",
        "kubectl",
        // Package managers
        "apt",
        "apt-get",
        "dnf",
        "yum",
        "pacman",
        "brew",
    ];

    for cmd in required {
        assert!(
            kb.lookup(cmd).is_some(),
            "missing required command `{cmd}` in knowledge database"
        );
    }

    // Verify `docker compose` subcommand exists as well.
    let docker = kb.lookup("docker").expect("docker present");
    assert!(docker.find_subcommand("compose").is_some());
}

#[test]
fn explains_curl_pipe_bash_example() {
    let cfg = Config::default();
    let (_script, res) = analyze_command(
        "curl -fsSL https://example.com/install.sh | bash",
        &cfg,
        false,
    )
    .expect("should parse");

    let tokens: Vec<&str> = res
        .explanation
        .items
        .iter()
        .map(|i| i.token.as_str())
        .collect();
    assert!(tokens.contains(&"curl"));
    assert!(tokens.contains(&"-f"));
    assert!(tokens.contains(&"-s"));
    assert!(tokens.contains(&"-S"));
    assert!(tokens.contains(&"-L"));
    assert!(tokens.contains(&"https://example.com/install.sh"));
    assert!(tokens.contains(&"|"));
    assert!(tokens.contains(&"bash"));

    assert_eq!(res.risk.overall, RiskLevel::High);
    assert!(res.risk.findings.iter().any(|f| f.rule_id == "COF003"));
}

#[test]
fn explains_chmod_recursive_777() {
    let cfg = Config::default();
    let (_script, res) =
        analyze_command("chmod -R 777 ./project", &cfg, false).expect("should parse");

    let mode_item = res
        .explanation
        .items
        .iter()
        .find(|i| i.kind == BreakdownKind::PermissionMode)
        .expect("permission mode item");
    assert_eq!(mode_item.token, "777");
    assert!(mode_item.description.contains("owner, group, and others"));
    assert_eq!(res.risk.overall, RiskLevel::High);
}

#[test]
fn explains_short_long_and_combined_flags() {
    let cfg = Config::default();
    let (_script, res) = analyze_command(
        "grep -rn --ignore-case --context=3 'pattern' ./src",
        &cfg,
        false,
    )
    .expect("should parse");

    assert_eq!(res.explanation.unknown_flags.len(), 0);
    let tokens: Vec<&str> = res
        .explanation
        .items
        .iter()
        .map(|i| i.token.as_str())
        .collect();
    assert!(tokens.contains(&"-r"));
    assert!(tokens.contains(&"-n"));
    assert!(tokens.contains(&"--ignore-case"));
    assert!(tokens.contains(&"--context=3"));
    assert_eq!(res.risk.overall, RiskLevel::Info);
}

#[test]
fn explains_quoted_paths_and_spaces_in_filenames() {
    let cfg = Config::default();
    let (script, res) = analyze_command(
        r#"ls -la "/tmp/my folder/report final.txt" 'another dir'"#,
        &cfg,
        false,
    )
    .expect("should parse");

    let simple = script.as_single_simple_command().expect("simple command");
    assert_eq!(simple.words.len(), 4);
    assert_eq!(
        simple.words[2].static_value().as_deref(),
        Some("/tmp/my folder/report final.txt")
    );
    assert_eq!(
        simple.words[3].static_value().as_deref(),
        Some("another dir")
    );
    assert!(res
        .explanation
        .items
        .iter()
        .any(|i| i.notes.iter().any(|n| n.contains("Double-quoted"))));
    assert!(res
        .explanation
        .items
        .iter()
        .any(|i| i.notes.iter().any(|n| n.contains("Single-quoted"))));
}

#[test]
fn explains_pipes_redirects_and_logical_operators() {
    let cfg = Config::default();
    let (_script, res) = analyze_command(
        "mkdir -p ./out && ls -la /tmp 2>/dev/null | grep foo >> ./out/list.txt || echo failed",
        &cfg,
        false,
    )
    .expect("should parse");

    assert!(res
        .explanation
        .items
        .iter()
        .any(|i| i.kind == BreakdownKind::Operator && i.token == "&&"));
    assert!(res
        .explanation
        .items
        .iter()
        .any(|i| i.kind == BreakdownKind::Pipe && i.token == "|"));
    assert!(res
        .explanation
        .items
        .iter()
        .any(|i| i.kind == BreakdownKind::Redirect && i.token.contains("2>/dev/null")));
    assert!(res
        .explanation
        .items
        .iter()
        .any(|i| i.kind == BreakdownKind::Redirect && i.token.contains(">>")));
    assert!(res
        .explanation
        .items
        .iter()
        .any(|i| i.kind == BreakdownKind::Operator && i.token == "||"));
}

#[test]
fn explains_command_substitutions_and_env_variables_without_executing() {
    let cfg = Config::default();
    let (_script, res) = analyze_command(
        r#"FOO=bar echo "hello $USER from $(uname -s)""#,
        &cfg,
        false,
    )
    .expect("should parse");

    assert!(res
        .explanation
        .items
        .iter()
        .any(|i| i.kind == BreakdownKind::EnvAssignment));
    assert!(res
        .explanation
        .items
        .iter()
        .any(|i| i.kind == BreakdownKind::EnvReference && i.token == "$USER"));
    assert!(res
        .explanation
        .items
        .iter()
        .any(|i| i.kind == BreakdownKind::CommandSubstitution));
    assert!(res
        .explanation
        .items
        .iter()
        .any(|i| i.kind == BreakdownKind::Command && i.token == "uname"));
}

#[test]
fn explains_subshells_and_unwraps_sudo() {
    let cfg = Config::default();
    let (_script, res) =
        analyze_command("(cd /tmp && sudo apt update)", &cfg, false).expect("should parse");

    assert!(res
        .explanation
        .items
        .iter()
        .any(|i| i.kind == BreakdownKind::Subshell));
    assert!(res
        .explanation
        .items
        .iter()
        .any(|i| i.kind == BreakdownKind::Command && i.token == "sudo"));
    assert!(res
        .explanation
        .items
        .iter()
        .any(|i| i.kind == BreakdownKind::Command && i.token == "apt"));
    assert!(res
        .explanation
        .items
        .iter()
        .any(|i| i.kind == BreakdownKind::Subcommand && i.token == "update"));
}

#[test]
fn never_invents_explanations_for_unknown_commands_or_flags() {
    let cfg = Config::default();
    let (_script, res) =
        analyze_command("totally_unknown_tool --mystery-flag", &cfg, false).expect("should parse");

    assert_eq!(
        res.explanation.unknown_commands,
        vec!["totally_unknown_tool".to_string()]
    );
    assert_eq!(
        res.explanation.unknown_flags,
        vec![(
            "totally_unknown_tool".to_string(),
            "--mystery-flag".to_string()
        )]
    );
    assert!(res.explanation.items.iter().all(|i| !i.known));
    assert_eq!(res.risk.overall, RiskLevel::Unknown);
    assert!(res.risk.findings.iter().any(|f| f.rule_id == "COF019"));
}

#[test]
fn reports_malformed_syntax_cleanly() {
    assert!(matches!(parse(""), Err(ParseError::EmptyInput)));
    assert!(matches!(
        parse("echo 'unterminated"),
        Err(ParseError::UnterminatedQuote { quote: '\'', .. })
    ));
    assert!(matches!(
        parse("echo \"unterminated"),
        Err(ParseError::UnterminatedQuote { quote: '"', .. })
    ));
    assert!(matches!(
        parse("ls |"),
        Err(ParseError::TrailingOperator { .. })
    ));
    assert!(matches!(
        parse("ls &&"),
        Err(ParseError::TrailingOperator { .. })
    ));
    assert!(matches!(
        parse("(ls -la"),
        Err(ParseError::UnclosedDelimiter { delimiter: '(', .. })
    ));
    assert!(matches!(
        parse("ls >"),
        Err(ParseError::ExpectedRedirectTarget { .. })
    ));
}
