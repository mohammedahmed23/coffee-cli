use coffee::analyze_command;
use coffee::config::Config;
use coffee::output::json::render_analysis_json;
use coffee::output::text::render_analysis;
use coffee::output::{OutputFormat, RenderOptions};
use coffee::parser::{parse, ParseError, DEFAULT_MAX_DEPTH, DEFAULT_MAX_INPUT_BYTES};
use coffee::risk::RiskLevel;
use tempfile::TempDir;

#[test]
fn opaque_nested_expansions_are_incomplete() {
    for input in ["echo \x24{X:-$(pwd)}", "echo $((1+$(echo 2)))"] {
        let (script, res) = analyze_command(input, &Config::default(), false).unwrap();
        assert!(!script.is_fully_supported());
        assert!(res.risk.overall >= coffee::risk::RiskLevel::Unknown);
    }
}

#[test]
fn neutralizes_terminal_escape_and_bidi_injection_in_output() {
    let cfg = Config::default();
    let malicious = "echo \x1b[31mFAKE_OK\x1b[0m \x1b]2;title\x07 \u{202E}evil";
    let (_script, res) = analyze_command(malicious, &cfg, false).expect("parse");

    // Must flag suspicious hidden control/bidi characters as HIGH risk.
    assert!(res.risk.overall >= RiskLevel::High);
    assert!(res.risk.findings.iter().any(|f| f.rule_id == "COF020"));

    // Plain/text rendering must never emit raw ESC, BEL, or RLO characters.
    let rendered = render_analysis(
        &res,
        RenderOptions {
            format: OutputFormat::Plain,
            color: false,
            verbose: true,
            check_only: false,
        },
    );
    assert!(!rendered.contains('\x1b'));
    assert!(!rendered.contains('\x07'));
    assert!(!rendered.contains('\u{202E}'));

    // JSON output must also sanitize the command field.
    let json = render_analysis_json(&res).expect("json");
    assert!(!json.contains('\x1b'));
    assert!(!json.contains('\u{202E}'));
}

#[test]
fn rejects_excessively_large_input_and_deep_nesting() {
    let huge = "a".repeat(DEFAULT_MAX_INPUT_BYTES + 128);
    assert!(matches!(
        parse(&huge),
        Err(ParseError::InputTooLarge { .. })
    ));

    // Token flood under byte cap (5000 single-char words separated by spaces).
    let token_flood = "a ".repeat(5_000);
    assert!(matches!(
        parse(&token_flood),
        Err(ParseError::TooManyTokens { .. })
    ));

    // Nesting deeper than DEFAULT_MAX_DEPTH.
    let open = "(".repeat(DEFAULT_MAX_DEPTH + 4);
    let close = ")".repeat(DEFAULT_MAX_DEPTH + 4);
    let deep = format!("{open}echo hi{close}");
    assert!(matches!(
        parse(&deep),
        Err(ParseError::MaxDepthExceeded { .. })
    ));
}

#[test]
fn analysis_never_executes_command_substitutions_or_side_effects() {
    let dir = TempDir::new().expect("tempdir");
    let sentinel = dir.path().join("must-not-exist.txt");
    let cmd = format!(
        "echo $(touch '{}') && touch '{}'",
        sentinel.display(),
        sentinel.display()
    );

    let cfg = Config::default();
    let (_script, _res) = analyze_command(&cmd, &cfg, false).expect("parse");

    assert!(
        !sentinel.exists(),
        "analysis MUST NEVER execute input or command substitutions"
    );
}

#[test]
fn ansi_escapes_must_be_representable() {
    for s in [r"echo $'\xff'", r"echo $'\x00'", r"echo $'\123'"] {
        assert!(parse(s).is_err());
    }
    assert!(parse(r"echo $'\x41'").is_ok());
}
