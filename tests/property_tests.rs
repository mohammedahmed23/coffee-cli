use coffee::ai::redact::redact_secrets;
use coffee::analyze_command;
use coffee::config::Config;
use coffee::output::text::render_analysis;
use coffee::output::{OutputFormat, RenderOptions};
use coffee::parser::{parse, ParseError, DEFAULT_MAX_INPUT_BYTES};
use coffee::risk::RiskLevel;
use coffee::sanitize::{is_bidi_control, is_dangerous_char, sanitize_inline, sanitize_multiline};
use proptest::prelude::*;

proptest! {
    #[test]
    fn parser_and_analyzer_never_panic_on_arbitrary_input(s in "\\PC{0,256}") {
        let cfg = Config::default();
        let _ = parse(&s);
        let _ = analyze_command(&s, &cfg, false);
    }

    #[test]
    fn plain_rendered_output_contains_no_dangerous_control_or_invisible_chars(
        s in "[\\x00-\\x7f\\u{0080}-\\u{009f}\\u{200b}-\\u{200f}\\u{202a}-\\u{202e}\\u{2060}-\\u{2069}\\u{feff}]{0,128}"
    ) {
        let cfg = Config::default();
        if let Ok((_script, res)) = analyze_command(&s, &cfg, false) {
            let rendered = render_analysis(
                &res,
                RenderOptions {
                    format: OutputFormat::Plain,
                    color: false,
                    verbose: true,
                    check_only: false,
                },
            );
            for ch in rendered.chars() {
                prop_assert!(
                    !is_dangerous_char(ch, true),
                    "dangerous char U+{:04X} leaked into plain output for input {:?}",
                    ch as u32,
                    s
                );
            }
        }
    }

    #[test]
    fn oversized_input_is_always_rejected(extra in 1usize..512) {
        let huge = "x".repeat(DEFAULT_MAX_INPUT_BYTES + extra);
        let res = parse(&huge);
        let is_too_large = matches!(res, Err(ParseError::InputTooLarge { .. }));
        prop_assert!(is_too_large);
    }

    #[test]
    fn sanitizer_always_eliminates_escape_bel_and_bidi_controls(s in ".*") {
        let inline = sanitize_inline(&s);
        prop_assert!(!inline.contains('\x1b'));
        prop_assert!(!inline.contains('\x07'));
        prop_assert!(!inline.contains('\r'));
        prop_assert!(!inline.contains('\n'));
        prop_assert!(!inline.chars().any(is_bidi_control));

        let multi = sanitize_multiline(&s);
        prop_assert!(!multi.contains('\x1b'));
        prop_assert!(!multi.contains('\x07'));
        prop_assert!(!multi.contains('\r'));
        prop_assert!(!multi.chars().any(is_bidi_control));
    }

    #[test]
    fn secret_redactor_strips_bearer_and_api_keys(
        suffix in "[A-Za-z0-9]{16,32}"
    ) {
        let token = format!("sk-{suffix}");
        let cmd = format!("curl -H 'Authorization: Bearer {token}' https://api.example.com");
        let res = redact_secrets(&cmd);
        prop_assert!(!res.redacted.contains(&token));
        prop_assert!(res.redaction_count >= 1);
    }

    #[test]
    fn unknown_commands_are_never_classified_as_info_or_low(
        name in "unknown_[a-z]{5,12}"
    ) {
        let cfg = Config::default();
        let (_script, res) = analyze_command(&name, &cfg, false).expect("simple identifier parses");
        prop_assert!(res.risk.overall >= RiskLevel::Unknown);
    }
}
