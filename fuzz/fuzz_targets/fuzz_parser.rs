#![no_main]

use coffee::analyze_command;
use coffee::config::Config;
use coffee::output::json::render_analysis_json;
use coffee::output::text::render_analysis;
use coffee::output::{OutputFormat, RenderOptions};
use coffee::sanitize::is_dangerous_char;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = std::str::from_utf8(data) {
        let cfg = Config::default();
        if let Ok((_script, res)) = analyze_command(input, &cfg, false) {
            let plain = render_analysis(
                &res,
                RenderOptions {
                    format: OutputFormat::Plain,
                    color: false,
                    verbose: true,
                    check_only: false,
                },
            );
            assert!(
                !plain.chars().any(|c| is_dangerous_char(c, true)),
                "dangerous control/invisible character leaked into plain output"
            );
            if let Ok(json_out) = render_analysis_json(&res) {
                assert!(
                    !json_out.chars().any(|c| is_dangerous_char(c, true)),
                    "dangerous control/invisible character leaked into JSON output"
                );
            }
        }
    }
});
