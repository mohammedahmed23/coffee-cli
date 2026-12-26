#![no_main]

use coffee::analyze_command;
use coffee::config::Config;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(input) = std::str::from_utf8(data) {
        let cfg = Config::default();
        let _ = analyze_command(input, &cfg, false);
    }
});
