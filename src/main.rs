use std::process::ExitCode;

use clap::Parser;
use coffee::cli::{run, Cli};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => {
            let clamped = u8::try_from(code.clamp(0, 255)).unwrap_or(1);
            ExitCode::from(clamped)
        }
        Err(err) => {
            eprintln!(
                "error: {}",
                coffee::sanitize::sanitize_inline(&format!("{err:#}"))
            );
            ExitCode::from(1)
        }
    }
}
