//! Terminal and JSON output formatting with `NO_COLOR`, TTY, compact, and plain-text support.

pub mod json;
pub mod text;

use std::io::IsTerminal;

use crate::config::Config;

/// Output presentation format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Compact,
    Plain,
    Json,
}

/// Rendering options computed from CLI flags, environment variables, TTY state, and config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderOptions {
    pub format: OutputFormat,
    pub color: bool,
    pub verbose: bool,
    pub check_only: bool,
}

impl RenderOptions {
    /// Resolves effective rendering options respecting `NO_COLOR`, `CLICOLOR`, TTY detection,
    /// configuration defaults, and explicit CLI flag overrides.
    #[allow(clippy::fn_params_excessive_bools)]
    pub fn resolve(
        cfg: &Config,
        json_flag: bool,
        plain_flag: bool,
        compact_flag: bool,
        verbose_flag: bool,
        no_color_flag: bool,
        check_only: bool,
    ) -> Self {
        let format = if json_flag {
            OutputFormat::Json
        } else if plain_flag {
            OutputFormat::Plain
        } else if compact_flag {
            OutputFormat::Compact
        } else {
            match cfg.general.output.as_str() {
                "json" => OutputFormat::Json,
                "plain" => OutputFormat::Plain,
                "compact" => OutputFormat::Compact,
                _ => OutputFormat::Text,
            }
        };

        let no_color_env = std::env::var_os("NO_COLOR").is_some()
            || std::env::var("CLICOLOR").is_ok_and(|v| v == "0");
        let is_tty = std::io::stdout().is_terminal();

        let color = if no_color_flag
            || no_color_env
            || matches!(format, OutputFormat::Plain | OutputFormat::Json)
        {
            false
        } else {
            match cfg.general.color.as_str() {
                "always" => true,
                "never" => false,
                _ => is_tty,
            }
        };

        Self {
            format,
            color,
            verbose: verbose_flag,
            check_only,
        }
    }
}
