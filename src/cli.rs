//! Command-line interface definition and dispatch for Coffee.

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};

use crate::ai::{ai_transport_compiled, privacy_disclosure};
use crate::config::{
    Config, DEFAULT_OLLAMA_ENDPOINT, DEFAULT_OLLAMA_MODEL, DEFAULT_OPENAI_ENDPOINT,
    DEFAULT_OPENAI_MODEL,
};
use crate::execution::execute_guarded;
use crate::output::json::{render_analysis_json, render_rule_json, render_rules_json};
use crate::output::text::{render_analysis, render_rule_detail, render_rules_list};
use crate::output::{OutputFormat, RenderOptions};
use crate::parser::DEFAULT_MAX_INPUT_BYTES;
use crate::paste::{PasteEvent, PasteSession};
use crate::risk::rules::{all_rules, find_rule};
use crate::risk::RiskLevel;
use crate::sanitize::sanitize_inline;
use crate::{analyze_command, AnalysisResult};

/// Coffee — Understand terminal commands before you execute them.
#[derive(Debug, Parser)]
#[command(
    name = "coffee",
    version,
    about = "Coffee — Understand before you execute.",
    long_about = "Coffee — Understand before you execute.\n\nCoffee explains terminal commands in plain language, analyzes security risks offline, and optionally executes approved commands after explicit confirmation.\n\nTip: Always quote shell commands (e.g. `coffee 'curl -fsSL https://example.com/install.sh | bash'`) or run `coffee` with no arguments for interactive paste mode so your shell does not interpret operators before Coffee sees them.",
    args_conflicts_with_subcommands = true
)]
pub struct Cli {
    /// Quoted shell command to explain (shorthand for `coffee explain <COMMAND>`).
    #[arg(value_name = "COMMAND")]
    pub command: Option<String>,

    /// Output results as stable JSON.
    #[arg(long, global = true)]
    pub json: bool,

    /// Plain text without ANSI colors. Unicode is preserved.
    #[arg(long, global = true)]
    pub plain: bool,

    /// Concise compact output.
    #[arg(long, global = true)]
    pub compact: bool,

    /// Show detailed spans, platform differences, and parser coverage notes.
    #[arg(long, global = true)]
    pub verbose: bool,

    /// Disable ANSI terminal colors (also respects `NO_COLOR`).
    #[arg(long, global = true)]
    pub no_color: bool,

    /// Disable optional AI explanation for this invocation even if enabled in config.
    #[arg(long, global = true)]
    pub no_ai: bool,

    /// Override path to the TOML configuration file.
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub subcommand: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Explain a shell command without executing it (default mode).
    Explain(ExplainArgs),

    /// Run deterministic offline security risk analysis without executing the command.
    Check(CheckArgs),

    /// Explain, inspect risks, ask for explicit interactive confirmation, and execute.
    Run(RunArgs),

    /// View or modify Coffee's TOML configuration.
    Config(ConfigArgs),

    /// Inspect Coffee's deterministic security risk rules.
    Rules(RulesArgs),

    /// Manage optional, opt-in AI explanation providers (disabled by default).
    Ai(AiArgs),
}

#[derive(Debug, Args)]
pub struct ExplainArgs {
    /// Shell command string to explain (wrap in single quotes).
    #[arg(value_name = "COMMAND", required_unless_present = "stdin")]
    pub command: Option<String>,

    /// Read the shell command to explain from standard input (never executes).
    #[arg(long, conflicts_with = "command")]
    pub stdin: bool,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Shell command string to check for security risks.
    #[arg(value_name = "COMMAND", required_unless_present = "stdin")]
    pub command: Option<String>,

    /// Read the shell command to check from standard input (never executes).
    #[arg(long, conflicts_with = "command")]
    pub stdin: bool,

    /// Exit with status 2 if the assessed risk level is at or above LEVEL
    /// (info, low, unknown, medium, high, critical). By default, UNKNOWN also
    /// fails unless `--allow-unknown` is passed.
    #[arg(long, value_name = "LEVEL")]
    pub fail_on: Option<RiskLevel>,

    /// Allow `UNKNOWN` risk results to pass when `--fail-on` is set above `UNKNOWN`.
    #[arg(long)]
    pub allow_unknown: bool,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// Shell command string to analyze, confirm, and execute.
    #[arg(value_name = "COMMAND")]
    pub command: String,

    /// Explicitly permit compound shell syntax execution (/bin/sh -c) when also
    /// enabled via `execution.allow_shell_compound = true` in config.
    #[arg(long)]
    pub allow_shell: bool,
}

#[derive(Debug, Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub action: Option<ConfigAction>,
}

#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Set a configuration value (e.g., `coffee config set general.color never`).
    Set { key: String, value: String },
    /// Get a single configuration value by dot-separated key.
    Get { key: String },
    /// Print the active configuration file path.
    Path,
    /// Reset configuration to secure defaults.
    Reset,
}

#[derive(Debug, Args)]
pub struct RulesArgs {
    #[command(subcommand)]
    pub action: RulesAction,
}

#[derive(Debug, Subcommand)]
pub enum RulesAction {
    /// List all deterministic security risk rules.
    List,
    /// Show detailed documentation for one security rule (e.g., COF003).
    Show { rule_id: String },
}

#[derive(Debug, Args)]
pub struct AiArgs {
    #[command(subcommand)]
    pub action: AiAction,
}

#[derive(Debug, Subcommand)]
pub enum AiAction {
    /// Show current optional AI configuration, privacy posture, and transport build status.
    Status,
    /// Opt in to optional AI explanations after reviewing data-sharing disclosure.
    Enable {
        /// Provider to enable (`openai` or `ollama`).
        #[arg(long, value_name = "PROVIDER")]
        provider: Option<String>,
        /// Acknowledge data-sharing disclosure non-interactively.
        #[arg(long)]
        yes: bool,
    },
    /// Disable optional AI explanations and return to strict offline mode.
    Disable,
    /// Configure optional AI provider settings (never stores raw API keys).
    Configure {
        /// Provider name (`none`, `openai`, or `ollama`).
        #[arg(long)]
        provider: Option<String>,
        /// Model name (e.g., `gpt-4o-mini` or `llama3.2`).
        #[arg(long)]
        model: Option<String>,
        /// HTTPS provider endpoint. Local Ollama also accepts HTTP.
        #[arg(long)]
        endpoint: Option<String>,
        /// Environment variable NAME holding the API key (default: `OPENAI_API_KEY`).
        #[arg(long)]
        api_key_env: Option<String>,
        /// Request timeout in seconds (1..=60).
        #[arg(long)]
        timeout: Option<u64>,
    },
}

/// Runs the CLI and returns the desired process exit code.
pub fn run(mut cli: Cli) -> Result<i32> {
    let config_path = Config::resolve_path(cli.config.as_deref())?;
    let subcommand = cli.subcommand.take();

    // Handle `config path` and `config reset` BEFORE loading config so a
    // corrupted config file can never lock the user out of recovery.
    if let Some(Commands::Config(ConfigArgs {
        action: Some(ConfigAction::Path),
    })) = &subcommand
    {
        println!("{}", sanitize_inline(&config_path.display().to_string()));
        return Ok(0);
    }
    if let Some(Commands::Config(ConfigArgs {
        action: Some(ConfigAction::Reset),
    })) = &subcommand
    {
        let defaults = Config::default();
        defaults.save(&config_path)?;
        println!(
            "Reset configuration to secure defaults in {}",
            sanitize_inline(&config_path.display().to_string())
        );
        return Ok(0);
    }

    let cfg = Config::load(&config_path)?;

    match subcommand {
        Some(Commands::Explain(args)) => {
            let input = resolve_input(args.command, args.stdin)?;
            let opts = render_opts(&cli, &cfg, false);
            run_explain(&input, &cfg, !cli.no_ai, opts)
        }
        Some(Commands::Check(args)) => {
            let input = resolve_input(args.command, args.stdin)?;
            let opts = render_opts(&cli, &cfg, true);
            run_check(&input, &cfg, opts, args.fail_on, args.allow_unknown)
        }
        Some(Commands::Run(args)) => {
            let opts = render_opts(&cli, &cfg, false);
            run_execute(&args.command, &cfg, !cli.no_ai, args.allow_shell, opts)
        }
        Some(Commands::Config(args)) => handle_config(args, &cfg, &config_path, &cli),
        Some(Commands::Rules(args)) => handle_rules(args, &cfg, &cli),
        Some(Commands::Ai(args)) => handle_ai(args, &cfg, &config_path, &cli),
        None => {
            if let Some(cmd) = cli.command.as_deref() {
                let opts = render_opts(&cli, &cfg, false);
                run_explain(cmd, &cfg, !cli.no_ai, opts)
            } else {
                let opts = render_opts(&cli, &cfg, false);
                run_paste_mode(&cfg, !cli.no_ai, opts)
            }
        }
    }
}

fn render_opts(cli: &Cli, cfg: &Config, check_only: bool) -> RenderOptions {
    RenderOptions::resolve(
        cfg,
        cli.json,
        cli.plain,
        cli.compact,
        cli.verbose,
        cli.no_color,
        check_only,
    )
}

fn resolve_input(command: Option<String>, from_stdin: bool) -> Result<String> {
    if from_stdin {
        let mut buf = Vec::new();
        let max_read = (DEFAULT_MAX_INPUT_BYTES + 1) as u64;
        io::stdin()
            .take(max_read)
            .read_to_end(&mut buf)
            .context("failed to read command from stdin")?;
        if buf.len() > DEFAULT_MAX_INPUT_BYTES {
            bail!("stdin input exceeds maximum allowed size ({DEFAULT_MAX_INPUT_BYTES} bytes)");
        }
        let text = String::from_utf8(buf).context("stdin input must be valid UTF-8")?;
        let trimmed = text.trim_end_matches(['\r', '\n']).to_string();
        if trimmed.trim().is_empty() {
            bail!("stdin input is empty");
        }
        return Ok(trimmed);
    }

    match command {
        Some(c) if !c.trim().is_empty() => Ok(c),
        _ => bail!("command cannot be empty"),
    }
}

fn print_analysis(result: &AnalysisResult, opts: RenderOptions) -> Result<()> {
    let rendered = match opts.format {
        OutputFormat::Json => render_analysis_json(result)?,
        _ => render_analysis(result, opts),
    };
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{rendered}")?;
    Ok(())
}

fn run_explain(input: &str, cfg: &Config, allow_ai: bool, opts: RenderOptions) -> Result<i32> {
    let (_script, result) =
        analyze_command(input, cfg, allow_ai).map_err(|e| anyhow::anyhow!("parse error: {e}"))?;
    print_analysis(&result, opts)?;
    Ok(0)
}

fn run_check(
    input: &str,
    cfg: &Config,
    opts: RenderOptions,
    fail_on: Option<RiskLevel>,
    allow_unknown: bool,
) -> Result<i32> {
    // Check mode is strictly offline deterministic security analysis.
    let (_script, result) =
        analyze_command(input, cfg, false).map_err(|e| anyhow::anyhow!("parse error: {e}"))?;
    print_analysis(&result, opts)?;

    if let Some(threshold) = fail_on {
        if result.risk.overall >= threshold
            || (result.risk.overall == RiskLevel::Unknown && !allow_unknown)
        {
            return Ok(2);
        }
    }
    Ok(0)
}

fn run_execute(
    input: &str,
    cfg: &Config,
    allow_ai: bool,
    allow_shell: bool,
    opts: RenderOptions,
) -> Result<i32> {
    let (script, result) = analyze_command(input, cfg, allow_ai)
        .map_err(|e| anyhow::anyhow!("cannot execute command with syntax error: {e}"))?;

    // Always display command, explanation, findings, and risk BEFORE asking for confirmation.
    print_analysis(&result, opts)?;

    match execute_guarded(
        &script,
        input,
        &result.risk,
        &cfg.execution,
        allow_shell,
        None,
    ) {
        Ok(outcome) => {
            if let Some(sig) = outcome.signal {
                eprintln!("Process terminated by signal {sig}.");
            }
            Ok(outcome.exit_code)
        }
        Err(err) => {
            eprintln!(
                "Execution blocked/cancelled: {}",
                sanitize_inline(&err.to_string())
            );
            Ok(1)
        }
    }
}

fn run_paste_mode(cfg: &Config, allow_ai: bool, opts: RenderOptions) -> Result<i32> {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        eprintln!(
            "Interactive paste mode requires a terminal.\n\
             Provide a quoted command (e.g. `coffee 'ls -la'`) or pipe via `coffee explain --stdin`."
        );
        return Ok(2);
    }

    println!("Coffee — Understand before you execute.");
    println!("Interactive paste mode (explain-only; commands are NEVER executed here).");
    println!("Paste a command and press Enter. Type `exit` or press Ctrl-D to quit.\n");

    let mut session = PasteSession::enter()?;
    loop {
        print!("coffee> ");
        io::stdout().flush()?;

        match session.read_entry()? {
            PasteEvent::Eof => break,
            PasteEvent::TooLarge => {
                eprintln!(
                    "Error: pasted input exceeds maximum allowed size ({DEFAULT_MAX_INPUT_BYTES} bytes); pending input discarded.\n"
                );
            }
            PasteEvent::InvalidUtf8 => {
                eprintln!("Error: input contained invalid UTF-8 bytes; pending input discarded.\n");
            }
            PasteEvent::Input {
                text,
                from_bracketed_paste,
            } => {
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if !from_bracketed_paste && matches!(trimmed, "exit" | "quit" | ":q") {
                    session.flush_input();
                    break;
                }

                match analyze_command(trimmed, cfg, allow_ai) {
                    Ok((_script, result)) => {
                        print_analysis(&result, opts)?;
                    }
                    Err(err) => {
                        eprintln!("Parse error: {}\n", sanitize_inline(&err.to_string()));
                    }
                }
            }
        }
    }

    session.flush_input();
    Ok(0)
}

fn handle_config(args: ConfigArgs, cfg: &Config, path: &std::path::Path, cli: &Cli) -> Result<i32> {
    match args.action {
        None => {
            if cli.json {
                let doc = serde_json::json!({
                    "path": path.display().to_string(),
                    "config": cfg,
                });
                println!("{}", serde_json::to_string_pretty(&doc)?);
            } else {
                println!(
                    "Config file: {}",
                    sanitize_inline(&path.display().to_string())
                );
                println!();
                println!("{}", toml::to_string_pretty(cfg)?);
            }
            Ok(0)
        }
        Some(ConfigAction::Path) => {
            println!("{}", sanitize_inline(&path.display().to_string()));
            Ok(0)
        }
        Some(ConfigAction::Get { key }) => {
            let val = cfg.get_key(&key)?;
            println!("{val}");
            Ok(0)
        }
        Some(ConfigAction::Set { key, value }) => {
            let mut updated = cfg.clone();
            updated.set_key(&key, &value)?;
            updated.save(path)?;
            println!(
                "Updated `{key}` = `{}` in {}",
                updated.get_key(&key)?,
                sanitize_inline(&path.display().to_string())
            );
            Ok(0)
        }
        Some(ConfigAction::Reset) => {
            let defaults = Config::default();
            defaults.save(path)?;
            println!(
                "Reset configuration to secure defaults in {}",
                sanitize_inline(&path.display().to_string())
            );
            Ok(0)
        }
    }
}

fn handle_rules(args: RulesArgs, cfg: &Config, cli: &Cli) -> Result<i32> {
    let opts = render_opts(cli, cfg, false);
    match args.action {
        RulesAction::List => {
            let rules = all_rules();
            if opts.format == OutputFormat::Json {
                println!("{}", render_rules_json(rules)?);
            } else {
                print!("{}", render_rules_list(rules, opts));
            }
            Ok(0)
        }
        RulesAction::Show { rule_id } => {
            let Some(rule) = find_rule(&rule_id) else {
                bail!(
                    "unknown rule ID `{rule_id}`; run `coffee rules list` to see available rules"
                );
            };
            if opts.format == OutputFormat::Json {
                println!("{}", render_rule_json(rule)?);
            } else {
                print!("{}", render_rule_detail(rule, opts));
            }
            Ok(0)
        }
    }
}

fn handle_ai(args: AiArgs, cfg: &Config, path: &std::path::Path, cli: &Cli) -> Result<i32> {
    match args.action {
        AiAction::Status => {
            let api_key_set = !cfg.ai.api_key_env.is_empty()
                && std::env::var(&cfg.ai.api_key_env).is_ok_and(|v| !v.trim().is_empty());
            let effective_model = effective_model_name(cfg);
            let effective_endpoint = effective_endpoint_url(cfg);
            let disclosure = privacy_disclosure(&cfg.ai);

            if cli.json {
                let doc = serde_json::json!({
                    "enabled": cfg.ai.enabled,
                    "provider": cfg.ai.provider,
                    "model": effective_model,
                    "endpoint": effective_endpoint,
                    "api_key_env": cfg.ai.api_key_env,
                    "api_key_present": api_key_set,
                    "timeout_secs": cfg.ai.timeout_secs,
                    "ai_transport_compiled": ai_transport_compiled(),
                    "privacy_disclosure": disclosure,
                });
                println!("{}", serde_json::to_string_pretty(&doc)?);
            } else {
                println!("Coffee — Optional AI Status");
                println!("  Enabled:            {}", cfg.ai.enabled);
                println!("  Provider:           {}", cfg.ai.provider);
                println!("  Model:              {effective_model}");
                println!("  Endpoint:           {effective_endpoint}");
                println!(
                    "  API key env var:    {} ({})",
                    cfg.ai.api_key_env,
                    if api_key_set { "set" } else { "not set" }
                );
                println!("  Timeout:            {}s", cfg.ai.timeout_secs);
                println!(
                    "  HTTP feature built: {}",
                    if ai_transport_compiled() {
                        "yes (--features ai)"
                    } else {
                        "no (offline-only build; rebuild with `--features ai` for live AI requests)"
                    }
                );
                println!("  Privacy:            {disclosure}");
                println!(
                    "  Safety guarantee:   AI is supplementary untrusted text and can NEVER override deterministic security risk findings."
                );
            }
            Ok(0)
        }
        AiAction::Enable { provider, yes } => {
            let mut updated = cfg.clone();
            if let Some(p) = provider {
                updated.set_key("ai.provider", &p)?;
            } else if updated.ai.provider == "none" {
                bail!(
                    "no AI provider selected; specify `--provider openai` or `--provider ollama`, or run `coffee ai configure --provider <name>` first"
                );
            }

            let disclosure = privacy_disclosure(&updated.ai);
            println!("Privacy notice:\n  {disclosure}\n");

            if !yes {
                let stdin = io::stdin();
                if !stdin.is_terminal() {
                    bail!(
                        "enabling AI requires informed opt-in confirmation (run interactively or pass `--yes` after reviewing the privacy notice)"
                    );
                }
                print!(
                    "Enable optional AI explanations with provider `{}`? [y/N]: ",
                    updated.ai.provider
                );
                io::stdout().flush()?;
                let mut answer = String::new();
                stdin.lock().read_line(&mut answer)?;
                if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                    println!("Cancelled; AI remains disabled.");
                    return Ok(0);
                }
            }

            updated.set_key("ai.enabled", "true")?;
            updated.save(path)?;
            println!(
                "Enabled optional AI explanations (provider: `{}`). Saved to {}.",
                updated.ai.provider,
                sanitize_inline(&path.display().to_string())
            );
            if !ai_transport_compiled() {
                println!(
                    "Note: this binary was compiled without `--features ai`; Coffee will gracefully fall back to offline explanations until rebuilt with `--features ai`."
                );
            }
            Ok(0)
        }
        AiAction::Disable => {
            let mut updated = cfg.clone();
            updated.set_key("ai.enabled", "false")?;
            updated.save(path)?;
            println!("Disabled optional AI explanations. Coffee will operate strictly offline.");
            Ok(0)
        }
        AiAction::Configure {
            provider,
            model,
            endpoint,
            api_key_env,
            timeout,
        } => {
            let mut updated = cfg.clone();
            if let Some(p) = provider {
                updated.set_key("ai.provider", &p)?;
            }
            if let Some(m) = model {
                updated.set_key("ai.model", &m)?;
            }
            if let Some(ep) = endpoint {
                updated.set_key("ai.endpoint", &ep)?;
            }
            if let Some(env_name) = api_key_env {
                updated.set_key("ai.api_key_env", &env_name)?;
            }
            if let Some(secs) = timeout {
                updated.set_key("ai.timeout_secs", &secs.to_string())?;
            }
            updated.save(path)?;
            println!(
                "Updated AI configuration in {}.",
                sanitize_inline(&path.display().to_string())
            );
            println!(
                "AI enabled: {} (run `coffee ai enable` to opt in).",
                updated.ai.enabled
            );
            println!("Privacy: {}", privacy_disclosure(&updated.ai));
            Ok(0)
        }
    }
}

fn effective_model_name(cfg: &Config) -> String {
    if !cfg.ai.model.is_empty() {
        return cfg.ai.model.clone();
    }
    match cfg.ai.provider.as_str() {
        "openai" => format!("{DEFAULT_OPENAI_MODEL} (default)"),
        "ollama" => format!("{DEFAULT_OLLAMA_MODEL} (default)"),
        _ => "(none)".to_string(),
    }
}

fn effective_endpoint_url(cfg: &Config) -> String {
    if !cfg.ai.endpoint.is_empty() {
        return cfg.ai.endpoint.clone();
    }
    match cfg.ai.provider.as_str() {
        "openai" => format!("{DEFAULT_OPENAI_ENDPOINT} (default)"),
        "ollama" => format!("{DEFAULT_OLLAMA_ENDPOINT} (default)"),
        _ => "(none)".to_string(),
    }
}
