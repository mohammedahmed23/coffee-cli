# Coffee Architecture

Coffee is organized as a modular Rust library (`src/lib.rs`) paired with a thin CLI binary (`src/main.rs`). All core logic — parsing, command knowledge lookup, explanation generation, deterministic risk analysis, configuration validation, execution policy, secret redaction, and output rendering — is decoupled from terminal I/O so it can be unit-tested, property-tested, and fuzzed independently.

## Data Flow

```text
  Raw Input String (CLI arg / --stdin / interactive paste)
           │
           ▼
  ┌─────────────────────┐   Bounded limits: 64 KiB, 4,096 tokens, depth 16
  │   parser/ (Lexer +  │   Produces ParsedScript AST with exact byte Spans
  │   Recursive Parser) │   Flags unsupported syntax explicitly
  └─────────┬───────────┘
            │
            ├──────────────────────────────┐
            ▼                              ▼
  ┌─────────────────────┐        ┌─────────────────────┐
  │ knowledge/ +        │        │  risk/ (engine.rs + │
  │ explain/            │───────▶│  data/rules/*.toml) │
  │ Plain-language AST  │        │  20 deterministic   │
  │ breakdown (offline) │        │  AST-aware rules    │
  └─────────┬───────────┘        └─────────┬───────────┘
            │                              │
            └──────────────┬───────────────┘
                           ▼
                 ┌───────────────────┐
                 │  Optional ai/     │  Disabled by default; redacts secrets
                 │  (opt-in only)    │  locally; untrusted; never overrides risk
                 └─────────┬─────────┘
                           │
            ┌──────────────┴──────────────┐
            ▼                             ▼
  ┌───────────────────┐         ┌───────────────────┐
  │ output/ (text &   │         │ execution/        │  Only via `coffee run`
  │ JSON v1, NO_COLOR,│         │ Policy + TTY      │  Direct `Command` exec
  │ escape sanitizer) │         │ confirmation      │  (no implicit shell)
  └───────────────────┘         └───────────────────┘
```

## Module Breakdown

| Module | Responsibility |
| --- | --- |
| `src/parser/` | Bounded POSIX-inspired shell lexer (`lexer.rs`), AST with exact byte spans (`ast.rs`), and recursive-descent parser (`recursive.rs`). Explicitly surfaces unsupported constructs (`heredoc`, `process_substitution`, `control_flow`, `function_definition`, `extended_test`) rather than silently misparsing. |
| `src/knowledge/` | Embeds contributor-editable TOML files from `data/commands/*.toml` at compile time (`include_str!`) into an indexed `KnowledgeBase` for instant offline startup and single-binary distribution. |
| `src/explain/` | Walks the parsed AST, unwraps `sudo`, expands clustered short flags (`-fsSL`), decodes `chmod` octal/symbolic modes, `kill` signals, `dd` operands, paths, URLs, redirections, operators, quoting, subshells, and command substitutions. Never fabricates explanations for unknown commands or flags. |
| `src/risk/` | Evaluates 20 deterministic, offline security rules (`COF001`–`COF020`) backed by metadata in `data/rules/rules.toml`. Aggregates severity conservatively (`INFO < LOW < UNKNOWN < MEDIUM < HIGH < CRITICAL`). |
| `src/execution/` | Enforces execution policy (`policy.rs`) and interactive TTY confirmation (`mod.rs`). Simple statically resolved commands execute directly through `std::process::Command` without invoking a shell; compound syntax is refused by default; `CRITICAL` commands and unsupported syntax are blocked. |
| `src/config.rs` | Loads, validates, and atomically persists TOML configuration in platform-appropriate directories with `0600` file permissions on Unix (without modifying existing parent permissions or writing through symlinks). Uses `#[serde(deny_unknown_fields)]`, requires `execution.require_confirmation = true`, rejects raw secrets in `ai.api_key_env`, and requires HTTPS for all remote AI endpoints (HTTP allowed only for local loopback Ollama). |
| `src/ai/` | Modular `AiProvider` trait with `OpenAiProvider`, `OllamaProvider`, and local secret redactor (`redact.rs`). HTTP client (`ureq` + `rustls`) is isolated behind the opt-in `ai` Cargo feature so default builds stay lean and offline-only. |
| `src/sanitize.rs` | Strips/escapes raw ANSI CSI/OSC escape sequences, C0/C1 control codes, and Unicode bidirectional control characters across all untrusted output. |
| `src/output/` | Renders accessible terminal text (standard, `--compact`, `--plain`, `--verbose`, `--no-color`, `NO_COLOR`) and stable versioned JSON (`schema_version: "1"`). |
| `src/cli.rs` | `clap` CLI definition, interactive paste mode, bounded `--stdin` reading, and subcommand dispatch. |

## Security Invariant: Single Analyzed Representation

For direct execution (`coffee run`), Coffee builds `ExecutionPlan::Direct { program, args, env_overrides }` directly from the exact parsed `SimpleCommand` AST that was explained and risk-scored — avoiding shell string reconstruction bugs and preventing discrepancies between what was reviewed and what runs.
