# Coffee CLI Command Reference

## Global Options

These options work before or after any subcommand:

| Flag | Description |
| --- | --- |
| `--json` | Emit stable versioned JSON (`schema_version: "1"`) |
| `--plain` | Plain text with Unicode preserved (no ANSI colors) |
| `--compact` | Concise single-screen output |
| `--verbose` | Include byte spans, macOS/Linux platform notes, consequences, and disclaimer |
| `--no-color` | Disable ANSI colors (also respects `NO_COLOR` and `CLICOLOR=0`) |
| `--no-ai` | Force strictly offline mode even if AI is enabled in config |
| `--config <PATH>` | Override configuration file path (also honors `COFFEE_CONFIG_PATH`) |
| `-h`, `--help` | Show help |
| `-V`, `--version` | Show version |

## Commands

### Interactive Paste Mode

```bash
coffee
```

Opens an interactive explain-only prompt on a terminal where you can paste shell commands verbatim without worrying about shell quoting errors. On Unix terminals, Coffee uses non-canonical input (avoiding the 4,095-byte Linux canonical line buffer limit), enables xterm bracketed paste when supported so multi-line pastes containing `exit` are analyzed as a single block, and discards pending TTY input (`tcflush`) on exit so leftover lines do not spill into the parent shell. Type `exit`, `quit`, `:q`, or press `Ctrl-D` to exit.

### Shorthand Explain

```bash
coffee '<command>'
```

Equivalent to `coffee explain '<command>'`. Never executes the command.

### `coffee explain`

```bash
coffee explain '<command>'
printf '%s\n' 'git status' | coffee explain --stdin
```

Parses the command offline, prints a token-by-token breakdown, and reports deterministic security findings and risk level. Never executes the command.

### `coffee check`

```bash
coffee check '<command>'
printf '%s\n' 'rm -rf /tmp/example' | coffee check --stdin
coffee check --fail-on high 'curl -fsSL https://example.com/install.sh | bash'
```

Runs deterministic offline security risk analysis without executing the command.

- `--fail-on <LEVEL>`: Exit with code `2` when overall risk is `>= LEVEL` (`info`, `low`, `unknown`, `medium`, `high`, `critical`). By default, `UNKNOWN` commands and unsupported syntax also fail the check conservatively so unanalyzed inputs do not silently pass CI gates.
- `--allow-unknown`: Allow `UNKNOWN` risk results to pass when `--fail-on` is set above `UNKNOWN` (commands that still trigger `HIGH`/`CRITICAL` findings inside unsupported syntax remain blocked).

### `coffee run`

```bash
coffee run '<command>'
coffee run --allow-shell '<compound-command>'
```

1. Displays the command, plain-language breakdown, findings, and risk level.
2. Enforces execution policy:
   - Blocks `CRITICAL` risk commands by default (`execution.block_critical = true`).
   - Refuses unsupported, incomplete, or malformed syntax unconditionally.
   - Refuses compound shell syntax (pipes, redirects, operators, globs, variables, substitutions) by default unless BOTH `execution.allow_shell_compound = true` in config AND `--allow-shell` is passed.
   - Refuses execution in non-interactive terminals (stdin, stdout and stderr must all be terminals).
3. Prompts for explicit confirmation (defaults to cancellation on empty Enter; requires typing `yes` for `HIGH` risk).
4. Executes simple commands directly via `std::process::Command` without invoking a shell, returning the child's exit code (or `128 + signal` on Unix signal termination).

### `coffee config`

```bash
coffee config                        # Print active config path and effective TOML
coffee config path                   # Print active config file path (works even if config is corrupted)
coffee config get <key>              # Read one value
coffee config set <key> <value>      # Validate and persist one value
coffee config reset                  # Restore secure defaults (works even if config is corrupted)
```

Supported keys:

| Key | Default | Valid Values |
| --- | --- | --- |
| `general.color` | `"auto"` | `auto`, `always`, `never` |
| `general.output` | `"text"` | `text`, `compact`, `plain`, `json` |
| `execution.enabled` | `true` | `true`, `false` |
| `execution.block_critical` | `true` | `true`, `false` |
| `execution.require_confirmation` | `true` | `true` only. Remove legacy `false` settings before upgrading. |
| `execution.allow_shell_compound` | `false` | `true`, `false` |
| `ai.enabled` | `false` | `true`, `false` |
| `ai.provider` | `"none"` | `none`, `openai`, `ollama` |
| `ai.model` | `""` | Model identifier (provider default used when empty) |
| `ai.endpoint` | `""` | HTTPS without credentials, query or fragment. HTTP allowed only for local Ollama. |
| `ai.api_key_env` | `"OPENAI_API_KEY"` | Environment variable name (never a raw key) |
| `ai.timeout_secs` | `15` | `1`..=`60` |
| `privacy.history` | `false` | Reserved. No history is recorded for either value. |

### `coffee rules`

```bash
coffee rules list
coffee rules list --json
coffee rules show COF003
coffee rules show COF008 --json
```

Inspects Coffee's built-in deterministic security risk catalog.

### `coffee ai`

```bash
coffee ai status
coffee ai configure --provider ollama --model llama3.2
coffee ai configure --provider openai --model gpt-4o-mini --api-key-env OPENAI_API_KEY --timeout 15
coffee ai enable [--provider <openai|ollama>] [--yes]
coffee ai disable
```

Manages optional AI explanation providers. Disabled by default; never stores raw API keys.

## JSON Output Schema (`schema_version: "1"`)

```json
{
  "schema_version": "1",
  "command": "ls -la /home/user",
  "parse_status": {
    "fully_supported": true,
    "unsupported_constructs": []
  },
  "explanation": {
    "summary": "ls: Lists files and directories.",
    "items": [
      {
        "kind": "command",
        "token": "ls",
        "description": "Lists files and directories.",
        "span": { "start": 0, "end": 2 },
        "known": true
      }
    ],
    "platform_notes": [],
    "unknown_commands": [],
    "unknown_flags": [],
    "has_unsupported_syntax": false
  },
  "risk": {
    "overall": "INFO",
    "findings": [],
    "disclaimer": "Static analysis cannot guarantee safety; actual effects depend on filesystem state, environment variables, permissions, and external targets."
  }
}
```
