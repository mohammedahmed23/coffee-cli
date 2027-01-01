<div align="center">

# Coffee

**Coffee — Understand before you execute.**

[![CI](https://github.com/mohammedahmed23/coffee-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/mohammedahmed23/coffee-cli/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Offline First](https://img.shields.io/badge/offline-100%25%20local-brightgreen.svg)](#privacy--security)
[![Unsafe Code](https://img.shields.io/badge/unsafe-forbidden-success.svg)](Cargo.toml)

A fast, offline-first Rust CLI for **macOS** and **Linux** that explains terminal commands in plain language, performs deterministic AST-based security risk analysis, and optionally runs approved commands after explicit interactive confirmation.

[Features](#features) · [Installation](#installation) · [Quick Start](#quick-start) · [Examples](#example-output) · [Risk Levels](#risk-levels) · [Optional AI](#optional-ai-integration) · [Security Model](docs/security-model.md) · [Contributing](CONTRIBUTING.md)

</div>

---

## Why Coffee?

Every day, developers, students, and engineers copy shell commands from AI chats, blog posts, forums, and documentation without checking every flag, pipe, redirect, or path. One overlooked `-f`, `| bash`, `--privileged`, `chmod -R 777`, or unquoted `$DIR/` can wipe data, expose credentials, weaken permissions, or execute uninspected remote code.

**Coffee puts a fast, local, privacy-first pause between copying a command and pressing Enter.**

---

## Features

- **100% Offline & Zero Telemetry by Default** — Runs locally in milliseconds with no accounts, API keys, background network calls, or command history logging.
- **Plain-Language Command Breakdowns** — Explains commands, subcommands, short/long/clustered flags (`-fsSL`, `-rf`), wrapper chains (`sudo`, `doas`, `pkexec`, `su`, `env`, `nohup`, `timeout`, `nice`, `ionice`, `stdbuf`, `setsid`, `busybox`, `xargs`, `command`, `exec`, `time`), `chmod` octal & symbolic modes (`777`, `u+s`), `kill` signals, `dd` operands, paths, URLs, pipes, redirections, logical operators, environment variables, quoting, subshells, and command substitutions.
- **Curated Local Knowledge Base** — Ships offline metadata for **92 essential commands** across filesystem, system, networking, development, containers, and package managers (`ls`, `rm`, `find`, `sed`, `chmod`, `curl`, `ssh`, `rsync`, `git`, `cargo`, `docker`, `kubectl`, `apt`, `dnf`, `pacman`, `brew`, and more), including **macOS (BSD) vs. Linux (GNU)** flag differences.
- **Honest About Unknowns** — Never fabricates explanations for unrecognized commands or flags, and never classifies unknown commands or unsupported syntax as safe.
- **20 Deterministic AST-Aware Risk Rules (`COF001`–`COF020`)** — Inspects parsed command structure (not brittle substring regexes) to detect destructive deletions, remote script execution, privilege escalation, disk formatting, raw block device writes, world-writable/setuid permissions, credential leaks, shell startup & persistence edits, obfuscated execution, sensitive file uploads, destructive Git commands, dangerous Docker/Kubernetes options, and unresolved variables in risky paths—while avoiding false positives on quoted strings like `echo 'rm -rf /'`.
- **Guarded Execution Mode (`coffee run`)** — Explain-only by default. Always prompts for explicit interactive confirmation across terminal streams (cannot be disabled in config), defaults to cancellation, blocks `CRITICAL` risk commands by default, refuses unsupported syntax unconditionally, refuses compound shell execution by default, never uses `eval`, and executes simple commands directly via `std::process::Command` using the exact analyzed AST.
- **Accessible & Automation-Friendly Output** — Interactive paste mode (`coffee`), `--stdin` support, `NO_COLOR`, non-TTY awareness, `--plain`, `--compact`, `--verbose`, and stable versioned `--json` output (`schema_version: "1"`).
- **Optional, Isolated AI Explanations** — Disabled by default and excluded from the default build's dependencies (`--features ai`). Supports OpenAI and local Ollama with automatic local secret redaction, informed opt-in disclosures, graceful offline fallback, and strict separation so AI text can never override deterministic security findings.

---

## Installation

> **Status:** Coffee is available via **Homebrew** (`mohammedahmed23/tap`), a **signed Debian/Ubuntu/WSL APT repository** (`apt`/`nala`, static `musl` `.deb` packages), **prebuilt macOS/Linux GitHub Release tarballs**, and **Cargo from source**. Packages are not yet published to crates.io or Homebrew core.

### macOS & Linux (Homebrew — 1 Command)

```bash
brew install mohammedahmed23/tap/coffee
```

Update anytime with:

```bash
brew upgrade coffee
```

### Debian / Ubuntu / WSL (`apt` or `nala`)

Coffee provides two co-installable static Linux packages (`amd64` & `arm64`, compatible with Ubuntu 20.04/22.04/24.04+, Debian 11/12/13+, WSL, Mint, Pop!_OS, and Kali):

- **`coffee`** — Default 100% offline build (`/usr/bin/coffee`, zero HTTP dependencies)
- **`coffee-ai`** — Optional AI build (`/usr/bin/coffee-ai`, compiled with `--features ai`, disabled by default)

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://mohammedahmed23.github.io/coffee-cli/coffee-archive-keyring.gpg \
  | sudo tee /etc/apt/keyrings/coffee-archive-keyring.gpg >/dev/null
sudo chmod 0644 /etc/apt/keyrings/coffee-archive-keyring.gpg

sudo tee /etc/apt/sources.list.d/coffee.sources >/dev/null <<'EOF'
Types: deb
URIs: https://mohammedahmed23.github.io/coffee-cli
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/coffee-archive-keyring.gpg
EOF

sudo nala update && sudo nala install coffee       # or `sudo apt update && sudo apt install coffee`
# Optional AI build alongside offline coffee:
sudo nala install coffee-ai
```

Update anytime with:

```bash
sudo nala update && sudo nala upgrade
# Or refresh and update Coffee directly:
sudo nala install --update coffee coffee-ai
```

### Install from Source with Cargo (macOS & Linux)

Requires Rust `1.88+` (stable):

```bash
git clone https://github.com/mohammedahmed23/coffee-cli.git
cd coffee-cli

# Recommended: 100% offline build (zero HTTP dependencies, ~1.5 MB release binary)
cargo install --locked --path .
```

To update an existing Cargo install:

```bash
git pull && cargo install --locked --path . --force
```

Or compile a standalone release binary without installing:

```bash
cargo build --release --locked
./target/release/coffee --version
```

### Build with Optional AI HTTP Support

Adds pure-Rust TLS HTTP support (`ureq` + `rustls`, no OpenSSL dependency) for opt-in OpenAI and local Ollama providers (still disabled by default):

```bash
cargo install --locked --path . --features ai
```

See [docs/installation.md](docs/installation.md) for local Linux/WSL APT repo instructions, prebuilt binary SHA-256 & SLSA attestation verification, and Homebrew tap setup.

---

## Quick Start

> **Important Security Tip:** Always wrap commands in **single quotes** (e.g., `coffee 'cmd1 | cmd2'`) or use **interactive paste mode** (`coffee`). Unquoted shell operators (`|`, `>`, `&&`, `$(...)`, `$VAR`) are interpreted by your shell *before* Coffee ever receives them.

### 1. Interactive Paste Mode (Recommended for Beginners)

Run `coffee` with no arguments to open an explain-only prompt where you can paste commands directly as plain text without worrying about shell quoting errors. On Unix terminals, Coffee uses non-canonical input (avoiding the 4,095-byte Linux canonical line truncation limit), enables xterm bracketed paste so multi-line pastes (even containing `exit`) are analyzed as one block, and flushes pending TTY input (`tcflush`) on exit so leftover lines do not spill into your parent shell:

```bash
coffee
```

### 2. Explain Any Command

```bash
coffee 'ls -la /home/user'
coffee explain 'chmod -R 777 ./project'
coffee 'curl -fsSL https://example.com/install.sh | bash'
```

### 3. Explain from Standard Input

```bash
printf '%s\n' 'git status' | coffee explain --stdin
```

### 4. Security Risk Check & CI Gate

```bash
coffee check 'rm -rf /tmp/example'
coffee check --fail-on high 'curl -fsSL https://example.com/install.sh | bash'
```

`--fail-on` fails conservatively (exit code `2`) on `UNKNOWN` commands or unsupported syntax by default so unanalyzed inputs cannot bypass CI gates; pass `--allow-unknown` only if you explicitly want `UNKNOWN` results to pass.

### 5. Guarded Execution

```bash
coffee run 'git status'
```

### 6. Explore Rules & Configuration

```bash
coffee rules list
coffee rules show COF003
coffee config
coffee config set general.color auto
coffee config get execution.block_critical
```

---

## Example Output

### Inspecting a Remote Install Pipeline

```text
$ coffee 'curl -fsSL https://example.com/install.sh | bash'

Coffee
Command explanation

Command: curl -fsSL https://example.com/install.sh | bash

Command breakdown

curl
  Transfers data to or from a server using URLs (HTTP, HTTPS, FTP, and more).

-f
  Reports HTTP errors as failures instead of outputting server error pages.

-s
  Suppresses progress output and error messages.

-S
  Shows errors even when silent mode (-s) is enabled.

-L
  Follows HTTP redirects.

https://example.com/install.sh
  Remote HTTPS URL target.

|
  Passes standard output of the previous command to the next command.

bash
  Executes the script received on standard input using `bash`.

Risk: HIGH
High risk of data loss, remote code execution, or security exposure

Findings

[HIGH] COF003 — Remote script execution
  Reason: This command executes a remote script without first allowing the user to inspect it.
  Suggested action: Download the script and inspect its contents before executing it.

Static analysis cannot guarantee safety; actual effects depend on filesystem state, environment variables, permissions, and external targets.
```

### Checking Recursive Permissions

```text
$ coffee explain 'chmod -R 777 ./project'

Coffee
Command explanation

Command: chmod -R 777 ./project

Command breakdown

chmod
  Changes file and directory access permissions.

-R
  Applies permission changes recursively to directories and their contents.

777
  Grants read, write, and execute permissions to owner, group, and others.

./project
  Relative filesystem path.

Risk: HIGH
High risk of data loss, remote code execution, or security exposure

Findings

[HIGH] COF008 — Overly permissive or dangerous permission change
  Reason: Grants world-writable permissions (`777`) recursively, allowing any local user to modify files.
  Suggested action: Choose permissions appropriate to the intended users (e.g., `755` for directories/executables or `644` for regular files).

Static analysis cannot guarantee safety; actual effects depend on filesystem state, environment variables, permissions, and external targets.
```

### Compact & JSON Modes

```bash
# Compact single-screen summary
coffee explain --compact 'git status'

# Stable versioned JSON output for scripts and CI
coffee explain --json 'rm -rf /tmp/example'
```

| Flag | Description |
| --- | --- |
| `--json` | Stable versioned JSON output (`schema_version: "1"`) |
| `--plain` | Plain text without ANSI colors (Unicode preserved) |
| `--compact` | Concise single-screen breakdown |
| `--verbose` | Adds byte spans, macOS/Linux platform notes, consequences, and disclaimer |
| `--no-color` | Disables ANSI colors (also respects `NO_COLOR` and `CLICOLOR=0`) |
| `--no-ai` | Forces offline-only analysis even when AI is enabled in config |

---

## Built-In Command Knowledge Base

<details>
<summary>View all 92 offline curated commands across 5 categories</summary>

| Category | Commands |
| --- | --- |
| **Filesystem (20)** | `ls`, `cp`, `mv`, `rm`, `mkdir`, `rmdir`, `touch`, `cat`, `head`, `tail`, `find`, `grep`, `sed`, `awk`, `tee`, `tar`, `unzip`, `chmod`, `chown`, `ln` |
| **System & Shells (45)** | `ps`, `top`, `kill`, `pkill`, `df`, `du`, `uname`, `whoami`, `id`, `env`, `export`, `sudo`, `doas`, `pkexec`, `su`, `nohup`, `timeout`, `nice`, `ionice`, `stdbuf`, `setsid`, `busybox`, `time`, `command`, `exec`, `systemctl`, `journalctl`, `bash`, `sh` (`dash`), `zsh`, `echo`, `printf`, `pwd`, `cd`, `which`, `xargs`, `base64`, `dd`, `mkfs` (`mkfs.*`), `fdisk`, `diskutil`, `crontab`, `eval`, `source` (`.`), `truncate` |
| **Networking (11)** | `curl`, `wget`, `ssh`, `scp`, `rsync`, `ping`, `dig`, `nslookup`, `ip`, `ifconfig`, `nc` (`netcat`, `ncat`) |
| **Development & Containers (10)** | `git`, `cargo`, `rustc`, `python`, `python3`, `pip` (`pip3`), `npm`, `node`, `docker` (`docker compose`, `docker-compose`), `kubectl` |
| **Package Managers (6)** | `apt`, `apt-get`, `dnf`, `yum`, `pacman`, `brew` |

</details>

---

## Supported Syntax & Limitations

Coffee includes a bounded POSIX-inspired shell parser supporting:

- Simple commands, short/long/clustered flags, `--` end-of-options
- Single quotes (`'...'`), double quotes (`"..."`), ANSI-C quotes (`$'...'`), backslash escapes
- Filenames with spaces, leading tilde (`~`), and glob patterns (`*`, `?`, `[...]`)
- Pipelines (`|`, `|&`) and pipeline negation (`!`)
- Redirections (`>`, `>>`, `>|`, `<`, `<>`, `2>`, `2>&1`, `&>`, `&>>`, `<<<`)
- Logical & sequential operators (`&&`, `||`, `;`, `&`, newlines)
- Environment assignments (`FOO=bar cmd`) and references (`$VAR`, `${VAR:-default}`)
- Command substitutions (`$(...)` and `` `...` ``), analyzed recursively without execution
- Arithmetic expansions (`$((...))`), subshells (`(...)`), command groups (`{ ...; }`), and comments (`#`)

**Explicitly marked unsupported** (conservatively flagged as `UNKNOWN` and refused by `coffee run`):
- Here-documents (`<<EOF`)
- Process substitutions (`<(...)`, `>(...)`)
- Unquoted brace expansions (`{a,b}`, `{1..5}`)
- Multi-clause shell control flow (`if`/`for`/`while`/`until`/`case`) — inner commands are still scanned for risks
- Function definitions and extended `[[ ... ]]` test expressions

---

## Risk Levels

Coffee aggregates risk conservatively (`INFO < LOW < UNKNOWN < MEDIUM < HIGH < CRITICAL`):

| Level | Meaning |
| --- | --- |
| **`INFO`** | Known read-only inspection command with no static risks detected |
| **`LOW`** | Routine local state change with no high-risk indicators |
| **`UNKNOWN`** | Contains unknown commands, unrecognized flags, or unsupported syntax; safety cannot be determined |
| **`MEDIUM`** | Notable state change, privilege wrapper, or unresolved variable warranting review |
| **`HIGH`** | Significant risk of data loss, remote script execution, credential leak, or weakened permissions |
| **`CRITICAL`** | Severe risk of irreversible OS/disk destruction or host compromise; **blocked by `coffee run` by default** |

Run `coffee rules list` to see all 20 built-in rules (`COF001`–`COF020`) or `coffee rules show <rule-id>` for rationale, examples, and safer alternatives.

---

## Optional AI Integration

Coffee works **100% offline** with AI disabled by default (`ai.enabled = false`, `ai.provider = "none"`). If you build with `--features ai` and explicitly opt in:

```bash
# Local Ollama (stays on 127.0.0.1 by default)
coffee ai configure --provider ollama --model llama3.2
coffee ai enable

# OpenAI (reads API key strictly from environment variable; never stored on disk)
export OPENAI_API_KEY="your-api-key"
coffee ai configure --provider openai --model gpt-4o-mini
coffee ai enable

# Inspect status or disable anytime
coffee ai status
coffee ai disable
```

- Likely secrets (URL credentials, `Authorization`/`Cookie`/`*-Key`/`*-Token` headers, short/long password flags, query/form/JSON secret parameters, secret env vars, known key prefixes, JWTs, PEM private keys) are **heuristically redacted locally** from both commands and summaries before any AI request is sent. Because redaction is heuristic and local output still echoes command text, keep AI disabled when inspecting sensitive commands.
- Remote endpoints require HTTPS, HTTP redirects are disabled, and changing provider, endpoint, or credential env var resets opt-in consent (`ai.enabled = false`).
- Network timeouts or provider errors fall back cleanly to the offline local explanation.
- AI output is treated as untrusted text, sanitized against terminal escape injection, never auto-executed, and **can never override deterministic security findings**.

---

## Privacy & Security

- Zero telemetry, zero automatic network calls, and no command history recording (`privacy.history` is reserved and inert).
- Zero `unsafe` Rust (`unsafe_code = "forbid"` in `Cargo.toml`).
- Never executes input, resolves environment secrets, expands command substitutions, or fetches URLs during analysis.
- Sanitizes raw ANSI escape sequences, C0/C1 control codes, Unicode bidirectional overrides (`U+202E`, etc.), and invisible zero-width/tag characters (`U+200B`–`U+200D`, `U+2060`, `U+FEFF`, `U+E0000`–`U+E007F`) at both the parser and text/JSON output boundaries, and flags non-ASCII URL hostnames.
- Enforces input size (64 KiB), token count (4,096 per lexer invocation), and separate nesting depth (16) limits.

**Limitations:** Static analysis **cannot guarantee safety**. Coffee does not sandbox executed commands, cannot inspect remote URLs or local script contents, and cannot observe shell aliases, symlinks, or runtime variable values. Read the full threat model in [docs/security-model.md](docs/security-model.md) and [SECURITY.md](SECURITY.md).

---

## Documentation

- [CLI Command Reference & JSON Schema](docs/commands.md)
- [Architecture Overview](docs/architecture.md)
- [Security Model & Threat Analysis](docs/security-model.md)
- [Installation & Packaging Guide](docs/installation.md)
- [Independent Security Audit](AUDIT.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md)

---

## Development & Testing

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --all-features -- -D warnings
cargo test --locked
cargo test --locked --all-features
cargo build --release --locked
python3 tests/unix_smoke.py target/release/coffee
```

Contributions of new command definitions in `data/commands/*.toml`, new security rules, platform notes, and edge-case tests are welcome—see [CONTRIBUTING.md](CONTRIBUTING.md).

---

## License

Licensed under the [MIT License](LICENSE).
