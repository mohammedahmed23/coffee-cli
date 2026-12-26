# Changelog

All notable changes to Coffee will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-26

### Added
- Bounded offline POSIX-inspired shell parser (`src/parser/`) with exact byte spans, resource caps (64 KiB input, 4,096 tokens per lexer invocation, separate nesting depth caps of 16), NUL/unrepresentable ANSI-C escape rejection, and explicit unsupported construct reporting.
- Curated offline command knowledge database (`data/commands/*.toml`) covering 79 filesystem, system, networking, development, and package-manager commands with macOS/Linux platform notes.
- Plain-language explanation engine (`src/explain/`) supporting short/long/clustered flags, `sudo` unwrapping, `chmod` octal/symbolic mode decoding, `kill` signals, `dd` operands, paths, URLs, redirections, pipes, logical operators, environment references, quoting, subshells, and command substitutions.
- Deterministic AST-aware security risk engine (`src/risk/`) with 20 cataloged rules (`COF001`–`COF020`), conservative risk aggregation (`INFO` < `LOW` < `UNKNOWN` < `MEDIUM` < `HIGH` < `CRITICAL`), and false-positive reduction.
- Guarded execution mode (`coffee run`) with direct `std::process::Command` execution for simple commands, mandatory interactive TTY confirmation across `stdin`/`stdout`/`stderr` defaulting to cancellation, `CRITICAL` risk blocking by default, compound syntax refusal by default, and Unix signal/exit code handling.
- TOML configuration management (`coffee config`, `set`, `get`, `path`, `reset`) with strict validation, atomic `0600` Unix persistence preserving existing parent permissions and avoiding symlink writes.
- Optional, opt-in AI provider interface (`src/ai/`) gated behind Cargo feature `ai`, supporting OpenAI and local Ollama with heuristic local secret redaction on commands and summaries, HTTPS enforcement for all remote endpoints, disabled redirects, consent reset on provider/endpoint changes, timeout/error fallback, and untrusted output sanitization.
- Accessible terminal UI (`--json`, `--plain`, `--compact`, `--verbose`, `--no-color`, `NO_COLOR`, interactive paste mode, and `--stdin`).
- Comprehensive unit, integration, property-based (`proptest`), Unix PTY/HTTP smoke (`tests/unix_smoke.py`), and `cargo-fuzz` parser tests (MSRV Rust `1.88`).
- GitHub Actions CI & release workflows plus Homebrew formula template.
