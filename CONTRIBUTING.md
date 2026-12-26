# Contributing to Coffee

Thank you for helping make terminal commands clearer and safer! Please review our [Code of Conduct](CODE_OF_CONDUCT.md) before contributing.

## Ways to Contribute

1. **Add or improve command explanations** in `data/commands/*.toml`.
2. **Improve security rules or reduce false positives** in `data/rules/rules.toml` and `src/risk/engine.rs`.
3. **Improve shell parsing coverage or macOS/Linux platform notes**.
4. **Add test cases** for tricky quoting, pipelines, edge cases, or false positives.

## Adding a Command or Flag

Curated command metadata lives in five category TOML files under `data/commands/`:

- `data/commands/filesystem.toml`
- `data/commands/system.toml`
- `data/commands/networking.toml`
- `data/commands/development.toml`
- `data/commands/packages.toml`

Add a new `[[commands]]` entry (or `[[commands.flags]]` / `[[commands.subcommands]]` entry):

```toml
[[commands]]
name = "stat"
category = "filesystem"
summary = "Displays detailed file or filesystem metadata."
read_only = true
platform_notes = "Format flags differ between GNU stat (-c) and macOS BSD stat (-f)."
positional_hint = "file path"

[[commands.flags]]
short = "L"
long = "dereference"
description = "Follows symbolic links and reports on their targets."
```

Guidelines:
- Keep descriptions accurate, concise, and beginner-friendly.
- Mark `read_only = true` **only** if invoking the command without special mutating flags or redirects does not alter files or system state.
- Document macOS (BSD) vs Linux (GNU) option differences in `platform_notes` whenever flags differ.
- Never guess or fabricate flag meanings.

## Adding or Updating a Security Rule

1. Add a structured entry in `data/rules/rules.toml` with the next `COF###` ID, severity, rationale, consequences, safer alternative, examples, and limitations.
2. Implement the AST-based detection logic in `src/risk/engine.rs` (avoid naive substring matching that triggers false positives inside `echo '...'` or `git commit -m '...'`).
3. Add positive AND false-positive tests in `tests/integration/risk_tests.rs`.

## Local Development Workflow

```bash
# Format check
cargo fmt --all -- --check

# Lint (both default and optional AI feature)
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --all-features -- -D warnings

# Run all unit, integration, and property tests
cargo test --locked
cargo test --locked --all-features

# Build and run Unix PTY & transport smoke tests
cargo build --release --locked
python3 tests/unix_smoke.py target/release/coffee
```

### Parser Fuzzing (Optional, Requires Nightly + `cargo-fuzz`)

```bash
cargo install cargo-fuzz
cargo +nightly fuzz run fuzz_parser --fuzz-dir fuzz
```

### Coding Standards

- Rust stable (`edition = "2021"`, MSRV `1.88`).
- Zero `unsafe` code (`unsafe_code = "forbid"`).
- Keep core business logic testable independently of CLI I/O.
- Keep dependencies minimal; never add network/HTTP crates to default features.
- Sanitize all untrusted strings via `crate::sanitize` before rendering.
