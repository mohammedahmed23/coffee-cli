# Coffee 0.1.0 independent audit

## Executive summary

**READY FOR BETA** for a controlled, offline-first Linux trial. Keep compound execution and AI off by default. Resolve the remaining verification gaps before a general release. This assessment covers the supplied workspace, which had no Git metadata. `git status --short` failed before edits. There is no commit or clean-tree attestation.

Coffee builds a syntax tree, looks up embedded TOML command metadata, produces an explanation and aggregates deterministic risk findings. Optional AI runs after scoring. The CLI sends only the local syntax tree, original command and risk report into guarded execution. The lower-level library function `run_plan` assumes prior approval. It is not an authorization boundary.

## Verification results

Linux x86-64 under WSL, Rust/Cargo 1.101.0, cached crates, Cargo offline. The original all-features run passed 50 tests. Intermediate Clippy runs caught a redundant conversion, test import placement and assertions. The table covers the final source.

| Command | Result | Evidence |
|---|---|---|
| `cargo fmt --all -- --check` | Pass | No differences |
| `cargo check --all-targets --locked` | Pass | Default features |
| `cargo check --all-targets --all-features --locked` | Pass | AI included |
| `cargo clippy --all-targets -- -D warnings` | Pass | Default features |
| `cargo clippy --all-targets --all-features -- -D warnings` | Pass | AI included |
| `cargo test --locked` | Pass | 60 tests, including 5 property tests |
| `cargo test --locked --all-features` | Pass | 61 tests, including loopback HTTP |
| `cargo build --release --locked` | Pass | Default dependency tree has no ureq or rustls |
| `cargo build --release --locked --features ai` | Pass | Live transport compiled, provider disabled by default |
| `cargo install --offline --locked --path .` with temporary root and local target directory | Pass | Local source installation only |
| `cargo audit --version` | Unavailable | No installed audit subcommand |
| `cargo fuzz --version` | Unavailable | Existing libFuzzer target reviewed, no fuzz run |

### Actual binary behavior

These checks used temporary configuration and working directories. The deletion example was passed only as data to the analyzer. All child processes approved in these tests were harmless fixtures or a local echo pipeline.

| Invocation | Exit | Observation |
|---|---:|---|
| `coffee --help` | 0 | Usage and quoting guidance |
| `coffee --version` | 0 | coffee 0.1.0 |
| `coffee` | 0 / 2 | PTY paste and exit / no terminal |
| `coffee 'ls -la'` | 0 | INFO |
| `coffee explain 'git status'` | 0 | Local breakdown |
| `coffee check 'rm -rf /tmp/example'` | 0 | HIGH. Adding `--fail-on high` returned 2 |
| `coffee run 'git status'` | 1 | Noninteractive approval refused |
| `coffee rules list` | 0 | Catalog present |
| `coffee rules show COF003` | 0 | Remote script execution |
| `coffee config` | 0 | Effective defaults and file location |
| `coffee ai status` | 0 | Disabled |
| `coffee explain --json --stdin` | 0 | Parsed JSON for ls, INFO |
| `coffee --plain 'ls -la'` and `coffee --compact 'ls -la'` | 0 | No ANSI with NO_COLOR |
| `python3 tests/unix_smoke.py target/release/coffee` | 0 | Default build |
| Same script with `--ai` after AI build | 0 | Local mock, one POST, no redirect follow |

On a real PTY, Enter cancelled with 1. A fixture received two empty arguments, an escaped space, a literal substitution string and a quoted environment value. The parent returned 37 on normal exit and 143 on fixture self-termination by SIGTERM. The opt-in pipeline required both switches. Separate CLI checks left a sentinel absent for both explain and check. Malformed quotes, operators, redirects, substitutions, invalid UTF-8, NUL, token floods, excess nesting and oversized input were exercised.

## Findings and fixes

Locations refer to the revised files. Use the named tests or analyzer-only examples to reproduce the checks. Severity reflects potential impact under the stated conditions.

| Severity | Location | Root cause and harmless check | Change and regression |
|---|---|---|---|
| High | src/execution/mod.rs:42,101 and src/config.rs:194 | A false confirmation setting returned success before checking the terminal. Use an empty reader and a dummy echo plan. | Reject false settings, always prompt and require all three terminal streams. `confirmation_cannot_be_disabled_by_caller`, `confirmation_and_provider_boundaries`, Unix PTY |
| High | src/config.rs:250 | Saving changed existing parent permissions and wrote through the destination. Save over a temporary symlink to a text fixture. | Create private directories only as needed, persist a private file atomically. `save_preserves_parent_and_symlink_target` and mode roundtrip |
| High | src/config.rs:339,385,414 and src/ai/{openai.rs:112,ollama.rs:89} | Endpoint state survived provider changes, prefix checks confused local and remote hosts, and remote Ollama allowed HTTP. Test a reserved example hostname and loopback 307. | Reset provider-specific state and consent, require HTTPS except local Ollama, check again at send time, disable redirects, bound time and omit transport details. `confirmation_and_provider_boundaries`, `verify_transport` |
| High | src/ai/mod.rs:122 and src/ai/redact.rs:130,164,230 | Summary text skipped masking. Token splitting missed attached credentials, escaped whitespace and mixed-case headers. Test synthetic FIXTURE values. | Mask both fields and expand recognizers. Read the complete mock request body. `redacts_attached_and_escaped_credentials`, `live_ollama_http_mock_server_and_error_fallback` |
| High | src/risk/engine.rs:139,1818 and src/explain/analyzer.rs:274 | Inline analysis rebuilt its depth counter and repeated sudo wrappers consumed stack. Try nested pwd wrappers in analysis only. | Carry the depth through calls, report incomplete scripts, walk wrappers iteratively in explanation and risk. `incomplete_inline_scripts_preserve_uncertainty`, `wrappers_paths_and_end_of_options` |
| High | src/parser/ast.rs:436,505 and src/execution/policy.rs:72 | Opaque expansions could be marked fully supported. Test a parameter default containing a pwd substitution. | Mark nested opaque substitutions incomplete, inspect compound redirect targets and reject COF020 plans. `opaque_nested_expansions_are_incomplete`, unsupported execution tests |
| Medium | src/parser/mod.rs:106, lexer.rs:514, recursive.rs:623 | Escaped equals could become assignment syntax, some ANSI-C bytes were silently reinterpreted and NUL cannot enter Unix argv. | Check the original prefix and reject unsupported escapes and NUL. `exact_literal_arguments_and_env`, `ansi_escapes_must_be_representable`, `invalid_input_and_diagnostics` |
| Medium | src/risk/engine.rs:547,948 and src/explain/analyzer.rs:274 | Basename lookup overtrusted local lookalikes, environment changes received little attention and rm could treat filenames after the delimiter as flags. Analyze ./ls and a temporary PATH override. | Mark nonstandard executable paths unknown, warn on loader/search changes and bound rm option scanning. `wrappers_paths_and_end_of_options`, `substitution_source_offsets_and_lookup_changes` |
| Medium | src/risk/engine.rs:855 and src/explain/analyzer.rs:752 | Nested findings used inner byte offsets to slice outer text. Analyze nested echo and sudo pwd. | Rebase substitution findings and breakdown spans. `substitution_source_offsets_and_lookup_changes` |
| Medium | src/config.rs:163, src/cli.rs:349, src/main.rs:14 | Some reads checked length after allocation and text errors could echo terminal controls. Use an oversized temporary config and a control-bearing invalid key. | Bound reads and escape runtime diagnostics and paths. `save_preserves_parent_and_symlink_target`, `invalid_input_and_diagnostics` |
| High | .github/workflows/release.yml:49 | Manual release labels were embedded directly in shell source, and a dispatch on a tag could reach draft creation. | Pass labels through environment, require numeric version tags, restrict draft creation to tag pushes and narrow write permissions. `verify_release_labels` exercises the Bash step with valid and malformed labels. Publication guard reviewed only. |

## Changes made

- Execution and CLI changes are in `src/execution/{mod,policy}.rs`, `src/main.rs`, `src/cli.rs` and `src/config.rs`. Legacy configurations with `execution.require_confirmation = false` now fail validation. Remove the setting or change it to true. Configuration saves replace destination symlinks with private files. Existing parent permissions are preserved.
- Parser and risk changes are in `src/parser/{mod,ast,lexer,recursive}.rs`, `src/explain/analyzer.rs` and `src/risk/engine.rs`. The analyzer still applies rules to familiar basenames while flagging nonstandard paths. Some previously accepted ANSI-C escapes now fail parsing.
- `src/ai/{mod,redact,ollama,openai}.rs` and configuration enforce the transport changes. Switching providers via the settings API clears model and endpoint. Changing the endpoint, provider or credential variable disables AI until the next opt-in.
- `tests/integration/{execution,config,ai,risk,security,cli}_tests.rs` cover regressions. `tests/unix_smoke.py` adds PTY, release-label and mock HTTP checks. `.github/workflows/ci.yml` runs the default smoke test. `.github/workflows/release.yml` tightens release handling.
- `Cargo.toml` promotes the existing tempfile dependency to runtime for atomic file replacement. The locked dependency graph already included it. Locked ICU and proptest packages declare Rust 1.88, so the previous 1.80 claim was withdrawn. `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, and `docs/{commands,installation,security-model}.md` describe installation, configuration, output and limits. `packaging/homebrew/coffee.rb` now derives archive URLs from its version. SHA-256 placeholders remain intentional.

## Coverage and remaining limitations

- **Rules.** The catalog has 20 distinct IDs. Each has a positive case, nested case and shared negative controls for quoted data, inspection, Git and rsync dry runs, and unknown input. The suite also checks selected false positives, severity floors and aggregation. These controls do not establish every tool's individual dry-run semantics or cover every combination of options. The five embedded packs contain 79 command records. The history setting remains inert.
- **Platforms.** I staged a Linux x86-64 archive locally, verified its SHA-256, extracted it, installed it to a temporary directory and ran the formula's help and JSON expectations. The original extraction instructions omitted the archive directory. BSD/GNU notes for ls, find, sed and other commands, Unix modes, and the four-target matrix received source review. No macOS, ARM64, native Homebrew, remote clone, hosted Actions, signing or publication run took place. The formula still needs real checksums and a published release. Rust 1.88 itself was not tested. Hosted CI should cover both macOS architectures before release.
- **Security boundaries.** A user-selected HTTPS endpoint is trusted and may point to a private network. There is no DNS or destination allowlist. Loopback mocks verified opt-in, redaction, failure handling and redirects. OpenAI parsing was exercised with fixtures only. No live provider or real credentials were used. Secret recognition is heuristic. Local JSON and terminal output can contain sensitive input. AI output can mislead readers even though it cannot change the deterministic score or supply an execution plan.
- **Shell accuracy.** Coffee is a bounded approximation. Limits apply separately to lexer invocations and nesting types. Backtick escapes can complicate exact source mapping. Shell-specific behavior, environment state, aliases, symlinks and actual executable identity require manual review. A user can explicitly enable compound shell execution or disable the critical block. A terminal can be automated. This tool does not sandbox processes.
- **Assurance.** No fresh advisory database check, dependency maintenance certification or libFuzzer campaign was possible with the installed tools. The review was targeted across the supplied source and tests. It did not establish exhaustive absence of defects. The raw local verification logs under `target/` are disposable build artifacts.

## Release recommendation

**READY FOR BETA.** Use the default offline configuration for a limited Linux trial. Before public distribution, run dependency auditing and fuzzing, validate the minimum compiler and release targets on native systems, and test the final signed or otherwise authenticated artifacts and completed Homebrew formula. Keep the limitations visible in user-facing materials.
