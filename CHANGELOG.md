# Changelog

All notable changes to Coffee will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.2] - 2027-01-01

### Packaging & Portability
- **Static `musl` Linux release binaries & `.deb` packages:** Switched Linux `amd64` (`x86_64-unknown-linux-musl`) and `arm64` (`aarch64-unknown-linux-musl`) release builds and `.deb` packages (`coffee` and `coffee-ai`) to statically linked `musl` binaries with zero glibc runtime dependencies, ensuring compatibility across Ubuntu 20.04/22.04/24.04+, Debian 11/12/13+, WSL, Alpine, and other Linux distributions.
- **Automatic static dependency detection in `packaging/apt/build-deb.sh`:** Omits `Depends: libc6, libgcc-s1` when packaging statically linked binaries, and `packaging/apt/update-local-apt.sh` automatically uses static `musl` when `musl-gcc` and the `*-unknown-linux-musl` Rust target are installed.
- **Documentation:** Updated `README.md` and `docs/installation.md` with Debian/Ubuntu/WSL `apt`/`nala` installation and update instructions.

## [0.2.1] - 2027-01-01

### Packaging & Distribution
- **Debian (`.deb`) packages & signed APT repository (`packaging/apt/`, `.github/workflows/release.yml`, `.github/workflows/apt-repo.yml`):** Added co-installable `.deb` packaging for both `coffee` (`/usr/bin/coffee`, default offline build) and `coffee-ai` (`/usr/bin/coffee-ai`, `--features ai` build) on `amd64` and `arm64`, automated `.deb` builds/checksums/SLSA provenance in `release.yml`, a GitHub Pages signed APT publishing workflow (`apt-repo.yml`), and a local Linux/WSL helper script (`packaging/apt/update-local-apt.sh`) for managing updates via `apt` / `nala`.

### Security & Risk Parity
- **Modern Git destructive-command parity (`COF015`, thanks to Yash Parmar for reporting `git restore .`):** Flagged `git restore .` (and `--worktree`/`-SW`/`:/*`) at `HIGH` matching `git checkout -- .`, `git restore <file>` at `MEDIUM` (while keeping `git restore --staged` at `LOW`), `git switch -f`/`--force`/`--discard-changes`, `git stash clear`/`drop`, `git branch -df`/`--delete --force`, `git push --mirror`/`--delete`/`:branch`, `git checkout -B`, `git reflog expire`/`delete`, and `git gc --prune=now`, plus curated `git restore`/`reflog`/`gc` metadata in `data/commands/development.toml`.
- **Sensitive file read & raw-device/overwrite parity:** Added `base64`/`diff`/`xxd`/`strings`/`od`/`hexdump` and `dd if=` to sensitive-file checks (`COF009`); flagged `tee`/`cp`/`mv`/`truncate` targeting raw block devices (`COF006` `CRITICAL`) or system/startup paths (`COF007`/`COF011`), `mv` moving broad/system source paths away (`COF001`/`COF007`), and `chmod`/`chown --reference=...` targeting broad or system directories (`COF008`).
- **Container, archive, script, service, process, & package parity:** Flagged `docker compose down -v`/`--volumes`, `docker volume rm`/`prune`, `docker run --device`, `--ipc=host`/`--uts=host`/`--userns=host`, `--security-opt ...unconfined`, and `containerd.sock`/`crio.sock`/`podman.sock` mounts (`COF016`); rated uninspected `python`/`python3`/`node`/`perl`/`ruby`/`php` script files as `UNKNOWN` (`COF020`, matching `bash file.sh`); flagged `tar --checkpoint-action=exec=` / `--to-command` and `tar -x -C /` / `unzip -d /`; flagged `kill -9 -1` / `kill -9 1` / `pkill -u root`, `systemctl link`/`mask`/`poweroff`/`reboot`, remote `pip`/`npm` URL installs, `npm publish`/`cargo publish`, `apt --allow-remove-essential`, and `pacman -Rdd`.

## [0.2.0] - 2026-12-29

### Security
- **Unified wrapper unwrapping (`src/invocation.rs`):** Added shared `resolve_invocation()` used across explanation and risk analysis to iteratively unwrap `sudo` (including inline `VAR=value`), `doas`, `pkexec`, `su -c`, `env`, `command`, `exec`, `nohup`, `time`, `timeout`, `nice`, `ionice`, `stdbuf`, `setsid`, `busybox`, and `xargs`, preventing `block_critical` and risk-score bypasses (`env` alone remains `INFO`).
- **Safe interactive paste mode (`src/paste.rs`):** Replaced canonical line reading on Unix with safe zero-`unsafe` `rustix::termios` non-canonical reading, xterm bracketed paste (`\x1b[?2004h`/`\x1b[?2004l`), and `tcflush(IFlush)` + `TCSAFLUSH` teardown on every exit path. Prevents leftover lines from multi-line pastes (e.g., embedded `exit`) from spilling into the parent shell and eliminates the 4,095-byte Linux canonical line buffer truncation limit.
- **Output-boundary terminal & JSON sanitization (`src/sanitize.rs`, `src/parser/recursive.rs`, `src/output/`):** Fixed raw escape leaks in unparsed command substitution notices, added sanitization across every dynamic string in text and JSON output, expanded detection to invisible zero-width/tag characters (`U+200B`–`U+200D`, `U+2060`, `U+FEFF`, `U+00AD`, `U+2028`/`U+2029`, `U+E0000`–`U+E007F`), and added non-ASCII URL look-alike hostname alerts.
- **Remote script execution & pipeline analysis (`src/risk/engine.rs`):** Inspected subshells and groups in pipelines (`curl ... | (bash)`, `curl ... | { bash; }`), `source`/`.` stdin execution, here-strings (`bash <<< "$(curl ...)"`), process substitutions (`bash <(curl ...)`), download-then-execute chains (`curl -fsSLo i.sh ... && sh i.sh`), literal `echo`/`printf | sh`, and rated uninspected script files (`bash file.sh`) conservatively as `UNKNOWN`.
- **Redirect security checks:** Detected bash/zsh `>& file` overwrites, `/dev/tcp/` and `/dev/udp/` reverse-shell redirects (`CRITICAL`), and sensitive-file input redirections (`< ~/.ssh/id_rsa`, including `nc` exfiltration).
- **Inline code & nested command inspection:** Rated inline `python -c`, `node -e`, and non-trivial `awk`/`sed` scripts as at least `UNKNOWN` (flagging `awk` `system()`/`getline`/pipes and GNU `sed` `e`/`w` commands), and statically analyzed nested commands inside `find -exec`/`-execdir`/`-ok` and `ssh <host> <cmd>`.
- **Normalized argument & flag parsing:** Added shared `NormalizedArgs` so clustered short flags (`-fsSLo`, `-Rf`, `-itv`, `-fu`, `-sk`), attached values (`-v/:/host`), `=value` flags (`--privileged=true`, `--mount type=bind,src=/,dst=/host`), quoted flags (`"-rf"`), `git push origin +main`, `git checkout .`, `ln -sf ... ~/.bashrc`, and expanded dangerous env overrides (`LD_AUDIT`, `GIT_SSH_COMMAND`, `NODE_OPTIONS`, `PERL5LIB`, `PYTHONSTARTUP`, etc.) are all detected consistently.
- **Lexical, glob, and brace path normalization (`src/risk/paths.rs`):** Normalized `//`, `/./`, `/../`, switched to whole-component prefix matching (eliminating false positives on `/usrdata`), handled glob and bounded brace patterns targeting sensitive/system paths (`/etc/shad?w`, `/etc/{shadow,hosts}`, `rm -rf ~/*`, `rm -rf /home/*`), and marked unquoted brace expansions as unsupported in the lexer.
- **Expanded AI secret redaction (`src/ai/redact.rs`):** Redacted full values of `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, and `*-Key`/`*-Token`/`*-Secret`/`*-Auth` headers, URL query and form `k=v` secrets, JSON secret properties, context-aware short password flags (`mysql -p`, `sshpass -p`, `docker login -p`), and any long flag or env var matching secret patterns.
- **CI & release supply-chain hardening:** Pinned all GitHub Actions in `ci.yml` and `release.yml` to immutable commit SHAs, removed shared caches from release builds, added SLSA build provenance attestations (`actions/attest-build-provenance`), scheduled weekly `rustsec/audit-check` runs, and added PR fuzz/property stress checks.

### Changed
- **Breaking (`coffee check --fail-on`):** `--fail-on` now fails conservatively (exit code `2`) on `UNKNOWN` commands and unsupported syntax by default so unanalyzed commands cannot slip past CI gates. Pass `--allow-unknown` to explicitly opt out.
- **Continued scanning inside unsupported control flow:** Control-flow keywords (`if`, `then`, `elif`, `else`, `while`, `until`, `do`) still report unsupported syntax (`COF020`) while continuing to analyze inner commands (e.g., `if :; then rm -rf /usr; fi`).
- **False-positive fixes:** `curl ... | python3 -m json.tool` and `curl ... | python3 -c '...'` no longer trigger remote script execution (`COF003`), and `/usrdata` no longer matches `/usr`.
- **Broken config recovery:** `coffee config path` and `coffee config reset` now run before loading `config.toml` so corrupted configuration files can always be located and reset.

### Added
- 13 curated wrapper command definitions (`doas`, `pkexec`, `su`, `nohup`, `timeout`, `nice`, `ionice`, `stdbuf`, `setsid`, `busybox`, `time`, `command`, `exec`) in `data/commands/system.toml` (92 curated commands total).
- Dedicated regression suite (`tests/bypass_tests.rs`), expanded AI redaction/CLI/property tests, and Unix PTY paste-safety smoke tests in `tests/unix_smoke.py`.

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
