# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.2.x` | Yes |
| `0.1.x` | Upgrade to `0.2.x` |

## Security Design Principles

Coffee is built as a local, offline-first command analysis tool with conservative security defaults:

1. **Explain-only by default:** `coffee`, `coffee explain`, and `coffee check` never invoke external programs or execute shell input.
2. **Zero `unsafe` Rust:** The crate enforces `unsafe_code = "forbid"` in `Cargo.toml`.
3. **Strict offline posture:** Default builds have zero HTTP client dependencies, emit zero telemetry, store zero command history by default, and never fetch remote documentation or URLs.
4. **Terminal injection defense:** Coffee sanitizes terminal analysis text, JSON output fields, parser notices, configuration paths, and AI responses against ANSI escape sequences, C0/C1 control characters, Unicode bidirectional overrides, and invisible zero-width/tag characters at both the parser and output boundaries.
5. **Bounded resource usage:** Parser input length (64 KiB), token count (4,096 per lexer invocation), and separate nesting depths (16) are strictly capped to prevent denial-of-service on adversarial inputs.
6. **Guarded execution:** `coffee run` refuses unsupported/ambiguous syntax, blocks `CRITICAL` commands by default, requires an interactive TTY for confirmation (defaulting to cancellation), invokes simple commands directly via `std::process::Command` without a shell, and never uses `eval`.
7. **Isolated optional AI:** Disabled by default; redacts likely secrets locally before sending requests; API keys are read only from environment variables; AI text is untrusted and cannot override deterministic risk findings.

## Explicit Non-Goals & Limitations

- **Coffee is NOT a sandbox.** Commands approved via `coffee run` execute with your user permissions and environment.
- **Static analysis cannot guarantee safety.** Unknown binaries, runtime variables, symlinks, remote script contents, and alias/function overrides in your interactive shell cannot be fully evaluated statically.
- **Unquoted shell operators** passed to `coffee` are processed by your shell *before* Coffee starts. Always use single quotes (`coffee '...'`) or interactive paste mode (`coffee`).

See [docs/security-model.md](docs/security-model.md) for the complete threat model.

Local output can include secrets. AI redaction is heuristic. Only use trusted configuration files and endpoints. Keep AI disabled for sensitive commands.

## Reporting a Vulnerability

If you discover a security vulnerability (such as a parser panic/DoS, terminal escape bypass, secret redaction bypass, execution policy bypass, or misleading risk classification on a dangerous command):

1. **Do not** open a public issue with exploit details for high-severity issues.
2. Report it privately via GitHub Security Advisories on the repository (or contact the maintainers via the security address listed in repository settings).
3. Include the Coffee version, OS/platform, minimal reproduction input, and expected vs actual behavior.

We aim to acknowledge reports within 72 hours and coordinate disclosure once a fix is ready.
