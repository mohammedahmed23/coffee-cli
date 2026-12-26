## Summary

Describe what changed and why.

## Type of Change

- [ ] New command/flag in `data/commands/*.toml`
- [ ] Security rule improvement or false-positive fix
- [ ] Parser, explanation, execution, or CLI enhancement
- [ ] Documentation or CI/packaging update
- [ ] Bug fix

## Security & Quality Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --all-targets -- -D warnings` and `--all-features` pass
- [ ] `cargo test --locked` and `cargo test --locked --all-features` pass
- [ ] `python3 tests/unix_smoke.py target/release/coffee` passes (for CLI/execution/AI changes)
- [ ] No new network/HTTP dependencies added to default features
- [ ] Untrusted strings sanitized via `crate::sanitize`
- [ ] Documentation updated where behavior changed
