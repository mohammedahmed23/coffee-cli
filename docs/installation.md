# Installing Coffee

Coffee supports **macOS** (Apple Silicon `aarch64-apple-darwin` and Intel `x86_64-apple-darwin`) and **Linux** (`x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`).

> **Distribution status:** Coffee is currently source-ready. Release automation and a Homebrew formula template are provided in this repository for release maintainers; packages are not yet published to crates.io or Homebrew core.

## 1. Install from Local Source via Cargo (Recommended Today)

Prerequisites: Rust stable toolchain (`1.88+`, installable via [rustup.rs](https://rustup.rs/)).

### Default Offline Build (Recommended)

Zero HTTP client dependencies, smallest binary, instant startup:

```bash
git clone https://github.com/mohammedahmed23/coffee-cli.git
cd coffee-cli
cargo install --locked --path .
```

### Build with Optional AI HTTP Support

Includes `ureq` (pure-Rust `rustls`, no OpenSSL system library needed) for opt-in OpenAI and Ollama support (still disabled by default):

```bash
cargo install --locked --path . --features ai
```

### Build a Standalone Release Binary Without Installing

```bash
cargo build --release
./target/release/coffee --version
```

You can copy `./target/release/coffee` to any directory in your `PATH`, such as `/usr/local/bin/coffee` or `~/.local/bin/coffee`.

## 2. Prebuilt Release Binaries (Once Published)

When a version tag (`vX.Y.Z`) is built via `.github/workflows/release.yml`, release archives and `SHA256SUMS.txt` are staged in a draft for manual publication:

1. Download the archive matching your OS and architecture:
   - macOS Apple Silicon: `coffee-vX.Y.Z-aarch64-apple-darwin.tar.gz`
   - macOS Intel: `coffee-vX.Y.Z-x86_64-apple-darwin.tar.gz`
   - Linux x86_64: `coffee-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz`
   - Linux ARM64: `coffee-vX.Y.Z-aarch64-unknown-linux-gnu.tar.gz`
2. Verify both the SLSA build provenance attestation and SHA-256 checksum before extracting:
   ```bash
   archive=coffee-vX.Y.Z-aarch64-apple-darwin.tar.gz  # Set to the downloaded filename

   # Verify GitHub build provenance attestation (requires GitHub CLI `gh`)
   gh attestation verify "$archive" --repo mohammedahmed23/coffee-cli

   # Verify SHA-256 checksum (Linux)
   sha256sum -c SHA256SUMS.txt --ignore-missing

   # Verify SHA-256 checksum (macOS)
   grep -F "  $archive" SHA256SUMS.txt | shasum -a 256 -c -
   ```
3. Extract and install the binary into your `PATH`:
   ```bash
   tar -xzf "$archive"
   install -m 0755 "${archive%.tar.gz}/coffee" /usr/local/bin/coffee
   ```

## 3. Homebrew Tap Template (macOS & Linux)

A placeholder Homebrew formula template is located at [packaging/homebrew/coffee.rb](../packaging/homebrew/coffee.rb). Once a GitHub release tarball and checksums are published:

1. Replace the documented `REPLACE_WITH_*` version, URL, and SHA-256 placeholders in `packaging/homebrew/coffee.rb`.
2. Publish it in a tap repository (e.g., `homebrew-tap/Formula/coffee.rb`).
3. Users will then be able to install via:
   ```bash
   brew tap mohammedahmed23/tap
   brew install coffee
   ```

## Configuration Directory Locations

Coffee stores its optional `config.toml` file in platform-standard locations (unless overridden via `--config` or `COFFEE_CONFIG_PATH`):

- **Linux:** `$XDG_CONFIG_HOME/coffee/config.toml` (defaults to `~/.config/coffee/config.toml`)
- **macOS:** `~/Library/Application Support/coffee/config.toml` (or `$XDG_CONFIG_HOME/coffee/config.toml` if `XDG_CONFIG_HOME` is explicitly set)
