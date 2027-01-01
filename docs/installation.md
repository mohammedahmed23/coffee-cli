# Installing Coffee

Coffee supports **macOS** (Apple Silicon `aarch64-apple-darwin` and Intel `x86_64-apple-darwin`) and **Linux** (statically linked `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, compatible across Ubuntu, Debian, WSL, Alpine, Fedora, Arch, and older/newer glibc versions).

> **Distribution status:** Coffee is source-ready today via Cargo and local Debian/APT packaging (`packaging/apt/`). GitHub Release automation (`.tar.gz` + `.deb`), a signed GitHub Pages APT repository workflow (`.github/workflows/apt-repo.yml`), and a Homebrew formula template are provided in this repository; packages are not yet published to crates.io or Homebrew core.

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

## 2. Debian, Ubuntu & WSL (`apt` / `nala`)

Coffee provides two co-installable, statically linked (`musl`) Debian packages for `amd64` and `arm64` (compatible with Ubuntu 20.04/22.04/24.04+, Debian 11/12/13+, WSL, Mint, Pop!_OS, and Kali with zero glibc version lock-in):

- **`coffee`** — Default 100% offline build (`/usr/bin/coffee`, zero HTTP dependencies).
- **`coffee-ai`** — Optional AI build (`/usr/bin/coffee-ai`, compiled with `--features ai`; AI remains disabled by default until you run `coffee-ai ai enable`).

### Option A: Official GitHub Pages APT Repository (Once Published)

After a release with `.deb` artifacts is published and `.github/workflows/apt-repo.yml` deploys the signed APT repository to GitHub Pages:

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

# Install with nala (or apt)
sudo nala update
sudo nala install coffee       # 100% offline build (/usr/bin/coffee)
sudo nala install coffee-ai    # optional AI build (/usr/bin/coffee-ai)
```

To update later with `nala`:

```bash
sudo nala update && sudo nala upgrade
# Or refresh and update Coffee directly:
sudo nala install --update coffee coffee-ai
```

> **Maintainer setup (one-time):** In GitHub repository settings, enable **Pages -> Source: GitHub Actions**, generate a dedicated GPG signing key, and add its ASCII-armored private key as Actions secret `APT_GPG_PRIVATE_KEY` (plus optional `APT_GPG_PASSPHRASE`). Publishing a release containing `.deb` assets automatically builds and deploys the signed APT repo.

### Option B: Local Signed APT Repository on Linux / WSL (Works Today)

To build `.deb` packages locally from a git checkout and manage upgrades with `nala`/`apt`:

```bash
# 1. One-time directory setup (writable by your user, readable by APT's _apt user)
sudo install -d -m 0755 -o "$USER" -g "$(id -gn)" /var/lib/coffee-apt

# 2. Build both coffee + coffee-ai .deb packages and sign the local APT repo
bash packaging/apt/update-local-apt.sh

# 3. Trust the local signing key and register the local APT source (one-time)
sudo install -d -m 0755 /etc/apt/keyrings
sudo install -m 0644 /var/lib/coffee-apt/coffee-archive-keyring.gpg /etc/apt/keyrings/coffee-local.gpg
sudo tee /etc/apt/sources.list.d/coffee-local.sources >/dev/null <<'EOF'
Types: deb
URIs: file:/var/lib/coffee-apt
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/coffee-local.gpg
EOF

# 4. Install and update via nala
sudo nala install --update coffee coffee-ai
```

Whenever you pull new commits in your checkout, rebuild the local APT repo and upgrade via `nala`:

```bash
bash packaging/apt/update-local-apt.sh
sudo nala update && sudo nala upgrade
```

> **Note:** If you previously installed Coffee with Cargo (`~/.cargo/bin/coffee`), run `cargo uninstall coffee` so `/home/<user>/.cargo/bin/coffee` does not shadow `/usr/bin/coffee` in your `PATH`.

## 3. Prebuilt Release Binaries (Once Published)

When a version tag (`vX.Y.Z`) is built via `.github/workflows/release.yml`, release archives and `SHA256SUMS.txt` are staged in a draft for manual publication:

1. Download the archive matching your OS and architecture:
   - macOS Apple Silicon: `coffee-vX.Y.Z-aarch64-apple-darwin.tar.gz`
   - macOS Intel: `coffee-vX.Y.Z-x86_64-apple-darwin.tar.gz`
   - Linux x86_64 (static musl): `coffee-vX.Y.Z-x86_64-unknown-linux-musl.tar.gz`
   - Linux ARM64 (static musl): `coffee-vX.Y.Z-aarch64-unknown-linux-musl.tar.gz`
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

## 4. Homebrew Tap Template (macOS & Linux)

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
