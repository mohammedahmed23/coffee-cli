#!/usr/bin/env bash
# Generate a Debian/Ubuntu APT repository (optionally GPG-signed) from .deb files.
set -euo pipefail

DEB_DIR=""
REPO_DIR=""
GPG_KEY_ID=""
GPG_HOMEDIR=""
GPG_PASSPHRASE_FILE=""
REPO_URL="https://mohammedahmed23.github.io/coffee-cli"
ARCHITECTURES="amd64 arm64"

usage() {
  cat <<'EOF'
Usage: build-repo.sh --deb-dir DIR --repo-dir DIR [options]

Options:
  --deb-dir DIR              Directory containing .deb files to publish
  --repo-dir DIR             Output APT repository root directory
  --gpg-key-id KEYID         GPG key fingerprint/ID used to sign Release/InRelease
  --gpg-homedir DIR          Optional GNUPGHOME directory for signing
  --gpg-passphrase-file FILE Optional file containing the GPG key passphrase
  --repo-url URL             Public repository base URL shown in index.html
  --architectures "A B"      Space-separated architectures (default: "amd64 arm64")
  -h, --help                 Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --deb-dir)
      DEB_DIR="${2:-}"
      shift 2
      ;;
    --repo-dir)
      REPO_DIR="${2:-}"
      shift 2
      ;;
    --gpg-key-id)
      GPG_KEY_ID="${2:-}"
      shift 2
      ;;
    --gpg-homedir)
      GPG_HOMEDIR="${2:-}"
      shift 2
      ;;
    --gpg-passphrase-file)
      GPG_PASSPHRASE_FILE="${2:-}"
      shift 2
      ;;
    --repo-url)
      REPO_URL="${2:-}"
      shift 2
      ;;
    --architectures)
      ARCHITECTURES="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "$DEB_DIR" || -z "$REPO_DIR" ]]; then
  echo "error: --deb-dir and --repo-dir are required" >&2
  usage >&2
  exit 1
fi

if ! command -v apt-ftparchive >/dev/null 2>&1; then
  echo "error: apt-ftparchive (from apt-utils) is required" >&2
  exit 1
fi

shopt -s nullglob
DEBS=("${DEB_DIR}"/*.deb)
shopt -u nullglob

if [[ ${#DEBS[@]} -eq 0 ]]; then
  echo "error: no .deb files found in ${DEB_DIR}" >&2
  exit 1
fi

mkdir -p "${REPO_DIR}/pool/main/c/coffee"
for deb in "${DEBS[@]}"; do
  install -m 0644 "$deb" "${REPO_DIR}/pool/main/c/coffee/$(basename "$deb")"
done

for arch in $ARCHITECTURES; do
  mkdir -p "${REPO_DIR}/dists/stable/main/binary-${arch}"
done

(
  cd "$REPO_DIR"

  for arch in $ARCHITECTURES; do
    pkg_dir="dists/stable/main/binary-${arch}"
    apt-ftparchive --arch "$arch" packages pool/main > "${pkg_dir}/Packages"
    gzip -9cn "${pkg_dir}/Packages" > "${pkg_dir}/Packages.gz"
    if command -v xz >/dev/null 2>&1; then
      xz -9ck "${pkg_dir}/Packages" > "${pkg_dir}/Packages.xz"
    fi
  done

  apt-ftparchive \
    -o APT::FTPArchive::Release::Origin="Coffee" \
    -o APT::FTPArchive::Release::Label="Coffee" \
    -o APT::FTPArchive::Release::Suite="stable" \
    -o APT::FTPArchive::Release::Codename="stable" \
    -o APT::FTPArchive::Release::Architectures="${ARCHITECTURES}" \
    -o APT::FTPArchive::Release::Components="main" \
    -o APT::FTPArchive::Release::Description="Coffee CLI APT Repository" \
    release dists/stable > dists/stable/Release

  rm -f dists/stable/InRelease dists/stable/Release.gpg

  if [[ -n "$GPG_KEY_ID" ]]; then
    if ! command -v gpg >/dev/null 2>&1; then
      echo "error: gpg is required when --gpg-key-id is set" >&2
      exit 1
    fi

    GPG_ARGS=(--batch --yes --pinentry-mode loopback --digest-algo SHA256 --local-user "$GPG_KEY_ID")
    if [[ -n "$GPG_HOMEDIR" ]]; then
      GPG_ARGS+=(--homedir "$GPG_HOMEDIR")
    fi
    if [[ -n "$GPG_PASSPHRASE_FILE" ]]; then
      GPG_ARGS+=(--passphrase-file "$GPG_PASSPHRASE_FILE")
    fi

    gpg "${GPG_ARGS[@]}" --clearsign -o dists/stable/InRelease dists/stable/Release
    gpg "${GPG_ARGS[@]}" --armor --detach-sign -o dists/stable/Release.gpg dists/stable/Release

    EXPORT_ARGS=(--batch --yes)
    if [[ -n "$GPG_HOMEDIR" ]]; then
      EXPORT_ARGS+=(--homedir "$GPG_HOMEDIR")
    fi
    gpg "${EXPORT_ARGS[@]}" --export "$GPG_KEY_ID" > coffee-archive-keyring.gpg
    gpg "${EXPORT_ARGS[@]}" --armor --export "$GPG_KEY_ID" > coffee-archive-keyring.asc
    chmod 0644 dists/stable/InRelease dists/stable/Release.gpg coffee-archive-keyring.gpg coffee-archive-keyring.asc
  fi

  chmod 0644 dists/stable/Release
)

touch "${REPO_DIR}/.nojekyll"

cat > "${REPO_DIR}/index.html" <<EOF
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Coffee CLI APT Repository</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 780px; margin: 2rem auto; padding: 0 1rem; line-height: 1.6; }
    pre { background: #f4f4f6; padding: 1rem; overflow-x: auto; border-radius: 6px; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  </style>
</head>
<body>
  <h1>Coffee CLI APT Repository</h1>
  <p>Debian, Ubuntu, and WSL packages for <a href="https://github.com/mohammedahmed23/coffee-cli">Coffee</a>:</p>
  <ul>
    <li><code>coffee</code> &mdash; default 100% offline build (<code>/usr/bin/coffee</code>, zero HTTP dependencies)</li>
    <li><code>coffee-ai</code> &mdash; build with optional opt-in AI HTTP support (<code>/usr/bin/coffee-ai</code>, disabled by default)</li>
  </ul>
  <h2>Setup (Ubuntu / Debian / WSL)</h2>
  <pre><code>sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL ${REPO_URL}/coffee-archive-keyring.gpg | sudo tee /etc/apt/keyrings/coffee-archive-keyring.gpg &gt;/dev/null
sudo chmod 0644 /etc/apt/keyrings/coffee-archive-keyring.gpg

sudo tee /etc/apt/sources.list.d/coffee.sources &gt;/dev/null &lt;&lt;'SOURCES'
Types: deb
URIs: ${REPO_URL}
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/coffee-archive-keyring.gpg
SOURCES

sudo nala update
sudo nala install coffee        # 100% offline build (/usr/bin/coffee)
sudo nala install coffee-ai     # optional AI build (/usr/bin/coffee-ai)</code></pre>
  <h2>Updating</h2>
  <pre><code>sudo nala update &amp;&amp; sudo nala upgrade
# Or in a single command:
sudo nala install --update coffee coffee-ai</code></pre>
</body>
</html>
EOF
chmod 0644 "${REPO_DIR}/index.html" "${REPO_DIR}/.nojekyll"

echo "APT repository built at ${REPO_DIR}"
