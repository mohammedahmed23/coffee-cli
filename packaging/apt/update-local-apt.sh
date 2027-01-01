#!/usr/bin/env bash
# Build local .deb packages from this Coffee checkout and refresh a signed local APT repository.
# Intended for Linux / WSL users who want `sudo nala update && sudo nala upgrade` against local builds.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"

VARIANT="both"
VERSION=""
APT_REPO_DIR="${COFFEE_LOCAL_APT_DIR:-/var/lib/coffee-apt}"
GNUPG_DIR="${COFFEE_APT_GNUPGHOME:-${HOME}/.local/share/coffee-apt-gnupg}"
TARGET_DIR="${CARGO_TARGET_DIR:-${HOME}/.cache/coffee-apt-build}"

usage() {
  cat <<'EOF'
Usage: update-local-apt.sh [options]

Options:
  --variant offline|ai|both  Which package variant(s) to build (default: both)
  --version VERSION          Override Debian package version (default: derived from Cargo.toml + git)
  --repo-dir DIR             Local APT repository directory (default: /var/lib/coffee-apt)
  --gnupg-dir DIR            Directory for the local APT GPG signing key (default: ~/.local/share/coffee-apt-gnupg)
  --target-dir DIR           Cargo build target directory (default: ~/.cache/coffee-apt-build)
  -h, --help                 Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --variant)
      VARIANT="${2:-}"
      shift 2
      ;;
    --version)
      VERSION="${2:-}"
      shift 2
      ;;
    --repo-dir)
      APT_REPO_DIR="${2:-}"
      shift 2
      ;;
    --gnupg-dir)
      GNUPG_DIR="${2:-}"
      shift 2
      ;;
    --target-dir)
      TARGET_DIR="${2:-}"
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

case "$VARIANT" in
  offline|ai|both) ;;
  *)
    echo "error: --variant must be offline, ai, or both (got '$VARIANT')" >&2
    exit 1
    ;;
esac

for tool in cargo dpkg-deb apt-ftparchive gpg; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "error: required tool not found in PATH: $tool" >&2
    exit 1
  fi
done

ARCH="$(dpkg --print-architecture)"
if [[ "$ARCH" != "amd64" && "$ARCH" != "arm64" ]]; then
  echo "error: unsupported Debian architecture: $ARCH" >&2
  exit 1
fi

derive_version() {
  local base_ver
  base_ver="$(awk -F'"' '/^version[[:space:]]*=[[:space:]]*"/ { print $2; exit }' "${REPO_ROOT}/Cargo.toml")"
  if [[ -z "$base_ver" ]]; then
    echo "error: could not parse version from Cargo.toml" >&2
    exit 1
  fi

  if command -v git >/dev/null 2>&1 && git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    local short_sha dirty_suffix="" tag_ref="v${base_ver}" commits_ahead=""
    short_sha="$(git -C "$REPO_ROOT" rev-parse --short=7 HEAD)"
    if [[ -n "$(git -C "$REPO_ROOT" status --porcelain --untracked-files=no)" ]]; then
      dirty_suffix=".dirty.$(date -u +%Y%m%d%H%M%S)"
    fi

    # Use dot-separated snapshot suffixes (avoiding `+`, which python-apt URL-encodes
    # as `%2b` in `file:` URIs and trips nala 0.15.x's local-repo copier).
    # Debian version ordering: 0.2.0 < 0.2.0.1.g<sha> < 0.2.0.2.g<sha> < 0.2.1.
    if git -C "$REPO_ROOT" rev-parse -q --verify "refs/tags/${tag_ref}" >/dev/null 2>&1; then
      commits_ahead="$(git -C "$REPO_ROOT" rev-list --count "${tag_ref}..HEAD")"
      if [[ "$commits_ahead" == "0" && -z "$dirty_suffix" ]]; then
        echo "${base_ver}"
        return
      fi
      echo "${base_ver}.${commits_ahead}.g${short_sha}${dirty_suffix}"
      return
    fi

    commits_ahead="$(git -C "$REPO_ROOT" rev-list --count HEAD)"
    echo "${base_ver}.${commits_ahead}.g${short_sha}${dirty_suffix}"
    return
  fi

  echo "${base_ver}"
}

if [[ -z "$VERSION" ]]; then
  VERSION="$(derive_version)"
fi

ensure_local_gpg_key() {
  mkdir -p "$GNUPG_DIR"
  chmod 0700 "$GNUPG_DIR"

  local fpr
  fpr="$(gpg --homedir "$GNUPG_DIR" --batch --with-colons --list-secret-keys 2>/dev/null | awk -F: '$1=="fpr"{print $10; exit}')"
  if [[ -z "$fpr" ]]; then
    echo "Generating dedicated local GPG signing key in ${GNUPG_DIR}..." >&2
    gpg --homedir "$GNUPG_DIR" --batch --pinentry-mode loopback --passphrase "" \
      --quick-generate-key "Coffee Local APT Repository <coffee-local@localhost>" ed25519 sign never >/dev/null 2>&1
    fpr="$(gpg --homedir "$GNUPG_DIR" --batch --with-colons --list-secret-keys | awk -F: '$1=="fpr"{print $10; exit}')"
  fi

  if [[ -z "$fpr" ]]; then
    echo "error: failed to obtain GPG signing key fingerprint" >&2
    exit 1
  fi
  echo "$fpr"
}

if [[ ! -d "$APT_REPO_DIR" || ! -w "$APT_REPO_DIR" ]]; then
  echo "error: local APT repository directory is missing or not writable: ${APT_REPO_DIR}" >&2
  echo "Run once with sudo:" >&2
  echo "  sudo install -d -m 0755 -o \"\$USER\" -g \"\$(id -gn)\" \"${APT_REPO_DIR}\"" >&2
  exit 1
fi

DEB_STAGE="$(mktemp -d)"
trap 'rm -rf "$DEB_STAGE"' EXIT

MUSL_TARGET=""
if [[ "$ARCH" == "amd64" ]]; then
  MUSL_TARGET="x86_64-unknown-linux-musl"
elif [[ "$ARCH" == "arm64" ]]; then
  MUSL_TARGET="aarch64-unknown-linux-musl"
fi

USE_MUSL=0
if [[ -n "$MUSL_TARGET" ]] \
  && command -v musl-gcc >/dev/null 2>&1 \
  && command -v rustup >/dev/null 2>&1 \
  && rustup target list --installed 2>/dev/null | grep -qx "$MUSL_TARGET"; then
  USE_MUSL=1
fi

if [[ "$USE_MUSL" == "1" ]]; then
  echo "Building Coffee ${VERSION} (${ARCH}, static ${MUSL_TARGET}) into local APT repo ${APT_REPO_DIR}..."
else
  echo "Building Coffee ${VERSION} (${ARCH}) into local APT repo ${APT_REPO_DIR}..."
fi

if [[ "$VARIANT" == "offline" || "$VARIANT" == "both" ]]; then
  echo "==> Compiling default offline build (coffee)..."
  if [[ "$USE_MUSL" == "1" ]]; then
    CARGO_TARGET_DIR="${TARGET_DIR}/offline" cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --release --locked --target "$MUSL_TARGET"
    OFFLINE_BIN="${TARGET_DIR}/offline/${MUSL_TARGET}/release/coffee"
  else
    CARGO_TARGET_DIR="${TARGET_DIR}/offline" cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --release --locked
    OFFLINE_BIN="${TARGET_DIR}/offline/release/coffee"
  fi
  bash "${SCRIPT_DIR}/build-deb.sh" \
    --binary "$OFFLINE_BIN" \
    --package coffee \
    --version "$VERSION" \
    --arch "$ARCH" \
    --output-dir "$DEB_STAGE"
fi

if [[ "$VARIANT" == "ai" || "$VARIANT" == "both" ]]; then
  echo "==> Compiling optional AI build (coffee-ai)..."
  if [[ "$USE_MUSL" == "1" ]]; then
    CARGO_TARGET_DIR="${TARGET_DIR}/ai" \
      CC_x86_64_unknown_linux_musl=musl-gcc \
      CC_aarch64_unknown_linux_musl=musl-gcc \
      cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --release --locked --features ai --target "$MUSL_TARGET"
    AI_BIN="${TARGET_DIR}/ai/${MUSL_TARGET}/release/coffee"
  else
    CARGO_TARGET_DIR="${TARGET_DIR}/ai" cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --release --locked --features ai
    AI_BIN="${TARGET_DIR}/ai/release/coffee"
  fi
  bash "${SCRIPT_DIR}/build-deb.sh" \
    --binary "$AI_BIN" \
    --package coffee-ai \
    --version "$VERSION" \
    --arch "$ARCH" \
    --output-dir "$DEB_STAGE"
fi

GPG_KEY_ID="$(ensure_local_gpg_key)"

bash "${SCRIPT_DIR}/build-repo.sh" \
  --deb-dir "$DEB_STAGE" \
  --repo-dir "$APT_REPO_DIR" \
  --gpg-key-id "$GPG_KEY_ID" \
  --gpg-homedir "$GNUPG_DIR" \
  --repo-url "file://${APT_REPO_DIR}" \
  --architectures "$ARCH"

echo ""
echo "Local APT repository updated with version ${VERSION}."
echo "Update in Ubuntu/WSL with:"
echo "  sudo nala update && sudo nala upgrade"
echo "Or install/update explicitly with:"
echo "  sudo nala install --update coffee coffee-ai"
