#!/usr/bin/env bash
# Build a Debian (.deb) package for Coffee (`coffee` offline or `coffee-ai` with `--features ai`).
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"

BINARY=""
PACKAGE="coffee"
VERSION=""
ARCH=""
OUTPUT_DIR="${REPO_ROOT}/dist/deb"

usage() {
  cat <<'EOF'
Usage: build-deb.sh --binary PATH --version VERSION --arch ARCH [--package coffee|coffee-ai] [--output-dir DIR]

Options:
  --binary PATH      Path to the compiled Linux release binary
  --package NAME     Debian package name: `coffee` (default, offline) or `coffee-ai` (`--features ai`)
  --version VERSION  Debian package version (e.g. `0.2.0` or `0.2.0.1.gc52ff08`)
  --arch ARCH        Debian architecture (`amd64` or `arm64`)
  --output-dir DIR   Output directory for the generated .deb file (default: dist/deb)
  -h, --help         Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary)
      BINARY="${2:-}"
      shift 2
      ;;
    --package)
      PACKAGE="${2:-}"
      shift 2
      ;;
    --version)
      VERSION="${2:-}"
      shift 2
      ;;
    --arch)
      ARCH="${2:-}"
      shift 2
      ;;
    --output-dir)
      OUTPUT_DIR="${2:-}"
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

if [[ -z "$BINARY" || -z "$VERSION" || -z "$ARCH" ]]; then
  echo "error: --binary, --version, and --arch are required" >&2
  usage >&2
  exit 1
fi

if [[ ! -f "$BINARY" ]]; then
  echo "error: binary not found: $BINARY" >&2
  exit 1
fi

case "$PACKAGE" in
  coffee)
    BIN_NAME="coffee"
    RECOMMENDS_LINE=""
    SHORT_DESC="Understand terminal commands before you execute them (offline)"
    LONG_DESC=" Coffee explains terminal commands in plain language, performs deterministic
 AST-based security risk analysis, and optionally runs approved commands after
 explicit interactive confirmation.
 .
 This package provides the default 100% offline build (/usr/bin/coffee) with
 zero HTTP client dependencies."
    ;;
  coffee-ai)
    BIN_NAME="coffee-ai"
    RECOMMENDS_LINE="Recommends: ca-certificates"
    SHORT_DESC="Understand terminal commands before you execute them (with optional AI)"
    LONG_DESC=" Coffee explains terminal commands in plain language, performs deterministic
 AST-based security risk analysis, and optionally runs approved commands after
 explicit interactive confirmation.
 .
 This package provides /usr/bin/coffee-ai compiled with optional opt-in AI HTTP
 transport (--features ai) for OpenAI and local Ollama. AI remains disabled by
 default until explicitly enabled via 'coffee-ai ai enable'."
    ;;
  *)
    echo "error: --package must be 'coffee' or 'coffee-ai' (got '$PACKAGE')" >&2
    exit 1
    ;;
esac

case "$ARCH" in
  amd64|arm64) ;;
  *)
    echo "error: --arch must be 'amd64' or 'arm64' (got '$ARCH')" >&2
    exit 1
    ;;
esac

if [[ ! "$VERSION" =~ ^[0-9][0-9A-Za-z.+:~-]*$ ]]; then
  echo "error: invalid Debian version string: '$VERSION'" >&2
  exit 1
fi

if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "error: dpkg-deb is required to build .deb packages" >&2
  exit 1
fi

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

PKG_ROOT="${STAGE_DIR}/${PACKAGE}_${VERSION}_${ARCH}"
install -d -m 0755 \
  "${PKG_ROOT}/DEBIAN" \
  "${PKG_ROOT}/usr/bin" \
  "${PKG_ROOT}/usr/share/doc/${PACKAGE}"

install -m 0755 "$BINARY" "${PKG_ROOT}/usr/bin/${BIN_NAME}"

for doc in README.md SECURITY.md CHANGELOG.md; do
  if [[ -f "${REPO_ROOT}/${doc}" ]]; then
    install -m 0644 "${REPO_ROOT}/${doc}" "${PKG_ROOT}/usr/share/doc/${PACKAGE}/${doc}"
  fi
done

if [[ -f "${REPO_ROOT}/LICENSE" ]]; then
  install -m 0644 "${REPO_ROOT}/LICENSE" "${PKG_ROOT}/usr/share/doc/${PACKAGE}/copyright"
fi

INSTALLED_SIZE="$(du -sk "${PKG_ROOT}/usr" | awk '{print $1}')"

DEPENDS_LINE=""
if command -v readelf >/dev/null 2>&1; then
  if readelf -d "$BINARY" 2>/dev/null | grep -q '(NEEDED)'; then
    DEPENDS_LINE="Depends: libc6, libgcc-s1"
  fi
else
  DEPENDS_LINE="Depends: libc6, libgcc-s1"
fi

{
  echo "Package: ${PACKAGE}"
  echo "Version: ${VERSION}"
  echo "Architecture: ${ARCH}"
  echo "Maintainer: Coffee Maintainers <https://github.com/mohammedahmed23/coffee-cli>"
  echo "Section: utils"
  echo "Priority: optional"
  echo "Homepage: https://github.com/mohammedahmed23/coffee-cli"
  echo "Installed-Size: ${INSTALLED_SIZE}"
  if [[ -n "$DEPENDS_LINE" ]]; then
    echo "${DEPENDS_LINE}"
  fi
  if [[ -n "$RECOMMENDS_LINE" ]]; then
    echo "${RECOMMENDS_LINE}"
  fi
  echo "Description: ${SHORT_DESC}"
  echo "${LONG_DESC}"
} > "${PKG_ROOT}/DEBIAN/control"

chmod 0644 "${PKG_ROOT}/DEBIAN/control"

mkdir -p "$OUTPUT_DIR"
OUT_DEB="${OUTPUT_DIR}/${PACKAGE}_${VERSION}_${ARCH}.deb"

dpkg-deb --root-owner-group --build "$PKG_ROOT" "$OUT_DEB" >/dev/null
echo "$OUT_DEB"
