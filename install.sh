#!/usr/bin/env sh
# One-line installer for zromessage (zrod + zroctl) on Linux (x86_64 & arm64).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/zro-message/zro-message/main/install.sh | sudo sh
#   curl -fsSL https://raw.githubusercontent.com/zro-message/zro-message/main/install.sh | sudo sh -s -- --systemd
#   VERSION=v0.1.0 curl -fsSL ... | sudo sh

set -eu

REPO="zro-message/zro-message"
INSTALL_DIR="${INSTALL_DIR:-/usr/local/bin}"
SETUP_SYSTEMD=0

for arg in "$@"; do
  case "$arg" in
    --systemd) SETUP_SYSTEMD=1 ;;
    --help|-h)
      echo "zromessage installer"
      echo "Options:"
      echo "  --systemd   Install and enable zrod systemd service"
      echo "Env vars:"
      echo "  VERSION     Specific release tag (default: latest)"
      echo "  INSTALL_DIR Target binary directory (default: /usr/local/bin)"
      exit 0
      ;;
  esac
done

OS="$(uname -s)"
if [ "$OS" != "Linux" ]; then
  echo "Error: install.sh currently supports Linux only (detected: $OS)." >&2
  echo "Use Docker (ghcr.io/zro-message/zrod) or build from source with Cargo." >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64)   TARGET="x86_64-unknown-linux-musl" ;;
  aarch64|arm64)  TARGET="aarch64-unknown-linux-musl" ;;
  *)
    echo "Error: unsupported architecture '$ARCH' (supported: x86_64, aarch64)." >&2
    exit 1
    ;;
esac

if [ -n "${VERSION:-}" ]; then
  TAG="$VERSION"
else
  TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1)"
fi

if [ -z "$TAG" ]; then
  echo "Error: could not determine latest release tag from GitHub." >&2
  exit 1
fi

ARCHIVE="zromessage-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading zromessage ${TAG} (${TARGET})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS" -o "${TMP_DIR}/SHA256SUMS"

echo "Verifying SHA256 checksum..."
(
  cd "$TMP_DIR"
  grep " ${ARCHIVE}\$" SHA256SUMS | sha256sum -c -
)

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
mkdir -p "$INSTALL_DIR"
install -m 0755 "${TMP_DIR}/zrod" "${INSTALL_DIR}/zrod"
install -m 0755 "${TMP_DIR}/zroctl" "${INSTALL_DIR}/zroctl"

echo "Installed zrod & zroctl (${TAG}) into ${INSTALL_DIR}"
"${INSTALL_DIR}/zrod" --version || true

if [ "$SETUP_SYSTEMD" -eq 1 ]; then
  echo "Configuring systemd service (zrod.service)..."
  if ! id -u zro >/dev/null 2>&1; then
    useradd --system --home-dir /var/lib/zro --shell /usr/sbin/nologin zro 2>/dev/null \
      || adduser --system --home /var/lib/zro --shell /sbin/nologin zro
  fi
  mkdir -p /var/lib/zro /etc/zromessage
  chown -R zro:zro /var/lib/zro

  if [ ! -f /etc/zromessage/zrod.env ]; then
    curl -fsSL "https://raw.githubusercontent.com/${REPO}/${TAG}/deploy/zrod.env.example" \
      -o /etc/zromessage/zrod.env
    chmod 600 /etc/zromessage/zrod.env
    echo "Created /etc/zromessage/zrod.env — edit ZRO_UI_PASSWORD before exposing UI."
  fi

  curl -fsSL "https://raw.githubusercontent.com/${REPO}/${TAG}/deploy/zrod.service" \
    -o /etc/systemd/system/zrod.service
  systemctl daemon-reload
  systemctl enable zrod.service
  echo "Systemd unit installed. Start with: sudo systemctl start zrod"
fi
