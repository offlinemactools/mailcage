#!/usr/bin/env bash
# MailCage one-line installer (macOS).
# Inspect first: curl -fsSL https://offlinemactools.com/mailcage/install.sh | less
# Usage:
#   Quick Install (no sudo): curl -fsSL https://offlinemactools.com/mailcage/install.sh | bash
#   Locked Install (sudo):   curl -fsSL https://offlinemactools.com/mailcage/install.sh | sudo bash -s -- --lock
set -euo pipefail

VERSION="${MAILCAGE_VERSION:-1.3.1}"
TARBALL="mailcage-${VERSION}.tar.gz"
BASE_URL="${MAILCAGE_RELEASE_URL:-https://github.com/offlinemactools/mailcage/releases/download/v${VERSION}}"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Error: MailCage requires macOS (Apple Mail.app)." >&2
  exit 1
fi

for cmd in curl shasum tar awk; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Error: required tool '$cmd' not found." >&2
    exit 1
  fi
done

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/mailcage-install.XXXXXX")"
trap 'rm -rf "$WORKDIR"' EXIT

echo "Downloading MailCage v${VERSION} and SHA256SUMS.txt..."
curl -fsSL "${BASE_URL}/${TARBALL}" -o "${WORKDIR}/${TARBALL}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${WORKDIR}/SHA256SUMS.txt"

echo "Verifying SHA-256 checksum before unpacking..."
EXPECTED_LINE="$(awk -v f="$TARBALL" '$2 == f || $2 == ("*" f) { print $1 "  " f; exit }' "${WORKDIR}/SHA256SUMS.txt")"
if [[ -z "$EXPECTED_LINE" ]]; then
  echo "Error: ${TARBALL} not found in SHA256SUMS.txt. Aborting." >&2
  exit 1
fi

if ! (cd "$WORKDIR" && printf '%s\n' "$EXPECTED_LINE" | shasum -a 256 -c - >/dev/null); then
  echo "Error: SHA-256 checksum mismatch for ${TARBALL}! Aborting." >&2
  exit 1
fi
echo "SHA-256 verified."

tar -xzf "${WORKDIR}/${TARBALL}" -C "$WORKDIR"
SRC_DIR="${WORKDIR}/mailcage-${VERSION}"
if [[ ! -x "${SRC_DIR}/scripts/install.sh" ]]; then
  echo "Error: scripts/install.sh not found in unpacked archive." >&2
  exit 1
fi

"${SRC_DIR}/scripts/install.sh" "$@"
