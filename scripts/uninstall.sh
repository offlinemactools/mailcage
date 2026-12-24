#!/usr/bin/env bash
set -euo pipefail

PURGE_POLICY=0

usage() {
  cat <<'EOF'
Usage: sudo ./scripts/uninstall.sh [--purge-policy]

Removes MailCageHelper.app, its LaunchAgent, /usr/local/bin/mailcage,
/usr/local/bin/mailcage-admin, and the local socket directory.

By default, /Library/Application Support/MailCage/policy.json is preserved so
re-installing keeps your allowlist/denylist rules.

Options:
  --purge-policy   Also delete /Library/Application Support/MailCage/policy.json
                   and its parent directory.
  -h, --help       Show this help message and exit.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --purge-policy)
      PURGE_POLICY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this uninstaller with sudo:" >&2
  echo "  sudo $0" >&2
  exit 1
fi

TARGET_USER="${SUDO_USER:-}"
if [ -z "$TARGET_USER" ] || [ "$TARGET_USER" = "root" ]; then
  echo "Could not determine logged-in user (SUDO_USER is empty). Run via: sudo $0" >&2
  exit 1
fi

TARGET_UID="$(id -u "$TARGET_USER")"
TARGET_HOME="$(dscl . -read "/Users/${TARGET_USER}" NFSHomeDirectory | awk '{print $2}')"
if [ -z "$TARGET_HOME" ] || [ "$TARGET_HOME" = "/" ]; then
  echo "Error: invalid home directory for user ${TARGET_USER}: ${TARGET_HOME:-<empty>}" >&2
  exit 1
fi

BUNDLE_ID="com.offlinemactools.mailcage.helper"
APP_DIR="/Applications/MailCageHelper.app"
PLIST_PATH="/Library/LaunchAgents/${BUNDLE_ID}.plist"
POLICY_DIR="/Library/Application Support/MailCage"
POLICY_FILE="${POLICY_DIR}/policy.json"
LOG_DIR="${TARGET_HOME}/.local/state/mailcage"

echo "1. Stopping LaunchAgent ${BUNDLE_ID}..."
launchctl bootout "gui/${TARGET_UID}/${BUNDLE_ID}" 2>/dev/null || true

echo "2. Removing LaunchAgent plist, helper app, and installed CLIs..."
rm -f "$PLIST_PATH"
rm -rf "$APP_DIR"
rm -f /usr/local/bin/mailcage /usr/local/bin/mailcage-admin
rm -rf "$LOG_DIR"

if [ "$PURGE_POLICY" -eq 1 ]; then
  echo "3. Purging policy directory ${POLICY_DIR}..."
  rm -rf "$POLICY_DIR"
else
  if [ -f "$POLICY_FILE" ]; then
    echo "3. Preserved policy at ${POLICY_FILE} (pass --purge-policy to remove it)."
  else
    echo "3. No policy file found at ${POLICY_FILE}."
  fi
fi

echo ""
echo "MailCage uninstalled."
echo "Optional: To also clear MailCageHelper's macOS Automation grant, run:"
echo "  tccutil reset AppleEvents ${BUNDLE_ID}"
