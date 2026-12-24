#!/usr/bin/env bash
set -euo pipefail

PURGE_POLICY=0

usage() {
  cat <<'EOF'
Usage:
  Uninstall Quick Install (no sudo):
    ./scripts/uninstall.sh [--purge-policy]

  Uninstall Locked Install (root-locked):
    sudo ./scripts/uninstall.sh [--purge-policy]

Removes MailCageHelper.app, its LaunchAgent, installed mailcage CLIs, and the
local socket directory. Preserves policy.json by default unless --purge-policy
is passed.

Options:
  --purge-policy   Also delete policy.json and its parent directory.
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

BUNDLE_ID="com.offlinemactools.mailcage.helper"
APP_NAME="MailCageHelper"

HAS_LOCKED=0
if [ -d "/Applications/${APP_NAME}.app" ] \
  || [ -f "/Library/LaunchAgents/${BUNDLE_ID}.plist" ] \
  || [ -f "/usr/local/bin/mailcage" ] \
  || [ -f "/usr/local/bin/mailcage-admin" ] \
  || [ -d "/Library/Application Support/MailCage" ]; then
  HAS_LOCKED=1
fi

if [ "$(id -u)" -ne 0 ]; then
  if [ "$HAS_LOCKED" -eq 1 ]; then
    echo "Detected root-locked MailCage files; run uninstall with sudo:" >&2
    echo "  sudo $0$( [ "$PURGE_POLICY" -eq 1 ] && echo ' --purge-policy' )" >&2
    exit 1
  fi

  TARGET_UID="$(id -u)"
  TARGET_HOME="$HOME"
  if [ -z "$TARGET_HOME" ] || [ "$TARGET_HOME" = "/" ]; then
    echo "Error: invalid HOME directory: ${TARGET_HOME:-<empty>}" >&2
    exit 1
  fi

  echo "1. Stopping user LaunchAgent ${BUNDLE_ID}..."
  launchctl bootout "gui/${TARGET_UID}/${BUNDLE_ID}" 2>/dev/null || true

  echo "2. Removing user LaunchAgent plist, helper app, CLIs, and socket..."
  rm -f "${TARGET_HOME}/Library/LaunchAgents/${BUNDLE_ID}.plist"
  rm -rf "${TARGET_HOME}/Applications/${APP_NAME}.app"
  rm -f "${TARGET_HOME}/.local/bin/mailcage" "${TARGET_HOME}/.local/bin/mailcage-admin"
  rm -rf "${TARGET_HOME}/.local/state/mailcage"

  USER_POLICY_DIR="${TARGET_HOME}/.config/mailcage"
  USER_POLICY_FILE="${USER_POLICY_DIR}/policy.json"
  if [ "$PURGE_POLICY" -eq 1 ]; then
    echo "3. Purging user policy directory ${USER_POLICY_DIR}..."
    rm -rf "$USER_POLICY_DIR"
  elif [ -f "$USER_POLICY_FILE" ]; then
    echo "3. Preserved policy at ${USER_POLICY_FILE} (pass --purge-policy to remove it)."
  else
    echo "3. No user policy file found."
  fi
else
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

  echo "1. Stopping LaunchAgent ${BUNDLE_ID}..."
  launchctl bootout "gui/${TARGET_UID}/${BUNDLE_ID}" 2>/dev/null || true

  echo "2. Removing locked and user-space helper apps, plists, CLIs, and socket..."
  rm -f "/Library/LaunchAgents/${BUNDLE_ID}.plist"
  rm -rf "/Applications/${APP_NAME}.app"
  rm -f /usr/local/bin/mailcage /usr/local/bin/mailcage-admin
  rm -f "${TARGET_HOME}/Library/LaunchAgents/${BUNDLE_ID}.plist"
  rm -rf "${TARGET_HOME}/Applications/${APP_NAME}.app"
  rm -f "${TARGET_HOME}/.local/bin/mailcage" "${TARGET_HOME}/.local/bin/mailcage-admin"
  rm -rf "${TARGET_HOME}/.local/state/mailcage"

  POLICY_DIR="/Library/Application Support/MailCage"
  POLICY_FILE="${POLICY_DIR}/policy.json"
  USER_POLICY_DIR="${TARGET_HOME}/.config/mailcage"
  USER_POLICY_FILE="${USER_POLICY_DIR}/policy.json"

  if [ "$PURGE_POLICY" -eq 1 ]; then
    echo "3. Purging policy directories..."
    rm -rf "$POLICY_DIR" "$USER_POLICY_DIR"
  else
    if [ -f "$POLICY_FILE" ]; then
      echo "3. Preserved policy at ${POLICY_FILE} (pass --purge-policy to remove it)."
    elif [ -f "$USER_POLICY_FILE" ]; then
      echo "3. Preserved policy at ${USER_POLICY_FILE} (pass --purge-policy to remove it)."
    else
      echo "3. No policy file found."
    fi
  fi
fi

echo ""
echo "MailCage uninstalled."
echo "Optional: To also clear MailCageHelper's macOS Automation grant, run:"
echo "  tccutil reset AppleEvents ${BUNDLE_ID}"
