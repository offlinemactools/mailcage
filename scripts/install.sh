#!/usr/bin/env bash
set -euo pipefail

REVOKE_BUNDLES=()

usage() {
  cat <<'EOF'
Usage: sudo ./scripts/install.sh [--revoke-bundle <bundle-id>]...

Installs MailCage as a root-locked macOS helper and read-only agent CLI:
  - /Applications/MailCageHelper.app (root:wheel, frozen mailcage package)
  - /Library/Application Support/MailCage/policy.json (root:wheel, 0644, default-deny)
  - /Library/LaunchAgents/com.offlinemactools.mailcage.helper.plist (root:wheel, 0644)
  - /usr/local/bin/mailcage (read-only agent CLI)
  - /usr/local/bin/mailcage-admin (root-only policy manager)

Options:
  --revoke-bundle <id>  Optional macOS bundle ID whose AppleEvents Automation approval
                        will be reset (repeatable, e.g. com.apple.Terminal).
  -h, --help            Show this help message and exit.
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --revoke-bundle)
      if [ $# -lt 2 ] || [ -z "$2" ]; then
        echo "Error: --revoke-bundle requires a non-empty bundle identifier." >&2
        exit 1
      fi
      REVOKE_BUNDLES+=("$2")
      shift 2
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
  echo "Run this installer with sudo so the helper app, LaunchAgent, CLIs, and policy.json are root-owned and tamper-proof:" >&2
  echo "  sudo $0" >&2
  exit 1
fi

if ! command -v clang >/dev/null 2>&1; then
  echo "Error: clang is required to compile the native MailCageHelper.app launcher." >&2
  echo "Install Apple Command Line Tools first, then re-run this script:" >&2
  echo "  xcode-select --install" >&2
  exit 1
fi

TARGET_USER="${SUDO_USER:-}"
if [ -z "$TARGET_USER" ] || [ "$TARGET_USER" = "root" ]; then
  echo "Could not determine logged-in user (SUDO_USER is empty). Run via: sudo $0" >&2
  exit 1
fi

TARGET_UID="$(id -u "$TARGET_USER")"
TARGET_HOME="$(dscl . -read "/Users/${TARGET_USER}" NFSHomeDirectory | awk '{print $2}')"
if [ -z "$TARGET_HOME" ] || [ "$TARGET_HOME" = "/" ] || [ ! -d "$TARGET_HOME" ]; then
  echo "Error: invalid home directory for user ${TARGET_USER}: ${TARGET_HOME:-<empty>}" >&2
  exit 1
fi

REPO_DIR="$(cd -P "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_NAME="MailCageHelper"
BUNDLE_ID="com.offlinemactools.mailcage.helper"
APP_DIR="/Applications/${APP_NAME}.app"
RESOURCES_DIR="${APP_DIR}/Contents/Resources"
POLICY_DIR="/Library/Application Support/MailCage"
POLICY_FILE="${POLICY_DIR}/policy.json"
PLIST_PATH="/Library/LaunchAgents/${BUNDLE_ID}.plist"
LOG_DIR="${TARGET_HOME}/.local/state/mailcage"

echo "1. Stopping any existing MailCageHelper LaunchAgent..."
launchctl bootout "gui/${TARGET_UID}/${BUNDLE_ID}" 2>/dev/null || true

echo "2. Building root-owned ${APP_DIR} with frozen bundled Python code..."
rm -rf "$APP_DIR"
mkdir -p "${APP_DIR}/Contents/MacOS" "${RESOURCES_DIR}"

cp -R "${REPO_DIR}/mailcage" "${RESOURCES_DIR}/mailcage"
find "${RESOURCES_DIR}/mailcage" -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true

cat > "${APP_DIR}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>${APP_NAME}</string>
  <key>CFBundleIdentifier</key>
  <string>${BUNDLE_ID}</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>${APP_NAME}</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>1.1.0</string>
  <key>CFBundleVersion</key>
  <string>2</string>
  <key>LSBackgroundOnly</key>
  <true/>
  <key>LSUIElement</key>
  <true/>
  <key>NSAppleEventsUsageDescription</key>
  <string>MailCageHelper reads policy-allowlisted emails from Apple Mail for AI agents over a read-only local socket.</string>
</dict>
</plist>
EOF

TMP_C="$(mktemp /tmp/mailcage-helper.XXXXXX.c)"
trap 'rm -f "${TMP_C:-}"' EXIT
cat > "$TMP_C" <<EOF
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile pid_t child_pid = -1;

static void forward_signal(int sig) {
    if (child_pid > 0) {
        kill(child_pid, sig);
    }
}

int main(void) {
    signal(SIGTERM, forward_signal);
    signal(SIGINT, forward_signal);

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork failed");
        return 1;
    }
    if (pid == 0) {
        char *const argv[] = {
            "/usr/bin/python3",
            "-I",
            "-c",
            "import sys; sys.path.insert(0, '${RESOURCES_DIR}'); from mailcage.helper_main import main; raise SystemExit(main())",
            NULL
        };
        execv("/usr/bin/python3", argv);
        perror("execv /usr/bin/python3 failed");
        _exit(127);
    }
    child_pid = pid;
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        continue;
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return 1;
}
EOF

clang -O2 -Wall -Wextra -o "${APP_DIR}/Contents/MacOS/${APP_NAME}" "$TMP_C"
rm -f "$TMP_C"

echo "3. Code-signing and locking ${APP_DIR} to root:wheel..."
codesign --force --deep --sign - --identifier "${BUNDLE_ID}" "$APP_DIR"
chown -R root:wheel "$APP_DIR"
chmod -R go-w "$APP_DIR"

echo "4. Setting up root-owned policy at ${POLICY_FILE}..."
mkdir -p "$POLICY_DIR"
chown root:wheel "$POLICY_DIR"
chmod 755 "$POLICY_DIR"

if [ ! -f "$POLICY_FILE" ]; then
  cat > "$POLICY_FILE" <<'EOF'
{
  "version": 1,
  "default_action": "deny",
  "allow_to": [],
  "deny_to": [],
  "allow_from": [],
  "deny_from": [],
  "max_limit": 25,
  "max_scan_limit": 500,
  "allow_all_mailboxes": false,
  "wrapper_prompt": ""
}
EOF
  echo "   Created default-deny policy (allow_to is empty until you add rules)."
else
  echo "   Preserved existing ${POLICY_FILE}."
fi
chown root:wheel "$POLICY_FILE"
chmod 644 "$POLICY_FILE"

echo "5. Installing root-owned CLIs in /usr/local/bin..."
mkdir -p /usr/local/bin

cat > /usr/local/bin/mailcage <<EOF
#!/usr/bin/env bash
set -euo pipefail
exec /usr/bin/python3 -I -c '
import sys
sys.path.insert(0, "${RESOURCES_DIR}")
from mailcage.cli import main
raise SystemExit(main(sys.argv[1:]))
' "\$@"
EOF

cat > /usr/local/bin/mailcage-admin <<EOF
#!/usr/bin/env bash
set -euo pipefail
exec /usr/bin/python3 -I -c '
import sys
sys.path.insert(0, "${RESOURCES_DIR}")
from mailcage.admin import main
raise SystemExit(main(sys.argv[1:]))
' "\$@"
EOF

chown root:wheel /usr/local/bin/mailcage /usr/local/bin/mailcage-admin
chmod 755 /usr/local/bin/mailcage /usr/local/bin/mailcage-admin

echo "6. Installing root-owned LaunchAgent at ${PLIST_PATH}..."
mkdir -p "$LOG_DIR"
chown "$TARGET_USER" "$LOG_DIR"
chmod 700 "$LOG_DIR"

cat > "$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${BUNDLE_ID}</string>
  <key>AssociatedBundleIdentifiers</key>
  <string>${BUNDLE_ID}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${APP_DIR}/Contents/MacOS/${APP_NAME}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${LOG_DIR}/helper.out.log</string>
  <key>StandardErrorPath</key>
  <string>${LOG_DIR}/helper.err.log</string>
</dict>
</plist>
EOF

chown root:wheel "$PLIST_PATH"
chmod 644 "$PLIST_PATH"

echo "7. Starting LaunchAgent in GUI session gui/${TARGET_UID}..."
launchctl bootstrap "gui/${TARGET_UID}" "$PLIST_PATH"
launchctl kickstart -k "gui/${TARGET_UID}/${BUNDLE_ID}"

if [ "${#REVOKE_BUNDLES[@]}" -gt 0 ]; then
  echo "8. Resetting AppleEvents approvals for requested bundle ID(s)..."
  for bundle in "${REVOKE_BUNDLES[@]}"; do
    sudo -u "$TARGET_USER" tccutil reset AppleEvents "$bundle" || true
  done
fi

echo ""
echo "MailCage installation complete!"
echo "  Helper App:   ${APP_DIR} (root:wheel)"
echo "  Policy:       ${POLICY_FILE} (root:wheel, 0644)"
echo "  LaunchAgent:  ${PLIST_PATH} (root:wheel, 0644)"
echo "  Agent CLI:    /usr/local/bin/mailcage (read-only)"
echo "  Admin CLI:    sudo /usr/local/bin/mailcage-admin ..."
echo ""
echo "Next steps:"
echo "  1. Allowlist an address or domain (default-deny starts empty):"
echo "       sudo mailcage-admin allow-to support@example.com"
echo "  2. Verify the socket, helper bridge, and root-locked policy:"
echo "       mailcage doctor"
echo "  3. Trigger and approve the one-time macOS Automation prompt (MailCageHelper -> Mail):"
echo "       mailcage mailboxes"
echo "     (If you dismissed it, enable Mail under MailCageHelper in:"
echo "      System Settings -> Privacy & Security -> Automation)"
echo "  4. Optional hardening: uncheck Mail under your terminal or IDE in"
echo "     System Settings -> Privacy & Security -> Automation"
echo "     (or re-run with --revoke-bundle <bundle-id>)."
