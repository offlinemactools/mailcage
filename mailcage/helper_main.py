"""Entrypoints executed exclusively by MailCageHelper.app (locked or user mode)."""

from __future__ import annotations

from mailcage.bridge import DEFAULT_SOCKET_PATH, run_bridge_server
from mailcage.policy import SYSTEM_POLICY_PATH, USER_POLICY_PATH


def main() -> int:
    """Hardened entrypoint for root-locked /Applications/MailCageHelper.app.

    Hardcodes the root-owned system policy path with strict ownership verification.
    Unprivileged agents cannot override policy_path or bypass root-ownership checks.
    """
    run_bridge_server(
        socket_path=DEFAULT_SOCKET_PATH,
        policy_path=SYSTEM_POLICY_PATH,
        require_root_owned=True,
    )
    return 0


def main_user() -> int:
    """User-space entrypoint for zero-sudo ~/Applications/MailCageHelper.app.

    Enforces ~/.config/mailcage/policy.json over the local 0600 Unix socket
    without requiring root privileges during install or policy edits.
    """
    run_bridge_server(
        socket_path=DEFAULT_SOCKET_PATH,
        policy_path=USER_POLICY_PATH,
        require_root_owned=False,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
