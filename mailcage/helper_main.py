"""Hardened entrypoint executed exclusively by /Applications/MailCageHelper.app."""

from __future__ import annotations

from mailcage.bridge import DEFAULT_SOCKET_PATH, run_bridge_server
from mailcage.policy import SYSTEM_POLICY_PATH


def main() -> int:
    # Hardcoded root-owned system policy path with strict ownership verification.
    # Unprivileged agents cannot override policy_path or bypass root-ownership checks.
    run_bridge_server(
        socket_path=DEFAULT_SOCKET_PATH,
        policy_path=SYSTEM_POLICY_PATH,
        require_root_owned=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
