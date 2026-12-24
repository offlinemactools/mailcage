from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any, Optional

from mailcage import __version__, extractor, formatter
from mailcage.bridge import (
    DEFAULT_SOCKET_PATH,
    BridgeClient,
    BridgeError,
)
from mailcage.policy import (
    MAX_WRAPPER_PROMPT_CHARS,
    SYSTEM_POLICY_PATH,
    PolicyError,
    load_policy,
    resolve_active_policy,
)
from mailcage.skill import SKILL_MARKDOWN


def _extracted_from_dict(data: dict[str, Any]) -> extractor.ExtractedEmail:
    return extractor.ExtractedEmail(
        id=str(data.get("id", "")),
        message_id=str(data.get("message_id", "")),
        account=str(data.get("account", "")),
        mailbox=str(data.get("mailbox", "")),
        date=str(data.get("date", "")),
        sender=str(data.get("sender", "")),
        to=list(data.get("to") or []),
        cc=list(data.get("cc") or []),
        delivered_to=list(data.get("delivered_to") or []),
        matched_recipients=list(data.get("matched_recipients") or []),
        subject=str(data.get("subject", "")),
        read=bool(data.get("read", False)),
        email_content=str(data.get("email_content", "")),
        content_extraction=dict(data.get("content_extraction") or {}),
        attachments=list(data.get("attachments") or []),
        redaction=dict(
            data.get("redaction")
            or {"mode": "off", "applied": False, "bypassed": False, "counts": {}}
        ),
    )


def _print_error(code: str, message: str, fmt: str = "json") -> int:
    if fmt == "json":
        payload = {
            "ok": False,
            "error_code": code,
            "error": message,
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False), file=sys.stderr)
    else:
        print(f"Error [{code}]: {message}", file=sys.stderr)
    return 1


def _load_caller_wrapper(args: argparse.Namespace) -> Optional[str]:
    text = getattr(args, "wrapper_prompt", None)
    file_path = getattr(args, "wrapper_file", None)
    if text is not None and file_path is not None:
        raise ValueError("Pass either --wrapper-prompt or --wrapper-file, not both.")
    if file_path is not None:
        try:
            raw = Path(file_path).read_text(encoding="utf-8")
        except OSError as exc:
            raise ValueError(f"Could not read --wrapper-file {file_path!r}: {exc}") from exc
    elif text is not None:
        raw = str(text)
    else:
        return None

    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("Custom wrapper prompt must not be empty.")
    if len(cleaned) > MAX_WRAPPER_PROMPT_CHARS:
        raise ValueError(
            f"Custom wrapper prompt exceeds {MAX_WRAPPER_PROMPT_CHARS} characters."
        )
    return cleaned


def _cmd_fetch(args: argparse.Namespace) -> int:
    fmt = args.format
    try:
        caller_wrapper = _load_caller_wrapper(args)
    except ValueError as exc:
        return _print_error("INVALID_REQUEST", str(exc), fmt=fmt)

    client = BridgeClient(socket_path=DEFAULT_SOCKET_PATH, timeout=args.timeout)
    params = {
        "to": args.to,
        "from": args.sender,
        "account": args.account,
        "mailbox": args.mailbox,
        "all_mailboxes": args.all_mailboxes,
        "limit": args.limit,
        "scan_limit": args.scan_limit,
        "since_days": args.since_days,
        "max_chars": args.max_chars,
        "unredacted": bool(getattr(args, "unredacted", False)),
    }
    try:
        response = client.fetch(params)
    except BridgeError as exc:
        return _print_error(exc.code, exc.message, fmt=fmt)

    emails = [_extracted_from_dict(item) for item in response.get("emails", [])]
    query_summary = dict(response.get("query") or {})
    query_summary["filtered_by_policy"] = int(response.get("filtered_by_policy", 0))
    admin_wrapper = response.get("policy_wrapper_prompt")
    redaction_summary = response.get("redaction")

    if fmt == "text":
        print(
            formatter.format_text(
                emails,
                query=query_summary,
                admin_wrapper_prompt=admin_wrapper,
                caller_wrapper_prompt=caller_wrapper,
                redaction=redaction_summary,
            )
        )
    else:
        print(
            formatter.format_json(
                emails,
                query=query_summary,
                pretty=not args.compact,
                admin_wrapper_prompt=admin_wrapper,
                caller_wrapper_prompt=caller_wrapper,
                redaction=redaction_summary,
            )
        )
    return 0


def _cmd_mailboxes(args: argparse.Namespace) -> int:
    client = BridgeClient(socket_path=DEFAULT_SOCKET_PATH, timeout=args.timeout)
    try:
        resp = client.list_mailboxes()
    except BridgeError as exc:
        return _print_error(exc.code, exc.message, fmt="json")
    print(json.dumps(resp, indent=2, ensure_ascii=False))
    return 0


def _cmd_health(_args: argparse.Namespace) -> int:
    client = BridgeClient(socket_path=DEFAULT_SOCKET_PATH, timeout=10.0)
    try:
        resp = client.health()
    except BridgeError as exc:
        return _print_error(exc.code, exc.message, fmt="json")
    print(json.dumps(resp, indent=2, ensure_ascii=False))
    return 0


def _cmd_policy(_args: argparse.Namespace) -> int:
    """Read-only view of the active policy (locked or user mode). Agents cannot edit via mailcage."""
    policy_path, require_root, mode = resolve_active_policy()
    try:
        policy = load_policy(policy_path, require_root_owned=require_root)
    except PolicyError as exc:
        return _print_error(exc.code, exc.message, fmt="json")
    admin_hint = (
        "Managed exclusively by root via: sudo mailcage-admin ..."
        if mode == "locked"
        else "Managed via: mailcage-admin ... (upgrade to root-locked mode with: sudo ./scripts/install.sh --lock)"
    )
    out = {
        "mode": mode,
        "policy_path": str(policy_path),
        "read_only": True,
        "note": admin_hint,
        "policy": policy.to_dict(),
    }
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def run_doctor(
    socket_path: Path = DEFAULT_SOCKET_PATH,
    policy_path: Optional[Path] = None,
    require_root_owned: Optional[bool] = None,
) -> dict[str, Any]:
    """Run read-only diagnostic checks on socket, helper bridge, and policy."""
    if policy_path is None:
        resolved_path, resolved_root, mode = resolve_active_policy()
        effective_policy_path = resolved_path
        effective_require_root = (
            resolved_root if require_root_owned is None else bool(require_root_owned)
        )
    else:
        effective_policy_path = Path(policy_path)
        effective_require_root = (
            True if require_root_owned is None else bool(require_root_owned)
        )
        mode = "locked" if effective_require_root else "user"

    install_cmd = "sudo ./scripts/install.sh --lock" if mode == "locked" else "./scripts/install.sh"
    admin_cmd = "sudo mailcage-admin" if mode == "locked" else "mailcage-admin"
    checks: list[dict[str, Any]] = []

    # 1. Socket presence and 0600 permissions
    sock_exists = os.path.lexists(socket_path)
    if not sock_exists:
        checks.append(
            {
                "name": "socket",
                "status": "fail",
                "detail": f"Socket not found at {socket_path}.",
                "fix": f"Run: {install_cmd} (or kickstart LaunchAgent com.offlinemactools.mailcage.helper).",
            }
        )
    else:
        try:
            st = os.lstat(socket_path)
            is_sock = stat.S_ISSOCK(st.st_mode)
            mode_bits = stat.S_IMODE(st.st_mode)
            if not is_sock:
                checks.append(
                    {
                        "name": "socket",
                        "status": "fail",
                        "detail": f"{socket_path} exists but is not a Unix socket.",
                        "fix": "Restart LaunchAgent: launchctl kickstart -k gui/$(id -u)/com.offlinemactools.mailcage.helper",
                    }
                )
            elif mode_bits != 0o600:
                checks.append(
                    {
                        "name": "socket",
                        "status": "warn",
                        "detail": f"Socket {socket_path} has mode {oct(mode_bits)}, expected 0o600.",
                        "fix": f"chmod 600 {socket_path}",
                    }
                )
            else:
                checks.append(
                    {
                        "name": "socket",
                        "status": "pass",
                        "detail": f"Socket present at {socket_path} (mode 0o600).",
                        "fix": None,
                    }
                )
        except OSError as exc:
            checks.append(
                {
                    "name": "socket",
                    "status": "fail",
                    "detail": f"Cannot stat socket {socket_path}: {exc}",
                    "fix": "Check permissions on ~/.local/state/mailcage.",
                }
            )

    # 2. Helper bridge reachability
    bridge_health: Optional[dict[str, Any]] = None
    client = BridgeClient(socket_path=socket_path, timeout=5.0)
    try:
        bridge_health = client.health()
        bridge_mode = "locked" if bridge_health.get("require_root_owned") else "user"
        checks.append(
            {
                "name": "helper_bridge",
                "status": "pass",
                "detail": f"MailCageHelper bridge reachable (pid={bridge_health.get('pid')}, mode={bridge_mode}).",
                "fix": None,
            }
        )
    except BridgeError as exc:
        checks.append(
            {
                "name": "helper_bridge",
                "status": "fail",
                "detail": f"{exc.code}: {exc.message}",
                "fix": f"Install or restart helper: {install_cmd}",
            }
        )

    # 3. Policy integrity
    loaded_policy = None
    try:
        loaded_policy = load_policy(
            effective_policy_path,
            require_root_owned=effective_require_root,
        )
        ownership_note = (
            "root-owned, mode non-writable"
            if effective_require_root
            else "user-owned (Quick Install)"
        )
        checks.append(
            {
                "name": "policy_integrity",
                "status": "pass",
                "detail": f"Policy valid at {effective_policy_path} ({ownership_note}).",
                "fix": None,
            }
        )
    except PolicyError as exc:
        if exc.code == "POLICY_MISSING":
            fix = f"Run: {install_cmd} (or {admin_cmd} init)"
        elif exc.code == "POLICY_INSECURE":
            fix = "Run: sudo ./scripts/install.sh --lock to lock ownership to root:wheel (0644)."
        else:
            fix = f"Fix JSON syntax/schema in {effective_policy_path} using {admin_cmd}."
        checks.append(
            {
                "name": "policy_integrity",
                "status": "fail",
                "detail": f"{exc.code}: {exc.message}",
                "fix": fix,
            }
        )

    # 4. Active allow_to allowlist count
    if loaded_policy is not None:
        allow_count = len(loaded_policy.allow_to)
        deny_count = len(loaded_policy.deny_to)
        if loaded_policy.default_action == "deny" and allow_count == 0:
            checks.append(
                {
                    "name": "allowlist",
                    "status": "warn",
                    "detail": (
                        "allow_to is empty (default-deny active): all fetch queries will be "
                        "rejected until at least one address or domain is allowlisted."
                    ),
                    "fix": f"{admin_cmd} allow-to support@example.com",
                }
            )
        else:
            checks.append(
                {
                    "name": "allowlist",
                    "status": "pass",
                    "detail": (
                        f"default_action={loaded_policy.default_action}, "
                        f"allow_to={allow_count} rule(s), deny_to={deny_count} rule(s), "
                        f"max_limit={loaded_policy.max_limit}."
                    ),
                    "fix": None,
                }
            )
        pii_cfg = loaded_policy.pii_redaction
        cats_label = ", ".join(pii_cfg.categories) if pii_cfg.categories else "none"
        if pii_cfg.allow_unredacted_flag and pii_cfg.mode != "off":
            checks.append(
                {
                    "name": "pii_redaction",
                    "status": "warn",
                    "detail": (
                        f"mode={pii_cfg.mode}, categories=[{cats_label}], "
                        "allow_unredacted_flag=true (callers can bypass PII redaction with --unredacted)."
                    ),
                    "fix": f"{admin_cmd} set-pii {pii_cfg.mode} --disallow-unredacted",
                }
            )
        else:
            checks.append(
                {
                    "name": "pii_redaction",
                    "status": "pass",
                    "detail": (
                        f"mode={pii_cfg.mode}, categories=[{cats_label}], "
                        f"allow_unredacted_flag={str(pii_cfg.allow_unredacted_flag).lower()}."
                    ),
                    "fix": None,
                }
            )
    else:
        checks.append(
            {
                "name": "allowlist",
                "status": "fail",
                "detail": "Skipped because policy could not be loaded.",
                "fix": "Resolve policy_integrity first.",
            }
        )
        checks.append(
            {
                "name": "pii_redaction",
                "status": "fail",
                "detail": "Skipped because policy could not be loaded.",
                "fix": "Resolve policy_integrity first.",
            }
        )

    has_fail = any(c["status"] == "fail" for c in checks)
    has_warn = any(c["status"] == "warn" for c in checks)
    overall = "fail" if has_fail else ("warn" if has_warn else "ok")

    return {
        "ok": not has_fail,
        "mode": mode,
        "status": overall,
        "version": __version__,
        "socket_path": str(socket_path),
        "policy_path": str(effective_policy_path),
        "checks": checks,
    }


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = run_doctor(socket_path=DEFAULT_SOCKET_PATH)
    if args.as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(
            f"MailCage Doctor (v{report['version']}) - "
            f"mode: {report['mode'].upper()} - status: {report['status'].upper()}"
        )
        for check in report["checks"]:
            tag = check["status"].upper()
            print(f"  [{tag}] {check['name']}: {check['detail']}")
            if check.get("fix"):
                print(f"         Fix: {check['fix']}")
        if report["status"] == "ok":
            print("  Tip: Run 'mailcage mailboxes' to confirm MailCageHelper -> Mail.app Automation access.")
            if report["mode"] == "user":
                print(
                    "  Tip: Running in Quick Install (no sudo). For autonomous agents, "
                    "upgrade to Locked Install anytime: sudo ./scripts/install.sh --lock"
                )
    return 0 if report["ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mailcage",
        description=(
            "Read-only, policy-enforced, untrusted-data-framed macOS Mail CLI for AI agents "
            "(isolated via root-locked MailCageHelper.app)."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"mailcage {__version__}",
    )
    parser.add_argument(
        "--skill",
        action="store_true",
        help="Print the self-contained Agent Skill manual (Markdown) and exit.",
    )

    subparsers = parser.add_subparsers(dest="command", required=False)

    # fetch
    p_fetch = subparsers.add_parser(
        "fetch",
        help="Fetch emails addressed to an allowlisted email address or domain.",
    )
    p_fetch.add_argument(
        "--to",
        required=True,
        help="Target recipient email address (e.g. support@example.com) or domain (e.g. example.com).",
    )
    p_fetch.add_argument(
        "--from",
        dest="sender",
        default=None,
        help="Optional sender email or domain filter.",
    )
    p_fetch.add_argument("--account", default=None, help="Optional Mail.app account name filter.")
    p_fetch.add_argument(
        "--mailbox",
        default=None,
        help="Mailbox name to search (default: INBOX across accounts).",
    )
    p_fetch.add_argument(
        "--all-mailboxes",
        action="store_true",
        help="Search across non-Trash/Junk mailboxes (requires policy allow_all_mailboxes=true).",
    )
    p_fetch.add_argument("--limit", type=int, default=10, help="Max emails to return (default: 10).")
    p_fetch.add_argument(
        "--scan-limit",
        type=int,
        default=300,
        help="Max recent messages per mailbox to scan (default: 300).",
    )
    p_fetch.add_argument(
        "--since-days",
        type=int,
        default=None,
        help="Only inspect emails received within the last N days.",
    )
    p_fetch.add_argument(
        "--max-chars",
        type=int,
        default=12000,
        help="Maximum characters per email_content before truncation (default: 12000).",
    )
    p_fetch.add_argument(
        "--format",
        choices=("json", "text"),
        default="json",
        help="Output format (default: json).",
    )
    p_fetch.add_argument(
        "--compact",
        action="store_true",
        help="Compact single-line JSON output (when --format json).",
    )
    p_fetch.add_argument(
        "--wrapper-prompt",
        default=None,
        help="Optional caller wrapper prompt attached alongside the built-in untrusted-data notice and any root-locked policy wrapper.",
    )
    p_fetch.add_argument(
        "--wrapper-file",
        default=None,
        help="Read the optional caller wrapper prompt from a UTF-8 text file.",
    )
    p_fetch.add_argument(
        "--unredacted",
        action="store_true",
        help=(
            "Request unredacted email content (discouraged; fails closed with "
            "UNREDACTED_FORBIDDEN unless pii_redaction.allow_unredacted_flag=true in policy)."
        ),
    )
    p_fetch.add_argument(
        "--timeout",
        type=float,
        default=90.0,
        help="Socket timeout in seconds (default: 90).",
    )
    p_fetch.set_defaults(func=_cmd_fetch)

    # mailboxes
    p_mb = subparsers.add_parser("mailboxes", help="List available Mail.app accounts and mailboxes.")
    p_mb.add_argument("--timeout", type=float, default=30.0)
    p_mb.set_defaults(func=_cmd_mailboxes)

    # health
    p_health = subparsers.add_parser("health", help="Check MailCageHelper bridge status (JSON).")
    p_health.set_defaults(func=_cmd_health)

    # doctor
    p_doc = subparsers.add_parser(
        "doctor",
        help="Run diagnostics on helper bridge, socket permissions, and root-owned policy.",
    )
    p_doc.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Emit diagnostic report as structured JSON.",
    )
    p_doc.set_defaults(func=_cmd_doctor)

    # policy (read-only)
    p_pol = subparsers.add_parser(
        "policy",
        help="Show the active root-locked policy (read-only; use sudo mailcage-admin to edit).",
    )
    p_pol.set_defaults(func=_cmd_policy)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.skill:
        print(SKILL_MARKDOWN, end="")
        return 0
    if not getattr(args, "command", None):
        parser.print_help(sys.stderr)
        return 2
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
