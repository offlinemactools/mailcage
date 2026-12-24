"""Policy manager CLI for MailCage (user mode or root-locked system mode)."""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys
from pathlib import Path
from typing import Any, Optional

from mailcage import __version__
from mailcage.policy import (
    MAX_WRAPPER_PROMPT_CHARS,
    SYSTEM_POLICY_PATH,
    USER_POLICY_PATH,
    PiiRedactionPolicy,
    Policy,
    PolicyError,
    init_policy,
    load_policy,
    resolve_active_policy,
    save_policy,
)
from mailcage.redactor import (
    VALID_PII_CATEGORIES,
    VALID_PII_MODES,
    default_categories_for_mode,
)


def _require_root() -> None:
    if os.geteuid() != 0:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "ROOT_REQUIRED",
                    "error": (
                        "Modifying a root-locked MailCage policy requires root privileges so "
                        "unprivileged agents cannot override allowlist/denylist rules. "
                        "Re-run with sudo: sudo mailcage-admin ..."
                    ),
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        raise SystemExit(1)


def _finalize_policy_permissions(policy_path: Path, locked: bool) -> None:
    if locked:
        os.chown(policy_path.parent, 0, 0)
        os.chmod(policy_path.parent, 0o755)
        os.chown(policy_path, 0, 0)
        os.chmod(policy_path, 0o644)
    else:
        os.chmod(policy_path.parent, 0o700)
        os.chmod(policy_path, 0o600)


def _mutate_list(
    policy_path: Path,
    field_name: str,
    rules: list[str],
    action: str,
    locked: bool,
) -> Policy:
    if policy_path.exists():
        policy = load_policy(policy_path, require_root_owned=False)
    else:
        policy = init_policy(policy_path, allow_to=[], overwrite=False)

    current = list(getattr(policy, field_name))
    normalized = [r.strip().lower() for r in rules if r and r.strip()]

    if action == "add":
        for rule in normalized:
            if rule not in current:
                current.append(rule)
    elif action == "remove":
        remove_set = set(normalized)
        current = [r for r in current if r.lower() not in remove_set]

    updated = dataclasses.replace(policy, **{field_name: current})
    save_policy(updated, policy_path, dir_mode=0o755 if locked else 0o700)
    _finalize_policy_permissions(policy_path, locked=locked)
    return updated


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mailcage-admin",
        description=(
            "Policy manager for MailCage. Automatically targets root-locked "
            "/Library/Application Support/MailCage/policy.json (requires sudo) when "
            "Locked Install is active, or ~/.config/mailcage/policy.json in Quick Install."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"mailcage-admin {__version__}",
    )
    parser.add_argument(
        "--locked",
        action="store_true",
        help="Explicitly target root-locked /Library/Application Support/MailCage/policy.json (requires sudo).",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("show", help="Show the active policy (read-only, no sudo needed).")

    p_init = sub.add_parser("init", help="Initialize a default-deny policy.json.")
    p_init.add_argument("--allow-to", nargs="*", default=[], help="Initial allowlisted emails/domains.")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing policy.json.")

    for name, help_text in (
        ("allow-to", "Add recipient email(s) or domain(s) to allowlist (allow_to)."),
        ("deny-to", "Add recipient email(s) or domain(s) to denylist (deny_to)."),
        ("allow-from", "Add sender email(s) or domain(s) to allowlist (allow_from)."),
        ("deny-from", "Add sender email(s) or domain(s) to denylist (deny_from)."),
    ):
        p_rule = sub.add_parser(name, help=help_text)
        p_rule.add_argument("rules", nargs="+", help="Email address(es) or domain(s).")

    p_rm = sub.add_parser("remove", help="Remove rule(s) from a policy list.")
    p_rm.add_argument("list_name", choices=("allow-to", "deny-to", "allow-from", "deny-from"))
    p_rm.add_argument("rules", nargs="+")

    p_set = sub.add_parser("set", help="Update numeric/boolean policy settings.")
    p_set.add_argument("--max-limit", type=int, default=None)
    p_set.add_argument("--max-scan-limit", type=int, default=None)
    p_set.add_argument("--allow-all-mailboxes", choices=("true", "false"), default=None)
    p_set.add_argument("--default-action", choices=("deny", "allow"), default=None)

    p_sw = sub.add_parser(
        "set-wrapper",
        help="Set a policy wrapper prompt attached to every fetch response.",
    )
    p_sw.add_argument(
        "text",
        nargs="?",
        default=None,
        help="Inline wrapper prompt text (mutually exclusive with --file).",
    )
    p_sw.add_argument(
        "--file",
        dest="wrapper_file",
        default=None,
        help="Read the wrapper prompt text from a UTF-8 file.",
    )

    sub.add_parser(
        "clear-wrapper",
        help="Clear the policy wrapper prompt from policy.json.",
    )

    p_pii = sub.add_parser(
        "set-pii",
        help="Configure policy-enforced local PII redaction (off, standard, or strict).",
    )
    p_pii.add_argument(
        "mode",
        choices=VALID_PII_MODES,
        help="Redaction mode: off, standard (protects card/ssn/iban/secret/phone/email, keeps OTPs), or strict (also redacts OTPs).",
    )
    p_pii.add_argument(
        "--categories",
        nargs="+",
        choices=VALID_PII_CATEGORIES,
        default=None,
        help="Optional explicit list of PII categories to redact.",
    )
    bypass_group = p_pii.add_mutually_exclusive_group()
    bypass_group.add_argument(
        "--allow-unredacted",
        action="store_true",
        help="Allow callers to pass --unredacted on mailcage fetch (discouraged).",
    )
    bypass_group.add_argument(
        "--disallow-unredacted",
        action="store_true",
        help="Forbid --unredacted on mailcage fetch (recommended default).",
    )

    return parser


def main(
    argv: Optional[list[str]] = None,
    *,
    system_policy_path: Path = SYSTEM_POLICY_PATH,
    user_policy_path: Path = USER_POLICY_PATH,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.locked:
        policy_path = Path(system_policy_path)
        locked = True
        mode = "locked"
    else:
        policy_path, locked, mode = resolve_active_policy(
            system_path=system_policy_path,
            user_path=user_policy_path,
        )

    try:
        if args.cmd == "show":
            policy = load_policy(policy_path, require_root_owned=locked)
            print(
                json.dumps(
                    {
                        "ok": True,
                        "mode": mode,
                        "policy_path": str(policy_path),
                        "policy": policy.to_dict(),
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0

        if locked:
            _require_root()

        dir_mode = 0o755 if locked else 0o700

        if args.cmd == "init":
            policy = init_policy(policy_path, allow_to=args.allow_to or [], overwrite=args.force)
            _finalize_policy_permissions(policy_path, locked=locked)
        elif args.cmd in ("allow-to", "deny-to", "allow-from", "deny-from"):
            policy = _mutate_list(
                policy_path,
                args.cmd.replace("-", "_"),
                args.rules,
                "add",
                locked=locked,
            )
        elif args.cmd == "remove":
            policy = _mutate_list(
                policy_path,
                args.list_name.replace("-", "_"),
                args.rules,
                "remove",
                locked=locked,
            )
        elif args.cmd == "set":
            policy = load_policy(policy_path, require_root_owned=False)
            updates: dict[str, Any] = {}
            if args.max_limit is not None:
                updates["max_limit"] = args.max_limit
            if args.max_scan_limit is not None:
                updates["max_scan_limit"] = args.max_scan_limit
            if args.allow_all_mailboxes is not None:
                updates["allow_all_mailboxes"] = args.allow_all_mailboxes == "true"
            if args.default_action is not None:
                updates["default_action"] = args.default_action
            policy = dataclasses.replace(policy, **updates)
            save_policy(policy, policy_path, dir_mode=dir_mode)
            _finalize_policy_permissions(policy_path, locked=locked)
        elif args.cmd == "set-wrapper":
            if args.text is not None and args.wrapper_file is not None:
                raise PolicyError(
                    "POLICY_INVALID",
                    "Pass either inline wrapper text or --file, not both.",
                )
            if args.wrapper_file is not None:
                try:
                    raw_wrapper = Path(args.wrapper_file).read_text(encoding="utf-8")
                except OSError as exc:
                    raise PolicyError(
                        "POLICY_INVALID",
                        f"Could not read wrapper file {args.wrapper_file!r}: {exc}",
                    ) from exc
            elif args.text is not None:
                raw_wrapper = str(args.text)
            else:
                raise PolicyError(
                    "POLICY_INVALID",
                    "Provide wrapper prompt text or --file <path>.",
                )
            cleaned_wrapper = raw_wrapper.strip()
            if not cleaned_wrapper:
                raise PolicyError(
                    "POLICY_INVALID",
                    "Wrapper prompt must not be empty (use clear-wrapper to remove it).",
                )
            if len(cleaned_wrapper) > MAX_WRAPPER_PROMPT_CHARS:
                raise PolicyError(
                    "POLICY_INVALID",
                    f"Wrapper prompt exceeds {MAX_WRAPPER_PROMPT_CHARS} characters.",
                )
            policy = load_policy(policy_path, require_root_owned=False)
            policy = dataclasses.replace(policy, wrapper_prompt=cleaned_wrapper)
            save_policy(policy, policy_path, dir_mode=dir_mode)
            _finalize_policy_permissions(policy_path, locked=locked)
        elif args.cmd == "clear-wrapper":
            policy = load_policy(policy_path, require_root_owned=False)
            policy = dataclasses.replace(policy, wrapper_prompt="")
            save_policy(policy, policy_path, dir_mode=dir_mode)
            _finalize_policy_permissions(policy_path, locked=locked)
        elif args.cmd == "set-pii":
            policy = load_policy(policy_path, require_root_owned=False)
            new_mode = args.mode
            if new_mode == "off":
                new_cats: list[str] = []
            elif args.categories is not None:
                new_cats = list(dict.fromkeys(args.categories))
            else:
                new_cats = default_categories_for_mode(new_mode)

            if args.allow_unredacted:
                allow_flag = True
            elif args.disallow_unredacted:
                allow_flag = False
            else:
                allow_flag = policy.pii_redaction.allow_unredacted_flag

            new_pii = PiiRedactionPolicy(
                mode=new_mode,
                categories=new_cats,
                allow_unredacted_flag=allow_flag,
            )
            policy = dataclasses.replace(policy, pii_redaction=new_pii)
            save_policy(policy, policy_path, dir_mode=dir_mode)
            _finalize_policy_permissions(policy_path, locked=locked)
        else:
            raise PolicyError("INVALID_COMMAND", f"Unknown command: {args.cmd}")

        print(
            json.dumps(
                {
                    "ok": True,
                    "mode": mode,
                    "policy_path": str(policy_path),
                    "policy": policy.to_dict(),
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    except PolicyError as exc:
        print(
            json.dumps({"ok": False, "error_code": exc.code, "error": exc.message}, indent=2),
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
