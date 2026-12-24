"""Root-only admin CLI for managing /Library/Application Support/MailCage/policy.json."""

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
    Policy,
    PolicyError,
    init_policy,
    load_policy,
    save_policy,
)


def _require_root() -> None:
    if os.geteuid() != 0:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error_code": "ROOT_REQUIRED",
                    "error": (
                        "Modifying the MailCage policy requires root privileges so unprivileged "
                        "agents cannot override allowlist/denylist rules. Re-run with sudo: "
                        "sudo mailcage-admin ..."
                    ),
                },
                indent=2,
            ),
            file=sys.stderr,
        )
        raise SystemExit(1)


def _enforce_root_ownership(policy_path: Path) -> None:
    os.chown(policy_path.parent, 0, 0)
    os.chmod(policy_path.parent, 0o755)
    os.chown(policy_path, 0, 0)
    os.chmod(policy_path, 0o644)


def _mutate_list(
    policy_path: Path,
    field_name: str,
    rules: list[str],
    action: str,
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
    save_policy(updated, policy_path, dir_mode=0o755)
    _enforce_root_ownership(policy_path)
    return updated


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mailcage-admin",
        description=(
            "Root-only policy manager for /Library/Application Support/MailCage/policy.json. "
            "Unprivileged agents cannot modify this file."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"mailcage-admin {__version__}",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("show", help="Show the active policy (read-only, no sudo needed).")

    p_init = sub.add_parser("init", help="Initialize a default-deny root-owned policy.json.")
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
        help="Set a root-locked custom wrapper prompt attached to every fetch response.",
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
        help="Clear the root-locked custom wrapper prompt from policy.json.",
    )

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    policy_path = SYSTEM_POLICY_PATH

    try:
        if args.cmd == "show":
            policy = load_policy(policy_path, require_root_owned=True)
            print(
                json.dumps(
                    {"ok": True, "policy_path": str(policy_path), "policy": policy.to_dict()},
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0

        _require_root()

        if args.cmd == "init":
            policy = init_policy(policy_path, allow_to=args.allow_to or [], overwrite=args.force)
            _enforce_root_ownership(policy_path)
        elif args.cmd in ("allow-to", "deny-to", "allow-from", "deny-from"):
            policy = _mutate_list(policy_path, args.cmd.replace("-", "_"), args.rules, "add")
        elif args.cmd == "remove":
            policy = _mutate_list(policy_path, args.list_name.replace("-", "_"), args.rules, "remove")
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
            save_policy(policy, policy_path, dir_mode=0o755)
            _enforce_root_ownership(policy_path)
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
            save_policy(policy, policy_path, dir_mode=0o755)
            _enforce_root_ownership(policy_path)
        elif args.cmd == "clear-wrapper":
            policy = load_policy(policy_path, require_root_owned=False)
            policy = dataclasses.replace(policy, wrapper_prompt="")
            save_policy(policy, policy_path, dir_mode=0o755)
            _enforce_root_ownership(policy_path)
        else:
            raise PolicyError("INVALID_COMMAND", f"Unknown command: {args.cmd}")

        print(
            json.dumps(
                {"ok": True, "policy_path": str(policy_path), "policy": policy.to_dict()},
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
