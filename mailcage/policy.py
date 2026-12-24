from __future__ import annotations

import dataclasses
import email.utils
import json
import os
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from mailcage.redactor import (
    STANDARD_PII_CATEGORIES,
    VALID_PII_CATEGORIES,
    VALID_PII_MODES,
    default_categories_for_mode,
)

SYSTEM_POLICY_PATH = Path("/Library/Application Support/MailCage/policy.json")
USER_POLICY_PATH = Path.home() / ".config" / "mailcage" / "policy.json"
DEFAULT_POLICY_PATH = SYSTEM_POLICY_PATH
MAX_WRAPPER_PROMPT_CHARS = 8000

_VALID_DEFAULT_ACTIONS = frozenset({"deny", "allow"})


def resolve_active_policy(
    system_path: Path = SYSTEM_POLICY_PATH,
    user_path: Path = USER_POLICY_PATH,
) -> tuple[Path, bool, str]:
    """Resolve active policy path, root-ownership requirement, and mode ('locked' or 'user').

    A locked system policy always takes precedence so a user-space file can never
    shadow or downgrade a root-locked installation.
    """
    if os.path.lexists(system_path):
        return (Path(system_path), True, "locked")
    return (Path(user_path), False, "user")


class PolicyError(Exception):
    """Error raised when a mail access policy is missing, invalid, or denies an action."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class PiiRedactionPolicy:
    """Policy-enforced local PII redaction configuration."""

    mode: str = "off"
    categories: list[str] = field(default_factory=list)
    allow_unredacted_flag: bool = False

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class Policy:
    """Default-deny recipient/sender access policy for MailCage."""

    version: int = 1
    default_action: str = "deny"
    allow_to: list[str] = field(default_factory=list)
    deny_to: list[str] = field(default_factory=list)
    allow_from: list[str] = field(default_factory=list)
    deny_from: list[str] = field(default_factory=list)
    max_limit: int = 25
    max_scan_limit: int = 500
    allow_all_mailboxes: bool = False
    wrapper_prompt: str = ""
    pii_redaction: PiiRedactionPolicy = field(default_factory=PiiRedactionPolicy)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def _has_whitespace(value: str) -> bool:
    return any(ch.isspace() for ch in value)


def _is_valid_domain(domain: str) -> bool:
    if not domain or _has_whitespace(domain):
        return False
    if "@" in domain or "*" in domain:
        return False
    if domain.startswith(".") or domain.endswith(".") or ".." in domain:
        return False
    return True


def _parse_rule(rule: str) -> tuple[str, str] | None:
    """Parse a rule string into (kind, normalized_value).

    Returns:
      - ("email", "local@domain") for exact email rules
      - ("domain", "domain") for exact domain rules (domain, @domain, *@domain)
      - ("subdomain", "domain") for wildcard subdomain rules (*.domain)
      - None if the rule is empty or malformed.
    """
    if not isinstance(rule, str):
        return None
    raw = rule.strip().lower()
    if not raw or _has_whitespace(raw):
        return None

    # Strip optional leading *@ or @ for domain / wildcard-domain rules.
    if raw.startswith("*@"):
        remainder = raw[2:]
        if remainder.startswith("*."):
            base = remainder[2:]
            return ("subdomain", base) if _is_valid_domain(base) else None
        return ("domain", remainder) if _is_valid_domain(remainder) else None

    if raw.startswith("@"):
        remainder = raw[1:]
        if remainder.startswith("*."):
            base = remainder[2:]
            return ("subdomain", base) if _is_valid_domain(base) else None
        return ("domain", remainder) if _is_valid_domain(remainder) else None

    if raw.startswith("*."):
        base = raw[2:]
        return ("subdomain", base) if _is_valid_domain(base) else None

    if "@" in raw:
        local, domain = raw.rsplit("@", 1)
        if not local or "@" in local or "*" in local:
            return None
        if not _is_valid_domain(domain):
            return None
        return ("email", f"{local}@{domain}")

    return ("domain", raw) if _is_valid_domain(raw) else None


def _parse_target(address_or_domain: str) -> tuple[str, str, str] | None:
    """Parse a candidate address or domain into (kind, full_value, domain).

    Returns:
      - ("email", "local@domain", "domain")
      - ("domain", "domain", "domain")
      - None if empty or malformed.
    """
    if not isinstance(address_or_domain, str):
        return None
    raw = address_or_domain.strip()
    if not raw:
        return None

    if "<" in raw and ">" in raw:
        _, parsed_addr = email.utils.parseaddr(raw)
        raw = parsed_addr.strip()
        if not raw:
            return None

    raw = raw.lower()
    if _has_whitespace(raw):
        return None

    if raw.startswith("*@"):
        domain = raw[2:]
        return ("domain", domain, domain) if _is_valid_domain(domain) else None

    if raw.startswith("@"):
        domain = raw[1:]
        return ("domain", domain, domain) if _is_valid_domain(domain) else None

    if "@" in raw:
        local, domain = raw.rsplit("@", 1)
        if not local or "@" in local or "*" in local:
            return None
        if not _is_valid_domain(domain):
            return None
        return ("email", f"{local}@{domain}", domain)

    return ("domain", raw, raw) if _is_valid_domain(raw) else None


def match_rule(address_or_domain: str, rule: str) -> bool:
    """Return True if address_or_domain matches a single allow/deny rule."""
    parsed_target = _parse_target(address_or_domain)
    parsed_rule = _parse_rule(rule)
    if parsed_target is None or parsed_rule is None:
        return False

    target_kind, target_value, target_domain = parsed_target
    rule_kind, rule_value = parsed_rule

    if rule_kind == "email":
        return target_kind == "email" and target_value == rule_value

    if rule_kind == "domain":
        return target_domain == rule_value

    if rule_kind == "subdomain":
        suffix = f".{rule_value}"
        if not target_domain.endswith(suffix):
            return False
        prefix = target_domain[: -len(suffix)]
        if not prefix or prefix.startswith(".") or prefix.endswith(".") or ".." in prefix:
            return False
        return True

    return False


def _matches_any(address_or_domain: str, rules: list[str]) -> bool:
    return any(match_rule(address_or_domain, rule) for rule in rules)


def extract_addresses(values: list[str]) -> list[str]:
    """Extract clean, deduplicated lowercase email addresses from header values."""
    if not values:
        return []
    raw_items = [str(v).strip() for v in values if v is not None and str(v).strip()]
    if not raw_items:
        return []

    parsed = email.utils.getaddresses(raw_items)
    results: list[str] = []
    seen: set[str] = set()
    for _, addr in parsed:
        candidate = addr.strip().lower()
        if not candidate or "@" not in candidate or _has_whitespace(candidate):
            continue
        local, domain = candidate.rsplit("@", 1)
        if not local or "@" in local or not _is_valid_domain(domain):
            continue
        normalized = f"{local}@{domain}"
        if normalized not in seen:
            seen.add(normalized)
            results.append(normalized)
    return results


def _has_allowed_exact_email_in_domain(policy: Policy, domain: str) -> bool:
    """Return True if allow_to has at least one non-denied exact email in domain."""
    for rule in policy.allow_to:
        parsed = _parse_rule(rule)
        if parsed is None:
            continue
        rule_kind, rule_value = parsed
        if rule_kind == "email":
            _, rule_domain = rule_value.rsplit("@", 1)
            if rule_domain == domain and not _matches_any(rule_value, policy.deny_to):
                return True
    return False


def validate_query(
    policy: Policy,
    to_target: Optional[str],
    sender_filter: Optional[str],
    limit: int,
    scan_limit: int,
    all_mailboxes: bool,
) -> dict[str, Any]:
    """Validate and clamp a fetch query against policy.

    Raises PolicyError("POLICY_DENIED", ...) if the query is not permitted.
    Returns a dict of normalized and clamped query parameters.
    """
    if not to_target or not str(to_target).strip():
        raise PolicyError(
            "POLICY_DENIED",
            "A --to email address or domain is required by policy.",
        )

    parsed_to = _parse_target(str(to_target))
    if parsed_to is None:
        raise PolicyError(
            "POLICY_DENIED",
            f"Invalid --to target {to_target!r}. Specify a valid email address or domain.",
        )

    target_kind, normalized_to, target_domain = parsed_to

    if target_kind == "email":
        if _matches_any(normalized_to, policy.deny_to):
            raise PolicyError(
                "POLICY_DENIED",
                f"Recipient {normalized_to!r} is explicitly denied by policy (deny_to).",
            )
        if policy.default_action == "deny" and not _matches_any(
            normalized_to, policy.allow_to
        ):
            raise PolicyError(
                "POLICY_DENIED",
                f"Recipient {normalized_to!r} is not allowed by policy (allow_to).",
            )
    else:
        # Domain target
        if _matches_any(target_domain, policy.deny_to):
            raise PolicyError(
                "POLICY_DENIED",
                f"Domain {target_domain!r} is explicitly denied by policy (deny_to).",
            )
        if policy.default_action == "deny":
            domain_allowed = _matches_any(target_domain, policy.allow_to)
            exact_in_domain = _has_allowed_exact_email_in_domain(policy, target_domain)
            if not (domain_allowed or exact_in_domain):
                raise PolicyError(
                    "POLICY_DENIED",
                    f"Domain {target_domain!r} is not allowed by policy (allow_to).",
                )

    normalized_sender: Optional[str] = None
    if sender_filter is not None and str(sender_filter).strip():
        raw_sender = str(sender_filter).strip()
        parsed_sender = _parse_target(raw_sender)
        sender_check_value = parsed_sender[1] if parsed_sender is not None else raw_sender.lower()
        if _matches_any(sender_check_value, policy.deny_from):
            raise PolicyError(
                "POLICY_DENIED",
                f"Sender {sender_check_value!r} is explicitly denied by policy (deny_from).",
            )
        normalized_sender = sender_check_value

    if all_mailboxes and not policy.allow_all_mailboxes:
        raise PolicyError(
            "POLICY_DENIED",
            "Scanning all mailboxes (--all-mailboxes) is disabled by policy.",
        )

    if isinstance(limit, bool) or not isinstance(limit, int):
        raise PolicyError("POLICY_INVALID", "limit must be an integer.")
    if isinstance(scan_limit, bool) or not isinstance(scan_limit, int):
        raise PolicyError("POLICY_INVALID", "scan_limit must be an integer.")

    clamped_limit = max(1, min(limit, policy.max_limit))
    clamped_scan_limit = max(1, min(scan_limit, policy.max_scan_limit))

    return {
        "to": normalized_to,
        "from": normalized_sender,
        "limit": clamped_limit,
        "scan_limit": clamped_scan_limit,
        "all_mailboxes": bool(all_mailboxes),
    }


def is_message_allowed(
    policy: Policy,
    to_addrs: list[str],
    cc_addrs: list[str],
    delivered_to_addrs: list[str],
    matched_recipients: list[str],
    sender: str,
) -> tuple[bool, str]:
    """Evaluate a single extracted email against policy.

    Deny rules always take precedence over allow rules.
    Returns (allowed, reason).
    """
    header_raw_recipients: list[str] = []
    for group in (to_addrs, cc_addrs, matched_recipients):
        if group:
            header_raw_recipients.extend(group)

    header_recipients = extract_addresses(header_raw_recipients)
    delivered_recipients = extract_addresses(delivered_to_addrs or [])
    recipients = extract_addresses(header_raw_recipients + (delivered_to_addrs or []))
    sender_addrs = extract_addresses([sender]) if sender else []

    # Deny always wins on explicit recipients (To/Cc/matched). Do not falsely drop
    # forwarded business mail solely because Delivered-To names the forwarding mailbox
    # (e.g., email routing forwarding support@example.com -> mailbox@provider.test),
    # unless there are no explicit header recipients (e.g., BCC-only mail).
    deny_candidates = header_recipients if header_recipients else delivered_recipients
    for recipient in deny_candidates:
        if _matches_any(recipient, policy.deny_to):
            return False, "recipient_denied"

    for sender_addr in sender_addrs:
        if _matches_any(sender_addr, policy.deny_from):
            return False, "sender_denied"

    # Allow checks under default-deny.
    if policy.default_action == "deny":
        if not recipients or not any(
            _matches_any(recipient, policy.allow_to) for recipient in recipients
        ):
            return False, "recipient_not_whitelisted"

        if policy.allow_from:
            if not sender_addrs or not any(
                _matches_any(sender_addr, policy.allow_from)
                for sender_addr in sender_addrs
            ):
                return False, "sender_not_whitelisted"

    return True, "allowed"


def _validate_rule_list(data: dict[str, Any], key: str) -> list[str]:
    value = data.get(key, [])
    if not isinstance(value, list):
        raise PolicyError("POLICY_INVALID", f"Policy field {key!r} must be a list of strings.")
    cleaned: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise PolicyError(
                "POLICY_INVALID",
                f"Policy field {key!r} must contain only strings.",
            )
        stripped = item.strip().lower()
        if not stripped:
            continue
        if _parse_rule(stripped) is None:
            raise PolicyError(
                "POLICY_INVALID",
                f"Invalid rule {item!r} in policy field {key!r}.",
            )
        cleaned.append(stripped)
    return cleaned


def _validate_positive_int(data: dict[str, Any], key: str, default: int) -> int:
    value = data.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise PolicyError(
            "POLICY_INVALID",
            f"Policy field {key!r} must be a positive integer.",
        )
    return value


def _validate_pii_redaction(data: dict[str, Any]) -> PiiRedactionPolicy:
    # Legacy policy.json files missing pii_redaction default gracefully to mode='off'
    # so existing deployments experience zero breaking changes.
    raw = data.get("pii_redaction")
    if raw is None:
        return PiiRedactionPolicy(mode="off", categories=[], allow_unredacted_flag=False)
    if isinstance(raw, PiiRedactionPolicy):
        raw = raw.to_dict()
    if not isinstance(raw, dict):
        raise PolicyError(
            "POLICY_INVALID",
            "Policy field 'pii_redaction' must be a JSON object.",
        )

    mode_raw = raw.get("mode", "off")
    if not isinstance(mode_raw, str):
        raise PolicyError(
            "POLICY_INVALID",
            "Policy field 'pii_redaction.mode' must be a string.",
        )
    mode = mode_raw.strip().lower()
    if mode not in VALID_PII_MODES:
        raise PolicyError(
            "POLICY_INVALID",
            f"Policy field 'pii_redaction.mode' must be one of {VALID_PII_MODES}, got {mode_raw!r}.",
        )

    allow_unredacted = raw.get("allow_unredacted_flag", False)
    if not isinstance(allow_unredacted, bool):
        raise PolicyError(
            "POLICY_INVALID",
            "Policy field 'pii_redaction.allow_unredacted_flag' must be a boolean.",
        )

    cats_raw = raw.get("categories")
    if cats_raw is None:
        categories = default_categories_for_mode(mode)
    else:
        if not isinstance(cats_raw, list):
            raise PolicyError(
                "POLICY_INVALID",
                "Policy field 'pii_redaction.categories' must be a list of strings.",
            )
        categories = []
        seen: set[str] = set()
        for item in cats_raw:
            if not isinstance(item, str):
                raise PolicyError(
                    "POLICY_INVALID",
                    "Policy field 'pii_redaction.categories' entries must be strings.",
                )
            norm = item.strip().lower()
            if norm not in VALID_PII_CATEGORIES:
                raise PolicyError(
                    "POLICY_INVALID",
                    f"Unknown PII redaction category {item!r}. Valid: {VALID_PII_CATEGORIES}.",
                )
            if norm not in seen:
                seen.add(norm)
                categories.append(norm)
        if mode != "off" and not categories:
            categories = default_categories_for_mode(mode)
        if mode == "off":
            categories = []

    return PiiRedactionPolicy(
        mode=mode,
        categories=categories,
        allow_unredacted_flag=allow_unredacted,
    )


def _policy_from_dict(data: Any) -> Policy:
    if not isinstance(data, dict):
        raise PolicyError("POLICY_INVALID", "Policy file must contain a JSON object.")

    version = data.get("version")
    if isinstance(version, bool) or version != 1:
        raise PolicyError("POLICY_INVALID", f"Unsupported policy version: {version!r}.")

    default_action_raw = data.get("default_action", "deny")
    if not isinstance(default_action_raw, str):
        raise PolicyError("POLICY_INVALID", "Policy field 'default_action' must be a string.")
    default_action = default_action_raw.strip().lower()
    if default_action not in _VALID_DEFAULT_ACTIONS:
        raise PolicyError(
            "POLICY_INVALID",
            f"Policy field 'default_action' must be 'deny' or 'allow', got {default_action_raw!r}.",
        )

    allow_all_mailboxes = data.get("allow_all_mailboxes", False)
    if not isinstance(allow_all_mailboxes, bool):
        raise PolicyError(
            "POLICY_INVALID",
            "Policy field 'allow_all_mailboxes' must be a boolean.",
        )

    wrapper_prompt_raw = data.get("wrapper_prompt", "")
    if wrapper_prompt_raw is None:
        wrapper_prompt = ""
    elif not isinstance(wrapper_prompt_raw, str):
        raise PolicyError(
            "POLICY_INVALID",
            "Policy field 'wrapper_prompt' must be a string.",
        )
    else:
        wrapper_prompt = wrapper_prompt_raw.strip()
        if len(wrapper_prompt) > MAX_WRAPPER_PROMPT_CHARS:
            raise PolicyError(
                "POLICY_INVALID",
                f"Policy field 'wrapper_prompt' exceeds {MAX_WRAPPER_PROMPT_CHARS} characters.",
            )

    return Policy(
        version=version,
        default_action=default_action,
        allow_to=_validate_rule_list(data, "allow_to"),
        deny_to=_validate_rule_list(data, "deny_to"),
        allow_from=_validate_rule_list(data, "allow_from"),
        deny_from=_validate_rule_list(data, "deny_from"),
        max_limit=_validate_positive_int(data, "max_limit", 25),
        max_scan_limit=_validate_positive_int(data, "max_scan_limit", 500),
        allow_all_mailboxes=allow_all_mailboxes,
        wrapper_prompt=wrapper_prompt,
        pii_redaction=_validate_pii_redaction(data),
    )


def _verify_root_owned_policy(policy_path: Path) -> None:
    """Ensure policy file and parent directory are root-owned and non-writable by non-root."""
    if policy_path.is_symlink():
        raise PolicyError(
            "POLICY_INSECURE",
            f"Policy path {policy_path} must not be a symlink.",
        )

    parent = policy_path.parent
    if parent.is_symlink():
        raise PolicyError(
            "POLICY_INSECURE",
            f"Policy directory {parent} must not be a symlink.",
        )

    try:
        parent_st = os.lstat(parent)
        file_st = os.lstat(policy_path)
    except OSError as exc:
        raise PolicyError(
            "POLICY_MISSING",
            f"Policy file not found at {policy_path}: {exc}",
        ) from exc

    if not stat.S_ISDIR(parent_st.st_mode):
        raise PolicyError(
            "POLICY_INSECURE",
            f"Policy parent {parent} is not a regular directory.",
        )
    if parent_st.st_uid != 0 or (parent_st.st_mode & 0o022):
        raise PolicyError(
            "POLICY_INSECURE",
            f"Policy directory {parent} must be owned by root and not group/world writable "
            "(run scripts/install.sh with sudo).",
        )

    if not stat.S_ISREG(file_st.st_mode):
        raise PolicyError(
            "POLICY_INSECURE",
            f"Policy file {policy_path} must be a regular file.",
        )
    if file_st.st_uid != 0 or (file_st.st_mode & 0o022):
        raise PolicyError(
            "POLICY_INSECURE",
            f"Policy file {policy_path} must be owned by root and not group/world writable "
            "(run scripts/install.sh with sudo).",
        )


def load_policy(
    path: Path = DEFAULT_POLICY_PATH,
    require_root_owned: bool = False,
) -> Policy:
    """Load and validate policy.json. Fails closed if missing, invalid, or insecure."""
    policy_path = Path(path)
    if not policy_path.exists():
        raise PolicyError(
            "POLICY_MISSING",
            f"Policy file not found at {policy_path}. "
            "Initialize one with: sudo mailcage-admin init (fail-closed default-deny).",
        )

    if require_root_owned:
        _verify_root_owned_policy(policy_path)
    elif not policy_path.is_file():
        raise PolicyError(
            "POLICY_MISSING",
            f"Policy file not found at {policy_path}. "
            "Initialize one first (fail-closed default-deny).",
        )

    try:
        raw_text = policy_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(
            "POLICY_INVALID",
            f"Failed to read policy file at {policy_path}: {exc}",
        ) from exc

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise PolicyError(
            "POLICY_INVALID",
            f"Policy file at {policy_path} contains invalid JSON: {exc}",
        ) from exc

    return _policy_from_dict(data)


def save_policy(
    policy: Policy,
    path: Path = DEFAULT_POLICY_PATH,
    dir_mode: int = 0o755,
) -> None:
    """Atomically write policy.json (default dir 0o755, file 0o644)."""
    # Validate before writing so we never persist a broken policy.
    validated = _policy_from_dict(policy.to_dict())

    policy_path = Path(path)
    policy_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(policy_path.parent, dir_mode)

    serialized = json.dumps(validated.to_dict(), indent=2, ensure_ascii=False) + "\n"

    fd, tmp_name = tempfile.mkstemp(
        prefix=".policy.",
        suffix=".tmp",
        dir=str(policy_path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, policy_path)
    except Exception:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def init_policy(
    path: Path = DEFAULT_POLICY_PATH,
    allow_to: list[str] | None = None,
    overwrite: bool = False,
) -> Policy:
    """Create and persist a default-deny policy.json file."""
    policy_path = Path(path)
    if policy_path.exists() and not overwrite:
        raise PolicyError(
            "POLICY_EXISTS",
            f"Policy file already exists at {policy_path}. Pass overwrite=True to replace it.",
        )

    cleaned_allow: list[str] = []
    seen: set[str] = set()
    for rule in allow_to or []:
        if not isinstance(rule, str):
            raise PolicyError("POLICY_INVALID", "allow_to rules must be strings.")
        stripped = rule.strip().lower()
        if not stripped:
            continue
        if _parse_rule(stripped) is None:
            raise PolicyError("POLICY_INVALID", f"Invalid allow_to rule: {rule!r}.")
        if stripped not in seen:
            seen.add(stripped)
            cleaned_allow.append(stripped)

    policy = Policy(
        version=1,
        default_action="deny",
        allow_to=cleaned_allow,
        deny_to=[],
        allow_from=[],
        deny_from=[],
        max_limit=25,
        max_scan_limit=500,
        allow_all_mailboxes=False,
        wrapper_prompt="",
        pii_redaction=PiiRedactionPolicy(
            mode="standard",
            categories=list(STANDARD_PII_CATEGORIES),
            allow_unredacted_flag=False,
        ),
    )
    save_policy(policy, policy_path)
    return policy
