"""Pure-stdlib local PII redaction engine for MailCage.

Runs inside MailCageHelper.app before email content crosses the local Unix socket
so sensitive financial/identity PII never reaches the consuming AI agent.
"""

from __future__ import annotations

import dataclasses
import re
from typing import Any, Iterable

VALID_PII_MODES: tuple[str, ...] = ("off", "standard", "strict")
VALID_PII_CATEGORIES: tuple[str, ...] = (
    "card",
    "ssn",
    "iban",
    "secret",
    "phone",
    "email",
    "otp",
)
STANDARD_PII_CATEGORIES: tuple[str, ...] = (
    "card",
    "ssn",
    "iban",
    "secret",
    "phone",
    "email",
)
STRICT_PII_CATEGORIES: tuple[str, ...] = VALID_PII_CATEGORIES

# ---------------------------------------------------------------------------
# High-precision regex patterns (zero external dependencies)
# ---------------------------------------------------------------------------

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)

_API_SECRET_RE = re.compile(
    r"(?:"
    r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b"
    r"|\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\bxox[baprs]-[A-Za-z0-9-]{10,}\b"
    r"|\bAIza[0-9A-Za-z_-]{35}\b"
    r")"
)

_BEARER_TOKEN_RE = re.compile(r"\b(Bearer\s+)([A-Za-z0-9._~+/=-]{20,})\b")

# IBAN: 2 uppercase letters + 2 check digits + 11..30 alphanumeric chars (optional spaces/hyphens)
_IBAN_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9])([A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]){11,30})(?![A-Za-z0-9])"
)

# Payment card: 13..19 digits with optional single space or hyphen separators
_CARD_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9/])(\d(?:[ -]?\d){12,18})(?![A-Za-z0-9/])"
)

# US SSN: XXX-XX-XXXX with valid SSA area/group/serial bounds
_SSN_RE = re.compile(
    r"(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)"
)

# Email addresses in body text (allows trailing sentence punctuation like '.')
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24})(?![A-Za-z0-9_%+-])"
)

# Conservative phone patterns requiring explicit phone structure (10..15 digits).
# Never matches plain 4..8 digit OTP codes, ISO dates (YYYY-MM-DD), or prices.
_PHONE_RE = re.compile(
    r"(?<!\w)("
    r"\+[1-9]\d{0,2}(?:[ .-]?\(?\d{1,4}\)?){2,5}"
    r"|\(\d{3}\)[ .-]?\d{3}[ .-]\d{4}"
    r"|(?:1[ .-])?\d{3}[ .-]\d{3}[ .-]\d{4}"
    r")(?!\w)"
)

# OTP context keywords + nearby 4..8 digit code (active ONLY when 'otp' category is enabled)
_OTP_AFTER_KEYWORD_RE = re.compile(
    r"(\b(?:one[- ]?time(?: password| passcode| code)?|otp|verification code|"
    r"security code|login code|sign[- ]?in code|auth(?:entication)? code|"
    r"confirmation code|confirm(?:ation)? pin|passcode|2fa(?: code)?|mfa(?: code)?|"
    r"pin(?: code)?)\b"
    r"[^\r\n]{0,40}?"
    r"(?:is|:|#|\s))"
    r"((?:\d{3}[ -]\d{3})|\d{4,8})"
    r"(?!\d)",
    re.IGNORECASE,
)

_OTP_BEFORE_KEYWORD_RE = re.compile(
    r"(?<!\d)"
    r"((?:\d{3}[ -]\d{3})|\d{4,8})"
    r"(\s+is\s+(?:your\s+)?"
    r"(?:one[- ]?time(?: password| passcode| code)?|otp|verification code|"
    r"security code|login code|sign[- ]?in code|auth(?:entication)? code|"
    r"confirmation code|passcode|2fa code|mfa code|pin)\b)",
    re.IGNORECASE,
)

_PLACEHOLDER_RE = re.compile(r"\[REDACTED_[A-Z]+_\d+\]")
_URL_SPAN_RE = re.compile(r"https?://[^\s<>()]+", re.IGNORECASE)


def default_categories_for_mode(mode: str) -> list[str]:
    norm = (mode or "off").strip().lower()
    if norm == "standard":
        return list(STANDARD_PII_CATEGORIES)
    if norm == "strict":
        return list(STRICT_PII_CATEGORIES)
    return []


def is_valid_luhn(digits: str) -> bool:
    """Verify payment card candidate with the Luhn mod-10 checksum."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    # Reject degenerate all-same-digit sequences (e.g. 0000000000000000)
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return (total % 10) == 0


def is_valid_iban(candidate: str) -> bool:
    """Verify IBAN candidate with ISO 13616 Mod-97 checksum."""
    compact = re.sub(r"[ -]", "", candidate).upper()
    if not (15 <= len(compact) <= 34):
        return False
    if not (compact[:2].isalpha() and compact[2:4].isdigit() and compact[4:].isalnum()):
        return False
    rearranged = compact[4:] + compact[:4]
    expanded_parts: list[str] = []
    for ch in rearranged:
        if ch.isdigit():
            expanded_parts.append(ch)
        else:
            expanded_parts.append(str(ord(ch) - 55))
    numeric = "".join(expanded_parts)
    try:
        return (int(numeric) % 97) == 1
    except ValueError:
        return False


def _overlaps_any(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    for s, e in spans:
        if start < e and end > s:
            return True
    return False


class _EmailRedactorState:
    """Tracks deterministic per-email placeholder indices and counts."""

    def __init__(self) -> None:
        self._maps: dict[str, dict[str, str]] = {}
        self.counts: dict[str, int] = {}

    def placeholder(self, category: str, raw_value: str) -> str:
        cat = category.lower()
        tag = cat.upper()
        norm = re.sub(r"\s+", " ", raw_value.strip()).lower()
        if cat in ("card", "iban", "ssn", "phone", "otp"):
            norm = re.sub(r"[^a-z0-9+]", "", norm)
        cat_map = self._maps.setdefault(cat, {})
        if norm not in cat_map:
            idx = len(cat_map) + 1
            cat_map[norm] = f"[REDACTED_{tag}_{idx}]"
        self.counts[cat] = self.counts.get(cat, 0) + 1
        return cat_map[norm]


def _redact_text_with_state(
    text: str,
    categories: set[str],
    state: _EmailRedactorState,
) -> str:
    if not text or not categories:
        return text

    result = text

    # 1. Secrets (PEM keys, vendor API tokens, Bearer tokens)
    if "secret" in categories:
        result = _PEM_PRIVATE_KEY_RE.sub(
            lambda m: state.placeholder("secret", m.group(0)), result
        )
        result = _API_SECRET_RE.sub(
            lambda m: state.placeholder("secret", m.group(0)), result
        )
        result = _BEARER_TOKEN_RE.sub(
            lambda m: m.group(1) + state.placeholder("secret", m.group(2)), result
        )

    # 2. IBAN (mod-97 verified)
    if "iban" in categories:
        def _repl_iban(m: re.Match[str]) -> str:
            val = m.group(1)
            if is_valid_iban(val):
                return state.placeholder("iban", val)
            return m.group(0)

        result = _IBAN_CANDIDATE_RE.sub(_repl_iban, result)

    # 3. Payment cards (Luhn verified; skip URLs, IBAN-shaped tokens, and placeholders)
    if "card" in categories:
        url_spans = [(m.start(), m.end()) for m in _URL_SPAN_RE.finditer(result)]
        iban_spans = [(m.start(), m.end()) for m in _IBAN_CANDIDATE_RE.finditer(result)]

        def _repl_card(m: re.Match[str]) -> str:
            if _overlaps_any(m.start(), m.end(), url_spans) or _overlaps_any(
                m.start(), m.end(), iban_spans
            ):
                return m.group(0)
            val = m.group(1)
            # Reject ISO-like timestamps such as 2026-12-25 14:30:00
            if re.match(r"^(?:19|20)\d{2}-\d{2}-\d{2}", val):
                return m.group(0)
            digits = re.sub(r"[ -]", "", val)
            if is_valid_luhn(digits):
                return state.placeholder("card", digits)
            return m.group(0)

        result = _CARD_CANDIDATE_RE.sub(_repl_card, result)

    # 4. US SSN (XXX-XX-XXXX)
    if "ssn" in categories:
        result = _SSN_RE.sub(
            lambda m: state.placeholder("ssn", m.group(0)), result
        )

    # 5. Email addresses in text (body/subject only; structured headers remain intact)
    if "email" in categories:
        result = _EMAIL_RE.sub(
            lambda m: state.placeholder("email", m.group(1)), result
        )

    # 6. Conservative phone numbers (10..15 digits, never plain 4..8 digit OTPs, skip URLs)
    if "phone" in categories:
        url_spans = [(m.start(), m.end()) for m in _URL_SPAN_RE.finditer(result)]
        ph_spans = [(m.start(), m.end()) for m in _PLACEHOLDER_RE.finditer(result)]

        def _repl_phone(m: re.Match[str]) -> str:
            if _overlaps_any(m.start(), m.end(), url_spans) or _overlaps_any(
                m.start(), m.end(), ph_spans
            ):
                return m.group(0)
            val = m.group(1)
            digits = re.sub(r"\D", "", val)
            if not (10 <= len(digits) <= 15):
                return m.group(0)
            # Reject plain 4-2-2 or 4-2-4 date/year-prefixed strings
            if re.match(r"^(?:19|20)\d{2}[.-]\d{2}[.-]\d{2}", val):
                return m.group(0)
            return state.placeholder("phone", val)

        result = _PHONE_RE.sub(_repl_phone, result)

    # 7. OTP verification codes (only in strict mode or when explicitly enabled).
    # Collect both before- and after-keyword spans and apply in document order so
    # placeholders are numbered monotonically ([REDACTED_OTP_1], _2, _3...).
    if "otp" in categories:
        ph_spans = [(m.start(), m.end()) for m in _PLACEHOLDER_RE.finditer(result)]
        otp_spans: list[tuple[int, int]] = []
        for m in _OTP_AFTER_KEYWORD_RE.finditer(result):
            s, e = m.start(2), m.end(2)
            if not _overlaps_any(s, e, ph_spans):
                otp_spans.append((s, e))
        for m in _OTP_BEFORE_KEYWORD_RE.finditer(result):
            s, e = m.start(1), m.end(1)
            if not _overlaps_any(s, e, ph_spans):
                otp_spans.append((s, e))
        otp_spans.sort(key=lambda pair: (pair[0], -(pair[1] - pair[0])))
        deduped: list[tuple[int, int]] = []
        for s, e in otp_spans:
            if not _overlaps_any(s, e, deduped):
                deduped.append((s, e))
        if deduped:
            parts: list[str] = []
            cursor = 0
            for s, e in deduped:
                parts.append(result[cursor:s])
                parts.append(state.placeholder("otp", result[s:e]))
                cursor = e
            parts.append(result[cursor:])
            result = "".join(parts)

    return result


def redact_text(
    text: str,
    categories: Iterable[str] = STANDARD_PII_CATEGORIES,
) -> tuple[str, dict[str, int]]:
    """Redact PII categories from text and return (redacted_text, counts_by_category)."""
    cat_set = {c.strip().lower() for c in categories if c and c.strip().lower() in VALID_PII_CATEGORIES}
    state = _EmailRedactorState()
    redacted = _redact_text_with_state(text, cat_set, state)
    return redacted, dict(state.counts)


def redact_extracted_email(
    extracted: Any,
    *,
    mode: str,
    categories: Iterable[str],
    bypassed: bool = False,
) -> Any:
    """Return a copy of ExtractedEmail with subject and email_content redacted per policy.

    Structured envelope headers (sender, to, cc, delivered_to, matched_recipients) are
    preserved intact so the consuming agent still knows who sent the email and which
    allowlisted recipient matched.
    """
    norm_mode = (mode or "off").strip().lower()
    cat_set = {
        c.strip().lower()
        for c in categories
        if c and c.strip().lower() in VALID_PII_CATEGORIES
    }

    if bypassed or norm_mode == "off" or not cat_set:
        meta = {
            "mode": norm_mode,
            "applied": False,
            "bypassed": bool(bypassed),
            "counts": {},
        }
        return dataclasses.replace(extracted, redaction=meta)

    state = _EmailRedactorState()
    # Redact subject (keeping email addresses in subject if desired? Redact all enabled
    # categories in subject except email? Actually subject rarely needs raw PII emails,
    # and redacting subject + email_content with shared state keeps placeholders consistent!)
    new_subject = _redact_text_with_state(extracted.subject, cat_set, state)
    new_body = _redact_text_with_state(extracted.email_content, cat_set, state)

    meta = {
        "mode": norm_mode,
        "applied": True,
        "bypassed": False,
        "counts": dict(state.counts),
    }
    return dataclasses.replace(
        extracted,
        subject=new_subject,
        email_content=new_body,
        redaction=meta,
    )
