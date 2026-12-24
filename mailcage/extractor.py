from __future__ import annotations

import email
import email.header
import email.policy
import email.utils
import re
from dataclasses import dataclass, field
from datetime import datetime
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlparse


# Invisible, zero-width, and bidi-obfuscation Unicode characters commonly found
# in HTML email preheader spacers and prompt-injection smuggling payloads.
_ZERO_WIDTH_RE = re.compile(
    "["
    "\u00ad"  # Soft hyphen
    "\u034f"  # Combining grapheme joiner (&#847;)
    "\u061c"  # Arabic letter mark
    "\u115f\u1160"  # Hangul fillers
    "\u180e"  # Mongolian vowel separator
    "\u200b-\u200f"  # ZWSP, ZWNJ, ZWJ, LRM, RLM
    "\u202a-\u202e"  # Bidi embeddings/overrides
    "\u2060-\u2064"  # Word joiner & invisible math operators
    "\u2066-\u2069"  # Bidi isolates
    "\u3164"  # Hangul filler
    "\ufeff"  # BOM / ZWNBSP
    "\uffa0"  # Halfwidth Hangul filler
    "\U000e0000-\U000e007f"  # Unicode Tag characters
    "]"
)

_EXOTIC_SPACE_RE = re.compile("[\u00a0\u2000-\u200a\u202f\u205f\u3000]")
_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_HIDDEN_STYLE_PATTERNS = (
    re.compile(r"(?<![a-z-])display\s*:\s*none\b", re.IGNORECASE),
    re.compile(r"(?<![a-z-])visibility\s*:\s*hidden\b", re.IGNORECASE),
    re.compile(
        r"(?<![a-z-])opacity\s*:\s*0(?:\.0+)?(?:\s*!important)?(?:\s*;|\s*$)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?<![a-z-])font-size\s*:\s*0(?:\.0+)?(?:px|pt|em|rem|ex|ch|vw|vh|%)?"
        r"(?:\s*!important)?(?:\s*;|\s*$)",
        re.IGNORECASE,
    ),
    re.compile(r"(?<![a-z-])mso-hide\s*:\s*all\b", re.IGNORECASE),
)

_SKIP_TAGS = frozenset(
    {
        "style",
        "script",
        "head",
        "title",
        "noscript",
        "svg",
        "template",
        "iframe",
        "object",
        "embed",
    }
)

_VOID_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)

_HEADING_TAGS = frozenset({"h1", "h2", "h3", "h4", "h5", "h6"})
_PARAGRAPH_TAGS = frozenset({"p", "pre", "blockquote"})
_BLOCK_TAGS = frozenset(
    {
        "div",
        "section",
        "article",
        "header",
        "footer",
        "main",
        "aside",
        "nav",
        "figure",
        "figcaption",
        "address",
        "dl",
        "dt",
        "dd",
        "table",
        "thead",
        "tbody",
        "tfoot",
        "caption",
        "ul",
        "ol",
        "form",
        "fieldset",
    }
)

_HTML_PLACEHOLDER_PATTERNS = (
    re.compile(r"\benable\s+html\b", re.IGNORECASE),
    re.compile(r"\bhtml[- ]compatible\b", re.IGNORECASE),
    re.compile(r"\bdoes\s+not\s+support\s+html\b", re.IGNORECASE),
    re.compile(r"\brequires?\s+(?:an\s+)?html\b", re.IGNORECASE),
    re.compile(r"\bview\s+(?:this\s+)?(?:email|message)\s+in\s+(?:your\s+)?(?:web\s+)?browser\b", re.IGNORECASE),
    re.compile(r"\bview\s+(?:it\s+)?(?:in\s+(?:your\s+)?browser|as\s+a\s+web\s*page)\b", re.IGNORECASE),
    re.compile(r"\bread\s+this\s+(?:email|message)\s+online\b", re.IGNORECASE),
    re.compile(r"\bto\s+view\s+this\s+email\b", re.IGNORECASE),
)

_TRUNCATION_MARKER = "\n...[truncated]"


@dataclass
class ExtractedEmail:
    """Cleaned, structured representation of an email message for AI agents."""

    id: str
    message_id: str
    account: str
    mailbox: str
    date: str
    sender: str
    to: list[str]
    cc: list[str]
    delivered_to: list[str]
    matched_recipients: list[str]
    subject: str
    read: bool
    email_content: str
    content_extraction: dict[str, Any]
    attachments: list[dict[str, Any]] = field(default_factory=list)
    redaction: dict[str, Any] = field(
        default_factory=lambda: {
            "mode": "off",
            "applied": False,
            "bypassed": False,
            "counts": {},
        }
    )


def strip_zero_width(text: str) -> tuple[str, int]:
    """Remove zero-width and invisible obfuscation Unicode characters."""
    if not text:
        return "", 0
    return _ZERO_WIDTH_RE.subn("", text)


def _normalize_text(text: str) -> str:
    """Normalize line endings, exotic spaces, trailing spaces, and blank lines."""
    if not text:
        return ""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _EXOTIC_SPACE_RE.sub(" ", text)

    cleaned_lines: list[str] = []
    for raw_line in text.split("\n"):
        # Preserve leading blockquote/list indentation while collapsing inner spaces.
        stripped_right = raw_line.rstrip(" \t")
        if not stripped_right:
            cleaned_lines.append("")
            continue
        match = re.match(r"^((?:> )*\s*(?:- )?)(.*)$", stripped_right)
        if match:
            prefix, rest = match.group(1), match.group(2)
            # Collapse tabs and excessive horizontal spaces in the content portion.
            rest = re.sub(r"[ \t]{2,}", " ", rest)
            cleaned_lines.append(f"{prefix}{rest}".rstrip())
        else:
            cleaned_lines.append(re.sub(r"[ \t]{2,}", " ", stripped_right).strip())

    joined = "\n".join(cleaned_lines)
    # Collapse 3 or more consecutive newlines down to 2.
    joined = re.sub(r"\n{3,}", "\n\n", joined)
    return joined.strip()


def _is_hidden_attrs(attrs_dict: dict[str, str | None]) -> bool:
    """Return True if HTML attributes indicate an intentionally hidden element."""
    if "hidden" in attrs_dict:
        return True
    style = attrs_dict.get("style")
    if not style:
        return False
    # Strip CSS comments first to defeat simple obfuscation like display:/*x*/none.
    normalized_style = _CSS_COMMENT_RE.sub("", style)
    return any(pattern.search(normalized_style) for pattern in _HIDDEN_STYLE_PATTERNS)


def _is_meaningful_href(href: str) -> bool:
    """Return True if href uses an http, https, or mailto scheme."""
    if not href:
        return False
    lower = href.strip().lower()
    if lower.startswith(("javascript:", "vbscript:", "data:", "#")):
        return False
    parsed = urlparse(lower)
    return parsed.scheme in ("http", "https", "mailto")


def _normalize_url_for_compare(value: str) -> str:
    """Normalize a URL or link label to avoid duplicating identical URLs."""
    s = value.strip().lower()
    if s.startswith("mailto:"):
        s = s[len("mailto:") :]
    if s.startswith("https://"):
        s = s[len("https://") :]
    elif s.startswith("http://"):
        s = s[len("http://") :]
    if s.startswith("www."):
        s = s[len("www.") :]
    return s.rstrip("/")


class _EmailHTMLParser(HTMLParser):
    """Stdlib HTMLParser tailored for messy real-world HTML email templates."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        # Stack entries: (tag_name, is_skip, is_hidden, emitted_open)
        self._tag_stack: list[tuple[str, bool, bool, bool]] = []
        self._chunks: list[str] = []
        # Each link frame collects chunks until </a>: (href, captured_chunks)
        self._link_stack: list[tuple[str, list[str]]] = []
        self._list_depth: int = 0
        self._blockquote_depth: int = 0
        self._pre_depth: int = 0
        # Table row tracking: stack of booleans indicating whether the current
        # row already emitted visible text on the current line.
        self._tr_has_cell_content: list[bool] = []
        self._pending_cell_sep: bool = False

        self.hidden_stripped: bool = False
        self.zero_width_stripped: int = 0

    @property
    def _in_skip(self) -> bool:
        return any(is_skip for _, is_skip, _, _ in self._tag_stack)

    @property
    def _in_hidden(self) -> bool:
        return any(is_hidden for _, _, is_hidden, _ in self._tag_stack)

    def _current_target(self) -> list[str]:
        if self._link_stack:
            return self._link_stack[-1][1]
        return self._chunks

    def _trailing_text(self) -> str:
        target = self._current_target()
        if target:
            return target[-1]
        if self._chunks:
            return self._chunks[-1]
        return ""

    def _ends_with_newlines(self) -> int:
        """Count trailing newlines across recent chunks."""
        combined = ""
        for buf in (self._current_target(), self._chunks):
            for part in reversed(buf):
                combined = part + combined
                if len(combined) >= 4:
                    break
            if combined:
                break
        count = 0
        for ch in reversed(combined):
            if ch == "\n":
                count += 1
            elif ch in (" ", "\t"):
                continue
            else:
                break
        return count

    def _emit_raw(self, text: str) -> None:
        if not text:
            return
        self._current_target().append(text)

    def _ensure_newlines(self, count: int) -> None:
        existing = self._ends_with_newlines()
        # If no content has been emitted yet at all, avoid leading blank lines.
        if not self._chunks and not any(chunks for _, chunks in self._link_stack):
            return
        needed = count - existing
        if needed > 0:
            self._emit_raw("\n" * needed)
        # Starting a new line cancels any pending inline table cell separator.
        self._pending_cell_sep = False

    def _emit_cell_separator(self) -> None:
        """Emit inline table cell separator outside any just-opened empty link."""
        if self._link_stack and not any(buf for _, buf in self._link_stack):
            self._chunks.append(" | ")
        else:
            self._emit_raw(" | ")

    def _emit_visible_text(self, text: str) -> None:
        if not text:
            return
        cleaned, zw_count = strip_zero_width(text)
        self.zero_width_stripped += zw_count
        if not cleaned:
            return

        if self._pre_depth > 0:
            if self._pending_cell_sep and cleaned.strip():
                self._emit_cell_separator()
                self._pending_cell_sep = False
            self._emit_raw(cleaned)
            if self._tr_has_cell_content and cleaned.strip():
                self._tr_has_cell_content[-1] = True
            return

        # Normalize internal whitespace for non-pre text.
        cleaned = _EXOTIC_SPACE_RE.sub(" ", cleaned)
        cleaned = re.sub(r"[ \t\r\n]+", " ", cleaned)
        if not cleaned.strip():
            # Preserve a single space between inline elements if previous chunk
            # did not already end with whitespace or a newline.
            tail = self._trailing_text()
            if tail and not tail[-1].isspace():
                self._emit_raw(" ")
            return

        # Apply deferred table cell separator only when the new cell has text.
        if self._pending_cell_sep:
            if self._ends_with_newlines() == 0:
                self._emit_cell_separator()
            self._pending_cell_sep = False

        # Apply blockquote prefix at the start of a new line.
        if self._blockquote_depth > 0:
            tail = self._trailing_text()
            if not tail or tail.endswith("\n"):
                self._emit_raw("> " * self._blockquote_depth)
                cleaned = cleaned.lstrip(" ")

        tail = self._trailing_text()
        if not tail or tail.endswith("\n"):
            cleaned = cleaned.lstrip(" ")
        elif tail.endswith((" ", "\t")) and cleaned.startswith(" "):
            cleaned = cleaned.lstrip(" ")

        if cleaned:
            self._emit_raw(cleaned)
            if self._tr_has_cell_content:
                self._tr_has_cell_content[-1] = True

    def _check_hidden_text(self, text: str) -> None:
        cleaned, _ = strip_zero_width(text)
        cleaned = _EXOTIC_SPACE_RE.sub(" ", cleaned)
        if cleaned.strip():
            self.hidden_stripped = True

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attrs_dict = {k.lower(): v for k, v in attrs}
        is_skip = tag in _SKIP_TAGS
        is_hidden = (not is_skip) and _is_hidden_attrs(attrs_dict)

        # Void elements do not push onto the tag stack.
        if tag in _VOID_TAGS:
            if self._in_skip or is_skip:
                return
            if self._in_hidden or is_hidden:
                if tag == "img":
                    alt = attrs_dict.get("alt") or ""
                    self._check_hidden_text(alt)
                return
            if tag == "br":
                self._emit_raw("\n")
                self._pending_cell_sep = False
            elif tag == "hr":
                self._ensure_newlines(1)
                self._emit_raw("---\n")
            elif tag == "img":
                alt = (attrs_dict.get("alt") or "").strip()
                if alt:
                    tail = self._trailing_text()
                    if tail and not tail[-1].isspace():
                        self._emit_raw(" ")
                    self._emit_visible_text(alt)
            return

        was_suppressed = self._in_skip or self._in_hidden
        emitted_open = not (was_suppressed or is_skip or is_hidden)
        self._tag_stack.append((tag, is_skip, is_hidden, emitted_open))
        if not emitted_open:
            return

        if tag in _HEADING_TAGS or tag in _PARAGRAPH_TAGS:
            self._ensure_newlines(2)
            if tag == "blockquote":
                self._blockquote_depth += 1
            elif tag == "pre":
                self._pre_depth += 1
        elif tag in _BLOCK_TAGS:
            self._ensure_newlines(1)
            if tag in ("ul", "ol"):
                self._list_depth += 1
        elif tag == "li":
            self._ensure_newlines(1)
            indent = "  " * max(0, self._list_depth - 1)
            prefix = "> " * self._blockquote_depth if self._blockquote_depth else ""
            self._emit_raw(f"{prefix}{indent}- ")
        elif tag == "tr":
            self._ensure_newlines(1)
            self._tr_has_cell_content.append(False)
            self._pending_cell_sep = False
        elif tag in ("td", "th"):
            if (
                self._tr_has_cell_content
                and self._tr_has_cell_content[-1]
                and self._ends_with_newlines() == 0
            ):
                self._pending_cell_sep = True
        elif tag == "a":
            href = (attrs_dict.get("href") or "").strip()
            self._link_stack.append((href, []))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        self.handle_starttag(tag_lower, attrs)
        if tag_lower not in _VOID_TAGS:
            self.handle_endtag(tag_lower)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in _VOID_TAGS:
            return

        # Find the closest matching open tag on the stack so unclosed inner tags
        # (very common in messy HTML emails) don't corrupt hidden/skip state.
        match_idx = -1
        for idx in range(len(self._tag_stack) - 1, -1, -1):
            if self._tag_stack[idx][0] == tag:
                match_idx = idx
                break
        if match_idx == -1:
            return

        # Pop from top down to match_idx, closing only structural tags that were
        # opened in a visible state.
        popped = self._tag_stack[match_idx:]
        del self._tag_stack[match_idx:]

        for popped_tag, _, _, emitted_open in reversed(popped):
            if emitted_open:
                self._close_structural_tag(popped_tag)

    def _close_structural_tag(self, tag: str) -> None:
        if tag == "a":
            self._flush_top_link()
        elif tag == "blockquote":
            self._blockquote_depth = max(0, self._blockquote_depth - 1)
            self._ensure_newlines(2)
        elif tag == "pre":
            self._pre_depth = max(0, self._pre_depth - 1)
            self._ensure_newlines(2)
        elif tag in _HEADING_TAGS or tag in _PARAGRAPH_TAGS:
            self._ensure_newlines(2)
        elif tag in ("ul", "ol"):
            self._list_depth = max(0, self._list_depth - 1)
            self._ensure_newlines(1)
        elif tag in _BLOCK_TAGS:
            self._ensure_newlines(1)
        elif tag == "li":
            self._ensure_newlines(1)
        elif tag == "tr":
            if self._tr_has_cell_content:
                has_content = self._tr_has_cell_content.pop()
                if has_content:
                    self._ensure_newlines(1)
            self._pending_cell_sep = False

    def _flush_top_link(self) -> None:
        if not self._link_stack:
            return
        href, captured = self._link_stack.pop()
        raw_inner = "".join(captured)
        link_text = raw_inner.strip()

        if not link_text:
            return

        # Preserve leading/trailing whitespace around inline link text.
        lead_ws = " " if raw_inner[:1].isspace() else ""
        trail_ws = " " if raw_inner[-1:].isspace() else ""
        tail = self._trailing_text()
        if not tail or tail.endswith(("\n", " ", "\t")):
            lead_ws = ""

        formatted = link_text
        if _is_meaningful_href(href):
            norm_text = _normalize_url_for_compare(link_text)
            norm_href = _normalize_url_for_compare(href)
            if norm_text != norm_href and href not in link_text:
                formatted = f"{link_text} ({href})"

        self._emit_raw(f"{lead_ws}{formatted}{trail_ws}")

    def handle_data(self, data: str) -> None:
        if not data:
            return
        if self._in_skip:
            return
        if self._in_hidden:
            self._check_hidden_text(data)
            return
        self._emit_visible_text(data)

    def handle_comment(self, data: str) -> None:
        # Ignore standard HTML comments and Outlook conditional comments.
        return

    def get_result(self) -> tuple[str, bool, int]:
        while self._link_stack:
            self._flush_top_link()
        raw = "".join(self._chunks)
        return _normalize_text(raw), self.hidden_stripped, self.zero_width_stripped


def _html_to_text_with_stats(html_str: str) -> tuple[str, bool, int]:
    """Convert HTML string to clean text, returning (text, hidden_stripped, zw_count)."""
    if not html_str:
        return "", False, 0
    # Strip bare Outlook downlevel conditional directives like <![if !mso]> / <![endif]>
    cleaned_html = re.sub(r"<!\[(?:if\b[^\]]*|endif)\]>", "", html_str, flags=re.IGNORECASE)
    parser = _EmailHTMLParser()
    parser.feed(cleaned_html)
    parser.close()
    return parser.get_result()


def html_to_text(html_str: str) -> tuple[str, bool]:
    """Convert messy HTML email content to clean readable text.

    Returns ``(text, hidden_stripped)``, where ``hidden_stripped`` is True if
    any hidden HTML element containing non-whitespace content was skipped.
    """
    text, hidden_stripped, _ = _html_to_text_with_stats(html_str)
    return text, hidden_stripped


def _get_field(raw_msg: Any, key: str, default: Any = None) -> Any:
    if isinstance(raw_msg, dict):
        return raw_msg.get(key, default)
    return getattr(raw_msg, key, default)


def _decode_header_value(raw_val: Any) -> str:
    if raw_val is None:
        return ""
    try:
        text = str(raw_val)
    except Exception:
        return ""
    if "=?" in text:
        try:
            parts = email.header.decode_header(text)
            decoded_parts: list[str] = []
            for chunk, charset in parts:
                if isinstance(chunk, bytes):
                    decoded_parts.append(
                        chunk.decode(charset or "utf-8", errors="replace")
                    )
                else:
                    decoded_parts.append(str(chunk))
            text = "".join(decoded_parts)
        except Exception:
            pass
    return re.sub(r"[\r\n]+", " ", text).strip()


def _normalize_address_list(value: Any) -> list[str]:
    """Normalize a list or header string of email addresses into list[str]."""
    if not value:
        return []
    raw_items: list[str] = []
    if isinstance(value, str):
        raw_items = [value]
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            if item is not None:
                s = str(item).strip()
                if s:
                    raw_items.append(s)
    else:
        s = str(value).strip()
        if s:
            raw_items = [s]

    if not raw_items:
        return []

    parsed = email.utils.getaddresses(raw_items)
    results: list[str] = []
    seen: set[str] = set()
    for name, addr in parsed:
        name = _decode_header_value(name)
        addr = addr.strip()
        if not addr and not name:
            continue
        formatted = email.utils.formataddr((name, addr)) if name and addr else (addr or name)
        key = formatted.lower()
        if key not in seen:
            seen.add(key)
            results.append(formatted)
    return results


def _extract_routed_headers(mime_msg: email.message.Message) -> list[str]:
    """Extract Delivered-To, X-Original-To, and Envelope-To recipient addresses."""
    values: list[str] = []
    for header_name in ("Delivered-To", "X-Original-To", "Envelope-To"):
        try:
            headers = mime_msg.get_all(header_name, [])
        except Exception:
            headers = []
        for h in headers:
            decoded = _decode_header_value(h)
            if decoded:
                values.append(decoded)
    return _normalize_address_list(values)


def _decode_part_text(part: email.message.Message) -> str:
    """Safely decode a text/* MIME part payload into a Python str."""
    try:
        payload = part.get_payload(decode=True)
    except Exception:
        payload = None

    if payload is None:
        raw_payload = part.get_payload()
        return raw_payload if isinstance(raw_payload, str) else ""

    if not isinstance(payload, (bytes, bytearray)):
        return str(payload)

    raw_bytes = bytes(payload)
    declared_charset = (part.get_content_charset() or "").strip()
    candidates: list[str] = []
    if declared_charset and declared_charset.lower() not in ("unknown-8bit", "x-unknown"):
        candidates.append(declared_charset)
    for fallback in ("utf-8", "cp1252"):
        if fallback not in [c.lower() for c in candidates]:
            candidates.append(fallback)

    for enc in candidates:
        try:
            return raw_bytes.decode(enc, errors="strict")
        except (LookupError, UnicodeDecodeError):
            continue

    return raw_bytes.decode("utf-8", errors="replace")


def _parse_mime_source(source: Any) -> email.message.Message | None:
    if not source:
        return None
    if isinstance(source, (bytes, bytearray)):
        try:
            return email.message_from_bytes(bytes(source), policy=email.policy.default)
        except Exception:
            return None
    if isinstance(source, str):
        if not source.strip():
            return None
        try:
            return email.message_from_string(source, policy=email.policy.default)
        except Exception:
            try:
                return email.message_from_bytes(
                    source.encode("utf-8", errors="replace"),
                    policy=email.policy.default,
                )
            except Exception:
                return None
    return None


def _looks_like_html_placeholder(plain_text: str) -> bool:
    if not plain_text:
        return True
    # Only treat as a placeholder if the plain text is fairly short/boilerplated.
    if len(plain_text) > 400:
        return False
    return any(pattern.search(plain_text) for pattern in _HTML_PLACEHOLDER_PATTERNS)


def _truncate_text(text: str, max_chars: int) -> tuple[str, bool]:
    if max_chars <= 0 or len(text) <= max_chars:
        return text, False
    marker_len = len(_TRUNCATION_MARKER)
    if max_chars <= marker_len:
        return text[:max_chars], True
    budget = max_chars - marker_len
    snippet = text[:budget].rstrip()
    return f"{snippet}{_TRUNCATION_MARKER}", True


def _format_date(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value).strip()


def extract_email(raw_msg: Any, max_chars: int = 12000) -> ExtractedEmail:
    """Parse, clean, and sanitize a raw email object or dict into ExtractedEmail."""
    msg_id = str(_get_field(raw_msg, "id", "") or "")
    rfc_message_id = str(_get_field(raw_msg, "message_id", "") or "").strip()
    account = str(_get_field(raw_msg, "account", "") or "")
    mailbox = str(_get_field(raw_msg, "mailbox", "") or "")
    subject = str(_get_field(raw_msg, "subject", "") or "").strip()
    sender = str(_get_field(raw_msg, "sender", "") or "").strip()
    to_list = _normalize_address_list(_get_field(raw_msg, "to", []))
    cc_list = _normalize_address_list(_get_field(raw_msg, "cc", []))
    matched_recipients = _normalize_address_list(
        _get_field(raw_msg, "matched_recipients", [])
    )
    date_str = (
        _format_date(_get_field(raw_msg, "date_received"))
        or _format_date(_get_field(raw_msg, "date_sent"))
        or _format_date(_get_field(raw_msg, "date"))
    )
    read_flag = bool(_get_field(raw_msg, "read", False))
    source = _get_field(raw_msg, "source", "")
    fallback_content = str(_get_field(raw_msg, "fallback_content", "") or "")

    delivered_to: list[str] = []
    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict[str, Any]] = []

    mime_msg = _parse_mime_source(source)
    if mime_msg is not None:
        delivered_to = _extract_routed_headers(mime_msg)

        if not subject:
            subject = _decode_header_value(mime_msg.get("Subject"))
        if not sender:
            sender = _decode_header_value(mime_msg.get("From"))
        if not rfc_message_id:
            rfc_message_id = _decode_header_value(mime_msg.get("Message-ID"))
        if not date_str:
            date_str = _decode_header_value(mime_msg.get("Date"))
        if not to_list:
            try:
                to_list = _normalize_address_list(mime_msg.get_all("To", []))
            except Exception:
                to_list = []
        if not cc_list:
            try:
                cc_list = _normalize_address_list(mime_msg.get_all("Cc", []))
            except Exception:
                cc_list = []

        for part in mime_msg.walk():
            if part.is_multipart():
                continue

            content_type = (part.get_content_type() or "application/octet-stream").lower()
            try:
                disposition = (part.get_content_disposition() or "").lower()
            except Exception:
                disposition = ""
            try:
                filename = part.get_filename()
            except Exception:
                filename = None
            if filename:
                filename = _decode_header_value(filename)

            is_attachment = disposition == "attachment" or (
                bool(filename) and content_type not in ("text/plain", "text/html")
            )
            if is_attachment:
                try:
                    raw_payload = part.get_payload(decode=True)
                    size_bytes = len(raw_payload) if isinstance(raw_payload, (bytes, bytearray)) else 0
                except Exception:
                    size_bytes = 0
                attachments.append(
                    {
                        "filename": filename or "unnamed",
                        "content_type": content_type,
                        "size_bytes": size_bytes,
                    }
                )
                continue

            if content_type == "text/plain":
                decoded = _decode_part_text(part)
                if decoded:
                    plain_parts.append(decoded)
            elif content_type == "text/html":
                decoded = _decode_part_text(part)
                if decoded:
                    html_parts.append(decoded)

    raw_plain = "\n\n".join(plain_parts)
    raw_html = "\n".join(html_parts)

    had_plain = bool(raw_plain.strip())
    had_html = bool(raw_html.strip())

    plain_clean = ""
    plain_zw_count = 0
    if had_plain:
        plain_no_zw, plain_zw_count = strip_zero_width(raw_plain)
        plain_clean = _normalize_text(plain_no_zw)

    html_clean = ""
    html_hidden_stripped = False
    html_zw_count = 0
    if had_html:
        html_clean, html_hidden_stripped, html_zw_count = _html_to_text_with_stats(raw_html)

    # Smart selection between text/plain, text/html, and Mail.app fallback.
    source_mime_type = "empty"
    chosen_text = ""
    hidden_stripped = False
    zw_count = 0

    if plain_clean and html_clean:
        use_html = (
            _looks_like_html_placeholder(plain_clean)
            or (len(plain_clean) < 40 and len(html_clean) > 120)
            or (len(html_clean) > 2 * len(plain_clean))
        )
        if use_html:
            source_mime_type = "text/html"
            chosen_text = html_clean
            hidden_stripped = html_hidden_stripped
            zw_count = html_zw_count
        else:
            source_mime_type = "text/plain"
            chosen_text = plain_clean
            hidden_stripped = False
            zw_count = plain_zw_count
    elif html_clean:
        source_mime_type = "text/html"
        chosen_text = html_clean
        hidden_stripped = html_hidden_stripped
        zw_count = html_zw_count
    elif plain_clean:
        source_mime_type = "text/plain"
        chosen_text = plain_clean
        hidden_stripped = False
        zw_count = plain_zw_count
    elif fallback_content.strip():
        fb_no_zw, fb_zw_count = strip_zero_width(fallback_content)
        chosen_text = _normalize_text(fb_no_zw)
        if chosen_text:
            source_mime_type = "mail_app_fallback"
            zw_count = fb_zw_count
    else:
        # Preserve hidden_stripped metadata if HTML existed but was entirely hidden.
        if had_html and html_hidden_stripped:
            source_mime_type = "text/html"
            hidden_stripped = True
            zw_count = html_zw_count

    original_length = len(chosen_text)
    final_content, truncated = _truncate_text(chosen_text, max_chars)

    content_extraction = {
        "source_mime_type": source_mime_type,
        "had_html": had_html,
        "had_plain_text": had_plain,
        "hidden_html_stripped": hidden_stripped,
        "zero_width_chars_stripped": zw_count,
        "original_length": original_length,
        "returned_length": len(final_content),
        "truncated": truncated,
    }

    return ExtractedEmail(
        id=msg_id,
        message_id=rfc_message_id,
        account=account,
        mailbox=mailbox,
        date=date_str,
        sender=sender,
        to=to_list,
        cc=cc_list,
        delivered_to=delivered_to,
        matched_recipients=matched_recipients,
        subject=subject,
        read=read_flag,
        email_content=final_content,
        content_extraction=content_extraction,
        attachments=attachments,
    )
