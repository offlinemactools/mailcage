"""Fast macOS Mail.app email fetcher using JXA (osascript) with Python stdlib only."""

from __future__ import annotations

from dataclasses import dataclass
import json
import subprocess
from typing import Any, Dict, List, Optional


class MailFetchError(RuntimeError):
    """Base error raised when querying macOS Mail.app fails."""


class MailPermissionError(MailFetchError):
    """Raised when macOS Automation permission to control Mail.app is denied."""


class MailTimeoutError(MailFetchError):
    """Raised when an osascript query to Mail.app times out."""


@dataclass
class RawMailMessage:
    """Raw message metadata and RFC 2822 MIME source fetched from macOS Mail.app."""

    id: str
    message_id: str
    account: str
    mailbox: str
    subject: str
    sender: str
    to: list[str]
    cc: list[str]
    date_received: str
    date_sent: str
    read: bool
    source: str
    fallback_content: str
    matched_recipients: list[str]


_EXCLUDED_MAILBOX_NAMES = (
    "trash",
    "deleted messages",
    "deleted items",
    "bin",
    "junk",
    "spam",
    "junk e-mail",
    "bulk mail",
)

_JXA_LIST_ACCOUNTS = r"""
function collectMailboxes(container, prefix) {
  let mbs = [];
  try {
    mbs = container.mailboxes();
  } catch (e) {
    return [];
  }
  const out = [];
  for (let i = 0; i < mbs.length; i++) {
    const mb = mbs[i];
    let name = "";
    try {
      name = String(mb.name());
    } catch (e) {
      continue;
    }
    const path = prefix ? (prefix + "/" + name) : name;
    let count = 0;
    try {
      count = mb.messages.length;
    } catch (e) {
      count = 0;
    }
    out.push({ name: name, path: path, message_count: count });
    const children = collectMailboxes(mb, path);
    for (let j = 0; j < children.length; j++) {
      out.push(children[j]);
    }
  }
  return out;
}

function run(argv) {
  const Mail = Application("Mail");
  const accounts = Mail.accounts();
  const out = [];
  for (let i = 0; i < accounts.length; i++) {
    const acc = accounts[i];
    let name = "";
    let id = "";
    let emails = [];
    try { name = String(acc.name()); } catch (e) {}
    try { id = String(acc.id()); } catch (e) {}
    try {
      const rawEmails = acc.emailAddresses();
      if (Array.isArray(rawEmails)) {
        emails = rawEmails.map(function (e) { return String(e); });
      }
    } catch (e) {}
    out.push({
      name: name,
      id: id,
      emails: emails,
      mailboxes: collectMailboxes(acc, "")
    });
  }
  return JSON.stringify(out);
}
"""

_JXA_FETCH_EMAILS = r"""
const EMAIL_RE = /[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+/gi;
const RECIPIENT_HEADERS = [
  "to",
  "cc",
  "delivered-to",
  "x-original-to",
  "x-forwarded-to",
  "envelope-to",
  "apparently-to"
];

function collectMailboxes(container, prefix) {
  let mbs = [];
  try {
    mbs = container.mailboxes();
  } catch (e) {
    return [];
  }
  const out = [];
  for (let i = 0; i < mbs.length; i++) {
    const mb = mbs[i];
    let name = "";
    try {
      name = String(mb.name());
    } catch (e) {
      continue;
    }
    const path = prefix ? (prefix + "/" + name) : name;
    out.push({ ref: mb, name: name, path: path });
    const children = collectMailboxes(mb, path);
    for (let j = 0; j < children.length; j++) {
      out.push(children[j]);
    }
  }
  return out;
}

function unfoldHeaders(raw) {
  const map = {};
  if (!raw) return map;
  const lines = String(raw).split(/\r?\n/);
  let curKey = null;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line === "") break;
    if (/^[ \t]/.test(line) && curKey !== null) {
      const arr = map[curKey];
      arr[arr.length - 1] += " " + line.trim();
    } else {
      const idx = line.indexOf(":");
      if (idx > 0) {
        curKey = line.slice(0, idx).trim().toLowerCase();
        const val = line.slice(idx + 1).trim();
        if (!map[curKey]) map[curKey] = [];
        map[curKey].push(val);
      } else {
        curKey = null;
      }
    }
  }
  return map;
}

function extractEmails(text) {
  if (!text) return [];
  const matches = String(text).match(EMAIL_RE);
  return matches ? matches : [];
}

function matchesToSpec(addr, spec) {
  if (!spec) return true;
  const a = String(addr || "").trim().toLowerCase();
  if (!a) return false;
  if (spec.mode === "email") {
    return a === spec.value;
  }
  return a.endsWith("@" + spec.value);
}

function matchesSenderSpec(rawFrom, spec) {
  if (!spec) return true;
  const s = String(rawFrom || "").trim().toLowerCase();
  if (!s) return false;
  if (spec.mode === "substring") {
    return s.indexOf(spec.value) !== -1;
  }
  const addrs = extractEmails(s);
  if (addrs.length === 0) {
    return s.indexOf(spec.value) !== -1;
  }
  for (let i = 0; i < addrs.length; i++) {
    const al = addrs[i].toLowerCase();
    if (spec.mode === "email") {
      if (al === spec.value) return true;
    } else if (spec.mode === "domain") {
      if (al.endsWith("@" + spec.value) || al.endsWith("." + spec.value)) {
        return true;
      }
    }
  }
  return false;
}

function dedupeLower(list) {
  const seen = {};
  const out = [];
  for (let i = 0; i < list.length; i++) {
    const raw = String(list[i] || "").trim();
    if (!raw) continue;
    const low = raw.toLowerCase();
    if (!seen[low]) {
      seen[low] = true;
      out.push(low);
    }
  }
  return out;
}

function safeRecipientAddresses(recipientCollection) {
  try {
    const addrs = recipientCollection.address();
    if (Array.isArray(addrs)) {
      return addrs.map(function (a) { return String(a || "").trim(); }).filter(Boolean);
    }
  } catch (e) {}
  return [];
}

function safeIsoDate(dateObj) {
  try {
    if (dateObj && typeof dateObj.toISOString === "function") {
      return dateObj.toISOString();
    }
  } catch (e) {}
  return "";
}

function mailboxPriority(nameLower) {
  if (nameLower === "inbox") return 0;
  if (nameLower === "all mail" || nameLower === "archive") return 2;
  return 1;
}

function run(argv) {
  const cfg = JSON.parse(argv[0]);
  const Mail = Application("Mail");
  const excludedSet = {};
  for (let i = 0; i < cfg.excluded_mailboxes.length; i++) {
    excludedSet[cfg.excluded_mailboxes[i]] = true;
  }

  const accountFilter = cfg.account ? String(cfg.account).trim().toLowerCase() : null;
  const mailboxFilter = cfg.mailbox ? String(cfg.mailbox).trim().toLowerCase() : null;
  const allMailboxes = Boolean(cfg.all_mailboxes);
  const limit = Number(cfg.limit);
  const scanLimit = Number(cfg.scan_limit);
  const toSpec = cfg.to_spec || null;
  const senderSpec = cfg.sender_spec || null;
  const cutoffMs = (cfg.cutoff_ms !== null && cfg.cutoff_ms !== undefined) ? Number(cfg.cutoff_ms) : null;

  const accounts = Mail.accounts();
  const results = [];

  for (let ai = 0; ai < accounts.length; ai++) {
    const acc = accounts[ai];
    let accName = "";
    let accEmails = [];
    try { accName = String(acc.name()); } catch (e) { continue; }
    try {
      const rawEmails = acc.emailAddresses();
      if (Array.isArray(rawEmails)) {
        accEmails = rawEmails.map(function (e) { return String(e).toLowerCase(); });
      }
    } catch (e) {}

    if (accountFilter) {
      const nameHit = accName.toLowerCase().indexOf(accountFilter) !== -1;
      let emailHit = false;
      for (let ei = 0; ei < accEmails.length; ei++) {
        if (accEmails[ei].indexOf(accountFilter) !== -1) {
          emailHit = true;
          break;
        }
      }
      if (!nameHit && !emailHit) continue;
    }

    const allMbs = collectMailboxes(acc, "");
    const selectedMbs = [];
    for (let mi = 0; mi < allMbs.length; mi++) {
      const item = allMbs[mi];
      const nameLow = item.name.toLowerCase();
      const pathLow = item.path.toLowerCase();
      if (mailboxFilter) {
        if (nameLow === mailboxFilter || pathLow === mailboxFilter) {
          selectedMbs.push(item);
        }
      } else if (allMailboxes) {
        if (!excludedSet[nameLow]) {
          selectedMbs.push(item);
        }
      } else {
        if (nameLow === "inbox") {
          selectedMbs.push(item);
        }
      }
    }

    selectedMbs.sort(function (a, b) {
      return mailboxPriority(a.name.toLowerCase()) - mailboxPriority(b.name.toLowerCase());
    });

    const seenInAccount = {};

    for (let mi = 0; mi < selectedMbs.length; mi++) {
      const mbInfo = selectedMbs[mi];
      const mb = mbInfo.ref;

      let ids = [];
      try {
        ids = mb.messages.id();
      } catch (e) {
        continue;
      }
      if (!Array.isArray(ids) || ids.length === 0) continue;

      const maxScan = Math.min(ids.length, scanLimit);
      let mbMatches = 0;
      let nearCutoff = false;
      let consecutiveOld = 0;

      for (let idx = 0; idx < maxScan && mbMatches < limit; idx++) {
        const msgIdNum = ids[idx];
        const seenKey = String(msgIdNum);
        if (seenInAccount[seenKey]) continue;
        seenInAccount[seenKey] = true;

        const m = mb.messages.byId(msgIdNum);

        let dateRecObj = null;
        let dateRecMs = null;

        // Periodic / near-cutoff early termination when since_days is active.
        if (cutoffMs !== null && (nearCutoff || (idx > 0 && idx % 10 === 0))) {
          try {
            dateRecObj = m.dateReceived();
            dateRecMs = dateRecObj.getTime();
          } catch (e) {
            dateRecObj = null;
            dateRecMs = null;
          }
          if (dateRecMs !== null) {
            if (dateRecMs < cutoffMs) {
              nearCutoff = true;
              consecutiveOld++;
              if (consecutiveOld >= 3) break;
              continue;
            } else {
              consecutiveOld = 0;
            }
          }
        }

        let matchedRecipients = [];
        let preloadedTo = null;
        let preloadedCc = null;
        let preloadedSender = null;
        let hdrs = null;
        let hMap = null;

        if (toSpec || senderSpec) {
          try {
            hdrs = String(m.allHeaders() || "");
          } catch (e) {
            hdrs = "";
          }

          if (toSpec) {
            if (hdrs) {
              if (hdrs.toLowerCase().indexOf(toSpec.needle) === -1) {
                continue;
              }
              hMap = unfoldHeaders(hdrs);
              const headerMatches = [];
              for (let hi = 0; hi < RECIPIENT_HEADERS.length; hi++) {
                const vals = hMap[RECIPIENT_HEADERS[hi]];
                if (!vals) continue;
                for (let vi = 0; vi < vals.length; vi++) {
                  const addrs = extractEmails(vals[vi]);
                  for (let ai2 = 0; ai2 < addrs.length; ai2++) {
                    if (matchesToSpec(addrs[ai2], toSpec)) {
                      headerMatches.push(addrs[ai2]);
                    }
                  }
                }
              }
              if (headerMatches.length > 0) {
                matchedRecipients = dedupeLower(headerMatches);
              } else {
                // Double-check Mail.app's parsed to/cc in case of RFC 2047 encoding;
                // also rejects false positives from Subject/Reply-To/Message-ID.
                preloadedTo = safeRecipientAddresses(m.toRecipients);
                preloadedCc = safeRecipientAddresses(m.ccRecipients);
                const rcptMatches = [];
                const combined = preloadedTo.concat(preloadedCc);
                for (let ri = 0; ri < combined.length; ri++) {
                  if (matchesToSpec(combined[ri], toSpec)) {
                    rcptMatches.push(combined[ri]);
                  }
                }
                if (rcptMatches.length === 0) continue;
                matchedRecipients = dedupeLower(rcptMatches);
              }
            } else {
              preloadedTo = safeRecipientAddresses(m.toRecipients);
              preloadedCc = safeRecipientAddresses(m.ccRecipients);
              const rcptMatches = [];
              const combined = preloadedTo.concat(preloadedCc);
              for (let ri = 0; ri < combined.length; ri++) {
                if (matchesToSpec(combined[ri], toSpec)) {
                  rcptMatches.push(combined[ri]);
                }
              }
              if (rcptMatches.length === 0) continue;
              matchedRecipients = dedupeLower(rcptMatches);
            }
          }

          if (senderSpec) {
            if (hdrs && !hMap) {
              hMap = unfoldHeaders(hdrs);
            }
            let senderMatched = false;
            if (hMap && hMap["from"] && hMap["from"].length > 0) {
              for (let fi = 0; fi < hMap["from"].length; fi++) {
                if (matchesSenderSpec(hMap["from"][fi], senderSpec)) {
                  senderMatched = true;
                  break;
                }
              }
            } else {
              try {
                preloadedSender = String(m.sender() || "");
              } catch (e) {
                preloadedSender = "";
              }
              senderMatched = matchesSenderSpec(preloadedSender, senderSpec);
            }
            if (!senderMatched) continue;
          }
        }

        // Authoritative date_received check for every matching candidate.
        if (dateRecObj === null) {
          try {
            dateRecObj = m.dateReceived();
            dateRecMs = dateRecObj.getTime();
          } catch (e) {
            dateRecObj = null;
            dateRecMs = null;
          }
        }
        if (cutoffMs !== null && dateRecMs !== null && dateRecMs < cutoffMs) {
          nearCutoff = true;
          consecutiveOld++;
          if (consecutiveOld >= 3) break;
          continue;
        }

        // Candidate matched all filters: fetch full message payload.
        let messageId = "";
        let subject = "";
        let sender = preloadedSender;
        let dateSentStr = "";
        let readStatus = false;
        let source = "";
        let fallbackContent = "";

        try { messageId = String(m.messageId() || ""); } catch (e) {}
        try { subject = String(m.subject() || ""); } catch (e) {}
        if (sender === null) {
          try { sender = String(m.sender() || ""); } catch (e) { sender = ""; }
        }
        if (preloadedTo === null) {
          preloadedTo = safeRecipientAddresses(m.toRecipients);
        }
        if (preloadedCc === null) {
          preloadedCc = safeRecipientAddresses(m.ccRecipients);
        }

        // Ensure matched_recipients includes any matching to/cc addresses cleanly.
        if (toSpec) {
          const allMatched = matchedRecipients.slice();
          const rcpts = preloadedTo.concat(preloadedCc);
          for (let ri = 0; ri < rcpts.length; ri++) {
            if (matchesToSpec(rcpts[ri], toSpec)) {
              allMatched.push(rcpts[ri]);
            }
          }
          matchedRecipients = dedupeLower(allMatched);
        }

        try { dateSentStr = safeIsoDate(m.dateSent()); } catch (e) {}
        try { readStatus = Boolean(m.readStatus()); } catch (e) {}
        try { source = String(m.source() || ""); } catch (e) { source = ""; }

        // Only call m.content() as fallback if source is empty; m.content() can
        // trigger a slow Mail.app WebKit render/timeout on some HTML emails.
        if (!source || source.trim().length === 0) {
          try { fallbackContent = String(m.content() || ""); } catch (e) { fallbackContent = ""; }
        }

        results.push({
          id: String(msgIdNum),
          message_id: messageId,
          account: accName,
          mailbox: mbInfo.path,
          subject: subject,
          sender: sender,
          to: preloadedTo,
          cc: preloadedCc,
          date_received: safeIsoDate(dateRecObj),
          date_sent: dateSentStr,
          read: readStatus,
          source: source,
          fallback_content: fallbackContent,
          matched_recipients: matchedRecipients
        });
        mbMatches++;
      }
    }
  }

  return JSON.stringify(results);
}
"""


def _parse_to_spec(to_target: Optional[str]) -> Optional[Dict[str, str]]:
    if to_target is None:
        return None
    cleaned = to_target.strip().strip("<>").strip().lower()
    if not cleaned:
        return None
    at_idx = cleaned.find("@")
    if at_idx > 0:
        return {"mode": "email", "value": cleaned, "needle": cleaned}
    domain = cleaned.lstrip("@").strip()
    if not domain:
        return None
    return {"mode": "domain", "value": domain, "needle": "@" + domain}


def _parse_sender_spec(sender_filter: Optional[str]) -> Optional[Dict[str, str]]:
    if sender_filter is None:
        return None
    cleaned = sender_filter.strip().strip("<>").strip().lower()
    if not cleaned:
        return None
    at_idx = cleaned.find("@")
    if at_idx > 0:
        return {"mode": "email", "value": cleaned}
    if cleaned.startswith("@"):
        domain = cleaned.lstrip("@").strip()
        if not domain:
            return None
        return {"mode": "domain", "value": domain}
    if "." in cleaned and " " not in cleaned:
        return {"mode": "domain", "value": cleaned}
    return {"mode": "substring", "value": cleaned}


def _run_jxa(script: str, payload: Optional[Dict[str, Any]], timeout_seconds: int) -> Any:
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")

    cmd = ["osascript", "-l", "JavaScript", "-"]
    if payload is not None:
        cmd.append(json.dumps(payload))

    try:
        proc = subprocess.run(
            cmd,
            input=script,
            text=True,
            capture_output=True,
            timeout=timeout_seconds,
        )
    except FileNotFoundError as exc:
        raise MailFetchError(
            "osascript not found; mailcage requires macOS with Mail.app."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise MailTimeoutError(
            f"Mail.app query timed out after {timeout_seconds}s. "
            "Try reducing scan_limit, adding since_days, or narrowing account/mailbox."
        ) from exc

    if proc.returncode != 0:
        stderr = (proc.stderr or "").strip()
        lower = stderr.lower()
        if (
            "-1743" in stderr
            or "not authorized to send apple events" in lower
            or "not permitted to send apple events" in lower
        ):
            raise MailPermissionError(
                "macOS Automation permission denied for Mail.app. "
                "Enable access in System Settings > Privacy & Security > Automation "
                f"for your terminal/runner. Raw error: {stderr}"
            )
        if "-1712" in stderr or "appleevent timed out" in lower:
            raise MailTimeoutError(
                f"Mail.app AppleEvent timed out. Try reducing scan_limit or narrowing "
                f"account/mailbox. Raw error: {stderr}"
            )
        raise MailFetchError(
            f"osascript failed (exit {proc.returncode}): {stderr or 'unknown error'}"
        )

    stdout = (proc.stdout or "").strip()
    if not stdout:
        return []
    try:
        return json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise MailFetchError(
            f"Failed to parse JSON output from Mail.app JXA script: {exc}"
        ) from exc


def list_accounts_and_mailboxes(timeout_seconds: int = 30) -> list[dict]:
    """Return all Mail.app accounts along with their mailboxes and message counts."""
    data = _run_jxa(_JXA_LIST_ACCOUNTS, None, timeout_seconds=timeout_seconds)
    if not isinstance(data, list):
        raise MailFetchError("Unexpected response shape when listing Mail.app accounts.")
    return data


def fetch_emails(
    to_target: Optional[str] = None,
    sender_filter: Optional[str] = None,
    account: Optional[str] = None,
    mailbox: Optional[str] = None,
    all_mailboxes: bool = False,
    limit: int = 10,
    scan_limit: int = 300,
    since_days: Optional[int] = None,
    timeout_seconds: int = 60,
) -> list[RawMailMessage]:
    """Fetch matching emails from macOS Mail.app sorted newest-first.

    Args:
        to_target: Exact email address (e.g. ``support@example.com``) or domain
            (e.g. ``example.com`` or ``@example.com``) matched case-insensitively
            against To/Cc and forwarded envelope headers (Delivered-To, X-Original-To, etc.).
        sender_filter: Optional case-insensitive filter on sender email, domain, or substring.
        account: Optional case-insensitive substring filter on account name or email address.
        mailbox: Optional exact (case-insensitive) mailbox name or path (e.g. ``INBOX``,
            ``All Mail``, ``Spam``). Defaults to ``INBOX`` across matching accounts unless
            ``all_mailboxes=True``.
        all_mailboxes: When True (and ``mailbox`` is None), searches all non-Trash/Junk
            mailboxes across matching accounts, deduplicating overlapping Gmail views.
        limit: Maximum number of matching emails to return.
        scan_limit: Maximum number of most recent messages per mailbox to inspect.
        since_days: Optional cutoff in days (messages received older than this are excluded).
        timeout_seconds: Subprocess timeout in seconds for the osascript call.

    Returns:
        List of ``RawMailMessage`` objects ordered by ``date_received`` descending.
    """
    if limit < 0:
        raise ValueError("limit must be non-negative")
    if scan_limit < 0:
        raise ValueError("scan_limit must be non-negative")
    if since_days is not None and since_days < 0:
        raise ValueError("since_days must be non-negative")
    if limit == 0 or scan_limit == 0:
        return []

    cutoff_ms: Optional[int] = None
    if since_days is not None:
        import time

        cutoff_ms = int((time.time() - since_days * 86400) * 1000)

    payload: Dict[str, Any] = {
        "to_spec": _parse_to_spec(to_target),
        "sender_spec": _parse_sender_spec(sender_filter),
        "account": account.strip() if account and account.strip() else None,
        "mailbox": mailbox.strip() if mailbox and mailbox.strip() else None,
        "all_mailboxes": bool(all_mailboxes),
        "limit": int(limit),
        "scan_limit": int(scan_limit),
        "cutoff_ms": cutoff_ms,
        "excluded_mailboxes": list(_EXCLUDED_MAILBOX_NAMES),
    }

    raw_items = _run_jxa(_JXA_FETCH_EMAILS, payload, timeout_seconds=timeout_seconds)
    if not isinstance(raw_items, list):
        raise MailFetchError("Unexpected response shape when fetching Mail.app emails.")

    messages: List[RawMailMessage] = []
    seen: set[tuple[str, str]] = set()
    for item in raw_items:
        key = (str(item.get("account", "")), str(item.get("id", "")))
        if key in seen:
            continue
        seen.add(key)
        messages.append(
            RawMailMessage(
                id=str(item.get("id", "")),
                message_id=str(item.get("message_id", "")),
                account=str(item.get("account", "")),
                mailbox=str(item.get("mailbox", "")),
                subject=str(item.get("subject", "")),
                sender=str(item.get("sender", "")),
                to=[str(x) for x in (item.get("to") or [])],
                cc=[str(x) for x in (item.get("cc") or [])],
                date_received=str(item.get("date_received", "")),
                date_sent=str(item.get("date_sent", "")),
                read=bool(item.get("read", False)),
                source=str(item.get("source", "")),
                fallback_content=str(item.get("fallback_content", "")),
                matched_recipients=[str(x) for x in (item.get("matched_recipients") or [])],
            )
        )

    messages.sort(key=lambda msg: msg.date_received, reverse=True)
    return messages[:limit]
