from __future__ import annotations

import dataclasses
import inspect
import json
import os
import signal
import socket
import socketserver
import threading
from pathlib import Path
from typing import Any, Callable, Optional

from mailcage import extractor, redactor
from mailcage.policy import (
    DEFAULT_POLICY_PATH,
    PolicyError,
    is_message_allowed,
    load_policy,
    validate_query,
)

DEFAULT_SOCKET_PATH = Path.home() / ".local" / "state" / "mailcage" / "bridge.sock"
MAX_REQUEST_BYTES = 65536


class BridgeError(Exception):
    """Error returned by or encountered while communicating with the bridge."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _default_fetch_fn(
    to_target: Optional[str] = None,
    sender_filter: Optional[str] = None,
    account: Optional[str] = None,
    mailbox: Optional[str] = None,
    all_mailboxes: bool = False,
    limit: int = 10,
    scan_limit: int = 300,
    since_days: Optional[int] = None,
) -> Any:
    from mailcage import fetcher

    return fetcher.fetch_emails(
        to_target=to_target,
        sender_filter=sender_filter,
        account=account,
        mailbox=mailbox,
        all_mailboxes=all_mailboxes,
        limit=limit,
        scan_limit=scan_limit,
        since_days=since_days,
    )


def _default_list_fn() -> Any:
    from mailcage import fetcher

    return fetcher.list_accounts_and_mailboxes()


def _coerce_int(value: Any, default: int, field_name: str, minimum: Optional[int] = None) -> int:
    if value is None:
        result = default
    elif isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Field {field_name!r} must be an integer.")
    else:
        result = value
    if minimum is not None and result < minimum:
        raise ValueError(f"Field {field_name!r} must be >= {minimum}.")
    return result


def _coerce_optional_str(value: Any, field_name: str) -> Optional[str]:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"Field {field_name!r} must be a string or null.")
    stripped = value.strip()
    return stripped if stripped else None


def _coerce_optional_int(value: Any, field_name: str, minimum: Optional[int] = None) -> Optional[int]:
    if value is None:
        return None
    return _coerce_int(value, default=0, field_name=field_name, minimum=minimum)


def _serialize_item(item: Any) -> Any:
    if dataclasses.is_dataclass(item) and not isinstance(item, type):
        return dataclasses.asdict(item)
    return item


def _call_fetch_fn(
    fetch_fn: Callable[..., Any],
    *,
    to_target: str,
    sender_filter: Optional[str],
    account: Optional[str],
    mailbox: Optional[str],
    all_mailboxes: bool,
    limit: int,
    scan_limit: int,
    since_days: Optional[int],
) -> list[Any]:
    """Invoke fetch_fn flexibly across compatible parameter naming conventions."""
    canonical: dict[str, Any] = {
        "to": to_target,
        "sender": sender_filter,
        "account": account,
        "mailbox": mailbox,
        "all_mailboxes": all_mailboxes,
        "limit": limit,
        "scan_limit": scan_limit,
        "since_days": since_days,
    }

    sig = inspect.signature(fetch_fn)
    params = sig.parameters
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    if has_var_kw:
        return list(fetch_fn(**canonical))

    alias_map: list[tuple[tuple[str, ...], Any]] = [
        (("to", "to_target", "to_filter", "recipient", "recipient_filter", "target"), to_target),
        (("sender", "sender_filter", "from_filter", "from_addr", "from_"), sender_filter),
        (("account",), account),
        (("mailbox",), mailbox),
        (("all_mailboxes",), all_mailboxes),
        (("limit",), limit),
        (("scan_limit",), scan_limit),
        (("since_days",), since_days),
    ]

    kwargs: dict[str, Any] = {}
    for names, val in alias_map:
        for name in names:
            if name in params:
                kwargs[name] = val
                break

    if not kwargs and len(params) == 1:
        only_name = next(iter(params))
        if only_name in ("query", "params", "request"):
            kwargs[only_name] = dict(canonical)

    return list(fetch_fn(**kwargs))


def _handle_request(
    req: Any,
    policy_path: Path,
    fetch_fn: Callable[..., Any],
    list_fn: Callable[[], Any],
    require_root_owned: bool = False,
) -> dict[str, Any]:
    if not isinstance(req, dict):
        return {
            "ok": False,
            "error_code": "INVALID_REQUEST",
            "error": "Request must be a JSON object.",
        }

    action = req.get("action")
    if action == "health":
        policy_locked = False
        policy_error = None
        try:
            load_policy(policy_path, require_root_owned=require_root_owned)
            policy_locked = True
        except PolicyError as exc:
            policy_error = f"{exc.code}: {exc.message}"
        return {
            "ok": True,
            "pid": os.getpid(),
            "policy_path": str(policy_path),
            "policy_exists": policy_path.is_file(),
            "require_root_owned": require_root_owned,
            "policy_valid": policy_locked,
            "policy_error": policy_error,
        }

    if action == "mailboxes":
        try:
            accounts = list_fn()
        except Exception as exc:
            return {
                "ok": False,
                "error_code": "MAIL_ERROR",
                "error": f"Failed to list mailboxes: {exc}",
            }
        serialized = [_serialize_item(a) for a in (accounts or [])]
        return {"ok": True, "accounts": serialized}

    if action == "fetch":
        try:
            policy = load_policy(policy_path, require_root_owned=require_root_owned)
        except PolicyError as exc:
            return {"ok": False, "error_code": exc.code, "error": str(exc)}

        try:
            to_target = _coerce_optional_str(req.get("to"), "to")
            sender_filter = _coerce_optional_str(req.get("from"), "from")
            account = _coerce_optional_str(req.get("account"), "account")
            mailbox = _coerce_optional_str(req.get("mailbox"), "mailbox")
            all_mailboxes_raw = req.get("all_mailboxes", False)
            if not isinstance(all_mailboxes_raw, bool):
                raise ValueError("Field 'all_mailboxes' must be a boolean.")
            unredacted_raw = req.get("unredacted", False)
            if not isinstance(unredacted_raw, bool):
                raise ValueError("Field 'unredacted' must be a boolean.")
            limit = _coerce_int(req.get("limit"), default=10, field_name="limit")
            scan_limit = _coerce_int(
                req.get("scan_limit"), default=300, field_name="scan_limit"
            )
            since_days = _coerce_optional_int(
                req.get("since_days"), field_name="since_days", minimum=1
            )
            max_chars = _coerce_int(
                req.get("max_chars"), default=12000, field_name="max_chars", minimum=1
            )
        except ValueError as exc:
            return {
                "ok": False,
                "error_code": "INVALID_REQUEST",
                "error": str(exc),
            }

        pii_cfg = policy.pii_redaction
        if unredacted_raw and pii_cfg.mode != "off" and not pii_cfg.allow_unredacted_flag:
            return {
                "ok": False,
                "error_code": "UNREDACTED_FORBIDDEN",
                "error": (
                    "Unredacted fetches (--unredacted) are disabled by policy "
                    "(pii_redaction.allow_unredacted_flag=false). "
                    "An admin must explicitly enable it via mailcage-admin set-pii ... --allow-unredacted."
                ),
            }

        try:
            validated = validate_query(
                policy=policy,
                to_target=to_target,
                sender_filter=sender_filter,
                limit=limit,
                scan_limit=scan_limit,
                all_mailboxes=all_mailboxes_raw,
            )
        except PolicyError as exc:
            return {"ok": False, "error_code": exc.code, "error": str(exc)}

        effective_limit: int = validated["limit"]
        effective_scan_limit: int = validated["scan_limit"]

        # Over-fetch slightly when post-extraction policy filtering might drop messages,
        # while capping final allowed results strictly to effective_limit.
        needs_headroom = bool(
            policy.deny_to
            or policy.deny_from
            or policy.allow_from
            or "@" not in validated["to"]
        )
        fetch_limit = (
            min(effective_limit * 3, policy.max_limit * 2)
            if needs_headroom
            else effective_limit
        )
        fetch_limit = max(1, min(fetch_limit, effective_scan_limit))

        try:
            raw_messages = _call_fetch_fn(
                fetch_fn,
                to_target=validated["to"],
                sender_filter=validated["from"],
                account=account,
                mailbox=mailbox,
                all_mailboxes=validated["all_mailboxes"],
                limit=fetch_limit,
                scan_limit=effective_scan_limit,
                since_days=since_days,
            )
        except Exception as exc:
            return {
                "ok": False,
                "error_code": "MAIL_ERROR",
                "error": f"Failed to fetch emails: {exc}",
            }

        allowed_emails: list[dict[str, Any]] = []
        filtered_by_policy = 0
        aggregate_redaction_counts: dict[str, int] = {}
        redaction_bypassed = bool(unredacted_raw and pii_cfg.mode != "off")
        redaction_applied = bool(pii_cfg.mode != "off" and not unredacted_raw)

        for raw_msg in raw_messages:
            extracted = extractor.extract_email(raw_msg, max_chars=max_chars)
            allowed, _reason = is_message_allowed(
                policy=policy,
                to_addrs=extracted.to,
                cc_addrs=extracted.cc,
                delivered_to_addrs=extracted.delivered_to,
                matched_recipients=extracted.matched_recipients,
                sender=extracted.sender,
            )
            if not allowed:
                filtered_by_policy += 1
                continue

            if len(allowed_emails) < effective_limit:
                redacted_email = redactor.redact_extracted_email(
                    extracted,
                    mode=pii_cfg.mode,
                    categories=pii_cfg.categories,
                    bypassed=redaction_bypassed,
                )
                for cat, cnt in redacted_email.redaction.get("counts", {}).items():
                    aggregate_redaction_counts[cat] = (
                        aggregate_redaction_counts.get(cat, 0) + int(cnt)
                    )
                allowed_emails.append(dataclasses.asdict(redacted_email))

        query_summary = {
            "to": validated["to"],
            "from": validated["from"],
            "account": account,
            "mailbox": mailbox,
            "all_mailboxes": validated["all_mailboxes"],
            "limit": effective_limit,
            "scan_limit": effective_scan_limit,
            "since_days": since_days,
            "max_chars": max_chars,
            "unredacted": unredacted_raw,
        }
        redaction_summary: dict[str, Any] = {
            "mode": pii_cfg.mode,
            "categories": list(pii_cfg.categories),
            "applied": redaction_applied,
            "bypassed": redaction_bypassed,
            "redaction_bypassed": redaction_bypassed,
            "allow_unredacted_flag": bool(pii_cfg.allow_unredacted_flag),
            "counts": aggregate_redaction_counts,
        }
        if redaction_bypassed:
            redaction_summary["warning"] = (
                "WARNING: PII redaction was bypassed via --unredacted. "
                "Raw sensitive values may be present in email content."
            )
        return {
            "ok": True,
            "query": query_summary,
            "filtered_by_policy": filtered_by_policy,
            "policy_wrapper_prompt": policy.wrapper_prompt or None,
            "redaction": redaction_summary,
            "emails": allowed_emails,
        }

    return {
        "ok": False,
        "error_code": "UNKNOWN_ACTION",
        "error": f"Unknown action: {action!r}.",
    }


class _BridgeRequestHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(30.0)
        raw_line = self.rfile.readline(MAX_REQUEST_BYTES + 1)
        if not raw_line:
            return

        if len(raw_line) > MAX_REQUEST_BYTES:
            response = {
                "ok": False,
                "error_code": "REQUEST_TOO_LARGE",
                "error": f"Request exceeds maximum size of {MAX_REQUEST_BYTES} bytes.",
            }
        else:
            try:
                req = json.loads(raw_line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                response = {
                    "ok": False,
                    "error_code": "INVALID_REQUEST",
                    "error": f"Malformed JSON request: {exc}",
                }
            else:
                server: BridgeServer = self.server  # type: ignore[assignment]
                response = _handle_request(
                    req=req,
                    policy_path=server.policy_path,
                    fetch_fn=server.fetch_fn,
                    list_fn=server.list_fn,
                    require_root_owned=server.require_root_owned,
                )

        payload = (json.dumps(response, ensure_ascii=False) + "\n").encode("utf-8")
        self.wfile.write(payload)
        self.wfile.flush()


class BridgeServer(socketserver.ThreadingUnixStreamServer):
    """Threaded Unix domain socket server enforcing policy and Mail.app isolation."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        socket_path: Path = DEFAULT_SOCKET_PATH,
        policy_path: Path = DEFAULT_POLICY_PATH,
        fetch_fn: Optional[Callable[..., Any]] = None,
        list_fn: Optional[Callable[[], Any]] = None,
        require_root_owned: bool = False,
    ) -> None:
        self.socket_path = Path(socket_path)
        self.policy_path = Path(policy_path)
        self.require_root_owned = bool(require_root_owned)
        self.fetch_fn: Callable[..., Any] = (
            fetch_fn if fetch_fn is not None else _default_fetch_fn
        )
        self.list_fn: Callable[[], Any] = (
            list_fn if list_fn is not None else _default_list_fn
        )

        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.socket_path.parent, 0o700)

        if os.path.lexists(self.socket_path):
            self.socket_path.unlink()

        super().__init__(str(self.socket_path), _BridgeRequestHandler)
        os.chmod(self.socket_path, 0o600)

    def server_close(self) -> None:
        try:
            super().server_close()
        finally:
            try:
                if os.path.lexists(self.socket_path):
                    self.socket_path.unlink()
            except OSError:
                pass


def run_bridge_server(
    socket_path: Path = DEFAULT_SOCKET_PATH,
    policy_path: Path = DEFAULT_POLICY_PATH,
    fetch_fn: Optional[Callable[..., Any]] = None,
    list_fn: Optional[Callable[[], Any]] = None,
    require_root_owned: bool = False,
) -> None:
    """Start the Unix socket bridge server and block until SIGTERM/SIGINT."""
    server = BridgeServer(
        socket_path=socket_path,
        policy_path=policy_path,
        fetch_fn=fetch_fn,
        list_fn=list_fn,
        require_root_owned=require_root_owned,
    )

    is_main = threading.current_thread() is threading.main_thread()
    prev_sigterm = None
    prev_sigint = None

    if is_main:
        def _request_shutdown(_signum: int, _frame: Any) -> None:
            threading.Thread(target=server.shutdown, daemon=True).start()

        prev_sigterm = signal.signal(signal.SIGTERM, _request_shutdown)
        prev_sigint = signal.signal(signal.SIGINT, _request_shutdown)

    try:
        server.serve_forever()
    finally:
        if is_main:
            if prev_sigterm is not None:
                signal.signal(signal.SIGTERM, prev_sigterm)
            if prev_sigint is not None:
                signal.signal(signal.SIGINT, prev_sigint)
        server.server_close()


class BridgeClient:
    """Client for talking to the local MailCageHelper Unix domain socket bridge."""

    def __init__(
        self,
        socket_path: Path = DEFAULT_SOCKET_PATH,
        timeout: float = 90.0,
    ) -> None:
        self.socket_path = Path(socket_path)
        self.timeout = float(timeout)

    def _request(self, payload: dict[str, Any]) -> dict[str, Any]:
        encoded = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        if len(encoded) > MAX_REQUEST_BYTES:
            raise BridgeError(
                "INVALID_REQUEST",
                f"Request exceeds maximum size of {MAX_REQUEST_BYTES} bytes.",
            )

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            try:
                sock.connect(str(self.socket_path))
            except (FileNotFoundError, ConnectionRefusedError, PermissionError, OSError) as exc:
                raise BridgeError(
                    "BRIDGE_UNAVAILABLE",
                    f"MailCageHelper bridge is unavailable at {self.socket_path} ({exc}). "
                    "Ensure MailCageHelper.app is installed and running (run 'mailcage doctor').",
                ) from exc

            try:
                sock.sendall(encoded)
                chunks: list[bytes] = []
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    if b"\n" in chunk:
                        break
            except socket.timeout as exc:
                raise BridgeError(
                    "BRIDGE_TIMEOUT",
                    f"Timed out waiting for MailCageHelper bridge after {self.timeout:.1f}s.",
                ) from exc
            except OSError as exc:
                raise BridgeError(
                    "BRIDGE_UNAVAILABLE",
                    f"Connection to MailCageHelper bridge failed: {exc}",
                ) from exc
        finally:
            sock.close()

        raw_response = b"".join(chunks).split(b"\n", 1)[0]
        if not raw_response:
            raise BridgeError(
                "PROTOCOL_ERROR",
                "Empty response received from MailCageHelper bridge.",
            )

        try:
            response = json.loads(raw_response.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BridgeError(
                "PROTOCOL_ERROR",
                f"Invalid JSON response from MailCageHelper bridge: {exc}",
            ) from exc

        if not isinstance(response, dict):
            raise BridgeError(
                "PROTOCOL_ERROR",
                "Bridge response must be a JSON object.",
            )

        if not response.get("ok"):
            code = str(response.get("error_code") or "MAIL_ERROR")
            message = str(response.get("error") or "Unknown bridge error.")
            raise BridgeError(code, message)

        return response

    def health(self) -> dict[str, Any]:
        return self._request({"action": "health"})

    def list_mailboxes(self) -> dict[str, Any]:
        return self._request({"action": "mailboxes"})

    def fetch(self, params: dict[str, Any]) -> dict[str, Any]:
        request_payload = dict(params)
        request_payload["action"] = "fetch"
        return self._request(request_payload)
