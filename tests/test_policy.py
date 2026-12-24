from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from email.message import EmailMessage
from pathlib import Path
from typing import Any

# Ensure repo root is importable regardless of working directory when running unittest.
_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from mailcage.bridge import BridgeClient, BridgeError, BridgeServer
from mailcage.policy import (
    Policy,
    PolicyError,
    extract_addresses,
    init_policy,
    is_message_allowed,
    load_policy,
    match_rule,
    save_policy,
    validate_query,
)


class TestMatchRule(unittest.TestCase):
    def test_exact_email_rule(self) -> None:
        rule = "support@example.com"
        self.assertTrue(match_rule("support@example.com", rule))
        self.assertTrue(match_rule("  SUPPORT@Example.COM ", rule))
        self.assertTrue(match_rule("Support <support@example.com>", rule))
        self.assertFalse(match_rule("billing@example.com", rule))
        self.assertFalse(match_rule("example.com", rule))
        self.assertFalse(match_rule("support@sub.example.com", rule))

    def test_domain_rule_variants_and_spoofing_rejection(self) -> None:
        for rule in ("example.com", "@example.com", "*@example.com"):
            with self.subTest(rule=rule):
                self.assertTrue(match_rule("support@example.com", rule))
                self.assertTrue(match_rule("ANY@EXAMPLE.COM", rule))
                self.assertTrue(match_rule("example.com", rule))
                self.assertTrue(match_rule("@example.com", rule))
                self.assertTrue(match_rule("*@example.com", rule))
                # Suffix spoofing and subdomains MUST NOT match domain rules.
                self.assertFalse(match_rule("support@evil-example.com", rule))
                self.assertFalse(match_rule("evil-example.com", rule))
                self.assertFalse(match_rule("support@evilexample.com", rule))
                self.assertFalse(match_rule("support@sub.example.com", rule))
                self.assertFalse(match_rule("sub.example.com", rule))

    def test_subdomain_wildcard_rule(self) -> None:
        rule = "*.example.com"
        self.assertTrue(match_rule("user@a.example.com", rule))
        self.assertTrue(match_rule("user@a.b.example.com", rule))
        self.assertTrue(match_rule("a.example.com", rule))
        self.assertTrue(match_rule("A.B.Example.COM", rule))
        # Must NOT match apex domain, spoofed suffix, or leading dot.
        self.assertFalse(match_rule("user@example.com", rule))
        self.assertFalse(match_rule("example.com", rule))
        self.assertFalse(match_rule("user@evilexample.com", rule))
        self.assertFalse(match_rule("evilexample.com", rule))
        self.assertFalse(match_rule("user@.example.com", rule))

    def test_invalid_or_empty_rules_and_targets(self) -> None:
        self.assertFalse(match_rule("", "example.com"))
        self.assertFalse(match_rule("support@example.com", ""))
        self.assertFalse(match_rule("support@example.com", "*"))
        self.assertFalse(match_rule("support@example.com", "*@*"))
        self.assertFalse(match_rule("support@example.com", "*."))


class TestExtractAddresses(unittest.TestCase):
    def test_extract_addresses_parses_and_deduplicates(self) -> None:
        raw = [
            "Support Team <Support@Example.COM>, billing@example.com",
            '"Duplicate" <support@example.com>',
            "undisclosed-recipients:;",
            "",
        ]
        self.assertEqual(
            extract_addresses(raw),
            ["support@example.com", "billing@example.com"],
        )


class TestPolicyPersistenceAndValidation(unittest.TestCase):
    def test_missing_policy_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = Path(tmpdir) / "policy.json"
            with self.assertRaises(PolicyError) as ctx:
                load_policy(missing)
            self.assertEqual(ctx.exception.code, "POLICY_MISSING")

    def test_invalid_policy_json_raises_policy_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bad = Path(tmpdir) / "policy.json"
            bad.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(PolicyError) as ctx:
                load_policy(bad)
            self.assertEqual(ctx.exception.code, "POLICY_INVALID")

            bad.write_text(json.dumps({"version": 99}), encoding="utf-8")
            with self.assertRaises(PolicyError) as ctx2:
                load_policy(bad)
            self.assertEqual(ctx2.exception.code, "POLICY_INVALID")

    def test_init_and_save_policy_permissions_and_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = Path(tmpdir) / "cfg" / "policy.json"
            created = init_policy(
                policy_path,
                allow_to=["Example.COM", "support@example.com"],
            )
            self.assertEqual(created.default_action, "deny")
            self.assertEqual(
                created.allow_to,
                ["example.com", "support@example.com"],
            )
            self.assertEqual(stat.S_IMODE(policy_path.parent.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(policy_path.stat().st_mode), 0o644)

            loaded = load_policy(policy_path)
            self.assertEqual(loaded, created)

            with self.assertRaises(PolicyError) as ctx:
                init_policy(policy_path, allow_to=["other.example"], overwrite=False)
            self.assertEqual(ctx.exception.code, "POLICY_EXISTS")

            replaced = init_policy(
                policy_path, allow_to=["other.example"], overwrite=True
            )
            self.assertEqual(replaced.allow_to, ["other.example"])

    def test_default_deny_when_allow_to_empty(self) -> None:
        policy = Policy()
        with self.assertRaises(PolicyError) as ctx:
            validate_query(policy, "support@example.com", None, 10, 100, False)
        self.assertEqual(ctx.exception.code, "POLICY_DENIED")

        allowed, reason = is_message_allowed(
            policy,
            to_addrs=["support@example.com"],
            cc_addrs=[],
            delivered_to_addrs=[],
            matched_recipients=[],
            sender="customer@example.com",
        )
        self.assertFalse(allowed)
        self.assertEqual(reason, "recipient_not_whitelisted")

    def test_validate_query_requires_to_target(self) -> None:
        policy = Policy(allow_to=["example.com"])
        for missing_to in (None, "", "   "):
            with self.subTest(to=missing_to):
                with self.assertRaises(PolicyError) as ctx:
                    validate_query(policy, missing_to, None, 10, 100, False)
                self.assertEqual(ctx.exception.code, "POLICY_DENIED")

    def test_deny_to_overrides_allow_to(self) -> None:
        policy = Policy(
            allow_to=["example.com"],
            deny_to=["secret@example.com"],
        )
        # Querying the domain is allowed because non-denied addresses exist.
        validated = validate_query(policy, "example.com", None, 10, 100, False)
        self.assertEqual(validated["to"], "example.com")

        # Querying the explicitly denied address fails immediately.
        with self.assertRaises(PolicyError) as ctx:
            validate_query(policy, "secret@example.com", None, 10, 100, False)
        self.assertEqual(ctx.exception.code, "POLICY_DENIED")

        # Message-level check drops secret@example.com even if another allowed
        # recipient is also on the message (deny always wins!).
        allowed, reason = is_message_allowed(
            policy,
            to_addrs=["Support <support@example.com>"],
            cc_addrs=["Secret <secret@example.com>"],
            delivered_to_addrs=[],
            matched_recipients=["support@example.com"],
            sender="alice@example.com",
        )
        self.assertFalse(allowed)
        self.assertEqual(reason, "recipient_denied")

        # Allowed recipient without any denied recipient passes.
        allowed_ok, reason_ok = is_message_allowed(
            policy,
            to_addrs=["Support <support@example.com>"],
            cc_addrs=[],
            delivered_to_addrs=[],
            matched_recipients=[],
            sender="alice@example.com",
        )
        self.assertTrue(allowed_ok)
        self.assertEqual(reason_ok, "allowed")

    def test_domain_query_allowed_when_exact_email_in_domain_whitelisted(self) -> None:
        policy = Policy(allow_to=["support@example.com"])
        validated = validate_query(policy, "example.com", None, 5, 50, False)
        self.assertEqual(validated["to"], "example.com")

        # Per-message check still only permits support@example.com.
        ok, _ = is_message_allowed(
            policy,
            to_addrs=["support@example.com"],
            cc_addrs=[],
            delivered_to_addrs=[],
            matched_recipients=[],
            sender="user@example.com",
        )
        self.assertTrue(ok)

        blocked, reason = is_message_allowed(
            policy,
            to_addrs=["private@example.com"],
            cc_addrs=[],
            delivered_to_addrs=[],
            matched_recipients=[],
            sender="user@example.com",
        )
        self.assertFalse(blocked)
        self.assertEqual(reason, "recipient_not_whitelisted")

    def test_allow_from_and_deny_from_enforcement(self) -> None:
        policy = Policy(
            allow_to=["example.com"],
            allow_from=["stripe.com", "alerts@github.com"],
            deny_from=["blocked@stripe.com", "evil.example"],
        )

        # Query with denied sender is blocked upfront.
        with self.assertRaises(PolicyError) as ctx:
            validate_query(
                policy, "example.com", "blocked@stripe.com", 5, 50, False
            )
        self.assertEqual(ctx.exception.code, "POLICY_DENIED")

        # Allowed sender passes.
        ok, reason = is_message_allowed(
            policy,
            to_addrs=["billing@example.com"],
            cc_addrs=[],
            delivered_to_addrs=[],
            matched_recipients=[],
            sender="Stripe Receipts <receipts@stripe.com>",
        )
        self.assertTrue(ok)
        self.assertEqual(reason, "allowed")

        # Denied sender overrides allow_from domain.
        denied, reason = is_message_allowed(
            policy,
            to_addrs=["billing@example.com"],
            cc_addrs=[],
            delivered_to_addrs=[],
            matched_recipients=[],
            sender="Blocked <blocked@stripe.com>",
        )
        self.assertFalse(denied)
        self.assertEqual(reason, "sender_denied")

        # Non-whitelisted sender is rejected when allow_from is non-empty.
        not_listed, reason = is_message_allowed(
            policy,
            to_addrs=["billing@example.com"],
            cc_addrs=[],
            delivered_to_addrs=[],
            matched_recipients=[],
            sender="random@unknown.org",
        )
        self.assertFalse(not_listed)
        self.assertEqual(reason, "sender_not_whitelisted")

    def test_limits_and_all_mailboxes_enforcement(self) -> None:
        policy = Policy(
            allow_to=["example.com"],
            max_limit=10,
            max_scan_limit=150,
            allow_all_mailboxes=False,
        )

        # Clamps limit and scan_limit to policy maximums and floor of 1.
        clamped = validate_query(policy, "example.com", None, 999, 5000, False)
        self.assertEqual(clamped["limit"], 10)
        self.assertEqual(clamped["scan_limit"], 150)

        floored = validate_query(policy, "example.com", None, 0, -5, False)
        self.assertEqual(floored["limit"], 1)
        self.assertEqual(floored["scan_limit"], 1)

        # all_mailboxes rejected when policy disallows it.
        with self.assertRaises(PolicyError) as ctx:
            validate_query(policy, "example.com", None, 5, 50, True)
        self.assertEqual(ctx.exception.code, "POLICY_DENIED")

        # Allowed when allow_all_mailboxes is True.
        policy_all = Policy(
            allow_to=["example.com"],
            allow_all_mailboxes=True,
        )
        ok_all = validate_query(policy_all, "example.com", None, 5, 50, True)
        self.assertTrue(ok_all["all_mailboxes"])


class TestBridgeEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        # Short path in /tmp to stay well below macOS 104-byte AF_UNIX path limit.
        self._tmpdir = tempfile.TemporaryDirectory(prefix="am_", dir="/tmp")
        self.tmp_path = Path(self._tmpdir.name)
        self.sock_path = self.tmp_path / "b.sock"
        self.policy_path = self.tmp_path / "policy.json"

        policy = Policy(
            version=1,
            default_action="deny",
            allow_to=["example.com"],
            deny_to=["secret@example.com"],
            allow_from=[],
            deny_from=[],
            max_limit=25,
            max_scan_limit=500,
            allow_all_mailboxes=False,
        )
        save_policy(policy, self.policy_path)

        self.fetch_calls: list[dict[str, Any]] = []

        allowed_msg = EmailMessage()
        allowed_msg["Subject"] = "Welcome to ExampleApp"
        allowed_msg["From"] = "Customer <alice@example.com>"
        allowed_msg["To"] = "Support <support@example.com>"
        allowed_msg.set_content("View in browser")
        allowed_msg.add_alternative(
            "<html><body>"
            '<div style="display:none">HIDDEN INJECTION</div>'
            "<h1>Help Request</h1>"
            "<p>Please check my backup sync.</p>"
            "</body></html>",
            subtype="html",
        )

        denied_msg = EmailMessage()
        denied_msg["Subject"] = "Top Secret Credentials"
        denied_msg["From"] = "Admin <admin@example.com>"
        denied_msg["To"] = "Secret <secret@example.com>"
        denied_msg.set_content("SUPER_SECRET_TOKEN_DO_NOT_LEAK")

        self._mock_messages = [
            {
                "id": "1",
                "message_id": "<1@example.com>",
                "account": "Work",
                "mailbox": "INBOX",
                "date_received": "2026-12-24T06:00:00Z",
                "read": False,
                "source": allowed_msg.as_string(),
                "matched_recipients": ["support@example.com"],
            },
            {
                "id": "2",
                "message_id": "<2@example.com>",
                "account": "Work",
                "mailbox": "INBOX",
                "date_received": "2026-12-24T06:01:00Z",
                "read": False,
                "source": denied_msg.as_string(),
                "matched_recipients": ["secret@example.com"],
            },
        ]

        def mock_fetch(**kwargs: Any) -> list[dict[str, Any]]:
            self.fetch_calls.append(kwargs)
            return list(self._mock_messages)

        def mock_list() -> list[dict[str, Any]]:
            return [{"name": "Work", "mailboxes": ["INBOX", "Archive"]}]

        self.server = BridgeServer(
            socket_path=self.sock_path,
            policy_path=self.policy_path,
            fetch_fn=mock_fetch,
            list_fn=mock_list,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.client = BridgeClient(socket_path=self.sock_path, timeout=10.0)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5.0)
        self._tmpdir.cleanup()

    def test_socket_permissions_health_and_mailboxes(self) -> None:
        self.assertEqual(stat.S_IMODE(self.sock_path.stat().st_mode), 0o600)

        health = self.client.health()
        self.assertTrue(health["ok"])
        self.assertEqual(health["pid"], os.getpid())
        self.assertEqual(health["policy_path"], str(self.policy_path))
        self.assertTrue(health["policy_exists"])

        mb = self.client.list_mailboxes()
        self.assertTrue(mb["ok"])
        self.assertEqual(mb["accounts"], [{"name": "Work", "mailboxes": ["INBOX", "Archive"]}])

    def test_fetch_filters_denied_email_and_extracts_allowed_html(self) -> None:
        res = self.client.fetch({"to": "example.com", "limit": 5})
        self.assertTrue(res["ok"])
        self.assertEqual(len(self.fetch_calls), 1)
        self.assertEqual(res["filtered_by_policy"], 1)
        self.assertEqual(len(res["emails"]), 1)

        email_item = res["emails"][0]
        self.assertEqual(email_item["id"], "1")
        self.assertEqual(email_item["subject"], "Welcome to ExampleApp")
        self.assertIn("Help Request", email_item["email_content"])
        self.assertIn("Please check my backup sync.", email_item["email_content"])
        self.assertNotIn("HIDDEN INJECTION", email_item["email_content"])
        self.assertTrue(email_item["content_extraction"]["hidden_html_stripped"])

        # Ensure zero leakage of denied message anywhere in response payload.
        serialized = json.dumps(res)
        self.assertNotIn("SUPER_SECRET_TOKEN_DO_NOT_LEAK", serialized)
        self.assertNotIn("Top Secret Credentials", serialized)
        self.assertNotIn("secret@example.com", serialized)

    def test_disallowed_query_rejected_without_calling_fetch_fn(self) -> None:
        with self.assertRaises(BridgeError) as ctx:
            self.client.fetch({"to": "gmail.com", "limit": 5})
        self.assertEqual(ctx.exception.code, "POLICY_DENIED")
        self.assertEqual(len(self.fetch_calls), 0)

    def test_missing_policy_fails_closed_at_bridge(self) -> None:
        self.policy_path.unlink()
        with self.assertRaises(BridgeError) as ctx:
            self.client.fetch({"to": "example.com", "limit": 5})
        self.assertEqual(ctx.exception.code, "POLICY_MISSING")
        self.assertEqual(len(self.fetch_calls), 0)

    def test_unavailable_bridge_error(self) -> None:
        missing_sock = self.tmp_path / "does_not_exist.sock"
        client = BridgeClient(socket_path=missing_sock, timeout=2.0)
        with self.assertRaises(BridgeError) as ctx:
            client.health()
        self.assertEqual(ctx.exception.code, "BRIDGE_UNAVAILABLE")

    def test_unknown_action_and_limit_clamping_over_bridge(self) -> None:
        with self.assertRaises(BridgeError) as ctx:
            self.client._request({"action": "delete_everything"})
        self.assertEqual(ctx.exception.code, "UNKNOWN_ACTION")

        res = self.client.fetch({"to": "example.com", "limit": 999, "scan_limit": 9999})
        self.assertTrue(res["ok"])
        self.assertEqual(res["query"]["limit"], 25)
        self.assertEqual(res["query"]["scan_limit"], 500)


class TestHardenedLockdown(unittest.TestCase):
    def test_require_root_owned_rejects_user_owned_policy_and_symlinks(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("Must run as non-root to verify non-root rejection")

        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = Path(tmpdir) / "policy.json"
            init_policy(policy_path, allow_to=["example.com"])

            with self.assertRaises(PolicyError) as ctx:
                load_policy(policy_path, require_root_owned=True)
            self.assertEqual(ctx.exception.code, "POLICY_INSECURE")

            symlink_path = Path(tmpdir) / "link.json"
            symlink_path.symlink_to(policy_path)
            with self.assertRaises(PolicyError) as ctx2:
                load_policy(symlink_path, require_root_owned=True)
            self.assertEqual(ctx2.exception.code, "POLICY_INSECURE")

    def test_bridge_require_root_owned_fails_closed(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("Must run as non-root to verify non-root rejection")

        with tempfile.TemporaryDirectory(prefix="am_lock_", dir="/tmp") as tmpdir:
            tmp_path = Path(tmpdir)
            policy_path = tmp_path / "policy.json"
            sock_path = tmp_path / "bridge.sock"
            init_policy(policy_path, allow_to=["example.com"])

            called = []
            server = BridgeServer(
                socket_path=sock_path,
                policy_path=policy_path,
                fetch_fn=lambda **kw: called.append(kw) or [],
                require_root_owned=True,
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                client = BridgeClient(socket_path=sock_path, timeout=5.0)
                health = client.health()
                self.assertTrue(health["ok"])
                self.assertTrue(health["require_root_owned"])
                self.assertFalse(health["policy_valid"])
                self.assertIn("POLICY_INSECURE", health["policy_error"])

                with self.assertRaises(BridgeError) as ctx:
                    client.fetch({"to": "example.com", "limit": 5})
                self.assertEqual(ctx.exception.code, "POLICY_INSECURE")
                self.assertEqual(len(called), 0)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5.0)

    def test_agent_cli_is_read_only_with_no_override_flags(self) -> None:
        from mailcage import cli

        parser = cli.build_parser()
        # Agent CLI must reject policy mutation subcommands and override flags.
        for forbidden_argv in (
            ["policy", "allow-to", "gmail.com"],
            ["policy", "init", "--force"],
            ["--policy", "/tmp/evil.json", "fetch", "--to", "gmail.com"],
            ["fetch", "--to", "gmail.com", "--direct"],
            ["serve"],
        ):
            with self.subTest(argv=forbidden_argv):
                with self.assertRaises(SystemExit) as ctx:
                    parser.parse_args(forbidden_argv)
                self.assertNotEqual(ctx.exception.code, 0)

    def test_deny_to_forwarding_mailbox_allows_forwarded_business_mail(self) -> None:
        policy = Policy(
            allow_to=["example.com"],
            deny_to=["personal@gmail.com"],
        )
        # Forwarded via Cloudflare Email Routing: To is whitelisted domain,
        # Delivered-To is the denied personal forwarding mailbox -> ALLOWED.
        allowed, reason = is_message_allowed(
            policy,
            to_addrs=["support@example.com"],
            cc_addrs=[],
            delivered_to_addrs=["personal@gmail.com"],
            matched_recipients=["support@example.com"],
            sender="partner@example.com",
        )
        self.assertTrue(allowed)
        self.assertEqual(reason, "allowed")

        # Direct or CC to personal@gmail.com is still DENIED even if business address is on To.
        allowed_cc, reason_cc = is_message_allowed(
            policy,
            to_addrs=["support@example.com"],
            cc_addrs=["personal@gmail.com"],
            delivered_to_addrs=["personal@gmail.com"],
            matched_recipients=["support@example.com"],
            sender="partner@example.com",
        )
        self.assertFalse(allowed_cc)
        self.assertEqual(reason_cc, "recipient_denied")

        # BCC-only mail delivered to personal@gmail.com with no To/Cc is DENIED.
        allowed_bcc, reason_bcc = is_message_allowed(
            policy,
            to_addrs=[],
            cc_addrs=[],
            delivered_to_addrs=["personal@gmail.com"],
            matched_recipients=[],
            sender="partner@example.com",
        )
        self.assertFalse(allowed_bcc)
        self.assertEqual(reason_bcc, "recipient_denied")


if __name__ == "__main__":
    unittest.main()
