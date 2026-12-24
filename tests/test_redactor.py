from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from email.message import EmailMessage
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mailcage import admin, cli
from mailcage.bridge import BridgeClient, BridgeError, BridgeServer
from mailcage.policy import (
    PiiRedactionPolicy,
    Policy,
    PolicyError,
    init_policy,
    load_policy,
    save_policy,
)
from mailcage.redactor import (
    STANDARD_PII_CATEGORIES,
    STRICT_PII_CATEGORIES,
    is_valid_iban,
    is_valid_luhn,
    redact_text,
)


class TestRedactorDetectorsAndPrecision(unittest.TestCase):
    def test_luhn_checksum_precision(self) -> None:
        # Standard test card numbers (valid Luhn)
        self.assertTrue(is_valid_luhn("4111111111111111"))
        self.assertTrue(is_valid_luhn("4242424242424242"))
        self.assertTrue(is_valid_luhn("378282246310005"))
        # Invalid Luhn, too short, degenerate all-zeros
        self.assertFalse(is_valid_luhn("4111111111111112"))
        self.assertFalse(is_valid_luhn("123456789012"))
        self.assertFalse(is_valid_luhn("0000000000000000"))

    def test_iban_mod97_precision(self) -> None:
        # Standard ISO 13616 valid test IBANs
        self.assertTrue(is_valid_iban("DE89 3704 0044 0532 0130 00"))
        self.assertTrue(is_valid_iban("GB82WEST12345698765432"))
        # Invalid check digits
        self.assertFalse(is_valid_iban("DE89 3704 0044 0532 0130 01"))
        self.assertFalse(is_valid_iban("GB00WEST12345698765432"))

    def test_standard_mode_redacts_pii_and_preserves_otps_and_non_pii(self) -> None:
        sample = (
            "Order #2026-88412901 confirmed at 2026-12-25 14:30:00.\n"
            "Your verification code is 482910 and backup OTP: 123-456.\n"
            "Card: 4111-1111-1111-1111 (repeated 4111 1111 1111 1111).\n"
            "Fake non-Luhn ref: 4111-1111-1111-1112.\n"
            "SSN: 123-45-6789.\n"
            "IBAN: DE89 3704 0044 0532 0130 00.\n"
            "Fake IBAN: DE89 3704 0044 0532 0130 01.\n"
            "API key: sk-proj-abcdefghijklmnopqrstuvwxyz123456\n"
            "GitHub token: ghp_1234567890abcdefghij1234567890abcd\n"
            "AWS key: AKIAIOSFODNN7EXAMPLE\n"
            "Auth: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abcdef123456\n"
            "Phone: +1 (415) 555-0199 or 415-555-0144.\n"
            "Contact: alice.customer@vendor.example\n"
            "Link: https://vendor.example/orders/4111111111111111\n"
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtoken\n-----END RSA PRIVATE KEY-----\n"
        )
        redacted, counts = redact_text(sample, STANDARD_PII_CATEGORIES)

        # Deterministic per-email card placeholder (same card -> _1 both times)
        self.assertIn("Card: [REDACTED_CARD_1] (repeated [REDACTED_CARD_1]).", redacted)
        self.assertNotIn("4111-1111-1111-1111", redacted)
        # Non-Luhn reference, order ID, timestamp, URL, and OTP codes preserved!
        self.assertIn("4111-1111-1111-1112", redacted)
        self.assertIn("Order #2026-88412901 confirmed at 2026-12-25 14:30:00.", redacted)
        self.assertIn("Your verification code is 482910 and backup OTP: 123-456.", redacted)
        self.assertIn("https://vendor.example/orders/4111111111111111", redacted)

        # SSN, valid IBAN, secrets, phones, body email all redacted; fake IBAN kept
        self.assertIn("SSN: [REDACTED_SSN_1].", redacted)
        self.assertIn("IBAN: [REDACTED_IBAN_1].", redacted)
        self.assertIn("Fake IBAN: DE89 3704 0044 0532 0130 01.", redacted)
        self.assertNotIn("sk-proj-abcdefghijklmnopqrstuvwxyz123456", redacted)
        self.assertNotIn("ghp_1234567890abcdefghij1234567890abcd", redacted)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", redacted)
        self.assertIn("Auth: Bearer [REDACTED_SECRET_", redacted)
        self.assertNotIn("MIIEowIBAAKCAQEAtoken", redacted)
        self.assertIn("Phone: [REDACTED_PHONE_1] or [REDACTED_PHONE_2].", redacted)
        self.assertIn("Contact: [REDACTED_EMAIL_1]", redacted)

        self.assertEqual(counts["card"], 2)
        self.assertEqual(counts["ssn"], 1)
        self.assertEqual(counts["iban"], 1)
        self.assertEqual(counts["secret"], 5)
        self.assertEqual(counts["phone"], 2)
        self.assertEqual(counts["email"], 1)
        self.assertNotIn("otp", counts)

    def test_strict_mode_redacts_otp_codes_near_context(self) -> None:
        sample = (
            "Your verification code is 482910.\n"
            "654321 is your login code for ExampleApp.\n"
            "OTP: 778-990\n"
            "Invoice year 2026 total $49.00.\n"
        )
        redacted, counts = redact_text(sample, STRICT_PII_CATEGORIES)
        self.assertIn("Your verification code is [REDACTED_OTP_1].", redacted)
        self.assertIn("[REDACTED_OTP_2] is your login code for ExampleApp.", redacted)
        self.assertIn("OTP: [REDACTED_OTP_3]", redacted)
        self.assertIn("Invoice year 2026 total $49.00.", redacted)
        self.assertEqual(counts.get("otp"), 3)


class TestPiiPolicyAndAntiBypassBridge(unittest.TestCase):
    def test_legacy_policy_without_pii_redaction_defaults_to_off(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "policy.json"
            p.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "default_action": "deny",
                        "allow_to": ["example.com"],
                        "deny_to": [],
                        "allow_from": [],
                        "deny_from": [],
                        "max_limit": 25,
                        "max_scan_limit": 500,
                        "allow_all_mailboxes": False,
                    }
                ),
                encoding="utf-8",
            )
            loaded = load_policy(p)
            self.assertEqual(loaded.pii_redaction.mode, "off")
            self.assertEqual(loaded.pii_redaction.categories, [])
            self.assertFalse(loaded.pii_redaction.allow_unredacted_flag)

    def test_fresh_init_policy_defaults_to_standard_anti_bypass(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "policy.json"
            created = init_policy(p, allow_to=["example.com"])
            self.assertEqual(created.pii_redaction.mode, "standard")
            self.assertEqual(created.pii_redaction.categories, list(STANDARD_PII_CATEGORIES))
            self.assertFalse(created.pii_redaction.allow_unredacted_flag)

            # Invalid category rejected
            bad_json = created.to_dict()
            bad_json["pii_redaction"]["categories"] = ["not_a_real_cat"]
            p.write_text(json.dumps(bad_json), encoding="utf-8")
            with self.assertRaises(PolicyError) as ctx:
                load_policy(p)
            self.assertEqual(ctx.exception.code, "POLICY_INVALID")

    def test_bridge_enforces_redaction_and_blocks_unredacted_by_default(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mc_pii_", dir="/tmp") as tmpdir:
            tmp = Path(tmpdir)
            policy_path = tmp / "policy.json"
            sock_path = tmp / "bridge.sock"
            fetch_calls: list[dict] = []

            init_policy(policy_path, allow_to=["example.com"])

            msg = EmailMessage()
            msg["Subject"] = "Verify card 4111-1111-1111-1111"
            msg["From"] = "Billing <billing@vendor.example>"
            msg["To"] = "support@example.com"
            msg.set_content(
                "Your OTP is 839201.\n"
                "Card 4111-1111-1111-1111, SSN 123-45-6789, reply to user@vendor.example.\n"
            )

            def mock_fetch(**kw):
                fetch_calls.append(kw)
                return [
                    {
                        "id": "77",
                        "message_id": "<77@vendor.example>",
                        "account": "Work",
                        "mailbox": "INBOX",
                        "date_received": "2026-12-25T00:00:00Z",
                        "read": False,
                        "source": msg.as_string(),
                        "matched_recipients": ["support@example.com"],
                    }
                ]

            server = BridgeServer(
                socket_path=sock_path,
                policy_path=policy_path,
                fetch_fn=mock_fetch,
                require_root_owned=False,
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            client = BridgeClient(socket_path=sock_path, timeout=5.0)
            try:
                # 1. --unredacted MUST fail closed BEFORE calling fetch_fn
                with self.assertRaises(BridgeError) as ctx:
                    client.fetch({"to": "example.com", "unredacted": True})
                self.assertEqual(ctx.exception.code, "UNREDACTED_FORBIDDEN")
                self.assertEqual(len(fetch_calls), 0)

                # 2. Normal standard-mode fetch redacts PII inside helper, keeps OTP + envelope headers
                res = client.fetch({"to": "example.com", "limit": 5})
                self.assertTrue(res["ok"])
                self.assertEqual(res["redaction"]["mode"], "standard")
                self.assertTrue(res["redaction"]["applied"])
                self.assertFalse(res["redaction"]["bypassed"])
                self.assertEqual(res["redaction"]["counts"]["card"], 2)
                self.assertEqual(res["redaction"]["counts"]["ssn"], 1)
                self.assertEqual(res["redaction"]["counts"]["email"], 1)

                email_item = res["emails"][0]
                # Envelope headers preserved so agent knows sender/recipient
                self.assertEqual(email_item["sender"], "Billing <billing@vendor.example>")
                self.assertEqual(email_item["to"], ["support@example.com"])
                # Raw PII never crossed the socket
                serialized = json.dumps(email_item)
                self.assertNotIn("4111-1111-1111-1111", serialized)
                self.assertNotIn("123-45-6789", serialized)
                self.assertNotIn("user@vendor.example", serialized)
                self.assertIn("[REDACTED_CARD_1]", email_item["subject"])
                self.assertIn("[REDACTED_CARD_1]", email_item["email_content"])
                self.assertIn("[REDACTED_SSN_1]", email_item["email_content"])
                self.assertIn("[REDACTED_EMAIL_1]", email_item["email_content"])
                # OTP preserved in standard mode
                self.assertIn("Your OTP is 839201.", email_item["email_content"])

                # 3. Strict mode also redacts OTP
                save_policy(
                    Policy(
                        allow_to=["example.com"],
                        pii_redaction=PiiRedactionPolicy(
                            mode="strict",
                            categories=list(STRICT_PII_CATEGORIES),
                            allow_unredacted_flag=False,
                        ),
                    ),
                    policy_path,
                )
                res_strict = client.fetch({"to": "example.com", "limit": 5})
                self.assertEqual(res_strict["redaction"]["mode"], "strict")
                self.assertNotIn("839201", res_strict["emails"][0]["email_content"])
                self.assertIn("[REDACTED_OTP_1]", res_strict["emails"][0]["email_content"])

                # 4. Only when policy explicitly enables allow_unredacted_flag=True does --unredacted succeed,
                #    and it flags loudly in BOTH JSON and text output.
                save_policy(
                    Policy(
                        allow_to=["example.com"],
                        pii_redaction=PiiRedactionPolicy(
                            mode="standard",
                            categories=list(STANDARD_PII_CATEGORIES),
                            allow_unredacted_flag=True,
                        ),
                    ),
                    policy_path,
                )
                with mock.patch.object(cli, "DEFAULT_SOCKET_PATH", sock_path):
                    out_json = io.StringIO()
                    with redirect_stdout(out_json):
                        rc = cli.main(["fetch", "--to", "example.com", "--unredacted"])
                    self.assertEqual(rc, 0)
                    parsed = json.loads(out_json.getvalue())
                    self.assertTrue(parsed["redaction"]["redaction_bypassed"])
                    self.assertIn("WARNING", parsed["redaction"]["warning"])
                    self.assertIn("123-45-6789", parsed["emails"][0]["email_content"])

                    out_txt = io.StringIO()
                    with redirect_stdout(out_txt):
                        rc2 = cli.main(
                            ["fetch", "--to", "example.com", "--format", "text", "--unredacted"]
                        )
                    self.assertEqual(rc2, 0)
                    self.assertIn(
                        "[WARNING - PII REDACTION BYPASSED VIA --unredacted]",
                        out_txt.getvalue(),
                    )
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5.0)

    def test_admin_set_pii_and_doctor_surface_pii_status(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mc_admpii_", dir="/tmp") as tmpdir:
            tmp = Path(tmpdir)
            sys_pol = tmp / "system" / "policy.json"
            usr_pol = tmp / "user" / "policy.json"
            sock_path = tmp / "bridge.sock"
            init_policy(usr_pol, allow_to=["example.com"])

            out = io.StringIO()
            with redirect_stdout(out):
                rc = admin.main(
                    ["set-pii", "strict", "--allow-unredacted"],
                    system_policy_path=sys_pol,
                    user_policy_path=usr_pol,
                )
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["policy"]["pii_redaction"]["mode"], "strict")
            self.assertIn("otp", payload["policy"]["pii_redaction"]["categories"])
            self.assertTrue(payload["policy"]["pii_redaction"]["allow_unredacted_flag"])

            # Doctor warns cleanly when allow_unredacted_flag=True
            server = BridgeServer(
                socket_path=sock_path,
                policy_path=usr_pol,
                fetch_fn=lambda **_: [],
                require_root_owned=False,
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                report = cli.run_doctor(
                    socket_path=sock_path,
                    policy_path=usr_pol,
                    require_root_owned=False,
                )
                by_name = {c["name"]: c for c in report["checks"]}
                self.assertEqual(by_name["pii_redaction"]["status"], "warn")
                self.assertIn("--disallow-unredacted", by_name["pii_redaction"]["fix"])
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5.0)

            # Locked mode refuses non-root set-pii
            if os.geteuid() != 0:
                err = io.StringIO()
                with redirect_stderr(err):
                    with self.assertRaises(SystemExit) as ctx:
                        admin.main(["--locked", "set-pii", "off"])
                self.assertEqual(ctx.exception.code, 1)
                self.assertEqual(json.loads(err.getvalue())["error_code"], "ROOT_REQUIRED")


if __name__ == "__main__":
    unittest.main()
