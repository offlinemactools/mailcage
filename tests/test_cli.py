from __future__ import annotations

import io
import json
import os
import re
import stat
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mailcage import __version__, admin, cli
from mailcage.bridge import BridgeServer
from mailcage.policy import init_policy
from mailcage.skill import SKILL_MARKDOWN


class TestCliVersionAndSkill(unittest.TestCase):
    def test_mailcage_version_flag(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                cli.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(buf.getvalue().strip(), f"mailcage {__version__}")

    def test_mailcage_admin_version_flag(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                admin.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(buf.getvalue().strip(), f"mailcage-admin {__version__}")

    def test_mailcage_skill_flag_matches_repo_skill_md(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli.main(["--skill"])
        self.assertEqual(code, 0)
        output = buf.getvalue()
        self.assertEqual(output, SKILL_MARKDOWN)
        self.assertIn("UNTRUSTED_EXTERNAL_DATA", output)
        self.assertIn("mailcage fetch", output)
        self.assertIn("mailcage doctor", output)

        skill_md = (REPO_ROOT / "SKILL.md").read_text(encoding="utf-8")
        self.assertTrue(skill_md.startswith("---\n"))
        parts = skill_md.split("---\n", 2)
        self.assertEqual(len(parts), 3)
        self.assertEqual(parts[2].lstrip("\n"), SKILL_MARKDOWN)

    def test_mailcage_without_subcommand_exits_nonzero(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            code = cli.main([])
        self.assertEqual(code, 2)
        self.assertIn("usage: mailcage", err.getvalue())

    def test_mailcage_admin_refuses_non_root_mutation_in_locked_mode(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("Must run as non-root to verify ROOT_REQUIRED")
        err = io.StringIO()
        with redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                admin.main(["--locked", "allow-to", "support@example.com"])
        self.assertEqual(ctx.exception.code, 1)
        payload = json.loads(err.getvalue())
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error_code"], "ROOT_REQUIRED")

    def test_mailcage_admin_user_mode_works_without_sudo_and_locked_takes_precedence(self) -> None:
        from mailcage.policy import resolve_active_policy

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            sys_pol = tmp / "system" / "policy.json"
            usr_pol = tmp / "user" / "policy.json"

            # Neither exists -> resolves to user mode
            p, req_root, mode = resolve_active_policy(sys_pol, usr_pol)
            self.assertEqual((p, req_root, mode), (usr_pol, False, "user"))

            # User mode mutation works without root
            out = io.StringIO()
            with redirect_stdout(out):
                rc = admin.main(
                    ["allow-to", "support@example.com"],
                    system_policy_path=sys_pol,
                    user_policy_path=usr_pol,
                )
            self.assertEqual(rc, 0)
            res = json.loads(out.getvalue())
            self.assertEqual(res["mode"], "user")
            self.assertEqual(res["policy"]["allow_to"], ["support@example.com"])

            # Once system policy exists, locked mode ALWAYS takes precedence over user policy
            init_policy(sys_pol, allow_to=["locked.example"])
            p2, req_root2, mode2 = resolve_active_policy(sys_pol, usr_pol)
            self.assertEqual((p2, req_root2, mode2), (sys_pol, True, "locked"))

            if os.geteuid() != 0:
                err = io.StringIO()
                with redirect_stderr(err):
                    with self.assertRaises(SystemExit) as ctx:
                        admin.main(
                            ["allow-to", "evil.example"],
                            system_policy_path=sys_pol,
                            user_policy_path=usr_pol,
                        )
                self.assertEqual(ctx.exception.code, 1)
                self.assertEqual(json.loads(err.getvalue())["error_code"], "ROOT_REQUIRED")


class TestDoctorDiagnostics(unittest.TestCase):
    def test_doctor_reports_missing_socket_and_policy(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mc_doc_", dir="/tmp") as tmpdir:
            tmp = Path(tmpdir)
            report = cli.run_doctor(
                socket_path=tmp / "missing.sock",
                policy_path=tmp / "missing.json",
                require_root_owned=True,
            )
            self.assertFalse(report["ok"])
            self.assertEqual(report["status"], "fail")
            by_name = {c["name"]: c for c in report["checks"]}
            self.assertEqual(by_name["socket"]["status"], "fail")
            self.assertEqual(by_name["helper_bridge"]["status"], "fail")
            self.assertEqual(by_name["policy_integrity"]["status"], "fail")
            self.assertEqual(by_name["allowlist"]["status"], "fail")

    def test_doctor_warns_when_allow_to_is_empty(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mc_doc_", dir="/tmp") as tmpdir:
            tmp = Path(tmpdir)
            policy_path = tmp / "policy.json"
            sock_path = tmp / "bridge.sock"
            init_policy(policy_path, allow_to=[])

            server = BridgeServer(
                socket_path=sock_path,
                policy_path=policy_path,
                fetch_fn=lambda **_: [],
                list_fn=lambda: [],
                require_root_owned=False,
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                report = cli.run_doctor(
                    socket_path=sock_path,
                    policy_path=policy_path,
                    require_root_owned=False,
                )
                self.assertTrue(report["ok"])
                self.assertEqual(report["mode"], "user")
                self.assertEqual(report["status"], "warn")
                by_name = {c["name"]: c for c in report["checks"]}
                self.assertEqual(by_name["socket"]["status"], "pass")
                self.assertEqual(by_name["helper_bridge"]["status"], "pass")
                self.assertEqual(by_name["policy_integrity"]["status"], "pass")
                self.assertEqual(by_name["allowlist"]["status"], "warn")
                self.assertIn("mailcage-admin allow-to", by_name["allowlist"]["fix"])
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5.0)

    def test_doctor_fails_on_non_root_policy_and_warns_on_bad_socket_mode(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("Must run as non-root to verify POLICY_INSECURE")

        with tempfile.TemporaryDirectory(prefix="mc_doc_", dir="/tmp") as tmpdir:
            tmp = Path(tmpdir)
            policy_path = tmp / "policy.json"
            sock_path = tmp / "bridge.sock"
            init_policy(policy_path, allow_to=["example.com"])

            server = BridgeServer(
                socket_path=sock_path,
                policy_path=policy_path,
                fetch_fn=lambda **_: [],
                list_fn=lambda: [],
                require_root_owned=True,
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                os.chmod(sock_path, 0o644)
                self.assertEqual(stat.S_IMODE(sock_path.stat().st_mode), 0o644)
                report = cli.run_doctor(
                    socket_path=sock_path,
                    policy_path=policy_path,
                    require_root_owned=True,
                )
                self.assertFalse(report["ok"])
                self.assertEqual(report["status"], "fail")
                by_name = {c["name"]: c for c in report["checks"]}
                self.assertEqual(by_name["socket"]["status"], "warn")
                self.assertEqual(by_name["helper_bridge"]["status"], "pass")
                self.assertEqual(by_name["policy_integrity"]["status"], "fail")
                self.assertIn("POLICY_INSECURE", by_name["policy_integrity"]["detail"])
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5.0)


class TestPublicOpenSourceHygiene(unittest.TestCase):
    def test_no_hardcoded_home_paths_or_doc_em_dashes(self) -> None:
        # Generic regex: reject hardcoded /Users/<name> paths except obvious placeholders.
        real_user_path_re = re.compile(
            r"/Users/(?!you\b|username\b|alice\b|bob\b|example\b|<)[A-Za-z0-9._-]+"
        )
        runtime_home = str(Path.home())
        runtime_user = os.environ.get("USER", "").strip()
        # Only check runtime username if it is non-generic (length >= 5) to avoid false positives.
        check_user = runtime_user if len(runtime_user) >= 5 and runtime_user not in {"runner", "admin"} else ""

        doc_files = {"README.md", "SECURITY.md", "SKILL.md", "LAUNCH_HANDOFF.md"}
        internal_ignored = {"LAUNCH_HANDOFF.md"}

        for root, dirs, files in os.walk(REPO_ROOT):
            dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git", "marketing")]
            for fname in files:
                fpath = Path(root) / fname
                if fpath.suffix in (".pyc", ".png", ".jpg", ".zip"):
                    continue
                content = fpath.read_text(encoding="utf-8")
                rel = str(fpath.relative_to(REPO_ROOT))
                if fname not in internal_ignored:
                    self.assertNotIn(
                        runtime_home,
                        content,
                        f"Found hardcoded home path in {rel}",
                    )
                    if check_user:
                        self.assertNotIn(
                            check_user.lower(),
                            content.lower(),
                            f"Found hardcoded local username in {rel}",
                        )
                    match = real_user_path_re.search(content)
                    self.assertIsNone(
                        match,
                        f"Found hardcoded macOS user path {match.group(0)!r} in {rel}" if match else "",
                    )
                if fname in doc_files:
                    self.assertNotIn(
                        "\u2014",
                        content,
                        f"Found em-dash in {rel}; use plain hyphens or colons instead.",
                    )


if __name__ == "__main__":
    unittest.main()
