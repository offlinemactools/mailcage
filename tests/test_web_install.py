from __future__ import annotations

import hashlib
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mailcage import __version__

WEB_INSTALL = REPO_ROOT / "scripts" / "web-install.sh"


def _make_fake_release(tmp: Path, version: str, marker_file: Path, *, tamper_checksum: bool = False, omit_checksum: bool = False) -> Path:
    release_dir = tmp / "release"
    release_dir.mkdir(parents=True, exist_ok=True)
    src_root = tmp / f"mailcage-{version}"
    scripts_dir = src_root / "scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)

    fake_install = scripts_dir / "install.sh"
    fake_install.write_text(
        f"#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" > \"{marker_file}\"\necho \"MOCK_INSTALL_OK:$*\"\n",
        encoding="utf-8",
    )
    fake_install.chmod(0o755)

    tarball_name = f"mailcage-{version}.tar.gz"
    tarball_path = release_dir / tarball_name
    with tarfile.open(tarball_path, "w:gz") as tf:
        tf.add(src_root, arcname=f"mailcage-{version}")

    digest = hashlib.sha256(tarball_path.read_bytes()).hexdigest()
    if tamper_checksum:
        digest = ("0" if digest[0] != "0" else "1") + digest[1:]

    sums_path = release_dir / "SHA256SUMS.txt"
    if omit_checksum:
        sums_path.write_text(f"{'a' * 64}  some-other-file.tar.gz\n", encoding="utf-8")
    else:
        sums_path.write_text(
            f"{digest}  {tarball_name}\n{'b' * 64}  web-install.sh\n",
            encoding="utf-8",
        )
    return release_dir


class TestWebInstaller(unittest.TestCase):
    def test_syntax_executable_version_and_hygiene(self) -> None:
        self.assertTrue(WEB_INSTALL.is_file(), "scripts/web-install.sh missing")
        mode = WEB_INSTALL.stat().st_mode
        self.assertTrue(bool(mode & stat.S_IXUSR), "scripts/web-install.sh must be executable")

        proc = subprocess.run(["bash", "-n", str(WEB_INSTALL)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"bash -n failed: {proc.stderr}")

        content = WEB_INSTALL.read_text(encoding="utf-8")
        self.assertIn(f'VERSION="${{MAILCAGE_VERSION:-{__version__}}}"', content)
        self.assertIn("shasum -a 256 -c", content)
        self.assertIn("trap 'rm -rf \"$WORKDIR\"' EXIT", content)
        self.assertNotIn("—", content)
        self.assertIsNone(re.search(r"/Users/[A-Za-z0-9._-]+", content))

    def test_verified_checksum_unpacks_runs_install_with_args_and_cleans_up(self) -> None:
        if sys.platform != "darwin":
            self.skipTest("macOS-only installer test")
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            marker = tmp / "install_called.txt"
            work_tmp = tmp / "subtmp"
            work_tmp.mkdir()
            release_dir = _make_fake_release(tmp, __version__, marker)

            env = dict(os.environ)
            env["MAILCAGE_VERSION"] = __version__
            env["MAILCAGE_RELEASE_URL"] = release_dir.as_uri()
            env["TMPDIR"] = str(work_tmp)

            proc = subprocess.run(
                ["bash", str(WEB_INSTALL), "--lock", "--revoke-bundle", "com.example.Term"],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            self.assertIn("SHA-256 verified.", proc.stdout)
            self.assertTrue(marker.is_file(), "install.sh was not invoked")
            self.assertEqual(
                marker.read_text(encoding="utf-8").strip(),
                "--lock --revoke-bundle com.example.Term",
            )
            # Confirm trap cleaned up temporary working directory
            self.assertEqual(list(work_tmp.glob("mailcage-install.*")), [])

    def test_tampered_checksum_fails_closed_before_unpacking(self) -> None:
        if sys.platform != "darwin":
            self.skipTest("macOS-only installer test")
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            marker = tmp / "install_called.txt"
            release_dir = _make_fake_release(tmp, __version__, marker, tamper_checksum=True)

            env = dict(os.environ)
            env["MAILCAGE_VERSION"] = __version__
            env["MAILCAGE_RELEASE_URL"] = release_dir.as_uri()

            proc = subprocess.run(
                ["bash", str(WEB_INSTALL)],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("SHA-256 checksum mismatch", proc.stderr)
            self.assertFalse(marker.exists(), "install.sh MUST NOT execute on checksum mismatch")

    def test_missing_checksum_entry_fails_closed(self) -> None:
        if sys.platform != "darwin":
            self.skipTest("macOS-only installer test")
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            marker = tmp / "install_called.txt"
            release_dir = _make_fake_release(tmp, __version__, marker, omit_checksum=True)

            env = dict(os.environ)
            env["MAILCAGE_VERSION"] = __version__
            env["MAILCAGE_RELEASE_URL"] = release_dir.as_uri()

            proc = subprocess.run(
                ["bash", str(WEB_INSTALL)],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("not found in SHA256SUMS.txt", proc.stderr)
            self.assertFalse(marker.exists(), "install.sh MUST NOT execute when tarball missing from SHA256SUMS.txt")


if __name__ == "__main__":
    unittest.main()
