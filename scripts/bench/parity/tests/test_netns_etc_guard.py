"""Tests for netns_etc_guard.py (CLI parsing and platform refusal paths only;
the mount path needs Linux + root and is exercised by a real netem dispatch)."""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import netns_etc_guard  # noqa: E402


class GuardCommandTests(unittest.TestCase):
    def test_parse_command_preserves_argv_after_separator(self):
        self.assertEqual(
            netns_etc_guard.parse_command(["--", "/bin/echo", "a b", "--flag"]),
            ["/bin/echo", "a b", "--flag"],
        )
        self.assertEqual(netns_etc_guard.parse_command(["--", "true"]), ["true"])

    def test_parse_command_rejects_missing_separator_or_command(self):
        for argv in ([], ["--"], ["true"], ["--", ""][:1], ["x", "--", "true"]):
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                netns_etc_guard.parse_command(argv)

    def test_linux_mount_constants(self):
        self.assertEqual(netns_etc_guard.CLONE_NEWNS, 0x00020000)
        self.assertEqual(netns_etc_guard.MS_BIND, 4096)
        self.assertEqual(netns_etc_guard.MS_REC, 16384)
        self.assertEqual(netns_etc_guard.MS_SLAVE, 1 << 19)

    def test_main_reports_usage_error_as_exit_2(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = netns_etc_guard.main([])
        self.assertEqual(rc, 2)
        self.assertIn("netns_etc_guard: usage:", err.getvalue())


class GuardPlatformTests(unittest.TestCase):
    def test_non_linux_refuses_before_touching_mounts(self):
        if sys.platform.startswith("linux"):
            self.skipTest("Linux has a real mount-namespace path")
        with self.assertRaisesRegex(RuntimeError, "requires Linux"):
            netns_etc_guard.run_guarded(["true"])
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = netns_etc_guard.main(["--", "true"])
        self.assertEqual(rc, 2)
        self.assertIn("netns_etc_guard: ", err.getvalue())
        self.assertIn("requires Linux", err.getvalue())

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux-only platform path")
    def test_linux_non_root_refuses_before_touching_mounts(self):
        if os.geteuid() == 0:
            self.skipTest("running as root; the guarded unshare path is not unit-tested here")
        with self.assertRaisesRegex(RuntimeError, "requires root"):
            netns_etc_guard.run_guarded(["true"])

    def test_cli_subprocess_refusal_is_nonzero_with_reason(self):
        if sys.platform.startswith("linux") and os.geteuid() == 0:
            self.skipTest("would actually unshare+exec on a root Linux host")
        proc = subprocess.run(
            [sys.executable, str(ROOT / "netns_etc_guard.py"), "--", "true"],
            capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
        self.assertIn("netns_etc_guard: ", proc.stderr)
        self.assertTrue("requires Linux" in proc.stderr or "requires root" in proc.stderr, proc.stderr)


if __name__ == "__main__":
    unittest.main()
