#!/usr/bin/env python3
"""Offline unit tests for scripts/v1/privacy-scan.py (stdlib unittest only).

Sensitive values are assembled at run time so this test file itself stays clean
when the repository privacy gate scans it.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCANNER = Path(__file__).resolve().parents[1] / "privacy-scan.py"
MARKER = "privacy" + "-scan:"


def run_scanner(root, *args):
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, str(SCANNER), "--root", str(root), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )


def parse_json(result):
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError("scanner did not emit valid JSON: " + result.stdout[:500] + " / " + result.stderr[:500]) from exc


def write_file(root, rel, text):
    path = Path(root) / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def git(root, *args, check=True):
    env = dict(os.environ)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return subprocess.run(
        ["git", "-C", str(root), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        check=check,
    )


class TempDirTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pscan-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)


class RuleAndAllowlistTests(TempDirTest):
    def test_rules_listed(self):
        result = run_scanner(self.tmp, "--list-rules")
        self.assertEqual(result.returncode, 0, result.stderr)
        rules = {line.split("\t")[0] for line in result.stdout.splitlines() if line}
        for expected in (
            "ip.public", "ip.private", "ip.linklocal", "ip.cgnat", "ip.mesh",
            "domain.url", "domain.fqdn", "domain.internal", "email.address",
            "login.ssh", "secret.private-key", "secret.provider-token",
            "secret.auth", "secret.assignment", "secret.cli-arg", "link.tsubasa",
            "path.personal", "file.sensitive", "annotation.invalid",
        ):
            self.assertIn(expected, rules)

    def test_builtin_placeholders_are_clean(self):
        text = "\n".join([
            "host = example.com",
            "edge = www.example.test",
            "doc4 = 192.0.2.7 198.51.100.9 203.0.113.10",
            "doc6 = 2001:db8::1",
            "loop = 127.0.0.1 ::1",
            "dns = 1.1.1.1 8.8.8.8",
            "mail = admin@example.com",
            "url = https://vpn.example.test/path",
            "src = https://github.com/example/project",
            "ssh git@github.com",
            "key = " + chr(34) + "ghp_" + ("example" * 5) + chr(34),
        ]) + "\n"
        write_file(self.tmp, "clean.txt", text)
        result = run_scanner(self.tmp, "--no-allowlist", "--json", "clean.txt")
        data = parse_json(result)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(data["findings"], [])

    def test_injected_identifiers_and_credentials_are_reported_without_values(self):
        public4 = ".".join(str(x) for x in (93, 184, 216, 34))
        private4 = ".".join(str(x) for x in (10, 42, 7, 9))
        link4 = ".".join(str(x) for x in (169, 254, 77, 88))
        cgnat4 = ".".join(str(x) for x in (100, 65, 1, 2))
        mesh4 = ".".join(str(x) for x in (100, 96, 1, 2))
        public6 = "2001" + ":db9:1234::1"
        mesh6 = "fd7a" + ":115c:a1e0::1"
        host = "portal" + "." + "realcorp" + ".com"
        internal_host = "srv" + "." + "internal"
        ssh_host = "server" + "." + "realcorp" + ".com"
        email = "ops" + "@" + "realcorp" + ".com"
        issued = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
        bearer = "Zx9" + "Qw8Er7Ty6Ui5Op4As3Df2Gh1Jk0"
        pem = "-----BEGIN " + "PRIVATE KEY-----"
        link = "tsubasa-owner:" + "AbCdEfGhIjKlMnOpQrStUvWx"
        personal = "C:" + chr(92) + "Users" + chr(92) + "marcus" + chr(92) + "notes.txt"
        posix = "/home/" + "marcus" + "/notes.txt"
        lines = [
            "public4 = " + public4,
            "private4 = " + private4,
            "link4 = " + link4,
            "cgnat4 = " + cgnat4,
            "mesh4 = " + mesh4,
            "public6 = " + public6,
            "mesh6 = " + mesh6,
            "url = https://" + host + "/path",
            "label = " + chr(34) + host + chr(34),
            "internal = " + chr(34) + internal_host + chr(34),
            "email = " + email,
            "ssh deploy" + "@" + ssh_host,
            "pem = " + pem,
            "issued = " + issued,
            "Authorization: Bearer " + bearer,
            "password = " + chr(34) + bearer + chr(34),
            "run --token " + bearer,
            "owner link = " + link,
            "win = " + personal,
            "posix = " + posix,
        ]
        write_file(self.tmp, "findings.txt", "\n".join(lines) + "\n")
        result = run_scanner(self.tmp, "--no-allowlist", "--json", "findings.txt")
        data = parse_json(result)
        self.assertEqual(result.returncode, 1)
        found = {f["rule"] for f in data["findings"]}
        expected = {
            "ip.public", "ip.private", "ip.linklocal", "ip.cgnat", "ip.mesh",
            "domain.url", "domain.fqdn", "domain.internal", "email.address",
            "login.ssh", "secret.private-key", "secret.provider-token",
            "secret.auth", "secret.assignment", "secret.cli-arg", "link.tsubasa",
            "path.personal",
        }
        self.assertEqual(expected, found)
        output = result.stdout + result.stderr
        for sensitive in (public4, private4, link4, cgnat4, mesh4, public6, mesh6, host, internal_host, email, issued, bearer, link):
            self.assertNotIn(sensitive, output)
        text_result = run_scanner(self.tmp, "--no-allowlist", "findings.txt")
        self.assertEqual(text_result.returncode, 1)
        self.assertIn("findings.txt:1: [error] ip.public", text_result.stdout)
        for sensitive in (private4, issued, bearer, email):
            self.assertNotIn(sensitive, text_result.stdout)

    def test_allowlist_config_requires_reason_and_matches_values(self):
        private4 = ".".join(str(x) for x in (10, 99, 88, 77))
        write_file(self.tmp, "data.txt", "addr = " + private4 + "\n")
        good = {"version": 1, "entries": [
            {"rule": "ip.private", "value": private4, "reason": "synthetic unit test fixture address"},
        ]}
        write_file(self.tmp, "allow.json", json.dumps(good))
        result = run_scanner(self.tmp, "--allowlist", str(self.tmp / "allow.json"), "--json", "data.txt")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(parse_json(result)["summary"]["allowlisted"], 1)
        bad_reason = {"version": 1, "entries": [{"rule": "ip.private", "value": private4, "reason": "x"}]}
        write_file(self.tmp, "bad-reason.json", json.dumps(bad_reason))
        result = run_scanner(self.tmp, "--allowlist", str(self.tmp / "bad-reason.json"), "data.txt")
        self.assertEqual(result.returncode, 2)
        bad_rule = {"version": 1, "entries": [{"rule": "made.up", "value": "x", "reason": "unknown rule should fail"}]}
        write_file(self.tmp, "bad-rule.json", json.dumps(bad_rule))
        result = run_scanner(self.tmp, "--allowlist", str(self.tmp / "bad-rule.json"), "data.txt")
        self.assertEqual(result.returncode, 2)
        wildcard = {"version": 1, "entries": [{"rule": "ip.private", "path": "**", "reason": "too broad ignore rule"}]}
        write_file(self.tmp, "bad-path.json", json.dumps(wildcard))
        result = run_scanner(self.tmp, "--allowlist", str(self.tmp / "bad-path.json"), "data.txt")
        self.assertEqual(result.returncode, 2)


class AnnotationTests(TempDirTest):
    def test_inline_directives_suppress_only_named_rule_and_line(self):
        ip = ".".join(str(x) for x in (10, 77, 66, 55))
        lines = [
            "# " + MARKER + ' allow ip.private reason="synthetic fixture address for unit test"',
            "same_line = " + ip,
            "# " + MARKER + ' allow-next-line ip.private reason="synthetic fixture address for unit test"',
            "next_line = " + ip,
            "# " + MARKER + ' allow-file ip.private reason="whole synthetic fixture file for this unit test"',
            "other = " + ip,
        ]
        write_file(self.tmp, "annotated.txt", "\n".join(lines) + "\n")
        result = run_scanner(self.tmp, "--no-allowlist", "--json", "annotated.txt")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(parse_json(result)["findings"], [])

    def test_invalid_directive_is_reported_and_does_not_suppress(self):
        ip = ".".join(str(x) for x in (10, 77, 66, 54))
        issued = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
        lines = [
            "# " + MARKER + ' allow ip.private reason="short"',
            "bad_reason = " + ip,
            "# " + MARKER + ' allow made.up reason="this rule does not exist"',
            "bad_rule = " + ip,
            "# " + MARKER + ' allow-file ip.private,* reason="a wildcard here must be rejected"',
            "must_still_report = " + issued,
        ]
        write_file(self.tmp, "invalid.txt", "\n".join(lines) + "\n")
        result = run_scanner(self.tmp, "--no-allowlist", "--json", "invalid.txt")
        data = parse_json(result)
        self.assertEqual(result.returncode, 1)
        pairs = {(f["rule"], f["line"]) for f in data["findings"]}
        self.assertIn(("annotation.invalid", 1), pairs)
        self.assertIn(("ip.private", 2), pairs)
        self.assertIn(("annotation.invalid", 3), pairs)
        self.assertIn(("ip.private", 4), pairs)
        self.assertIn(("secret.provider-token", 6), pairs)


class FileModeTests(TempDirTest):
    def test_sensitive_file_types_and_template_exceptions(self):
        bundle = self.tmp / "bundle"
        write_file(bundle, "ok.txt", "ordinary text\n")
        write_file(bundle, ".env", "MODE=demo\n")
        write_file(bundle, ".env.example", "MODE=demo\n")
        write_file(bundle, "server.pem", "placeholder content\n")
        write_file(bundle, "cert.public.pem", "placeholder content\n")
        write_file(bundle, "release.zip", "placeholder content\n")
        write_file(bundle, "capture.pcap", "placeholder content\n")
        result = run_scanner(self.tmp, "--no-allowlist", "--json", "bundle")
        data = parse_json(result)
        self.assertEqual(result.returncode, 1)
        flagged = {Path(f["path"]).name for f in data["findings"] if f["rule"] == "file.sensitive"}
        self.assertEqual(flagged, {".env", "server.pem", "release.zip", "capture.pcap"})
        self.assertTrue(all(f["line"] == 0 for f in data["findings"] if f["rule"] == "file.sensitive"))
        ok_result = run_scanner(self.tmp, "--no-allowlist", "bundle/ok.txt")
        self.assertEqual(ok_result.returncode, 0, ok_result.stdout + ok_result.stderr)
        missing = run_scanner(self.tmp, "--no-allowlist", "does-not-exist.txt")
        self.assertEqual(missing.returncode, 2)

    def test_default_mode_uses_git_and_respects_ignores(self):
        root = self.tmp / "repo"
        root.mkdir()
        git(root, "init", "-q")
        git(root, "config", "user.name", "Test Bot")
        git(root, "config", "user.email", "bot@example.test")
        write_file(root, ".gitignore", "ignored.txt\n")
        write_file(root, "tracked.txt", "clean\n")
        git(root, "add", "tracked.txt", ".gitignore")
        git(root, "commit", "-q", "-m", "initial clean commit")
        private4 = ".".join(str(x) for x in (10, 88, 77, 66))
        write_file(root, "untracked.txt", "addr = " + private4 + "\n")
        write_file(root, "ignored.txt", "addr = " + private4 + "\n")
        result = run_scanner(root, "--no-allowlist", "--json")
        data = parse_json(result)
        self.assertEqual(result.returncode, 1)
        self.assertEqual({f["path"] for f in data["findings"]}, {"untracked.txt"})
        tracked_only = run_scanner(root, "--no-allowlist", "--tracked", "--json")
        self.assertEqual(tracked_only.returncode, 0, tracked_only.stdout)
        # --tracked reads working-tree content for tracked paths
        write_file(root, "tracked.txt", "clean\naddr = " + private4 + "\n")
        tracked_after = run_scanner(root, "--tracked", "--no-allowlist", "--json")
        self.assertEqual(tracked_after.returncode, 1)
        self.assertEqual(parse_json(tracked_after)["findings"][0]["path"], "tracked.txt")


class GitWorkflowTests(TempDirTest):
    def _repo(self):
        root = self.tmp / "repo"
        root.mkdir()
        git(root, "init", "-q")
        git(root, "config", "user.name", "Test Bot")
        git(root, "config", "user.email", "bot@example.test")
        return root

    def test_staged_diff_commits_and_history(self):
        root = self._repo()
        write_file(root, "readme.txt", "clean baseline\n")
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "initial clean commit")
        base = git(root, "rev-parse", "HEAD").stdout.strip()

        private4 = ".".join(str(x) for x in (10, 88, 77, 65))
        write_file(root, "added.txt", "addr = " + private4 + "\n")
        git(root, "add", "added.txt")
        staged = run_scanner(root, "--staged", "--json", "--no-allowlist")
        self.assertEqual(staged.returncode, 1)
        sdata = parse_json(staged)
        self.assertEqual([(f["rule"], f["path"], f["line"]) for f in sdata["findings"]], [("ip.private", "added.txt", 1)])

        git(root, "commit", "-q", "-m", "add synthetic sample")
        first = git(root, "rev-parse", "HEAD").stdout.strip()
        diff_add = run_scanner(root, "--diff", base + ".." + first, "--json", "--no-allowlist")
        self.assertEqual(diff_add.returncode, 1)
        self.assertIn("ip.private", {f["rule"] for f in parse_json(diff_add)["findings"]})
        git(root, "rm", "-q", "added.txt")
        git(root, "commit", "-q", "-m", "remove synthetic sample")
        second = git(root, "rev-parse", "HEAD").stdout.strip()

        history = run_scanner(root, "--history", "HEAD", "--json", "--no-allowlist")
        self.assertEqual(history.returncode, 1)
        hdata = parse_json(history)
        historical = [f for f in hdata["findings"] if f["rule"] == "ip.private"]
        self.assertTrue(any(f["path"].startswith("added.txt@") for f in historical), hdata)
        self.assertNotIn("added.txt", {f["path"] for f in hdata["findings"]})

        leak_mail = "ops" + "@" + "leaky" + ".com"
        git(root, "commit", "-q", "--allow-empty", "-m", "contact " + leak_mail + " for access")
        third = git(root, "rev-parse", "HEAD").stdout.strip()
        meta = run_scanner(root, "--commits", "HEAD", "--json", "--no-allowlist")
        self.assertEqual(meta.returncode, 1)
        mdata = parse_json(meta)
        self.assertIn(("email.address", "commit:" + third + ":message"), {(f["rule"], f["path"]) for f in mdata["findings"]})
        self.assertNotIn(leak_mail, meta.stdout)

        diff = run_scanner(root, "--diff", base + ".." + third, "--json", "--no-allowlist")
        self.assertEqual(diff.returncode, 1, diff.stdout + diff.stderr)
        ddata = parse_json(diff)
        drules = {f["rule"] for f in ddata["findings"]}
        self.assertIn("email.address", drules)
        # The endpoint diff sees only net changes: added.txt was added and removed
        # inside the range, so its content is found by --history above instead.
        self.assertNotIn("ip.private", drules)
        self.assertTrue(any(f["path"] == "commit:" + third + ":message" for f in ddata["findings"]))
        self.assertNotIn(leak_mail, diff.stdout)

        # The same range without the first bad commit only carries metadata noise
        no_meta = run_scanner(root, "--diff", second + ".." + third, "--json", "--no-allowlist", "--no-commit-metadata")
        self.assertEqual(no_meta.returncode, 0, no_meta.stdout)


if __name__ == "__main__":
    unittest.main()
