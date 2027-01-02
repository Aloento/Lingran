#!/usr/bin/env python3
"""Regression tests for scripts/ci/check-docs.py."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("check-docs.py")
SPEC = importlib.util.spec_from_file_location("check_docs", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
check_docs = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = check_docs
SPEC.loader.exec_module(check_docs)


class DocumentationCheckerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.original_root = check_docs.ROOT
        check_docs.ROOT = self.root
        self.original_expected_pages = check_docs.expected_pages
        check_docs.expected_pages = lambda: None
        (self.root / "docs/en").mkdir(parents=True)
        (self.root / "docs/zh-CN").mkdir(parents=True)
        self.write("README.md", "# T\n")
        self.write("README.zh-CN.md", "# 译\n")

    def tearDown(self) -> None:
        check_docs.expected_pages = self.original_expected_pages
        check_docs.ROOT = self.original_root
        self.temp.cleanup()

    def write(self, relative: str, text: str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def pair(self, en: str, zh: str, name: str = "page.md") -> tuple[Path, Path]:
        return self.write("docs/en/" + name, en), self.write("docs/zh-CN/" + name, zh)

    def run_check(self) -> tuple[int, str]:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = check_docs.main()
        return code, output.getvalue()

    def test_inline_code_markdown_link_is_not_a_link(self) -> None:
        self.pair("# A\n\n`[label](missing.md)`\n", "# 甲\n\n`[label](missing.md)`\n")
        code, output = self.run_check()
        self.assertEqual(code, 0, output)

    def test_inline_code_html_link_is_not_a_link(self) -> None:
        self.pair("# A\n\n`<a href=\"missing.md\">x</a>`\n", "# 甲\n\n`<a href=\"missing.md\">x</a>`\n")
        code, output = self.run_check()
        self.assertEqual(code, 0, output)

    def test_reference_link_resolves_and_missing_definition_fails(self) -> None:
        self.pair("# Target\n", "# 目标\n", "target.md")
        self.pair("# A\n\n[guide][g]\n\n[g]: target.md\n", "# 甲\n\n[guide][g]\n\n[g]: target.md\n")
        code, output = self.run_check()
        self.assertEqual(code, 0, output)
        self.write("docs/zh-CN/page.md", "# 甲\n\n[guide][g]\n")
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("has no matching reference definition", output)

    def test_reference_link_missing_target_and_anchor_fail(self) -> None:
        self.pair("# Target\n", "# 目标\n", "target.md")
        self.pair("# A\n\n[guide][g]\n\n[g]: absent.md\n", "# 甲\n\n[guide][g]\n\n[g]: absent.md\n")
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("missing target: absent.md", output)
        self.pair("# A\n\n[guide][g]\n\n[g]: target.md#missing\n", "# 甲\n\n[guide][g]\n\n[g]: target.md#missing\n")
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("missing anchor #missing", output)

    def test_unclosed_and_mismatched_fences_fail(self) -> None:
        self.pair("# A\n\n```text\nunclosed\n", "# 甲\n\n```text\nunclosed\n")
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("unclosed fenced code block", output)
        self.pair("# A\n\n```text\nbody\n~~~\n", "# 甲\n\n```text\nbody\n~~~\n")
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("unclosed fenced code block", output)
        self.pair("# A\n\n~~~text\nbody\n~~~\n", "# 甲\n\n~~~text\nbody\n~~~\n")
        code, output = self.run_check()
        self.assertEqual(code, 0, output)

    def test_four_backtick_fence_contains_inner_triple_fences(self) -> None:
        outer = "# A\n\n````markdown\n```text\ninner\n```\n````\n\n[bad](missing.md)\n"
        outer_zh = "# 甲\n\n````markdown\n```text\ninner\n```\n````\n\n[bad](missing.md)\n"
        en_path, _ = self.pair(outer, outer_zh)
        result = check_docs.scan_document(en_path)
        self.assertEqual(result["fence_languages"], ("markdown",))
        self.assertEqual(result["heading_levels"], (1,))
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("missing target: missing.md", output)

    def test_table_unescaped_pipe_fails_and_escaped_pipe_passes(self) -> None:
        row = '| `credential` | `{ "kind": "environment|file" }` |'
        doc = "# A\n\n| Field | Rule |\n| :--- | :--- |\n" + row + "\n"
        self.pair(doc, doc.replace("# A", "# 甲"))
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("table row has 3 columns; header has 2", output)
        escaped = r'| `credential` | `{ "kind": "environment\|file" }` |'
        doc = "# A\n\n| Field | Rule |\n| :--- | :--- |\n" + escaped + "\n"
        en_path, _ = self.pair(doc, doc.replace("# A", "# 甲"))
        result = check_docs.scan_document(en_path)
        self.assertEqual(result["table_shapes"], ((2, 2, 2),))
        code, output = self.run_check()
        self.assertEqual(code, 0, output)
        doubled = r'| `credential` | `{ "kind": "environment\\|file" }` |'
        doc = "# A\n\n| Field | Rule |\n| :--- | :--- |\n" + doubled + "\n"
        self.pair(doc, doc.replace("# A", "# 甲"))
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("table row has 3 columns; header has 2", output)

    def test_over_escaped_windows_drive_path_fails(self) -> None:
        bad_path = r'"path": "C:\\\\lingran\\\\pki\\\\server.pem"'
        bad_doc = '```json\n{\n  ' + bad_path + '\n}\n```\n'
        self.pair("# A\n\n" + bad_doc, "# 甲\n\n" + bad_doc)
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("over-escaped Windows drive path", output)
        good_path = r'"path": "C:\\lingran\\pki\\server.pem"'
        good_doc = '```json\n{\n  ' + good_path + '\n}\n```\n'
        self.pair("# A\n\n" + good_doc, "# 甲\n\n" + good_doc)
        code, output = self.run_check()
        self.assertEqual(code, 0, output)

    def test_table_structure_and_link_count_parity(self) -> None:
        en = "# A\n\n| A | B |\n| :--- | :--- |\n| 1 | 2 |\n"
        zh = "# 甲\n\n| A | B |\n| :--- | :--- |\n| 1 | 2 |\n| 3 | 4 |\n"
        self.pair(en, zh)
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("table structures differ", output)
        self.pair("# A\n\n[guide](target.md)\n", "# 甲\n")
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("link counts differ", output)

    def test_table_cell_links_are_validated_and_counted(self) -> None:
        self.pair("# Target\n", "# 目标\n", "target.md")
        table = "# A\n\n| Col | Link |\n| :--- | :--- |\n| one | [x](target.md) |\n"
        en_path, _ = self.pair(table, table.replace("# A", "# 甲"))
        code, output = self.run_check()
        self.assertEqual(code, 0, output)
        self.assertEqual(check_docs.scan_document(en_path)["link_count"], 1)
        broken = table.replace("target.md", "missing.md")
        self.pair(broken, broken.replace("# A", "# 甲"))
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("missing target: missing.md", output)
        missing_anchor = table.replace("target.md", "target.md#missing")
        self.pair(missing_anchor, missing_anchor.replace("# A", "# 甲"))
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("missing anchor #missing", output)

    def test_table_cell_link_count_parity(self) -> None:
        self.pair("# Target\n", "# 目标\n", "target.md")
        en = "# A\n\n| Col | Link |\n| :--- | :--- |\n| one | [x](target.md) |\n"
        zh = "# 甲\n\n| Col | Link |\n| :--- | :--- |\n| one | plain |\n"
        self.pair(en, zh)
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("link counts differ", output)

    def test_escaped_literal_link_is_not_a_link(self) -> None:
        doc = "# A\n\n\\[label](missing.md)\n"
        self.pair(doc, doc.replace("# A", "# 甲"))
        code, output = self.run_check()
        self.assertEqual(code, 0, output)

    def test_linked_image_validates_outer_and_inner_targets(self) -> None:
        self.write("docs/en/img.png", "x")
        self.write("docs/zh-CN/img.png", "x")
        self.write("docs/en/target.md", "# Target\n")
        self.write("docs/zh-CN/target.md", "# 目标\n")
        good_en = "# A\n\n[![alt](img.png)](target.md)\n"
        good_zh = "# 甲\n\n[![alt](img.png)](target.md)\n"
        en_path, _ = self.pair(good_en, good_zh)
        code, output = self.run_check()
        self.assertEqual(code, 0, output)
        self.assertEqual(check_docs.scan_document(en_path)["link_count"], 2)
        bad = "# A\n\n[![alt](img.png)](missing.md)\n"
        self.pair(bad, bad.replace("# A", "# 甲"))
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("missing target: missing.md", output)

    def test_link_target_with_balanced_parentheses(self) -> None:
        self.write("docs/en/foo(bar).md", "# Foo\n")
        self.write("docs/zh-CN/foo(bar).md", "# 甲\n")
        doc = "# A\n\n[x](foo(bar).md)\n"
        self.pair(doc, doc.replace("# A", "# 甲"))
        code, output = self.run_check()
        self.assertEqual(code, 0, output)
        bad = "# A\n\n[x](foo(baz).md)\n"
        self.pair(bad, bad.replace("# A", "# 甲"))
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("missing target: foo(baz).md", output)

    def test_single_quoted_html_link_is_checked(self) -> None:
        doc = "# A\n\n<a href='missing.md'>x</a>\n"
        self.pair(doc, doc.replace("# A", "# 甲"))
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("missing target: missing.md", output)
        self.write("docs/en/target.md", "# Target\n")
        self.write("docs/zh-CN/target.md", "# 目标\n")
        good = "# A\n\n<a href='target.md'>x</a>\n"
        self.pair(good, good.replace("# A", "# 甲"))
        code, output = self.run_check()
        self.assertEqual(code, 0, output)

    def test_fence_inside_blockquote_ignores_links(self) -> None:
        doc = "# A\n\n> ```text\n> [x](missing.md)\n> ```\n"
        en_path, _ = self.pair(doc, doc.replace("# A", "# 甲"))
        code, output = self.run_check()
        self.assertEqual(code, 0, output)
        self.assertEqual(check_docs.scan_document(en_path)["fence_languages"], ("text",))
        self.assertEqual(check_docs.scan_document(en_path)["link_count"], 0)

    def test_gfm_table_without_leading_pipe_detects_extra_cell(self) -> None:
        doc = "# A\n\nA | B\n--- | ---\n1 | 2 | 3\n"
        self.pair(doc, doc.replace("# A", "# 甲"))
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("table row has 3 columns; header has 2", output)
        good = "# A\n\nA | B\n--- | ---\n1 | 2\n"
        self.pair(good, good.replace("# A", "# 甲"))
        code, output = self.run_check()
        self.assertEqual(code, 0, output)

    def test_markdown_outside_docs_and_root_readme_pair_fails(self) -> None:
        self.pair("# Page\n", "# 页\n", "page.md")
        code, output = self.run_check()
        self.assertEqual(code, 0, output)
        self.write("src/Example/README.md", "# Stray\n")
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("only allowed in docs/ and the root README pair: src/Example/README.md", output)

    def test_expected_user_pages_and_legal_documents_are_enforced(self) -> None:
        names = ("index.md", "quick-start.md", "install.md", "cli.md", "client.md", "server.md",
                 "protocols.md", "security.md", "troubleshooting.md", "l3-host.md", "windows-tun.md",
                 "android-client.md", "ios-client.md", "release-notes.md")
        for name in names:
            self.pair("# Page\n", "# 页面\n", name)
        for name in check_docs.EXPECTED_LEGAL_DOCS:
            self.write("docs/legal/" + name, "# Legal\n")
        check_docs.expected_pages = lambda: frozenset(names)
        code, output = self.run_check()
        self.assertEqual(code, 0, output)
        self.pair("# Old\n", "# 旧\n", "old-audit.md")
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("unexpected docs/en documentation pages", output)
        (self.root / "docs/en/old-audit.md").unlink()
        (self.root / "docs/zh-CN/old-audit.md").unlink()
        (self.root / "docs/zh-CN/release-notes.md").unlink()
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("missing required docs/zh-CN documentation pages", output)
        self.write("docs/legal/old-audit.md", "# Old\n")
        code, output = self.run_check()
        self.assertEqual(code, 1)
        self.assertIn("unexpected docs/legal documents", output)

if __name__ == "__main__":
    unittest.main()
