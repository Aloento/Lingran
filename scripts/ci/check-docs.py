#!/usr/bin/env python3
"""Check Markdown links and the English/Chinese documentation page set."""
from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]
LINK = re.compile(r"!?\[[^\]]*\]\(\s*<?([^\s)>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
HTML = re.compile(r"(?:src|href)=\"([^\"]+)\"")
FENCE = re.compile(r"^\s*(```|~~~)")


def markdown_files() -> list[Path]:
    files = [ROOT / "README.md", ROOT / "README.zh-CN.md"]
    files += sorted((ROOT / "docs").rglob("*.md"))
    return [path for path in files if path.is_file()]


def local_target(raw: str) -> str | None:
    target = raw.strip()
    parsed = urlsplit(target)
    if parsed.scheme or parsed.netloc or target.startswith("#"):
        return None
    path = unquote(parsed.path)
    if not path:
        return None
    return path


def main() -> int:
    failures: list[str] = []
    for source in markdown_files():
        fenced = False
        for number, line in enumerate(source.read_text(encoding="utf-8").splitlines(), 1):
            if FENCE.match(line):
                fenced = not fenced
                continue
            if fenced:
                continue
            for match in list(LINK.finditer(line)) + list(HTML.finditer(line)):
                path = local_target(match.group(1))
                if path is None:
                    continue
                target = (source.parent / path).resolve()
                try:
                    target.relative_to(ROOT.resolve())
                except ValueError:
                    failures.append(f"{source.relative_to(ROOT)}:{number}: link escapes repository: {match.group(1)}")
                    continue
                if not target.exists():
                    failures.append(f"{source.relative_to(ROOT)}:{number}: missing target: {match.group(1)}")
    for language in ("en", "zh-CN"):
        directory = ROOT / "docs" / language
        if not directory.is_dir():
            failures.append(f"missing documentation directory: docs/{language}")
    en = {p.relative_to(ROOT / "docs/en") for p in (ROOT / "docs/en").rglob("*.md")} if (ROOT / "docs/en").is_dir() else set()
    zh = {p.relative_to(ROOT / "docs/zh-CN") for p in (ROOT / "docs/zh-CN").rglob("*.md")} if (ROOT / "docs/zh-CN").is_dir() else set()
    if en != zh:
        failures.append(f"documentation page sets differ: en-only={sorted(map(str, en - zh))} zh-only={sorted(map(str, zh - en))}")
    if failures:
        print("documentation check failed:")
        for failure in failures:
            print("  " + failure)
        return 1
    print(f"documentation check ok: {len(en)} paired pages, links resolve")
    return 0


if __name__ == "__main__":
    sys.exit(main())
