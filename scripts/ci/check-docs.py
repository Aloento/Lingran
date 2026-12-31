#!/usr/bin/env python3
"""Check Markdown links/anchors, the English/Chinese page set, and bilingual structure."""
from __future__ import annotations

import re
import sys
from collections import defaultdict
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]
LINK = re.compile(r"!?\[[^\]]*\]\(\s*<?([^\s)>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
HTML = re.compile(r"(?:src|href)=\"([^\"]+)\"")
FENCE = re.compile(r"^\s*(```+|~~~+)(.*)$")
HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
TABLE_ROW = re.compile(r"^\s*\|.*\|\s*$")


def markdown_files() -> list[Path]:
    files = [ROOT / "README.md", ROOT / "README.zh-CN.md"]
    files += sorted((ROOT / "docs").rglob("*.md"))
    return [path for path in files if path.is_file()]


def slugify(title: str) -> str:
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", title)
    text = re.sub(r"<[^>]+>", "", text)
    text = text.replace("`", "").replace("*", "").lower()
    text = re.sub(r"[^\w\- ]", "", text, flags=re.UNICODE)
    return text.replace(" ", "-")


def scan_document(path: Path) -> dict:
    lines = path.read_text(encoding="utf-8").splitlines()
    fenced = False
    fence_languages: list[str] = []
    heading_levels: list[int] = []
    headings: list[str] = []
    links: list[tuple[int, str]] = []
    table_rows = 0
    link_count = 0
    for number, line in enumerate(lines, 1):
        fence = FENCE.match(line)
        if fence:
            if not fenced:
                fenced = True
                info = fence.group(2).strip()
                fence_languages.append(info.split()[0] if info else "")
            else:
                fenced = False
            continue
        if fenced:
            continue
        heading = HEADING.match(line)
        if heading:
            heading_levels.append(len(heading.group(1)))
            headings.append(heading.group(2))
        if TABLE_ROW.match(line):
            table_rows += 1
        for match in list(LINK.finditer(line)) + list(HTML.finditer(line)):
            link_count += 1
            links.append((number, match.group(1)))
    anchors: set[str] = set()
    seen: dict[str, int] = defaultdict(int)
    for title in headings:
        base = slugify(title)
        if base in seen:
            anchors.add(f"{base}-{seen[base]}")
            seen[base] += 1
        else:
            anchors.add(base)
            seen[base] = 1
    return {
        "anchors": anchors,
        "heading_levels": tuple(heading_levels),
        "fence_languages": tuple(fence_languages),
        "table_rows": table_rows,
        "link_count": link_count,
        "links": links,
    }


def main() -> int:
    failures: list[str] = []
    scans: dict[Path, dict] = {}

    def scan(path: Path) -> dict:
        key = path.resolve()
        if key not in scans:
            scans[key] = scan_document(key)
        return scans[key]

    def local_parts(raw: str) -> tuple[str, str] | None:
        target = raw.strip()
        parsed = urlsplit(target)
        if parsed.scheme or parsed.netloc:
            return None
        return unquote(parsed.path), unquote(parsed.fragment)

    root_resolved = ROOT.resolve()
    for source in markdown_files():
        for number, raw in scan(source)["links"]:
            parts = local_parts(raw)
            if parts is None:
                continue
            path, fragment = parts
            target = (source.parent / path).resolve() if path else source.resolve()
            try:
                target.relative_to(root_resolved)
            except ValueError:
                failures.append(f"{source.relative_to(ROOT)}:{number}: link escapes repository: {raw}")
                continue
            if not target.exists():
                failures.append(f"{source.relative_to(ROOT)}:{number}: missing target: {raw}")
                continue
            if fragment and target.suffix.lower() == ".md" and fragment.lower() not in scan(target)["anchors"]:
                try:
                    label = target.relative_to(ROOT)
                except ValueError:
                    label = target
                failures.append(f"{source.relative_to(ROOT)}:{number}: missing anchor #{fragment} in {label}")

    for language in ("en", "zh-CN"):
        directory = ROOT / "docs" / language
        if not directory.is_dir():
            failures.append(f"missing documentation directory: docs/{language}")
    en_dir = ROOT / "docs/en"
    zh_dir = ROOT / "docs/zh-CN"
    en = {p.relative_to(en_dir) for p in en_dir.rglob("*.md")} if en_dir.is_dir() else set()
    zh = {p.relative_to(zh_dir) for p in zh_dir.rglob("*.md")} if zh_dir.is_dir() else set()
    if en != zh:
        failures.append(f"documentation page sets differ: en-only={sorted(map(str, en - zh))} zh-only={sorted(map(str, zh - en))}")

    def check_structure(label: str, en_path: Path, zh_path: Path) -> None:
        if not en_path.is_file() or not zh_path.is_file():
            return
        left, right = scan(en_path), scan(zh_path)
        if left["heading_levels"] != right["heading_levels"]:
            failures.append(f"{label}: heading-level structure differs: en={left['heading_levels']} zh-CN={right['heading_levels']}")
        if left["fence_languages"] != right["fence_languages"]:
            failures.append(f"{label}: fenced code blocks differ: en={left['fence_languages']} zh-CN={right['fence_languages']}")
        if left["table_rows"] != right["table_rows"]:
            failures.append(f"{label}: table row counts differ: en={left['table_rows']} zh-CN={right['table_rows']}")
        if left["link_count"] != right["link_count"]:
            failures.append(f"{label}: link counts differ: en={left['link_count']} zh-CN={right['link_count']}")

    check_structure("README pair", ROOT / "README.md", ROOT / "README.zh-CN.md")
    for relative in sorted(en & zh):
        check_structure(str(relative), en_dir / relative, zh_dir / relative)

    if failures:
        print("documentation check failed:")
        for failure in failures:
            print("  " + failure)
        return 1
    print(f"documentation check ok: {len(en)} paired pages, links and anchors resolve, bilingual structure aligned")
    return 0


if __name__ == "__main__":
    sys.exit(main())
