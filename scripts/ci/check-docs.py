#!/usr/bin/env python3
"""Check Markdown links/anchors, fence/table structure, and English/Chinese alignment."""
from __future__ import annotations

import re
import sys
from collections import defaultdict
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]
TICK = chr(96)
INLINE_LINK = re.compile(r"!?\[[^\]]*\]\(\s*<?([^\s)>]+)>?(?:\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)")
HTML = re.compile(r"(?:src|href)=\"([^\"]+)\"")
REF_LINK = re.compile(r"!?\[([^\]\n]+)\]\[([^\]\n]*)\]")
SHORTCUT_REF = re.compile(r"!?\[([^\]\n]+)\]")
REF_DEF = re.compile(r"^[ \t]{0,3}\[([^\]]+)\]:[ \t]*(?:<([^>]+)>|(\S+))(?:[ \t]+(?:\"[^\"]*\"|'[^']*'|\([^)]*\)))?[ \t]*$")
HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
TABLE_ROW = re.compile(r"^[ \t]*\|")
SEPARATOR_CELL = re.compile(r"^:?-{3,}:?$")
FENCE_OPEN = re.compile(r"^[ \t]*(`{3,}|~{3,})(.*)$")
OVER_ESCAPED_DRIVE = re.compile(r"[A-Za-z]:\\\\\\\\")


def markdown_files() -> list[Path]:
    files = [ROOT / "README.md", ROOT / "README.zh-CN.md"]
    files += sorted((ROOT / "docs").rglob("*.md"))
    return [path for path in files if path.is_file()]


def normalize_label(label: str) -> str:
    return re.sub(r"\s+", " ", label.strip()).casefold()


def slugify(title: str) -> str:
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", title)
    text = re.sub(r"!?\[([^\]]*)\]\[[^\]]*\]", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = text.replace(TICK, "").replace("*", "").lower()
    text = re.sub(r"[^\w\- ]", "", text, flags=re.UNICODE)
    return text.replace(" ", "-")


def strip_inline_code(line: str) -> str:
    """Replace inline code spans (delimiter runs of matching length) with spaces."""
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        if line[i] != TICK:
            out.append(line[i])
            i += 1
            continue
        j = i
        while j < n and line[j] == TICK:
            j += 1
        run = j - i
        k = j
        closed = False
        while k < n:
            if line[k] == TICK:
                l = k
                while l < n and line[l] == TICK:
                    l += 1
                if l - k == run:
                    closed = True
                    i = l
                    break
                k = l
            else:
                k += 1
        if not closed:
            out.append(" " * run)
            i = j
    return "".join(out)


def open_fence(line: str) -> tuple[str, int, str] | None:
    match = FENCE_OPEN.match(line)
    if not match:
        return None
    run = match.group(1)
    info = match.group(2).strip()
    if run[0] == TICK and TICK in info:
        return None
    return run[0], len(run), info


def closes_fence(line: str, char: str, length: int) -> bool:
    stripped = line.strip()
    return len(stripped) >= length and set(stripped) == {char}


def ends_with_unescaped_pipe(text: str) -> bool:
    if not text.endswith("|"):
        return False
    backslashes = 0
    i = len(text) - 2
    while i >= 0 and text[i] == "\\":
        backslashes += 1
        i -= 1
    return backslashes % 2 == 0


def split_table_cells(line: str) -> list[str]:
    text = line.strip()
    if text.startswith("|"):
        text = text[1:]
    cells: list[str] = []
    current: list[str] = []
    i = 0
    while i < len(text):
        char = text[i]
        if char == "\\" and i + 1 < len(text):
            current.append(text[i:i + 2])
            i += 2
            continue
        if char == "|":
            cells.append("".join(current).strip())
            current = []
            i += 1
            continue
        current.append(char)
        i += 1
    cells.append("".join(current).strip())
    if cells and cells[-1] == "" and ends_with_unescaped_pipe(line.strip()):
        cells.pop()
    return cells


def scan_document(path: Path) -> dict:
    lines = path.read_text(encoding="utf-8").splitlines()
    failures: list[tuple[int, str]] = []
    fence_languages: list[str] = []
    heading_levels: list[int] = []
    headings: list[str] = []
    normal_lines: list[tuple[int, str]] = []
    definitions: dict[str, str] = {}
    table_shapes: list[tuple[int, ...]] = []
    fence: tuple[str, int, str, int] | None = None
    table_block: list[tuple[int, str]] = []

    def flush_table() -> None:
        nonlocal table_block
        if len(table_block) < 2:
            table_block = []
            return
        rows = [(number, split_table_cells(text)) for number, text in table_block]
        header = rows[0][1]
        if not header or not all(SEPARATOR_CELL.match(cell) for cell in rows[1][1]):
            table_block = []
            return
        expected = len(header)
        shape: list[int] = []
        for number, cells in rows:
            shape.append(len(cells))
            if len(cells) != expected:
                failures.append((number, f"table row has {len(cells)} columns; header has {expected}"))
        table_shapes.append(tuple(shape))
        table_block = []

    for number, line in enumerate(lines, 1):
        if OVER_ESCAPED_DRIVE.search(line):
            failures.append((number, "over-escaped Windows drive path: four backslashes in a path example; use two backslashes in Markdown/JSON source"))
        if fence is not None:
            if closes_fence(line, fence[0], fence[1]):
                fence = None
            continue
        opened = open_fence(line)
        if opened is not None:
            flush_table()
            char, length, info = opened
            fence = (char, length, info, number)
            fence_languages.append(info.split()[0] if info else "")
            continue
        if TABLE_ROW.match(line):
            table_block.append((number, line))
            continue
        flush_table()
        heading = HEADING.match(line)
        if heading:
            heading_levels.append(len(heading.group(1)))
            headings.append(heading.group(2))
        normal_lines.append((number, line))
    flush_table()
    if fence is not None:
        failures.append((fence[3], f"unclosed fenced code block opened with {fence[0]} repeated {fence[1]} times; expected a matching closing fence of at least that length"))

    cleaned_lines: list[tuple[int, str | None]] = []
    for number, line in normal_lines:
        masked = strip_inline_code(line)
        definition = REF_DEF.match(masked)
        if definition:
            label = normalize_label(definition.group(1))
            definitions[label] = definition.group(2) or definition.group(3)
            cleaned_lines.append((number, None))
        else:
            cleaned_lines.append((number, masked))

    links: list[tuple[int, str]] = []
    link_count = 0
    for number, masked in cleaned_lines:
        if masked is None:
            continue
        occupied = [False] * len(masked)

        def is_free(match: re.Match[str]) -> bool:
            return not any(occupied[match.start():match.end()])

        def mark(match: re.Match[str]) -> None:
            for index in range(match.start(), match.end()):
                occupied[index] = True

        for match in INLINE_LINK.finditer(masked):
            links.append((number, match.group(1)))
            link_count += 1
            mark(match)
        for match in HTML.finditer(masked):
            if is_free(match):
                links.append((number, match.group(1)))
                link_count += 1
                mark(match)
        for match in REF_LINK.finditer(masked):
            if not is_free(match):
                continue
            label = normalize_label(match.group(2) or match.group(1))
            if label not in definitions:
                failures.append((number, f"reference link [..][{match.group(2)}] has no matching reference definition"))
            else:
                links.append((number, definitions[label]))
                link_count += 1
            mark(match)
        for match in SHORTCUT_REF.finditer(masked):
            if not is_free(match):
                continue
            label = normalize_label(match.group(1))
            if label in definitions:
                links.append((number, definitions[label]))
                link_count += 1
                mark(match)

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
        "table_shapes": tuple(table_shapes),
        "link_count": link_count,
        "definition_count": len(definitions),
        "links": links,
        "failures": failures,
    }


def local_parts(raw: str) -> tuple[str, str] | None:
    target = raw.strip()
    parsed = urlsplit(target)
    if parsed.scheme or parsed.netloc:
        return None
    return unquote(parsed.path), unquote(parsed.fragment)


def main() -> int:
    failures: list[str] = []
    scans: dict[Path, dict] = {}

    def scan(path: Path) -> dict:
        key = path.resolve()
        if key not in scans:
            scans[key] = scan_document(key)
        return scans[key]

    root_resolved = ROOT.resolve()
    for source in markdown_files():
        result = scan(source)
        for number, message in result["failures"]:
            failures.append(f"{source.relative_to(ROOT)}:{number}: {message}")
        for number, raw in result["links"]:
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
        if left["table_shapes"] != right["table_shapes"]:
            failures.append(f"{label}: table structures differ: en={left['table_shapes']} zh-CN={right['table_shapes']}")
        if left["link_count"] != right["link_count"]:
            failures.append(f"{label}: link counts differ: en={left['link_count']} zh-CN={right['link_count']}")
        if left["definition_count"] != right["definition_count"]:
            failures.append(f"{label}: reference definition counts differ: en={left['definition_count']} zh-CN={right['definition_count']}")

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
