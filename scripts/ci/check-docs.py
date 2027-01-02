#!/usr/bin/env python3
"""Check Markdown links/anchors, fence/table structure, and English/Chinese alignment."""
from __future__ import annotations

import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]
TICK = chr(96)
HTML = re.compile(r"""(?i)(?<![\w-])(?:src|href)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>]+))""")
REF_DEF = re.compile(r"^[ \t]{0,3}\[([^\]]+)\]:[ \t]*(?:<([^>]+)>|(\S+))(?:[ \t]+(?:\"[^\"]*\"|'[^']*'|\([^)]*\)))?[ \t]*$")
HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
SEPARATOR_CELL = re.compile(r"^:?-{3,}:?$")
FENCE_OPEN = re.compile(r"^[ \t]*(`{3,}|~{3,})(.*)$")
OVER_ESCAPED_DRIVE = re.compile(r"[A-Za-z]:\\\\\\\\")

EXPECTED_PAIRED_PAGES = frozenset({
    "index.md", "quick-start.md", "install.md", "cli.md", "client.md", "server.md",
    "protocols.md", "security.md", "troubleshooting.md", "l3-host.md", "windows-tun.md",
    "android-client.md", "ios-client.md", "release-notes.md",
})
EXPECTED_LEGAL_DOCS = frozenset({
    "THIRD-PARTY-NOTICES.md", "MsQuic-THIRD-PARTY-NOTICES.md", "MsQuic-Hosting-THIRD-PARTY-NOTICES.md",
    "msquic-PROVENANCE.md", "native-PROVENANCE.md",
})
SKIP_DIRECTORIES = {".git", "tmp", "t2-opt", "node_modules", "bin", "obj", "artifacts", ".vs", ".idea", ".venv"}


def expected_pages() -> frozenset[str] | None:
    """Return the required user-documentation pairs; regression tests may relax this."""
    return EXPECTED_PAIRED_PAGES


def stray_markdown_files() -> list[str]:
    """List tracked (or, outside Git, on-disk) Markdown files outside the allowed locations."""
    if (ROOT / ".git").exists():
        result = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--", "*.md"],
                                capture_output=True, check=False)
        if result.returncode == 0:
            names = [name for name in result.stdout.decode("utf-8", errors="replace").split("\0") if name]
            return sorted(name for name in names
                          if name not in ("README.md", "README.zh-CN.md") and not name.startswith("docs/"))
    stray: list[str] = []
    for path in ROOT.rglob("*.md"):
        relative = path.relative_to(ROOT)
        if any(part in SKIP_DIRECTORIES for part in relative.parts[:-1]):
            continue
        name = relative.as_posix()
        if name in ("README.md", "README.zh-CN.md") or name.startswith("docs/"):
            continue
        stray.append(name)
    return sorted(stray)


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


def strip_blockquote_prefix(line: str) -> str:
    """Drop leading Markdown blockquote markers so fences inside quotes are recognized."""
    text = line
    while True:
        match = re.match(r"^ {0,3}> ?", text)
        if not match:
            return text
        text = text[match.end():]


def has_unescaped_pipe(line: str) -> bool:
    i = 0
    while i < len(line):
        if line[i] == "\\":
            i += 2
            continue
        if line[i] == "|":
            return True
        i += 1
    return False


def find_label_end(text: str, open_pos: int, end: int | None = None) -> int | None:
    limit = len(text) if end is None else end
    depth = 0
    i = open_pos
    while i < limit:
        char = text[i]
        if char == "\\":
            i += 2
            continue
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def parse_inline_destination(text: str, open_paren: int, end: int) -> tuple[str, int] | None:
    i = open_paren + 1
    while i < end and text[i] in " \t":
        i += 1
    if i >= end:
        return None
    if text[i] == "<":
        i += 1
        start = i
        closed = -1
        while i < end:
            if text[i] == "\\" and i + 1 < end:
                i += 2
                continue
            if text[i] == ">":
                closed = i
                break
            if text[i] in "\r\n":
                return None
            i += 1
        if closed < 0:
            return None
        dest = text[start:closed]
        i = closed + 1
    else:
        start = i
        depth = 0
        while i < end:
            char = text[i]
            if char == "\\" and i + 1 < end:
                i += 2
                continue
            if char == "(":
                depth += 1
                i += 1
                continue
            if char == ")":
                if depth == 0:
                    break
                depth -= 1
                i += 1
                continue
            if char in " \t":
                break
            i += 1
        if i == start:
            return None
        dest = text[start:i]
    had_space = False
    while i < end and text[i] in " \t":
        had_space = True
        i += 1
    if had_space and i < end and text[i] in "\"'(":
        closing = ")" if text[i] == "(" else text[i]
        i += 1
        while i < end:
            if text[i] == "\\" and i + 1 < end:
                i += 2
                continue
            if text[i] == closing:
                i += 1
                break
            i += 1
        else:
            return None
        while i < end and text[i] in " \t":
            i += 1
    if i < end and text[i] == ")":
        return dest, i + 1
    return None


def extract_line_links(number: int, masked: str, definitions: dict[str, str],
                       links: list[tuple[int, str]], failures: list[tuple[int, str]]) -> int:
    """Extract Markdown/HTML links from one non-fenced line, respecting escapes and nesting."""
    occupied = [False] * len(masked)
    count = 0

    def mark(start: int, end: int) -> None:
        for index in range(start, min(end, len(masked))):
            occupied[index] = True

    def is_free(match: re.Match[str]) -> bool:
        return not any(occupied[match.start():match.end()])

    def walk(start: int, end: int) -> None:
        nonlocal count
        i = start
        while i < end:
            char = masked[i]
            if char == "\\":
                i += 2
                continue
            if char == "!" and i + 1 < end and masked[i + 1] == "[":
                bracket = i + 1
            elif char == "[":
                bracket = i
            else:
                i += 1
                continue
            close = find_label_end(masked, bracket, end)
            if close is None:
                i = bracket + 1
                continue
            after_label = close + 1
            if after_label < end and masked[after_label] == "(":
                parsed = parse_inline_destination(masked, after_label, end)
                if parsed is None:
                    i = bracket + 1
                    continue
                dest, after = parsed
                links.append((number, dest))
                count += 1
                mark(i, after)
                walk(bracket + 1, close)
                i = after
                continue
            if after_label < end and masked[after_label] == "[":
                ref_close = find_label_end(masked, after_label, end)
                if ref_close is not None:
                    raw_ref = masked[after_label + 1:ref_close]
                    label_source = raw_ref if raw_ref.strip() else masked[bracket + 1:close]
                    label = normalize_label(label_source)
                    mark(i, ref_close + 1)
                    if label in definitions:
                        links.append((number, definitions[label]))
                        count += 1
                        walk(bracket + 1, close)
                    else:
                        failures.append((number, f"reference link [..][{raw_ref}] has no matching reference definition"))
                    i = ref_close + 1
                    continue
            label = normalize_label(masked[bracket + 1:close])
            if label and label in definitions:
                links.append((number, definitions[label]))
                count += 1
                mark(i, close + 1)
                walk(bracket + 1, close)
                i = close + 1
                continue
            i = bracket + 1

    walk(0, len(masked))
    for match in HTML.finditer(masked):
        if is_free(match):
            value = match.group(1) or match.group(2) or match.group(3) or ""
            links.append((number, value))
            count += 1
            mark(match.start(), match.end())
    return count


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
        fence_content = strip_blockquote_prefix(line)
        if fence is not None:
            if closes_fence(fence_content, fence[0], fence[1]):
                fence = None
            continue
        opened = open_fence(fence_content)
        if opened is not None:
            flush_table()
            char, length, info = opened
            fence = (char, length, info, number)
            fence_languages.append(info.split()[0] if info else "")
            continue
        heading = HEADING.match(line)
        if heading:
            flush_table()
            heading_levels.append(len(heading.group(1)))
            headings.append(heading.group(2))
            normal_lines.append((number, line))
            continue
        if has_unescaped_pipe(line):
            table_block.append((number, line))
            normal_lines.append((number, line))
            continue
        flush_table()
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
        link_count += extract_line_links(number, masked, definitions, links, failures)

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

    for required in ("README.md", "README.zh-CN.md"):
        if not (ROOT / required).is_file():
            failures.append(f"missing required documentation file: {required}")
    for stray in stray_markdown_files():
        failures.append(f"Markdown documentation is only allowed in docs/ and the root README pair: {stray}")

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
    required_pages = expected_pages()
    if required_pages is not None:
        for language, actual in (("docs/en", en), ("docs/zh-CN", zh)):
            names = {path.as_posix() for path in actual}
            missing = sorted(set(required_pages) - names)
            unexpected = sorted(names - set(required_pages))
            if missing:
                failures.append(f"missing required {language} documentation pages: {missing}")
            if unexpected:
                failures.append(f"unexpected {language} documentation pages: {unexpected}")
        legal_dir = ROOT / "docs" / "legal"
        legal = {p.name for p in legal_dir.rglob("*.md")} if legal_dir.is_dir() else set()
        if legal != set(EXPECTED_LEGAL_DOCS):
            failures.append(f"unexpected docs/legal documents: missing={sorted(set(EXPECTED_LEGAL_DOCS) - legal)} extra={sorted(legal - set(EXPECTED_LEGAL_DOCS))}")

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
