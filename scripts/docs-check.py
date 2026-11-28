#!/usr/bin/env python3
"""Check the documentation: relative links between Markdown files, and forbidden words.

Run from anywhere: `python3 scripts/docs-check.py` or `just docs-check`. It exits 1 and lists every
problem when it finds one.

Links. Every `[text](target)` and `[label]: target` in a tracked Markdown file whose target is
not a URL must name a file or directory that exists, and, if it has a `#fragment` and points at a
Markdown file, the fragment must be a heading of that file (GitHub's anchor rules). Text in code
fences and in inline code is ignored.

Forbidden words. Each line of packaging/forbidden-words.txt is a case-insensitive regular
expression. Every tracked text file is searched, except the paths listed in
packaging/forbidden-words.allow, which state the rules themselves and so have to name the patterns.
An untracked file packaging/forbidden-words.local.txt, in the same format, adds patterns that do not
belong in a public repository, such as the names of other products; see CONTRIBUTING.md.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORDS = ROOT / "packaging" / "forbidden-words.txt"
LOCAL_WORDS = ROOT / "packaging" / "forbidden-words.local.txt"
ALLOW = ROOT / "packaging" / "forbidden-words.allow"

# Files that are generated or that hold other people's text, not ours.
SKIP_FOR_WORDS = ("Cargo.lock", "pnpm-lock.yaml")
SKIP_DIRS = {".git", "node_modules", "target", "dist"}


def tracked_files() -> list[Path]:
    """Files under version control, or every file below the root when git is not available."""
    try:
        out = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            check=True,
            capture_output=True,
        ).stdout
        names = [n for n in out.decode("utf-8").split("\0") if n]
        return [ROOT / n for n in names if (ROOT / n).is_file()]
    except (OSError, subprocess.CalledProcessError):
        found = []
        for path in ROOT.rglob("*"):
            if path.is_file() and not (set(path.relative_to(ROOT).parts) & SKIP_DIRS):
                found.append(path)
        return found


def read_patterns(path: Path) -> list[re.Pattern[str]]:
    patterns = []
    if not path.exists():
        return patterns
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            patterns.append(re.compile(line, re.IGNORECASE))
        except re.error as e:
            print(f"{path.relative_to(ROOT)}:{number}: invalid pattern: {e}")
            sys.exit(2)
    return patterns


def read_allow() -> set[str]:
    if not ALLOW.exists():
        return set()
    names = set()
    for raw in ALLOW.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            names.add(line)
    return names


def slug(heading: str) -> str:
    """GitHub's anchor for a heading: lower case, punctuation dropped, spaces to hyphens."""
    text = re.sub(r"`([^`]*)`", r"\1", heading)
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = text.strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def strip_code(text: str) -> str:
    """Blank out fenced code blocks and inline code, keeping line numbers."""
    lines = []
    fence = None
    for line in text.splitlines():
        stripped = line.lstrip()
        marker = stripped[:3]
        if fence is None and marker in ("```", "~~~"):
            fence = marker
            lines.append("")
            continue
        if fence is not None:
            if stripped.startswith(fence):
                fence = None
            lines.append("")
            continue
        lines.append(re.sub(r"`+[^`]*`+", "``", line))
    return "\n".join(lines)


def anchors_of(path: Path, cache: dict[Path, set[str]]) -> set[str]:
    if path not in cache:
        found: dict[str, int] = {}
        result = set()
        for line in strip_code(path.read_text(encoding="utf-8")).splitlines():
            m = re.match(r"^\s{0,3}#{1,6}\s+(.*?)\s*#*\s*$", line)
            if m:
                base = slug(m.group(1))
                n = found.get(base, 0)
                found[base] = n + 1
                result.add(base if n == 0 else f"{base}-{n}")
        cache[path] = result
    return cache[path]


INLINE_LINK = re.compile(r"!?\[(?:[^\]\[]|\[[^\]]*\])*\]\(\s*(<[^>]*>|[^)\s]*)(?:\s+\"[^\"]*\")?\s*\)")
REFERENCE_LINK = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*(\S+)")
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")


def check_links(files: list[Path]) -> list[str]:
    problems = []
    cache: dict[Path, set[str]] = {}
    for md in sorted(f for f in files if f.suffix == ".md"):
        text = strip_code(md.read_text(encoding="utf-8"))
        for lineno, line in enumerate(text.splitlines(), 1):
            targets = [m.group(1) for m in INLINE_LINK.finditer(line)]
            ref = REFERENCE_LINK.match(line)
            if ref:
                targets.append(ref.group(1))
            for target in targets:
                target = target.strip("<>")
                if not target or SCHEME.match(target) or target.startswith("//"):
                    continue
                where = f"{md.relative_to(ROOT)}:{lineno}"
                path_part, _, fragment = target.partition("#")
                path_part = path_part.split("?")[0]
                dest = md if not path_part else (md.parent / path_part).resolve()
                try:
                    dest.relative_to(ROOT)
                except ValueError:
                    problems.append(f"{where}: link leaves the repository: {target}")
                    continue
                if not dest.exists():
                    problems.append(f"{where}: broken link, no such file: {target}")
                    continue
                if fragment and dest.suffix == ".md" and dest.is_file():
                    if fragment.lower() not in anchors_of(dest, cache):
                        problems.append(f"{where}: no heading for the anchor in: {target}")
    return problems


def check_words(files: list[Path]) -> list[str]:
    patterns = read_patterns(WORDS) + read_patterns(LOCAL_WORDS)
    if not patterns:
        return [f"{WORDS.relative_to(ROOT)}: no patterns found"]
    allow = read_allow()
    problems = []
    for path in sorted(files):
        rel = path.relative_to(ROOT).as_posix()
        if rel in allow or path.name in SKIP_FOR_WORDS:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue  # binary files: screenshots, fonts
        for lineno, line in enumerate(text.splitlines(), 1):
            for pattern in patterns:
                if pattern.search(line):
                    problems.append(f"{rel}:{lineno}: forbidden text matching {pattern.pattern!r}")
    return problems


def main() -> int:
    files = tracked_files()
    problems = check_links(files) + check_words(files)
    for p in problems:
        print(p)
    if problems:
        print(f"docs-check: {len(problems)} problem(s)")
        return 1
    markdown = sum(1 for f in files if f.suffix == ".md")
    print(f"docs-check: {markdown} Markdown files, links and words are fine")
    return 0


if __name__ == "__main__":
    sys.exit(main())
