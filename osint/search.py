"""Local search across the case database, notes and raw challenge files.

Two layers:

* the database's FTS index (entities, observations, events, notes), and
* the files on disk in ``evidence/``, via ``rg`` when ripgrep is installed and
  a Python walker otherwise.

Searching the files matters because a lot of CTF clues never make it into the
database -- you find them by grepping the challenge bundle for a string you saw
in a PNG.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from .normalize import normalize_url

if TYPE_CHECKING:  # pragma: no cover - typing only
    from .db import CaseDatabase
    from .tools import ToolRegistry

CONTEXT_CHARS = 90
MAX_MATCHES_PER_FILE = 20
MAX_FILE_BYTES = 4 * 1024 * 1024


@dataclass
class FileMatch:
    path: Path
    line_number: int
    line: str
    label: str = ""

    @property
    def location(self) -> str:
        return f"{self.label or self.path}:{self.line_number}"


@dataclass
class SearchResult:
    query: str
    db_hits: list[dict] = field(default_factory=list)
    file_hits: list[FileMatch] = field(default_factory=list)
    note_hits: list[dict] = field(default_factory=list)
    entity_hits: list[dict] = field(default_factory=list)
    files_scanned: int = 0

    @property
    def total(self) -> int:
        return (
            len(self.db_hits)
            + len(self.file_hits)
            + len(self.note_hits)
            + len(self.entity_hits)
        )

    @property
    def empty(self) -> bool:
        return self.total == 0


def search(
    db: CaseDatabase,
    registry: ToolRegistry,
    query: str,
    *,
    search_files: bool = True,
    search_notes: bool = True,
    kind: str | None = None,
    limit: int = 25,
    case_root: Path | None = None,
) -> SearchResult:
    """Run a query across every local source the case knows about."""
    result = SearchResult(query=query)
    result.db_hits = db.search(query, kind=kind, limit=limit)
    result.note_hits = db.search_notes(query, limit=limit) if search_notes else []
    result.entity_hits = _entity_hits(db, query)

    if search_files:
        root = case_root or db.path.parent
        matches, scanned = search_path(registry, root, query, limit=limit)
        result.file_hits = matches
        result.files_scanned = scanned
    return result


def _entity_hits(db: CaseDatabase, query: str) -> list[dict]:
    """Direct substring match on entity values, independent of the FTS index."""
    pattern = f"%{query.lower()}%"
    rows = db.conn.execute(
        "SELECT id, kind, value, note, tags FROM entities "
        "WHERE LOWER(value) LIKE ? OR LOWER(note) LIKE ? ORDER BY kind, value LIMIT 100",
        (pattern, pattern),
    )
    return [dict(row) for row in rows]


# -- file search ---------------------------------------------------------
def search_path(
    registry: ToolRegistry,
    root: str | Path,
    query: str,
    *,
    limit: int = 100,
    kinds: tuple[str, ...] = ("text", "document"),
) -> tuple[list[FileMatch], int]:
    """Grep files under ``root``. ``rg`` first, Python fallback second."""
    base = Path(root)
    if not base.exists():
        return [], 0

    if registry.available("ripgrep"):
        matches, scanned = _search_rg(registry, base, query, limit=limit)
        if matches or scanned:
            return matches, scanned

    return _search_python(base, query, limit=limit)


def _search_rg(
    registry: ToolRegistry, base: Path, query: str, *, limit: int
) -> tuple[list[FileMatch], int]:
    proc = registry.try_run(
        "ripgrep",
        ["--line-number", "--with-filename", "--no-heading", "--color=never",
         "--max-filesize", str(MAX_FILE_BYTES), "--fixed-strings", "--", query, str(base)],
        timeout=60,
    )
    if proc is None or not proc.stdout.strip():
        return [], 0

    matches: list[FileMatch] = []
    scanned: set[str] = set()
    for line in proc.stdout.splitlines():
        parts = line.split(":", 2)
        if len(parts) < 3:
            continue
        path, raw_number, text = parts
        if not raw_number.isdigit():
            continue
        scanned.add(path)
        matches.append(
            FileMatch(
                path=Path(path),
                line_number=int(raw_number),
                line=_sanitize(text.strip(), query),
                label=_relative(path, base),
            )
        )
        if len(matches) >= limit:
            break
    return matches, len(scanned)


def _iter_files(base: Path) -> Iterator[Path]:
    """Every searchable file under ``base``, or just ``base`` if it is a file.

    ``--path`` accepts a single file as readily as a directory, and
    ``Path.rglob`` on a file yields nothing at all, so handle both shapes here.
    """
    if base.is_file():
        yield base
        return
    yield from base.rglob("*")


def _search_python(base: Path, query: str, *, limit: int = 100) -> tuple[list[FileMatch], int]:
    from .extract.text import classify_file, read_maybe_compressed

    needle = query.lower().encode("utf-8", errors="replace")
    matches: list[FileMatch] = []
    scanned = 0

    for path in _iter_files(base):
        if not path.is_file() or path.suffix.lower() == ".db":
            continue
        if any(part.startswith(".") and part not in {".htaccess"} for part in path.parts):
            continue
        if classify_file(path) not in {"text", "document", "archive"}:
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue

        scanned += 1
        try:
            content = read_maybe_compressed(path)
        except (OSError, UnicodeDecodeError):
            continue
        lowered = content.lower()
        if needle.decode("utf-8", errors="replace") not in lowered:
            continue

        for number, line in enumerate(content.splitlines(), start=1):
            if needle.decode("utf-8", errors="replace") in line.lower():
                matches.append(
                    FileMatch(
                        path=path,
                        line_number=number,
                        line=_sanitize(line.strip(), query),
                        label=_relative(str(path), base),
                    )
                )
                if len(matches) >= limit:
                    return matches, scanned
    return matches, scanned


def _sanitize(line: str, query: str) -> str:
    """Trim a matched line to a readable window around the hit."""
    if len(line) <= 240:
        return line
    index = line.lower().find(query.lower())
    if index < 0:
        return line[:240] + "..."
    start = max(0, index - CONTEXT_CHARS)
    end = min(len(line), index + len(query) + CONTEXT_CHARS)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(line) else ""
    return f"{prefix}{line[start:end]}{suffix}"


def _relative(path: str, base: Path) -> str:
    try:
        return str(Path(path).relative_to(base))
    except ValueError:
        return str(path)


# -- URL and handle search ----------------------------------------------
def find_urls(
    db: CaseDatabase, registry: ToolRegistry, root: Path, *, limit: int = 500
) -> list[str]:
    """Every URL in the database plus any found in evidence files."""
    urls = {
        row["value"]
        for row in db.list_entities("url")
    }
    for match, _ in iter_matches(registry, root, r"https?://[^\s\"'<>)]+", limit=limit):
        urls.add(normalize_url(match))
    return sorted(urls)


def find_handles(
    db: CaseDatabase, registry: ToolRegistry, root: Path, *, limit: int = 500
) -> list[str]:
    """Usernames recorded in the database plus @handles seen in evidence."""
    handles = {row["value"].lstrip("@").lower() for row in db.list_entities("username")}
    for match, _ in iter_matches(registry, root, r"(?<![\w/])@([A-Za-z0-9][A-Za-z0-9._-]{1,38})", limit=limit):
        handles.add(match.lower())
    return sorted(handles)


def iter_matches(
    registry: ToolRegistry, root: str | Path, pattern: str, *, limit: int = 200
) -> Iterator[tuple[str, str]]:
    """Yield ``(match, "path:line")`` for a regex over the files under ``root``."""
    base = Path(root)
    if not base.exists():
        return
    compiled = re.compile(pattern)
    emitted = 0

    if registry.available("ripgrep"):
        proc = registry.try_run(
            "ripgrep",
            ["--only-matching", "--color=never", "-o", "-e", pattern, str(base)],
            timeout=60,
        )
        if proc is not None:
            for line in proc.stdout.splitlines():
                text = line.strip()
                if not text:
                    continue
                yield text, ""
                emitted += 1
                if limit and emitted >= limit:
                    return
            return

    from .extract.text import read_maybe_compressed

    for path in sorted(_iter_files(base)):
        if not path.is_file() or path.suffix.lower() == ".db":
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            content = read_maybe_compressed(path)
        except (OSError, UnicodeDecodeError):
            continue
        for number, line in enumerate(content.splitlines(), start=1):
            for match in compiled.finditer(line):
                yield (match.group(1) if match.groups() else match.group(0)), f"{path}:{number}"
                emitted += 1
                if limit and emitted >= limit:
                    return


# -- rendering -----------------------------------------------------------
def render(result: SearchResult, *, show_body: bool = False) -> str:
    lines: list[str] = []
    if result.empty:
        return f"No matches for {result.query!r}."

    if result.entity_hits:
        lines.append(f"Entities ({len(result.entity_hits)}):")
        for hit in result.entity_hits[:15]:
            lines.append(f"  [{hit['kind']:<12}] {hit['value']}")
        if len(result.entity_hits) > 15:
            lines.append(f"  ... {len(result.entity_hits) - 15} more")
        lines.append("")

    if result.note_hits:
        lines.append(f"Notes ({len(result.note_hits)}):")
        for hit in result.note_hits[:10]:
            preview = hit["body"].replace("\n", " ")[:140]
            lines.append(f"  [{hit['created_at']}] {preview}")
        lines.append("")

    if result.file_hits:
        lines.append(f"Files ({len(result.file_hits)} in {result.files_scanned} scanned):")
        for match in result.file_hits[:40]:
            lines.append(f"  {match.location}")
            lines.append(f"      {match.line}")
        if len(result.file_hits) > 40:
            lines.append(f"  ... {len(result.file_hits) - 40} more")
        lines.append("")

    if result.db_hits:
        lines.append(f"Index ({len(result.db_hits)}):")
        for hit in result.db_hits[:20]:
            body = hit.get("snippet") or hit.get("body", "").replace("\n", " ")
            lines.append(f"  [{hit['kind']:<18}] {body[:160]}")
        lines.append("")

    if show_body:
        for hit in result.db_hits:
            lines.append("-" * 60)
            lines.append(f"{hit['kind']} from {hit['source']}")
            lines.append(hit.get("body", "")[:2000])
    return "\n".join(lines).rstrip()
