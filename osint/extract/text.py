"""Text and binary string scanning, plus recursive file discovery.

Two jobs:

* ``strings`` on an unknown binary, when the native tool is there.
* A stdlib fallback that walks the file looking for printable runs, so the
  feature still works on a stripped-down box.

:func:`walk` is what ``osint scan`` uses to find candidate challenge files.
"""

from __future__ import annotations

import bz2
import gzip
import lzma
import re
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - typing only
    from ..tools import ToolRegistry

PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{6,}")
WIDE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")

#: Extensions the engine can usefully mine for text.
TEXT_EXTENSIONS = {
    ".txt", ".md", ".rst", ".log", ".csv", ".tsv", ".json", ".yaml", ".yml",
    ".xml", ".html", ".htm", ".php", ".py", ".rb", ".pl", ".sh", ".bash", ".ps1",
    ".js", ".ts", ".sql", ".ini", ".cfg", ".conf", ".env", ".gitignore", ".srt",
    ".vtt", ".eml", ".ics", ".toml", ".properties", ".htaccess", ".bak", ".old",
    ".swp", ".dmp", ".pcap", ".har", ".kdbx",
}

IMAGE_EXTENSIONS = {
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".heic", ".ico", ".avif",
}

DOCUMENT_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods", ".odp", ".rtf",
}

ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".tgz"}

BINARY_EXTENSIONS = {".exe", ".dll", ".so", ".dylib", ".bin", ".elf", ".class", ".jar", ".apk"}

SKIP_DIRS = {
    ".git", ".svn", "__pycache__", "node_modules", ".venv", "venv", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", "osint-workspace", ".cache", "dist", "build",
}

MAX_TEXT_BYTES = 8 * 1024 * 1024


@dataclass
class StringHit:
    value: str
    offset: int = 0
    context: str = ""


@dataclass
class ScanResult:
    path: Path
    kind: str = ""
    size: int = 0
    strings: list[str] = field(default_factory=list)
    text: str = ""
    archives: list[str] = field(default_factory=list)
    error: str = ""
    tool: str = ""

    @property
    def ok(self) -> bool:
        return not self.error


def strings_from_file(
    registry: ToolRegistry, path: str | Path, *, min_length: int = 6, limit: int = 20000
) -> ScanResult:
    """Extract printable strings from a file, native tool first."""
    target = Path(path)
    result = ScanResult(path=target)
    if not target.exists():
        result.error = f"file not found: {target}"
        return result
    result.size = target.stat().st_size
    suffix = target.suffix.lower()

    if suffix in IMAGE_EXTENSIONS:
        result.kind = "image"
    elif suffix in DOCUMENT_EXTENSIONS:
        result.kind = "document"
    elif suffix in ARCHIVE_EXTENSIONS:
        result.kind = "archive"
        result.archives = list_archive(target)
    elif suffix in TEXT_EXTENSIONS:
        result.kind = "text"
    elif suffix in BINARY_EXTENSIONS or result.size > MAX_TEXT_BYTES:
        result.kind = "binary"
    else:
        result.kind = "text"

    # Unknown extension: sniff for readable content before treating as binary.
    if result.kind == "text" and suffix not in TEXT_EXTENSIONS and not _looks_textual(target):
        result.kind = "binary"

    if result.kind in {"text", "document"} and result.size <= MAX_TEXT_BYTES:
        result.text = _read_text(target)
        result.tool = "stdlib"
        if result.kind == "text":
            result.strings = _lines(result.text, min_length, limit)
            return result

    proc = registry.try_run("strings", ["-n", str(min_length), str(target)], timeout=60)
    if proc is not None and proc.stdout.strip():
        result.strings = _lines(proc.stdout, min_length, limit)
        result.tool = "strings"
        return result

    if proc is None:
        result.strings = _strings_python(target, min_length, limit)
        result.tool = "python"
    else:
        result.strings = _strings_python(target, min_length, limit)
        result.tool = "python"
        result.error = proc.stderr.strip()[:200]
    if not result.strings and not result.text:
        result.error = result.error or "no strings found"
    return result


def _lines(text: str, min_length: int, limit: int) -> list[str]:
    out = []
    for line in text.splitlines():
        stripped = line.strip()
        if len(stripped) >= min_length:
            out.append(stripped[:500])
            if len(out) >= limit:
                break
    return out


def _strings_python(path: Path, min_length: int, limit: int) -> list[str]:
    """stdlib printable-string scan, including UTF-16LE runs."""
    try:
        blob = path.read_bytes()
    except OSError:
        return []
    out: list[str] = []
    for match in PRINTABLE_RE.finditer(blob):
        if len(match.group(0)) >= min_length:
            out.append(match.group(0).decode("ascii", errors="replace")[:500])
        if len(out) >= limit:
            return out
    for match in WIDE_RE.finditer(blob):
        try:
            decoded = match.group(0).decode("utf-16-le")
        except UnicodeDecodeError:
            continue
        if len(decoded) >= min_length:
            out.append(decoded[:500])
        if len(out) >= limit:
            break
    return out


def strings_with_offsets(
    registry: ToolRegistry, path: str | Path, *, min_length: int = 6
) -> list[StringHit]:
    """Strings plus their byte offset -- useful for pointing at a finding."""
    target = Path(path)
    try:
        blob = target.read_bytes()
    except OSError:
        return []
    hits: list[StringHit] = []
    for match in PRINTABLE_RE.finditer(blob):
        if len(match.group(0)) < min_length:
            continue
        value = match.group(0).decode("ascii", errors="replace")
        start = max(0, match.start() - min_length)
        end = min(len(blob), match.end() + min_length)
        hits.append(
            StringHit(
                value=value,
                offset=match.start(),
                context=" ".join(blob[start:end].decode("latin-1", errors="replace").split()),
            )
        )
    return hits


def _read_text(path: Path) -> str:
    # utf-8-sig first: challenge files written by Windows tooling carry a BOM,
    # and leaving it in corrupts the first clue on the line.
    for encoding in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            return path.read_text(encoding=encoding)
        except UnicodeDecodeError:
            continue
        except OSError:
            return ""
    return ""


def _looks_textual(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            chunk = handle.read(4096)
    except OSError:
        return False
    if not chunk:
        return True
    if b"\x00" in chunk:
        return False
    printable = sum(1 for byte in chunk if 32 <= byte <= 126 or byte in (9, 10, 13))
    return printable / len(chunk) > 0.85


def read_maybe_compressed(path: str | Path, *, max_bytes: int = MAX_TEXT_BYTES) -> str:
    """Read a text file, transparently handling gzip/bz2/xz."""
    target = Path(path)
    raw = target.read_bytes()[:max_bytes]
    if target.suffix == ".gz" or raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(target.read_bytes())
        except OSError:
            return ""
    elif target.suffix == ".bz2" or raw[:3] == b"BZh":
        try:
            raw = bz2.decompress(target.read_bytes())
        except OSError:
            return ""
    elif target.suffix == ".xz" or raw[:6] == b"\xfd7zXZ\x00":
        try:
            raw = lzma.decompress(target.read_bytes())
        except (OSError, lzma.LZMAError):
            return ""
    return raw.decode("utf-8-sig", errors="replace")


def list_archive(path: str | Path) -> list[str]:
    """Names inside a zip/tar archive; empty for other formats."""
    target = Path(path)
    names: list[str] = []
    if zipfile.is_zipfile(target):
        try:
            with zipfile.ZipFile(target) as archive:
                names = archive.namelist()
        except (OSError, zipfile.BadZipFile):
            return []
        return names[:500]
    try:
        import tarfile

        if tarfile.is_tarfile(target):
            with tarfile.open(target) as archive:
                names = archive.getnames()
            return names[:500]
    except (OSError, tarfile.TarError):
        return []
    return []


def extract_archive(path: str | Path, dest: Path) -> list[Path]:
    """Unpack a zip/tar archive into ``dest``, refusing paths that escape it."""
    target = Path(path)
    dest.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []

    def safe(name: str) -> Path | None:
        candidate = (dest / name).resolve()
        try:
            candidate.relative_to(dest.resolve())
        except ValueError:
            return None
        return candidate

    if zipfile.is_zipfile(target):
        try:
            with zipfile.ZipFile(target) as archive:
                for member in archive.namelist():
                    out = safe(member)
                    if out is None or member.endswith("/"):
                        continue
                    out.parent.mkdir(parents=True, exist_ok=True)
                    out.write_bytes(archive.read(member))
                    written.append(out)
        except (OSError, zipfile.BadZipFile):
            return written
        return written

    try:
        import tarfile

        with tarfile.open(target) as archive:
            for member in archive.getmembers():
                if not member.isfile():
                    continue
                out = safe(member.name)
                if out is None:
                    continue
                extracted = archive.extractfile(member)
                if extracted is None:
                    continue
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(extracted.read())
                written.append(out)
    except (OSError, tarfile.TarError):
        return written
    return written


def hash_file(path: str | Path, algorithm: str = "sha256") -> str:
    import hashlib

    digest = hashlib.new(algorithm)
    try:
        with Path(path).open("rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                digest.update(chunk)
    except OSError:
        return ""
    return digest.hexdigest()


# -- file discovery ------------------------------------------------------
def walk(
    root: str | Path,
    *,
    kinds: tuple[str, ...] = ("text", "image", "document", "archive", "binary"),
    max_size: int = 64 * 1024 * 1024,
    recursive: bool = True,
) -> Iterator[Path]:
    """Yield interesting files under ``root``, skipping noise directories."""
    base = Path(root)
    if base.is_file():
        yield base
        return

    pattern = "**/*" if recursive else "*"
    for path in sorted(base.glob(pattern)):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() == ".db":
            continue
        try:
            if path.stat().st_size > max_size:
                continue
        except OSError:
            continue
        if classify_file(path) in kinds:
            yield path


def classify_file(path: str | Path) -> str:
    """Bucket a file into one of the scan kinds."""
    target = Path(path)
    suffix = target.suffix.lower()
    if suffix in TEXT_EXTENSIONS:
        return "text"
    if suffix in IMAGE_EXTENSIONS:
        return "image"
    if suffix in DOCUMENT_EXTENSIONS:
        return "document"
    if suffix in ARCHIVE_EXTENSIONS:
        return "archive"
    if suffix in BINARY_EXTENSIONS:
        return "binary"
    if target.name in {"Makefile", "Dockerfile", "README", "LICENSE"}:
        return "text"
    if _looks_textual(target):
        return "text"
    return "binary"


def text_candidates(paths: list[Path]) -> list[Path]:
    return [path for path in paths if classify_file(path) == "text"]


def summarize_scan(results: list[ScanResult]) -> dict[str, Any]:
    return {
        "files": len(results),
        "strings": sum(len(item.strings) for item in results),
        "bytes": sum(item.size for item in results),
        "errors": [item.error for item in results if item.error],
        "archives": [str(item.path) for item in results if item.archives],
    }
