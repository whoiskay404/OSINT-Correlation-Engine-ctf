"""Metadata extraction from challenge documents.

Handles the formats CTF challenges actually ship: PDF, DOCX, XLSX, PPTX and
ODF are all ZIP containers with a properties XML inside, so they share one code
path using only the standard library. Encrypted PDFs and image-only PDFs fall
back to ``pdfinfo`` and ``PyMuPDF``.

Provenance fields are the whole point here -- ``Creator``, ``Producer``,
``LastModifiedBy`` and the ``/Author`` of a PDF frequently name the person or
tooling behind the challenge.
"""

from __future__ import annotations

import contextlib
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - typing only
    from ..tools import ToolRegistry

#: zip -> (property part, human label)
OOXML_PARTS = {
    "docx": ("docProps/core.xml", "word/document.xml"),
    "xlsx": ("docProps/core.xml", "xl/sharedStrings.xml"),
    "pptx": ("docProps/core.xml", "ppt/slides/slide1.xml"),
    "odt": ("meta.xml", "content.xml"),
    "ods": ("meta.xml", "content.xml"),
    "odp": ("meta.xml", "content.xml"),
}

INTERESTING_PROPERTIES = (
    "title",
    "subject",
    "creator",
    "description",
    "keywords",
    "lastmodifiedby",
    "revision",
    "created",
    "modified",
    "category",
    "contentstatus",
    "language",
    "version",
    "generator",
    "initialcreator",
    "editingcycles",
    "editingduration",
)

#: Metadata field -> graph entity kind.
ENTITY_KINDS = {
    "creator": "person",
    "lastmodifiedby": "person",
    "initialcreator": "person",
    "author": "person",
    "publisher": "organization",
    "producer": "organization",
    "creator_tool": "organization",
    "company": "organization",
    "manager": "person",
}

NS = {
    "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
    "dc": "http://purl.org/dc/elements/1.1/",
    "dcterms": "http://purl.org/dc/terms/",
    "meta": "urn:oasis:names:tc:opendocument:xmlns:meta:1.0",
    "office": "urn:oasis:names:tc:opendocument:xmlns:office:1.0",
}


@dataclass
class DocumentMetadata:
    path: Path
    kind: str = ""
    size: int = 0
    pages: int = 0
    encrypted: bool = False
    properties: dict[str, str] = field(default_factory=dict)
    dates: dict[str, str] = field(default_factory=dict)
    text: str = ""
    raw: str = ""
    tool: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error

    def get(self, key: str, default: str = "") -> str:
        return self.properties.get(key.lower().replace(" ", "_"), default)


def detect_kind(path: str | Path) -> str:
    """Lowercased extension for a path, e.g. ``pdf``, ``docx``."""
    suffix = Path(path).suffix.lower().lstrip(".")
    if suffix in {"jpeg", "jpg", "tif", "tiff", "heic", "webp"}:
        return "image"
    return suffix


def extract(registry: ToolRegistry, path: str | Path, *, want_text: bool = True) -> DocumentMetadata:
    """Dispatch to the right reader for ``path``."""
    target = Path(path)
    kind = detect_kind(target)

    if not target.exists():
        result = DocumentMetadata(path=target, kind=kind)
        result.error = f"file not found: {target}"
        return result
    size = target.stat().st_size

    if kind == "pdf":
        return _extract_pdf(registry, target, size, want_text)
    if kind in OOXML_PARTS:
        return _extract_zip_container(target, kind, size, want_text)
    if kind in {"txt", "md", "log", "csv", "json", "yaml", "yml", "xml", "html", "htm", "ini", "conf", "py", "sh"}:
        return _extract_plaintext(target, kind, size)
    if kind in {"png", "jpg", "jpeg", "gif", "bmp", "tiff", "webp"}:
        return _extract_image_shim(registry, target, kind, size)

    result = DocumentMetadata(path=target, kind=kind, size=size)
    result.raw = _strings_via_tool(registry, target)
    if result.raw:
        result.tool = "strings"
    else:
        result.error = f"no extractor for .{kind} files"
    return result


# -- PDF -----------------------------------------------------------------
def _extract_pdf(
    registry: ToolRegistry, target: Path, size: int, want_text: bool
) -> DocumentMetadata:
    result = DocumentMetadata(path=target, kind="pdf", size=size)

    if want_text:
        text = _pdf_text_pymupdf(target)
        if text is not None:
            result.text = text
            result.tool = "pymupdf"
            if text.count("\f") + 1 > 1:
                result.pages = text.count("\f") + 1

    if registry.available("pdfinfo"):
        proc = registry.try_run("pdfinfo", ["-meta", str(target)], timeout=45)
        if proc is not None and proc.stdout.strip():
            for key, value in parse_pdfinfo(proc.stdout).items():
                result.properties.setdefault(key, value)
            result.tool = result.tool or "pdfinfo"
            result.raw = proc.stdout

    if not result.properties:
        fallback = _pdf_info_pymupdf(target)
        if fallback:
            for key, value in fallback.items():
                result.properties.setdefault(key, value)
            result.tool = result.tool or "pymupdf"

    if not result.properties:
        fallback = _pdf_info_raw(target)
        for key, value in fallback.items():
            result.properties.setdefault(key, value)
        result.tool = result.tool or "raw"

    if not result.text:
        result.text = _pdf_text_raw(target)

    for key in ("creationdate", "moddate", "metadata creation date", "metadata modification date"):
        value = result.properties.get(key)
        if value:
            stamp = _as_iso(value)
            if stamp:
                result.dates.setdefault(key.split()[0], stamp)

    if not result.properties and not result.text:
        result.error = "no readable PDF metadata (file may be encrypted or image-only)"
    return result


def parse_pdfinfo(text: str) -> dict[str, str]:
    """Parse ``pdfinfo -meta`` XML or its plain key/value listing."""
    out: dict[str, str] = {}
    if text.lstrip().startswith("<"):
        for match in re.finditer(r"<([\w-]+:)?(\w+)[^>]*>([^<]*)</", text):
            key = match.group(2).lower()
            value = match.group(3).strip()
            if value:
                out.setdefault(key, value)
        return out
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower().replace(" ", "_")
        value = value.strip()
        if key and value:
            out.setdefault(key, value)
    return out


def _pdf_info_pymupdf(target: Path) -> dict[str, str]:
    try:
        import fitz  # PyMuPDF
    except ImportError:
        return {}
    out: dict[str, str] = {}
    try:
        with fitz.open(target) as doc:
            out["pages"] = str(doc.page_count)
            out["encrypted"] = str(doc.is_encrypted)
            info = doc.metadata or {}
            for key, value in info.items():
                if value:
                    out[str(key).lower()] = str(value)
    except Exception:  # noqa: BLE001 - PyMuPDF raises many shapes on broken files
        return {}
    return out


def _pdf_text_pymupdf(target: Path) -> str | None:
    try:
        import fitz  # PyMuPDF
    except ImportError:
        return None
    chunks: list[str] = []
    try:
        with fitz.open(target) as doc:
            for page in doc:
                chunks.append(page.get_text())
    except Exception:  # noqa: BLE001
        return None
    return "\f".join(chunks)


def _pdf_info_raw(target: Path) -> dict[str, str]:
    """Read Info and XMP metadata straight out of the PDF bytes."""
    out: dict[str, str] = {}
    try:
        blob = target.read_bytes()
    except OSError:
        return out

    for match in re.finditer(rb"/(Author|Title|Subject|Creator|Producer|Keywords|CreationDate|ModDate)\s*(\([^)]*\)|<[0-9A-Fa-f\s]+>)", blob):
        key = match.group(1).decode().lower()
        raw = match.group(2)
        if raw.startswith(b"<"):
            hexed = re.sub(rb"[^0-9A-Fa-f]", b"", raw).decode()
            try:
                value = bytes.fromhex(hexed).decode("utf-16-be", errors="replace")
            except ValueError:
                value = ""
        else:
            value = raw[1:-1].decode("latin-1", errors="replace")
        value = value.replace("\\(", "(").replace("\\)", ")").strip()
        if value and key not in out:
            out[key] = value

    for match in re.finditer(
        rb"<x:xmpmeta.*?</x:xmpmeta>|<rdf:RDF.*?</rdf:RDF>", blob, re.S
    ):
        block = match.group(0).decode("utf-8", errors="replace")
        for prop, text in re.findall(r'["\']([\w:]+)["\']\s*>\s*<[^>]+>([^<]+)<', block):
            value = text.strip()
            if value:
                out.setdefault(prop.split(":")[-1].lower(), value)
        for prop, text in re.findall(r"([\w:]+)=\"([^\"]+)\"", block):
            value = text.strip()
            if value:
                out.setdefault(prop.split(":")[-1].lower(), value)
    return out


def _pdf_text_raw(target: Path) -> str:
    """Crude text recovery from uncompressed PDF content streams."""
    try:
        blob = target.read_bytes()
    except OSError:
        return ""
    if b"FlateDecode" in blob:
        return ""
    chunks: list[str] = []
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", blob, re.S):
        body = match.group(1)
        for text in re.findall(rb"\((?:\\.|[^()\\])*\)", body):
            cleaned = text[1:-1]
            cleaned = re.sub(rb"\\([()\\])", rb"\1", cleaned)
            chunks.append(cleaned.decode("latin-1", errors="replace"))
        chunks.append("\f")
    return "".join(chunks)


# -- OOXML / ODF ---------------------------------------------------------
def _extract_zip_container(
    target: Path, kind: str, size: int, want_text: bool
) -> DocumentMetadata:
    result = DocumentMetadata(path=target, kind=kind, size=size, tool="zipfile")
    props_part, text_part = OOXML_PARTS.get(kind, ("", ""))
    try:
        archive = zipfile.ZipFile(target)
    except (zipfile.BadZipFile, OSError) as exc:
        result.error = f"not a readable {kind}: {exc}"
        return result

    with archive:
        names = set(archive.namelist())
        if props_part in names:
            result.properties = parse_core_properties(archive.read(props_part), kind=kind)
        else:
            result.error = f"{kind} has no {props_part} properties part"
        if want_text and text_part in names:
            result.text = parse_shared_strings(archive.read(text_part), names, archive)
        if "docProps/app.xml" in names:
            for key, value in parse_app_properties(archive.read("docProps/app.xml")).items():
                result.properties.setdefault(key, value)
        if kind.startswith("pptx"):
            result.pages = sum(1 for name in names if name.startswith("ppt/slides/slide"))

    for key in ("created", "modified", "printdate", "last_printed"):
        value = result.properties.get(key)
        if value:
            stamp = _as_iso(value)
            if stamp:
                result.dates.setdefault(key, stamp)
    return result


def parse_core_properties(data: bytes, *, kind: str = "docx") -> dict[str, str]:
    """Read the Dublin Core / core-properties XML shared by OOXML and ODF."""
    import xml.etree.ElementTree as ET

    out: dict[str, str] = {}
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return out

    for element in root.iter():
        tag = element.tag.split("}")[-1].lower()
        text = (element.text or "").strip()
        if not text:
            continue
        if tag in {"created", "modified", "printdate"}:
            out[tag] = text
        else:
            out[tag.replace(" ", "_")] = text
    if kind.startswith("od") and "generator" not in out:
        out["generator"] = _tag_value(root, "generator")
    return out


def parse_app_properties(data: bytes) -> dict[str, str]:
    """docProps/app.xml: Application, Company, TotalTime, Pages."""
    import xml.etree.ElementTree as ET

    out: dict[str, str] = {}
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return out
    for element in root.iter():
        tag = element.tag.split("}")[-1].lower()
        text = (element.text or "").strip()
        if text and tag in {"application", "company", "manager", "totaltime", "pages", "words", "appversion", "presentationformat"}:
            out[tag] = text
    return out


def parse_shared_strings(data: bytes, names: set[str], archive: zipfile.ZipFile) -> str:
    """Reconstruct text from an OOXML document part."""
    import xml.etree.ElementTree as ET

    chunks: list[str] = []

    def walk(node: ET.Element) -> None:
        tag = node.tag.split("}")[-1]
        if tag == "t" and (node.text or "").strip():
            chunks.append(node.text.strip())
        elif tag in {"p", "br", "row", "si"}:
            chunks.append("\n")
        for child in node:
            walk(child)

    with contextlib.suppress(ET.ParseError):
        walk(ET.fromstring(data))

    if not chunks and "xl/workbook.xml" in names:
        with contextlib.suppress(ET.ParseError, KeyError, zipfile.BadZipFile):
            walk(ET.fromstring(archive.read("xl/workbook.xml")))
    return "".join(chunks).strip()


def _tag_value(root: Any, tag: str) -> str:
    for element in root.iter():
        if element.tag.split("}")[-1].lower() == tag:
            return (element.text or "").strip()
    return ""


# -- plaintext and images ------------------------------------------------
def _extract_plaintext(target: Path, kind: str, size: int) -> DocumentMetadata:
    result = DocumentMetadata(path=target, kind=kind, size=size, tool="stdlib")
    for encoding in ("utf-8", "latin-1"):
        try:
            result.text = target.read_text(encoding=encoding)
            break
        except UnicodeDecodeError:
            continue
        except OSError as exc:
            result.error = str(exc)
            return result
    if not result.text:
        result.error = "could not decode as text"
    return result


def _extract_image_shim(
    registry: ToolRegistry, target: Path, kind: str, size: int
) -> DocumentMetadata:
    """Route images through the EXIF reader but present it as a document."""
    from .images import extract as extract_image

    result = DocumentMetadata(path=target, kind=kind, size=size, tool="exiftool")
    meta = extract_image(registry, target)
    result.error = meta.error
    result.tool = meta.tool
    result.properties = {key: _stringify(value) for key, value in meta.tags.items() if value != ""}
    result.dates = dict(meta.dates)
    return result


def _strings_via_tool(registry: ToolRegistry, target: Path) -> str:
    proc = registry.try_run("strings", ["-n", "6", str(target)], timeout=45)
    if proc is None:
        return ""
    return proc.stdout


# -- helpers -------------------------------------------------------------
def _as_iso(value: str) -> str:
    from ..timeline import parse_datetime

    text = value.strip()
    if re.match(r"^D:\d{14}", text):
        text = text[2:]
    cleaned = re.sub(r"Z$", "+00:00", text)
    cleaned = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", cleaned)
    parsed = parse_datetime(cleaned)
    return parsed.isoformat() if parsed else ""


def _stringify(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value)
    return str(value)


def as_entities(meta: DocumentMetadata) -> list[tuple[str, str]]:
    """(kind, value) pivots implied by document properties."""
    out: list[tuple[str, str]] = []
    for key, value in meta.properties.items():
        kind = ENTITY_KINDS.get(key.replace(" ", "_"))
        if not kind:
            continue
        text = str(value).strip()
        if text and len(text) < 200:
            out.append((kind, text))
    from ..normalize import EMAIL_SCAN_RE

    blob = " ".join([*meta.properties.values(), meta.text[:5000]])
    for email in EMAIL_SCAN_RE.findall(blob):
        out.append(("email", email.lower()))
    return _dedupe(out)


def timeline_events(meta: DocumentMetadata) -> list[tuple[str, str]]:
    out = []
    for key, stamp in meta.dates.items():
        out.append((f"document {key}: {meta.path.name}", stamp))
    return out


def _dedupe(items: list[tuple[str, str]]) -> list[tuple[str, str]]:
    seen: set[tuple[str, str]] = set()
    out = []
    for item in items:
        if item[1] and item not in seen:
            seen.add(item)
            out.append(item)
    return out
