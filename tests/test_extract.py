"""Tests for metadata extraction and text/string scanning."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from osint.extract import documents, images, text
from tests.conftest import FakeRegistry


# -- file classification -------------------------------------------------
@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("notes.txt", "text"),
        ("readme.md", "text"),
        ("data.json", "text"),
        ("photo.jpg", "image"),
        ("photo.PNG", "image"),
        ("report.pdf", "document"),
        ("sheet.xlsx", "document"),
        ("bundle.zip", "archive"),
        ("tool.exe", "binary"),
    ],
)
def test_classify_file(tmp_path: Path, name: str, expected: str) -> None:
    path = tmp_path / name
    path.write_bytes(b"hello world this is text")
    assert text.classify_file(path) == expected


def test_detect_kind() -> None:
    assert documents.detect_kind("a/b/c.PDF") == "pdf"
    assert documents.detect_kind("x.jpeg") == "image"
    assert documents.detect_kind("x.docx") == "docx"


# -- OOXML / ODF ---------------------------------------------------------
CORE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<cp:coreProperties
    xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
    xmlns:dc="http://purl.org/dc/elements/1.1/"
    xmlns:dcterms="http://purl.org/dc/terms/">
  <dc:title>Incident Report</dc:title>
  <dc:creator>Alice Example</dc:creator>
  <cp:lastModifiedBy>Bob Builder</cp:lastModifiedBy>
  <dcterms:created>2023-04-05T06:07:08Z</dcterms:created>
  <dcterms:modified>2024-01-02T03:04:05Z</dcterms:modified>
  <cp:keywords>breach, logs</cp:keywords>
</cp:coreProperties>
"""

APP_XML = """<?xml version="1.0"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
  <Application>Microsoft Office Word</Application>
  <Company>Acme Corp</Company>
  <TotalTime>42</TotalTime>
</Properties>
"""

DOCUMENT_XML = """<?xml version="1.0"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>Contact alice@acme.test about breach.example.com</w:t></w:r></w:p>
    <w:p><w:r><w:t>Second paragraph of evidence.</w:t></w:r></w:p>
  </w:body>
</w:document>
"""


@pytest.fixture
def docx_file(tmp_path: Path) -> Path:
    path = tmp_path / "incident.docx"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("docProps/core.xml", CORE_XML)
        archive.writestr("docProps/app.xml", APP_XML)
        archive.writestr("word/document.xml", DOCUMENT_XML)
    return path


def test_docx_metadata(docx_file: Path) -> None:
    meta = documents.extract(FakeRegistry(), docx_file)
    assert meta.kind == "docx"
    assert meta.properties["creator"] == "Alice Example"
    assert meta.properties["title"] == "Incident Report"
    assert meta.properties["lastmodifiedby"] == "Bob Builder"


def test_docx_dates_are_parsed(docx_file: Path) -> None:
    meta = documents.extract(FakeRegistry(), docx_file)
    assert meta.dates["created"].startswith("2023-04-05")
    assert meta.dates["modified"].startswith("2024-01-02")


def test_docx_app_properties(docx_file: Path) -> None:
    meta = documents.extract(FakeRegistry(), docx_file)
    assert meta.properties["company"] == "Acme Corp"


def test_docx_text_extracted(docx_file: Path) -> None:
    meta = documents.extract(FakeRegistry(), docx_file)
    assert "breach.example.com" in meta.text
    assert "alice@acme.test" in meta.text


def test_docx_entities(docx_file: Path) -> None:
    meta = documents.extract(FakeRegistry(), docx_file)
    pairs = documents.as_entities(meta)
    # Both creator and lastModifiedBy map to "person", so keep them as a list.
    people = {value for kind, value in pairs if kind == "person"}
    assert people == {"Alice Example", "Bob Builder"}
    assert ("email", "alice@acme.test") in pairs


def test_docx_timeline_events(docx_file: Path) -> None:
    meta = documents.extract(FakeRegistry(), docx_file)
    assert len(documents.timeline_events(meta)) == 2


def test_xlsx_shared_strings(tmp_path: Path) -> None:
    path = tmp_path / "sheet.xlsx"
    shared = """<?xml version="1.0"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <si><t>breach.example.com</t></si><si><t>10.0.0.5</t></si>
</sst>"""
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("docProps/core.xml", CORE_XML)
        archive.writestr("xl/sharedStrings.xml", shared)
    meta = documents.extract(FakeRegistry(), path)
    assert "breach.example.com" in meta.text


def test_broken_zip_reports_error(tmp_path: Path) -> None:
    path = tmp_path / "broken.docx"
    path.write_bytes(b"PK not really a zip")
    meta = documents.extract(FakeRegistry(), path)
    assert not meta.ok


def test_missing_file_reports_error(tmp_path: Path) -> None:
    meta = documents.extract(FakeRegistry(), tmp_path / "nope.pdf")
    assert not meta.ok


# -- PDF -----------------------------------------------------------------
def test_pdf_info_parsing_from_raw_bytes(tmp_path: Path) -> None:
    path = tmp_path / "doc.pdf"
    path.write_bytes(
        b"%PDF-1.4\n"
        b"/Author (Carol Author)\n/Title (Leaked Notes)\n"
        b"/Producer (LaTeX)\n/CreationDate (D:20230115101200Z)\n"
        b"trailer\n"
    )
    meta = documents.extract(FakeRegistry(), path, want_text=False)
    assert meta.properties.get("author") == "Carol Author"
    assert meta.properties.get("title") == "Leaked Notes"


def test_pdf_date_normalised(tmp_path: Path) -> None:
    path = tmp_path / "doc.pdf"
    path.write_bytes(b"%PDF-1.4\n/CreationDate (D:20230115101200Z)\n")
    meta = documents.extract(FakeRegistry(), path, want_text=False)
    assert meta.dates.get("creationdate", "").startswith("2023-01-15")


def test_pdfinfo_text_parsing() -> None:
    parsed = documents.parse_pdfinfo("Title: Something\nAuthor: Someone\nPages: 3")
    assert parsed["title"] == "Something"
    assert parsed["pages"] == "3"


def test_pdfinfo_xml_parsing() -> None:
    # pdfinfo -meta emits XMP with prefixed tags, so the prefix must be dropped.
    xml = '<rdf:Description><dc:title>XML Title</dc:title></rdf:Description>'
    parsed = documents.parse_pdfinfo(xml)
    assert parsed["title"] == "XML Title"


def test_pdf_text_recovery_from_stream(tmp_path: Path) -> None:
    path = tmp_path / "plain.pdf"
    path.write_bytes(b"%PDF-1.4\nstream\nBT (Hello Evidence) Tj ET\nendstream\n")
    assert "Hello Evidence" in documents._pdf_text_raw(path)


# -- plaintext -----------------------------------------------------------
def test_plaintext_extraction(tmp_path: Path) -> None:
    path = tmp_path / "notes.txt"
    path.write_text("line one\nline two\nflag{abc}\n", encoding="utf-8")
    meta = documents.extract(FakeRegistry(), path)
    assert meta.kind == "txt"
    assert "flag{abc}" in meta.text


# -- images --------------------------------------------------------------
def _write(path: Path, blob: bytes) -> Path:
    path.write_bytes(blob)
    return path


@pytest.mark.parametrize(
    ("blob", "expected"),
    [
        (b"\x89PNG\r\n\x1a\n\x00\x00\x00\r", "PNG"),
        (b"\xff\xd8\xff\xe0\x00\x10JFIF", "JPEG"),
        (b"GIF89a\x01\x00", "GIF"),
        (b"BM6\x00\x00\x00", "BMP"),
        (b"RIFF\x00\x00\x00\x00WEBPVP8 ", "WEBP"),
        (b"II*\x00\x08\x00\x00\x00", "TIFF"),
        (b"not an image at all", ""),
    ],
)
def test_sniff(tmp_path: Path, blob: bytes, expected: str) -> None:
    assert images._sniff(_write(tmp_path / "probe", blob)) == expected


def test_sniff_missing_file(tmp_path: Path) -> None:
    assert images._sniff(tmp_path / "nope") == ""


def test_exif_date_iso_conversion() -> None:
    assert images._as_iso("2024:03:17 14:05:09").startswith("2024-03-17T14:05:09")
    # EXIF values arrive NUL-padded; the padding is stripped, not fatal.
    assert images._as_iso("2024:03:17 14:05:09\x00").startswith("2024-03-17T14:05:09")
    assert images._as_iso("garbage") == ""
    assert images._as_iso("") == ""


def test_post_process_splits_north_east() -> None:
    meta = images.ImageMetadata(path=Path("x.jpg"), tags={"gpsposition": "51.5 N 0.1 W"})
    images._post_process(meta)
    assert meta.gps is not None
    assert meta.gps["gpslatitude"] == 51.5
    assert meta.gps["gpslongitude"] == -0.1


def test_post_process_prefers_datetimeoriginal() -> None:
    meta = images.ImageMetadata(
        path=Path("x.jpg"),
        tags={"datetime": "2020:01:01 00:00:00", "datetimeoriginal": "2024:03:17 14:05:09"},
    )
    images._post_process(meta)
    assert meta.dates["datetimeoriginal"].startswith("2024-03-17")


def test_exiftool_json_group_prefixes_are_stripped() -> None:
    payload = {"EXIF:DateTimeOriginal": "2024:03:17 14:05:09", "File:FileType": "PNG"}
    meta = images._from_dict(Path("x.png"), payload, tool="exiftool")
    assert meta.format == "PNG"
    assert meta.dates["datetimeoriginal"].startswith("2024-03-17")


def test_render_exif_rational() -> None:
    assert images._render_exif((51, 2)) == 25.5
    assert images._render_exif(b"Alice\x00") == "Alice"


def test_missing_image_reports_error(tmp_path: Path) -> None:
    meta = images.extract(FakeRegistry(), tmp_path / "nope.png")
    assert not meta.ok


def test_image_entities_from_tags() -> None:
    meta = images.ImageMetadata(path=Path("x.jpg"), tags={"artist": "Alice", "make": "Canon"})
    pairs = dict(images.as_entities(meta))
    assert pairs["person"] == "Alice"
    assert pairs["organization"] == "Canon"


def test_image_dates_become_timeline_events() -> None:
    meta = images.ImageMetadata(path=Path("x.jpg"), dates={"datetimeoriginal": "2024-03-17T14:05:09+00:00"})
    label, stamp = images.timeline_events(meta)[0]
    assert label == "image datetimeoriginal: x.jpg"
    assert stamp.startswith("2024-03-17")


def test_image_gps_entity() -> None:
    meta = images.ImageMetadata(path=Path("x.jpg"), gps={"gpslatitude": 51.5, "gpslongitude": -0.12})
    pairs = dict(images.as_entities(meta))
    assert pairs["gps"] == "51.500000,-0.120000"


def test_image_gps_entity_handles_dms_tuples() -> None:
    """Pillow hands back (deg, min, sec) tuples, which used to drop the pivot."""
    meta = images.ImageMetadata(
        path=Path("x.jpg"),
        gps={
            "gpslatitude": (51.0, 30.0, 26.64),
            "gpslatitude ref": "N",
            "gpslongitude": (0.0, 7.0, 40.08),
            "gpslongitude ref": "W",
        },
    )
    assert dict(images.as_entities(meta))["gps"] == "51.507400,-0.127800"


def test_image_gps_entity_applies_hemisphere_refs() -> None:
    """Refs are stored unsigned; southern/western photos must not land in N/E."""
    meta = images.ImageMetadata(
        path=Path("x.jpg"),
        gps={
            "gpslatitude": (33.0, 52.0, 0.0),
            "gpslatituderef": "S",
            "gpslongitude": (151.0, 12.0, 0.0),
            "gpslongituderef": "E",
        },
    )
    assert dict(images.as_entities(meta))["gps"] == "-33.866667,151.200000"


def test_image_gps_entity_handles_rational_pairs() -> None:
    meta = images.ImageMetadata(
        path=Path("x.jpg"),
        gps={"gpslatitude": (5150, 100), "gpslongitude": (12, 100), "gpslongituderef": "W"},
    )
    assert dict(images.as_entities(meta))["gps"] == "51.500000,-0.120000"


def test_format_gps_reads_both_ref_spellings() -> None:
    assert images.format_gps({"gpslatitude": 51.5, "gpslongitude": -0.12}) == "51.50000 N, 0.12000 W"
    spaced = {"gpslatitude": (51.0, 30.0, 26.64), "gpslatitude ref": "N",
              "gpslongitude": (0.0, 7.0, 40.08), "gpslongitude ref": "W"}
    assert images.format_gps(spaced) == "51.50740 N, 0.12780 W"
    unspaced = {"gpslatitude": (33.0, 52.0, 0.0), "gpslatituderef": "S",
                "gpslongitude": (151.0, 12.0, 0.0), "gpslongituderef": "E"}
    assert images.format_gps(unspaced) == "33.86667 S, 151.20000 E"
    assert images.format_gps(None) == ""
    assert images.format_gps({}) == ""


def test_image_gps_refs_survive_pillow_tag_spelling() -> None:
    """Pillow emits gpslongituderef; _post_process used to miss it entirely."""
    meta = images.ImageMetadata(
        path=Path("x.jpg"),
        tags={"gpslatitude": (51.0, 30.0, 26.64), "gpslatituderef": "N",
              "gpslongitude": (0.0, 7.0, 40.08), "gpslongituderef": "W"},
    )
    images._post_process(meta)
    assert meta.gps["gpslongitude ref"] == "W"
    assert dict(images.as_entities(meta))["gps"] == "51.507400,-0.127800"


def test_image_timeline_events() -> None:
    meta = images.ImageMetadata(path=Path("x.jpg"), dates={"datetimeoriginal": "2024-03-17T14:05:09+00:00"})
    label, stamp = images.timeline_events(meta)[0]
    assert label == "image datetimeoriginal: x.jpg"
    assert stamp.startswith("2024-03-17")


# -- text / strings ------------------------------------------------------
def test_strings_python_finds_ascii(tmp_path: Path) -> None:
    path = _write(tmp_path / "blob.bin", b"\x00\x00" + b"visible-string-here" + b"\x00\x00")
    found = text._strings_python(path, 6, 100)
    assert "visible-string-here" in found


def test_strings_python_finds_utf16(tmp_path: Path) -> None:
    path = _write(tmp_path / "wide.bin", "wide-secret-string".encode("utf-16-le"))
    found = text._strings_python(path, 6, 100)
    assert "wide-secret-string" in found


def test_strings_with_offsets(tmp_path: Path) -> None:
    path = _write(tmp_path / "blob.bin", b"pad-pad-marker-value-tail")
    hits = text.strings_with_offsets(FakeRegistry(), path, min_length=6)
    assert any("marker" in hit.value for hit in hits)
    assert all(hit.offset >= 0 for hit in hits)


def test_read_maybe_compressed_gzip(tmp_path: Path) -> None:
    import gzip

    path = tmp_path / "log.gz"
    path.write_bytes(gzip.compress(b"compressed evidence here"))
    assert "compressed evidence" in text.read_maybe_compressed(path)


def test_walk_skips_noise_dirs(tmp_path: Path) -> None:
    (tmp_path / "keep.txt").write_text("a" * 20)
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "junk.txt").write_text("b" * 20)
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("c" * 20)
    found = {path.name for path in text.walk(tmp_path)}
    assert "keep.txt" in found
    assert "junk.txt" not in found
    assert "config" not in found


def test_walk_on_single_file(tmp_path: Path) -> None:
    path = tmp_path / "a.txt"
    path.write_text("x" * 20)
    assert list(text.walk(path)) == [path]


def test_list_and_extract_zip(tmp_path: Path) -> None:
    archive = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("inner/notes.txt", "flag{inside_zip}\n")
    names = text.list_archive(archive)
    assert "inner/notes.txt" in names
    written = text.extract_archive(archive, tmp_path / "out")
    assert any(path.name == "notes.txt" for path in written)


def test_extract_archive_refuses_path_traversal(tmp_path: Path) -> None:
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("../escaped.txt", "pwned")
    dest = tmp_path / "out"
    written = text.extract_archive(archive, dest)
    assert written == []
    assert not (tmp_path / "escaped.txt").exists()


def test_hash_file(tmp_path: Path) -> None:
    import hashlib

    path = _write(tmp_path / "a.bin", b"content")
    assert text.hash_file(path) == hashlib.sha256(b"content").hexdigest()


def test_strings_from_missing_file(tmp_path: Path) -> None:
    result = text.strings_from_file(FakeRegistry(), tmp_path / "nope.bin")
    assert not result.ok


def test_summarize_scan() -> None:
    result = text.ScanResult(path=Path("a"), size=10, strings=["one", "two"])
    summary = text.summarize_scan([result])
    assert summary["files"] == 1
    assert summary["strings"] == 2
