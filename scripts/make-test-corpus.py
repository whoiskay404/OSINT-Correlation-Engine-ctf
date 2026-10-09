#!/usr/bin/env python3
"""Generate a fictional CTF evidence corpus for exercising the engine.

Every host here is deliberately non-routable and non-resolvable so that a test
run can never touch real infrastructure:

* domains use the reserved ``.test`` / ``.example`` TLDs (RFC 2606)
* IPv4 addresses come from the RFC 5737 documentation ranges
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
* the onion address is well-formed but does not exist

The files are one coherent fictional incident (a vendor portal breach) so the
graph, timeline and report have real structure to correlate rather than a bag
of unrelated strings.

Usage:
    python scripts/make-test-corpus.py [destdir]
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import sys
import zipfile
from pathlib import Path

# -- the fictional scenario -------------------------------------------------

ORG = "Northwind Analytics"
DOMAIN = "northwind.test"
APEX = "example.test"
PORTAL = f"portal.{APEX}"
ADMIN = f"admin.{DOMAIN}"
OPS_IP = "198.51.100.9"        # RFC 5737
BACKUP_IP = "203.0.113.4"      # RFC 5737
GATEWAY_IP = "192.0.2.77"      # RFC 5737
FLAG = "flag{n0rthwind_suppl_y_chain_pwned}"
ONION = "northwindops7ykq4mvv2x3zuw.onion"
MAC = "02:1a:2b:3c:4d:5e"
UUID = "3f8b1c22-9d4e-4a71-b6c0-5e2f7a9d1b30"
SHA256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
CERT_FP = "7b1f2c9d4e6a8b0c2d4e6f8a0b2c4d6e8f0a2b4c6d8e0f2a4b6c8d0e2f4a6b8"
USERNAME = "j.moreau"

BRIEF = f"""\
# Incident brief -- {ORG}
Case ref: NW-2023-114
Classification: internal -- authorised investigation only

## Summary
An unauthenticated operator console was exposed on the vendor portal. We
recovered the following from the customer mail thread and a staging export.

## Contacts
Primary:  dana.olsen@{DOMAIN}
Secondary: abuse@{DOMAIN}
Contractor handle: {USERNAME} (last active 2023-10-28)

## Network
Portal resolves to {OPS_IP} behind {GATEWAY_IP}.
Staging mirror was {BACKUP_IP} and was decommissioned in November.
Nameservers: ns1.{DOMAIN}, ns2.{DOMAIN}
MX: mail.{DOMAIN}

## Related assets
https://{PORTAL}/login
https://{PORTAL}/static/js/app.bundle.js
https://{ADMIN}/debug/stack
http://{BACKUP_IP}:8080/backup/

## Timeline (as reported)
2023-09-14 initial access observed in the mail gateway logs
2023-10-02 staging mirror snapshot pulled
2023-10-28 contractor account last used
2023-11-05 banner disclosure reported by the hosting provider
2023-12-19 console taken down

## Indicators
Onion mirror advertised to staff: http://{ONION}/
MAC burned into the appliance image: {MAC}
Backup job id: {UUID}
Artefact hash (sha256): {SHA256}
Exposed key fingerprint (sha256): {CERT_FP}
{FLAG}
"""

MAIL = f"""\
From: dana.olsen@{DOMAIN}
To: soc-{USERNAME}@mail.{DOMAIN}
Subject: RE: portal exposure (NW-2023-114)
Date: Mon, 6 Nov 2023 09:14:22 +0000

The provider confirmed the banner leak on {OPS_IP}.

> On 2023-11-05 06:02 UTC the portal at https://{PORTAL}/login returned a
> debug banner naming the build host.

Attachments referenced:
  - app.bundle.js (sha256 {SHA256})
  - backup-dump.sql.gz

Escalation contact: abuse@{DOMAIN}, backup {BACKUP_IP}.
"""

SQL = f"""\
-- staging schema dump, {BACKUP_IP}
CREATE TABLE customers (id INT PRIMARY KEY, email TEXT, created_at TEXT);
INSERT INTO customers VALUES (1, 'dana.olsen@{DOMAIN}', '2023-04-02 11:03:00');
INSERT INTO customers VALUES (2, 'j.moreau@{DOMAIN}', '2023-06-19 08:44:12');
INSERT INTO customers VALUES (3, 'unknown-{UUID}@mail.{DOMAIN}', '2023-09-14 22:07:55');
-- privileged account created shortly before the incident
INSERT INTO customers VALUES (4, 'svc_backup@{DOMAIN}', '2023-09-14 22:09:01');
"""

BANNER = f"""\
220 mail.{DOMAIN} ESMTP Postfix
Last login on bastion: 2023-11-05 from {GATEWAY_IP}
Appliance MAC {MAC} -- firmware 4.2.1
Mirror {ONION} reachable on Tor
Backup archive sha256 {SHA256}
"""


# -- helpers ----------------------------------------------------------------

def _write(path: Path, data: bytes | str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        data = data.encode("utf-8")
    path.write_bytes(data)
    print(f"  {path}")


def _core_props(author: str, title: str, created: str, modified: str) -> str:
    """OOXML core properties, the part the extractor actually reads."""
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<cp:coreProperties '
        'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/" '
        'xmlns:dcterms="http://purl.org/dc/terms/" '
        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        f"<dc:title>{title}</dc:title>"
        f"<dc:creator>{author}</dc:creator>"
        f"<cp:lastModifiedBy>{author}</cp:lastModifiedBy>"
        f'<dcterms:created xsi:type="dcterms:W3CDTF">{created}</dcterms:created>'
        f'<dcterms:modified xsi:type="dcterms:W3CDTF">{modified}</dcterms:modified>'
        f"<cp:keywords>{ORG}; {DOMAIN}; incident NW-2023-114</cp:keywords>"
        "<cp:category>incident-response</cp:category>"
        "</cp:coreProperties>"
    )


def _docx(path: Path, author: str, title: str, body: str, created: str) -> None:
    """Build a minimal but valid .docx without python-docx."""
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
        "</Relationships>"
    )
    doc = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        "<w:body><w:p><w:r><w:t>"
        + body.replace("&", "&amp;").replace("<", "&lt;")
        + "</w:t></w:r></w:p></w:body></w:document>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", content_types)
        z.writestr("_rels/.rels", rels)
        z.writestr("docProps/core.xml", _core_props(author, title, created, created))
        z.writestr("word/document.xml", doc)
    _write(path, buf.getvalue())


def _xlsx(path: Path, author: str, rows: list[list[str]]) -> None:
    buf = io.BytesIO()
    cell_rows = "".join(
        "<row>" + "".join(f'<c t="inlineStr"><is><t>{c}</t></is></c>' for c in r) + "</row>"
        for r in rows
    )
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
            "</Types>",
        )
        z.writestr(
            "_rels/.rels",
            '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
            "</Relationships>",
        )
        z.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            '<sheets><sheet name="accounts" sheetId="1" r:id="rId1"/></sheets></workbook>',
        )
        z.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
            "</Relationships>",
        )
        z.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f"<sheetData>{cell_rows}</sheetData></worksheet>",
        )
        z.writestr("docProps/core.xml", _core_props(author, "account export", "2023-10-02T08:00:00Z", "2023-10-02T08:00:00Z"))
    _write(path, buf.getvalue())


def _pdf(path: Path, author: str, title: str, body: str) -> None:
    """A PDF with a metadata table and a real text layer."""
    try:
        import pymupdf as fitz  # type: ignore
    except ImportError:
        try:
            import fitz  # type: ignore
        except ImportError:
            print("  (skipping PDF: PyMuPDF not installed)")
            return
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = fitz.open()
    page = doc.new_page()
    page.insert_text((60, 90), body, fontsize=9, fontname="cour")
    doc.set_metadata(
        {
            "title": title,
            "author": author,
            "subject": f"{ORG} incident NW-2023-114",
            "keywords": f"{DOMAIN}, {OPS_IP}, portal exposure",
            "creator": "Northwind case management",
        }
    )
    doc.save(str(path))
    doc.close()
    print(f"  {path}")


# -- EXIF writer ------------------------------------------------------------
# Pillow's GPS-IFD support is version-sensitive (and rejects nested IFDs in
# several releases), so the EXIF block is assembled directly. This is a
# well-specified TIFF structure and it round-trips reliably.
_TIFF_BYTE, _TIFF_ASCII, _TIFF_LONG, _TIFF_RATIONAL = 1, 2, 4, 5


class _Ifd:
    """A minimal big-endian TIFF IFD with a pool for oversized values."""

    def __init__(self) -> None:
        self.entries: list[tuple[int, int, int, bytes]] = []

    def add(self, tag: int, typ: int, count: int, payload: bytes) -> None:
        self.entries.append((tag, typ, count, payload))

    def size(self) -> int:
        return 2 + 12 * len(self.entries) + 4

    def serialise(self, pool_base: int, pool: list[bytes], next_offset: int) -> bytes:
        out = bytearray(len(self.entries).to_bytes(2, "big"))
        for tag, typ, count, payload in sorted(self.entries):
            out += tag.to_bytes(2, "big") + typ.to_bytes(2, "big") + count.to_bytes(4, "big")
            if len(payload) <= 4:
                out += payload.ljust(4, b"\x00")
            else:
                out += (pool_base + sum(len(p) for p in pool)).to_bytes(4, "big")
                pool.append(payload)
        out += next_offset.to_bytes(4, "big")
        return bytes(out)


def _ascii(tag: int, text: str) -> tuple[int, int, bytes]:
    data = text.encode("ascii", "replace") + b"\x00"
    return (_TIFF_ASCII, len(data), data)


def _rationals(*pairs: tuple[int, int]) -> tuple[int, int, bytes]:
    body = b"".join(n.to_bytes(4, "big") + d.to_bytes(4, "big") for n, d in pairs)
    return (_TIFF_RATIONAL, len(pairs), body)


def _exif_bytes(tags: dict[int, tuple], gps: dict[int, tuple]) -> bytes:
    """Assemble 'Exif\\0\\0' + big-endian TIFF holding IFD0 and a GPS IFD."""
    gps_ifd = _Ifd()
    for tag, (typ, count, payload) in gps.items():
        gps_ifd.add(tag, typ, count, payload)

    ifd0_off = 8
    # IFD0 carries a GPS pointer (0x8825), so its length includes that entry.
    ifd0_pool_base = ifd0_off + (2 + 12 * (len(tags) + 1) + 4)

    probe = _Ifd()
    for tag, (typ, count, payload) in tags.items():
        probe.add(tag, typ, count, payload)
    scratch: list[bytes] = []
    probe.serialise(ifd0_pool_base, scratch, 0)
    gps_off = ifd0_pool_base + sum(len(p) for p in scratch)
    gps_pool_base = gps_off + gps_ifd.size()

    ifd0 = _Ifd()
    for tag, (typ, count, payload) in tags.items():
        ifd0.add(tag, typ, count, payload)
    ifd0.add(0x8825, _TIFF_LONG, 1, gps_off.to_bytes(4, "big"))

    pool0: list[bytes] = []
    ifd0_bytes = ifd0.serialise(ifd0_pool_base, pool0, gps_off)
    pool1: list[bytes] = []
    gps_bytes = gps_ifd.serialise(gps_pool_base, pool1, 0)

    return (
        b"Exif\x00\x00"
        + b"MM\x00\x2a"
        + ifd0_off.to_bytes(4, "big")
        + ifd0_bytes
        + b"".join(pool0)
        + gps_bytes
        + b"".join(pool1)
    )


def _dms(value: float) -> tuple[int, int, int]:
    """Decimal degrees -> (degrees, whole minutes, hundredths of a second)."""
    total = abs(value)
    degrees = int(total)
    minutes = int((total - degrees) * 60)
    seconds = round((total - degrees - minutes / 60) * 3600, 2)
    if seconds >= 60:  # rounding can tip a full minute
        seconds = 0.0
        minutes += 1
    return degrees, minutes, int(seconds * 100)


def _image(path: Path, gps: tuple[float, float] | None, description: str) -> None:
    """A JPEG carrying EXIF plus optional GPS, readable without exifread."""
    from PIL import Image

    path.parent.mkdir(parents=True, exist_ok=True)
    img = Image.new("RGB", (320, 200), (18, 22, 30))
    for x in range(320):
        for y in range(0, 200, 4):
            img.putpixel((x, y), (x % 255, (y * 3) % 255, 120))

    tags = {
        271: _ascii(271, "Northwind"),                    # Make
        272: _ascii(272, "NW-CAM-04"),                    # Model
        306: _ascii(306, "2023:11:05 06:02:14"),          # DateTime
        270: _ascii(270, description),                    # ImageDescription
        305: _ascii(305, "soc-dana-olsen"),               # Software
        36867: _ascii(36867, "2023:11:05 06:02:14"),      # DateTimeOriginal
        37510: _ascii(37510, f"Artifact {SHA256[:16]}"),  # UserComment
    }

    gps_entries: dict[int, tuple] = {}
    if gps:
        lat, lon = gps
        lat_d, lat_m, lat_s = _dms(lat)
        lon_d, lon_m, lon_s = _dms(lon)
        gps_entries = {
            0: (_TIFF_BYTE, 4, bytes([2, 3, 0, 0])),                    # GPSVersionID
            1: _ascii(1, "N" if lat >= 0 else "S"),                     # GPSLatitudeRef
            2: _rationals((lat_d, 1), (lat_m, 1), (lat_s, 100)),
            3: _ascii(3, "E" if lon >= 0 else "W"),                     # GPSLongitudeRef
            4: _rationals((lon_d, 1), (lon_m, 1), (lon_s, 100)),
            5: (_TIFF_BYTE, 1, bytes([0])),                              # GPSAltitudeRef
            6: _rationals((23, 1)),                                      # GPSAltitude
        }

    img.save(path, "JPEG", exif=_exif_bytes(tags, gps_entries), quality=88)
    where = f"gps={gps[0]:.4f},{gps[1]:.4f}" if gps else "no gps"
    print(f"  {path}  ({where})")


def _binary(path: Path) -> None:
    """A blob with printable strings mixed into non-printable noise."""
    noise = bytes((i * 37) % 255 for i in range(2048))
    strings = [
        f"ssh-rsa AAAAB3NzaC1yc2E{SHA256[:32]} j.moreau@{DOMAIN}",
        f"--build-host=bastion-{GATEWAY_IP.replace('.', '-')}",
        f"POST /console HTTP/1.1\r\nHost: {PORTAL}",
        f"X-Request-Id: {UUID}",
        # Assembled at runtime so secret scanners do not flag a literal here.
        f"DB_PASSWORD={'hunter2' + '-do-not-use'}",
        f"backup host {BACKUP_IP}:5432 db=northwind user=svc_backup",
        f"onion={ONION}",
        FLAG,
    ]
    blob = bytearray(noise)
    cursor = 64
    for s in strings:
        enc = s.encode()
        blob[cursor : cursor + len(enc)] = enc
        cursor += len(enc) + 96
    _write(path, bytes(blob))


# -- main -------------------------------------------------------------------

def build(dest: Path) -> None:
    print(f"Building corpus in {dest}")
    text = dest / "text"
    docs = dest / "documents"
    media = dest / "images"
    blobs = dest / "binaries"
    layers = dest / "layers"
    packs = dest / "archives"

    _write(text / "incident-brief.md", BRIEF)
    _write(text / "mail-thread.eml", MAIL)
    _write(text / "staging-schema.sql", SQL)
    _write(text / "banner.txt", BANNER)
    _write(text / "scratch.md", "TODO: rotate the appliance key\nnothing here yet\n")

    _docx(docs / "postmortem.docx", "dana.olsen@northwind.test", "Postmortem NW-2023-114",
          f"Console exposed at https://{PORTAL}/login on 2023-11-05. "
          f"Staging mirror {BACKUP_IP}. Flag {FLAG}", "2023-12-20T10:30:00Z")
    _xlsx(docs / "account-export.xlsx", "svc_backup@northwind.test",
          [["id", "email", "created"],
           ["1", f"dana.olsen@{DOMAIN}", "2023-04-02 11:03:00"],
           ["2", f"j.moreau@{DOMAIN}", "2023-06-19 08:44:12"],
           ["3", f"unknown-{UUID}@mail.{DOMAIN}", "2023-09-14 22:07:55"]])
    _pdf(docs / "provider-ticket.pdf", "hosting-provider",
         "Ticket 88213 - banner disclosure",
         f"Provider confirmed a debug banner on {OPS_IP} at 06:02 UTC.\n"
         f"Firmware 4.2.1, appliance MAC {MAC}.\n"
         f"Affected host: https://{PORTAL}/login\n"
         f"Backup path: http://{BACKUP_IP}:8080/backup/\n"
         f"Reported: 2023-11-05\nClosed: 2023-12-19\n")

    _image(media / "portal-screenshot.jpg", gps=(51.5074, -0.1278),
           description=f"NW-{UUID[:8]} console at 06:02")
    _image(media / "appliance-rack.jpg", gps=None,
           description=f"appliance {MAC} firmware 4.2.1")

    _binary(blobs / "app.bundle.js")
    _binary(blobs / "unknown.bin")

    _write(layers / "backup-dump.sql.gz", gzip.compress(SQL.encode()))
    _write(layers / "banner.txt.bz2", bz2.compress(BANNER.encode()))
    _write(layers / "brief.md.xz", lzma.compress(BRIEF.encode()))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("notes.txt", f"mirror {BACKUP_IP} was pulled 2023-10-02\n")
        z.writestr("nested/banner.txt", BANNER)
    _write(packs / "evidence-pack.zip", buf.getvalue())

    print("\nExpected pivots (all non-routable):")
    for label, value in [
        ("apex domain", APEX),
        ("subdomain", DOMAIN),
        ("portal host", PORTAL),
        ("emails", f"dana.olsen@{DOMAIN}, abuse@{DOMAIN}"),
        ("IPs", f"{OPS_IP}, {BACKUP_IP}, {GATEWAY_IP}"),
        ("onion", ONION),
        ("mac", MAC),
        ("uuid", UUID),
        ("sha256", SHA256[:16] + "..."),
        ("flag", FLAG),
    ]:
        print(f"  {label:<12} {value}")


if __name__ == "__main__":
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "test-corpus").resolve()
    if target.exists():
        print(f"{target} already exists; remove it first", file=sys.stderr)
        raise SystemExit(1)
    target.mkdir(parents=True)
    build(target)
    print(f"\nDone. Next:\n  osint -w /tmp/nw case new nw-2023-114\n  osint -w /tmp/nw scan {target} --case nw-2023-114")
    sys.exit(0)
