"""Image metadata: ``exiftool`` first, Pillow as fallback.

GPS coordinates, camera serial numbers and ``Software``/``Artist`` tags are
routinely left in challenge images. Timestamps go straight onto the timeline.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover - typing only
    from ..tools import ToolRegistry

#: EXIF tags worth promoting to graph entities.
INTERESTING_TAGS = {
    "artist": "person",
    "creator": "person",
    "author": "person",
    "copyright": "organization",
    "owner": "person",
    "make": "organization",
    "model": "organization",
    "software": "organization",
    "hostcomputer": "organization",
    "serialnumber": "organization",
    "lensserialnumber": "organization",
    "bodyserialnumber": "organization",
    "imagedescription": "note",
    "comment": "note",
    "xpcomment": "note",
    "xpauthor": "person",
    "xpsubject": "note",
    "location": "note",
    "userscomment": "note",
}

#: EXIF date tags, in the order we prefer them.
DATE_TAGS = (
    "datetimeoriginal",
    "createdate",
    "datetime",
    "modifydate",
    "filedate",
    "gpsdatestamp",
)


@dataclass
class ImageMetadata:
    path: Path
    width: int = 0
    height: int = 0
    format: str = ""
    mode: str = ""
    filesize: int = 0
    tags: dict[str, Any] = field(default_factory=dict)
    gps: dict[str, float] | None = None
    dates: dict[str, str] = field(default_factory=dict)
    raw: str = ""
    tool: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error

    @property
    def megapixels(self) -> float:
        return round(self.width * self.height / 1_000_000, 2) if self.width else 0.0

    def get(self, tag: str, default: str = "") -> str:
        value = self.tags.get(tag.lower())
        return str(value) if value not in (None, "") else default


def extract(registry: ToolRegistry, path: str | Path) -> ImageMetadata:
    """Read metadata from one image file."""
    target = Path(path)
    meta = ImageMetadata(path=target)
    if not target.exists():
        meta.error = f"file not found: {target}"
        return meta
    meta.filesize = target.stat().st_size

    if registry.available("exiftool"):
        result = _via_exiftool(registry, target)
        if result is not None and result.ok:
            return result

    fallback = _via_pillow(target)
    if fallback.ok or not meta.error:
        return fallback
    return fallback


def _via_exiftool(registry: ToolRegistry, target: Path) -> ImageMetadata | None:
    proc = registry.try_run(
        "exiftool", ["-json", "-a", "-u", "-g", "-n", str(target)], timeout=60
    )
    if proc is None:
        return None
    if not proc.stdout.strip():
        result = ImageMetadata(path=target, tool="exiftool")
        result.error = "exiftool returned nothing"
        return result
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError:
        # exiftool without -j support falls back to its flat listing.
        return _parse_exiftool_text(target, proc.combined)

    if not isinstance(payload, list) or not payload:
        return ImageMetadata(path=target, tool="exiftool", error="no metadata found")
    return _from_dict(target, payload[0], tool="exiftool")


def _parse_exiftool_text(target: Path, text: str) -> ImageMetadata:
    result = ImageMetadata(path=target, tool="exiftool", raw=text)
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key and value and not key.startswith("-"):
            result.tags[key] = value
    _post_process(result)
    return result


def _from_dict(target: Path, payload: dict, *, tool: str) -> ImageMetadata:
    """Normalise ``exiftool -json`` output into flat lowercase keys."""
    result = ImageMetadata(path=target, tool=tool)
    for raw_key, value in payload.items():
        if value in (None, "", []):
            continue
        # -g prefixes keys with a group, e.g. "EXIF:DateTimeOriginal".
        key = str(raw_key).split(":")[-1].lower()
        result.tags[key] = value

    result.width = _as_int(result.tags.get("imagewidth") or result.tags.get("exifimagewidth"))
    result.height = _as_int(result.tags.get("imageheight") or result.tags.get("exifimageheight"))
    result.format = str(result.tags.get("filetype", "")) or _sniff(target)
    result.mode = str(result.tags.get("colorcomponents", "") or "")
    _post_process(result)
    return result


def _tag(result: ImageMetadata, *names: str) -> Any:
    """Fetch a tag under any of several spellings.

    Tools disagree on spacing: Pillow yields ``gpslongituderef`` while
    exifread yields ``gpslongitude ref``. Missing the variant silently drops
    the hemisphere, which puts southern and western photos in the wrong
    hemisphere entirely.
    """
    for name in names:
        if name in result.tags:
            return result.tags[name]
    return None


def _post_process(result: ImageMetadata) -> None:
    gps = {}
    latitude = _tag(result, "gpslatitude", "gpslatitude ", "gpslat")
    longitude = _tag(result, "gpslongitude", "gpslongitude ", "gpslon")
    latitude_ref = _tag(result, "gpslatituderef", "gpslatitude ref")
    longitude_ref = _tag(result, "gpslongituderef", "gpslongitude ref")
    if latitude is not None:
        gps["gpslatitude"] = latitude
        if latitude_ref is not None:
            gps["gpslatitude ref"] = latitude_ref
    if longitude is not None:
        gps["gpslongitude"] = longitude
        if longitude_ref is not None:
            gps["gpslongitude ref"] = longitude_ref
    if result.tags.get("gpsposition"):
        match = re.match(
            r"^\s*([\d.]+)\s*([NSEW])\s+([\d.]+)\s*([NSEW])\s*$",
            str(result.tags["gpsposition"]),
        )
        if match:
            gps["gpslatitude"] = float(match.group(1)) * (1 if match.group(2) == "N" else -1)
            gps["gpslongitude"] = float(match.group(3)) * (1 if match.group(4) == "E" else -1)
    if gps:
        result.gps = gps

    for tag in DATE_TAGS:
        value = result.tags.get(tag)
        if value:
            stamp = _as_iso(str(value))
            if stamp:
                result.dates[tag] = stamp
                break
    if "gpsdatestamp" in result.tags:
        stamp = _as_iso(str(result.tags["gpsdatestamp"]))
        if stamp:
            result.dates["gpsdatestamp"] = stamp
    if not result.dates.get("datetimeoriginal") and result.dates.get("createdate"):
        result.dates["datetimeoriginal"] = result.dates["createdate"]


def _via_pillow(target: Path) -> ImageMetadata:
    try:
        from PIL import ExifTags, Image
    except ImportError:
        result = ImageMetadata(path=target, tool="none")
        result.error = (
            "exiftool unavailable and Pillow not installed "
            "(pip install Pillow or sudo apt install libimage-exiftool-perl)"
        )
        return result

    result = ImageMetadata(path=target, tool="pillow")
    try:
        with Image.open(target) as image:
            result.width, result.height = image.size
            result.format = image.format or ""
            result.mode = image.mode
            info = {str(k).lower(): str(v) for k, v in (image.info or {}).items()}
            exif_raw = image.getexif()
    except (OSError, ValueError) as exc:
        result.error = f"cannot read image: {exc}"
        return result

    if exif_raw:
        for tag_id, value in exif_raw.items():
            name = ExifTags.TAGS.get(tag_id, str(tag_id)).lower()
            result.tags[name] = _render_exif(value)
        try:
            gps_ifd = exif_raw.get_ifd(0x8825)  # noqa: magic number: GPS IFD pointer
            for tag_id, value in gps_ifd.items():
                name = ExifTags.GPSTAGS.get(tag_id, str(tag_id)).lower()
                result.tags[name] = _render_exif(value)
        except (AttributeError, KeyError, TypeError):
            pass

    for key, value in info.items():
        result.tags.setdefault(key, value)

    _post_process(result)
    return result


def _render_exif(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").strip("\x00")
    if isinstance(value, tuple) and len(value) == 2 and all(
        isinstance(part, (int, float)) for part in value
    ):
        numerator, denominator = value
        if denominator:
            return numerator / denominator
    return value


def _dms(value: Any) -> float | None:
    """Normalise an EXIF coordinate to signed decimal degrees.

    Sources disagree on the representation: Pillow hands back a 3-tuple of
    (degrees, minutes, seconds), exifread hands back a 2-tuple of rationals,
    and some tools give a plain float or a ``"51.5 N"`` string.
    """
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        match = re.match(r"^\s*([\d.]+)\s*([NSEW]?)\s*$", value)
        if not match:
            return None
        number = float(match.group(1))
        if match.group(2) in {"S", "W"}:
            number = -number
        return number
    if isinstance(value, (tuple, list)):
        try:
            parts = [float(part) for part in value]
        except (TypeError, ValueError):
            return None
        if len(parts) == 3:
            degrees, minutes, seconds = parts
            return degrees + minutes / 60 + seconds / 3600
        if len(parts) == 2:
            numerator, denominator = parts
            if denominator:
                return numerator / denominator
    return None


def format_gps(gps: dict[str, Any] | None) -> str:
    """Render a GPS tag dict as ``51.50740 N, 0.12780 W`` for display.

    Without this the raw dict repr leaks into the terminal, which is both ugly
    and unreadable for the one tag an analyst actually cares about.
    """
    if not gps:
        return ""
    latitude = _dms(gps.get("gpslatitude"))
    longitude = _dms(gps.get("gpslongitude"))
    if latitude is None and longitude is None:
        return ""
    lat_ref = str(gps.get("gpslatitude ref") or gps.get("gpslatituderef") or "").strip().upper()[:1]
    lon_ref = str(gps.get("gpslongitude ref") or gps.get("gpslongituderef") or "").strip().upper()[:1]
    parts = []
    if latitude is not None:
        if not lat_ref:
            lat_ref = "N" if latitude >= 0 else "S"
        elif lat_ref in {"S", "N"} and latitude < 0:
            latitude = abs(latitude)
        parts.append(f"{abs(latitude):.5f} {lat_ref}")
    if longitude is not None:
        if not lon_ref:
            lon_ref = "E" if longitude >= 0 else "W"
        elif lon_ref in {"E", "W"} and longitude > 0:
            longitude = -abs(longitude)
        parts.append(f"{abs(longitude):.5f} {lon_ref}")
    return ", ".join(parts)


def _as_iso(value: str) -> str:
    """Convert EXIF's ``YYYY:MM:DD HH:MM:SS`` (or ISO) into ISO-8601."""
    text = value.strip().rstrip("\x00")
    if not text:
        return ""
    normalized = text.replace(":", "-", 2) if re.match(r"^\d{4}:\d{2}:\d{2}", text) else text
    from ..timeline import parse_datetime

    parsed = parse_datetime(normalized)
    return parsed.isoformat() if parsed else ""


def _as_int(value: Any) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return 0


def _sniff(target: Path) -> str:
    try:
        head = target.read_bytes()[:12]
    except OSError:
        return ""
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if head.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "GIF"
    if head[:2] == b"BM":
        return "BMP"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "WEBP"
    if head[:4] in (b"II*\x00", b"MM\x00*"):
        return "TIFF"
    return ""


def as_entities(meta: ImageMetadata) -> list[tuple[str, str]]:
    """(kind, value) pivots implied by an image's metadata."""
    out: list[tuple[str, str]] = []
    for tag, kind in INTERESTING_TAGS.items():
        value = meta.get(tag)
        if value and len(value) < 200:
            out.append((kind, value.strip()))
    if meta.gps:
        lat = _signed_coord(meta.gps, "latitude")
        lon = _signed_coord(meta.gps, "longitude")
        if lat is not None and lon is not None:
            out.append(("gps", f"{lat:.6f},{lon:.6f}"))
    return _dedupe(out)


def timeline_events(meta: ImageMetadata) -> list[tuple[str, str]]:
    """(label, ISO timestamp) pairs from image dates."""
    out = []
    for tag, stamp in meta.dates.items():
        label = f"image {tag}: {meta.path.name}"
        out.append((label, stamp))
    return out


def _signed_coord(gps: dict[str, Any], axis: str) -> float | None:
    """Decimal degrees for ``latitude``/``longitude``, signed by hemisphere.

    Handles every representation the tools emit (D/M/S tuples, rational pairs,
    plain floats) and honours the N/S/E/W refs, which are stored unsigned. Without
    the refs a southern or western photo lands in the wrong hemisphere.
    """
    value = _dms(gps.get(f"gps{axis}"))
    if value is None:
        return None
    ref = str(
        gps.get(f"gps{axis} ref") or gps.get(f"gps{axis}ref") or ""
    ).strip().upper()[:1]
    if ref in {"S", "W"}:
        return -abs(value)
    if ref in {"N", "E"}:
        return abs(value)
    return value


def _dedupe(items: list[tuple[str, str]]) -> list[tuple[str, str]]:
    seen: set[tuple[str, str]] = set()
    out = []
    for item in items:
        if item[1] and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def batch(
    registry: ToolRegistry, paths: list[str | Path]
) -> dict[str, ImageMetadata]:
    """Extract metadata for many images, keyed by path string."""
    return {str(path): extract(registry, path) for path in paths}
