"""Timeline construction: parse, normalise and visualise dated evidence.

Everything that carries a timestamp -- WHOIS dates, certificate validity, EXIF
shoot times, PDF creation dates, dates mentioned in prose -- funnels through
:func:`parse_datetime` so the ordering is trustworthy. Timestamps are stored
naive-UTC when the source gave no offset, and the ``__offset`` suffix records
that a value was assumed rather than stated.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta

#: Formats tried before falling back to dateutil's fuzzy parser.
FORMATS = (
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%Y-%m-%d",
    "%Y/%m/%d %H:%M:%S",
    "%Y/%m/%d",
    "%d/%m/%Y %H:%M:%S",
    "%d/%m/%Y",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y",
    "%d-%b-%Y %H:%M:%S",
    "%d-%b-%Y",
    "%d %b %Y",
    "%b %d, %Y",
    "%B %d, %Y",
    "%a %b %d %H:%M:%S %Y",       # ctime(1), as used in whois output
    "%a %b %d %H:%M:%S %Y %z",
    "%Y%m%d%H%M%S",
    "%Y%m%d",
    "%H:%M:%S",
    "%H:%M",
    "%H:%M:%S %d-%b-%Y",
)

#: Words in prose that mark the number before them as a year.
YEAR_HINT = re.compile(r"\b(19|20)\d{2}\b")
EXIF_RE = re.compile(r"\b(\d{4})[:\-](\d{2})[:\-](\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))?\b")
ISOISH_RE = re.compile(
    r"\b(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2})(?::(\d{2}))?)?\b"
)
DMY_RE = re.compile(r"\b(\d{1,2})/(\d{1,2})/(\d{4})\b")
TEXT_DATE_RE = re.compile(
    r"\b(?:"
    r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*\.?,?\s+"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?\s+\d{1,2},?\s+\d{4}"
    r"|\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?\s+\d{4}"
    r"|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?\s+\d{1,2},?\s+\d{4}"
    r"|\d{4}/\d{1,2}/\d{1,2}"
    r"|\d{1,2}/\d{1,2}/\d{4}"
    r")\b",
    re.IGNORECASE,
)

DAY = 86400.0


@dataclass
class TimelineEntry:
    """One row of the timeline."""

    ts: str
    title: str
    kind: str = "event"
    detail: str = ""
    source: str = ""
    entity_id: int | None = None
    confidence: float = 1.0
    assumed_offset: bool = False
    naive: bool = False

    @property
    def datetime(self) -> datetime | None:
        return parse_datetime(self.ts)

    @property
    def day(self) -> str:
        parsed = self.datetime
        return parsed.date().isoformat() if parsed else self.ts[:10]

    @property
    def precision(self) -> str:
        parsed = self.datetime
        if not parsed:
            return "unknown"
        if not self.assumed_offset:
            return "exact"
        return "assumed-utc"


@dataclass
class Timeline:
    entries: list[TimelineEntry] = field(default_factory=list)
    gaps: list[tuple[datetime, datetime]] = field(default_factory=list)

    @property
    def span_days(self) -> float:
        stamps = [entry.datetime for entry in self.entries if entry.datetime]
        if len(stamps) < 2:
            return 0.0
        return round((max(stamps) - min(stamps)).total_seconds() / DAY, 2)

    @property
    def first(self) -> TimelineEntry | None:
        return self.entries[0] if self.entries else None

    @property
    def last(self) -> TimelineEntry | None:
        return self.entries[-1] if self.entries else None

    def by_kind(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for entry in self.entries:
            counts[entry.kind] = counts.get(entry.kind, 0) + 1
        return dict(sorted(counts.items(), key=lambda item: -item[1]))


def parse_datetime(value: str | datetime | date | None) -> datetime | None:
    """Parse a timestamp into an aware UTC datetime. None when hopeless."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=UTC)

    text = str(value).strip()
    if not text:
        return None
    text = _normalize_offsets(text)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"

    for fmt in FORMATS:
        try:
            parsed = datetime.strptime(text, fmt)
        except ValueError:
            continue
        return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)

    try:
        from dateutil import parser as dateutil_parser

        parsed = dateutil_parser.parse(text, fuzzy=True)
    except (ImportError, ValueError, OverflowError, TypeError):
        return None
    return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _normalize_offsets(text: str) -> str:
    """Insert a colon in ``+0000`` style offsets so strptime accepts it."""
    return re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)


def has_offset(value: str) -> bool:
    return bool(re.search(r"(?:Z|[+-]\d{2}:?\d{2})$", str(value).strip()))


def extract_dates_from_text(text: str, *, require_year: bool = True) -> list[tuple[str, str]]:
    """Find dates written in prose. Returns ``(ISO timestamp, snippet)``."""
    if not text:
        return []
    out: list[tuple[str, str]] = []
    seen: set[str] = set()

    for match in EXIF_RE.finditer(text):
        parsed = _safe_iso(*match.groups())
        if parsed and parsed not in seen:
            seen.add(parsed)
            out.append((parsed, _around(text, match.group(0))))

    for match in ISOISH_RE.finditer(text):
        parsed = _safe_iso(*match.groups())
        if parsed and parsed not in seen:
            seen.add(parsed)
            out.append((parsed, _around(text, match.group(0))))

    for match in DMY_RE.finditer(text):
        day, month, year = (int(part) for part in match.groups())
        parsed = _safe_iso(year, month, day, None, None, None)
        if parsed and parsed not in seen:
            seen.add(parsed)
            out.append((parsed, _around(text, match.group(0))))

    for match in TEXT_DATE_RE.finditer(text):
        snippet = match.group(0)
        parsed = parse_datetime(snippet)
        if not parsed:
            continue
        if require_year and not YEAR_HINT.search(text[: match.start() + len(snippet)]):
            continue
        stamp = parsed.isoformat()
        if stamp not in seen:
            seen.add(stamp)
            out.append((stamp, _around(text, snippet)))

    return sorted(out)


def _safe_iso(year: int, month: int, day: int, hour, minute, second) -> str | None:
    try:
        return datetime(int(year), int(month), int(day), int(hour or 0), int(minute or 0), int(second or 0), tzinfo=UTC).isoformat()
    except (ValueError, TypeError, OverflowError):
        return None


def _around(text: str, needle: str, width: int = 50) -> str:
    """A readable window of text centred on ``needle``.

    The window is snapped outward to whitespace so snippets never start or end
    mid-token (a half-URL in a timeline is worse than a slightly shorter one).
    """
    index = text.find(needle)
    if index < 0:
        return " ".join(text[: width * 2].split())

    # Take a raw window around the hit, then snap both ends outward to
    # whitespace so the snippet never starts or ends mid-token (a half-URL in
    # a timeline is worse than a slightly shorter one).
    start = max(0, index - width)
    end = min(len(text), index + len(needle) + width)

    while start > 0 and not text[start - 1].isspace():
        start -= 1
    while end < len(text) and not text[end].isspace():
        end += 1

    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(text) else ""
    return prefix + " ".join(text[start:end].split()) + suffix


def build(
    rows: Iterable[dict | object], *, min_gap_days: float = 0.0
) -> Timeline:
    """Assemble a sorted :class:`Timeline` from event rows.

    Accepts dicts or objects exposing ``ts``/``title``. Unparseable timestamps
    are dropped rather than silently sorted to the top or bottom.
    """
    entries: list[TimelineEntry] = []
    for row in rows:
        # Normalise first: sqlite3.Row and plain objects both need reading through
        # a mapping, and silently dropping unparseable rows hides real data loss.
        if isinstance(row, dict):
            data = row
        elif isinstance(row, sqlite3.Row):
            data = dict(row)
        else:
            data = {
                key: getattr(row, key, "")
                for key in ("ts", "title", "kind", "detail", "source", "entity_id", "confidence")
            }
        raw_ts = data.get("ts") or data.get("timestamp") or ""
        title = data.get("title") or data.get("label") or ""
        entry = TimelineEntry(
            ts=str(raw_ts),
            title=str(title),
            kind=str(data.get("kind") or "event"),
            detail=str(data.get("detail") or ""),
            source=str(data.get("source") or ""),
            entity_id=data.get("entity_id"),
            confidence=float(data.get("confidence") or 1.0),
        )
        parsed = entry.datetime
        if not parsed:
            continue
        entry.ts = parsed.isoformat()
        entry.assumed_offset = not has_offset(str(raw_ts))
        entry.naive = entry.assumed_offset
        entries.append(entry)

    entries.sort(key=lambda item: (item.datetime or datetime.max.replace(tzinfo=UTC), item.title))
    timeline = Timeline(entries=entries)
    if min_gap_days > 0:
        timeline.gaps = find_gaps(entries, min_gap_days)
    return timeline


def find_gaps(
    entries: list[TimelineEntry], min_days: float = 30.0
) -> list[tuple[datetime, datetime]]:
    """Periods longer than ``min_days`` with no recorded activity."""
    stamps = sorted(entry.datetime for entry in entries if entry.datetime)
    gaps: list[tuple[datetime, datetime]] = []
    for previous, current in zip(stamps, stamps[1:], strict=False):
        delta = current - previous
        if delta >= timedelta(days=min_days):
            gaps.append((previous, current))
    return gaps


# -- rendering -----------------------------------------------------------
def render(
    timeline: Timeline, *, width: int = 80, max_entries: int = 0, show_detail: bool = False
) -> str:
    """Plain-text timeline, column-aligned and sorted chronologically."""
    if not timeline.entries:
        return "No dated events recorded for this case yet."

    entries = timeline.entries[:max_entries] if max_entries else timeline.entries
    date_width = max(len(_fmt_date(entry)) for entry in entries)
    lines: list[str] = []
    previous_day = ""
    for entry in entries:
        date_text = _fmt_date(entry)
        if previous_day and date_text != previous_day:
            lines.append("")
        previous_day = date_text
        marker = "*" if entry.confidence < 1.0 else " "
        lines.append(f"{date_text.ljust(date_width)} {marker} {entry.title}")
        if entry.detail and show_detail:
            for chunk in _wrap(entry.detail, width - date_width - 6):
                lines.append(f"{' ' * (date_width + 3)}{chunk}")
        if entry.source:
            lines.append(f"{' ' * (date_width + 3)}({entry.kind} via {entry.source})")

    if max_entries and len(timeline.entries) > max_entries:
        lines.append("")
        lines.append(f"... {len(timeline.entries) - max_entries} more events (use --limit 0)")

    if timeline.gaps:
        lines.append("")
        lines.append("Notable gaps (possible unobserved activity):")
        for start, end in timeline.gaps:
            days = (end - start).days
            lines.append(f"  {start.date()} -> {end.date()}  ({days} days)")
    return "\n".join(lines)


def render_mermaid(timeline: Timeline, *, max_entries: int = 40) -> str:
    """A Mermaid gantt-style outline, for pasting into a writeup."""
    entries = timeline.entries[:max_entries] if max_entries else timeline.entries
    if not entries:
        return "```mermaid\n%% no dated events\n```"
    lines = ["```mermaid", "gantt", "    title Case timeline", "    dateFormat YYYY-MM-DD"]
    for entry in entries:
        label = _escape_mermaid(f"{entry.title}"[:60])
        day = entry.day.replace("-", "")
        lines.append(f"    {label} :{day}, 1d")
    lines.append("```")
    return "\n".join(lines)


def render_csv(entries: list[TimelineEntry]) -> str:
    import csv
    import io

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["timestamp", "kind", "title", "source", "confidence", "precision"])
    for entry in entries:
        writer.writerow(
            [entry.ts, entry.kind, entry.title, entry.source, entry.confidence, entry.precision]
        )
    return buffer.getvalue()


def _fmt_date(entry: TimelineEntry) -> str:
    parsed = entry.datetime
    if not parsed:
        return entry.ts[:19]
    if parsed.hour == 0 and parsed.minute == 0 and parsed.second == 0:
        return parsed.strftime("%Y-%m-%d")
    return parsed.strftime("%Y-%m-%d %H:%M")


def _escape_mermaid(text: str) -> str:
    return re.sub(r"[:,\[\]{}()<>|]", "", text).strip() or "event"


def _wrap(text: str, width: int) -> list[str]:
    import textwrap

    return textwrap.wrap(text, max(width, 20)) or [""]
