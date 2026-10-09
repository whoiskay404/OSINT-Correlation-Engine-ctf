"""Tests for timestamp parsing and timeline assembly."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime

import pytest

from osint import timeline
from osint.db import CaseDatabase


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("2024-01-15T10:00:00Z", "2024-01-15 10:00:00"),
        ("2024-01-15T10:00:00+00:00", "2024-01-15 10:00:00"),
        ("2024-01-15 10:00:00", "2024-01-15 10:00:00"),
        ("2024-01-15", "2024-01-15 00:00:00"),
        ("15-Jan-2024 04:00:00 UTC", "2024-01-15 04:00:00"),
        ("2024/01/15", "2024-01-15 00:00:00"),
        ("Mon Jan 15 10:00:00 2024", "2024-01-15 10:00:00"),
        ("20240115", "2024-01-15 00:00:00"),
    ],
)
def test_parse_datetime_formats(raw: str, expected: str) -> None:
    parsed = timeline.parse_datetime(raw)
    assert parsed is not None, raw
    assert parsed.strftime("%Y-%m-%d %H:%M:%S") == expected


def test_parse_datetime_assumes_utc_when_naive() -> None:
    parsed = timeline.parse_datetime("2024-01-15 10:00:00")
    assert parsed.tzinfo == UTC


def test_parse_datetime_converts_offsets() -> None:
    parsed = timeline.parse_datetime("2024-01-15T12:00:00+02:00")
    assert parsed.hour == 10


@pytest.mark.parametrize("raw", ["", "   ", "not a date", None])
def test_parse_datetime_rejects_garbage(raw: str | None) -> None:
    assert timeline.parse_datetime(raw) is None


def test_parse_datetime_accepts_datetime_object() -> None:
    naive = datetime(2024, 1, 15, 10, 0, 0)
    parsed = timeline.parse_datetime(naive)
    assert parsed is not None and parsed.tzinfo == UTC


def test_has_offset() -> None:
    assert timeline.has_offset("2024-01-15T10:00:00Z")
    assert timeline.has_offset("2024-01-15T10:00:00+02:00")
    assert not timeline.has_offset("2024-01-15 10:00:00")


# -- extraction from prose ----------------------------------------------
def test_extract_exif_style_dates() -> None:
    found = timeline.extract_dates_from_text("shot at 2024:03:17 14:05:09 by the camera")
    assert found
    assert found[0][0].startswith("2024-03-17T14:05:09")


def test_extract_iso_dates() -> None:
    found = timeline.extract_dates_from_text("incident on 2023-11-05 was odd")
    assert any(stamp.startswith("2023-11-05") for stamp, _ in found)


def test_extract_slash_dates() -> None:
    found = timeline.extract_dates_from_text("logged 05/11/2023 in the register")
    assert any(stamp.startswith("2023-11-05") for stamp, _ in found)


def test_extract_text_dates() -> None:
    found = timeline.extract_dates_from_text("published Jan 15, 2024 on the blog")
    assert any(stamp.startswith("2024-01-15") for stamp, _ in found)


def test_extract_returns_snippets() -> None:
    found = timeline.extract_dates_from_text("the breach occurred on 2022-08-09 exactly")
    assert found
    _, snippet = found[0]
    assert "breach" in snippet


def test_extract_no_dates_returns_empty() -> None:
    assert timeline.extract_dates_from_text("no dates in this sentence") == []


def test_extract_snippet_never_starts_mid_token() -> None:
    """Snippets are clipped to word boundaries so they stay readable."""
    text = (
        "The operator is dev@breach.example.com and the panel lives at "
        "https://portal.example.com/login\n"
        "Server banner date: 2023-11-05. Backdoor at 10.13.37.4\n"
    )
    found = timeline.extract_dates_from_text(text)
    assert found
    _, snippet = found[0]
    assert "2023-11-05" in snippet
    assert "Server banner date" in snippet

    # The real invariant: every token shown exists verbatim in the source, so
    # nothing was invented or sliced in half.
    for token in snippet.lstrip(".").split():
        assert token in text, f"snippet token {token!r} is not in the source"
    # Both sides of the date are represented, not just the token itself.
    assert snippet.startswith("...")
    assert snippet.index("portal.example.com") < snippet.index("2023-11-05")


def test_extract_snippet_at_start_of_text_has_no_leading_ellipsis() -> None:
    found = timeline.extract_dates_from_text("2022-08-09 was the breach date")
    assert found
    _, snippet = found[0]
    assert not snippet.startswith("...")
    assert "breach" in snippet


def test_build_accepts_sqlite_rows(db: CaseDatabase) -> None:
    """Rows read straight from a connection must survive, not vanish.

    ``sqlite3.Row`` supports ``row["x"]`` but has no attributes and no ``.get``,
    so a naive ``getattr``-based reader dropped every real database event.
    """
    db.add_event("2024-01-15T10:00:00+00:00", "from the database", kind="http")
    rows = db.conn.execute("SELECT * FROM events").fetchall()
    assert isinstance(rows[0], sqlite3.Row)

    built = timeline.build(rows)
    assert [entry.title for entry in built.entries] == ["from the database"]


def test_build_accepts_objects() -> None:
    class Event:
        ts = "2024-01-15T10:00:00Z"
        title = "object row"
        kind = "http"
        detail = ""
        source = "test"
        entity_id = None
        confidence = 1.0

    built = timeline.build([Event()])
    assert built.entries[0].title == "object row"


# -- assembly ------------------------------------------------------------
def _event(ts: str, title: str, kind: str = "event") -> dict:
    return {"ts": ts, "title": title, "kind": kind, "source": "test"}


def test_build_sorts_chronologically() -> None:
    built = timeline.build(
        [
            _event("2024-03-01T00:00:00Z", "third"),
            _event("2021-01-01T00:00:00Z", "first"),
            _event("2022-06-15T00:00:00Z", "second"),
        ]
    )
    assert [entry.title for entry in built.entries] == ["first", "second", "third"]


def test_build_normalises_to_utc() -> None:
    built = timeline.build([_event("2024-01-15T12:00:00+02:00", "x")])
    assert built.entries[0].ts.startswith("2024-01-15T10:00:00")


def test_build_drops_unparseable_rows() -> None:
    built = timeline.build([_event("garbage", "bad"), _event("2024-01-01T00:00:00Z", "good")])
    assert [entry.title for entry in built.entries] == ["good"]


def test_build_marks_assumed_offsets() -> None:
    built = timeline.build([_event("2024-01-15 10:00:00", "naive")])
    entry = built.entries[0]
    assert entry.assumed_offset is True
    assert entry.precision == "assumed-utc"


def test_build_marks_exact_timestamps() -> None:
    built = timeline.build([_event("2024-01-15T10:00:00Z", "exact")])
    assert built.entries[0].precision == "exact"


def test_span_days() -> None:
    built = timeline.build(
        [_event("2024-01-01T00:00:00Z", "a"), _event("2024-01-11T00:00:00Z", "b")]
    )
    assert built.span_days == 10.0


def test_by_kind_counts() -> None:
    built = timeline.build(
        [
            _event("2024-01-01T00:00:00Z", "a", "whois"),
            _event("2024-01-02T00:00:00Z", "b", "whois"),
            _event("2024-01-03T00:00:00Z", "c", "image"),
        ]
    )
    assert built.by_kind() == {"whois": 2, "image": 1}


def test_find_gaps() -> None:
    built = timeline.build(
        [
            _event("2024-01-01T00:00:00Z", "a"),
            _event("2024-06-01T00:00:00Z", "b"),
            _event("2024-06-02T00:00:00Z", "c"),
        ],
        min_gap_days=30,
    )
    assert len(built.gaps) == 1


# -- rendering -----------------------------------------------------------
def test_render_lists_entries() -> None:
    built = timeline.build([_event("2024-01-15T10:00:00Z", "cert issued")])
    assert "cert issued" in timeline.render(built)


def test_render_empty_message() -> None:
    assert "No dated events" in timeline.render(timeline.Timeline())


def test_render_respects_limit() -> None:
    built = timeline.build([_event(f"2024-01-{day:02d}T00:00:00Z", f"e{day}") for day in range(1, 8)])
    output = timeline.render(built, max_entries=3)
    assert "more events" in output


def test_render_csv_has_header() -> None:
    built = timeline.build([_event("2024-01-15T10:00:00Z", "x")])
    assert "timestamp,kind,title" in timeline.render_csv(built.entries)


def test_render_mermaid_is_wrapped() -> None:
    built = timeline.build([_event("2024-01-15T10:00:00Z", "x")])
    output = timeline.render_mermaid(built)
    assert output.startswith("```mermaid")
    assert output.rstrip().endswith("```")
