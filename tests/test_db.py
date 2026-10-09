"""Tests for the case database: deduplication, provenance, relations, search."""

from __future__ import annotations

import pytest

from osint.db import CaseDatabase


def test_upsert_creates_and_dedupes(db: CaseDatabase) -> None:
    first = db.upsert_entity("domain", "Example.COM")
    second = db.upsert_entity("domain", "example.com")
    assert first == second
    assert len(db.list_entities("domain")) == 1


def test_different_kinds_do_not_collide(db: CaseDatabase) -> None:
    domain = db.upsert_entity("domain", "example.com")
    url = db.upsert_entity("url", "example.com")
    assert domain != url
    assert len(db.list_entities()) == 2


def test_upsert_merges_tags(db: CaseDatabase) -> None:
    db.upsert_entity("domain", "example.com", tags="a b")
    db.upsert_entity("domain", "example.com", tags="b c")
    row = db.find_entity("domain", "example.com")
    assert row["tags"].split() == ["a", "b", "c"]


def test_last_seen_advances(db: CaseDatabase) -> None:
    db.upsert_entity("domain", "example.com")
    before = db.find_entity("domain", "example.com")["last_seen"]
    db.upsert_entity("domain", "example.com")
    assert db.find_entity("domain", "example.com")["last_seen"] >= before


def test_find_entity_is_case_insensitive(db: CaseDatabase) -> None:
    db.upsert_entity("domain", "Example.com")
    assert db.find_entity("domain", "EXAMPLE.COM") is not None


def test_observation_records_provenance(db: CaseDatabase) -> None:
    entity_id = db.upsert_entity("domain", "example.com")
    db.add_observation(
        entity_id,
        source="dns:A",
        tool="dig",
        raw="example.com. 3600 IN A 1.2.3.4",
        detail={"value": "1.2.3.4"},
    )
    rows = db.list_observations(entity_id)
    assert len(rows) == 1
    assert rows[0]["tool"] == "dig"
    assert rows[0]["source"] == "dns:A"
    assert "1.2.3.4" in rows[0]["raw"]


def test_repeated_sightings_accumulate(db: CaseDatabase) -> None:
    """Two sightings from different sources stay distinguishable."""
    entity_id = db.upsert_entity("ip", "1.2.3.4")
    db.add_observation(entity_id, source="dns:A", tool="dig")
    db.add_observation(entity_id, source="cert", tool="openssl")
    rows = db.list_observations(entity_id)
    assert {row["source"] for row in rows} == {"dns:A", "cert"}


def test_relation_dedupes_and_rejects_self_loop(db: CaseDatabase) -> None:
    left = db.upsert_entity("domain", "a.test")
    right = db.upsert_entity("ip", "1.2.3.4")
    db.add_relation(left, right, "resolves_to")
    db.add_relation(left, right, "resolves_to")
    assert len(db.list_relations()) == 1
    assert db.add_relation(left, left, "resolves_to") is None


def test_relations_from_both_directions(db: CaseDatabase) -> None:
    left = db.upsert_entity("domain", "a.test")
    right = db.upsert_entity("ip", "1.2.3.4")
    db.add_relation(left, right, "resolves_to")
    assert len(db.list_relations(left)) == 1
    assert len(db.list_relations(right)) == 1


def test_deleting_entity_cascades(db: CaseDatabase) -> None:
    left = db.upsert_entity("domain", "a.test")
    right = db.upsert_entity("ip", "1.2.3.4")
    db.add_relation(left, right, "resolves_to")
    db.add_observation(left, source="x")
    db.delete_entity(left)
    assert db.list_relations() == []
    assert db.count_observations() == 0


def test_events_sort_chronologically(db: CaseDatabase) -> None:
    db.add_event("2024-03-01T00:00:00+00:00", "third")
    db.add_event("2021-01-01T00:00:00+00:00", "first")
    db.add_event("2022-06-15T00:00:00+00:00", "second")
    titles = [row["title"] for row in db.list_events()]
    assert titles == ["first", "second", "third"]


def test_events_filter_by_kind_and_range(db: CaseDatabase) -> None:
    db.add_event("2022-01-01T00:00:00+00:00", "a", kind="whois")
    db.add_event("2023-01-01T00:00:00+00:00", "b", kind="certificate")
    assert len(db.list_events(kind="whois")) == 1
    assert len(db.list_events(since="2022-06-01T00:00:00+00:00")) == 1
    assert len(db.list_events(until="2022-06-01T00:00:00+00:00")) == 1


def test_notes_roundtrip(db: CaseDatabase) -> None:
    db.add_note("saw a subdomain dev.example.com", tags="infra")
    notes = db.list_notes()
    assert len(notes) == 1
    assert notes[0]["tags"] == "infra"


def test_search_notes_by_substring(db: CaseDatabase) -> None:
    db.add_note("dev.example.com is the admin panel")
    db.add_note("unrelated text")
    assert len(db.search_notes("admin")) == 1


def test_full_text_search_finds_observation(db: CaseDatabase) -> None:
    entity_id = db.upsert_entity("ip", "1.2.3.4")
    db.add_observation(entity_id, source="dns", raw="answer was 203.0.113.77 somewhere")
    assert db.search("203.0.113.77")


def test_full_text_search_respects_kind(db: CaseDatabase) -> None:
    db.add_note("a note about pineapples")
    db.index("pineapple in an observation", source="dns", ref="1", kind="observation")
    assert db.search("pineapple", kind="observation")
    assert not db.search("pineapple", kind="event")


def test_search_empty_query_returns_nothing(db: CaseDatabase) -> None:
    db.add_note("something")
    assert db.search("") == []
    assert db.search("a") == []


def test_record_file_upserts(db: CaseDatabase) -> None:
    db.record_file("/tmp/a.pdf", sha256="abc", size=10, kind="document")
    db.record_file("/tmp/a.pdf", sha256="def", size=20, kind="document")
    rows = db.list_files()
    assert len(rows) == 1
    assert rows[0]["sha256"] == "def"


def test_stats_and_kind_counts(db: CaseDatabase) -> None:
    db.upsert_entity("domain", "a.test")
    db.upsert_entity("ip", "1.2.3.4")
    db.upsert_entity("domain", "b.test")
    db.add_note("hi")
    stats = db.stats()
    assert stats["entities"] == 3
    assert stats["notes"] == 1
    assert dict(db.entity_counts_by_kind()) == {"domain": 2, "ip": 1}


def test_meta_roundtrip(db: CaseDatabase) -> None:
    db.set_meta("case_name", "test")
    assert db.get_meta("case_name") == "test"
    db.set_meta("case_name", "test2")
    assert db.get_meta("case_name") == "test2"
    assert db.get_meta("missing", "fallback") == "fallback"


def test_persistence_across_reopen(tmp_path) -> None:
    path = tmp_path / "case.db"
    first = CaseDatabase(path)
    first.upsert_entity("domain", "example.com")
    first.close()

    second = CaseDatabase(path)
    assert second.find_entity("domain", "example.com") is not None
    second.close()


def test_list_entities_respects_limit(db: CaseDatabase) -> None:
    for index in range(10):
        db.upsert_entity("domain", f"host{index}.test")
    assert len(db.list_entities("domain", limit=3)) == 3


def test_foreign_keys_enforced(db: CaseDatabase) -> None:
    import sqlite3

    with pytest.raises(sqlite3.IntegrityError):
        db.conn.execute(
            "INSERT INTO observations (entity_id, collected_at) VALUES (999999, '2024-01-01')"
        )


# -- row contract --------------------------------------------------------
# Every accessor must hand back plain dicts. sqlite3.Row allows row["x"] but not
# row.get(), so returning Rows silently broke any consumer that treats rows as
# mappings -- the timeline dropped every database event on the floor.
@pytest.mark.parametrize(
    "call",
    [
        lambda db: db.list_entities(),
        lambda db: db.list_relations(),
        lambda db: db.list_events(),
        lambda db: db.list_notes(),
        lambda db: db.list_files(),
        lambda db: db.search("example"),
    ],
)
def test_list_accessors_return_dicts(db: CaseDatabase, call) -> None:
    entity_id = db.upsert_entity("domain", "example.com")
    db.add_observation(entity_id, source="test", raw="example.com seen", detail={})
    db.add_relation(entity_id, db.upsert_entity("ip", "10.0.0.1"), "resolves_to")
    db.add_event("2024-01-15T10:00:00+00:00", "an event")
    db.add_note("a note")
    db.record_file("/tmp/x.bin", sha256="ab" * 32, size=1, kind="binary")

    rows = call(db)
    assert all(isinstance(row, dict) for row in rows)


def test_single_row_accessors_return_dicts(db: CaseDatabase) -> None:
    entity_id = db.upsert_entity("domain", "example.com", tags="a")
    assert isinstance(db.find_entity("domain", "example.com"), dict)
    assert isinstance(db.get_entity(entity_id), dict)
    assert db.find_entity("domain", "absent.test") is None


def test_rows_are_detached_copies(db: CaseDatabase) -> None:
    entity_id = db.upsert_entity("domain", "example.com")
    row = db.find_entity("domain", "example.com")
    row["value"] = "mutated"
    assert db.get_entity(entity_id)["value"] == "example.com"
