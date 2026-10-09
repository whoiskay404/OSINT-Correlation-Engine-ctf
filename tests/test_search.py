"""Tests for unified local search across the database and evidence files."""

from __future__ import annotations

from pathlib import Path

from osint import search
from osint.db import CaseDatabase
from tests.conftest import FakeRegistry


def _case(tmp_path: Path) -> tuple[CaseDatabase, FakeRegistry, Path]:
    registry = FakeRegistry()
    root = tmp_path / "case"
    root.mkdir()
    db = CaseDatabase(root / "case.db")
    return db, registry, root


# -- file search ---------------------------------------------------------
def test_search_python_finds_matches(tmp_path: Path) -> None:
    _, registry, root = _case(tmp_path)
    (root / "notes.txt").write_text("nothing here\nleak at breach.example.com\n", encoding="utf-8")
    matches, scanned = search._search_python(root, "breach.example.com")
    assert scanned == 1
    assert matches[0].line_number == 2
    assert "breach.example.com" in matches[0].line


def test_search_python_skips_the_database(tmp_path: Path) -> None:
    db, registry, root = _case(tmp_path)
    (root / "notes.txt").write_text("clean\n", encoding="utf-8")
    # The .db file must never be grepped; it would match its own storage rows.
    matches, scanned = search._search_python(root, "example.com")
    assert scanned == 1
    assert all(match.path.suffix != ".db" for match in matches)


def test_search_python_reads_compressed_files(tmp_path: Path) -> None:
    import gzip

    _, registry, root = _case(tmp_path)
    (root / "log.gz").write_bytes(gzip.compress(b"compressed needle here\n"))
    matches, _ = search._search_python(root, "needle")
    assert len(matches) == 1


def test_search_handles_utf8_bom(tmp_path: Path) -> None:
    """Files written by Windows tooling carry a BOM; it must not break output."""
    db, registry, root = _case(tmp_path)
    # utf-8-sig is what PowerShell and Excel produce.
    (root / "notes.txt").write_bytes("needle at the start of the line\n".encode("utf-8-sig"))
    matches, _ = search._search_python(root, "needle")
    assert len(matches) == 1
    assert "needle" in matches[0].line
    assert "\ufeff" not in matches[0].line


def test_search_on_single_file_root(tmp_path: Path) -> None:
    """--path accepts a file as readily as a directory."""
    _, registry, root = _case(tmp_path)
    lone = root / "solo.txt"
    lone.write_text("a solitary needle\n", encoding="utf-8")
    matches, scanned = search.search_path(registry, lone, "needle")
    assert scanned == 1
    assert len(matches) == 1


def test_iter_matches_on_single_file_root(tmp_path: Path) -> None:
    _, registry, root = _case(tmp_path)
    lone = root / "solo.txt"
    lone.write_text("mail solo@example.test here\n", encoding="utf-8")
    found = {match for match, _ in search.iter_matches(registry, lone, r"[\w.+-]+@[\w-]+\.[\w.]+")}
    assert found == {"solo@example.test"}


def test_search_python_honours_limit(tmp_path: Path) -> None:
    _, registry, root = _case(tmp_path)
    (root / "many.txt").write_text("needle\n" * 50, encoding="utf-8")
    matches, _ = search._search_python(root, "needle", limit=5)
    assert len(matches) == 5


def test_sanitize_trims_long_lines() -> None:
    long_line = "x" * 500 + "needle" + "y" * 500
    trimmed = search._sanitize(long_line, "needle")
    assert "needle" in trimmed
    assert len(trimmed) < len(long_line)
    assert trimmed.startswith("...")


def test_sanitize_leaves_short_lines_alone() -> None:
    assert search._sanitize("short needle line", "needle") == "short needle line"


def test_search_path_on_missing_root(tmp_path: Path) -> None:
    matches, scanned = search.search_path(FakeRegistry(), tmp_path / "nope", "x")
    assert matches == []
    assert scanned == 0


def test_relative_label(tmp_path: Path) -> None:
    base = tmp_path / "case"
    assert search._relative(str(base / "a" / "b.txt"), base) == str(Path("a") / "b.txt")
    assert search._relative("/elsewhere/c.txt", base) == "/elsewhere/c.txt"


# -- database search -----------------------------------------------------
def test_search_finds_db_entities_and_files(tmp_path: Path) -> None:
    db, registry, root = _case(tmp_path)
    entity_id = db.upsert_entity("domain", "breach.example.com")
    db.add_observation(entity_id, source="test", raw="breach.example.com resolved", detail={})
    (root / "notes.txt").write_text("saw breach.example.com today\n", encoding="utf-8")

    result = search.search(db, registry, "breach.example.com", case_root=root)
    # The entity value is matched directly...
    assert result.entity_hits[0]["value"] == "breach.example.com"
    # ...and the observation text is matched through the FTS index.
    assert result.db_hits
    assert result.file_hits
    assert not result.empty


def test_search_no_results_is_empty(tmp_path: Path) -> None:
    db, registry, root = _case(tmp_path)
    result = search.search(db, registry, "nothing-matches-this", case_root=root)
    assert result.empty
    assert "No matches" in search.render(result)


def test_search_can_skip_files(tmp_path: Path) -> None:
    db, registry, root = _case(tmp_path)
    db.upsert_entity("domain", "breach.example.com")
    (root / "notes.txt").write_text("breach.example.com\n", encoding="utf-8")
    result = search.search(db, registry, "breach.example.com", search_files=False, case_root=root)
    assert result.file_hits == []
    assert result.entity_hits


def test_search_finds_note_text(tmp_path: Path) -> None:
    db, registry, root = _case(tmp_path)
    db.add_note("password is hunter2 for the portal", tags="auth")
    result = search.search(db, registry, "hunter2", search_files=False)
    assert result.note_hits


def test_entity_search_is_case_insensitive(tmp_path: Path) -> None:
    db, registry, root = _case(tmp_path)
    db.upsert_entity("domain", "Breach.Example.COM")
    result = search.search(db, registry, "breach.example.com", search_files=False)
    assert result.entity_hits


# -- URL and handle harvesting -------------------------------------------
def test_find_urls_merges_db_and_files(tmp_path: Path) -> None:
    db, registry, root = _case(tmp_path)
    db.upsert_entity("url", "https://from-db.example.com/x")
    (root / "a.txt").write_text("visit https://from-file.example.com/y now\n", encoding="utf-8")
    urls = search.find_urls(db, registry, root)
    assert "https://from-db.example.com/x" in urls
    assert "https://from-file.example.com/y" in urls


def test_find_handles(tmp_path: Path) -> None:
    db, registry, root = _case(tmp_path)
    db.upsert_entity("username", "Alice")
    (root / "a.txt").write_text("ping @Bob_99 about it\n", encoding="utf-8")
    handles = search.find_handles(db, registry, root)
    assert "alice" in handles
    assert "bob_99" in handles


def test_iter_matches_regex(tmp_path: Path) -> None:
    _, registry, root = _case(tmp_path)
    (root / "a.txt").write_text("ip 10.1.2.3 and 10.4.5.6\n", encoding="utf-8")
    found = {match for match, _ in search.iter_matches(registry, root, r"\d+\.\d+\.\d+\.\d+")}
    assert found == {"10.1.2.3", "10.4.5.6"}


def test_iter_matches_capture_group(tmp_path: Path) -> None:
    _, registry, root = _case(tmp_path)
    (root / "a.txt").write_text("mail alice@acme.test\n", encoding="utf-8")
    found = {match for match, _ in search.iter_matches(registry, root, r"([\w.+-]+@[\w-]+\.[\w.]+)")}
    assert found == {"alice@acme.test"}


def test_iter_matches_on_missing_root(tmp_path: Path) -> None:
    assert list(search.iter_matches(FakeRegistry(), tmp_path / "nope", "x")) == []


def test_iter_matches_limit(tmp_path: Path) -> None:
    _, registry, root = _case(tmp_path)
    (root / "a.txt").write_text("10.1.2.3 " * 40, encoding="utf-8")
    assert len(list(search.iter_matches(registry, root, r"\d+\.\d+\.\d+\.\d+", limit=5)))


# -- rendering -----------------------------------------------------------
def test_render_includes_body_when_asked(tmp_path: Path) -> None:
    db, registry, root = _case(tmp_path)
    db.upsert_entity("domain", "breach.example.com")
    (root / "notes.txt").write_text("saw breach.example.com today\n", encoding="utf-8")
    result = search.search(db, registry, "breach.example.com", case_root=root)

    terse = search.render(result)
    verbose = search.render(result, show_body=True)
    assert "breach.example.com" in terse
    assert len(verbose) >= len(terse)
