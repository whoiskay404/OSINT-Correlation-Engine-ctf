"""End-to-end CLI tests using Click's runner against a temporary workspace."""

from __future__ import annotations

import json
import shutil
import zipfile
from pathlib import Path

import pytest
from click.testing import CliRunner

from osint.cli import cli
from osint.db import CaseDatabase


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    path = tmp_path / "ws"
    path.mkdir()
    return path


def run(runner: CliRunner, workspace: Path, *args: str):
    return runner.invoke(cli, ["--workspace", str(workspace), *args], catch_exceptions=False)


def new_case(runner: CliRunner, workspace: Path, name: str = "default") -> None:
    result = run(runner, workspace, "case", "new", name)
    assert result.exit_code == 0, result.output


# -- top level -----------------------------------------------------------
def test_help(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["--help"])
    assert result.exit_code == 0
    for group in ("case", "lookup", "extract", "clues", "entity", "note", "tools"):
        assert group in result.output


def test_bare_invocation_shows_help(runner: CliRunner) -> None:
    result = runner.invoke(cli, [])
    assert "Usage" in result.output


def test_version(runner: CliRunner) -> None:
    result = runner.invoke(cli, ["--version"])
    assert result.exit_code == 0


# -- cases ---------------------------------------------------------------
def test_case_new_and_list(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace, "alpha")
    result = run(runner, workspace, "case", "list")
    assert result.exit_code == 0
    assert "alpha" in result.output
    assert (workspace / "cases" / "alpha" / "case.db").exists()


def test_case_new_with_description(runner: CliRunner, workspace: Path) -> None:
    result = run(runner, workspace, "case", "new", "beta", "-d", "a description")
    assert result.exit_code == 0
    info = run(runner, workspace, "case", "info", "beta")
    assert "a description" in info.output


def test_case_new_is_idempotent(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace, "alpha")
    result = run(runner, workspace, "case", "new", "alpha")
    assert "exists" in result.output.lower()


def test_case_info_missing_case_errors(runner: CliRunner, workspace: Path) -> None:
    result = runner.invoke(
        cli, ["--workspace", str(workspace), "case", "info", "ghost"], catch_exceptions=False
    )
    assert result.exit_code != 0


def test_case_delete(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace, "temp")
    result = run(runner, workspace, "case", "delete", "temp", "--yes")
    assert result.exit_code == 0
    assert not (workspace / "cases" / "temp").exists()


# -- entities and relations ----------------------------------------------
def test_entity_relate_and_show(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    created = run(
        runner, workspace, "entity", "relate", "alice", "works_at", "acme",
        "--confidence", "0.8",
    )
    assert created.exit_code == 0

    shown = run(runner, workspace, "entity", "show", "alice")
    assert shown.exit_code == 0
    assert "works_at" in shown.output
    assert "acme" in shown.output


def test_entity_note(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    assert run(runner, workspace, "entity", "note", "alice", "seen at the door",
               "--kind", "person").exit_code == 0
    db = CaseDatabase(workspace / "cases" / "default" / "case.db")
    row = db.find_entity("person", "alice")
    assert row is not None
    assert "seen at the door" in (row["note"] or "")


def test_entity_note_creates_unknown_pivot(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    assert run(runner, workspace, "entity", "note", "brand-new-pivot", "seen in a hint").exit_code == 0
    db = CaseDatabase(workspace / "cases" / "default" / "case.db")
    assert db.find_entity("note", "brand-new-pivot") is not None


def test_entity_note_default_kind_is_note(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    run(runner, workspace, "entity", "note", "untyped", "text")
    db = CaseDatabase(workspace / "cases" / "default" / "case.db")
    assert db.find_entity("note", "untyped") is not None


def test_entity_list_json(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    run(runner, workspace, "entity", "note", "breach.example.com", "seen", "--kind", "domain")
    result = run(runner, workspace, "entity", "list", "--json")
    payload = json.loads(result.output)
    assert any(item["value"] == "breach.example.com" for item in payload)


def test_entity_list_kind_filter(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    run(runner, workspace, "entity", "note", "alice", "person-ish", "--kind", "person")
    run(runner, workspace, "entity", "note", "example.com", "domain-ish", "--kind", "domain")
    result = run(runner, workspace, "entity", "list", "--kind", "domain", "--json")
    payload = json.loads(result.output)
    assert [item["value"] for item in payload] == ["example.com"]


def test_entity_show_unknown_value(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    result = runner.invoke(
        cli,
        ["--workspace", str(workspace), "entity", "show", "nobody"],
        catch_exceptions=False,
    )
    assert result.exit_code != 0


# -- notes ---------------------------------------------------------------
def test_note_add_and_list(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    assert run(runner, workspace, "note", "add", "found a key", "--tags", "a,b").exit_code == 0
    result = run(runner, workspace, "note", "list")
    assert "found a key" in result.output
    db = CaseDatabase(workspace / "cases" / "default" / "case.db")
    assert db.search_notes("found a key")


# -- extraction ----------------------------------------------------------
def _docx(tmp_path: Path) -> Path:
    path = tmp_path / "brief.docx"
    core = (
        '<?xml version="1.0"?><cp:coreProperties '
        'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/">'
        "<dc:creator>Dana Author</dc:creator><dc:title>Brief</dc:title>"
        "</cp:coreProperties>"
    )
    body = (
        '<?xml version="1.0"?><w:document '
        'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
        "<w:p><w:r><w:t>reach me at dana@acme.test</w:t></w:r></w:p></w:body></w:document>"
    )
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("docProps/core.xml", core)
        archive.writestr("word/document.xml", body)
    return path


def test_extract_file_records_entities(runner: CliRunner, workspace: Path, tmp_path: Path) -> None:
    new_case(runner, workspace)
    docx = _docx(tmp_path)
    result = run(runner, workspace, "extract", "file", str(docx), "--case", "default")
    assert result.exit_code == 0

    db = CaseDatabase(workspace / "cases" / "default" / "case.db")
    assert db.find_entity("person", "Dana Author") is not None
    assert db.find_entity("email", "dana@acme.test") is not None
    assert db.find_entity("filename", "brief.docx") is not None


def test_extract_file_json(runner: CliRunner, workspace: Path, tmp_path: Path) -> None:
    new_case(runner, workspace)
    docx = _docx(tmp_path)
    result = run(runner, workspace, "extract", "file", str(docx), "--case", "default", "--json")
    payload = json.loads(result.output)
    assert payload[0]["properties"]["creator"] == "Dana Author"


def test_extract_strings(runner: CliRunner, workspace: Path, tmp_path: Path) -> None:
    # `extract strings` is a read-only printer, so it takes no --case.
    new_case(runner, workspace)
    blob = tmp_path / "blob.bin"
    blob.write_bytes(b"\x00\x00secret-flag-value-here\x00\x00")
    result = run(runner, workspace, "extract", "strings", str(blob))
    assert result.exit_code == 0
    assert "secret-flag-value-here" in result.output


def test_extract_strings_grep(runner: CliRunner, workspace: Path, tmp_path: Path) -> None:
    new_case(runner, workspace)
    blob = tmp_path / "blob.bin"
    blob.write_bytes(b"alpha-secret\nbeta-noise\n")
    result = run(runner, workspace, "extract", "strings", str(blob), "--grep", "alpha")
    assert "alpha-secret" in result.output
    assert "beta-noise" not in result.output


def test_extract_missing_path_is_rejected(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    result = runner.invoke(
        cli,
        ["--workspace", str(workspace), "extract", "file", str(workspace / "nope.docx")],
        catch_exceptions=False,
    )
    assert result.exit_code != 0


# -- clues ---------------------------------------------------------------
def test_clues_scan(runner: CliRunner, workspace: Path, tmp_path: Path) -> None:
    new_case(runner, workspace)
    notes = tmp_path / "notes.txt"
    notes.write_text(
        "reach me at dev@breach.example.com or 10.0.0.5\nflag{nope}\n", encoding="utf-8"
    )
    result = run(runner, workspace, "clues", "scan", str(notes), "--case", "default", "--record")
    assert result.exit_code == 0

    db = CaseDatabase(workspace / "cases" / "default" / "case.db")
    assert db.find_entity("email", "dev@breach.example.com") is not None
    assert db.find_entity("ip", "10.0.0.5") is not None


def test_clues_scan_without_record_writes_nothing(
    runner: CliRunner, workspace: Path, tmp_path: Path
) -> None:
    new_case(runner, workspace)
    notes = tmp_path / "notes.txt"
    notes.write_text("dev@breach.example.com\n", encoding="utf-8")
    result = run(runner, workspace, "clues", "scan", str(notes), "--case", "default")
    assert result.exit_code == 0
    db = CaseDatabase(workspace / "cases" / "default" / "case.db")
    assert db.find_entity("email", "dev@breach.example.com") is None


def test_clues_urls(runner: CliRunner, workspace: Path, tmp_path: Path) -> None:
    new_case(runner, workspace)
    db = CaseDatabase(workspace / "cases" / "default" / "case.db")
    db.upsert_entity("url", "https://example.com/a")
    notes = tmp_path / "notes.txt"
    notes.write_text("see https://example.org/b\n", encoding="utf-8")
    result = run(runner, workspace, "clues", "urls", "--case", "default", "--path", str(notes))
    assert "https://example.com/a" in result.output
    assert "https://example.org/b" in result.output


def test_clues_handles(runner: CliRunner, workspace: Path, tmp_path: Path) -> None:
    new_case(runner, workspace)
    notes = tmp_path / "notes.txt"
    notes.write_text("ping @zed_88\n", encoding="utf-8")
    result = run(runner, workspace, "clues", "handles", "--case", "default", "--path", str(notes))
    assert "zed_88" in result.output


# -- scan ----------------------------------------------------------------
def test_scan_copies_evidence_and_records(runner: CliRunner, workspace: Path, tmp_path: Path) -> None:
    new_case(runner, workspace)
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "loot.txt").write_text("token=abc123 and dev@breach.example.com\n", encoding="utf-8")

    result = run(runner, workspace, "scan", str(evidence), "--case", "default")
    assert result.exit_code == 0
    assert (workspace / "cases" / "default" / "evidence" / "loot.txt").exists()

    db = CaseDatabase(workspace / "cases" / "default" / "case.db")
    assert db.find_entity("email", "dev@breach.example.com") is not None


def test_scan_summary_counts_every_kind(runner: CliRunner, workspace: Path, tmp_path: Path) -> None:
    """The summary buckets must match what was actually recorded.

    classify_file() returns singular kinds ("image"); the summary reports
    plural buckets. When that translation slipped, every file was reported as
    text while the database held the correct kinds.
    """
    new_case(runner, workspace)
    evidence = tmp_path / "mixed"
    evidence.mkdir()
    (evidence / "notes.txt").write_text("dana@breach.example.com\n", encoding="utf-8")
    (evidence / "photo.jpg").write_bytes(b"\xff\xd8\xff\xe0" + b"\x00" * 64)
    (evidence / "sheet.xlsx").write_bytes(b"PK\x03\x04" + b"\x00" * 64)
    (evidence / "pack.zip").write_bytes(b"PK\x03\x04" + b"\x00" * 64)
    (evidence / "blob.bin").write_bytes(bytes(range(256)) * 2)

    # Scan once, with --json: a second scan would record every file again.
    result = run(runner, workspace, "scan", str(evidence), "--case", "default", "--json")
    assert result.exit_code == 0
    payload = json.loads(result.output)

    assert payload["text"] == 1
    assert payload["images"] == 1
    assert payload["documents"] == 1
    assert payload["archives"] == 1
    assert payload["binaries"] == 1
    assert payload["files"] == 5
    # Every file lands in exactly one bucket.
    assert sum(payload[k] for k in ("text", "images", "documents", "archives", "binaries")) == 5

    # The reported breakdown matches what the database recorded.
    db = CaseDatabase(workspace / "cases" / "default" / "case.db")
    recorded: dict[str, int] = {}
    for row in db.conn.execute("SELECT kind, COUNT(*) n FROM files GROUP BY kind"):
        recorded[row["kind"]] = row["n"]
    assert recorded.get("image") == payload["images"]
    assert recorded.get("document") == payload["documents"]
    assert recorded.get("archive") == payload["archives"]
    assert recorded.get("binary") == payload["binaries"]

    # The human-readable line carries the same numbers.
    shown = run(runner, workspace, "scan", str(evidence), "--case", "default", "--no-copy")
    assert "images=1" in shown.output
    assert "documents=1" in shown.output
    assert "archives=1" in shown.output
    assert "binaries=1" in shown.output


def test_scan_persists_observations_for_file_pivots(runner: CliRunner, workspace: Path, tmp_path: Path) -> None:
    """Pivots found in images/documents need real observations and a link.

    These paths used to bump a counter without calling add_observation (images)
    or without any relation at all (documents), so the pivots were untraceable
    orphans and the reported observation total was fiction.
    """
    pytest.importorskip("PIL")
    from PIL import Image

    new_case(runner, workspace)
    evidence = tmp_path / "artifacts"
    evidence.mkdir()
    Image.new("RGB", (8, 8), "black").save(evidence / "shot.jpg")
    shutil.copy2(_docx(tmp_path), evidence / "brief.docx")

    result = run(runner, workspace, "scan", str(evidence), "--case", "default", "--json")
    assert result.exit_code == 0
    payload = json.loads(result.output)

    db = CaseDatabase(workspace / "cases" / "default" / "case.db")

    # The DOCX creator becomes a pivot and must be observed and linked.
    creator = db.find_entity("person", "Dana Author")
    assert creator is not None
    assert db.list_observations(creator["id"]), "document pivots need an observation"
    assert any(
        row["kind"] == "observed_in" for row in db.list_relations(creator["id"])
    ), "document pivots must link back to their file"

    # The image is registered as evidence even when it carries no EXIF.
    assert db.find_entity("filename", "shot.jpg") is not None

    # The summary total matches what the database actually holds.
    assert payload["observations"] == db.stats()["observations"]


def test_scan_without_copy_keeps_originals(runner: CliRunner, workspace: Path, tmp_path: Path) -> None:
    new_case(runner, workspace)
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "loot.txt").write_text("dev@breach.example.com\n", encoding="utf-8")
    result = run(runner, workspace, "scan", str(evidence), "--case", "default", "--no-copy")
    assert result.exit_code == 0
    assert not (workspace / "cases" / "default" / "evidence" / "loot.txt").exists()


# -- timeline and graph --------------------------------------------------
def test_timeline_text(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    db = CaseDatabase(workspace / "cases" / "default" / "case.db")
    db.add_event("2024-01-15T10:00:00+00:00", "first event", kind="http")
    result = run(runner, workspace, "timeline", "--case", "default")
    assert result.exit_code == 0
    assert "first event" in result.output


def test_timeline_formats(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    db = CaseDatabase(workspace / "cases" / "default" / "case.db")
    db.add_event("2024-01-15T10:00:00+00:00", "first event", kind="http")

    as_json = run(runner, workspace, "timeline", "--case", "default", "--format", "json")
    assert json.loads(as_json.output)

    as_csv = run(runner, workspace, "timeline", "--case", "default", "--format", "csv")
    assert "first event" in as_csv.output

    as_mermaid = run(runner, workspace, "timeline", "--case", "default", "--format", "mermaid")
    assert "gantt" in as_mermaid.output


def test_timeline_since_filter(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    db = CaseDatabase(workspace / "cases" / "default" / "case.db")
    db.add_event("2020-01-15T10:00:00+00:00", "old event", kind="http")
    db.add_event("2024-01-15T10:00:00+00:00", "new event", kind="http")
    result = run(runner, workspace, "timeline", "--case", "default", "--since", "2023-01-01")
    assert "new event" in result.output
    assert "old event" not in result.output


def test_graph_show_and_export(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    run(runner, workspace, "entity", "relate", "alice", "works_at", "acme")

    shown = run(runner, workspace, "graph", "show", "--case", "default")
    assert shown.exit_code == 0
    assert "alice" in shown.output

    # Export writes a file rather than printing the graph source.
    target = workspace / "exports" / "g.dot"
    exported = run(
        runner, workspace, "graph", "export", "--case", "default", "--format", "dot", "-o", str(target)
    )
    assert exported.exit_code == 0
    assert target.exists()
    assert "digraph" in target.read_text(encoding="utf-8")
    assert "alice" in target.read_text(encoding="utf-8")


def test_graph_path(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    run(runner, workspace, "entity", "relate", "a", "links", "b")
    run(runner, workspace, "entity", "relate", "b", "links", "c")
    result = run(runner, workspace, "graph", "path", "a", "c", "--case", "default")
    assert result.exit_code == 0
    assert "a" in result.output and "c" in result.output


def test_graph_neighbors(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    run(runner, workspace, "entity", "relate", "a", "links", "b")
    result = run(runner, workspace, "graph", "neighbors", "a", "--case", "default")
    assert result.exit_code == 0
    assert "b" in result.output


def test_graph_export_writes_file(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    run(runner, workspace, "entity", "relate", "a", "links", "b")
    target = workspace / "graph.mmd"
    result = run(
        runner, workspace, "graph", "export", "--case", "default",
        "--format", "mermaid", "-o", str(target),
    )
    assert result.exit_code == 0
    assert target.exists()


# -- search and report ---------------------------------------------------
def test_search_finds_recorded_entity(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    run(runner, workspace, "entity", "note", "breach.example.com", "pivot")
    result = run(runner, workspace, "search", "breach.example.com", "--case", "default")
    assert result.exit_code == 0
    assert "breach.example.com" in result.output


def test_search_no_matches(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    result = run(runner, workspace, "search", "zzz-not-here", "--case", "default")
    assert result.exit_code == 0


def test_report_generates_markdown(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    run(runner, workspace, "entity", "relate", "alice", "works_at", "acme")
    db = CaseDatabase(workspace / "cases" / "default" / "case.db")
    db.add_event("2024-01-15T10:00:00+00:00", "an event", kind="http")

    result = run(runner, workspace, "report", "--case", "default", "--title", "My Case")
    assert result.exit_code == 0
    report = workspace / "cases" / "default" / "report.md"
    assert report.exists()
    body = report.read_text(encoding="utf-8")
    assert "My Case" in body
    assert "an event" in body
    assert "alice" in body


def test_report_custom_output(runner: CliRunner, workspace: Path) -> None:
    new_case(runner, workspace)
    target = workspace / "out" / "summary.md"
    result = run(runner, workspace, "report", "--case", "default", "-o", str(target))
    assert result.exit_code == 0
    assert target.exists()


# -- tools ---------------------------------------------------------------
def test_tools_command(runner: CliRunner, workspace: Path) -> None:
    result = run(runner, workspace, "tools")
    assert result.exit_code == 0


def test_output_survives_unencodable_characters(runner: CliRunner, workspace: Path) -> None:
    """Evidence is arbitrary bytes: output must degrade, never traceback."""
    new_case(runner, workspace)
    weird = workspace / "weird.txt"
    # A BOM plus an emoji: neither is representable in a cp1252 console.
    weird.write_bytes("﻿dev@breach.example.com \U0001f600\n".encode("utf-8"))
    db = CaseDatabase(workspace / "cases" / "default" / "case.db")
    db.record_file(str(weird), sha256="ab" * 32, size=weird.stat().st_size, kind="text")

    result = run(runner, workspace, "search", "breach.example.com", "--case", "default")
    assert result.exit_code == 0
    assert "Traceback" not in result.output
