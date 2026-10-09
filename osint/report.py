"""Markdown case report generation.

Produces a writeup-ready document: summary, key pivots, timeline, relationship
table, full entity inventory with provenance, and open threads. Everything is
derived from the database, so regenerating after new ingests keeps it current.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from . import clues
from . import graph as graph_mod
from . import timeline as timeline_mod
from .db import CaseDatabase


def render(db: CaseDatabase, *, title: str = "") -> str:
    """Full Markdown report as a string."""
    name = title or db.get_meta("case_name", "CTF case") or "CTF case"
    generated = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    stats = db.stats()
    relationship = graph_mod.load(db)

    parts: list[str] = [
        f"# {name}",
        "",
        f"_Generated {generated}_",
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "| --- | --- |",
        f"| Entities | {stats['entities']} |",
        f"| Relationships | {stats['relations']} |",
        f"| Observations | {stats['observations']} |",
        f"| Timeline events | {stats['events']} |",
        f"| Notes | {stats['notes']} |",
        f"| Files ingested | {stats['files']} |",
        "",
    ]

    flags = db.list_entities("flag")
    if flags:
        parts += ["## Flags captured", ""]
        for flag in flags:
            parts.append(f"- `{flag['value']}`")
        parts.append("")

    counts = db.entity_counts_by_kind()
    if counts:
        parts += ["## Entity inventory", "", "| Kind | Count |", "| --- | --- |"]
        parts += [f"| {kind} | {count} |" for kind, count in counts]
        parts.append("")

    pivots = relationship.degree_ranking(12)
    if pivots:
        parts += [
            "## Key pivots",
            "",
            "Ranked by how many things they connect to.",
            "",
            "| Entity | Kind | Links | Sources |",
            "| --- | --- | --- | --- |",
        ]
        for node in pivots:
            evidence_count = _source_count(db, node.id)
            parts.append(
                f"| `{node.value}` | {node.kind} | {node.degree} | {evidence_count} |"
            )
        parts.append("")

    hosts = db.list_entities("domain")[:20]
    if hosts:
        parts += ["## Domains", ""]
        for host in hosts:
            parts.append(f"- `{host['value']}` — {host['note'] or 'no note'}")
        parts.append("")

    urls = db.list_entities("url")
    if urls:
        parts += ["## URLs", ""]
        grouped = clues.group_by_host([row["value"] for row in urls])
        for host, values in grouped.items():
            parts.append(f"**{host}**")
            for value in values[:12]:
                parts.append(f"- `{value}`")
            parts.append("")

    handles = db.list_entities("username")
    if handles:
        parts += ["## Usernames", "", "| Handle | Candidate profiles |", "| --- | --- |"]
        for handle in handles:
            candidates = [url for _, url in clues.profile_candidates(handle["value"])][:5]
            joined = ", ".join(f"[{url}]({url})" for url in candidates) or "—"
            parts.append(f"| `{handle['value']}` | {joined} |")
        parts.append("")

    entries = timeline_mod.build(db.list_events())
    if entries.entries:
        parts += ["## Timeline", ""]
        parts.append("```")
        parts.append(timeline_mod.render(entries, max_entries=60))
        parts.append("```")
        parts.append("")

    relations = db.list_relations()
    if relations:
        parts += [
            "## Relationships",
            "",
            "| From | Relation | To |",
            "| --- | --- | --- |",
        ]
        for row in relations[:120]:
            src = db.get_entity(row["src_id"])
            dst = db.get_entity(row["dst_id"])
            if not src or not dst:
                continue
            parts.append(f"| `{src['value']}` | {row['kind']} | `{dst['value']}` |")
        if len(relations) > 120:
            parts.append(f"| ... | {len(relations) - 120} more | |")
        parts.append("")

    files = db.list_files()
    if files:
        parts += ["## Files ingested", "", "| Path | Kind | SHA-256 | Size |", "| --- | --- | --- | --- |"]
        for row in files[:60]:
            digest = row["sha256"][:16] + "..." if row["sha256"] else "—"
            parts.append(f"| `{row['path']}` | {row['kind']} | `{digest}` | {row['size']} |")
        parts.append("")

    notes = db.list_notes(limit=40)
    if notes:
        parts += ["## Analyst notes", ""]
        for note in notes:
            body = note["body"].strip()
            parts.append(f"- **{note['created_at']}** — {body}")
        parts.append("")

    parts += _open_threads(db)

    raw_dir = db.path.parent / "exports"
    existing = sorted(path.name for path in raw_dir.glob("*")) if raw_dir.exists() else []
    if existing:
        parts += ["## Exports", ""]
        parts += [f"- `exports/{name}`" for name in existing]
        parts.append("")

    return "\n".join(parts).rstrip() + "\n"


def _source_count(db: CaseDatabase, entity_id: int) -> int:
    return len(db.list_observations(entity_id))


def _open_threads(db: CaseDatabase) -> list[str]:
    """Flag the entity kinds an analyst has not investigated yet."""
    parts = ["## Open threads", ""]
    seen = {row["kind"] for row in db.list_entities()}
    suggestions = {
        "certificate": "No certificates collected yet - run `osint domain <host>` on every pivot.",
        "nameserver": "No nameserver pivots yet - they often reveal the hosting provider.",
        "email": "No emails collected yet - check whois registrant/admin contacts.",
        "username": "No usernames collected yet - scrape challenge text with `osint clues`.",
        "filename": "No filenames collected yet - run `osint extract` over the challenge files.",
        "gps": "No GPS coordinates yet - check EXIF on any challenge images.",
    }
    any_found = False
    for kind, hint in suggestions.items():
        if kind not in seen:
            any_found = True
            parts.append(f"- {hint}")
    if not any_found:
        parts.append("- Every tracked entity kind has at least one pivot. Nothing obvious is missing.")
    parts.append("")
    return parts


def write(db: CaseDatabase, path: str | Path, *, title: str = "") -> Path:
    """Render the report and save it, returning the path written."""
    target = Path(path)
    if target.is_dir():
        target = target / "report.md"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render(db, title=title), encoding="utf-8")
    return target
