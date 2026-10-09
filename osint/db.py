"""SQLite persistence: one database file per CTF case.

Schema notes
------------
* ``entities``  -- deduplicated pivots (a domain, an IP, a username).
* ``observations`` -- the *evidence* behind an entity: which tool, which file,
  and the raw output it came from. Correlation is only trustworthy if you can
  still say where a fact came from, so every ingested fact lands here.
* ``relations`` -- typed edges between entities, with a confidence score.
* ``events``    -- dated timeline entries, optionally anchored to an entity.
* ``files``     -- ingested challenge documents with their hashes.
* ``notes``     -- freeform analyst notes.
* ``fts``       -- virtual table over the above for fast local search. Falls
  back to LIKE scanning when the SQLite build lacks FTS5.
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS entities (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL,
    value       TEXT NOT NULL,
    normalized  TEXT NOT NULL,
    tags        TEXT NOT NULL DEFAULT '',
    note        TEXT NOT NULL DEFAULT '',
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    confidence  REAL NOT NULL DEFAULT 1.0,
    UNIQUE (kind, normalized)
);
CREATE INDEX IF NOT EXISTS idx_entities_kind ON entities(kind);
CREATE INDEX IF NOT EXISTS idx_entities_norm  ON entities(normalized);

CREATE TABLE IF NOT EXISTS observations (
    id           INTEGER PRIMARY KEY,
    entity_id    INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    source       TEXT NOT NULL DEFAULT '',
    source_path  TEXT NOT NULL DEFAULT '',
    tool         TEXT NOT NULL DEFAULT '',
    raw          TEXT NOT NULL DEFAULT '',
    detail       TEXT NOT NULL DEFAULT '{}',
    collected_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_obs_entity ON observations(entity_id);
CREATE INDEX IF NOT EXISTS idx_obs_time   ON observations(collected_at);

CREATE TABLE IF NOT EXISTS relations (
    id         INTEGER PRIMARY KEY,
    src_id     INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    dst_id     INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 1.0,
    evidence   TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE (src_id, dst_id, kind)
);
CREATE INDEX IF NOT EXISTS idx_rel_src ON relations(src_id);
CREATE INDEX IF NOT EXISTS idx_rel_dst ON relations(dst_id);

CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY,
    ts         TEXT NOT NULL,
    ts_end     TEXT,
    kind       TEXT NOT NULL DEFAULT 'event',
    title      TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '',
    entity_id  INTEGER REFERENCES entities(id) ON DELETE SET NULL,
    source     TEXT NOT NULL DEFAULT '',
    confidence REAL NOT NULL DEFAULT 1.0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts   ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_sort ON events(kind, ts);

CREATE TABLE IF NOT EXISTS files (
    id          INTEGER PRIMARY KEY,
    path        TEXT NOT NULL,
    sha256      TEXT NOT NULL DEFAULT '',
    size        INTEGER NOT NULL DEFAULT 0,
    kind        TEXT NOT NULL DEFAULT '',
    meta        TEXT NOT NULL DEFAULT '{}',
    ingested_at TEXT NOT NULL,
    UNIQUE (path)
);

CREATE TABLE IF NOT EXISTS notes (
    id         INTEGER PRIMARY KEY,
    created_at TEXT NOT NULL,
    body       TEXT NOT NULL,
    tags       TEXT NOT NULL DEFAULT '',
    entity_id  INTEGER REFERENCES entities(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_notes_created ON notes(created_at);
"""

FTS_SCHEMA = """
CREATE VIRTUAL TABLE IF NOT EXISTS fts USING fts5(
    body,
    source,
    ref UNINDEXED,
    kind UNINDEXED,
    tokenize = 'unicode61 remove_diacritics 2'
);
"""


def utcnow() -> str:
    """ISO-8601 UTC timestamp used for every stored time."""
    return datetime.now(UTC).isoformat(timespec="seconds")


@dataclass
class Case:
    """A single CTF case: its database plus the directories beside it."""

    name: str
    root: Path

    @property
    def db_path(self) -> Path:
        return self.root / "case.db"

    @property
    def evidence_dir(self) -> Path:
        return self.root / "evidence"

    @property
    def exports_dir(self) -> Path:
        return self.root / "exports"


class CaseDatabase:
    """Thin, explicit wrapper around one case's SQLite file."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA journal_mode = WAL")
        self._init_schema()

    # -- lifecycle -----------------------------------------------------
    #: Available as both a module function and a method for convenience.
    utcnow = staticmethod(utcnow)

    def _init_schema(self) -> None:
        with self.conn:
            self.conn.executescript(SCHEMA)
            self.conn.execute(
                "INSERT OR IGNORE INTO meta (key, value) VALUES ('schema_version', ?)",
                (str(SCHEMA_VERSION),),
            )
        self.fts_enabled = self._try_create_fts()
        if not self.fts_enabled:
            # FTS5 is compiled out of some distros' sqlite3. Degrade to LIKE
            # scanning rather than failing -- search stays usable, just slower.
            self.conn.execute(
                "CREATE TABLE IF NOT EXISTS fts (body TEXT, source TEXT, ref TEXT, kind TEXT)"
            )
            self.conn.commit()

    def _try_create_fts(self) -> bool:
        try:
            with self.conn:
                self.conn.executescript(FTS_SCHEMA)
        except sqlite3.OperationalError:
            return False
        return True

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> CaseDatabase:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        """Explicit transaction; rolls back on error."""
        try:
            with self.conn:
                yield self.conn
        except Exception:
            raise

    # -- meta ----------------------------------------------------------
    def set_meta(self, key: str, value: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def get_meta(self, key: str, default: str | None = None) -> str | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default

    # -- entities ------------------------------------------------------
    def upsert_entity(
        self,
        kind: str,
        value: str,
        *,
        normalized: str | None = None,
        tags: str | Iterable[str] = "",
        note: str = "",
        confidence: float = 1.0,
        touch: bool = True,
    ) -> int:
        """Insert an entity or refresh an existing one. Returns its id."""
        norm = (normalized or value).strip().lower()
        value = value.strip()
        tag_str = _tag_string(tags)
        now = utcnow()
        with self.conn:
            cur = self.conn.execute(
                "SELECT id, tags FROM entities WHERE kind = ? AND normalized = ?",
                (kind, norm),
            )
            row = cur.fetchone()
            if row:
                entity_id = row["id"]
                merged = _merge_tags(row["tags"], tag_str)
                if touch:
                    self.conn.execute(
                        "UPDATE entities SET last_seen = ?, tags = ?, confidence = MAX(confidence, ?) "
                        "WHERE id = ?",
                        (now, merged, confidence, entity_id),
                    )
                return entity_id
            cur = self.conn.execute(
                "INSERT INTO entities (kind, value, normalized, tags, note, first_seen, last_seen,"
                " confidence) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (kind, value, norm, tag_str, note, now, now, confidence),
            )
            return int(cur.lastrowid)

    def get_entity(self, entity_id: int) -> dict[str, Any] | None:
        return _row(self.conn.execute("SELECT * FROM entities WHERE id = ?", (entity_id,)).fetchone())

    def find_entity(self, kind: str, value: str) -> dict[str, Any] | None:
        return _row(
            self.conn.execute(
                "SELECT * FROM entities WHERE kind = ? AND normalized = ?",
                (kind, value.strip().lower()),
            ).fetchone()
        )

    def list_entities(
        self, kind: str | None = None, *, limit: int = 0, order_by: str = "kind"
    ) -> list[dict[str, Any]]:
        clause = f"ORDER BY {order_by}, value" if _safe_identifier(order_by) else "ORDER BY kind, value"
        sql = f"SELECT * FROM entities {clause}"  # noqa: S608 - identifier validated above
        params: tuple[Any, ...] = ()
        if kind:
            sql = sql.replace("ORDER BY", "WHERE kind = ? ORDER BY", 1)
            params = (kind,)
        if limit:
            sql += " LIMIT ?"
            params = (*params, limit)
        return _rows(self.conn.execute(sql, params))

    def delete_entity(self, entity_id: int) -> None:
        with self.conn:
            self.conn.execute("DELETE FROM entities WHERE id = ?", (entity_id,))

    def set_entity_note(self, entity_id: int, note: str) -> None:
        with self.conn:
            self.conn.execute("UPDATE entities SET note = ? WHERE id = ?", (note, entity_id))

    # -- observations --------------------------------------------------
    def add_observation(
        self,
        entity_id: int,
        *,
        source: str = "",
        source_path: str = "",
        tool: str = "",
        raw: str = "",
        detail: dict[str, Any] | None = None,
        index: bool = True,
    ) -> int:
        """Record evidence supporting an entity, and mirror it into the FTS index."""
        now = utcnow()
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO observations (entity_id, source, source_path, tool, raw, detail,"
                " collected_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    entity_id,
                    source,
                    source_path,
                    tool,
                    raw,
                    json.dumps(detail or {}, default=str),
                    now,
                ),
            )
            obs_id = int(cur.lastrowid)
        if index:
            entity = self.get_entity(entity_id)
            if entity:
                self.index(
                    body="\n".join(
                        part
                        for part in (entity["value"], entity["note"], raw, json.dumps(detail or {}, default=str))
                        if part
                    ),
                    source=source or tool or "observation",
                    ref=str(obs_id),
                    kind="observation",
                )
        return obs_id

    def list_observations(self, entity_id: int) -> list[dict[str, Any]]:
        return _rows(
            self.conn.execute(
                "SELECT * FROM observations WHERE entity_id = ? ORDER BY collected_at",
                (entity_id,),
            )
        )

    def count_observations(self) -> int:
        return int(self.conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0])

    # -- relations -----------------------------------------------------
    def add_relation(
        self,
        src_id: int,
        dst_id: int,
        kind: str,
        *,
        confidence: float = 1.0,
        evidence: str = "",
    ) -> int | None:
        """Create a typed edge. Returns None for self-loops."""
        if src_id == dst_id:
            return None
        with self.conn:
            self.conn.execute(
                "INSERT OR IGNORE INTO relations (src_id, dst_id, kind, confidence, evidence,"
                " created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (src_id, dst_id, kind, confidence, evidence, utcnow()),
            )
            row = self.conn.execute(
                "SELECT id FROM relations WHERE src_id = ? AND dst_id = ? AND kind = ?",
                (src_id, dst_id, kind),
            ).fetchone()
        return int(row["id"]) if row else None

    def list_relations(self, entity_id: int | None = None) -> list[dict[str, Any]]:
        if entity_id is None:
            return _rows(self.conn.execute("SELECT * FROM relations"))
        return _rows(
            self.conn.execute(
                "SELECT * FROM relations WHERE src_id = ? OR dst_id = ?", (entity_id, entity_id)
            )
        )

    # -- events / timeline --------------------------------------------
    def add_event(
        self,
        ts: str,
        title: str,
        *,
        kind: str = "event",
        detail: str = "",
        ts_end: str | None = None,
        entity_id: int | None = None,
        source: str = "",
        confidence: float = 1.0,
        index: bool = True,
    ) -> int:
        """Append a dated entry. ``ts`` is any ISO-8601 string; see timeline.py."""
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO events (ts, ts_end, kind, title, detail, entity_id, source,"
                " confidence, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (ts, ts_end, kind, title, detail, entity_id, source, confidence, utcnow()),
            )
            event_id = int(cur.lastrowid)
        if index:
            self.index(
                body="\n".join(part for part in (title, detail) if part),
                source=source or "event",
                ref=str(event_id),
                kind=f"event:{kind}",
            )
        return event_id

    def list_events(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
        kind: str | None = None,
        limit: int = 0,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM events"
        clauses: list[str] = []
        params: list[Any] = []
        if since:
            clauses.append("ts >= ?")
            params.append(since)
        if until:
            clauses.append("ts <= ?")
            params.append(until)
        if kind:
            clauses.append("kind = ?")
            params.append(kind)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY ts ASC"
        if limit:
            sql += " LIMIT ?"
            params.append(limit)
        return _rows(self.conn.execute(sql, params))

    # -- notes ---------------------------------------------------------
    def add_note(
        self, body: str, *, tags: str | Iterable[str] = "", entity_id: int | None = None
    ) -> int:
        tag_str = _tag_string(tags)
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO notes (created_at, body, tags, entity_id) VALUES (?, ?, ?, ?)",
                (utcnow(), body, tag_str, entity_id),
            )
            note_id = int(cur.lastrowid)
        self.index(body=body, source="note", ref=str(note_id), kind="note")
        return note_id

    def list_notes(self, limit: int = 0) -> list[dict[str, Any]]:
        sql = "SELECT * FROM notes ORDER BY created_at DESC"
        if limit:
            sql += f" LIMIT {int(limit)}"
        return _rows(self.conn.execute(sql))

    def search_notes(self, term: str, limit: int = 50) -> list[dict[str, Any]]:
        pattern = f"%{term}%"
        return _rows(
            self.conn.execute(
                "SELECT * FROM notes WHERE body LIKE ? OR tags LIKE ? ORDER BY created_at DESC"
                " LIMIT ?",
                (pattern, pattern, limit),
            )
        )

    # -- ingested files ------------------------------------------------
    def record_file(
        self, path: str, *, sha256: str = "", size: int = 0, kind: str = "", meta: dict | None = None
    ) -> int:
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO files (path, sha256, size, kind, meta, ingested_at) VALUES (?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(path) DO UPDATE SET sha256 = excluded.sha256, size = excluded.size,"
                " kind = excluded.kind, meta = excluded.meta, ingested_at = excluded.ingested_at",
                (path, sha256, size, kind, json.dumps(meta or {}, default=str), utcnow()),
            )
            return int(cur.lastrowid)

    def list_files(self) -> list[dict[str, Any]]:
        return _rows(self.conn.execute("SELECT * FROM files ORDER BY ingested_at DESC"))

    # -- full text search ----------------------------------------------
    def index(self, body: str, *, source: str, ref: str, kind: str) -> None:
        """Add one document to the search index (no-op body is skipped)."""
        if not body.strip():
            return
        if self.fts_enabled:
            with self.conn:
                self.conn.execute(
                    "INSERT INTO fts (body, source, ref, kind) VALUES (?, ?, ?, ?)",
                    (body, source, ref, kind),
                )
        else:
            with self.conn:
                self.conn.execute(
                    "INSERT INTO fts (body, source, ref, kind) VALUES (?, ?, ?, ?)",
                    (body, source, ref, kind),
                )

    def search(
        self, query: str, *, kind: str | None = None, limit: int = 25, prefix: bool = True
    ) -> list[dict[str, Any]]:
        """Search the index. Falls back to LIKE scan when FTS5 is absent."""
        terms = [term for term in _tokenize(query) if term]
        if not terms:
            return []
        if self.fts_enabled:
            return self._fts_search(terms, kind=kind, limit=limit, prefix=prefix)
        return self._like_search(terms, kind=kind, limit=limit)

    def _fts_search(
        self, terms: list[str], *, kind: str | None, limit: int, prefix: bool
    ) -> list[dict[str, Any]]:
        # Each token becomes its own quoted term. A single phrase spanning the
        # whole query would break on dotted values, because unicode61 splits
        # "203.0.113.77" into four tokens and the trailing "*" would then be
        # meaningless. AND-ing prefix terms finds the same document.
        parts = []
        for term in terms:
            safe = term.replace('"', "")
            parts.append(f'"{safe}"*' if prefix else f'"{safe}"')
        match = " AND ".join(parts)

        # The table must not be aliased: SQLite resolves snippet()/bm25()
        # against the name in the FROM clause, and an alias breaks both.
        sql = (
            "SELECT body, source, ref, kind,"
            " snippet(fts, 0, '>>', '<<', '...', 24) AS snip, bm25(fts) AS score"
            " FROM fts WHERE fts MATCH ?"
        )
        params: list[Any] = [match]
        if kind:
            sql += " AND kind LIKE ?"
            params.append(f"{kind}%")
        sql += " ORDER BY score LIMIT ?"
        params.append(limit)
        try:
            rows = list(self.conn.execute(sql, params))
        except sqlite3.OperationalError:
            return []
        return [
            {
                "body": row["body"],
                "source": row["source"],
                "ref": row["ref"],
                "kind": row["kind"],
                "snippet": row["snip"],
                "score": row["score"],
            }
            for row in rows
        ]

    def _like_search(
        self, terms: list[str], *, kind: str | None, limit: int
    ) -> list[dict[str, Any]]:
        clauses = " OR ".join("body LIKE ?" for _ in terms)
        params: list[Any] = [f"%{term}%" for term in terms]
        sql = f"SELECT body, source, ref, kind FROM fts WHERE ({clauses})"  # noqa: S608
        if kind:
            sql += " AND kind LIKE ?"
            params.append(f"{kind}%")
        sql += " LIMIT ?"
        params.append(limit)
        return [dict(row) for row in self.conn.execute(sql, params)]

    # -- aggregate helpers --------------------------------------------
    def stats(self) -> dict[str, int]:
        counts = {}
        for table in ("entities", "relations", "observations", "events", "notes", "files"):
            counts[table] = int(self.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
        return counts

    def entity_counts_by_kind(self) -> list[tuple[str, int]]:
        return [
            (row["kind"], row["n"])
            for row in self.conn.execute(
                "SELECT kind, COUNT(*) AS n FROM entities GROUP BY kind ORDER BY n DESC, kind"
            )
        ]


# -- module helpers ------------------------------------------------------
def open_case(root: Path, name: str) -> CaseDatabase:
    """Open (creating if needed) the database for a case directory."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "evidence").mkdir(exist_ok=True)
    (root / "exports").mkdir(exist_ok=True)
    return CaseDatabase(root / "case.db")


def new_id() -> str:
    return uuid.uuid4().hex[:12]


def _tag_string(tags: str | Iterable[str]) -> str:
    """Normalise tags to a space-separated, de-duplicated, order-preserving list.

    Accepts a single string with spaces or commas, or any iterable of strings;
    each element is tokenised too so ``["a b", "b c"]`` merges to ``a b c``.
    """
    if isinstance(tags, str):
        parts: list[str] = [tags]
    else:
        parts = [str(part) for part in tags]
    tokens: list[str] = []
    for part in parts:
        for token in part.replace(",", " ").split():
            if token not in tokens:
                tokens.append(token)
    return " ".join(tokens)


def _merge_tags(existing: str, incoming: str) -> str:
    return _tag_string([existing, incoming])


def _tokenize(query: str) -> list[str]:
    cleaned = "".join(char if char.isalnum() or char in "-_." else " " for char in query)
    return [token for token in cleaned.split() if len(token) > 1]


def _safe_identifier(value: str) -> bool:
    return value.isidentifier() and value in {"kind", "value", "first_seen", "last_seen", "confidence"}


def _row(cursor_row: sqlite3.Row | None) -> dict[str, Any] | None:
    """One result row as a plain dict."""
    return dict(cursor_row) if cursor_row is not None else None


def _rows(cursor) -> list[dict[str, Any]]:
    """All result rows as plain dicts.

    Consumers treat results as mappings (``.get()``, ``**row``, iteration over
    keys). ``sqlite3.Row`` supports ``row["x"]`` but not those, so handing back
    dicts here keeps every layer above the database working the same way.
    """
    return [dict(item) for item in cursor]
