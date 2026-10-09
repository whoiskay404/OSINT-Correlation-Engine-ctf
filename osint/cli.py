"""Command-line interface.

Grouped by task:

* ``osint case``      create, list and inspect cases
* ``osint lookup``    domain / dns / whois / cert / http
* ``osint extract``   metadata from images, documents, files
* ``osint clues``     harvest and organise URLs and usernames
* ``osint scan``      bulk-ingest a directory of challenge files
* ``osint entity``    inspect, relate and annotate pivots
* ``osint note``      freeform notes
* ``osint timeline``  chronological view of everything dated
* ``osint graph``     relationship graph and exports
* ``osint search``    search the case and the raw files
* ``osint report``    write up the case
* ``osint tools``     see which native binaries were found
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click

from . import __version__, extract
from . import clues as clues_mod
from . import graph as graph_mod
from . import report as report_mod
from . import search as search_mod
from . import timeline as timeline_mod
from .config import Settings
from .db import CaseDatabase
from .ingest import (
    ingest_certificate,
    ingest_dns,
    ingest_domain,
    ingest_text,
    ingest_url,
    ingest_whois,
)
from .lookup import cert as cert_lookup
from .lookup import dns as dns_lookup
from .lookup import http as http_lookup
from .lookup import whois as whois_lookup
from .tools import NATIVE_TOOLS, ToolRegistry

CONTEXT_SETTINGS = {"help_option_names": ["-h", "--help"], "max_content_width": 100}


# -- shared plumbing -----------------------------------------------------
def _settings(ctx: click.Context) -> Settings:
    return ctx.obj["settings"]


def _registry(ctx: click.Context) -> ToolRegistry:
    return ctx.obj["registry"]


def _case_dir(settings: Settings, name: str) -> Path:
    return settings.workspace / "cases" / _slug(name)


def _slug(value: str) -> str:
    cleaned = "".join(c if c.isalnum() or c in "-_." else "-" for c in value)
    return cleaned.strip("-.") or "default"


def _open(settings: Settings, name: str, *, must_exist: bool = True) -> CaseDatabase:
    """Open a case database, or exit with a helpful message."""
    directory = _case_dir(settings, name)
    db_path = directory / "case.db"
    if must_exist and not db_path.exists():
        raise click.ClickException(
            f"No case named {name!r} in {settings.workspace}. "
            f"Create it with: osint case new {name}"
        )
    (directory / "evidence").mkdir(parents=True, exist_ok=True)
    (directory / "exports").mkdir(parents=True, exist_ok=True)
    db = CaseDatabase(db_path)
    db.set_meta("case_name", name)
    return db


def _emit(text: str) -> None:
    """Print, degrading gracefully when the console codec cannot represent text.

    Evidence is arbitrary bytes, so a single stray character must never turn a
    report into a traceback.
    """
    try:
        click.echo(text)
    except UnicodeEncodeError:
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        click.echo(text.encode(encoding, errors="replace").decode(encoding, errors="replace"))


def _json_dump(data: object) -> None:
    click.echo(json.dumps(data, indent=2, default=str))


class _Case:
    """Context-managed case handle so commands stay short."""

    def __init__(self, settings: Settings, name: str, *, create: bool = False) -> None:
        self.settings = settings
        self.name = name
        self.db: CaseDatabase | None = None
        self.create = create

    def __enter__(self) -> CaseDatabase:
        self.db = _open(self.settings, self.name, must_exist=not self.create)
        return self.db

    def __exit__(self, *exc: object) -> None:
        if self.db:
            self.db.close()



# -- root ----------------------------------------------------------------
@click.group(context_settings=CONTEXT_SETTINGS, invoke_without_command=True)
@click.option("--workspace", "-w", type=click.Path(file_okay=False), help="Workspace directory.")
@click.option("--timeout", type=int, help="Per-tool timeout in seconds.")
@click.option("--verbose", "-v", is_flag=True, help="Verbose output.")
@click.version_option(version=__version__, prog_name="osint")
@click.pass_context
def cli(ctx: click.Context, workspace: str | None, timeout: int | None, verbose: bool) -> None:
    """OSINT Correlation Engine -- correlate public info from CTF challenge clues."""
    overrides: dict[str, object] = {"verbose": verbose}
    if timeout is not None:
        overrides["timeout"] = timeout
    if workspace:
        overrides["workspace"] = Path(workspace).expanduser().resolve()
    settings = Settings.from_env(**overrides)
    settings.workspace.mkdir(parents=True, exist_ok=True)
    ctx.obj = {"settings": settings, "registry": ToolRegistry(settings=settings)}
    if ctx.invoked_subcommand is None:
        click.echo(ctx.get_help())


# -- case ----------------------------------------------------------------
@cli.group()
def case() -> None:
    """Create and inspect cases."""


@case.command("new")
@click.argument("name")
@click.option("--description", "-d", default="", help="Case description.")
@click.pass_context
def case_new(ctx: click.Context, name: str, description: str) -> None:
    """Create a new case."""
    settings = _settings(ctx)
    directory = _case_dir(settings, name)
    db_path = directory / "case.db"
    if db_path.exists():
        raise click.ClickException(
            f"Case {name!r} already exists at {directory}. Use: osint case info {name}"
        )
    with _Case(settings, name, create=True) as db:
        db.set_meta("case_name", name)
        if description:
            db.set_meta("description", description)
        db.set_meta("created_at", db.utcnow())
    _emit(f"Case {name!r} ready at {directory}")
    _emit(f"  evidence: {directory / 'evidence'}")
    _emit(f"  exports:  {directory / 'exports'}")


@case.command("list")
@click.pass_context
def case_list(ctx: click.Context) -> None:
    """List every case in the workspace."""
    settings = _settings(ctx)
    root = settings.workspace / "cases"
    if not root.exists() or not any(root.iterdir()):
        _emit(f"No cases yet in {settings.workspace}. Create one: osint case new <name>")
        return

    rows = []
    for directory in sorted(root.iterdir()):
        db_path = directory / "case.db"
        if not db_path.exists():
            continue
        with CaseDatabase(db_path) as db:
            stats = db.stats()
        rows.append((directory.name, stats))
    width = max((len(name) for name, _ in rows), default=4)
    _emit(f"{'CASE'.ljust(width)}  ENTITIES  RELS  EVENTS  NOTES  FILES")
    for name, stats in rows:
        _emit(
            f"{name.ljust(width)}  {stats['entities']:>8}  {stats['relations']:>4}  "
            f"{stats['events']:>5}  {stats['notes']:>5}  {stats['files']:>5}"
        )


@case.command("info")
@click.argument("name")
@click.pass_context
def case_info(ctx: click.Context, name: str) -> None:
    """Show a case summary and workspace layout."""
    settings = _settings(ctx)
    with _Case(settings, name) as db:
        stats = db.stats()
        _emit(f"Case:    {name}")
        _emit(f"Path:    {db.path.parent}")
        description = db.get_meta("description")
        if description:
            _emit(f"About:   {description}")
        _emit(f"Created: {db.get_meta('created_at', 'unknown')}")
        _emit("")
        _emit(f"Entities:     {stats['entities']}")
        _emit(f"Relations:    {stats['relations']}")
        _emit(f"Observations: {stats['observations']}")
        _emit(f"Events:       {stats['events']}")
        _emit(f"Notes:        {stats['notes']}")
        _emit(f"Files:        {stats['files']}")
        counts = db.entity_counts_by_kind()
        if counts:
            _emit("")
            _emit("By kind: " + ", ".join(f"{kind}={count}" for kind, count in counts))


@case.command("delete")
@click.argument("name")
@click.confirmation_option(prompt="Delete this case and everything in it?")
@click.pass_context
def case_delete(ctx: click.Context, name: str) -> None:
    """Delete a case directory."""
    import shutil

    settings = _settings(ctx)
    directory = _case_dir(settings, name)
    if not (directory / "case.db").exists():
        raise click.ClickException(f"No case named {name!r}")
    shutil.rmtree(directory)
    _emit(f"Deleted case {name!r} ({directory})")


# -- lookup --------------------------------------------------------------
@cli.group()
def lookup() -> None:
    """DNS, WHOIS, certificate and HTTP lookups."""


@lookup.command("domain")
@click.argument("domain")
@click.option("--case", "case_name", default="default", help="Case to record into.")
@click.option("--no-whois", is_flag=True, help="Skip WHOIS.")
@click.option("--no-dns", is_flag=True, help="Skip DNS.")
@click.option("--no-cert", is_flag=True, help="Skip TLS certificate.")
@click.option("--http/--no-http", default=True, help="Also probe HTTP.")
@click.option("--tags", default="", help="Tags to attach to the created entities.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON.")
@click.pass_context
def lookup_domain(
    ctx: click.Context,
    domain: str,
    case_name: str,
    no_whois: bool,
    no_dns: bool,
    no_cert: bool,
    http: bool,
    tags: str,
    as_json: bool,
) -> None:
    """Full sweep of a host: WHOIS, DNS, TLS and HTTP."""
    settings, registry = _settings(ctx), _registry(ctx)
    with _Case(settings, case_name) as db:
        report = ingest_domain(
            db,
            registry,
            domain,
            whois=not no_whois,
            dns=not no_dns,
            certificate=not no_cert,
            http=http,
            resolvers=settings.resolvers,
            tags=tags,
        )
        if as_json:
            _json_dump(
                {
                    "seed": report.seed,
                    "entities": report.entities,
                    "relations": report.relations,
                    "observations": report.observations,
                    "events": report.events,
                    "errors": report.errors,
                    "tools": report.sources,
                }
            )
            return
        _emit(f"=== {report.seed} ===")
        _emit(f"tools used:   {', '.join(report.sources) or 'none'}")
        _emit(f"entities:     {len(report.entities)}")
        _emit(f"relations:    {len(report.relations)}")
        _emit(f"observations: {report.observations}")
        _emit(f"events:       {report.events}")
        if report.entities:
            _emit("")
            _emit("Entities:")
            for kind, value in report.entities:
                _emit(f"  [{kind:<12}] {value}")
        if report.errors:
            _emit("")
            _emit("Errors:")
            for message in report.errors:
                _emit(f"  {message}")
        _emit("")
        _emit(f"Recorded in case {case_name!r}.")


@lookup.command("dns")
@click.argument("domain")
@click.option("--type", "rtype", default="A", help="Record type (A, AAAA, MX, NS, TXT, ...).")
@click.option("--case", "case_name", default="default", help="Case to record into.")
@click.option("--no-record", is_flag=True, help="Print only, do not store.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON.")
@click.pass_context
def lookup_dns(
    ctx: click.Context, domain: str, rtype: str, case_name: str, no_record: bool, as_json: bool
) -> None:
    """Query one DNS record type."""
    settings, registry = _settings(ctx), _registry(ctx)
    result = dns_lookup.resolve(registry, domain, rtype, resolvers=settings.resolvers)
    if result.error:
        raise click.ClickException(result.error)

    if as_json:
        _json_dump(
            {
                "domain": result.domain,
                "type": result.rtype,
                "tool": result.tool,
                "records": [{"value": r.value, "ttl": r.ttl, **r.extra} for r in result.records],
            }
        )
        return

    _emit(f"{result.domain}  {result.rtype}  (via {result.tool})")
    if not result.records:
        _emit("  (no records)")
        return
    for record in result.records:
        extras = " ".join(f"{key}={value}" for key, value in record.extra.items())
        ttl = f" ttl={record.ttl}" if record.ttl else ""
        _emit(f"  {record.value}{ttl}  {extras}".rstrip())

    if not no_record:
        with _Case(settings, case_name) as db:
            report = ingest_dns(db, registry, result.domain, types=(result.rtype,))
            _emit(f"\nRecorded in case {case_name!r} ({report.observations} observations).")


@lookup.command("whois")
@click.argument("domain")
@click.option("--case", "case_name", default="default", help="Case to record into.")
@click.option("--raw", "show_raw", is_flag=True, help="Show raw whois output.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON.")
@click.pass_context
def lookup_whois(
    ctx: click.Context, domain: str, case_name: str, show_raw: bool, as_json: bool
) -> None:
    """Domain registration data."""
    settings, registry = _settings(ctx), _registry(ctx)
    result = whois_lookup.lookup(registry, domain)
    if result.error and not result.fields:
        raise click.ClickException(result.error)

    if as_json:
        _json_dump(whois_lookup.as_observation(result))
        return

    _emit(f"=== WHOIS {result.domain} (via {result.tool}) ===")
    for key in ("registrar", "registrant", "registrant_country", "registrant_email"):
        value = result.get(key)
        if value:
            _emit(f"{key:<20} {value}")
    for key, stamp in result.dates.items():
        _emit(f"{key:<20} {stamp}")
    age = result.age_days
    if age is not None:
        _emit(f"{'age (days)':<20} {age}")
    if result.nameservers:
        _emit(f"{'nameservers':<20} {', '.join(result.nameservers)}")
    if result.status:
        _emit(f"{'status':<20} {', '.join(result.status[:4])}")
    if result.emails:
        _emit(f"{'emails':<20} {', '.join(result.emails[:6])}")
    if show_raw and result.raw:
        _emit("")
        _emit(result.raw)

    with _Case(settings, case_name) as db:
        outcome = ingest_whois(db, registry, result.domain)
        _emit(f"\nRecorded in case {case_name!r}.")
        for message in outcome.report.errors:
            _emit(f"  note: {message}")


@lookup.command("cert")
@click.argument("host")
@click.option("--port", "-p", default=443, show_default=True, help="TLS port.")
@click.option("--case", "case_name", default="default", help="Case to record into.")
@click.option("--raw", "show_raw", is_flag=True, help="Show raw certificate dump.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON.")
@click.pass_context
def lookup_cert(
    ctx: click.Context, host: str, port: int, case_name: str, show_raw: bool, as_json: bool
) -> None:
    """Retrieve and parse a host's TLS certificate."""
    settings, registry = _settings(ctx), _registry(ctx)
    result = cert_lookup.fetch(registry, host, port=port)
    if not result.ok:
        raise click.ClickException(result.error)

    if as_json:
        _json_dump(
            {
                "host": result.host,
                "port": result.port,
                "subject": result.subject,
                "issuer": result.issuer,
                "serial": result.serial,
                "not_before": result.not_before,
                "not_after": result.not_after,
                "sans": result.sans,
                "sha256": result.sha256,
                "self_signed": result.self_signed,
                "new_names": result.new_names,
                "protocol": result.protocol,
                "cipher": result.cipher,
            }
        )
        return

    _emit(f"=== TLS {result.host}:{result.port} (via {result.tool}) ===")
    _emit(f"subject      {result.subject or '?'}")
    _emit(f"issuer       {result.issuer or '?'}")
    _emit(f"serial       {result.serial or '?'}")
    _emit(f"valid        {result.not_before} -> {result.not_after}")
    _emit(f"self-signed  {result.self_signed}")
    _emit(f"protocol     {result.protocol or '?'}  {result.cipher or ''}")
    if result.sha256:
        _emit(f"sha256       {result.sha256}")
    if result.sans:
        _emit("")
        _emit(f"SANs ({len(result.sans)}):")
        for name in result.sans[:40]:
            marker = " *" if name in result.new_names else ""
            _emit(f"  {name}{marker}")
        if result.new_names:
            _emit("  (* outside the certificate's registrable domain)")
    if show_raw and result.raw:
        _emit("")
        _emit(result.raw)

    with _Case(settings, case_name) as db:
        ingest_certificate(db, registry, result.host, port=port)
        _emit(f"\nRecorded in case {case_name!r}.")


@lookup.command("http")
@click.argument("url")
@click.option("--body", is_flag=True, help="Fetch and parse the page body.")
@click.option("--case", "case_name", default="default", help="Case to record into.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON.")
@click.pass_context
def lookup_http(ctx: click.Context, url: str, body: bool, case_name: str, as_json: bool) -> None:
    """Probe a URL: status, headers, redirects and page metadata."""
    settings, registry = _settings(ctx), _registry(ctx)
    result = http_lookup.probe(registry, url, body=body)
    if result.error:
        raise click.ClickException(result.error)

    if as_json:
        _json_dump(http_lookup.as_observation(result))
        return

    _emit(f"=== {result.url} ===")
    _emit(f"status   {result.status}")
    _emit(f"final    {result.final_url}")
    if result.redirects:
        _emit("redirects:")
        for hop in result.redirects:
            _emit(f"  {hop}")
    if result.title:
        _emit(f"title    {result.title}")
    if result.author:
        _emit(f"author   {result.author}")
    if result.generator:
        _emit(f"generator {result.generator}")
    if result.tech:
        _emit(f"stack    {', '.join(result.tech)}")
    interesting = {
        key: value
        for key, value in result.headers.items()
        if key in http_lookup.INTERESTING_HEADERS
    }
    if interesting:
        _emit("")
        _emit("headers:")
        for key, value in interesting.items():
            _emit(f"  {key}: {value[:150]}")

    with _Case(settings, case_name) as db:
        ingest_url(db, registry, result.url, body=body)
        _emit(f"\nRecorded in case {case_name!r}.")


# -- extract -------------------------------------------------------------
@cli.group()
def extract_cmd() -> None:
    """Pull metadata out of challenge files."""


@extract_cmd.command("file")
@click.argument("paths", nargs=-1, required=True, type=click.Path(exists=True))
@click.option("--case", "case_name", default="default", help="Case to record into.")
@click.option("--text", "show_text", is_flag=True, help="Include extracted document text.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON.")
@click.pass_context
def extract_file(
    ctx: click.Context, paths: tuple[str, ...], case_name: str, show_text: bool, as_json: bool
) -> None:
    """Extract metadata from one or more challenge files."""
    settings, registry = _settings(ctx), _registry(ctx)
    payloads = []
    with _Case(settings, case_name) as db:
        for raw_path in paths:
            path = Path(raw_path)
            # Always pull the text: pivots buried in the body are the whole point
            # of the tool. --text only decides whether it gets printed.
            meta = extract.documents.extract(registry, path, want_text=True)
            payload = {
                "path": str(path),
                "kind": meta.kind,
                "size": meta.size,
                "tool": meta.tool,
                "error": meta.error,
                "properties": meta.properties,
                "dates": meta.dates,
                "text_length": len(meta.text),
            }
            if show_text:
                payload["text"] = meta.text[:4000]
            payloads.append(payload)

            if meta.error and not meta.properties:
                click.echo(f"[!] {path}: {meta.error}", err=True)
                continue

            from .extract.text import hash_file

            db.record_file(
                str(path),
                sha256=hash_file(path),
                size=meta.size,
                kind=meta.kind,
                meta={"properties": meta.properties, "dates": meta.dates},
            )
            _ingest_document_entities(db, path, meta)

        if as_json:
            _json_dump(payloads)
            return

        for payload, raw_path in zip(payloads, paths, strict=False):
            _emit(f"=== {raw_path} ===")
            _emit(f"type:  {payload['kind']}  ({payload['size']} bytes, via {payload['tool']})")
            for key, value in payload["properties"].items():
                _emit(f"  {key:<24} {str(value)[:120]}")
            for key, stamp in payload["dates"].items():
                _emit(f"  {key + ' (date)':<24} {stamp}")
            if payload["error"]:
                _emit(f"  [!] {payload['error']}")
            if show_text and payload.get("text"):
                _emit("")
                _emit("  --- text ---")
                for line in payload["text"][:1500].splitlines():
                    _emit(f"  {line}")
            _emit("")


def _ingest_document_entities(db: CaseDatabase, path: Path, meta: object) -> None:
    """Turn document properties into entities, relations and timeline events."""
    text = getattr(meta, "text", "") or ""
    source = str(path)

    path_id = db.upsert_entity("filename", path.name, tags="evidence")
    db.add_observation(path_id, source=f"file:{path.name}", source_path=source, raw=text[:4000])

    pairs = extract.documents.as_entities(meta)
    for kind, value in pairs:
        entity_id = db.upsert_entity(kind, value, tags="evidence")
        db.add_observation(entity_id, source=f"metadata:{path.name}", source_path=source,
                           detail={"property": kind})
        db.add_relation(entity_id, path_id, "observed_in", evidence=source)

    for label, stamp in extract.documents.timeline_events(meta):
        db.add_event(stamp, label, kind="document", detail=source, entity_id=path_id, source="file")

    if text:
        ingest_text(db, ToolRegistry(), text, source=f"text:{path.name}", source_path=source)


@extract_cmd.command("image")
@click.argument("paths", nargs=-1, required=True, type=click.Path(exists=True))
@click.option("--case", "case_name", default="default", help="Case to record into.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON.")
@click.pass_context
def extract_image(
    ctx: click.Context, paths: tuple[str, ...], case_name: str, as_json: bool
) -> None:
    """Extract EXIF and other metadata from images."""
    settings, registry = _settings(ctx), _registry(ctx)
    payloads = []
    with _Case(settings, case_name) as db:
        for raw_path in paths:
            path = Path(raw_path)
            meta = extract.images.extract(registry, path)
            payloads.append(
                {
                    "path": str(path),
                    "format": meta.format,
                    "dimensions": f"{meta.width}x{meta.height}",
                    "tool": meta.tool,
                    "error": meta.error,
                    "dates": meta.dates,
                    "gps": meta.gps,
                    "tags": {k: v for k, v in meta.tags.items() if k in extract.images.INTERESTING_TAGS},
                }
            )

            if not meta.ok:
                click.echo(f"[!] {path}: {meta.error}", err=True)
                continue

            from .extract.text import hash_file

            db.record_file(
                str(path), sha256=hash_file(path), size=meta.filesize, kind="image",
                meta={"tags": {k: str(v) for k, v in meta.tags.items()}},
            )
            image_id = db.upsert_entity("filename", path.name, tags="evidence")
            db.add_observation(image_id, source=f"exif:{path.name}", source_path=str(path),
                               tool=meta.tool, detail={"dimensions": f"{meta.width}x{meta.height}"})
            for kind, value in extract.images.as_entities(meta):
                entity_id = db.upsert_entity(kind, value, tags="evidence")
                db.add_observation(entity_id, source=f"exif:{path.name}", source_path=str(path),
                                   tool=meta.tool, detail={"tag": kind})
                db.add_relation(entity_id, image_id, "observed_in", evidence=str(path))
            for label, stamp in extract.images.timeline_events(meta):
                db.add_event(stamp, label, kind="image", detail=str(path),
                             entity_id=image_id, source="exif")

        if as_json:
            _json_dump(payloads)
            return
        for payload in payloads:
            _emit(f"=== {payload['path']} ===")
            _emit(f"format:     {payload['format']}  {payload['dimensions']}  ({payload['tool']})")
            for key, value in payload["dates"].items():
                _emit(f"  {key:<22} {value}")
            if payload["gps"]:
                _emit(f"  {'gps':<22} {extract.images.format_gps(payload['gps'])}")
            for key, value in list(payload["tags"].items())[:25]:
                _emit(f"  {key:<22} {str(value)[:120]}")
            if payload["error"]:
                _emit(f"  [!] {payload['error']}")
            _emit("")


@extract_cmd.command("strings")
@click.argument("paths", nargs=-1, required=True, type=click.Path(exists=True))
@click.option("--min-length", default=6, show_default=True, help="Minimum string length.")
@click.option("--limit", default=100, show_default=True, help="Strings to show per file.")
@click.option("--grep", default="", help="Only show strings matching this regex.")
@click.pass_context
def extract_strings(
    ctx: click.Context, paths: tuple[str, ...], min_length: int, limit: int, grep: str
) -> None:
    """Print printable strings from binaries and unknown files."""
    import re

    registry = _registry(ctx)
    pattern = re.compile(grep, re.IGNORECASE) if grep else None

    for raw_path in paths:
        path = Path(raw_path)
        result = extract.text.strings_from_file(registry, path, min_length=min_length)
        _emit(f"=== {path} ({result.kind}, {result.size} bytes, via {result.tool}) ===")
        if result.error:
            _emit(f"  [!] {result.error}")
        if result.archives:
            _emit(f"  archive contains {len(result.archives)} entries:")
            for name in result.archives[:15]:
                _emit(f"    {name}")
        shown = 0
        for item in result.strings:
            if pattern and not pattern.search(item):
                continue
            _emit(f"  {item[:200]}")
            shown += 1
            if shown >= limit:
                break
        if shown == 0 and not result.archives:
            _emit("  (nothing printable found)")
        _emit("")


# -- clues ---------------------------------------------------------------
@cli.group()
def clues_cmd() -> None:
    """Harvest and organise URLs and usernames."""


@clues_cmd.command("scan")
@click.argument("target", type=click.Path(exists=True))
@click.option("--case", "case_name", default="default", help="Case to record into.")
@click.option("--record/--no-record", default=False, help="Write findings into the case.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON.")
@click.pass_context
def clues_scan(
    ctx: click.Context, target: str, case_name: str, record: bool, as_json: bool
) -> None:
    """Harvest every clue from a file or directory."""
    settings, registry = _settings(ctx), _registry(ctx)
    base = Path(target)
    if base.is_file():
        blob = extract.text.read_maybe_compressed(base)
        chunks = [(str(base), blob)]
    else:
        chunks = [
            (str(path), extract.text.read_maybe_compressed(path))
            for path in extract.text.walk(base, kinds=("text",))
        ]

    found = []
    for source, blob in chunks:
        for clue in clues_mod.extract_from_text(blob, source=source):
            found.append(clue)

    if as_json:
        _json_dump(
            {"target": str(base), "count": len(found),
             "clues": [{"kind": c.kind, "value": c.value, "context": c.context} for c in found]}
        )
        return

    if not found:
        _emit(f"No clues found in {base}")
        return

    grouped = clues_mod.summarize("\n".join(c.value for c in found))
    for kind, values in sorted(grouped.items(), key=lambda item: -len(item[1])):
        _emit(f"=== {kind.upper()} ({len(values)}) ===")
        for value in values[:30]:
            _emit(f"  {value}")
        if len(values) > 30:
            _emit(f"  ... {len(values) - 30} more")
        _emit("")

    _emit(f"Total: {len(found)} clues from {len(chunks)} files")

    if record:
        with _Case(settings, case_name) as db:
            report = ingest_text(
                db, registry,
                "\n".join(blob for _, blob in chunks if blob),
                source=f"clues:{base.name}",
                source_path=str(base),
            )
            _emit(f"Recorded {len(report.entities)} entities in case {case_name!r}.")


@clues_cmd.command("urls")
@click.option("--case", "case_name", default="default", help="Case to read from.")
@click.option("--path", "extra_path", type=click.Path(exists=True),
              help="Also grep this directory for URLs.")
@click.pass_context
def clues_urls(ctx: click.Context, case_name: str, extra_path: str | None) -> None:
    """Group known URLs by host."""
    settings, registry = _settings(ctx), _registry(ctx)
    with _Case(settings, case_name) as db:
        root = Path(extra_path) if extra_path else db.path.parent
        urls = search_mod.find_urls(db, registry, root)
        db_urls = [row["value"] for row in db.list_entities("url")]

    grouped = clues_mod.group_by_host(urls)
    _emit(f"{len(urls)} URLs across {len(grouped)} hosts ({len(db_urls)} from the case database)")
    for host, values in grouped.items():
        _emit("")
        _emit(f"{host}  ({len(values)})")
        for value in values[:25]:
            _emit(f"  {value}")
        if len(values) > 25:
            _emit(f"  ... {len(values) - 25} more")


@clues_cmd.command("handles")
@click.option("--case", "case_name", default="default", help="Case to read from.")
@click.option("--path", "extra_path", type=click.Path(exists=True),
              help="Also grep this directory for @handles.")
@click.option("--profiles/--no-profiles", default=True, help="Show candidate profile URLs.")
@click.option("--similar", is_flag=True, help="Rank handles by name similarity.")
@click.pass_context
def clues_handles(
    ctx: click.Context,
    case_name: str,
    extra_path: str | None,
    profiles: bool,
    similar: bool,
) -> None:
    """Organise usernames and show candidate profile URLs."""
    settings, registry = _settings(ctx), _registry(ctx)
    with _Case(settings, case_name) as db:
        root = Path(extra_path) if extra_path else db.path.parent
        handles = search_mod.find_handles(db, registry, root)

    _emit(f"{len(handles)} handles")
    for handle in handles:
        _emit("")
        _emit(f"@{handle}")
        if profiles:
            for platform, url in clues_mod.profile_candidates(handle)[:8]:
                _emit(f"  {platform:<12} {url}")

    if similar and len(handles) > 1:
        _emit("")
        _emit("Similar handle pairs (may be the same person):")
        for left, right, score in clues_mod.find_similar_handles(handles)[:20]:
            _emit(f"  @{left} <-> @{right}  ({score})")


# -- scan (bulk ingest) --------------------------------------------------
# extract.text.classify_file() returns a singular kind ("image"); the scan
# summary reports plural buckets ("images"). Keep the translation in one place
# so a newly added kind cannot be silently reported as text.
_SCAN_BUCKETS = {
    "text": "text",
    "image": "images",
    "document": "documents",
    "archive": "archives",
    "binary": "binaries",
}


@cli.command("scan")
@click.argument("target", type=click.Path(exists=True))
@click.option("--case", "case_name", default="default", help="Case to record into.")
@click.option("--copy/--no-copy", default=True, help="Copy evidence into the case directory.")
@click.option("--extract-archives", is_flag=True, help="Unpack archives and scan inside.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON.")
@click.pass_context
def scan_cmd(
    ctx: click.Context,
    target: str,
    case_name: str,
    copy: bool,
    extract_archives: bool,
    as_json: bool,
) -> None:
    """Walk a challenge directory and ingest everything useful into a case."""
    import shutil

    settings, registry = _settings(ctx), _registry(ctx)
    base = Path(target)
    files = list(extract.text.walk(base))
    if not files:
        _emit(f"No interesting files under {base}")
        return

    summary = {
        "files": len(files),
        "text": 0,
        "images": 0,
        "documents": 0,
        "archives": 0,
        "binaries": 0,
        "entities": 0,
        "observations": 0,
        "errors": [],
    }

    with _Case(settings, case_name) as db:
        evidence_dir = db.path.parent / "evidence"
        for path in files:
            # classify_file() speaks singular ("image"); the summary reports
            # plural buckets, so translate explicitly rather than letting an
            # unknown kind silently fall through to "text".
            kind = extract.text.classify_file(path)
            bucket = _SCAN_BUCKETS.get(kind)
            if bucket is None:
                summary["errors"].append(f"{path}: unknown kind {kind!r}")
            else:
                summary[bucket] += 1

            stored = path
            if copy:
                try:
                    destination = evidence_dir / path.name
                    if destination.exists() and destination.resolve() != path.resolve():
                        stem, suffix = path.stem, path.suffix
                        index = 1
                        while destination.exists():
                            destination = evidence_dir / f"{stem}.{index}{suffix}"
                            index += 1
                    shutil.copy2(path, destination)
                    stored = destination
                except OSError as exc:
                    summary["errors"].append(f"copy {path}: {exc}")

            if kind == "image":
                meta = extract.images.extract(registry, stored)
                if meta.ok:
                    image_id = db.upsert_entity("filename", stored.name, tags="evidence")
                    for entity_kind, value in extract.images.as_entities(meta):
                        entity_id = db.upsert_entity(entity_kind, value, tags="evidence")
                        db.add_relation(entity_id, image_id, "observed_in", evidence=str(stored))
                        db.add_observation(
                            entity_id,
                            source=f"image:{stored.name}",
                            source_path=str(stored),
                            tool=meta.tool,
                            raw=extract.images.format_gps(meta.gps) if entity_kind == "gps" else "",
                            detail={"matched": value, "tag": entity_kind},
                        )
                    for label, stamp in extract.images.timeline_events(meta):
                        db.add_event(stamp, label, kind="image", detail=str(stored), source="exif")
            elif kind == "document":
                meta = extract.documents.extract(registry, stored)
                if meta.properties:
                    db.record_file(str(stored), kind="document", meta={"properties": meta.properties})
                    document_id = db.upsert_entity("filename", stored.name, tags="evidence")
                    for entity_kind, value in extract.documents.as_entities(meta):
                        entity_id = db.upsert_entity(entity_kind, value, tags="evidence")
                        # Without this relation document pivots were orphan nodes.
                        db.add_relation(entity_id, document_id, "observed_in", evidence=str(stored))
                        db.add_observation(
                            entity_id,
                            source=f"doc:{stored.name}",
                            source_path=str(stored),
                            tool=meta.tool,
                            detail={"matched": value, "property": entity_kind},
                        )
                    for label, stamp in extract.documents.timeline_events(meta):
                        db.add_event(stamp, label, kind="document", detail=str(stored), source="file")
                if meta.text:
                    report = ingest_text(
                        db, registry, meta.text,
                        source=f"doc:{stored.name}", source_path=str(stored),
                    )
                    summary["observations"] += report.observations
            elif kind == "archive" and extract_archives:
                destination = evidence_dir / f"{stored.stem}_unpacked"
                for member in extract.text.extract_archive(stored, destination):
                    member_result = extract.text.strings_from_file(registry, member)
                    if member_result.text:
                        report = ingest_text(
                            db, registry, member_result.text,
                            source=f"archive:{member.name}", source_path=str(member),
                        )
                        summary["observations"] += report.observations
            else:
                blob = extract.text.read_maybe_compressed(stored)
                if blob.strip():
                    report = ingest_text(
                        db, registry, blob,
                        source=f"file:{stored.name}", source_path=str(stored),
                    )
                    summary["observations"] += report.observations

            db.record_file(str(stored), kind=kind, size=path.stat().st_size)

        stats = db.stats()
        summary["entities"] = stats["entities"]
        summary["observations"] = stats["observations"]
        summary["total_observations"] = stats["observations"]

        if as_json:
            _json_dump(summary)
            return
        _emit(f"Scanned {summary['files']} files in {base}")
        _emit(f"  text={summary['text']} images={summary['images']} "
              f"documents={summary['documents']} archives={summary['archives']} "
              f"binaries={summary['binaries']}")
        _emit(f"  entities={summary['entities']} observations={summary['observations']}")
        if summary["errors"]:
            _emit("  errors:")
            for message in summary["errors"][:10]:
                _emit(f"    {message}")
        _emit("")
        _emit(f"Evidence copied to {evidence_dir}")
        _emit(f"Next: osint graph --case {case_name}")


# -- entities ------------------------------------------------------------
@cli.group()
def entity() -> None:
    """Inspect, relate and annotate pivots."""


@entity.command("list")
@click.option("--case", "case_name", default="default", help="Case to read.")
@click.option("--kind", default="", help="Filter by entity kind.")
@click.option("--limit", default=50, show_default=True, help="Maximum rows.")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON.")
@click.pass_context
def entity_list(
    ctx: click.Context, case_name: str, kind: str, limit: int, as_json: bool
) -> None:
    """List recorded entities."""
    settings = _settings(ctx)
    with _Case(settings, case_name) as db:
        rows = db.list_entities(kind or None, limit=limit)
        if as_json:
            _json_dump([dict(row) for row in rows])
            return
        if not rows:
            _emit("No entities recorded yet.")
            return
        width = max(len(row["value"]) for row in rows)
        for row in rows:
            observations = len(db.list_observations(row["id"]))
            _emit(
                f"{row['id']:>5}  [{row['kind']:<12}] {row['value'][:width]}  "
                f"({observations} obs)"
            )


@entity.command("show")
@click.argument("value")
@click.option("--case", "case_name", default="default", help="Case to read.")
@click.pass_context
def entity_show(ctx: click.Context, value: str, case_name: str) -> None:
    """Show everything known about one entity."""
    settings = _settings(ctx)
    with _Case(settings, case_name) as db:
        # Kind-agnostic first so pivots of any kind (including analyst-created
        # "note" entities) are reachable, then a sensible ordering if ambiguous.
        row = _resolve(db, value) or _resolve_ranked(db, value)
        if not row:
            raise click.ClickException(f"{value!r} is not in this case")

        _emit(f"{row['value']}  [{row['kind']}]")
        _emit(f"id:         {row['id']}")
        _emit(f"first seen: {row['first_seen']}")
        _emit(f"last seen:  {row['last_seen']}")
        if row["tags"]:
            _emit(f"tags:       {row['tags']}")
        if row["note"]:
            _emit(f"note:       {row['note']}")

        observations = db.list_observations(row["id"])
        if observations:
            _emit("")
            _emit(f"Evidence ({len(observations)}):")
            for obs in observations:
                _emit(f"  [{obs['collected_at']}] {obs['source']} (via {obs['tool'] or 'n/a'})")

        relations = db.list_relations(row["id"])
        if relations:
            _emit("")
            _emit("Relationships:")
            for relation in relations:
                if relation["src_id"] == row["id"]:
                    other = db.get_entity(relation["dst_id"])
                    direction = "->"
                else:
                    other = db.get_entity(relation["src_id"])
                    direction = "<-"
                if other:
                    _emit(f"  {direction} {relation['kind']:<18} {other['value']}")


@entity.command("relate")
@click.argument("source")
@click.argument("relation")
@click.argument("target")
@click.option("--case", "case_name", default="default", help="Case to write.")
@click.option("--confidence", default=1.0, show_default=True, help="Confidence 0..1.")
@click.option(
    "--kind",
    "kinds",
    default="",
    help='Kinds for auto-created pivots, "src:dst" (default: "note:note").',
)
@click.pass_context
def entity_relate(
    ctx: click.Context,
    source: str,
    relation: str,
    target: str,
    case_name: str,
    confidence: float,
    kinds: str,
) -> None:
    """Relate two pivots, creating either one if it is new.

    Analyst-supplied pivots usually arrive as bare strings found in a hint, so
    unknown values become entities rather than an error.
    """
    settings = _settings(ctx)
    src_kind, _, dst_kind = kinds.partition(":")
    src_kind = src_kind or "note"
    dst_kind = dst_kind or src_kind

    with _Case(settings, case_name) as db:
        src = _resolve_or_create(db, source, src_kind)
        dst = _resolve_or_create(db, target, dst_kind)
        relation_id = db.add_relation(
            src["id"], dst["id"], relation, confidence=confidence, evidence="manual"
        )
        if relation_id is None:
            raise click.ClickException("cannot relate an entity to itself")
        _emit(f"{src['value']} -[{relation}]-> {dst['value']}")


@entity.command("note")
@click.argument("value")
@click.argument("text")
@click.option("--case", "case_name", default="default", help="Case to write.")
@click.option("--kind", "kind", default="note", show_default=True, help="Kind for a new entity.")
@click.pass_context
def entity_note(ctx: click.Context, value: str, text: str, case_name: str, kind: str) -> None:
    """Attach an analyst note to an entity, creating it if new."""
    settings = _settings(ctx)
    with _Case(settings, case_name) as db:
        row = _resolve_or_create(db, value, kind)
        db.set_entity_note(row["id"], text)
        _emit(f"Note set on {row['value']}")


def _resolve_or_create(db: CaseDatabase, value: str, kind: str = "note"):
    """Find an entity by value, or create it so pivots need no prior setup."""
    row = _resolve(db, value)
    if row is not None:
        return row
    entity_id = db.upsert_entity(kind or "note", value)
    return db.conn.execute("SELECT * FROM entities WHERE id = ?", (entity_id,)).fetchone()


def _resolve(db: CaseDatabase, value: str):
    """Find an entity by exact value, ignoring its kind."""
    found = db.conn.execute(
        "SELECT * FROM entities WHERE LOWER(value) = LOWER(?) LIMIT 1", (value,)
    ).fetchone()
    return dict(found) if found is not None else None


#: Preference order when one value exists as several kinds.
DISPLAY_KIND_ORDER = (
    "flag", "url", "email", "username", "certificate", "ip", "subdomain",
    "domain", "onion", "filename", "person", "organization", "hash", "note",
)


def _resolve_ranked(db: CaseDatabase, value: str):
    """Pick the most interesting entity when a value was recorded more than once."""
    rows = [
        dict(row)
        for row in db.conn.execute(
            "SELECT * FROM entities WHERE LOWER(value) = LOWER(?) ORDER BY kind, id", (value,)
        )
    ]
    if not rows:
        return None
    for preferred in DISPLAY_KIND_ORDER:
        for row in rows:
            if row["kind"] == preferred:
                return row
    return rows[0]


# -- notes ---------------------------------------------------------------
@cli.group()
def note() -> None:
    """Freeform analyst notes."""


@note.command("add")
@click.argument("text")
@click.option("--case", "case_name", default="default", help="Case to write.")
@click.option("--tags", default="", help="Comma-separated tags.")
@click.pass_context
def note_add(ctx: click.Context, text: str, case_name: str, tags: str) -> None:
    """Add a note. Any clues in the text are harvested too."""
    settings, registry = _settings(ctx), _registry(ctx)
    with _Case(settings, case_name) as db:
        note_id = db.add_note(text, tags=tags)
        report = ingest_text(db, registry, text, source=f"note:{note_id}")
        _emit(f"Note #{note_id} added to case {case_name!r}.")
        if report.entities:
            _emit(f"Harvested {len(report.entities)} entities from it:")
            for kind, value in report.entities[:15]:
                _emit(f"  [{kind:<12}] {value}")


@note.command("list")
@click.option("--case", "case_name", default="default", help="Case to read.")
@click.option("--limit", default=30, show_default=True, help="Maximum notes.")
@click.pass_context
def note_list(ctx: click.Context, case_name: str, limit: int) -> None:
    """List notes, newest first."""
    settings = _settings(ctx)
    with _Case(settings, case_name) as db:
        rows = db.list_notes(limit=limit)
        if not rows:
            _emit("No notes yet.")
            return
        for row in rows:
            _emit(f"[{row['created_at']}] {row['tags']}".rstrip())
            for line in row["body"].splitlines():
                _emit(f"    {line}")
            _emit("")


# -- timeline ------------------------------------------------------------
@cli.command("timeline")
@click.option("--case", "case_name", default="default", help="Case to read.")
@click.option("--kind", default="", help="Filter by event kind.")
@click.option("--since", default="", help="Only events at or after this ISO date.")
@click.option("--until", default="", help="Only events at or before this ISO date.")
@click.option("--limit", default=0, show_default=True, help="Max events (0 = all).")
@click.option("--gaps", "show_gaps", is_flag=True, help="Highlight quiet periods.")
@click.option("--format", "fmt", default="text", type=click.Choice(["text", "csv", "mermaid", "json"]))
@click.pass_context
def timeline_cmd(
    ctx: click.Context,
    case_name: str,
    kind: str,
    since: str,
    until: str,
    limit: int,
    show_gaps: bool,
    fmt: str,
) -> None:
    """Show every dated event in chronological order."""
    settings = _settings(ctx)
    with _Case(settings, case_name) as db:
        rows = db.list_events(since=since or None, until=until or None, kind=kind or None)
        built = timeline_mod.build(rows, min_gap_days=30 if show_gaps else 0)
        if fmt == "json":
            _json_dump(
                {
                    "span_days": built.span_days,
                    "kinds": built.by_kind(),
                    "events": [
                        {"ts": e.ts, "kind": e.kind, "title": e.title,
                         "source": e.source, "precision": e.precision}
                        for e in built.entries
                    ],
                }
            )
            return
        if fmt == "csv":
            click.echo(timeline_mod.render_csv(built.entries), nl=False)
            return
        if fmt == "mermaid":
            _emit(timeline_mod.render_mermaid(built))
            return
        _emit(timeline_mod.render(built, max_entries=limit, show_detail=True))
        if built.entries:
            _emit("")
            _emit(f"{len(built.entries)} events over {built.span_days} days: "
                  + ", ".join(f"{k}={v}" for k, v in built.by_kind().items()))


# -- graph ---------------------------------------------------------------
@cli.group()
def graph() -> None:
    """Relationship graph and exports."""


@graph.command("show")
@click.option("--case", "case_name", default="default", help="Case to read.")
@click.option("--min-degree", default=0, show_default=True, help="Hide low-degree nodes.")
@click.option("--kinds", default="", help="Only these kinds, comma-separated.")
@click.option("--limit", default=20, show_default=True, help="Pivots to show.")
@click.pass_context
def graph_show(ctx: click.Context, case_name: str, min_degree: int, kinds: str, limit: int) -> None:
    """Summarise pivots, clusters and paths."""
    settings = _settings(ctx)
    with _Case(settings, case_name) as db:
        kind_filter = tuple(part.strip() for part in kinds.split(",") if part.strip()) or None
        built = graph_mod.load(db, kinds=kind_filter, min_degree=min_degree)
        if not built.nodes:
            _emit("No entities to graph yet. Run `osint lookup domain <host>` first.")
            return
        _emit(graph_mod.render_text(built, top=limit))


@graph.command("path")
@click.argument("source")
@click.argument("target")
@click.option("--case", "case_name", default="default", help="Case to read.")
@click.option("--depth", default=3, show_default=True, help="Maximum hops.")
@click.pass_context
def graph_path(ctx: click.Context, source: str, target: str, case_name: str, depth: int) -> None:
    """Show the shortest relationship chain between two pivots."""
    settings = _settings(ctx)
    with _Case(settings, case_name) as db:
        built = graph_mod.load(db)
        left = built.node_by_value(source)
        right = built.node_by_value(target)
        if not left:
            raise click.ClickException(f"{source!r} is not in the graph")
        if not right:
            raise click.ClickException(f"{target!r} is not in the graph")
        path = built.shortest_path(left.id, right.id)
        if not path:
            _emit(f"No path between {source} and {target}.")
            return
        if len(path) - 1 > depth:
            _emit(f"Path found but is {len(path) - 1} hops (over --depth {depth}):")
        chain = []
        for index, node_id in enumerate(path):
            label = built.label(node_id)
            if index < len(path) - 1:
                kinds = sorted({kind for _, kind in built.neighbors(node_id)})
                chain.append(f"{label} --[{','.join(kinds[:2])}]-->")
            else:
                chain.append(label)
        _emit(" ".join(chain))


@graph.command("neighbors")
@click.argument("value")
@click.option("--case", "case_name", default="default", help="Case to read.")
@click.option("--depth", default=1, show_default=True, help="Hops to expand.")
@click.pass_context
def graph_neighbors(ctx: click.Context, value: str, case_name: str, depth: int) -> None:
    """List what an entity connects to."""
    settings = _settings(ctx)
    with _Case(settings, case_name) as db:
        built = graph_mod.load(db)
        node = built.node_by_value(value)
        if not node:
            raise click.ClickException(f"{value!r} is not in the graph")
        neighborhood = graph_mod.expand_neighbourhood(built, node.id, depth)
        _emit(f"{value} plus {len(neighborhood.nodes) - 1} neighbours within {depth} hop(s)")
        for neighbour_id, kind in built.neighbors(node.id):
            other = built.nodes.get(neighbour_id)
            if other:
                _emit(f"  --{kind:<20} [{other.kind:<12}] {other.value}")


@graph.command("export")
@click.option("--case", "case_name", default="default", help="Case to read.")
@click.option("--format", "fmt", default="dot",
              type=click.Choice(["dot", "graphml", "mermaid", "json", "txt"]),
              help="Export format.")
@click.option("--output", "-o", default="", help="Output path (default: case exports dir).")
@click.option("--min-degree", default=0, show_default=True, help="Hide low-degree nodes.")
@click.pass_context
def graph_export(
    ctx: click.Context, case_name: str, fmt: str, output: str, min_degree: int
) -> None:
    """Write the graph to a file."""
    settings = _settings(ctx)
    with _Case(settings, case_name) as db:
        built = graph_mod.load(db, min_degree=min_degree)
        if not built.nodes:
            raise click.ClickException("Nothing to export yet.")
        extensions = {"dot": "dot", "graphml": "graphml", "mermaid": "mmd", "json": "json", "txt": "txt"}
        target = output or str(db.path.parent / "exports" / f"graph.{extensions[fmt]}")
        path = graph_mod.export(built, target, fmt)
        _emit(f"Wrote {len(built.nodes)} nodes and {len(built.edges)} edges to {path}")
        if fmt == "dot":
            _emit(f"Render with: dot -Tpng {path} -o {path.with_suffix('.png')}")


# -- search --------------------------------------------------------------
@cli.command("search")
@click.argument("query")
@click.option("--case", "case_name", default="default", help="Case to search.")
@click.option("--files/--no-files", default=True, help="Also grep the evidence files.")
@click.option("--kind", default="", help="Filter indexed results by kind prefix.")
@click.option("--limit", default=25, show_default=True, help="Results per section.")
@click.option("--full", "show_full", is_flag=True, help="Print full indexed documents.")
@click.pass_context
def search_cmd(
    ctx: click.Context,
    query: str,
    case_name: str,
    files: bool,
    kind: str,
    limit: int,
    show_full: bool,
) -> None:
    """Search the case database and the raw challenge files."""
    settings, registry = _settings(ctx), _registry(ctx)
    with _Case(settings, case_name) as db:
        result = search_mod.search(
            db, registry, query, search_files=files, kind=kind or None, limit=limit
        )
    _emit(search_mod.render(result, show_body=show_full))
    if result.file_hits:
        _emit(f"\n({result.files_scanned} files scanned)")


# -- report --------------------------------------------------------------
@cli.command("report")
@click.option("--case", "case_name", default="default", help="Case to write.")
@click.option("--output", "-o", default="", help="Output path (default: case report.md).")
@click.option("--title", default="", help="Report title.")
@click.pass_context
def report_cmd(ctx: click.Context, case_name: str, output: str, title: str) -> None:
    """Write a Markdown case report."""
    settings = _settings(ctx)
    with _Case(settings, case_name) as db:
        target = Path(output) if output else db.path.parent / "report.md"
        path = report_mod.write(db, target, title=title or case_name)
        _emit(f"Wrote report to {path}")


# -- tools ---------------------------------------------------------------
@cli.command("tools")
@click.pass_context
def tools_cmd(ctx: click.Context) -> None:
    """Show which native recon tools were found."""
    settings, registry = _settings(ctx), _registry(ctx)
    _emit(f"Workspace: {settings.workspace}")
    _emit(f"Timeout:   {settings.timeout}s   UA: {settings.user_agent[:50]}")
    _emit("")
    installed = 0
    for label, purpose, present in registry.report():
        mark = "ok " if present else "-- "
        installed += present
        _emit(f"  [{mark}] {label:<26} {purpose}")
    _emit("")
    _emit(f"{installed}/{len(NATIVE_TOOLS)} native tools available.")
    if installed < len(NATIVE_TOOLS):
        _emit("Missing tools fall back to pure-Python implementations where possible;")
        _emit("run scripts/install-kali.sh to install them all.")


def main() -> None:
    """Console-script entry point."""
    try:
        cli(obj={})
    except click.ClickException as exc:
        exc.show()
        sys.exit(exc.exit_code)
    except KeyboardInterrupt:
        click.echo("\nInterrupted.", err=True)
        sys.exit(130)


if __name__ == "__main__":
    main()
