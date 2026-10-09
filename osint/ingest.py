"""Ingest pipeline: run lookups, then write every fact to the case database.

This is where correlation actually happens. Each function takes a seed value,
expands it with a native tool (or a Python fallback), and records:

* an ``entity`` row for every pivot discovered,
* an ``observation`` row carrying the raw evidence and which tool produced it,
* a ``relation`` row for every edge implied,
* ``event`` rows for anything time-bearing (WHOIS dates, cert validity).

Nothing is deduplicated away silently -- repeated sightings bump ``last_seen``
and add another observation, so "seen twice, in two places" stays visible.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from .db import CaseDatabase
from .lookup import cert as cert_lookup
from .lookup import dns as dns_lookup
from .lookup import http as http_lookup
from .lookup import whois as whois_lookup
from .normalize import normalize_domain, registrable_domain, url_host

if TYPE_CHECKING:  # pragma: no cover - typing only
    from .tools import ToolRegistry

DNS_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME")


@dataclass
class IngestReport:
    """What one ingest run added, for CLI feedback and scripting."""

    seed: str
    entities: list[tuple[str, str]] = field(default_factory=list)
    relations: list[tuple[str, str, str]] = field(default_factory=list)
    observations: int = 0
    events: int = 0
    errors: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)

    def note(self, kind: str, value: str) -> None:
        pair = (kind, value)
        if pair not in self.entities:
            self.entities.append(pair)

    def link(self, src: str, dst: str, kind: str) -> None:
        triple = (src, dst, kind)
        if triple not in self.relations:
            self.relations.append(triple)

    def fail(self, message: str) -> None:
        if message and message not in self.errors:
            self.errors.append(message)

    def used(self, tool: str) -> None:
        if tool and tool not in self.sources:
            self.sources.append(tool)


# -- domains -------------------------------------------------------------
def ingest_domain(
    db: CaseDatabase,
    registry: ToolRegistry,
    domain: str,
    *,
    whois: bool = True,
    dns: bool = True,
    certificate: bool = True,
    http: bool = False,
    resolvers: tuple[str, ...] = (),
    tags: str = "",
) -> IngestReport:
    """Full sweep of a hostname: WHOIS, DNS, TLS, optionally HTTP."""
    host = normalize_domain(domain)
    report = IngestReport(seed=host)
    if not host:
        report.fail("empty domain")
        return report

    root_id = _entity(db, "domain", host, report, tags=tags)
    base = registrable_domain(host)
    if base and base != host:
        base_id = _entity(db, "domain", base, report, tags=tags)
        _link(db, report, root_id, host, base_id, base, "subdomain_of")

    if whois:
        ingest_whois(db, registry, host, report=report, tags=tags)
    if dns:
        ingest_dns(db, registry, host, report=report, resolvers=resolvers, tags=tags)
    if certificate:
        ingest_certificate(db, registry, host, report=report, tags=tags)
    if http:
        target = http_lookup._absolutize(host)
        ingest_url(db, registry, target, report=report, body=True, tags=tags)

    return report


def ingest_whois(
    db: CaseDatabase,
    registry: ToolRegistry,
    domain: str,
    *,
    report: IngestReport | None = None,
    tags: str = "",
) -> WhoisIngest:
    """Registration data plus the domains and contacts it references."""
    report = report or IngestReport(seed=domain)
    host = normalize_domain(domain)
    domain_id = _entity(db, "domain", host, report, tags=tags)

    result = whois_lookup.lookup(registry, host)
    if not result.ok:
        report.fail(f"whois {host}: {result.error}")
        return WhoisIngest(report, result)

    report.used(result.tool)
    detail = whois_lookup.as_observation(result)
    report.observations += _observe(
        db,
        domain_id,
        source=f"whois:{host}",
        tool=result.tool,
        raw=result.raw,
        detail=detail,
        report=report,
    )

    for label, timestamp in whois_lookup.history_dates(result):
        if db.add_event(
            timestamp,
            f"WHOIS {label}: {host}",
            kind="whois",
            detail=f"registrar={result.get('registrar') or '?'}",
            entity_id=domain_id,
            source="whois",
        ):
            report.events += 1

    for server in result.nameservers:
        ns_id = _entity(db, "nameserver", server, report, tags=tags)
        _link(db, report, ns_id, server, domain_id, host, "nameserver_of")

    for email in result.emails:
        email_id = _entity(db, "email", email, report, tags=tags)
        _link(db, report, email_id, email, domain_id, host, "registered_email")

    registrant = result.get("registrant").strip()
    if registrant:
        kind = "organization" if _looks_org(registrant) else "person"
        person_id = _entity(db, kind, registrant, report, tags=tags)
        _link(db, report, person_id, registrant, domain_id, host, "registered_by")

    registrar = whois_lookup.likely_registrar(result)
    if registrar and registrar != "?":
        reg_id = _entity(db, "organization", registrar, report, tags=tags)
        _link(db, report, reg_id, registrar, domain_id, host, "related_to")

    return WhoisIngest(report, result)


@dataclass
class WhoisIngest:
    report: IngestReport
    result: whois_lookup.WhoisResult


def ingest_dns(
    db: CaseDatabase,
    registry: ToolRegistry,
    domain: str,
    *,
    types: tuple[str, ...] = DNS_TYPES,
    report: IngestReport | None = None,
    resolvers: tuple[str, ...] = (),
    tags: str = "",
) -> dict[str, dns_lookup.DnsResult]:
    """Resolve record types and wire the answers into the graph."""
    report = report or IngestReport(seed=domain)
    host = normalize_domain(domain)
    domain_id = _entity(db, "domain", host, report, tags=tags)
    results = dns_lookup.resolve_many(registry, host, types, resolvers=resolvers)
    base = registrable_domain(host)

    for rtype, result in results.items():
        report.used(result.tool)
        if not result.records:
            continue
        payload = {
            "record_type": rtype,
            "records": [
                {"value": rec.value, "ttl": rec.ttl, **rec.extra} for rec in result.records
            ],
        }
        report.observations += _observe(
            db,
            domain_id,
            source=f"dns:{rtype}:{host}",
            tool=result.tool,
            raw=result.raw,
            detail=payload,
            report=report,
        )

        for record in result.records:
            value = record.value
            if not value:
                continue
            if rtype in {"A", "AAAA"}:
                ip_id = _entity(db, "ip", value, report, tags=tags)
                _link(db, report, domain_id, host, ip_id, value, "resolves_to")
            elif rtype in {"CNAME"}:
                target = normalize_domain(value)
                target_id = _entity(db, "domain", target, report, tags=tags)
                _link(db, report, domain_id, host, target_id, target, "resolves_to")
                if base and target.endswith(base) and target != base:
                    _split_subdomain(db, domain_id, host, target_id, target, report, tags)
            elif rtype == "NS":
                server = value.rstrip(".").lower()
                ns_id = _entity(db, "nameserver", server, report, tags=tags)
                _link(db, report, ns_id, server, domain_id, host, "nameserver_of")
            elif rtype == "MX":
                mx = normalize_domain(value)
                mx_id = _entity(db, "mx", mx, report, tags=tags)
                _link(db, report, mx_id, mx, domain_id, host, "mail_for")
            elif rtype == "TXT":
                db.add_observation(domain_id, source=f"dns:TXT:{host}", raw=value, detail={"txt": value})
                for email in _emails_in(value):
                    email_id = _entity(db, "email", email, report, tags=tags)
                    _link(db, report, email_id, email, domain_id, host, "related_to")
                for subdomain in _domains_in(value):
                    if base and subdomain.endswith(base):
                        sub_id = _entity(db, "subdomain", subdomain, report, tags=tags)
                        _split_subdomain(db, domain_id, host, sub_id, subdomain, report, tags)

    return results


def ingest_certificate(
    db: CaseDatabase,
    registry: ToolRegistry,
    host: str,
    *,
    port: int = 443,
    report: IngestReport | None = None,
    tags: str = "",
) -> cert_lookup.CertificateResult:
    """TLS certificate, plus every name it covers as a domain pivot."""
    report = report or IngestReport(seed=host)
    name = normalize_domain(host)
    domain_id = _entity(db, "domain", name, report, tags=tags)

    result = cert_lookup.fetch(registry, name, port=port)
    if not result.ok:
        report.fail(f"certificate {name}: {result.error}")
        return result
    report.used(result.tool)

    payload = {
        "subject": result.subject,
        "issuer": result.issuer,
        "serial": result.serial,
        "not_before": result.not_before,
        "not_after": result.not_after,
        "sans": result.sans,
        "sha256": result.sha256,
        "self_signed": result.self_signed,
        "protocol": result.protocol,
        "cipher": result.cipher,
        "key": f"{result.key_type} {result.key_bits}".strip(),
    }
    report.observations += _observe(
        db,
        domain_id,
        source=f"tls:{name}:{port}",
        tool=result.tool,
        raw=result.raw[:20000],
        detail=payload,
        report=report,
    )

    fingerprint = result.fingerprint
    cert_id = 0
    if fingerprint:
        cert_id = _entity(db, "certificate", fingerprint, report, tags=tags)
        _link(db, report, domain_id, name, cert_id, fingerprint, "cert_issued_by")
        report.observations += _observe(
            db,
            cert_id,
            source=f"tls:{name}:{port}",
            tool=result.tool,
            raw=result.raw[:20000],
            detail=payload,
            report=report,
        )

    for san in result.sans:
        if not san or " " in san or "." not in san:
            continue
        san_id = _entity(db, "domain", san, report, tags=tags)
        if cert_id:
            _link(db, report, cert_id, fingerprint, san_id, san, "cert_covers")
        else:
            _link(db, report, domain_id, name, san_id, san, "cert_covers")
        if registrable_domain(san) == registrable_domain(name) and san != name:
            _link(db, report, san_id, san, domain_id, name, "related_to")

    for label, timestamp in cert_lookup.dates(result):
        if db.add_event(
            timestamp,
            f"TLS {label}: {name}",
            kind="certificate",
            detail=result.common_name or result.subject,
            entity_id=domain_id,
            source="tls",
        ):
            report.events += 1

    return result


def ingest_url(
    db: CaseDatabase,
    registry: ToolRegistry,
    url: str,
    *,
    body: bool = False,
    report: IngestReport | None = None,
    tags: str = "",
) -> http_lookup.HttpResult:
    """HTTP probe of a URL, recording redirects and page metadata."""
    report = report or IngestReport(seed=url)
    target = http_lookup._absolutize(url)
    url_id = _entity(db, "url", target, report, tags=tags)

    result = http_lookup.probe(registry, target, body=body)
    if result.error:
        report.fail(f"http {target}: {result.error}")
        return result
    report.used(result.tool)

    payload = http_lookup.as_observation(result)
    report.observations += _observe(
        db,
        url_id,
        source=f"http:{result.status}",
        tool=result.tool,
        raw=result.raw[:20000] or result.body_snippet[:20000],
        detail=payload,
        report=report,
    )

    host = result.host
    if host:
        host_id = _entity(db, "domain", host, report, tags=tags)
        _link(db, report, url_id, target, host_id, host, "hosted_on")

    for hop in result.redirects:
        if not hop:
            continue
        normalized = http_lookup.normalize_url(hop)
        hop_id = _entity(db, "url", normalized, report, tags=tags)
        _link(db, report, url_id, target, hop_id, normalized, "links_to")

    if result.title:
        db.set_entity_note(url_id, result.title)
        if db.add_event(
            db.utcnow(),
            f"HTTP {result.status} {target}",
            kind="http",
            detail=result.title,
            entity_id=url_id,
            source="http",
        ):
            report.events += 1

    if result.author:
        author_id = _entity(db, "person", result.author, report, tags=tags)
        _link(db, report, author_id, result.author, url_id, target, "mentions")

    if body and result.body_snippet:
        from .clues import extract_from_text

        for found in extract_from_text(result.body_snippet, source=f"http:{target}"):
            found_id = _entity(db, found.kind, found.value, report, tags=tags)
            _link(db, report, found_id, found.value, url_id, target, "mentions")

    return result


def ingest_text(
    db: CaseDatabase,
    registry: ToolRegistry,
    text: str,
    *,
    source: str = "text",
    source_path: str = "",
    report: IngestReport | None = None,
    tags: str = "",
    add_timeline: bool = True,
) -> IngestReport:
    """Harvest every recognisable pivot out of free text or notes.

    Clues are not left as a flat pile. Each is attached to a source node so the
    graph shows "this file mentioned X, Y, Z", and clues that share a
    registrable domain are cross-linked, which is what turns a wall of pasted
    text into a usable picture.
    """
    from .clues import extract_from_text
    from .normalize import registrable_domain as _registrable

    report = report or IngestReport(seed=source)
    found = extract_from_text(text, source=source)

    anchor_id = 0
    anchor_value = ""
    if found:
        anchor_value = Path(source_path).name if source_path else source
        anchor_kind = "filename" if source_path else "note"
        anchor_id = _entity(db, anchor_kind, anchor_value, report, tags=tags)

    by_domain: dict[str, list[tuple[int, str]]] = {}
    for clue in found:
        entity_id = _entity(db, clue.kind, clue.value, report, tags=tags)
        report.observations += _observe(
            db,
            entity_id,
            source=source,
            source_path=source_path,
            raw=clue.context,
            detail={"matched": clue.value, "pattern": clue.pattern},
            report=report,
        )
        if anchor_id:
            _link(db, report, entity_id, clue.value, anchor_id, anchor_value, "observed_in")

        if clue.kind in {"url", "domain", "subdomain"}:
            host = url_host(clue.value) if clue.kind == "url" else clue.value
            registrable = _registrable(host)
            if registrable:
                by_domain.setdefault(registrable, []).append((entity_id, clue.value))

    # Same-source clues on one domain are almost certainly the same actor.
    for members in by_domain.values():
        if len(members) < 2:
            continue
        anchor = members[0]
        for entity_id, value in members[1:]:
            _link(db, report, anchor[0], anchor[1], entity_id, value, "same_as")

    if add_timeline:
        from .timeline import extract_dates_from_text

        for stamp, label in extract_dates_from_text(text):
            if db.add_event(
                stamp,
                label,
                kind="mention",
                detail=source[:200],
                entity_id=anchor_id or None,
                source=source,
            ):
                report.events += 1
    return report


# -- shared helpers ------------------------------------------------------
def _entity(
    db: CaseDatabase,
    kind: str,
    value: str,
    report: IngestReport,
    *,
    tags: str = "",
    confidence: float = 1.0,
) -> int:
    entity_id = db.upsert_entity(kind, value, tags=tags, confidence=confidence)
    report.note(kind, value)
    return entity_id


def _link(
    db: CaseDatabase,
    report: IngestReport,
    src_id: int,
    src_value: str,
    dst_id: int,
    dst_value: str,
    kind: str,
    *,
    confidence: float = 1.0,
    evidence: str = "",
) -> None:
    """Persist a relation *and* record it on the report.

    Both halves matter: the database row is what the graph is built from, and
    the report entry is what the CLI shows the analyst right after a sweep.
    """
    if not src_value or not dst_value:
        return
    db.add_relation(src_id, dst_id, kind, confidence=confidence, evidence=evidence)
    report.link(src_value, dst_value, kind)


def _observe(
    db: CaseDatabase,
    entity_id: int,
    *,
    source: str,
    tool: str = "",
    raw: str = "",
    detail: dict | None = None,
    source_path: str = "",
    report: IngestReport,
) -> int:
    report.observations += 1
    return db.add_observation(
        entity_id,
        source=source,
        source_path=source_path,
        tool=tool,
        raw=raw,
        detail=detail,
    )


def _split_subdomain(
    db: CaseDatabase,
    parent_id: int,
    parent: str,
    child_id: int,
    child: str,
    report: IngestReport,
    tags: str,
) -> None:
    _link(db, report, child_id, child, parent_id, parent, "subdomain_of")


def _emails_in(value: str) -> list[str]:
    import re

    found = re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", value)
    return [item.lower() for item in found if not item.endswith((".png", ".jpg", ".jpeg"))]


def _domains_in(value: str) -> list[str]:
    import re

    from .normalize import DOMAIN_RE

    return [m for m in re.findall(r"[A-Za-z0-9._-]+\.[A-Za-z]{2,}", value) if DOMAIN_RE.match(m)]


def _looks_org(value: str) -> bool:
    lowered = value.lower()
    markers = ("inc", "llc", "ltd", "gmbh", "corp", "company", "s.a", "b.v", "co.", "group", "holdings")
    return any(marker in lowered for marker in markers)
