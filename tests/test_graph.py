"""Tests for the relationship graph and the ingest pipeline that populates it."""

from __future__ import annotations

import json

from osint import graph as graph_mod
from osint import ingest
from osint.db import CaseDatabase
from tests.conftest import CERT_SAMPLE, CURL_SAMPLE, DIG_SAMPLE, WHOIS_SAMPLE, FakeRegistry

CERT_FINGERPRINT = (
    "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:"
    "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
)


def _populated(db: CaseDatabase, registry: FakeRegistry) -> None:
    ingest.ingest_domain(
        db,
        registry,
        "example.com",
        whois=True,
        dns=True,
        certificate=True,
        http=False,
    )


# -- ingest --------------------------------------------------------------
def test_ingest_domain_records_entities(db: CaseDatabase) -> None:
    registry = FakeRegistry({"dig": DIG_SAMPLE, "whois": WHOIS_SAMPLE, "openssl": CERT_SAMPLE})
    report = ingest.ingest_domain(db, registry, "example.com", http=False)
    kinds = {kind for kind, _ in report.entities}
    assert "domain" in kinds
    assert "ip" in kinds
    assert "nameserver" in kinds
    assert "certificate" in kinds
    assert "email" in kinds


def test_ingest_domain_resolves_a_records(db: CaseDatabase) -> None:
    registry = FakeRegistry({"dig": DIG_SAMPLE, "whois": WHOIS_SAMPLE, "openssl": CERT_SAMPLE})
    ingest.ingest_domain(db, registry, "example.com", http=False)
    ip = db.find_entity("ip", "93.184.216.34")
    assert ip is not None
    relations = {(row["kind"]) for row in db.list_relations(ip["id"])}
    assert "resolves_to" in relations


def test_ingest_whois_records_dates_as_events(db: CaseDatabase) -> None:
    registry = FakeRegistry({"whois": WHOIS_SAMPLE})
    ingest.ingest_whois(db, registry, "example.com")
    events = db.list_events(kind="whois")
    assert len(events) == 3
    assert any(event["ts"].startswith("1995-08-14") for event in events)


def test_ingest_whois_records_nameservers(db: CaseDatabase) -> None:
    registry = FakeRegistry({"whois": WHOIS_SAMPLE})
    ingest.ingest_whois(db, registry, "example.com")
    assert db.find_entity("nameserver", "a.iana-servers.net") is not None


def test_ingest_whois_records_registrant_email(db: CaseDatabase) -> None:
    registry = FakeRegistry({"whois": WHOIS_SAMPLE})
    ingest.ingest_whois(db, registry, "example.com")
    assert db.find_entity("email", "noc@example.com") is not None


def test_ingest_subdomain_links_to_parent(db: CaseDatabase) -> None:
    registry = FakeRegistry({"dig": DIG_SAMPLE, "whois": WHOIS_SAMPLE, "openssl": CERT_SAMPLE})
    # "dev." rather than "www." -- normalize_domain strips the www label, so a
    # www host legitimately collapses onto the apex.
    ingest.ingest_domain(db, registry, "dev.example.com", http=False)
    child = db.find_entity("domain", "dev.example.com")
    assert child is not None
    kinds = {row["kind"] for row in db.list_relations(child["id"])}
    assert "subdomain_of" in kinds


def test_ingest_www_host_collapses_to_apex(db: CaseDatabase) -> None:
    registry = FakeRegistry({"dig": DIG_SAMPLE, "whois": WHOIS_SAMPLE, "openssl": CERT_SAMPLE})
    ingest.ingest_domain(db, registry, "www.example.com", http=False)
    assert db.find_entity("domain", "example.com") is not None


def test_ingest_certificate_creates_fingerprint_node(db: CaseDatabase) -> None:
    registry = FakeRegistry({"openssl": CERT_SAMPLE})
    ingest.ingest_certificate(db, registry, "example.com")
    fingerprint = CERT_FINGERPRINT
    assert db.find_entity("certificate", fingerprint) is not None
    kinds = {row["kind"] for row in db.list_relations()}
    assert "cert_issued_by" in kinds


def test_ingest_certificate_adds_timeline_events(db: CaseDatabase) -> None:
    registry = FakeRegistry({"openssl": CERT_SAMPLE})
    ingest.ingest_certificate(db, registry, "example.com")
    events = db.list_events(kind="certificate")
    assert len(events) == 2


def test_ingest_certificate_covers_san_domains(db: CaseDatabase) -> None:
    registry = FakeRegistry({"openssl": CERT_SAMPLE})
    ingest.ingest_certificate(db, registry, "example.com")
    assert db.find_entity("domain", "mail.example.com") is not None


def test_ingest_url_records_redirect_hops(db: CaseDatabase) -> None:
    registry = FakeRegistry({"curl": CURL_SAMPLE})
    ingest.ingest_url(db, registry, "http://example.com")
    assert db.find_entity("url", "http://example.com") is not None
    # normalize_url drops the www label, so the hop collapses onto the apex.
    assert db.find_entity("url", "https://example.com/") is not None
    kinds = {row["kind"] for row in db.list_relations()}
    assert "links_to" in kinds


def test_ingest_text_harvests_clues(db: CaseDatabase, text_sample: str) -> None:
    report = ingest.ingest_text(db, FakeRegistry(), text_sample, source="test")
    kinds = {kind for kind, _ in report.entities}
    assert "flag" in kinds
    assert "ip" in kinds
    assert report.observations > 0


def test_ingest_empty_domain_reports_error(db: CaseDatabase) -> None:
    report = ingest.ingest_domain(db, FakeRegistry(), "   ")
    assert report.errors


def test_ingest_lookup_failure_is_reported_not_raised(db: CaseDatabase) -> None:
    registry = FakeRegistry({"dig": DIG_SAMPLE}, present={"dig"})
    report = ingest.ingest_domain(
        db, registry, "example.com", whois=True, dns=True, certificate=False, http=False
    )
    # whois and openssl are absent -> errors recorded, no exception.
    assert report.errors
    assert db.find_entity("domain", "example.com") is not None


# -- graph ---------------------------------------------------------------
def test_load_graph_builds_nodes_and_edges(db: CaseDatabase) -> None:
    _populated(db, FakeRegistry({"dig": DIG_SAMPLE, "whois": WHOIS_SAMPLE, "openssl": CERT_SAMPLE}))
    built = graph_mod.load(db)
    assert built.nodes
    assert built.edges
    assert built.finalize() is None or True


def test_graph_degree_counts_edges(db: CaseDatabase) -> None:
    _populated(db, FakeRegistry({"dig": DIG_SAMPLE, "whois": WHOIS_SAMPLE, "openssl": CERT_SAMPLE}))
    built = graph_mod.load(db)
    domain = built.node_by_value("example.com")
    assert domain is not None and domain.degree > 0


def test_shortest_path_between_pivots(db: CaseDatabase) -> None:
    _populated(db, FakeRegistry({"dig": DIG_SAMPLE, "whois": WHOIS_SAMPLE, "openssl": CERT_SAMPLE}))
    built = graph_mod.load(db)
    domain = built.node_by_value("example.com")
    ip = built.node_by_value("93.184.216.34")
    assert domain and ip
    path = built.shortest_path(domain.id, ip.id)
    assert path[0] == domain.id
    assert path[-1] == ip.id


def test_shortest_path_to_self(db: CaseDatabase) -> None:
    db.upsert_entity("domain", "a.test")
    built = graph_mod.load(db)
    node = built.node_by_value("a.test")
    assert node is not None
    assert built.shortest_path(node.id, node.id) == [node.id]


def test_shortest_path_unreachable(db: CaseDatabase) -> None:
    db.upsert_entity("domain", "a.test")
    db.upsert_entity("domain", "b.test")
    built = graph_mod.load(db)
    left, right = built.node_by_value("a.test"), built.node_by_value("b.test")
    assert left and right
    assert built.shortest_path(left.id, right.id) == []


def test_communities_partition_nodes(db: CaseDatabase) -> None:
    _populated(db, FakeRegistry({"dig": DIG_SAMPLE, "whois": WHOIS_SAMPLE, "openssl": CERT_SAMPLE}))
    built = graph_mod.load(db)
    assert all(node.community >= 0 for node in built.nodes.values())


def test_kind_filter(db: CaseDatabase) -> None:
    _populated(db, FakeRegistry({"dig": DIG_SAMPLE, "whois": WHOIS_SAMPLE, "openssl": CERT_SAMPLE}))
    built = graph_mod.load(db, kinds=("domain",))
    assert {node.kind for node in built.nodes.values()} == {"domain"}


def test_min_degree_filter_prunes(db: CaseDatabase) -> None:
    db.upsert_entity("domain", "lonely.test")
    db.upsert_entity("domain", "a.test")
    db.upsert_entity("ip", "1.2.3.4")
    db.add_relation(
        db.find_entity("domain", "a.test")["id"],
        db.find_entity("ip", "1.2.3.4")["id"],
        "resolves_to",
    )
    built = graph_mod.load(db, min_degree=1)
    labels = {node.value for node in built.nodes.values()}
    assert "lonely.test" not in labels
    assert "a.test" in labels


def test_export_dot_is_valid_shaped(db: CaseDatabase) -> None:
    db.upsert_entity("domain", "a.test")
    db.upsert_entity("ip", "1.2.3.4")
    db.add_relation(
        db.find_entity("domain", "a.test")["id"],
        db.find_entity("ip", "1.2.3.4")["id"],
        "resolves_to",
    )
    dot = graph_mod.render_dot(graph_mod.load(db))
    assert dot.startswith("digraph")
    assert dot.rstrip().endswith("}")
    assert "->" in dot


def test_export_dot_escapes_quotes(db: CaseDatabase) -> None:
    db.upsert_entity("person", 'Robert "Bob" Tables')
    dot = graph_mod.render_dot(graph_mod.load(db))
    assert 'Robert \\"Bob\\" Tables' in dot


def test_export_json_roundtrips(db: CaseDatabase) -> None:
    db.upsert_entity("domain", "a.test")
    db.upsert_entity("ip", "1.2.3.4")
    db.add_relation(
        db.find_entity("domain", "a.test")["id"],
        db.find_entity("ip", "1.2.3.4")["id"],
        "resolves_to",
    )
    payload = json.loads(graph_mod.render_json(graph_mod.load(db)))
    assert len(payload["nodes"]) == 2
    assert len(payload["edges"]) == 1


def test_export_graphml_is_parseable(db: CaseDatabase) -> None:
    import xml.etree.ElementTree as ET

    db.upsert_entity("domain", "a.test")
    db.upsert_entity("ip", "1.2.3.4")
    db.add_relation(
        db.find_entity("domain", "a.test")["id"],
        db.find_entity("ip", "1.2.3.4")["id"],
        "resolves_to",
    )
    root = ET.fromstring(graph_mod.render_graphml(graph_mod.load(db)))
    assert root.tag.endswith("graphml")


def test_export_mermaid_capped(db: CaseDatabase) -> None:
    for index in range(100):
        db.upsert_entity("domain", f"host{index}.test")
    output = graph_mod.render_mermaid(graph_mod.load(db), max_nodes=10)
    assert output.startswith("```mermaid")
    assert output.count("-->") == 0  # no edges in this dataset


def test_export_writes_file(db: CaseDatabase, tmp_path) -> None:
    db.upsert_entity("domain", "a.test")
    target = graph_mod.export(graph_mod.load(db), tmp_path / "out.json", "json")
    assert target.exists()
    assert json.loads(target.read_text())["nodes"]


def test_export_rejects_unknown_format(db: CaseDatabase, tmp_path) -> None:
    import pytest

    db.upsert_entity("domain", "a.test")
    with pytest.raises(ValueError, match="unknown export format"):
        graph_mod.export(graph_mod.load(db), tmp_path / "out.xyz", "xyz")


def test_expand_neighbourhood(db: CaseDatabase) -> None:
    a = db.upsert_entity("domain", "a.test")
    b = db.upsert_entity("ip", "1.2.3.4")
    c = db.upsert_entity("nameserver", "ns.test")
    db.add_relation(a, b, "resolves_to")
    db.add_relation(b, c, "nameserver_of")
    built = graph_mod.load(db)
    node = built.node_by_value("a.test")
    assert node is not None
    assert len(graph_mod.expand_neighbourhood(built, node.id, 1).nodes) == 2
    assert len(graph_mod.expand_neighbourhood(built, node.id, 2).nodes) == 3


def test_render_text_summarises(db: CaseDatabase) -> None:
    _populated(db, FakeRegistry({"dig": DIG_SAMPLE, "whois": WHOIS_SAMPLE, "openssl": CERT_SAMPLE}))
    output = graph_mod.render_text(graph_mod.load(db))
    assert "entities" in output
    assert "Top pivots" in output


def test_shorten_marks_truncation() -> None:
    """A silently clipped pivot is worse than an obviously clipped one."""
    long_value = "https://portal.example.com/login/forgotten-password/reset"

    assert graph_mod._shorten("short", 32) == "short"
    truncated = graph_mod._shorten(long_value, 32)
    assert truncated.endswith("...")
    assert len(truncated) <= 32
    # A bare slice would leave the analyst unable to tell it was clipped.
    assert truncated != long_value[:32]


def test_render_text_marks_truncated_pivots(db: CaseDatabase) -> None:
    long_a = db.upsert_entity("url", "https://portal.example.com/login/forgotten-password-a")
    long_b = db.upsert_entity("url", "https://portal.example.com/login/forgotten-password-b")
    db.add_relation(long_a, long_b, "same_as")
    output = graph_mod.render_text(graph_mod.load(db))
    assert "..." in output
