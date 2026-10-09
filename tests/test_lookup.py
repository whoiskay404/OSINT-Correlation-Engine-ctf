"""Tests for the lookup parsers, driven by canned tool output."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from osint.lookup import cert, dns, http, whois
from tests.conftest import (
    CERT_SAMPLE,
    CURL_SAMPLE,
    DIG_SAMPLE,
    DNS_MX_SAMPLE,
    DNS_NXDOMAIN,
    WHOIS_SAMPLE,
    FakeRegistry,
)

DIG_MX_SAMPLE = DNS_MX_SAMPLE


# -- dig parsing ---------------------------------------------------------
def test_parse_dig_answers() -> None:
    records = dns._parse_dig(DIG_SAMPLE)
    assert [record.value for record in records] == ["93.184.216.34", "93.184.216.35"]
    assert all(record.rtype == "A" for record in records)
    assert all(record.ttl == 3600 for record in records)


def test_parse_dig_skips_comments() -> None:
    assert dns._parse_dig(";; nothing here\n") == []


def test_parse_dig_mx_preference() -> None:
    records = dns._parse_dig(DIG_MX_SAMPLE)
    assert [record.value for record in records] == ["mail1.example.com", "mail2.example.com"]
    assert records[0].extra["preference"] == "10"
    assert records[1].extra["preference"] == "20"


def test_mx_hosts_sorted_by_preference() -> None:
    result = dns.DnsResult(domain="x", rtype="MX", records=dns._parse_dig(DIG_MX_SAMPLE))
    assert dns.mx_hosts(result) == ["mail1.example.com", "mail2.example.com"]


def test_dns_result_values() -> None:
    result = dns.DnsResult(domain="x", rtype="A", records=dns._parse_dig(DIG_SAMPLE))
    assert result.values == ["93.184.216.34", "93.184.216.35"]
    assert result.first == "93.184.216.34"
    assert result.ok


def test_resolve_uses_dig() -> None:
    registry = FakeRegistry({"dig": DIG_SAMPLE})
    result = dns.resolve(registry, "EXAMPLE.COM", "A")
    assert result.tool == "dig"
    assert result.values == ["93.184.216.34", "93.184.216.35"]
    assert registry.calls[0][0] == "dig"


def test_resolve_normalizes_host_before_querying() -> None:
    registry = FakeRegistry({"dig": DIG_SAMPLE})
    dns.resolve(registry, "WWW.EXAMPLE.COM", "A")
    assert "example.com" in registry.calls[0][1]


def test_resolve_nxdomain_reported() -> None:
    registry = FakeRegistry({"dig": DNS_NXDOMAIN})
    result = dns.resolve(registry, "nope.test", "A")
    assert not result.ok
    assert "NXDOMAIN" in result.error


def test_resolve_rejects_bad_record_type(fake_registry: FakeRegistry) -> None:
    result = dns.resolve(fake_registry, "example.com", "BOGUS")
    assert not result.ok
    assert "unsupported" in result.error


def test_resolve_empty_domain(fake_registry: FakeRegistry) -> None:
    assert not dns.resolve(fake_registry, "  ", "A").ok


def test_resolve_many(fake_registry: FakeRegistry) -> None:
    results = dns.resolve_many(fake_registry, "example.com", ("A", "MX"))
    assert set(results) == {"A", "MX"}


def test_reverse_requires_ipv4(fake_registry: FakeRegistry) -> None:
    assert not dns.reverse(fake_registry, "not-an-ip").ok


# -- whois parsing -------------------------------------------------------
def test_parse_whois_core_fields() -> None:
    result = whois.parse_whois("example.com", WHOIS_SAMPLE)
    assert result.get("registrar").startswith("RESERVED")
    assert result.get("registrant") == "IANA"
    assert result.get("registrant_country") == "US"


def test_parse_whois_dates_iso() -> None:
    result = whois.parse_whois("example.com", WHOIS_SAMPLE)
    assert result.dates["created"].startswith("1995-08-14")
    assert result.dates["expires"].startswith("2025-08-13")


def test_parse_whois_nameservers_lowercased() -> None:
    result = whois.parse_whois("example.com", WHOIS_SAMPLE)
    assert result.nameservers == ["a.iana-servers.net", "b.iana-servers.net"]


def test_parse_whois_emails() -> None:
    result = whois.parse_whois("example.com", WHOIS_SAMPLE)
    assert "noc@example.com" in result.emails


def test_parse_whois_status() -> None:
    result = whois.parse_whois("example.com", WHOIS_SAMPLE)
    assert "clientDeleteProhibited" in result.status


def test_parse_whois_skips_redacted_values() -> None:
    result = whois.parse_whois("x.com", "Registrant Email: REDACTED FOR PRIVACY\nDomain Name: X.COM")
    assert result.get("registrant_email") == ""


def test_whois_age_days_positive() -> None:
    result = whois.parse_whois("example.com", WHOIS_SAMPLE)
    assert result.age_days is not None and result.age_days > 0


def test_as_observation_is_serializable() -> None:
    payload = whois.as_observation(whois.parse_whois("example.com", WHOIS_SAMPLE))
    assert payload["registrar"]
    assert isinstance(payload["nameservers"], list)


def test_history_dates() -> None:
    dates = whois.history_dates(whois.parse_whois("example.com", WHOIS_SAMPLE))
    assert {label for label, _ in dates} == {"WHOIS created", "WHOIS updated", "WHOIS expires"}


def test_parse_whois_date_formats() -> None:
    assert whois.parse_whois_date("1995-08-14T04:00:00Z").startswith("1995-08-14")
    assert whois.parse_whois_date("14-Aug-1995 04:00:00 UTC").startswith("1995-08-14")
    assert whois.parse_whois_date("") == ""


def test_lookup_falls_back_to_python_whois(fake_registry: FakeRegistry) -> None:
    registry = FakeRegistry({}, present=set())
    result = whois.lookup(registry, "example.com")
    # Either python-whois handled it, or we get an actionable install message.
    assert result.ok or "python-whois not installed" in result.error


# -- python-whois normalisation ------------------------------------------
# This path is only reachable when python-whois is installed, so exercise
# from_dict directly: it previously referenced helpers that did not exist and
# raised NameError the moment the fallback was used.
def test_from_dict_reads_core_fields() -> None:
    result = whois.from_dict(
        "example.com",
        {
            "registrar": "Example Registrar",
            "creation_date": datetime(2011, 1, 1, tzinfo=UTC),
            "name_servers": ["NS1.EXAMPLE.COM", "ns2.example.com"],
            "emails": ["abuse@example.com"],
            "status": ["clientTransferProhibited"],
        },
    )
    assert result.get("registrar") == "Example Registrar"
    assert result.nameservers == ["ns1.example.com", "ns2.example.com"]
    assert result.emails == ["abuse@example.com"]
    assert result.status == ["clientTransferProhibited"]
    assert result.dates["created"].startswith("2011-01-01")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, []),
        ("", []),
        ("a, b", ["a", "b"]),
        ("single", ["single"]),
        (["A", "B"], ["A", "B"]),
        (("A", ("B", "C")), ["A", "B", "C"]),
        ({"k": "v"}, ["k: v"]),
        (123, ["123"]),
    ],
)
def test_as_list_coercion(value: object, expected: list[str]) -> None:
    assert whois._as_list(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, ""),
        ("solo", "solo"),
        (["a", "b"], "a, b"),
        ({"k": "v"}, "k: v"),
        (datetime(2020, 5, 4), "2020-05-04 00:00:00"),
    ],
)
def test_stringify_coercion(value: object, expected: str) -> None:
    assert whois._stringify(value) == expected


def test_from_dict_tolerates_odd_shapes() -> None:
    result = whois.from_dict(
        "example.com",
        {"name_servers": "NS1.EXAMPLE.COM, NS2.EXAMPLE.COM", "emails": None},
    )
    assert result.nameservers == ["ns1.example.com", "ns2.example.com"]
    assert result.emails == []


# -- certificate parsing -------------------------------------------------
def test_parse_openssl_subject_and_issuer() -> None:
    result = cert.parse_openssl("example.com", 443, CERT_SAMPLE)
    assert result.common_name == "www.example.com"
    assert result.issuer_cn == "Example TLS CA"
    assert "Acme Corp" in result.subject


def test_parse_openssl_validity_dates() -> None:
    result = cert.parse_openssl("example.com", 443, CERT_SAMPLE)
    assert result.not_before.startswith("2024-01-15")
    assert result.not_after.startswith("2025-03-17")


def test_parse_openssl_sans() -> None:
    result = cert.parse_openssl("example.com", 443, CERT_SAMPLE)
    assert "www.example.com" in result.sans
    assert "mail.example.com" in result.sans


def test_parse_openssl_serial_normalized() -> None:
    result = cert.parse_openssl("example.com", 443, CERT_SAMPLE)
    assert result.serial == "0A1B2C3D4E5F"


def test_parse_openssl_not_self_signed() -> None:
    result = cert.parse_openssl("example.com", 443, CERT_SAMPLE)
    assert result.self_signed is False


def test_certificate_covers_helper() -> None:
    covered = cert.covers("www.example.com", common_name="www.example.com", sans=["a.example.com"])
    assert "a.example.com" in covered


def test_certificate_new_names_flags_out_of_domain() -> None:
    result = cert.parse_openssl("example.com", 443, CERT_SAMPLE)
    assert result.new_names == []


def test_certificate_new_names_detects_leak() -> None:
    result = cert.CertificateResult(
        host="example.com", common_name="www.example.com",
        sans=["www.example.com", "internal.corp.test"],
    )
    assert result.new_names == ["internal.corp.test"]


def test_certificate_covers_method() -> None:
    result = cert.CertificateResult(host="x", common_name="a.example.com", sans=["b.example.com"])
    assert result.covers("b.example.com")
    assert not result.covers("other.test")


def test_certificate_entities_from_sans() -> None:
    result = cert.CertificateResult(host="example.com", common_name="example.com",
                                    sans=["a.example.com"])
    values = [value for kind, value in cert.certificate_entities(result) if kind == "domain"]
    assert "example.com" in values and "a.example.com" in values


def test_certificate_dates() -> None:
    result = cert.CertificateResult(host="x", not_before="2024-01-01T00:00:00+00:00",
                                    not_after="2025-01-01T00:00:00+00:00")
    assert len(cert.dates(result)) == 2


def test_fetch_uses_openssl(dig_registry: FakeRegistry) -> None:
    result = cert.fetch(dig_registry, "example.com")
    assert result.tool == "openssl"
    assert result.common_name == "www.example.com"


def test_fetch_empty_host(dig_registry: FakeRegistry) -> None:
    assert not cert.fetch(dig_registry, "").ok


# -- curl / HTTP parsing -------------------------------------------------
def test_parse_curl_status_and_server() -> None:
    result = http.parse_curl("https://example.com", CURL_SAMPLE)
    assert result.status == 200
    assert result.header("server") == "nginx/1.24.0"


def test_parse_curl_captures_redirect_chain() -> None:
    result = http.parse_curl("http://example.com", CURL_SAMPLE)
    assert result.final_url == "https://www.example.com/"
    assert len(result.redirects) >= 1


def test_parse_curl_title_author_generator(html_sample: str) -> None:
    body = CURL_SAMPLE + "\n" + html_sample
    result = http.parse_curl("http://example.com", body)
    assert result.title
    assert result.author == "Alice Example"
    assert "WordPress" in result.generator


def test_parse_html_meta(html_sample: str) -> None:
    title, author, generator = http.parse_html_meta(html_sample)
    assert title == "Login"
    assert author == "Bob"
    assert generator == "Handmade"


def test_detect_tech() -> None:
    tech = http.detect_tech({"server": "nginx", "x-powered-by": "PHP/8.3.1"})
    assert "nginx" in tech and "PHP/8.3.1" in tech


def test_detect_tech_sees_php_session() -> None:
    assert any("php" in item for item in http.detect_tech({"set-cookie": "PHPSESSID=abc"}))


def test_links_absolute(html_sample: str) -> None:
    links = http.links(html_sample, "https://example.com/dir/page")
    # "/a" is root-relative, so it resolves against the host, not the directory.
    assert "https://example.com/a" in links
    assert "https://x.test/b" in links


def test_headers_ignore_curl_noise() -> None:
    block = "> GET / HTTP/1.1\nHost: example.com\n\nHTTP/1.1 200 OK"
    headers = http.parse_headers(block)
    assert headers["host"] == "example.com"
    assert not any(key.startswith(">") for key in headers)


def test_probe_uses_curl(curl_registry: FakeRegistry) -> None:
    result = http.probe(curl_registry, "http://example.com")
    assert result.status == 200
    assert curl_registry.calls[0][0] == "curl"


def test_as_observation_serializable(curl_registry: FakeRegistry) -> None:
    payload = http.as_observation(http.probe(curl_registry, "http://example.com"))
    assert payload["status"] == 200


@pytest.mark.parametrize(
    ("stderr", "expected"),
    [
        ("curl: (28) Operation timed out", "request timed out"),
        ("curl: (6) Could not resolve host: x", "dns resolution failed"),
        ("curl: (7) Failed to connect", "connection failed"),
        ("curl: (35) SSL certificate problem", "tls verification failed"),
    ],
)
def test_curl_error_messages(stderr: str, expected: str) -> None:
    assert http._curl_error(stderr) == expected
