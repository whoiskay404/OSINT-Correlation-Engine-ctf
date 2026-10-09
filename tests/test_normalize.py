"""Tests for entity recognition and normalization."""

from __future__ import annotations

import pytest

from osint import normalize


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("https://example.com/path", "url"),
        ("www.example.com", "url"),
        ("EXAMPLE.COM", "domain"),
        ("dev.example.com", "subdomain"),
        ("1.1.1.1", "ip"),
        ("2606:4700:4700::1111", "ip"),
        ("someone@example.com", "email"),
        ("d41d8cd98f00b204e9800998ecf8427e", "hash"),
        ("a" * 64, "hash"),
        ("550e8400-e29b-41d4-a716-446655440000", "uuid"),
        ("abc123def456", "username"),
        ("abcdefg.onion", "onion"),
    ],
)
def test_classify(value: str, expected: str) -> None:
    assert normalize.classify(value) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://WWW.Example.COM:443/a//b?x=1#frag", "https://example.com/a/b?x=1"),
        ("HTTP://Example.com", "http://example.com/"),
        ("example.com/../x", "http://example.com/x"),
        ("https://a.test/x/./y", "https://a.test/x/y"),
        ("https://a.test/x/z/../y", "https://a.test/x/y"),
    ],
)
def test_normalize_url(raw: str, expected: str) -> None:
    assert normalize.normalize_url(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://www.Example.com/path", "example.com"),
        ("example.com.", "example.com"),
        ("www.example.com:8443", "example.com"),
        ("EXAMPLE.COM", "example.com"),
        # normalize_domain only strips the www label, never other subdomains.
        ("sub.example.co.uk", "sub.example.co.uk"),
    ],
)
def test_normalize_domain(raw: str, expected: str) -> None:
    assert normalize.normalize_domain(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("a.b.example.co.uk", "example.co.uk"),
        ("example.com", "example.com"),
        ("deep.sub.example.com", "example.com"),
        ("example.co.uk", "example.co.uk"),
    ],
)
def test_registrable_domain(raw: str, expected: str) -> None:
    assert normalize.registrable_domain(raw) == expected


def test_registrable_ignores_ips() -> None:
    assert normalize.registrable_domain("192.168.1.1") == "192.168.1.1"


@pytest.mark.parametrize(
    ("domain", "depth"),
    [("example.com", 0), ("www.example.com", 1), ("a.b.example.com", 2), ("a.example.co.uk", 1)],
)
def test_subdomain_depth(domain: str, depth: int) -> None:
    assert normalize.subdomain_depth(domain) == depth


def test_url_host() -> None:
    assert normalize.url_host("https://a.b.example.com/x") == "a.b.example.com"


def test_make_entity_normalizes() -> None:
    entity = normalize.make_entity("https://WWW.Example.com/login")
    assert entity is not None
    assert entity.kind == "url"
    assert entity.normalized == "https://example.com/login"


def test_make_entity_rejects_noise() -> None:
    assert normalize.make_entity("") is None
    assert normalize.make_entity("   ") is None


def test_looks_like_flag() -> None:
    assert normalize.looks_like_flag("blah flag{abc123} blah") == "flag{abc123}"
    assert normalize.looks_like_flag("no flags here") is None


def test_platform_urls_are_https() -> None:
    urls = dict(normalize.platform_urls("ghost_hunter"))
    assert urls["github"] == "https://github.com/ghost_hunter"
    assert all(url.startswith("https://") for url in urls.values())


def test_guess_tld() -> None:
    assert normalize.guess_tld("www.example.co.uk") == "uk"
