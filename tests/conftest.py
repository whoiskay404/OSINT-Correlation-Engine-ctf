"""Shared fixtures.

The tests run on any machine, including one with no Kali tools installed, by
faking the tool registry: :class:`FakeRegistry` reports which binaries exist and
returns canned stdout. That exercises the parsing and correlation paths without
touching the network.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from osint.config import Settings
from osint.db import CaseDatabase
from osint.tools import ToolRegistry, ToolResult


class FakeRegistry(ToolRegistry):
    """A ToolRegistry whose ``which``/``run`` are driven by a dict of fixtures."""

    def __init__(self, outputs: dict[str, str] | None = None, present: set[str] | None = None):
        settings = Settings()
        settings.workspace = Path.cwd() / ".pytest-workspace"
        super().__init__(settings=settings)
        self.outputs = outputs or {}
        self.present = present if present is not None else set(self.outputs)
        self.calls: list[tuple[str, list[str]]] = []

    def which(self, key: str) -> str | None:
        return f"/usr/bin/{key}" if key in self.present else None

    def run(self, key, args, *, timeout=None, stdin=None, check=False, cwd=None):  # type: ignore[override]
        self.calls.append((key, [str(arg) for arg in args]))
        text = self.outputs.get(key, "")
        return ToolResult(tool=key, argv=[key, *[str(a) for a in args]], stdout=text)


@pytest.fixture
def fake_registry() -> FakeRegistry:
    return FakeRegistry()


@pytest.fixture
def db(tmp_path: Path) -> CaseDatabase:
    database = CaseDatabase(tmp_path / "case.db")
    yield database
    database.close()


@pytest.fixture
def real_registry() -> ToolRegistry:
    return ToolRegistry(settings=Settings())


DIG_SAMPLE = """\
; <<>> DiG 9.18.1-1-Deb <<>> example.com
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1234
;; flags: qr rd ra; QUERY: 1, ANSWER: 3, AUTHORITY: 1, ADDITIONAL: 1

;; QUESTION SECTION:
;example.com.			IN	A

;; ANSWER SECTION:
example.com.		3600	IN	A	93.184.216.34
example.com.		3600	IN	A	93.184.216.35

;; Query time: 4 msec
"""

DNS_MX_SAMPLE = """\
;; ANSWER SECTION:
example.com.		3600	IN	MX	10 mail1.example.com.
example.com.		3600	IN	MX	20 mail2.example.com.
"""

DNS_NXDOMAIN = """\
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 9999
;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 1, ADDITIONAL: 0
"""

WHOIS_SAMPLE = """\
Domain Name: EXAMPLE.COM
Registry Domain ID: 2336799_DOMAIN_COM-VRSN
Registrar: RESERVED-Internet Assigned Numbers Authority
Registrant Name: IANA
Registrant Organization: Internet Network Information Center (INIC)
Registrant Country: US
Registrant Email: noc@example.com
Admin Email: noc@example.com
Tech Email: noc@example.com
Name Server: A.IANA-SERVERS.NET
Name Server: B.IANA-SERVERS.NET
Domain Status: clientDeleteProhibited
Domain Status: clientTransferProhibited
Creation Date: 1995-08-14T04:00:00Z
Updated Date: 2024-08-13T07:01:44Z
Registry Expiry Date: 2025-08-13T04:00:00Z
"""

CERT_SAMPLE = """\
CONNECTED(00000003)
depth=1 O = Example CA, CN = Example TLS CA
subject=O = Acme Corp, CN = www.example.com
issuer=O = Example CA, CN = Example TLS CA
notBefore=Jan 15 10:00:00 2024 GMT
notAfter=Mar 17 10:00:00 2025 GMT
serial=0A1B2C3D4E5F
X509v3 Subject Alternative Name:
    DNS:www.example.com, DNS:example.com, DNS:mail.example.com
    IP Address:93.184.216.34
SHA256 Fingerprint=AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99
"""

CURL_SAMPLE = """\
HTTP/1.1 301 Moved Permanently
Server: nginx/1.24.0
Location: https://www.example.com/
Content-Type: text/html

HTTP/2 200
Server: nginx/1.24.0
X-Powered-By: PHP/8.3.1
Content-Type: text/html; charset=UTF-8

<html><head><title>Example Domain</title>
<meta name="author" content="Alice Example">
<meta name="generator" content="WordPress 6.5"></head><body>hi</body></html>
"""

MIXED_SAMPLE = """\
The operator left a note at https://dev.example.com/admin/panel?id=7
and also http://192.168.13.37:8080/backup.zip . Mirror: mirror.evil.test.
Contact: @ghost_hunter or handle: frank_the_plumber
Server banner said "nginx/1.24.0" so I hit mail.corp.test for mail.
IP 10.0.0.5 answers, MAC aa:bb:cc:dd:ee:ff, hash:
5d41402abc4b2a76b9719d911017c592 made it interesting.
Attached: report.pdf and photo.JPG
Flag spotted: flag{n0t_th3_r3al_0ne}
"""

HTML_SAMPLE = """\
<html><head><title>Login</title>
<meta name="author" content="Bob">
<meta name="generator" content="Handmade"></head>
<body><a href="/a">a</a><a href="https://x.test/b">b</a></body></html>
"""


@pytest.fixture
def dig_sample() -> str:
    return DIG_SAMPLE


@pytest.fixture
def dig_registry() -> FakeRegistry:
    return FakeRegistry({"dig": DIG_SAMPLE, "whois": WHOIS_SAMPLE, "openssl": CERT_SAMPLE})


@pytest.fixture
def curl_registry() -> FakeRegistry:
    return FakeRegistry({"curl": CURL_SAMPLE})


@pytest.fixture
def text_sample() -> str:
    return MIXED_SAMPLE


@pytest.fixture
def html_sample() -> str:
    return HTML_SAMPLE


def has_binary(name: str) -> bool:
    """True when a native tool is present -- lets tests skip when optional."""
    return shutil.which(name) is not None
