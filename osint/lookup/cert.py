"""TLS certificate retrieval: ``openssl s_client`` first, ``cryptography`` fallback.

CTF certificates are a classic pivot: the CN, the SAN list and especially the
serial and issuer chain often leak infrastructure names that DNS never showed.
"""

from __future__ import annotations

import re
import socket
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from ..normalize import normalize_domain, registrable_domain

if TYPE_CHECKING:  # pragma: no cover - typing only
    from ..tools import ToolRegistry

DEFAULT_PORTS = {"https": 443, "http": 80, "smtp": 25, "smtps": 465, "imap": 143, "pop3": 110}


@dataclass
class CertificateResult:
    host: str
    port: int = 443
    subject: str = ""
    common_name: str = ""
    issuer: str = ""
    issuer_cn: str = ""
    serial: str = ""
    not_before: str = ""
    not_after: str = ""
    sans: list[str] = field(default_factory=list)
    san_ips: list[str] = field(default_factory=list)
    sha256: str = ""
    sha1: str = ""
    self_signed: bool = False
    key_type: str = ""
    key_bits: int = 0
    protocol: str = ""
    cipher: str = ""
    raw: str = ""
    tool: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error

    @property
    def fingerprint(self) -> str:
        return self.sha256 or self.sha1

    @property
    def new_names(self) -> list[str]:
        """SAN entries outside the registrable domain -- the interesting ones."""
        base = registrable_domain(self.common_name or self.host)
        return [name for name in self.sans if not _within(name, base)]

    def covers(self, host: str) -> bool:
        target = normalize_domain(host)
        return target in {normalize_domain(name) for name in self.sans} or target == self.common_name


def fetch(
    registry: ToolRegistry,
    host: str,
    *,
    port: int = 443,
    server_name: str | None = None,
    timeout: int | None = None,
) -> CertificateResult:
    """Retrieve and parse the certificate served by ``host``."""
    name = normalize_domain(host)
    if not name:
        return CertificateResult(host=host, port=port, error="empty host")
    sni = normalize_domain(server_name or name)

    if registry.available("openssl"):
        result = _fetch_openssl(registry, name, port, sni, timeout)
        if result is not None and result.ok:
            return result
        if result is not None and result.error and not result.raw:
            return result

    return _fetch_python(registry, name, port, sni, timeout)


def covers(domain: str, *, common_name: str = "", sans: list[str] | None = None) -> list[str]:
    """Which of a domain's names the certificate actually covers."""
    names = {normalize_domain(n) for n in (sans or []) if n}
    if common_name:
        names.add(normalize_domain(common_name))
    base = registrable_domain(domain)
    if base and _within(domain, base):
        return sorted(n for n in names if _within(n, base))
    return sorted(n for n in names if n == normalize_domain(domain))


# -- openssl backend -----------------------------------------------------
def _fetch_openssl(
    registry: ToolRegistry, host: str, port: int, sni: str, timeout: int | None
) -> CertificateResult | None:
    wait = timeout or registry.settings.timeout
    cmd = [
        "s_client",
        "-connect",
        f"{host}:{port}",
        "-servername",
        sni,
        "-showcerts",
    ]
    # Closing stdin makes s_client finish after the handshake instead of
    # sitting there waiting for input.
    proc = registry.try_run("openssl", cmd, timeout=wait, stdin="")
    if proc is None:
        return None
    if proc.timed_out:
        return CertificateResult(host=host, port=port, tool="openssl", error="openssl timed out")
    if not proc.stdout.strip():
        return CertificateResult(
            host=host,
            port=port,
            tool="openssl",
            error=_openssl_error(proc.combined) or "no certificate returned",
        )

    result = parse_openssl(host, port, proc.combined)
    if not result.ok:
        result.tool = "openssl"
        result.raw = proc.combined
    return result


def parse_openssl(host: str, port: int, output: str) -> CertificateResult:
    """Extract fields from ``openssl s_client`` transcript output."""
    result = CertificateResult(host=host, port=port, tool="openssl", raw=output)

    protocol = re.search(r"^\s*(?:New|TLSv[\d.]+)\s+.*?:\s*(TLSv[\d.]+)", output, re.M)
    if protocol:
        result.protocol = protocol.group(1)
    cipher = re.search(r"^\s*Cipher\s*:\s*(\S+)", output, re.M)
    if cipher:
        result.cipher = cipher.group(1)

    subject = re.search(r"^\s*subject=\s*(.+)$", output, re.M)
    if subject:
        result.subject = subject.group(1).strip()
        result.common_name = _extract_cn(result.subject)
    issuer = re.search(r"^\s*issuer=\s*(.+)$", output, re.M)
    if issuer:
        result.issuer = issuer.group(1).strip()
        result.issuer_cn = _extract_cn(result.issuer)

    not_before = re.search(r"^\s*notBefore\s*=\s*(.+)$", output, re.M)
    if not_before:
        result.not_before = _openssl_date(not_before.group(1))
    not_after = re.search(r"^\s*notAfter\s*=\s*(.+)$", output, re.M)
    if not_after:
        result.not_after = _openssl_date(not_after.group(1))
    serial = re.search(r"^\s*serial\s*=\s*(.+)$", output, re.M)
    if serial:
        result.serial = serial.group(1).strip().replace(":", "")

    for name, key in (
        ("SHA256 Fingerprint", "sha256"),
        ("SHA1 Fingerprint", "sha1"),
        ("sha256 Fingerprint", "sha256"),
        ("sha1 Fingerprint", "sha1"),
    ):
        match = re.search(rf"^\s*{re.escape(name)}\s*=\s*([0-9A-Fa-f:]+)", output, re.M)
        if match and not getattr(result, key):
            setattr(result, key, match.group(1).upper())

    sans, san_ips = _parse_san_block(output)
    result.sans = sans
    result.san_ips = san_ips

    if result.subject and result.issuer:
        result.self_signed = _subject_equals_issuer(result.subject, result.issuer)
    if not result.sans and result.common_name:
        result.sans = [normalize_domain(result.common_name)]
    return result


def _parse_san_block(output: str) -> tuple[list[str], list[str]]:
    """Pull DNS names and IP addresses out of the SAN extension block.

    Entries look like ``DNS:www.example.com`` or ``IP Address:93.184.216.34``.
    The type prefix has to be stripped *before* normalizing, otherwise a
    hostname's own colons get mistaken for a port separator.
    """
    match = re.search(
        r"^\s*X509v3 Subject Alternative Name:\s*\n(?:\s{4,}.*\n?)+", output, re.M
    )
    if not match:
        return [], []
    names: list[str] = []
    ips: list[str] = []
    for entry in re.split(r"[,\n]", match.group(0)):
        entry = entry.strip()
        if not entry or ":" not in entry:
            continue
        label, _, value = entry.partition(":")
        label = label.strip().lower()
        value = value.strip()
        if not value:
            continue
        if label == "dns":
            # SAN entries are literal: keep the www label, just drop the
            # trailing root dot so they compare equal to other host sources.
            names.append(value.lower().rstrip("."))
        elif label in {"ip address", "ip"}:
            ips.append(value)
    return names, ips


def _extract_cn(subject: str) -> str:
    match = re.search(r"CN\s*=\s*([^,/]+)", subject)
    return match.group(1).strip() if match else ""


def _subject_equals_issuer(subject: str, issuer: str) -> bool:
    def key(value: str) -> set[str]:
        return {part.strip() for part in re.split(r"[/,]", value) if part.strip()}

    return key(subject) == key(issuer)


def _openssl_date(value: str) -> str:
    from .whois import parse_whois_date

    text = value.strip()
    iso = parse_whois_date(text)
    if iso:
        return iso
    return text


def _openssl_error(output: str) -> str:
    if "timed out" in output.lower():
        return "connection timed out"
    match = re.search(r"connect:\s*(.+)", output)
    if match:
        return match.group(1).strip()
    match = re.search(r"errno=\d+\s*(.+)", output)
    if match:
        return match.group(1).strip()
    return ""


# -- cryptography backend ------------------------------------------------
def _fetch_python(
    registry: ToolRegistry, host: str, port: int, sni: str, timeout: int | None
) -> CertificateResult:
    try:
        import ssl

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
    except ImportError:
        return CertificateResult(
            host=host,
            port=port,
            tool="cryptography",
            error="openssl unavailable and cryptography not installed "
            "(pip install cryptography or sudo apt install openssl)",
        )

    wait = timeout or registry.settings.timeout
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with (
            socket.create_connection((host, port), timeout=wait) as sock,
            context.wrap_socket(sock, server_hostname=sni) as tls,
        ):
            der = tls.getpeercert(binary_form=True)
            result = CertificateResult(
                host=host,
                port=port,
                tool="cryptography",
                protocol=tls.version() or "",
                cipher=(tls.cipher() or ("", "", 0))[0],
            )
    except TimeoutError:
        return CertificateResult(host=host, port=port, tool="cryptography", error="connection timed out")
    except (OSError, ssl.SSLError, ssl.CertificateError) as exc:
        return CertificateResult(
            host=host, port=port, tool="cryptography", error=f"tls handshake failed: {exc}"
        )

    cert = x509.load_der_x509_certificate(der)
    result.subject = cert.subject.rfc4514_string()
    result.issuer = cert.issuer.rfc4514_string()
    result.common_name = _name_attribute(cert.subject, "CN")
    result.issuer_cn = _name_attribute(cert.issuer, "CN")
    result.serial = format(cert.serial_number, "x")
    result.not_before = cert.not_valid_before_utc.isoformat()
    result.not_after = cert.not_valid_after_utc.isoformat()
    result.sha256 = cert.fingerprint(hashes.SHA256()).hex(":").upper()
    result.sha1 = cert.fingerprint(hashes.SHA1()).hex(":").upper()
    result.self_signed = cert.subject == cert.issuer
    try:
        public = cert.public_key()
        result.key_bits = getattr(public, "key_size", 0)
        result.key_type = type(public).__name__.replace("_", "")
    except Exception:  # noqa: BLE001 - key introspection is best-effort
        pass

    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        result.sans = [normalize_domain(str(name)) for name in ext.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        if result.common_name:
            result.sans = [normalize_domain(result.common_name)]
    return result


def _name_attribute(name: object, attribute: str) -> str:
    try:
        values = name.get_attributes_for_oid(x509_oid(attribute))  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        return ""
    if not values:
        return ""
    return str(values[0].value)


def x509_oid(name: str) -> str:
    from cryptography.x509.oid import NameOID

    return getattr(NameOID, name)


# -- correlation helpers -------------------------------------------------
def certificate_entities(result: CertificateResult) -> list[tuple[str, str]]:
    """(kind, value) pivots implied by a certificate."""
    out: list[tuple[str, str]] = []
    if result.common_name:
        out.append(("domain", normalize_domain(result.common_name)))
    for name in result.sans:
        if name and " " not in name and "." in name:
            out.append(("domain", name))
    for email in re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", result.subject):
        out.append(("email", email.lower()))
    for email in re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", result.issuer):
        out.append(("email", email.lower()))
    for uri in re.findall(r"URI:(\S+)", result.subject):
        out.append(("url", uri))
    return _dedupe(out)


def dates(result: CertificateResult) -> list[tuple[str, str]]:
    """Timeline-worthy (label, ISO timestamp) pairs."""
    out = []
    if result.not_before:
        out.append(("certificate issued", result.not_before))
    if result.not_after:
        out.append(("certificate expires", result.not_after))
    return out


def self_signed_certs(results: list[CertificateResult]) -> list[CertificateResult]:
    return [item for item in results if item.self_signed]


def _within(name: str, base: str) -> bool:
    name = normalize_domain(name)
    base = normalize_domain(base)
    if not name or not base:
        return False
    return name == base or name.endswith("." + base)


def _dedupe(items: list[tuple[str, str]]) -> list[tuple[str, str]]:
    seen: set[tuple[str, str]] = set()
    out = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out
