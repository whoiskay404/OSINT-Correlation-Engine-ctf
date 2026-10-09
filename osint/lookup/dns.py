"""DNS resolution: ``dig`` first, ``dnspython`` as fallback.

Each record type returns a :class:`DnsResult` carrying both the parsed records
and the raw tool output, so a writeup can cite the actual ``dig`` response.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from ..normalize import normalize_domain, registrable_domain, subdomain_depth

if TYPE_CHECKING:  # pragma: no cover - typing only
    from ..tools import ToolRegistry

RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "CAA", "SRV", "PTR")

#: dig prints quoted strings with escapes; unescape the common ones.
_ESCAPES = {"\\n": "\n", "\\t": "\t", '\\"': '"', "\\\\": "\\"}


@dataclass
class DnsRecord:
    rtype: str
    value: str
    ttl: int | None = None
    extra: dict[str, str] = field(default_factory=dict)


@dataclass
class DnsResult:
    domain: str
    rtype: str
    records: list[DnsRecord] = field(default_factory=list)
    raw: str = ""
    tool: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error

    @property
    def values(self) -> list[str]:
        return [record.value for record in self.records]

    @property
    def first(self) -> str:
        return self.records[0].value if self.records else ""


def resolve(
    registry: ToolRegistry,
    domain: str,
    rtype: str = "A",
    *,
    resolvers: tuple[str, ...] = (),
    timeout: int | None = None,
) -> DnsResult:
    """Query one record type for ``domain``."""
    host = normalize_domain(domain)
    rtype = rtype.upper().strip()
    if not host:
        return DnsResult(domain=domain, rtype=rtype, error="empty domain")
    if rtype not in RECORD_TYPES:
        return DnsResult(domain=host, rtype=rtype, error=f"unsupported record type {rtype!r}")

    if registry.available("dig"):
        result = _query_dig(registry, host, rtype, resolvers, timeout)
        if result is not None:
            return result
    return _query_dnspython(registry, host, rtype, resolvers, timeout)


def resolve_many(
    registry: ToolRegistry,
    domain: str,
    types: tuple[str, ...] = ("A", "AAAA", "MX", "NS", "TXT"),
    *,
    resolvers: tuple[str, ...] = (),
    timeout: int | None = None,
) -> dict[str, DnsResult]:
    """Query several record types, skipping the ones already done elsewhere."""
    out: dict[str, DnsResult] = {}
    for rtype in types:
        result = resolve(registry, domain, rtype, resolvers=resolvers, timeout=timeout)
        if result.ok:
            out[rtype] = result
    return out


def reverse(registry: ToolRegistry, ip: str, *, timeout: int | None = None) -> DnsResult:
    """PTR lookup for an address."""
    try:
        import ipaddress

        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return DnsResult(domain=ip, rtype="PTR", error="not an IP address")
    if addr.version != 4:
        return DnsResult(domain=ip, rtype="PTR", error="PTR reverse only supported for IPv4")
    host = addr.reverse_pointer
    return resolve(registry, host, "PTR", timeout=timeout)


def zone_summary(registry: ToolRegistry, domain: str, **kwargs: object) -> dict[str, DnsResult]:
    """Convenience wrapper returning the common picture of a host."""
    return resolve_many(registry, domain, ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"), **kwargs)  # type: ignore[arg-type]


# -- dig backend ---------------------------------------------------------
def _query_dig(
    registry: ToolRegistry,
    host: str,
    rtype: str,
    resolvers: tuple[str, ...],
    timeout: int | None,
) -> DnsResult | None:
    args: list[str] = [rtype, host, "+noall", "+answer", "+comments"]
    wait = timeout or registry.settings.timeout
    for resolver in resolvers:
        args.append(f"@{resolver}")

    proc = registry.try_run("dig", args, timeout=wait)
    if proc is None:
        return None
    if proc.timed_out:
        return DnsResult(domain=host, rtype=rtype, tool="dig", error="dig timed out")

    records = _parse_dig(proc.stdout)
    # dig exits 0 even for NXDOMAIN, so the status has to be read out of the
    # header comment rather than inferred from the exit code.
    message = _dig_error(proc.combined)
    if message and "NXDOMAIN" in message.upper():
        return DnsResult(domain=host, rtype=rtype, tool="dig", raw=proc.combined, error=message)
    if not records and proc.returncode != 0:
        return DnsResult(
            domain=host,
            rtype=rtype,
            tool="dig",
            raw=proc.combined,
            error=message or f"dig exited {proc.returncode}",
        )
    return DnsResult(domain=host, rtype=rtype, records=records, raw=proc.combined, tool="dig")


def _parse_dig(output: str) -> list[DnsRecord]:
    records: list[DnsRecord] = []
    for line in output.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        fields = line.split()
        # Answer lines look like: name TTL IN TYPE value...
        if len(fields) < 5:
            continue
        try:
            ttl = int(fields[1])
        except ValueError:
            continue
        rtype = fields[3].upper()
        value_parts = fields[4:]
        if rtype == "TXT":
            value = " ".join(_unquote_dig(part) for part in value_parts)
        elif rtype in {"SOA", "SRV"}:
            value = " ".join(value_parts)
        else:
            value = value_parts[0]
        extra: dict[str, str] = {}
        if rtype == "MX" and len(value_parts) >= 2:
            extra["preference"] = value_parts[0]
            value = value_parts[1]
        if rtype == "SRV" and len(value_parts) >= 3:
            extra["priority"], extra["weight"], extra["port"] = value_parts[:3]
        records.append(DnsRecord(rtype=rtype, value=value.rstrip("."), ttl=ttl, extra=extra))
    return records


def _unquote_dig(token: str) -> str:
    text = token.strip('"')
    for escaped, real in _ESCAPES.items():
        text = text.replace(escaped, real)
    return text


def _dig_error(output: str) -> str:
    match = re.search(r"status:\s*(\w+)", output)
    if match:
        status = match.group(1).upper()
        if status in {"NXDOMAIN", "SERVFAIL", "REFUSED", "NOTIMP"}:
            return f"dig status {status}"
        return ""
    if re.search(r"connection timed out", output, re.IGNORECASE):
        return "connection timed out"
    return ""


# -- dnspython backend ---------------------------------------------------
def _query_dnspython(
    registry: ToolRegistry,
    host: str,
    rtype: str,
    resolvers: tuple[str, ...],
    timeout: int | None,
) -> DnsResult:
    try:
        import dns.exception
        import dns.rdatatype
        import dns.resolver
    except ImportError:
        return DnsResult(
            domain=host,
            rtype=rtype,
            error="dig unavailable and dnspython not installed "
            "(pip install dnspython or sudo apt install dnsutils)",
        )

    resolver = dns.resolver.Resolver(configure=True)
    if resolvers:
        resolver.nameservers = list(resolvers)
    resolver.timeout = timeout or registry.settings.timeout
    resolver.lifetime = resolver.timeout

    rdtype = getattr(dns.rdatatype, rtype, None)
    if rdtype is None:
        return DnsResult(domain=host, rtype=rtype, error=f"unsupported record type {rtype!r}")

    try:
        answer = resolver.resolve(host, rdtype)
    except dns.resolver.NXDOMAIN:
        return DnsResult(domain=host, rtype=rtype, tool="dnspython", error="NXDOMAIN")
    except dns.resolver.NoAnswer:
        return DnsResult(domain=host, rtype=rtype, tool="dnspython")
    except dns.resolver.NoNameservers as exc:
        return DnsResult(domain=host, rtype=rtype, tool="dnspython", error=f"no nameservers: {exc}")
    except (dns.exception.Timeout, dns.resolver.LifetimeTimeout):
        return DnsResult(domain=host, rtype=rtype, tool="dnspython", error="dns timeout")
    except dns.exception.DNSException as exc:
        return DnsResult(domain=host, rtype=rtype, tool="dnspython", error=str(exc))

    records = []
    for rdata in answer:
        value = rdata.to_text().strip()
        extra: dict[str, str] = {}
        if rtype == "TXT":
            value = "".join(rdata.strings)
        elif rtype == "MX":
            extra["preference"] = str(rdata.preference)
            value = str(rdata.exchange).rstrip(".")
        elif rtype == "SOA":
            numbers = [
                str(rdata.serial),
                str(rdata.refresh),
                str(rdata.retry),
                str(rdata.expire),
                str(rdata.minimum),
            ]
            value = " ".join([str(rdata.mname).rstrip("."), str(rdata.rname).rstrip("."), *numbers])
        elif rtype == "SRV":
            extra.update(
                priority=str(rdata.priority),
                weight=str(rdata.weight),
                port=str(rdata.port),
            )
            value = str(rdata.target).rstrip(".")
        records.append(
            DnsRecord(rtype=rtype, value=value.rstrip("."), ttl=int(answer.rrset.ttl), extra=extra)
        )
    return DnsResult(domain=host, rtype=rtype, records=records, tool="dnspython")


# -- correlation helpers -------------------------------------------------
def mx_hosts(result: DnsResult) -> list[str]:
    """Mail exchangers, lowest preference first."""
    scored = [
        (int(record.extra.get("preference", "0")), record.value)
        for record in result.records
        if record.value
    ]
    return [host for _, host in sorted(scored)]


def nameservers(result: DnsResult) -> list[str]:
    return [record.value for record in result.records if record.value]


def subdomain_report(domain: str, known: list[str]) -> dict[str, object]:
    """Summarise a subdomain set against its registrable parent."""
    reg = registrable_domain(domain)
    grouped: dict[str, list[str]] = {}
    for host in known:
        host = normalize_domain(host)
        if not host:
            continue
        label = host[: -len(reg)].strip(".") if host.endswith(reg) else host
        grouped.setdefault(label or "@", []).append(host)
    return {
        "registrable": reg,
        "count": len(known),
        "by_label": grouped,
        "deepest": max((subdomain_depth(h) for h in known), default=0),
    }
