"""WHOIS lookups: the ``whois`` binary first, ``python-whois`` as fallback.

``python-whois`` is thin and misses a lot, so the raw text is always parsed with
:func:`parse_whois` regardless of backend. That keeps behaviour identical
whichever path ran and makes the stored observation verifiable.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import TYPE_CHECKING

from ..normalize import normalize_domain, registrable_domain

if TYPE_CHECKING:  # pragma: no cover - typing only
    from ..tools import ToolRegistry

#: Field name variants seen across registries, mapped to a canonical key.
FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "registrar": ("registrar", "sponsoring registrar", "registrar name"),
    "registrant": (
        "registrant name",
        "registrant",
        "registrant contact name",
        "org",
        "organization",
        "org-name",
        "registrant organization",
    ),
    "registrant_country": ("registrant country", "country"),
    "registrant_email": ("registrant email", "registrant contact email", "email"),
    "admin_email": ("admin email", "administrative contact email"),
    "tech_email": ("tech email", "technical contact email"),
    "created": (
        "creation date",
        "created",
        "created on",
        "registered on",
        "domain registration date",
        "created-date",
        "registration time",
    ),
    "updated": (
        "updated date",
        "last updated",
        "last-update",
        "modified",
        "changed",
    ),
    "expires": (
        "registry expiry date",
        "expiry date",
        "expires",
        "expires on",
        "paid-till",
        "renewal date",
        "expiration date",
    ),
    "nameservers": ("name server", "nserver", "nameserver", "nameservers", "name servers"),
    "status": ("domain status", "status", "state"),
    "dnssec": ("dnssec",),
}

DATE_FORMATS = (
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
    "%d-%b-%Y %H:%M:%S %Z",
    "%d-%b-%Y",
    "%Y.%m.%d",
    "%d.%m.%Y",
    "%b %d %H:%M:%S %Y",
    "%Y%m%d",
)


@dataclass
class WhoisResult:
    domain: str
    fields: dict[str, str] = field(default_factory=dict)
    nameservers: list[str] = field(default_factory=list)
    status: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    dates: dict[str, str] = field(default_factory=dict)
    raw: str = ""
    tool: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error

    def get(self, key: str, default: str = "") -> str:
        return self.fields.get(key, default)

    @property
    def age_days(self) -> int | None:
        created = self.dates.get("created")
        if not created:
            return None
        from ..timeline import parse_datetime

        parsed = parse_datetime(created)
        if not parsed:
            return None
        from datetime import UTC, datetime

        delta = datetime.now(UTC) - parsed
        return delta.days


def lookup(
    registry: ToolRegistry, domain: str, *, timeout: int | None = None
) -> WhoisResult:
    """Registration data for ``domain``, trying the binary then the library."""
    host = normalize_domain(domain)
    if not host:
        return WhoisResult(domain=domain, error="empty domain")

    if registry.available("whois"):
        proc = registry.try_run("whois", ["-H", host], timeout=timeout or registry.settings.timeout)
        if proc is None:
            proc = registry.try_run("whois", [host], timeout=timeout or registry.settings.timeout)
        if proc is not None and proc.ok and proc.stdout.strip():
            return parse_whois(host, proc.stdout, tool="whois")
        if proc is not None and not proc.ok and proc.stdout.strip():
            return parse_whois(host, proc.stdout, tool="whois")

    return _lookup_python_whois(registry, host, timeout=timeout)


def _lookup_python_whois(
    registry: ToolRegistry, host: str, *, timeout: int | None = None
) -> WhoisResult:
    try:
        import whois as python_whois
    except ImportError:
        return WhoisResult(
            domain=host,
            error="whois binary unavailable and python-whois not installed "
            "(pip install python-whois or sudo apt install whois)",
        )
    try:
        data = python_whois.whois(host)
    except Exception as exc:  # noqa: BLE001 - the library raises many shapes
        return WhoisResult(domain=host, tool="python-whois", error=f"whois lookup failed: {exc}")
    if not data:
        return WhoisResult(domain=host, tool="python-whois", error="no whois data returned")
    return from_dict(host, data, tool="python-whois")


def from_dict(domain: str, data: dict, *, tool: str = "python-whois") -> WhoisResult:
    """Normalise a python-whois style mapping into a :class:`WhoisResult`."""
    result = WhoisResult(domain=domain, tool=tool)
    flat = {str(key).lower(): value for key, value in data.items()}

    for canonical, aliases in FIELD_ALIASES.items():
        for alias in aliases:
            if alias in flat and flat[alias]:
                result.fields[canonical] = _stringify(flat[alias])
                break

    # Registries return inconsistent casing; normalise so the same nameserver
    # does not become two entities.
    servers = flat.get("name_servers") or flat.get("nameservers") or []
    result.nameservers = [server.lower() for server in _as_list(servers)]
    result.status = _as_list(flat.get("status") or flat.get("state"))
    result.emails = [email.lower() for email in _as_list(flat.get("emails"))]

    for key in ("creation_date", "created", "created_date"):
        if key in flat:
            result.dates["created"] = _stringify(flat[key])
            break
    for key in ("updated_date", "last_updated", "changed"):
        if key in flat:
            result.dates["updated"] = _stringify(flat[key])
            break
    for key in ("expiration_date", "expires", "expiry_date"):
        if key in flat:
            result.dates["expires"] = _stringify(flat[key])
            break
    return result


def parse_whois(domain: str, text: str, *, tool: str = "whois") -> WhoisResult:
    """Parse raw whois output into structured fields."""
    result = WhoisResult(domain=domain, raw=text, tool=tool)
    collected: dict[str, list[str]] = {}

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("%", "#", ">>>")):
            continue
        if ":" not in line:
            # Continuation of a folded value (indented list under a key).
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if not value or value in {"-", "n/a", "NOT FOUND", "REDACTED FOR PRIVACY"}:
            continue
        collected.setdefault(key, []).append(value)

    for canonical, aliases in FIELD_ALIASES.items():
        for alias in aliases:
            values = collected.get(alias)
            if values:
                result.fields[canonical] = values[0]
                break

    for key in ("name server", "nserver", "nameserver", "name servers", "nameservers"):
        if key in collected:
            result.nameservers = [value.split()[0].rstrip(".").lower() for value in collected[key]]
            break

    for key in ("domain status", "status", "state"):
        if key in collected:
            result.status = collected[key]
            break

    for canonical in ("registrant_email", "admin_email", "tech_email"):
        value = result.fields.get(canonical)
        if value and "@" in value and value.lower() not in result.emails:
            result.emails.append(value.lower())

    if not result.emails:
        result.emails = sorted(set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", text)))

    for canonical in ("created", "updated", "expires"):
        value = result.fields.get(canonical)
        if value:
            stamp = parse_whois_date(value)
            if stamp:
                result.dates[canonical] = stamp

    return result


def parse_whois_date(value: str) -> str:
    """Normalise a whois date to ISO-8601. Returns '' when unparseable."""
    from dateutil import parser as dateutil_parser

    text = value.strip().strip("()")
    if not text:
        return ""

    # Explicit formats first: strptime is exact, so noise like "see 2020" fails
    # fast instead of being fuzzily half-parsed.
    for fmt in DATE_FORMATS:
        try:
            return datetime.strptime(text, fmt).isoformat()
        except (ValueError, OverflowError):
            continue

    # Then a strict generic parse, then a fuzzy one for "since 2011-01-01" prose.
    try:
        return dateutil_parser.parse(text, fuzzy=False).isoformat()
    except (ValueError, OverflowError, TypeError):
        pass
    try:
        return dateutil_parser.parse(text, fuzzy=True).isoformat()
    except (ValueError, OverflowError, TypeError):
        return ""


def as_observation(result: WhoisResult) -> dict[str, object]:
    """Flatten a result into a JSON-serialisable observation payload."""
    return {
        "domain": result.domain,
        "registrar": result.get("registrar"),
        "registrant": result.get("registrant"),
        "registrant_country": result.get("registrant_country"),
        "registrant_email": result.get("registrant_email"),
        "created": result.dates.get("created", ""),
        "updated": result.dates.get("updated", ""),
        "expires": result.dates.get("expires", ""),
        "nameservers": result.nameservers,
        "status": result.status,
        "emails": result.emails,
        "age_days": result.age_days,
        "tool": result.tool,
    }


def history_dates(result: WhoisResult) -> list[tuple[str, str]]:
    """(label, ISO timestamp) pairs worth placing on a timeline."""
    out = []
    for key in ("created", "updated", "expires"):
        stamp = result.dates.get(key)
        if stamp:
            out.append((f"WHOIS {key}", stamp))
    return out


def linked_domains(result: WhoisResult) -> list[str]:
    """Domains that share this record's registrant or admin contact."""
    out: list[str] = []
    for key in ("registrant", "admin_email", "registrant_email"):
        value = result.get(key).strip().lower()
        if value and "@" in value:
            out.append(value.split("@", 1)[1])
    return out


def likely_registrar(result: WhoisResult) -> str:
    if result.get("registrar"):
        return result.get("registrar")
    for server in result.nameservers:
        if "registrar-servers" in server:
            return "?"
    return ""


def parent_of(domain: str) -> str:
    return registrable_domain(domain)


# -- value coercion ------------------------------------------------------
# python-whois is inconsistent about types: a field may arrive as a str, a list,
# a tuple, a datetime or a nested dict depending on the registry's response.


def _as_list(value: object) -> list[str]:
    """Coerce a whois field into a list of clean strings."""
    if value in (None, ""):
        return []
    if isinstance(value, str):
        # Some registries pack lists into one comma/semicolon separated string.
        return [part.strip() for part in re.split(r"[,;]", value) if part.strip()]
    if isinstance(value, dict):
        return [f"{key}: {item}" for key, item in value.items()]
    if isinstance(value, (list, tuple, set, frozenset)):
        out: list[str] = []
        for item in value:
            out.extend(_as_list(item))
        return out
    text = str(value).strip()
    return [text] if text else []


def _stringify(value: object) -> str:
    """Render a whois field as a single readable string."""
    if value in (None, ""):
        return ""
    if isinstance(value, dict):
        return ", ".join(f"{key}: {_stringify(item)}" for key, item in value.items())
    if isinstance(value, (list, tuple, set, frozenset)):
        return ", ".join(_stringify(item) for item in value)
    return str(value).strip()
