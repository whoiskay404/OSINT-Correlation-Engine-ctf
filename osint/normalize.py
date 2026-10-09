"""Entity recognition and normalization.

Correlation lives or dies on agreeing that ``WWW.Example.COM.``, ``example.com``
and ``https://example.com/path?q=1`` are one host. Everything that enters the
database passes through :func:`classify` and a ``*_normalized`` helper first.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$", re.IGNORECASE
)
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$", re.IGNORECASE)
#: Unanchored variant for *finding* addresses inside a blob of prose. EMAIL_RE is
#: anchored because it validates a whole value; using it with findall would only
#: ever match a string that is entirely one address.
EMAIL_SCAN_RE = re.compile(
    r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,63}\b", re.IGNORECASE
)
USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,38}[A-Za-z0-9]$")
HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")
FLAG_RE = re.compile(r"(?:flag|ctf|key)\{[^}]{1,200}\}", re.IGNORECASE)
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
MAC_RE = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$", re.IGNORECASE)

#: Social platforms worth auto-recording when a username is spotted in text.
KNOWN_PLATFORMS = {
    "github": "https://github.com/{u}",
    "gitlab": "https://gitlab.com/{u}",
    "twitter": "https://twitter.com/{u}",
    "x": "https://x.com/{u}",
    "instagram": "https://instagram.com/{u}",
    "reddit": "https://reddit.com/user/{u}",
    "pinterest": "https://pinterest.com/{u}",
    "tiktok": "https://tiktok.com/@{u}",
    "twitch": "https://twitch.tv/{u}",
    "telegram": "https://t.me/{u}",
    "medium": "https://medium.com/@{u}",
    "steam": "https://steamcommunity.com/id/{u}",
    "keybase": "https://keybase.io/{u}",
    "hackerone": "https://hackerone.com/{u}",
    "bugcrowd": "https://bugcrowd.com/{u}",
    "hackernews": "https://news.ycombinator.com/user?id={u}",
    "aboutme": "https://about.me/{u}",
    "linktree": "https://linktr.ee/{u}",
    "soundcloud": "https://soundcloud.com/{u}",
    "lastfm": "https://last.fm/user/{u}",
    "vimeo": "https://vimeo.com/{u}",
    "flickr": "https://flickr.com/people/{u}",
    "patreon": "https://patreon.com/{u}",
    "onlyfans": "https://onlyfans.com/{u}",
    "bsky": "https://bsky.app/profile/{u}",
    "mastodon": "https://mastodon.social/@{u}",
}

SUBDOMAIN_LABEL_LIMIT = 4


@dataclass(frozen=True)
class Entity:
    """A recognised pivot, before it is written to the database."""

    kind: str
    value: str
    normalized: str
    attributes: dict[str, str]


def classify(value: str) -> str | None:
    """Best-effort type detection for a raw string. None when unrecognised."""
    text = value.strip().strip(".,;:'\"()[]{}<>")
    if not text:
        return None
    lowered = text.lower()

    if lowered.startswith(("http://", "https://", "ftp://", "ws://", "wss://")):
        return "url"
    if lowered.startswith("www."):
        return "url"
    if HASH_RE.match(text):
        return "hash"
    if UUID_RE.match(text) and len(text) == 36:
        return "uuid"
    if MAC_RE.match(text):
        return "mac"
    if EMAIL_RE.match(text):
        return "email"
    if _is_ip(text):
        return "ip"
    if lowered.endswith((".onion", ".i2p")):
        return "onion"
    if DOMAIN_RE.match(text):
        return "subdomain" if lowered.count(".") >= 2 else "domain"
    if USERNAME_RE.match(text) and not lowered.endswith((".png", ".jpg", ".pdf", ".txt", ".zip")):
        return "username"
    return None


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return True


def make_entity(value: str, kind: str | None = None) -> Entity | None:
    """Build an :class:`Entity`, inferring the kind when not supplied."""
    detected = kind or classify(value)
    if not detected:
        return None
    raw = value.strip()
    if detected == "url":
        norm = normalize_url(raw)
    elif detected == "email" or detected == "hash":
        norm = raw.lower()
    elif detected == "ip":
        norm = raw
    elif detected in {"domain", "subdomain", "onion"}:
        norm = normalize_domain(raw)
    elif detected == "username":
        norm = raw.lower().lstrip("@")
    else:
        norm = raw.lower()
    return Entity(kind=detected, value=raw, normalized=norm, attributes={})


def normalize_domain(value: str) -> str:
    """Lowercase, strip scheme, port, path, trailing dot and leading ``www.``."""
    text = value.strip().lower()
    for prefix in ("https://", "http://", "ftp://"):
        if text.startswith(prefix):
            text = text[len(prefix) :]
            break
    text = text.split("/", 1)[0]
    text = text.split("?", 1)[0].split("#", 1)[0]
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    text = text.rstrip(".")
    if text.startswith("www.") and text.count(".") >= 2:
        text = text[4:]
    return text


def registrable_domain(value: str) -> str:
    """Approximate eTLD+1. Handles common two-level public suffixes.

    Deliberately not a full public-suffix list lookup -- offline CTF work
    should not depend on network access just to bucket a hostname.
    """
    host = normalize_domain(value)
    if not host or _is_ip(host):
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    two_level = {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.nz", "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
        "com.br", "com.mx", "com.ar", "com.cn", "com.tw", "com.hk",
        "co.in", "co.za", "co.kr", "com.sg", "com.tr", "com.pl",
        "co.il", "com.ua", "com.my", "com.vn", "co.id",
    }
    last_two = ".".join(parts[-2:])
    if last_two in two_level and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def normalize_url(value: str) -> str:
    """Canonical URL form: scheme + host + normalized path, no fragment.

    Dot segments are resolved and duplicate slashes collapsed so that
    ``/a/./b`` and ``/a/c/../b`` collapse to the same pivot as ``/a/b``.
    """
    text = value.strip()
    if not text:
        return text
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text):
        text = "http://" + text
    try:
        parts = urlsplit(text)
    except ValueError:
        return text.lower()
    host = parts.hostname or ""
    host = host.lower().rstrip(".")
    if host.startswith("www.") and host.count(".") >= 2:
        host = host[4:]
    port = parts.port
    netloc = f"{host}:{port}" if port and port not in (80, 443) else host
    path = _canonical_path(parts.path)
    return urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))


def _canonical_path(path: str) -> str:
    """Collapse ``//``, resolve ``.`` and ``..``, keep a leading slash."""
    if not path:
        return "/"
    trailing = path.endswith("/")
    segments: list[str] = []
    for segment in path.split("/"):
        if segment in {"", "."}:
            continue
        if segment == "..":
            if segments:
                segments.pop()
            continue
        segments.append(segment)
    resolved = "/" + "/".join(segments)
    if trailing and resolved != "/":
        resolved += "/"
    return resolved


def url_host(value: str) -> str:
    text = value if "://" in value else "http://" + value
    try:
        host = urlsplit(text).hostname
    except ValueError:
        return ""
    return normalize_domain(host) if host else ""


def registrable_of_url(value: str) -> str:
    return registrable_domain(url_host(value))


def subdomain_depth(domain: str) -> int:
    """How many labels sit in front of the registrable domain. 0 == apex.

    Works on the hostname as written rather than on :func:`normalize_domain`,
    so a ``www.`` label still counts as one level of nesting.
    """
    host = domain.strip().lower().rstrip(".")
    for prefix in ("https://", "http://", "ftp://"):
        if host.startswith(prefix):
            host = host[len(prefix) :]
            break
    host = host.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if host.count(":") == 1:
        host = host.split(":", 1)[0]
    if not host or _is_ip(host):
        return 0
    reg = registrable_domain(host)
    if not reg or host == reg:
        return 0
    return max(0, len(host.split(".")) - len(reg.split(".")))


def guess_platform(username: str) -> str | None:
    """Return a platform key when the string is a well-known handle shape."""
    if not username:
        return None
    shape = {
        "github": r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$",
        "reddit": r"^[A-Za-z0-9_-]{3,20}$",
        "twitter": r"^[A-Za-z0-9_]{1,15}$",
    }
    for platform, pattern in shape.items():
        if re.match(pattern, username):
            return platform
    return None


def platform_urls(username: str) -> list[tuple[str, str]]:
    """Candidate profile URLs for a handle: (platform, url)."""
    handle = username.strip().lstrip("@")
    if not handle or not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,38}$", handle):
        return []
    return [(platform, template.format(u=handle)) for platform, template in KNOWN_PLATFORMS.items()]


def looks_like_flag(value: str) -> str | None:
    """Extract a flag-shaped token, e.g. ``flag{...}``."""
    match = FLAG_RE.search(value)
    return match.group(0) if match else None


def is_registrable(domain: str) -> bool:
    return bool(DOMAIN_RE.match(normalize_domain(domain)))


def guess_tld(domain: str) -> str:
    host = normalize_domain(domain)
    parts = host.split(".")
    return parts[-1] if len(parts) > 1 else ""
