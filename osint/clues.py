"""Clue harvesting from free text: URLs, emails, usernames, IPs, flags, hashes.

This is the highest-value module in practice, because most CTF clues arrive as
a wall of text in a challenge description, a pastebin dump or an extracted
string, and the useful pivots are buried in it.

Patterns are ordered most-specific first so that ``http://a.com/b`` is recorded
as a URL rather than being shredded into a domain plus a path.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from urllib.parse import urlsplit

from .normalize import (
    KNOWN_PLATFORMS,
    classify,
    normalize_domain,
    normalize_url,
    registrable_domain,
    url_host,
)

URL_RE = re.compile(
    r"""(?xi)
    \b(?:
        (?:https?|ftp|ftps|ws|wss)://[^\s<>"'`\\{}\[\]^|]+
      | www\.[^\s<>"'`\\{}\[\]^|]+
    )
    """,
)
EMAIL_RE = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IPV6_RE = re.compile(r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}(?![0-9a-fA-F:])")
HASH_RE = re.compile(r"\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b")
UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
FLAG_RE = re.compile(r"\b[a-zA-Z0-9_]{0,24}\{[^}\n]{1,200}\}")
PHONE_RE = re.compile(r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?)?\d{3,4}[\s.-]\d{3,4}(?:[\s.-]\d{2,4})?(?!\w)")
BTC_RE = re.compile(r"\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
ONION_RE = re.compile(r"\b[a-z2-7]{16,56}\.onion\b", re.IGNORECASE)
MD5LIKE_RE = re.compile(r"\b[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}\b")

#: Context words that mark a nearby token as a username rather than prose.
USERNAME_HINTS = (
    "user",
    "username",
    "user_name",
    "handle",
    "nick",
    "nickname",
    "login",
    "account",
    "author",
    "posted by",
    "created by",
    "profile",
    "twitter",
    "github",
    "handle:",
    "@",
)

HANDLE_RE = re.compile(r"(?<![\w/@.-])@([A-Za-z0-9][A-Za-z0-9._-]{1,38})")
LABELED_USER_RE = re.compile(
    r"(?i)\b(?:user(?:name)?|handle|login|account|profile|alias)\s*[:=]\s*[\"']?([A-Za-z0-9][A-Za-z0-9._-]{1,38})"
)

#: Tokens that match USERNAME_RE but are just English words.
STOPWORD_HANDLES = {
    "the", "and", "for", "you", "not", "all", "can", "had", "her", "was", "one",
    "our", "out", "day", "get", "has", "him", "his", "how", "man", "new", "now",
    "old", "see", "two", "way", "who", "boy", "did", "its", "let", "put", "say",
    "she", "too", "use", "this", "that", "with", "from", "have", "they", "will",
    "would", "there", "their", "what", "about", "which", "when", "where", "been",
    "more", "some", "such", "than", "only", "other", "into", "your", "also",
    "note", "text", "file", "data", "info", "name", "test", "flag", "http",
    "https", "true", "false", "null", "none", "self", "page", "site", "user",
    "index", "main", "home", "mail", "host", "port", "mode", "type", "date",
    "time", "open", "read", "send", "list", "form", "code", "word", "mark",
    "task", "item", "menu", "link", "load", "save", "edit", "view",
    "next", "back", "left", "right", "here", "less", "over", "under",
}

#: File extensions worth pulling out of text as filename entities.
FILENAME_RE = re.compile(
    r"\b[A-Za-z0-9_][A-Za-z0-9_.-]*\.(?:txt|pdf|docx?|xlsx?|pptx?|csv|json|xml|ya?ml|"
    r"zip|rar|7z|tar|gz|bz2|png|jpe?g|gif|bmp|tiff?|svg|webp|heic|mp3|mp4|"
    r"avi|mkv|wav|ogg|exe|dll|so|dylib|bin|img|iso|py|sh|rb|php|js|ts|html?|sql|db|sqlite)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Clue:
    """One harvested item, with the snippet that justified it."""

    kind: str
    value: str
    normalized: str
    context: str = ""
    pattern: str = ""
    confidence: float = 1.0

    @property
    def label(self) -> str:
        return f"{self.kind}:{self.value}"


def extract_from_text(text: str, *, source: str = "", context_width: int = 60) -> list[Clue]:
    """Harvest every clue in ``text``. Order is stable; duplicates are collapsed."""
    if not text:
        return []

    found: dict[tuple[str, str], Clue] = {}

    def add(kind: str, value: str, pattern: str, confidence: float = 1.0) -> None:
        value = value.strip().strip(".,;:!?'\"")
        if not value:
            return
        norm = _normalize_for(kind, value)
        if not norm:
            return
        key = (kind, norm)
        if key in found and found[key].confidence >= confidence:
            return
        found[key] = Clue(
            kind=kind,
            value=value,
            normalized=norm,
            context=_snippet(text, value, context_width),
            pattern=pattern,
            confidence=confidence,
        )

    for match in URL_RE.finditer(text):
        add("url", _tidy_url(match.group(0)), "url")
    for match in ONION_RE.finditer(text):
        add("onion", match.group(0), "onion")
    for match in EMAIL_RE.finditer(text):
        add("email", match.group(0), "email", 0.95)
    for match in IPV6_RE.finditer(text):
        add("ip", match.group(0), "ipv6")
    for match in IPV4_RE.finditer(text):
        candidate = match.group(0)
        octets = [int(part) for part in candidate.split(".")]
        if all(0 <= octet <= 255 for octet in octets):
            add("ip", candidate, "ipv4")
    for match in UUID_RE.finditer(text):
        add("uuid", match.group(0), "uuid")
    for match in MD5LIKE_RE.finditer(text):
        add("uuid", match.group(0), "uuid-macos")
    for match in MAC_RE.finditer(text):
        add("mac", match.group(0), "mac")
    for match in BTC_RE.finditer(text):
        add("crypto", match.group(0), "bitcoin")
    for match in FLAG_RE.finditer(text):
        add("flag", match.group(0), "flag", 1.0)
    for match in HASH_RE.finditer(text):
        add("hash", match.group(0), "hash")
    for match in LABELED_USER_RE.finditer(text):
        handle = match.group(1)
        if not _is_probable_handle(handle):
            continue
        add("username", handle, "labeled", 0.9)
    for match in HANDLE_RE.finditer(text):
        handle = match.group(1)
        if _is_probable_handle(handle):
            add("username", handle, "handle", 0.75)
    for match in FILENAME_RE.finditer(text):
        add("filename", match.group(0), "filename", 0.7)

    _add_bare_domains(text, add)
    return sorted(found.values(), key=lambda clue: (-clue.confidence, clue.kind, clue.value))


def _add_bare_domains(text: str, add) -> None:
    """Domains written without a scheme, e.g. ``example.com/path``."""
    for match in re.finditer(
        r"(?<![\w@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?::\d{1,5})?(/[\w\-./?%&=+#~-]*)?",
        text,
        re.IGNORECASE,
    ):
        host = match.group(1)
        if _is_false_positive_domain(host):
            continue
        path = match.group(2) or ""
        if path and len(path) > 1:
            scheme = "https" if not path.lower().startswith("/~") else "http"
            add("url", f"{scheme}://{host}{path}", "bare-url", 0.8)
        else:
            kind = "subdomain" if host.lower().count(".") >= 2 else "domain"
            add(kind, host, "bare-domain", 0.85)


def _is_false_positive_domain(host: str) -> bool:
    """Filter out things that look like domains but are prose or file names."""
    lowered = host.lower()
    if lowered in STOPWORD_HANDLES:
        return True
    tld = lowered.rsplit(".", 1)[-1]
    if tld in {"txt", "pdf", "doc", "docx", "png", "jpg", "jpeg", "py", "js", "json", "xml", "csv", "zip"}:
        return True
    # Two-label combinations of short words are usually sentence fragments.
    labels = lowered.split(".")
    return len(labels) == 2 and all(len(label) <= 3 for label in labels)


def _is_probable_handle(handle: str) -> bool:
    lowered = handle.lower()
    if lowered in STOPWORD_HANDLES:
        return False
    if lowered.endswith((".png", ".jpg", ".jpeg", ".gif", ".pdf", ".txt", ".com", ".org", ".net")):
        return False
    return not handle.isdigit()


def _normalize_for(kind: str, value: str) -> str:
    if kind == "url":
        return normalize_url(value)
    if kind in {"domain", "subdomain"}:
        return normalize_domain(value)
    if kind == "email":
        return value.lower()
    if kind in {"hash", "uuid", "username", "mac"}:
        return value.lower()
    return value.strip().lower()


def _tidy_url(raw: str) -> str:
    """Drop trailing punctuation that sentence-ending put inside the match."""
    return raw.rstrip(".,;:!?)]}'\"")


def _snippet(text: str, needle: str, width: int) -> str:
    index = text.lower().find(needle.lower())
    if index < 0:
        return ""
    start = max(0, index - width)
    end = min(len(text), index + len(needle) + width)
    return " ".join(text[start:end].split())


# -- URL organisation ----------------------------------------------------
def split_url(url: str) -> dict[str, str]:
    """Decompose a URL into host, path and query parts for tidy display."""
    normalized = normalize_url(url)
    try:
        parts = urlsplit(normalized)
    except ValueError:
        return {"url": normalized}
    host = parts.hostname or ""
    return {
        "url": normalized,
        "scheme": parts.scheme,
        "host": normalize_domain(host) if host else "",
        "registrable": registrable_domain(host) if host else "",
        "path": parts.path or "",
        "query": parts.query or "",
        "fragment": parts.fragment or "",
        "port": str(parts.port or ""),
    }


def group_by_host(urls: list[str]) -> dict[str, list[str]]:
    """Bucket URLs by host, then by registrable domain."""
    by_registrable: dict[str, list[str]] = {}
    for url in urls:
        parts = split_url(url)
        key = parts.get("registrable") or parts.get("host") or "unknown"
        by_registrable.setdefault(key, []).append(parts["url"])
    return {key: sorted(set(values)) for key, values in sorted(by_registrable.items())}


def dedupe_urls(urls: list[str]) -> list[str]:
    return sorted({normalize_url(url) for url in urls if url and url.strip()})


def path_variants(url: str) -> list[str]:
    """Likely sibling paths worth probing on the same host."""
    parts = split_url(url)
    path = parts.get("path", "")
    if not path or path == "/":
        return []
    segments = [segment for segment in path.split("/") if segment]
    out: list[str] = []
    for depth in range(1, len(segments)):
        out.append("/" + "/".join(segments[:depth]))
    out.append("/")
    if segments:
        stem, dot, ext = segments[-1].rpartition(".")
        if dot:
            for candidate in (segments[-1], stem):
                out.append("/" + "/".join([*segments[:-1], candidate]))
    return sorted(dict.fromkeys(out))


# -- username organisation ----------------------------------------------
def profile_candidates(username: str) -> list[tuple[str, str]]:
    """Every known platform URL for a handle, for the analyst to check."""
    handle = username.strip().lstrip("@").lower()
    if not handle or not _is_probable_handle(handle):
        return []
    return [(platform, template.format(u=handle)) for platform, template in KNOWN_PLATFORMS.items()]


def profile_urls(username: str) -> list[str]:
    return [url for _, url in profile_candidates(username)]


def cluster_handles(handles: list[str]) -> dict[str, list[str]]:
    """Group handles that plausibly belong to the same person.

    Two weak signals, both kept out of the database automatically because they
    are guesses: shared prefixes and Levenshtein-style similarity. The analyst
    decides, the tool only organises.
    """
    buckets: dict[str, list[str]] = {}
    for handle in sorted({h.strip().lstrip("@").lower() for h in handles if h.strip()}):
        key = _cluster_key(handle)
        buckets.setdefault(key, []).append(handle)
    return {key: values for key, values in buckets.items() if len(values) > 1}


def _cluster_key(handle: str) -> str:
    stem = re.sub(r"[^a-z0-9]", "", handle.lower())
    return stem[:3] if len(stem) >= 4 else stem


def similarity(left: str, right: str) -> float:
    """0..1 similarity via difflib -- used to rank candidate handle pairs."""
    from difflib import SequenceMatcher

    return SequenceMatcher(None, left.strip().lower(), right.strip().lower()).ratio()


def find_similar_handles(handles: list[str], threshold: float = 0.8) -> list[tuple[str, str, float]]:
    """Pairs of handles similar enough to be worth checking by hand."""
    unique = sorted({h.strip().lstrip("@").lower() for h in handles if h.strip()})
    out: list[tuple[str, str, float]] = []
    for index, left in enumerate(unique):
        for right in unique[index + 1 :]:
            score = similarity(left, right)
            if score >= threshold:
                out.append((left, right, round(score, 3)))
    return sorted(out, key=lambda item: -item[2])


# -- convenience ---------------------------------------------------------
def iter_clues(text: str) -> Iterator[Clue]:
    yield from extract_from_text(text)


def summarize(text: str) -> dict[str, list[str]]:
    """Kind -> values mapping, handy for CLI output."""
    grouped: dict[str, list[str]] = {}
    for clue in extract_from_text(text):
        grouped.setdefault(clue.kind, []).append(clue.value)
    return grouped


def hosts_from(urls: list[str]) -> list[str]:
    return sorted({host for host in (url_host(url) for url in urls) if host})


def domain_of(value: str) -> str:
    kind = classify(value)
    if kind == "url":
        return url_host(value)
    return normalize_domain(value)
