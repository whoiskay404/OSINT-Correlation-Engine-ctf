"""HTTP probing: headers, redirect chains, page metadata.

``curl`` is preferred because its verbose output (``> GET / HTTP/1.1`` blocks)
shows the whole redirect chain, server stack and any interesting request path.
``requests`` covers the fallback, and BeautifulSoup picks apart ``<meta>`` tags
whenever page text is fetched.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import urljoin

from ..normalize import normalize_url, url_host

if TYPE_CHECKING:  # pragma: no cover - typing only
    from ..tools import ToolRegistry

#: Headers worth surfacing first in CLI output.
INTERESTING_HEADERS = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-drupal-cache",
    "x-runtime",
    "x-version",
    "x-served-by",
    "x-cache",
    "cf-ray",
    "via",
    "location",
    "content-type",
    "content-security-policy",
    "strict-transport-security",
    "access-control-allow-origin",
    "x-frame-options",
    "set-cookie",
    "last-modified",
    "etag",
)


@dataclass
class HttpResult:
    url: str
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    redirects: list[str] = field(default_factory=list)
    final_url: str = ""
    title: str = ""
    generator: str = ""
    author: str = ""
    body_snippet: str = ""
    tech: list[str] = field(default_factory=list)
    raw: str = ""
    tool: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400 and not self.error

    @property
    def host(self) -> str:
        return url_host(self.final_url or self.url)

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")


def probe(
    registry: ToolRegistry,
    url: str,
    *,
    follow: bool = True,
    timeout: int | None = None,
    max_redirects: int = 10,
    body: bool = False,
    method: str = "GET",
) -> HttpResult:
    """Fetch headers for ``url``, optionally following redirects."""
    target = _absolutize(url)
    if registry.available("curl"):
        result = _probe_curl(registry, target, follow, timeout, max_redirects, body, method)
        if result is not None and (result.ok or result.raw):
            if body and not result.title:
                _augment_with_body(registry, result)
            return result
    return _probe_requests(registry, target, follow, timeout, max_redirects, body, method)


def _absolutize(url: str) -> str:
    text = url.strip()
    if not text:
        return text
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", text):
        text = "https://" + text.lstrip("/")
    return text


# -- curl backend --------------------------------------------------------
def _probe_curl(
    registry: ToolRegistry,
    url: str,
    follow: bool,
    timeout: int | None,
    max_redirects: int,
    body: bool,
    method: str,
) -> HttpResult | None:
    wait = timeout or registry.settings.timeout
    args = [
        "-sS",
        "-k",
        "--max-time",
        str(wait),
        "-A",
        registry.settings.user_agent,
        "-o",
        "/dev/null" if not body else "-",
    ]
    if follow:
        args += ["-L", "--max-redirs", str(max_redirects)]
    if method.upper() != "GET":
        args += ["-X", method.upper()]
    args += ["-D", "-", url]

    proc = registry.try_run("curl", args, timeout=wait + 5)
    if proc is None:
        return None
    if not proc.stdout.strip() and not proc.stderr.strip():
        return HttpResult(url=url, tool="curl", error="empty response from curl")

    result = parse_curl(url, proc.combined, tool="curl")
    if not result.error:
        return result
    if proc.stderr.strip():
        return HttpResult(
            url=url,
            tool="curl",
            raw=proc.combined,
            error=_curl_error(proc.stderr) or f"curl exited {proc.returncode}",
        )
    return result


def parse_curl(url: str, output: str, *, tool: str = "curl") -> HttpResult:
    """Parse ``-D -`` header dumps, including curl's redirect blocks.

    curl prints one header block per response when following redirects. The
    final block carries no ``Location``, so the end of the chain has to be
    tracked separately rather than read off the last block.
    """
    result = HttpResult(url=url, tool=tool, raw=output)
    blocks = re.split(r"^\s*(?=HTTP/\d)", output, flags=re.M)

    current = url
    hop_chain: list[str] = [url]
    last_block = ""
    for block in blocks:
        header_map = parse_headers(block)
        if not header_map:
            continue
        last_block = block
        result.headers = header_map
        status = _status_of(header_map, block)
        if status:
            result.status = status
        location = header_map.get("location", "").strip()
        if location:
            current = urljoin(current, location)
            result.redirects.append(current)
            hop_chain.append(current)

    result.final_url = current or url

    result.body_snippet = _extract_body(last_block)
    result.tech = detect_tech(result.headers)
    result.generator = result.header("x-generator") or result.header("x-aspnet-version")
    if "<title" in result.body_snippet.lower() or "<meta" in result.body_snippet.lower():
        result.title, result.author, result.generator = parse_html_meta(result.body_snippet)
    return result


def parse_headers(block: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in block.splitlines():
        if not line.strip() or line.startswith((">", "<", "*", "{")):
            continue
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        if not key or key == "http/status" or key.startswith("http/"):
            continue
        headers[key] = value.strip()
    return headers


def _status_of(headers: dict[str, str], block: str) -> int:
    match = re.search(r"HTTP/\d(?:\.\d)?\s+(\d{3})", block)
    if match:
        return int(match.group(1))
    for key, value in headers.items():
        if key.startswith("http/"):
            parts = value.split()
            if parts and parts[-1].isdigit():
                return int(parts[-1])
    return 0


def _extract_body(block: str) -> str:
    if "\r\n\r\n" in block:
        return block.split("\r\n\r\n", 1)[1]
    if "\n\n" in block:
        return block.split("\n\n", 1)[1]
    return ""


def _curl_error(stderr: str) -> str:
    text = stderr.strip()
    if not text:
        return ""
    for pattern, message in (
        (r"timed out", "request timed out"),
        (r"Could not resolve host", "dns resolution failed"),
        (r"Failed to connect", "connection failed"),
        (r"SSL certificate problem", "tls verification failed"),
        (r"Connection refused", "connection refused"),
        (r"Couldn't connect", "connection failed"),
    ):
        if re.search(pattern, text, re.I):
            return message
    return text.splitlines()[0][:200]


# -- requests backend ----------------------------------------------------
def _probe_requests(
    registry: ToolRegistry,
    url: str,
    follow: bool,
    timeout: int | None,
    max_redirects: int,
    body: bool,
    method: str,
) -> HttpResult:
    try:
        import requests
    except ImportError:
        return HttpResult(
            url=url,
            error="curl unavailable and requests not installed "
            "(pip install requests or sudo apt install curl)",
        )

    wait = timeout or registry.settings.timeout
    result = HttpResult(url=url, tool="requests")
    try:
        response = requests.request(
            method.upper(),
            url,
            timeout=wait,
            allow_redirects=follow,
            headers={"User-Agent": registry.settings.user_agent},
            verify=False,
            stream=not body,
        )
    except requests.exceptions.SSLError:
        try:
            response = requests.request(
                method.upper(),
                url,
                timeout=wait,
                allow_redirects=follow,
                headers={"User-Agent": registry.settings.user_agent},
                verify=True,
                stream=not body,
            )
        except requests.exceptions.RequestException as exc:
            return HttpResult(url=url, tool="requests", error=_requests_error(exc))
    except requests.exceptions.RequestException as exc:
        return HttpResult(url=url, tool="requests", error=_requests_error(exc))

    result.status = response.status_code
    result.headers = {key.lower(): value for key, value in response.headers.items()}
    result.final_url = response.url
    result.redirects = [hop.url for hop in response.history]
    result.tech = detect_tech(result.headers)
    result.generator = result.header("x-generator")
    if body:
        result.body_snippet = response.text[:20000]
        if "<title" in result.body_snippet.lower():
            result.title, result.author, result.generator = parse_html_meta(result.body_snippet)
    return result


def _requests_error(exc: Exception) -> str:
    name = type(exc).__name__
    mapping = {
        "ConnectTimeout": "connection timed out",
        "ReadTimeout": "read timed out",
        "SSLError": "tls handshake failed",
        "ConnectionError": "connection failed",
    }
    return mapping.get(name, str(exc)[:200] or name)


# -- HTML metadata -------------------------------------------------------
def parse_html_meta(html: str) -> tuple[str, str, str]:
    """Return (title, author, generator) from an HTML string."""
    try:
        from bs4 import BeautifulSoup
    except ImportError:
        title = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
        return (_clean(title.group(1)) if title else "", "", "")

    soup = BeautifulSoup(html, "html.parser")
    title = soup.title.get_text(strip=True) if soup.title else ""
    author = ""
    generator = ""
    for meta in soup.find_all("meta"):
        key = (meta.get("name") or meta.get("property") or "").lower()
        content = (meta.get("content") or "").strip()
        if not content:
            continue
        if key in {"author", "article:author", "og:author"} and not author:
            author = content
        elif key in {"generator", "og:site_name"} and not generator:
            generator = content
    return title, author, generator


def detect_tech(headers: dict[str, str]) -> list[str]:
    """Fingerprint the stack from response headers."""
    tech: list[str] = []
    for header in ("server", "x-powered-by", "x-aspnet-version", "x-generator", "via"):
        value = headers.get(header, "")
        if value and value not in tech:
            tech.append(value)
    set_cookie = headers.get("set-cookie", "").lower()
    if "phpsessid" in set_cookie or "asp.net" in set_cookie:
        tech.append("php/asp.net session")
    return tech


def links(html: str, base_url: str) -> list[str]:
    """Absolute links found in an HTML document, de-duplicated and ordered."""
    try:
        from bs4 import BeautifulSoup
    except ImportError:
        return [
            normalize_url(urljoin(base_url, match))
            for match in re.findall(r"""href\s*=\s*["']([^"'#]+)""", html, re.I)
        ]
    soup = BeautifulSoup(html, "html.parser")
    out: list[str] = []
    seen: set[str] = set()
    for anchor in soup.find_all("a", href=True):
        absolute = normalize_url(urljoin(base_url, anchor["href"]))
        if absolute and absolute not in seen:
            seen.add(absolute)
            out.append(absolute)
    return out


def _augment_with_body(registry: ToolRegistry, result: HttpResult) -> None:
    if not result.final_url:
        return
    wait = registry.settings.timeout
    proc = registry.try_run(
        "curl",
        [
            "-sS",
            "-k",
            "-L",
            "--max-time",
            str(wait),
            "-A",
            registry.settings.user_agent,
            result.final_url,
        ],
        timeout=wait + 5,
    )
    if proc is None or not proc.stdout.strip():
        return
    result.body_snippet = proc.stdout[:20000]
    result.title, result.author, result.generator = parse_html_meta(result.body_snippet)


def _clean(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip()


def as_observation(result: HttpResult) -> dict[str, object]:
    return {
        "url": result.url,
        "final_url": result.final_url,
        "status": result.status,
        "title": result.title,
        "author": result.author,
        "generator": result.generator,
        "server": result.header("server"),
        "powered_by": result.header("x-powered-by"),
        "redirects": result.redirects,
        "tech": result.tech,
    }
