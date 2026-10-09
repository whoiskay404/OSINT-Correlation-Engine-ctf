"""Discovery of Kali's native recon binaries, plus a safe subprocess wrapper.

Design rule for the whole engine: prefer the binary a CTF box already has
(``dig``, ``whois``, ``exiftool``, ``curl``, ``openssl``, ``theHarvester``),
because its raw output is itself evidence worth keeping in the notes. Each
wrapper returns a ``ToolResult`` that records *both* the raw output and a
structured parse, so the CLI can show either.

Nothing here raises on a missing tool. Callers ask ``available()`` and pick a
pure-Python fallback when it says no.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import lru_cache

from .config import Settings

#: tool key -> (binary, kali package, human purpose)
NATIVE_TOOLS: dict[str, tuple[str, str, str]] = {
    "dig": ("dig", "dnsutils", "DNS A/AAAA/MX/NS/TXT/SOA/CNAME resolution"),
    "host": ("host", "dnsutils", "DNS lookups with a terse output format"),
    "whois": ("whois", "whois", "domain registration and registrar data"),
    "exiftool": ("exiftool", "libimage-exiftool-perl", "image/document metadata"),
    "openssl": ("openssl", "openssl", "TLS certificate retrieval and parsing"),
    "curl": ("curl", "curl", "HTTP headers and redirect chains"),
    "wget": ("wget", "wget", "HTTP fetches and robots.txt"),
    "strings": ("strings", "binutils", "printable strings from binaries"),
    "file": ("file", "file", "file type identification"),
    "pdfinfo": ("pdfinfo", "poppler-utils", "PDF document metadata"),
    "exifread": ("exifread", "exifread", "image EXIF as flat key/value pairs"),
    "ripgrep": ("rg", "ripgrep", "fast recursive text search"),
    "sqlite3": ("sqlite3", "sqlite3", "interactive case database access"),
    "theharvester": ("theHarvester", "theharvester", "bulk subdomain/username discovery"),
    "amass": ("amass", "amass", "subdomain enumeration"),
    "subfinder": ("subfinder", "subfinder", "passive subdomain enumeration"),
    "h8mail": ("h8mail", "h8mail", "email breach correlation"),
    "s-nail": ("s-nail", "s-nail", "SMTP/mail probing"),
}


class ToolError(RuntimeError):
    """Raised when a native tool is invoked but fails or is absent."""


@dataclass
class ToolResult:
    """Outcome of one native tool invocation."""

    tool: str
    argv: list[str]
    stdout: str = ""
    stderr: str = ""
    returncode: int = 0
    timed_out: bool = False
    duration: float = 0.0

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out

    @property
    def combined(self) -> str:
        """stdout and stderr joined -- many recon tools split across both."""
        parts = [part for part in (self.stdout.strip(), self.stderr.strip()) if part]
        return "\n".join(parts)


@dataclass
class ToolRegistry:
    """Locates and invokes native tools under a shared timeout policy."""

    settings: Settings = field(default_factory=Settings)
    _cache: dict[str, str | None] = field(default_factory=dict, repr=False)

    def available(self, key: str) -> bool:
        return self.which(key) is not None

    def which(self, key: str) -> str | None:
        """Absolute path to a tool's binary, or None when absent."""
        if key in self._cache:
            return self._cache[key]
        binary = NATIVE_TOOLS.get(key, (key, "", ""))[0]
        path = shutil.which(binary)
        self._cache[key] = path
        return path

    def path(self, key: str) -> str:
        found = self.which(key)
        if found is None:
            raise ToolError(
                f"{key!r} is not installed. On Kali: "
                f"sudo apt install -y {NATIVE_TOOLS.get(key, (key, key, ''))[1] or key}"
            )
        return found

    def run(
        self,
        key: str,
        args: Sequence[str],
        *,
        timeout: int | None = None,
        stdin: str | None = None,
        check: bool = False,
        cwd: str | os.PathLike[str] | None = None,
    ) -> ToolResult:
        """Invoke a native tool. Raises ToolError when the binary is missing."""
        binary = self.path(key)
        argv = [binary, *[str(arg) for arg in args]]
        wait = timeout if timeout is not None else self.settings.timeout
        try:
            proc = subprocess.run(  # noqa: S603 - argv is built from a fixed table
                argv,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=wait,
                input=stdin,
                cwd=cwd,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            result = ToolResult(
                tool=key,
                argv=argv,
                stdout=_as_text(exc.stdout),
                stderr=_as_text(exc.stderr),
                returncode=124,
                timed_out=True,
            )
        except OSError as exc:
            raise ToolError(f"failed to execute {binary}: {exc}") from exc
        else:
            result = ToolResult(
                tool=key,
                argv=argv,
                stdout=proc.stdout or "",
                stderr=proc.stderr or "",
                returncode=proc.returncode,
            )
        if check and not result.ok:
            raise ToolError(f"{key} failed ({result.returncode}): {result.combined[:400]}")
        return result

    def try_run(
        self,
        key: str,
        args: Sequence[str],
        *,
        timeout: int | None = None,
        stdin: str | None = None,
    ) -> ToolResult | None:
        """Like :meth:`run` but returns None when the tool is not installed."""
        if not self.available(key):
            return None
        try:
            return self.run(key, args, timeout=timeout, stdin=stdin)
        except ToolError:
            return None

    def report(self) -> list[tuple[str, str, bool]]:
        """Rows of (binary, purpose, installed) for ``osint tools``."""
        rows = []
        for key, (binary, package, purpose) in NATIVE_TOOLS.items():
            rows.append((f"{binary} ({key})", f"{purpose} [apt: {package}]", self.available(key)))
        return sorted(rows)


@lru_cache(maxsize=1)
def default_registry() -> ToolRegistry:
    """Process-wide registry bound to environment-derived settings."""
    return ToolRegistry(settings=Settings.from_env())


def _as_text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)
