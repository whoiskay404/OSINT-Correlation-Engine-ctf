"""Configuration and workspace paths.

Everything the engine writes lives under one workspace directory so a whole
CTF can be zipped up and handed in. Location resolution order:

1. ``$OSINT_WORKSPACE``
2. ``./osint-workspace`` relative to the current directory
3. ``~/.osint``
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

APP_NAME = "osint"
ENV_WORKSPACE = "OSINT_WORKSPACE"
ENV_HTTP_TIMEOUT = "OSINT_HTTP_TIMEOUT"
ENV_USER_AGENT = "OSINT_USER_AGENT"
ENV_RESOLVERS = "OSINT_RESOLVERS"
ENV_NO_COLOR = "NO_COLOR"

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0 Safari/537.36"
)
DEFAULT_TIMEOUT = 15
DEFAULT_RESOLVERS = "1.1.1.1,8.8.8.8"

#: Record types the correlation engine knows how to store.
ENTITY_KINDS = (
    "domain",
    "subdomain",
    "ip",
    "nameserver",
    "mx",
    "txt",
    "certificate",
    "url",
    "username",
    "email",
    "filename",
    "person",
    "organization",
    "hash",
    "ip_address",
    "note",
)

#: Relationships between entities in the graph.
RELATION_KINDS = (
    "resolves_to",
    "subdomain_of",
    "nameserver_of",
    "mail_for",
    "cert_issued_by",
    "cert_covers",
    "hosted_on",
    "links_to",
    "mentions",
    "belongs_to",
    "observed_in",
    "registered_by",
    "registered_email",
    "same_as",
    "related_to",
    "flag",
)


def workspace_dir() -> Path:
    """Return the active workspace root, creating it if needed."""
    raw = os.environ.get(ENV_WORKSPACE)
    if raw:
        root = Path(raw).expanduser()
    else:
        local = Path.cwd() / "osint-workspace"
        root = local if local.exists() else Path.home() / f".{APP_NAME}"
    root.mkdir(parents=True, exist_ok=True)
    return root.resolve()


@dataclass
class Settings:
    """Runtime settings resolved from the environment."""

    workspace: Path = field(default_factory=workspace_dir)
    timeout: int = DEFAULT_TIMEOUT
    user_agent: str = DEFAULT_USER_AGENT
    resolvers: tuple[str, ...] = tuple(
        item.strip() for item in DEFAULT_RESOLVERS.split(",") if item.strip()
    )
    use_native_tools: bool = True
    allow_network: bool = True
    verbose: bool = False

    @classmethod
    def from_env(cls, **overrides: object) -> Settings:
        timeout = _int_env(ENV_HTTP_TIMEOUT, DEFAULT_TIMEOUT)
        resolvers = _list_env(ENV_RESOLVERS, DEFAULT_RESOLVERS)
        user_agent = os.environ.get(ENV_USER_AGENT, DEFAULT_USER_AGENT)
        settings = cls(
            workspace=workspace_dir(),
            timeout=timeout,
            user_agent=user_agent,
            resolvers=tuple(resolvers),
        )
        for key, value in overrides.items():
            if value is not None and hasattr(settings, key):
                setattr(settings, key, value)
        return settings

    def case_dir(self, case: str) -> Path:
        safe = _slug(case)
        path = self.workspace / "cases" / safe
        path.mkdir(parents=True, exist_ok=True)
        (path / "evidence").mkdir(exist_ok=True)
        (path / "exports").mkdir(exist_ok=True)
        return path


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _list_env(name: str, default: str) -> list[str]:
    raw = os.environ.get(name, default)
    return [item.strip() for item in raw.split(",") if item.strip()]


def _slug(value: str) -> str:
    """Filesystem-safe identifier for a case name."""
    cleaned = "".join(char if char.isalnum() or char in "-_." else "-" for char in value)
    cleaned = cleaned.strip("-.") or "case"
    return cleaned
