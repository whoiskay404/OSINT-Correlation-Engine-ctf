"""OSINT Correlation Engine -- a CTF research assistant.

Correlates public information from challenge clues: DNS, WHOIS and certificate
lookups, document and image metadata, URL/username organisation, timelines,
relationship graphs and local search.

Runs on Kali Linux and prefers the box's native recon binaries, falling back to
pure-Python implementations when a tool is absent.
"""

from __future__ import annotations

__version__ = "0.2.0"
__all__ = [
    "config",
    "db",
    "tools",
    "normalize",
    "ingest",
    "clues",
    "timeline",
    "graph",
    "search",
    "report",
]


def __getattr__(name: str):
    """Import submodules lazily so ``python -c 'import osint'`` stays cheap."""
    import importlib

    if name in __all__:
        return importlib.import_module(f".{name}", __name__)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
