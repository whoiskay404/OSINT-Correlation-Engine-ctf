"""Lookup backends: DNS, WHOIS, TLS certificates and HTTP probes.

Each module exposes a ``lookup``/``fetch``/``resolve`` entry point that prefers
the matching Kali binary and falls back to a pure-Python implementation.
"""

from __future__ import annotations

from . import cert, dns, http, whois

__all__ = ["dns", "whois", "cert", "http"]
