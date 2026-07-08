"""Subdomain enumeration via Certificate Transparency logs (crt.sh).

This is the same passive technique behind Secably's Subdomain Finder: query
public CT logs, which record every TLS certificate issued for a domain, then
deduplicate the names. No brute force, no traffic to the target.
"""
from __future__ import annotations

import json
import socket
import urllib.parse
import urllib.request

_CRT_SH = "https://crt.sh/?q=%25.{domain}&output=json"


def _fetch_crtsh(domain: str, timeout: float) -> list[str]:
    url = _CRT_SH.format(domain=urllib.parse.quote(domain))
    req = urllib.request.Request(url, headers={"User-Agent": "secably-cli (+https://secably.com)"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))

    names: set[str] = set()
    for row in data:
        for field in ("name_value", "common_name"):
            value = row.get(field, "")
            for name in value.split("\n"):
                name = name.strip().lower().lstrip("*.")
                if name.endswith(domain) and name != domain:
                    names.add(name)
    return sorted(names)


def check_subdomains(domain: str, resolve: bool = False, timeout: float = 30.0) -> dict:
    domain = domain.strip().rstrip(".").lower().replace("https://", "").replace("http://", "").split("/")[0]

    found = _fetch_crtsh(domain, timeout)

    resolved = {}
    if resolve:
        for name in found:
            try:
                resolved[name] = socket.gethostbyname(name)
            except socket.gaierror:
                resolved[name] = None

    return {
        "domain": domain,
        "count": len(found),
        "subdomains": found,
        "resolved": resolved,
        "source": "crt.sh (Certificate Transparency)",
    }
