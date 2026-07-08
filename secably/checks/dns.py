"""DNS record lookup + email-security posture (SPF / DMARC / DNSSEC).

Uses dnspython when available; otherwise degrades to the standard library for
the basic record types so the command still works without the optional dep.
"""
from __future__ import annotations

try:
    import dns.resolver
    import dns.dnssec  # noqa: F401  (import proves DNSSEC support is present)
    _HAVE_DNSPYTHON = True
except ImportError:  # pragma: no cover
    _HAVE_DNSPYTHON = False

_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]


def _query(resolver, name: str, rdtype: str) -> list[str]:
    try:
        answers = resolver.resolve(name, rdtype)
        return [r.to_text() for r in answers]
    except Exception:  # noqa: BLE001 - NXDOMAIN/NoAnswer/timeout all mean "nothing"
        return []


def check_dns(domain: str, timeout: float = 10.0) -> dict:
    domain = domain.strip().rstrip(".").replace("https://", "").replace("http://", "").split("/")[0]

    if not _HAVE_DNSPYTHON:
        return _fallback(domain)

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout

    records = {rt: _query(resolver, domain, rt) for rt in _RECORD_TYPES}

    txt = records.get("TXT", [])
    spf = [t for t in txt if "v=spf1" in t.lower()]
    dmarc = _query(resolver, f"_dmarc.{domain}", "TXT")
    dmarc = [t for t in dmarc if "v=dmarc1" in t.lower()]

    # DNSSEC: presence of a DNSKEY at the zone apex.
    dnssec = bool(_query(resolver, domain, "DNSKEY"))

    warnings = []
    if not spf:
        warnings.append("No SPF record — sender spoofing is easier without one.")
    if not dmarc:
        warnings.append("No DMARC record — no policy for handling spoofed mail.")
    if not dnssec:
        warnings.append("DNSSEC not enabled — responses are not cryptographically signed.")

    return {
        "domain": domain,
        "records": records,
        "spf": spf,
        "dmarc": dmarc,
        "dnssec": dnssec,
        "warnings": warnings,
        "engine": "dnspython",
    }


def _fallback(domain: str) -> dict:
    """Minimal A/AAAA lookup via the stdlib when dnspython is missing."""
    import socket

    a, aaaa = [], []
    try:
        for info in socket.getaddrinfo(domain, None):
            family, addr = info[0], info[4][0]
            if family == socket.AF_INET:
                a.append(addr)
            elif family == socket.AF_INET6:
                aaaa.append(addr)
    except socket.gaierror:
        pass

    return {
        "domain": domain,
        "records": {"A": sorted(set(a)), "AAAA": sorted(set(aaaa))},
        "spf": [],
        "dmarc": [],
        "dnssec": False,
        "warnings": ["Install 'dnspython' for MX/TXT/SPF/DMARC/DNSSEC checks "
                     "(pip install secably[dns])."],
        "engine": "stdlib",
    }
