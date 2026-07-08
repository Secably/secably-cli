"""HTTP security-header grading — mirrors the logic behind Secably's HTTP Headers tool."""
from __future__ import annotations

import urllib.request
import urllib.error
import ssl

# (header, weight, short advice) — weights sum to 100.
_SCORED = [
    ("strict-transport-security", 25, "Add HSTS to force HTTPS and prevent downgrade attacks."),
    ("content-security-policy", 25, "Add a Content-Security-Policy to mitigate XSS and injection."),
    ("x-frame-options", 15, "Set X-Frame-Options (or CSP frame-ancestors) to block clickjacking."),
    ("x-content-type-options", 15, "Set X-Content-Type-Options: nosniff."),
    ("referrer-policy", 10, "Set a Referrer-Policy to limit referrer leakage."),
    ("permissions-policy", 10, "Set a Permissions-Policy to restrict powerful browser features."),
]

# Headers that leak stack details — flagged but not scored against the grade.
_LEAKY = ["server", "x-powered-by", "x-aspnet-version", "x-generator"]


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    if score >= 20:
        return "E"
    return "F"


def check_headers(url: str, timeout: float = 10.0) -> dict:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": "secably-cli (+https://secably.com)"},
    )
    try:
        resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        status = resp.status
        raw = {k.lower(): v for k, v in resp.headers.items()}
        final_url = resp.geturl()
    except urllib.error.HTTPError as exc:
        # Still inspect headers on 4xx/5xx responses.
        status = exc.code
        raw = {k.lower(): v for k, v in exc.headers.items()}
        final_url = url

    present, missing = [], []
    score = 0
    for name, weight, advice in _SCORED:
        if name in raw:
            score += weight
            present.append({"header": name, "value": raw[name]})
        else:
            missing.append({"header": name, "advice": advice})

    leaks = [{"header": h, "value": raw[h]} for h in _LEAKY if h in raw]

    return {
        "url": final_url,
        "status": status,
        "score": score,
        "grade": _grade(score),
        "present": present,
        "missing": missing,
        "info_leaks": leaks,
    }
