"""Thin client for Secably's hosted scan API.

Only the heavier, server-side scans (full website vulnerability scan, port
scan) go through here. The SSL / headers / DNS / subdomain commands run
entirely on your machine and need no account. Hosted scans need an API key from a Pro or higher plan,
created at https://secably.com/dashboard/api-keys/.
"""
from __future__ import annotations

import json
import os
import time
import urllib.request
import urllib.error

DEFAULT_BASE = os.environ.get("SECABLY_API_URL", "https://secably.com")
UTM = "utm_source=cli&utm_medium=github&utm_campaign=secably-cli"


class SecablyAPIError(RuntimeError):
    pass


class NeedsKey(SecablyAPIError):
    """Raised when the server rejects the request for missing/exhausted quota."""


def _request(method: str, path: str, api_key: str | None, payload: dict | None = None,
             timeout: float = 30.0) -> dict:
    url = f"{DEFAULT_BASE}{path}"
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json", "User-Agent": "secably-cli"}
    if api_key:
        headers["X-API-Key"] = api_key

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        if exc.code == 429:
            raise NeedsKey(
                "Daily scan limit reached. Hosted scans need an API key from a Pro plan: "
                f"https://secably.com/pricing/?{UTM} . Pass it with "
                "--api-key or the SECABLY_API_KEY environment variable."
            )
        if exc.code in (401, 403):
            raise NeedsKey(
                "This scan needs a valid Secably API key (Pro plan). Create one at "
                f"https://secably.com/dashboard/api-keys/?{UTM}"
            )
        raise SecablyAPIError(f"HTTP {exc.code}: {body[:300]}")
    except urllib.error.URLError as exc:
        raise SecablyAPIError(f"Cannot reach Secably API: {exc.reason}")


def run_scan(tool: str, target: str, api_key: str | None = None,
             parameters: dict | None = None, poll_interval: float = 3.0,
             max_wait: float = 300.0) -> dict:
    """Create a scan and poll until it finishes. Returns the completed result."""
    created = _request("POST", "/api/v1/tools/scan/", api_key,
                       {"tool": tool, "target": target, "parameters": parameters or {}})
    scan_id = created.get("id")
    if not scan_id:
        raise SecablyAPIError(f"Unexpected response: {created}")

    waited = 0.0
    while waited < max_wait:
        status = _request("GET", f"/api/v1/tools/scan/{scan_id}/", api_key)
        state = status.get("status")
        if state == "completed":
            return status
        if state == "failed":
            raise SecablyAPIError(f"Scan failed: {status.get('error', 'unknown error')}")
        time.sleep(poll_interval)
        waited += poll_interval

    raise SecablyAPIError(f"Scan {scan_id} did not finish within {max_wait:.0f}s")
