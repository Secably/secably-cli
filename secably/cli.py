"""Command-line entry point for secably."""
from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from . import output as out


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")
    p.add_argument("--timeout", type=float, default=None, help="Network timeout in seconds.")
    p.add_argument("--no-upsell", action="store_true", help=argparse.SUPPRESS)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secably",
        description="Quick security checks from your terminal. "
                    "TLS, headers, DNS and subdomains run locally; port and "
                    "website scans use the Secably API (Pro plan key).",
        epilog="Docs & source: https://github.com/secably/secably-cli",
    )
    parser.add_argument("--version", action="version", version=f"secably {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("ssl", help="Inspect a host's TLS certificate and protocol.")
    p.add_argument("host")
    p.add_argument("--port", type=int, default=443)
    p.add_argument("--fail-if-expires", type=int, metavar="DAYS",
                   help="Exit non-zero if the cert expires within DAYS (for CI).")
    _add_common(p)

    p = sub.add_parser("headers", help="Grade a site's HTTP security headers (A-F).")
    p.add_argument("url")
    p.add_argument("--fail-below", metavar="GRADE",
                   help="Exit non-zero if the grade is below GRADE, e.g. B (for CI).")
    _add_common(p)

    p = sub.add_parser("dns", help="Look up DNS records + SPF/DMARC/DNSSEC posture.")
    p.add_argument("domain")
    _add_common(p)

    p = sub.add_parser("subdomains", help="Enumerate subdomains via Certificate Transparency.")
    p.add_argument("domain")
    p.add_argument("--resolve", action="store_true", help="Resolve each subdomain to an IP.")
    _add_common(p)

    p = sub.add_parser("scan", help="Run a hosted port or website scan (Secably API).")
    p.add_argument("target")
    p.add_argument("--type", choices=["website", "port"], default="website",
                   help="Scan type (default: website).")
    p.add_argument("--api-key", help="Secably API key (or set SECABLY_API_KEY).")
    _add_common(p)

    return parser


# ---- command handlers -------------------------------------------------------

def _cmd_ssl(args) -> int:
    from .checks.tls import check_tls
    res = check_tls(args.host, port=args.port, timeout=args.timeout or 10.0)
    if args.json:
        out.emit_json(res)
    else:
        out.heading(f"TLS — {res['host']}:{res['port']}")
        out.kv("Subject", res["subject_cn"])
        out.kv("Issuer", res["issuer_cn"])
        out.kv("Valid until", f"{res['not_after']}  ({res['days_left']} days left)")
        out.kv("Protocol", res["protocol"])
        out.kv("Cipher", res["cipher"])
        out.kv("Trusted", "yes" if res["trusted"] else "no")
        if res["san"]:
            out.kv("SAN", ", ".join(res["san"][:8]) + (" …" if len(res["san"]) > 8 else ""))
        for w in res["warnings"]:
            out.bullet(w, marker="!")
    rc = 0
    if args.fail_if_expires is not None and res["days_left"] < args.fail_if_expires:
        print(f"\nFAIL: certificate expires in {res['days_left']} day(s) "
              f"(threshold {args.fail_if_expires}).", file=sys.stderr)
        rc = 2
    if not args.no_upsell and not args.json:
        out.footer()
    return rc


def _cmd_headers(args) -> int:
    from .checks.headers import check_headers
    res = check_headers(args.url, timeout=args.timeout or 10.0)
    if args.json:
        out.emit_json(res)
    else:
        out.heading(f"Security headers — {res['url']}")
        print(f"  Grade: {out.color_grade(res['grade'])}  ({res['score']}/100, HTTP {res['status']})")
        if res["present"]:
            print("  Present:")
            for h in res["present"]:
                out.bullet(h["header"])
        if res["missing"]:
            print("  Missing:")
            for h in res["missing"]:
                out.bullet(f"{h['header']} — {h['advice']}", marker="✗")
        if res["info_leaks"]:
            print("  Info leaks:")
            for h in res["info_leaks"]:
                out.bullet(f"{h['header']}: {h['value']}", marker="!")
    rc = 0
    order = "FEDCBA"
    if args.fail_below and res["grade"] in order and args.fail_below.upper() in order:
        if order.index(res["grade"]) < order.index(args.fail_below.upper()):
            print(f"\nFAIL: grade {res['grade']} is below {args.fail_below.upper()}.",
                  file=sys.stderr)
            rc = 2
    if not args.no_upsell and not args.json:
        out.footer()
    return rc


def _cmd_dns(args) -> int:
    from .checks.dns import check_dns
    res = check_dns(args.domain, timeout=args.timeout or 10.0)
    if args.json:
        out.emit_json(res)
    else:
        out.heading(f"DNS — {res['domain']}")
        for rtype, values in res["records"].items():
            if values:
                out.kv(rtype, values[0] if len(values) == 1 else f"{len(values)} records")
                for extra in values[1:]:
                    print(f"  {'':<16} {extra}")
        out.kv("SPF", res["spf"][0] if res["spf"] else "—")
        out.kv("DMARC", res["dmarc"][0] if res["dmarc"] else "—")
        out.kv("DNSSEC", "enabled" if res["dnssec"] else "—")
        for w in res["warnings"]:
            out.bullet(w, marker="!")
    if not args.no_upsell and not args.json:
        out.footer()
    return 0


def _cmd_subdomains(args) -> int:
    from .checks.subdomains import check_subdomains
    res = check_subdomains(args.domain, resolve=args.resolve, timeout=args.timeout or 30.0)
    if args.json:
        out.emit_json(res)
    else:
        out.heading(f"Subdomains — {res['domain']}  ({res['count']} found)")
        print(f"  {out.dim(res['source'])}")
        for name in res["subdomains"]:
            if args.resolve:
                ip = res["resolved"].get(name)
                out.bullet(f"{name:<40} {ip or '(no A record)'}")
            else:
                out.bullet(name)
    if not args.no_upsell and not args.json:
        out.footer()
    return 0


def _cmd_scan(args) -> int:
    from .api import run_scan, SecablyAPIError, NeedsKey
    tool = "website_scanner" if args.type == "website" else "port_scanner"
    api_key = args.api_key or os.environ.get("SECABLY_API_KEY")
    try:
        res = run_scan(tool, args.target, api_key=api_key)
    except NeedsKey as exc:
        print(str(exc), file=sys.stderr)
        return 3
    except SecablyAPIError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        out.emit_json(res)
    else:
        out.heading(f"{args.type.title()} scan — {args.target}")
        out.emit_json(res.get("result", res))
    return 0


_HANDLERS = {
    "ssl": _cmd_ssl,
    "headers": _cmd_headers,
    "dns": _cmd_dns,
    "subdomains": _cmd_subdomains,
    "scan": _cmd_scan,
}


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _HANDLERS[args.command](args)
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
