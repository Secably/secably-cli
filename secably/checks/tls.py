"""TLS/SSL certificate inspection — pure standard library, no network service needed."""
from __future__ import annotations

import os
import socket
import ssl
import tempfile
from datetime import datetime, timezone

# Protocols considered obsolete/insecure if the server still negotiates them.
_WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def _parse_cert_time(value: str) -> datetime:
    # OpenSSL format: 'Jun  1 12:00:00 2026 GMT' — always English month names
    # regardless of system locale, so parse the fields by hand rather than via
    # strptime('%b'), which is locale-dependent and breaks on non-English hosts.
    parts = value.split()  # ['Jun', '1', '12:00:00', '2026', 'GMT']
    if len(parts) < 4:
        raise ValueError(f"Unrecognized certificate time: {value!r}")
    month = _MONTHS[parts[0][:3]]
    day = int(parts[1])
    hour, minute, second = (int(x) for x in parts[2].split(":"))
    year = int(parts[3])
    return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)


def _flatten_name(rdn_sequence) -> dict:
    out = {}
    for rdn in rdn_sequence:
        for key, val in rdn:
            out[key] = val
    return out


def _decode_der(der: bytes) -> dict:
    """Decode a DER certificate into the same dict shape as getpeercert().

    Needed because getpeercert() returns {} under CERT_NONE, but we still want
    to inspect expired/self-signed certs. Uses the stdlib's own decoder.
    """
    pem = ssl.DER_cert_to_PEM_cert(der)
    tmp = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False)
    try:
        tmp.write(pem)
        tmp.close()
        return ssl._ssl._test_decode_cert(tmp.name)  # noqa: SLF001 - stable stdlib helper
    finally:
        os.unlink(tmp.name)


def check_tls(host: str, port: int = 443, timeout: float = 10.0) -> dict:
    """Connect, complete the TLS handshake and describe the certificate + protocol.

    Returns a dict with cert subject/issuer, validity window, days_left, the
    negotiated protocol/cipher, and a list of human-readable warnings.
    """
    host = host.strip().replace("https://", "").replace("http://", "").split("/")[0]
    if ":" in host:
        host, _, maybe_port = host.partition(":")
        if maybe_port.isdigit():
            port = int(maybe_port)

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we inspect, we don't reject

    warnings: list[str] = []
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            protocol = tls.version()
            cipher = tls.cipher()
    cert = _decode_der(der) if der else {}

    # A verifying context is also tried so we can report trust separately.
    trusted = True
    trust_error = None
    try:
        vctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with vctx.wrap_socket(sock, server_hostname=host):
                pass
    except ssl.SSLCertVerificationError as exc:
        trusted = False
        trust_error = exc.verify_message or str(exc)
    except Exception:  # noqa: BLE001 - hostname mismatch etc. still means "not trusted as-is"
        trusted = False

    subject = _flatten_name(cert.get("subject", []))
    issuer = _flatten_name(cert.get("issuer", []))
    not_after = _parse_cert_time(cert["notAfter"])
    not_before = _parse_cert_time(cert["notBefore"])
    now = datetime.now(timezone.utc)
    days_left = (not_after - now).days

    sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]

    if days_left < 0:
        warnings.append(f"Certificate EXPIRED {abs(days_left)} day(s) ago")
    elif days_left <= 14:
        warnings.append(f"Certificate expires in {days_left} day(s)")
    if now < not_before:
        warnings.append("Certificate is not valid yet (notBefore in the future)")
    if protocol in _WEAK_PROTOCOLS:
        warnings.append(f"Server negotiated obsolete protocol {protocol}")
    if not trusted:
        warnings.append("Certificate chain does not verify against system trust store"
                        + (f" ({trust_error})" if trust_error else ""))

    return {
        "host": host,
        "port": port,
        "subject_cn": subject.get("commonName"),
        "issuer_cn": issuer.get("commonName") or issuer.get("organizationName"),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_left": days_left,
        "protocol": protocol,
        "cipher": cipher[0] if cipher else None,
        "san": sans,
        "trusted": trusted,
        "warnings": warnings,
    }
