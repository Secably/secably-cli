"""Offline unit tests: no network. Exercise parsing, grading and CLI wiring."""
import io
import sys

from secably.checks.headers import _grade, check_headers  # noqa: E402
from secably.checks.tls import _parse_cert_time, _flatten_name  # noqa: E402
from secably.cli import build_parser, main  # noqa: E402


def test_grade_boundaries():
    assert _grade(100) == "A"
    assert _grade(90) == "A"
    assert _grade(89) == "B"
    assert _grade(60) == "C"
    assert _grade(0) == "F"


def test_parse_cert_time():
    dt = _parse_cert_time("Jun  1 12:00:00 2030 GMT")
    assert dt.year == 2030 and dt.month == 6 and dt.day == 1


def test_flatten_name():
    seq = ((("commonName", "example.com"),), (("organizationName", "Example"),))
    flat = _flatten_name(seq)
    assert flat["commonName"] == "example.com"
    assert flat["organizationName"] == "Example"


def test_parser_requires_command():
    parser = build_parser()
    try:
        parser.parse_args([])
        assert False, "should require a subcommand"
    except SystemExit:
        pass


def test_parser_ssl_args():
    args = build_parser().parse_args(["ssl", "example.com", "--port", "8443", "--json"])
    assert args.command == "ssl"
    assert args.host == "example.com"
    assert args.port == 8443
    assert args.json is True


def test_headers_grading_local(monkeypatch):
    # Feed a fake response so no network is touched.
    class FakeHeaders(dict):
        def items(self):
            return super().items()

    class FakeResp:
        status = 200
        headers = FakeHeaders({
            "Strict-Transport-Security": "max-age=63072000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "Server": "nginx",
        })

        def geturl(self):
            return "https://example.com"

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: FakeResp())
    res = check_headers("example.com")
    assert res["grade"] in {"A", "B", "C", "D", "E", "F"}
    assert res["score"] == 25 + 25 + 15  # HSTS + CSP + nosniff
    assert any(leak["header"] == "server" for leak in res["info_leaks"])
    assert any(m["header"] == "x-frame-options" for m in res["missing"])


def test_main_version(capsys):
    try:
        main(["--version"])
    except SystemExit:
        pass
    captured = capsys.readouterr()
    assert "secably" in captured.out


SAMPLE_SCAN = {
    "status": "completed",
    "result": {
        "vulnerabilities": [
            {"title": "Missing Security Headers", "severity": "medium"},
            {"title": "CORS wildcard", "severity": "high"},
        ],
        "dns": {"security_issues": [{"title": "Missing SPF Record", "severity": "medium"}]},
        "ssl": {"security_issues": [{"title": "Weak cipher", "severity": "low"}]},
    },
}


def test_collect_findings_merges_sections():
    from secably.cli import collect_findings
    assert len(collect_findings(SAMPLE_SCAN)) == 4


def test_findings_threshold():
    from secably.cli import collect_findings, findings_at_or_above
    found = collect_findings(SAMPLE_SCAN)
    assert len(findings_at_or_above(found, "critical")) == 0
    assert len(findings_at_or_above(found, "high")) == 1
    assert len(findings_at_or_above(found, "medium")) == 3
    assert len(findings_at_or_above(found, "low")) == 4


def test_scan_fail_on_exit_code(monkeypatch, capsys):
    import secably.api as api
    monkeypatch.setattr(api, "run_scan", lambda *a, **k: SAMPLE_SCAN)
    assert main(["scan", "example.com", "--api-key", "x", "--fail-on", "high"]) == 2
    assert main(["scan", "example.com", "--api-key", "x", "--fail-on", "critical"]) == 0
