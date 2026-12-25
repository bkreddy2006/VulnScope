"""Unit tests for HTTP method, exposure disclosure, normalizer, and ZAP parsing."""

from __future__ import annotations

from app.scanner.base import RawFinding
from app.scanner.exposure_checks import analyze_response_disclosures
from app.scanner.finding_normalizer import normalize_and_deduplicate
from app.scanner.method_checks import analyze_methods
from app.scanner.zap_integration import parse_zap_json_report


def test_http_method_enumeration_not_over_classified():
    findings = analyze_methods(
        "https://example.com/",
        200,
        [("Allow", "GET, HEAD, OPTIONS, PUT, DELETE")],
    )
    by_key = {f.evidence_key: f for f in findings}
    assert by_key["methods:enumerated"].severity == "Informational"
    assert by_key["methods:write_advertised"].severity == "Informational"
    assert by_key["methods:write_advertised"].confidence == "Tentative"


def test_trace_reflection_flagged_low():
    findings = analyze_methods(
        "https://example.com/",
        200,
        [("Allow", "GET, OPTIONS, TRACE")],
        trace_status=200,
        trace_reflected=True,
    )
    keys = {f.evidence_key for f in findings}
    assert "methods:trace_reflected" in keys


def test_server_banner_and_directory_listing_detection():
    headers = [("Server", "Apache/2.4.41 (Ubuntu)"), ("X-Powered-By", "Express")]
    body = "<html><head><title>Index of /</title><meta name='generator' content='TestCMS 1.0'></head></html>"
    keys = {f.evidence_key for f in analyze_response_disclosures("https://example.com/", headers, body)}
    assert "disclosure:header:server" in keys
    assert "disclosure:header:x-powered-by" in keys
    assert "disclosure:meta_generator" in keys
    assert "disclosure:directory_listing" in keys


def test_normalizer_deduplicates_and_redacts_secrets():
    raw = [
        RawFinding(
            vulnerability_name="Test Issue",
            category="Security Misconfiguration",
            severity="high",
            description="desc",
            affected_url="https://example.com/",
            evidence="Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.token",
            remediation="fix",
            confidence="high",
            scanner_module="zap_baseline",
            evidence_key="dup:key",
        ),
        RawFinding(
            vulnerability_name="Test Issue",
            category="Security Misconfiguration",
            severity="High",
            description="richer native desc",
            affected_url="https://example.com/",
            evidence="Set-Cookie: sid=mysecretcookie123; Path=/",
            remediation="fix",
            confidence="Confirmed",
            scanner_module="http_headers",
            evidence_key="dup:key",
        ),
    ]
    normalized = normalize_and_deduplicate(raw)
    assert len(normalized) == 1
    _fp, item = normalized[0]
    assert item.scanner_module == "http_headers"  # prefers native finding over duplicate ZAP
    assert item.severity == "High"
    assert item.confidence == "Confirmed"
    assert "mysecretcookie123" not in item.evidence
    assert "[REDACTED]" in item.evidence


def test_zap_json_report_parser():
    sample = {
        "site": [
            {
                "alerts": [
                    {
                        "pluginid": "10021",
                        "name": "X-Content-Type-Options Header Missing",
                        "riskcode": "1",
                        "confidence": "2",
                        "desc": "Anti-MIME-Sniffing header missing.",
                        "solution": "Set X-Content-Type-Options to nosniff.",
                        "reference": "https://owasp.org",
                        "instances": [{"uri": "http://localhost:3000/", "method": "GET"}],
                    }
                ]
            }
        ]
    }
    parsed = parse_zap_json_report(sample, "http://localhost:3000/")
    assert len(parsed) == 1
    assert parsed[0].severity == "Low"
    assert parsed[0].confidence == "Firm"
    assert parsed[0].scanner_module == "zap_baseline"
