"""Unit tests for CORS configuration analysis."""

from __future__ import annotations

from app.scanner.cors_checks import analyze_cors_response


def test_wildcard_without_credentials_is_informational():
    findings = analyze_cors_response(
        "https://example.com/api",
        "https://audit-origin.invalid",
        [("Access-Control-Allow-Origin", "*")],
    )
    assert len(findings) == 1
    assert findings[0].severity == "Informational"
    assert findings[0].evidence_key == "cors:wildcard"


def test_arbitrary_origin_reflection_with_credentials_is_high():
    findings = analyze_cors_response(
        "https://example.com/api",
        "https://audit-origin.invalid",
        [
            ("Access-Control-Allow-Origin", "https://audit-origin.invalid"),
            ("Access-Control-Allow-Credentials", "true"),
        ],
    )
    by_key = {f.evidence_key: f for f in findings}
    assert "cors:arbitrary_reflection_credentials" in by_key
    assert by_key["cors:arbitrary_reflection_credentials"].severity == "High"
    assert by_key["cors:arbitrary_reflection_credentials"].cvss_score == 8.1
    assert "cors:missing_vary_origin" in by_key


def test_null_origin_with_credentials_is_high():
    findings = analyze_cors_response(
        "https://example.com/api",
        "null",
        [
            ("Access-Control-Allow-Origin", "null"),
            ("Access-Control-Allow-Credentials", "true"),
            ("Vary", "Origin"),
        ],
    )
    assert len(findings) == 1
    assert findings[0].evidence_key == "cors:null_with_credentials"
    assert findings[0].severity == "High"
