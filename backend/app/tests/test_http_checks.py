"""Unit tests for HTTP security header analysis module."""

from __future__ import annotations

from app.scanner.http_checks import analyze_headers


def test_missing_headers_detected_with_calibrated_severity():
    findings = analyze_headers("https://example.com/", [("Content-Type", "text/html")])
    by_key = {f.evidence_key: f for f in findings}

    assert "header:csp:missing" in by_key
    assert by_key["header:csp:missing"].severity == "Medium"
    assert "header:hsts:missing" in by_key
    assert by_key["header:hsts:missing"].severity == "Medium"
    assert "header:xcto:missing" in by_key
    assert by_key["header:xcto:missing"].severity == "Low"
    assert "header:xfo:missing" in by_key
    assert "header:referrer_policy:missing" in by_key
    assert by_key["header:referrer_policy:missing"].severity == "Informational"
    assert "header:permissions_policy:missing" in by_key


def test_strong_headers_produce_no_findings():
    headers = [
        (
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
        ),
        ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
        ("Permissions-Policy", "geolocation=(), camera=(), microphone=()"),
    ]
    assert analyze_headers("https://example.com/", headers) == []


def test_weak_csp_and_short_hsts_flagged():
    headers = [
        ("Content-Security-Policy", "default-src * 'unsafe-inline'"),
        ("Strict-Transport-Security", "max-age=3600"),
        ("X-Content-Type-Options", "invalid"),
        ("Referrer-Policy", "unsafe-url"),
        ("Permissions-Policy", "geolocation=()"),
    ]
    keys = {f.evidence_key for f in analyze_headers("https://example.com/", headers)}
    assert "header:csp:weak" in keys
    assert "header:hsts:short_max_age" in keys
    assert "header:xcto:invalid" in keys
    assert "header:referrer_policy:unsafe" in keys
