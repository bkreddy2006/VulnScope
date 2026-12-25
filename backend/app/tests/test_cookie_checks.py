"""Unit tests for cookie security checks ensuring cookie values are NEVER stored."""

from __future__ import annotations

from app.scanner.cookie_checks import analyze_cookies


def test_insecure_session_cookie_flags_and_value_redaction():
    secret_value = "SUPER_SECRET_SESSION_TOKEN_987654321"
    headers = [
        ("Set-Cookie", f"sessionid={secret_value}; Path=/; Max-Age=7776000"),
    ]
    findings = analyze_cookies("https://example.com/", headers)
    keys = {f.evidence_key for f in findings}
    assert "cookie:sessionid:httponly" in keys
    assert "cookie:sessionid:secure" in keys
    assert "cookie:sessionid:samesite_missing" in keys
    assert "cookie:sessionid:long_lifetime" in keys

    # Ensure raw cookie value is NEVER persisted anywhere in any finding field
    for f in findings:
        blob = " ".join([f.description, f.technical_explanation, f.evidence, f.remediation])
        assert secret_value not in blob


def test_hardened_cookie_produces_no_findings():
    headers = [
        ("Set-Cookie", "__Host-session=abc123; HttpOnly; Secure; SameSite=Strict; Path=/"),
    ]
    assert analyze_cookies("https://example.com/", headers) == []


def test_samesite_none_without_secure_flagged():
    headers = [
        ("Set-Cookie", "prefs=dark; HttpOnly; SameSite=None"),
    ]
    keys = {f.evidence_key for f in analyze_cookies("https://example.com/", headers)}
    assert "cookie:prefs:samesite_none_insecure" in keys
