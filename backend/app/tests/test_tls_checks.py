"""Unit tests for TLS/SSL certificate analysis."""

from __future__ import annotations

import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.scanner.tls_checks import analyze_certificate


def _build_test_cert(
    common_name: str = "example.com",
    key_size: int = 2048,
    days_before: int = 1,
    days_after: int = 365,
    hash_alg=hashes.SHA256(),
) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=days_before))
        .not_valid_after(now + dt.timedelta(days=days_after))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False)
        .sign(key, hash_alg)
    )
    return cert.public_bytes(serialization.Encoding.DER)


def test_expired_and_self_signed_certificate_detected():
    der = _build_test_cert(days_before=30, days_after=-5)
    findings = analyze_certificate("https://example.com/", "example.com", der, "TLSv1.3", "TLS_AES_256_GCM_SHA384")
    keys = {f.evidence_key for f in findings}
    assert "tls:cert:expired" in keys
    assert "tls:cert:self_signed" in keys


def test_weak_rsa_key_and_legacy_tls_detected():
    der = _build_test_cert(key_size=1024, days_after=90)
    findings = analyze_certificate("https://example.com/", "example.com", der, "TLSv1.1", "ECDHE-RSA-AES128-SHA")
    keys = {f.evidence_key for f in findings}
    assert "tls:key:weak_rsa" in keys
    assert "tls:protocol:TLSv1.1" in keys


def test_hostname_mismatch_detected():
    der = _build_test_cert(common_name="other.example.com")
    findings = analyze_certificate(
        "https://example.com/",
        "example.com",
        der,
        "TLSv1.3",
        "TLS_AES_256_GCM_SHA384",
        verification_error="hostname 'example.com' doesn't match 'other.example.com'",
    )
    keys = {f.evidence_key for f in findings}
    assert "tls:cert:hostname_mismatch" in keys
