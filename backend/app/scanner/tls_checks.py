"""Module B: TLS/SSL Certificate & Protocol Analysis.

Uses Python's ssl module and cryptography library.
Normal scanning ALWAYS uses strict certificate verification (CERT_REQUIRED + check_hostname).
If verification fails, a clearly labeled diagnostic handshake inspects certificate metadata
solely to classify the exact weakness (expired, self-signed, hostname mismatch, etc.)
versus a plain connectivity error.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import socket
import ssl
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from app.scanner.base import ModuleResult, RawFinding, ScanContext

MODULE_NAME = "tls"
MODULE_LABEL = "TLS/SSL Analysis"

_WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


def _format_name(name: x509.Name) -> str:
    try:
        return name.rfc4514_string()
    except Exception:
        return str(name)


def analyze_certificate(
    url: str,
    hostname: str,
    cert_der: bytes,
    tls_version: Optional[str],
    cipher_name: Optional[str],
    verification_error: Optional[str] = None,
) -> List[RawFinding]:
    """Evaluate a parsed X.509 certificate and negotiated TLS parameters."""
    findings: List[RawFinding] = []
    cert = x509.load_der_x509_certificate(cert_der)

    now = dt.datetime.now(dt.timezone.utc)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    days_remaining = (not_after - now).days
    issuer = _format_name(cert.issuer)
    subject = _format_name(cert.subject)
    is_self_signed = cert.issuer == cert.subject

    # Collect SAN DNS / IP entries
    san_entries: List[str] = []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        san_entries = [str(v) for v in san.get_values_for_type(x509.DNSName)] + [
            str(v) for v in san.get_values_for_type(x509.IPAddress)
        ]
    except x509.ExtensionNotFound:
        pass

    meta_summary = (
        f"Subject: {subject} | Issuer: {issuer} | "
        f"Valid: {not_before.date()} to {not_after.date()} | "
        f"TLS: {tls_version or 'unknown'} | Cipher: {cipher_name or 'unknown'}"
    )

    # 1. Expired certificate
    if now > not_after:
        findings.append(
            RawFinding(
                vulnerability_name="Expired TLS/SSL Certificate",
                category="Cryptographic Failures",
                severity="High",
                cvss_score=7.4,
                cvss_vector="CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
                description=f"The server's TLS certificate expired on {not_after.strftime('%Y-%m-%d %H:%M UTC')}.",
                technical_explanation=f"{meta_summary}\nVerification error: {verification_error or 'Certificate past NotAfter date'}",
                why_it_matters="Browsers warn users against expired certificates, and clients that bypass warnings lose assurance that they are talking to the legitimate server.",
                potential_impact="Loss of transport trust, browser blocking, and susceptibility to man-in-the-middle interception if users click through warnings.",
                affected_url=url,
                evidence=f"Certificate expired {abs(days_remaining)} day(s) ago ({not_after.isoformat()}). {meta_summary}",
                remediation="Renew and deploy a valid TLS certificate from a trusted Certificate Authority immediately, and automate renewals (e.g., ACME / Certbot).",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[
                    {
                        "title": "OWASP Transport Layer Security Cheat Sheet",
                        "url": "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
                    }
                ],
                evidence_key="tls:cert:expired",
            )
        )
    elif now < not_before:
        findings.append(
            RawFinding(
                vulnerability_name="TLS/SSL Certificate Not Yet Valid",
                category="Cryptographic Failures",
                severity="High",
                description=f"The certificate validity start date ({not_before.isoformat()}) is in the future.",
                technical_explanation=meta_summary,
                why_it_matters="Strict TLS clients will reject the certificate as invalid until its NotBefore timestamp.",
                potential_impact="Service disruption and trust warnings for users.",
                affected_url=url,
                evidence=f"NotBefore={not_before.isoformat()} > Current UTC={now.isoformat()}",
                remediation="Verify server system clock synchronization (NTP) and install a currently valid certificate.",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[],
                evidence_key="tls:cert:not_yet_valid",
            )
        )
    elif days_remaining <= 30:
        findings.append(
            RawFinding(
                vulnerability_name="TLS/SSL Certificate Expiring Soon",
                category="Cryptographic Failures",
                severity="Low" if days_remaining > 7 else "Medium",
                description=f"The server's TLS certificate will expire in {days_remaining} day(s).",
                technical_explanation=meta_summary,
                why_it_matters="Failing to renew certificates ahead of expiry causes outages and erodes user trust.",
                potential_impact="Imminent TLS trust failure and service downtime.",
                affected_url=url,
                evidence=f"Expires {not_after.isoformat()} ({days_remaining} day(s) remaining).",
                remediation="Renew the TLS certificate before expiry and enable automated monitoring/renewal.",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[],
                evidence_key="tls:cert:expiring_soon",
            )
        )

    # 2. Self-signed certificate
    if is_self_signed:
        findings.append(
            RawFinding(
                vulnerability_name="Self-Signed TLS/SSL Certificate",
                category="Cryptographic Failures",
                severity="Medium",
                description="The server presents a self-signed certificate where the issuer equals the subject.",
                technical_explanation=f"{meta_summary}\nSelf-signed certificates are not chained to a publicly trusted Certificate Authority.",
                why_it_matters="Clients cannot verify server identity against trusted root CAs, making MITM attacks indistinguishable from legitimate access if warnings are bypassed.",
                potential_impact="Susceptibility to eavesdropping or impersonation attacks outside tightly pinned lab environments.",
                affected_url=url,
                evidence=f"Subject == Issuer ({issuer}).",
                remediation="Replace the self-signed certificate with one issued by a trusted Certificate Authority (or internal enterprise PKI for internal apps).",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[],
                evidence_key="tls:cert:self_signed",
            )
        )

    # 3. Hostname mismatch / chain validation errors reported by strict verification
    if verification_error:
        err_lower = verification_error.lower()
        if "hostname" in err_lower or "doesn't match" in err_lower or "ip address mismatch" in err_lower:
            findings.append(
                RawFinding(
                    vulnerability_name="TLS/SSL Certificate Hostname Mismatch",
                    category="Cryptographic Failures",
                    severity="High",
                    cvss_score=7.4,
                    cvss_vector="CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
                    description=f"The certificate does not match the target hostname '{hostname}'.",
                    technical_explanation=f"Target hostname: {hostname}\nSANs: {', '.join(san_entries) or '(none)'}\nError: {verification_error}",
                    why_it_matters="Hostname verification prevents a valid certificate for another domain from being used to impersonate this host.",
                    potential_impact="TLS validation failures and increased risk of man-in-the-middle impersonation.",
                    affected_url=url,
                    evidence=f"Verification failed: {verification_error} | SANs: {', '.join(san_entries) or 'none'}",
                    remediation="Issue and install a certificate whose Subject Alternative Name (SAN) explicitly covers this hostname.",
                    confidence="Confirmed",
                    scanner_module=MODULE_NAME,
                    references=[],
                    evidence_key="tls:cert:hostname_mismatch",
                )
            )
        elif not is_self_signed and "expired" not in err_lower:
            findings.append(
                RawFinding(
                    vulnerability_name="Untrusted or Incomplete TLS Certificate Chain",
                    category="Cryptographic Failures",
                    severity="Medium",
                    description="The TLS certificate chain could not be validated against the system trust store.",
                    technical_explanation=f"{meta_summary}\nVerification error: {verification_error}",
                    why_it_matters="Missing intermediate certificates or untrusted issuers cause TLS clients and APIs to fail validation.",
                    potential_impact="Clients may fail to connect or disable verification, exposing traffic to interception.",
                    affected_url=url,
                    evidence=f"TLS verification error: {verification_error}",
                    remediation="Serve the complete certificate chain (leaf + intermediate CA certificates) from a trusted CA.",
                    confidence="Firm",
                    scanner_module=MODULE_NAME,
                    references=[],
                    evidence_key="tls:cert:chain_invalid",
                )
            )

    # 4. Weak public key length
    pub_key = cert.public_key()
    if isinstance(pub_key, rsa.RSAPublicKey) and pub_key.key_size < 2048:
        findings.append(
            RawFinding(
                vulnerability_name="Weak RSA Certificate Key Size",
                category="Cryptographic Failures",
                severity="Medium",
                description=f"The TLS certificate uses an RSA key of {pub_key.key_size} bits (< 2048 bits recommended).",
                technical_explanation=f"RSA key size: {pub_key.key_size} bits. Modern baselines require at least 2048-bit RSA or 256-bit ECDSA.",
                why_it_matters="Keys below 2048 bits offer insufficient resistance against modern factoring capabilities.",
                potential_impact="Weakened long-term confidentiality and authenticity of TLS connections.",
                affected_url=url,
                evidence=f"RSA key size: {pub_key.key_size} bits",
                remediation="Reissue the certificate with at least a 2048-bit (preferably 3072/4096-bit) RSA key or P-256 ECDSA key.",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[],
                evidence_key="tls:key:weak_rsa",
            )
        )
    elif isinstance(pub_key, ec.EllipticCurvePublicKey) and pub_key.key_size < 256:
        findings.append(
            RawFinding(
                vulnerability_name="Weak ECDSA Certificate Key Size",
                category="Cryptographic Failures",
                severity="Medium",
                description=f"The TLS certificate uses an ECDSA key of {pub_key.key_size} bits (< 256 bits).",
                technical_explanation=f"ECDSA key size: {pub_key.key_size} bits.",
                why_it_matters="Small elliptic curve parameters weaken cryptographic assurance.",
                potential_impact="Reduced TLS cryptographic strength.",
                affected_url=url,
                evidence=f"ECDSA key size: {pub_key.key_size} bits",
                remediation="Reissue the certificate using prime256v1 (P-256) or secp384r1 (P-384).",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[],
                evidence_key="tls:key:weak_ec",
            )
        )

    # 5. Weak signature algorithm (MD5 / SHA-1)
    sig_alg = cert.signature_hash_algorithm.name.lower() if cert.signature_hash_algorithm else ""
    if sig_alg in ("md5", "sha1"):
        findings.append(
            RawFinding(
                vulnerability_name=f"Weak Certificate Signature Algorithm ({sig_alg.upper()})",
                category="Cryptographic Failures",
                severity="High" if sig_alg == "md5" else "Medium",
                description=f"The certificate is signed using deprecated hash algorithm {sig_alg.upper()}.",
                technical_explanation=f"Observed signature hash: {sig_alg.upper()}. Expected: SHA-256 or stronger.",
                why_it_matters="MD5 and SHA-1 are vulnerable to collision attacks that undermine certificate integrity.",
                potential_impact="Deprecated cryptographic guarantee; rejected by modern browsers.",
                affected_url=url,
                evidence=f"signature_hash_algorithm={sig_alg}",
                remediation="Reissue the certificate signed with SHA-256 or SHA-384.",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[],
                evidence_key=f"tls:sig:{sig_alg}",
            )
        )

    # 6. Weak negotiated TLS version
    if tls_version in _WEAK_PROTOCOLS:
        findings.append(
            RawFinding(
                vulnerability_name=f"Deprecated TLS Protocol Negotiated ({tls_version})",
                category="Cryptographic Failures",
                severity="High",
                cvss_score=6.5,
                cvss_vector="CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
                description=f"The connection negotiated deprecated protocol {tls_version}.",
                technical_explanation=f"Negotiated protocol: {tls_version} | Cipher: {cipher_name or 'unknown'}",
                why_it_matters="TLS 1.0 and 1.1 are deprecated by RFC 8996 due to known cryptographic weaknesses.",
                potential_impact="Exposure to downgrade attacks and weak cipher suites.",
                affected_url=url,
                evidence=f"Negotiated TLS version: {tls_version}",
                remediation="Disable SSLv3, TLS 1.0, and TLS 1.1 on the server and enable only TLS 1.2 and TLS 1.3.",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[
                    {"title": "RFC 8996: Deprecating TLS 1.0 and TLS 1.1", "url": "https://datatracker.ietf.org/doc/html/rfc8996"}
                ],
                evidence_key=f"tls:protocol:{tls_version}",
            )
        )

    return findings


def _probe_legacy_protocol(
    connect_ip: str, hostname: str, port: int, version: ssl.TLSVersion, timeout: float
) -> bool:
    """Safely check whether the server accepts a deprecated TLS version (1.0 or 1.1)."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = version
        ctx.maximum_version = version
        with socket.create_connection((connect_ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                return ssock.version() is not None
    except Exception:
        return False


def _inspect_tls_sync(
    connect_ip: str, hostname: str, port: int, url: str, timeout: float
) -> Tuple[List[RawFinding], Dict[str, object]]:
    """Run strict TLS handshake first; classify cert issues vs network errors."""
    meta: Dict[str, object] = {}
    verification_error: Optional[str] = None
    cert_der: Optional[bytes] = None
    tls_version: Optional[str] = None
    cipher_name: Optional[str] = None

    # Primary strict verified handshake (normal scanning policy).
    strict_ctx = ssl.create_default_context()
    strict_ctx.check_hostname = True
    strict_ctx.verify_mode = ssl.CERT_REQUIRED

    try:
        with socket.create_connection((connect_ip, port), timeout=timeout) as sock:
            with strict_ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert_der = ssock.getpeercert(binary_form=True)
                tls_version = ssock.version()
                cipher_tuple = ssock.cipher()
                cipher_name = cipher_tuple[0] if cipher_tuple else None
    except ssl.SSLCertVerificationError as exc:
        verification_error = str(exc)
        # Strictly diagnostic inspection of the failing certificate metadata ONLY
        # (never transmits HTTP requests or credentials).
        diag_ctx = ssl.create_default_context()
        diag_ctx.check_hostname = False
        diag_ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((connect_ip, port), timeout=timeout) as sock:
                with diag_ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert_der = ssock.getpeercert(binary_form=True)
                    tls_version = ssock.version()
                    cipher_tuple = ssock.cipher()
                    cipher_name = cipher_tuple[0] if cipher_tuple else None
        except Exception:
            pass
    except (socket.timeout, ConnectionRefusedError, OSError) as exc:
        raise RuntimeError(f"Connection error during TLS handshake: {exc}") from exc

    findings: List[RawFinding] = []
    if cert_der:
        findings.extend(
            analyze_certificate(
                url=url,
                hostname=hostname,
                cert_der=cert_der,
                tls_version=tls_version,
                cipher_name=cipher_name,
                verification_error=verification_error,
            )
        )
        meta["tls_version"] = tls_version
        meta["cipher"] = cipher_name
        meta["certificate_verified"] = verification_error is None
    elif verification_error:
        findings.append(
            RawFinding(
                vulnerability_name="TLS/SSL Certificate Verification Failed",
                category="Cryptographic Failures",
                severity="High",
                description="Strict TLS verification failed and the certificate could not be parsed for further diagnostics.",
                technical_explanation=f"Verification error: {verification_error}",
                why_it_matters="Failed TLS verification prevents clients from confirming server authenticity.",
                potential_impact="Risk of man-in-the-middle interception if verification is bypassed.",
                affected_url=url,
                evidence=verification_error,
                remediation="Inspect the server certificate, chain, hostname SANs, and expiry dates.",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[],
                evidence_key="tls:verification:failed",
            )
        )

    # Probe deprecated TLS 1.0 and 1.1 support where OpenSSL allows it
    for label, proto_enum in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        if _probe_legacy_protocol(connect_ip, hostname, port, proto_enum, min(timeout, 4.0)):
            findings.append(
                RawFinding(
                    vulnerability_name=f"Server Accepts Deprecated Protocol ({label})",
                    category="Cryptographic Failures",
                    severity="Medium",
                    description=f"The HTTPS endpoint still accepts legacy {label} connections.",
                    technical_explanation=f"A handshake attempting only {label} succeeded against {hostname}:{port}.",
                    why_it_matters="Supporting TLS 1.0/1.1 violates modern security baselines (PCI DSS, NIST, RFC 8996).",
                    potential_impact="Legacy clients and downgrade attempts may negotiate weaker cryptography.",
                    affected_url=url,
                    evidence=f"Legacy handshake accepted {label} on {hostname}:{port}",
                    remediation="Disable TLS 1.0 and TLS 1.1 in server/load-balancer TLS configuration; allow only TLS 1.2 and TLS 1.3.",
                    confidence="Confirmed",
                    scanner_module=MODULE_NAME,
                    references=[
                        {"title": "RFC 8996: Deprecating TLS 1.0 and TLS 1.1", "url": "https://datatracker.ietf.org/doc/html/rfc8996"}
                    ],
                    evidence_key=f"tls:legacy_accepted:{label}",
                )
            )

    return findings, meta


async def run(context: ScanContext) -> ModuleResult:
    """Execute TLS/SSL Analysis module."""
    started = time.monotonic()
    if context.is_cancelled():
        return ModuleResult(module=MODULE_NAME, label=MODULE_LABEL, status="cancelled")

    target_url = context.initial_final_url or context.normalized_url
    parsed = urlsplit(target_url)
    if parsed.scheme.lower() != "https":
        duration = int((time.monotonic() - started) * 1000)
        findings = [
            RawFinding(
                vulnerability_name="Unencrypted HTTP Target (No TLS/SSL)",
                category="Cryptographic Failures",
                severity="Medium" if context.scan_mode == "public" else "Informational",
                description="The assessed endpoint uses unencrypted HTTP rather than HTTPS/TLS.",
                technical_explanation=(
                    f"Target URL scheme is 'http://' ({target_url}). "
                    "Traffic transmitted over plain HTTP lacks confidentiality and integrity."
                ),
                why_it_matters="Any data submitted over HTTP (credentials, session cookies, API responses) can be read or modified in transit.",
                potential_impact="Eavesdropping, session hijacking, and content injection on untrusted networks.",
                affected_url=target_url,
                evidence=f"Scheme observed: http ({target_url})",
                remediation="Enable HTTPS with a valid TLS 1.2/1.3 certificate and redirect all HTTP requests to HTTPS.",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[
                    {
                        "title": "OWASP Transport Layer Security Cheat Sheet",
                        "url": "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
                    }
                ],
                evidence_key="tls:scheme:http",
            )
        ]
        return ModuleResult(
            module=MODULE_NAME,
            label=MODULE_LABEL,
            status="completed",
            findings=findings,
            message="Target uses HTTP; recorded cleartext transport finding.",
            duration_ms=duration,
        )

    hostname = parsed.hostname or ""
    port = parsed.port or 443
    connect_ip = context.pinned_ips[0] if context.pinned_ips else hostname

    try:
        findings, meta = await asyncio.to_thread(
            _inspect_tls_sync, connect_ip, hostname, port, target_url, 8.0
        )
        duration = int((time.monotonic() - started) * 1000)
        return ModuleResult(
            module=MODULE_NAME,
            label=MODULE_LABEL,
            status="completed",
            findings=findings,
            message=f"Completed TLS inspection ({meta.get('tls_version', 'unknown')}); found {len(findings)} issue(s).",
            duration_ms=duration,
            metadata=meta,
        )
    except Exception as exc:
        duration = int((time.monotonic() - started) * 1000)
        return ModuleResult(
            module=MODULE_NAME,
            label=MODULE_LABEL,
            status="failed",
            error=str(exc),
            message="TLS inspection failed due to a connection or handshake error.",
            duration_ms=duration,
        )
