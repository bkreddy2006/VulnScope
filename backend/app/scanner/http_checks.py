"""Module A: HTTP Security Header Analysis.

Checks:
1. Content-Security-Policy (CSP)
2. Strict-Transport-Security (HSTS)
3. X-Content-Type-Options
4. X-Frame-Options
5. Referrer-Policy
6. Permissions-Policy

Detects missing, weak, insecure, or invalid header configurations with
calibrated severities (missing headers are never blindly rated High).
"""

from __future__ import annotations

import re
import time
from typing import Dict, List
from urllib.parse import urlsplit

from app.scanner.base import ModuleResult, RawFinding, ScanContext

MODULE_NAME = "http_headers"
MODULE_LABEL = "HTTP Security Headers"

_VALID_REFERRER_POLICIES = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
}

_RECOMMENDED_REFERRER_POLICIES = {
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}


def _header_values(headers: List[tuple[str, str]], name: str) -> List[str]:
    target = name.lower()
    return [v.strip() for k, v in headers if k.lower() == target]


def analyze_headers(url: str, headers: List[tuple[str, str]]) -> List[RawFinding]:
    """Analyze HTTP response headers for missing, weak, or invalid security headers."""
    findings: List[RawFinding] = []
    parsed = urlsplit(url)
    is_https = parsed.scheme.lower() == "https"

    # 1. Content-Security-Policy
    csp_values = _header_values(headers, "Content-Security-Policy")
    if not csp_values:
        findings.append(
            RawFinding(
                vulnerability_name="Missing Content-Security-Policy (CSP) Header",
                category="Security Misconfiguration",
                severity="Medium",
                description=(
                    "The HTTP response does not include a Content-Security-Policy header. "
                    "CSP is a defense-in-depth control that restricts which scripts, styles, "
                    "frames, and remote origins the browser may load or execute."
                ),
                technical_explanation=(
                    "Header checked: Content-Security-Policy\n"
                    "Observed value: (not present)\n"
                    "Expected configuration: A restrictive policy such as "
                    "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
                ),
                why_it_matters=(
                    "Without CSP, if an injection flaw such as Cross-Site Scripting (XSS) exists "
                    "anywhere in the application, the browser has no policy blocking inline script "
                    "execution or data exfiltration to external domains."
                ),
                potential_impact=(
                    "Increases the potential blast radius of XSS, clickjacking, and untrusted "
                    "third-party script injection."
                ),
                affected_url=url,
                evidence="Header 'Content-Security-Policy' was absent from the HTTP response.",
                remediation=(
                    "Deploy a Content-Security-Policy header tailored to your application. "
                    "Start with Content-Security-Policy-Report-Only to verify compatibility, "
                    "avoid 'unsafe-inline' and 'unsafe-eval', and include object-src 'none' "
                    "and frame-ancestors 'self' (or 'none')."
                ),
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[
                    {
                        "title": "OWASP Content Security Policy Cheat Sheet",
                        "url": "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
                    },
                    {
                        "title": "MDN Content-Security-Policy",
                        "url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy",
                    },
                ],
                evidence_key="header:csp:missing",
            )
        )
    else:
        csp = "; ".join(csp_values)
        csp_lower = csp.lower()
        weaknesses: List[str] = []
        if "'unsafe-inline'" in csp_lower:
            weaknesses.append("contains 'unsafe-inline' which weakens script/style XSS protection")
        if "'unsafe-eval'" in csp_lower:
            weaknesses.append("contains 'unsafe-eval' which permits dynamic code evaluation")
        if re.search(r"default-src[^;]*\*", csp_lower):
            weaknesses.append("uses wildcard '*' in default-src")
        if re.search(r"script-src[^;]*(\*|https:|http:)", csp_lower):
            weaknesses.append("uses overly permissive wildcard or scheme-only source in script-src")
        if "object-src" not in csp_lower and "default-src" not in csp_lower:
            weaknesses.append("omits both object-src and default-src fallback directives")
        if "frame-ancestors" not in csp_lower:
            weaknesses.append("omits frame-ancestors directive for modern clickjacking defense")

        if weaknesses:
            severity = "Medium" if any(
                w in ("contains 'unsafe-inline'", "contains 'unsafe-eval'") or "unsafe" in w or "wildcard" in w
                for w in weaknesses
            ) else "Low"
            findings.append(
                RawFinding(
                    vulnerability_name="Weak Content-Security-Policy (CSP) Configuration",
                    category="Security Misconfiguration",
                    severity=severity,
                    description=(
                        "A Content-Security-Policy header is present, but its directives are "
                        "overly permissive or incomplete, reducing its effectiveness."
                    ),
                    technical_explanation=(
                        "Header checked: Content-Security-Policy\n"
                        f"Observed value: {csp}\n"
                        "Expected configuration: Restrictive directives using nonces/hashes "
                        "without 'unsafe-inline', 'unsafe-eval', or wildcard script sources.\n"
                        "Detected issues: " + "; ".join(weaknesses)
                    ),
                    why_it_matters=(
                        "Weak CSP directives such as 'unsafe-inline' or wildcards allow attackers "
                        "to bypass CSP during an XSS attack, neutralizing a key defense layer."
                    ),
                    potential_impact="Reduced mitigation against XSS, script injection, and framing attacks.",
                    affected_url=url,
                    evidence=f"Content-Security-Policy: {csp} | Issues: {'; '.join(weaknesses)}",
                    remediation=(
                        "Tighten CSP directives: replace 'unsafe-inline' with cryptographic nonces "
                        "or hashes, remove 'unsafe-eval', restrict script-src/default-src to explicit "
                        "trusted origins, and add object-src 'none' and frame-ancestors 'self'."
                    ),
                    confidence="Confirmed",
                    scanner_module=MODULE_NAME,
                    references=[
                        {
                            "title": "Google CSP Evaluator",
                            "url": "https://csp-evaluator.withgoogle.com/",
                        }
                    ],
                    evidence_key="header:csp:weak",
                )
            )

    # 2. Strict-Transport-Security (HSTS)
    hsts_values = _header_values(headers, "Strict-Transport-Security")
    if is_https:
        if not hsts_values:
            findings.append(
                RawFinding(
                    vulnerability_name="Missing Strict-Transport-Security (HSTS) Header",
                    category="Security Misconfiguration",
                    severity="Medium",
                    description=(
                        "The HTTPS response omits the Strict-Transport-Security header. "
                        "Without HSTS, browsers may initially connect over plain HTTP before redirecting."
                    ),
                    technical_explanation=(
                        "Header checked: Strict-Transport-Security\n"
                        "Observed value: (not present)\n"
                        "Expected configuration: max-age=31536000; includeSubDomains"
                    ),
                    why_it_matters=(
                        "HSTS prevents SSL-stripping downgrade attacks and protects users from "
                        "accidentally accessing the site over unencrypted HTTP."
                    ),
                    potential_impact=(
                        "On hostile networks, an attacker could intercept the initial unencrypted "
                        "HTTP request prior to redirect and attempt downgrade or cookie leakage."
                    ),
                    affected_url=url,
                    evidence="Header 'Strict-Transport-Security' was absent on HTTPS response.",
                    remediation=(
                        "Enable HSTS on HTTPS responses: "
                        "Strict-Transport-Security: max-age=31536000; includeSubDomains. "
                        "Consider adding 'preload' once all subdomains reliably support HTTPS."
                    ),
                    confidence="Confirmed",
                    scanner_module=MODULE_NAME,
                    references=[
                        {
                            "title": "OWASP HTTP Strict Transport Security Cheat Sheet",
                            "url": "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html",
                        }
                    ],
                    evidence_key="header:hsts:missing",
                )
            )
        else:
            hsts = hsts_values[0]
            max_age_match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
            if not max_age_match:
                findings.append(
                    RawFinding(
                        vulnerability_name="Invalid Strict-Transport-Security (HSTS) Header",
                        category="Security Misconfiguration",
                        severity="Low",
                        description="The HSTS header lacks a valid numeric max-age directive and will be ignored by browsers.",
                        technical_explanation=(
                            f"Observed value: {hsts}\n"
                            "Expected configuration: max-age=31536000; includeSubDomains"
                        ),
                        why_it_matters="Browsers ignore malformed HSTS headers, leaving no downgrade protection.",
                        potential_impact="No effective HSTS enforcement despite header presence.",
                        affected_url=url,
                        evidence=f"Strict-Transport-Security: {hsts}",
                        remediation="Fix the header syntax to include a valid max-age (e.g., max-age=31536000; includeSubDomains).",
                        confidence="Confirmed",
                        scanner_module=MODULE_NAME,
                        references=[],
                        evidence_key="header:hsts:invalid",
                    )
                )
            else:
                max_age = int(max_age_match.group(1))
                if max_age < 15768000:  # < 6 months
                    findings.append(
                        RawFinding(
                            vulnerability_name="Weak Strict-Transport-Security (HSTS) max-age",
                            category="Security Misconfiguration",
                            severity="Low",
                            description=f"The HSTS max-age value ({max_age} seconds) is shorter than the recommended minimum of 1 year (31536000 seconds).",
                            technical_explanation=(
                                f"Observed value: {hsts}\n"
                                "Expected configuration: max-age>=31536000; includeSubDomains"
                            ),
                            why_it_matters="Short max-age windows expire quickly, reducing long-term HTTPS pinning protection.",
                            potential_impact="Returning visitors may connect over unencrypted HTTP once the short window lapses.",
                            affected_url=url,
                            evidence=f"Strict-Transport-Security: {hsts} (max-age={max_age})",
                            remediation="Increase max-age to at least 31536000 (1 year) and add includeSubDomains if appropriate.",
                            confidence="Confirmed",
                            scanner_module=MODULE_NAME,
                            references=[],
                            evidence_key="header:hsts:short_max_age",
                        )
                    )
    elif hsts_values:
        findings.append(
            RawFinding(
                vulnerability_name="HSTS Header Sent Over Unencrypted HTTP",
                category="Security Misconfiguration",
                severity="Informational",
                description="Strict-Transport-Security was returned over plain HTTP, where browsers ignore it per RFC 6797.",
                technical_explanation=f"Observed over HTTP: Strict-Transport-Security: {hsts_values[0]}",
                why_it_matters="HSTS only takes effect when delivered over a trusted HTTPS connection.",
                potential_impact="No HSTS protection is applied by browsers from an HTTP response.",
                affected_url=url,
                evidence=f"HTTP response included Strict-Transport-Security: {hsts_values[0]}",
                remediation="Redirect all HTTP traffic to HTTPS and emit the HSTS header only on HTTPS responses.",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[],
                evidence_key="header:hsts:over_http",
            )
        )

    # 3. X-Content-Type-Options
    xcto_values = _header_values(headers, "X-Content-Type-Options")
    if not xcto_values:
        findings.append(
            RawFinding(
                vulnerability_name="Missing X-Content-Type-Options Header",
                category="Security Misconfiguration",
                severity="Low",
                description="The response does not set X-Content-Type-Options: nosniff.",
                technical_explanation=(
                    "Header checked: X-Content-Type-Options\n"
                    "Observed value: (not present)\n"
                    "Expected configuration: nosniff"
                ),
                why_it_matters="Allows browsers to MIME-sniff responses and potentially interpret non-script content as executable scripts or stylesheets.",
                potential_impact="Can turn benign user-uploaded or reflected files into MIME-confusion XSS vectors in older/certain browser contexts.",
                affected_url=url,
                evidence="Header 'X-Content-Type-Options' was absent.",
                remediation="Add 'X-Content-Type-Options: nosniff' to all HTTP responses and ensure accurate Content-Type headers.",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[
                    {
                        "title": "MDN X-Content-Type-Options",
                        "url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
                    }
                ],
                evidence_key="header:xcto:missing",
            )
        )
    elif xcto_values[0].lower() != "nosniff":
        findings.append(
            RawFinding(
                vulnerability_name="Invalid X-Content-Type-Options Header Value",
                category="Security Misconfiguration",
                severity="Low",
                description=f"X-Content-Type-Options is set to '{xcto_values[0]}', which is not the valid directive 'nosniff'.",
                technical_explanation=f"Observed value: {xcto_values[0]}\nExpected configuration: nosniff",
                why_it_matters="Only the exact value 'nosniff' disables MIME sniffing.",
                potential_impact="MIME-sniffing protection is not active.",
                affected_url=url,
                evidence=f"X-Content-Type-Options: {xcto_values[0]}",
                remediation="Set the header value to exactly 'nosniff'.",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[],
                evidence_key="header:xcto:invalid",
            )
        )

    # 4. X-Frame-Options
    xfo_values = _header_values(headers, "X-Frame-Options")
    has_frame_ancestors = any("frame-ancestors" in v.lower() for v in csp_values)
    if not xfo_values and not has_frame_ancestors:
        findings.append(
            RawFinding(
                vulnerability_name="Missing Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)",
                category="Security Misconfiguration",
                severity="Low",
                description=(
                    "Neither X-Frame-Options nor CSP frame-ancestors is configured, "
                    "allowing the page to be embedded inside third-party iframes."
                ),
                technical_explanation=(
                    "Headers checked: X-Frame-Options, Content-Security-Policy (frame-ancestors)\n"
                    "Observed value: neither present\n"
                    "Expected configuration: X-Frame-Options: DENY (or SAMEORIGIN) and/or CSP frame-ancestors 'none' (or 'self')"
                ),
                why_it_matters="Without framing restrictions, attackers can overlay transparent iframes to trick authenticated users into unintended clicks.",
                potential_impact="Clickjacking (UI redressing) attacks against sensitive user actions.",
                affected_url=url,
                evidence="Both X-Frame-Options and CSP frame-ancestors were absent.",
                remediation="Set CSP frame-ancestors 'self' (or 'none') and include X-Frame-Options: SAMEORIGIN (or DENY) for legacy browser support.",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[
                    {
                        "title": "OWASP Clickjacking Defense Cheat Sheet",
                        "url": "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
                    }
                ],
                evidence_key="header:xfo:missing",
            )
        )
    elif xfo_values:
        val = xfo_values[0].upper()
        if val not in ("DENY", "SAMEORIGIN") and not val.startswith("ALLOW-FROM"):
            findings.append(
                RawFinding(
                    vulnerability_name="Invalid X-Frame-Options Header Value",
                    category="Security Misconfiguration",
                    severity="Low",
                    description=f"X-Frame-Options contains an unrecognized value ('{xfo_values[0]}').",
                    technical_explanation=f"Observed value: {xfo_values[0]}\nExpected configuration: DENY or SAMEORIGIN",
                    why_it_matters="Unrecognized values may be ignored by browsers, leaving framing unprotected.",
                    potential_impact="Potential clickjacking exposure.",
                    affected_url=url,
                    evidence=f"X-Frame-Options: {xfo_values[0]}",
                    remediation="Set X-Frame-Options to DENY or SAMEORIGIN, and prefer CSP frame-ancestors.",
                    confidence="Confirmed",
                    scanner_module=MODULE_NAME,
                    references=[],
                    evidence_key="header:xfo:invalid",
                )
            )

    # 5. Referrer-Policy
    rp_values = _header_values(headers, "Referrer-Policy")
    if not rp_values:
        findings.append(
            RawFinding(
                vulnerability_name="Missing Referrer-Policy Header",
                category="Security Misconfiguration",
                severity="Informational",
                description="The HTTP response omits a Referrer-Policy header.",
                technical_explanation=(
                    "Header checked: Referrer-Policy\n"
                    "Observed value: (not present)\n"
                    "Expected configuration: strict-origin-when-cross-origin or no-referrer"
                ),
                why_it_matters="Controlling Referer headers prevents sensitive URL paths, identifiers, or query parameters from leaking to third-party sites.",
                potential_impact="Possible leakage of internal URL paths or query parameters to external origins.",
                affected_url=url,
                evidence="Header 'Referrer-Policy' was absent.",
                remediation="Set 'Referrer-Policy: strict-origin-when-cross-origin' (or 'no-referrer' for high-sensitivity pages).",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[
                    {
                        "title": "MDN Referrer-Policy",
                        "url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",
                    }
                ],
                evidence_key="header:referrer_policy:missing",
            )
        )
    else:
        tokens = [t.strip().lower() for t in rp_values[0].split(",") if t.strip()]
        effective = tokens[-1] if tokens else ""
        if effective == "unsafe-url":
            findings.append(
                RawFinding(
                    vulnerability_name="Insecure Referrer-Policy (unsafe-url)",
                    category="Security Misconfiguration",
                    severity="Low",
                    description="Referrer-Policy is set to 'unsafe-url', which sends full URLs including query parameters to every destination including HTTP.",
                    technical_explanation=f"Observed value: {rp_values[0]}\nExpected configuration: strict-origin-when-cross-origin or no-referrer",
                    why_it_matters="Full URLs may contain session IDs, reset tokens, or sensitive search terms.",
                    potential_impact="Exposure of sensitive URL query data to third-party sites and passive network observers.",
                    affected_url=url,
                    evidence=f"Referrer-Policy: {rp_values[0]}",
                    remediation="Change Referrer-Policy to 'strict-origin-when-cross-origin', 'same-origin', or 'no-referrer'.",
                    confidence="Confirmed",
                    scanner_module=MODULE_NAME,
                    references=[],
                    evidence_key="header:referrer_policy:unsafe",
                )
            )
        elif effective not in _VALID_REFERRER_POLICIES or effective not in _RECOMMENDED_REFERRER_POLICIES:
            findings.append(
                RawFinding(
                    vulnerability_name="Weak or Invalid Referrer-Policy Header",
                    category="Security Misconfiguration",
                    severity="Informational",
                    description=f"Referrer-Policy value '{rp_values[0]}' is either invalid or less restrictive than recommended.",
                    technical_explanation=f"Observed value: {rp_values[0]}\nExpected configuration: strict-origin-when-cross-origin",
                    why_it_matters="Using a stricter standard policy consistently limits unintended referrer disclosure.",
                    potential_impact="Minor risk of referrer metadata exposure across origins.",
                    affected_url=url,
                    evidence=f"Referrer-Policy: {rp_values[0]}",
                    remediation="Use 'strict-origin-when-cross-origin' or 'no-referrer'.",
                    confidence="Confirmed",
                    scanner_module=MODULE_NAME,
                    references=[],
                    evidence_key="header:referrer_policy:weak",
                )
            )

    # 6. Permissions-Policy
    pp_values = _header_values(headers, "Permissions-Policy")
    if not pp_values:
        findings.append(
            RawFinding(
                vulnerability_name="Missing Permissions-Policy Header",
                category="Security Misconfiguration",
                severity="Informational",
                description="The response does not define a Permissions-Policy header to restrict browser APIs (camera, microphone, geolocation, etc.).",
                technical_explanation=(
                    "Header checked: Permissions-Policy\n"
                    "Observed value: (not present)\n"
                    "Expected configuration: geolocation=(), microphone=(), camera=(), payment=()"
                ),
                why_it_matters="Explicitly disabling unused browser features follows the principle of least privilege and reduces risk from third-party scripts or iframes.",
                potential_impact="Embedded content or injected scripts could request browser hardware/sensor permissions if not restricted.",
                affected_url=url,
                evidence="Header 'Permissions-Policy' was absent.",
                remediation="Add a Permissions-Policy header disabling unused browser capabilities, e.g. 'Permissions-Policy: geolocation=(), microphone=(), camera=()'.",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[
                    {
                        "title": "MDN Permissions-Policy",
                        "url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
                    }
                ],
                evidence_key="header:permissions_policy:missing",
            )
        )

    return findings


async def run(context: ScanContext) -> ModuleResult:
    """Execute HTTP Security Header Analysis module."""
    started = time.monotonic()
    try:
        if context.is_cancelled():
            return ModuleResult(module=MODULE_NAME, label=MODULE_LABEL, status="cancelled")

        if context.initial_response_headers is None:
            resp = await context.http_client.request("GET", context.normalized_url)
            context.initial_response_status = resp.status_code
            context.initial_response_headers = resp.headers
            context.initial_response_body = resp.body
            context.initial_final_url = resp.url

        target_url = context.initial_final_url or context.normalized_url
        findings = analyze_headers(target_url, context.initial_response_headers or [])
        duration = int((time.monotonic() - started) * 1000)
        return ModuleResult(
            module=MODULE_NAME,
            label=MODULE_LABEL,
            status="completed",
            findings=findings,
            message=f"Evaluated 6 HTTP security headers; found {len(findings)} issue(s).",
            duration_ms=duration,
        )
    except Exception as exc:
        duration = int((time.monotonic() - started) * 1000)
        return ModuleResult(
            module=MODULE_NAME,
            label=MODULE_LABEL,
            status="failed",
            error=str(exc),
            message="Failed to complete HTTP security header checks.",
            duration_ms=duration,
        )
