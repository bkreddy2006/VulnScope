"""Module D: CORS Configuration Analysis.

Performs controlled, non-destructive GET requests with synthetic Origin headers:
- Arbitrary external origin (https://audit-origin.invalid)
- Null origin ("null")

Checks for:
- Arbitrary origin reflection (with and without Access-Control-Allow-Credentials)
- Null origin reflection (with and without credentials)
- Wildcard '*' origin (accurately noting it is NOT automatically exploitable without credentials)
- Missing 'Vary: Origin' when reflecting dynamic origins
"""

from __future__ import annotations

import time
from typing import List, Optional

from app.scanner.base import ModuleResult, RawFinding, ScanContext

MODULE_NAME = "cors"
MODULE_LABEL = "CORS Configuration Analysis"

_TEST_ARBITRARY_ORIGIN = "https://audit-origin.invalid"
_TEST_NULL_ORIGIN = "null"


def _get_header(headers: List[tuple[str, str]], name: str) -> Optional[str]:
    target = name.lower()
    for k, v in headers:
        if k.lower() == target:
            return v.strip()
    return None


def analyze_cors_response(
    url: str,
    sent_origin: str,
    headers: List[tuple[str, str]],
) -> List[RawFinding]:
    """Analyze CORS headers returned in response to a specific synthetic Origin."""
    findings: List[RawFinding] = []
    acao = _get_header(headers, "Access-Control-Allow-Origin")
    if not acao:
        return findings

    acac = (_get_header(headers, "Access-Control-Allow-Credentials") or "").lower() == "true"
    vary = (_get_header(headers, "Vary") or "").lower()

    evidence = (
        f"Sent Origin: {sent_origin} | "
        f"Access-Control-Allow-Origin: {acao} | "
        f"Access-Control-Allow-Credentials: {'true' if acac else 'false/absent'} | "
        f"Vary: {vary or 'absent'}"
    )

    if acao == "*":
        if acac:
            findings.append(
                RawFinding(
                    vulnerability_name="Conflicting Wildcard CORS With Credentials Enabled",
                    category="CORS Misconfiguration",
                    severity="Low",
                    description=(
                        "The response returns Access-Control-Allow-Origin: * alongside "
                        "Access-Control-Allow-Credentials: true. Browsers reject this combination "
                        "per the Fetch spec, but it indicates a misconfigured CORS policy."
                    ),
                    technical_explanation=evidence,
                    why_it_matters="Broken CORS policies often lead developers to replace '*' with naive origin reflection, which introduces a serious vulnerability.",
                    potential_impact="No direct credentialed read via '*' in compliant browsers, but elevated risk of future unsafe fixes or functional breakage.",
                    affected_url=url,
                    evidence=evidence,
                    remediation="Replace the wildcard with an explicit allowlist of trusted origins when credentials are required.",
                    confidence="Confirmed",
                    scanner_module=MODULE_NAME,
                    references=[
                        {
                            "title": "OWASP HTML5 Security Cheat Sheet (CORS)",
                            "url": "https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#cross-origin-resource-sharing",
                        }
                    ],
                    evidence_key="cors:wildcard_with_credentials",
                )
            )
        else:
            findings.append(
                RawFinding(
                    vulnerability_name="Permissive Wildcard CORS Header (Access-Control-Allow-Origin: *)",
                    category="CORS Misconfiguration",
                    severity="Informational",
                    description=(
                        "The response allows any origin to read its body via Access-Control-Allow-Origin: * "
                        "(without credentials). This is NOT automatically exploitable for public resources, "
                        "but should be reviewed if the endpoint serves private or internal data."
                    ),
                    technical_explanation=evidence,
                    why_it_matters="While browsers block credentialed reads with '*', unauthenticated internal or sensitive API responses would be readable from any website.",
                    potential_impact="Potentially unintended cross-origin read access only if non-public data is returned without authentication.",
                    affected_url=url,
                    evidence=evidence,
                    remediation="Confirm this endpoint is intentionally public. If it serves sensitive data, restrict Access-Control-Allow-Origin to an explicit origin allowlist.",
                    confidence="Confirmed",
                    scanner_module=MODULE_NAME,
                    references=[
                        {
                            "title": "MDN CORS",
                            "url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
                        }
                    ],
                    evidence_key="cors:wildcard",
                )
            )
    elif acao == sent_origin:
        if sent_origin == _TEST_NULL_ORIGIN:
            if acac:
                findings.append(
                    RawFinding(
                        vulnerability_name="CORS Trusts 'null' Origin With Credentials",
                        category="CORS Misconfiguration",
                        severity="High",
                        cvss_score=7.5,
                        cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
                        description=(
                            "The server allows Origin: null and enables Access-Control-Allow-Credentials: true. "
                            "Sandboxed iframes and local contexts can emit Origin: null."
                        ),
                        technical_explanation=evidence,
                        why_it_matters="Any site can create a sandboxed iframe (<iframe sandbox='allow-scripts'>) that sends Origin: null and potentially read authenticated responses.",
                        potential_impact="Cross-origin theft of authenticated data or CSRF-like read access when victims visit an attacker-controlled page.",
                        affected_url=url,
                        evidence=evidence,
                        remediation="Never allowlist 'null' in CORS configuration alongside credentials. Validate against an exact list of trusted HTTPS origins.",
                        confidence="Confirmed",
                        scanner_module=MODULE_NAME,
                        references=[
                            {
                                "title": "PortSwigger CORS Vulnerabilities",
                                "url": "https://portswigger.net/web-security/cors",
                            }
                        ],
                        evidence_key="cors:null_with_credentials",
                    )
                )
            else:
                findings.append(
                    RawFinding(
                        vulnerability_name="CORS Allows 'null' Origin (Without Credentials)",
                        category="CORS Misconfiguration",
                        severity="Low",
                        description="The server returned Access-Control-Allow-Origin: null without Access-Control-Allow-Credentials: true.",
                        technical_explanation=evidence,
                        why_it_matters="Allowing 'null' is overly broad and can expose responses if credentials are later enabled or if the endpoint relies on IP-based access.",
                        potential_impact="Low direct impact without credentials unless the endpoint contains sensitive unauthenticated content.",
                        affected_url=url,
                        evidence=evidence,
                        remediation="Remove 'null' from allowed CORS origins and rely on explicit trusted origins.",
                        confidence="Confirmed",
                        scanner_module=MODULE_NAME,
                        references=[],
                        evidence_key="cors:null_no_credentials",
                    )
                )
        else:
            if acac:
                findings.append(
                    RawFinding(
                        vulnerability_name="CORS Arbitrary Origin Reflection With Credentials",
                        category="CORS Misconfiguration",
                        severity="High",
                        cvss_score=8.1,
                        cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
                        description=(
                            "The server dynamically reflects an arbitrary untrusted Origin header into "
                            "Access-Control-Allow-Origin while setting Access-Control-Allow-Credentials: true."
                        ),
                        technical_explanation=evidence,
                        why_it_matters="This effectively disables the browser's Same-Origin Policy for authenticated requests, allowing any malicious website to read private user data if a victim visits it while logged in.",
                        potential_impact="Unauthorized cross-origin reading of authenticated API responses, account details, or tokens.",
                        affected_url=url,
                        evidence=evidence,
                        remediation="Do not reflect the request Origin header blindly. Compare it against a strict, server-side allowlist of exact trusted origins and add 'Vary: Origin'.",
                        confidence="Confirmed",
                        scanner_module=MODULE_NAME,
                        references=[
                            {
                                "title": "PortSwigger CORS Vulnerabilities",
                                "url": "https://portswigger.net/web-security/cors",
                            }
                        ],
                        evidence_key="cors:arbitrary_reflection_credentials",
                    )
                )
            else:
                findings.append(
                    RawFinding(
                        vulnerability_name="CORS Arbitrary Origin Reflection (Without Credentials)",
                        category="CORS Misconfiguration",
                        severity="Low",
                        description="The server reflects an arbitrary untrusted Origin header into Access-Control-Allow-Origin without setting Access-Control-Allow-Credentials: true.",
                        technical_explanation=evidence,
                        why_it_matters="While browser cookies are not attached without credentials, arbitrary reflection indicates missing allowlist validation and risks future exposure if credentials are enabled.",
                        potential_impact="Cross-origin reads of unauthenticated responses; risk escalates if credentials or network-restricted resources are exposed.",
                        affected_url=url,
                        evidence=evidence,
                        remediation="Replace dynamic reflection with an explicit allowlist of trusted origins and include 'Vary: Origin'.",
                        confidence="Confirmed",
                        scanner_module=MODULE_NAME,
                        references=[],
                        evidence_key="cors:arbitrary_reflection",
                    )
                )

        if "origin" not in vary:
            findings.append(
                RawFinding(
                    vulnerability_name="Dynamic CORS Response Missing 'Vary: Origin' Header",
                    category="CORS Misconfiguration",
                    severity="Informational",
                    description="The server varies Access-Control-Allow-Origin based on the request Origin but omits 'Vary: Origin'.",
                    technical_explanation=evidence,
                    why_it_matters="Shared proxies or CDNs may cache a response tailored to one Origin and serve it to another, causing unexpected behavior or cross-origin leakage.",
                    potential_impact="Inconsistent caching behavior across origins.",
                    affected_url=url,
                    evidence=evidence,
                    remediation="Include 'Vary: Origin' whenever Access-Control-Allow-Origin is dynamically generated.",
                    confidence="Firm",
                    scanner_module=MODULE_NAME,
                    references=[],
                    evidence_key="cors:missing_vary_origin",
                )
            )

    return findings


async def run(context: ScanContext) -> ModuleResult:
    """Execute CORS Configuration Analysis module."""
    started = time.monotonic()
    findings: List[RawFinding] = []
    target_url = context.initial_final_url or context.normalized_url

    try:
        for test_origin in (_TEST_ARBITRARY_ORIGIN, _TEST_NULL_ORIGIN):
            if context.is_cancelled():
                return ModuleResult(
                    module=MODULE_NAME,
                    label=MODULE_LABEL,
                    status="cancelled",
                    findings=findings,
                )
            resp = await context.http_client.request(
                "GET",
                target_url,
                headers={"Origin": test_origin},
                read_body=False,
            )
            findings.extend(analyze_cors_response(resp.url, test_origin, resp.headers))

        duration = int((time.monotonic() - started) * 1000)
        return ModuleResult(
            module=MODULE_NAME,
            label=MODULE_LABEL,
            status="completed",
            findings=findings,
            message=f"Tested 2 safe Origin probes; found {len(findings)} CORS observation(s).",
            duration_ms=duration,
        )
    except Exception as exc:
        duration = int((time.monotonic() - started) * 1000)
        return ModuleResult(
            module=MODULE_NAME,
            label=MODULE_LABEL,
            status="failed",
            findings=findings,
            error=str(exc),
            message="CORS analysis encountered an error.",
            duration_ms=duration,
        )
