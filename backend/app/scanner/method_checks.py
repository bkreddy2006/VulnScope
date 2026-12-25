"""Module E: Safe HTTP Method Analysis.

Uses safe, non-destructive OPTIONS and HEAD requests to enumerate advertised methods.
Never sends destructive PUT, POST, PATCH, or DELETE requests.
Does NOT claim an HTTP method is vulnerable solely because it appears in an Allow header.
"""

from __future__ import annotations

import time
from typing import List, Set

from app.scanner.base import ModuleResult, RawFinding, ScanContext

MODULE_NAME = "http_methods"
MODULE_LABEL = "HTTP Method Analysis"

_TRACKED_METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "DELETE", "PATCH", "TRACE")
_WRITE_OR_ADMIN_METHODS = {"PUT", "DELETE", "PATCH"}


def _parse_allow_header(headers: List[tuple[str, str]], header_name: str) -> Set[str]:
    methods: Set[str] = set()
    target = header_name.lower()
    for k, v in headers:
        if k.lower() == target:
            for item in v.split(","):
                cleaned = item.strip().upper()
                if cleaned:
                    methods.add(cleaned)
    return methods


def analyze_methods(
    url: str,
    options_status: int,
    options_headers: List[tuple[str, str]],
    trace_status: int | None = None,
    trace_reflected: bool = False,
) -> List[RawFinding]:
    """Produce accurate, non-alarmist findings for advertised/enabled HTTP methods."""
    findings: List[RawFinding] = []
    allow_methods = _parse_allow_header(options_headers, "Allow")
    cors_methods = _parse_allow_header(options_headers, "Access-Control-Allow-Methods")
    discovered = sorted((allow_methods | cors_methods) & set(_TRACKED_METHODS))

    if discovered:
        evidence_parts = [f"OPTIONS status: {options_status}"]
        if allow_methods:
            evidence_parts.append(f"Allow: {', '.join(sorted(allow_methods))}")
        if cors_methods:
            evidence_parts.append(f"Access-Control-Allow-Methods: {', '.join(sorted(cors_methods))}")
        findings.append(
            RawFinding(
                vulnerability_name="Advertised HTTP Methods Enumeration",
                category="Information Disclosure",
                severity="Informational",
                description=(
                    f"The server advertises the following HTTP methods: {', '.join(discovered)}. "
                    "Advertised methods are NOT automatically vulnerable; they simply map the "
                    "endpoint's supported surface and should be verified against authorization rules."
                ),
                technical_explanation=(
                    "Methods inspected via safe OPTIONS request only. "
                    "VulnScope intentionally does not send destructive PUT, POST, PATCH, or DELETE requests."
                ),
                why_it_matters="Documenting supported methods helps reviewers confirm that only intended verbs are permitted on each endpoint.",
                potential_impact="Informational only unless state-changing methods lack proper authentication or authorization.",
                affected_url=url,
                evidence=" | ".join(evidence_parts),
                remediation="Review web server and route configuration to disable unused HTTP methods where practical, and enforce authorization on all state-changing routes.",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[
                    {
                        "title": "OWASP WSTG - Test HTTP Methods",
                        "url": "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods",
                    }
                ],
                evidence_key="methods:enumerated",
            )
        )

    write_methods = sorted(set(discovered) & _WRITE_OR_ADMIN_METHODS)
    if write_methods:
        findings.append(
            RawFinding(
                vulnerability_name=f"State-Changing HTTP Methods Advertised ({', '.join(write_methods)})",
                category="Security Misconfiguration",
                severity="Informational",
                description=(
                    f"The OPTIONS response advertises {', '.join(write_methods)}. "
                    "Because VulnScope only uses non-destructive checks, it did NOT test whether "
                    "these methods allow unauthorized modification."
                ),
                technical_explanation=(
                    f"Advertised methods: {', '.join(write_methods)}. "
                    "On REST APIs these verbs are often legitimate and expected."
                ),
                why_it_matters="If state-changing methods are unintentionally enabled on static directories or unauthenticated endpoints, unauthorized modification could occur.",
                potential_impact="Depends entirely on server-side authentication, authorization, and WebDAV configuration.",
                affected_url=url,
                evidence=f"OPTIONS advertised: {', '.join(write_methods)} (not destructively invoked)",
                remediation="Verify manually in an authorized test environment that PUT, PATCH, and DELETE require proper authentication and authorization, and disable WebDAV if unused.",
                confidence="Tentative",
                scanner_module=MODULE_NAME,
                references=[],
                evidence_key="methods:write_advertised",
            )
        )

    # TRACE method check (non-destructive)
    if trace_reflected:
        findings.append(
            RawFinding(
                vulnerability_name="HTTP TRACE Method Enabled With Request Reflection",
                category="Security Misconfiguration",
                severity="Low",
                description="The server responded 200 OK to an HTTP TRACE request and reflected the benign probe header back in the response body.",
                technical_explanation=f"TRACE request returned status {trace_status} and echoed the safe diagnostic header (X-VulnScope-Trace-Check).",
                why_it_matters="While modern browsers restrict TRACE in JavaScript, enabled TRACE increases unnecessary attack surface and can assist debugging/proxy header disclosure.",
                potential_impact="Potential exposure of proxy-added request headers or legacy Cross-Site Tracing (XST) risk in older clients.",
                affected_url=url,
                evidence=f"TRACE status={trace_status}; diagnostic probe header echoed in response.",
                remediation="Disable the HTTP TRACE method at the web server or reverse proxy (e.g., 'TraceEnable Off' in Apache).",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[
                    {
                        "title": "OWASP Cross Site Tracing",
                        "url": "https://owasp.org/www-community/attacks/Cross_Site_Tracing",
                    }
                ],
                evidence_key="methods:trace_reflected",
            )
        )
    elif "TRACE" in allow_methods:
        findings.append(
            RawFinding(
                vulnerability_name="HTTP TRACE Method Advertised in Allow Header",
                category="Security Misconfiguration",
                severity="Low",
                description="The Allow header lists TRACE, which is typically unnecessary in production applications.",
                technical_explanation="Observed 'TRACE' in the OPTIONS Allow response header.",
                why_it_matters="TRACE is a diagnostic verb that can expose headers added by intermediate proxies.",
                potential_impact="Low; mainly unnecessary attack surface and potential header reflection.",
                affected_url=url,
                evidence=f"Allow: {', '.join(sorted(allow_methods))}",
                remediation="Disable HTTP TRACE on the web server/load balancer.",
                confidence="Firm",
                scanner_module=MODULE_NAME,
                references=[],
                evidence_key="methods:trace_advertised",
            )
        )

    return findings


async def run(context: ScanContext) -> ModuleResult:
    """Execute safe HTTP Method Analysis module."""
    started = time.monotonic()
    target_url = context.initial_final_url or context.normalized_url

    try:
        if context.is_cancelled():
            return ModuleResult(module=MODULE_NAME, label=MODULE_LABEL, status="cancelled")

        opt_resp = await context.http_client.request("OPTIONS", target_url, read_body=False)

        trace_status = None
        trace_reflected = False
        allow_header = opt_resp.get_header("Allow") or ""
        # Only issue a harmless TRACE probe (no cookies/auth headers) if OPTIONS didn't reject everything
        if not context.is_cancelled() and ("TRACE" in allow_header.upper() or opt_resp.status_code in (200, 204)):
            try:
                marker = "vulnscope-safe-trace-probe"
                trace_resp = await context.http_client.request(
                    "TRACE",
                    target_url,
                    headers={"X-VulnScope-Trace-Check": marker},
                    follow_redirects=False,
                    max_bytes=4096,
                )
                trace_status = trace_resp.status_code
                if trace_resp.status_code == 200 and marker in trace_resp.body:
                    trace_reflected = True
            except Exception:
                # Proxies/servers often drop TRACE connections; do not fail module.
                pass

        findings = analyze_methods(
            url=opt_resp.url,
            options_status=opt_resp.status_code,
            options_headers=opt_resp.headers,
            trace_status=trace_status,
            trace_reflected=trace_reflected,
        )
        duration = int((time.monotonic() - started) * 1000)
        return ModuleResult(
            module=MODULE_NAME,
            label=MODULE_LABEL,
            status="completed",
            findings=findings,
            message=f"Inspected HTTP methods via safe OPTIONS/TRACE checks; recorded {len(findings)} observation(s).",
            duration_ms=duration,
        )
    except Exception as exc:
        duration = int((time.monotonic() - started) * 1000)
        return ModuleResult(
            module=MODULE_NAME,
            label=MODULE_LABEL,
            status="failed",
            error=str(exc),
            message="HTTP method analysis failed.",
            duration_ms=duration,
        )
