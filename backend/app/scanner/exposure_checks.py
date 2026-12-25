"""Module F: Information Disclosure & Exposure Checks.

Performs passive inspection of the initial HTTP response and a small, curated set of
safe, bounded GET probes (reading at most 2 KiB for signature confirmation only).
NEVER downloads arbitrary files or stores sensitive file contents in findings.
"""

from __future__ import annotations

import re
import time
from typing import Callable, List, Optional, Tuple
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from app.scanner.base import ModuleResult, RawFinding, ScanContext

MODULE_NAME = "exposure"
MODULE_LABEL = "Information Disclosure & Exposure"

_BANNER_HEADERS = (
    ("Server", "Server Version/Banner Disclosure"),
    ("X-Powered-By", "Technology Stack Disclosure (X-Powered-By)"),
    ("X-AspNet-Version", "ASP.NET Version Disclosure"),
    ("X-AspNetMvc-Version", "ASP.NET MVC Version Disclosure"),
    ("X-Generator", "Generator Header Disclosure"),
    ("X-Runtime", "Application Runtime Timing Disclosure"),
)

_DIR_LISTING_PATTERNS = [
    re.compile(r"<title>\s*Index of\s*/", re.IGNORECASE),
    re.compile(r"<h1>\s*Index of\s*/", re.IGNORECASE),
    re.compile(r"\[To Parent Directory\]", re.IGNORECASE),
]

_VERSION_RE = re.compile(r"\d+\.\d+")


def _is_git_head(body: str) -> bool:
    stripped = body.lstrip()
    return stripped.startswith("ref: refs/") or bool(re.fullmatch(r"[0-9a-f]{40}\s*", stripped))


def _is_env_signature(body: str) -> bool:
    # Match strictly on multiple KEY=VALUE lines without copying any values.
    matches = re.findall(r"^(?:APP_KEY|DB_PASSWORD|DB_HOST|SECRET_KEY|DATABASE_URL|AWS_ACCESS_KEY_ID|JWT_SECRET)\s*=", body, re.MULTILINE)
    return len(matches) >= 1


def _is_server_status(body: str) -> bool:
    return "Apache Server Status" in body or "Server Version:" in body


def _is_robots_txt(body: str) -> bool:
    return bool(re.search(r"(?im)^(user-agent|disallow|allow|sitemap)\s*:", body))


def _is_security_txt(body: str) -> bool:
    return bool(re.search(r"(?im)^(contact|policy|expires|encryption)\s*:", body))


# Small, curated, bounded exposure probes. (path, label, severity, cvss, matcher, remediation, store_note)
_EXPOSURE_PROBES: List[
    Tuple[str, str, str, Optional[float], Callable[[str], bool], str, str]
] = [
    (
        ".git/HEAD",
        "Exposed Git Repository Metadata (.git/HEAD)",
        "High",
        7.5,
        _is_git_head,
        "Block HTTP access to .git directories in web server configuration and remove VCS metadata from web roots.",
        "Confirmed Git HEAD marker pattern (content omitted for safety).",
    ),
    (
        ".env",
        "Exposed Environment Configuration File (.env)",
        "Critical",
        9.1,
        _is_env_signature,
        "Immediately remove .env from the web root, block dotfiles at the web server level, and rotate all secrets previously stored inside it.",
        "Confirmed environment variable key signature(s) present (values NOT read or stored).",
    ),
    (
        "server-status",
        "Exposed Apache Server Status Endpoint",
        "Medium",
        None,
        _is_server_status,
        "Restrict access to /server-status to localhost/internal monitoring networks or disable mod_status in production.",
        "Confirmed server-status diagnostic page signature.",
    ),
    (
        "robots.txt",
        "Robots.txt File Detected (Review Disallowed Paths)",
        "Informational",
        None,
        _is_robots_txt,
        "Review robots.txt to ensure it does not advertise sensitive admin or internal endpoints; protect those endpoints with authentication instead of relying on robots.txt.",
        "Standard robots.txt directives detected.",
    ),
    (
        ".well-known/security.txt",
        "Security.txt Disclosure Policy Present",
        "Informational",
        None,
        _is_security_txt,
        "Positive finding: keep security.txt contact details and Expires timestamp up to date.",
        "Valid security.txt fields detected.",
    ),
]


def analyze_response_disclosures(
    url: str,
    headers: List[tuple[str, str]],
    body: str,
) -> List[RawFinding]:
    """Inspect headers and HTML body for banners, framework info, and directory listings."""
    findings: List[RawFinding] = []
    lower_headers = {}
    for k, v in headers:
        lower_headers.setdefault(k.lower(), []).append(v.strip())

    # 1. Server & technology banners
    for header_name, title in _BANNER_HEADERS:
        values = lower_headers.get(header_name.lower(), [])
        if not values:
            continue
        combined = ", ".join(values)
        has_version = bool(_VERSION_RE.search(combined))
        severity = "Low" if has_version and header_name in ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version") else "Informational"
        findings.append(
            RawFinding(
                vulnerability_name=f"{title}" + (" (Version Exposed)" if has_version else ""),
                category="Information Disclosure",
                severity=severity,
                description=(
                    f"The response includes the '{header_name}' header, revealing "
                    "server software or technology stack details"
                    + (" including version numbers." if has_version else ".")
                ),
                technical_explanation=f"Header observed: {header_name}: {combined}",
                why_it_matters="Detailed technology and version banners reduce reconnaissance effort for attackers researching known CVEs.",
                potential_impact="Facilitates targeted fingerprinting and exploitation research against specific versions.",
                affected_url=url,
                evidence=f"{header_name}: {combined}",
                remediation=f"Remove or suppress the '{header_name}' response header (or strip version numbers) in your web server or framework configuration.",
                confidence="Confirmed",
                scanner_module=MODULE_NAME,
                references=[
                    {
                        "title": "OWASP WSTG - Fingerprint Web Server",
                        "url": "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server",
                    }
                ],
                evidence_key=f"disclosure:header:{header_name.lower()}",
            )
        )

    # 2. HTML meta generator tag
    if body and "<meta" in body.lower():
        try:
            soup = BeautifulSoup(body[:65536], "html.parser")
            meta_gen = soup.find("meta", attrs={"name": re.compile("^generator$", re.IGNORECASE)})
            if meta_gen and meta_gen.get("content"):
                content = str(meta_gen["content"]).strip()[:120]
                findings.append(
                    RawFinding(
                        vulnerability_name="HTML Generator Meta Tag Discloses Framework",
                        category="Information Disclosure",
                        severity="Informational",
                        description="The HTML document exposes a <meta name='generator'> tag identifying the CMS or framework.",
                        technical_explanation=f"Meta generator content: {content}",
                        why_it_matters="Revealing CMS/framework details simplifies automated fingerprinting.",
                        potential_impact="Minor reconnaissance aid.",
                        affected_url=url,
                        evidence=f'<meta name="generator" content="{content}">',
                        remediation="Remove or suppress the generator meta tag if not required.",
                        confidence="Confirmed",
                        scanner_module=MODULE_NAME,
                        references=[],
                        evidence_key="disclosure:meta_generator",
                    )
                )
        except Exception:
            pass

    # 3. Directory listing detection
    if body:
        for pattern in _DIR_LISTING_PATTERNS:
            if pattern.search(body[:32768]):
                findings.append(
                    RawFinding(
                        vulnerability_name="Directory Listing Enabled",
                        category="Information Disclosure",
                        severity="Medium",
                        description="The response appears to render an automated directory index listing server files.",
                        technical_explanation=f"Matched directory listing signature: {pattern.pattern}",
                        why_it_matters="Directory listings allow anonymous visitors to browse files, backups, or internal assets that were never meant to be discoverable.",
                        potential_impact="Exposure of unintended files, backup archives, or internal application structure.",
                        affected_url=url,
                        evidence=f"Signature matched in HTML response: {pattern.pattern}",
                        remediation="Disable directory indexing (e.g., 'autoindex off' in Nginx or 'Options -Indexes' in Apache).",
                        confidence="Firm",
                        scanner_module=MODULE_NAME,
                        references=[
                            {
                                "title": "CWE-548: Exposure of Information Through Directory Listing",
                                "url": "https://cwe.mitre.org/data/definitions/548.html",
                            }
                        ],
                        evidence_key="disclosure:directory_listing",
                    )
                )
                break

    return findings


async def run(context: ScanContext) -> ModuleResult:
    """Execute Information Disclosure & Exposure Checks module."""
    started = time.monotonic()
    findings: List[RawFinding] = []
    probes_run = 0

    try:
        if context.is_cancelled():
            return ModuleResult(module=MODULE_NAME, label=MODULE_LABEL, status="cancelled")

        if context.initial_response_headers is None:
            resp = await context.http_client.request("GET", context.normalized_url)
            context.initial_response_status = resp.status_code
            context.initial_response_headers = resp.headers
            context.initial_response_body = resp.body
            context.initial_final_url = resp.url

        base_url = context.initial_final_url or context.normalized_url
        findings.extend(
            analyze_response_disclosures(
                base_url,
                context.initial_response_headers or [],
                context.initial_response_body or "",
            )
        )

        # Normalize base to origin root for well-known exposure paths
        root_url = base_url if base_url.endswith("/") else base_url + "/"
        max_probes = min(len(_EXPOSURE_PROBES), max(1, context.max_urls - 2))

        for path, label, severity, cvss, matcher, remediation, note in _EXPOSURE_PROBES[:max_probes]:
            if context.is_cancelled():
                return ModuleResult(
                    module=MODULE_NAME,
                    label=MODULE_LABEL,
                    status="cancelled",
                    findings=findings,
                )

            probe_url = urljoin(root_url, path)
            probes_run += 1
            try:
                resp = await context.http_client.request(
                    "GET",
                    probe_url,
                    follow_redirects=False,
                    max_bytes=2048,
                    same_origin_only=True,
                )
            except Exception:
                continue

            # Ignore SPA catch-all HTML responses when looking for dotfiles/text files
            content_type = (resp.get_header("Content-Type") or "").lower()
            if resp.status_code != 200:
                continue
            if path in (".env", ".git/HEAD", "robots.txt", ".well-known/security.txt") and "text/html" in content_type:
                continue

            if matcher(resp.body):
                cvss_vec = None
                if cvss == 9.1:
                    cvss_vec = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:H/SI:N/SA:N"
                elif cvss == 7.5:
                    cvss_vec = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"

                # For robots.txt/security.txt provide helpful context; NEVER copy .env or .git contents.
                safe_evidence = (
                    f"HTTP {resp.status_code} ({content_type or 'unknown content-type'}). {note}"
                )
                findings.append(
                    RawFinding(
                        vulnerability_name=label,
                        category="Information Disclosure" if severity in ("Informational", "Low") else "Sensitive Data Exposure",
                        severity=severity,
                        cvss_score=cvss,
                        cvss_vector=cvss_vec,
                        description=f"The path '/{path}' responded with HTTP 200 and matched the expected signature.",
                        technical_explanation=(
                            f"Probe URL: {resp.url}\n"
                            f"Response status: {resp.status_code}\n"
                            f"Content-Type: {content_type or 'not set'}\n"
                            "Note: VulnScope reads only up to 2 KiB for signature verification and never stores file contents."
                        ),
                        why_it_matters=(
                            "Publicly accessible metadata or configuration files can leak credentials, source code history, or internal architecture."
                            if severity in ("Critical", "High", "Medium")
                            else "Standard well-known file detected during passive reconnaissance."
                        ),
                        potential_impact=(
                            "Severe credential compromise or source code disclosure."
                            if severity in ("Critical", "High")
                            else "Operational insight or informational metadata."
                        ),
                        affected_url=resp.url,
                        evidence=safe_evidence,
                        remediation=remediation,
                        confidence="Confirmed",
                        scanner_module=MODULE_NAME,
                        references=[
                            {
                                "title": "OWASP WSTG - Configuration & Deployment Management",
                                "url": "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/",
                            }
                        ],
                        evidence_key=f"exposure:path:{path.lower()}",
                    )
                )

        duration = int((time.monotonic() - started) * 1000)
        return ModuleResult(
            module=MODULE_NAME,
            label=MODULE_LABEL,
            status="completed",
            findings=findings,
            message=f"Inspected response banners and ran {probes_run} safe exposure probe(s); found {len(findings)} item(s).",
            duration_ms=duration,
            metadata={"probes_run": probes_run},
        )
    except Exception as exc:
        duration = int((time.monotonic() - started) * 1000)
        return ModuleResult(
            module=MODULE_NAME,
            label=MODULE_LABEL,
            status="failed",
            findings=findings,
            error=str(exc),
            message="Exposure checks encountered an error.",
            duration_ms=duration,
        )
