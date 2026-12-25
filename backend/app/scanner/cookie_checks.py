"""Module C: Cookie Security Analysis.

Inspects Set-Cookie response headers for:
- HttpOnly flag (especially on session/auth cookies)
- Secure flag (on HTTPS endpoints)
- SameSite attribute (Strict / Lax / None)
- Expiration / lifetime heuristics for session cookies

PRIVACY GUARANTEE:
Actual cookie values are NEVER stored in findings, evidence, or logs.
"""

from __future__ import annotations

import email.utils
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional
from urllib.parse import urlsplit

from app.scanner.base import ModuleResult, RawFinding, ScanContext

MODULE_NAME = "cookies"
MODULE_LABEL = "Cookie Security Analysis"

_SESSION_NAME_HINTS = (
    "session",
    "sess",
    "sid",
    "phpsessid",
    "jsessionid",
    "asp.net_sessionid",
    "connect.sid",
    "auth",
    "token",
    "jwt",
    "access_token",
    "refresh_token",
    "id_token",
    "csrf",
    "xsrf",
)


def parse_set_cookie_metadata(raw_header: str) -> Optional[Dict[str, object]]:
    """Parse a Set-Cookie header into metadata ONLY — discards the actual value."""
    parts = [p.strip() for p in raw_header.split(";") if p.strip()]
    if not parts or "=" not in parts[0]:
        return None

    name, _value_discarded = parts[0].split("=", 1)
    cookie_name = name.strip()
    if not cookie_name:
        return None

    attrs: Dict[str, object] = {
        "name": cookie_name,
        "http_only": False,
        "secure": False,
        "same_site": None,
        "path": None,
        "domain": None,
        "max_age": None,
        "expires": None,
    }

    for part in parts[1:]:
        if "=" in part:
            k, v = part.split("=", 1)
            key = k.strip().lower()
            val = v.strip()
        else:
            key = part.strip().lower()
            val = ""

        if key == "httponly":
            attrs["http_only"] = True
        elif key == "secure":
            attrs["secure"] = True
        elif key == "samesite":
            attrs["same_site"] = val.capitalize() if val else ""
        elif key == "path":
            attrs["path"] = val
        elif key == "domain":
            attrs["domain"] = val
        elif key == "max-age":
            try:
                attrs["max_age"] = int(val)
            except ValueError:
                attrs["max_age"] = None
        elif key == "expires":
            attrs["expires"] = val

    return attrs


def _looks_like_session_cookie(name: str) -> bool:
    name_l = name.lower()
    return any(hint in name_l for hint in _SESSION_NAME_HINTS)


def _format_attr_summary(meta: Dict[str, object]) -> str:
    """Format cookie attributes without exposing the cookie value."""
    flags = [f"Name={meta['name']}"]
    flags.append(f"HttpOnly={'Yes' if meta['http_only'] else 'No'}")
    flags.append(f"Secure={'Yes' if meta['secure'] else 'No'}")
    flags.append(f"SameSite={meta['same_site'] or 'Not Set'}")
    if meta.get("domain"):
        flags.append(f"Domain={meta['domain']}")
    if meta.get("path"):
        flags.append(f"Path={meta['path']}")
    if meta.get("max_age") is not None:
        flags.append(f"Max-Age={meta['max_age']}")
    return "; ".join(flags) + " (cookie value redacted)"


def analyze_cookies(url: str, headers: List[tuple[str, str]]) -> List[RawFinding]:
    """Inspect all Set-Cookie headers for missing security flags."""
    findings: List[RawFinding] = []
    is_https = urlsplit(url).scheme.lower() == "https"
    raw_cookies = [v for k, v in headers if k.lower() == "set-cookie"]

    for raw in raw_cookies:
        meta = parse_set_cookie_metadata(raw)
        if not meta:
            continue

        cookie_name = str(meta["name"])
        is_session = _looks_like_session_cookie(cookie_name)
        is_csrf = "csrf" in cookie_name.lower() or "xsrf" in cookie_name.lower()
        summary = _format_attr_summary(meta)

        # 1. Missing HttpOnly (skip CSRF double-submit cookies intentionally read by JS)
        if not meta["http_only"] and not is_csrf:
            findings.append(
                RawFinding(
                    vulnerability_name=f"Cookie Missing HttpOnly Flag ({cookie_name})",
                    category="Session Management",
                    severity="Medium" if is_session else "Low",
                    description=(
                        f"The cookie '{cookie_name}' is set without the HttpOnly attribute, "
                        "making it accessible to client-side JavaScript via document.cookie."
                    ),
                    technical_explanation=f"Observed attributes: {summary}\nCookie classification: {'Likely session/auth cookie' if is_session else 'General cookie'}",
                    why_it_matters="If an XSS vulnerability occurs, JavaScript can read cookies lacking HttpOnly and exfiltrate them to an attacker.",
                    potential_impact="Session hijacking or theft of cookie data following an XSS flaw." if is_session else "Exposure of cookie metadata to client-side scripts during XSS.",
                    affected_url=url,
                    evidence=summary,
                    remediation="Set the HttpOnly attribute on cookies that do not need to be read by browser JavaScript, especially authentication and session cookies.",
                    confidence="Confirmed",
                    scanner_module=MODULE_NAME,
                    references=[
                        {
                            "title": "OWASP Session Management Cheat Sheet",
                            "url": "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
                        }
                    ],
                    evidence_key=f"cookie:{cookie_name.lower()}:httponly",
                )
            )

        # 2. Missing Secure flag on HTTPS
        if is_https and not meta["secure"]:
            findings.append(
                RawFinding(
                    vulnerability_name=f"Cookie Missing Secure Flag Over HTTPS ({cookie_name})",
                    category="Session Management",
                    severity="Medium" if is_session else "Low",
                    description=f"The cookie '{cookie_name}' was issued over HTTPS without the Secure attribute.",
                    technical_explanation=f"Observed attributes: {summary}",
                    why_it_matters="Without the Secure flag, browsers may transmit the cookie over plain HTTP if the user navigates to an unencrypted endpoint on the same domain.",
                    potential_impact="Interception of the cookie on hostile networks via HTTP downgrade or mixed requests.",
                    affected_url=url,
                    evidence=summary,
                    remediation="Add the Secure attribute to all cookies issued over HTTPS (and consider using the __Host- prefix for session cookies).",
                    confidence="Confirmed",
                    scanner_module=MODULE_NAME,
                    references=[
                        {
                            "title": "MDN Set-Cookie",
                            "url": "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie",
                        }
                    ],
                    evidence_key=f"cookie:{cookie_name.lower()}:secure",
                )
            )

        # 3. SameSite attribute checks
        same_site = str(meta["same_site"]).lower() if meta["same_site"] else ""
        if not same_site:
            findings.append(
                RawFinding(
                    vulnerability_name=f"Cookie Missing SameSite Attribute ({cookie_name})",
                    category="Session Management",
                    severity="Low",
                    description=f"The cookie '{cookie_name}' does not specify a SameSite attribute.",
                    technical_explanation=f"Observed attributes: {summary}\nNote: Modern browsers default to Lax, but explicit configuration ensures consistent cross-browser protection.",
                    why_it_matters="SameSite controls whether cookies are attached to cross-site requests, acting as an important defense-in-depth mitigation against CSRF.",
                    potential_impact="Reliance on browser defaults; potential CSRF exposure in older or non-standard clients.",
                    affected_url=url,
                    evidence=summary,
                    remediation="Explicitly set SameSite=Lax or SameSite=Strict on session and state-sensitive cookies.",
                    confidence="Confirmed",
                    scanner_module=MODULE_NAME,
                    references=[
                        {
                            "title": "OWASP SameSite Cookie Defense",
                            "url": "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
                        }
                    ],
                    evidence_key=f"cookie:{cookie_name.lower()}:samesite_missing",
                )
            )
        elif same_site == "none" and not meta["secure"]:
            findings.append(
                RawFinding(
                    vulnerability_name=f"Insecure SameSite=None Cookie Without Secure Flag ({cookie_name})",
                    category="Session Management",
                    severity="Medium",
                    description=f"The cookie '{cookie_name}' uses SameSite=None without the Secure attribute.",
                    technical_explanation=f"Observed attributes: {summary}",
                    why_it_matters="SameSite=None allows cross-site cookie transmission and requires Secure in modern browsers; without Secure it risks rejection or insecure transport.",
                    potential_impact="Increased CSRF exposure and potential cleartext leakage.",
                    affected_url=url,
                    evidence=summary,
                    remediation="Add the Secure attribute when SameSite=None is strictly required, or change to SameSite=Lax/Strict.",
                    confidence="Confirmed",
                    scanner_module=MODULE_NAME,
                    references=[],
                    evidence_key=f"cookie:{cookie_name.lower()}:samesite_none_insecure",
                )
            )
        elif same_site == "none" and is_session:
            findings.append(
                RawFinding(
                    vulnerability_name=f"Session Cookie Configured With SameSite=None ({cookie_name})",
                    category="Session Management",
                    severity="Informational",
                    description=f"Likely session cookie '{cookie_name}' explicitly allows cross-site transmission via SameSite=None.",
                    technical_explanation=f"Observed attributes: {summary}",
                    why_it_matters="Cross-site session cookies increase the importance of strong CSRF tokens and Origin/Referer validation.",
                    potential_impact="Higher CSRF risk if state-changing endpoints lack dedicated anti-CSRF protections.",
                    affected_url=url,
                    evidence=summary,
                    remediation="Use SameSite=Lax or SameSite=Strict unless cross-site embedding is required; ensure anti-CSRF tokens protect state-changing actions.",
                    confidence="Firm",
                    scanner_module=MODULE_NAME,
                    references=[],
                    evidence_key=f"cookie:{cookie_name.lower()}:samesite_none_session",
                )
            )

        # 4. Excessive session cookie lifetime (> 30 days)
        if is_session:
            lifetime_seconds: Optional[int] = None
            if isinstance(meta.get("max_age"), int):
                lifetime_seconds = meta["max_age"]
            elif meta.get("expires"):
                try:
                    exp_dt = email.utils.parsedate_to_datetime(str(meta["expires"]))
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                    lifetime_seconds = int((exp_dt - datetime.now(timezone.utc)).total_seconds())
                except Exception:
                    lifetime_seconds = None

            if lifetime_seconds is not None and lifetime_seconds > 30 * 86400:
                days = lifetime_seconds // 86400
                findings.append(
                    RawFinding(
                        vulnerability_name=f"Long-Lived Session Cookie ({cookie_name})",
                        category="Session Management",
                        severity="Low",
                        description=f"Likely session cookie '{cookie_name}' has a lifetime of approximately {days} day(s).",
                        technical_explanation=f"Observed attributes: {summary}",
                        why_it_matters="Persistent session cookies extend the window during which a stolen or forgotten session remains valid.",
                        potential_impact="Prolonged session hijacking exposure on shared or compromised devices.",
                        affected_url=url,
                        evidence=summary,
                        remediation="Prefer session-scoped cookies or short expiration windows with server-side idle/absolute timeouts and rotation on privilege change.",
                        confidence="Firm",
                        scanner_module=MODULE_NAME,
                        references=[],
                        evidence_key=f"cookie:{cookie_name.lower()}:long_lifetime",
                    )
                )

    return findings


async def run(context: ScanContext) -> ModuleResult:
    """Execute Cookie Security Analysis module."""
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
        headers = context.initial_response_headers or []
        cookie_count = sum(1 for k, _ in headers if k.lower() == "set-cookie")
        findings = analyze_cookies(target_url, headers)
        duration = int((time.monotonic() - started) * 1000)
        return ModuleResult(
            module=MODULE_NAME,
            label=MODULE_LABEL,
            status="completed",
            findings=findings,
            message=f"Inspected {cookie_count} Set-Cookie header(s) (values redacted); found {len(findings)} issue(s).",
            duration_ms=duration,
            metadata={"cookies_inspected": cookie_count},
        )
    except Exception as exc:
        duration = int((time.monotonic() - started) * 1000)
        return ModuleResult(
            module=MODULE_NAME,
            label=MODULE_LABEL,
            status="failed",
            error=str(exc),
            message="Failed to inspect cookies.",
            duration_ms=duration,
        )
