"""Core VulnScope Scanning Engine orchestrator.

Executes independent scanner modules sequentially with:
- Scope validation and SSRF protection before any network request
- Real-time module progress reporting via callback
- Cooperative cancellation checks before and during module execution
- Per-module timeout and error isolation (one failure never crashes the scan)
- Finding normalization, evidence sanitization, and deduplication

Extension architecture:
Future controlled active checks (e.g., canary XSS validation in local lab mode,
JavaScript endpoint discovery, dependency vulnerability checks) can be registered
in MODULE_REGISTRY behind explicit opt-in flags and scope gates. They remain
disabled and unimplemented in the initial release.
"""

from __future__ import annotations

import asyncio
import time
from typing import Awaitable, Callable, Dict, List, Optional, Tuple

import httpx

from app.config import Settings, get_settings
from app.scanner import (
    cookie_checks,
    cors_checks,
    exposure_checks,
    http_checks,
    method_checks,
    tls_checks,
    zap_integration,
)
from app.scanner.base import ModuleResult, RawFinding, ScanContext
from app.scanner.finding_normalizer import normalize_and_deduplicate
from app.scanner.scope import SafeHTTPClient, ScopeValidator, ValidatedTarget
from app.utils.logger import get_logger

logger = get_logger("engine")

ModuleRunner = Callable[[ScanContext], Awaitable[ModuleResult]]

MODULE_REGISTRY: Dict[str, Tuple[str, ModuleRunner]] = {
    "http_headers": (http_checks.MODULE_LABEL, http_checks.run),
    "tls": (tls_checks.MODULE_LABEL, tls_checks.run),
    "cookies": (cookie_checks.MODULE_LABEL, cookie_checks.run),
    "cors": (cors_checks.MODULE_LABEL, cors_checks.run),
    "http_methods": (method_checks.MODULE_LABEL, method_checks.run),
    "exposure": (exposure_checks.MODULE_LABEL, exposure_checks.run),
    "zap_baseline": (zap_integration.MODULE_LABEL, zap_integration.run),
}

DEFAULT_MODULES = list(MODULE_REGISTRY.keys())

ProgressCallback = Callable[
    [int, Optional[str], Dict[str, Dict[str, object]], List[Tuple[str, RawFinding]]],
    None,
]


class ScanEngine:
    """Orchestrates authorized passive/safe vulnerability assessment modules."""

    def __init__(
        self,
        settings: Optional[Settings] = None,
        scope_validator: Optional[ScopeValidator] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.scope_validator = scope_validator or ScopeValidator(self.settings)
        self._transport = transport

    async def execute_scan(
        self,
        target_url: str,
        scan_mode: str,
        enabled_modules: Optional[List[str]] = None,
        cancel_event: Optional[asyncio.Event] = None,
        on_progress: Optional[ProgressCallback] = None,
        prevalidated_target: Optional[ValidatedTarget] = None,
    ) -> Tuple[str, Dict[str, Dict[str, object]], List[Tuple[str, RawFinding]], Optional[str]]:
        """Run selected modules and return (final_status, module_statuses, normalized_findings, error_message)."""
        cancel_evt = cancel_event or asyncio.Event()
        selected = [
            m for m in (enabled_modules or DEFAULT_MODULES) if m in MODULE_REGISTRY
        ]
        if not selected:
            selected = list(DEFAULT_MODULES)

        # 1. Re-validate target scope before making any network requests.
        validated = prevalidated_target or self.scope_validator.validate_target(
            target_url, scan_mode=scan_mode
        )

        http_client = SafeHTTPClient(
            scope_validator=self.scope_validator,
            initial_target=validated,
            settings=self.settings,
            transport=self._transport,
        )

        context = ScanContext(
            target_url=target_url,
            normalized_url=validated.normalized_url,
            scan_mode=scan_mode,
            pinned_ips=list(validated.resolved_ips),
            cancel_event=cancel_evt,
            max_urls=self.settings.scan_max_urls_per_scan,
            module_timeout=self.settings.scan_module_timeout_seconds,
            is_cancelled=cancel_evt.is_set,
            http_client=http_client,
        )

        module_statuses: Dict[str, Dict[str, object]] = {
            mod_key: {
                "module": mod_key,
                "label": MODULE_REGISTRY[mod_key][0],
                "status": "pending",
                "findings_count": 0,
                "duration_ms": None,
                "message": "Queued",
                "error": None,
            }
            for mod_key in selected
        }
        collected_raw: List[RawFinding] = []
        total_steps = len(selected)
        cancelled = False

        # Warm-up fetch so header/cookie/exposure modules share one initial request.
        try:
            initial_resp = await http_client.request("GET", validated.normalized_url)
            context.initial_response_status = initial_resp.status_code
            context.initial_response_headers = initial_resp.headers
            context.initial_response_body = initial_resp.body
            context.initial_final_url = initial_resp.url
        except Exception as exc:
            logger.warning("Initial GET to %s failed: %s", validated.normalized_url, exc)
            # TLS check may still succeed or produce informative error even if HTTP fails

        if on_progress:
            on_progress(5, selected[0] if selected else None, module_statuses, [])

        for idx, mod_key in enumerate(selected):
            if cancel_evt.is_set():
                cancelled = True
                for remaining_key in selected[idx:]:
                    module_statuses[remaining_key]["status"] = "cancelled"
                    module_statuses[remaining_key]["message"] = "Cancelled by user."
                break

            label, runner = MODULE_REGISTRY[mod_key]
            module_statuses[mod_key]["status"] = "running"
            module_statuses[mod_key]["message"] = f"Running {label}..."
            if on_progress:
                pct = min(95, 5 + int((idx / total_steps) * 90))
                on_progress(pct, mod_key, module_statuses, normalize_and_deduplicate(collected_raw))

            mod_started = time.monotonic()
            try:
                result = await asyncio.wait_for(
                    runner(context),
                    timeout=context.module_timeout,
                )
            except asyncio.TimeoutError:
                duration_ms = int((time.monotonic() - mod_started) * 1000)
                result = ModuleResult(
                    module=mod_key,
                    label=label,
                    status="failed",
                    error=f"Module timed out after {context.module_timeout:.0f}s.",
                    message=f"{label} timed out.",
                    duration_ms=duration_ms,
                )
            except Exception as exc:
                duration_ms = int((time.monotonic() - mod_started) * 1000)
                result = ModuleResult(
                    module=mod_key,
                    label=label,
                    status="failed",
                    error=str(exc),
                    message=f"{label} encountered an unexpected error.",
                    duration_ms=duration_ms,
                )

            if result.status == "cancelled" or cancel_evt.is_set():
                cancelled = True
                module_statuses[mod_key].update(
                    {
                        "status": "cancelled",
                        "duration_ms": result.duration_ms,
                        "message": "Cancelled by user.",
                    }
                )
                for remaining_key in selected[idx + 1 :]:
                    module_statuses[remaining_key]["status"] = "cancelled"
                    module_statuses[remaining_key]["message"] = "Cancelled by user."
                break

            collected_raw.extend(result.findings)
            module_statuses[mod_key].update(
                {
                    "status": result.status,
                    "findings_count": len(result.findings),
                    "duration_ms": result.duration_ms,
                    "message": result.message,
                    "error": result.error,
                }
            )

            if on_progress:
                pct = min(98, 5 + int(((idx + 1) / total_steps) * 90))
                on_progress(
                    pct,
                    selected[idx + 1] if idx + 1 < total_steps else None,
                    module_statuses,
                    normalize_and_deduplicate(collected_raw),
                )

        normalized = normalize_and_deduplicate(collected_raw)

        if cancelled:
            if on_progress:
                on_progress(100, None, module_statuses, normalized)
            return "cancelled", module_statuses, normalized, "Scan cancelled by user."

        # If every non-skipped module failed, mark the overall scan as failed.
        attempted = [
            s for s in module_statuses.values() if s["status"] not in ("skipped", "unavailable")
        ]
        if attempted and all(s["status"] == "failed" for s in attempted):
            err_msg = next(
                (str(s["error"]) for s in attempted if s.get("error")),
                "All scanner modules failed to reach the target.",
            )
            if on_progress:
                on_progress(100, None, module_statuses, normalized)
            return "failed", module_statuses, normalized, err_msg

        if on_progress:
            on_progress(100, None, module_statuses, normalized)
        return "completed", module_statuses, normalized, None
