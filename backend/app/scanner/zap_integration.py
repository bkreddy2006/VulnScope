"""Module G: Optional OWASP ZAP Baseline Integration (PASSIVE ONLY).

Strictly uses OWASP ZAP's baseline passive scan (`zap-baseline.py`).
- NEVER falls back to an active attack scan (`zap-full-scan.py`).
- Checks target scope validation before launching.
- Parses structured JSON output into normalized VulnScope RawFindings.
- Reports clear unavailable/skipped status if ZAP or Docker is not available.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Tuple

from app.config import Settings, get_settings
from app.scanner.base import ModuleResult, RawFinding, ScanContext

MODULE_NAME = "zap_baseline"
MODULE_LABEL = "OWASP ZAP Baseline (Passive)"

# ZAP riskcode mapping: 3=High, 2=Medium, 1=Low, 0=Informational
_ZAP_RISK_MAP = {
    "3": "High",
    "2": "Medium",
    "1": "Low",
    "0": "Informational",
}

# ZAP confidence mapping: 3=High/Confirmed, 2=Medium/Firm, 1=Low/Tentative
_ZAP_CONFIDENCE_MAP = {
    "3": "Confirmed",
    "2": "Firm",
    "1": "Tentative",
    "0": "Tentative",
}


def check_zap_availability(settings: Settings | None = None) -> Tuple[bool, str]:
    """Check whether OWASP ZAP baseline runner is configured and available."""
    cfg = settings or get_settings()
    if not cfg.zap_enabled:
        return False, "ZAP integration is disabled (set ZAP_ENABLED=true in .env to enable)."

    runner = cfg.zap_runner.lower().strip()
    if runner == "docker":
        if shutil.which("docker") is None:
            return False, "Docker CLI is not available in this environment for ZAP baseline scan."
        try:
            proc = subprocess.run(
                ["docker", "image", "inspect", cfg.zap_docker_image],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                return True, f"Docker image '{cfg.zap_docker_image}' is available locally."
            return False, (
                f"Docker image '{cfg.zap_docker_image}' is not pulled yet. "
                f"Run: docker pull {cfg.zap_docker_image}"
            )
        except Exception as exc:
            return False, f"Unable to check Docker for ZAP image: {exc}"

    if runner == "local":
        found = shutil.which(cfg.zap_local_path)
        if found:
            return True, f"Local ZAP baseline script found at {found}."
        return False, f"Local ZAP script '{cfg.zap_local_path}' was not found on PATH."

    return False, f"Unsupported ZAP_RUNNER '{cfg.zap_runner}'. Expected 'docker' or 'local'."


def parse_zap_json_report(report_data: Dict[str, object], fallback_url: str) -> List[RawFinding]:
    """Convert OWASP ZAP JSON report alerts into normalized RawFinding entries."""
    findings: List[RawFinding] = []
    sites = report_data.get("site", [])
    if not isinstance(sites, list):
        return findings

    for site in sites:
        if not isinstance(site, dict):
            continue
        alerts = site.get("alerts", [])
        if not isinstance(alerts, list):
            continue
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            name = str(alert.get("name") or alert.get("alert") or "ZAP Alert").strip()
            risk_code = str(alert.get("riskcode", "0"))
            conf_code = str(alert.get("confidence", "2"))
            severity = _ZAP_RISK_MAP.get(risk_code, "Informational")
            confidence = _ZAP_CONFIDENCE_MAP.get(conf_code, "Firm")
            desc = str(alert.get("desc") or "").strip()
            solution = str(alert.get("solution") or "Review OWASP ZAP alert guidance.").strip()
            reference_text = str(alert.get("reference") or "").strip()
            plugin_id = str(alert.get("pluginid") or name.lower())

            instances = alert.get("instances", [])
            affected_url = fallback_url
            evidence_snippet = ""
            if isinstance(instances, list) and instances:
                first = instances[0]
                if isinstance(first, dict):
                    affected_url = str(first.get("uri") or fallback_url)
                    ev = str(first.get("evidence") or "")
                    method = str(first.get("method") or "")
                    evidence_snippet = f"Method: {method} | Instances: {len(instances)}"
                    if ev:
                        evidence_snippet += f" | Evidence: {ev[:250]}"

            refs = []
            for line in reference_text.splitlines():
                cleaned = line.strip().lstrip("<p>").rstrip("</p>").strip()
                if cleaned.startswith(("http://", "https://")):
                    refs.append({"title": cleaned, "url": cleaned})

            findings.append(
                RawFinding(
                    vulnerability_name=name,
                    category="OWASP ZAP Passive Finding",
                    severity=severity,
                    description=desc or f"OWASP ZAP passive rule {plugin_id} flagged '{name}'.",
                    technical_explanation=f"ZAP Plugin ID: {plugin_id} | Risk Code: {risk_code} | Confidence Code: {conf_code}",
                    why_it_matters="Detected by OWASP ZAP passive inspection of responses within the authorized target scope.",
                    potential_impact=f"Severity assessed by ZAP baseline as {severity}.",
                    affected_url=affected_url,
                    evidence=evidence_snippet or f"Flagged by ZAP baseline rule {plugin_id}.",
                    remediation=solution,
                    confidence=confidence,
                    scanner_module=MODULE_NAME,
                    references=refs[:5],
                    evidence_key=f"zap:{plugin_id}",
                )
            )
    return findings


def _run_zap_sync(target_url: str, settings: Settings) -> List[RawFinding]:
    """Execute zap-baseline.py (passive only) and parse generated JSON report."""
    import os
    from urllib.parse import urlsplit

    with tempfile.TemporaryDirectory(prefix="vulnscope_zap_") as tmp_dir:
        # Ensure the ZAP container user (UID 1000) can write zap_report.json.
        os.chmod(tmp_dir, 0o777)
        report_file = Path(tmp_dir) / "zap_report.json"

        if settings.zap_runner.lower() == "docker":
            cmd = [
                "docker",
                "run",
                "--rm",
            ]
            # Allow container to reach loopback lab targets when running on Linux host
            host = (urlsplit(target_url).hostname or "").lower()
            if host in ("localhost", "127.0.0.1", "::1"):
                cmd.extend(["--network", "host"])
            cmd.extend([
                "-v",
                f"{tmp_dir}:/zap/wrk:rw",
                settings.zap_docker_image,
                "zap-baseline.py",
                "-t",
                target_url,
                "-J",
                "zap_report.json",
                "-I",  # Do not return failure exit code on passive warnings
                "-m",
                "1",   # Limit passive spider to 1 minute
            ])
        else:
            cmd = [
                settings.zap_local_path,
                "-t",
                target_url,
                "-J",
                str(report_file),
                "-I",
                "-m",
                "1",
            ]

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=settings.zap_timeout_seconds,
            check=False,
        )

        if not report_file.exists():
            stderr_tail = (proc.stderr or proc.stdout or "")[-400:].strip()
            raise RuntimeError(
                f"ZAP baseline scan did not produce a JSON report (exit={proc.returncode}). {stderr_tail}"
            )

        data = json.loads(report_file.read_text(encoding="utf-8"))
        return parse_zap_json_report(data, fallback_url=target_url)


async def run(context: ScanContext) -> ModuleResult:
    """Execute optional OWASP ZAP Baseline (passive-only) scan."""
    started = time.monotonic()
    settings = get_settings()

    if context.is_cancelled():
        return ModuleResult(module=MODULE_NAME, label=MODULE_LABEL, status="cancelled")

    available, status_msg = check_zap_availability(settings)
    if not available:
        duration = int((time.monotonic() - started) * 1000)
        return ModuleResult(
            module=MODULE_NAME,
            label=MODULE_LABEL,
            status="unavailable" if settings.zap_enabled else "skipped",
            message=status_msg,
            duration_ms=duration,
        )

    try:
        findings = await asyncio.to_thread(_run_zap_sync, context.normalized_url, settings)
        duration = int((time.monotonic() - started) * 1000)
        return ModuleResult(
            module=MODULE_NAME,
            label=MODULE_LABEL,
            status="completed",
            findings=findings,
            message=f"ZAP baseline passive scan completed; parsed {len(findings)} alert(s).",
            duration_ms=duration,
        )
    except subprocess.TimeoutExpired:
        duration = int((time.monotonic() - started) * 1000)
        return ModuleResult(
            module=MODULE_NAME,
            label=MODULE_LABEL,
            status="failed",
            error=f"ZAP baseline scan exceeded timeout ({settings.zap_timeout_seconds}s).",
            message="ZAP baseline scan timed out.",
            duration_ms=duration,
        )
    except Exception as exc:
        duration = int((time.monotonic() - started) * 1000)
        return ModuleResult(
            module=MODULE_NAME,
            label=MODULE_LABEL,
            status="failed",
            error=str(exc),
            message="ZAP baseline scan failed (no active-scan fallback attempted).",
            duration_ms=duration,
        )
