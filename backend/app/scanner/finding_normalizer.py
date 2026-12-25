"""Finding normalization, deduplication, severity calibration, and evidence sanitization."""

from __future__ import annotations

import hashlib
from typing import Iterable, List

from app.scanner.base import RawFinding, VALID_CONFIDENCES, VALID_SEVERITIES
from app.utils.validators import sanitize_evidence

SEVERITY_ORDER = {
    "Critical": 5,
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Informational": 1,
}

# Map common aliases (e.g., from ZAP) to VulnScope canonical severities.
_SEVERITY_ALIASES = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "moderate": "Medium",
    "low": "Low",
    "informational": "Informational",
    "info": "Informational",
}

_CONFIDENCE_ALIASES = {
    "confirmed": "Confirmed",
    "high": "Confirmed",
    "firm": "Firm",
    "medium": "Firm",
    "tentative": "Tentative",
    "low": "Tentative",
}


def normalize_severity(raw_severity: str) -> str:
    """Normalize a severity label into VulnScope's 5-level scale."""
    normalized = _SEVERITY_ALIASES.get((raw_severity or "").strip().lower())
    if normalized in VALID_SEVERITIES:
        return normalized
    return "Informational"


def normalize_confidence(raw_confidence: str) -> str:
    """Normalize a confidence label into Confirmed / Firm / Tentative."""
    normalized = _CONFIDENCE_ALIASES.get((raw_confidence or "").strip().lower())
    if normalized in VALID_CONFIDENCES:
        return normalized
    return "Firm"


def compute_fingerprint(finding: RawFinding) -> str:
    """Compute a stable SHA-256 deduplication fingerprint for a finding."""
    key_parts = [
        finding.category.strip().lower(),
        finding.vulnerability_name.strip().lower(),
        finding.affected_url.strip().lower().rstrip("/"),
        finding.evidence_key.strip().lower(),
    ]
    digest = hashlib.sha256("|".join(key_parts).encode("utf-8")).hexdigest()
    return digest


def normalize_and_deduplicate(raw_findings: Iterable[RawFinding]) -> List[tuple[str, RawFinding]]:
    """Sanitize, normalize, deduplicate, and sort findings by severity descending."""
    deduped: dict[str, RawFinding] = {}

    for finding in raw_findings:
        severity = normalize_severity(finding.severity)
        confidence = normalize_confidence(finding.confidence)
        sanitized_ev = sanitize_evidence(finding.evidence)

        cvss_score = finding.cvss_score
        cvss_vector = finding.cvss_vector
        if cvss_score is not None:
            if not (0.0 <= float(cvss_score) <= 10.0):
                cvss_score = None
                cvss_vector = None
            else:
                cvss_score = round(float(cvss_score), 1)

        cleaned = RawFinding(
            vulnerability_name=finding.vulnerability_name.strip()[:255],
            category=finding.category.strip()[:100],
            severity=severity,
            description=finding.description.strip(),
            affected_url=finding.affected_url.strip()[:2048],
            evidence=sanitized_ev,
            remediation=finding.remediation.strip(),
            confidence=confidence,
            scanner_module=finding.scanner_module.strip()[:100],
            technical_explanation=finding.technical_explanation.strip(),
            why_it_matters=finding.why_it_matters.strip(),
            potential_impact=finding.potential_impact.strip(),
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            references=finding.references[:10] if finding.references else [],
            evidence_key=finding.evidence_key.strip(),
        )

        fp = compute_fingerprint(cleaned)
        if fp in deduped:
            # Keep the finding with higher confidence or higher severity if duplicate.
            existing = deduped[fp]
            if SEVERITY_ORDER.get(cleaned.severity, 0) > SEVERITY_ORDER.get(existing.severity, 0):
                deduped[fp] = cleaned
            elif existing.scanner_module == "zap_baseline" and cleaned.scanner_module != "zap_baseline":
                # Prefer our richer native finding over generic duplicate ZAP alert
                deduped[fp] = cleaned
        else:
            deduped[fp] = cleaned

    items = list(deduped.items())
    items.sort(
        key=lambda pair: (
            -SEVERITY_ORDER.get(pair[1].severity, 0),
            pair[1].category.lower(),
            pair[1].vulnerability_name.lower(),
        )
    )
    return items
