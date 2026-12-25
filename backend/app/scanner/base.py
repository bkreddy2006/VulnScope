"""Shared data structures for VulnScope scanner modules."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional


VALID_SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")
VALID_CONFIDENCES = ("Confirmed", "Firm", "Tentative")


@dataclass
class RawFinding:
    """Normalized finding emitted by an individual scanner module."""

    vulnerability_name: str
    category: str
    severity: str
    description: str
    affected_url: str
    evidence: str
    remediation: str
    confidence: str
    scanner_module: str
    technical_explanation: str = ""
    why_it_matters: str = ""
    potential_impact: str = ""
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    references: List[Dict[str, str]] = field(default_factory=list)
    evidence_key: str = ""


@dataclass
class ModuleResult:
    """Structured result returned by every scanner module."""

    module: str
    label: str
    status: str  # completed, skipped, unavailable, failed, cancelled
    findings: List[RawFinding] = field(default_factory=list)
    message: str = ""
    error: Optional[str] = None
    duration_ms: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanContext:
    """Shared context passed to every scanner module during a single scan."""

    target_url: str
    normalized_url: str
    scan_mode: str
    pinned_ips: List[str]
    cancel_event: asyncio.Event
    max_urls: int = 12
    module_timeout: float = 45.0
    # Cached initial response so modules avoid redundant fetches of the root URL
    initial_response_status: Optional[int] = None
    initial_response_headers: Optional[List[tuple[str, str]]] = None
    initial_response_body: str = ""
    initial_final_url: Optional[str] = None
    is_cancelled: Callable[[], bool] = field(default=lambda: False)
    http_client: Any = None
