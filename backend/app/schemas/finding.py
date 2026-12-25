"""Pydantic schemas for normalized findings and dashboard statistics."""

from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict


class FindingReference(BaseModel):
    """External documentation or standards reference."""

    title: str
    url: str


class FindingResponse(BaseModel):
    """Full normalized vulnerability finding."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    scan_id: int
    vulnerability_name: str
    category: str
    severity: str
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    description: str
    technical_explanation: str = ""
    why_it_matters: str = ""
    potential_impact: str = ""
    affected_url: str
    evidence: str = ""
    remediation: str
    confidence: str
    scanner_module: str
    references: List[FindingReference] = []
    created_at: datetime


class FindingListResponse(BaseModel):
    """Paginated list of findings."""

    items: List[FindingResponse]
    total: int
    page: int
    page_size: int
    pages: int


class CategoryCount(BaseModel):
    """Findings count per vulnerability category."""

    category: str
    count: int


class ScanActivityPoint(BaseModel):
    """Daily scan and findings activity series point."""

    date: str
    scans: int
    findings: int


class DashboardStatsResponse(BaseModel):
    """Real database-backed statistics for the VulnScope main dashboard."""

    total_scans: int
    completed_scans: int
    active_scans: int
    total_findings: int
    critical_findings: int
    high_findings: int
    medium_findings: int
    low_findings: int
    informational_findings: int
    severity_distribution: Dict[str, int]
    findings_by_category: List[CategoryCount]
    scan_activity: List[ScanActivityPoint]
    recent_findings: List[FindingResponse]


class SystemStatusResponse(BaseModel):
    """Backend runtime status for Settings page."""

    app_name: str
    environment: str
    local_lab_mode_enabled: bool
    local_lab_allowed_hosts: List[str]
    zap_enabled: bool
    zap_runner: str
    zap_available: bool
    zap_status_message: str
    max_concurrent_per_user: int
    max_urls_per_scan: int
    scan_request_interval_seconds: float
