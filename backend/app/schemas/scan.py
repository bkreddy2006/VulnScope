"""Pydantic schemas for scans, module statuses, and pagination."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

ScanMode = Literal["public", "local_lab"]
ScanStatus = Literal["queued", "running", "completed", "failed", "cancelled"]

ALL_SCAN_MODULES = [
    "http_headers",
    "tls",
    "cookies",
    "cors",
    "http_methods",
    "exposure",
    "zap_baseline",
]


class ScanCreateRequest(BaseModel):
    """Request payload to start a new authorized vulnerability assessment."""

    target_url: str = Field(..., min_length=1, max_length=2048)
    scan_mode: ScanMode = "public"
    authorization_confirmed: bool = Field(
        ...,
        description="User must explicitly confirm ownership or written authorization.",
    )
    enabled_modules: Optional[List[str]] = Field(
        default=None,
        description="Optional list of scanner modules to execute. Defaults to all enabled modules.",
    )


class SeveritySummary(BaseModel):
    """Count of findings per severity level."""

    Critical: int = 0
    High: int = 0
    Medium: int = 0
    Low: int = 0
    Informational: int = 0


class ModuleStatusResponse(BaseModel):
    """Execution status of an individual scanner module."""

    module: str
    label: str
    status: str  # pending, running, completed, skipped, unavailable, failed, cancelled
    findings_count: int = 0
    duration_ms: Optional[int] = None
    message: Optional[str] = None
    error: Optional[str] = None


class ScanResponse(BaseModel):
    """Full scan status and metadata representation."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    target_url: str
    status: str
    authorization_confirmed: bool
    authorization_timestamp: Optional[datetime] = None
    scan_mode: str
    enabled_modules: List[str] = []
    progress: int = 0
    current_module: Optional[str] = None
    module_statuses: Dict[str, Any] = {}
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    total_findings: int = 0
    severity_summary: SeveritySummary = Field(default_factory=SeveritySummary)
    error_message: Optional[str] = None
    created_at: datetime


class ScanListResponse(BaseModel):
    """Paginated list of scans."""

    items: List[ScanResponse]
    total: int
    page: int
    page_size: int
    pages: int
