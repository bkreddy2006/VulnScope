"""Dashboard statistics and system runtime status API routes."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import List

from fastapi import APIRouter, Depends
from sqlalchemy import desc, func
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.dependencies import get_current_user
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.user import User
from app.scanner.zap_integration import check_zap_availability
from app.schemas.finding import (
    CategoryCount,
    DashboardStatsResponse,
    ScanActivityPoint,
    SystemStatusResponse,
)
from app.schemas.scan import ScanResponse
from app.services.scan_service import serialize_finding, serialize_scan

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/stats", response_model=DashboardStatsResponse)
def get_dashboard_stats(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DashboardStatsResponse:
    """Return real database-backed statistics for the authenticated user."""
    total_scans = db.query(func.count(Scan.id)).filter(Scan.user_id == current_user.id).scalar() or 0
    completed_scans = (
        db.query(func.count(Scan.id))
        .filter(Scan.user_id == current_user.id, Scan.status == "completed")
        .scalar()
        or 0
    )
    active_scans = (
        db.query(func.count(Scan.id))
        .filter(Scan.user_id == current_user.id, Scan.status.in_(("queued", "running")))
        .scalar()
        or 0
    )

    sev_rows = (
        db.query(Finding.severity, func.count(Finding.id))
        .join(Scan, Finding.scan_id == Scan.id)
        .filter(Scan.user_id == current_user.id)
        .group_by(Finding.severity)
        .all()
    )
    sev_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    }
    for sev, cnt in sev_rows:
        sev_counts[sev] = int(cnt)
    total_findings = sum(sev_counts.values())

    cat_rows = (
        db.query(Finding.category, func.count(Finding.id))
        .join(Scan, Finding.scan_id == Scan.id)
        .filter(Scan.user_id == current_user.id)
        .group_by(Finding.category)
        .order_by(desc(func.count(Finding.id)))
        .limit(8)
        .all()
    )
    findings_by_category = [CategoryCount(category=cat, count=int(cnt)) for cat, cnt in cat_rows]

    # Build 14-day scan activity series from real DB timestamps
    today = datetime.now(timezone.utc).date()
    start_date = today - timedelta(days=13)
    activity_scans: dict[str, int] = defaultdict(int)
    activity_findings: dict[str, int] = defaultdict(int)

    recent_scan_rows = (
        db.query(Scan.created_at, Scan.total_findings)
        .filter(Scan.user_id == current_user.id)
        .all()
    )
    for created_at, tf in recent_scan_rows:
        if not created_at:
            continue
        day = created_at.date()
        if day >= start_date:
            key = day.isoformat()
            activity_scans[key] += 1
            activity_findings[key] += int(tf or 0)

    scan_activity: List[ScanActivityPoint] = []
    for offset in range(14):
        d = start_date + timedelta(days=offset)
        key = d.isoformat()
        scan_activity.append(
            ScanActivityPoint(
                date=d.strftime("%b %d"),
                scans=activity_scans.get(key, 0),
                findings=activity_findings.get(key, 0),
            )
        )

    recent_finding_rows = (
        db.query(Finding)
        .join(Scan, Finding.scan_id == Scan.id)
        .filter(Scan.user_id == current_user.id)
        .order_by(desc(Finding.created_at), desc(Finding.id))
        .limit(6)
        .all()
    )

    return DashboardStatsResponse(
        total_scans=total_scans,
        completed_scans=completed_scans,
        active_scans=active_scans,
        total_findings=total_findings,
        critical_findings=sev_counts["Critical"],
        high_findings=sev_counts["High"],
        medium_findings=sev_counts["Medium"],
        low_findings=sev_counts["Low"],
        informational_findings=sev_counts["Informational"],
        severity_distribution=sev_counts,
        findings_by_category=findings_by_category,
        scan_activity=scan_activity,
        recent_findings=[serialize_finding(f) for f in recent_finding_rows],
    )


@router.get("/recent-scans", response_model=List[ScanResponse])
def get_recent_scans(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[ScanResponse]:
    """Return the user's 8 most recent scans."""
    scans = (
        db.query(Scan)
        .filter(Scan.user_id == current_user.id)
        .order_by(desc(Scan.created_at), desc(Scan.id))
        .limit(8)
        .all()
    )
    return [serialize_scan(db, s) for s in scans]


@router.get("/system-status", response_model=SystemStatusResponse)
def get_system_status(
    _current_user: User = Depends(get_current_user),
) -> SystemStatusResponse:
    """Expose non-secret runtime configuration status for the Settings page."""
    settings = get_settings()
    zap_available, zap_message = check_zap_availability(settings)
    return SystemStatusResponse(
        app_name=settings.app_name,
        environment=settings.app_env,
        local_lab_mode_enabled=settings.local_lab_mode_enabled,
        local_lab_allowed_hosts=settings.lab_allowed_hosts_list,
        zap_enabled=settings.zap_enabled,
        zap_runner=settings.zap_runner,
        zap_available=zap_available,
        zap_status_message=zap_message,
        max_concurrent_per_user=settings.scan_max_concurrent_per_user,
        max_urls_per_scan=settings.scan_max_urls_per_scan,
        scan_request_interval_seconds=settings.scan_request_interval_seconds,
    )
