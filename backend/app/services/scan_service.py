"""Scan management service with async execution, cancellation, and concurrency limits.

Designed with a lightweight in-process asyncio task manager for Version 1.
The public interface (create_scan, schedule_scan, cancel_scan, serialize_scan)
isolates orchestration so Celery + Redis workers can replace background tasks later.
"""

from __future__ import annotations

import asyncio
import json
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import SessionLocal
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.user import User
from app.scanner.base import RawFinding
from app.scanner.engine import DEFAULT_MODULES, MODULE_REGISTRY, ScanEngine
from app.scanner.scope import ScopeValidationError, ScopeValidator
from app.schemas.finding import FindingReference, FindingResponse
from app.schemas.scan import ScanCreateRequest, ScanResponse, SeveritySummary
from app.utils.logger import get_logger

logger = get_logger("scan_service")


class ScanServiceError(Exception):
    """Domain error for scan creation, validation, or control failures."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


# Registry of active scan cancellation events keyed by scan_id.
_active_cancellations: Dict[int, asyncio.Event] = {}
_active_lock = threading.Lock()


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def compute_severity_summary(db: Session, scan_id: int) -> SeveritySummary:
    """Aggregate finding counts by severity for a given scan."""
    rows = (
        db.query(Finding.severity, func.count(Finding.id))
        .filter(Finding.scan_id == scan_id)
        .group_by(Finding.severity)
        .all()
    )
    counts = {sev: int(cnt) for sev, cnt in rows}
    return SeveritySummary(
        Critical=counts.get("Critical", 0),
        High=counts.get("High", 0),
        Medium=counts.get("Medium", 0),
        Low=counts.get("Low", 0),
        Informational=counts.get("Informational", 0),
    )


def serialize_scan(db: Session, scan: Scan) -> ScanResponse:
    """Convert a Scan ORM instance to ScanResponse with severity counts."""
    try:
        enabled = json.loads(scan.enabled_modules) if scan.enabled_modules else []
    except json.JSONDecodeError:
        enabled = []
    try:
        mod_statuses = json.loads(scan.module_statuses) if scan.module_statuses else {}
    except json.JSONDecodeError:
        mod_statuses = {}

    return ScanResponse(
        id=scan.id,
        target_url=scan.target_url,
        status=scan.status,
        authorization_confirmed=scan.authorization_confirmed,
        authorization_timestamp=scan.authorization_timestamp,
        scan_mode=scan.scan_mode,
        enabled_modules=enabled,
        progress=scan.progress,
        current_module=scan.current_module,
        module_statuses=mod_statuses,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        total_findings=scan.total_findings,
        severity_summary=compute_severity_summary(db, scan.id),
        error_message=scan.error_message,
        created_at=scan.created_at,
    )


def serialize_finding(finding: Finding) -> FindingResponse:
    """Convert a Finding ORM instance to FindingResponse."""
    refs: List[FindingReference] = []
    try:
        raw_refs = json.loads(finding.references) if finding.references else []
        if isinstance(raw_refs, list):
            for item in raw_refs:
                if isinstance(item, dict) and item.get("url"):
                    refs.append(
                        FindingReference(
                            title=str(item.get("title") or item["url"]),
                            url=str(item["url"]),
                        )
                    )
    except json.JSONDecodeError:
        refs = []

    return FindingResponse(
        id=finding.id,
        scan_id=finding.scan_id,
        vulnerability_name=finding.vulnerability_name,
        category=finding.category,
        severity=finding.severity,
        cvss_score=finding.cvss_score,
        cvss_vector=finding.cvss_vector,
        description=finding.description,
        technical_explanation=finding.technical_explanation,
        why_it_matters=finding.why_it_matters,
        potential_impact=finding.potential_impact,
        affected_url=finding.affected_url,
        evidence=finding.evidence,
        remediation=finding.remediation,
        confidence=finding.confidence,
        scanner_module=finding.scanner_module,
        references=refs,
        created_at=finding.created_at,
    )


def create_scan_record(
    db: Session,
    user: User,
    payload: ScanCreateRequest,
    validator: Optional[ScopeValidator] = None,
) -> tuple[Scan, object]:
    """Validate authorization, scope, concurrency, and duplicates, then persist a queued Scan."""
    settings = get_settings()

    if not payload.authorization_confirmed:
        raise ScanServiceError(
            "Explicit authorization confirmation is required before starting a scan.",
            status_code=400,
        )

    scope_validator = validator or ScopeValidator(settings)
    try:
        validated = scope_validator.validate_target(
            payload.target_url, scan_mode=payload.scan_mode
        )
    except ScopeValidationError as exc:
        raise ScanServiceError(str(exc), status_code=400) from exc

    # Check concurrency limits
    active_global = (
        db.query(func.count(Scan.id))
        .filter(Scan.status.in_(("queued", "running")))
        .scalar()
        or 0
    )
    if active_global >= settings.scan_max_concurrent_global:
        raise ScanServiceError(
            "Global concurrent scan capacity reached. Please wait for an active scan to finish.",
            status_code=429,
        )

    active_user = (
        db.query(func.count(Scan.id))
        .filter(Scan.user_id == user.id, Scan.status.in_(("queued", "running")))
        .scalar()
        or 0
    )
    if active_user >= settings.scan_max_concurrent_per_user:
        raise ScanServiceError(
            f"You already have {active_user} active scan(s). Maximum concurrent scans per user is {settings.scan_max_concurrent_per_user}.",
            status_code=429,
        )

    # Prevent duplicate active scan submissions for the same target
    duplicate = (
        db.query(Scan)
        .filter(
            Scan.user_id == user.id,
            Scan.normalized_target == validated.normalized_url,
            Scan.status.in_(("queued", "running")),
        )
        .first()
    )
    if duplicate:
        raise ScanServiceError(
            f"An active scan (ID #{duplicate.id}) is already running for this target URL.",
            status_code=409,
        )

    selected_modules = [
        m for m in (payload.enabled_modules or DEFAULT_MODULES) if m in MODULE_REGISTRY
    ]
    if not selected_modules:
        raise ScanServiceError("At least one valid scanner module must be selected.", status_code=400)

    initial_statuses = {
        m: {
            "module": m,
            "label": MODULE_REGISTRY[m][0],
            "status": "pending",
            "findings_count": 0,
            "duration_ms": None,
            "message": "Queued",
            "error": None,
        }
        for m in selected_modules
    }

    scan = Scan(
        user_id=user.id,
        target_url=validated.normalized_url,
        normalized_target=validated.normalized_url,
        status="queued",
        authorization_confirmed=True,
        authorization_timestamp=_utcnow(),
        scan_mode=payload.scan_mode,
        enabled_modules=json.dumps(selected_modules),
        progress=0,
        current_module=None,
        module_statuses=json.dumps(initial_statuses),
        total_findings=0,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan, validated


def _sync_findings_to_db(
    db: Session,
    scan_id: int,
    normalized_findings: List[Tuple[str, RawFinding]],
) -> int:
    """Persist new normalized findings without duplicating existing fingerprints."""
    existing_fps = {
        row[0]
        for row in db.query(Finding.fingerprint).filter(Finding.scan_id == scan_id).all()
    }
    added = 0
    for fp, item in normalized_findings:
        if fp in existing_fps:
            continue
        db.add(
            Finding(
                scan_id=scan_id,
                fingerprint=fp,
                vulnerability_name=item.vulnerability_name,
                category=item.category,
                severity=item.severity,
                cvss_score=item.cvss_score,
                cvss_vector=item.cvss_vector,
                description=item.description,
                technical_explanation=item.technical_explanation,
                why_it_matters=item.why_it_matters,
                potential_impact=item.potential_impact,
                affected_url=item.affected_url,
                evidence=item.evidence,
                remediation=item.remediation,
                confidence=item.confidence,
                scanner_module=item.scanner_module,
                references=json.dumps(item.references or []),
            )
        )
        existing_fps.add(fp)
        added += 1
    if added:
        db.flush()
    return db.query(func.count(Finding.id)).filter(Finding.scan_id == scan_id).scalar() or 0


def request_scan_cancellation(db: Session, scan: Scan) -> Scan:
    """Request cancellation of a queued or running scan."""
    if scan.status not in ("queued", "running"):
        raise ScanServiceError(
            f"Scan #{scan.id} cannot be cancelled because its status is '{scan.status}'.",
            status_code=400,
        )

    with _active_lock:
        evt = _active_cancellations.get(scan.id)
        if evt:
            evt.set()

    # If the scan is still queued (hasn't started execution loop yet), mark cancelled immediately.
    if scan.status == "queued":
        scan.status = "cancelled"
        scan.completed_at = _utcnow()
        scan.error_message = "Scan cancelled by user before execution started."
        scan.progress = 100
        db.commit()
        db.refresh(scan)
    return scan


async def run_scan_job(
    scan_id: int,
    engine: Optional[ScanEngine] = None,
    session_factory=SessionLocal,
) -> None:
    """Execute a queued scan asynchronously and persist progress + findings."""
    cancel_evt = asyncio.Event()
    with _active_lock:
        _active_cancellations[scan_id] = cancel_evt

    db = session_factory()
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if not scan:
            return
        if scan.status == "cancelled":
            return

        scan.status = "running"
        scan.started_at = _utcnow()
        scan.progress = 2
        db.commit()

        try:
            enabled_modules = json.loads(scan.enabled_modules) if scan.enabled_modules else DEFAULT_MODULES
        except json.JSONDecodeError:
            enabled_modules = DEFAULT_MODULES

        target_url = scan.target_url
        scan_mode = scan.scan_mode

        def on_progress(
            progress: int,
            current_module: Optional[str],
            mod_statuses: Dict[str, Dict[str, object]],
            partial_findings: List[Tuple[str, RawFinding]],
        ) -> None:
            prog_db = session_factory()
            try:
                s = prog_db.query(Scan).filter(Scan.id == scan_id).first()
                if not s:
                    return
                total = _sync_findings_to_db(prog_db, scan_id, partial_findings)
                s.progress = progress
                s.current_module = current_module
                s.module_statuses = json.dumps(mod_statuses)
                s.total_findings = total
                prog_db.commit()
            except Exception as cb_exc:
                logger.warning("Progress update error for scan #%s: %s", scan_id, cb_exc)
                prog_db.rollback()
            finally:
                prog_db.close()

        scanner = engine or ScanEngine()
        final_status, final_statuses, normalized, err_msg = await scanner.execute_scan(
            target_url=target_url,
            scan_mode=scan_mode,
            enabled_modules=enabled_modules,
            cancel_event=cancel_evt,
            on_progress=on_progress,
        )

        # Final persistence
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            total = _sync_findings_to_db(db, scan_id, normalized)
            scan.status = final_status
            scan.progress = 100
            scan.current_module = None
            scan.module_statuses = json.dumps(final_statuses)
            scan.total_findings = total
            scan.completed_at = _utcnow()
            scan.error_message = err_msg
            db.commit()
            logger.info("Scan #%s finished with status=%s findings=%s", scan_id, final_status, total)
    except Exception as exc:
        logger.exception("Unhandled error during scan #%s", scan_id)
        db.rollback()
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan and scan.status not in ("cancelled", "completed"):
            scan.status = "failed"
            scan.progress = 100
            scan.current_module = None
            scan.completed_at = _utcnow()
            scan.error_message = f"Scan execution failed: {exc}"
            db.commit()
    finally:
        db.close()
        with _active_lock:
            _active_cancellations.pop(scan_id, None)
