"""Findings REST API routes with filtering, search, sorting, and pagination."""

from __future__ import annotations

import math
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import asc, case, desc, or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.user import User
from app.schemas.finding import FindingListResponse, FindingResponse
from app.services.scan_service import serialize_finding

router = APIRouter(prefix="/api", tags=["Findings"])

_SEVERITY_RANK = case(
    (Finding.severity == "Critical", 5),
    (Finding.severity == "High", 4),
    (Finding.severity == "Medium", 3),
    (Finding.severity == "Low", 2),
    (Finding.severity == "Informational", 1),
    else_=0,
)

_SORT_COLUMNS = {
    "created_at": Finding.created_at,
    "severity": _SEVERITY_RANK,
    "vulnerability_name": Finding.vulnerability_name,
    "category": Finding.category,
    "scanner_module": Finding.scanner_module,
    "confidence": Finding.confidence,
}


def _query_findings(
    db: Session,
    user_id: int,
    scan_id: Optional[int],
    severity: Optional[str],
    category: Optional[str],
    scanner_module: Optional[str],
    search: Optional[str],
    sort_by: str,
    sort_order: str,
    page: int,
    page_size: int,
) -> FindingListResponse:
    query = (
        db.query(Finding)
        .join(Scan, Finding.scan_id == Scan.id)
        .filter(Scan.user_id == user_id)
    )

    if scan_id is not None:
        query = query.filter(Finding.scan_id == scan_id)
    if severity:
        query = query.filter(Finding.severity.ilike(severity.strip()))
    if category:
        query = query.filter(Finding.category.ilike(category.strip()))
    if scanner_module:
        query = query.filter(Finding.scanner_module == scanner_module.strip())
    if search:
        term = f"%{search.strip()}%"
        query = query.filter(
            or_(
                Finding.vulnerability_name.ilike(term),
                Finding.description.ilike(term),
                Finding.affected_url.ilike(term),
                Finding.category.ilike(term),
            )
        )

    sort_col = _SORT_COLUMNS.get(sort_by, _SEVERITY_RANK)
    order_fn = asc if sort_order == "asc" else desc

    total = query.count()
    items = (
        query.order_by(order_fn(sort_col), desc(Finding.created_at), desc(Finding.id))
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    pages = max(1, math.ceil(total / page_size))
    return FindingListResponse(
        items=[serialize_finding(f) for f in items],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.get("/findings", response_model=FindingListResponse)
def list_findings(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    severity: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    scanner_module: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=200),
    sort_by: str = Query(default="severity"),
    sort_order: str = Query(default="desc", pattern="^(asc|desc)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FindingListResponse:
    """List all findings belonging to the authenticated user's scans."""
    return _query_findings(
        db=db,
        user_id=current_user.id,
        scan_id=None,
        severity=severity,
        category=category,
        scanner_module=scanner_module,
        search=search,
        sort_by=sort_by,
        sort_order=sort_order,
        page=page,
        page_size=page_size,
    )


@router.get("/findings/{finding_id}", response_model=FindingResponse)
def get_finding(
    finding_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FindingResponse:
    """Retrieve detailed information for a single user-owned finding."""
    finding = (
        db.query(Finding)
        .join(Scan, Finding.scan_id == Scan.id)
        .filter(Finding.id == finding_id, Scan.user_id == current_user.id)
        .first()
    )
    if not finding:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found.")
    return serialize_finding(finding)


@router.get("/scans/{scan_id}/findings", response_model=FindingListResponse)
def list_scan_findings(
    scan_id: int,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    severity: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    scanner_module: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=200),
    sort_by: str = Query(default="severity"),
    sort_order: str = Query(default="desc", pattern="^(asc|desc)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FindingListResponse:
    """List findings for a specific scan owned by the authenticated user."""
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == current_user.id).first()
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return _query_findings(
        db=db,
        user_id=current_user.id,
        scan_id=scan_id,
        severity=severity,
        category=category,
        scanner_module=scanner_module,
        search=search,
        sort_by=sort_by,
        sort_order=sort_order,
        page=page,
        page_size=page_size,
    )
