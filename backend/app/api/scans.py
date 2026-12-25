"""Scan management REST API routes including SSE progress streaming."""

from __future__ import annotations

import asyncio
import json
import math
from typing import AsyncGenerator, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from sqlalchemy import asc, desc
from sqlalchemy.orm import Session

from app.database import SessionLocal, get_db
from app.dependencies import get_current_user, get_current_user_sse
from app.models.scan import Scan
from app.models.user import User
from app.schemas.scan import ScanCreateRequest, ScanListResponse, ScanResponse
from app.services.scan_service import (
    ScanServiceError,
    create_scan_record,
    request_scan_cancellation,
    run_scan_job,
    serialize_scan,
)

router = APIRouter(prefix="/api/scans", tags=["Scans"])

_SORT_COLUMNS = {
    "created_at": Scan.created_at,
    "started_at": Scan.started_at,
    "completed_at": Scan.completed_at,
    "target_url": Scan.target_url,
    "status": Scan.status,
    "total_findings": Scan.total_findings,
}


@router.post("", response_model=ScanResponse, status_code=status.HTTP_202_ACCEPTED)
async def create_scan(
    payload: ScanCreateRequest,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanResponse:
    """Validate authorization & target scope, then queue an async vulnerability scan."""
    try:
        scan, _validated = create_scan_record(db, current_user, payload)
    except ScanServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    background_tasks.add_task(run_scan_job, scan.id)
    return serialize_scan(db, scan)


@router.get("", response_model=ScanListResponse)
def list_scans(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    search: Optional[str] = Query(default=None, max_length=200),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    sort_by: str = Query(default="created_at"),
    sort_order: str = Query(default="desc", pattern="^(asc|desc)$"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanListResponse:
    """List authenticated user's scans with search, filtering, sorting, and pagination."""
    query = db.query(Scan).filter(Scan.user_id == current_user.id)

    if search:
        term = f"%{search.strip()}%"
        query = query.filter(Scan.target_url.ilike(term))
    if status_filter:
        query = query.filter(Scan.status == status_filter.strip().lower())

    sort_col = _SORT_COLUMNS.get(sort_by, Scan.created_at)
    order_fn = asc if sort_order == "asc" else desc
    total = query.count()
    items = (
        query.order_by(order_fn(sort_col), desc(Scan.id))
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    pages = max(1, math.ceil(total / page_size))
    return ScanListResponse(
        items=[serialize_scan(db, s) for s in items],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanResponse:
    """Get details and real-time progress for a user-owned scan."""
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == current_user.id).first()
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return serialize_scan(db, scan)


@router.post("/{scan_id}/cancel", response_model=ScanResponse)
def cancel_scan(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanResponse:
    """Request cancellation of a queued or running scan owned by the user."""
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == current_user.id).first()
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    try:
        updated = request_scan_cancellation(db, scan)
    except ScanServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return serialize_scan(db, updated)


@router.get("/{scan_id}/events")
async def stream_scan_events(
    scan_id: int,
    current_user: User = Depends(get_current_user_sse),
    db: Session = Depends(get_db),
) -> StreamingResponse:
    """Server-Sent Events stream publishing real scan progress until terminal state."""
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == current_user.id).first()
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    async def event_generator() -> AsyncGenerator[str, None]:
        last_signature = None
        for _ in range(300):  # Safety cap (~5 minutes)
            loop_db = SessionLocal()
            try:
                current = (
                    loop_db.query(Scan)
                    .filter(Scan.id == scan_id, Scan.user_id == current_user.id)
                    .first()
                )
                if not current:
                    break
                serialized = serialize_scan(loop_db, current)
                payload_json = serialized.model_dump_json()
                sig = (serialized.status, serialized.progress, serialized.total_findings, serialized.current_module, json.dumps(serialized.module_statuses, sort_keys=True))
                if sig != last_signature:
                    last_signature = sig
                    yield f"data: {payload_json}\n\n"
                if serialized.status in ("completed", "failed", "cancelled"):
                    yield "event: done\ndata: {}\n\n"
                    break
            finally:
                loop_db.close()
            await asyncio.sleep(1.0)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
