"""PDF Report generation and download API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.database import get_db
from app.dependencies import get_current_user
from app.models.scan import Scan
from app.models.user import User
from app.services.report_service import generate_scan_pdf_report

router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.get("/{scan_id}/pdf")
def download_scan_pdf(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FileResponse:
    """Generate and return a downloadable PDF vulnerability assessment report."""
    scan = db.query(Scan).filter(Scan.id == scan_id, Scan.user_id == current_user.id).first()
    if not scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    if scan.status in ("queued", "running"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Scan is still in progress. Wait for completion or cancel before generating the PDF report.",
        )

    pdf_path = generate_scan_pdf_report(db, scan)
    filename = f"vulnscope_report_scan_{scan.id}.pdf"
    return FileResponse(
        path=str(pdf_path),
        media_type="application/pdf",
        filename=filename,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
