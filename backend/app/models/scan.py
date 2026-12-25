"""Scan ORM model."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Scan(Base):
    """Represents a single authorized vulnerability assessment run."""

    __tablename__ = "scans"
    __table_args__ = (
        Index("ix_scans_user_status", "user_id", "status"),
        Index("ix_scans_user_target", "user_id", "normalized_target"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    normalized_target: Mapped[str] = mapped_column(String(2048), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(20), default="queued", nullable=False, index=True)
    authorization_confirmed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    authorization_timestamp: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    scan_mode: Mapped[str] = mapped_column(String(20), default="public", nullable=False)
    enabled_modules: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    progress: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    current_module: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    module_statuses: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    total_findings: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, nullable=False, index=True)

    user = relationship("User", back_populates="scans")
    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")
