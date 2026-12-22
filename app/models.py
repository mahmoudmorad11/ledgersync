"""SQLAlchemy ORM models for LedgerSync."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="accountant")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class WorkspaceSetting(Base):
    __tablename__ = "workspace_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tolerance_cents: Mapped[int] = mapped_column(Integer, nullable=False, default=500)  # $5.00
    fuzzy_window_days: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    fuzzy_enabled_default: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    updated_by_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class ReconciliationRun(Base):
    __tablename__ = "reconciliation_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    invoices_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    ledger_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    invoices_sha256: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    ledger_sha256: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    tolerance_cents: Mapped[int] = mapped_column(Integer, nullable=False, default=500)
    fuzzy_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    fuzzy_window_days: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    invoice_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    ledger_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_invoiced_cents: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_ledger_cents: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_by_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    created_by: Mapped[User] = relationship("User")
    items: Mapped[list["ReconciliationItem"]] = relationship(
        "ReconciliationItem",
        back_populates="run",
        cascade="all, delete-orphan",
    )


class ReconciliationItem(Base):
    __tablename__ = "reconciliation_items"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("reconciliation_runs.id", ondelete="CASCADE"), index=True, nullable=False)
    invoice_id: Mapped[str] = mapped_column(String(80), index=True, nullable=False)
    bucket: Mapped[str] = mapped_column(String(24), index=True, nullable=False)
    # MATCHED | MISMATCHED | MISSING | DUPLICATE | UNBILLED
    severity_rank: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    reason_summary: Mapped[str] = mapped_column(String(255), nullable=False, default="")

    inv_vendor: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    inv_amount_cents: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    inv_date: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)

    led_vendor: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    led_amount_cents: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    led_date: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    led_entries_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")

    variance_cents: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    impact_cents: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    vendor_mismatch: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    within_tolerance: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    fuzzy_pair_key: Mapped[Optional[str]] = mapped_column(String(80), index=True, nullable=True)
    fuzzy_candidate_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    fuzzy_score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)  # 0..100 integer pct

    resolution_state: Mapped[str] = mapped_column(String(24), index=True, nullable=False, default="OPEN")
    # AUTO_MATCHED | OPEN | RESOLVED | IGNORED
    resolution_note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    resolved_by_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    run: Mapped[ReconciliationRun] = relationship("ReconciliationRun", back_populates="items")
    resolved_by: Mapped[Optional[User]] = relationship("User")


class AuditLog(Base):
    """Append-only immutable audit timeline (no update/delete routes exposed)."""
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    commit_hash: Mapped[str] = mapped_column(String(12), index=True, nullable=False)
    run_id: Mapped[Optional[int]] = mapped_column(Integer, index=True, nullable=True)
    user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id"), nullable=True)
    user_email: Mapped[str] = mapped_column(String(255), nullable=False)
    user_role: Mapped[str] = mapped_column(String(32), nullable=False)
    action: Mapped[str] = mapped_column(String(48), nullable=False)
    invoice_id: Mapped[str] = mapped_column(String(80), nullable=False, default="-")
    transition: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
