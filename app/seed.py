"""Idempotent database seeding: 3 demo RBAC users, settings, initial run & audit trail."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth import ROLE_ACCOUNTANT, ROLE_ADMIN, ROLE_AUDITOR, hash_password
from app.file_utils import get_sample_dataset, sha256_bytes
from app.models import AuditLog, ReconciliationItem, ReconciliationRun, User, WorkspaceSetting
from app.reconciler import reconcile


def make_commit_hash(seed_text: str) -> str:
    return hashlib.sha256(seed_text.encode("utf-8")).hexdigest()[:7]


def seed_database(db: Session) -> None:
    """Populate demo users, default settings, initial run, and audit logs if empty."""
    existing_admin = db.execute(select(User).where(User.email == "admin@ledgersync.app")).scalar_one_or_none()
    if existing_admin is None:
        users = [
            User(
                email="admin@ledgersync.app",
                full_name="Maya Chen",
                password_hash=hash_password("Admin@123"),
                role=ROLE_ADMIN,
                is_active=True,
            ),
            User(
                email="accountant@ledgersync.app",
                full_name="David Alvarez",
                password_hash=hash_password("Account@123"),
                role=ROLE_ACCOUNTANT,
                is_active=True,
            ),
            User(
                email="auditor@ledgersync.app",
                full_name="Priya Nair",
                password_hash=hash_password("Audit@123"),
                role=ROLE_AUDITOR,
                is_active=True,
            ),
        ]
        db.add_all(users)
        db.commit()

    admin = db.execute(select(User).where(User.email == "admin@ledgersync.app")).scalar_one()
    accountant = db.execute(select(User).where(User.email == "accountant@ledgersync.app")).scalar_one()

    settings = db.execute(select(WorkspaceSetting).where(WorkspaceSetting.id == 1)).scalar_one_or_none()
    if settings is None:
        settings = WorkspaceSetting(
            id=1,
            tolerance_cents=500,
            fuzzy_window_days=5,
            fuzzy_enabled_default=True,
            updated_by_id=admin.id,
        )
        db.add(settings)
        db.commit()

    existing_run = db.execute(select(ReconciliationRun)).scalars().first()
    if existing_run is not None:
        return

    _, inv_rows, _, led_rows = get_sample_dataset()
    inv_bytes = json.dumps(inv_rows, sort_keys=True).encode("utf-8")
    led_bytes = json.dumps(led_rows, sort_keys=True).encode("utf-8")

    result = reconcile(
        invoice_rows=inv_rows,
        ledger_rows=led_rows,
        inv_mapping={"invoice_id": "Inv No", "vendor": "Vendor", "amount": "Total", "date": "Invoice Date"},
        led_mapping={"invoice_id": "Ref #", "vendor": "Payee", "amount": "Amount", "date": "Paid Date", "entry_ref": "Entry ID"},
        tolerance_cents=settings.tolerance_cents,
        fuzzy_enabled=True,
        fuzzy_window_days=settings.fuzzy_window_days,
    )

    base_time = datetime.now(timezone.utc) - timedelta(hours=3)
    run = ReconciliationRun(
        name="Nov 2026 AP Close — Batch #14",
        invoices_filename="nov2026_invoices.csv",
        ledger_filename="nov2026_bank_ledger.xlsx",
        invoices_sha256=sha256_bytes(inv_bytes),
        ledger_sha256=sha256_bytes(led_bytes),
        tolerance_cents=settings.tolerance_cents,
        fuzzy_enabled=True,
        fuzzy_window_days=settings.fuzzy_window_days,
        invoice_count=result["invoice_count"],
        ledger_count=result["ledger_count"],
        total_invoiced_cents=result["total_invoiced_cents"],
        total_ledger_cents=result["total_ledger_cents"],
        created_by_id=accountant.id,
        created_at=base_time,
    )
    db.add(run)
    db.flush()

    db.add(
        AuditLog(
            commit_hash=make_commit_hash(f"run-create-{run.id}-{base_time.isoformat()}"),
            run_id=run.id,
            user_id=accountant.id,
            user_email=accountant.email,
            user_role=accountant.role,
            action="RUN_CREATED",
            invoice_id="BATCH",
            transition="UPLOADED -> RECONCILED",
            note=f"Reconciled {result['invoice_count']} invoices vs {result['ledger_count']} ledger rows (tol $5.00, fuzzy ±5d).",
            created_at=base_time,
        )
    )

    pre_resolved = {
        "INV-1030": ("RESOLVED", accountant, "Confirmed $15.00 intermediary wire fee deducted by Chase.", 42),
        "INV-1031": ("RESOLVED", admin, "Bank truncation typo ('Payrol'); vendor ID verified.", 88),
        "INV-1032": ("IGNORED", accountant, "Approved $12.00 pro-rata seat add-on on card receipt.", 121),
    }

    for rec in result["records"]:
        res_state = "AUTO_MATCHED" if rec.bucket == "MATCHED" else "OPEN"
        res_note = ""
        res_by = None
        res_at = None
        if rec.invoice_id in pre_resolved:
            state, actor, note, mins = pre_resolved[rec.invoice_id]
            res_state = state
            res_note = note
            res_by = actor.id
            res_at = base_time + timedelta(minutes=mins)
            db.add(
                AuditLog(
                    commit_hash=make_commit_hash(f"{rec.invoice_id}-{state}-{res_at.isoformat()}"),
                    run_id=run.id,
                    user_id=actor.id,
                    user_email=actor.email,
                    user_role=actor.role,
                    action="RESOLVE" if state == "RESOLVED" else "IGNORE",
                    invoice_id=rec.invoice_id,
                    transition=f"{rec.bucket} -> {state}",
                    note=note,
                    created_at=res_at,
                )
            )

        db.add(
            ReconciliationItem(
                run_id=run.id,
                invoice_id=rec.invoice_id,
                bucket=rec.bucket,
                severity_rank=rec.severity_rank,
                reason_summary=rec.reason_summary,
                inv_vendor=rec.inv_vendor,
                inv_amount_cents=rec.inv_amount_cents,
                inv_date=rec.inv_date,
                led_vendor=rec.led_vendor,
                led_amount_cents=rec.led_amount_cents,
                led_date=rec.led_date,
                led_entries_json=json.dumps(rec.led_entries),
                variance_cents=rec.variance_cents,
                impact_cents=rec.impact_cents,
                vendor_mismatch=rec.vendor_mismatch,
                within_tolerance=rec.within_tolerance,
                fuzzy_pair_key=rec.fuzzy_pair_key,
                fuzzy_candidate_json=json.dumps(rec.fuzzy_candidate) if rec.fuzzy_candidate else None,
                fuzzy_score=rec.fuzzy_score,
                resolution_state=res_state,
                resolution_note=res_note,
                resolved_by_id=res_by,
                resolved_at=res_at,
            )
        )

    db.commit()
