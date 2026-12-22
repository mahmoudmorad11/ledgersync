"""LedgerSync — FastAPI application entrypoint, HTML views, JSON API, and RBAC routes."""
from __future__ import annotations

import json
import re
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from app.auth import (
    ROLE_ACCOUNTANT,
    ROLE_ADMIN,
    ROLE_AUDITOR,
    ROLE_LABELS,
    VALID_ROLES,
    get_current_user,
    get_optional_user,
    get_session_secret,
    hash_password,
    require_admin,
    require_writer,
    verify_password,
)
from app.database import Base, SessionLocal, engine, get_db
from app.file_utils import (
    build_csv_bytes,
    build_xlsx_bytes,
    delete_staging_bundle,
    get_sample_dataset,
    guess_column_mapping,
    load_staging_bundle,
    parse_uploaded_table,
    save_staging_bundle,
    sha256_bytes,
)
from app.models import AuditLog, ReconciliationItem, ReconciliationRun, User, WorkspaceSetting
from app.reconciler import char_diff_html, format_cents, parse_cents, reconcile
from app.seed import make_commit_hash, seed_database

APP_DIR = Path(__file__).resolve().parent
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
VALID_FILTERS = ("OPEN", "MISMATCHED", "MISSING", "DUPLICATE", "UNBILLED", "MATCHED", "RESOLVED")
VALID_SORTS = ("severity", "date", "amount", "vendor", "variance", "invoice_id", "status")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
    yield


app = FastAPI(title="LedgerSync", version="1.0.0", lifespan=lifespan)
app.add_middleware(
    SessionMiddleware,
    secret_key=get_session_secret(),
    session_cookie="ledgersync_session",
    same_site="lax",
    https_only=False,  # Set True behind HTTPS in production
    max_age=60 * 60 * 24 * 7,
)

app.mount("/static", StaticFiles(directory=str(APP_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(APP_DIR / "templates"))
templates.env.filters["money"] = lambda c: format_cents(c, signed=False)
templates.env.filters["smoney"] = lambda c: format_cents(c, signed=True)
templates.env.globals["role_labels"] = ROLE_LABELS


@app.exception_handler(HTTPException)
async def custom_http_exception_handler(request: Request, exc: HTTPException):
    # Preserve redirects (303 to /login) cleanly
    if exc.status_code in (301, 302, 303, 307, 308) and exc.headers and "Location" in exc.headers:
        return RedirectResponse(url=exc.headers["Location"], status_code=exc.status_code)
    wants_json = request.url.path.startswith("/api/") or (
        "application/json" in request.headers.get("accept", "")
        and "text/html" not in request.headers.get("accept", "")
    )
    if wants_json:
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    return templates.TemplateResponse(
        request=request,
        name="error.html",
        context={
            "status_code": exc.status_code,
            "detail": exc.detail,
            "user": None,
        },
        status_code=exc.status_code,
    )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _log_audit(
    db: Session,
    user: User,
    action: str,
    invoice_id: str = "-",
    transition: str = "",
    note: str = "",
    run_id: Optional[int] = None,
) -> None:
    now = datetime.now(timezone.utc)
    commit_hash = make_commit_hash(f"{user.email}-{action}-{invoice_id}-{transition}-{now.isoformat()}")
    db.add(
        AuditLog(
            commit_hash=commit_hash,
            run_id=run_id,
            user_id=user.id,
            user_email=user.email,
            user_role=user.role,
            action=action,
            invoice_id=invoice_id,
            transition=transition,
            note=note,
            created_at=now,
        )
    )


def _compute_run_stats(items: list[ReconciliationItem]) -> dict[str, Any]:
    counts = {
        "OPEN": 0,
        "MISMATCHED": 0,
        "MISSING": 0,
        "DUPLICATE": 0,
        "UNBILLED": 0,
        "MATCHED": 0,
        "RESOLVED": 0,
    }
    total_exceptions = 0
    cleared_exceptions = 0
    resolved_only = 0
    ignored_only = 0
    total_variance_open = 0

    # --- Ledger Paid Totals (+ inflows, - outflows, and Net) ---
    total_paid_pos_cents = 0
    total_paid_neg_cents = 0

    for item in items:
        led_amt = item.led_amount_cents or 0
        if led_amt > 0:
            total_paid_pos_cents += led_amt
        elif led_amt < 0:
            total_paid_neg_cents += led_amt

        if item.bucket == "MATCHED":
            counts["MATCHED"] += 1
            continue
        total_exceptions += 1
        if item.resolution_state in ("RESOLVED", "IGNORED"):
            cleared_exceptions += 1
            counts["RESOLVED"] += 1
            if item.resolution_state == "RESOLVED":
                resolved_only += 1
            else:
                ignored_only += 1
        else:
            counts["OPEN"] += 1
            counts[item.bucket] = counts.get(item.bucket, 0) + 1
            total_variance_open += abs(item.variance_cents)

    pct = 100 if total_exceptions == 0 else int(round((cleared_exceptions / total_exceptions) * 100))
    net_ledger_cents = total_paid_pos_cents + total_paid_neg_cents

    return {
        "counts": counts,
        "total_exceptions": total_exceptions,
        "cleared_exceptions": cleared_exceptions,
        "resolved_only": resolved_only,
        "ignored_only": ignored_only,
        "open_count": counts["OPEN"],
        "progress_pct": pct,
        "total_variance_open_cents": total_variance_open,
        "total_paid_pos_cents": total_paid_pos_cents,
        "total_paid_neg_cents": total_paid_neg_cents,
        "net_ledger_cents": net_ledger_cents,
        "inbox_zero": total_exceptions > 0 and counts["OPEN"] == 0,
    }


def _filter_items(items: list[ReconciliationItem], status_filter: str, q: str) -> list[ReconciliationItem]:
    f = status_filter.upper() if status_filter else "OPEN"
    if f not in VALID_FILTERS:
        f = "OPEN"
    query = q.strip().lower()
    result: list[ReconciliationItem] = []
    for item in items:
        if f == "OPEN":
            if item.bucket == "MATCHED" or item.resolution_state != "OPEN":
                continue
        elif f == "RESOLVED":
            if item.resolution_state not in ("RESOLVED", "IGNORED"):
                continue
        elif f == "MATCHED":
            if item.bucket != "MATCHED":
                continue
        else:
            if item.bucket != f or item.resolution_state != "OPEN":
                continue
        if query:
            hay = " ".join([
                item.invoice_id or "",
                item.inv_vendor or "",
                item.led_vendor or "",
                item.reason_summary or "",
                item.resolution_note or "",
            ]).lower()
            if query not in hay:
                continue
        result.append(item)
    return result


def _sort_items(items: list[ReconciliationItem], sort_by: str, sort_dir: str) -> list[ReconciliationItem]:
    field = sort_by.lower() if sort_by else "severity"
    if field not in VALID_SORTS:
        field = "severity"
    reverse = sort_dir.lower() == "desc"

    if field == "severity":
        if reverse:
            return sorted(items, key=lambda x: (x.severity_rank, -(x.impact_cents or 0), x.invoice_id or ""), reverse=True)
        return sorted(items, key=lambda x: (x.severity_rank, -(x.impact_cents or 0), x.invoice_id or ""))

    if field == "date":
        return sorted(items, key=lambda x: (x.inv_date or x.led_date or ""), reverse=reverse)
    if field == "amount":
        return sorted(items, key=lambda x: (x.inv_amount_cents if x.inv_amount_cents is not None else (x.led_amount_cents or 0)), reverse=reverse)
    if field == "vendor":
        return sorted(items, key=lambda x: (x.inv_vendor or x.led_vendor or "").lower(), reverse=reverse)
    if field == "variance":
        return sorted(items, key=lambda x: abs(x.variance_cents or 0), reverse=reverse)
    if field == "invoice_id":
        return sorted(items, key=lambda x: (x.invoice_id or "").lower(), reverse=reverse)
    if field == "status":
        return sorted(items, key=lambda x: (x.bucket or "", x.resolution_state or ""), reverse=reverse)

    return items


def _hydrate_item(item: ReconciliationItem, db: Session) -> dict[str, Any]:
    """Attach diff HTML, parsed ledger entries, fuzzy candidate, and resolver name."""
    try:
        entries = json.loads(item.led_entries_json or "[]")
    except json.JSONDecodeError:
        entries = []
    fuzzy_cand = None
    if item.fuzzy_candidate_json:
        try:
            fuzzy_cand = json.loads(item.fuzzy_candidate_json)
        except json.JSONDecodeError:
            fuzzy_cand = None

    vendor_diff_left = None
    vendor_diff_right = None
    if item.inv_vendor and item.led_vendor and item.vendor_mismatch:
        vendor_diff_left, vendor_diff_right = char_diff_html(item.inv_vendor, item.led_vendor)

    fuzzy_vendor_left = None
    fuzzy_vendor_right = None
    if fuzzy_cand:
        if item.bucket == "MISSING":
            fuzzy_vendor_left, fuzzy_vendor_right = char_diff_html(item.inv_vendor or "", fuzzy_cand.get("vendor") or "")
        else:
            fuzzy_vendor_left, fuzzy_vendor_right = char_diff_html(fuzzy_cand.get("vendor") or "", item.led_vendor or "")

    resolved_by_name = None
    if item.resolved_by_id:
        resolver = db.execute(select(User).where(User.id == item.resolved_by_id)).scalar_one_or_none()
        resolved_by_name = resolver.full_name if resolver else None

    return {
        "item": item,
        "entries": entries,
        "fuzzy": fuzzy_cand,
        "vendor_diff_left": vendor_diff_left,
        "vendor_diff_right": vendor_diff_right,
        "fuzzy_vendor_left": fuzzy_vendor_left,
        "fuzzy_vendor_right": fuzzy_vendor_right,
        "resolved_by_name": resolved_by_name,
    }


def _get_settings(db: Session) -> WorkspaceSetting:
    settings = db.execute(select(WorkspaceSetting).where(WorkspaceSetting.id == 1)).scalar_one_or_none()
    if settings is None:
        settings = WorkspaceSetting(id=1, tolerance_cents=500, fuzzy_window_days=5, fuzzy_enabled_default=True)
        db.add(settings)
        db.commit()
        db.refresh(settings)
    return settings


# ---------------------------------------------------------------------------
# Auth routes (Login / Signup / Logout)
# ---------------------------------------------------------------------------

@app.get("/", include_in_schema=False)
def root(user: Optional[User] = Depends(get_optional_user)):
    return RedirectResponse(url="/triage" if user else "/login", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, mode: str = "login", user: Optional[User] = Depends(get_optional_user)):
    if user:
        return RedirectResponse(url="/triage", status_code=303)
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={"mode": mode if mode in ("login", "signup") else "login", "error": None, "email": ""},
    )


@app.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    norm_email = email.strip().lower()
    user = db.execute(select(User).where(User.email == norm_email)).scalar_one_or_none()
    if user is None or not user.is_active or not verify_password(password, user.password_hash):
        msg = "Account is deactivated." if (user and not user.is_active) else "Invalid email or password."
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"mode": "login", "error": msg, "email": norm_email},
            status_code=401,
        )
    request.session.clear()
    request.session["user_id"] = user.id
    return RedirectResponse(url="/triage", status_code=303)


@app.post("/signup", response_class=HTMLResponse)
def signup_submit(
    request: Request,
    full_name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    norm_email = email.strip().lower()
    name = full_name.strip()
    if len(name) < 2:
        err = "Full name must be at least 2 characters."
    elif not EMAIL_RE.match(norm_email):
        err = "Please enter a valid email address."
    elif len(password) < 8 or len(password.encode("utf-8")) > 72:
        err = "Password must be between 8 and 72 characters."
    elif db.execute(select(User).where(User.email == norm_email)).scalar_one_or_none():
        err = "An account with this email already exists."
    else:
        err = None

    if err:
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"mode": "signup", "error": err, "email": norm_email},
            status_code=400,
        )

    new_user = User(
        email=norm_email,
        full_name=name,
        password_hash=hash_password(password),
        role=ROLE_ACCOUNTANT,  # Safe default least-privilege writer
        is_active=True,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    _log_audit(db, new_user, action="USER_SIGNUP", invoice_id="-", transition="NONE -> ACCOUNTANT", note=f"Self-registered {norm_email}")
    db.commit()

    request.session.clear()
    request.session["user_id"] = new_user.id
    return RedirectResponse(url="/triage", status_code=303)


@app.post("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse(url="/login", status_code=303)


# ---------------------------------------------------------------------------
# Split-Pane Diff Triage (Primary View)
# ---------------------------------------------------------------------------

@app.get("/triage", response_class=HTMLResponse)
def triage_view(
    request: Request,
    run_id: Optional[int] = Query(default=None),
    status_filter: str = Query(default="OPEN", alias="filter"),
    q: str = Query(default=""),
    sort_by: str = Query(default="severity"),
    sort_dir: str = Query(default="asc"),
    item: Optional[int] = Query(default=None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    runs = list(db.execute(select(ReconciliationRun).order_by(desc(ReconciliationRun.created_at), desc(ReconciliationRun.id))).scalars())
    norm_sort_by = sort_by.lower() if sort_by.lower() in VALID_SORTS else "severity"
    norm_sort_dir = "desc" if sort_dir.lower() == "desc" else "asc"

    if not runs:
        return templates.TemplateResponse(
            request=request,
            name="triage.html",
            context={
                "user": user,
                "active_nav": "triage",
                "runs": [],
                "run": None,
                "stats": None,
                "queue": [],
                "selected": None,
                "status_filter": "OPEN",
                "q": "",
                "sort_by": norm_sort_by,
                "sort_dir": norm_sort_dir,
                "can_write": user.role in (ROLE_ADMIN, ROLE_ACCOUNTANT),
            },
        )

    active_run = next((r for r in runs if r.id == run_id), runs[0])
    all_items = list(
        db.execute(
            select(ReconciliationItem)
            .where(ReconciliationItem.run_id == active_run.id)
            .order_by(ReconciliationItem.severity_rank, desc(ReconciliationItem.impact_cents), ReconciliationItem.invoice_id)
        ).scalars()
    )
    stats = _compute_run_stats(all_items)
    norm_filter = status_filter.upper() if status_filter.upper() in VALID_FILTERS else "OPEN"
    queue = _filter_items(all_items, norm_filter, q)
    queue = _sort_items(queue, norm_sort_by, norm_sort_dir)

    selected_item = next((i for i in queue if i.id == item), queue[0] if queue else None)
    selected_data = _hydrate_item(selected_item, db) if selected_item else None

    return templates.TemplateResponse(
        request=request,
        name="triage.html",
        context={
            "user": user,
            "active_nav": "triage",
            "runs": runs,
            "run": active_run,
            "stats": stats,
            "queue": queue,
            "selected": selected_data,
            "status_filter": norm_filter,
            "q": q,
            "sort_by": norm_sort_by,
            "sort_dir": norm_sort_dir,
            "can_write": user.role in (ROLE_ADMIN, ROLE_ACCOUNTANT),
        },
    )


@app.get("/triage/{run_id}/item/{item_id}", response_class=HTMLResponse)
def inspector_partial(
    request: Request,
    run_id: int,
    item_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    item = db.execute(
        select(ReconciliationItem).where(ReconciliationItem.id == item_id, ReconciliationItem.run_id == run_id)
    ).scalar_one_or_none()
    if item is None:
        raise HTTPException(status_code=404, detail="Reconciliation item not found.")
    run = db.execute(select(ReconciliationRun).where(ReconciliationRun.id == run_id)).scalar_one()
    return templates.TemplateResponse(
        request=request,
        name="partials/inspector.html",
        context={
            "user": user,
            "run": run,
            "selected": _hydrate_item(item, db),
            "can_write": user.role in (ROLE_ADMIN, ROLE_ACCOUNTANT),
        },
    )


@app.get("/triage/{run_id}/inbox-zero", response_class=HTMLResponse)
def inbox_zero_partial(
    request: Request,
    run_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    run = db.execute(select(ReconciliationRun).where(ReconciliationRun.id == run_id)).scalar_one_or_none()
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found.")
    items = list(db.execute(select(ReconciliationItem).where(ReconciliationItem.run_id == run_id)).scalars())
    stats = _compute_run_stats(items)
    return templates.TemplateResponse(
        request=request,
        name="partials/inbox_zero.html",
        context={"run": run, "stats": stats, "can_write": user.role in (ROLE_ADMIN, ROLE_ACCOUNTANT)},
    )


class ItemActionPayload(BaseModel):
    action: str = Field(..., pattern="^(RESOLVE|IGNORE|FUZZY_APPROVE)$")
    note: str = Field(default="", max_length=500)


@app.post("/api/runs/{run_id}/items/{item_id}/action")
def item_action(
    run_id: int,
    item_id: int,
    payload: ItemActionPayload,
    user: User = Depends(require_writer),
    db: Session = Depends(get_db),
):
    item = db.execute(
        select(ReconciliationItem).where(ReconciliationItem.id == item_id, ReconciliationItem.run_id == run_id)
    ).scalar_one_or_none()
    if item is None:
        raise HTTPException(status_code=404, detail="Item not found.")

    if item.bucket == "MATCHED":
        raise HTTPException(status_code=400, detail="Auto-matched items do not require triage resolution.")

    now = datetime.now(timezone.utc)
    note = payload.note.strip()
    affected_ids = [item.id]

    if payload.action == "FUZZY_APPROVE":
        if not item.fuzzy_pair_key:
            raise HTTPException(status_code=400, detail="No fuzzy match suggestion available for this record.")
        pair_items = list(
            db.execute(
                select(ReconciliationItem).where(
                    ReconciliationItem.run_id == run_id,
                    ReconciliationItem.fuzzy_pair_key == item.fuzzy_pair_key,
                )
            ).scalars()
        )
        default_note = note or f"Approved fuzzy match pair ({item.fuzzy_pair_key})"
        for pair_item in pair_items:
            prev_state = pair_item.resolution_state
            pair_item.resolution_state = "RESOLVED"
            pair_item.resolution_note = default_note if pair_item.id == item.id else f"Paired via fuzzy approval of {item.invoice_id}"
            pair_item.resolved_by_id = user.id
            pair_item.resolved_at = now
            if pair_item.id not in affected_ids:
                affected_ids.append(pair_item.id)
            _log_audit(
                db,
                user,
                action="FUZZY_APPROVE",
                invoice_id=pair_item.invoice_id,
                transition=f"{prev_state} -> RESOLVED",
                note=pair_item.resolution_note,
                run_id=run_id,
            )
        toast = f"Fuzzy matched {item.fuzzy_pair_key.replace('::', ' ↔ ')}"
    else:
        target_state = "RESOLVED" if payload.action == "RESOLVE" else "IGNORED"
        prev_state = item.resolution_state
        item.resolution_state = target_state
        item.resolution_note = note or (f"Marked {target_state.lower()} during triage" if not note else note)
        item.resolved_by_id = user.id
        item.resolved_at = now
        _log_audit(
            db,
            user,
            action=payload.action,
            invoice_id=item.invoice_id,
            transition=f"{item.bucket} ({prev_state}) -> {target_state}",
            note=item.resolution_note,
            run_id=run_id,
        )
        verb = "Resolved" if target_state == "RESOLVED" else "Ignored"
        toast = f"{verb} {item.invoice_id}"

    db.commit()

    all_items = list(db.execute(select(ReconciliationItem).where(ReconciliationItem.run_id == run_id)).scalars())
    stats = _compute_run_stats(all_items)
    return {
        "ok": True,
        "toast": toast,
        "affected_ids": affected_ids,
        "stats": stats,
    }


# ---------------------------------------------------------------------------
# Upload, SHA-256 Duplicate Detection, Column Mapping & Batch Creation
# ---------------------------------------------------------------------------

def _duplicate_sha_warnings(db: Session, inv_hash: str, led_hash: str) -> list[str]:
    warnings: list[str] = []
    inv_dup = db.execute(select(ReconciliationRun).where(ReconciliationRun.invoices_sha256 == inv_hash)).scalars().first()
    if inv_dup:
        warnings.append(f"Invoices file matches SHA-256 of previous run '{inv_dup.name}' ({inv_hash[:12]}…).")
    led_dup = db.execute(select(ReconciliationRun).where(ReconciliationRun.ledger_sha256 == led_hash)).scalars().first()
    if led_dup:
        warnings.append(f"Ledger file matches SHA-256 of previous run '{led_dup.name}' ({led_hash[:12]}…).")
    return warnings


@app.get("/upload", response_class=HTMLResponse)
def upload_page(
    request: Request,
    user: User = Depends(require_writer),
    db: Session = Depends(get_db),
):
    runs = list(db.execute(select(ReconciliationRun).order_by(desc(ReconciliationRun.created_at))).scalars())
    settings = _get_settings(db)
    return templates.TemplateResponse(
        request=request,
        name="upload.html",
        context={
            "user": user,
            "active_nav": "upload",
            "runs": runs,
            "settings": settings,
            "stage": None,
            "error": None,
        },
    )


@app.post("/upload/stage", response_class=HTMLResponse)
async def upload_stage(
    request: Request,
    use_sample: Optional[str] = Form(default=None),
    invoices_file: Optional[UploadFile] = File(default=None),
    ledger_file: Optional[UploadFile] = File(default=None),
    user: User = Depends(require_writer),
    db: Session = Depends(get_db),
):
    settings = _get_settings(db)
    runs = list(db.execute(select(ReconciliationRun).order_by(desc(ReconciliationRun.created_at))).scalars())
    try:
        if use_sample == "1":
            inv_headers, inv_rows, led_headers, led_rows = get_sample_dataset()
            inv_name = "sample_nov2026_invoices.csv"
            led_name = "sample_nov2026_ledger.xlsx"
            inv_hash = sha256_bytes(json.dumps(inv_rows, sort_keys=True).encode("utf-8"))
            led_hash = sha256_bytes(json.dumps(led_rows, sort_keys=True).encode("utf-8"))
        else:
            if not invoices_file or not invoices_file.filename or not ledger_file or not ledger_file.filename:
                raise ValueError("Please select both an Invoices file and a Ledger file (.csv or .xlsx).")
            inv_bytes = await invoices_file.read()
            led_bytes = await ledger_file.read()
            if not inv_bytes or not led_bytes:
                raise ValueError("One or both uploaded files are empty.")
            inv_name = Path(invoices_file.filename).name
            led_name = Path(ledger_file.filename).name
            inv_hash = sha256_bytes(inv_bytes)
            led_hash = sha256_bytes(led_bytes)
            inv_headers, inv_rows = parse_uploaded_table(inv_name, inv_bytes)
            led_headers, led_rows = parse_uploaded_table(led_name, led_bytes)
    except ValueError as exc:
        return templates.TemplateResponse(
            request=request,
            name="upload.html",
            context={
                "user": user,
                "active_nav": "upload",
                "runs": runs,
                "settings": settings,
                "stage": None,
                "error": str(exc),
            },
            status_code=400,
        )

    dup_warnings = _duplicate_sha_warnings(db, inv_hash, led_hash)
    inv_guess = guess_column_mapping(inv_headers)
    led_guess = guess_column_mapping(led_headers)
    token = save_staging_bundle({
        "inv_name": inv_name,
        "led_name": led_name,
        "inv_hash": inv_hash,
        "led_hash": led_hash,
        "inv_headers": inv_headers,
        "led_headers": led_headers,
        "inv_rows": inv_rows,
        "led_rows": led_rows,
    })

    stage_ctx = {
        "token": token,
        "default_batch_name": f"Batch — {datetime.now(timezone.utc).strftime('%b %d, %Y %H:%M UTC')}",
        "inv_name": inv_name,
        "led_name": led_name,
        "inv_hash": inv_hash,
        "led_hash": led_hash,
        "inv_row_count": len(inv_rows),
        "led_row_count": len(led_rows),
        "inv_headers": inv_headers,
        "led_headers": led_headers,
        "inv_preview": inv_rows[:4],
        "led_preview": led_rows[:4],
        "inv_guess": inv_guess,
        "led_guess": led_guess,
        "dup_warnings": dup_warnings,
    }
    return templates.TemplateResponse(
        request=request,
        name="upload.html",
        context={
            "user": user,
            "active_nav": "upload",
            "runs": runs,
            "settings": settings,
            "stage": stage_ctx,
            "error": None,
        },
    )


@app.post("/upload/run")
def upload_run(
    stage_token: str = Form(...),
    batch_name: str = Form(...),
    inv_col_invoice_id: str = Form(...),
    inv_col_vendor: str = Form(...),
    inv_col_amount: str = Form(...),
    inv_col_date: str = Form(...),
    led_col_invoice_id: str = Form(...),
    led_col_vendor: str = Form(...),
    led_col_amount: str = Form(...),
    led_col_date: str = Form(...),
    led_col_entry_ref: str = Form(default=""),
    fuzzy_enabled: Optional[str] = Form(default=None),
    user: User = Depends(require_writer),
    db: Session = Depends(get_db),
):
    bundle = load_staging_bundle(stage_token)
    settings = _get_settings(db)
    use_fuzzy = fuzzy_enabled == "on"

    inv_map = {
        "invoice_id": inv_col_invoice_id,
        "vendor": inv_col_vendor,
        "amount": inv_col_amount,
        "date": inv_col_date,
    }
    led_map = {
        "invoice_id": led_col_invoice_id,
        "vendor": led_col_vendor,
        "amount": led_col_amount,
        "date": led_col_date,
        "entry_ref": led_col_entry_ref,
    }
    result = reconcile(
        invoice_rows=bundle["inv_rows"],
        ledger_rows=bundle["led_rows"],
        inv_mapping=inv_map,
        led_mapping=led_map,
        tolerance_cents=settings.tolerance_cents,
        fuzzy_enabled=use_fuzzy,
        fuzzy_window_days=settings.fuzzy_window_days,
    )

    run = ReconciliationRun(
        name=batch_name.strip() or f"Batch {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')}",
        invoices_filename=bundle["inv_name"],
        ledger_filename=bundle["led_name"],
        invoices_sha256=bundle["inv_hash"],
        ledger_sha256=bundle["led_hash"],
        tolerance_cents=settings.tolerance_cents,
        fuzzy_enabled=use_fuzzy,
        fuzzy_window_days=settings.fuzzy_window_days,
        invoice_count=result["invoice_count"],
        ledger_count=result["ledger_count"],
        total_invoiced_cents=result["total_invoiced_cents"],
        total_ledger_cents=result["total_ledger_cents"],
        created_by_id=user.id,
    )
    db.add(run)
    db.flush()

    for rec in result["records"]:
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
                resolution_state="AUTO_MATCHED" if rec.bucket == "MATCHED" else "OPEN",
            )
        )

    _log_audit(
        db,
        user,
        action="RUN_CREATED",
        invoice_id="BATCH",
        transition="UPLOADED -> RECONCILED",
        note=f"{run.name}: {result['invoice_count']} inv vs {result['ledger_count']} ledger (tol {format_cents(settings.tolerance_cents)}, fuzzy {'on' if use_fuzzy else 'off'}).",
        run_id=run.id,
    )
    db.commit()
    delete_staging_bundle(stage_token)
    return RedirectResponse(url=f"/triage?run_id={run.id}", status_code=303)


@app.post("/runs/{run_id}/delete")
def delete_run(
    run_id: int,
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    run = db.execute(select(ReconciliationRun).where(ReconciliationRun.id == run_id)).scalar_one_or_none()
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found.")
    run_name = run.name
    db.delete(run)
    _log_audit(db, user, action="RUN_DELETED", invoice_id="BATCH", transition="ACTIVE -> DELETED", note=f"Deleted batch '{run_name}' (id={run_id})", run_id=None)
    db.commit()
    return RedirectResponse(url="/upload", status_code=303)


# ---------------------------------------------------------------------------
# Exports (CSV & Multi-Sheet XLSX via StreamingResponse)
# ---------------------------------------------------------------------------

@app.get("/export/{run_id}")
def export_run(
    run_id: int,
    fmt: str = Query(default="xlsx", alias="format"),
    bucket: str = Query(default="ALL"),
    _user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    run = db.execute(select(ReconciliationRun).where(ReconciliationRun.id == run_id)).scalar_one_or_none()
    if run is None:
        raise HTTPException(status_code=404, detail="Run not found.")
    items = list(
        db.execute(
            select(ReconciliationItem)
            .where(ReconciliationItem.run_id == run_id)
            .order_by(ReconciliationItem.severity_rank, desc(ReconciliationItem.impact_cents), ReconciliationItem.invoice_id)
        ).scalars()
    )
    safe_slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", run.name).strip("_")[:48] or f"run_{run.id}"

    if fmt.lower() == "csv":
        b = bucket.upper()
        if b == "ALL":
            filtered = items
        elif b == "OPEN":
            filtered = [i for i in items if i.bucket != "MATCHED" and i.resolution_state == "OPEN"]
        elif b == "RESOLVED":
            filtered = [i for i in items if i.resolution_state in ("RESOLVED", "IGNORED")]
        else:
            filtered = [i for i in items if i.bucket == b]
        data = build_csv_bytes(filtered)
        fname = f"{safe_slug}_{b.lower()}.csv"
        return StreamingResponse(
            iter([data]),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(fname)}"},
        )

    data = build_xlsx_bytes(run, items)
    fname = f"{safe_slug}_report.xlsx"
    return StreamingResponse(
        iter([data]),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(fname)}"},
    )


# ---------------------------------------------------------------------------
# Immutable Audit Log (git log style, read-only)
# ---------------------------------------------------------------------------

@app.get("/audit", response_class=HTMLResponse)
def audit_page(
    request: Request,
    q: str = Query(default=""),
    action: str = Query(default="ALL"),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    stmt = select(AuditLog).order_by(desc(AuditLog.created_at), desc(AuditLog.id)).limit(250)
    logs = list(db.execute(stmt).scalars())
    if action and action != "ALL":
        logs = [l for l in logs if l.action == action]
    if q.strip():
        needle = q.strip().lower()
        logs = [
            l for l in logs
            if needle in " ".join([l.commit_hash, l.user_email, l.invoice_id, l.transition, l.note, l.action]).lower()
        ]
    distinct_actions = sorted({l.action for l in db.execute(select(AuditLog)).scalars()})
    return templates.TemplateResponse(
        request=request,
        name="audit.html",
        context={
            "user": user,
            "active_nav": "audit",
            "logs": logs,
            "q": q,
            "action_filter": action,
            "distinct_actions": distinct_actions,
        },
    )


# ---------------------------------------------------------------------------
# Team & Roles Management (Admin Only)
# ---------------------------------------------------------------------------

@app.get("/team", response_class=HTMLResponse)
def team_page(
    request: Request,
    msg: Optional[str] = Query(default=None),
    err: Optional[str] = Query(default=None),
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    members = list(db.execute(select(User).order_by(User.id)).scalars())
    return templates.TemplateResponse(
        request=request,
        name="team.html",
        context={"user": user, "active_nav": "team", "members": members, "msg": msg, "err": err},
    )


@app.post("/team/invite")
def team_invite(
    full_name: str = Form(...),
    email: str = Form(...),
    role: str = Form(...),
    temp_password: str = Form(...),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    norm_email = email.strip().lower()
    if not EMAIL_RE.match(norm_email) or role not in VALID_ROLES or len(temp_password) < 8:
        return RedirectResponse(url="/team?err=" + quote("Provide a valid email, role, and 8+ char password."), status_code=303)
    if db.execute(select(User).where(User.email == norm_email)).scalar_one_or_none():
        return RedirectResponse(url="/team?err=" + quote("User email already exists."), status_code=303)

    new_user = User(
        email=norm_email,
        full_name=full_name.strip(),
        password_hash=hash_password(temp_password),
        role=role,
        is_active=True,
    )
    db.add(new_user)
    _log_audit(db, admin, action="USER_INVITED", invoice_id="-", transition=f"NEW -> {role.upper()}", note=f"Invited {norm_email}")
    db.commit()
    return RedirectResponse(url="/team?msg=" + quote(f"Added {norm_email} as {ROLE_LABELS[role]}."), status_code=303)


@app.post("/team/{member_id}/role")
def team_change_role(
    member_id: int,
    role: str = Form(...),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if role not in VALID_ROLES:
        raise HTTPException(status_code=400, detail="Invalid role.")
    member = db.execute(select(User).where(User.id == member_id)).scalar_one_or_none()
    if member is None:
        raise HTTPException(status_code=404, detail="User not found.")
    if member.id == admin.id and role != ROLE_ADMIN:
        return RedirectResponse(url="/team?err=" + quote("You cannot demote your own Admin account."), status_code=303)
    prev = member.role
    member.role = role
    _log_audit(db, admin, action="ROLE_UPDATED", invoice_id="-", transition=f"{prev.upper()} -> {role.upper()}", note=f"Updated {member.email}")
    db.commit()
    return RedirectResponse(url="/team?msg=" + quote(f"Updated {member.email} to {ROLE_LABELS[role]}."), status_code=303)


@app.post("/team/{member_id}/toggle")
def team_toggle_active(
    member_id: int,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    member = db.execute(select(User).where(User.id == member_id)).scalar_one_or_none()
    if member is None:
        raise HTTPException(status_code=404, detail="User not found.")
    if member.id == admin.id:
        return RedirectResponse(url="/team?err=" + quote("You cannot deactivate your own account."), status_code=303)
    member.is_active = not member.is_active
    status_text = "ACTIVE" if member.is_active else "DEACTIVATED"
    _log_audit(db, admin, action="USER_STATUS", invoice_id="-", transition=f"TOGGLED -> {status_text}", note=f"{member.email}")
    db.commit()
    return RedirectResponse(url="/team?msg=" + quote(f"{member.email} is now {status_text.lower()}."), status_code=303)


# ---------------------------------------------------------------------------
# Workspace Settings (Admin Only)
# ---------------------------------------------------------------------------

@app.get("/settings", response_class=HTMLResponse)
def settings_page(
    request: Request,
    msg: Optional[str] = Query(default=None),
    err: Optional[str] = Query(default=None),
    user: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    settings = _get_settings(db)
    return templates.TemplateResponse(
        request=request,
        name="settings.html",
        context={
            "user": user,
            "active_nav": "settings",
            "settings": settings,
            "tolerance_dollars": f"{settings.tolerance_cents / 100:.2f}",
            "msg": msg,
            "err": err,
        },
    )


@app.post("/settings")
def settings_update(
    tolerance_dollars: str = Form(...),
    fuzzy_window_days: int = Form(...),
    fuzzy_enabled_default: Optional[str] = Form(default=None),
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    try:
        tol_cents = parse_cents(tolerance_dollars)
        if tol_cents < 0 or tol_cents > 1_000_000:
            raise ValueError("Tolerance must be between $0.00 and $10,000.00.")
        if fuzzy_window_days < 0 or fuzzy_window_days > 60:
            raise ValueError("Fuzzy date window must be between 0 and 60 days.")
    except ValueError as exc:
        return RedirectResponse(url="/settings?err=" + quote(str(exc)), status_code=303)

    settings = _get_settings(db)
    old_tol = format_cents(settings.tolerance_cents)
    old_win = settings.fuzzy_window_days
    settings.tolerance_cents = tol_cents
    settings.fuzzy_window_days = int(fuzzy_window_days)
    settings.fuzzy_enabled_default = fuzzy_enabled_default == "on"
    settings.updated_by_id = admin.id
    _log_audit(
        db,
        admin,
        action="SETTINGS_UPDATED",
        invoice_id="CONFIG",
        transition=f"{old_tol}/±{old_win}d -> {format_cents(tol_cents)}/±{fuzzy_window_days}d",
        note=f"Fuzzy default: {'enabled' if settings.fuzzy_enabled_default else 'disabled'}",
    )
    db.commit()
    return RedirectResponse(url="/settings?msg=" + quote("Workspace reconciliation settings saved."), status_code=303)