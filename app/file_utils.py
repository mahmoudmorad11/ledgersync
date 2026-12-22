"""SHA-256 checksums, CSV/XLSX parsing, column auto-detection, and safe exports."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import uuid
from pathlib import Path
from typing import Any

import openpyxl
from openpyxl.styles import Font, PatternFill
import pandas as pd

from app.reconciler import cents_to_decimal_str

STAGING_DIR = Path(__file__).resolve().parent.parent / "data" / "staging"
STAGING_DIR.mkdir(parents=True, exist_ok=True)

ALLOWED_EXTENSIONS = {".csv", ".xlsx"}

# Header keyword heuristics for smart auto-mapping
_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "invoice_id": ("invoice_id", "invoice", "inv no", "inv_no", "inv#", "ref #", "ref", "reference", "doc id", "bill id"),
    "vendor": ("vendor", "payee", "supplier", "merchant", "company", "client", "counterparty", "name"),
    "amount": ("amount", "total", "paid", "gross", "net", "value", "usd", "price", "payment"),
    "date": ("date", "paid date", "posted", "issue date", "invoice date", "timestamp", "txn date"),
    "entry_ref": ("entry", "ledger id", "txn id", "transaction", "bank ref", "ach ref"),
}


def sha256_bytes(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def parse_uploaded_table(filename: str, content: bytes) -> tuple[list[str], list[dict[str, str]]]:
    """Parse CSV or XLSX bytes into (headers, row_dicts) with strings preserved."""
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(f"Unsupported file format '{ext}'. Please upload .csv or .xlsx files.")

    if ext == ".csv":
        decoded = content.decode("utf-8-sig", errors="replace")
        reader = csv.DictReader(io.StringIO(decoded))
        headers = [str(h).strip() for h in (reader.fieldnames or []) if str(h).strip()]
        if not headers:
            raise ValueError(f"CSV file '{filename}' has no header row.")
        rows: list[dict[str, str]] = []
        for raw_row in reader:
            cleaned = {h: ("" if raw_row.get(h) is None else str(raw_row.get(h)).strip()) for h in headers}
            if any(cleaned.values()):
                rows.append(cleaned)
        return headers, rows

    df = pd.read_excel(io.BytesIO(content), dtype=str, engine="openpyxl")
    df = df.fillna("")
    headers = [str(c).strip() for c in df.columns if str(c).strip()]
    if not headers:
        raise ValueError(f"Excel file '{filename}' has no header row.")
    rows = []
    for record in df.to_dict(orient="records"):
        cleaned = {str(k).strip(): str(v).strip() for k, v in record.items() if str(k).strip() in headers}
        if any(cleaned.values()):
            rows.append(cleaned)
    return headers, rows


def guess_column_mapping(headers: list[str]) -> dict[str, str]:
    """Suggest best column mapping from arbitrary spreadsheet header labels."""
    mapping: dict[str, str] = {"invoice_id": "", "vendor": "", "amount": "", "date": "", "entry_ref": ""}
    lowered = [(h, h.lower().replace("-", " ").strip()) for h in headers]
    used: set[str] = set()
    for field_key, aliases in _FIELD_ALIASES.items():
        # Exact match first
        for orig, low in lowered:
            if orig in used:
                continue
            if low in aliases:
                mapping[field_key] = orig
                used.add(orig)
                break
        if mapping[field_key]:
            continue
        # Substring match fallback
        for orig, low in lowered:
            if orig in used:
                continue
            if any(alias in low for alias in aliases):
                mapping[field_key] = orig
                used.add(orig)
                break
    return mapping


def save_staging_bundle(payload: dict[str, Any]) -> str:
    token = uuid.uuid4().hex
    path = STAGING_DIR / f"{token}.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return token


def load_staging_bundle(token: str) -> dict[str, Any]:
    if not token.isalnum():
        raise ValueError("Invalid staging token.")
    path = STAGING_DIR / f"{token}.json"
    if not path.exists():
        raise FileNotFoundError("Staging upload expired or not found. Please re-upload your files.")
    return json.loads(path.read_text(encoding="utf-8"))


def delete_staging_bundle(token: str) -> None:
    if token.isalnum():
        path = STAGING_DIR / f"{token}.json"
        if path.exists():
            path.unlink()


def sanitize_formula_cell(value: Any) -> str:
    """Neutralize CSV/Excel formula injection (OWASP recommendation)."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _item_to_export_row(item: Any) -> list[str]:
    return [
        sanitize_formula_cell(item.invoice_id),
        sanitize_formula_cell(item.bucket),
        sanitize_formula_cell(item.resolution_state),
        sanitize_formula_cell(item.inv_vendor or ""),
        cents_to_decimal_str(item.inv_amount_cents),
        sanitize_formula_cell(item.inv_date or ""),
        sanitize_formula_cell(item.led_vendor or ""),
        cents_to_decimal_str(item.led_amount_cents),
        sanitize_formula_cell(item.led_date or ""),
        cents_to_decimal_str(item.variance_cents),
        sanitize_formula_cell(item.reason_summary),
        sanitize_formula_cell(item.resolution_note),
    ]


EXPORT_HEADERS = [
    "Invoice ID",
    "Bucket",
    "Resolution State",
    "Invoice Vendor",
    "Invoice Amount (USD)",
    "Invoice Date",
    "Ledger Vendor",
    "Ledger Amount (USD)",
    "Ledger Date",
    "Variance (USD)",
    "Reason",
    "Resolution Note",
]


def build_csv_bytes(items: list[Any]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(EXPORT_HEADERS)
    for item in items:
        writer.writerow(_item_to_export_row(item))
    return buf.getvalue().encode("utf-8")


def build_xlsx_bytes(run: Any, items: list[Any]) -> bytes:
    wb = openpyxl.Workbook()
    header_fill = PatternFill(start_color="1E1B4B", end_color="1E1B4B", fill_type="solid")
    header_font = Font(color="F8FAFC", bold=True)

    # Sheet 1: Summary
    ws_sum = wb.active
    ws_sum.title = "Summary"
    ws_sum.append(["Metric", "Value"])
    ws_sum.append(["Run Name", sanitize_formula_cell(run.name)])
    ws_sum.append(["Invoices File", sanitize_formula_cell(run.invoices_filename)])
    ws_sum.append(["Ledger File", sanitize_formula_cell(run.ledger_filename)])
    ws_sum.append(["Invoices SHA-256", run.invoices_sha256])
    ws_sum.append(["Ledger SHA-256", run.ledger_sha256])
    ws_sum.append(["Tolerance (USD)", cents_to_decimal_str(run.tolerance_cents)])
    ws_sum.append(["Fuzzy Match Enabled", "Yes" if run.fuzzy_enabled else "No"])
    ws_sum.append(["Fuzzy Window (Days)", run.fuzzy_window_days])
    ws_sum.append(["Total Invoiced (USD)", cents_to_decimal_str(run.total_invoiced_cents)])
    ws_sum.append(["Total Ledger (USD)", cents_to_decimal_str(run.total_ledger_cents)])
    ws_sum.append(["Net Difference (USD)", cents_to_decimal_str(run.total_ledger_cents - run.total_invoiced_cents)])
    ws_sum.append([])
    ws_sum.append(["Bucket", "Total Count", "Open Count", "Resolved/Ignored Count"])
    for bucket in ("MISMATCHED", "MISSING", "DUPLICATE", "UNBILLED", "MATCHED"):
        b_items = [i for i in items if i.bucket == bucket]
        open_c = sum(1 for i in b_items if i.resolution_state == "OPEN")
        closed_c = sum(1 for i in b_items if i.resolution_state in ("RESOLVED", "IGNORED"))
        ws_sum.append([bucket, len(b_items), open_c, closed_c])
    for row_idx in (1, 14):
        for cell in ws_sum[row_idx]:
            cell.fill = header_fill
            cell.font = header_font
    ws_sum.column_dimensions["A"].width = 28
    ws_sum.column_dimensions["B"].width = 48

    # Filtered data sheets
    sheets_spec = [
        ("Open Exceptions", [i for i in items if i.resolution_state == "OPEN"]),
        ("Mismatched", [i for i in items if i.bucket == "MISMATCHED"]),
        ("Missing", [i for i in items if i.bucket == "MISSING"]),
        ("Duplicate", [i for i in items if i.bucket == "DUPLICATE"]),
        ("Unbilled", [i for i in items if i.bucket == "UNBILLED"]),
        ("Matched", [i for i in items if i.bucket == "MATCHED"]),
        ("Resolved", [i for i in items if i.resolution_state in ("RESOLVED", "IGNORED")]),
    ]
    for title, bucket_items in sheets_spec:
        ws = wb.create_sheet(title=title)
        ws.append(EXPORT_HEADERS)
        for cell in ws[1]:
            cell.fill = header_fill
            cell.font = header_font
        for item in bucket_items:
            ws.append(_item_to_export_row(item))
        ws.auto_filter.ref = f"A1:L{max(1, len(bucket_items) + 1)}"
        for col_idx, width in enumerate([14, 13, 15, 24, 18, 13, 24, 18, 13, 15, 32, 32], start=1):
            col_letter = openpyxl.utils.get_column_letter(col_idx)
            ws.column_dimensions[col_letter].width = width

    stream = io.BytesIO()
    wb.save(stream)
    return stream.getvalue()


def get_sample_dataset() -> tuple[list[str], list[dict[str, str]], list[str], list[dict[str, str]]]:
    """32 realistic B2B invoices vs 37 ledger rows exercising every diff state."""
    inv_headers = ["Inv No", "Vendor", "Total", "Invoice Date"]
    invoices = [
        # Exact matches (14)
        {"Inv No": "INV-1001", "Vendor": "Stripe Inc", "Total": "$2,450.00", "Invoice Date": "2026-11-01"},
        {"Inv No": "INV-1002", "Vendor": "AWS Cloud Services", "Total": "$6,120.75", "Invoice Date": "2026-11-02"},
        {"Inv No": "INV-1003", "Vendor": "Figma Inc", "Total": "$840.00", "Invoice Date": "2026-11-03"},
        {"Inv No": "INV-1004", "Vendor": "Datadog Inc", "Total": "$3,210.40", "Invoice Date": "2026-11-04"},
        {"Inv No": "INV-1005", "Vendor": "Slack Technologies", "Total": "$1,125.00", "Invoice Date": "2026-11-05"},
        {"Inv No": "INV-1006", "Vendor": "Linear Orbit", "Total": "$480.00", "Invoice Date": "2026-11-06"},
        {"Inv No": "INV-1007", "Vendor": "Notion Labs", "Total": "$620.00", "Invoice Date": "2026-11-06"},
        {"Inv No": "INV-1008", "Vendor": "GitHub Enterprise", "Total": "$1,890.00", "Invoice Date": "2026-11-07"},
        {"Inv No": "INV-1009", "Vendor": "Cloudflare Inc", "Total": "$950.00", "Invoice Date": "2026-11-08"},
        {"Inv No": "INV-1010", "Vendor": "Vercel Inc", "Total": "$760.00", "Invoice Date": "2026-11-09"},
        {"Inv No": "INV-1011", "Vendor": "Snowflake Computing", "Total": "$4,880.00", "Invoice Date": "2026-11-10"},
        {"Inv No": "INV-1012", "Vendor": "HubSpot Inc", "Total": "$2,150.00", "Invoice Date": "2026-11-10"},
        {"Inv No": "INV-1013", "Vendor": "Twilio Inc", "Total": "$534.20", "Invoice Date": "2026-11-11"},
        {"Inv No": "INV-1014", "Vendor": "Zendesk Inc", "Total": "$1,340.00", "Invoice Date": "2026-11-11"},
        # Within-tolerance wire fee auto-match (1)
        {"Inv No": "INV-1015", "Vendor": "Atlassian Pty Ltd", "Total": "$1,200.00", "Invoice Date": "2026-11-12"},
        # Amount mismatches (4)
        {"Inv No": "INV-1016", "Vendor": "Ramp Business Corp", "Total": "$4,500.00", "Invoice Date": "2026-11-12"},
        {"Inv No": "INV-1017", "Vendor": "Sentry Software", "Total": "$1,820.50", "Invoice Date": "2026-11-13"},
        {"Inv No": "INV-1018", "Vendor": "MongoDB Inc", "Total": "$2,400.00", "Invoice Date": "2026-11-14"},
        {"Inv No": "INV-1019", "Vendor": "Okta Identity", "Total": "$3,100.00", "Invoice Date": "2026-11-14"},
        # Vendor typo character-level diff cases (3)
        {"Inv No": "INV-1020", "Vendor": "Acme Cloud Corp", "Total": "$890.00", "Invoice Date": "2026-11-15"},
        {"Inv No": "INV-1021", "Vendor": "DigitalOcean LLC", "Total": "$640.25", "Invoice Date": "2026-11-15"},
        {"Inv No": "INV-1022", "Vendor": "Anthropic PBC", "Total": "$2,250.00", "Invoice Date": "2026-11-16"},
        # Duplicate (x2) & Triple (x3) entries (3 invoices -> 7 ledger entries)
        {"Inv No": "INV-1023", "Vendor": "Adobe Creative", "Total": "$1,199.00", "Invoice Date": "2026-11-12"},
        {"Inv No": "INV-1024", "Vendor": "Salesforce LLC", "Total": "$5,400.00", "Invoice Date": "2026-11-14"},
        {"Inv No": "INV-1025", "Vendor": "Zoom Video Comm", "Total": "$480.00", "Invoice Date": "2026-11-16"},
        # Missing payments (2 genuine + 2 fuzzy candidates)
        {"Inv No": "INV-1026", "Vendor": "Palantir Foundry", "Total": "$8,900.00", "Invoice Date": "2026-11-18"},
        {"Inv No": "INV-1027", "Vendor": "Confluent Inc", "Total": "$1,650.00", "Invoice Date": "2026-11-19"},
        {"Inv No": "INV-1028", "Vendor": "HashiCorp Inc", "Total": "$2,100.00", "Invoice Date": "2026-11-15"},
        {"Inv No": "INV-1029", "Vendor": "PagerDuty Inc", "Total": "$745.00", "Invoice Date": "2026-11-20"},
        # Pre-resolved demo items (3)
        {"Inv No": "INV-1030", "Vendor": "Rippling People", "Total": "$3,400.00", "Invoice Date": "2026-11-08"},
        {"Inv No": "INV-1031", "Vendor": "Gusto Payroll", "Total": "$1,980.00", "Invoice Date": "2026-11-09"},
        {"Inv No": "INV-1032", "Vendor": "Dropbox Business", "Total": "$410.00", "Invoice Date": "2026-11-10"},
    ]

    led_headers = ["Ref #", "Entry ID", "Payee", "Amount", "Paid Date"]
    ledger = [
        {"Ref #": "INV-1001", "Entry ID": "LDG-5001", "Payee": "Stripe Inc", "Amount": "2450.00", "Paid Date": "2026-11-01"},
        {"Ref #": "INV-1002", "Entry ID": "LDG-5002", "Payee": "AWS Cloud Services", "Amount": "6120.75", "Paid Date": "2026-11-02"},
        {"Ref #": "INV-1003", "Entry ID": "LDG-5003", "Payee": "Figma Inc", "Amount": "840.00", "Paid Date": "2026-11-03"},
        {"Ref #": "INV-1004", "Entry ID": "LDG-5004", "Payee": "Datadog Inc", "Amount": "3210.40", "Paid Date": "2026-11-04"},
        {"Ref #": "INV-1005", "Entry ID": "LDG-5005", "Payee": "Slack Technologies", "Amount": "1125.00", "Paid Date": "2026-11-05"},
        {"Ref #": "INV-1006", "Entry ID": "LDG-5006", "Payee": "Linear Orbit", "Amount": "480.00", "Paid Date": "2026-11-06"},
        {"Ref #": "INV-1007", "Entry ID": "LDG-5007", "Payee": "Notion Labs", "Amount": "620.00", "Paid Date": "2026-11-06"},
        {"Ref #": "INV-1008", "Entry ID": "LDG-5008", "Payee": "GitHub Enterprise", "Amount": "1890.00", "Paid Date": "2026-11-07"},
        {"Ref #": "INV-1009", "Entry ID": "LDG-5009", "Payee": "Cloudflare Inc", "Amount": "950.00", "Paid Date": "2026-11-08"},
        {"Ref #": "INV-1010", "Entry ID": "LDG-5010", "Payee": "Vercel Inc", "Amount": "760.00", "Paid Date": "2026-11-09"},
        {"Ref #": "INV-1011", "Entry ID": "LDG-5011", "Payee": "Snowflake Computing", "Amount": "4880.00", "Paid Date": "2026-11-10"},
        {"Ref #": "INV-1012", "Entry ID": "LDG-5012", "Payee": "HubSpot Inc", "Amount": "2150.00", "Paid Date": "2026-11-10"},
        {"Ref #": "INV-1013", "Entry ID": "LDG-5013", "Payee": "Twilio Inc", "Amount": "534.20", "Paid Date": "2026-11-11"},
        {"Ref #": "INV-1014", "Entry ID": "LDG-5014", "Payee": "Zendesk Inc", "Amount": "1340.00", "Paid Date": "2026-11-11"},
        # Within $5 tolerance ($3.50 wire fee)
        {"Ref #": "INV-1015", "Entry ID": "LDG-5015", "Payee": "Atlassian Pty Ltd", "Amount": "1196.50", "Paid Date": "2026-11-12"},
        # Mismatched amounts
        {"Ref #": "INV-1016", "Entry ID": "LDG-5016", "Payee": "Ramp Business Corp", "Amount": "4485.00", "Paid Date": "2026-11-13"},
        {"Ref #": "INV-1017", "Entry ID": "LDG-5017", "Payee": "Sentry Software", "Amount": "1750.00", "Paid Date": "2026-11-14"},
        {"Ref #": "INV-1018", "Entry ID": "LDG-5018", "Payee": "MongoDB Inc", "Amount": "2425.00", "Paid Date": "2026-11-15"},
        {"Ref #": "INV-1019", "Entry ID": "LDG-5019", "Payee": "Okta Identity", "Amount": "3012.75", "Paid Date": "2026-11-15"},
        # Vendor typo mismatches
        {"Ref #": "INV-1020", "Entry ID": "LDG-5020", "Payee": "Acne Cloud Corp", "Amount": "890.00", "Paid Date": "2026-11-15"},
        {"Ref #": "INV-1021", "Entry ID": "LDG-5021", "Payee": "DigitalOcaen LLC", "Amount": "640.25", "Paid Date": "2026-11-16"},
        {"Ref #": "INV-1022", "Entry ID": "LDG-5022", "Payee": "Anthroplc PBC", "Amount": "2235.00", "Paid Date": "2026-11-17"},
        # Duplicate x2
        {"Ref #": "INV-1023", "Entry ID": "LDG-5023A", "Payee": "Adobe Creative", "Amount": "1199.00", "Paid Date": "2026-11-12"},
        {"Ref #": "INV-1023", "Entry ID": "LDG-5023B", "Payee": "Adobe Creative", "Amount": "1199.00", "Paid Date": "2026-11-13"},
        # Duplicate x2
        {"Ref #": "INV-1024", "Entry ID": "LDG-5024A", "Payee": "Salesforce LLC", "Amount": "5400.00", "Paid Date": "2026-11-14"},
        {"Ref #": "INV-1024", "Entry ID": "LDG-5024B", "Payee": "Salesforce LLC", "Amount": "5400.00", "Paid Date": "2026-11-15"},
        # Triple x3
        {"Ref #": "INV-1025", "Entry ID": "LDG-5025A", "Payee": "Zoom Video Comm", "Amount": "480.00", "Paid Date": "2026-11-16"},
        {"Ref #": "INV-1025", "Entry ID": "LDG-5025B", "Payee": "Zoom Video Comm", "Amount": "480.00", "Paid Date": "2026-11-16"},
        {"Ref #": "INV-1025", "Entry ID": "LDG-5025C", "Payee": "Zoom Video Comm", "Amount": "480.00", "Paid Date": "2026-11-17"},
        # Unbilled entries (2 fuzzy candidates + 2 orphans)
        {"Ref #": "ACH-7712", "Entry ID": "LDG-9001", "Payee": "HashiCorp", "Amount": "2100.00", "Paid Date": "2026-11-18"},
        {"Ref #": "WIRE-440", "Entry ID": "LDG-9002", "Payee": "PagerDuty Inc.", "Amount": "745.00", "Paid Date": "2026-11-22"},
        {"Ref #": "WIRE-882", "Entry ID": "LDG-9003", "Payee": "WeWork Global", "Amount": "3200.00", "Paid Date": "2026-11-21"},
        {"Ref #": "CARD-319", "Entry ID": "LDG-9004", "Payee": "Delta Corporate", "Amount": "589.40", "Paid Date": "2026-11-23"},
        # Pre-resolved demo items (slight wire/typo diffs)
        {"Ref #": "INV-1030", "Entry ID": "LDG-5030", "Payee": "Rippling People", "Amount": "3385.00", "Paid Date": "2026-11-08"},
        {"Ref #": "INV-1031", "Entry ID": "LDG-5031", "Payee": "Gusto Payrol", "Amount": "1980.00", "Paid Date": "2026-11-09"},
        {"Ref #": "INV-1032", "Entry ID": "LDG-5032", "Payee": "Dropbox Business", "Amount": "422.00", "Paid Date": "2026-11-10"},
    ]
    return inv_headers, invoices, led_headers, ledger
