"""Pure-Python reconciliation engine (zero web or database imports).

Core guarantees:
- All money arithmetic uses exact integer cents derived via decimal.Decimal.
- Rows are indexed in Python dict hash maps (dict[str, list[dict]]) in O(n)
  so duplicate and triple ledger entries are never overwritten.
- Vendor mismatches compute safe character-level HTML diffs via difflib.SequenceMatcher.
- Unmatched MISSING and UNBILLED rows optionally link via fuzzy matching
  (vendor similarity + amount tolerance + datetime.timedelta window).
"""
from __future__ import annotations

import difflib
import html
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any, Optional

SEVERITY_ORDER: dict[str, int] = {
    "DUPLICATE": 1,
    "MISMATCHED": 2,
    "MISSING": 3,
    "UNBILLED": 4,
    "MATCHED": 5,
}

_CURRENCY_CLEAN_RE = re.compile(r"[^0-9.\-()]")
_SPACE_RE = re.compile(r"\s+")
_PUNCT_RE = re.compile(r"[^a-z0-9]+")


def parse_cents(raw_value: Any) -> int:
    """Convert currency strings/numbers into exact integer cents via Decimal."""
    if raw_value is None:
        return 0
    if isinstance(raw_value, bool):
        raise ValueError(f"Invalid currency value: {raw_value!r}")
    if isinstance(raw_value, int):
        return raw_value * 100
    text = str(raw_value).strip()
    if not text or text.lower() in {"nan", "none", "null", "-"}:
        return 0
    cleaned = _CURRENCY_CLEAN_RE.sub("", text)
    negative = False
    if cleaned.startswith("(") and cleaned.endswith(")"):
        negative = True
        cleaned = cleaned[1:-1]
    if not cleaned:
        raise ValueError(f"Cannot parse amount: {raw_value!r}")
    try:
        dec = Decimal(cleaned)
    except InvalidOperation as exc:
        raise ValueError(f"Cannot parse amount: {raw_value!r}") from exc
    if negative:
        dec = -abs(dec)
    cents = (dec * Decimal("100")).quantize(Decimal("1"), rounding=ROUND_HALF_UP)
    return int(cents)


def format_cents(cents: Optional[int], signed: bool = False) -> str:
    """Format integer cents into aligned USD text without float arithmetic."""
    if cents is None:
        return "—"
    neg = cents < 0
    abs_cents = abs(cents)
    dollars, rem = divmod(abs_cents, 100)
    sign = "-" if neg else ("+" if signed and cents > 0 else "")
    return f"{sign}${dollars:,}.{rem:02d}"


def cents_to_decimal_str(cents: Optional[int]) -> str:
    """Exact plain decimal string (e.g., 1234.50) for CSV/XLSX exports."""
    if cents is None:
        return ""
    neg = "-" if cents < 0 else ""
    dollars, rem = divmod(abs(cents), 100)
    return f"{neg}{dollars}.{rem:02d}"


def normalize_invoice_id(raw_id: Any) -> str:
    """Normalize invoice reference keys for deterministic O(1) hash-map lookups."""
    text = "" if raw_id is None else str(raw_id).strip().upper()
    if text.lower() in {"nan", "none", "null"}:
        return ""
    return _SPACE_RE.sub("", text)


def normalize_vendor(raw_vendor: Any) -> str:
    """Lowercase alphanumeric vendor normalization for equality checks."""
    text = "" if raw_vendor is None else str(raw_vendor).strip().lower()
    if text in {"nan", "none", "null"}:
        return ""
    return _PUNCT_RE.sub(" ", text).strip()


def parse_iso_date(raw_date: Any) -> Optional[date]:
    """Parse common date formats into datetime.date; return None if unparseable."""
    if raw_date is None:
        return None
    if isinstance(raw_date, datetime):
        return raw_date.date()
    if isinstance(raw_date, date):
        return raw_date
    text = str(raw_date).strip()
    if not text or text.lower() in {"nan", "none", "null", "nat"}:
        return None
    # Strip trailing time portion if ISO timestamp
    head = text.split("T")[0].split(" ")[0]
    for fmt in ("%Y-%m-%d", "%m/%d/%Y", "%d/%m/%Y", "%Y/%m/%d", "%m-%d-%Y", "%b %d, %Y", "%d-%b-%Y"):
        try:
            return datetime.strptime(head if fmt in ("%Y-%m-%d", "%m/%d/%Y", "%d/%m/%Y", "%Y/%m/%d", "%m-%d-%Y") else text, fmt).date()
        except ValueError:
            continue
    return None


def char_diff_html(expected: str, actual: str) -> tuple[str, str]:
    """Return XSS-safe side-by-side HTML strings with character-level highlights."""
    left_parts: list[str] = []
    right_parts: list[str] = []
    matcher = difflib.SequenceMatcher(None, expected, actual, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        l_seg = html.escape(expected[i1:i2])
        r_seg = html.escape(actual[j1:j2])
        if tag == "equal":
            left_parts.append(l_seg)
            right_parts.append(r_seg)
        elif tag == "replace":
            left_parts.append(f'<mark class="diff-char-del">{l_seg}</mark>')
            right_parts.append(f'<mark class="diff-char-add">{r_seg}</mark>')
        elif tag == "delete":
            left_parts.append(f'<mark class="diff-char-del">{l_seg}</mark>')
        elif tag == "insert":
            right_parts.append(f'<mark class="diff-char-add">{r_seg}</mark>')
    return "".join(left_parts), "".join(right_parts)


def vendor_similarity(left: str, right: str) -> float:
    """Compute similarity ratio [0.0, 1.0] between normalized vendor names."""
    a, b = normalize_vendor(left), normalize_vendor(right)
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    return difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()


@dataclass
class ReconciledRecord:
    invoice_id: str
    bucket: str  # MATCHED | MISMATCHED | MISSING | DUPLICATE | UNBILLED
    severity_rank: int
    reason_summary: str
    inv_vendor: Optional[str] = None
    inv_amount_cents: Optional[int] = None
    inv_date: Optional[str] = None
    led_vendor: Optional[str] = None
    led_amount_cents: Optional[int] = None
    led_date: Optional[str] = None
    led_entries: list[dict[str, Any]] = field(default_factory=list)
    variance_cents: int = 0
    impact_cents: int = 0
    vendor_mismatch: bool = False
    within_tolerance: bool = False
    fuzzy_pair_key: Optional[str] = None
    fuzzy_candidate: Optional[dict[str, Any]] = None
    fuzzy_score: Optional[int] = None


def _clean_text(value: Any) -> str:
    if value is None:
        return ""
    s = str(value).strip()
    return "" if s.lower() in {"nan", "none", "null"} else s


def _normalize_row(row: dict[str, Any], mapping: dict[str, str], fallback_idx: int, prefix: str) -> dict[str, Any]:
    raw_id = row.get(mapping["invoice_id"], "")
    norm_id = normalize_invoice_id(raw_id) or f"{prefix}-NOID-{fallback_idx:04d}"
    raw_date = _clean_text(row.get(mapping["date"], ""))
    parsed_date = parse_iso_date(raw_date)
    iso_date = parsed_date.isoformat() if parsed_date else raw_date
    raw_ref = _clean_text(row.get(mapping.get("entry_ref", ""), "")) if mapping.get("entry_ref") else ""
    return {
        "invoice_id": norm_id,
        "raw_invoice_id": _clean_text(raw_id) or norm_id,
        "vendor": _clean_text(row.get(mapping["vendor"], "")) or "Unknown Vendor",
        "amount_cents": parse_cents(row.get(mapping["amount"], 0)),
        "date": iso_date,
        "parsed_date": parsed_date,
        "entry_ref": raw_ref or f"{prefix}-{fallback_idx:04d}",
    }


def reconcile(
    invoice_rows: list[dict[str, Any]],
    ledger_rows: list[dict[str, Any]],
    inv_mapping: dict[str, str],
    led_mapping: dict[str, str],
    tolerance_cents: int = 500,
    fuzzy_enabled: bool = True,
    fuzzy_window_days: int = 5,
    min_vendor_similarity: float = 0.72,
) -> dict[str, Any]:
    """Run O(n) hash-map reconciliation and return sorted records + exact totals."""
    invoices = [_normalize_row(r, inv_mapping, i + 1, "INV") for i, r in enumerate(invoice_rows)]
    ledgers = [_normalize_row(r, led_mapping, i + 1, "LDG") for i, r in enumerate(ledger_rows)]

    # O(n) hash-map grouping — lists preserve duplicates/triples without overwriting.
    inv_map: dict[str, list[dict[str, Any]]] = {}
    for row in invoices:
        inv_map.setdefault(row["invoice_id"], []).append(row)

    led_map: dict[str, list[dict[str, Any]]] = {}
    for row in ledgers:
        led_map.setdefault(row["invoice_id"], []).append(row)

    records: list[ReconciledRecord] = []
    missing_refs: list[ReconciledRecord] = []
    unbilled_refs: list[ReconciledRecord] = []

    for inv_id, inv_list in inv_map.items():
        primary_inv = inv_list[0]
        # Sum if duplicate invoice IDs exist on expected side, keeping detail intact
        expected_cents = sum(x["amount_cents"] for x in inv_list)
        matched_led = led_map.get(inv_id, [])

        if len(matched_led) == 0:
            rec = ReconciledRecord(
                invoice_id=inv_id,
                bucket="MISSING",
                severity_rank=SEVERITY_ORDER["MISSING"],
                reason_summary="Missing in ledger",
                inv_vendor=primary_inv["vendor"],
                inv_amount_cents=expected_cents,
                inv_date=primary_inv["date"],
                variance_cents=-expected_cents,
                impact_cents=abs(expected_cents),
            )
            records.append(rec)
            missing_refs.append(rec)

        elif len(matched_led) >= 2:
            total_led = sum(x["amount_cents"] for x in matched_led)
            excess = total_led - expected_cents
            label = "Triple entry" if len(matched_led) == 3 else f"Duplicate (×{len(matched_led)})"
            entries_payload = [
                {
                    "entry_num": idx + 1,
                    "entry_ref": entry["entry_ref"],
                    "vendor": entry["vendor"],
                    "amount_cents": entry["amount_cents"],
                    "date": entry["date"],
                }
                for idx, entry in enumerate(matched_led)
            ]
            vendor_diff = any(normalize_vendor(e["vendor"]) != normalize_vendor(primary_inv["vendor"]) for e in matched_led)
            records.append(
                ReconciledRecord(
                    invoice_id=inv_id,
                    bucket="DUPLICATE",
                    severity_rank=SEVERITY_ORDER["DUPLICATE"],
                    reason_summary=f"{label} · {format_cents(excess, signed=True)} exposure",
                    inv_vendor=primary_inv["vendor"],
                    inv_amount_cents=expected_cents,
                    inv_date=primary_inv["date"],
                    led_vendor=matched_led[0]["vendor"],
                    led_amount_cents=total_led,
                    led_date=matched_led[0]["date"],
                    led_entries=entries_payload,
                    variance_cents=excess,
                    impact_cents=abs(excess) if excess != 0 else abs(total_led),
                    vendor_mismatch=vendor_diff,
                )
            )

        else:
            led = matched_led[0]
            variance = led["amount_cents"] - expected_cents
            vendor_diff = normalize_vendor(primary_inv["vendor"]) != normalize_vendor(led["vendor"])
            entry_payload = [
                {
                    "entry_num": 1,
                    "entry_ref": led["entry_ref"],
                    "vendor": led["vendor"],
                    "amount_cents": led["amount_cents"],
                    "date": led["date"],
                }
            ]

            if abs(variance) <= tolerance_cents and not vendor_diff:
                within_tol = variance != 0
                note = f"Matched within {format_cents(tolerance_cents)} tolerance ({format_cents(variance, signed=True)})" if within_tol else "Exact match"
                records.append(
                    ReconciledRecord(
                        invoice_id=inv_id,
                        bucket="MATCHED",
                        severity_rank=SEVERITY_ORDER["MATCHED"],
                        reason_summary=note,
                        inv_vendor=primary_inv["vendor"],
                        inv_amount_cents=expected_cents,
                        inv_date=primary_inv["date"],
                        led_vendor=led["vendor"],
                        led_amount_cents=led["amount_cents"],
                        led_date=led["date"],
                        led_entries=entry_payload,
                        variance_cents=variance,
                        impact_cents=abs(variance),
                        within_tolerance=within_tol,
                    )
                )
            else:
                parts: list[str] = []
                if abs(variance) > tolerance_cents:
                    parts.append(f"{format_cents(variance, signed=True)} {'overpaid' if variance > 0 else 'underpaid'}")
                elif variance != 0:
                    parts.append(f"{format_cents(variance, signed=True)} diff")
                if vendor_diff:
                    parts.append("Vendor name mismatch")
                records.append(
                    ReconciledRecord(
                        invoice_id=inv_id,
                        bucket="MISMATCHED",
                        severity_rank=SEVERITY_ORDER["MISMATCHED"],
                        reason_summary=" · ".join(parts) or "Field mismatch",
                        inv_vendor=primary_inv["vendor"],
                        inv_amount_cents=expected_cents,
                        inv_date=primary_inv["date"],
                        led_vendor=led["vendor"],
                        led_amount_cents=led["amount_cents"],
                        led_date=led["date"],
                        led_entries=entry_payload,
                        variance_cents=variance,
                        impact_cents=abs(variance) if abs(variance) > 0 else 1,
                        vendor_mismatch=vendor_diff,
                    )
                )

    for led_id, led_list in led_map.items():
        if led_id in inv_map:
            continue
        total_led = sum(x["amount_cents"] for x in led_list)
        primary_led = led_list[0]
        entries_payload = [
            {
                "entry_num": idx + 1,
                "entry_ref": entry["entry_ref"],
                "vendor": entry["vendor"],
                "amount_cents": entry["amount_cents"],
                "date": entry["date"],
            }
            for idx, entry in enumerate(led_list)
        ]
        summary = "Unbilled orphan payment" if len(led_list) == 1 else f"Unbilled duplicate (×{len(led_list)})"
        rec = ReconciledRecord(
            invoice_id=led_id,
            bucket="UNBILLED",
            severity_rank=SEVERITY_ORDER["UNBILLED"],
            reason_summary=summary,
            led_vendor=primary_led["vendor"],
            led_amount_cents=total_led,
            led_date=primary_led["date"],
            led_entries=entries_payload,
            variance_cents=total_led,
            impact_cents=abs(total_led),
        )
        records.append(rec)
        unbilled_refs.append(rec)

    # Smart fuzzy-match pass: Vendor similarity + Amount tolerance + Date (±window days)
    if fuzzy_enabled and missing_refs and unbilled_refs:
        window = timedelta(days=max(0, int(fuzzy_window_days)))
        candidate_pairs: list[tuple[float, int, ReconciledRecord, ReconciledRecord]] = []
        for miss in missing_refs:
            m_date = parse_iso_date(miss.inv_date)
            for unb in unbilled_refs:
                if unb.led_amount_cents is None or miss.inv_amount_cents is None:
                    continue
                if abs(unb.led_amount_cents - miss.inv_amount_cents) > tolerance_cents:
                    continue
                sim = vendor_similarity(miss.inv_vendor or "", unb.led_vendor or "")
                if sim < min_vendor_similarity:
                    continue
                u_date = parse_iso_date(unb.led_date)
                date_delta = 999
                if m_date and u_date:
                    delta = abs(u_date - m_date)
                    if delta > window:
                        continue
                    date_delta = delta.days
                elif m_date or u_date:
                    continue
                candidate_pairs.append((sim, date_delta, miss, unb))

        # Best score first, closest date tie-breaker; one-to-one greedy pairing
        candidate_pairs.sort(key=lambda t: (-t[0], t[1]))
        used_missing: set[str] = set()
        used_unbilled: set[str] = set()
        for sim, date_delta, miss, unb in candidate_pairs:
            if miss.invoice_id in used_missing or unb.invoice_id in used_unbilled:
                continue
            used_missing.add(miss.invoice_id)
            used_unbilled.add(unb.invoice_id)
            pair_key = f"{miss.invoice_id}::{unb.invoice_id}"
            score_pct = min(99, max(70, int(round(sim * 100)) - (date_delta * 2)))
            miss.fuzzy_pair_key = pair_key
            miss.fuzzy_score = score_pct
            miss.fuzzy_candidate = {
                "counterpart_id": unb.invoice_id,
                "counterpart_bucket": "UNBILLED",
                "vendor": unb.led_vendor,
                "amount_cents": unb.led_amount_cents,
                "date": unb.led_date,
                "date_delta_days": date_delta,
                "score_pct": score_pct,
            }
            unb.fuzzy_pair_key = pair_key
            unb.fuzzy_score = score_pct
            unb.fuzzy_candidate = {
                "counterpart_id": miss.invoice_id,
                "counterpart_bucket": "MISSING",
                "vendor": miss.inv_vendor,
                "amount_cents": miss.inv_amount_cents,
                "date": miss.inv_date,
                "date_delta_days": date_delta,
                "score_pct": score_pct,
            }

    # Deterministic priority ordering using Python sorted()
    sorted_records = sorted(
        records,
        key=lambda r: (r.severity_rank, -r.impact_cents, r.invoice_id),
    )

    total_invoiced_cents = sum(x["amount_cents"] for x in invoices)
    total_ledger_cents = sum(x["amount_cents"] for x in ledgers)

    return {
        "records": sorted_records,
        "invoice_count": len(invoices),
        "ledger_count": len(ledgers),
        "total_invoiced_cents": total_invoiced_cents,
        "total_ledger_cents": total_ledger_cents,
    }
