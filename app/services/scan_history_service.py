"""Secure, parameterized scan history query, signal extraction, and ownership helpers."""

from __future__ import annotations

import json
from datetime import datetime, time, timezone
from typing import Any

from sqlalchemy import or_

from app.models import URLScanHistory

ALLOWED_DECISIONS = frozenset({"phishing", "legitimate"})
ALLOWED_RISK_LEVELS = frozenset({"LOW", "MODERATE", "HIGH", "CRITICAL"})
ALLOWED_SORTS = {
    "newest": (URLScanHistory.created_at.desc(), URLScanHistory.id.desc()),
    "oldest": (URLScanHistory.created_at.asc(), URLScanHistory.id.asc()),
    "risk_desc": (URLScanHistory.risk_score.desc(), URLScanHistory.id.desc()),
    "risk_asc": (URLScanHistory.risk_score.asc(), URLScanHistory.id.desc()),
}
ALLOWED_PER_PAGE = (5, 10, 25, 50)


def _escape_like(term: str) -> str:
    """Escape SQL LIKE wildcards so literal user search characters match safely."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def extract_important_signals_from_payload(
    *,
    rule_assessment: dict[str, Any] | None = None,
    explanation: dict[str, Any] | None = None,
    validation: dict[str, Any] | None = None,
    limit: int = 4,
) -> list[dict[str, str]]:
    """Distill compact, human-readable important detection signals for storage/listing."""
    signals: list[dict[str, str]] = []
    seen_labels: set[str] = set()

    if isinstance(rule_assessment, dict):
        for sig in rule_assessment.get("triggered_signals") or []:
            label = str(sig.get("name") or sig.get("rule_id") or "").strip()
            if label and label not in seen_labels:
                seen_labels.add(label)
                signals.append(
                    {
                        "source": "rule",
                        "label": label,
                        "severity": str(sig.get("severity") or "medium").lower(),
                    }
                )
            if len(signals) >= limit:
                return signals

    if isinstance(validation, dict):
        for flag in validation.get("suspicious_flags") or []:
            label = f"flag:{flag}"
            if label not in seen_labels:
                seen_labels.add(label)
                signals.append({"source": "validator", "label": label, "severity": "medium"})
            if len(signals) >= limit:
                return signals

    if isinstance(explanation, dict):
        for feat in explanation.get("top_5_influential_features") or []:
            feat_name = str(feat.get("feature") or "").strip()
            contrib = float(feat.get("shap_contribution") or 0.0)
            if not feat_name:
                continue
            sign = "+" if contrib >= 0 else ""
            label = f"{feat_name} ({sign}{contrib:.2f} SHAP)"
            if feat_name not in seen_labels:
                seen_labels.add(feat_name)
                signals.append(
                    {
                        "source": "shap",
                        "label": label,
                        "severity": "high" if contrib > 0.5 else ("low" if contrib < 0 else "medium"),
                    }
                )
            if len(signals) >= limit:
                return signals

    return signals


def parse_row_important_signals(row: URLScanHistory, limit: int = 4) -> list[dict[str, str]]:
    """Read stored important_detection_signals from explanation_json or derive from rule/SHAP."""
    if not row.explanation_json:
        return []
    try:
        parsed = json.loads(row.explanation_json)
    except (TypeError, ValueError):
        return []
    if not isinstance(parsed, dict):
        return []

    stored_signals = parsed.get("important_detection_signals")
    if isinstance(stored_signals, list) and stored_signals:
        return stored_signals[:limit]

    return extract_important_signals_from_payload(
        rule_assessment=parsed.get("rule_assessment"),
        explanation=parsed.get("explanation"),
        validation=parsed.get("validation"),
        limit=limit,
    )


def _parse_date_bound(raw_date: str | None, *, end_of_day: bool = False) -> datetime | None:
    if not raw_date:
        return None
    cleaned = raw_date.strip()
    if not cleaned:
        return None
    try:
        parsed = datetime.strptime(cleaned, "%Y-%m-%d").date()
    except ValueError:
        return None
    bound_time = time(23, 59, 59, 999999) if end_of_day else time(0, 0, 0)
    return datetime.combine(parsed, bound_time, tzinfo=timezone.utc)


def _parse_risk_bound(raw_value: str | None) -> float | None:
    if raw_value is None or not str(raw_value).strip():
        return None
    try:
        num = float(raw_value)
    except (TypeError, ValueError):
        return None
    return max(0.0, min(100.0, num))


def parse_history_filters(args: Any) -> dict[str, Any]:
    """Normalize and validate search, filter, sort, and pagination parameters safely."""
    search_query = str(args.get("q") or "").strip()[:200]

    raw_decision = str(args.get("decision") or "all").strip().lower()
    decision = raw_decision if raw_decision in ALLOWED_DECISIONS else "all"

    raw_risk = str(args.get("risk_level") or "all").strip().upper()
    risk_level = raw_risk if raw_risk in ALLOWED_RISK_LEVELS else "all"

    raw_sort = str(args.get("sort") or "newest").strip().lower()
    sort_key = raw_sort if raw_sort in ALLOWED_SORTS else "newest"

    raw_date_from = str(args.get("date_from") or "").strip()
    raw_date_to = str(args.get("date_to") or "").strip()
    date_from = _parse_date_bound(raw_date_from, end_of_day=False)
    date_to = _parse_date_bound(raw_date_to, end_of_day=True)

    min_risk = _parse_risk_bound(args.get("min_risk"))
    max_risk = _parse_risk_bound(args.get("max_risk"))

    try:
        page = max(1, int(args.get("page", 1)))
    except (TypeError, ValueError):
        page = 1

    try:
        requested_per_page = int(args.get("per_page", 10))
    except (TypeError, ValueError):
        requested_per_page = 10
    per_page = requested_per_page if requested_per_page in ALLOWED_PER_PAGE else 10

    return {
        "q": search_query,
        "decision": decision,
        "risk_level": risk_level,
        "sort": sort_key,
        "date_from": raw_date_from if date_from is not None else "",
        "date_to": raw_date_to if date_to is not None else "",
        "date_from_dt": date_from,
        "date_to_dt": date_to,
        "min_risk": min_risk,
        "max_risk": max_risk,
        "page": page,
        "per_page": per_page,
    }


def query_user_scan_history(user_id: int, filters: dict[str, Any]) -> dict[str, Any]:
    """Execute a strictly user-scoped, parameterized, paginated scan history query."""
    base_query = URLScanHistory.query.filter(URLScanHistory.user_id == user_id)
    total_unfiltered = base_query.count()

    filtered_query = base_query
    if filters["q"]:
        pattern = f"%{_escape_like(filters['q'])}%"
        filtered_query = filtered_query.filter(
            or_(
                URLScanHistory.submitted_url.ilike(pattern, escape="\\"),
                URLScanHistory.domain.ilike(pattern, escape="\\"),
                URLScanHistory.model_version.ilike(pattern, escape="\\"),
            )
        )

    if filters["decision"] != "all":
        filtered_query = filtered_query.filter(
            URLScanHistory.model_decision == filters["decision"]
        )

    if filters["risk_level"] != "all":
        filtered_query = filtered_query.filter(
            URLScanHistory.risk_level == filters["risk_level"]
        )

    if filters["date_from_dt"] is not None:
        filtered_query = filtered_query.filter(
            URLScanHistory.created_at >= filters["date_from_dt"]
        )

    if filters["date_to_dt"] is not None:
        filtered_query = filtered_query.filter(
            URLScanHistory.created_at <= filters["date_to_dt"]
        )

    if filters["min_risk"] is not None:
        filtered_query = filtered_query.filter(
            URLScanHistory.risk_score >= filters["min_risk"]
        )

    if filters["max_risk"] is not None:
        filtered_query = filtered_query.filter(
            URLScanHistory.risk_score <= filters["max_risk"]
        )

    order_clauses = ALLOWED_SORTS[filters["sort"]]
    filtered_query = filtered_query.order_by(*order_clauses)

    total_matched = filtered_query.count()
    per_page = filters["per_page"]
    total_pages = max(1, (total_matched + per_page - 1) // per_page)
    current_page = min(filters["page"], total_pages)
    offset = (current_page - 1) * per_page

    rows = filtered_query.offset(offset).limit(per_page).all()
    items = [
        {
            "record": row,
            "data": row.to_dict(include_signals=True),
            "important_signals": parse_row_important_signals(row),
        }
        for row in rows
    ]

    return {
        "items": items,
        "page": current_page,
        "per_page": per_page,
        "total_matched": total_matched,
        "total_unfiltered": total_unfiltered,
        "total_pages": total_pages,
        "has_prev": current_page > 1,
        "has_next": current_page < total_pages,
        "prev_page": current_page - 1 if current_page > 1 else None,
        "next_page": current_page + 1 if current_page < total_pages else None,
    }
