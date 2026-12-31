"""Database-backed threat analytics and real model performance summary for PHISHGUARD AI."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import case, func

from app.models import URLScanHistory, db

RISK_TIER_ORDER: tuple[str, ...] = ("LOW", "MODERATE", "HIGH", "CRITICAL")
ALLOWED_WINDOW_DAYS: tuple[int, ...] = (7, 14, 30)


def parse_analytics_window_days(raw_days: Any, default: int = 14) -> int:
    """Validate and clamp the daily activity lookback window cleanly."""
    try:
        val = int(raw_days)
    except (TypeError, ValueError):
        return default
    return val if val in ALLOWED_WINDOW_DAYS else default


def _normalize_utc_date(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_user_scan_analytics(
    user_id: int,
    *,
    days: int = 14,
    recent_limit: int = 10,
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Compute exact analytics from ALL persisted SQLite scan records for a single user."""
    window_days = parse_analytics_window_days(days, default=14)
    ref_now = _normalize_utc_date(now_utc) or datetime.now(timezone.utc)
    end_date = ref_now.date()
    start_date = end_date - timedelta(days=window_days - 1)
    window_start_dt = datetime.combine(start_date, datetime.min.time(), tzinfo=timezone.utc)

    # Single SQL aggregation query across ALL records owned by user_id
    agg_row = (
        db.session.query(
            func.count(URLScanHistory.id).label("total_scans"),
            func.coalesce(
                func.sum(case((URLScanHistory.model_decision == "phishing", 1), else_=0)),
                0,
            ).label("phishing_count"),
            func.coalesce(
                func.sum(case((URLScanHistory.model_decision == "legitimate", 1), else_=0)),
                0,
            ).label("legitimate_count"),
            func.coalesce(
                func.sum(case((URLScanHistory.risk_level.in_(["HIGH", "CRITICAL"]), 1), else_=0)),
                0,
            ).label("high_risk_count"),
            func.coalesce(
                func.sum(case((URLScanHistory.risk_level == "CRITICAL", 1), else_=0)),
                0,
            ).label("critical_count"),
            func.coalesce(
                func.sum(case((URLScanHistory.risk_level == "HIGH", 1), else_=0)),
                0,
            ).label("high_only_count"),
            func.avg(URLScanHistory.risk_score).label("avg_risk_score"),
            func.max(URLScanHistory.risk_score).label("max_risk_score"),
            func.min(URLScanHistory.risk_score).label("min_risk_score"),
        )
        .filter(URLScanHistory.user_id == user_id)
        .one()
    )

    total_scans = int(agg_row.total_scans or 0)
    phishing_count = int(agg_row.phishing_count or 0)
    legitimate_count = int(agg_row.legitimate_count or 0)
    high_risk_count = int(agg_row.high_risk_count or 0)
    critical_count = int(agg_row.critical_count or 0)
    high_only_count = int(agg_row.high_only_count or 0)

    avg_risk_score = round(float(agg_row.avg_risk_score), 2) if agg_row.avg_risk_score is not None else 0.0
    max_risk_score = round(float(agg_row.max_risk_score), 2) if agg_row.max_risk_score is not None else 0.0
    min_risk_score = round(float(agg_row.min_risk_score), 2) if agg_row.min_risk_score is not None else 0.0

    phishing_rate_pct = round((phishing_count / total_scans) * 100.0, 2) if total_scans else 0.0
    legitimate_rate_pct = round((legitimate_count / total_scans) * 100.0, 2) if total_scans else 0.0
    high_risk_rate_pct = round((high_risk_count / total_scans) * 100.0, 2) if total_scans else 0.0

    # Exact risk-tier distribution across ALL records for this user
    tier_rows = (
        db.session.query(
            URLScanHistory.risk_level,
            func.count(URLScanHistory.id).label("cnt"),
        )
        .filter(URLScanHistory.user_id == user_id)
        .group_by(URLScanHistory.risk_level)
        .all()
    )
    tier_counts_map: dict[str, int] = {tier: 0 for tier in RISK_TIER_ORDER}
    other_tier_count = 0
    for level_raw, cnt in tier_rows:
        level_norm = str(level_raw or "").strip().upper()
        if level_norm in tier_counts_map:
            tier_counts_map[level_norm] += int(cnt)
        else:
            other_tier_count += int(cnt)

    risk_distribution = [
        {
            "tier": tier,
            "count": tier_counts_map[tier],
            "percentage": round((tier_counts_map[tier] / total_scans) * 100.0, 2)
            if total_scans
            else 0.0,
        }
        for tier in RISK_TIER_ORDER
    ]

    # Daily scan activity across continuous UTC calendar range [start_date .. end_date]
    window_records = (
        db.session.query(
            URLScanHistory.created_at,
            URLScanHistory.model_decision,
            URLScanHistory.risk_level,
            URLScanHistory.risk_score,
        )
        .filter(
            URLScanHistory.user_id == user_id,
            URLScanHistory.created_at >= window_start_dt,
        )
        .all()
    )

    daily_buckets: dict[str, dict[str, Any]] = {}
    for offset in range(window_days):
        day_str = (start_date + timedelta(days=offset)).isoformat()
        daily_buckets[day_str] = {
            "date": day_str,
            "total": 0,
            "phishing": 0,
            "legitimate": 0,
            "high_risk": 0,
            "_risk_sum": 0.0,
            "_risk_n": 0,
        }

    for created_at, decision, risk_level, risk_score in window_records:
        dt_utc = _normalize_utc_date(created_at)
        if dt_utc is None:
            continue
        day_key = dt_utc.date().isoformat()
        if day_key not in daily_buckets:
            continue
        bucket = daily_buckets[day_key]
        bucket["total"] += 1
        if decision == "phishing":
            bucket["phishing"] += 1
        elif decision == "legitimate":
            bucket["legitimate"] += 1
        if str(risk_level or "").upper() in {"HIGH", "CRITICAL"}:
            bucket["high_risk"] += 1
        if risk_score is not None:
            bucket["_risk_sum"] += float(risk_score)
            bucket["_risk_n"] += 1

    daily_activity: list[dict[str, Any]] = []
    for day_str in sorted(daily_buckets.keys()):
        b = daily_buckets[day_str]
        avg_day_risk = (
            round(b["_risk_sum"] / b["_risk_n"], 2) if b["_risk_n"] > 0 else 0.0
        )
        daily_activity.append(
            {
                "date": b["date"],
                "total": b["total"],
                "phishing": b["phishing"],
                "legitimate": b["legitimate"],
                "high_risk": b["high_risk"],
                "avg_risk_score": avg_day_risk,
            }
        )

    # Top N recent scans ordered chronologically descending
    recent_rows = (
        URLScanHistory.query.filter_by(user_id=user_id)
        .order_by(URLScanHistory.created_at.desc(), URLScanHistory.id.desc())
        .limit(recent_limit)
        .all()
    )
    recent_scans = [
        {
            "record": r,
            "data": r.to_dict(include_signals=True),
            "important_signals": r.get_important_signals(limit=3),
        }
        for r in recent_rows
    ]

    return {
        "summary": {
            "total_scans": total_scans,
            "phishing_count": phishing_count,
            "legitimate_count": legitimate_count,
            "high_risk_count": high_risk_count,
            "critical_count": critical_count,
            "high_only_count": high_only_count,
            "avg_risk_score": avg_risk_score,
            "max_risk_score": max_risk_score,
            "min_risk_score": min_risk_score,
            "phishing_rate_pct": phishing_rate_pct,
            "legitimate_rate_pct": legitimate_rate_pct,
            "high_risk_rate_pct": high_risk_rate_pct,
            "other_tier_count": other_tier_count,
        },
        "risk_distribution": risk_distribution,
        "daily_activity": daily_activity,
        "window_days": window_days,
        "recent_scans": recent_scans,
    }


def load_model_performance_summary(registry_path: Path | None) -> dict[str, Any]:
    """Load genuine evaluation metrics from the registered local model metadata JSON.

    Never fabricates fallback scores when the model registry is absent or invalid.
    """
    if registry_path is None or not Path(registry_path).exists():
        return {
            "available": False,
            "message": (
                "No locally trained model metadata is registered. "
                "Train and register a local model before performance metrics appear."
            ),
        }

    from ml.model_registry import LocalModelUnavailableError, ModelRegistry

    try:
        entry = ModelRegistry(Path(registry_path)).get_active_entry(verify_checksum=True)
    except LocalModelUnavailableError as exc:
        return {"available": False, "message": str(exc)}

    eval_metrics = entry.get("evaluation_metrics") or {}
    train_cfg = entry.get("training_configuration") or {}
    heldout = eval_metrics.get("held_out_test_locked_evaluation") or {}
    balanced = heldout.get("balanced_operating_point") or {}
    high_recall = heldout.get("high_recall_security_operating_point") or {}
    cal_diag = eval_metrics.get("validation_calibration_diagnostics") or {}
    cv_mean = eval_metrics.get("cv_5fold_domain_grouped_mean") or {}
    feature_schema = entry.get("feature_schema") or {}

    return {
        "available": True,
        "model_name": entry.get("model_name"),
        "model_version": entry.get("model_version"),
        "algorithm": entry.get("algorithm"),
        "library": entry.get("library"),
        "training_dataset": entry.get("training_dataset"),
        "dataset_version": entry.get("dataset_version"),
        "feature_schema_version": feature_schema.get("version"),
        "raw_feature_count": feature_schema.get("raw_feature_count"),
        "selected_feature_count": feature_schema.get("selected_feature_count"),
        "calibration_method": train_cfg.get("calibration_method"),
        "balanced_threshold": train_cfg.get("default_threshold_balanced_mcc"),
        "high_recall_threshold": train_cfg.get("security_high_recall_threshold"),
        "held_out_rows": heldout.get("rows_evaluated"),
        "held_out_balanced": balanced,
        "held_out_high_recall": high_recall,
        "cv_5fold_mean": cv_mean,
        "calibration_diagnostics": cal_diag,
    }
