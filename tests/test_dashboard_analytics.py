"""Automated verification for Day 20 Cybersecurity Analytics Dashboard & calculations."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from app import create_app
from app.models import URLScanHistory, User, db
from config import BASE_DIR


def _create_user(app, username: str, email: str, password: str = "DashPass1!") -> User:
    with app.app_context():
        u = User(username=username, email=email, role="analyst", is_active=True)
        u.set_password(password)
        db.session.add(u)
        db.session.commit()
        return db.session.get(User, u.id)


def _insert_scan(
    app,
    user_id: int,
    *,
    idx: int,
    decision: str,
    risk_score: float,
    risk_level: str,
    days_ago: int,
) -> int:
    with app.app_context():
        ts = datetime.now(timezone.utc) - timedelta(days=days_ago, minutes=idx)
        row = URLScanHistory(
            user_id=user_id,
            submitted_url=f"https://target-{idx}.example.org/path",
            normalized_url=f"https://target-{idx}.example.org/path",
            domain=f"target-{idx}.example.org",
            scan_status="completed",
            model_decision=decision,
            raw_model_score=2.0 if decision == "phishing" else -2.0,
            calibrated_probability=risk_score / 100.0,
            risk_score=risk_score,
            risk_level=risk_level,
            model_name="PhishGuard XGBoost",
            model_version="1.0.0-xgb-platt",
            feature_schema_version="3.0.0",
            explanation_json=json.dumps(
                {
                    "important_detection_signals": [
                        {"source": "shap", "label": "has_https (-1.10 SHAP)", "severity": "low"}
                    ]
                }
            ),
            source="analytics_test",
            created_at=ts,
        )
        db.session.add(row)
        db.session.commit()
        return row.id


def test_dashboard_analytics_requires_authentication():
    """Anonymous requests cannot access /dashboard or /api/dashboard/analytics."""
    app = create_app("testing")
    client = app.test_client()
    assert client.get("/dashboard", follow_redirects=False).status_code == 302
    assert client.get("/api/dashboard/analytics").status_code == 401


def test_analytics_calculations_exact_across_more_than_fifty_scans_and_isolated_by_user():
    """Analytics aggregate ALL records cleanly without truncation or cross-user leakage."""
    app = create_app("testing")
    app.config["MODEL_REGISTRY_PATH"] = BASE_DIR / "ml" / "model_metadata.json"

    alice = _create_user(app, "dash_alice", "da@example.org")
    bob = _create_user(app, "dash_bob", "db@example.org")

    # Seed 55 scans for Alice across all 4 tiers and multiple days within 20 days:
    # 20 LOW (risk 10.0), 15 MODERATE (risk 36.0), 12 HIGH (risk 65.0), 8 CRITICAL (risk 95.0)
    expected_scores: list[float] = []
    idx = 0
    for _ in range(20):
        expected_scores.append(10.0)
        _insert_scan(app, alice.id, idx=idx, decision="legitimate", risk_score=10.0, risk_level="LOW", days_ago=0)
        idx += 1
    for _ in range(15):
        expected_scores.append(36.0)
        _insert_scan(app, alice.id, idx=idx, decision="legitimate", risk_score=36.0, risk_level="MODERATE", days_ago=2)
        idx += 1
    for _ in range(12):
        expected_scores.append(65.0)
        _insert_scan(app, alice.id, idx=idx, decision="phishing", risk_score=65.0, risk_level="HIGH", days_ago=9)
        idx += 1
    for _ in range(8):
        expected_scores.append(95.0)
        _insert_scan(app, alice.id, idx=idx, decision="phishing", risk_score=95.0, risk_level="CRITICAL", days_ago=18)
        idx += 1

    # Seed 5 extreme scans for Bob that must NEVER affect Alice's numbers
    for b_idx in range(5):
        _insert_scan(app, bob.id, idx=1000 + b_idx, decision="phishing", risk_score=99.9, risk_level="CRITICAL", days_ago=0)

    expected_avg = round(sum(expected_scores) / len(expected_scores), 2)

    client = app.test_client()
    client.post("/auth/login", data={"identifier": "dash_alice", "password": "DashPass1!"})

    # Verify default 14-day window analytics API
    r14 = client.get("/api/dashboard/analytics?days=14")
    assert r14.status_code == 200
    d14 = r14.get_json()

    s = d14["summary"]
    assert s["total_scans"] == 55
    assert s["phishing_count"] == 20
    assert s["legitimate_count"] == 35
    assert s["high_risk_count"] == 20
    assert s["critical_count"] == 8
    assert s["high_only_count"] == 12
    assert s["avg_risk_score"] == pytest.approx(expected_avg, abs=1e-2)
    assert s["min_risk_score"] == 10.0
    assert s["max_risk_score"] == 95.0

    dist_map = {item["tier"]: item["count"] for item in d14["risk_distribution"]}
    assert dist_map == {"LOW": 20, "MODERATE": 15, "HIGH": 12, "CRITICAL": 8}
    assert sum(dist_map.values()) == 55

    assert d14["window_days"] == 14
    assert len(d14["daily_activity"]) == 14
    # Within 14 days: 20 (today) + 15 (2d ago) + 12 (9d ago) = 47; 18d-old excluded from 14D
    assert sum(row["total"] for row in d14["daily_activity"]) == 47
    assert len(d14["recent_scans"]) == 10

    # Verify 30-day window captures all 55 scans
    d30 = client.get("/api/dashboard/analytics?days=30").get_json()
    assert len(d30["daily_activity"]) == 30
    assert sum(row["total"] for row in d30["daily_activity"]) == 55

    # Verify real model performance metrics loaded from ml/model_metadata.json
    perf = d14["model_performance"]
    assert perf["available"] is True
    assert perf["model_version"] == "1.0.0-xgb-platt"
    assert perf["held_out_rows"] == 33510
    bal = perf["held_out_balanced"]
    assert bal["mcc"] == pytest.approx(0.995179, abs=1e-4)
    cm = bal["confusion_matrix"]
    assert cm["tp"] + cm["tn"] + cm["fp"] + cm["fn"] == 33510

    # Verify HTML dashboard page renders real numbers, recent table, and Chart.js canvases
    html = client.get("/dashboard").get_data(as_text=True)
    assert "Cybersecurity Analytics Dashboard" in html
    assert f"{expected_avg:.2f}" in html
    assert 'id="chart-dashboard-risk-dist"' in html
    assert 'id="chart-dashboard-daily-activity"' in html
    assert 'id="chart-dashboard-model-metrics"' in html
    assert "vendor/chartjs/chart.umd.min.js" in html
    assert "js/dashboard.js" in html
    assert "33,510" in html


def test_dashboard_handles_empty_scans_and_missing_model_honestly():
    """Empty user history and missing model metadata show zero fake scores or metrics."""
    app = create_app("testing")  # TestingConfig points MODEL_REGISTRY_PATH at missing file
    _create_user(app, "empty_analyst", "ea@example.org")

    client = app.test_client()
    client.post("/auth/login", data={"identifier": "empty_analyst", "password": "DashPass1!"})

    resp = client.get("/api/dashboard/analytics")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["summary"]["total_scans"] == 0
    assert data["summary"]["avg_risk_score"] == 0.0
    assert data["model_performance"]["available"] is False

    html = client.get("/dashboard").get_data(as_text=True)
    assert "Training Required" in html
    assert "Model evaluation metrics remain disabled" in html

    js_asset = client.get("/static/js/dashboard.js")
    assert js_asset.status_code == 200
    assert "renderRiskDistributionChart" in js_asset.get_data(as_text=True)
