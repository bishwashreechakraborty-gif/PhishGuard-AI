"""Automated tests for the Day 17 Detailed Scan Result UI & backend endpoints."""

from __future__ import annotations

import json

import pytest

from app import create_app
from app.models import URLScanHistory, db
from config import BASE_DIR


@pytest.fixture()
def result_app():
    """Create a Flask test app wired to in-memory SQLite and real local model registry."""
    app = create_app("testing")
    app.config["MODEL_REGISTRY_PATH"] = BASE_DIR / "ml" / "model_metadata.json"
    return app


@pytest.fixture()
def result_client(result_app):
    """Return a Flask test client backed by the registered local ML pipeline."""
    return result_app.test_client()


def test_post_scan_returns_detail_url_feature_analysis_and_recommendations(result_client):
    """POST /api/scan returns enriched feature analysis, recommendations, and detail_url."""
    resp = result_client.post(
        "/api/scan",
        json={"url": "http://paypal-verify-login.tk/secure/confirm?next=http://evil.tk"},
    )
    assert resp.status_code == 200
    data = resp.get_json()

    assert data["saved_to_history"] is True
    assert data["detail_url"] == f"/scan/{data['scan_id']}"

    assert len(data["extracted_features"]) == 40
    fa = data["feature_analysis"]
    assert fa["total_features"] == 40
    assert len(fa["groups"]) == 4
    assert sum(g["feature_count"] for g in fa["groups"]) == 40

    expl = data["explanation"]
    assert len(expl["top_5_influential_features"]) == 5
    assert len(expl["top_10_influential_features"]) == 10
    assert len(expl["feature_contributions"]) == data["features_summary"]["active_model_features"]

    actions = data["recommended_actions"]
    assert len(actions) >= 2
    assert any(a["priority"] in {"IMMEDIATE", "HIGH"} for a in actions)


def test_detailed_scan_result_page_renders_real_phishing_report_and_charts(result_client):
    """GET /scan/<id> renders risk score, signals, 40-feature table, SHAP, actions & Chart.js."""
    target = "http://paypal-verify-login.tk/secure/confirm?next=http://evil.tk"
    scan_resp = result_client.post("/api/scan", json={"url": target})
    assert scan_resp.status_code == 200
    scan_payload = scan_resp.get_json()
    scan_id = scan_payload["scan_id"]

    page_resp = result_client.get(scan_payload["detail_url"])
    assert page_resp.status_code == 200
    html = page_resp.get_data(as_text=True)

    assert f"#{scan_id}" in html
    assert target in html
    assert "Classification: PHISHING" in html
    assert "CRITICAL RISK" in html
    assert "Detection Signals" in html
    assert "Extracted Feature Analysis" in html
    assert "Local Model Explanation (SHAP)" in html
    assert "Recommended Actions" in html
    assert 'id="chart-risk-gauge"' in html
    assert 'id="chart-shap-contributions"' in html
    assert 'id="chart-feature-groups"' in html
    assert "chart.umd.min.js" in html
    assert "scan_result.js" in html
    assert "https://cdn.jsdelivr.net" not in html

    api_resp = result_client.get(f"/api/scans/{scan_id}")
    assert api_resp.status_code == 200
    detail = api_resp.get_json()
    assert detail["scan_id"] == scan_id
    assert detail["prediction"]["model_decision"] == "phishing"
    assert detail["prediction"]["risk_tier"] == "CRITICAL"


def test_detailed_scan_result_page_renders_legitimate_report(result_client):
    """GET /scan/<id> renders real legitimate classification and safe hygiene guidance."""
    scan_resp = result_client.post("/api/scan", json={"url": "https://www.wikipedia.org"})
    assert scan_resp.status_code == 200
    detail_url = scan_resp.get_json()["detail_url"]

    page_resp = result_client.get(detail_url)
    assert page_resp.status_code == 200
    html = page_resp.get_data(as_text=True)
    assert "Classification: LEGITIMATE" in html
    assert "LOW RISK" in html
    assert "No High-Risk Phishing Pattern Detected" in html
    assert "Maintain Standard Hygiene" in html


def test_scan_detail_assets_and_missing_id_404_handling(result_client):
    """Offline Chart.js assets load 200 and nonexistent scan IDs return clean 404 responses."""
    chart_js = result_client.get("/static/vendor/chartjs/chart.umd.min.js")
    report_js = result_client.get("/static/js/scan_result.js")
    assert chart_js.status_code == 200
    assert report_js.status_code == 200
    assert "renderRiskGauge" in report_js.get_data(as_text=True)

    missing_html = result_client.get("/scan/999999")
    assert missing_html.status_code == 404
    assert "HTTP 404" in missing_html.get_data(as_text=True)

    missing_api = result_client.get("/api/scans/999999")
    assert missing_api.status_code == 404
    assert missing_api.get_json()["status"] == "not_found"


def test_legacy_scan_row_without_cached_feature_analysis_still_renders(result_app, result_client):
    """Rows saved without full Day 17 feature_analysis reconstruct deterministically without errors."""
    with result_app.app_context():
        legacy = URLScanHistory(
            submitted_url="https://example.org/account/login",
            normalized_url="https://example.org/account/login",
            domain="example.org",
            scan_status="completed",
            model_decision="legitimate",
            raw_model_score=-1.25,
            calibrated_probability=0.21,
            risk_score=26.92,
            risk_level="MODERATE",
            model_name="PhishGuard XGBoost",
            model_version="1.0.0-xgb-platt",
            feature_schema_version="3.0.0",
            explanation_json=json.dumps({"threshold_mode": "balanced"}),
            source="legacy_test",
        )
        db.session.add(legacy)
        db.session.commit()
        legacy_id = legacy.id

    resp = result_client.get(f"/scan/{legacy_id}")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "MODERATE RISK" in html
    assert "Extracted Feature Analysis" in html
    assert "Recommended Actions" in html
