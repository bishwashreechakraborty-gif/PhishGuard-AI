"""End-to-end frontend and backend integration tests for PHISHGUARD AI (Day 16)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app import create_app
from app.models import URLScanHistory, db
from config import BASE_DIR


@pytest.fixture()
def integrated_app():
    """Create a Flask test app wired to an isolated in-memory DB and real model registry."""
    app = create_app("testing")
    app.config["MODEL_REGISTRY_PATH"] = BASE_DIR / "ml" / "model_metadata.json"
    return app


@pytest.fixture()
def integrated_client(integrated_app):
    """Return a Flask test client backed by the integrated local ML pipeline."""
    return integrated_app.test_client()


def test_homepage_renders_live_model_status_and_scanner_containers(integrated_client):
    """Homepage renders live model status, threshold selector, and Day 16 UI containers."""
    resp = integrated_client.get("/")
    assert resp.status_code == 200

    html = resp.get_data(as_text=True)
    assert "Artifact Ready" in html
    assert "1.0.0-xgb-platt" in html
    assert 'id="url-scan-form"' in html
    assert 'id="url-input"' in html
    assert 'id="threshold-mode-select"' in html
    assert 'id="scan-submit-btn"' in html
    assert 'id="scan-loading-note"' in html
    assert 'id="scan-result-panel"' in html
    assert 'id="scan-analysis-grid"' in html
    assert 'id="scan-risk-bar"' in html
    assert 'id="scan-shap-list"' in html
    assert 'id="scan-rules-list"' in html
    assert 'id="scan-provenance-footer"' in html


def test_api_health_reports_registered_local_model(integrated_client):
    """Health endpoint reflects real local model availability and schema metadata."""
    resp = integrated_client.get("/api/health")
    assert resp.status_code == 200
    payload = resp.get_json()
    assert payload["database"]["connected"] is True
    assert payload["ml_model"]["available"] is True
    assert payload["ml_model"]["active_model"] == "1.0.0-xgb-platt"
    assert payload["ml_model"]["feature_schema_version"]


def test_static_assets_serve_day16_scanner_logic_offline(integrated_client):
    """Static JS and CSS serve cleanly offline without any external CDN requests."""
    js_resp = integrated_client.get("/static/js/main.js")
    css_resp = integrated_client.get("/static/css/style.css")

    assert js_resp.status_code == 200
    assert css_resp.status_code == 200

    js_text = js_resp.get_data(as_text=True)
    css_text = css_resp.get_data(as_text=True)
    assert "renderCompletedScan" in js_text
    assert "/api/scan" in js_text
    assert ".pg-risk-meter" in css_text
    assert ".pg-shap-row" in css_text


def test_scan_legitimate_url_returns_structured_outputs_and_persists_history(
    integrated_app, integrated_client
):
    """Scanning a legitimate URL returns calibrated scores, SHAP, rules, and writes SQLite."""
    resp = integrated_client.post(
        "/api/scan",
        json={"url": "https://www.wikipedia.org", "threshold_mode": "balanced", "source": "pytest"},
    )
    assert resp.status_code == 200
    data = resp.get_json()

    assert data["status"] == "ok"
    assert data["offline_mode"] is True
    assert data["url_validated"] is True
    assert data["domain"] == "www.wikipedia.org"

    pred = data["prediction"]
    assert pred["model_decision"] == "legitimate"
    assert pred["risk_tier"] == "LOW"
    assert 0.0 <= pred["calibrated_probability"] <= 1.0
    assert pred["application_risk_score"] < 25.0
    assert pred["decision_threshold"] == pytest.approx(0.39, abs=1e-4)
    assert isinstance(pred["raw_model_score"], float)

    explanation = data["explanation"]
    assert explanation["explainer_method"] == "shap.TreeExplainer"
    assert len(explanation["top_5_influential_features"]) == 5

    rules = data["rule_assessment"]
    assert rules["rules_evaluated"] >= 8
    assert isinstance(rules["triggered_signals"], list)

    assert data["saved_to_history"] is True
    assert isinstance(data["scan_id"], int)

    with integrated_app.app_context():
        row = db.session.get(URLScanHistory, data["scan_id"])
        assert row is not None
        assert row.model_decision == "legitimate"
        assert row.risk_level == "LOW"
        assert row.source == "pytest"
        stored_extra = json.loads(row.explanation_json)
        assert stored_extra["threshold_mode"] == "balanced"


def test_scan_suspicious_url_returns_elevated_risk_shap_and_rules(integrated_client):
    """Scanning a suspicious phishing-style URL surfaces risk, SHAP factors, and heuristic rules."""
    phishing_url = "http://paypal-verify-login.tk/secure/confirm?next=http://evil.tk"
    resp = integrated_client.post(
        "/api/scan",
        json={"url": phishing_url, "threshold_mode": "balanced"},
    )
    assert resp.status_code == 200
    data = resp.get_json()

    pred = data["prediction"]
    assert pred["model_decision"] == "phishing"
    assert pred["risk_tier"] in {"HIGH", "CRITICAL"}
    assert pred["application_risk_score"] >= 50.0
    assert pred["calibrated_probability"] >= 0.39

    rules = data["rule_assessment"]
    assert rules["triggered_count"] >= 2
    assert len(rules["triggered_signals"]) == rules["triggered_count"]
    assert any("rule_id" in sig and "explanation" in sig for sig in rules["triggered_signals"])

    explanation = data["explanation"]
    assert len(explanation["top_5_influential_features"]) == 5


def test_scan_high_recall_threshold_mode_applies_security_threshold(integrated_client):
    """Submitting threshold_mode='high_recall' applies the 0.22 operating threshold."""
    resp = integrated_client.post(
        "/api/scan",
        json={"url": "https://example.org/account/login", "threshold_mode": "high_recall"},
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["model_metadata"]["threshold_mode"] == "high_recall"
    assert data["prediction"]["decision_threshold"] == pytest.approx(0.22, abs=1e-4)


def test_scan_rejects_invalid_threshold_mode_and_malformed_url(integrated_client):
    """Invalid threshold_mode or invalid URL syntax returns HTTP 400 with clean error JSON."""
    bad_mode = integrated_client.post(
        "/api/scan",
        json={"url": "https://www.wikipedia.org", "threshold_mode": "aggressive_guess"},
    )
    assert bad_mode.status_code == 400
    assert bad_mode.get_json()["error_code"] == "INVALID_THRESHOLD_MODE"

    bad_url = integrated_client.post(
        "/api/scan",
        json={"url": "ftp://example.org/file"},
    )
    assert bad_url.status_code == 400
    assert bad_url.get_json()["status"] == "invalid_input"
