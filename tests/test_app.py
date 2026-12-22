"""Foundation and Day 2 UI/API tests for the PHISHGUARD AI Flask app."""

import pytest

from app import create_app
from app.models import check_db_connection


@pytest.fixture
def client():
    """Create a Flask test client using the isolated testing configuration."""
    app = create_app("testing")
    with app.test_client() as test_client:
        yield test_client


def test_homepage_renders_day2_sections_and_light_default(client):
    """Homepage responds 200, defaults to Light Mode, and renders all Day 2 sections."""
    response = client.get("/")
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert 'data-theme="light"' in html
    assert 'data-bs-theme="light"' in html
    assert "PHISHGUARD AI" in html
    assert 'id="theme-toggle"' in html
    assert 'id="pgNavbarContent"' in html
    assert 'href="/#scanner"' in html
    assert 'href="/#features"' in html
    assert 'href="/#how-it-works"' in html
    assert 'href="/#system-status"' in html
    assert 'href="/api/health"' in html
    assert 'id="url-scan-form"' in html
    assert 'id="url-input"' in html
    assert 'id="scan-submit-btn"' in html
    assert "Feature Showcase" in html or "Core Capabilities" in html
    assert "How PHISHGUARD AI Evaluates a URL" in html
    assert "<footer" in html


def test_health_endpoints_return_ok_and_missing_model_status(client):
    """Both /health and /api/health report DB readiness, tables, and ML status."""
    for path in ("/health", "/api/health"):
        response = client.get(path)
        assert response.status_code == 200
        data = response.get_json()
        assert data["status"] == "ok"
        assert data["app"] == "PHISHGUARD AI"
        assert data["database"]["engine"] == "sqlite"
        assert data["database"]["connected"] is True
        assert "users" in data["database"]["tables"]
        assert "url_scan_history" in data["database"]["tables"]
        assert data["ml_model"]["available"] is False
        assert "training is required" in data["ml_model"]["message"].lower()


def test_static_css_js_and_bootstrap_assets_load(client):
    """Local Bootstrap 5, Obsidian Gold CSS, and main.js load with 200."""
    for asset_path in (
        "/static/vendor/bootstrap/bootstrap.min.css",
        "/static/vendor/bootstrap/bootstrap.bundle.min.js",
        "/static/css/style.css",
        "/static/js/main.js",
    ):
        resp = client.get(asset_path)
        assert resp.status_code == 200

    css_text = client.get("/static/css/style.css").get_data(as_text=True)
    assert 'data-theme="dark"' in css_text
    assert "prefers-reduced-motion" in css_text

    js_text = client.get("/static/js/main.js").get_data(as_text=True)
    assert "phishguard-theme" in js_text
    assert "/api/scan" in js_text


def test_api_scan_validates_url_and_never_fabricates_predictions(client):
    """POST /api/scan validates input and refuses prediction without a local model."""
    empty_resp = client.post("/api/scan", json={"url": ""})
    assert empty_resp.status_code == 400
    assert empty_resp.get_json()["status"] == "invalid_input"
    assert empty_resp.get_json()["prediction"] is None

    bad_scheme = client.post("/api/scan", json={"url": "ftp://example.com/file"})
    assert bad_scheme.status_code == 400
    assert bad_scheme.get_json()["status"] == "invalid_input"

    valid_resp = client.post("/api/scan", json={"url": "https://example.com/login"})
    assert valid_resp.status_code == 503
    data = valid_resp.get_json()
    assert data["status"] == "model_unavailable"
    assert data["url_validated"] is True
    assert data["validation"]["domain"] == "example.com"
    assert data["prediction"] is None
    assert "training is required" in data["message"].lower()


def test_api_validate_url_endpoint(client):
    """POST /api/validate-url inspects valid and invalid URLs offline."""
    ok_resp = client.post("/api/validate-url", json={"url": "https://xn--pypal-4ve.com/login"})
    assert ok_resp.status_code == 200
    ok_data = ok_resp.get_json()
    assert ok_data["is_valid"] is True
    assert ok_data["is_punycode"] is True
    assert "punycode_domain" in ok_data["suspicious_flags"]

    bad_resp = client.post("/api/validate-url", json={"url": "javascript:alert(1)"})
    assert bad_resp.status_code == 400
    bad_data = bad_resp.get_json()
    assert bad_data["is_valid"] is False
    assert bad_data["error_code"] == "unsupported_scheme"


def test_api_rules_and_rule_check_endpoints(client):
    """GET /api/rules and POST /api/rule-check expose documented heuristic signals."""
    rules_resp = client.get("/api/rules")
    assert rules_resp.status_code == 200
    rules_data = rules_resp.get_json()
    assert len(rules_data["rules"]) == 14
    assert "severity_weights" in rules_data

    bad_resp = client.post("/api/rule-check", json={"url": "ftp://example.com"})
    assert bad_resp.status_code == 400
    assert bad_resp.get_json()["status"] == "invalid_input"

    legit_resp = client.post("/api/rule-check", json={"url": "https://example.com/about"})
    assert legit_resp.status_code == 200
    legit_data = legit_resp.get_json()
    assert legit_data["status"] == "ok"
    assert legit_data["feature_schema_version"] == "3.0.0"
    assert legit_data["rule_assessment"]["signal_level"] == "none"
    assert legit_data["rule_assessment"]["triggered_count"] == 0

    susp_resp = client.post(
        "/api/rule-check",
        json={"url": "http://paypal.verify.login.sub.evil.tk:8080/auth?next=https://evil.tk"},
    )
    assert susp_resp.status_code == 200
    susp_data = susp_resp.get_json()
    assert susp_data["rule_assessment"]["engine"] == "rule_based_heuristic"
    assert susp_data["rule_assessment"]["signal_level"] in {"elevated", "high"}
    assert susp_data["rule_assessment"]["triggered_count"] >= 5


def test_sqlite_connection_in_app_context():
    """SQLite database connection check succeeds within the app context."""
    app = create_app("testing")
    with app.app_context():
        ok, detail = check_db_connection()
        assert ok is True
        assert detail == "connected"


def test_error_handlers_respect_route_type(client):
    """API errors return JSON while web errors render HTML."""
    api_resp = client.get("/api/nonexistent")
    assert api_resp.status_code == 404
    assert api_resp.get_json()["status"] == 404

    api_method_resp = client.get("/api/scan")
    assert api_method_resp.status_code == 405
    assert api_method_resp.get_json()["status"] == 405

    web_resp = client.get("/nonexistent-page")
    assert web_resp.status_code == 404
    assert "HTTP 404" in web_resp.get_data(as_text=True)

    web_method_resp = client.post("/")
    assert web_method_resp.status_code == 405
    assert "HTTP 405" in web_method_resp.get_data(as_text=True)
