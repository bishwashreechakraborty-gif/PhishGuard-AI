"""Foundation tests for the PHISHGUARD AI Flask app, database, and static assets."""

import pytest

from app import create_app
from app.models import check_db_connection


@pytest.fixture
def client():
    """Create a Flask test client using the isolated testing configuration."""
    app = create_app("testing")
    with app.test_client() as test_client:
        yield test_client


def test_homepage_renders_obsidian_gold_light_default(client):
    """Homepage responds 200 and defaults to Light Mode on first visit."""
    response = client.get("/")
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert 'data-theme="light"' in html
    assert "PHISHGUARD AI" in html
    assert 'id="theme-toggle"' in html
    assert "Training Required" in html


def test_health_endpoints_return_ok_and_missing_model_status(client):
    """Both /health and /api/health report DB readiness and honest ML status."""
    for path in ("/health", "/api/health"):
        response = client.get(path)
        assert response.status_code == 200
        data = response.get_json()
        assert data["status"] == "ok"
        assert data["app"] == "PHISHGUARD AI"
        assert data["database"]["engine"] == "sqlite"
        assert data["database"]["connected"] is True
        assert data["ml_model"]["available"] is False
        assert "training is required" in data["ml_model"]["message"].lower()


def test_static_css_and_js_load(client):
    """Static CSS and JS foundation assets are served cleanly."""
    css_resp = client.get("/static/css/style.css")
    assert css_resp.status_code == 200
    css_text = css_resp.get_data(as_text=True)
    assert 'data-theme="dark"' in css_text
    assert "prefers-reduced-motion" in css_text

    js_resp = client.get("/static/js/main.js")
    assert js_resp.status_code == 200
    js_text = js_resp.get_data(as_text=True)
    assert "phishguard-theme" in js_text


def test_sqlite_connection_in_app_context():
    """SQLite database connection check succeeds within the app context."""
    app = create_app("testing")
    with app.app_context():
        ok, detail = check_db_connection()
        assert ok is True
        assert detail == "connected"


def test_not_found_handlers_respect_route_type(client):
    """API 404 returns JSON while web 404 renders HTML."""
    api_resp = client.get("/api/nonexistent")
    assert api_resp.status_code == 404
    assert api_resp.get_json()["status"] == 404

    web_resp = client.get("/nonexistent-page")
    assert web_resp.status_code == 404
    assert "HTTP 404" in web_resp.get_data(as_text=True)
