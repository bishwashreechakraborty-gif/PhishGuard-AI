"""Comprehensive tests for Day 19 scan history, search, filtering, pagination & secure deletion."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

import pytest

from app import create_app
from app.models import URLScanHistory, User, db
from config import BASE_DIR


def _extract_meta_csrf(html: str) -> str:
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def _create_user(app, username: str, email: str, password: str = "HistoryPass1!", role: str = "analyst") -> User:
    with app.app_context():
        user = User(username=username, email=email, role=role, is_active=True)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        return db.session.get(User, user.id)


def _seed_scan(
    app,
    user_id: int | None,
    url: str,
    domain: str,
    decision: str,
    risk_score: float,
    risk_level: str,
    *,
    days_ago: int = 0,
    signals: list[dict] | None = None,
) -> int:
    with app.app_context():
        created = datetime.now(timezone.utc) - timedelta(days=days_ago)
        row = URLScanHistory(
            user_id=user_id,
            submitted_url=url,
            normalized_url=url,
            domain=domain,
            scan_status="completed",
            model_decision=decision,
            raw_model_score=2.5 if decision == "phishing" else -2.5,
            calibrated_probability=risk_score / 100.0,
            risk_score=risk_score,
            risk_level=risk_level,
            model_name="PhishGuard XGBoost",
            model_version="1.0.0-xgb-platt",
            feature_schema_version="3.0.0",
            explanation_json=json.dumps(
                {
                    "important_detection_signals": signals
                    or [{"source": "rule", "label": "Suspicious TLD Indicator", "severity": "high"}],
                    "threshold_mode": "balanced",
                }
            ),
            source="test_seed",
            created_at=created,
        )
        db.session.add(row)
        db.session.commit()
        return row.id


@pytest.fixture()
def history_app():
    app = create_app("testing")
    app.config["MODEL_REGISTRY_PATH"] = BASE_DIR / "ml" / "model_metadata.json"
    return app


def test_history_routes_require_authentication(history_app):
    """Unauthenticated callers cannot view /history, delete records, or query /api/scans."""
    client = history_app.test_client()
    assert client.get("/history", follow_redirects=False).status_code == 302
    assert client.post("/history/1/delete", follow_redirects=False).status_code == 302
    assert client.get("/api/scans").status_code == 401
    assert client.delete("/api/scans/1").status_code == 401


def test_live_scan_persists_all_required_fields_and_renders_on_history_page(history_app):
    """Authenticated POST /api/scan stores user_id, timestamp, score, class, version & signals."""
    _create_user(history_app, "alice_h", "alice_h@example.org", "AlicePass1!")
    client = history_app.test_client()
    client.post("/auth/login", data={"identifier": "alice_h", "password": "AlicePass1!"})

    resp = client.post(
        "/api/scan",
        json={"url": "http://paypal-verify-login.tk/secure/confirm?next=http://evil.tk"},
    )
    assert resp.status_code == 200
    payload = resp.get_json()
    scan_id = payload["scan_id"]
    assert isinstance(payload["important_detection_signals"], list)
    assert len(payload["important_detection_signals"]) >= 1

    with history_app.app_context():
        row = db.session.get(URLScanHistory, scan_id)
        assert row is not None
        assert row.user_id is not None
        assert row.submitted_url.startswith("http://paypal-verify-login.tk")
        assert row.created_at is not None
        assert row.risk_score >= 50.0
        assert row.model_decision == "phishing"
        assert row.model_version == "1.0.0-xgb-platt"
        assert len(row.get_important_signals()) >= 1

    html = client.get("/history").get_data(as_text=True)
    assert f"#{scan_id}" in html
    assert "paypal-verify-login.tk" in html
    assert "1.0.0-xgb-platt" in html
    assert "PHISHING" in html
    assert "CRITICAL" in html
    assert f"/scan/{scan_id}" in html


def test_search_filters_sorting_and_like_wildcard_safety(history_app):
    """Search, classification, risk category, date range, sorting, and LIKE escaping all work safely."""
    alice = _create_user(history_app, "filter_alice", "fa@example.org")
    other = _create_user(history_app, "filter_other", "fo@example.org")

    _seed_scan(history_app, alice.id, "https://www.wikipedia.org", "www.wikipedia.org", "legitimate", 1.2, "LOW", days_ago=5)
    _seed_scan(history_app, alice.id, "http://pay-verify.tk/login", "pay-verify.tk", "phishing", 98.5, "CRITICAL", days_ago=1)
    _seed_scan(history_app, alice.id, "https://docs.python.org/100%_safe", "docs.python.org", "legitimate", 32.0, "MODERATE", days_ago=0)
    # Seed another user's scan matching 'wikipedia' to confirm strict per-user isolation
    _seed_scan(history_app, other.id, "https://en.wikipedia.org/secret", "en.wikipedia.org", "legitimate", 5.0, "LOW", days_ago=0)

    client = history_app.test_client()
    client.post("/auth/login", data={"identifier": "filter_alice", "password": "HistoryPass1!"})

    # Keyword search finds only Alice's match (never other user's)
    q_data = client.get("/api/scans?q=wikipedia").get_json()
    assert q_data["total_matched"] == 1
    assert q_data["scans"][0]["domain"] == "www.wikipedia.org"

    # Literal '%' must be escaped so '100%' only matches the URL literally containing '100%'
    pct_data = client.get("/api/scans?q=100%25").get_json()
    assert pct_data["total_matched"] == 1
    assert pct_data["scans"][0]["domain"] == "docs.python.org"

    # SQL injection attempt yields zero records safely without DB error
    sqli_data = client.get("/api/scans?q=' OR 1=1 --").get_json()
    assert sqli_data["total_matched"] == 0

    # Classification & risk level filters
    phish_data = client.get("/api/scans?decision=phishing&risk_level=CRITICAL").get_json()
    assert phish_data["total_matched"] == 1
    assert phish_data["scans"][0]["domain"] == "pay-verify.tk"

    # Date range filter (only last 2 days -> excludes 5-day-old wikipedia record)
    two_days_ago = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%Y-%m-%d")
    recent_data = client.get(f"/api/scans?date_from={two_days_ago}").get_json()
    assert recent_data["total_matched"] == 2

    # Risk descending sort
    sorted_data = client.get("/api/scans?sort=risk_desc").get_json()
    scores = [s["risk_score"] for s in sorted_data["scans"]]
    assert scores == sorted(scores, reverse=True)

    # HTML /history respects active filters
    html = client.get("/history?decision=phishing").get_data(as_text=True)
    assert "pay-verify.tk" in html
    assert "www.wikipedia.org" not in html


def test_history_pagination_and_page_clamping(history_app):
    """Pagination slices results cleanly across pages and clamps out-of-range pages."""
    user = _create_user(history_app, "pager_user", "pager@example.org")
    for idx in range(7):
        _seed_scan(
            history_app,
            user.id,
            f"https://site{idx}.example.org",
            f"site{idx}.example.org",
            "legitimate",
            10.0 + idx,
            "LOW",
        )

    client = history_app.test_client()
    client.post("/auth/login", data={"identifier": "pager_user", "password": "HistoryPass1!"})

    p1 = client.get("/api/scans?per_page=5&page=1").get_json()
    assert p1["total_matched"] == 7
    assert p1["total_pages"] == 2
    assert p1["count"] == 5
    assert p1["has_next"] is True
    assert p1["has_prev"] is False

    p2 = client.get("/api/scans?per_page=5&page=2").get_json()
    assert p2["count"] == 2
    assert p2["has_next"] is False
    assert p2["has_prev"] is True

    # Out-of-range page clamps safely to page 2 without crashing
    p99 = client.get("/history?per_page=5&page=99")
    assert p99.status_code == 200
    assert "Page 2 of 2" in p99.get_data(as_text=True)


def test_individual_scan_deletion_isolation_and_csrf_protection(history_app):
    """Owners can delete their own scans via web or API; non-owners get 403 Forbidden."""
    alice = _create_user(history_app, "del_alice", "da@example.org")
    bob = _create_user(history_app, "del_bob", "db@example.org")

    s_alice_1 = _seed_scan(history_app, alice.id, "https://a1.example.org", "a1.example.org", "legitimate", 5.0, "LOW")
    s_alice_2 = _seed_scan(history_app, alice.id, "https://a2.example.org", "a2.example.org", "legitimate", 6.0, "LOW")
    s_anon = _seed_scan(history_app, None, "https://anon.example.org", "anon.example.org", "legitimate", 7.0, "LOW")

    bob_client = history_app.test_client()
    bob_client.post("/auth/login", data={"identifier": "del_bob", "password": "HistoryPass1!"})

    # Bob MUST NOT view or delete Alice's scans or unowned anonymous scans
    assert bob_client.get(f"/scan/{s_alice_1}").status_code == 403
    assert bob_client.post(f"/history/{s_alice_1}/delete").status_code == 403
    assert bob_client.delete(f"/api/scans/{s_alice_1}").status_code == 403
    assert bob_client.delete(f"/api/scans/{s_anon}").status_code == 403

    with history_app.app_context():
        assert db.session.get(URLScanHistory, s_alice_1) is not None
        assert db.session.get(URLScanHistory, s_anon) is not None

    # Alice deletes her own scans via web POST and REST DELETE
    alice_client = history_app.test_client()
    alice_client.post("/auth/login", data={"identifier": "del_alice", "password": "HistoryPass1!"})

    web_del = alice_client.post(f"/history/{s_alice_1}/delete", follow_redirects=True)
    assert web_del.status_code == 200
    assert f"Deleted scan record #{s_alice_1}" in web_del.get_data(as_text=True)

    api_del = alice_client.delete(f"/api/scans/{s_alice_2}")
    assert api_del.status_code == 200
    assert api_del.get_json()["status"] == "deleted"

    with history_app.app_context():
        assert db.session.get(URLScanHistory, s_alice_1) is None
        assert db.session.get(URLScanHistory, s_alice_2) is None


def test_history_delete_requires_valid_csrf_token_when_enabled():
    """Verify live CSRF token protection on POST /history/<id>/delete and DELETE /api/scans/<id>."""
    app = create_app("testing")
    app.config["WTF_CSRF_ENABLED"] = True
    app.config["MODEL_REGISTRY_PATH"] = BASE_DIR / "ml" / "model_metadata.json"

    user = _create_user(app, "csrf_hist", "ch@example.org")
    scan_id = _seed_scan(app, user.id, "https://csrf.example.org", "csrf.example.org", "legitimate", 4.0, "LOW")

    client = app.test_client()
    login_csrf = _extract_meta_csrf(client.get("/auth/login").get_data(as_text=True))
    client.post(
        "/auth/login",
        data={"csrf_token": login_csrf, "identifier": "csrf_hist", "password": "HistoryPass1!"},
    )

    # Without CSRF token, delete must be rejected (400) and record must survive
    assert client.post(f"/history/{scan_id}/delete").status_code == 400
    assert client.delete(f"/api/scans/{scan_id}").status_code == 400
    with app.app_context():
        assert db.session.get(URLScanHistory, scan_id) is not None

    # With valid CSRF token from /history page, deletion succeeds cleanly
    hist_csrf = _extract_meta_csrf(client.get("/history").get_data(as_text=True))
    ok_del = client.post(
        f"/history/{scan_id}/delete",
        data={"csrf_token": hist_csrf},
        follow_redirects=True,
    )
    assert ok_del.status_code == 200
    with app.app_context():
        assert db.session.get(URLScanHistory, scan_id) is None
