"""Comprehensive security tests for Day 18 authentication, RBAC, CSRF, and IDOR isolation."""

from __future__ import annotations

import re

import pytest

from app import create_app
from app.models import URLScanHistory, User, db
from config import BASE_DIR


def _extract_meta_csrf(html: str) -> str:
    """Extract CSRF token from <meta name='csrf-token'> tag."""
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert match is not None, "Expected <meta name='csrf-token'> in rendered HTML."
    return match.group(1)


@pytest.fixture()
def auth_app():
    """Isolated testing app wired to local model registry and in-memory SQLite."""
    app = create_app("testing")
    app.config["MODEL_REGISTRY_PATH"] = BASE_DIR / "ml" / "model_metadata.json"
    return app


@pytest.fixture()
def csrf_app():
    """Testing app with WTF_CSRF_ENABLED=True to validate real CSRF enforcement."""
    app = create_app("testing")
    app.config["WTF_CSRF_ENABLED"] = True
    app.config["MODEL_REGISTRY_PATH"] = BASE_DIR / "ml" / "model_metadata.json"
    return app


def _register_user(client, username: str, email: str, password: str = "StrongPass1!", follow_redirects: bool = True):
    return client.post(
        "/auth/register",
        data={
            "username": username,
            "email": email,
            "password": password,
            "confirm_password": password,
        },
        follow_redirects=follow_redirects,
    )


def _create_user_in_db(app, username: str, email: str, password: str = "StrongPass1!", role: str = "analyst", is_active: bool = True) -> User:
    with app.app_context():
        user = User(username=username, email=email, role=role, is_active=is_active)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        return db.session.get(User, user.id)


def test_registration_validation_hashing_and_lowest_privilege_role(auth_app):
    """Registration enforces validation, hashes passwords, rejects duplicates, and forces role='analyst'."""
    client = auth_app.test_client()

    # Invalid password complexity & invalid username
    bad_pw = client.post(
        "/auth/register",
        data={
            "username": "bad user!",
            "email": "not-an-email",
            "password": "lowercaseonly",
            "confirm_password": "mismatch",
        },
    )
    assert bad_pw.status_code == 400
    bad_html = bad_pw.get_data(as_text=True)
    assert "only letters, numbers, underscores, and hyphens" in bad_html
    assert "valid email address" in bad_html
    assert "at least one uppercase letter" in bad_html

    # Valid registration ignores client-injected role='admin'
    ok_resp = client.post(
        "/auth/register",
        data={
            "username": "alice_sec",
            "email": "Alice.Sec@example.org",
            "password": "StrongPass1!",
            "confirm_password": "StrongPass1!",
            "role": "admin",
        },
        follow_redirects=True,
    )
    assert ok_resp.status_code == 200
    assert "Welcome to PHISHGUARD AI, alice_sec" in ok_resp.get_data(as_text=True)

    with auth_app.app_context():
        saved = User.query.filter_by(username="alice_sec").one()
        assert saved.email == "alice.sec@example.org"
        assert saved.role == "analyst"
        assert saved.password_hash != "StrongPass1!"
        assert saved.check_password("StrongPass1!") is True

    # Logout and confirm case-insensitive duplicate username/email rejection
    client.post("/auth/logout")
    dup_resp = _register_user(client, "ALICE_SEC", "alice.sec@example.org", follow_redirects=False)
    assert dup_resp.status_code == 400
    dup_html = dup_resp.get_data(as_text=True)
    assert "already registered" in dup_html
    assert "already exists" in dup_html


def test_login_logout_disabled_user_and_open_redirect_protection(auth_app):
    """Login validates credentials, rejects disabled users, sets HttpOnly cookies, and guards ?next=."""
    _create_user_in_db(auth_app, "analyst_bob", "bob@example.org", "BobPass123!")
    _create_user_in_db(auth_app, "locked_user", "locked@example.org", "LockedPass1!", is_active=False)

    client = auth_app.test_client()

    # Wrong password returns 401 with uniform message
    wrong_resp = client.post(
        "/auth/login",
        data={"identifier": "analyst_bob", "password": "WrongPassword9!"},
    )
    assert wrong_resp.status_code == 401
    assert "Invalid username/email or password." in wrong_resp.get_data(as_text=True)

    # Disabled account returns 403 even with valid password
    disabled_resp = client.post(
        "/auth/login",
        data={"identifier": "locked@example.org", "password": "LockedPass1!"},
    )
    assert disabled_resp.status_code == 403
    assert "deactivated" in disabled_resp.get_data(as_text=True)

    # Open-redirect injection via ?next=https://evil.com must be ignored safely
    login_resp = client.post(
        "/auth/login?next=https://evil.example.com/phish",
        data={"identifier": "bob@example.org", "password": "BobPass123!", "remember": "y"},
        follow_redirects=False,
    )
    assert login_resp.status_code == 302
    assert login_resp.headers["Location"].endswith("/dashboard")

    # Cookie flags verified on session / remember cookie
    set_cookies = login_resp.headers.getlist("Set-Cookie")
    assert any("HttpOnly" in c and "SameSite=Lax" in c for c in set_cookies)

    # GET /auth/logout must be rejected cleanly (POST required)
    assert client.get("/auth/logout").status_code == 405

    # POST /auth/logout terminates session so /dashboard redirects to login
    logout_resp = client.post("/auth/logout", follow_redirects=False)
    assert logout_resp.status_code == 302
    assert "/auth/login" in logout_resp.headers["Location"]

    dash_after_logout = client.get("/dashboard", follow_redirects=False)
    assert dash_after_logout.status_code == 302
    assert "/auth/login" in dash_after_logout.headers["Location"]


def test_protected_dashboard_and_strict_private_record_isolation(auth_app):
    """Users see only their own private scans and receive 403 on another user's private scan."""
    _create_user_in_db(auth_app, "alice", "alice@example.org", "AlicePass1!")
    _create_user_in_db(auth_app, "bob", "bob@example.org", "BobPass123!")

    anon_client = auth_app.test_client()
    assert anon_client.get("/dashboard", follow_redirects=False).status_code == 302
    assert anon_client.get("/api/scans").status_code == 401
    assert anon_client.get("/api/auth/me").status_code == 401

    # Alice scans a private URL while signed in
    alice_client = auth_app.test_client()
    alice_client.post("/auth/login", data={"identifier": "alice", "password": "AlicePass1!"})
    scan_resp = alice_client.post(
        "/api/scan",
        json={"url": "http://paypal-verify-login.tk/secure/confirm?next=http://evil.tk"},
    )
    assert scan_resp.status_code == 200
    alice_scan_id = scan_resp.get_json()["scan_id"]

    # Alice sees her own scan on /dashboard, /scan/<id>, /api/scans, and /api/scans/<id>
    assert "paypal-verify-login.tk" in alice_client.get("/dashboard").get_data(as_text=True)
    assert alice_client.get(f"/scan/{alice_scan_id}").status_code == 200
    assert alice_client.get(f"/api/scans/{alice_scan_id}").status_code == 200
    assert alice_client.get("/api/scans").get_json()["count"] == 1

    # Unauthenticated client cannot access Alice's private scan record
    assert anon_client.get(f"/scan/{alice_scan_id}", follow_redirects=False).status_code == 302
    assert anon_client.get(f"/api/scans/{alice_scan_id}").status_code == 401

    # Bob logs in and MUST NOT see or access Alice's private scan (IDOR prevention)
    bob_client = auth_app.test_client()
    bob_client.post("/auth/login", data={"identifier": "bob", "password": "BobPass123!"})
    bob_dash = bob_client.get("/dashboard").get_data(as_text=True)
    assert "paypal-verify-login.tk" not in bob_dash
    assert bob_client.get("/api/scans").get_json()["count"] == 0
    assert bob_client.get(f"/scan/{alice_scan_id}").status_code == 403
    assert bob_client.get(f"/api/scans/{alice_scan_id}").status_code == 403


def test_role_based_access_control_admin_vs_analyst(auth_app):
    """Admin routes strictly require role='admin'; analyst users receive 403 Forbidden."""
    analyst = _create_user_in_db(auth_app, "std_analyst", "std@example.org", "AnalystPass1!", role="analyst")
    admin = _create_user_in_db(auth_app, "sec_admin", "admin@example.org", "AdminPass1!", role="admin")

    # Standard analyst gets 403 on admin web, admin API, and admin POST actions
    analyst_client = auth_app.test_client()
    analyst_client.post("/auth/login", data={"identifier": "std_analyst", "password": "AnalystPass1!"})
    assert analyst_client.get("/admin").status_code == 403
    assert analyst_client.get("/api/admin/overview").status_code == 403
    assert analyst_client.post(f"/admin/users/{admin.id}/toggle-active").status_code == 403

    # Admin accesses /admin, /api/admin/overview, and can deactivate analyst (but not self)
    admin_client = auth_app.test_client()
    admin_client.post("/auth/login", data={"identifier": "sec_admin", "password": "AdminPass1!"})
    admin_html = admin_client.get("/admin").get_data(as_text=True)
    assert "Security &amp; Account Governance Console" in admin_html
    assert "std_analyst" in admin_html

    overview = admin_client.get("/api/admin/overview").get_json()
    assert overview["summary"]["total_users"] == 2
    assert all("password_hash" not in u for u in overview["users"])

    # Toggle analyst active status off -> analyst session immediately invalidated cleanly
    toggle_resp = admin_client.post(f"/admin/users/{analyst.id}/toggle-active", follow_redirects=True)
    assert toggle_resp.status_code == 200
    with auth_app.app_context():
        refreshed = db.session.get(User, analyst.id)
        assert refreshed.is_active is False

    # Existing analyst cookie must no longer authenticate once deactivated
    assert analyst_client.get("/dashboard", follow_redirects=False).status_code == 302

    # Admin cannot deactivate or demote self
    self_resp = admin_client.post(f"/admin/users/{admin.id}/toggle-active", follow_redirects=True)
    assert "cannot deactivate their own active session" in self_resp.get_data(as_text=True)
    with auth_app.app_context():
        assert db.session.get(User, admin.id).is_active is True


def test_real_csrf_enforcement_on_forms_and_api_requests(csrf_app):
    """When WTF_CSRF_ENABLED=True, POST requests without a CSRF token are rejected (400)."""
    client = csrf_app.test_client()

    # Missing CSRF tokens must fail with HTTP 400
    assert client.post("/auth/register", data={"username": "u1", "email": "u1@example.org"}).status_code == 400
    assert client.post("/auth/login", data={"identifier": "u1", "password": "x"}).status_code == 400
    assert client.post("/api/scan", json={"url": "https://www.wikipedia.org"}).status_code == 400

    # Valid CSRF token fetched from /auth/register allows registration
    reg_page = client.get("/auth/register")
    csrf_token = _extract_meta_csrf(reg_page.get_data(as_text=True))
    ok_reg = client.post(
        "/auth/register",
        data={
            "csrf_token": csrf_token,
            "username": "csrf_user",
            "email": "csrf@example.org",
            "password": "CsrfUser123!",
            "confirm_password": "CsrfUser123!",
        },
        follow_redirects=True,
    )
    assert ok_reg.status_code == 200
    assert "csrf_user" in ok_reg.get_data(as_text=True)

    # Logout without CSRF fails (400), logout with fresh CSRF token succeeds
    assert client.post("/auth/logout").status_code == 400
    dash_csrf = _extract_meta_csrf(client.get("/dashboard").get_data(as_text=True))

    # AJAX POST /api/scan with X-CSRFToken header succeeds cleanly while logged in
    scan_ok = client.post(
        "/api/scan",
        json={"url": "https://www.wikipedia.org"},
        headers={"X-CSRFToken": dash_csrf},
    )
    assert scan_ok.status_code == 200
    assert scan_ok.get_json()["saved_to_history"] is True

    logout_ok = client.post("/auth/logout", data={"csrf_token": dash_csrf}, follow_redirects=False)
    assert logout_ok.status_code == 302
