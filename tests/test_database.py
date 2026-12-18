"""Database model, initialization script, and environment config tests."""

import pytest

from app import create_app
from app.models import URLScanHistory, User, db, get_table_names
from config import DevelopmentConfig, ProductionConfig, TestingConfig, get_config
from scripts.init_db import initialize_database


@pytest.fixture
def db_app():
    """Provide a Flask app with an isolated in-memory SQLite database."""
    app = create_app("testing")
    with app.app_context():
        yield app
        db.session.remove()


def test_database_tables_created_on_init(db_app):
    """Both users and url_scan_history tables are created in SQLite."""
    tables = get_table_names()
    assert "users" in tables
    assert "url_scan_history" in tables


def test_user_model_crud_and_password_hashing(db_app):
    """User hashes passwords securely, verifies checks, and omits hashes in to_dict."""
    user = User(username="analyst1", email="analyst1@example.org", role="analyst")
    with pytest.raises(ValueError):
        user.set_password("short")

    user.set_password("StrongPass123!")
    db.session.add(user)
    db.session.commit()

    fetched = User.query.filter_by(username="analyst1").one()
    assert fetched.password_hash != "StrongPass123!"
    assert fetched.check_password("StrongPass123!") is True
    assert fetched.check_password("WrongPass!") is False

    serialized = fetched.to_dict()
    assert serialized["username"] == "analyst1"
    assert "password_hash" not in serialized


def test_url_scan_history_crud_and_user_relationship(db_app):
    """URLScanHistory persists records and links cleanly to User."""
    user = User(username="sec_ops", email="secops@example.org")
    user.set_password("SecurePass999!")
    db.session.add(user)
    db.session.flush()

    scan = URLScanHistory(
        user_id=user.id,
        submitted_url="https://example.org/login",
        normalized_url="https://example.org/login",
        domain="example.org",
        scan_status="model_unavailable",
        source="api",
    )
    db.session.add(scan)
    db.session.commit()

    saved = URLScanHistory.query.filter_by(domain="example.org").one()
    assert saved.user_id == user.id
    assert saved.user.username == "sec_ops"
    assert saved.model_decision is None
    assert saved.calibrated_probability is None
    assert user.scans.count() == 1


def test_init_db_script_function():
    """scripts.init_db.initialize_database initializes schema cleanly."""
    summary = initialize_database(config_name="testing")
    assert summary["connected"] is True
    assert summary["environment"] == "testing"
    assert "users" in summary["tables"]
    assert "url_scan_history" in summary["tables"]


def test_development_and_production_configs():
    """Development, testing, and production configurations enforce distinct flags."""
    assert get_config("development") is DevelopmentConfig
    assert get_config("testing") is TestingConfig
    assert get_config("production") is ProductionConfig

    assert DevelopmentConfig.DEBUG is True
    assert DevelopmentConfig.SESSION_COOKIE_SECURE is False

    assert ProductionConfig.DEBUG is False
    assert ProductionConfig.TESTING is False
    assert ProductionConfig.SESSION_COOKIE_HTTPONLY is True
    assert ProductionConfig.SESSION_COOKIE_SAMESITE == "Lax"
