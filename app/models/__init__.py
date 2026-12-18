"""SQLite / SQLAlchemy database initialization and helpers for PHISHGUARD AI."""

import os

from flask import Flask
from sqlalchemy import inspect, text

from app.models.base import db
from app.models.scan_history import URLScanHistory
from app.models.user import User


def init_db(app: Flask) -> None:
    """Bind SQLAlchemy to the Flask app and create registered tables."""
    if app.instance_path:
        os.makedirs(app.instance_path, exist_ok=True)
    db.init_app(app)
    with app.app_context():
        db.create_all()


def get_table_names() -> list[str]:
    """Return sorted table names currently present in the bound database."""
    return sorted(inspect(db.engine).get_table_names())


def check_db_connection() -> tuple[bool, str]:
    """Verify that the configured SQLite database responds to a simple query."""
    try:
        db.session.execute(text("SELECT 1"))
        return True, "connected"
    except Exception as exc:  # pragma: no cover - defensive runtime check
        return False, f"error: {type(exc).__name__}"


__all__ = [
    "db",
    "User",
    "URLScanHistory",
    "init_db",
    "get_table_names",
    "check_db_connection",
]
