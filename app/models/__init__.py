"""SQLite / SQLAlchemy database initialization for PHISHGUARD AI.

Database tables (scan history, prediction records, model metadata, settings)
will be defined incrementally as their requirements are authorized.
"""

from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text

db = SQLAlchemy()


def init_db(app: Flask) -> None:
    """Bind SQLAlchemy to the Flask app and ensure the instance directory exists."""
    os_instance = app.instance_path
    if os_instance:
        import os

        os.makedirs(os_instance, exist_ok=True)
    db.init_app(app)
    with app.app_context():
        db.create_all()


def check_db_connection() -> tuple[bool, str]:
    """Verify that the configured SQLite database responds to a simple query."""
    try:
        db.session.execute(text("SELECT 1"))
        return True, "connected"
    except Exception as exc:  # pragma: no cover - defensive runtime check
        return False, f"error: {type(exc).__name__}"
