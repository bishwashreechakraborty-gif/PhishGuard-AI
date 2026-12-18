"""Database initialization script for PHISHGUARD AI.

Creates SQLite tables registered with SQLAlchemy without inserting fabricated
scan records or placeholder users.
"""

import argparse
from pathlib import Path
import sys

# Ensure project root is importable when running `python scripts/init_db.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app import create_app
from app.models import check_db_connection, db, get_table_names


def initialize_database(config_name: str | None = None) -> dict:
    """Create all registered SQLAlchemy tables and verify DB connectivity."""
    app = create_app(config_name)
    with app.app_context():
        db.create_all()
        connected, detail = check_db_connection()
        tables = get_table_names()
        return {
            "environment": app.config.get("ENV_NAME", "unknown"),
            "database_uri": app.config.get("SQLALCHEMY_DATABASE_URI"),
            "connected": connected,
            "detail": detail,
            "tables": tables,
        }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Initialize the PHISHGUARD AI SQLite database schema."
    )
    parser.add_argument(
        "--env",
        choices=["development", "testing", "production"],
        default=None,
        help="Optional configuration environment override.",
    )
    args = parser.parse_args()

    result = initialize_database(config_name=args.env)
    print(f"Environment : {result['environment']}")
    print(f"Database URI: {result['database_uri']}")
    print(f"Connection  : {result['detail']}")
    print(f"Tables      : {', '.join(result['tables']) if result['tables'] else 'none'}")
    return 0 if result["connected"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
