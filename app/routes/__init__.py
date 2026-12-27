"""Blueprint registration for PHISHGUARD AI."""

from flask import Flask

from app.routes.api_routes import api_bp
from app.routes.auth_routes import auth_bp
from app.routes.main_routes import main_bp


def register_blueprints(app: Flask) -> None:
    """Register web, auth, and API blueprints on the Flask application."""
    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(api_bp, url_prefix="/api")
