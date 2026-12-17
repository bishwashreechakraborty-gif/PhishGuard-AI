"""PHISHGUARD AI Flask application factory."""

from flask import Flask, jsonify, render_template, request

from app.models import init_db
from app.routes import register_blueprints
from config import BaseConfig, get_config


def create_app(config_name: str | None = None) -> Flask:
    """Create and configure the PHISHGUARD AI Flask application."""
    app = Flask(
        __name__,
        instance_relative_config=True,
        template_folder="templates",
        static_folder="static",
    )

    config_cls: type[BaseConfig] = get_config(config_name)
    app.config.from_object(config_cls)

    init_db(app)
    register_blueprints(app)
    register_error_handlers(app)

    return app


def register_error_handlers(app: Flask) -> None:
    """Register clean JSON and HTML error handlers."""

    def _wants_json() -> bool:
        return request.path.startswith("/api") or (
            request.accept_mimetypes.best == "application/json"
        )

    @app.errorhandler(404)
    def handle_not_found(error):
        if _wants_json():
            return jsonify({"error": "Not Found", "status": 404}), 404
        return (
            render_template(
                "index.html",
                error_code=404,
                error_message="The requested page could not be found.",
                model_status=None,
                db_status=None,
            ),
            404,
        )

    @app.errorhandler(500)
    def handle_internal_error(error):
        if _wants_json():
            return jsonify({"error": "Internal Server Error", "status": 500}), 500
        return (
            render_template(
                "index.html",
                error_code=500,
                error_message="An unexpected internal error occurred.",
                model_status=None,
                db_status=None,
            ),
            500,
        )
