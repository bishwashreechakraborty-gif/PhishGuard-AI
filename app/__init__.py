"""PHISHGUARD AI Flask application factory."""

from flask import Flask, jsonify, render_template, request

from app.models import db, init_db
from app.routes import register_blueprints
from config import BaseConfig, DEV_DEFAULT_SECRET_KEY, get_config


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

    if (
        app.config.get("ENV_NAME") == "production"
        and app.config.get("SECRET_KEY") == DEV_DEFAULT_SECRET_KEY
    ):
        app.logger.warning(
            "ProductionConfig is active with the default SECRET_KEY; "
            "set a strong SECRET_KEY in the environment."
        )

    init_db(app)
    register_blueprints(app)
    register_error_handlers(app)

    return app


def register_error_handlers(app: Flask) -> None:
    """Register clean JSON and HTML error handlers across common HTTP errors."""

    def _wants_json() -> bool:
        return request.path.startswith("/api") or (
            request.accept_mimetypes.best == "application/json"
        )

    def _error_response(status_code: int, json_label: str, html_message: str):
        if status_code == 500:
            db.session.rollback()
        if _wants_json():
            return jsonify({"error": json_label, "status": status_code}), status_code
        return (
            render_template(
                "index.html",
                error_code=status_code,
                error_message=html_message,
                model_status=None,
                db_status=None,
            ),
            status_code,
        )

    @app.errorhandler(400)
    def handle_bad_request(error):
        return _error_response(
            400, "Bad Request", "The request could not be processed due to invalid syntax."
        )

    @app.errorhandler(404)
    def handle_not_found(error):
        return _error_response(
            404, "Not Found", "The requested page could not be found."
        )

    @app.errorhandler(405)
    def handle_method_not_allowed(error):
        return _error_response(
            405,
            "Method Not Allowed",
            "The HTTP method used is not supported for this endpoint.",
        )

    @app.errorhandler(500)
    def handle_internal_error(error):
        return _error_response(
            500, "Internal Server Error", "An unexpected internal error occurred."
        )
