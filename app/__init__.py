"""PHISHGUARD AI Flask application factory."""

from flask import Flask, flash, jsonify, redirect, render_template, request, url_for
from flask_wtf.csrf import CSRFError

from app.extensions import csrf, login_manager
from app.models import User, db, init_db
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
    configure_security_extensions(app)
    register_blueprints(app)
    register_error_handlers(app)

    return app


def _wants_json_response() -> bool:
    return request.path.startswith("/api") or (
        request.accept_mimetypes.best == "application/json"
    )


def configure_security_extensions(app: Flask) -> None:
    """Initialize Flask-Login session security and global CSRF protection."""
    csrf.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please sign in to access this workspace."
    login_manager.login_message_category = "warning"
    login_manager.session_protection = "strong"

    @login_manager.user_loader
    def load_user(user_id: str):
        try:
            uid = int(user_id)
        except (TypeError, ValueError):
            return None
        user = db.session.get(User, uid)
        if user is None or not user.is_active:
            return None
        return user

    @login_manager.unauthorized_handler
    def handle_unauthorized():
        if _wants_json_response():
            return (
                jsonify(
                    {
                        "status": "unauthorized",
                        "message": "Authentication required to access this resource.",
                    }
                ),
                401,
            )
        if login_manager.login_message:
            flash(login_manager.login_message, login_manager.login_message_category)
        next_path = request.full_path.rstrip("?") if request.query_string else request.path
        return redirect(url_for("auth.login", next=next_path))


def register_error_handlers(app: Flask) -> None:
    """Register clean JSON and HTML error handlers across common HTTP errors."""

    def _error_response(status_code: int, json_label: str, html_message: str):
        if status_code == 500:
            db.session.rollback()
        if _wants_json_response():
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

    @app.errorhandler(401)
    def handle_unauthorized_error(error):
        return _error_response(
            401, "Unauthorized", "Authentication is required to access this page."
        )

    @app.errorhandler(403)
    def handle_forbidden_error(error):
        return _error_response(
            403,
            "Forbidden",
            "You do not have permission to view or modify this resource.",
        )

    @app.errorhandler(CSRFError)
    def handle_csrf_error(error):
        return _error_response(
            400,
            "CSRF Validation Failed",
            f"Security validation failed ({error.description}). Please refresh and try again.",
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

    @app.errorhandler(413)
    def handle_payload_too_large(error):
        return _error_response(
            413,
            "Payload Too Large",
            "Uploaded file exceeds the maximum allowed request size limit.",
        )

    @app.errorhandler(500)
    def handle_internal_error(error):
        return _error_response(
            500, "Internal Server Error", "An unexpected internal error occurred."
        )
