"""Web UI routes for PHISHGUARD AI."""

from flask import Blueprint, current_app, jsonify, render_template

from app.ml.model_loader import LocalModelLoader
from app.models import check_db_connection
from app.routes.api_routes import build_health_payload

main_bp = Blueprint("main", __name__)


@main_bp.get("/health")
def health_check():
    """Root-level health-check endpoint delegating to shared health payload builder."""
    payload, status_code = build_health_payload()
    return jsonify(payload), status_code


@main_bp.get("/")
def index():
    """Render the PHISHGUARD AI initialization shell homepage."""
    db_ok, db_detail = check_db_connection()
    loader = LocalModelLoader(
        model_dir=current_app.config["MODEL_DIR"],
        metadata_dir=current_app.config["MODEL_METADATA_DIR"],
        registry_path=current_app.config.get("MODEL_REGISTRY_PATH"),
    )
    model_status = loader.get_status()

    return render_template(
        "index.html",
        app_name=current_app.config["APP_NAME"],
        app_version=current_app.config["APP_VERSION"],
        db_status={"connected": db_ok, "detail": db_detail},
        model_status=model_status,
        error_code=None,
        error_message=None,
    )
