"""Web UI routes for PHISHGUARD AI."""

from flask import Blueprint, abort, current_app, jsonify, render_template

from app.ml.model_loader import LocalModelLoader
from app.models import URLScanHistory, check_db_connection, db
from app.routes.api_routes import build_health_payload, build_scan_detail_payload

main_bp = Blueprint("main", __name__)


@main_bp.get("/health")
def health_check():
    """Root-level health-check endpoint delegating to shared health payload builder."""
    payload, status_code = build_health_payload()
    return jsonify(payload), status_code


@main_bp.get("/")
def index():
    """Render the PHISHGUARD AI homepage and inline URL scanner."""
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


@main_bp.get("/scan/<int:scan_id>")
def scan_result(scan_id: int):
    """Render the detailed scan result report page from persisted SQLite history."""
    row = db.session.get(URLScanHistory, scan_id)
    if row is None:
        abort(404)

    scan_data = build_scan_detail_payload(row)
    return render_template(
        "scan_result.html",
        app_name=current_app.config["APP_NAME"],
        app_version=current_app.config["APP_VERSION"],
        scan=scan_data,
    )
