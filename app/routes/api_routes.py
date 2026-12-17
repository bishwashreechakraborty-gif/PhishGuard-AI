"""REST API routes for PHISHGUARD AI."""

from flask import Blueprint, current_app, jsonify

from app.ml.model_loader import LocalModelLoader
from app.models import check_db_connection

api_bp = Blueprint("api", __name__)


def build_health_payload() -> tuple[dict, int]:
    """Construct the application health-check payload and HTTP status code."""
    db_ok, db_detail = check_db_connection()
    loader = LocalModelLoader(
        model_dir=current_app.config["MODEL_DIR"],
        metadata_dir=current_app.config["MODEL_METADATA_DIR"],
    )
    model_status = loader.get_status()

    payload = {
        "status": "ok" if db_ok else "degraded",
        "app": current_app.config["APP_NAME"],
        "version": current_app.config["APP_VERSION"],
        "database": {
            "engine": "sqlite",
            "connected": db_ok,
            "detail": db_detail,
        },
        "ml_model": model_status,
    }
    return payload, 200 if db_ok else 503


@api_bp.get("/health")
def api_health():
    """Return JSON health status for the PHISHGUARD AI API."""
    payload, status_code = build_health_payload()
    return jsonify(payload), status_code
