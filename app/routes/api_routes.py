"""REST API routes for PHISHGUARD AI."""

from urllib.parse import urlparse

from flask import Blueprint, current_app, jsonify, request

from app.ml.model_loader import LocalModelLoader, ModelNotTrainedError
from app.models import check_db_connection, get_table_names
from app.services.prediction_service import PredictionService

api_bp = Blueprint("api", __name__)

MAX_URL_LENGTH = 2048


def validate_submitted_url(raw_url: object) -> tuple[bool, str, str]:
    """Validate submitted URL syntax offline without connecting to the host.

    Returns (is_valid, cleaned_url_or_empty, error_message_or_empty).
    """
    if not isinstance(raw_url, str):
        return False, "", "Please provide a URL string."

    cleaned = raw_url.strip()
    if not cleaned:
        return False, "", "Please enter a URL to scan."

    if len(cleaned) > MAX_URL_LENGTH:
        return False, "", f"URL exceeds maximum allowed length of {MAX_URL_LENGTH} characters."

    if any(ch.isspace() for ch in cleaned) or any(ord(ch) < 32 for ch in cleaned):
        return False, "", "URL cannot contain spaces or control characters."

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in {"http", "https"}:
        return False, "", "URL must begin with http:// or https://."

    if not parsed.netloc or "." not in parsed.netloc and "localhost" not in parsed.netloc.lower():
        return False, "", "URL must include a valid domain or host."

    return True, cleaned, ""


def build_health_payload() -> tuple[dict, int]:
    """Construct the application health-check payload and HTTP status code."""
    db_ok, db_detail = check_db_connection()
    loader = LocalModelLoader(
        model_dir=current_app.config["MODEL_DIR"],
        metadata_dir=current_app.config["MODEL_METADATA_DIR"],
    )
    model_status = loader.get_status()

    tables = get_table_names() if db_ok else []

    payload = {
        "status": "ok" if db_ok else "degraded",
        "app": current_app.config["APP_NAME"],
        "version": current_app.config["APP_VERSION"],
        "environment": current_app.config.get("ENV_NAME", "unknown"),
        "database": {
            "engine": "sqlite",
            "connected": db_ok,
            "detail": db_detail,
            "tables": tables,
        },
        "ml_model": model_status,
    }
    return payload, 200 if db_ok else 503


@api_bp.get("/health")
def api_health():
    """Return JSON health status for the PHISHGUARD AI API."""
    payload, status_code = build_health_payload()
    return jsonify(payload), status_code


@api_bp.post("/scan")
def api_scan():
    """Validate a submitted URL and invoke the local prediction service boundary.

    Never visits the submitted URL and never fabricates predictions when no
    locally trained model is installed.
    """
    body = request.get_json(silent=True) or {}
    is_valid, cleaned_url, error_msg = validate_submitted_url(body.get("url"))
    if not is_valid:
        return (
            jsonify(
                {
                    "status": "invalid_input",
                    "url_validated": False,
                    "prediction": None,
                    "message": error_msg,
                }
            ),
            400,
        )

    loader = LocalModelLoader(
        model_dir=current_app.config["MODEL_DIR"],
        metadata_dir=current_app.config["MODEL_METADATA_DIR"],
    )
    service = PredictionService(model_loader=loader)

    try:
        result = service.predict_url(cleaned_url)
        return jsonify(result), 200
    except ModelNotTrainedError as exc:
        return (
            jsonify(
                {
                    "status": "model_unavailable",
                    "url_validated": True,
                    "submitted_url": cleaned_url,
                    "prediction": None,
                    "message": str(exc),
                }
            ),
            503,
        )
