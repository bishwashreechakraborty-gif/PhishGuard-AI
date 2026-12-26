"""REST API routes for PHISHGUARD AI."""

import json

from flask import Blueprint, current_app, jsonify, request

from app.ml.feature_extractor import LexicalFeatureExtractor
from app.ml.model_loader import LocalModelLoader, ModelNotTrainedError
from app.models import URLScanHistory, check_db_connection, db, get_table_names
from app.services.prediction_service import PredictionService
from app.services.rule_engine import RuleBasedPhishingEngine
from app.services.url_validator import URLValidationService

api_bp = Blueprint("api", __name__)
url_validator = URLValidationService()
feature_extractor = LexicalFeatureExtractor()
rule_engine = RuleBasedPhishingEngine(feature_extractor=feature_extractor)


def build_health_payload() -> tuple[dict, int]:
    """Construct the application health-check payload and HTTP status code."""
    db_ok, db_detail = check_db_connection()
    loader = LocalModelLoader(
        model_dir=current_app.config["MODEL_DIR"],
        metadata_dir=current_app.config["MODEL_METADATA_DIR"],
        registry_path=current_app.config.get("MODEL_REGISTRY_PATH"),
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


@api_bp.post("/validate-url")
def api_validate_url():
    """Validate, normalize, and structurally inspect a URL offline."""
    body = request.get_json(silent=True) or {}
    validation = url_validator.validate(body.get("url"))
    status_code = 200 if validation.is_valid else 400
    return jsonify(validation.to_dict()), status_code


@api_bp.get("/rules")
def api_rules():
    """Return documented heuristic rules, severity weights, and thresholds."""
    return jsonify(rule_engine.get_rule_catalog()), 200


@api_bp.post("/rule-check")
def api_rule_check():
    """Evaluate a URL offline using extracted features and documented heuristic rules.

    This test endpoint demonstrates rule-based heuristic signals only and
    never replaces or impersonates trained local ML predictions.
    """
    body = request.get_json(silent=True) or {}
    validation = url_validator.validate(body.get("url"))
    if not validation.is_valid:
        return (
            jsonify(
                {
                    "status": "invalid_input",
                    "url_validated": False,
                    "error_code": validation.error_code,
                    "message": validation.error_message,
                }
            ),
            400,
        )

    features = feature_extractor.extract(validation.raw_url)
    assessment = rule_engine.evaluate(url=validation.raw_url, features=features)
    return (
        jsonify(
            {
                "status": "ok",
                "url_validated": True,
                "url": validation.raw_url,
                "normalized_url": validation.normalized_url,
                "feature_schema_version": feature_extractor.schema_version,
                "features": features,
                "rule_assessment": assessment.to_dict(),
            }
        ),
        200,
    )


@api_bp.post("/scan")
def api_scan():
    """Validate a submitted URL offline and invoke the local prediction service.

    Never visits the submitted URL and never fabricates predictions when no
    locally trained model is installed.
    """
    body = request.get_json(silent=True) or {}
    validation = url_validator.validate(body.get("url"))
    if not validation.is_valid:
        return (
            jsonify(
                {
                    "status": "invalid_input",
                    "url_validated": False,
                    "error_code": validation.error_code,
                    "prediction": None,
                    "message": validation.error_message,
                }
            ),
            400,
        )

    raw_mode = body.get("threshold_mode")
    threshold_mode = str(raw_mode).strip().lower() if raw_mode is not None else "balanced"
    if threshold_mode not in {"balanced", "high_recall"}:
        return (
            jsonify(
                {
                    "status": "invalid_input",
                    "url_validated": True,
                    "error_code": "INVALID_THRESHOLD_MODE",
                    "prediction": None,
                    "message": "threshold_mode must be either 'balanced' or 'high_recall'.",
                }
            ),
            400,
        )

    loader = LocalModelLoader(
        model_dir=current_app.config["MODEL_DIR"],
        metadata_dir=current_app.config["MODEL_METADATA_DIR"],
        registry_path=current_app.config.get("MODEL_REGISTRY_PATH"),
    )
    service = PredictionService(model_loader=loader)

    try:
        result = service.predict_url(
            validation.normalized_url,
            validation=validation,
            threshold_mode=threshold_mode,
            include_explanation=True,
            top_k=5,
        )

        # Persist completed scan record locally when database tables exist
        scan_id = None
        saved_to_history = False
        try:
            pred = result["prediction"]
            meta = result["model_metadata"]
            source_raw = str(body.get("source") or "web").strip()[:32] or "web"
            history_row = URLScanHistory(
                submitted_url=result["submitted_url"],
                normalized_url=result["normalized_url"],
                domain=(validation.domain or "")[:255] or None,
                scan_status="completed",
                model_decision=pred["model_decision"],
                raw_model_score=pred["raw_model_score"],
                calibrated_probability=pred["calibrated_probability"],
                risk_score=pred["application_risk_score"],
                risk_level=pred["risk_tier"],
                model_name=meta["model_name"][:120],
                model_version=meta["model_version"][:64],
                feature_schema_version=meta["feature_schema_version"][:64],
                explanation_json=json.dumps(
                    {
                        "explanation": result.get("explanation"),
                        "rule_assessment": result.get("rule_assessment"),
                        "threshold_mode": threshold_mode,
                    }
                ),
                source=source_raw,
            )
            db.session.add(history_row)
            db.session.commit()
            scan_id = history_row.id
            saved_to_history = True
        except Exception:
            db.session.rollback()

        result["scan_id"] = scan_id
        result["saved_to_history"] = saved_to_history
        return jsonify(result), 200
    except ModelNotTrainedError as exc:
        return (
            jsonify(
                {
                    "status": "model_unavailable",
                    "url_validated": True,
                    "submitted_url": validation.normalized_url,
                    "validation": validation.to_dict(),
                    "prediction": None,
                    "message": str(exc),
                }
            ),
            503,
        )
