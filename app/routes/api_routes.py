"""REST API routes for PHISHGUARD AI."""

import json

from flask import Blueprint, Response, abort, current_app, jsonify, request, url_for
from flask_login import current_user, login_required

from app.auth.decorators import roles_required
from app.ml.feature_extractor import LexicalFeatureExtractor
from app.ml.model_loader import LocalModelLoader, ModelNotTrainedError
from app.models import URLScanHistory, User, check_db_connection, db, get_table_names
from app.services.bulk_scan_service import BulkScanService, BulkScanValidationError
from app.services.prediction_service import PredictionService
from app.services.rule_engine import RuleBasedPhishingEngine
from app.services.scan_analysis_service import build_feature_analysis, build_recommended_actions
from app.services.dashboard_analytics_service import (
    compute_user_scan_analytics,
    load_model_performance_summary,
    parse_analytics_window_days,
)
from app.services.scan_history_service import (
    extract_important_signals_from_payload,
    parse_history_filters,
    query_user_scan_history,
)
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
        important_signals = extract_important_signals_from_payload(
            rule_assessment=result.get("rule_assessment"),
            explanation=result.get("explanation"),
            validation=result.get("validation"),
        )
        try:
            pred = result["prediction"]
            meta = result["model_metadata"]
            source_raw = str(body.get("source") or "web").strip()[:32] or "web"
            history_row = URLScanHistory(
                user_id=current_user.id if current_user.is_authenticated else None,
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
                        "decision_threshold": pred.get("decision_threshold"),
                        "uncalibrated_model_score_0_1": pred.get("uncalibrated_model_score_0_1"),
                        "validation": result.get("validation"),
                        "extracted_features": result.get("extracted_features"),
                        "feature_analysis": result.get("feature_analysis"),
                        "recommended_actions": result.get("recommended_actions"),
                        "important_detection_signals": important_signals,
                        "features_summary": result.get("features_summary"),
                        "model_metadata": meta,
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
        result["important_detection_signals"] = important_signals
        result["detail_url"] = (
            url_for("main.scan_result", scan_id=scan_id) if scan_id is not None else None
        )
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


def build_scan_detail_payload(row: URLScanHistory) -> dict:
    """Reconstruct a complete, consistent scan result payload from a persisted SQLite record."""
    stored: dict = {}
    if row.explanation_json:
        try:
            parsed = json.loads(row.explanation_json)
            if isinstance(parsed, dict):
                stored = parsed
        except (TypeError, ValueError):
            stored = {}

    threshold_mode = str(stored.get("threshold_mode") or "balanced")
    default_tau = 0.22 if threshold_mode == "high_recall" else 0.39
    decision_threshold = float(stored.get("decision_threshold") or default_tau)

    prediction = {
        "model_decision": row.model_decision,
        "raw_model_score": row.raw_model_score,
        "uncalibrated_model_score_0_1": stored.get("uncalibrated_model_score_0_1"),
        "calibrated_probability": row.calibrated_probability,
        "decision_threshold": decision_threshold,
        "application_risk_score": row.risk_score,
        "risk_tier": row.risk_level,
    }

    validation_dict = stored.get("validation")
    if not isinstance(validation_dict, dict):
        validation_dict = url_validator.validate(row.submitted_url).to_dict()

    extracted_features = stored.get("extracted_features")
    if not isinstance(extracted_features, dict):
        try:
            extracted_features = dict(feature_extractor.extract(row.submitted_url))
        except ValueError:
            extracted_features = {}

    rule_assessment = stored.get("rule_assessment")
    if not isinstance(rule_assessment, dict) and extracted_features:
        rule_assessment = rule_engine.evaluate(
            url=row.submitted_url, features=extracted_features
        ).to_dict()

    explanation = stored.get("explanation")

    feature_analysis = stored.get("feature_analysis")
    if not isinstance(feature_analysis, dict) and extracted_features:
        selected = (
            list((explanation or {}).get("feature_contributions", {}).keys())
            if isinstance(explanation, dict)
            else []
        )
        feature_analysis = build_feature_analysis(
            features=extracted_features,
            selected_features=selected,
            explanation=explanation if isinstance(explanation, dict) else None,
        )

    recommended_actions = stored.get("recommended_actions")
    if not isinstance(recommended_actions, list) and extracted_features:
        recommended_actions = build_recommended_actions(
            prediction=prediction,
            validation=validation_dict,
            rule_assessment=rule_assessment or {},
            features=extracted_features,
        )

    model_metadata = stored.get("model_metadata") or {
        "model_name": row.model_name,
        "model_version": row.model_version,
        "feature_schema_version": row.feature_schema_version,
        "threshold_mode": threshold_mode,
    }

    features_summary = stored.get("features_summary") or {
        "schema_version": row.feature_schema_version or feature_extractor.schema_version,
        "total_extracted": len(extracted_features),
        "active_model_features": (
            feature_analysis.get("active_model_features")
            if isinstance(feature_analysis, dict)
            else 0
        ),
    }

    return {
        "status": "ok" if row.scan_status == "completed" else row.scan_status,
        "scan_id": row.id,
        "user_id": row.user_id,
        "submitted_url": row.submitted_url,
        "normalized_url": row.normalized_url,
        "domain": row.domain,
        "source": row.source,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "validation": validation_dict,
        "prediction": prediction,
        "rule_assessment": rule_assessment,
        "explanation": explanation,
        "extracted_features": extracted_features,
        "feature_analysis": feature_analysis,
        "recommended_actions": recommended_actions or [],
        "features_summary": features_summary,
        "model_metadata": model_metadata,
        "offline_mode": True,
    }


def enforce_scan_access(row: URLScanHistory) -> None:
    """Block unauthorized or cross-user access to private user scan records."""
    if row.user_id is None:
        return

    if not current_user.is_authenticated:
        abort(401)

    if current_user.id != row.user_id and not current_user.has_role("admin"):
        abort(403)


def enforce_scan_delete_access(row: URLScanHistory) -> None:
    """Allow deletion only by the owning user or an active administrator."""
    if not current_user.is_authenticated:
        abort(401)

    if current_user.has_role("admin"):
        return

    if row.user_id is None or current_user.id != row.user_id:
        abort(403)


@api_bp.get("/scans/<int:scan_id>")
def api_get_scan(scan_id: int):
    """Return full structured details for a persisted URL scan record."""
    row = db.session.get(URLScanHistory, scan_id)
    if row is None:
        return (
            jsonify(
                {
                    "status": "not_found",
                    "scan_id": scan_id,
                    "message": f"Scan record #{scan_id} was not found.",
                }
            ),
            404,
        )
    enforce_scan_access(row)
    return jsonify(build_scan_detail_payload(row)), 200


@api_bp.delete("/scans/<int:scan_id>")
@login_required
def api_delete_scan(scan_id: int):
    """Delete an individual user-owned scan record cleanly."""
    row = db.session.get(URLScanHistory, scan_id)
    if row is None:
        return (
            jsonify(
                {
                    "status": "not_found",
                    "scan_id": scan_id,
                    "message": f"Scan record #{scan_id} was not found.",
                }
            ),
            404,
        )
    enforce_scan_delete_access(row)
    db.session.delete(row)
    db.session.commit()
    return (
        jsonify(
            {
                "status": "deleted",
                "scan_id": scan_id,
                "message": f"Scan record #{scan_id} deleted successfully.",
            }
        ),
        200,
    )


@api_bp.get("/scans")
@login_required
def api_list_my_scans():
    """Return authenticated user's own private, searchable, filtered, paginated scans."""
    filters = parse_history_filters(request.args)
    history_page = query_user_scan_history(current_user.id, filters)
    return (
        jsonify(
            {
                "status": "ok",
                "count": len(history_page["items"]),
                "total_matched": history_page["total_matched"],
                "total_unfiltered": history_page["total_unfiltered"],
                "page": history_page["page"],
                "per_page": history_page["per_page"],
                "total_pages": history_page["total_pages"],
                "has_prev": history_page["has_prev"],
                "has_next": history_page["has_next"],
                "filters": {
                    "q": filters["q"],
                    "decision": filters["decision"],
                    "risk_level": filters["risk_level"],
                    "sort": filters["sort"],
                    "date_from": filters["date_from"],
                    "date_to": filters["date_to"],
                    "min_risk": filters["min_risk"],
                    "max_risk": filters["max_risk"],
                },
                "scans": [item["data"] for item in history_page["items"]],
            }
        ),
        200,
    )


@api_bp.get("/dashboard/analytics")
@login_required
def api_dashboard_analytics():
    """Return exact SQL-backed personal analytics and verified model evaluation metrics."""
    window_days = parse_analytics_window_days(request.args.get("days"), default=14)
    analytics = compute_user_scan_analytics(
        current_user.id, days=window_days, recent_limit=10
    )
    model_perf = load_model_performance_summary(
        current_app.config.get("MODEL_REGISTRY_PATH")
    )
    return (
        jsonify(
            {
                "status": "ok",
                "window_days": analytics["window_days"],
                "summary": analytics["summary"],
                "risk_distribution": analytics["risk_distribution"],
                "daily_activity": analytics["daily_activity"],
                "recent_scans": [item["data"] for item in analytics["recent_scans"]],
                "model_performance": model_perf,
            }
        ),
        200,
    )


@api_bp.post("/bulk-scan")
def api_bulk_scan():
    """Validate an uploaded CSV offline and run batch ML prediction across valid URLs."""
    uploaded_file = request.files.get("file")
    threshold_mode = (
        str(request.form.get("threshold_mode") or "balanced").strip().lower()
    )
    preferred_col = (request.form.get("url_column") or "").strip() or None
    save_raw = str(request.form.get("save_to_history") or "").strip().lower()
    save_to_history = (
        save_raw in {"1", "true", "on", "yes"} and current_user.is_authenticated
    )
    wants_csv_download = (
        request.args.get("download") == "1"
        or str(request.form.get("format") or "").strip().lower() == "csv"
    )

    loader = LocalModelLoader(
        model_dir=current_app.config["MODEL_DIR"],
        metadata_dir=current_app.config["MODEL_METADATA_DIR"],
        registry_path=current_app.config.get("MODEL_REGISTRY_PATH"),
    )
    bulk_service = BulkScanService(model_loader=loader)

    try:
        payload = bulk_service.scan_csv(
            uploaded_file,
            threshold_mode=threshold_mode,
            max_bytes=int(current_app.config.get("BULK_MAX_FILE_BYTES", 1048576)),
            max_rows=int(current_app.config.get("BULK_MAX_ROWS", 500)),
            preferred_url_column=preferred_col,
            save_to_history=save_to_history,
            user_id=current_user.id if current_user.is_authenticated else None,
        )
    except BulkScanValidationError as exc:
        return (
            jsonify(
                {
                    "status": "invalid_upload",
                    "error_code": exc.error_code,
                    "message": exc.message,
                }
            ),
            exc.http_status,
        )
    except ModelNotTrainedError as exc:
        return (
            jsonify(
                {
                    "status": "model_unavailable",
                    "message": str(exc),
                }
            ),
            503,
        )

    if wants_csv_download:
        return Response(
            payload["csv_export"],
            status=200,
            mimetype="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="phishguard_bulk_results.csv"',
                "X-Content-Type-Options": "nosniff",
            },
        )

    return jsonify(payload), 200


@api_bp.get("/auth/me")
@login_required
def api_current_user():
    """Return non-sensitive profile metadata for the active authenticated user."""
    return jsonify({"status": "ok", "user": current_user.to_dict()}), 200


@api_bp.get("/admin/overview")
@roles_required("admin")
def api_admin_overview():
    """Return system-wide user and scan summary strictly for administrators."""
    users = User.query.order_by(User.created_at.desc(), User.id.desc()).all()
    total_scans = URLScanHistory.query.count()
    phishing_scans = URLScanHistory.query.filter_by(model_decision="phishing").count()
    return (
        jsonify(
            {
                "status": "ok",
                "summary": {
                    "total_users": len(users),
                    "active_users": sum(1 for u in users if u.is_active),
                    "total_scans": total_scans,
                    "phishing_scans": phishing_scans,
                },
                "users": [u.to_dict() for u in users],
            }
        ),
        200,
    )
