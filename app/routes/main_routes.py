"""Web UI routes for PHISHGUARD AI."""

from flask import Blueprint, Response, abort, current_app, flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from app.auth.decorators import is_safe_redirect_url, roles_required
from app.auth.forms import ActionForm
from app.ml.model_loader import LocalModelLoader, ModelNotTrainedError
from app.models import URLScanHistory, User, check_db_connection, db
from app.routes.api_routes import (
    build_health_payload,
    build_scan_detail_payload,
    enforce_scan_access,
    enforce_scan_delete_access,
)
from app.services.bulk_scan_service import BulkScanService, BulkScanValidationError
from app.services.dashboard_analytics_service import (
    compute_user_scan_analytics,
    load_model_performance_summary,
    parse_analytics_window_days,
)
from app.services.scan_history_service import (
    ALLOWED_PER_PAGE,
    parse_history_filters,
    query_user_scan_history,
)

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

    if row.user_id is not None and not current_user.is_authenticated:
        return current_app.login_manager.unauthorized()
    enforce_scan_access(row)

    scan_data = build_scan_detail_payload(row)
    return render_template(
        "scan_result.html",
        app_name=current_app.config["APP_NAME"],
        app_version=current_app.config["APP_VERSION"],
        scan=scan_data,
    )


@main_bp.get("/dashboard")
@login_required
def dashboard():
    """Protected cybersecurity analytics dashboard scoped strictly to current_user's scans."""
    window_days = parse_analytics_window_days(request.args.get("days"), default=14)
    analytics = compute_user_scan_analytics(
        current_user.id, days=window_days, recent_limit=10
    )
    registry_path = current_app.config.get("MODEL_REGISTRY_PATH")
    model_perf = load_model_performance_summary(registry_path)

    loader = LocalModelLoader(
        model_dir=current_app.config["MODEL_DIR"],
        metadata_dir=current_app.config["MODEL_METADATA_DIR"],
        registry_path=registry_path,
    )

    chart_payload = {
        "window_days": analytics["window_days"],
        "summary": analytics["summary"],
        "risk_distribution": analytics["risk_distribution"],
        "daily_activity": analytics["daily_activity"],
        "model_performance": model_perf,
    }

    return render_template(
        "dashboard.html",
        scans=[item["record"] for item in analytics["recent_scans"]],
        recent_items=analytics["recent_scans"],
        stats=analytics["summary"],
        analytics=analytics,
        model_perf=model_perf,
        model_status=loader.get_status(),
        chart_payload=chart_payload,
    )


@main_bp.get("/history")
@login_required
def scan_history():
    """Render searchable, filterable, paginated personal URL scan history."""
    filters = parse_history_filters(request.args)
    history_page = query_user_scan_history(current_user.id, filters)
    action_form = ActionForm()

    return render_template(
        "history.html",
        history=history_page,
        filters=filters,
        action_form=action_form,
        per_page_choices=ALLOWED_PER_PAGE,
    )


@main_bp.post("/history/<int:scan_id>/delete")
@login_required
def delete_scan_history(scan_id: int):
    """Delete an individual user-owned scan record cleanly via CSRF-protected POST."""
    form = ActionForm()
    if not form.validate_on_submit():
        abort(400)

    row = db.session.get(URLScanHistory, scan_id)
    if row is None:
        abort(404)

    enforce_scan_delete_access(row)
    target_label = row.domain or row.submitted_url
    db.session.delete(row)
    db.session.commit()
    flash(f"Deleted scan record #{scan_id} ({target_label}).", "success")

    next_target = request.form.get("next")
    if is_safe_redirect_url(next_target):
        return redirect(next_target)
    return redirect(url_for("main.scan_history"))


@main_bp.get("/admin")
@login_required
@roles_required("admin")
def admin_panel():
    """Role-restricted security governance console for administrators only."""
    users = User.query.order_by(User.created_at.desc(), User.id.desc()).all()
    total_scans = URLScanHistory.query.count()
    phishing_scans = URLScanHistory.query.filter_by(model_decision="phishing").count()
    recent_scans = (
        URLScanHistory.query.order_by(
            URLScanHistory.created_at.desc(), URLScanHistory.id.desc()
        )
        .limit(20)
        .all()
    )
    action_form = ActionForm()

    return render_template(
        "admin.html",
        users=users,
        summary={
            "total_users": len(users),
            "active_users": sum(1 for u in users if u.is_active),
            "admin_users": sum(1 for u in users if u.role == "admin"),
            "total_scans": total_scans,
            "phishing_scans": phishing_scans,
        },
        recent_scans=recent_scans,
        action_form=action_form,
    )


@main_bp.post("/admin/users/<int:user_id>/toggle-active")
@login_required
@roles_required("admin")
def admin_toggle_user_active(user_id: int):
    """Toggle a user account's active status (prevents admin self-lockout)."""
    form = ActionForm()
    if not form.validate_on_submit():
        abort(400)

    target = db.session.get(User, user_id)
    if target is None:
        abort(404)
    if target.id == current_user.id:
        flash("Administrators cannot deactivate their own active session.", "warning")
        return redirect(url_for("main.admin_panel"))

    target.is_active = not target.is_active
    db.session.commit()
    state_label = "activated" if target.is_active else "deactivated"
    flash(f"User '{target.username}' has been {state_label}.", "success")
    return redirect(url_for("main.admin_panel"))


@main_bp.post("/admin/users/<int:user_id>/toggle-role")
@login_required
@roles_required("admin")
def admin_toggle_user_role(user_id: int):
    """Switch a user between 'analyst' and 'admin' roles (prevents self-demotion)."""
    form = ActionForm()
    if not form.validate_on_submit():
        abort(400)

    target = db.session.get(User, user_id)
    if target is None:
        abort(404)
    if target.id == current_user.id:
        flash("Administrators cannot demote their own active role.", "warning")
        return redirect(url_for("main.admin_panel"))

    target.role = "admin" if target.role != "admin" else "analyst"
    db.session.commit()
    flash(f"Updated '{target.username}' role to '{target.role}'.", "success")
    return redirect(url_for("main.admin_panel"))


@main_bp.route("/bulk-scan", methods=["GET", "POST"])
def bulk_scan():
    """Render and handle the offline CSV bulk URL scanning workspace."""
    loader = LocalModelLoader(
        model_dir=current_app.config["MODEL_DIR"],
        metadata_dir=current_app.config["MODEL_METADATA_DIR"],
        registry_path=current_app.config.get("MODEL_REGISTRY_PATH"),
    )
    model_status = loader.get_status()
    max_bytes = int(current_app.config.get("BULK_MAX_FILE_BYTES", 1048576))
    max_rows = int(current_app.config.get("BULK_MAX_ROWS", 500))
    form = ActionForm()

    bulk_result = None
    error_message = None
    status_code = 200

    if request.method == "POST":
        if not form.validate_on_submit():
            abort(400)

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
            str(request.form.get("action") or "").strip().lower() == "download_csv"
        )

        bulk_service = BulkScanService(model_loader=loader)
        try:
            bulk_result = bulk_service.scan_csv(
                uploaded_file,
                threshold_mode=threshold_mode,
                max_bytes=max_bytes,
                max_rows=max_rows,
                preferred_url_column=preferred_col,
                save_to_history=save_to_history,
                user_id=current_user.id if current_user.is_authenticated else None,
            )
            if wants_csv_download:
                return Response(
                    bulk_result["csv_export"],
                    status=200,
                    mimetype="text/csv; charset=utf-8",
                    headers={
                        "Content-Disposition": 'attachment; filename="phishguard_bulk_results.csv"',
                        "X-Content-Type-Options": "nosniff",
                    },
                )
        except BulkScanValidationError as exc:
            error_message = exc.message
            status_code = exc.http_status
        except ModelNotTrainedError as exc:
            error_message = str(exc)
            status_code = 503

    return (
        render_template(
            "bulk_scan.html",
            form=form,
            model_status=model_status,
            max_kb=max(1, max_bytes // 1024),
            max_rows=max_rows,
            bulk_result=bulk_result,
            error_message=error_message,
        ),
        status_code,
    )
