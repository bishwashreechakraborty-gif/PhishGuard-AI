"""Application service layer boundaries for PHISHGUARD AI."""

from app.services.bulk_scan_service import (
    BulkScanService,
    BulkScanValidationError,
    build_sanitized_csv_export,
    parse_and_validate_csv_upload,
    sanitize_csv_cell,
)
from app.services.dashboard_analytics_service import (
    compute_user_scan_analytics,
    load_model_performance_summary,
    parse_analytics_window_days,
)
from app.services.explanation_service import ExplanationNotReadyError, ExplanationService
from app.services.prediction_service import PredictionService
from app.services.rule_engine import (
    RULE_CATALOG,
    SEVERITY_WEIGHTS,
    RuleBasedPhishingEngine,
    RuleEvaluationResult,
    RuleSignal,
)
from app.services.scan_analysis_service import build_feature_analysis, build_recommended_actions
from app.services.scan_history_service import (
    extract_important_signals_from_payload,
    parse_history_filters,
    query_user_scan_history,
)
from app.services.url_validator import URLValidationResult, URLValidationService

__all__ = [
    "PredictionService",
    "ExplanationService",
    "ExplanationNotReadyError",
    "URLValidationService",
    "URLValidationResult",
    "RuleBasedPhishingEngine",
    "RuleEvaluationResult",
    "RuleSignal",
    "RULE_CATALOG",
    "SEVERITY_WEIGHTS",
    "build_feature_analysis",
    "build_recommended_actions",
    "extract_important_signals_from_payload",
    "parse_history_filters",
    "query_user_scan_history",
    "compute_user_scan_analytics",
    "load_model_performance_summary",
    "parse_analytics_window_days",
    "BulkScanService",
    "BulkScanValidationError",
    "build_sanitized_csv_export",
    "parse_and_validate_csv_upload",
    "sanitize_csv_cell",
]
