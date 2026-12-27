"""Application service layer boundaries for PHISHGUARD AI."""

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
]
