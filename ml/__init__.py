"""Local offline machine learning training and evaluation package for PhishGuard AI."""

from ml.advanced_experiments import (
    FEATURE_GROUPS,
    evaluate_cross_dataset,
    run_all_day13_experiments,
    run_temporal_evaluation_check,
    validate_feature_group_partition,
)
from ml.calibration import (
    PostHocCalibrator,
    compute_application_risk_score,
    compute_calibration_diagnostics,
    evaluate_calibration_on_validation,
    extract_raw_model_score,
    format_prediction_outputs,
    optimize_thresholds,
    run_calibration_experiments,
)
from ml.evaluate import (
    REQUIRED_METRIC_KEYS,
    compute_classification_metrics,
    rank_models_multi_metric,
    save_comparison_plots,
    save_comparison_table,
)
from ml.explain import (
    compute_cross_fold_shap_stability,
    compute_cross_model_shap_stability,
    compute_shap_values_for_bundle,
    explain_single_url,
    format_local_explanation,
    run_explainability_and_calibration_suite,
)
from ml.model_registry import (
    LocalModelUnavailableError,
    ModelRegistry,
    register_default_model,
)
from ml.predict import LocalPhishingPredictor, run_final_heldout_evaluation
from ml.train import (
    DEFAULT_RANDOM_SEED,
    MODEL_ORDER,
    MODEL_SPECS,
    compute_file_sha256,
    train_and_tune_model,
)

__all__ = [
    "DEFAULT_RANDOM_SEED",
    "FEATURE_GROUPS",
    "LocalModelUnavailableError",
    "LocalPhishingPredictor",
    "MODEL_ORDER",
    "MODEL_SPECS",
    "ModelRegistry",
    "PostHocCalibrator",
    "REQUIRED_METRIC_KEYS",
    "compute_application_risk_score",
    "compute_calibration_diagnostics",
    "compute_classification_metrics",
    "compute_cross_fold_shap_stability",
    "compute_cross_model_shap_stability",
    "compute_file_sha256",
    "compute_shap_values_for_bundle",
    "evaluate_calibration_on_validation",
    "evaluate_cross_dataset",
    "explain_single_url",
    "extract_raw_model_score",
    "format_local_explanation",
    "format_prediction_outputs",
    "optimize_thresholds",
    "rank_models_multi_metric",
    "register_default_model",
    "run_all_day13_experiments",
    "run_calibration_experiments",
    "run_explainability_and_calibration_suite",
    "run_final_heldout_evaluation",
    "run_temporal_evaluation_check",
    "save_comparison_plots",
    "save_comparison_table",
    "train_and_tune_model",
    "validate_feature_group_partition",
]
