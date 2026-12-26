"""Local offline machine learning training and evaluation package for PhishGuard AI."""

from ml.advanced_experiments import (
    FEATURE_GROUPS,
    evaluate_cross_dataset,
    run_all_day13_experiments,
    run_temporal_evaluation_check,
    validate_feature_group_partition,
)
from ml.evaluate import (
    REQUIRED_METRIC_KEYS,
    compute_classification_metrics,
    rank_models_multi_metric,
    save_comparison_plots,
    save_comparison_table,
)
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
    "MODEL_ORDER",
    "MODEL_SPECS",
    "REQUIRED_METRIC_KEYS",
    "compute_classification_metrics",
    "compute_file_sha256",
    "evaluate_cross_dataset",
    "rank_models_multi_metric",
    "run_all_day13_experiments",
    "run_temporal_evaluation_check",
    "save_comparison_plots",
    "save_comparison_table",
    "train_and_tune_model",
    "validate_feature_group_partition",
]
