"""Unit and integration tests for Day 12 local ML training & evaluation pipeline."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from app.ml.feature_extractor import FEATURE_SCHEMA_V3, FEATURE_SCHEMA_VERSION
from ml.evaluate import REQUIRED_METRIC_KEYS, compute_classification_metrics
from ml.experiment_runner import run_experiments
from ml.train import MODEL_ORDER


def _build_synthetic_feature_frame(n_domains: int = 24, rows_per_domain: int = 3, seed: int = 7) -> pd.DataFrame:
    """Create a synthetic domain-grouped dataset matching FEATURE_SCHEMA_V3."""
    rng = np.random.default_rng(seed)
    records: list[dict[str, float | int | str]] = []
    for dom_idx in range(n_domains):
        label = dom_idx % 2
        domain_name = f"domain-{dom_idx}.example.com"
        for _ in range(rows_per_domain):
            row: dict[str, float | int | str] = {}
            for col in FEATURE_SCHEMA_V3:
                row[col] = float(rng.normal(loc=1.5 if label == 1 else -1.5, scale=0.8))
            # Keep two constant columns to mirror zero-variance handling on real data
            row["uppercase_ratio"] = 0.0
            row["has_suspicious_file_ext"] = 0.0
            row["label"] = label
            row["domain"] = domain_name
            records.append(row)
    return pd.DataFrame(records)


def test_compute_classification_metrics_exact_values() -> None:
    """Verify confusion-matrix-derived metrics including specificity, FPR, FNR, MCC, and Brier."""
    y_true = np.array([1, 1, 0, 0, 1, 0])
    y_pred = np.array([1, 0, 0, 1, 1, 0])
    y_prob = np.array([0.9, 0.4, 0.1, 0.6, 0.8, 0.2])

    metrics = compute_classification_metrics(y_true, y_pred, y_prob)
    for key in REQUIRED_METRIC_KEYS:
        assert key in metrics
        assert metrics[key] is not None

    # TP=2, FN=1, TN=2, FP=1
    assert metrics["confusion_matrix"] == {"tn": 2, "fp": 1, "fn": 1, "tp": 2}
    assert np.isclose(metrics["accuracy"], 4 / 6)
    assert np.isclose(metrics["precision"], 2 / 3)
    assert np.isclose(metrics["recall"], 2 / 3)
    assert np.isclose(metrics["specificity"], 2 / 3)
    assert np.isclose(metrics["fpr"], 1 / 3)
    assert np.isclose(metrics["fnr"], 1 / 3)
    assert np.isclose(metrics["mcc"], 1 / 3)


def test_experiment_runner_trains_all_seven_models_and_keeps_test_untouched(tmp_path: Path) -> None:
    """Verify all 7 models train, tune via grouped CV, serialize separately, and ignore test data."""
    data_dir = tmp_path / "data"
    model_dir = tmp_path / "models_trained"
    metadata_dir = tmp_path / "models_metadata"
    output_dir = tmp_path / "results"
    data_dir.mkdir(parents=True, exist_ok=True)

    train_df = _build_synthetic_feature_frame(n_domains=24, rows_per_domain=3, seed=11)
    val_df = _build_synthetic_feature_frame(n_domains=12, rows_per_domain=3, seed=99)
    val_df["domain"] = val_df["domain"].apply(lambda d: f"val-{d}")

    train_df.to_csv(data_dir / "train_features.csv", index=False)
    val_df.to_csv(data_dir / "val_features.csv", index=False)

    # Deliberately place an invalid/corrupted test_features.csv to prove it is never read
    test_sentinel = data_dir / "test_features.csv"
    test_sentinel.write_text("CORRUPT_NOT_CSV_SHOULD_NEVER_BE_READ\n", encoding="utf-8")

    fast_candidates = {
        "logistic_regression": [{"C": 1.0, "class_weight": None}],
        "decision_tree": [{"max_depth": 4, "min_samples_leaf": 2}],
        "random_forest": [{"n_estimators": 10, "max_depth": 6, "min_samples_leaf": 1}],
        "extra_trees": [{"n_estimators": 10, "max_depth": 6, "min_samples_leaf": 1}],
        "svm": [{"C": 1.0, "class_weight": None, "calibration_cv": 2}],
        "gradient_boosting": [{"n_estimators": 10, "learning_rate": 0.1, "max_depth": 2, "subsample": 0.8}],
        "xgboost": [{"n_estimators": 10, "learning_rate": 0.1, "max_depth": 3, "subsample": 0.8, "colsample_bytree": 0.8}],
    }

    summary = run_experiments(
        data_dir=data_dir,
        model_dir=model_dir,
        metadata_dir=metadata_dir,
        output_dir=output_dir,
        model_keys=MODEL_ORDER,
        n_cv_splits=3,
        random_seed=42,
        candidates_by_model=fast_candidates,
    )

    assert len(summary["models"]) == 7
    assert (output_dir / "model_comparison_val.csv").exists()
    assert (output_dir / "experiment_records.json").exists()
    assert (output_dir / "training_log.jsonl").exists()
    assert (output_dir / "01_model_comparison_metrics.png").exists()
    assert (output_dir / "02_roc_curves_val.png").exists()
    assert (output_dir / "03_pr_curves_val.png").exists()
    assert (output_dir / "04_confusion_matrices_val.png").exists()

    for key in MODEL_ORDER:
        artifact_path = model_dir / f"{key}.joblib"
        meta_path = metadata_dir / f"{key}_metadata.json"
        assert artifact_path.exists()
        assert meta_path.exists()

        bundle = joblib.load(artifact_path)
        assert bundle["model_key"] == key
        assert bundle["feature_schema_version"] == FEATURE_SCHEMA_VERSION
        assert bundle["random_seed"] == 42

        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        assert meta["test_set_status"] == "UNTOUCHED_RESERVED_FOR_FINAL_EVALUATION"
        assert meta["selected_feature_count"] == 38
        assert set(meta["dropped_zero_variance_features"]) == {
            "uppercase_ratio",
            "has_suspicious_file_ext",
        }
        assert len(meta["artifact_sha256"]) == 64

    # Verify corrupt test file stayed completely untouched
    assert test_sentinel.read_text(encoding="utf-8") == "CORRUPT_NOT_CSV_SHOULD_NEVER_BE_READ\n"
