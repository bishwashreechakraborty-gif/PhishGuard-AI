"""Unit and integration tests for Day 13 advanced machine learning experiments."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd

from app.ml.feature_extractor import FEATURE_SCHEMA_V3, LexicalFeatureExtractor
from ml.advanced_experiments import (
    FEATURE_GROUPS,
    evaluate_cross_dataset,
    run_all_day13_experiments,
    run_temporal_evaluation_check,
    validate_feature_group_partition,
)
from ml.experiment_runner import run_experiments
from ml.train import MODEL_ORDER


def _synthetic_feature_frame(n_domains: int = 24, rows_per_domain: int = 3, seed: int = 17) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    records = []
    for d in range(n_domains):
        lbl = d % 2
        dom = f"dom-{d}.example.com"
        for _ in range(rows_per_domain):
            row = {col: float(rng.normal(loc=1.4 if lbl == 1 else -1.4, scale=0.7)) for col in FEATURE_SCHEMA_V3}
            row["uppercase_ratio"] = 0.0
            row["has_suspicious_file_ext"] = 0.0
            row["label"] = lbl
            row["domain"] = dom
            records.append(row)
    return pd.DataFrame(records)


def test_feature_groups_partition_all_forty_features_disjointly() -> None:
    """Every FEATURE_SCHEMA_V3 feature must belong to exactly one group."""
    validate_feature_group_partition()
    assert sum(len(v) for v in FEATURE_GROUPS.values()) == len(FEATURE_SCHEMA_V3) == 40


def test_temporal_check_reports_missing_timestamps_and_runs_when_present() -> None:
    """Temporal check returns honest not_applicable without timestamps and runs when present."""
    df_no_ts = _synthetic_feature_frame(n_domains=12, rows_per_domain=2, seed=3)
    res_missing = run_temporal_evaluation_check(df_no_ts)
    assert res_missing["status"] == "not_applicable_no_timestamp_column"
    assert res_missing["val_metrics"] is None

    df_with_ts = _synthetic_feature_frame(n_domains=20, rows_per_domain=2, seed=5)
    df_with_ts["collected_at"] = pd.date_range("2025-01-01", periods=len(df_with_ts), freq="h", tz="UTC")
    res_present = run_temporal_evaluation_check(
        df_with_ts,
        timestamp_col="collected_at",
        best_params={"n_estimators": 10, "learning_rate": 0.1, "max_depth": 3, "subsample": 0.8, "colsample_bytree": 0.8},
    )
    assert res_present["status"] == "completed"
    assert res_present["val_metrics"] is not None
    assert "mcc" in res_present["val_metrics"]


def test_day13_pipeline_end_to_end_preserves_test_and_handles_cross_dataset(tmp_path: Path) -> None:
    """End-to-end Day 13 suite keeps test untouched and evaluates external CSVs safely."""
    data_dir = tmp_path / "data"
    splits_dir = data_dir / "splits"
    (splits_dir / "stratified_random").mkdir(parents=True, exist_ok=True)
    model_dir = tmp_path / "models_trained"
    metadata_dir = tmp_path / "models_metadata"
    train_out_dir = tmp_path / "train_results"
    adv_out_dir = tmp_path / "adv_results"

    # Raw URLs for stratified_random splits so domain vs random path also runs cleanly
    raw_train_urls = pd.DataFrame(
        {
            "raw_url": [
                f"http://phish-login-{i}.tk/verify/auth" if i % 2 else f"https://www.safe{i}.org"
                for i in range(60)
            ],
            "normalized_url": [
                f"http://phish-login-{i}.tk/verify/auth" if i % 2 else f"https://www.safe{i}.org/"
                for i in range(60)
            ],
            "domain": [f"phish-login-{i}.tk" if i % 2 else f"www.safe{i}.org" for i in range(60)],
            "label": [i % 2 for i in range(60)],
        }
    )
    raw_val_urls = pd.DataFrame(
        {
            "raw_url": [
                f"http://phish-login-{i % 10}.tk/update/{i}" if i % 2 else f"https://www.safe{i % 10}.org"
                for i in range(24)
            ],
            "normalized_url": [
                f"http://phish-login-{i % 10}.tk/update/{i}" if i % 2 else f"https://www.safe{i % 10}.org/"
                for i in range(24)
            ],
            "domain": [f"phish-login-{i % 10}.tk" if i % 2 else f"www.safe{i % 10}.org" for i in range(24)],
            "label": [i % 2 for i in range(24)],
        }
    )
    raw_train_urls.to_csv(splits_dir / "stratified_random" / "train.csv", index=False)
    raw_val_urls.to_csv(splits_dir / "stratified_random" / "val.csv", index=False)

    ext = LexicalFeatureExtractor()
    from scripts.extract_features import extract_features_for_dataframe

    train_feat = extract_features_for_dataframe(raw_train_urls, url_column="raw_url", extractor=ext)
    # Use unseen domains for domain-grouped val
    val_urls = pd.DataFrame(
        {
            "raw_url": [
                f"http://unseen-evil-{i}.xyz/signin" if i % 2 else f"https://www.trusted-org-{i}.com"
                for i in range(24)
            ],
            "domain": [f"unseen-evil-{i}.xyz" if i % 2 else f"www.trusted-org-{i}.com" for i in range(24)],
            "label": [i % 2 for i in range(24)],
        }
    )
    val_feat = extract_features_for_dataframe(val_urls, url_column="raw_url", extractor=ext)
    train_feat.to_csv(data_dir / "train_features.csv", index=False)
    val_feat.to_csv(data_dir / "val_features.csv", index=False)

    sentinel_test = data_dir / "test_features.csv"
    sentinel_test.write_text("MUST_STAY_UNTOUCHED", encoding="utf-8")

    fast_cands = {
        "logistic_regression": [{"C": 1.0, "class_weight": None}],
        "decision_tree": [{"max_depth": 4, "min_samples_leaf": 2}],
        "random_forest": [{"n_estimators": 10, "max_depth": 4, "min_samples_leaf": 1}],
        "extra_trees": [{"n_estimators": 10, "max_depth": 4, "min_samples_leaf": 1}],
        "svm": [{"C": 1.0, "class_weight": None, "calibration_cv": 2}],
        "gradient_boosting": [{"n_estimators": 10, "learning_rate": 0.1, "max_depth": 2, "subsample": 0.8}],
        "xgboost": [{"n_estimators": 10, "learning_rate": 0.1, "max_depth": 3, "subsample": 0.8, "colsample_bytree": 0.8}],
    }
    run_experiments(
        data_dir=data_dir,
        model_dir=model_dir,
        metadata_dir=metadata_dir,
        output_dir=train_out_dir,
        model_keys=MODEL_ORDER,
        n_cv_splits=3,
        candidates_by_model=fast_cands,
    )

    # Create a tiny compatible external CSV to verify cross-dataset evaluator too
    kaggle_csv = tmp_path / "external_malicious.csv"
    pd.DataFrame(
        {
            "url": [
                "http://external-phish-login.top/account/verify",
                "https://www.external-clean-portal.edu",
                "http://phish-login-1.tk/overlap-should-be-filtered",
                "https://www.wikipedia.org/wiki/Security",
            ],
            "type": ["phishing", "benign", "phishing", "benign"],
        }
    ).to_csv(kaggle_csv, index=False)

    summary = run_all_day13_experiments(
        data_dir=data_dir,
        model_dir=model_dir,
        metadata_dir=metadata_dir,
        output_dir=adv_out_dir,
        kaggle_raw_path=kaggle_csv,
    )

    assert summary["test_set_status"] == "UNTOUCHED_RESERVED_FOR_FINAL_EVALUATION"
    assert summary["cross_dataset_evaluation"]["status"] == "completed"
    assert summary["cross_dataset_evaluation"]["evaluated_rows"] == 3
    assert summary["domain_grouped_vs_random_audit"]["stratified_random_train_val_domain_overlap"] > 0
    assert (adv_out_dir / "feature_group_comparison.csv").exists()
    assert (adv_out_dir / "feature_ablation.csv").exists()
    assert (adv_out_dir / "feature_reduction.csv").exists()
    assert (adv_out_dir / "cv_vs_val_consistency.csv").exists()
    assert (adv_out_dir / "domain_grouped_vs_random.csv").exists()
    assert (adv_out_dir / "08_domain_grouped_vs_random.png").exists()
    assert sentinel_test.read_text(encoding="utf-8") == "MUST_STAY_UNTOUCHED"

    # Verify missing external dataset path reports gracefully
    missing_cross = evaluate_cross_dataset(tmp_path / "does_not_exist.csv", {}, set())
    assert missing_cross["status"] == "skipped_external_dataset_not_present"
