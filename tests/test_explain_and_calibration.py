"""Unit and integration tests for Day 14 SHAP explainability and probability calibration."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from app.ml.feature_extractor import FEATURE_SCHEMA_V3, LexicalFeatureExtractor
from ml.calibration import (
    compute_application_risk_score,
    compute_calibration_diagnostics,
    evaluate_calibration_on_validation,
    format_prediction_outputs,
    optimize_thresholds,
)
from ml.explain import explain_single_url, run_explainability_and_calibration_suite
from ml.experiment_runner import run_experiments
from ml.train import MODEL_ORDER
from scripts.extract_features import extract_features_for_dataframe


def test_four_score_outputs_strictly_separated_and_monotonic() -> None:
    """Verify raw score, calibrated prob, binary decision, and 0-100 risk score separation."""
    tau = 0.40
    low = format_prediction_outputs(
        raw_model_score=-2.5,
        uncalibrated_score=0.075,
        calibrated_probability=0.10,
        decision_threshold=tau,
    )
    at_boundary = format_prediction_outputs(
        raw_model_score=-0.1,
        uncalibrated_score=0.475,
        calibrated_probability=0.40,
        decision_threshold=tau,
    )
    high = format_prediction_outputs(
        raw_model_score=4.2,
        uncalibrated_score=0.985,
        calibrated_probability=0.94,
        decision_threshold=tau,
    )

    assert low["model_decision"] == "legitimate"
    assert low["risk_tier"] == "LOW"
    assert low["application_risk_score"] == 12.5

    assert at_boundary["model_decision"] == "phishing"
    assert at_boundary["application_risk_score"] == 50.0
    assert at_boundary["risk_tier"] == "HIGH"

    assert high["model_decision"] == "phishing"
    assert high["risk_tier"] == "CRITICAL"
    assert high["application_risk_score"] > at_boundary["application_risk_score"]
    assert compute_application_risk_score(0.0, tau)["application_risk_score"] == 0.0
    assert compute_application_risk_score(1.0, tau)["application_risk_score"] == 100.0


def test_calibration_and_threshold_optimization_on_synthetic_probs() -> None:
    """Verify out-of-fold calibration improves miscalibrated scores and sweeps thresholds."""
    rng = np.random.default_rng(42)
    n = 240
    y = np.array([0, 1] * (n // 2))
    domains = np.array([f"dom-{i // 2}.example.com" for i in range(n)])
    # Deliberately miscalibrated probabilities (compressed near 0.45-0.55)
    raw_scores = np.where(y == 1, rng.uniform(0.51, 0.59, size=n), rng.uniform(0.41, 0.49, size=n))

    diag, oof, cal = evaluate_calibration_on_validation(raw_scores, y, domains, n_splits=4)
    assert diag[cal.method]["brier_score"] < diag["uncalibrated"]["brier_score"]
    assert diag[cal.method]["log_loss"] < diag["uncalibrated"]["log_loss"]

    sweep_df, ops = optimize_thresholds(y, oof[cal.method], fnr_target=0.05)
    assert not sweep_df.empty
    assert ops["optimal_mcc"]["mcc"] >= ops["default_050"]["mcc"] - 1e-9
    diag_check = compute_calibration_diagnostics(y, oof[cal.method])
    assert 0.0 <= diag_check["ece"] <= 1.0


def test_day14_explainability_and_calibration_suite_end_to_end(tmp_path: Path) -> None:
    """Verify end-to-end Day 14 pipeline runs SHAP, stability, calibration, and leaves test untouched."""
    data_dir = tmp_path / "data"
    model_dir = tmp_path / "models_trained"
    metadata_dir = tmp_path / "models_metadata"
    calibrated_dir = tmp_path / "models_calibrated"
    train_out_dir = tmp_path / "train_results"
    exp_out_dir = tmp_path / "explain_results"
    data_dir.mkdir(parents=True, exist_ok=True)

    ext = LexicalFeatureExtractor()
    train_urls = pd.DataFrame(
        {
            "raw_url": [
                f"http://secure-login-{i}.tk/account/verify/update?next=http://evil.com" if i % 2 else f"https://www.cleanorg{i}.org"
                for i in range(48)
            ],
            "domain": [f"secure-login-{i}.tk" if i % 2 else f"www.cleanorg{i}.org" for i in range(48)],
            "label": [i % 2 for i in range(48)],
        }
    )
    val_urls = pd.DataFrame(
        {
            "raw_url": [
                f"http://phish-pay-{i}.xyz/signin/confirm/{i}" if i % 2 else f"https://www.trusted{i}.edu"
                for i in range(24)
            ],
            "domain": [f"phish-pay-{i}.xyz" if i % 2 else f"www.trusted{i}.edu" for i in range(24)],
            "label": [i % 2 for i in range(24)],
        }
    )

    train_feat = extract_features_for_dataframe(train_urls, url_column="raw_url", extractor=ext)
    val_feat = extract_features_for_dataframe(val_urls, url_column="raw_url", extractor=ext)
    train_feat.to_csv(data_dir / "train_features.csv", index=False)
    val_feat.to_csv(data_dir / "val_features.csv", index=False)
    val_urls.to_csv(data_dir / "val.csv", index=False)

    test_sentinel = data_dir / "test_features.csv"
    test_sentinel.write_text("KEEP_UNTOUCHED", encoding="utf-8")

    fast_cands = {
        "logistic_regression": [{"C": 1.0, "class_weight": None}],
        "decision_tree": [{"max_depth": 4, "min_samples_leaf": 2}],
        "random_forest": [{"n_estimators": 8, "max_depth": 4, "min_samples_leaf": 1}],
        "extra_trees": [{"n_estimators": 8, "max_depth": 4, "min_samples_leaf": 1}],
        "svm": [{"C": 1.0, "class_weight": None, "calibration_cv": 2}],
        "gradient_boosting": [{"n_estimators": 8, "learning_rate": 0.1, "max_depth": 2, "subsample": 0.8}],
        "xgboost": [{"n_estimators": 8, "learning_rate": 0.1, "max_depth": 3, "subsample": 0.8, "colsample_bytree": 0.8}],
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

    summary = run_explainability_and_calibration_suite(
        data_dir=data_dir,
        model_dir=model_dir,
        metadata_dir=metadata_dir,
        calibrated_dir=calibrated_dir,
        output_dir=exp_out_dir,
        global_sample_size=24,
        fold_sample_size=20,
        rf_sample_size=12,
        n_cv_splits=3,
    )

    assert summary["test_set_status"] == "UNTOUCHED_RESERVED_FOR_FINAL_EVALUATION"
    assert (exp_out_dir / "calibration_comparison.csv").exists()
    assert (exp_out_dir / "threshold_sweep_xgboost.csv").exists()
    assert (exp_out_dir / "global_shap_xgboost.csv").exists()
    assert (exp_out_dir / "shap_stability_cross_fold.csv").exists()
    assert (exp_out_dir / "shap_stability_cross_model.csv").exists()
    assert (exp_out_dir / "local_explanations_cases.json").exists()
    assert (exp_out_dir / "01_shap_global_summary_xgboost.png").exists()
    assert (exp_out_dir / "05_calibration_curves_all_models.png").exists()
    assert (exp_out_dir / "06_threshold_optimization_xgboost.png").exists()
    assert (exp_out_dir / "07_score_vs_prob_vs_risk_mapping.png").exists()

    # Single-URL offline explanation check using saved calibrated XGBoost bundle
    cal_xgb = joblib.load(calibrated_dir / "xgboost_calibrated.joblib")
    single = explain_single_url("http://paypal-verify.evil.tk/login/auth?redirect=http://evil.tk", cal_xgb)
    assert len(single["explanation"]["top_5_influential_features"]) == 5
    assert "calibrated_probability" in single["prediction"]
    assert "raw_model_score" in single["prediction"]
    assert "application_risk_score" in single["prediction"]
    assert single["prediction"]["model_decision"] in {"phishing", "legitimate"}

    # Check SHAP additivity on real model margin
    local_cases = json.loads((exp_out_dir / "local_explanations_cases.json").read_text(encoding="utf-8"))
    assert len(local_cases) >= 2
    for case in local_cases:
        assert len(case["explanation"]["top_5_influential_features"]) == 5
        assert np.isclose(
            case["explanation"]["predicted_margin_from_shap"],
            case["prediction"]["raw_model_score"],
            atol=1e-3,
        )

    assert test_sentinel.read_text(encoding="utf-8") == "KEEP_UNTOUCHED"
