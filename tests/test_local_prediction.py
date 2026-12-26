"""Unit and integration tests for Day 15 local inference & model registry pipeline."""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest

from app.ml.feature_extractor import FEATURE_SCHEMA_V3, FEATURE_SCHEMA_VERSION, LexicalFeatureExtractor
from ml.model_registry import (
    DEFAULT_REGISTRY_PATH,
    LocalModelUnavailableError,
    ModelRegistry,
)
from ml.predict import LocalPhishingPredictor


def test_missing_registry_or_artifact_raises_clear_training_instructions(tmp_path: Path) -> None:
    """Missing registry/model must never fabricate predictions and must instruct training."""
    missing_reg = tmp_path / "missing_model_metadata.json"
    predictor = LocalPhishingPredictor(registry_path=missing_reg)

    with pytest.raises(LocalModelUnavailableError) as exc_info:
        predictor.predict_url("https://example.com")

    msg = str(exc_info.value)
    assert "Model training is required" in msg
    assert "ml/experiment_runner.py" in msg


def test_checksum_tampering_and_schema_mismatch_are_rejected(tmp_path: Path) -> None:
    """Predictor refuses modified artifacts and schema-incompatible feature orders."""
    real_entry = ModelRegistry(DEFAULT_REGISTRY_PATH).get_active_entry(verify_checksum=True)
    bad_reg_path = tmp_path / "bad_checksum_registry.json"
    bad_payload = {
        "registry_version": "1.0.0",
        "active_model_version": real_entry["model_version"],
        "models": {
            real_entry["model_version"]: {
                **real_entry,
                "model_checksum": "0" * 64,
            }
        },
    }
    bad_reg_path.write_text(json.dumps(bad_payload), encoding="utf-8")

    tampered_predictor = LocalPhishingPredictor(registry_path=bad_reg_path, verify_checksum=True)
    with pytest.raises(LocalModelUnavailableError, match="checksum mismatch"):
        tampered_predictor.load()

    # Copy real artifact and mutate feature ordering to verify strict schema guard
    bundle = joblib.load(real_entry["_resolved_artifact_path"])
    bad_bundle = {**bundle, "feature_names": list(reversed(bundle["feature_names"]))}
    bad_artifact = tmp_path / "bad_schema.joblib"
    joblib.dump(bad_bundle, bad_artifact)

    schema_reg_path = tmp_path / "bad_schema_registry.json"
    schema_payload = {
        "registry_version": "1.0.0",
        "active_model_version": "bad-schema",
        "models": {
            "bad-schema": {
                **real_entry,
                "model_version": "bad-schema",
                "artifact_path": str(bad_artifact),
                "model_checksum": "",
            }
        },
    }
    schema_reg_path.write_text(json.dumps(schema_payload), encoding="utf-8")
    schema_predictor = LocalPhishingPredictor(registry_path=schema_reg_path, verify_checksum=False)
    with pytest.raises(ValueError, match="Feature ordering mismatch"):
        schema_predictor.load()


def test_offline_single_url_prediction_modes_and_realistic_urls() -> None:
    """Verify full local pipeline: URL validation, 40 features, calibration, threshold, SHAP & metadata."""
    balanced = LocalPhishingPredictor(threshold_mode="balanced").load()
    high_recall = LocalPhishingPredictor(threshold_mode="high_recall").load()

    legit_res = balanced.predict_url("https://www.wikipedia.org")
    assert legit_res["offline_mode"] is True
    assert legit_res["prediction"]["model_decision"] == "legitimate"
    assert legit_res["prediction"]["calibrated_probability"] < 0.20
    assert legit_res["prediction"]["application_risk_score"] < 25.0
    assert legit_res["prediction"]["risk_tier"] == "LOW"
    assert legit_res["model_metadata"]["model_version"] == "1.0.0-xgb-platt"
    assert legit_res["model_metadata"]["feature_schema_version"] == FEATURE_SCHEMA_VERSION
    assert len(legit_res["explanation"]["top_5_influential_features"]) == 5

    phish_res = high_recall.predict_url(
        "http://paypal-verify-account.tk/secure/login.php?next=http://evil.example"
    )
    assert phish_res["prediction"]["model_decision"] == "phishing"
    assert phish_res["prediction"]["calibrated_probability"] > 0.80
    assert phish_res["prediction"]["application_risk_score"] > 80.0
    assert phish_res["prediction"]["risk_tier"] == "CRITICAL"
    assert phish_res["prediction"]["decision_threshold"] == pytest.approx(0.22, abs=1e-4)
    assert phish_res["explanation"]["total_positive_shap"] > 0.0
    assert np.isclose(
        phish_res["explanation"]["predicted_margin_from_shap"],
        phish_res["prediction"]["raw_model_score"],
        atol=1e-3,
    )

    with pytest.raises(ValueError):
        balanced.predict_url("javascript:alert(1)")


def test_held_out_test_split_inference_and_parity_against_test_csv() -> None:
    """Verify locked model evaluates cleanly on held-out test_features.csv and raw test.csv."""
    predictor = LocalPhishingPredictor(threshold_mode="balanced").load()
    data_dir = Path(__file__).resolve().parents[1] / "data" / "cleaned" / "uci_phiusiil"

    test_feat_df = pd.read_csv(data_dir / "test_features.csv")
    metrics = predictor.evaluate_feature_matrix(test_feat_df)
    bal = metrics["balanced_operating_point"]
    assert metrics["rows_evaluated"] == 33510
    assert bal["mcc"] > 0.99
    assert bal["recall"] > 0.99
    assert bal["specificity"] > 0.99

    # Verify training/inference parity on 25 held-out raw URLs from test.csv
    test_raw_df = pd.read_csv(data_dir / "test.csv").head(25)
    extractor = LexicalFeatureExtractor()
    for idx, row in test_raw_df.iterrows():
        raw_url = str(row["raw_url"])
        raw_res = predictor.predict_url(raw_url, include_explanation=False)
        direct_feats = extractor.extract(raw_url)
        expected_feats = test_feat_df.iloc[idx][list(FEATURE_SCHEMA_V3)].to_dict()
        assert list(direct_feats.keys()) == list(FEATURE_SCHEMA_V3)
        for col in FEATURE_SCHEMA_V3:
            assert np.isclose(float(direct_feats[col]), float(expected_feats[col]), atol=1e-6)
        assert raw_res["prediction"]["model_decision"] in {"phishing", "legitimate"}
