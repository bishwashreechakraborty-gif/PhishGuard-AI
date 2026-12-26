"""Reproducible local offline phishing prediction and explanation pipeline (Day 15).

Integrates:
1. ModelRegistry integrity verification and missing-model handling
2. Trained model, train-fitted preprocessor, and feature schema loading
3. Strict feature ordering and URL validation (without ever visiting submitted URLs)
4. Raw score, calibrated probability, validated threshold decision, and 0-100 risk score
5. Exact local SHAP explanations (top-5 influential features, positive/negative pushes)
6. Model versioning metadata recorded on every prediction
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.ml.feature_extractor import FEATURE_SCHEMA_V3, FEATURE_SCHEMA_VERSION, LexicalFeatureExtractor  # noqa: E402
from app.ml.preprocessing import FeaturePreprocessor  # noqa: E402
from app.services.url_validator import URLValidationService  # noqa: E402
from ml.calibration import extract_raw_model_score, format_prediction_outputs  # noqa: E402
from ml.evaluate import compute_classification_metrics  # noqa: E402
from ml.explain import compute_shap_values_for_bundle, format_local_explanation  # noqa: E402
from ml.model_registry import (  # noqa: E402
    DEFAULT_REGISTRY_PATH,
    LocalModelUnavailableError,
    ModelRegistry,
    register_default_model,
)

DEFAULT_TEST_RESULTS_PATH = (
    PROJECT_ROOT / "research" / "results" / "final_test_evaluation.json"
)


class LocalPhishingPredictor:
    """Offline end-to-end predictor using a verified locally trained model bundle."""

    def __init__(
        self,
        *,
        registry_path: Path = DEFAULT_REGISTRY_PATH,
        verify_checksum: bool = True,
        threshold_mode: str = "balanced",
        extractor: LexicalFeatureExtractor | None = None,
        url_validator: URLValidationService | None = None,
    ) -> None:
        self.registry = ModelRegistry(registry_path)
        self.verify_checksum = verify_checksum
        if threshold_mode not in {"balanced", "high_recall"}:
            raise ValueError("threshold_mode must be 'balanced' or 'high_recall'.")
        self.threshold_mode = threshold_mode
        self.extractor = extractor or LexicalFeatureExtractor()
        self.url_validator = url_validator or URLValidationService()

        self.registry_entry: dict[str, Any] | None = None
        self.bundle: dict[str, Any] | None = None
        self.estimator: Any = None
        self.preprocessor: FeaturePreprocessor | None = None
        self.calibrator: Any = None
        self.decision_threshold: float = 0.50

    def load(self) -> "LocalPhishingPredictor":
        """Load and verify the active registered model, preprocessor, and schema."""
        entry = self.registry.get_active_entry(verify_checksum=self.verify_checksum)
        artifact_path = Path(entry["_resolved_artifact_path"])

        try:
            bundle = joblib.load(artifact_path)
        except Exception as exc:
            raise LocalModelUnavailableError(
                f"Failed to deserialize local model artifact '{artifact_path}': {exc}\n"
                f"{ModelRegistry.training_instructions()}"
            ) from exc

        for required_key in ("estimator", "preprocessor", "feature_names", "feature_schema_version"):
            if required_key not in bundle:
                raise LocalModelUnavailableError(
                    f"Model artifact '{artifact_path}' is missing '{required_key}'.\n"
                    f"{ModelRegistry.training_instructions()}"
                )

        if bundle["feature_schema_version"] != FEATURE_SCHEMA_VERSION:
            raise ValueError(
                f"Incompatible feature schema version: artifact has '{bundle['feature_schema_version']}', "
                f"expected '{FEATURE_SCHEMA_VERSION}'."
            )

        preprocessor: FeaturePreprocessor = bundle["preprocessor"]
        bundle_features = list(bundle["feature_names"])
        expected_features = list(self.extractor.feature_names)
        if not preprocessor.validate_schema(bundle_features, expected_features):
            raise ValueError(
                "Feature ordering mismatch between loaded model artifact and LexicalFeatureExtractor."
            )
        if not preprocessor.validate_schema(list(preprocessor.expected_features), expected_features):
            raise ValueError(
                "Feature ordering mismatch inside loaded FeaturePreprocessor."
            )
        if not preprocessor.is_fitted:
            raise ValueError("Loaded FeaturePreprocessor is not fitted.")

        calibrator = bundle.get("calibrator")
        if self.threshold_mode == "high_recall":
            tau = float(
                entry["training_configuration"].get(
                    "security_high_recall_threshold",
                    calibrator.threshold if calibrator is not None else 0.50,
                )
            )
        else:
            tau = float(
                entry["training_configuration"].get(
                    "default_threshold_balanced_mcc",
                    calibrator.threshold if calibrator is not None else 0.50,
                )
            )

        self.registry_entry = entry
        self.bundle = bundle
        self.estimator = bundle["estimator"]
        self.preprocessor = preprocessor
        self.calibrator = calibrator
        self.decision_threshold = tau
        return self

    def _ensure_loaded(self) -> None:
        if self.bundle is None or self.preprocessor is None or self.estimator is None:
            self.load()

    def predict_url(
        self,
        url: str,
        *,
        include_explanation: bool = True,
        top_k: int = 5,
    ) -> dict[str, Any]:
        """Validate URL, extract offline lexical features, predict, calibrate, and explain."""
        self._ensure_loaded()
        assert self.bundle is not None
        assert self.preprocessor is not None
        assert self.registry_entry is not None

        validation = self.url_validator.validate(url)
        if not validation.is_valid or not validation.normalized_url:
            raise ValueError(validation.error_message or "Invalid URL submitted for analysis.")

        # Extract on trimmed validated input (matching training-time raw_url feature extraction)
        # rather than normalized_url, which appends a synthetic trailing '/' to root URLs.
        cleaned_input_url = validation.raw_url
        extracted = self.extractor.extract(cleaned_input_url)

        # Enforce exact ordered schema alignment before preprocessing
        extracted_keys = list(extracted.keys())
        expected_keys = list(self.bundle["feature_names"])
        if not self.preprocessor.validate_schema(extracted_keys, expected_keys):
            raise ValueError(
                "Extracted feature ordering does not match registered model feature schema."
            )

        X_proc = self.preprocessor.transform(extracted)
        raw_margin_arr, uncal_0_1_arr = extract_raw_model_score(self.estimator, X_proc)
        raw_margin = float(raw_margin_arr[0])
        uncal_score = float(uncal_0_1_arr[0])

        if self.calibrator is not None:
            cal_prob = float(self.calibrator.predict_calibrated_probability(uncal_0_1_arr)[0])
            cal_method = str(self.calibrator.method)
        else:
            cal_prob = uncal_score
            cal_method = "uncalibrated"

        scores = format_prediction_outputs(
            raw_model_score=raw_margin,
            uncalibrated_score=uncal_score,
            calibrated_probability=cal_prob,
            decision_threshold=self.decision_threshold,
        )

        explanation_obj: dict[str, Any] | None = None
        if include_explanation:
            shap_matrix, base_val = compute_shap_values_for_bundle(
                self.bundle["model_key"],
                self.estimator,
                X_proc,
            )
            explanation_obj = format_local_explanation(
                shap_row=shap_matrix[0],
                base_value=base_val,
                feature_names=self.bundle["selected_features"],
                raw_feature_dict=extracted,
                top_k=top_k,
            )

        return {
            "submitted_url": url,
            "normalized_url": validation.normalized_url,
            "domain": validation.domain,
            "url_suspicious_flags": list(validation.suspicious_flags),
            "prediction": scores,
            "explanation": explanation_obj,
            "model_metadata": {
                "model_name": self.registry_entry["model_name"],
                "model_key": self.bundle["model_key"],
                "model_version": self.registry_entry["model_version"],
                "algorithm": self.registry_entry["algorithm"],
                "feature_schema_version": self.bundle["feature_schema_version"],
                "active_feature_count": len(self.bundle["selected_features"]),
                "calibration_method": cal_method,
                "threshold_mode": self.threshold_mode,
                "model_checksum": self.registry_entry["model_checksum"],
            },
            "offline_mode": True,
        }

    def evaluate_feature_matrix(self, feature_df: pd.DataFrame) -> dict[str, Any]:
        """Run locked inference across a pre-extracted feature DataFrame (no refitting)."""
        self._ensure_loaded()
        assert self.bundle is not None
        assert self.preprocessor is not None
        assert self.registry_entry is not None

        expected_cols = list(self.bundle["feature_names"])
        missing = [c for c in expected_cols if c not in feature_df.columns]
        if missing:
            raise ValueError(f"Evaluation DataFrame missing features: {', '.join(missing)}")
        if "label" not in feature_df.columns:
            raise ValueError("Evaluation DataFrame must include a 'label' column.")

        X_ordered = feature_df.loc[:, expected_cols]
        X_proc = self.preprocessor.transform(X_ordered)
        y_true = feature_df["label"].to_numpy(dtype=int)

        _, uncal_0_1 = extract_raw_model_score(self.estimator, X_proc)
        if self.calibrator is not None:
            cal_probs = np.asarray(
                self.calibrator.predict_calibrated_probability(uncal_0_1), dtype=float
            )
        else:
            cal_probs = uncal_0_1

        bal_tau = float(
            self.registry_entry["training_configuration"]["default_threshold_balanced_mcc"]
        )
        sec_tau = float(
            self.registry_entry["training_configuration"]["security_high_recall_threshold"]
        )

        results = {
            "rows_evaluated": int(len(feature_df)),
            "balanced_operating_point": {
                "threshold": bal_tau,
                **compute_classification_metrics(y_true, (cal_probs >= bal_tau).astype(int), cal_probs),
            },
            "default_050_operating_point": {
                "threshold": 0.50,
                **compute_classification_metrics(y_true, (cal_probs >= 0.50).astype(int), cal_probs),
            },
            "high_recall_security_operating_point": {
                "threshold": sec_tau,
                **compute_classification_metrics(y_true, (cal_probs >= sec_tau).astype(int), cal_probs),
            },
            "uncalibrated_050": {
                "threshold": 0.50,
                **compute_classification_metrics(y_true, (uncal_0_1 >= 0.50).astype(int), uncal_0_1),
            },
        }
        return results


def run_final_heldout_evaluation(
    *,
    data_dir: Path = PROJECT_ROOT / "data" / "cleaned" / "uci_phiusiil",
    registry_path: Path = DEFAULT_REGISTRY_PATH,
    results_out: Path = DEFAULT_TEST_RESULTS_PATH,
) -> dict[str, Any]:
    """Evaluate the single locked model once on held-out test_features.csv and sample realistic URLs."""
    # Ensure registry exists before evaluation
    register_default_model(registry_path=registry_path)

    predictor = LocalPhishingPredictor(registry_path=registry_path, verify_checksum=True).load()

    test_feat_path = data_dir / "test_features.csv"
    test_feat_df = pd.read_csv(test_feat_path)
    train_df = pd.read_csv(data_dir / "train_features.csv", usecols=["domain"])
    val_df = pd.read_csv(data_dir / "val_features.csv", usecols=["domain"])

    test_domains = set(test_feat_df["domain"].astype(str))
    overlap_tr = len(test_domains & set(train_df["domain"].astype(str)))
    overlap_va = len(test_domains & set(val_df["domain"].astype(str)))

    holdout_metrics = predictor.evaluate_feature_matrix(test_feat_df)
    holdout_metrics["unique_domains"] = int(test_feat_df["domain"].astype(str).nunique())
    holdout_metrics["domain_overlap_with_train"] = overlap_tr
    holdout_metrics["domain_overlap_with_val"] = overlap_va
    holdout_metrics["test_file"] = "data/cleaned/uci_phiusiil/test_features.csv"

    # Also test end-to-end URL extraction -> inference parity on realistic URL examples
    realistic_examples = [
        "https://www.wikipedia.org",
        "https://www.python.org",
        "https://www.wikipedia.org/wiki/Phishing",
        "https://github.com/login",
        "http://paypal-verify-account.tk/secure/login.php?next=http://evil.example",
        "http://192.168.10.45/online-banking/auth/confirm",
        "http://xn--pple-43d.com/icloud/signin",
    ]
    sample_predictions = [
        predictor.predict_url(u, include_explanation=True, top_k=5)
        for u in realistic_examples
    ]

    # Update registry JSON to record final locked held-out test metrics
    register_default_model(registry_path=registry_path, test_metrics=holdout_metrics)

    payload = {
        "model_version": predictor.registry_entry["model_version"],
        "model_checksum": predictor.registry_entry["model_checksum"],
        "held_out_test_metrics": holdout_metrics,
        "realistic_url_samples": sample_predictions,
    }
    results_out.parent.mkdir(parents=True, exist_ok=True)
    results_out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="PhishGuard AI local offline predictor.")
    parser.add_argument("--url", type=str, help="Single URL to scan locally.")
    parser.add_argument(
        "--threshold-mode",
        choices=("balanced", "high_recall"),
        default="balanced",
        help="Operating threshold mode.",
    )
    parser.add_argument(
        "--eval-holdout",
        action="store_true",
        help="Evaluate locked model once on held-out test_features.csv and realistic URLs.",
    )
    args = parser.parse_args()

    if args.eval_holdout:
        out = run_final_heldout_evaluation()
        bal = out["held_out_test_metrics"]["balanced_operating_point"]
        print(
            f"[Holdout Eval] rows={out['held_out_test_metrics']['rows_evaluated']} | "
            f"tau={bal['threshold']} | MCC={bal['mcc']:.4f} | Recall={bal['recall']:.4f} | "
            f"Spec={bal['specificity']:.4f} | FNR={bal['fnr']*100:.3f}% | FPR={bal['fpr']*100:.3f}%"
        )

    if args.url:
        predictor = LocalPhishingPredictor(threshold_mode=args.threshold_mode).load()
        res = predictor.predict_url(args.url)
        print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
