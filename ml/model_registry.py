"""Local model registry and integrity verification for PHISHGUARD AI (Day 15).

Manages versioned local model metadata (`ml/model_metadata.json`), verifies
SHA-256 checksums and feature schemas before inference, and provides clear
training instructions when no trained model artifact is available.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.ml.feature_extractor import FEATURE_SCHEMA_V3, FEATURE_SCHEMA_VERSION  # noqa: E402
from ml.train import compute_file_sha256  # noqa: E402

DEFAULT_REGISTRY_PATH = PROJECT_ROOT / "ml" / "model_metadata.json"
DEFAULT_RAW_MODEL_PATH = PROJECT_ROOT / "models" / "trained" / "xgboost.joblib"
DEFAULT_CALIBRATED_MODEL_PATH = PROJECT_ROOT / "models" / "calibrated" / "xgboost_calibrated.joblib"
DEFAULT_RAW_METADATA_PATH = PROJECT_ROOT / "models" / "metadata" / "xgboost_metadata.json"
DEFAULT_CALIBRATION_SUMMARY_PATH = (
    PROJECT_ROOT / "research" / "results" / "explainability" / "calibration_summary.json"
)


class LocalModelUnavailableError(RuntimeError):
    """Raised safely when a required model artifact or registry entry is missing."""


class ModelRegistry:
    """File-backed registry of locally trained, verified PhishGuard AI models."""

    def __init__(self, registry_path: Path = DEFAULT_REGISTRY_PATH) -> None:
        self.registry_path = Path(registry_path)

    @staticmethod
    def training_instructions() -> str:
        """Return clear local commands needed to train and calibrate models offline."""
        return (
            "Model training is required before local phishing inference can run. "
            "Run the local pipeline from the project root:\n"
            "  Windows: .\\.venv\\Scripts\\python.exe ml/experiment_runner.py && "
            ".\\.venv\\Scripts\\python.exe ml/explain.py && "
            ".\\.venv\\Scripts\\python.exe ml/model_registry.py --register-default\n"
            "  Linux:   python3 ml/experiment_runner.py && python3 ml/explain.py && "
            "python3 ml/model_registry.py --register-default"
        )

    def load_registry(self) -> dict[str, Any]:
        """Load the JSON registry or raise LocalModelUnavailableError if missing."""
        if not self.registry_path.exists():
            raise LocalModelUnavailableError(
                f"Model registry not found at '{self.registry_path}'.\n"
                f"{self.training_instructions()}"
            )
        return json.loads(self.registry_path.read_text(encoding="utf-8"))

    def save_registry(self, payload: dict[str, Any]) -> Path:
        """Persist the registry JSON deterministically."""
        self.registry_path.parent.mkdir(parents=True, exist_ok=True)
        self.registry_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return self.registry_path

    def get_active_entry(self, *, verify_checksum: bool = True) -> dict[str, Any]:
        """Return the active registered model entry after validating paths and checksum."""
        registry = self.load_registry()
        active_id = registry.get("active_model_version")
        models = registry.get("models", {})
        if not active_id or active_id not in models:
            raise LocalModelUnavailableError(
                f"No active model version registered in '{self.registry_path}'.\n"
                f"{self.training_instructions()}"
            )

        entry = models[active_id]
        artifact_rel = entry.get("artifact_path")
        if not artifact_rel:
            raise LocalModelUnavailableError(
                f"Registry entry '{active_id}' is missing 'artifact_path'.\n"
                f"{self.training_instructions()}"
            )

        artifact_path = Path(artifact_rel)
        if not artifact_path.is_absolute():
            artifact_path = PROJECT_ROOT / artifact_path

        if not artifact_path.exists():
            raise LocalModelUnavailableError(
                f"Trained model artifact missing at '{artifact_path}'.\n"
                f"{self.training_instructions()}"
            )

        if verify_checksum:
            expected_sha = entry.get("model_checksum")
            actual_sha = compute_file_sha256(artifact_path)
            if expected_sha and actual_sha != expected_sha:
                raise LocalModelUnavailableError(
                    f"Model checksum mismatch for '{artifact_path}': "
                    f"expected {expected_sha}, got {actual_sha}. Refusing untrusted artifact."
                )

        # Validate feature schema compatibility at registry level
        schema = entry.get("feature_schema", {})
        if schema.get("version") != FEATURE_SCHEMA_VERSION or list(schema.get("ordered_features", [])) != list(FEATURE_SCHEMA_V3):
            raise LocalModelUnavailableError(
                f"Registered feature schema '{schema.get('version')}' does not match "
                f"runtime schema '{FEATURE_SCHEMA_VERSION}'."
            )

        return {**entry, "_resolved_artifact_path": str(artifact_path)}


def build_default_xgboost_entry(
    *,
    calibrated_artifact_path: Path = DEFAULT_CALIBRATED_MODEL_PATH,
    raw_artifact_path: Path = DEFAULT_RAW_MODEL_PATH,
    raw_metadata_path: Path = DEFAULT_RAW_METADATA_PATH,
    calibration_summary_path: Path = DEFAULT_CALIBRATION_SUMMARY_PATH,
    test_metrics: dict[str, Any] | None = None,
    model_version: str = "1.0.0-xgb-platt",
) -> dict[str, Any]:
    """Build a complete registry entry from the best validated Day 12/14 XGBoost artifacts."""
    for req_path, label in (
        (calibrated_artifact_path, "calibrated XGBoost model"),
        (raw_artifact_path, "raw XGBoost model"),
        (raw_metadata_path, "XGBoost metadata JSON"),
        (calibration_summary_path, "Day 14 calibration summary JSON"),
    ):
        if not req_path.exists():
            raise LocalModelUnavailableError(
                f"Missing {label} at '{req_path}'.\n{ModelRegistry.training_instructions()}"
            )

    raw_meta = json.loads(raw_metadata_path.read_text(encoding="utf-8"))
    cal_summary = json.loads(calibration_summary_path.read_text(encoding="utf-8"))
    xgb_cal_info = cal_summary["models"]["xgboost"]
    ops = xgb_cal_info["operating_points"]

    rel_cal_path = (
        calibrated_artifact_path.relative_to(PROJECT_ROOT).as_posix()
        if calibrated_artifact_path.is_relative_to(PROJECT_ROOT)
        else str(calibrated_artifact_path)
    )
    rel_raw_path = (
        raw_artifact_path.relative_to(PROJECT_ROOT).as_posix()
        if raw_artifact_path.is_relative_to(PROJECT_ROOT)
        else str(raw_artifact_path)
    )

    eval_metrics: dict[str, Any] = {
        "cv_5fold_domain_grouped_mean": raw_meta["cv_best_mean_metrics"],
        "cv_5fold_domain_grouped_std": raw_meta["cv_best_std_metrics"],
        "validation_uncalibrated": raw_meta["validation_metrics"],
        "validation_calibration_diagnostics": {
            "method": xgb_cal_info["best_calibration_method"],
            "uncalibrated_brier": xgb_cal_info["uncalibrated_brier"],
            "calibrated_brier": xgb_cal_info["calibrated_brier"],
            "uncalibrated_ece": xgb_cal_info["uncalibrated_ece"],
            "calibrated_ece": xgb_cal_info["calibrated_ece"],
        },
        "validation_calibrated_operating_points": ops,
    }
    if test_metrics is not None:
        eval_metrics["held_out_test_locked_evaluation"] = test_metrics

    return {
        "model_name": "PhishGuard-AI XGBoost Lexical Classifier",
        "model_key": "xgboost",
        "model_version": model_version,
        "algorithm": "Gradient Boosted Decision Trees (XGBClassifier, tree_method='hist') + Platt Sigmoid Calibration",
        "library": raw_meta["library"],
        "training_dataset": raw_meta["dataset_provenance"].get(
            "dataset_name", "UCI PhiUSIIL Phishing URL Dataset"
        ),
        "dataset_version": raw_meta["dataset_provenance"].get(
            "dataset_version", "uci_phiusiil_v1_cleaned"
        ),
        "dataset_provenance": raw_meta["dataset_provenance"],
        "feature_schema": {
            "version": FEATURE_SCHEMA_VERSION,
            "raw_feature_count": raw_meta["raw_feature_count"],
            "selected_feature_count": raw_meta["selected_feature_count"],
            "ordered_features": list(FEATURE_SCHEMA_V3),
            "selected_features": raw_meta["selected_features"],
            "dropped_zero_variance_features": raw_meta["dropped_zero_variance_features"],
        },
        "training_configuration": {
            "random_seed": raw_meta["random_seed"],
            "hyperparameters": raw_meta["best_hyperparameters"],
            "preprocessing": raw_meta["preprocessing_config"],
            "cv_protocol": raw_meta["cv_protocol"],
            "calibration_method": xgb_cal_info["best_calibration_method"],
            "default_threshold_balanced_mcc": float(ops["optimal_mcc"]["threshold"]),
            "security_high_recall_threshold": float(ops["high_recall_security"]["threshold"]),
            "risk_score_formula": "piecewise_linear_anchored_at_tau_equals_50",
        },
        "evaluation_metrics": eval_metrics,
        "artifact_path": rel_cal_path,
        "model_checksum": compute_file_sha256(calibrated_artifact_path),
        "raw_model_artifact_path": rel_raw_path,
        "raw_model_checksum": compute_file_sha256(raw_artifact_path),
        "creation_date": datetime.now(timezone.utc).isoformat(),
    }


def register_default_model(
    *,
    registry_path: Path = DEFAULT_REGISTRY_PATH,
    test_metrics: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create or update `ml/model_metadata.json` with the active validated XGBoost model."""
    entry = build_default_xgboost_entry(test_metrics=test_metrics)
    registry_payload = {
        "registry_version": "1.0.0",
        "updated_at_utc": datetime.now(timezone.utc).isoformat(),
        "active_model_version": entry["model_version"],
        "models": {
            entry["model_version"]: entry,
        },
    }
    ModelRegistry(registry_path).save_registry(registry_payload)
    return registry_payload


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Manage PhishGuard AI local model registry.")
    parser.add_argument("--register-default", action="store_true", help="Register validated XGBoost model.")
    parser.add_argument("--verify", action="store_true", help="Verify active registered model artifact and checksum.")
    args = parser.parse_args()

    if args.register_default:
        reg = register_default_model()
        print(f"[Registry] Registered active model: {reg['active_model_version']} -> {DEFAULT_REGISTRY_PATH}")

    if args.verify:
        entry = ModelRegistry(DEFAULT_REGISTRY_PATH).get_active_entry(verify_checksum=True)
        print(
            f"[Registry] Verified active model '{entry['model_version']}' "
            f"(SHA-256={entry['model_checksum'][:12]}...)"
        )


if __name__ == "__main__":
    main()
