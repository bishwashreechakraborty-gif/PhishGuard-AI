"""Local model artifact loader and status inspector for PHISHGUARD AI."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib

from app.ml.feature_extractor import FEATURE_SCHEMA_V3, FEATURE_SCHEMA_VERSION


class ModelNotTrainedError(RuntimeError):
    """Raised when inference is requested without a locally trained model."""


class LocalModelLoader:
    """Inspects and loads locally trained, registry-verified model artifacts.

    Never fabricates models, random predictions, or fallback classifications.
    """

    SUPPORTED_EXTENSIONS = (".joblib", ".pkl")

    def __init__(
        self,
        model_dir: Path,
        metadata_dir: Path,
        registry_path: Path | None = None,
    ) -> None:
        self.model_dir = Path(model_dir)
        self.metadata_dir = Path(metadata_dir)
        self.registry_path = Path(registry_path) if registry_path is not None else None

    def list_available_artifacts(self) -> list[str]:
        """Return filenames of locally trained model artifacts in model_dir."""
        if not self.model_dir.exists():
            return []
        return sorted(
            item.name
            for item in self.model_dir.iterdir()
            if item.is_file() and item.suffix.lower() in self.SUPPORTED_EXTENSIONS
        )

    def get_status(self) -> dict[str, Any]:
        """Return an honest status summary of local model availability."""
        artifacts = self.list_available_artifacts()
        if self.registry_path is not None and self.registry_path.exists():
            from ml.model_registry import LocalModelUnavailableError, ModelRegistry

            try:
                entry = ModelRegistry(self.registry_path).get_active_entry(verify_checksum=True)
                return {
                    "available": True,
                    "artifact_count": max(1, len(artifacts)),
                    "active_model": entry["model_version"],
                    "model_name": entry["model_name"],
                    "algorithm": entry["algorithm"],
                    "feature_schema_version": entry["feature_schema"]["version"],
                    "message": (
                        f"Verified local model '{entry['model_version']}' ready for offline inference."
                    ),
                }
            except LocalModelUnavailableError as exc:
                return {
                    "available": False,
                    "artifact_count": len(artifacts),
                    "active_model": None,
                    "message": str(exc),
                }

        if not artifacts:
            return {
                "available": False,
                "artifact_count": 0,
                "active_model": None,
                "message": (
                    "No locally trained model is available. "
                    "Model training is required before phishing detection can run."
                ),
            }

        return {
            "available": False,
            "artifact_count": len(artifacts),
            "active_model": None,
            "message": (
                "Local artifacts exist without an active model registry. "
                "Register a validated model before inference can run."
            ),
        }

    def load_active_model(self) -> dict[str, Any]:
        """Load and verify the active registered model bundle or raise ModelNotTrainedError."""
        if self.registry_path is None or not self.registry_path.exists():
            raise ModelNotTrainedError(
                "No locally trained and registered model is available. "
                "Model training is required before phishing detection can run."
            )

        from ml.model_registry import LocalModelUnavailableError, ModelRegistry

        try:
            entry = ModelRegistry(self.registry_path).get_active_entry(verify_checksum=True)
        except LocalModelUnavailableError as exc:
            raise ModelNotTrainedError(str(exc)) from exc

        artifact_path = Path(entry["_resolved_artifact_path"])
        try:
            bundle = joblib.load(artifact_path)
        except Exception as exc:
            raise ModelNotTrainedError(
                f"Failed to load local model artifact '{artifact_path}': {exc}"
            ) from exc

        for required_key in ("estimator", "preprocessor", "feature_names", "feature_schema_version"):
            if required_key not in bundle:
                raise ModelNotTrainedError(
                    f"Model artifact '{artifact_path}' is missing required field '{required_key}'."
                )

        if bundle["feature_schema_version"] != FEATURE_SCHEMA_VERSION:
            raise ModelNotTrainedError(
                f"Incompatible model feature schema '{bundle['feature_schema_version']}'; "
                f"expected '{FEATURE_SCHEMA_VERSION}'."
            )

        if list(bundle["feature_names"]) != list(FEATURE_SCHEMA_V3):
            raise ModelNotTrainedError(
                "Model artifact feature ordering does not match runtime FEATURE_SCHEMA_V3."
            )

        return {"registry_entry": entry, "bundle": bundle}
