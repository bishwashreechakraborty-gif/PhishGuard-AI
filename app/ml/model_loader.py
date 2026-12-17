"""Local model artifact loader and status inspector for PHISHGUARD AI."""

from pathlib import Path
from typing import Any


class ModelNotTrainedError(RuntimeError):
    """Raised when inference is requested without a locally trained model."""


class LocalModelLoader:
    """Inspects and loads locally trained model artifacts from disk.

    Never fabricates models, random predictions, or fallback classifications.
    """

    SUPPORTED_EXTENSIONS = (".joblib", ".pkl")

    def __init__(self, model_dir: Path, metadata_dir: Path) -> None:
        self.model_dir = Path(model_dir)
        self.metadata_dir = Path(metadata_dir)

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
            "available": True,
            "artifact_count": len(artifacts),
            "active_model": artifacts[0],
            "message": "Local model artifact detected (loading not yet enabled).",
        }

    def load_active_model(self) -> Any:
        """Load the active local model or raise ModelNotTrainedError safely."""
        artifacts = self.list_available_artifacts()
        if not artifacts:
            raise ModelNotTrainedError(
                "No locally trained model artifact was found. "
                "Train and register a local model before requesting predictions."
            )
        raise ModelNotTrainedError(
            "Model deserialization will be enabled once the ML training and "
            "schema-verification pipeline is implemented."
        )
