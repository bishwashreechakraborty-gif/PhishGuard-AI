"""Prediction service boundary for PHISHGUARD AI.

Coordinates offline URL validation, lexical feature extraction, local model
inference, and calibrated risk scoring once trained models are available.
"""

from typing import Any

from app.ml.feature_extractor import LexicalFeatureExtractor
from app.ml.model_loader import LocalModelLoader, ModelNotTrainedError


class PredictionService:
    """Service boundary for local, offline URL phishing predictions."""

    def __init__(
        self,
        model_loader: LocalModelLoader,
        feature_extractor: LexicalFeatureExtractor | None = None,
    ) -> None:
        self.model_loader = model_loader
        self.feature_extractor = feature_extractor or LexicalFeatureExtractor()

    def get_readiness(self) -> dict[str, Any]:
        """Return current readiness of the local prediction pipeline."""
        return self.model_loader.get_status()

    def predict_url(self, url: str) -> dict[str, Any]:
        """Run local phishing prediction for a single URL.

        Raises ModelNotTrainedError if no locally trained model exists.
        Never returns random, hardcoded, or external-API predictions.
        """
        status = self.model_loader.get_status()
        if not status["available"]:
            raise ModelNotTrainedError(status["message"])
        # Ensure load_active_model enforces schema and training phase readiness
        self.model_loader.load_active_model()
        raise ModelNotTrainedError("Prediction pipeline is not active during initialization.")
