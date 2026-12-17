"""Local explainability service boundary (SHAP) for PHISHGUARD AI."""

from typing import Any


class ExplanationNotReadyError(NotImplementedError):
    """Raised when SHAP explanation generation is invoked before setup."""


class ExplanationService:
    """Boundary class for generating local SHAP feature attributions."""

    def explain_prediction(self, url: str, features: dict[str, Any]) -> dict[str, Any]:
        """Compute local feature explanations for a phishing prediction."""
        raise ExplanationNotReadyError(
            "Local SHAP explanation service is not configured yet. "
            "A locally trained model and explainer artifact are required."
        )
