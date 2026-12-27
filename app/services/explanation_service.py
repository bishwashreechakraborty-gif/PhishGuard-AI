"""Local SHAP explainability service for PHISHGUARD AI."""

from __future__ import annotations

from typing import Any

from app.ml.preprocessing import FeaturePreprocessor


class ExplanationNotReadyError(NotImplementedError):
    """Raised when SHAP explanation generation is invoked before a model is loaded."""


class ExplanationService:
    """Computes genuine local SHAP feature attributions from a loaded model bundle."""

    def __init__(self, model_bundle: dict[str, Any] | None = None) -> None:
        self.model_bundle = model_bundle

    def explain_prediction(
        self,
        url: str,
        features: dict[str, Any],
        *,
        model_bundle: dict[str, Any] | None = None,
        top_k: int = 5,
    ) -> dict[str, Any]:
        """Compute local SHAP feature explanations for a phishing prediction."""
        bundle = model_bundle or self.model_bundle
        if bundle is None or not features:
            raise ExplanationNotReadyError(
                "Local SHAP explanation service is not configured yet. "
                "A locally trained model and extracted feature vector are required."
            )

        preprocessor: FeaturePreprocessor = bundle["preprocessor"]
        estimator = bundle["estimator"]
        model_key = bundle["model_key"]
        selected_features = list(bundle["selected_features"])

        X_proc = preprocessor.transform(features)
        from ml.explain import compute_shap_values_for_bundle, format_local_explanation

        shap_matrix, base_value = compute_shap_values_for_bundle(model_key, estimator, X_proc)
        shap_row = shap_matrix[0]
        explanation = format_local_explanation(
            shap_row=shap_row,
            base_value=base_value,
            feature_names=selected_features,
            raw_feature_dict=features,
            top_k=top_k,
        )
        all_rows = sorted(
            [
                {
                    "feature": feat,
                    "feature_value": float(features.get(feat, 0.0)),
                    "shap_contribution": round(float(s_val), 6),
                    "abs_shap": round(abs(float(s_val)), 6),
                    "direction": (
                        "increases_phishing_risk"
                        if float(s_val) > 0
                        else ("decreases_phishing_risk" if float(s_val) < 0 else "neutral")
                    ),
                }
                for feat, s_val in zip(selected_features, shap_row)
            ],
            key=lambda item: item["abs_shap"],
            reverse=True,
        )
        explanation["feature_contributions"] = {
            feat: round(float(s_val), 6)
            for feat, s_val in zip(selected_features, shap_row)
        }
        explanation["top_10_influential_features"] = all_rows[:10]
        explanation["url"] = url
        explanation["explainer_method"] = (
            "shap.LinearExplainer" if model_key == "logistic_regression" else "shap.TreeExplainer"
        )
        return explanation
