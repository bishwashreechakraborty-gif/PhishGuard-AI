"""Prediction service coordinating offline validation, ML scoring, rules, and SHAP."""

from __future__ import annotations

from typing import Any

from app.ml.feature_extractor import LexicalFeatureExtractor
from app.ml.model_loader import LocalModelLoader, ModelNotTrainedError
from app.ml.preprocessing import FeaturePreprocessor
from app.services.explanation_service import ExplanationService
from app.services.rule_engine import RuleBasedPhishingEngine
from app.services.scan_analysis_service import build_feature_analysis, build_recommended_actions
from app.services.url_validator import URLValidationResult, URLValidationService


class PredictionService:
    """Service coordinating local, offline URL phishing predictions and explanations."""

    def __init__(
        self,
        model_loader: LocalModelLoader,
        feature_extractor: LexicalFeatureExtractor | None = None,
        rule_engine: RuleBasedPhishingEngine | None = None,
        explanation_service: ExplanationService | None = None,
        url_validator: URLValidationService | None = None,
    ) -> None:
        self.model_loader = model_loader
        self.feature_extractor = feature_extractor or LexicalFeatureExtractor()
        self.rule_engine = rule_engine or RuleBasedPhishingEngine(
            feature_extractor=self.feature_extractor
        )
        self.explanation_service = explanation_service or ExplanationService()
        self.url_validator = url_validator or URLValidationService()

    def get_readiness(self) -> dict[str, Any]:
        """Return current readiness of the local prediction pipeline."""
        return self.model_loader.get_status()

    def predict_url(
        self,
        url: str,
        *,
        validation: URLValidationResult | None = None,
        threshold_mode: str = "balanced",
        include_explanation: bool = True,
        top_k: int = 5,
    ) -> dict[str, Any]:
        """Run offline ML + rule-based phishing assessment for a single URL.

        Raises ModelNotTrainedError if no verified local model exists.
        Never visits submitted URLs and never fabricates fallback predictions.
        """
        if threshold_mode not in {"balanced", "high_recall"}:
            raise ValueError("threshold_mode must be 'balanced' or 'high_recall'.")

        status = self.model_loader.get_status()
        if not status["available"]:
            raise ModelNotTrainedError(status["message"])

        loaded = self.model_loader.load_active_model()
        registry_entry = loaded["registry_entry"]
        bundle = loaded["bundle"]

        val_result = validation or self.url_validator.validate(url)
        if not val_result.is_valid:
            raise ValueError(val_result.error_message or "Invalid URL submitted for scanning.")

        # Extract features using trimmed raw_url to maintain 100% parity with training extraction
        cleaned_url = val_result.raw_url
        features = self.feature_extractor.extract(cleaned_url)

        preprocessor: FeaturePreprocessor = bundle["preprocessor"]
        expected_features = list(bundle["feature_names"])
        if not preprocessor.validate_schema(list(features.keys()), expected_features):
            raise ModelNotTrainedError(
                "Extracted feature schema ordering does not match the registered local model."
            )

        X_proc = preprocessor.transform(features)
        from ml.calibration import extract_raw_model_score, format_prediction_outputs

        estimator = bundle["estimator"]
        raw_margin_arr, uncal_0_1_arr = extract_raw_model_score(estimator, X_proc)
        raw_margin = float(raw_margin_arr[0])
        uncal_score = float(uncal_0_1_arr[0])

        calibrator = bundle.get("calibrator")
        if calibrator is not None:
            cal_prob = float(calibrator.predict_calibrated_probability(uncal_0_1_arr)[0])
            cal_method = str(calibrator.method)
        else:
            cal_prob = uncal_score
            cal_method = "uncalibrated"

        train_cfg = registry_entry.get("training_configuration", {})
        if threshold_mode == "high_recall":
            tau = float(train_cfg.get("security_high_recall_threshold", 0.22))
        else:
            tau = float(train_cfg.get("default_threshold_balanced_mcc", 0.39))

        prediction = format_prediction_outputs(
            raw_model_score=raw_margin,
            uncalibrated_score=uncal_score,
            calibrated_probability=cal_prob,
            decision_threshold=tau,
        )

        rule_assessment = self.rule_engine.evaluate(url=cleaned_url, features=features).to_dict()

        explanation = None
        if include_explanation:
            explanation = self.explanation_service.explain_prediction(
                url=cleaned_url,
                features=features,
                model_bundle=bundle,
                top_k=top_k,
            )

        validation_dict = val_result.to_dict()
        feature_analysis = build_feature_analysis(
            features=features,
            selected_features=bundle["selected_features"],
            explanation=explanation,
        )
        recommended_actions = build_recommended_actions(
            prediction=prediction,
            validation=validation_dict,
            rule_assessment=rule_assessment,
            features=features,
        )

        return {
            "status": "ok",
            "url_validated": True,
            "submitted_url": cleaned_url,
            "normalized_url": val_result.normalized_url,
            "domain": val_result.domain,
            "validation": validation_dict,
            "prediction": prediction,
            "rule_assessment": rule_assessment,
            "explanation": explanation,
            "extracted_features": dict(features),
            "feature_analysis": feature_analysis,
            "recommended_actions": recommended_actions,
            "features_summary": {
                "schema_version": self.feature_extractor.schema_version,
                "total_extracted": len(features),
                "active_model_features": len(bundle["selected_features"]),
            },
            "model_metadata": {
                "model_name": registry_entry["model_name"],
                "model_key": bundle["model_key"],
                "model_version": registry_entry["model_version"],
                "algorithm": registry_entry["algorithm"],
                "feature_schema_version": bundle["feature_schema_version"],
                "calibration_method": cal_method,
                "threshold_mode": threshold_mode,
                "model_checksum": registry_entry["model_checksum"],
            },
            "offline_mode": True,
        }
