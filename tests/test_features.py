"""Boundary tests for offline ML and service modules during initialization."""

from pathlib import Path

import pytest

from app.ml.feature_extractor import FeatureExtractionNotReadyError, LexicalFeatureExtractor
from app.ml.model_loader import LocalModelLoader, ModelNotTrainedError
from app.ml.preprocessing import FeaturePreprocessor, PreprocessingNotReadyError
from app.services.explanation_service import ExplanationNotReadyError, ExplanationService
from app.services.prediction_service import PredictionService


def test_missing_model_fails_safely_without_fabricated_prediction(tmp_path: Path):
    """PredictionService must raise ModelNotTrainedError when no local model exists."""
    loader = LocalModelLoader(model_dir=tmp_path / "trained", metadata_dir=tmp_path / "meta")
    status = loader.get_status()
    assert status["available"] is False
    assert status["artifact_count"] == 0

    service = PredictionService(model_loader=loader)
    with pytest.raises(ModelNotTrainedError):
        service.predict_url("https://example.com")


def test_uninitialized_ml_and_explanation_boundaries_raise_explicit_errors():
    """Uninitialized feature extractor, preprocessor, and explainer fail explicitly."""
    extractor = LexicalFeatureExtractor()
    with pytest.raises(FeatureExtractionNotReadyError):
        extractor.extract("https://example.com")

    preprocessor = FeaturePreprocessor()
    assert preprocessor.validate_schema(["a", "b"], ["a", "b"]) is True
    assert preprocessor.validate_schema(["a"], ["a", "b"]) is False
    with pytest.raises(PreprocessingNotReadyError):
        preprocessor.transform({"a": 1})

    explainer = ExplanationService()
    with pytest.raises(ExplanationNotReadyError):
        explainer.explain_prediction("https://example.com", {})
