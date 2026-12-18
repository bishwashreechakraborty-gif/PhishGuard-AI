"""Unit tests for PHISHGUARD AI offline ML modules and lexical feature extraction."""

from pathlib import Path

import pytest

from app.ml.feature_extractor import (
    FEATURE_SCHEMA_V1,
    FEATURE_SCHEMA_VERSION,
    LexicalFeatureExtractor,
)
from app.ml.model_loader import LocalModelLoader, ModelNotTrainedError
from app.ml.preprocessing import FeaturePreprocessor, PreprocessingNotReadyError
from app.services.explanation_service import ExplanationNotReadyError, ExplanationService
from app.services.prediction_service import PredictionService


@pytest.fixture
def extractor() -> LexicalFeatureExtractor:
    """Return a LexicalFeatureExtractor instance."""
    return LexicalFeatureExtractor()


def test_feature_schema_order_and_version_are_locked(extractor: LexicalFeatureExtractor):
    """Feature names, count (15), and order must match FEATURE_SCHEMA_V1 exactly."""
    assert extractor.schema_version == FEATURE_SCHEMA_VERSION == "1.0.0"
    assert len(FEATURE_SCHEMA_V1) == 15
    assert extractor.feature_names == FEATURE_SCHEMA_V1

    features = extractor.extract("https://example.com/")
    assert list(features.keys()) == list(FEATURE_SCHEMA_V1)
    assert all(isinstance(val, int) for val in features.values())


def test_clean_https_url_exact_features(extractor: LexicalFeatureExtractor):
    """Clean HTTPS URL yields deterministic, verified exact counts."""
    url = "https://example.com/login"
    features = extractor.extract(url)
    expected = {
        "url_length": len(url),
        "domain_length": len("example.com"),
        "num_dots": 1,
        "num_hyphens": 0,
        "num_underscores": 0,
        "num_digits": 0,
        "num_special_chars": 1,  # ':' in https://
        "num_subdomains": 0,
        "num_slashes": 3,
        "num_query_params": 0,
        "has_ip_address": 0,
        "has_at_symbol": 0,
        "has_https": 1,
        "has_suspicious_port": 0,
        "path_length": len("/login"),
    }
    assert features == expected
    assert extractor.extract_vector(url) == [expected[name] for name in FEATURE_SCHEMA_V1]


def test_complex_phishing_like_url_exact_features(extractor: LexicalFeatureExtractor):
    """Complex URL with subdomains, hyphens, underscores, digits, @, port, and query params."""
    url = "http://bank.com@login-verify.sub1.example.org:8080/auth_v2/step-1?user=42&next="
    features = extractor.extract(url)
    expected = {
        "url_length": len(url),
        "domain_length": len("login-verify.sub1.example.org"),
        "num_dots": 4,
        "num_hyphens": 2,
        "num_underscores": 1,
        "num_digits": 9,  # '1', '8080', '2', '1', '42'
        "num_special_chars": 7,  # ':', '@', ':', '?', '=', '&', '='
        "num_subdomains": 2,
        "num_slashes": 4,
        "num_query_params": 2,
        "has_ip_address": 0,
        "has_at_symbol": 1,
        "has_https": 0,
        "has_suspicious_port": 1,
        "path_length": len("/auth_v2/step-1"),
    }
    assert features == expected


def test_ipv4_and_ipv6_feature_extraction(extractor: LexicalFeatureExtractor):
    """Both IPv4 and IPv6 hosts set has_ip_address=1 and num_subdomains=0."""
    v4 = extractor.extract("http://192.168.1.10/admin")
    assert v4["has_ip_address"] == 1
    assert v4["num_subdomains"] == 0
    assert v4["domain_length"] == len("192.168.1.10")
    assert v4["has_https"] == 0
    assert v4["has_suspicious_port"] == 0

    v6 = extractor.extract("https://[2001:db8::1]:443")
    assert v6["has_ip_address"] == 1
    assert v6["num_subdomains"] == 0
    assert v6["domain_length"] == len("2001:db8::1")
    assert v6["has_https"] == 1
    assert v6["has_suspicious_port"] == 0
    assert v6["path_length"] == 0


def test_batch_extraction_and_determinism(extractor: LexicalFeatureExtractor):
    """Repeated calls and batch calls produce identical deterministic results."""
    urls = [
        "https://example.org",
        "http://127.0.0.1:5000/health",
    ]
    batch = extractor.extract_batch(urls)
    assert len(batch) == 2
    assert batch[0] == extractor.extract(urls[0])
    assert batch[1] == extractor.extract(urls[1])


@pytest.mark.parametrize("invalid_input", ["", "   ", None, 123])
def test_invalid_inputs_raise_value_error(extractor: LexicalFeatureExtractor, invalid_input):
    """Non-string or empty inputs fail clearly with ValueError."""
    with pytest.raises(ValueError):
        extractor.extract(invalid_input)


def test_missing_model_and_uninitialized_downstream_boundaries(tmp_path: Path):
    """PredictionService, FeaturePreprocessor, and ExplanationService still fail safely."""
    loader = LocalModelLoader(model_dir=tmp_path / "trained", metadata_dir=tmp_path / "meta")
    assert loader.get_status()["available"] is False

    service = PredictionService(model_loader=loader)
    with pytest.raises(ModelNotTrainedError):
        service.predict_url("https://example.com")

    preprocessor = FeaturePreprocessor()
    assert preprocessor.validate_schema(list(FEATURE_SCHEMA_V1), list(FEATURE_SCHEMA_V1)) is True
    assert preprocessor.validate_schema(["url_length"], list(FEATURE_SCHEMA_V1)) is False
    with pytest.raises(PreprocessingNotReadyError):
        preprocessor.transform({"url_length": 19})

    explainer = ExplanationService()
    with pytest.raises(ExplanationNotReadyError):
        explainer.explain_prediction("https://example.com", {})
