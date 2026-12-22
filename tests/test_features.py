"""Unit tests for PHISHGUARD AI offline ML modules and lexical feature extraction."""

from pathlib import Path

import pandas as pd
import pytest

from app.ml.feature_extractor import (
    FEATURE_SCHEMA_V1,
    FEATURE_SCHEMA_V2,
    FEATURE_SCHEMA_V3,
    FEATURE_SCHEMA_VERSION,
    LexicalFeatureExtractor,
    levenshtein_distance,
    shannon_entropy,
)
from app.ml.model_loader import LocalModelLoader, ModelNotTrainedError
from app.ml.preprocessing import FeaturePreprocessor, PreprocessingNotReadyError
from app.services.explanation_service import ExplanationNotReadyError, ExplanationService
from app.services.prediction_service import PredictionService
from feature_extractor import (
    FEATURE_SCHEMA_V3 as ROOT_SCHEMA_V3,
    LexicalFeatureExtractor as RootLexicalFeatureExtractor,
)
from scripts.extract_features import extract_features_for_dataframe


@pytest.fixture
def extractor() -> LexicalFeatureExtractor:
    """Return a LexicalFeatureExtractor instance."""
    return LexicalFeatureExtractor()


def test_feature_schema_order_count_and_prefix_preserved(
    extractor: LexicalFeatureExtractor,
):
    """Schema v3.0.0 must contain 40 features (>=30) and preserve V1/V2 order."""
    assert extractor.schema_version == FEATURE_SCHEMA_VERSION == "3.0.0"
    assert len(FEATURE_SCHEMA_V3) == 40
    assert len(FEATURE_SCHEMA_V3) >= 30
    assert FEATURE_SCHEMA_V3[:15] == FEATURE_SCHEMA_V1
    assert FEATURE_SCHEMA_V3[:33] == FEATURE_SCHEMA_V2
    assert extractor.feature_names == FEATURE_SCHEMA_V3

    # Root shim must point to the exact same class & schema (zero duplication)
    assert RootLexicalFeatureExtractor is LexicalFeatureExtractor
    assert ROOT_SCHEMA_V3 == FEATURE_SCHEMA_V3

    features = extractor.extract("https://example.com/")
    assert list(features.keys()) == list(FEATURE_SCHEMA_V3)
    assert all(isinstance(val, (int, float)) for val in features.values())


def test_clean_https_url_exact_and_expected_features(extractor: LexicalFeatureExtractor):
    """Clean HTTPS URL yields exact Part 1, Part 2, and Day 10 feature values."""
    url = "https://example.com/About?ref=1"
    features = extractor.extract(url)

    assert features["url_length"] == len(url)
    assert features["domain_length"] == len("example.com")
    assert features["num_dots"] == 1
    assert features["num_hyphens"] == 0
    assert features["num_underscores"] == 0
    assert features["num_digits"] == 1
    assert features["num_special_chars"] == 3  # ':', '?', '='
    assert features["num_subdomains"] == 0
    assert features["num_slashes"] == 3
    assert features["num_query_params"] == 1
    assert features["has_ip_address"] == 0
    assert features["has_at_symbol"] == 0
    assert features["has_https"] == 1
    assert features["has_suspicious_port"] == 0
    assert features["path_length"] == len("/About")

    assert features["domain_entropy"] == shannon_entropy("example.com")
    assert features["hostname_entropy"] == shannon_entropy("example.com")
    assert features["url_entropy"] == shannon_entropy(url)
    assert features["digit_ratio"] == round(1 / len(url), 6)
    assert features["letter_ratio"] == round(23 / len(url), 6)
    assert features["special_char_ratio"] == round(3 / len(url), 6)
    assert features["uppercase_ratio"] == round(1 / len(url), 6)
    assert features["domain_digit_ratio"] == 0.0
    assert features["domain_to_url_ratio"] == round(len("example.com") / len(url), 6)
    assert features["query_length"] == len("ref=1")
    assert extractor.extract_vector(url) == [features[name] for name in FEATURE_SCHEMA_V3]


def test_entropy_calculations_distinguish_domain_and_hostname():
    """Shannon entropy handles empty/uniform strings and noisy subdomains accurately."""
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0

    extractor = LexicalFeatureExtractor()
    clean = extractor.extract("https://example.com/")
    assert clean["domain_entropy"] == clean["hostname_entropy"]

    noisy = extractor.extract("https://x9q4z7m2k8.verify-login.example.com/")
    assert noisy["hostname_entropy"] > noisy["domain_entropy"]
    assert noisy["url_entropy"] > 0.0


def test_keyword_indicators_are_disjoint_and_accurate(extractor: LexicalFeatureExtractor):
    """Suspicious, login, and payment keyword counts match curated tokens cleanly."""
    url = "https://secure-verify.example.org/login/auth/billing_invoice?cmd=update"
    features = extractor.extract(url)
    assert features["suspicious_keyword_count"] == 4
    assert features["login_keyword_count"] == 2
    assert features["payment_keyword_count"] == 2

    paypal_official = extractor.extract("https://www.paypal.com/signin")
    assert paypal_official["payment_keyword_count"] == 0
    assert paypal_official["login_keyword_count"] == 1
    assert paypal_official["has_brand_impersonation"] == 0
    assert paypal_official["max_brand_similarity"] == 0.0


def test_brand_similarity_and_typosquatting_detection(extractor: LexicalFeatureExtractor):
    """Levenshtein brand similarity flags lookalikes while scoring genuine brands 0.0."""
    assert levenshtein_distance("paypal", "paypal") == 0
    assert levenshtein_distance("microsft", "microsoft") == 1

    leet_paypal = extractor.extract("https://paypa1.com/login")
    assert leet_paypal["max_brand_similarity"] == 1.0

    typo_ms = extractor.extract("https://microsft-verify.tk/auth")
    assert typo_ms["max_brand_similarity"] == round(1.0 - (1 / 9), 6)

    official = extractor.extract("https://www.paypal.co.uk/signin")
    assert official["has_brand_impersonation"] == 0
    assert official["max_brand_similarity"] == 0.0

    localhost = extractor.extract("http://localhost:5000/api/health")
    assert localhost["max_brand_similarity"] == 0.0


def test_shortener_punycode_and_suspicious_tld_detection(extractor: LexicalFeatureExtractor):
    """Shorteners, Punycode/IDN, and suspicious TLDs are detected accurately."""
    short = extractor.extract("https://bit.ly/3xYzAbC")
    assert short["is_url_shortener"] == 1

    not_short = extractor.extract("https://example.com/bit.ly")
    assert not_short["is_url_shortener"] == 0

    puny = extractor.extract("https://xn--pypal-4ve.tk/login")
    assert puny["has_punycode"] == 1
    assert puny["has_suspicious_tld"] == 1
    assert puny["has_unusual_structure"] == 1

    idn_unicode = extractor.extract("https://bücher.xyz/shop")
    assert idn_unicode["has_punycode"] == 1
    assert idn_unicode["has_suspicious_tld"] == 1


def test_redirect_encoding_hex_and_file_extension_indicators(extractor: LexicalFeatureExtractor):
    """Redirect params, percent-encoding, hex obfuscation, and risky file extensions fire accurately."""
    encoded_redirect = extractor.extract(
        "https://example.com/auth?next=https://evil.com&msg=hello%20world"
    )
    assert encoded_redirect["has_redirect_param"] == 1
    assert encoded_redirect["encoded_char_count"] == 1
    assert encoded_redirect["has_hex_encoding"] == 0

    hex_obfuscated = extractor.extract("http://0x7f000001/%61%64%6d%69%6e/payload.exe")
    assert hex_obfuscated["encoded_char_count"] == 5
    assert hex_obfuscated["has_hex_encoding"] == 1
    assert hex_obfuscated["has_suspicious_file_ext"] == 1

    benign_html = extractor.extract("https://example.com/docs/index.html")
    assert benign_html["has_suspicious_file_ext"] == 0


def test_brand_impersonation_subdomains_and_unusual_structure(
    extractor: LexicalFeatureExtractor,
):
    """Brand impersonation avoids official domains and flags spoofed hosts/paths."""
    spoofed_sub = extractor.extract(
        "https://paypal.login.verify.account.evil-portal-help.com//auth"
    )
    assert spoofed_sub["has_brand_impersonation"] == 1
    assert spoofed_sub["has_excessive_subdomains"] == 1
    assert spoofed_sub["has_double_slash_in_path"] == 1
    assert spoofed_sub["has_unusual_structure"] == 1

    spoofed_path = extractor.extract("https://evil.com/google/oauth")
    assert spoofed_path["has_brand_impersonation"] == 1


def test_ipv4_ipv6_edge_cases_and_training_inference_parity(
    extractor: LexicalFeatureExtractor,
):
    """IPv4, IPv6, empty-host edge cases, and batch DataFrame parity behave identically."""
    v4 = extractor.extract("http://192.168.1.10/admin")
    assert v4["has_ip_address"] == 1
    assert v4["domain_digit_ratio"] == round(9 / len("192.168.1.10"), 6)
    assert v4["max_brand_similarity"] == 0.0

    v6 = extractor.extract("https://[2001:db8::1]:443")
    assert v6["has_ip_address"] == 1
    assert v6["domain_length"] == len("2001:db8::1")
    assert v6["has_https"] == 1
    assert v6["has_suspicious_port"] == 0

    empty_host = extractor.extract("http:///only-path")
    assert empty_host["domain_length"] == 0
    assert empty_host["domain_digit_ratio"] == 0.0
    assert empty_host["domain_entropy"] == 0.0
    assert empty_host["hostname_entropy"] == 0.0

    # Training DataFrame batch extraction must equal single-URL live extraction identically
    urls = ["https://example.org", "http://paypa1-login.tk:8080/auth?next=https://x.tk"]
    df = pd.DataFrame({"raw_url": urls, "label": [0, 1], "domain": ["example.org", "paypa1-login.tk"]})
    feat_df = extract_features_for_dataframe(df, url_column="raw_url", extractor=extractor)
    for idx, url in enumerate(urls):
        live_dict = extractor.extract(url)
        row_dict = {col: feat_df.iloc[idx][col] for col in FEATURE_SCHEMA_V3}
        assert row_dict == live_dict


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
    assert preprocessor.validate_schema(list(FEATURE_SCHEMA_V3), list(FEATURE_SCHEMA_V3)) is True
    assert preprocessor.validate_schema(["url_length"], list(FEATURE_SCHEMA_V3)) is False
    with pytest.raises(PreprocessingNotReadyError):
        preprocessor.transform({"url_length": 19})

    explainer = ExplanationService()
    with pytest.raises(ExplanationNotReadyError):
        explainer.explain_prediction("https://example.com", {})
