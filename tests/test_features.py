"""Unit tests for PHISHGUARD AI offline ML modules and lexical feature extraction."""

from pathlib import Path

import pytest

from app.ml.feature_extractor import (
    FEATURE_SCHEMA_V1,
    FEATURE_SCHEMA_V2,
    FEATURE_SCHEMA_VERSION,
    LexicalFeatureExtractor,
    shannon_entropy,
)
from app.ml.model_loader import LocalModelLoader, ModelNotTrainedError
from app.ml.preprocessing import FeaturePreprocessor, PreprocessingNotReadyError
from app.services.explanation_service import ExplanationNotReadyError, ExplanationService
from app.services.prediction_service import PredictionService


@pytest.fixture
def extractor() -> LexicalFeatureExtractor:
    """Return a LexicalFeatureExtractor instance."""
    return LexicalFeatureExtractor()


def test_feature_schema_order_count_and_v1_prefix_preserved(
    extractor: LexicalFeatureExtractor,
):
    """Schema v2.0.0 must contain >=30 features and preserve Part 1 ordering."""
    assert extractor.schema_version == FEATURE_SCHEMA_VERSION == "2.0.0"
    assert len(FEATURE_SCHEMA_V2) == 33
    assert len(FEATURE_SCHEMA_V2) >= 30
    assert FEATURE_SCHEMA_V2[:15] == FEATURE_SCHEMA_V1
    assert extractor.feature_names == FEATURE_SCHEMA_V2

    features = extractor.extract("https://example.com/")
    assert list(features.keys()) == list(FEATURE_SCHEMA_V2)
    assert all(isinstance(val, (int, float)) for val in features.values())


def test_clean_https_url_exact_and_expected_features(extractor: LexicalFeatureExtractor):
    """Clean HTTPS URL yields exact Part 1 counts and clean Part 2 baselines."""
    url = "https://example.com/about"
    features = extractor.extract(url)

    assert features["url_length"] == len(url)
    assert features["domain_length"] == len("example.com")
    assert features["num_dots"] == 1
    assert features["num_hyphens"] == 0
    assert features["num_underscores"] == 0
    assert features["num_digits"] == 0
    assert features["num_special_chars"] == 1
    assert features["num_subdomains"] == 0
    assert features["num_slashes"] == 3
    assert features["num_query_params"] == 0
    assert features["has_ip_address"] == 0
    assert features["has_at_symbol"] == 0
    assert features["has_https"] == 1
    assert features["has_suspicious_port"] == 0
    assert features["path_length"] == len("/about")

    assert features["domain_entropy"] == shannon_entropy("example.com")
    assert features["hostname_entropy"] == shannon_entropy("example.com")
    assert features["url_entropy"] == shannon_entropy(url)
    assert features["digit_ratio"] == 0.0
    assert features["suspicious_keyword_count"] == 0
    assert features["login_keyword_count"] == 0
    assert features["payment_keyword_count"] == 0
    assert features["is_url_shortener"] == 0
    assert features["has_punycode"] == 0
    assert features["has_suspicious_tld"] == 0
    assert features["has_redirect_param"] == 0
    assert features["encoded_char_count"] == 0
    assert features["has_hex_encoding"] == 0
    assert features["has_suspicious_file_ext"] == 0
    assert features["has_excessive_subdomains"] == 0
    assert features["has_brand_impersonation"] == 0
    assert features["has_double_slash_in_path"] == 0
    assert features["has_unusual_structure"] == 0
    assert extractor.extract_vector(url) == [features[name] for name in FEATURE_SCHEMA_V2]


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
    assert features["suspicious_keyword_count"] == 4  # secure, verify, cmd, update
    assert features["login_keyword_count"] == 2  # login, auth
    assert features["payment_keyword_count"] == 2  # billing, invoice

    # Ensure 'paypal' does not falsely match 'pay' in payment_keyword_count
    paypal_official = extractor.extract("https://www.paypal.com/signin")
    assert paypal_official["payment_keyword_count"] == 0
    assert paypal_official["login_keyword_count"] == 1
    assert paypal_official["has_brand_impersonation"] == 0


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
    assert encoded_redirect["has_hex_encoding"] == 0  # single %20 space only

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
    official_uk = extractor.extract("https://www.paypal.co.uk/signin")
    assert official_uk["has_brand_impersonation"] == 0

    spoofed_sub = extractor.extract(
        "https://paypal.login.verify.account.evil-portal-help.com//auth"
    )
    assert spoofed_sub["has_brand_impersonation"] == 1
    assert spoofed_sub["has_excessive_subdomains"] == 1
    assert spoofed_sub["has_double_slash_in_path"] == 1
    assert spoofed_sub["has_unusual_structure"] == 1

    spoofed_path = extractor.extract("https://evil.com/google/oauth")
    assert spoofed_path["has_brand_impersonation"] == 1


def test_ipv4_ipv6_and_edge_case_urls(extractor: LexicalFeatureExtractor):
    """IPv4, IPv6, empty-host edge case, and batch extraction behave deterministically."""
    v4 = extractor.extract("http://192.168.1.10/admin")
    assert v4["has_ip_address"] == 1
    assert v4["num_subdomains"] == 0
    assert v4["has_suspicious_tld"] == 0
    assert v4["has_unusual_structure"] == 1

    v6 = extractor.extract("https://[2001:db8::1]:443")
    assert v6["has_ip_address"] == 1
    assert v6["domain_length"] == len("2001:db8::1")
    assert v6["has_https"] == 1
    assert v6["has_suspicious_port"] == 0

    empty_host = extractor.extract("http:///only-path")
    assert empty_host["domain_length"] == 0
    assert empty_host["domain_entropy"] == 0.0
    assert empty_host["hostname_entropy"] == 0.0

    urls = ["https://example.org", "http://127.0.0.1:5000/health"]
    batch = extractor.extract_batch(urls)
    assert batch == [extractor.extract(u) for u in urls]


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
    assert preprocessor.validate_schema(list(FEATURE_SCHEMA_V2), list(FEATURE_SCHEMA_V2)) is True
    assert preprocessor.validate_schema(["url_length"], list(FEATURE_SCHEMA_V2)) is False
    with pytest.raises(PreprocessingNotReadyError):
        preprocessor.transform({"url_length": 19})

    explainer = ExplanationService()
    with pytest.raises(ExplanationNotReadyError):
        explainer.explain_prediction("https://example.com", {})
