"""Root-level compatibility export for PHISHGUARD AI's feature extractor.

Re-exports the canonical implementation from app.ml.feature_extractor so both
training scripts and live Flask inference execute the exact same code path
with zero duplicated logic.
"""

from app.ml.feature_extractor import (  # noqa: F401
    FEATURE_SCHEMA_V1,
    FEATURE_SCHEMA_V2,
    FEATURE_SCHEMA_V3,
    FEATURE_SCHEMA_VERSION,
    LexicalFeatureExtractor,
    compute_max_brand_similarity,
    count_char,
    count_digits,
    count_encoded_chars,
    count_keyword_matches,
    count_letters,
    count_query_params,
    count_special_chars,
    count_subdomains,
    count_uppercase,
    extract_registrable_domain,
    has_brand_impersonation_indicator,
    has_hex_encoding_indicator,
    has_punycode_indicator,
    has_redirect_parameter,
    has_suspicious_file_extension,
    has_suspicious_port,
    has_suspicious_tld_indicator,
    is_ip_literal,
    is_url_shortener_host,
    levenshtein_distance,
    shannon_entropy,
    tokenize_url,
)
