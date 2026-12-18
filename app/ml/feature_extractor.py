"""Offline URL lexical feature extraction engine for PHISHGUARD AI.

Extracts deterministic lexical and structural features directly from a URL
string without visiting or fetching the target website.

IMPORTANT: Do not change feature names or ordering in FEATURE_SCHEMA_V1 after
models are trained without bumping FEATURE_SCHEMA_VERSION and retraining/re-validating
the complete ML pipeline.
"""

from collections import OrderedDict
import ipaddress
from urllib.parse import parse_qsl, urlparse

FEATURE_SCHEMA_VERSION = "1.0.0"

STANDARD_WEB_PORTS = {80, 443}
EXCLUDED_FROM_SPECIAL_CHARS = {".", "-", "_", "/"}

# Locked ordered schema for v1.0.0 (Part 1: 15 core lexical features)
FEATURE_SCHEMA_V1: tuple[str, ...] = (
    "url_length",
    "domain_length",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_digits",
    "num_special_chars",
    "num_subdomains",
    "num_slashes",
    "num_query_params",
    "has_ip_address",
    "has_at_symbol",
    "has_https",
    "has_suspicious_port",
    "path_length",
)


def count_char(text: str, target: str) -> int:
    """Count occurrences of a single character in text."""
    return text.count(target)


def count_digits(text: str) -> int:
    """Count ASCII numeric digits (0-9) in text."""
    return sum(1 for ch in text if ch.isascii() and ch.isdigit())


def count_special_chars(text: str) -> int:
    """Count non-alphanumeric characters excluding '.', '-', '_', and '/'."""
    return sum(
        1
        for ch in text
        if not ch.isalnum() and ch not in EXCLUDED_FROM_SPECIAL_CHARS
    )


def is_ip_literal(host: str) -> bool:
    """Return True if host is a valid IPv4 or IPv6 literal."""
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def count_subdomains(host: str, is_ip: bool) -> int:
    """Count subdomains beyond the base domain and TLD (0 for IPs or localhost)."""
    if not host or is_ip or host.lower() == "localhost":
        return 0
    cleaned_host = host.rstrip(".")
    labels = [label for label in cleaned_host.split(".") if label]
    if len(labels) <= 2:
        return 0
    return len(labels) - 2


def count_query_params(query: str) -> int:
    """Count query parameters parsed from a URL query string."""
    if not query:
        return 0
    return len(parse_qsl(query, keep_blank_values=True))


def has_suspicious_port(parsed_url) -> bool:
    """Return True if an explicit non-standard port (not 80/443) or malformed port is present."""
    try:
        port = parsed_url.port
    except ValueError:
        return True
    if port is None:
        return False
    return port not in STANDARD_WEB_PORTS


class LexicalFeatureExtractor:
    """Deterministic offline extractor for URL lexical features."""

    schema_version: str = FEATURE_SCHEMA_VERSION
    feature_names: tuple[str, ...] = FEATURE_SCHEMA_V1

    def extract(self, url: str) -> dict[str, int]:
        """Extract all 15 locked lexical features in fixed schema order.

        Raises ValueError if url is not a non-empty string.
        """
        if not isinstance(url, str) or not url.strip():
            raise ValueError("URL must be a non-empty string.")

        cleaned_url = url.strip()
        parsed = urlparse(cleaned_url)
        host = (parsed.hostname or "").lower()
        ip_present = is_ip_literal(host)

        feature_values = OrderedDict(
            [
                ("url_length", len(cleaned_url)),
                ("domain_length", len(host)),
                ("num_dots", count_char(cleaned_url, ".")),
                ("num_hyphens", count_char(cleaned_url, "-")),
                ("num_underscores", count_char(cleaned_url, "_")),
                ("num_digits", count_digits(cleaned_url)),
                ("num_special_chars", count_special_chars(cleaned_url)),
                ("num_subdomains", count_subdomains(host, ip_present)),
                ("num_slashes", count_char(cleaned_url, "/")),
                ("num_query_params", count_query_params(parsed.query)),
                ("has_ip_address", int(ip_present)),
                ("has_at_symbol", int("@" in cleaned_url)),
                ("has_https", int(parsed.scheme.lower() == "https")),
                ("has_suspicious_port", int(has_suspicious_port(parsed))),
                ("path_length", len(parsed.path)),
            ]
        )
        return dict(feature_values)

    def extract_vector(self, url: str) -> list[int]:
        """Return feature values as an ordered list matching feature_names."""
        features = self.extract(url)
        return [features[name] for name in self.feature_names]

    def extract_batch(self, urls: list[str]) -> list[dict[str, int]]:
        """Extract structured feature dictionaries for multiple URLs."""
        return [self.extract(url) for url in urls]
