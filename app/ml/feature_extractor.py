"""Offline URL lexical feature extraction engine for PHISHGUARD AI.

Extracts 40 deterministic lexical, character-distribution, information-theoretic,
brand-similarity, and structural features directly from a URL string without
visiting or fetching the target website.

Both offline model training scripts and the live Flask prediction/rule engines
import this exact module so training-time and inference-time features remain
100% consistent.

No single feature is treated as conclusive evidence of phishing; features are
designed to work together in locally trained, calibrated machine learning models.

IMPORTANT: Do not change feature names or ordering in FEATURE_SCHEMA_V3 after
models are trained without bumping FEATURE_SCHEMA_VERSION and retraining/re-validating
the complete ML pipeline.
"""

from collections import Counter, OrderedDict
import ipaddress
import math
import re
from urllib.parse import parse_qsl, urlparse

FEATURE_SCHEMA_VERSION = "3.0.0"

STANDARD_WEB_PORTS = {80, 443}
EXCLUDED_FROM_SPECIAL_CHARS = {".", "-", "_", "/"}
COMMON_SECOND_LEVEL_DOMAINS = {"co", "com", "org", "net", "gov", "edu", "ac"}
LEETSPEAK_TRANSLATION = str.maketrans("013457@$", "oleastaa")

URL_SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
    "lnkd.in",
    "youtu.be",
    "t.ly",
    "s.id",
}

SUSPICIOUS_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "club",
    "online",
    "site",
    "website",
    "icu",
    "buzz",
    "click",
    "link",
    "live",
    "work",
    "support",
    "zip",
    "mov",
}

REDIRECT_PARAM_KEYS = {
    "redirect",
    "redirect_uri",
    "redirect_url",
    "redir",
    "next",
    "url",
    "target",
    "dest",
    "destination",
    "return",
    "return_to",
    "returnto",
    "continue",
    "goto",
    "forward",
    "out",
    "callback",
    "rurl",
}

# Disjoint curated keyword sets matched on alphanumeric tokens
SUSPICIOUS_KEYWORDS = (
    "verify",
    "secure",
    "update",
    "confirm",
    "suspend",
    "suspended",
    "urgent",
    "recover",
    "unlock",
    "webscr",
    "validate",
    "alert",
    "support",
    "helpdesk",
    "cmd",
)

LOGIN_KEYWORDS = (
    "login",
    "signin",
    "logon",
    "auth",
    "authenticate",
    "password",
    "passcode",
    "credential",
    "credentials",
    "oauth",
    "sso",
    "2fa",
    "mfa",
    "otp",
)

PAYMENT_KEYWORDS = (
    "pay",
    "payment",
    "billing",
    "invoice",
    "wallet",
    "bank",
    "banking",
    "card",
    "checkout",
    "refund",
    "transfer",
    "crypto",
)

SUSPICIOUS_FILE_EXTENSIONS = (
    ".exe",
    ".zip",
    ".rar",
    ".7z",
    ".scr",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".apk",
    ".iso",
    ".msi",
    ".dll",
    ".jar",
    ".hta",
)

TARGET_BRANDS = (
    "paypal",
    "google",
    "microsoft",
    "apple",
    "amazon",
    "facebook",
    "instagram",
    "netflix",
    "linkedin",
    "dropbox",
    "chase",
    "wellsfargo",
    "bankofamerica",
    "citibank",
    "hsbc",
    "adobe",
    "docusign",
    "github",
    "steam",
    "coinbase",
    "binance",
)

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_HOST_TOKEN_SPLIT_RE = re.compile(r"[-_.]+")
_PERCENT_HEX_RE = re.compile(r"%([0-9A-Fa-f]{2})")
_HEX_LITERAL_RE = re.compile(r"(?:0x|\\x)[0-9A-Fa-f]{2,}")

# Part 1 locked schema (15 core features - preserved in exact order)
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

# Part 1 + Part 2 locked schema (33 features - preserved in exact order)
FEATURE_SCHEMA_V2: tuple[str, ...] = FEATURE_SCHEMA_V1 + (
    "domain_entropy",
    "hostname_entropy",
    "url_entropy",
    "digit_ratio",
    "suspicious_keyword_count",
    "login_keyword_count",
    "payment_keyword_count",
    "is_url_shortener",
    "has_punycode",
    "has_suspicious_tld",
    "has_redirect_param",
    "encoded_char_count",
    "has_hex_encoding",
    "has_suspicious_file_ext",
    "has_excessive_subdomains",
    "has_brand_impersonation",
    "has_double_slash_in_path",
    "has_unusual_structure",
)

# Day 10 extended schema (40 features: adds character distribution, ratios & brand similarity)
FEATURE_SCHEMA_V3: tuple[str, ...] = FEATURE_SCHEMA_V2 + (
    "letter_ratio",
    "special_char_ratio",
    "uppercase_ratio",
    "domain_digit_ratio",
    "domain_to_url_ratio",
    "query_length",
    "max_brand_similarity",
)


def count_char(text: str, target: str) -> int:
    """Count occurrences of a single character in text."""
    return text.count(target)


def count_digits(text: str) -> int:
    """Count ASCII numeric digits (0-9) in text."""
    return sum(1 for ch in text if ch.isascii() and ch.isdigit())


def count_letters(text: str) -> int:
    """Count ASCII alphabetic characters (A-Z, a-z) in text."""
    return sum(1 for ch in text if ch.isascii() and ch.isalpha())


def count_uppercase(text: str) -> int:
    """Count uppercase ASCII alphabetic characters (A-Z) in text."""
    return sum(1 for ch in text if ch.isascii() and ch.isupper())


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


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (base-2, rounded to 6 decimals) of a string."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = -sum((count / length) * math.log2(count / length) for count in counts.values())
    return round(entropy, 6)


def extract_registrable_domain(host: str, is_ip: bool) -> str:
    """Extract base domain + TLD from host (or return host for IPs/localhost)."""
    if not host or is_ip or host.lower() == "localhost":
        return host
    labels = [label for label in host.rstrip(".").split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    if (
        len(labels) >= 3
        and len(labels[-1]) == 2
        and labels[-2] in COMMON_SECOND_LEVEL_DOMAINS
    ):
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def tokenize_url(url_text: str) -> set[str]:
    """Return lowercase alphanumeric tokens extracted from a URL string."""
    return set(_TOKEN_RE.findall(url_text.lower()))


def count_keyword_matches(tokens: set[str], keywords: tuple[str, ...]) -> int:
    """Count how many curated keywords appear in the URL token set."""
    return sum(1 for kw in keywords if kw in tokens)


def is_url_shortener_host(host: str) -> bool:
    """Return True if host matches a known URL shortener domain."""
    if not host:
        return False
    cleaned = host.rstrip(".").lower()
    return cleaned in URL_SHORTENER_DOMAINS or any(
        cleaned.endswith("." + shortener) for shortener in URL_SHORTENER_DOMAINS
    )


def has_punycode_indicator(host: str) -> bool:
    """Return True if host contains xn-- labels or non-ASCII IDN that encodes to xn--."""
    if not host:
        return False
    cleaned = host.rstrip(".").lower()
    if any(label.startswith("xn--") for label in cleaned.split(".")):
        return True
    if any(ord(ch) > 127 for ch in cleaned):
        try:
            ascii_host = cleaned.encode("idna").decode("ascii").lower()
            return any(label.startswith("xn--") for label in ascii_host.split("."))
        except UnicodeError:
            return False
    return False


def has_suspicious_tld_indicator(host: str, is_ip: bool) -> bool:
    """Return True if the extracted TLD is in the curated suspicious TLD set."""
    if not host or is_ip or host.lower() == "localhost":
        return False
    labels = [label for label in host.rstrip(".").split(".") if label]
    if len(labels) < 2:
        return False
    return labels[-1].lower() in SUSPICIOUS_TLDS


def has_redirect_parameter(query: str) -> bool:
    """Return True if query contains redirect parameter keys or nested URL values."""
    if not query:
        return False
    for key, value in parse_qsl(query, keep_blank_values=True):
        if key.strip().lower() in REDIRECT_PARAM_KEYS:
            return True
        val_lower = value.strip().lower()
        if val_lower.startswith(("http://", "https://", "//")):
            return True
    return False


def count_encoded_chars(url_text: str) -> int:
    """Count valid percent-encoded %XX sequences in the URL."""
    return len(_PERCENT_HEX_RE.findall(url_text))


def has_hex_encoding_indicator(url_text: str, encoded_count: int) -> bool:
    """Return True if explicit 0x/\\x hex literals, heavy %XX encoding, or ASCII hex-obfuscation appears."""
    if _HEX_LITERAL_RE.search(url_text):
        return True
    if encoded_count >= 3:
        return True
    for hex_pair in _PERCENT_HEX_RE.findall(url_text):
        byte_val = int(hex_pair, 16)
        # Letters and digits do not require percent-encoding in standard URLs
        if (48 <= byte_val <= 57) or (65 <= byte_val <= 90) or (97 <= byte_val <= 122):
            return True
    return False


def has_suspicious_file_extension(path: str) -> bool:
    """Return True if the final path segment ends with a suspicious executable/archive extension."""
    if not path:
        return False
    segment = path.rstrip("/").rsplit("/", 1)[-1].lower()
    if not segment:
        return False
    return any(segment.endswith(ext) for ext in SUSPICIOUS_FILE_EXTENSIONS)


def _extract_primary_domain_label(host: str, is_ip: bool) -> str:
    """Return the registered second-level label (e.g., 'paypal' from 'paypal.co.uk')."""
    if not host or is_ip:
        return ""
    registrable = extract_registrable_domain(host, is_ip)
    reg_labels = [lbl for lbl in registrable.split(".") if lbl]
    return reg_labels[0] if reg_labels else ""


def has_brand_impersonation_indicator(
    host: str, path: str, query: str, is_ip: bool
) -> bool:
    """Return True if a curated brand name appears outside its own registered second-level label."""
    haystack = f"{host} {path} {query}".lower()
    primary_label = _extract_primary_domain_label(host, is_ip)

    for brand in TARGET_BRANDS:
        if brand in haystack and primary_label != brand:
            return True
    return False


def levenshtein_distance(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two strings in O(min(m, n)) space."""
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)

    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def compute_max_brand_similarity(host: str, is_ip: bool) -> float:
    """Compute maximum normalized Levenshtein similarity against target brands.

    Returns 0.0 for IP hosts, empty hosts, localhost, or authentic registered
    brand domains (where primary_label == brand) so genuine brand sites are not
    penalized as typosquats. Normalizes common leetspeak characters (0->o, 1->l, etc.).
    """
    if not host or is_ip or host.lower() == "localhost":
        return 0.0

    primary_label = _extract_primary_domain_label(host, is_ip)
    if primary_label in TARGET_BRANDS:
        return 0.0

    # Collect host labels/tokens excluding the final TLD label
    labels = [lbl for lbl in host.rstrip(".").lower().split(".") if lbl]
    host_body_labels = labels[:-1] if len(labels) >= 2 else labels
    tokens: set[str] = set()
    for lbl in host_body_labels:
        if len(lbl) >= 4:
            tokens.add(lbl)
        for part in _HOST_TOKEN_SPLIT_RE.split(lbl):
            if len(part) >= 4:
                tokens.add(part)

    if not tokens:
        return 0.0

    max_sim = 0.0
    for tok in tokens:
        normalized_tok = tok.translate(LEETSPEAK_TRANSLATION)
        for brand in TARGET_BRANDS:
            for candidate in (tok, normalized_tok):
                denom = max(len(candidate), len(brand))
                if denom == 0:
                    continue
                sim = 1.0 - (levenshtein_distance(candidate, brand) / denom)
                if sim > max_sim:
                    max_sim = sim
                    if max_sim == 1.0:
                        return 1.0
    return round(max_sim, 6)


class LexicalFeatureExtractor:
    """Deterministic offline extractor for URL lexical and structural features."""

    schema_version: str = FEATURE_SCHEMA_VERSION
    feature_names: tuple[str, ...] = FEATURE_SCHEMA_V3

    def extract(self, url: str) -> dict[str, int | float]:
        """Extract all 40 locked lexical features in fixed schema order.

        Raises ValueError if url is not a non-empty string.
        """
        if not isinstance(url, str) or not url.strip():
            raise ValueError("URL must be a non-empty string.")

        cleaned_url = url.strip()
        parsed = urlparse(cleaned_url)
        host = (parsed.hostname or "").lower()
        ip_present = is_ip_literal(host)

        url_len = len(cleaned_url)
        host_len = len(host)
        num_digits = count_digits(cleaned_url)
        num_letters = count_letters(cleaned_url)
        num_uppercase = count_uppercase(cleaned_url)
        num_special = count_special_chars(cleaned_url)
        num_subdomains = count_subdomains(host, ip_present)
        has_at = "@" in cleaned_url
        suspicious_port = has_suspicious_port(parsed)

        registrable_domain = extract_registrable_domain(host, ip_present)
        tokens = tokenize_url(cleaned_url)
        punycode_present = has_punycode_indicator(host)
        encoded_count = count_encoded_chars(cleaned_url)
        double_slash_path = "//" in parsed.path
        excessive_subdomains = num_subdomains >= 3

        unusual_structure = any(
            [
                has_at,
                double_slash_path,
                suspicious_port,
                ip_present,
                punycode_present,
                url_len >= 100,
                count_char(host, "-") >= 3,
                excessive_subdomains,
            ]
        )

        feature_values = OrderedDict(
            [
                # Part 1 (15 features)
                ("url_length", url_len),
                ("domain_length", host_len),
                ("num_dots", count_char(cleaned_url, ".")),
                ("num_hyphens", count_char(cleaned_url, "-")),
                ("num_underscores", count_char(cleaned_url, "_")),
                ("num_digits", num_digits),
                ("num_special_chars", num_special),
                ("num_subdomains", num_subdomains),
                ("num_slashes", count_char(cleaned_url, "/")),
                ("num_query_params", count_query_params(parsed.query)),
                ("has_ip_address", int(ip_present)),
                ("has_at_symbol", int(has_at)),
                ("has_https", int(parsed.scheme.lower() == "https")),
                ("has_suspicious_port", int(suspicious_port)),
                ("path_length", len(parsed.path)),
                # Part 2 (18 features)
                ("domain_entropy", shannon_entropy(registrable_domain)),
                ("hostname_entropy", shannon_entropy(host)),
                ("url_entropy", shannon_entropy(cleaned_url)),
                ("digit_ratio", round(num_digits / url_len, 6)),
                ("suspicious_keyword_count", count_keyword_matches(tokens, SUSPICIOUS_KEYWORDS)),
                ("login_keyword_count", count_keyword_matches(tokens, LOGIN_KEYWORDS)),
                ("payment_keyword_count", count_keyword_matches(tokens, PAYMENT_KEYWORDS)),
                ("is_url_shortener", int(is_url_shortener_host(host))),
                ("has_punycode", int(punycode_present)),
                ("has_suspicious_tld", int(has_suspicious_tld_indicator(host, ip_present))),
                ("has_redirect_param", int(has_redirect_parameter(parsed.query))),
                ("encoded_char_count", encoded_count),
                ("has_hex_encoding", int(has_hex_encoding_indicator(cleaned_url, encoded_count))),
                ("has_suspicious_file_ext", int(has_suspicious_file_extension(parsed.path))),
                ("has_excessive_subdomains", int(excessive_subdomains)),
                (
                    "has_brand_impersonation",
                    int(
                        has_brand_impersonation_indicator(
                            host, parsed.path, parsed.query, ip_present
                        )
                    ),
                ),
                ("has_double_slash_in_path", int(double_slash_path)),
                ("has_unusual_structure", int(unusual_structure)),
                # Day 10 additions (7 features -> total 40)
                ("letter_ratio", round(num_letters / url_len, 6)),
                ("special_char_ratio", round(num_special / url_len, 6)),
                ("uppercase_ratio", round(num_uppercase / url_len, 6)),
                (
                    "domain_digit_ratio",
                    round(count_digits(host) / host_len, 6) if host_len else 0.0,
                ),
                ("domain_to_url_ratio", round(host_len / url_len, 6)),
                ("query_length", len(parsed.query)),
                ("max_brand_similarity", compute_max_brand_similarity(host, ip_present)),
            ]
        )
        return dict(feature_values)

    def extract_vector(self, url: str) -> list[int | float]:
        """Return feature values as an ordered list matching feature_names."""
        features = self.extract(url)
        return [features[name] for name in self.feature_names]

    def extract_batch(self, urls: list[str]) -> list[dict[str, int | float]]:
        """Extract structured feature dictionaries for multiple URLs."""
        return [self.extract(url) for url in urls]
