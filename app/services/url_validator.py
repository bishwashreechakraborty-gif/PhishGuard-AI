"""Offline URL validation, normalization, and structural inspection engine.

Validates and inspects submitted URLs strictly in memory without performing
any DNS lookups, HTTP requests, or external network connections.
"""

from dataclasses import asdict, dataclass, field
import ipaddress
import re
from urllib.parse import urlparse, urlunsplit

MAX_URL_LENGTH = 2048
MAX_HOSTNAME_LENGTH = 253
LONG_URL_WARNING_THRESHOLD = 100
EXCESSIVE_SUBDOMAIN_THRESHOLD = 3
EXCESSIVE_HYPHEN_THRESHOLD = 3

ALLOWED_SCHEMES = {"http", "https"}
DEFAULT_PORTS = {"http": 80, "https": 443}
KNOWN_NON_HTTP_SCHEMES = {"javascript", "data", "vbscript", "file", "ftp", "mailto", "tel"}

_SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")
_VALID_PERCENT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_ANY_PERCENT_RE = re.compile(r"%")
_ASCII_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


@dataclass
class URLValidationResult:
    """Structured result returned by URLValidationService.validate()."""

    is_valid: bool
    raw_url: str
    normalized_url: str = ""
    scheme: str = ""
    domain: str = ""
    unicode_domain: str = ""
    tld: str = ""
    subdomain_count: int = 0
    port: int | None = None
    path: str = ""
    query: str = ""
    host_type: str = ""
    is_ip_address: bool = False
    is_ipv4: bool = False
    is_ipv6: bool = False
    has_idn: bool = False
    is_punycode: bool = False
    has_userinfo: bool = False
    suspicious_flags: list[str] = field(default_factory=list)
    error_code: str = ""
    error_message: str = ""

    @property
    def has_suspicious_structure(self) -> bool:
        """Return True if any structural anomaly flags were detected."""
        return bool(self.suspicious_flags)

    def to_dict(self) -> dict:
        """Return a JSON-serializable dictionary representation."""
        payload = asdict(self)
        payload["has_suspicious_structure"] = self.has_suspicious_structure
        return payload


def _fail(raw_text: str, error_code: str, error_message: str) -> URLValidationResult:
    """Construct a standardized invalid URLValidationResult."""
    return URLValidationResult(
        is_valid=False,
        raw_url=raw_text,
        error_code=error_code,
        error_message=error_message,
    )


def _has_invalid_percent_encoding(url_text: str) -> bool:
    """Return True if any '%' is not followed by two hexadecimal digits."""
    valid_count = len(_VALID_PERCENT_RE.findall(url_text))
    total_count = len(_ANY_PERCENT_RE.findall(url_text))
    return total_count != valid_count


def _parse_ip_literal(host: str) -> tuple[bool, bool, bool, str]:
    """Check whether host is a valid IPv4 or IPv6 literal.

    Returns (is_ip, is_ipv4, is_ipv6, canonical_ip_str).
    """
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return False, False, False, ""

    if isinstance(ip_obj, ipaddress.IPv4Address):
        return True, True, False, str(ip_obj)
    return True, False, True, str(ip_obj)


class URLValidationService:
    """Offline validator, normalizer, and structural inspector for URLs."""

    def __init__(self, max_length: int = MAX_URL_LENGTH) -> None:
        self.max_length = max_length

    def validate(self, raw_url: object) -> URLValidationResult:
        """Validate, normalize, and structurally inspect a URL offline."""
        if not isinstance(raw_url, str):
            return _fail("", "invalid_type", "URL must be provided as a text string.")

        cleaned = raw_url.strip()
        if not cleaned:
            return _fail("", "empty_url", "Please enter a URL to scan.")

        if len(cleaned) > self.max_length:
            return _fail(
                cleaned,
                "url_too_long",
                f"URL exceeds maximum allowed length of {self.max_length} characters.",
            )

        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            return _fail(
                cleaned,
                "invalid_characters",
                "URL cannot contain spaces, line breaks, or control characters.",
            )

        if _has_invalid_percent_encoding(cleaned):
            return _fail(
                cleaned,
                "invalid_percent_encoding",
                "URL contains malformed percent-encoding (expected % followed by two hex digits).",
            )

        # Reject missing or unsupported schemes before authority parsing
        scheme_match = _SCHEME_PREFIX_RE.match(cleaned)
        if not scheme_match:
            return _fail(
                cleaned,
                "missing_scheme",
                "URL must include an explicit http:// or https:// scheme.",
            )

        raw_scheme = scheme_match.group(1).lower()
        if raw_scheme in KNOWN_NON_HTTP_SCHEMES and "://" not in cleaned:
            return _fail(
                cleaned,
                "unsupported_scheme",
                f"Unsupported URL scheme '{raw_scheme}'. Only http:// and https:// URLs are allowed.",
            )

        if not cleaned.lower().startswith(("http://", "https://")):
            if "://" in cleaned:
                return _fail(
                    cleaned,
                    "unsupported_scheme",
                    f"Unsupported URL scheme '{raw_scheme}'. Only http:// and https:// URLs are allowed.",
                )
            return _fail(
                cleaned,
                "missing_scheme",
                "URL must include an explicit http:// or https:// scheme.",
            )

        try:
            parsed = urlparse(cleaned)
            port = parsed.port
        except ValueError as exc:
            err_text = str(exc).lower()
            if "port" in err_text:
                return _fail(
                    cleaned,
                    "invalid_port",
                    "URL port number must be a valid integer between 1 and 65535.",
                )
            return _fail(
                cleaned,
                "malformed_authority",
                f"URL authority is malformed ({exc}).",
            )

        scheme = parsed.scheme.lower()
        if scheme not in ALLOWED_SCHEMES:
            return _fail(
                cleaned,
                "unsupported_scheme",
                f"Unsupported URL scheme '{scheme}'. Only http:// and https:// URLs are allowed.",
            )

        if port is not None and not (1 <= port <= 65535):
            return _fail(
                cleaned,
                "invalid_port",
                "URL port number must be between 1 and 65535.",
            )

        raw_host = parsed.hostname
        if not raw_host:
            return _fail(
                cleaned,
                "missing_host",
                "URL must include a valid domain name or IP address.",
            )

        has_userinfo = "@" in parsed.netloc
        authority_result = self._inspect_host(raw_host, cleaned)
        if isinstance(authority_result, URLValidationResult):
            return authority_result

        (
            ascii_domain,
            unicode_domain,
            tld,
            subdomain_count,
            host_type,
            is_ip,
            is_ipv4,
            is_ipv6,
            has_idn,
            is_punycode,
        ) = authority_result

        normalized_url = self._normalize_url(
            scheme=scheme,
            ascii_host=ascii_domain,
            is_ipv6=is_ipv6,
            port=port,
            path=parsed.path,
            query=parsed.query,
        )

        suspicious_flags = self._detect_suspicious_structure(
            raw_url=cleaned,
            path=parsed.path,
            port=port,
            has_userinfo=has_userinfo,
            is_ip=is_ip,
            has_idn=has_idn,
            is_punycode=is_punycode,
            subdomain_count=subdomain_count,
            unicode_domain=unicode_domain,
        )

        return URLValidationResult(
            is_valid=True,
            raw_url=cleaned,
            normalized_url=normalized_url,
            scheme=scheme,
            domain=ascii_domain,
            unicode_domain=unicode_domain,
            tld=tld,
            subdomain_count=subdomain_count,
            port=port,
            path=parsed.path or "/",
            query=parsed.query,
            host_type=host_type,
            is_ip_address=is_ip,
            is_ipv4=is_ipv4,
            is_ipv6=is_ipv6,
            has_idn=has_idn,
            is_punycode=is_punycode,
            has_userinfo=has_userinfo,
            suspicious_flags=suspicious_flags,
        )

    def _inspect_host(self, raw_host: str, raw_url: str):
        """Inspect IPv4, IPv6, IDN, Punycode, and DNS domain syntax."""
        is_ip, is_ipv4, is_ipv6, canonical_ip = _parse_ip_literal(raw_host)
        if is_ip:
            host_type = "ipv4" if is_ipv4 else "ipv6"
            return (
                canonical_ip,
                canonical_ip,
                "",
                0,
                host_type,
                True,
                is_ipv4,
                is_ipv6,
                False,
                False,
            )

        # Unbracketed colon inside hostname means a malformed IPv6 or host literal
        if ":" in raw_host:
            return _fail(
                raw_url,
                "invalid_ip_address",
                "IPv6 host addresses must be enclosed in valid square brackets, e.g. http://[::1]/.",
            )

        if ".." in raw_host or raw_host.startswith("."):
            return _fail(
                raw_url,
                "invalid_domain",
                "Domain name contains empty or leading dot segments.",
            )

        trimmed_host = raw_host[:-1] if raw_host.endswith(".") and len(raw_host) > 1 else raw_host
        has_idn = any(ord(ch) > 127 for ch in trimmed_host)

        try:
            ascii_domain = trimmed_host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return _fail(
                raw_url,
                "invalid_idn",
                "Internationalized domain name (IDN) could not be encoded safely.",
            )

        if not ascii_domain or len(ascii_domain) > MAX_HOSTNAME_LENGTH:
            return _fail(
                raw_url,
                "invalid_domain_length",
                f"Domain name length must be between 1 and {MAX_HOSTNAME_LENGTH} characters.",
            )

        labels = ascii_domain.split(".")
        if any(not _ASCII_LABEL_RE.match(label) for label in labels):
            return _fail(
                raw_url,
                "invalid_domain_label",
                "Domain contains invalid label syntax or unsupported characters.",
            )

        if len(labels) == 1 and ascii_domain != "localhost":
            return _fail(
                raw_url,
                "missing_tld",
                "Domain name must include a valid top-level domain (e.g. .com, .org).",
            )

        if labels[-1].isdigit():
            return _fail(
                raw_url,
                "invalid_ip_or_tld",
                "Host is neither a valid IPv4 address nor a valid domain (numeric TLD not allowed).",
            )

        is_punycode = any(label.startswith("xn--") for label in labels)
        try:
            unicode_domain = ascii_domain.encode("ascii").decode("idna")
        except UnicodeError:
            unicode_domain = ascii_domain

        tld = "" if ascii_domain == "localhost" else labels[-1]
        subdomain_count = 0 if len(labels) <= 2 else len(labels) - 2
        host_type = "localhost" if ascii_domain == "localhost" else "domain"

        return (
            ascii_domain,
            unicode_domain,
            tld,
            subdomain_count,
            host_type,
            False,
            False,
            False,
            has_idn,
            is_punycode,
        )

    @staticmethod
    def _normalize_url(
        scheme: str,
        ascii_host: str,
        is_ipv6: bool,
        port: int | None,
        path: str,
        query: str,
    ) -> str:
        """Build a canonical URL representation without fragments or default ports."""
        host_part = f"[{ascii_host}]" if is_ipv6 else ascii_host
        if port is not None and DEFAULT_PORTS.get(scheme) != port:
            netloc = f"{host_part}:{port}"
        else:
            netloc = host_part
        normalized_path = path if path else "/"
        return urlunsplit((scheme, netloc, normalized_path, query, ""))

    @staticmethod
    def _detect_suspicious_structure(
        raw_url: str,
        path: str,
        port: int | None,
        has_userinfo: bool,
        is_ip: bool,
        has_idn: bool,
        is_punycode: bool,
        subdomain_count: int,
        unicode_domain: str,
    ) -> list[str]:
        """Identify structural phishing indicators without making ML claims."""
        flags: list[str] = []

        if has_userinfo:
            flags.append("userinfo_in_url")
        if is_ip:
            flags.append("ip_address_host")
        if is_punycode:
            flags.append("punycode_domain")
        if has_idn:
            flags.append("idn_unicode_domain")
        if subdomain_count >= EXCESSIVE_SUBDOMAIN_THRESHOLD:
            flags.append("excessive_subdomains")
        if len(raw_url) >= LONG_URL_WARNING_THRESHOLD:
            flags.append("unusually_long_url")
        if port is not None and port not in DEFAULT_PORTS.values():
            flags.append("non_standard_port")
        if "//" in path:
            flags.append("double_slash_in_path")
        if _VALID_PERCENT_RE.search(raw_url):
            flags.append("percent_encoding")
        if unicode_domain and unicode_domain.count("-") >= EXCESSIVE_HYPHEN_THRESHOLD:
            flags.append("excessive_hyphens_in_domain")

        return flags
