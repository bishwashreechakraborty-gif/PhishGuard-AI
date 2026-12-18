"""Comprehensive unit tests for PHISHGUARD AI offline URLValidationService."""

import pytest

from app.services.url_validator import MAX_URL_LENGTH, URLValidationService


@pytest.fixture
def validator() -> URLValidationService:
    """Return a default URLValidationService instance."""
    return URLValidationService()


def test_legitimate_urls_and_domain_extraction(validator: URLValidationService):
    """Legitimate URLs pass validation with accurate domain and component extraction."""
    res = validator.validate("  HTTPS://Portal.Example.ORG:443/account/settings?tab=security#top  ")
    assert res.is_valid is True
    assert res.scheme == "https"
    assert res.domain == "portal.example.org"
    assert res.unicode_domain == "portal.example.org"
    assert res.tld == "org"
    assert res.subdomain_count == 1
    assert res.host_type == "domain"
    assert res.normalized_url == "https://portal.example.org/account/settings?tab=security"
    assert res.suspicious_flags == []

    local_res = validator.validate("http://localhost:5000/api/health")
    assert local_res.is_valid is True
    assert local_res.domain == "localhost"
    assert local_res.host_type == "localhost"
    assert local_res.port == 5000
    assert "non_standard_port" in local_res.suspicious_flags


def test_normalization_removes_default_ports_and_adds_root_path(validator: URLValidationService):
    """Normalization lowercases scheme/host, strips default ports, and normalizes empty path."""
    http_res = validator.validate("HTTP://EXAMPLE.COM:80")
    assert http_res.is_valid is True
    assert http_res.normalized_url == "http://example.com/"

    https_res = validator.validate("https://Sub.Domain.Net:8443/PathCase")
    assert https_res.is_valid is True
    assert https_res.normalized_url == "https://sub.domain.net:8443/PathCase"


def test_ipv4_and_ipv6_handling(validator: URLValidationService):
    """Valid IPv4 and IPv6 URLs are parsed accurately and flagged structurally."""
    v4 = validator.validate("http://192.168.1.25:8080/admin")
    assert v4.is_valid is True
    assert v4.is_ip_address is True
    assert v4.is_ipv4 is True
    assert v4.is_ipv6 is False
    assert v4.host_type == "ipv4"
    assert v4.domain == "192.168.1.25"
    assert v4.normalized_url == "http://192.168.1.25:8080/admin"
    assert "ip_address_host" in v4.suspicious_flags
    assert "non_standard_port" in v4.suspicious_flags

    v6 = validator.validate("https://[2001:0db8:0000:0000:0000:0000:0000:0001]:443/login")
    assert v6.is_valid is True
    assert v6.is_ip_address is True
    assert v6.is_ipv4 is False
    assert v6.is_ipv6 is True
    assert v6.host_type == "ipv6"
    assert v6.domain == "2001:db8::1"
    assert v6.normalized_url == "https://[2001:db8::1]/login"
    assert "ip_address_host" in v6.suspicious_flags


def test_internationalized_domain_and_punycode_detection(validator: URLValidationService):
    """Unicode IDNs and xn-- Punycode domains are handled and flagged accurately."""
    idn_res = validator.validate("https://bücher.example/catalog")
    assert idn_res.is_valid is True
    assert idn_res.has_idn is True
    assert idn_res.is_punycode is True
    assert idn_res.domain == "xn--bcher-kva.example"
    assert idn_res.unicode_domain == "bücher.example"
    assert idn_res.normalized_url == "https://xn--bcher-kva.example/catalog"
    assert "idn_unicode_domain" in idn_res.suspicious_flags
    assert "punycode_domain" in idn_res.suspicious_flags

    puny_res = validator.validate("https://xn--pypal-4ve.com/verify")
    assert puny_res.is_valid is True
    assert puny_res.has_idn is False
    assert puny_res.is_punycode is True
    assert "punycode_domain" in puny_res.suspicious_flags


@pytest.mark.parametrize(
    ("bad_input", "expected_code"),
    [
        (None, "invalid_type"),
        (12345, "invalid_type"),
        ("", "empty_url"),
        ("   \t  ", "empty_url"),
        ("https://example.com/" + ("a" * MAX_URL_LENGTH), "url_too_long"),
        ("https://example.com/hello world", "invalid_characters"),
        ("https://example.com/line\nbreak", "invalid_characters"),
        ("https://example.com/bad%ZZescape", "invalid_percent_encoding"),
        ("example.com/login", "missing_scheme"),
        ("javascript:alert(1)", "unsupported_scheme"),
        ("data:text/html,<script>alert(1)</script>", "unsupported_scheme"),
        ("ftp://files.example.com/archive.zip", "unsupported_scheme"),
        ("file:///etc/passwd", "unsupported_scheme"),
        ("https:///only-path", "missing_host"),
        ("https://user@/path", "missing_host"),
        ("https://[::1/bad", "malformed_authority"),
        ("https://[not-an-ip]/path", "malformed_authority"),
        ("https://example.com:99999/path", "invalid_port"),
        ("https://example.com:0/path", "invalid_port"),
        ("https://example.com:abc/path", "invalid_port"),
        ("http://999.1.1.1/login", "invalid_ip_or_tld"),
        ("https://a..b.com/login", "invalid_domain"),
        ("https://.example.com/login", "invalid_domain"),
        ("https://-bad.example.com/", "invalid_domain_label"),
        ("https://intranet/", "missing_tld"),
        ("https://example.123/path", "invalid_ip_or_tld"),
    ],
)
def test_malformed_and_invalid_urls_rejected_safely(
    validator: URLValidationService, bad_input, expected_code: str
):
    """Malformed, dangerous-scheme, and invalid URLs return clear errors."""
    res = validator.validate(bad_input)
    assert res.is_valid is False
    assert res.error_code == expected_code
    assert len(res.error_message) > 10


def test_suspicious_url_structure_flags(validator: URLValidationService):
    """Suspicious URL structural patterns are detected without ML claims."""
    suspicious_url = (
        "https://trusted.bank.com@login.verify.account.secure-portal-update-now.example.com:8443"
        "//redirect/path%20encoded?session=" + ("x" * 40)
    )
    res = validator.validate(suspicious_url)
    assert res.is_valid is True
    assert res.has_suspicious_structure is True
    for expected_flag in (
        "userinfo_in_url",
        "excessive_subdomains",
        "unusually_long_url",
        "non_standard_port",
        "double_slash_in_path",
        "percent_encoding",
        "excessive_hyphens_in_domain",
    ):
        assert expected_flag in res.suspicious_flags
