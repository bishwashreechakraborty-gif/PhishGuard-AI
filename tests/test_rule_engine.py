"""Unit tests for the documented RuleBasedPhishingEngine."""

import pytest

from app.services.rule_engine import (
    RULE_CATALOG,
    SEVERITY_WEIGHTS,
    RuleBasedPhishingEngine,
)


@pytest.fixture
def engine() -> RuleBasedPhishingEngine:
    """Return a RuleBasedPhishingEngine instance."""
    return RuleBasedPhishingEngine()


def test_rule_catalog_has_unique_ids_and_documented_weights(
    engine: RuleBasedPhishingEngine,
):
    """Rule catalog has unique IDs, valid severities, and consistent max weight."""
    catalog = engine.get_rule_catalog()
    rule_ids = [r["rule_id"] for r in catalog["rules"]]
    assert len(rule_ids) == len(set(rule_ids)) == len(RULE_CATALOG) == 14
    assert catalog["severity_weights"] == SEVERITY_WEIGHTS
    assert catalog["max_possible_weight"] == sum(r.weight for r in RULE_CATALOG)
    assert all(r["severity"] in SEVERITY_WEIGHTS for r in catalog["rules"])


def test_legitimate_https_urls_produce_minimal_or_zero_signals(
    engine: RuleBasedPhishingEngine,
):
    """Legitimate HTTPS sites (including official brand logins) trigger zero rules."""
    clean = engine.evaluate("https://example.com/about")
    assert clean.total_weight == 0
    assert clean.heuristic_score == 0.0
    assert clean.signal_level == "none"
    assert clean.triggered_count == 0
    assert clean.triggered_signals == []
    assert "not a trained ml classification" in clean.disclaimer.lower()

    official_brand = engine.evaluate("https://www.paypal.com/signin")
    assert official_brand.total_weight == 0
    assert official_brand.signal_level == "none"

    plain_http_login = engine.evaluate("http://example.com/login")
    assert [s.rule_id for s in plain_http_login.triggered_signals] == [
        "R14_NO_HTTPS_TRANSPORT"
    ]
    assert plain_http_login.total_weight == SEVERITY_WEIGHTS["low"]
    assert plain_http_login.signal_level == "low"


def test_individual_rule_categories_trigger_with_explainable_evidence(
    engine: RuleBasedPhishingEngine,
):
    """Each rule category fires accurately with deterministic weights and evidence."""
    ip_res = engine.evaluate("https://192.168.1.50/portal")
    assert "R03_IP_ADDRESS_HOST" in {s.rule_id for s in ip_res.triggered_signals}

    sub_res = engine.evaluate("https://a.b.c.example.com/home")
    assert "R04_EXCESSIVE_SUBDOMAINS" in {s.rule_id for s in sub_res.triggered_signals}

    short_res = engine.evaluate("https://bit.ly/3AbCdEf")
    assert "R05_URL_SHORTENER" in {s.rule_id for s in short_res.triggered_signals}

    enc_res = engine.evaluate("https://example.com/%61%64%6d%69%6e")
    enc_ids = {s.rule_id for s in enc_res.triggered_signals}
    assert "R06_SUSPICIOUS_ENCODING" in enc_ids
    assert "R07_HEX_OBFUSCATION" in enc_ids

    redir_res = engine.evaluate("https://example.com/auth?next=https://other.example")
    assert "R10_SUSPICIOUS_REDIRECT" in {s.rule_id for s in redir_res.triggered_signals}

    puny_res = engine.evaluate("https://xn--pypal-4ve.com/home")
    assert "R11_PUNYCODE_HOMOGRAPH_RISK" in {s.rule_id for s in puny_res.triggered_signals}

    at_res = engine.evaluate("https://trusted.com@evil.example/home")
    at_ids = {s.rule_id for s in at_res.triggered_signals}
    assert "R09_AT_USERINFO_OBFUSCATION" in at_ids
    assert "R08_URL_STRUCTURE_ANOMALIES" in at_ids


def test_highly_suspicious_phishing_url_combines_multiple_signals(
    engine: RuleBasedPhishingEngine,
):
    """Multi-signal phishing URL triggers multiple categories and exact weight math."""
    phishing_like = (
        "http://paypal.login.verify.account.secure-update-billing.tk:8080"
        "//auth/payload.zip?redirect=https://evil.tk&t=%61%62%63"
    )
    res = engine.evaluate(phishing_like)
    triggered_ids = {s.rule_id for s in res.triggered_signals}

    for expected_id in (
        "R01_SUSPICIOUS_KEYWORDS",
        "R02_HIGH_KEYWORD_DENSITY",
        "R04_EXCESSIVE_SUBDOMAINS",
        "R06_SUSPICIOUS_ENCODING",
        "R07_HEX_OBFUSCATION",
        "R08_URL_STRUCTURE_ANOMALIES",
        "R10_SUSPICIOUS_REDIRECT",
        "R12_BRAND_IMPERSONATION",
        "R13_SUSPICIOUS_TLD_OR_PAYLOAD",
        "R14_NO_HTTPS_TRANSPORT",
    ):
        assert expected_id in triggered_ids

    assert res.total_weight == sum(s.weight for s in res.triggered_signals)
    assert res.heuristic_score == round(
        (res.total_weight / res.max_possible_weight) * 100, 2
    )
    assert res.signal_level == "high"
    assert all(s.explanation and isinstance(s.evidence, dict) for s in res.triggered_signals)


def test_incomplete_feature_dict_raises_value_error(engine: RuleBasedPhishingEngine):
    """Passing an incomplete feature mapping fails safely with ValueError."""
    with pytest.raises(ValueError, match="missing required keys"):
        engine.evaluate("https://example.com", features={"url_length": 19})
