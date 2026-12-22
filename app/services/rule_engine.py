"""Rule-based phishing heuristic engine for PHISHGUARD AI.

Evaluates URLs strictly using features extracted by LexicalFeatureExtractor
and a documented, deterministic table of rules and severity weights.

IMPORTANT: Rule-based heuristic scores are NOT machine learning predictions
and must never be presented as calibrated phishing probabilities.
"""

from dataclasses import asdict, dataclass, field
from typing import Any, Callable

from app.ml.feature_extractor import LexicalFeatureExtractor

# Fixed, documented severity-tier weights (never arbitrary per-URL scores)
SEVERITY_WEIGHTS: dict[str, int] = {
    "low": 5,
    "medium": 10,
    "high": 15,
    "critical": 20,
}

# Reproducible signal-level thresholds based on total triggered rule weight
SIGNAL_LEVEL_THRESHOLDS: list[tuple[int, str]] = [
    (50, "high"),
    (30, "elevated"),
    (15, "moderate"),
    (1, "low"),
    (0, "none"),
]


@dataclass(frozen=True)
class RuleDefinition:
    """Metadata and deterministic evaluation predicate for one heuristic rule."""

    rule_id: str
    category: str
    name: str
    severity: str
    description: str
    evaluator: Callable[[dict[str, int | float]], tuple[bool, dict[str, Any], str]]

    @property
    def weight(self) -> int:
        """Return the documented numeric weight for this rule's severity tier."""
        return SEVERITY_WEIGHTS[self.severity]


@dataclass
class RuleSignal:
    """Explainable detection signal emitted when a heuristic rule triggers."""

    rule_id: str
    category: str
    name: str
    severity: str
    weight: int
    evidence: dict[str, Any]
    explanation: str


@dataclass
class RuleEvaluationResult:
    """Structured output returned by RuleBasedPhishingEngine.evaluate()."""

    url: str
    engine: str = "rule_based_heuristic"
    feature_schema_version: str = ""
    total_weight: int = 0
    max_possible_weight: int = 0
    heuristic_score: float = 0.0
    signal_level: str = "none"
    triggered_count: int = 0
    rules_evaluated: int = 0
    triggered_signals: list[RuleSignal] = field(default_factory=list)
    disclaimer: str = (
        "Rule-based heuristic assessment derived from extracted lexical features; "
        "not a trained ML classification or calibrated phishing probability."
    )

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        payload = asdict(self)
        return payload


def _eval_suspicious_keywords(f: dict[str, int | float]):
    total_kw = int(f["suspicious_keyword_count"]) + int(f["login_keyword_count"]) + int(
        f["payment_keyword_count"]
    )
    if total_kw >= 2:
        evidence = {
            "suspicious_keyword_count": f["suspicious_keyword_count"],
            "login_keyword_count": f["login_keyword_count"],
            "payment_keyword_count": f["payment_keyword_count"],
        }
        return (
            True,
            evidence,
            f"Detected {total_kw} combined security/login/payment lure keywords in URL tokens.",
        )
    return False, {}, ""


def _eval_high_keyword_density(f: dict[str, int | float]):
    susp = int(f["suspicious_keyword_count"])
    auth_or_pay = int(f["login_keyword_count"]) + int(f["payment_keyword_count"])
    if susp >= 2 and auth_or_pay >= 1:
        evidence = {
            "suspicious_keyword_count": susp,
            "login_keyword_count": f["login_keyword_count"],
            "payment_keyword_count": f["payment_keyword_count"],
        }
        return (
            True,
            evidence,
            "Multiple security-lure keywords appear alongside authentication or payment tokens.",
        )
    return False, {}, ""


def _eval_ip_address(f: dict[str, int | float]):
    if int(f["has_ip_address"]) == 1:
        return (
            True,
            {"has_ip_address": 1},
            "URL uses a raw IPv4 or IPv6 literal instead of a registered domain name.",
        )
    return False, {}, ""


def _eval_excessive_subdomains(f: dict[str, int | float]):
    if int(f["has_excessive_subdomains"]) == 1:
        return (
            True,
            {"num_subdomains": f["num_subdomains"], "has_excessive_subdomains": 1},
            f"Hostname contains {f['num_subdomains']} subdomain levels (>= 3), which can obscure the base domain.",
        )
    return False, {}, ""


def _eval_url_shortener(f: dict[str, int | float]):
    if int(f["is_url_shortener"]) == 1:
        return (
            True,
            {"is_url_shortener": 1},
            "Hostname matches a known URL shortener domain that hides the final destination offline.",
        )
    return False, {}, ""


def _eval_suspicious_encoding(f: dict[str, int | float]):
    enc = int(f["encoded_char_count"])
    hex_flag = int(f["has_hex_encoding"])
    if enc >= 3 or hex_flag == 1:
        return (
            True,
            {"encoded_char_count": enc, "has_hex_encoding": hex_flag},
            f"URL contains elevated percent-encoding ({enc} sequences) or hexadecimal obfuscation indicators.",
        )
    return False, {}, ""


def _eval_hex_obfuscation(f: dict[str, int | float]):
    if int(f["has_hex_encoding"]) == 1:
        return (
            True,
            {"has_hex_encoding": 1, "encoded_char_count": f["encoded_char_count"]},
            "Detected explicit hexadecimal literals or unnecessary percent-encoding of ASCII letters/digits.",
        )
    return False, {}, ""


def _eval_structure_anomalies(f: dict[str, int | float]):
    triggers = {
        "has_at_symbol": int(f["has_at_symbol"]),
        "has_double_slash_in_path": int(f["has_double_slash_in_path"]),
        "has_suspicious_port": int(f["has_suspicious_port"]),
        "url_length": int(f["url_length"]),
        "num_hyphens": int(f["num_hyphens"]),
    }
    if (
        triggers["has_at_symbol"] == 1
        or triggers["has_double_slash_in_path"] == 1
        or triggers["has_suspicious_port"] == 1
        or triggers["url_length"] >= 100
        or triggers["num_hyphens"] >= 4
    ):
        return (
            True,
            triggers,
            "URL exhibits structural anomalies (long length, excessive hyphens, non-standard port, '//' in path, or '@').",
        )
    return False, {}, ""


def _eval_at_userinfo(f: dict[str, int | float]):
    if int(f["has_at_symbol"]) == 1:
        return (
            True,
            {"has_at_symbol": 1},
            "URL contains '@' authority userinfo syntax, which can mislead users about the destination host.",
        )
    return False, {}, ""


def _eval_redirect_param(f: dict[str, int | float]):
    if int(f["has_redirect_param"]) == 1:
        return (
            True,
            {"has_redirect_param": 1},
            "Query parameters contain a redirect key or nested external URL payload.",
        )
    return False, {}, ""


def _eval_punycode(f: dict[str, int | float]):
    if int(f["has_punycode"]) == 1:
        return (
            True,
            {"has_punycode": 1},
            "Domain uses Punycode (xn--) / IDN encoding, which requires homograph inspection.",
        )
    return False, {}, ""


def _eval_brand_impersonation(f: dict[str, int | float]):
    if int(f["has_brand_impersonation"]) == 1:
        return (
            True,
            {"has_brand_impersonation": 1},
            "A well-known brand token appears outside its own registered base domain.",
        )
    return False, {}, ""


def _eval_suspicious_tld_or_ext(f: dict[str, int | float]):
    tld = int(f["has_suspicious_tld"])
    ext = int(f["has_suspicious_file_ext"])
    if tld == 1 or ext == 1:
        return (
            True,
            {"has_suspicious_tld": tld, "has_suspicious_file_ext": ext},
            "URL uses a high-abuse TLD or points directly to a risky executable/archive extension.",
        )
    return False, {}, ""


def _eval_no_https(f: dict[str, int | float]):
    if int(f["has_https"]) == 0:
        return (
            True,
            {"has_https": 0},
            "URL does not use HTTPS transport encryption (informational low-severity signal).",
        )
    return False, {}, ""


RULE_CATALOG: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        rule_id="R01_SUSPICIOUS_KEYWORDS",
        category="keywords",
        name="Multiple Lure or Credential Keywords",
        severity="medium",
        description="Triggers when >= 2 combined security, login, or payment tokens appear.",
        evaluator=_eval_suspicious_keywords,
    ),
    RuleDefinition(
        rule_id="R02_HIGH_KEYWORD_DENSITY",
        category="keywords",
        name="Stacked Security & Credential/Payment Lure",
        severity="high",
        description="Triggers when >= 2 security-lure tokens combine with login or payment tokens.",
        evaluator=_eval_high_keyword_density,
    ),
    RuleDefinition(
        rule_id="R03_IP_ADDRESS_HOST",
        category="ip_indicator",
        name="Raw IP Address Host",
        severity="high",
        description="Triggers when the hostname is an IPv4 or IPv6 literal.",
        evaluator=_eval_ip_address,
    ),
    RuleDefinition(
        rule_id="R04_EXCESSIVE_SUBDOMAINS",
        category="subdomains",
        name="Excessive Subdomain Depth",
        severity="medium",
        description="Triggers when hostname contains 3 or more subdomain labels.",
        evaluator=_eval_excessive_subdomains,
    ),
    RuleDefinition(
        rule_id="R05_URL_SHORTENER",
        category="shortener",
        name="URL Shortener Domain",
        severity="medium",
        description="Triggers when the host belongs to a curated URL shortener service.",
        evaluator=_eval_url_shortener,
    ),
    RuleDefinition(
        rule_id="R06_SUSPICIOUS_ENCODING",
        category="encoding",
        name="Elevated Percent or Hex Encoding",
        severity="medium",
        description="Triggers when >= 3 percent-encoded sequences or hex encoding indicators appear.",
        evaluator=_eval_suspicious_encoding,
    ),
    RuleDefinition(
        rule_id="R07_HEX_OBFUSCATION",
        category="encoding",
        name="Hexadecimal Obfuscation Indicator",
        severity="high",
        description="Triggers on 0x/\\x literals or percent-encoded ASCII letters/digits.",
        evaluator=_eval_hex_obfuscation,
    ),
    RuleDefinition(
        rule_id="R08_URL_STRUCTURE_ANOMALIES",
        category="structure",
        name="URL Structural Anomalies",
        severity="medium",
        description="Triggers on long URLs (>=100), >=4 hyphens, non-standard ports, '//' in path, or '@'.",
        evaluator=_eval_structure_anomalies,
    ),
    RuleDefinition(
        rule_id="R09_AT_USERINFO_OBFUSCATION",
        category="structure",
        name="Authority '@' Symbol Present",
        severity="high",
        description="Triggers when '@' appears in the URL authority/userinfo.",
        evaluator=_eval_at_userinfo,
    ),
    RuleDefinition(
        rule_id="R10_SUSPICIOUS_REDIRECT",
        category="redirect",
        name="Open-Redirect Parameter Pattern",
        severity="medium",
        description="Triggers when redirect query keys or nested http(s):// values are present.",
        evaluator=_eval_redirect_param,
    ),
    RuleDefinition(
        rule_id="R11_PUNYCODE_HOMOGRAPH_RISK",
        category="structure",
        name="Punycode / IDN Homograph Indicator",
        severity="high",
        description="Triggers when xn-- Punycode or non-ASCII IDN encoding is detected.",
        evaluator=_eval_punycode,
    ),
    RuleDefinition(
        rule_id="R12_BRAND_IMPERSONATION",
        category="keywords",
        name="External Brand Impersonation Signal",
        severity="critical",
        description="Triggers when a curated brand name appears outside its own registered domain.",
        evaluator=_eval_brand_impersonation,
    ),
    RuleDefinition(
        rule_id="R13_SUSPICIOUS_TLD_OR_PAYLOAD",
        category="structure",
        name="High-Abuse TLD or Risky File Extension",
        severity="medium",
        description="Triggers on curated high-abuse TLDs or executable/archive path extensions.",
        evaluator=_eval_suspicious_tld_or_ext,
    ),
    RuleDefinition(
        rule_id="R14_NO_HTTPS_TRANSPORT",
        category="structure",
        name="Non-HTTPS Scheme",
        severity="low",
        description="Informational low-severity signal when the URL uses http:// instead of https://.",
        evaluator=_eval_no_https,
    ),
)


def classify_signal_level(total_weight: int) -> str:
    """Map total triggered rule weight deterministically to a signal level."""
    for threshold, level in SIGNAL_LEVEL_THRESHOLDS:
        if total_weight >= threshold:
            return level
    return "none"


class RuleBasedPhishingEngine:
    """Evaluates extracted URL lexical features against documented heuristic rules."""

    def __init__(
        self,
        feature_extractor: LexicalFeatureExtractor | None = None,
        rules: tuple[RuleDefinition, ...] = RULE_CATALOG,
    ) -> None:
        self.feature_extractor = feature_extractor or LexicalFeatureExtractor()
        self.rules = rules

    def get_rule_catalog(self) -> dict[str, Any]:
        """Return documented rules, severity weights, and signal level thresholds."""
        return {
            "severity_weights": dict(SEVERITY_WEIGHTS),
            "signal_level_thresholds": [
                {"min_weight": min_w, "signal_level": level}
                for min_w, level in SIGNAL_LEVEL_THRESHOLDS
            ],
            "max_possible_weight": sum(rule.weight for rule in self.rules),
            "rules": [
                {
                    "rule_id": rule.rule_id,
                    "category": rule.category,
                    "name": rule.name,
                    "severity": rule.severity,
                    "weight": rule.weight,
                    "description": rule.description,
                }
                for rule in self.rules
            ],
        }

    def evaluate(
        self, url: str, features: dict[str, int | float] | None = None
    ) -> RuleEvaluationResult:
        """Run all documented heuristic rules using extracted lexical features."""
        extracted = features if features is not None else self.feature_extractor.extract(url)
        missing_keys = [
            name for name in self.feature_extractor.feature_names if name not in extracted
        ]
        if missing_keys:
            raise ValueError(
                f"Feature dictionary is missing required keys: {', '.join(missing_keys)}"
            )

        signals: list[RuleSignal] = []
        total_weight = 0
        max_weight = sum(rule.weight for rule in self.rules)

        for rule in self.rules:
            triggered, evidence, explanation = rule.evaluator(extracted)
            if triggered:
                total_weight += rule.weight
                signals.append(
                    RuleSignal(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        name=rule.name,
                        severity=rule.severity,
                        weight=rule.weight,
                        evidence=evidence,
                        explanation=explanation,
                    )
                )

        heuristic_score = round((total_weight / max_weight) * 100, 2) if max_weight else 0.0
        signal_level = classify_signal_level(total_weight)

        return RuleEvaluationResult(
            url=url,
            feature_schema_version=self.feature_extractor.schema_version,
            total_weight=total_weight,
            max_possible_weight=max_weight,
            heuristic_score=heuristic_score,
            signal_level=signal_level,
            triggered_count=len(signals),
            rules_evaluated=len(self.rules),
            triggered_signals=signals,
        )
