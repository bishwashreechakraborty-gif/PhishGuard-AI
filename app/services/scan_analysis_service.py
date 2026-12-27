"""Structured feature-group analysis and deterministic recommendations for PHISHGUARD AI."""

from __future__ import annotations

from typing import Any


FEATURE_GROUP_SPECS: tuple[dict[str, Any], ...] = (
    {
        "key": "structural_length_protocol",
        "label": "Structural & Protocol Signals",
        "description": "URL geometry, hostname length, protocol security (HTTPS), ports, subdomains, and path/query proportions.",
        "features": (
            "url_length",
            "domain_length",
            "num_subdomains",
            "num_query_params",
            "has_ip_address",
            "has_at_symbol",
            "has_https",
            "has_suspicious_port",
            "path_length",
            "has_excessive_subdomains",
            "has_double_slash_in_path",
            "has_unusual_structure",
            "domain_to_url_ratio",
            "query_length",
        ),
    },
    {
        "key": "character_distribution",
        "label": "Character Distribution",
        "description": "Punctuation frequencies, digit prevalence, letter proportions, and domain numeric density.",
        "features": (
            "num_dots",
            "num_hyphens",
            "num_underscores",
            "num_digits",
            "num_special_chars",
            "num_slashes",
            "digit_ratio",
            "letter_ratio",
            "special_char_ratio",
            "uppercase_ratio",
            "domain_digit_ratio",
        ),
    },
    {
        "key": "entropy",
        "label": "Information Entropy",
        "description": "Shannon entropy measuring character randomness across domain, hostname, and complete URL strings.",
        "features": (
            "domain_entropy",
            "hostname_entropy",
            "url_entropy",
        ),
    },
    {
        "key": "lexical_threats_similarity",
        "label": "Lexical Threats & Brand Similarity",
        "description": "Keyword lures, URL shorteners, Punycode IDNs, risky TLDs, open redirects, encoding, and brand typosquatting.",
        "features": (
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
            "has_brand_impersonation",
            "max_brand_similarity",
        ),
    },
)


def _is_feature_elevated(name: str, value: float) -> bool:
    """Return True when an individual extracted lexical value warrants visual attention."""
    binary_or_count_flags = {
        "has_ip_address",
        "has_at_symbol",
        "has_suspicious_port",
        "has_excessive_subdomains",
        "has_double_slash_in_path",
        "has_unusual_structure",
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
        "has_brand_impersonation",
    }
    if name in binary_or_count_flags:
        return value > 0
    if name == "has_https":
        return value == 0
    if name == "max_brand_similarity":
        return value >= 0.75
    if name == "url_length":
        return value >= 75
    if name == "num_subdomains":
        return value >= 3
    if name == "domain_entropy" or name == "hostname_entropy":
        return value >= 3.8
    return False


def build_feature_analysis(
    features: dict[str, int | float],
    selected_features: list[str] | tuple[str, ...],
    explanation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Organize raw extracted lexical features into documented groups with SHAP linkage."""
    active_set = set(selected_features)
    shap_map: dict[str, float] = {}
    if explanation and isinstance(explanation.get("feature_contributions"), dict):
        shap_map = {
            str(k): float(v) for k, v in explanation["feature_contributions"].items()
        }

    groups_output: list[dict[str, Any]] = []
    all_rows: list[dict[str, Any]] = []

    for spec in FEATURE_GROUP_SPECS:
        group_rows: list[dict[str, Any]] = []
        active_in_group = 0
        elevated_in_group = 0
        net_shap = 0.0
        abs_shap_total = 0.0

        for feat_name in spec["features"]:
            raw_val = features.get(feat_name, 0)
            num_val = float(raw_val)
            formatted_val: int | float = int(raw_val) if isinstance(raw_val, int) else round(num_val, 4)
            is_active = feat_name in active_set
            shap_val = shap_map.get(feat_name)
            elevated = _is_feature_elevated(feat_name, num_val)

            if is_active:
                active_in_group += 1
            if elevated:
                elevated_in_group += 1
            if shap_val is not None:
                net_shap += shap_val
                abs_shap_total += abs(shap_val)
                direction = (
                    "increases_phishing_risk"
                    if shap_val > 0
                    else ("decreases_phishing_risk" if shap_val < 0 else "neutral")
                )
            else:
                direction = "inactive_in_model"

            row = {
                "name": feat_name,
                "group": spec["key"],
                "group_label": spec["label"],
                "value": formatted_val,
                "is_active_in_model": is_active,
                "shap_contribution": round(shap_val, 6) if shap_val is not None else None,
                "direction": direction,
                "is_elevated": elevated,
            }
            group_rows.append(row)
            all_rows.append(row)

        groups_output.append(
            {
                "key": spec["key"],
                "label": spec["label"],
                "description": spec["description"],
                "feature_count": len(group_rows),
                "active_count": active_in_group,
                "elevated_count": elevated_in_group,
                "net_shap_contribution": round(net_shap, 6),
                "abs_shap_total": round(abs_shap_total, 6),
                "features": group_rows,
            }
        )

    return {
        "total_features": len(all_rows),
        "active_model_features": len(active_set),
        "groups": groups_output,
        "features": all_rows,
    }


def build_recommended_actions(
    *,
    prediction: dict[str, Any],
    validation: dict[str, Any],
    rule_assessment: dict[str, Any],
    features: dict[str, int | float],
) -> list[dict[str, Any]]:
    """Generate deterministic, evidence-backed security guidance from actual scan findings.

    Every recommendation explicitly cites an observed signal or risk category and never
    invents external reputation data.
    """
    actions: list[dict[str, Any]] = []
    tier = str(prediction.get("risk_tier") or "LOW").upper()
    decision = str(prediction.get("model_decision") or "legitimate").lower()
    risk_score = float(prediction.get("application_risk_score") or 0.0)
    cal_prob_pct = float(prediction.get("calibrated_probability") or 0.0) * 100.0
    triggered_rules = rule_assessment.get("triggered_signals") or []
    rule_names = [str(r.get("name") or r.get("rule_id")) for r in triggered_rules]

    # 1. Primary triage guidance aligned with decision and calibrated risk tier
    if tier == "CRITICAL" or (decision == "phishing" and risk_score >= 80.0):
        actions.append(
            {
                "priority": "IMMEDIATE",
                "action_id": "DO_NOT_VISIT_OR_ENTER_CREDENTIALS",
                "title": "Do Not Open Link or Submit Credentials",
                "rationale": (
                    f"Classified as phishing ({tier} risk, score {risk_score:.2f}/100, "
                    f"calibrated probability {cal_prob_pct:.2f}%). Block or quarantine this URL "
                    "and navigate only through an independently bookmarked official domain."
                ),
                "triggered_by": [f"risk_tier={tier}", f"decision={decision}"],
            }
        )
    elif tier == "HIGH" or decision == "phishing":
        actions.append(
            {
                "priority": "HIGH",
                "action_id": "VERIFY_WITH_SECONDARY_CHANNEL",
                "title": "Withhold Trust & Verify Through Official Channels",
                "rationale": (
                    f"Calibrated probability ({cal_prob_pct:.2f}%) crossed the active decision threshold "
                    f"({tier} risk, score {risk_score:.2f}/100). Confirm authenticity via a trusted phone "
                    "number or official app rather than following this URL."
                ),
                "triggered_by": [f"risk_tier={tier}", f"decision={decision}"],
            }
        )
    elif tier == "MODERATE":
        actions.append(
            {
                "priority": "ADVISORY",
                "action_id": "INSPECT_DOMAIN_CAREFULLY",
                "title": "Inspect Domain Spelling & Context Before Proceeding",
                "rationale": (
                    f"Scored in the {tier} band ({risk_score:.2f}/100) below the phishing decision "
                    "threshold, but exhibits elevated lexical cues or path depth. Verify the exact "
                    "registered domain before signing in."
                ),
                "triggered_by": [f"risk_tier={tier}"],
            }
        )
    else:
        actions.append(
            {
                "priority": "SAFE PRACTICE",
                "action_id": "STANDARD_HYGIENE",
                "title": "No High-Risk Phishing Pattern Detected — Maintain Standard Hygiene",
                "rationale": (
                    f"Classified as legitimate ({tier} risk, score {risk_score:.2f}/100, "
                    f"calibrated probability {cal_prob_pct:.2f}%). Lexical analysis does not inspect "
                    "live page content or TLS certificates, so still verify HTTPS lock and sender context."
                ),
                "triggered_by": [f"risk_tier={tier}", f"decision={decision}"],
            }
        )

    # 2. Specific signal-driven mitigations
    if int(features.get("has_https", 1)) == 0:
        actions.append(
            {
                "priority": "HIGH",
                "action_id": "AVOID_HTTP_CREDENTIALS",
                "title": "Never Submit Sensitive Data Over Unencrypted HTTP",
                "rationale": (
                    "This URL uses plain http:// rather than https://, leaving credentials or form "
                    "submissions vulnerable to interception and strongly correlating with phishing infrastructure."
                ),
                "triggered_by": ["has_https=0"],
            }
        )

    if int(features.get("has_ip_address", 0)) == 1:
        actions.append(
            {
                "priority": "HIGH",
                "action_id": "RAW_IP_HOST_ALERT",
                "title": "Reject Credential Prompts Hosted on Raw IP Addresses",
                "rationale": (
                    "Reputable consumer services serve login and payment pages via registered domain names "
                    "rather than raw IPv4/IPv6 literals."
                ),
                "triggered_by": ["has_ip_address=1"],
            }
        )

    if int(features.get("has_punycode", 0)) == 1:
        actions.append(
            {
                "priority": "HIGH",
                "action_id": "HOMOGRAPH_INSPECTION",
                "title": "Check for Internationalized Domain Homograph Spoofing",
                "rationale": (
                    "The hostname contains Punycode (xn--) encoding, which attackers occasionally abuse to "
                    "mimic trusted brand characters visually."
                ),
                "triggered_by": ["has_punycode=1"],
            }
        )

    if int(features.get("has_brand_impersonation", 0)) == 1 or float(features.get("max_brand_similarity", 0.0)) >= 0.75:
        actions.append(
            {
                "priority": "HIGH",
                "action_id": "BRAND_IMPERSONATION_CHECK",
                "title": "Cross-Check Official Brand Domain Ownership",
                "rationale": (
                    "Lexical similarity or brand tokens suggest potential impersonation. Type the official "
                    "organization domain manually or use a password manager to confirm domain matching."
                ),
                "triggered_by": ["brand_similarity_or_impersonation"],
            }
        )

    if int(features.get("is_url_shortener", 0)) == 1 or int(features.get("has_redirect_param", 0)) == 1:
        actions.append(
            {
                "priority": "ADVISORY",
                "action_id": "EXPAND_REDIRECT_DESTINATION",
                "title": "Inspect Final Destination Safely Without Direct Browsing",
                "rationale": (
                    "Shortened URLs and nested redirect query parameters conceal the true landing host until "
                    "a client follows the link."
                ),
                "triggered_by": [
                    k
                    for k, cond in (
                        ("is_url_shortener=1", int(features.get("is_url_shortener", 0)) == 1),
                        ("has_redirect_param=1", int(features.get("has_redirect_param", 0)) == 1),
                    )
                    if cond
                ],
            }
        )

    if int(features.get("login_keyword_count", 0)) > 0 or int(features.get("payment_keyword_count", 0)) > 0:
        actions.append(
            {
                "priority": "ADVISORY",
                "action_id": "MFA_AND_PASSWORD_HYGIENE",
                "title": "Protect Accounts With Hardware/App MFA & Password Manager Verification",
                "rationale": (
                    "Login or payment-themed URL tokens were observed. Rely on autofill domain-binding and "
                    "phishing-resistant MFA if you expected this workflow."
                ),
                "triggered_by": [
                    k
                    for k, cond in (
                        ("login_keyword_count>0", int(features.get("login_keyword_count", 0)) > 0),
                        ("payment_keyword_count>0", int(features.get("payment_keyword_count", 0)) > 0),
                    )
                    if cond
                ],
            }
        )

    if validation.get("suspicious_flags") or rule_names:
        if len(actions) < 3:
            actions.append(
                {
                    "priority": "ADVISORY",
                    "action_id": "REVIEW_OFFLINE_SIGNALS",
                    "title": "Review Triggered Heuristic & Structural Evidence Below",
                    "rationale": (
                        "Deterministic heuristics and URL structure checks flagged concrete lexical markers. "
                        "Evaluate them alongside the SHAP model attributions in your incident notes."
                    ),
                    "triggered_by": rule_names[:4] or list(validation.get("suspicious_flags") or []),
                }
            )

    return actions
