# PHISHGUARD AI – Independent URL Feature Engineering Report

**Schema Version:** `3.0.0` (`FEATURE_SCHEMA_V3`, `40` deterministic offline features)  
**Canonical Implementation:** [app/ml/feature_extractor.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/app/ml/feature_extractor.py) (re-exported cleanly at [feature_extractor.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/feature_extractor.py))  
**Feature Dictionary:** [FEATURE_DICTIONARY.md](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/FEATURE_DICTIONARY.md)  
**Training-Split Feature Summary:** [feature_summary_uci_phiusiil.json](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/research/results/feature_engineering/feature_summary_uci_phiusiil.json)

---

## 1. Methodology & Parity Principles

1. **Zero Reliance on Precomputed Dataset Features:**
   - Although UCI PhiUSIIL includes 50+ precomputed columns (including `LineOfCode`, `Title`, `URLTitleMatchScore`, `NoOfImage`, `TLDLegitimateProb`), many require fetching live webpages or rely on dataset-specific lookup tables that do not exist in PHISHGUARD AI's offline scanner.
   - All 40 features in `FEATURE_SCHEMA_V3` are computed independently and deterministically from the raw URL string alone without DNS queries or HTTP requests.
2. **Guaranteed Training / Inference Parity:**
   - Both [scripts/extract_features.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/scripts/extract_features.py) (offline dataset matrix generation) and [app/routes/api_routes.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/app/routes/api_routes.py) (live Flask API) invoke the exact same `LexicalFeatureExtractor` class (`FEATURE_SCHEMA_V3`).
   - Root [feature_extractor.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/feature_extractor.py) re-exports `app.ml.feature_extractor` without duplicating logic.
3. **Leakage-Free Analysis:**
   - Feature matrices were extracted across `train.csv` (`167,549`), `val.csv` (`33,510`), and `test.csv` (`33,510`) into `data/cleaned/uci_phiusiil/{train,val,test}_features.csv`.
   - All summary statistics, correlations, and visualizations were computed **strictly on the `train` split only**, keeping `val` and `test` untouched.

---

## 2. Feature Group Architecture (40 Features)

| Group | Count | Features |
| :--- | :---: | :--- |
| Structural, Length & Protocol | `14` | `url_length`, `domain_length`, `num_subdomains`, `num_query_params`, `has_ip_address`, `has_at_symbol`, `has_https`, `has_suspicious_port`, `path_length`, `has_excessive_subdomains`, `has_double_slash_in_path`, `has_unusual_structure`, `domain_to_url_ratio`, `query_length` |
| Character Counts & Distribution | `11` | `num_dots`, `num_hyphens`, `num_underscores`, `num_digits`, `num_special_chars`, `num_slashes`, `digit_ratio`, `letter_ratio`, `special_char_ratio`, `uppercase_ratio`, `domain_digit_ratio` |
| Information-Theoretic Entropy | `3` | `domain_entropy`, `hostname_entropy`, `url_entropy` |
| Lexical Keywords & Threat Indicators | `12` | `suspicious_keyword_count`, `login_keyword_count`, `payment_keyword_count`, `is_url_shortener`, `has_punycode`, `has_suspicious_tld`, `has_redirect_param`, `encoded_char_count`, `has_hex_encoding`, `has_suspicious_file_ext`, `has_brand_impersonation`, `max_brand_similarity` |

---

## 3. Empirical Findings on UCI PhiUSIIL Training Split (`n = 167,549`)

### Top Features by Absolute Pearson Correlation with Phishing Label (`1 = phishing`)

| Feature | Train Mean | Phishing Mean | Benign Mean | Pearson `r` |
| :--- | :---: | :---: | :---: | :---: |
| `has_https` | `0.7795` | `0.4817` | `1.0000` | `-0.6182` |
| `num_slashes` | `2.4218` | `2.9918` | `2.0000` | `+0.4877` |
| `digit_ratio` | `0.0283` | `0.0637` | `0.0020` | `+0.4328` |
| `url_entropy` | `3.9587` | `4.1012` | `3.8532` | `+0.3931` |
| `letter_ratio` | `0.7773` | `0.7465` | `0.8001` | `-0.3547` |
| `domain_digit_ratio` | `0.0306` | `0.0679` | `0.0031` | `+0.3545` |
| `num_hyphens` | `0.3446` | `0.6989` | `0.0824` | `+0.3128` |
| `path_length` | `3.3979` | `7.9886` | `0.0000` | `+0.3016` |
| `hostname_entropy` | `3.4773` | `3.6133` | `3.3765` | `+0.2957` |
| `domain_length` | `21.5160` | `24.5927` | `19.2387` | `+0.2922` |
| `url_length` | `34.9220` | `45.3020` | `27.2387` | `+0.2872` |
| `has_suspicious_tld` | `0.0535` | `0.1244` | `0.0010` | `+0.2713` |
| `special_char_ratio` | `0.0355` | `0.0323` | `0.0378` | `-0.2571` |
| `has_unusual_structure` | `0.0694` | `0.1450` | `0.0134` | `+0.2559` |
| `max_brand_similarity` | `0.3130` | `0.3335` | `0.2979` | `+0.1573` |

### Critical Negative & Bias Observations (Important for Research Rigor)

1. **Zero-Variance Features in PhiUSIIL:**
   - `uppercase_ratio` (`train_mean = 0.0`, `std = 0.0`): Raw `URL` strings in PhiUSIIL appear pre-lowercased by the original dataset authors.
   - `has_suspicious_file_ext` (`train_mean = 0.0`, `std = 0.0`): No executable/archive URLs appear in PhiUSIIL's URLs. Both features are retained in `v3.0.0` for cross-dataset generalization (e.g., Kaggle Malicious URLs) and real-world live inputs.
2. **Root-URL Benign Collection Artifact:**
   - In PhiUSIIL's `train` split, `benign_mean == 0.0` for `path_length`, `query_length`, `num_query_params`, and `num_underscores`, and `benign_mean == 1.0` for `has_https`. This proves that a naive classifier could memorize *"any URL with a path or non-HTTPS is phishing"* on PhiUSIIL—reinforcing the necessity of **feature ablation (`Experiment B`)** and **cross-dataset testing (`Experiment G`)**.

---

## 4. Generated Visualizations (`research/results/feature_engineering/`)

- `01_feature_correlations_train.png` — Top 15 offline lexical features by Pearson correlation on `train`.
- `02_character_distribution_train.png` — Character distribution ratio comparison (`letter_ratio`, `digit_ratio`, `special_char_ratio`, `uppercase_ratio`) on `train`.
