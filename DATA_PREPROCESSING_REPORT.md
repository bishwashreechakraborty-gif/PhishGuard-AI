# PHISHGUARD AI – Data Preprocessing & EDA Report

**Dataset Evaluated:** UCI PhiUSIIL Phishing URL Dataset (`uci_phiusiil`, ID `967`)  
**Source SHA-256:** `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`  
**EDA Summary:** [eda_summary_uci_phiusiil.json](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/research/results/dataset_analysis/eda_summary_uci_phiusiil.json)  
**Preprocessing Summary:** [preprocessing_summary_uci_phiusiil.json](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/research/results/dataset_analysis/preprocessing_summary_uci_phiusiil.json)

---

## 1. Exploratory Data Analysis Summary (12-Point Audit)

1. **Dataset Shape:** `235,795` rows × `56` columns (`166.17 MB` in memory).
2. **Column Analysis:**
   - `5` string/metadata columns: `FILENAME`, `URL`, `Domain`, `TLD`, `Title`.
   - `51` numeric columns (`label` + `50` precomputed URL/HTML/DOM attributes).
   - **Isolation Decision:** All precomputed webpage/HTML columns (`LineOfCode`, `Title`, `URLTitleMatchScore`, `NoOfImage`, etc.) are excluded from PHISHGUARD AI's live model inputs because they require visiting target websites.
3. **Label Distribution & Class Imbalance:**
   - Raw convention: `0 = phishing` (`100,945` rows, `42.81%`), `1 = legitimate` (`134,850` rows, `57.19%`).
   - Standardized convention: `1 = phishing`, `0 = benign`.
   - Minority-to-majority ratio: `0.7486` (moderately balanced; **no oversampling is applied**, and no resampling ever occurs before splitting).
4. **Missing-Value Analysis:**
   - True empty strings: `0` across all `56` columns.
   - `NA`-like string tokens: `TLD` (`19` tokens — note Namibia's `.na` ccTLD requires `keep_default_na=False` in Pandas so `.na` is not corrupted into `NaN`), `Title` (`5` tokens, unused offline). `URL` and `label` have **`0` missing values**.
5. **Duplicate Detection:**
   - Exact duplicate raw rows: `0`.
   - Duplicate raw `URL` strings: `425`.
   - Duplicate normalized URLs (after lowercase host + default-port stripping): `1,107`.
6. **URL Normalization & Validation (`URLValidationService`):**
   - Valid `http`/`https` URLs: `235,787` (`99.997%`).
   - Malformed / unsupported URLs: `8` (all `8` rejected for `url_too_long` exceeding `2,048` characters, up to `6,097` characters).
7. **Domain Extraction:**
   - `235,179` domain hosts and `608` IPv4 hosts (`0` IPv6 hosts).
   - `220,073` unique normalized domains (`214,545` single-URL domains; `5,528` multi-URL domains).
8. **Label Consistency Checks:**
   - Invalid label values outside `{0, 1}`: `0`.
   - Normalized URLs appearing with conflicting labels (`0` and `1`): **`1`** (`2` rows dropped rather than guessing a label).
9. **Suspicious & Malformed URL Structure Analysis:**
   - In the raw dataset: `ip_address_host` (`608` phishing vs `0` benign), `unusually_long_url` (`5,004` phishing vs `0` benign), `percent_encoding` (`881` phishing vs `0` benign), `double_slash_in_path` (`417` phishing vs `0` benign), `punycode_domain` (`151` phishing vs `0` benign), `excessive_hyphens_in_domain` (`5,401` phishing vs `134` benign), `excessive_subdomains` (`5,298` phishing vs `1,751` benign).
10. **Duplicate-Domain & Hosting Concentration Analysis:**
    - Top repeated domains include shared hosting/gateway hosts: `ipfs.io` (`1,197`), `docs.google.com` (`526`), `mail.deliverylifesupport.com` (`370`), `cloudflare-ipfs.com` (`359`), `storageapi.fleek.co` (`318`), `gateway.pinata.cloud` (`275`), `gateway.ipfs.io` (`249`), `ipfs.litnet.work` (`223`), `cf-ipfs.com` (`190`), `s3.amazonaws.com` (`182`).
    - Cross-class overlapping domains (appearing in both phishing and benign classes): **`54`** in raw data (`53` after URL deduplication/conflict removal).
11. **Multi-Source Overlap Analysis:**
    - Local raw check found only `uci_phiusiil`; multi-source overlap against `kaggle_malicious_urls` remains pending Kaggle download (`compute_cross_dataset_overlap()` is ready and unit-tested).

---

## 2. Identified Data Leakage & Dataset Bias Risks

1. **Severe Benign URL Length & Path Bias:**
   - **Benign URLs:** `min=16`, `median=27.0`, `mean=27.23`, `p95=36.0`, **`max=58` characters**.
   - **Phishing URLs:** `min=14`, `median=34.0`, `mean=46.24`, `p95=99.0`, `max=6,097` characters.
   - **Implication:** Benign URLs in PhiUSIIL appear heavily concentrated on short/root homepages (`<= 58` chars), while deep paths, query parameters, percent-encoding, and lengths `> 58` appear almost exclusively in phishing URLs. Consequently, **high accuracy on PhiUSIIL alone will overestimate real-world precision on deep legitimate URLs**—making independent cross-dataset testing (`Experiment G` on Kaggle Malicious URLs) essential.
2. **Domain & Shared-Hosting Leakage Risk:**
   - Without domain-grouped splitting, `5,528` multi-URL domains (and `1,197` `ipfs.io` links) would leak across train and test sets.

---

## 3. Reproducible Preprocessing Pipeline Decisions

Implemented in [preprocess_dataset.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/scripts/preprocess_dataset.py) (with raw files untouched in `data/raw/` and outputs written to `data/cleaned/uci_phiusiil/`):

| Step | Decision | Rows Affected | Rationale |
| :--- | :--- | :--- | :--- |
| 1. Label Standardization | Map raw `0 -> 1` (phishing), `1 -> 0` (benign); drop invalid labels | `0` dropped | Aligns with standard ML/security convention (`1 = positive phishing class`). |
| 2. Offline URL Validation & Normalization | Validate via `URLValidationService`, drop malformed (`>2048` chars) | `8` dropped | Ensures every modeling URL matches production inference constraints. |
| 3. Conflicting-Label URL Removal | Drop any `normalized_url` appearing in both classes | `2` rows (`1` URL) | Never guess or fabricate labels on contradictory samples. |
| 4. Normalized URL Deduplication | Keep first occurrence per `normalized_url` | `1,106` dropped | Prevents duplicate URL memorization across rows. |
| 5. Cross-Class Domain Isolation | Remove domains appearing in both classes (`53` domains) | `110` rows dropped | Prevents domain-level label contradiction in domain-grouped splits. |
| 6. Domain-Grouped Stratified Split | 7-fold `StratifiedGroupKFold` grouped by `domain` (5 train / 1 val / 1 test) | `234,569` cleaned total | Guarantees **0 domain overlap** and **0 URL overlap** across splits; no oversampling applied. |

### Final Split Summary & Leakage Verification

- **Train (`train.csv`):** `167,549` rows (`157,174` unique domains, `71,267` phishing = `42.54%`, `96,282` benign)
- **Validation (`val.csv`):** `33,510` rows (`31,434` unique domains, `14,253` phishing = `42.53%`, `19,257` benign)
- **Test (`test.csv`):** `33,510` rows (`31,411` unique domains, `14,253` phishing = `42.53%`, `19,257` benign)
- **Leakage Checks:** `train_val_domain_overlap = 0`, `train_test_domain_overlap = 0`, `val_test_domain_overlap = 0`, `train_val_url_overlap = 0`, `train_test_url_overlap = 0`, `val_test_url_overlap = 0`.

---

## 4. Generated Visualizations (`research/results/dataset_analysis/`)

- `01_class_distribution.png` — Standardized Benign vs. Phishing class balance
- `02_url_length_by_class.png` — URL character length density comparison showing benign `<= 58` cap
- `03_top_domains_concentration.png` — Top 12 most frequent domains (IPFS / Google Docs / AWS concentration)
- `04_data_quality_and_leakage_audit.png` — Duplicate, malformed, conflicting-label, and cross-class domain counts
- `05_offline_structural_signals_by_class.png` — Structural indicator prevalence by class
