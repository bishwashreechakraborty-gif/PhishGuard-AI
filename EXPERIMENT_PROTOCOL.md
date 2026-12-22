# PHISHGUARD AI – Experimental Protocol & Data Leakage Prevention

**Protocol Version:** `1.0.0`  
**Split Configuration:** [split_config.yaml](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/research/experiments/split_config.yaml)  
**Split Generator:** [create_splits.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/scripts/create_splits.py)  
**Verification Report:** [split_verification_uci_phiusiil.json](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/research/experiments/split_verification_uci_phiusiil.json)

---

## 1. Dataset Versions, Ratios & Random Seeds

- **Primary Dataset:** UCI PhiUSIIL Phishing URL Dataset (`UCI-967-v1`, raw SHA-256 `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`, `CC BY 4.0`).
- **Cleaned Modeling Input:** `data/cleaned/uci_phiusiil/cleaned_urls.csv` (`234,569` valid, URL-deduplicated, label-consistent rows).
- **Feature Schema:** `FEATURE_SCHEMA_V3` (`v3.0.0`, 40 offline lexical features).
- **Random Seed:** `42` (fixed across all shuffling, splitting, cross-validation, and model training).
- **Split Ratios:**
  - **Stratified Random Baseline:** `70%` Train / `15%` Validation / `15%` Test (`StratifiedShuffleSplit`).
  - **Domain-Grouped Primary Split:** 7-fold `StratifiedGroupKFold` grouped by `domain` (`5` folds Train ≈ `71.4%`, `1` fold Validation ≈ `14.3%`, `1` fold Test ≈ `14.3%`).
  - **Cross-Validation:** 5-fold `StratifiedGroupKFold` grouped by `domain`, executed **exclusively inside the Train split** (`val` and `test` never enter CV folds).
  - **Temporal Split:** Implemented in `scripts/create_splits.py` for datasets with verified timestamps (`70%` earliest -> Train, next `15%` -> Validation, latest `15%` -> Test). Disabled for `uci_phiusiil` because no collection timestamp column exists.

---

## 2. Random Evaluation vs. Unseen-Domain Evaluation

Understanding this difference is critical for scientific validity in phishing detection:

- **Stratified Random Evaluation (`stratified_random_baseline`):**
  - Randomly distributes individual URLs across Train, Validation, and Test while keeping class proportions equal.
  - **Hidden Flaw (Domain Leakage):** Many domains appear multiple times in phishing datasets (e.g., `ipfs.io` appears `1,197` times and `docs.google.com` appears `526` times in PhiUSIIL). A random split places URLs from the *same domain* in both Train and Test. Models can memorize domain-specific patterns (length, subdomain style, brand tokens, hosting path structure) and achieve artificially high test scores that do not reflect real-world performance.
- **Unseen-Domain Evaluation (`domain_grouped_primary`):**
  - Groups all URLs sharing the same normalized `domain` together (`StratifiedGroupKFold(groups=domain)`), forcing every domain in Validation and Test to be **100% unseen during training**.
  - This directly tests whether the model learned **generalizable lexical phishing patterns** rather than memorizing specific hostnames. Differences between Random and Unseen-Domain scores will be reported honestly in `Experiment E`.

---

## 3. Leakage Prevention Controls (All 4 Vectors)

| Leakage Type | Prevention Mechanism Enforced |
| :--- | :--- |
| **Duplicate URL Leakage** | Normalize URLs via `URLValidationService`, drop conflicting-label URLs, deduplicate `normalized_url`, and verify `0` URL overlap across all split pairs. |
| **Domain Leakage** | Exclude cross-class conflicting domains (`53` domains), split using `StratifiedGroupKFold` on `domain`, and verify `0` domain overlap across `train`/`val`/`test` and across all 5 inner CV folds. |
| **Feature Leakage** | Strictly prohibit precomputed PhiUSIIL webpage/DOM attributes (`LineOfCode`, `Title`, `URLTitleMatchScore`, `NoOfImage`, `TLDLegitimateProb`, etc.) unavailable during offline inference. |
| **Preprocessing & Tuning Leakage** | Fit `FeaturePreprocessor` (`VarianceThreshold` + `StandardScaler`) and any feature selection **strictly inside `X_train`** (or inside each CV training fold). Never oversample before splitting. Keep `test` completely untouched until final evaluation of locked models. |

---

## 4. Mandatory Experiment Record Fields

Every experiment stored under `research/experiments/` must record:

1. Experiment ID & ISO-8601 timestamp
2. Dataset name, version, source URL, license, and SHA-256 checksum
3. Split strategy (`domain_grouped`, `stratified_random`, `temporal`, or `cross_dataset`), ratios, and random seed (`42`)
4. Feature schema version (`3.0.0`) & preprocessing artifact configuration
5. Model architecture & hyperparameters (tuned strictly on `train` CV / `val`, never `test`)
6. Complete evaluation metrics: Accuracy, Precision, Recall, Specificity, F1, Macro F1, ROC-AUC, PR-AUC, Matthews Correlation Coefficient (MCC), Confusion Matrix, FPR, FNR, and Brier Score
7. Local model artifact path and SHA-256 checksum

---

## 5. Empirical Split Verification (`uci_phiusiil`, `n = 234,569`)

Measured via [create_splits.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/scripts/create_splits.py) and recorded in [split_verification_uci_phiusiil.json](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/research/experiments/split_verification_uci_phiusiil.json):

| Protocol | Train Rows | Val Rows | Test Rows | Train–Val Domain Overlap | Train–Test Domain Overlap | Val–Test Domain Overlap |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Stratified Random Baseline (`70/15/15`)** | `164,198` | `35,185` | `35,186` | **`1,364` (Leaked)** | **`1,363` (Leaked)** | **`489` (Leaked)** |
| **Domain-Grouped Primary (`7-fold StratifiedGroupKFold`)** | `167,549` | `33,510` | `33,510` | **`0`** | **`0`** | **`0`** |

- **Train-Only 5-Fold CV (`domain_grouped` Train split):** Fold validation sizes `33,509–33,510`, maximum fold domain overlap = **`0`**.
- **Temporal Split:** `skipped_no_timestamp_column` (UCI PhiUSIIL provides no URL collection timestamp).

---

## 6. Protocol Limitations

- **Absence of Timestamps in UCI PhiUSIIL:** Because PhiUSIIL provides no URL collection timestamp, temporal concept-drift evaluation (`Experiment F`) requires a timestamped supplementary source or cannot be claimed on PhiUSIIL alone.
- **PhiUSIIL Benign URL Bias:** Benign URLs in PhiUSIIL have `max = 58` characters and `100%` HTTPS. Even under domain-grouped splitting, within-dataset accuracy may remain optimistic compared to real-world traffic—making cross-dataset benchmarking (`Experiment G`) essential.
