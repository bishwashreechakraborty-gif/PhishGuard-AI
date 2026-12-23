# PHISHGUARD AI – Research Log

## Research Objective

Develop a scientifically rigorous, reproducible, explainable phishing URL detection study grounded in locally trained machine learning models, leakage-free evaluation protocols, probability calibration, adversarial perturbation analysis, and SHAP-based interpretability.

## Initial Research Direction

- **Primary Focus:** Purely lexical and structural URL features extractable offline without visiting target websites.
- **Evaluation Rigor:** Evaluate not only standard stratified splits, but also domain-grouped, temporal (where timestamps exist), and cross-dataset generalization.
- **Interpretability & Calibration:** Clearly separate raw model scores, calibrated phishing probabilities, binary threshold decisions, and application risk scores.

## Planned Dataset Investigation

- `TODO`: Audit candidate public datasets (e.g., UCI PhiUSIIL Phishing URL Dataset, UCI Phishing Websites Dataset, vetted Kaggle phishing URL datasets) for license, provenance, label definitions, duplicates, missing values, and domain leakage.

## Planned Experimental Methodology

- `TODO`: Baseline-to-ensemble model progression (Logistic Regression, Decision Tree, Random Forest, Extra Trees, SVM, Gradient Boosting, XGBoost).
- `TODO`: Planned research experiments A–L (feature group comparison, ablation, hyperparameter sensitivity, domain-grouped, temporal, cross-dataset, calibration, thresholding, adversarial perturbations, SHAP explainability, importance stability).

## Decisions Still Pending

- `TODO`: Final primary and cross-dataset benchmark selection.
- `TODO`: Exact lexical feature set v1.0 specification in `FEATURE_DICTIONARY.md`.
- `TODO`: Target false-positive vs. recall operating thresholds.

## Chronological Log

### Initialization Phase (2026-12-17)
- Created `research/` workspace structure (`datasets/`, `dataset_documentation/`, `notebooks/`, `experiments/`, `results/`, `figures/`, `literature_review/`, `research_questions/`, `methodology/`, `paper_drafts/`, `references/`).
- Initialized documentation templates with `TODO` markers; no datasets downloaded and no experiments conducted yet.

### Day 1 – Project Foundation (2026-12-17)
- Verified `research/` directory structure and template files remain intact.
- Confirmed zero ML training, dataset ingestion, or experimental claims were introduced during Day 1 foundation verification.

### Day 5 – Advanced URL Feature Extraction (Part 1) (2026-12-18)
- Locked `FEATURE_SCHEMA_V1` (`v1.0.0`, 15 deterministic offline lexical features) in `app/ml/feature_extractor.py`.
- Documented definitions, extraction logic, interpretations, and limitations for all 15 features in `FEATURE_DICTIONARY.md` to enforce training/inference parity.

### Day 6 – Advanced Feature Extraction (Part 2) (2026-12-19)
- Extended the offline lexical pipeline to `FEATURE_SCHEMA_V2` (`v2.0.0`, 33 locked features), preserving `FEATURE_SCHEMA_V1` as indices 0–14 and adding domain/hostname/URL entropy, digit ratio, disjoint keyword groups, URL shortener, Punycode, suspicious TLD, redirect, percent/hex encoding, risky file extension, excessive subdomain, brand impersonation, and structural anomaly features.
- Updated `FEATURE_DICTIONARY.md` with limitations for every feature and documented that no single indicator is conclusive evidence of phishing.

### Day 8 – Research Dataset Acquisition & Audit (2026-12-19)
- Investigated UCI PhiUSIIL (ID 967), UCI Phishing Websites (ID 327), Kaggle `sid321axn/malicious-urls-dataset`, and Kaggle `taruntiwarihp/phishing-site-urls` in `DATASET_SOURCES.md`.
- Selected **UCI PhiUSIIL** (`CC BY 4.0`, raw `URL` + `label`) as the Primary Dataset and **Kaggle Malicious URLs** (`CC0`, `phishing` vs `benign`) as the Independent Cross-Dataset Benchmark; excluded **UCI Phishing Websites (ID 327)** from training due to missing raw URLs and non-offline HTML/WHOIS features.
- Downloaded and SHA-256 verified UCI PhiUSIIL (`235,795` rows × `56` cols; `100,945` phishing `label=0`, `134,850` legitimate `label=1`).
- Audited quality & leakage in `research/results/dataset_audit_uci_phiusiil.json`: discovered **`425` duplicate `URL` strings**, **`54` cross-class overlapping domains**, and heavy representation of shared hosting/IPFS domains (`ipfs.io`: `1,197`, `docs.google.com`: `526`), confirming that deduplication and domain-grouped splits are mandatory before training.

### Day 9 – Exploratory Data Analysis & Leakage-Free Preprocessing (2026-12-19)
- Executed full 12-point EDA (`scripts/run_eda.py`) on raw `uci_phiusiil` (`235,795` × `56`) and generated 5 Matplotlib figures under `research/results/dataset_analysis/`.
- **Critical Bias Finding:** Benign URLs in PhiUSIIL have `max=58` characters (`median=27.0`, `p95=36.0`), whereas phishing URLs reach `6,097` characters (`p95=99.0`), and all `881` percent-encoded URLs, `608` IPv4 hosts, and `151` Punycode URLs appear solely in the phishing class. Models trained only on PhiUSIIL will over-rely on URL length/encoding shortcuts unless evaluated against an independent dataset (Kaggle Malicious URLs).
- Built reproducible, leakage-free preprocessing (`scripts/preprocess_dataset.py`): standardized labels (`1=phishing`, `0=benign`), removed `8` overly long malformed URLs, `2` conflicting-label URL rows, `1,106` duplicate normalized URLs, and `110` cross-class domain conflict rows (`53` domains), leaving `234,569` cleaned records split via 7-fold `StratifiedGroupKFold` by `domain` (`167,549` train / `33,510` val / `33,510` test) with **0 domain or URL overlap** and **no oversampling before splitting**.
- Documented every finding and decision in `DATA_PREPROCESSING_REPORT.md` and notebooks `01_dataset_exploration.ipynb` and `02_data_preprocessing.ipynb`.

### Day 10 – Independent URL Feature Engineering (2026-12-22)
- Extended the unified offline feature extraction engine (`app/ml/feature_extractor.py`, re-exported via `feature_extractor.py`) to `FEATURE_SCHEMA_V3` (`v3.0.0`, **40** locked offline features), adding character distribution ratios (`letter_ratio`, `special_char_ratio`, `uppercase_ratio`, `domain_digit_ratio`), `domain_to_url_ratio`, `query_length`, and Levenshtein brand-similarity detection (`max_brand_similarity` with leetspeak normalization and zero penalty for official brand domains).
- Extracted `40`-feature matrices across `train` (`167,549`), `val` (`33,510`), and `test` (`33,510`) splits via `scripts/extract_features.py` without using any precomputed PhiUSIIL HTML/DOM features.
- Analyzed training-split-only statistics (`research/results/feature_engineering/feature_summary_uci_phiusiil.json`): strongest training correlations were `has_https` (`-0.6182`), `num_slashes` (`+0.4877`), `digit_ratio` (`+0.4328`), `url_entropy` (`+0.3931`), and `letter_ratio` (`-0.3547`); honestly noted zero variance on `uppercase_ratio` (pre-lowercased PhiUSIIL URLs) and `has_suspicious_file_ext`, plus `benign_mean=0.0` on `path_length`/`query_length` confirming PhiUSIIL's root-URL benign bias.
- Updated `FEATURE_DICTIONARY.md` with mathematical/logical definitions, usefulness, and limitations for all 40 features, created `FEATURE_ENGINEERING_REPORT.md`, and executed `notebooks/03_feature_engineering.ipynb`.

### Day 11 – Experimental Design & Data Leakage Prevention (2026-12-22)
- Established formal experimental protocol (`EXPERIMENT_PROTOCOL.md`, `research/experiments/split_config.yaml`, `scripts/create_splits.py`) with fixed seed `42`, `70/15/15` baseline ratios, 7-fold `StratifiedGroupKFold` unseen-domain primary splits, 5-fold domain-grouped CV strictly inside `train`, and chronological temporal splitting when reliable timestamps exist (`skipped_no_timestamp_column` for UCI PhiUSIIL).
- Implemented leakage-safe `FeaturePreprocessor` (`app/ml/preprocessing.py`) fitting `VarianceThreshold` and `StandardScaler` exclusively on `X_train` with zero test/validation contamination.
- **Empirical Leakage Measurement (`split_verification_uci_phiusiil.json`):** Verified that a stratified random `70/15/15` split of cleaned `uci_phiusiil` (`234,569` rows) leaks **`1,363` domains into `test`** and **`1,364` domains into `val`**, whereas our domain-grouped primary split and all 5 inner CV folds achieve **`0` domain overlap** and **`0` URL overlap**.
- Verified all 8 leakage-prevention rules via `tests/test_data_leakage.py`.

### Day 12 – Local Machine Learning Model Training & Validation Comparison (2026-12-22)
- Implemented reproducible local training and evaluation pipeline (`ml/train.py`, `ml/evaluate.py`, `ml/experiment_runner.py`) with zero external AI services and zero usage of precomputed dataset webpage columns.
- Trained and tuned all 7 required model families (`logistic_regression`, `decision_tree`, `random_forest`, `extra_trees`, `svm` via calibrated `LinearSVC`, `gradient_boosting`, and `xgboost`) using `StratifiedGroupKFold` (5 folds, grouped by `domain`, seed `42`) strictly inside `train_features.csv` (`167,549` rows), fitting `FeaturePreprocessor` separately inside each CV fold and retaining `38` active features (`has_suspicious_file_ext` and `uppercase_ratio` dropped for zero variance).
- Evaluated tuned models on `val_features.csv` (`33,510` rows, `0` domain overlap with train) while keeping `test_features.csv` completely untouched.
- **Actual Observed Validation Ranking (Composite Multi-Metric Score; never accuracy alone):**
  1. `XGBoost`: MCC `0.9943`, Recall `0.9939`, Specificity `0.9996`, Macro F1 `0.9971`, PR-AUC `0.9988`, Brier `0.00256` (`TP=14,166`, `FN=87`, `FP=7`, `TN=19,250`).
  2. `Gradient Boosting`: MCC `0.9936`, Recall `0.9932`, Specificity `0.9996`, Macro F1 `0.9968`, PR-AUC `0.9985`, Brier `0.00283`.
  3. `Random Forest`: MCC `0.9930`, Recall `0.9928`, Specificity `0.9994`, Macro F1 `0.9965`, PR-AUC `0.9988`, Brier `0.00304`.
  4. `Extra Trees`: MCC `0.9929`, Recall `0.9924`, Specificity `0.9995`, Macro F1 `0.9964`, PR-AUC `0.9988`, Brier `0.00338`.
  5. `Decision Tree`: MCC `0.9928`, Recall `0.9935`, Specificity `0.9986`, Macro F1 `0.9964`, PR-AUC `0.9979`, Brier `0.00312`.
  6. `SVM (LinearSVC + Calibrated)`: MCC `0.9898`, Recall `0.9898`, Specificity `0.9989`, Macro F1 `0.9949`, PR-AUC `0.9984`, Brier `0.00421`.
  7. `Logistic Regression`: MCC `0.9891`, Recall `0.9891`, Specificity `0.9988`, Macro F1 `0.9945`, PR-AUC `0.9984`, Brier `0.00428`.
- Saved all 7 serialized model bundles (`models/trained/*.joblib`), SHA-256 checksummed metadata JSONs (`models/metadata/*_metadata.json`), training logs (`training_log.jsonl`), comparison table/charts (`research/results/model_comparison/`), and `MODEL_TRAINING_REPORT.md`. Noted honestly that high PhiUSIIL validation scores reflect benchmark URL structure bias (`benign path_length mean = 0.0`) and require cross-dataset, adversarial, calibration, and threshold experiments next.
