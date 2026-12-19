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
