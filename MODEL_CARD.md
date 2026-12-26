# PHISHGUARD AI – Model Card

> **Status:** Active Verified Local Production Candidate (`1.0.0-xgb-platt`), evaluated once after locking hyperparameters, calibration, and thresholds on the held-out domain-grouped test split.

## 1. Model Identity & Registry

- **Model Name:** `PhishGuard-AI XGBoost Lexical Classifier`
- **Model Version:** `1.0.0-xgb-platt`
- **Algorithm / Architecture:** Gradient Boosted Decision Trees (`XGBClassifier`, `tree_method="hist"`, `xgboost 2.1.4`) + post-hoc `Platt sigmoid` probability calibration (`scikit-learn 1.10.0`)
- **Registry Location:** [ml/model_metadata.json](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/ml/model_metadata.json) (managed by [ml/model_registry.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/ml/model_registry.py))
- **Creation Date (UTC):** `2026-12-26T08:53:04.266169+00:00`
- **Feature Schema Version:** `3.0.0` (`FEATURE_SCHEMA_V3`, 40 ordered offline lexical features; 38 active after train-only zero-variance filtering)
- **Calibrated Artifact Path & SHA-256:** `models/calibrated/xgboost_calibrated.joblib` (`41e7ed5887589866ae2a5e3cdea9a66b3411eee4014748b799d32a251d35cfbd`)
- **Raw Artifact Path & SHA-256:** `models/trained/xgboost.joblib` (`558c80eccadba8029fe075d40b5b9aa08effcc20547dab098064e7fd757c6b57`)

---

## 2. Intended Use & Constraints

- **Intended Use:** Strictly offline lexical classification, calibrated phishing probability estimation, documented risk scoring (`0–100`), and local SHAP attribution of submitted HTTP/HTTPS URLs within PHISHGUARD AI ([ml/predict.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/ml/predict.py)).
- **Out-of-Scope Uses:** Automated network crawling or fetching of submitted URLs, external/hosted AI inference APIs, claiming general web-wide accuracy without re-training on benign sub-page URLs, or automated blocking decisions without analyst/system oversight.
- **Missing-Model Behavior:** Never returns placeholder or random scores; raises `LocalModelUnavailableError` with exact local training instructions if registry entries or artifacts are missing or fail SHA-256 verification.

---

## 3. Training Data & Leakage Controls

- **Dataset:** UCI PhiUSIIL Phishing URL Dataset (`UCI-967-v1`, `CC BY 4.0`, cleaned & domain-grouped `uci_phiusiil_v1_cleaned`).
- **Precomputed Webpage Features Excluded:** All DOM, HTML, JavaScript, and title-match columns from UCI PhiUSIIL were excluded; only raw URL strings and standardized labels (`1 = phishing`, `0 = legitimate`) were used.
- **Split Protocol (7-Fold `StratifiedGroupKFold` by `domain`, Seed `42`):**
  - `train_features.csv`: `167,549` rows (`157,174` unique domains, `42.54%` phishing) — used for 5-fold inner CV & model fitting.
  - `val_features.csv`: `33,510` rows (`31,434` unique domains, `42.53%` phishing) — used for model comparison, Platt calibration cross-fitting, and threshold optimization.
  - `test_features.csv`: `33,510` rows (`31,411` unique domains; **`0` domain overlap with train or validation**) — kept untouched until locked Day 15 final evaluation.
- **Training Configuration:** `n_estimators=250`, `learning_rate=0.06`, `max_depth=6`, `subsample=0.85`, `colsample_bytree=0.85`; train-only `FeaturePreprocessor` (`VarianceThreshold(0.0)` + `StandardScaler()`, dropping `has_suspicious_file_ext` and `uppercase_ratio` due to zero variance on pre-lowercased training URLs).

---

## 4. Evaluation, Calibration & Held-Out Test Metrics

Evaluation was run once on `test_features.csv` (`33,510` rows: `19,257` legitimate, `14,253` phishing) after locking the model, calibrator, and operating thresholds (`0` test tuning).

| Evaluation Split & Policy | Threshold $\tau$ | Accuracy | Precision | Recall | Specificity | Macro F1 | ROC-AUC | PR-AUC | MCC | FPR | FNR | Brier |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **5-Fold Train CV Mean** | `0.50` | 0.99740 | 0.99955 | 0.99433 | 0.99967 | 0.99734 | 0.99859 | 0.99891 | 0.99468 | 0.033% | 0.567% | 0.00236 |
| **Validation (Balanced)** | `0.39` | 0.99722 | 0.99901 | 0.99446 | 0.99927 | 0.99716 | 0.99840 | 0.99876 | 0.99433 | 0.073% | 0.554% | 0.00256 |
| **Validation (Security)** | `0.22` | 0.99699 | 0.99789 | 0.99502 | 0.99844 | 0.99692 | 0.99840 | 0.99876 | 0.99384 | 0.156% | 0.498% | 0.00256 |
| **Held-Out Test (Balanced)** | **`0.39`** | **0.99764** | **0.99873** | **0.99572** | **0.99907** | **0.99759** | **0.99859** | **0.99893** | **0.99518** | **0.093%** | **0.428%** | **0.00211** |
| **Held-Out Test (Default)** | `0.50` | 0.99773 | 0.99915 | 0.99551 | 0.99938 | 0.99768 | 0.99859 | 0.99893 | 0.99536 | 0.062% | 0.449% | 0.00211 |
| **Held-Out Test (Security)** | `0.22` | 0.99725 | 0.99761 | **0.99593** | 0.99823 | 0.99719 | 0.99859 | 0.99893 | 0.99438 | 0.177% | **0.407%** | 0.00211 |

- **Held-Out Test Confusion Matrices:**
  - Balanced (`tau = 0.39`): `TN = 19,239`, `FP = 18`, `FN = 61`, `TP = 14,192`
  - High-Recall Security (`tau = 0.22`): `TN = 19,223`, `FP = 34`, `FN = 58`, `TP = 14,195`
- **Calibration Summary:** `Platt sigmoid` calibration improved validation Brier (`0.002565 -> 0.002558`) and ECE (`0.000451 -> 0.000428`), and achieved Brier `0.002110` on held-out test data.
- **Score Separation Formula:** `application_risk_score` maps `0.0 -> 0`, `tau -> 50.0` (boundary between `MODERATE` and `HIGH`), and `1.0 -> 100.0` (`CRITICAL >= 80`), kept distinct from raw margins and calibrated probabilities.

---

## 5. Known Limitations, Bias & Realistic URL Testing Findings

Real-world spot-testing in [final_test_evaluation.json](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/research/results/final_test_evaluation.json) exposed two vital limitations that must be disclosed transparently:

1. **UCI PhiUSIIL Benign Homepage Distribution Bias (Critical False-Positive Risk on Benign Sub-Pages):**
   - Clean root homepages predict accurately as `legitimate`: `https://www.wikipedia.org` (`CalProb = 0.000636`, `Risk = 0.08 LOW`) and `https://www.python.org` (`CalProb = 0.001229`, `Risk = 0.16 LOW`).
   - However, because `train` benign URLs in UCI PhiUSIIL are almost exclusively homepage URLs (`path_length = 0`, `num_slashes = 2`), legitimate URLs with deep paths — such as `https://www.wikipedia.org/wiki/Phishing` (`CalProb = 0.9998`, SHAP `num_slashes=+7.73`) and `https://github.com/login` (`CalProb = 0.99997`, `num_slashes=+4.59`) — are **misclassified as `phishing`**. Future training MUST incorporate balanced legitimate inner-page/deep-path URLs (e.g., Kaggle Malicious URLs / Tranco inner URLs) before real-world browser deployment.
2. **Training/Inference Raw-URL Whitespace vs. Trailing-Slash Normalization:**
   - Training matrices (`scripts/extract_features.py`) extracted features from trimmed `raw_url` without appending a trailing `/`. Passing `URLValidationService.normalized_url` directly into `LexicalFeatureExtractor` added a trailing `/` to root domains (`num_slashes: 2 -> 3`), flipping benign homepages into false positives; `ml/predict.py` enforces extracting on validated `raw_url` to guarantee exact 40-feature parity.
3. **Clean Compromised HTTPS Root Domains Blind Spot:** Offline lexical features alone cannot flag compromised HTTPS root URLs lacking path/TLD anomalies (e.g., Day 14 validation FN case `https://www.gtn.cl`).
4. **Pending External & Adversarial Verification:** Cross-dataset testing against Kaggle `malicious_phish.csv` and adversarial URL perturbation stress testing remain pending future research stages.
