# PHISHGUARD AI – MODEL EXPLAINABILITY & CALIBRATION REPORT (DAY 14)

**Experiment Batch ID:** `EXP-DAY14-EXPLAINABILITY-CALIBRATION`  
**Execution Date (UTC):** 2026-12-26  
**Primary Explained Model:** Locally Trained `XGBoost` (`xgboost.joblib`, `Platt`-calibrated on `val_features.csv`)  
**Cross-Model Stability Suite:** `XGBoost`, `Gradient Boosting`, `Decision Tree`, `Random Forest`, `Logistic Regression` (plus calibration across all 7 models including `Extra Trees` and `SVM`)  
**Test Split Status:** **UNTOUCHED** (`data/cleaned/uci_phiusiil/test_features.csv` was never read for calibration, threshold selection, or SHAP explanation).

---

## 1. Separation of Model Score, Calibrated Probability, Decision & Risk Score

Per PhishGuard AI's strict inference architecture ([ml/calibration.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/ml/calibration.py)), four distinct outputs are separated at inference time and must never be conflated:

1. **Raw Model Score (`raw_model_score`):** Unbounded estimator log-odds margin (`XGBClassifier.predict(..., output_margin=True)`, `decision_function`, or logit of tree fraction) alongside the raw uncalibrated `[0, 1]` estimator score. **Not a calibrated probability.**
2. **Calibrated Probability (`calibrated_probability`):** Post-hoc $\hat{P}(\text{phishing} \mid x) \in [0, 1]$ transformed by a calibrator (`platt_sigmoid` or `isotonic`) fitted strictly on domain-grouped validation outputs and verified out-of-fold.
3. **Model Decision (`model_decision`):** Binary verdict (`"phishing"` vs. `"legitimate"`) computed via $\hat{P}(\text{phishing} \mid x) \ge \tau$, where $\tau$ is selected from validation error trade-offs (`0.39` for Balanced Optimal MCC, or `0.22` for High-Recall Security).
4. **Application Risk Score (`application_risk_score`):** Documented 0–100 UI score anchored symmetrically at $\tau \mapsto 50.0$:
   $$R(\hat{p}) = \begin{cases} 50 \cdot \dfrac{\hat{p}}{\tau}, & \hat{p} \le \tau \\[6pt] 50 + 50 \cdot \dfrac{\hat{p} - \tau}{1 - \tau}, & \hat{p} > \tau \end{cases}$$
   mapped cleanly into tiers: **LOW** (`< 25`), **MODERATE** (`25–49.99`), **HIGH** (`50–79.99`), and **CRITICAL** (`>= 80`).

![Separation of Score, Probability, Decision & Risk](research/results/explainability/07_score_vs_prob_vs_risk_mapping.png)

---

## 2. Global SHAP Feature Importance (`XGBoost`, Stratified Val `n = 2,000`)

Exact `shap.TreeExplainer` values computed on a stratified `2,000`-row sample of `val_features.csv` ([global_shap_xgboost.csv](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/research/results/explainability/global_shap_xgboost.csv)):

| Rank | Feature | Mean $\|\text{SHAP}\|$ | SHAP Share | Mean SHAP (Phish) | Mean SHAP (Legit) | XGBoost Gain Share |
| ---: | :--- | ---: | ---: | ---: | ---: | ---: |
| 1 | `has_https` | **3.3704** | **33.11%** | `+4.1453` | `-2.2022` | 26.29% |
| 2 | `num_slashes` | **2.5850** | **25.39%** | `+2.7355` | `-1.9359` | 31.46% |
| 3 | `hostname_entropy` | **0.9177** | **9.01%** | `+0.2404` | `-0.7073` | 0.04% |
| 4 | `domain_entropy` | **0.5990** | **5.88%** | `+0.3954` | `-0.0688` | 0.09% |
| 5 | `path_length` | **0.5839** | **5.74%** | `+0.6973` | `-0.3811` | 36.96% |
| 6 | `num_digits` | 0.2873 | 2.82% | `+0.3969` | `-0.0999` | 1.34% |
| 7 | `url_length` | 0.2744 | 2.70% | `+0.4518` | `-0.0526` | 0.46% |
| 8 | `num_subdomains` | 0.2533 | 2.49% | `+0.3143` | `+0.0472` | 0.34% |
| 9 | `max_brand_similarity` | 0.1934 | 1.90% | `+0.0153` | `-0.0871` | 0.04% |
| 10 | `num_dots` | 0.1868 | 1.83% | `+0.2597` | `+0.0773` | 0.31% |

**Gain vs. SHAP Contrast:** Split gain assigns `path_length` (`36.96%`) top weight and ignores `hostname_entropy` (`0.04%`) and `max_brand_similarity` (`0.04%`). Mean $|\text{SHAP}|$ reveals that `has_https` (`33.11%`), `num_slashes` (`25.39%`), and character/subdomain entropy features (`hostname_entropy` + `domain_entropy` = `14.89%`) explain nearly `74%` of validation prediction margin variance.

![SHAP Global Summary](research/results/explainability/01_shap_global_summary_xgboost.png)

![SHAP vs Gain Comparison](research/results/explainability/02_shap_global_bar_xgboost.png)

---

## 3. Local Prediction Explanations (Top-5, Positive & Negative Contributions)

All local explanations come directly from `shap.TreeExplainer` on `models/calibrated/xgboost_calibrated.joblib` (`base_value = -0.296241`; `base_value + sum(SHAP) == raw_model_score` verified to `<= 1e-5` on every row in [local_explanations_cases.json](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/research/results/explainability/local_explanations_cases.json)):

### Case 1 — True Positive (Phishing Caught, `val_index = 4010`)
- **URL:** `http://zcnjsdemcw.digitalcanaan.club/vnafvra97w/?q=3717065149&id=100`
- **Outputs:** `raw_score = +13.3725`, `uncal_0_1 = 0.999998`, `cal_prob = 0.999999`, `decision = phishing`, `risk = 100.0 (CRITICAL)`
- **Top 5 Influential Features (+Phishing / -Legitimate):**
  1. `has_https = 0` (`+4.1244`, increases risk)
  2. `num_slashes = 4` (`+2.8976`, increases risk)
  3. `has_suspicious_tld = 1` (`+1.0648`, increases risk)
  4. `hostname_entropy = 3.866` (`+1.0096`, increases risk)
  5. `path_length = 12` (`+0.7918`, increases risk)
- **Totals:** `+13.7230` phishing push vs. `-0.0543` legitimate push (`num_hyphens=0`, `has_brand_impersonation=0`, `login_keyword_count=0`).

### Case 2 — True Negative (Legitimate Verified, `val_index = 336`)
- **URL:** `https://www.stb.gov`
- **Outputs:** `raw_score = -8.5830`, `uncal_0_1 = 0.000187`, `cal_prob = 0.000170`, `decision = legitimate`, `risk = 0.02 (LOW)`
- **Top 5 Influential Features:**
  1. `hostname_entropy = 2.845` (`-2.3837`, decreases risk)
  2. `has_https = 1` (`-2.2238`, decreases risk)
  3. `num_slashes = 2` (`-1.9416`, decreases risk)
  4. `max_brand_similarity = 0.0` (`-0.7610`, decreases risk)
  5. `domain_entropy = 2.807` (`+0.7061`, increases risk slightly)
- **Totals:** `+1.0640` phishing push vs. `-9.3508` legitimate push.

### Case 3 — False Positive (Legitimate Flagged as Phishing, `val_index = 28364`)
- **URL:** `https://www.bicicletaselectricas.club` (`true_label = legitimate`)
- **Outputs:** `raw_score = +2.5209`, `uncal_0_1 = 0.925592`, `cal_prob = 0.953734`, `decision = phishing`, `risk = 96.21 (CRITICAL)`
- **Why Flagged (Diagnostic Insight):** HTTPS (`has_https=1`: `-1.5930`) and root path (`num_slashes=2`: `-1.3807`) pulled toward legitimate (`total_negative = -3.8948`), but **`has_suspicious_tld=1` (`.club`: `+4.3024`)** combined with `url_length=37` (`+1.1041`) and `domain_entropy=3.289` (`+0.3817`) drove `total_positive = +6.7119`. This directly explains why overly aggressive static TLD priors generate false alarms on valid businesses using `.club`/`.xyz`.

### Case 4 — False Negative (Phishing Missed, `val_index = 21488`)
- **URL:** `https://www.gtn.cl` (`true_label = phishing`)
- **Outputs:** `raw_score = -7.5009`, `uncal_0_1 = 0.000552`, `cal_prob = 0.000533`, `decision = legitimate`, `risk = 0.07 (LOW)`
- **Why Missed (Negative Finding / Fundamental Lexical Limit):** Because this phishing sample is a compromised or malicious HTTPS root domain (`https://`, `num_slashes=2`, `path_length=0`, ccTLD `.cl`, zero lure tokens), SHAP pushes overwhelmingly toward legitimate (`has_https=1`: `-2.2319`, `hostname_entropy=2.646`: `-2.0655`, `num_slashes=2`: `-1.9414`, `url_entropy=3.419`: `-0.6963`; `total_negative = -8.4461` vs. `total_positive = +1.2414`). **Takeaway:** Purely offline lexical URL features cannot detect clean-looking compromised HTTPS root domains; page/DNS/reputation signals would be needed for that blind spot.

![Local SHAP Explanations](research/results/explainability/03_shap_local_waterfall_cases.png)

---

## 4. Feature Importance Stability (Cross-Fold & Cross-Model)

1. **Cross-Fold Stability (`XGBoost` across 5 `StratifiedGroupKFold` training folds, `n = 1,000` val, [shap_stability_cross_fold.csv](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/research/results/explainability/shap_stability_cross_fold.csv)):**
   - **Mean Pairwise Spearman Rank Correlation ($\rho$):** **`0.9939`** (minimum fold-pair `0.9890`).
   - **Top-5 Feature Jaccard Overlap:** **`1.000`** across all 10 fold pairs (`has_https`, `num_slashes`, `hostname_entropy`, `domain_entropy`, `path_length` — top 3 had `rank_std = 0.0`).
   - **Top-10 Feature Jaccard Overlap:** **`0.806`**.
2. **Cross-Model Stability (5 model families: `XGBoost`, `Gradient Boosting`, `Decision Tree`, `Random Forest`, `Logistic Regression`, [shap_stability_cross_model.csv](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/research/results/explainability/shap_stability_cross_model.csv)):**
   - `XGBoost` vs. `Gradient Boosting`: Spearman $\rho = \mathbf{0.9377}$, Top-5 Jaccard = `1.000`
   - `XGBoost` vs. `Decision Tree`: Spearman $\rho = 0.8848$, Top-5 Jaccard = `0.667`
   - `XGBoost` vs. `Random Forest`: Spearman $\rho = 0.8829$, Top-5 Jaccard = `0.429`
   - `XGBoost` vs. `Logistic Regression` (`LinearExplainer`): Spearman $\rho = 0.8480$, Top-5 Jaccard = `0.429` (`Logistic Regression` elevates `domain_length` rank #4 and `domain_to_url_ratio` rank #5, whereas `Decision Tree` drops collinear `path_length` to rank #22 because `num_slashes` captures the same splits).

![SHAP Stability](research/results/explainability/04_shap_stability_cross_fold_and_model.png)

---

## 5. Probability Calibration Comparison (Uncalibrated vs. Out-of-Fold Calibrated)

Evaluated using 5-fold domain-grouped cross-fitting strictly on `val_features.csv` (`33,510` rows) so calibration gains are never overfitted in-sample ([calibration_comparison.csv](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/research/results/explainability/calibration_comparison.csv)):

| Model | Uncal. Brier | Best Method | Calibrated Brier | Uncal. Log Loss | Calibrated Log Loss | Uncal. ECE | Calibrated ECE | ECE Reduction |
| :--- | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **XGBoost** | 0.002565 | `platt_sigmoid` | **0.002558** | **0.01440** | 0.01453 | 0.000451 | **0.000428** | `-5.1%` |
| **Gradient Boosting** | 0.002826 | `platt_sigmoid` | **0.002779** | 0.01566 | **0.01556** | 0.000832 | **0.000231** | **`-72.2%`** |
| **Random Forest** | 0.003038 | `platt_sigmoid` | **0.003004** | 0.01748 | **0.01606** | 0.003513 | **0.001044** | **`-70.3%`** |
| **Extra Trees** | 0.003383 | `isotonic` | **0.003185** | 0.02139 | **0.01713** | 0.007432 | **0.000475** | **`-93.6%`** |
| **Decision Tree** | **0.003116** | `isotonic` | 0.003196 *(negative)* | 0.02119 | **0.01809** | 0.001270 | **0.000527** | **`-58.5%`** |
| **SVM (Cal. LinearSVC)** | 0.004212 | `isotonic` | **0.003996** | 0.02124 | **0.02027** | 0.001281 | **0.000585** | **`-54.3%`** |
| **Logistic Regression** | 0.004276 | `isotonic` | **0.004203** | **0.02125** | 0.02128 | 0.001472 | **0.000629** | **`-57.3%`** |

**Calibration Findings (Including Negative Results):**
- Bagging ensembles (`Extra Trees`, `Random Forest`) suffer known probability compression away from `0`/`1`, yielding the highest uncalibrated ECE (`0.00743`, `0.00351`). Post-hoc calibration slashes ECE by **`93.6%`** on `Extra Trees` and **`70.3%`** on `Random Forest`.
- **Negative Finding:** On `XGBoost` (`0.002620`) and `Gradient Boosting` (`0.002831`), `IsotonicRegression` slightly *worsened* Brier score relative to uncalibrated (`0.002565`, `0.002826`) and `Platt sigmoid` (`0.002558`, `0.002779`) due to step-function variance on extreme probabilities; likewise on `Decision Tree`, out-of-fold isotonic slightly raised Brier (`0.003116 -> 0.003196`) despite lowering ECE (`0.00127 -> 0.00053`). Parametric `Platt sigmoid` proved safest for gradient-boosted models.

![Calibration Curves](research/results/explainability/05_calibration_curves_all_models.png)

---

## 6. Threshold Optimization (`threshold_sweep_xgboost.csv`, `calibration_summary.json`)

Swept thresholds $\tau \in [0.01, 0.99]$ on calibrated validation probabilities for all 7 models. For our primary calibrated **`XGBoost` (`Platt sigmoid`)** model:

| Operating Policy | Threshold $\tau$ | Precision | Recall | Specificity | Macro F1 | MCC | FPR | FNR | Confusion Matrix (`TN / FP / FN / TP`) |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Default Probability Cutoff** | `0.50` | 0.99915 | 0.99418 | 0.99938 | 0.99710 | 0.99421 | 0.062% | 0.582% | `19,245 / 12 / 83 / 14,170` |
| **Optimal MCC (Balanced Recommended)** | **`0.39`** | 0.99901 | 0.99446 | 0.99927 | **0.99716** | **0.99433** | 0.073% | **0.554%** | `19,243 / 14 / 79 / 14,174` |
| **High-Recall Security (`FNR <= 0.50%`)** | **`0.22`** | 0.99789 | **0.99502** | 0.99844 | 0.99692 | 0.99384 | 0.156% | **0.498%** | `19,227 / 30 / 71 / 14,182` |

- Lowering $\tau$ from `0.50` to **`0.39`** improves overall **MCC (`0.99421 -> 0.99433`)** while catching `4` more phishing sites (`FN: 83 -> 79`) for only `2` additional false alarms (`FP: 12 -> 14`).
- For high-security screening (`FNR <= 0.50%`), setting **`tau = 0.22`** cuts missed phishing to `71` (`0.498%` FNR) while keeping Specificity above `99.84%` (`30` false alarms out of `19,257` legitimate URLs).
- By contrast, achieving `FNR <= 0.50%` on `Logistic Regression` requires lowering $\tau$ all the way to `0.05` (`298` false alarms, `FPR = 1.55%`, `MCC = 0.9776`)—showing **`XGBoost` causes 10× fewer false alarms at equal high phishing recall (`99.50%`)**.

![Threshold Optimization](research/results/explainability/06_threshold_optimization_xgboost.png)
