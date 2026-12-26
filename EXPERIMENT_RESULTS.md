# PHISHGUARD AI – ADVANCED MACHINE LEARNING EXPERIMENT RESULTS (DAY 13)

**Experiment Batch ID:** `EXP-DAY13-ADVANCED-ANALYSES`  
**Execution Date (UTC):** 2026-12-26  
**Feature Schema:** `FEATURE_SCHEMA_V3` (`v3.0.0`, 40 offline features; 38 active after train-only zero-variance removal)  
**Random Seed:** `42`  
**Test Split Status:** **UNTOUCHED** (`data/cleaned/uci_phiusiil/test_features.csv` and `splits/*/test.csv` were never read or evaluated during any Day 13 experiment).

---

## Executive Summary of Key Investigations

| Research Question | Evidence-Backed Answer (Validation Split, `n = 33,510`) |
| :--- | :--- |
| **Which feature groups contribute most?** | **`structural_length_protocol`** (14 features) dominates: **alone** it achieves `MCC = 0.9890` (`XGBoost`) and `MCC = 0.9856` (`Logistic Regression`). Dropping it causes severe collapse (`-0.1350` MCC for XGBoost; `-0.2252` MCC for Logistic Regression, pushing FNR from `1.09%` to `25.14%`). Conversely, `lexical_threats_similarity` alone achieves only `MCC = 0.3315` (`FNR = 62.05%`). |
| **Which model performs consistently?** | **`Gradient Boosting`** achieves the lowest 5-fold domain-grouped CV variance (`std MCC = 0.000298`) and tightest CV-to-validation generalization gap (`+0.000243`), closely followed by **`XGBoost`** (`std MCC = 0.000355`, gap `+0.000414`, highest absolute CV MCC `0.994684` and Validation MCC `0.994269`). |
| **Which model has the lowest false-negative rate?** | **`XGBoost`** achieves the lowest Validation FNR at **`0.610%`** (`87` missed phishing URLs out of `14,253`; `Recall = 0.9939`), ahead of `Decision Tree` (`0.645%`, `92` FN), `Gradient Boosting` (`0.681%`, `97` FN), `Random Forest` (`0.723%`, `103` FN), `Extra Trees` (`0.758%`, `108` FN), `SVM` (`1.024%`, `146` FN), and `Logistic Regression` (`1.087%`, `155` FN). |
| **Which model generalizes best to unseen domains?** | **`XGBoost`** leads across unseen-domain metrics (`Val MCC = 0.9943`, `Specificity = 0.9996`, `Macro F1 = 0.9971`, `Brier = 0.00256`, and `MCC = 0.9976` / `FNR = 0.244%` on `unseen_singleton_domains`). Comparing against `stratified_random` (`1,364` leaked domains) exposes MCC inflation in linear models (`Logistic Regression`: `+0.00191`) and nearly doubled unseen-domain FPR in `Random Forest` (`0.00025 -> 0.00062`). |
| **Does feature reduction affect performance?** | **Yes—strongly at `k <= 10`, benign/beneficial around `k = 20` on PhiUSIIL.** Retaining only Top-5 train-ranked features increases XGBoost FNR from `0.610%` to `1.403%` (`MCC = 0.9867`), whereas Top-20 features matches or slightly edges out all 38 features (`MCC = 0.994269`, `FNR = 0.596%`, `PR-AUC = 0.9988`). Full 40 features are still retained for cross-dataset tail threat signals. |

---

## 1. Hyperparameter Sensitivity Analysis

Measured by retraining strictly on `train_features.csv` (`167,549` rows) and evaluating on `val_features.csv` (`33,510` rows), alongside the 5-fold domain-grouped CV tuning records (`research/results/advanced_experiments/cv_candidates_all_models.csv`).

### Targeted Validation Sensitivity Sweeps (`hyperparameter_sensitivity.csv`)

| Model | Varied Parameter | Value | Val MCC | Recall | Specificity | FPR | FNR | PR-AUC | Brier Score | Fit Time (s) |
| :--- | :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `xgboost` | `max_depth` (`lr=0.06, n=200`) | `2` | 0.9916 | 0.9905 | 0.9999 | 0.00010 | 0.00954 | 0.9987 | 0.00363 | 1.99 |
| `xgboost` | `max_depth` (`lr=0.06, n=200`) | `4` | 0.9932 | 0.9925 | 0.9997 | 0.00026 | 0.00751 | 0.9989 | 0.00284 | 3.66 |
| `xgboost` | `max_depth` (`lr=0.06, n=200`) | `6` | 0.9941 | 0.9936 | 0.9997 | 0.00031 | 0.00638 | 0.9988 | 0.00259 | 3.35 |
| `xgboost` | `max_depth` (`lr=0.06, n=200`) | `8` | 0.9943 | 0.9939 | 0.9996 | 0.00036 | 0.00610 | 0.9987 | 0.00258 | 4.38 |
| `xgboost` | `max_depth` (`lr=0.06, n=200`) | `10` | **0.9944** | **0.9940** | 0.9996 | 0.00036 | **0.00596** | 0.9987 | **0.00252** | 4.87 |
| `xgboost` | `learning_rate` (`depth=6, n=200`) | `0.02` | 0.9928 | 0.9920 | 0.9997 | 0.00026 | 0.00800 | 0.9985 | 0.00335 | 3.84 |
| `xgboost` | `learning_rate` (`depth=6, n=200`) | `0.06` | 0.9941 | 0.9936 | 0.9997 | 0.00031 | 0.00638 | **0.9988** | 0.00259 | 13.20 |
| `xgboost` | `learning_rate` (`depth=6, n=200`) | `0.10` | 0.9942 | 0.9939 | 0.9996 | 0.00042 | 0.00610 | 0.9987 | **0.00257** | 19.66 |
| `xgboost` | `learning_rate` (`depth=6, n=200`) | `0.20` | 0.9943 | **0.9942** | 0.9994 | 0.00057 | **0.00575** | 0.9985 | 0.00258 | 3.03 |
| `decision_tree` | `max_depth` (`min_leaf=10`) | `4` | 0.9886 | 0.9870 | **0.9999** | **0.00005** | 0.01305 | 0.9926 | 0.00550 | 0.53 |
| `decision_tree` | `max_depth` (`min_leaf=10`) | `8` | 0.9915 | 0.9911 | 0.9993 | 0.00068 | 0.00891 | 0.9954 | 0.00399 | 0.83 |
| `decision_tree` | `max_depth` (`min_leaf=10`) | `12` | 0.9921 | 0.9920 | 0.9992 | 0.00083 | 0.00800 | 0.9965 | 0.00364 | 1.16 |
| `decision_tree` | `max_depth` (`min_leaf=10`) | `16` | 0.9923 | 0.9930 | 0.9986 | 0.00135 | 0.00702 | 0.9976 | 0.00329 | 1.60 |
| `decision_tree` | `max_depth` (`min_leaf=10`) | `20` | **0.9928** | **0.9935** | 0.9986 | 0.00135 | **0.00645** | **0.9979** | **0.00312** | 2.07 |
| `decision_tree` | `max_depth` (`min_leaf=10`) | `None` | 0.9928 | 0.9935 | 0.9986 | 0.00135 | 0.00645 | 0.9974 | 0.00317 | 2.60 |
| `random_forest` | `max_depth` (`n=150, min_leaf=2`) | `8` | 0.9919 | 0.9910 | **0.9997** | **0.00026** | 0.00898 | 0.9986 | 0.00804 | 7.44 |
| `random_forest` | `max_depth` (`n=150, min_leaf=2`) | `16` | 0.9928 | 0.9924 | 0.9995 | 0.00047 | 0.00765 | **0.9988** | 0.00324 | 11.34 |
| `random_forest` | `max_depth` (`n=150, min_leaf=2`) | `24` | 0.9930 | 0.9927 | 0.9994 | 0.00057 | 0.00730 | **0.9988** | **0.00305** | 13.13 |
| `random_forest` | `max_depth` (`n=150, min_leaf=2`) | `None` | **0.9931** | **0.9928** | 0.9994 | 0.00057 | **0.00716** | 0.9987 | 0.00310 | 13.17 |
| `logistic_regression` | `C` (`class_weight=None`) | `0.01` | 0.9890 | 0.9880 | **0.9995** | **0.00052** | 0.01200 | 0.9985 | 0.00517 | 0.48 |
| `logistic_regression` | `C` (`class_weight=None`) | `0.1` | 0.9889 | 0.9884 | 0.9991 | 0.00088 | 0.01158 | **0.9986** | 0.00457 | 0.64 |
| `logistic_regression` | `C` (`class_weight=None`) | `1.0` | **0.9892** | **0.9891** | 0.9988 | 0.00119 | **0.01087** | 0.9985 | 0.00429 | 0.82 |
| `logistic_regression` | `C` (`class_weight=None`) | `10.0` | 0.9891 | **0.9891** | 0.9988 | 0.00125 | **0.01087** | 0.9984 | 0.00428 | 0.90 |
| `logistic_regression` | `C` (`class_weight=None`) | `100.0` | 0.9891 | **0.9891** | 0.9988 | 0.00125 | **0.01087** | 0.9984 | **0.00427** | 0.61 |

**Sensitivity Trade-Off Observation (Negative Finding):** Pushing `XGBoost` `learning_rate` up to `0.20` drops FNR slightly (`0.638% -> 0.575%`) but nearly **doubles FPR** (`0.000312 -> 0.000571`) and degrades PR-AUC (`0.9988 -> 0.9985`). Similarly, relaxing `Logistic Regression` regularization past `C = 1.0` (`10.0`, `100.0`) yields zero recall gain while increasing FPR (`0.00052` at `C=0.01` up to `0.00125` at `C>=10.0`). Notice also that Day 12 CV-selected `Logistic Regression` (`C=10.0`) slightly trailed `C=1.0` on validation (`0.98909` vs `0.98915`), confirming `C >= 1.0` is saturated on `uci_phiusiil`.

![Hyperparameter Sensitivity](research/results/advanced_experiments/01_hyperparameter_sensitivity.png)

---

## 2. Feature Group Comparison & Ablation Experiments

`FEATURE_SCHEMA_V3` partitions into 4 disjoint semantic groups (totalling 40 features; 38 active on `uci_phiusiil` training data):
- `structural_length_protocol` (`14` active features)
- `character_distribution` (`10` active; `uppercase_ratio` dropped as zero-variance)
- `entropy` (`3` active features)
- `lexical_threats_similarity` (`11` active; `has_suspicious_file_ext` dropped as zero-variance)

### A. Standalone Single-Group Models (`feature_group_comparison.csv`)

| Model | Feature Group | Active Features | Accuracy | Precision | Recall | Specificity | Macro F1 | ROC-AUC | PR-AUC | MCC | FNR |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `xgboost` | `structural_length_protocol` | 14 | 0.9946 | 0.9994 | 0.9880 | 0.9995 | 0.9945 | 0.9968 | 0.9974 | **0.9890** | **0.0120** |
| `logistic_regression` | `structural_length_protocol` | 14 | 0.9930 | 0.9990 | 0.9844 | 0.9993 | 0.9928 | 0.9958 | 0.9967 | 0.9856 | 0.0156 |
| `xgboost` | `character_distribution` | 10 | 0.8680 | 0.9864 | 0.6994 | 0.9929 | 0.8574 | 0.8855 | 0.8999 | 0.7457 | 0.3006 |
| `logistic_regression` | `character_distribution` | 10 | 0.8514 | 0.9747 | 0.6681 | 0.9872 | 0.8385 | 0.8730 | 0.8877 | 0.7128 | 0.3319 |
| `xgboost` | `entropy` | 3 | 0.8433 | 0.9478 | 0.6684 | 0.9727 | 0.8305 | 0.9073 | 0.9101 | 0.6917 | 0.3316 |
| `logistic_regression` | `entropy` | 3 | 0.7898 | 0.9257 | 0.5500 | 0.9673 | 0.7655 | 0.7488 | 0.7831 | 0.5886 | 0.4500 |
| `xgboost` | `lexical_threats_similarity` | 11 | 0.6776 | 0.7340 | 0.3795 | 0.8982 | 0.6312 | 0.6994 | 0.6797 | **0.3315** | **0.6205** |
| `logistic_regression` | `lexical_threats_similarity` | 11 | 0.6648 | 0.8474 | 0.2583 | 0.9656 | 0.5820 | 0.6488 | 0.6493 | 0.3295 | 0.7417 |

![Feature Group Comparison](research/results/advanced_experiments/02_feature_group_comparison.png)

### B. Leave-One-Group-Out Ablation (`feature_ablation.csv`)

| Model | Experiment | Active Features | Val MCC | Recall | FNR | $\Delta\text{MCC}$ vs Full | $\Delta\text{FNR}$ vs Full |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `xgboost` | `full_baseline` | 38 | 0.994269 | 0.993896 | 0.006104 | `0.000000` | `0.000000` |
| `xgboost` | `drop_structural_length_protocol` | 24 | 0.859307 | 0.846699 | 0.153301 | **`-0.134962`** | **`+0.147197`** |
| `xgboost` | `drop_entropy` | 35 | 0.991278 | 0.991932 | 0.008068 | `-0.002992` | `+0.001964` |
| `xgboost` | `drop_character_distribution` | 28 | 0.993418 | 0.992914 | 0.007086 | `-0.000852` | `+0.000982` |
| `xgboost` | `drop_lexical_threats_similarity` | 27 | 0.994029 | 0.993265 | 0.006735 | `-0.000241` | `+0.000631` |
| `logistic_regression` | `full_baseline` | 38 | 0.989092 | 0.989125 | 0.010875 | `0.000000` | `0.000000` |
| `logistic_regression` | `drop_structural_length_protocol` | 24 | 0.763915 | 0.748614 | 0.251386 | **`-0.225177`** | **`+0.240511`** |
| `logistic_regression` | `drop_character_distribution` | 28 | 0.988178 | 0.988283 | 0.011717 | `-0.000913` | `+0.000842` |
| `logistic_regression` | `drop_lexical_threats_similarity` | 27 | 0.988548 | 0.988283 | 0.011717 | `-0.000544` | `+0.000842` |
| `logistic_regression` | `drop_entropy` | 35 | 0.988731 | 0.988423 | 0.011577 | `-0.000361` | `+0.000702` |

**Critical Ablation Finding (Negative / Bias Warning):** Removing `lexical_threats_similarity` barely moves validation MCC on UCI PhiUSIIL (`-0.00024` XGBoost), whereas removing `structural_length_protocol` crashes MCC by `-0.135` (`XGBoost`) and `-0.225` (`Logistic Regression`). This confirms our Day 9/10 dataset bias warning: PhiUSIIL classification relies overwhelmingly on protocol (`has_https`) and path structure (`path_length`, `num_slashes`), because PhiUSIIL benign samples are almost exclusively short root URLs. Outside PhiUSIIL (where benign sites frequently have `/article/paths`), threat/entropy/character features become much more vital.

---

## 3. Feature Importance & Dimensionality Reduction (`feature_importance.csv`, `feature_reduction.csv`)

### Top 12 Features Ranked by Train-Fitted XGBoost Gain (with Cross-Model & Validation Permutation Comparison)

| Rank | Feature | XGBoost Gain Share | GB Importance | RF Importance | LR `|coef|` Share | Val Permutation MCC Drop (± Std) |
| ---: | :--- | ---: | ---: | ---: | ---: | ---: |
| 1 | `path_length` | **0.3696** | 0.3297 | 0.1495 | 0.0187 | `0.00039` (±0.00018) |
| 2 | `num_slashes` | 0.3146 | 0.1361 | 0.1443 | **0.2535** | **0.27717** (±0.00119) |
| 3 | `has_https` | 0.2629 | **0.5107** | **0.3638** | 0.1708 | **0.46996** (±0.00299) |
| 4 | `num_digits` | 0.0134 | 0.0045 | 0.0387 | 0.0079 | `0.00210` (±0.00024) |
| 5 | `has_suspicious_tld` | 0.0084 | 0.0022 | 0.0207 | 0.0232 | `0.00863` (±0.00080) |
| 6 | `domain_to_url_ratio` | 0.0059 | 0.0017 | 0.0486 | 0.0641 | `0.00008` (±0.00010) |
| 7 | `url_length` | 0.0046 | 0.0039 | 0.0348 | 0.0209 | `0.01151` (±0.00048) |
| 8 | `domain_length` | 0.0034 | 0.0001 | 0.0147 | 0.0706 | `0.00001` (±0.00005) |
| 9 | `num_subdomains` | 0.0034 | 0.0025 | 0.0124 | 0.0414 | `0.00125` (±0.00037) |
| 10 | `num_dots` | 0.0031 | 0.0037 | 0.0096 | 0.0213 | `0.04468` (±0.00078) |
| — | `hostname_entropy` (#21 gain) | 0.0004 | 0.0001 | 0.0099 | 0.0748 | **0.16821** (±0.00184) |
| — | `domain_entropy` (#16 gain) | 0.0009 | 0.0024 | 0.0070 | 0.0419 | **0.09762** (±0.00117) |

- **Negative/Interpretability Finding:** Tree split gain gives `path_length` #1 importance (`0.3696`), yet Validation Permutation Importance (`val_perm_mcc_mean`) for `path_length` is nearly zero (`0.00039`), because permuting `path_length` leaves correlated `num_slashes` (`0.2772` drop) and `url_length` (`0.0115` drop) intact! Conversely, `has_https` (`0.4700` drop), `num_slashes` (`0.2772`), `hostname_entropy` (`0.1682`), `domain_entropy` (`0.0976`), and `num_dots` (`0.0447`) drive unique non-redundant validation discrimination.
- **Zero-Gain Tail Features in `XGBoost`:** 14 rare binary/tail features (`num_underscores`, `num_special_chars`, `num_query_params`, `has_ip_address`, `has_at_symbol`, `has_suspicious_port`, `suspicious_keyword_count`, `payment_keyword_count`, `is_url_shortener`, `has_punycode`, `has_redirect_param`, `encoded_char_count`, `has_hex_encoding`, `has_double_slash_in_path`, `query_length`) received `0.0` split gain and `0.0` permutation drop on PhiUSIIL—they are rare on PhiUSIIL (though critical on general web traffic and rule heuristics).

### Feature Reduction Effect (Top-$k$ Train-Ranked Features, `feature_reduction.csv`)

| Top-$k$ Features | XGBoost MCC | XGBoost FNR | XGBoost FPR | Logistic Reg. MCC | Logistic Reg. FNR | Logistic Reg. FPR |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `5` | 0.9867 | 0.01403 | 0.00099 | 0.9866 | 0.01424 | 0.00088 |
| `10` | 0.9909 | 0.00954 | 0.00073 | 0.9883 | 0.01249 | 0.00073 |
| `15` | 0.9933 | 0.00695 | 0.00057 | 0.9882 | 0.01235 | 0.00088 |
| `20` | **0.9943** (`0.994269`) | **0.00596** | **0.00047** | **0.9896** (`0.989580`) | **0.01052** | **0.00109** |
| `30` | 0.9941 | 0.00617 | 0.00042 | **0.9896** (`0.989579`) | 0.01045 | 0.00114 |
| `38` (All active) | 0.9941 (`0.994085`) | 0.00610 | 0.00052 | 0.9891 (`0.989092`) | 0.01087 | 0.00125 |

*(Note: XGBoost in `feature_reduction.csv` uses fixed `best_hyperparameters` across subsets; the full 38-feature re-fit matches within floating-point order `0.99409–0.99427` depending on column permutation/histogram binning.)*

![Top 20 Feature Importance](research/results/advanced_experiments/03_feature_importance_top20.png)

![Ablation and Feature Reduction](research/results/advanced_experiments/04_feature_ablation_and_reduction.png)

---

## 4. Model Performance & Cross-Validation Consistency Comparison

All 7 Day 12 serialized models compared across 5-fold domain-grouped CV (`train`) vs. unseen-domain `val` (`cv_vs_val_consistency.csv`):

| Model | CV Mean MCC (± Std) | Val MCC | Gap (`CV - Val`) | CV Recall | Val Recall | Val FPR | Val FNR | Val PR-AUC | Val Brier | Conf. Matrix (`TN / FP / FN / TP`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **XGBoost** | 0.9947 (±0.00035) | **0.9943** | `+0.00041` | 0.9943 | **0.9939** | **0.00036** | **0.00610** | 0.9988 | **0.00256** | `19,250 / 7 / 87 / 14,166` |
| **Gradient Boosting** | 0.9938 (**±0.00030**) | 0.9936 | **`+0.00024`** | 0.9936 | 0.9932 | 0.00042 | 0.00681 | 0.9985 | 0.00283 | `19,249 / 8 / 97 / 14,156` |
| **Random Forest** | 0.9935 (±0.00042) | 0.9930 | `+0.00050` | 0.9932 | 0.9928 | 0.00062 | 0.00723 | 0.9988 | 0.00304 | `19,245 / 12 / 103 / 14,150` |
| **Extra Trees** | 0.9935 (±0.00063) | 0.9929 | `+0.00067` | 0.9931 | 0.9924 | 0.00047 | 0.00758 | **0.9988** | 0.00338 | `19,248 / 9 / 108 / 14,145` |
| **Decision Tree** | 0.9927 (±0.00051) | 0.9928 | `-0.00006` | 0.9931 | 0.9935 | 0.00135 | 0.00645 | 0.9979 | 0.00312 | `19,231 / 26 / 92 / 14,161` |
| **SVM (Calibrated)** | 0.9902 (±0.00047) | 0.9898 | `+0.00036` | 0.9906 | 0.9898 | 0.00109 | 0.01024 | 0.9984 | 0.00421 | `19,236 / 21 / 146 / 14,107` |
| **Logistic Regression** | 0.9904 (±0.00032) | 0.9891 | `+0.00135` | 0.9904 | 0.9891 | 0.00125 | 0.01087 | 0.9984 | 0.00428 | `19,233 / 24 / 155 / 14,098` |

![CV vs Validation Consistency](research/results/advanced_experiments/05_cv_vs_val_consistency.png)

![ROC and PR Curves](research/results/advanced_experiments/06_val_roc_pr_curves.png)

![Validation Confusion Matrices](research/results/advanced_experiments/07_val_confusion_matrices.png)

---

## 5. Domain-Grouped vs. Stratified Random Evaluation (`Experiment E`)

We re-trained all 7 tuned models on the `stratified_random` training split (`164,198` rows) and evaluated on `stratified_random` validation (`35,185` rows), which shares **`1,364` overlapping domains** with train (`0` overlapping URLs), and compared against `domain_grouped` (`0` overlapping domains). Neither `test.csv` split was touched.

| Model | Stratified Random Val MCC (`1,364` Leaked Domains) | Domain-Grouped Val MCC (`0` Leaked Domains) | Leakage Inflation (`Rand - Dom`) | Random Val FNR | Domain-Grouped Val FNR | Random Val FPR | Domain-Grouped Val FPR |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `logistic_regression` | 0.99100 | 0.98909 | **`+0.00191`** | 0.875% | **1.087%** | 0.119% | 0.125% |
| `svm` | 0.99019 | 0.98982 | **`+0.00036`** | 0.955% | **1.024%** | 0.129% | 0.109% |
| `random_forest` | 0.99321 | 0.99299 | `+0.00022` | 0.748% | 0.723% | 0.025% | **0.062%** (2.5× higher) |
| `extra_trees` | 0.99292 | 0.99287 | `+0.00005` | 0.775% | 0.758% | 0.030% | **0.047%** |
| `gradient_boosting` | 0.99361 | 0.99360 | `+0.00002` | 0.688% | 0.681% | 0.035% | **0.042%** |
| `xgboost` | 0.99396 | **0.99427** | `-0.00031` | 0.661% | **0.610%** | 0.025% | **0.036%** |
| `decision_tree` | 0.99245 | 0.99280 | `-0.00035` | 0.748% | 0.645% | 0.089% | **0.135%** |

### Unseen-Domain Sub-Cohort Breakdown (`unseen_domain_cohorts.csv`)

- **`unseen_singleton_domains` (`n = 30,753` rows with 1 URL/domain in `val`):** Every model performs substantially better on unseen singleton domains (`XGBoost` MCC = `0.99757`, Recall = `0.99756`, FNR = `0.244%`; `Gradient Boosting` MCC = `0.99694`, FNR = `0.313%`; `Random Forest` MCC = `0.99632`, FNR = `0.357%`).
- **`unseen_multi_url_domains` (`2,757` remaining rows in `val` — Negative/Structural Finding):** Multi-URL domains in PhiUSIIL `val` contained **only a single class** (`len(unique(y)) == 1`, phishing campaign/shared-hosting clusters), making class-balanced metrics like MCC and ROC-AUC undefined on that slice alone, and confirming that multi-URL hosts (`ipfs.io`, `docs.google.com`, etc.) account for a disproportionate share of the `87` phishing misses (`FNR = 0.610%` overall vs. `0.244%` on singletons).

![Domain-Grouped vs Stratified Random](research/results/advanced_experiments/08_domain_grouped_vs_random.png)

---

## 6. Temporal Evaluation (`Experiment F`) & Cross-Dataset Evaluation (`Experiment G`)

Both checks were implemented cleanly in `ml/advanced_experiments.py` and executed without fabricating unavailable data:

1. **Temporal Evaluation (`temporal_evaluation.status = "not_applicable_no_timestamp_column"`):**
   - Verified via `run_temporal_evaluation_check()`: UCI PhiUSIIL provides **zero collection timestamp or date columns**, making genuine chronological drift evaluation impossible on PhiUSIIL alone. Attempting to synthesize fake timestamps would violate scientific integrity. The pipeline includes verified chronological splitting support (`create_temporal_splits`) for future timestamped sources.
2. **Cross-Dataset Evaluation (`cross_dataset_evaluation.status = "skipped_external_dataset_not_present"`):**
   - Checked `data/raw/kaggle_malicious_urls/malicious_phish.csv` (not yet downloaded because Kaggle requires user API credentials or manual download per `DATASET_SOURCES.md`).
   - Confirmed UCI Phishing Websites (`id=327`) remains excluded because it lacks raw URLs and uses non-offline HTML/WHOIS attributes.
   - `evaluate_cross_dataset()` is tested and ready (`tests/test_advanced_experiments.py`) to exclude overlapping training domains and evaluate all 7 saved `.joblib` models on Kaggle Malicious URLs once the user places the raw CSV in `data/raw/kaggle_malicious_urls/`.

---

## 7. Summary of Limitations & Negative Findings

1. **PhiUSIIL Structural Bias Overstates Generalization:** Because benign PhiUSIIL URLs rarely include query/path complexity, a single `structural_length_protocol` group yields `MCC = 0.9890` while standalone `lexical_threats_similarity` achieves only `MCC = 0.3315` (`62.05%` FNR). Cross-dataset evaluation on Kaggle Malicious URLs and adversarial perturbation tests remain essential before claiming deployment robustness.
2. **Gain Importance Can Mislead Without Permutation Analysis:** `path_length` dominates XGBoost split gain (`0.3696`) yet shows tiny independent permutation drop (`0.00039` MCC) due to collinearity with `num_slashes` (`0.2772`) and `url_length`.
3. **Domain Leakage Masks False Alarms & Weakens Linear Thresholds:** Random splitting masks unseen-domain false-positive increases (`Random Forest` FPR more than doubles on unseen domains) and inflates linear model MCC (`Logistic Regression` `+0.00191`).
4. **No Native Temporal Drift Data & Pending External Benchmark:** Temporal evaluation is blocked by missing timestamps in PhiUSIIL, and external cross-dataset validation awaits Kaggle dataset acquisition.
