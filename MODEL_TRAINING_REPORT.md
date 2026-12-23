# PHISHGUARD AI – MODEL TRAINING REPORT (DAY 12)

**Experiment Batch ID:** `EXP-DAY12-UCI-PHIUSIIL-V1`  
**Training Date (UTC):** 2026-12-22  
**Random Seed:** `42`  
**Feature Schema Version:** `3.0.0` (`FEATURE_SCHEMA_V3`: 40 extracted offline features, 38 active after train-only zero-variance filtering)  
**Test Split Status:** **UNTOUCHED** (`data/cleaned/uci_phiusiil/test_features.csv` was never read or touched during CV, tuning, or validation comparison).

---

## 1. Objective & Strict Local ML Policy

Train and benchmark seven independent, 100% locally executing machine learning models on PhishGuard AI's engineered lexical URL feature set (`FEATURE_SCHEMA_V3`) without any external AI services, hosted endpoints, or precomputed webpage/HTML dataset columns.

Models implemented and serialized separately:
1. Logistic Regression (`sklearn.linear_model.LogisticRegression`)
2. Decision Tree (`sklearn.tree.DecisionTreeClassifier`)
3. Random Forest (`sklearn.ensemble.RandomForestClassifier`)
4. Extra Trees (`sklearn.ensemble.ExtraTreesClassifier`)
5. Support Vector Machine (`CalibratedClassifierCV` wrapping `LinearSVC` with Platt sigmoid calibration)
6. Gradient Boosting (`sklearn.ensemble.GradientBoostingClassifier`)
7. XGBoost (`xgboost.XGBClassifier` with `tree_method="hist"`)

---

## 2. Dataset Provenance & Leakage Controls

| Split | File | Rows | Unique Domains | Phishing Rate | SHA-256 | Role in Day 12 |
| --- | --- | ---: | ---: | ---: | --- | --- |
| **Train** | `data/cleaned/uci_phiusiil/train_features.csv` | 167,549 | 157,174 | 0.425350 | `6810d23b5c12a673a3d7cf4aa69a23a97f03273a8f147a3484ed84b4be7a1db2` | 5-fold `StratifiedGroupKFold` CV + final model fit |
| **Validation** | `data/cleaned/uci_phiusiil/val_features.csv` | 33,510 | 31,434 | 0.425336 | `b9aeb8ea684fb57a5cfe88cf6671aa7693988ee0f45fc792ece3622195ffccf5` | Model-family comparison & selection (`19,257` legit, `14,253` phish) |
| **Test** | `data/cleaned/uci_phiusiil/test_features.csv` | 33,510 | — | — | — | **Untouched / reserved for final evaluation** |

**Leakage Controls Enforced (`ml/train.py` & `ml/experiment_runner.py`):**
- **Domain Overlap Guard:** Runtime check verified `0` overlapping domains between `train` and `val`.
- **Fold-Isolated Preprocessing:** Inside each of the 5 `StratifiedGroupKFold` folds (grouped by `domain`), a fresh `FeaturePreprocessor` (`VarianceThreshold` + `StandardScaler`) is fitted strictly on the fold's training indices and applied only to the fold's validation indices.
- **Zero-Variance Feature Filtering:** `has_suspicious_file_ext` and `uppercase_ratio` had zero variance on `train_features.csv` (because UCI PhiUSIIL URLs were pre-lowercased) and were automatically dropped without inspecting `val` or `test`, leaving `38` active features.
- **Hyperparameter Selection Policy:** Best candidate per algorithm selected by mean 5-fold CV **Matthews Correlation Coefficient (MCC)** (tie-breaker: Macro F1), never accuracy alone.

---

## 3. Multi-Metric Validation Comparison

Models are ranked by a balanced multi-metric composite score (`0.30 * MCC + 0.20 * Macro F1 + 0.20 * Recall + 0.15 * PR-AUC + 0.15 * Specificity`) rather than accuracy alone.

| Rank | Model | CV Mean MCC (± Std) | Accuracy | Precision | Recall | Specificity | F1 | Macro F1 | ROC-AUC | PR-AUC | MCC | FPR | FNR | Brier | Composite | Train Time (s) |
| ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | **XGBoost** | 0.9947 (±0.0004) | 0.9972 | 0.9995 | **0.9939** | **0.9996** | **0.9967** | **0.9971** | 0.9984 | 0.9988 | **0.9943** | **0.00036** | **0.00610** | **0.00256** | **0.9962** | 159.80 |
| 2 | **Gradient Boosting** | 0.9938 (±0.0003) | 0.9969 | 0.9994 | 0.9932 | 0.9996 | 0.9963 | 0.9968 | 0.9984 | 0.9985 | 0.9936 | 0.00042 | 0.00681 | 0.00283 | 0.9958 | 737.15 |
| 3 | **Random Forest** | 0.9935 (±0.0004) | 0.9966 | 0.9992 | 0.9928 | 0.9994 | 0.9960 | 0.9965 | 0.9984 | **0.9988** | 0.9930 | 0.00062 | 0.00723 | 0.00304 | 0.9955 | 110.48 |
| 4 | **Extra Trees** | 0.9935 (±0.0006) | 0.9965 | 0.9994 | 0.9924 | 0.9995 | 0.9959 | 0.9964 | **0.9985** | **0.9988** | 0.9929 | 0.00047 | 0.00758 | 0.00338 | 0.9954 | 101.47 |
| 5 | **Decision Tree** | 0.9927 (±0.0005) | 0.9965 | 0.9982 | 0.9935 | 0.9986 | 0.9959 | 0.9964 | 0.9976 | 0.9979 | 0.9928 | 0.00135 | 0.00645 | 0.00312 | 0.9953 | **22.81** |
| 6 | **SVM (LinearSVC + Cal.)** | 0.9902 (±0.0005) | 0.9950 | 0.9985 | 0.9898 | 0.9989 | 0.9941 | 0.9949 | 0.9978 | 0.9984 | 0.9898 | 0.00109 | 0.01024 | 0.00421 | 0.9935 | 109.44 |
| 7 | **Logistic Regression** | 0.9904 (±0.0003) | 0.9947 | 0.9983 | 0.9891 | 0.9988 | 0.9937 | 0.9945 | 0.9979 | 0.9984 | 0.9891 | 0.00125 | 0.01087 | 0.00428 | 0.9930 | 23.56 |

### Validation Confusion Matrix Breakdown (`N = 33,510`: `19,257` Legit, `14,253` Phish)

| Model | TN (Legit Correct) | FP (False Alarms) | FN (Missed Phish) | TP (Phish Caught) |
| --- | ---: | ---: | ---: | ---: |
| **XGBoost** | 19,250 | **7** | **87** | **14,166** |
| **Gradient Boosting** | 19,249 | 8 | 97 | 14,156 |
| **Random Forest** | 19,245 | 12 | 103 | 14,150 |
| **Extra Trees** | 19,248 | 9 | 108 | 14,145 |
| **Decision Tree** | 19,231 | 26 | 92 | 14,161 |
| **SVM (LinearSVC + Calibrated)** | 19,236 | 21 | 146 | 14,107 |
| **Logistic Regression** | 19,233 | 24 | 155 | 14,098 |

---

## 4. Tuned Hyperparameters & Serialized Artifacts

| Model | Selected Hyperparameters | Artifact Path | Size (Bytes) | SHA-256 | Metadata JSON |
| --- | --- | --- | ---: | --- | --- |
| XGBoost | `n_estimators=250, learning_rate=0.06, max_depth=6, subsample=0.85, colsample_bytree=0.85` | `models/trained/xgboost.joblib` | 159,455 | `558c80ec...c6b57` | `models/metadata/xgboost_metadata.json` |
| Gradient Boosting | `n_estimators=120, learning_rate=0.1, max_depth=4, subsample=0.8` | `models/trained/gradient_boosting.joblib` | 85,848 | `1652ac03...aa747` | `models/metadata/gradient_boosting_metadata.json` |
| Random Forest | `n_estimators=200, max_depth=24, min_samples_leaf=2` | `models/trained/random_forest.joblib` | 5,934,203 | `7fdf7629...d3c6e` | `models/metadata/random_forest_metadata.json` |
| Extra Trees | `n_estimators=200, max_depth=28, min_samples_leaf=2` | `models/trained/extra_trees.joblib` | 9,252,718 | `9b2d606b...ead02` | `models/metadata/extra_trees_metadata.json` |
| Decision Tree | `max_depth=20, min_samples_leaf=10` | `models/trained/decision_tree.joblib` | 12,496 | `b56e8179...2cf11` | `models/metadata/decision_tree_metadata.json` |
| SVM (Calibrated) | `C=10.0, class_weight=None, calibration_cv=3` | `models/trained/svm.joblib` | 3,818 | `5d0fb8fe...27fa2` | `models/metadata/svm_metadata.json` |
| Logistic Regression | `C=10.0, class_weight=None` | `models/trained/logistic_regression.joblib` | 2,795 | `9e67d1ba...ce0bf` | `models/metadata/logistic_regression_metadata.json` |

Full 64-character SHA-256 digests and CV candidate tables are stored inside each `models/metadata/<model_key>_metadata.json` file and `research/results/model_comparison/experiment_records.json`.

---

## 5. Key Findings, Trade-Offs & Limitations

1. **Why Non-Accuracy Metrics Matter Here:** All 7 models achieve `>0.994` validation accuracy on `uci_phiusiil`, yet error behavior differs sharply: XGBoost misses `87` phishing URLs (`FNR = 0.00610`) with only `7` false positives (`FPR = 0.00036`), whereas Logistic Regression misses `155` phishing URLs (`FNR = 0.01087`, nearly 1.8× higher FNR) with `24` false positives.
2. **Non-Linear Tree Ensembles Outperform Linear Baselines:** Tree-based ensembles (`XGBoost`, `Gradient Boosting`, `Random Forest`, `Extra Trees`) achieve higher MCC (`0.9929–0.9943`) and lower Brier scores than `Logistic Regression` (`0.9891`) and calibrated `LinearSVC` (`0.9898`), showing that non-linear interactions among lexical URL features improve discrimination.
3. **Training-Speed vs. Accuracy & Footprint Trade-Off:** `XGBoost` (`tree_method="hist"`) completed tuning and training in `159.80s` (4.6× faster than `Gradient Boosting` at `737.15s`), produced a compact `159 KB` artifact (vs `9.25 MB` for Extra Trees), and achieved the best MCC (`0.9943`), Recall (`0.9939`), Specificity (`0.9996`), F1 (`0.9967`), and Brier score (`0.00256`).
4. **Dataset Bias Caution:** As documented in `DATA_PREPROCESSING_REPORT.md` and `FEATURE_ENGINEERING_REPORT.md`, benign URLs in UCI PhiUSIIL are predominantly short root/homepage URLs (`benign path_length mean = 0.0`), while phishing URLs include deep paths and encodings. Therefore, `>0.99` validation scores on UCI PhiUSIIL represent **strong performance on this benchmark**, NOT guaranteed 99%+ real-world generalization—cross-dataset evaluation, adversarial URL perturbation testing, probability calibration, and threshold optimization remain mandatory in upcoming research days.
5. **Untouched Test Split:** Final evaluation on `test_features.csv` is deferred until final evaluation after calibration and threshold selection so `test` never leaks into model choice.

---

## 6. Generated Comparison Artifacts

- `research/results/model_comparison/model_comparison_val.csv`
- `research/results/model_comparison/experiment_records.json`
- `research/results/model_comparison/training_log.jsonl`
- `research/results/model_comparison/01_model_comparison_metrics.png`
- `research/results/model_comparison/02_roc_curves_val.png`
- `research/results/model_comparison/03_pr_curves_val.png`
- `research/results/model_comparison/04_confusion_matrices_val.png`
