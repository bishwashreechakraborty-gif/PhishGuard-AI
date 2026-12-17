# PHISHGUARD AI – Experiment Protocol

> **Status:** Template initialized. No experiments have been run.

## Mandatory Experiment Record Fields

Every experiment stored under `research/experiments/` must record:

1. **Experiment ID:** `TODO`
2. **Dataset Name, Version & SHA-256 Checksum:** `TODO`
3. **Dataset Source & License:** `TODO`
4. **Feature Configuration & Schema Version:** `TODO`
5. **Preprocessing Configuration:** `TODO`
6. **Model Architecture & Hyperparameters:** `TODO`
7. **Random Seed:** `TODO`
8. **Training Date (ISO-8601):** `TODO`
9. **Evaluation Protocol (Stratified / Domain-Grouped / Temporal / Cross-Dataset):** `TODO`
10. **Evaluation Metrics (Accuracy, Precision, Recall, Specificity, F1, Macro F1, ROC-AUC, PR-AUC, MCC, FPR, FNR, Brier Score):** `TODO`
11. **Model Artifact Location & Checksum:** `TODO`

## Leakage Prevention Rules

- Remove exact duplicate URLs before splitting.
- Evaluate domain-grouped splits so domains in test do not leak into training.
- Fit all scalers, encoders, and calibrators strictly inside training folds.
- Keep the final holdout test set untouched until final evaluation.
