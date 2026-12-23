"""Model evaluation metrics, comparison tables, and visualizations for PhishGuard AI."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence

import matplotlib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

REQUIRED_METRIC_KEYS: tuple[str, ...] = (
    "accuracy",
    "precision",
    "recall",
    "specificity",
    "f1",
    "macro_f1",
    "roc_auc",
    "pr_auc",
    "mcc",
    "fpr",
    "fnr",
    "brier_score",
)


def compute_classification_metrics(
    y_true: Sequence[int] | np.ndarray,
    y_pred: Sequence[int] | np.ndarray,
    y_prob: Sequence[float] | np.ndarray | None = None,
) -> dict[str, Any]:
    """Compute full binary classification metrics (positive class = 1 / phishing).

    Explicitly includes Accuracy, Precision, Recall, Specificity, F1, Macro F1,
    ROC-AUC, PR-AUC, Matthews Correlation Coefficient (MCC), False Positive Rate
    (FPR), False Negative Rate (FNR), Brier Score, and Confusion Matrix counts.
    """
    y_true_arr = np.asarray(y_true, dtype=int)
    y_pred_arr = np.asarray(y_pred, dtype=int)

    tn, fp, fn, tp = confusion_matrix(y_true_arr, y_pred_arr, labels=[0, 1]).ravel()
    tn_i, fp_i, fn_i, tp_i = int(tn), int(fp), int(fn), int(tp)

    specificity = tn_i / (tn_i + fp_i) if (tn_i + fp_i) > 0 else 0.0
    fpr = fp_i / (fp_i + tn_i) if (fp_i + tn_i) > 0 else 0.0
    fnr = fn_i / (fn_i + tp_i) if (fn_i + tp_i) > 0 else 0.0

    roc_auc: float | None = None
    pr_auc: float | None = None
    brier: float | None = None
    if y_prob is not None:
        y_prob_arr = np.asarray(y_prob, dtype=float)
        if len(np.unique(y_true_arr)) == 2:
            roc_auc = float(roc_auc_score(y_true_arr, y_prob_arr))
            pr_auc = float(average_precision_score(y_true_arr, y_prob_arr))
        brier = float(brier_score_loss(y_true_arr, np.clip(y_prob_arr, 0.0, 1.0)))

    return {
        "accuracy": float(accuracy_score(y_true_arr, y_pred_arr)),
        "precision": float(precision_score(y_true_arr, y_pred_arr, zero_division=0)),
        "recall": float(recall_score(y_true_arr, y_pred_arr, zero_division=0)),
        "specificity": float(specificity),
        "f1": float(f1_score(y_true_arr, y_pred_arr, zero_division=0)),
        "macro_f1": float(f1_score(y_true_arr, y_pred_arr, average="macro", zero_division=0)),
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "mcc": float(matthews_corrcoef(y_true_arr, y_pred_arr)),
        "fpr": float(fpr),
        "fnr": float(fnr),
        "brier_score": brier,
        "confusion_matrix": {
            "tn": tn_i,
            "fp": fp_i,
            "fn": fn_i,
            "tp": tp_i,
        },
        "support_legitimate": int(tn_i + fp_i),
        "support_phishing": int(tp_i + fn_i),
    }


def rank_models_multi_metric(results: list[dict[str, Any]]) -> pd.DataFrame:
    """Build a comparison DataFrame ranked without relying on accuracy alone.

    Composite selection score balances:
    - MCC (0.30): full confusion-matrix correlation
    - Macro F1 (0.20): balanced class performance
    - Recall (0.20): phishing catch rate (prioritized per protocol)
    - PR-AUC (0.15): precision-recall trade-off on phishing detection
    - Specificity (0.15): legitimate-URL preservation (low FPR)
    """
    rows: list[dict[str, Any]] = []
    for entry in results:
        val = entry["validation_metrics"]
        cm = val["confusion_matrix"]
        pr_auc_val = val["pr_auc"] if val["pr_auc"] is not None else 0.0
        roc_auc_val = val["roc_auc"] if val["roc_auc"] is not None else 0.0
        brier_val = val["brier_score"] if val["brier_score"] is not None else np.nan
        composite = (
            0.30 * val["mcc"]
            + 0.20 * val["macro_f1"]
            + 0.20 * val["recall"]
            + 0.15 * pr_auc_val
            + 0.15 * val["specificity"]
        )
        rows.append(
            {
                "model_key": entry["model_key"],
                "model_name": entry["model_name"],
                "cv_mean_mcc": entry["cv_best_mean_metrics"]["mcc"],
                "cv_std_mcc": entry["cv_best_std_metrics"]["mcc"],
                "accuracy": val["accuracy"],
                "precision": val["precision"],
                "recall": val["recall"],
                "specificity": val["specificity"],
                "f1": val["f1"],
                "macro_f1": val["macro_f1"],
                "roc_auc": roc_auc_val,
                "pr_auc": pr_auc_val,
                "mcc": val["mcc"],
                "fpr": val["fpr"],
                "fnr": val["fnr"],
                "brier_score": brier_val,
                "tn": cm["tn"],
                "fp": cm["fp"],
                "fn": cm["fn"],
                "tp": cm["tp"],
                "composite_score": float(composite),
                "train_seconds": entry["training_duration_seconds"],
            }
        )

    df = pd.DataFrame(rows)
    if not df.empty:
        df = df.sort_values(
            by=["composite_score", "mcc", "recall", "macro_f1"],
            ascending=False,
        ).reset_index(drop=True)
        df.insert(0, "rank", range(1, len(df) + 1))
    return df


def save_comparison_table(df: pd.DataFrame, output_path: Path) -> Path:
    """Persist the ranked model comparison table as CSV."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)
    return output_path


def save_comparison_plots(
    df: pd.DataFrame,
    curve_data: dict[str, dict[str, np.ndarray]],
    y_val: np.ndarray,
    output_dir: Path,
) -> dict[str, Path]:
    """Generate publication-style Matplotlib evaluation figures on validation split."""
    output_dir.mkdir(parents=True, exist_ok=True)
    created: dict[str, Path] = {}

    # 1. Multi-metric bar comparison (excluding accuracy-only bias)
    metrics_to_plot = ["recall", "specificity", "precision", "macro_f1", "mcc", "pr_auc"]
    metric_labels = ["Recall", "Specificity", "Precision", "Macro F1", "MCC", "PR-AUC"]
    fig, ax = plt.subplots(figsize=(13, 6.5))
    x = np.arange(len(df))
    width = 0.13
    colors = ["#D4AF37", "#2B7A78", "#3B82F6", "#8B5CF6", "#EC4899", "#F59E0B"]
    for idx, (col, label, color) in enumerate(zip(metrics_to_plot, metric_labels, colors)):
        offset = (idx - (len(metrics_to_plot) - 1) / 2.0) * width
        ax.bar(x + offset, df[col].values, width=width, label=label, color=color, alpha=0.9)
    ax.set_xticks(x)
    ax.set_xticklabels(df["model_name"].tolist(), rotation=20, ha="right", fontsize=10)
    ax.set_ylim(0.0, 1.05)
    ax.set_ylabel("Score (0.0 - 1.0)")
    ax.set_title("PhishGuard AI - Validation Multi-Metric Comparison (Domain-Grouped Split)")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(ncol=3, loc="lower right", frameon=True)
    plt.tight_layout()
    metrics_path = output_dir / "01_model_comparison_metrics.png"
    fig.savefig(metrics_path, dpi=180)
    plt.close(fig)
    created["metrics_comparison"] = metrics_path

    # 2. ROC curves
    fig, ax = plt.subplots(figsize=(8.5, 6.5))
    for _, row in df.iterrows():
        key = row["model_key"]
        probs = curve_data[key]["y_prob"]
        fpr_curve, tpr_curve, _ = roc_curve(y_val, probs)
        ax.plot(
            fpr_curve,
            tpr_curve,
            linewidth=2.0,
            label=f"{row['model_name']} (AUC = {row['roc_auc']:.4f})",
        )
    ax.plot([0, 1], [0, 1], linestyle="--", color="gray", linewidth=1.2, label="Random Baseline")
    ax.set_xlabel("False Positive Rate (1 - Specificity)")
    ax.set_ylabel("True Positive Rate (Recall)")
    ax.set_title("Validation ROC Curves Across Locally Trained Models")
    ax.grid(True, linestyle="--", alpha=0.35)
    ax.legend(loc="lower right", fontsize=9)
    plt.tight_layout()
    roc_path = output_dir / "02_roc_curves_val.png"
    fig.savefig(roc_path, dpi=180)
    plt.close(fig)
    created["roc_curves"] = roc_path

    # 3. Precision-Recall curves
    fig, ax = plt.subplots(figsize=(8.5, 6.5))
    positive_rate = float(np.mean(y_val))
    for _, row in df.iterrows():
        key = row["model_key"]
        probs = curve_data[key]["y_prob"]
        prec_curve, rec_curve, _ = precision_recall_curve(y_val, probs)
        ax.plot(
            rec_curve,
            prec_curve,
            linewidth=2.0,
            label=f"{row['model_name']} (PR-AUC = {row['pr_auc']:.4f})",
        )
    ax.axhline(
        positive_rate,
        linestyle="--",
        color="gray",
        linewidth=1.2,
        label=f"No-Skill Baseline ({positive_rate:.3f})",
    )
    ax.set_xlabel("Recall (Phishing Detection Rate)")
    ax.set_ylabel("Precision")
    ax.set_title("Validation Precision-Recall Curves Across Locally Trained Models")
    ax.grid(True, linestyle="--", alpha=0.35)
    ax.legend(loc="lower left", fontsize=9)
    plt.tight_layout()
    pr_path = output_dir / "03_pr_curves_val.png"
    fig.savefig(pr_path, dpi=180)
    plt.close(fig)
    created["pr_curves"] = pr_path

    # 4. Confusion matrices grid
    n_models = len(df)
    ncols = 4
    nrows = int(np.ceil(n_models / ncols))
    fig, axes = plt.subplots(nrows, ncols, figsize=(15, 3.8 * nrows))
    axes_flat = np.asarray(axes).reshape(-1)
    for idx, (_, row) in enumerate(df.iterrows()):
        ax = axes_flat[idx]
        cm_mat = np.array([[row["tn"], row["fp"]], [row["fn"], row["tp"]]], dtype=int)
        ax.imshow(cm_mat, cmap="YlOrBr", aspect="auto")
        ax.set_title(f"{row['model_name']}\nMCC={row['mcc']:.4f}", fontsize=10)
        ax.set_xticks([0, 1])
        ax.set_yticks([0, 1])
        ax.set_xticklabels(["Pred Legit", "Pred Phish"], fontsize=8)
        ax.set_yticklabels(["True Legit", "True Phish"], fontsize=8)
        thresh = cm_mat.max() / 2.0
        for r in range(2):
            for c in range(2):
                val_txt = f"{cm_mat[r, c]:,}"
                color_txt = "white" if cm_mat[r, c] > thresh else "black"
                ax.text(c, r, val_txt, ha="center", va="center", color=color_txt, fontsize=9, fontweight="bold")

    for extra_idx in range(n_models, len(axes_flat)):
        axes_flat[extra_idx].axis("off")

    fig.suptitle("Validation Confusion Matrices (Untouched Test Split Reserved)", fontsize=12)
    plt.tight_layout()
    cm_path = output_dir / "04_confusion_matrices_val.png"
    fig.savefig(cm_path, dpi=180)
    plt.close(fig)
    created["confusion_matrices"] = cm_path

    return created
