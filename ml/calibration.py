"""Probability calibration, threshold optimization, and documented risk scoring (Day 14).

Uses validation data strictly for post-hoc calibration and threshold selection;
never touches the reserved final test set.

Clearly distinguishes four separate inference quantities:
1. raw_model_score: uncalibrated model margin / decision score / estimator score
2. calibrated_probability: post-hoc calibrated probability P(phishing | x) in [0, 1]
3. model_decision: binary classification decision ('phishing' vs 'legitimate') at threshold tau
4. application_risk_score: documented 0-100 operational score mapped monotonically around tau
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import matplotlib
import numpy as np
import pandas as pd
from sklearn.calibration import calibration_curve
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss, log_loss
from sklearn.model_selection import StratifiedGroupKFold

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.evaluate import compute_classification_metrics  # noqa: E402
from ml.train import DEFAULT_RANDOM_SEED, MODEL_ORDER  # noqa: E402


def _prob_to_logit(probs: np.ndarray, eps: float = 1e-6) -> np.ndarray:
    """Safely transform probability-like scores in [0, 1] to log-odds logits."""
    clipped = np.clip(np.asarray(probs, dtype=float), eps, 1.0 - eps)
    return np.log(clipped / (1.0 - clipped))


def extract_raw_model_score(estimator: Any, X_proc: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Return (raw_score, uncalibrated_score_0_1) cleanly separated by estimator type.

    raw_score: unbounded log-odds / margin / distance when available (e.g., XGBoost raw margin,
               LinearSVC decision function, LogisticRegression logit), or estimator tree vote fraction.
    uncalibrated_score_0_1: raw estimator output mapped to [0, 1] prior to post-hoc calibration.
    """
    if hasattr(estimator, "get_booster"):
        # XGBClassifier: output_margin=True gives exact raw additive log-odds before logistic link
        raw_prob = np.asarray(estimator.predict_proba(X_proc)[:, 1], dtype=float)
        raw_margin = np.asarray(
            estimator.predict(X_proc, output_margin=True),
            dtype=float,
        )
        return raw_margin, raw_prob

    if hasattr(estimator, "decision_function"):
        raw_margin = np.asarray(estimator.decision_function(X_proc), dtype=float)
        if hasattr(estimator, "predict_proba"):
            uncal_p = np.asarray(estimator.predict_proba(X_proc)[:, 1], dtype=float)
        else:
            uncal_p = 1.0 / (1.0 + np.exp(-np.clip(raw_margin, -30.0, 30.0)))
        return raw_margin, uncal_p

    # Tree / ensemble probability-vote models (DecisionTree, RandomForest, ExtraTrees, Calibrated SVM)
    uncal_p = np.asarray(estimator.predict_proba(X_proc)[:, 1], dtype=float)
    return _prob_to_logit(uncal_p), uncal_p


def compute_calibration_diagnostics(
    y_true: np.ndarray,
    probs: np.ndarray,
    *,
    n_bins: int = 10,
) -> dict[str, Any]:
    """Compute Brier score, Log Loss, Expected Calibration Error (ECE), and MCE."""
    y_arr = np.asarray(y_true, dtype=int)
    p_arr = np.clip(np.asarray(probs, dtype=float), 1e-7, 1.0 - 1e-7)

    brier = float(brier_score_loss(y_arr, p_arr))
    ll = float(log_loss(y_arr, p_arr, labels=[0, 1]))

    bins = np.linspace(0.0, 1.0, n_bins + 1)
    bin_ids = np.digitize(p_arr, bins[1:-1], right=True)
    ece = 0.0
    mce = 0.0
    n_total = len(y_arr)
    for b in range(n_bins):
        mask = bin_ids == b
        if np.any(mask):
            conf = float(np.mean(p_arr[mask]))
            acc = float(np.mean(y_arr[mask]))
            err = abs(acc - conf)
            ece += (float(np.sum(mask)) / n_total) * err
            mce = max(mce, err)

    frac_pos, mean_pred = calibration_curve(y_arr, p_arr, n_bins=n_bins, strategy="quantile")
    return {
        "brier_score": brier,
        "log_loss": ll,
        "ece": float(ece),
        "mce": float(mce),
        "curve_mean_predicted": [float(v) for v in mean_pred],
        "curve_fraction_positive": [float(v) for v in frac_pos],
    }


@dataclass
class PostHocCalibrator:
    """Reproducible post-hoc probability calibrator fitted strictly on validation outputs."""

    method: str  # "platt_sigmoid" | "isotonic"
    model_object: Any
    threshold: float = 0.50

    def predict_calibrated_probability(self, raw_scores_0_1: np.ndarray) -> np.ndarray:
        """Transform uncalibrated [0, 1] scores into calibrated probabilities."""
        p_arr = np.asarray(raw_scores_0_1, dtype=float)
        if self.method == "platt_sigmoid":
            logits = _prob_to_logit(p_arr).reshape(-1, 1)
            return np.asarray(self.model_object.predict_proba(logits)[:, 1], dtype=float)
        if self.method == "isotonic":
            return np.clip(np.asarray(self.model_object.predict(p_arr), dtype=float), 0.0, 1.0)
        raise ValueError(f"Unsupported calibration method: {self.method}")


def compute_application_risk_score(calibrated_prob: float, decision_threshold: float) -> dict[str, Any]:
    """Map calibrated probability P(phishing) to a documented 0-100 risk score and tier.

    Formula:
      - If P <= tau: risk = 50.0 * (P / tau)                 -> [0, 50]
      - If P >  tau: risk = 50.0 + 50.0 * (P - tau)/(1 - tau)-> (50, 100]
    This piecewise-linear calibration-anchored mapping ensures the validation-tuned
    classification threshold tau always aligns strictly with risk_score = 50.0.

    Risk tiers:
      - LOW:      risk < 25.0
      - MODERATE: 25.0 <= risk < 50.0
      - HIGH:     50.0 <= risk < 80.0
      - CRITICAL: risk >= 80.0
    """
    p = float(np.clip(calibrated_prob, 0.0, 1.0))
    tau = float(np.clip(decision_threshold, 1e-4, 1.0 - 1e-4))
    if p <= tau:
        risk = 50.0 * (p / tau)
    else:
        risk = 50.0 + 50.0 * ((p - tau) / (1.0 - tau))
    risk = round(float(np.clip(risk, 0.0, 100.0)), 2)

    if risk < 25.0:
        tier = "LOW"
    elif risk < 50.0:
        tier = "MODERATE"
    elif risk < 80.0:
        tier = "HIGH"
    else:
        tier = "CRITICAL"

    return {
        "application_risk_score": risk,
        "risk_tier": tier,
        "decision_threshold_used": tau,
    }


def format_prediction_outputs(
    *,
    raw_model_score: float,
    uncalibrated_score: float,
    calibrated_probability: float,
    decision_threshold: float,
) -> dict[str, Any]:
    """Return strictly separated model decision, raw score, probability, and risk score."""
    p_cal = float(np.clip(calibrated_probability, 0.0, 1.0))
    tau = float(decision_threshold)
    decision = "phishing" if p_cal >= tau else "legitimate"
    risk_info = compute_application_risk_score(p_cal, tau)
    return {
        "model_decision": decision,
        "raw_model_score": round(float(raw_model_score), 6),
        "uncalibrated_model_score_0_1": round(float(uncalibrated_score), 6),
        "calibrated_probability": round(p_cal, 6),
        "decision_threshold": round(tau, 4),
        "application_risk_score": risk_info["application_risk_score"],
        "risk_tier": risk_info["risk_tier"],
    }


def _fit_single_calibrator(method: str, raw_p: np.ndarray, y: np.ndarray) -> PostHocCalibrator:
    if method == "platt_sigmoid":
        lr = LogisticRegression(C=1e6, solver="lbfgs", max_iter=1000)
        lr.fit(_prob_to_logit(raw_p).reshape(-1, 1), y)
        return PostHocCalibrator(method="platt_sigmoid", model_object=lr)
    if method == "isotonic":
        iso = IsotonicRegression(y_min=0.0, y_max=1.0, out_of_bounds="clip")
        iso.fit(np.asarray(raw_p, dtype=float), y)
        return PostHocCalibrator(method="isotonic", model_object=iso)
    raise ValueError(f"Unknown method: {method}")


def evaluate_calibration_on_validation(
    raw_scores_0_1: np.ndarray,
    y_val: np.ndarray,
    val_domains: pd.Series | np.ndarray,
    *,
    n_splits: int = 5,
    random_seed: int = DEFAULT_RANDOM_SEED,
) -> tuple[dict[str, dict[str, Any]], dict[str, np.ndarray], PostHocCalibrator]:
    """Compare uncalibrated, cross-fitted Platt sigmoid, and cross-fitted Isotonic on val.

    Out-of-fold domain-grouped cross-fitting inside val prevents over-optimistic in-sample
    Brier reduction while keeping the test split completely untouched. Then fits the best
    calibrator on full val_features for downstream threshold tuning & serialization.
    """
    y_arr = np.asarray(y_val, dtype=int)
    p_arr = np.asarray(raw_scores_0_1, dtype=float)
    dom_arr = np.asarray(val_domains)

    n_unique_dom = len(np.unique(dom_arr))
    folds_n = min(n_splits, n_unique_dom)
    sgkf = StratifiedGroupKFold(n_splits=folds_n, shuffle=True, random_state=random_seed)
    splits = list(sgkf.split(p_arr.reshape(-1, 1), y_arr, groups=dom_arr))

    oof_preds: dict[str, np.ndarray] = {
        "uncalibrated": p_arr.copy(),
        "platt_sigmoid": np.zeros_like(p_arr, dtype=float),
        "isotonic": np.zeros_like(p_arr, dtype=float),
    }
    for method in ("platt_sigmoid", "isotonic"):
        for tr_i, va_i in splits:
            cal = _fit_single_calibrator(method, p_arr[tr_i], y_arr[tr_i])
            oof_preds[method][va_i] = cal.predict_calibrated_probability(p_arr[va_i])

    diagnostics = {
        name: compute_calibration_diagnostics(y_arr, probs)
        for name, probs in oof_preds.items()
    }

    best_method = min(
        ("platt_sigmoid", "isotonic"),
        key=lambda m: diagnostics[m]["brier_score"],
    )
    final_calibrator = _fit_single_calibrator(best_method, p_arr, y_arr)
    return diagnostics, oof_preds, final_calibrator


def optimize_thresholds(
    y_val: np.ndarray,
    calibrated_probs: np.ndarray,
    *,
    fnr_target: float = 0.005,
    thresholds: np.ndarray | None = None,
) -> tuple[pd.DataFrame, dict[str, dict[str, Any]]]:
    """Sweep decision thresholds on calibrated validation probabilities.

    Identifies:
    - default_050: standard 0.50 operating point
    - optimal_mcc: threshold maximizing MCC (tie-break Macro F1)
    - high_recall_security: highest Specificity threshold maintaining FNR <= fnr_target
      (falls back to lowest FNR threshold if fnr_target is unreachable)
    """
    y_arr = np.asarray(y_val, dtype=int)
    p_arr = np.asarray(calibrated_probs, dtype=float)
    if thresholds is None:
        grid = np.unique(
            np.concatenate(
                [
                    np.round(np.linspace(0.05, 0.95, 91), 4),
                    np.array([0.01, 0.02, 0.03, 0.97, 0.98, 0.99]),
                ]
            )
        )
    else:
        grid = np.asarray(thresholds, dtype=float)

    rows: list[dict[str, Any]] = []
    for tau in grid:
        y_pred = (p_arr >= tau).astype(int)
        m = compute_classification_metrics(y_arr, y_pred, p_arr)
        cm = m["confusion_matrix"]
        rows.append(
            {
                "threshold": float(tau),
                "accuracy": m["accuracy"],
                "precision": m["precision"],
                "recall": m["recall"],
                "specificity": m["specificity"],
                "f1": m["f1"],
                "macro_f1": m["macro_f1"],
                "mcc": m["mcc"],
                "fpr": m["fpr"],
                "fnr": m["fnr"],
                "youden_j": float(m["recall"] + m["specificity"] - 1.0),
                "tn": cm["tn"],
                "fp": cm["fp"],
                "fn": cm["fn"],
                "tp": cm["tp"],
            }
        )

    sweep_df = pd.DataFrame(rows)
    # 1. Default 0.50 (nearest grid point)
    idx_050 = int((sweep_df["threshold"] - 0.50).abs().idxmin())
    # 2. Optimal MCC (tie-break Macro F1, then Recall)
    idx_mcc = int(
        sweep_df.sort_values(by=["mcc", "macro_f1", "recall"], ascending=False).index[0]
    )
    # 3. High-Recall Security threshold (FNR <= fnr_target, maximizing Specificity then MCC)
    eligible = sweep_df[sweep_df["fnr"] <= fnr_target]
    if not eligible.empty:
        idx_sec = int(eligible.sort_values(by=["specificity", "mcc"], ascending=False).index[0])
    else:
        idx_sec = int(sweep_df.sort_values(by=["fnr", "mcc"], ascending=[True, False]).index[0])

    operating_points = {
        "default_050": sweep_df.loc[idx_050].to_dict(),
        "optimal_mcc": sweep_df.loc[idx_mcc].to_dict(),
        "high_recall_security": sweep_df.loc[idx_sec].to_dict(),
    }
    return sweep_df, operating_points


def run_calibration_experiments(
    *,
    data_dir: Path,
    model_dir: Path,
    metadata_dir: Path,
    output_dir: Path,
    calibrated_dir: Path,
    random_seed: int = DEFAULT_RANDOM_SEED,
) -> dict[str, Any]:
    """Run Day 14 probability calibration & threshold optimization across all 7 trained models."""
    output_dir.mkdir(parents=True, exist_ok=True)
    calibrated_dir.mkdir(parents=True, exist_ok=True)

    val_df = pd.read_csv(data_dir / "val_features.csv")
    y_val = val_df["label"].to_numpy(dtype=int)
    val_domains = val_df["domain"].astype(str)

    comparison_rows: list[dict[str, Any]] = []
    threshold_summaries: dict[str, Any] = {}
    curve_registry: dict[str, dict[str, Any]] = {}
    xgb_threshold_df: pd.DataFrame | None = None
    xgb_operating_points: dict[str, dict[str, Any]] | None = None
    xgb_cal_probs: np.ndarray | None = None
    xgb_raw_margin: np.ndarray | None = None

    for key in MODEL_ORDER:
        bundle = joblib.load(model_dir / f"{key}.joblib")
        est = bundle["estimator"]
        prep = bundle["preprocessor"]
        X_val_proc = prep.transform(val_df)

        raw_margin, raw_0_1 = extract_raw_model_score(est, X_val_proc)
        diagnostics, oof_preds, final_calibrator = evaluate_calibration_on_validation(
            raw_0_1, y_val, val_domains, random_seed=random_seed
        )

        best_method = final_calibrator.method
        best_oof_probs = oof_preds[best_method]
        sweep_df, ops = optimize_thresholds(y_val, best_oof_probs, fnr_target=0.005)
        final_calibrator.threshold = float(ops["optimal_mcc"]["threshold"])

        # Save calibrated bundle for this model separately (does not overwrite raw Day 12 .joblib)
        cal_path = calibrated_dir / f"{key}_calibrated.joblib"
        joblib.dump(
            {
                **bundle,
                "calibrator": final_calibrator,
                "calibrated_on": "val_features_domain_grouped",
                "selected_calibration_method": best_method,
                "operating_points": ops,
            },
            cal_path,
            compress=3,
        )

        for method_name in ("uncalibrated", "platt_sigmoid", "isotonic"):
            d = diagnostics[method_name]
            comparison_rows.append(
                {
                    "model_key": key,
                    "model_name": bundle["model_name"],
                    "calibration_variant": method_name,
                    "is_best_calibrated": method_name == best_method,
                    "brier_score": d["brier_score"],
                    "log_loss": d["log_loss"],
                    "ece": d["ece"],
                    "mce": d["mce"],
                }
            )

        threshold_summaries[key] = {
            "best_calibration_method": best_method,
            "uncalibrated_brier": diagnostics["uncalibrated"]["brier_score"],
            "calibrated_brier": diagnostics[best_method]["brier_score"],
            "uncalibrated_ece": diagnostics["uncalibrated"]["ece"],
            "calibrated_ece": diagnostics[best_method]["ece"],
            "operating_points": ops,
            "calibrated_artifact": str(cal_path),
        }

        if key in ("xgboost", "gradient_boosting", "random_forest", "logistic_regression", "svm"):
            curve_registry[key] = {
                "uncalibrated": diagnostics["uncalibrated"],
                "best_method": best_method,
                "calibrated": diagnostics[best_method],
            }

        if key == "xgboost":
            xgb_threshold_df = sweep_df
            xgb_operating_points = ops
            xgb_cal_probs = best_oof_probs
            xgb_raw_margin = raw_margin
            sweep_df.to_csv(output_dir / "threshold_sweep_xgboost.csv", index=False)

    cal_df = pd.DataFrame(comparison_rows)
    cal_df.to_csv(output_dir / "calibration_comparison.csv", index=False)

    _plot_calibration_and_thresholds(
        curve_registry=curve_registry,
        xgb_threshold_df=xgb_threshold_df,
        xgb_operating_points=xgb_operating_points,
        xgb_cal_probs=xgb_cal_probs,
        xgb_raw_margin=xgb_raw_margin,
        output_dir=output_dir,
    )

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "validation_rows": int(len(val_df)),
        "test_set_status": "UNTOUCHED_RESERVED_FOR_FINAL_EVALUATION",
        "risk_score_formula": "piecewise_linear_anchored_at_tau_equals_50",
        "models": threshold_summaries,
    }
    (output_dir / "calibration_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def _plot_calibration_and_thresholds(
    *,
    curve_registry: dict[str, dict[str, Any]],
    xgb_threshold_df: pd.DataFrame | None,
    xgb_operating_points: dict[str, dict[str, Any]] | None,
    xgb_cal_probs: np.ndarray | None,
    xgb_raw_margin: np.ndarray | None,
    output_dir: Path,
) -> None:
    """Generate reliability diagrams, threshold sweep curves, and 4-tier score mapping chart."""
    plt.rcParams.update({"figure.facecolor": "#ffffff", "axes.grid": True, "grid.alpha": 0.3})

    # 5. Calibration curves (Uncalibrated vs Calibrated across representative models)
    fig, axes = plt.subplots(1, 2, figsize=(13.5, 5.8))
    axes[0].plot([0, 1], [0, 1], "--", color="gray", label="Perfectly Calibrated")
    axes[1].plot([0, 1], [0, 1], "--", color="gray", label="Perfectly Calibrated")
    for key, rec in curve_registry.items():
        u = rec["uncalibrated"]
        c = rec["calibrated"]
        axes[0].plot(
            u["curve_mean_predicted"],
            u["curve_fraction_positive"],
            marker="o",
            linewidth=1.8,
            label=f"{key} (Brier={u['brier_score']:.5f})",
        )
        axes[1].plot(
            c["curve_mean_predicted"],
            c["curve_fraction_positive"],
            marker="s",
            linewidth=1.8,
            label=f"{key} [{rec['best_method']}] (Brier={c['brier_score']:.5f})",
        )
    axes[0].set_title("Uncalibrated Reliability Diagram (Quantile Bins)")
    axes[0].set_xlabel("Mean Predicted Score")
    axes[0].set_ylabel("Observed Phishing Fraction")
    axes[0].legend(fontsize=8)

    axes[1].set_title("Calibrated Reliability Diagram (OOF Val Cross-Fitted)")
    axes[1].set_xlabel("Mean Calibrated Probability")
    axes[1].set_ylabel("Observed Phishing Fraction")
    axes[1].legend(fontsize=8)

    fig.suptitle("Probability Calibration Curves: Uncalibrated vs. Post-Hoc Calibrated", fontsize=12.5)
    plt.tight_layout()
    fig.savefig(output_dir / "05_calibration_curves_all_models.png", dpi=180)
    plt.close(fig)

    # 6. Threshold optimization on XGBoost calibrated probabilities
    if xgb_threshold_df is not None and xgb_operating_points is not None:
        fig, axes = plt.subplots(1, 2, figsize=(13.5, 5.2))
        tau_vals = xgb_threshold_df["threshold"]
        axes[0].plot(tau_vals, xgb_threshold_df["mcc"], color="#B8860B", linewidth=2, label="MCC")
        axes[0].plot(tau_vals, xgb_threshold_df["recall"], color="#16A34A", linewidth=1.8, label="Recall")
        axes[0].plot(tau_vals, xgb_threshold_df["precision"], color="#2563EB", linewidth=1.8, label="Precision")
        t_mcc = xgb_operating_points["optimal_mcc"]["threshold"]
        t_sec = xgb_operating_points["high_recall_security"]["threshold"]
        axes[0].axvline(0.50, color="gray", linestyle=":", label="Default tau=0.50")
        axes[0].axvline(t_mcc, color="#B8860B", linestyle="--", label=f"Best MCC tau={t_mcc:.2f}")
        axes[0].axvline(t_sec, color="#DC2626", linestyle="-.", label=f"Security FNR<=0.5% tau={t_sec:.2f}")
        axes[0].set_ylim(0.95, 1.002)
        axes[0].set_xlabel("Decision Threshold (tau)")
        axes[0].set_ylabel("Metric Score")
        axes[0].set_title("Threshold Sweep: MCC, Recall & Precision (XGBoost)")
        axes[0].legend(fontsize=8, loc="lower center")

        axes[1].plot(tau_vals, xgb_threshold_df["fnr"] * 100, color="#DC2626", linewidth=2, label="FNR (%) - Missed Phishing")
        axes[1].plot(tau_vals, xgb_threshold_df["fpr"] * 100, color="#475569", linewidth=2, label="FPR (%) - False Alarms")
        axes[1].axvline(0.50, color="gray", linestyle=":")
        axes[1].axvline(t_mcc, color="#B8860B", linestyle="--")
        axes[1].axvline(t_sec, color="#DC2626", linestyle="-.")
        axes[1].set_xlabel("Decision Threshold (tau)")
        axes[1].set_ylabel("Error Rate (%)")
        axes[1].set_title("Miss Rate (FNR) vs False Alarm Rate (FPR) Trade-Off")
        axes[1].legend(fontsize=8.5)

        fig.suptitle("Day 14 Threshold Optimization on Calibrated Validation Probabilities", fontsize=12.5)
        plt.tight_layout()
        fig.savefig(output_dir / "06_threshold_optimization_xgboost.png", dpi=180)
        plt.close(fig)

    # 7. Raw score vs Calibrated Probability vs 0-100 Application Risk Score
    if xgb_cal_probs is not None and xgb_raw_margin is not None and xgb_operating_points is not None:
        tau_opt = float(xgb_operating_points["optimal_mcc"]["threshold"])
        sample_idx = np.linspace(0, len(xgb_cal_probs) - 1, min(1500, len(xgb_cal_probs)), dtype=int)
        m_sub = xgb_raw_margin[sample_idx]
        p_sub = xgb_cal_probs[sample_idx]
        risk_sub = np.array(
            [compute_application_risk_score(p, tau_opt)["application_risk_score"] for p in p_sub]
        )

        fig, axes = plt.subplots(1, 2, figsize=(13.5, 5.2))
        axes[0].scatter(m_sub, p_sub, s=8, alpha=0.35, color="#B8860B")
        axes[0].axhline(tau_opt, color="#DC2626", linestyle="--", label=f"Decision threshold tau={tau_opt:.2f}")
        axes[0].set_xlabel("Raw XGBoost Log-Odds Margin (Uncalibrated Score)")
        axes[0].set_ylabel("Calibrated Phishing Probability")
        axes[0].set_title("Raw Model Margin vs. Calibrated Probability")
        axes[0].legend(fontsize=8.5)

        p_grid = np.linspace(0.0, 1.0, 201)
        r_grid = [compute_application_risk_score(p, tau_opt)["application_risk_score"] for p in p_grid]
        axes[1].plot(p_grid, r_grid, color="#1E293B", linewidth=2.2, label="Application Risk Mapping")
        axes[1].scatter(p_sub, risk_sub, s=8, alpha=0.35, color="#D4AF37", label="Validation Samples")
        axes[1].axvline(tau_opt, color="#DC2626", linestyle="--", label=f"tau={tau_opt:.2f} -> Risk=50.0")
        axes[1].axhline(50.0, color="#DC2626", linestyle=":")
        axes[1].set_xlabel("Calibrated Phishing Probability")
        axes[1].set_ylabel("Application Risk Score (0 - 100)")
        axes[1].set_title("Calibrated Probability to Application Risk Score")
        axes[1].legend(fontsize=8.5)

        fig.suptitle("Separation of Raw Score, Calibrated Probability, Decision & Risk Score", fontsize=12.5)
        plt.tight_layout()
        fig.savefig(output_dir / "07_score_vs_prob_vs_risk_mapping.png", dpi=180)
        plt.close(fig)
