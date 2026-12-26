"""Local SHAP explainability, stability analysis, and Day 14 runner (PHISHGUARD AI).

Generates genuine model-derived explanations without external APIs or test-set leakage:
1. Global SHAP feature importance across validation samples
2. Local prediction explanations (top-5 features, positive & negative contributions)
3. Feature importance stability across 5 domain-grouped CV folds and 5 model families
4. Publication-ready SHAP summary, bar, local waterfall, and stability visualizations
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import matplotlib
import numpy as np
import pandas as pd
import shap
from scipy.stats import spearmanr
from sklearn.model_selection import StratifiedGroupKFold

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.ml.feature_extractor import FEATURE_SCHEMA_V3, LexicalFeatureExtractor  # noqa: E402
from app.ml.preprocessing import FeaturePreprocessor  # noqa: E402
from ml.calibration import (  # noqa: E402
    extract_raw_model_score,
    format_prediction_outputs,
    run_calibration_experiments,
)
from ml.train import DEFAULT_RANDOM_SEED, MODEL_SPECS  # noqa: E402

DEFAULT_DATA_DIR = PROJECT_ROOT / "data" / "cleaned" / "uci_phiusiil"
DEFAULT_MODEL_DIR = PROJECT_ROOT / "models" / "trained"
DEFAULT_METADATA_DIR = PROJECT_ROOT / "models" / "metadata"
DEFAULT_CALIBRATED_DIR = PROJECT_ROOT / "models" / "calibrated"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "research" / "results" / "explainability"


def _normalize_shap_output(
    shap_vals: Any,
    expected_val: Any,
) -> tuple[np.ndarray, float]:
    """Normalize SHAP output across tree/linear explainers into (n, d) positive-class matrix."""
    if isinstance(shap_vals, list):
        arr = np.asarray(shap_vals[1], dtype=float)
        base = float(np.asarray(expected_val).reshape(-1)[1])
        return arr, base

    arr = np.asarray(shap_vals, dtype=float)
    if arr.ndim == 3:
        arr = arr[:, :, 1]
        exp_arr = np.asarray(expected_val, dtype=float).reshape(-1)
        base = float(exp_arr[1] if len(exp_arr) > 1 else exp_arr[0])
        return arr, base

    exp_arr = np.asarray(expected_val, dtype=float).reshape(-1)
    base = float(exp_arr[0])
    return arr, base


def compute_shap_values_for_bundle(
    model_key: str,
    estimator: Any,
    X_proc: np.ndarray,
    *,
    background_proc: np.ndarray | None = None,
) -> tuple[np.ndarray, float]:
    """Compute exact local SHAP values for a fitted estimator using model-appropriate explainer."""
    if model_key in ("xgboost", "gradient_boosting", "decision_tree", "random_forest", "extra_trees"):
        explainer = shap.TreeExplainer(estimator)
        raw_vals = explainer.shap_values(X_proc)
        return _normalize_shap_output(raw_vals, explainer.expected_value)

    if model_key == "logistic_regression":
        bg = background_proc if background_proc is not None else X_proc
        explainer = shap.LinearExplainer(estimator, bg)
        raw_vals = explainer.shap_values(X_proc)
        return _normalize_shap_output(raw_vals, explainer.expected_value)

    raise ValueError(f"Unsupported SHAP model_key '{model_key}'.")


def format_local_explanation(
    *,
    shap_row: np.ndarray,
    base_value: float,
    feature_names: tuple[str, ...] | list[str],
    raw_feature_dict: dict[str, Any],
    top_k: int = 5,
) -> dict[str, Any]:
    """Format one instance's SHAP values into top-k, positive, and negative contributions."""
    rows: list[dict[str, Any]] = []
    for feat, s_val in zip(feature_names, shap_row):
        s_float = float(s_val)
        rows.append(
            {
                "feature": feat,
                "feature_value": float(raw_feature_dict.get(feat, 0.0)),
                "shap_contribution": round(s_float, 6),
                "abs_shap": round(abs(s_float), 6),
                "direction": "increases_phishing_risk" if s_float > 0 else ("decreases_phishing_risk" if s_float < 0 else "neutral"),
            }
        )

    rows_sorted = sorted(rows, key=lambda r: r["abs_shap"], reverse=True)
    positive = sorted(
        [r for r in rows if r["shap_contribution"] > 0],
        key=lambda r: r["shap_contribution"],
        reverse=True,
    )
    negative = sorted(
        [r for r in rows if r["shap_contribution"] < 0],
        key=lambda r: r["shap_contribution"],
    )

    return {
        "base_value": round(float(base_value), 6),
        "shap_sum": round(float(np.sum(shap_row)), 6),
        "predicted_margin_from_shap": round(float(base_value + np.sum(shap_row)), 6),
        "top_5_influential_features": rows_sorted[:top_k],
        "positive_contributions": positive[:top_k],
        "negative_contributions": negative[:top_k],
        "total_positive_shap": round(float(sum(r["shap_contribution"] for r in positive)), 6),
        "total_negative_shap": round(float(sum(r["shap_contribution"] for r in negative)), 6),
    }


def explain_single_url(
    url: str,
    calibrated_bundle: dict[str, Any],
    *,
    extractor: LexicalFeatureExtractor | None = None,
    top_k: int = 5,
) -> dict[str, Any]:
    """Produce a complete prediction + local SHAP explanation for a single URL offline."""
    fe = extractor or LexicalFeatureExtractor()
    raw_features = fe.extract(url)
    prep: FeaturePreprocessor = calibrated_bundle["preprocessor"]
    est = calibrated_bundle["estimator"]
    calibrator = calibrated_bundle["calibrator"]
    model_key = calibrated_bundle["model_key"]

    X_proc = prep.transform(raw_features)
    raw_margin, raw_0_1 = extract_raw_model_score(est, X_proc)
    cal_prob = float(calibrator.predict_calibrated_probability(raw_0_1)[0])
    tau = float(calibrator.threshold)

    shap_matrix, base_val = compute_shap_values_for_bundle(model_key, est, X_proc)
    local_exp = format_local_explanation(
        shap_row=shap_matrix[0],
        base_value=base_val,
        feature_names=calibrated_bundle["selected_features"],
        raw_feature_dict=raw_features,
        top_k=top_k,
    )
    scores = format_prediction_outputs(
        raw_model_score=float(raw_margin[0]),
        uncalibrated_score=float(raw_0_1[0]),
        calibrated_probability=cal_prob,
        decision_threshold=tau,
    )
    return {
        "url": url,
        "model_key": model_key,
        "model_name": calibrated_bundle.get("model_name", model_key),
        "calibration_method": calibrator.method,
        "prediction": scores,
        "explanation": local_exp,
    }


def _jaccard_top_k(list_a: list[str], list_b: list[str], k: int) -> float:
    sa, sb = set(list_a[:k]), set(list_b[:k])
    return float(len(sa & sb) / len(sa | sb)) if (sa | sb) else 1.0


def compute_cross_fold_shap_stability(
    X_train_df: pd.DataFrame,
    y_train: np.ndarray,
    train_domains: pd.Series | np.ndarray,
    X_eval_df: pd.DataFrame,
    *,
    xgb_params: dict[str, Any],
    n_splits: int = 5,
    random_seed: int = DEFAULT_RANDOM_SEED,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Train XGBoost across CV folds and measure global SHAP ranking stability."""
    sgkf = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=random_seed)
    folds = list(sgkf.split(X_train_df, y_train, groups=np.asarray(train_domains)))

    # Keep common canonical active feature columns across folds
    common_prep = FeaturePreprocessor(expected_features=FEATURE_SCHEMA_V3, scale_features=True, drop_zero_variance=True)
    common_prep.fit(X_train_df)
    active_cols = list(common_prep.selected_features_)

    fold_vectors: dict[int, pd.Series] = {}
    fold_rankings: dict[int, list[str]] = {}
    for f_idx, (tr_i, _) in enumerate(folds):
        fold_prep = FeaturePreprocessor(
            expected_features=tuple(active_cols), scale_features=True, drop_zero_variance=False
        )
        X_tr_f = fold_prep.fit_transform(X_train_df.iloc[tr_i])
        X_ev_f = fold_prep.transform(X_eval_df)

        est = MODEL_SPECS["xgboost"].factory(xgb_params, random_seed)
        est.fit(X_tr_f, y_train[tr_i])

        shap_mat, _ = compute_shap_values_for_bundle("xgboost", est, X_ev_f)
        mean_abs = pd.Series(np.mean(np.abs(shap_mat), axis=0), index=active_cols)
        fold_vectors[f_idx] = mean_abs
        fold_rankings[f_idx] = mean_abs.sort_values(ascending=False).index.tolist()

    # Compute rank table & pairwise Spearman correlation across folds
    rank_df = pd.DataFrame({f"fold_{i}_mean_abs_shap": s for i, s in fold_vectors.items()})
    for i in range(len(folds)):
        rank_df[f"fold_{i}_rank"] = rank_df[f"fold_{i}_mean_abs_shap"].rank(ascending=False, method="min")
    rank_cols = [f"fold_{i}_rank" for i in range(len(folds))]
    rank_df["mean_rank"] = rank_df[rank_cols].mean(axis=1)
    rank_df["rank_std"] = rank_df[rank_cols].std(axis=1, ddof=0)
    rank_df["mean_abs_shap_avg"] = rank_df[[f"fold_{i}_mean_abs_shap" for i in range(len(folds))]].mean(axis=1)
    rank_df["mean_abs_shap_std"] = rank_df[[f"fold_{i}_mean_abs_shap" for i in range(len(folds))]].std(axis=1, ddof=0)
    rank_df = rank_df.sort_values(by="mean_abs_shap_avg", ascending=False).reset_index().rename(columns={"index": "feature"})

    n_f = len(folds)
    spearman_mat = np.ones((n_f, n_f), dtype=float)
    jaccard5_vals: list[float] = []
    jaccard10_vals: list[float] = []
    for i in range(n_f):
        for j in range(i + 1, n_f):
            rho = float(spearmanr(fold_vectors[i].values, fold_vectors[j].values).statistic)
            spearman_mat[i, j] = rho
            spearman_mat[j, i] = rho
            jaccard5_vals.append(_jaccard_top_k(fold_rankings[i], fold_rankings[j], 5))
            jaccard10_vals.append(_jaccard_top_k(fold_rankings[i], fold_rankings[j], 10))

    off_diag = spearman_mat[np.triu_indices(n_f, k=1)]
    stats = {
        "n_folds": n_f,
        "mean_pairwise_spearman_rho": float(np.mean(off_diag)) if len(off_diag) else 1.0,
        "min_pairwise_spearman_rho": float(np.min(off_diag)) if len(off_diag) else 1.0,
        "mean_top5_jaccard": float(np.mean(jaccard5_vals)) if jaccard5_vals else 1.0,
        "mean_top10_jaccard": float(np.mean(jaccard10_vals)) if jaccard10_vals else 1.0,
        "spearman_matrix": spearman_mat.tolist(),
    }
    return rank_df, stats


def compute_cross_model_shap_stability(
    bundles: dict[str, dict[str, Any]],
    X_sample_df: pd.DataFrame,
    X_bg_df: pd.DataFrame,
    *,
    rf_max_samples: int = 250,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Compare global SHAP feature rankings across distinct trained model families."""
    model_keys = ("xgboost", "gradient_boosting", "decision_tree", "random_forest", "logistic_regression")
    vectors: dict[str, pd.Series] = {}
    rankings: dict[str, list[str]] = {}

    for key in model_keys:
        if key not in bundles:
            continue
        b = bundles[key]
        prep: FeaturePreprocessor = b["preprocessor"]
        feats = list(b["selected_features"])
        df_sub = X_sample_df.iloc[:rf_max_samples] if key == "random_forest" else X_sample_df
        X_proc = prep.transform(df_sub)
        X_bg_proc = prep.transform(X_bg_df) if key == "logistic_regression" else None

        shap_mat, _ = compute_shap_values_for_bundle(
            key, b["estimator"], X_proc, background_proc=X_bg_proc
        )
        mean_abs = pd.Series(np.mean(np.abs(shap_mat), axis=0), index=feats)
        norm_abs = mean_abs / mean_abs.sum() if mean_abs.sum() > 0 else mean_abs
        vectors[key] = norm_abs
        rankings[key] = norm_abs.sort_values(ascending=False).index.tolist()

    # Align indices on active features
    keys_present = list(vectors.keys())
    imp_df = pd.DataFrame({f"{k}_shap_share": vectors[k] for k in keys_present}).fillna(0.0)
    for k in keys_present:
        imp_df[f"{k}_rank"] = imp_df[f"{k}_shap_share"].rank(ascending=False, method="min")
    imp_df = imp_df.sort_values(by=f"{keys_present[0]}_shap_share", ascending=False).reset_index().rename(
        columns={"index": "feature"}
    )

    m_n = len(keys_present)
    spearman_mat = np.ones((m_n, m_n), dtype=float)
    jaccard5_pairs: dict[str, float] = {}
    for i in range(m_n):
        for j in range(i + 1, m_n):
            ki, kj = keys_present[i], keys_present[j]
            v1 = imp_df[f"{ki}_shap_share"].values
            v2 = imp_df[f"{kj}_shap_share"].values
            rho = float(spearmanr(v1, v2).statistic)
            spearman_mat[i, j] = rho
            spearman_mat[j, i] = rho
            jaccard5_pairs[f"{ki}__vs__{kj}"] = _jaccard_top_k(rankings[ki], rankings[kj], 5)

    stats = {
        "models_compared": keys_present,
        "spearman_matrix": spearman_mat.tolist(),
        "top5_jaccard_pairs": jaccard5_pairs,
    }
    return imp_df, stats


def run_explainability_and_calibration_suite(
    *,
    data_dir: Path = DEFAULT_DATA_DIR,
    model_dir: Path = DEFAULT_MODEL_DIR,
    metadata_dir: Path = DEFAULT_METADATA_DIR,
    calibrated_dir: Path = DEFAULT_CALIBRATED_DIR,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    global_sample_size: int = 2000,
    fold_sample_size: int = 1000,
    rf_sample_size: int = 250,
    n_cv_splits: int = 5,
    random_seed: int = DEFAULT_RANDOM_SEED,
) -> dict[str, Any]:
    """Run Day 14 calibration, thresholding, and SHAP explainability suite on validation data."""
    output_dir.mkdir(parents=True, exist_ok=True)

    print("[Day 14] 1/5 Running probability calibration & threshold optimization on val...", flush=True)
    cal_summary = run_calibration_experiments(
        data_dir=data_dir,
        model_dir=model_dir,
        metadata_dir=metadata_dir,
        output_dir=output_dir,
        calibrated_dir=calibrated_dir,
        random_seed=random_seed,
    )

    print("[Day 14] 2/5 Computing global XGBoost SHAP summary on validation sample...", flush=True)
    train_df = pd.read_csv(data_dir / "train_features.csv")
    val_df = pd.read_csv(data_dir / "val_features.csv")
    val_urls_df = pd.read_csv(data_dir / "val.csv") if (data_dir / "val.csv").exists() else None

    xgb_cal_bundle = joblib.load(calibrated_dir / "xgboost_calibrated.joblib")
    xgb_prep: FeaturePreprocessor = xgb_cal_bundle["preprocessor"]
    xgb_est = xgb_cal_bundle["estimator"]
    xgb_feats = list(xgb_cal_bundle["selected_features"])

    # Deterministic stratified validation subsample for global SHAP summary
    rng = np.random.default_rng(random_seed)
    sample_n = min(global_sample_size, len(val_df))
    pos_idx = np.where(val_df["label"].to_numpy() == 1)[0]
    neg_idx = np.where(val_df["label"].to_numpy() == 0)[0]
    n_pos = int(round(sample_n * len(pos_idx) / len(val_df)))
    n_neg = sample_n - n_pos
    chosen_idx = np.concatenate(
        [
            rng.choice(pos_idx, size=min(n_pos, len(pos_idx)), replace=False),
            rng.choice(neg_idx, size=min(n_neg, len(neg_idx)), replace=False),
        ]
    )
    rng.shuffle(chosen_idx)
    val_sample_df = val_df.iloc[chosen_idx].reset_index(drop=True)
    X_val_sample_proc = xgb_prep.transform(val_sample_df)

    xgb_shap_sample, xgb_base = compute_shap_values_for_bundle("xgboost", xgb_est, X_val_sample_proc)
    mean_abs_global = np.mean(np.abs(xgb_shap_sample), axis=0)
    mean_signed_phish = np.mean(xgb_shap_sample[val_sample_df["label"].to_numpy() == 1], axis=0)
    mean_signed_legit = np.mean(xgb_shap_sample[val_sample_df["label"].to_numpy() == 0], axis=0)
    gain_vals = np.asarray(xgb_est.feature_importances_, dtype=float)
    if gain_vals.sum() > 0:
        gain_vals = gain_vals / gain_vals.sum()

    global_shap_df = pd.DataFrame(
        {
            "feature": xgb_feats,
            "mean_abs_shap": mean_abs_global,
            "shap_share": mean_abs_global / mean_abs_global.sum() if mean_abs_global.sum() > 0 else mean_abs_global,
            "mean_shap_phishing": mean_signed_phish,
            "mean_shap_legitimate": mean_signed_legit,
            "xgb_gain_share": gain_vals,
        }
    ).sort_values(by="mean_abs_shap", ascending=False).reset_index(drop=True)
    global_shap_df.to_csv(output_dir / "global_shap_xgboost.csv", index=False)

    print("[Day 14] 3/5 Extracting local SHAP explanations (TP, TN, FP, FN cases)...", flush=True)
    X_val_all_proc = xgb_prep.transform(val_df)
    raw_margin_all, raw_0_1_all = extract_raw_model_score(xgb_est, X_val_all_proc)
    cal_prob_all = xgb_cal_bundle["calibrator"].predict_calibrated_probability(raw_0_1_all)
    tau_xgb = float(cal_summary["models"]["xgboost"]["operating_points"]["optimal_mcc"]["threshold"])
    y_val_all = val_df["label"].to_numpy(dtype=int)
    pred_all = (cal_prob_all >= tau_xgb).astype(int)

    tp_idx = np.where((y_val_all == 1) & (pred_all == 1))[0]
    tn_idx = np.where((y_val_all == 0) & (pred_all == 0))[0]
    fp_idx = np.where((y_val_all == 0) & (pred_all == 1))[0]
    fn_idx = np.where((y_val_all == 1) & (pred_all == 0))[0]

    case_specs: list[tuple[str, int]] = []
    if len(tp_idx):
        case_specs.append(("True Positive (Phishing Caught)", int(tp_idx[np.argmax(cal_prob_all[tp_idx])])))
    if len(tn_idx):
        case_specs.append(("True Negative (Legitimate Verified)", int(tn_idx[np.argmin(cal_prob_all[tn_idx])])))
    if len(fp_idx):
        case_specs.append(("False Positive (Legitimate Flagged)", int(fp_idx[np.argmax(cal_prob_all[fp_idx])])))
    if len(fn_idx):
        case_specs.append(("False Negative (Phishing Missed)", int(fn_idx[np.argmin(cal_prob_all[fn_idx])])))

    local_cases: list[dict[str, Any]] = []
    case_indices = [idx for _, idx in case_specs]
    if case_indices:
        case_shap_mat, case_base = compute_shap_values_for_bundle(
            "xgboost", xgb_est, X_val_all_proc[case_indices]
        )
        for row_pos, (case_label, val_row_idx) in enumerate(case_specs):
            raw_feat_row = val_df.iloc[val_row_idx][list(FEATURE_SCHEMA_V3)].to_dict()
            exp_obj = format_local_explanation(
                shap_row=case_shap_mat[row_pos],
                base_value=case_base,
                feature_names=xgb_feats,
                raw_feature_dict=raw_feat_row,
                top_k=5,
            )
            url_str = (
                str(val_urls_df.iloc[val_row_idx]["raw_url"])
                if val_urls_df is not None and "raw_url" in val_urls_df.columns
                else f"val_row_{val_row_idx}"
            )
            domain_str = str(val_df.iloc[val_row_idx]["domain"])
            scores_obj = format_prediction_outputs(
                raw_model_score=float(raw_margin_all[val_row_idx]),
                uncalibrated_score=float(raw_0_1_all[val_row_idx]),
                calibrated_probability=float(cal_prob_all[val_row_idx]),
                decision_threshold=tau_xgb,
            )
            local_cases.append(
                {
                    "case_type": case_label,
                    "val_index": val_row_idx,
                    "true_label": "phishing" if int(y_val_all[val_row_idx]) == 1 else "legitimate",
                    "domain": domain_str,
                    "url": url_str,
                    "prediction": scores_obj,
                    "explanation": exp_obj,
                }
            )
    (output_dir / "local_explanations_cases.json").write_text(
        json.dumps(local_cases, indent=2), encoding="utf-8"
    )

    print("[Day 14] 4/5 Analyzing cross-fold & cross-model SHAP stability...", flush=True)
    eval_fold_df = val_sample_df.iloc[: min(fold_sample_size, len(val_sample_df))]
    cross_fold_df, cross_fold_stats = compute_cross_fold_shap_stability(
        train_df[list(FEATURE_SCHEMA_V3)],
        train_df["label"].to_numpy(dtype=int),
        train_df["domain"].astype(str),
        eval_fold_df,
        xgb_params=xgb_cal_bundle["hyperparameters"],
        n_splits=n_cv_splits,
        random_seed=random_seed,
    )
    cross_fold_df.to_csv(output_dir / "shap_stability_cross_fold.csv", index=False)

    all_bundles = {
        k: joblib.load(model_dir / f"{k}.joblib")
        for k in ("xgboost", "gradient_boosting", "decision_tree", "random_forest", "logistic_regression")
    }
    bg_df = train_df[list(FEATURE_SCHEMA_V3)].iloc[: min(500, len(train_df))]
    cross_model_df, cross_model_stats = compute_cross_model_shap_stability(
        all_bundles,
        eval_fold_df,
        bg_df,
        rf_max_samples=rf_sample_size,
    )
    cross_model_df.to_csv(output_dir / "shap_stability_cross_model.csv", index=False)

    print("[Day 14] 5/5 Rendering SHAP & stability visualizations...", flush=True)
    _plot_shap_visualizations(
        xgb_shap_sample=xgb_shap_sample,
        X_val_sample_df=val_sample_df[xgb_feats],
        global_shap_df=global_shap_df,
        local_cases=local_cases,
        cross_fold_stats=cross_fold_stats,
        cross_model_stats=cross_model_stats,
        output_dir=output_dir,
    )

    summary = {
        "experiment_batch_id": "EXP-DAY14-EXPLAINABILITY-CALIBRATION",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "test_set_status": "UNTOUCHED_RESERVED_FOR_FINAL_EVALUATION",
        "global_shap_sample_size": int(len(val_sample_df)),
        "top_10_global_shap_xgboost": global_shap_df.head(10).to_dict(orient="records"),
        "local_case_count": len(local_cases),
        "cross_fold_stability": cross_fold_stats,
        "cross_model_stability": cross_model_stats,
        "calibration_summary": cal_summary,
    }
    (output_dir / "explainability_summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    print(f"[Day 14] Complete! All artifacts written to {output_dir}", flush=True)
    return summary


def _plot_shap_visualizations(
    *,
    xgb_shap_sample: np.ndarray,
    X_val_sample_df: pd.DataFrame,
    global_shap_df: pd.DataFrame,
    local_cases: list[dict[str, Any]],
    cross_fold_stats: dict[str, Any],
    cross_model_stats: dict[str, Any],
    output_dir: Path,
) -> None:
    """Render global SHAP beeswarm, global bar, local case bars, and stability heatmaps."""
    plt.rcParams.update({"figure.facecolor": "#ffffff"})

    # 1. SHAP Beeswarm Summary Plot
    fig = plt.figure(figsize=(11, 7.5))
    shap.summary_plot(
        xgb_shap_sample,
        X_val_sample_df,
        max_display=15,
        show=False,
        plot_size=None,
    )
    plt.title("XGBoost Global SHAP Summary (Validation Sample, Top 15 Features)", fontsize=12)
    plt.tight_layout()
    plt.savefig(output_dir / "01_shap_global_summary_xgboost.png", dpi=180, bbox_inches="tight")
    plt.close("all")

    # 2. Global Mean |SHAP| vs Gain Bar Plot
    top15 = global_shap_df.head(15).iloc[::-1]
    fig, ax = plt.subplots(figsize=(10.5, 6.8))
    y_pos = np.arange(len(top15))
    h = 0.38
    ax.barh(y_pos + h / 2, top15["shap_share"], height=h, color="#D4AF37", label="Mean |SHAP| Share (Validation)")
    ax.barh(y_pos - h / 2, top15["xgb_gain_share"], height=h, color="#334155", label="XGBoost Split Gain Share (Train)")
    ax.set_yticks(y_pos)
    ax.set_yticklabels(top15["feature"].tolist(), fontsize=9.5)
    ax.set_xlabel("Normalized Attribution Share")
    ax.set_title("Global Feature Importance: XGBoost Mean |SHAP| vs. Split Gain (Top 15)")
    ax.grid(axis="x", linestyle="--", alpha=0.35)
    ax.legend(loc="lower right")
    plt.tight_layout()
    fig.savefig(output_dir / "02_shap_global_bar_xgboost.png", dpi=180)
    plt.close(fig)

    # 3. Local Prediction Explanations (TP, TN, FP, FN)
    if local_cases:
        n_cases = len(local_cases)
        ncols = 2
        nrows = int(np.ceil(n_cases / ncols))
        fig, axes = plt.subplots(nrows, ncols, figsize=(14.5, 4.8 * nrows))
        axes_flat = np.asarray(axes).reshape(-1)
        for idx, case in enumerate(local_cases):
            ax = axes_flat[idx]
            top_feats = case["explanation"]["top_5_influential_features"][::-1]
            labels = [f"{r['feature']}={r['feature_value']:.3g}" for r in top_feats]
            vals = [r["shap_contribution"] for r in top_feats]
            colors = ["#DC2626" if v > 0 else "#2563EB" for v in vals]
            ax.barh(labels, vals, color=colors)
            ax.axvline(0.0, color="black", linewidth=0.9)
            pred = case["prediction"]
            ax.set_title(
                f"{case['case_type']}\n"
                f"CalProb={pred['calibrated_probability']:.4f} | Risk={pred['application_risk_score']:.1f} ({pred['risk_tier']})",
                fontsize=9.5,
            )
            ax.set_xlabel("SHAP Contribution (+Phishing / -Legitimate)")
            ax.grid(axis="x", linestyle="--", alpha=0.35)
        for extra in range(n_cases, len(axes_flat)):
            axes_flat[extra].axis("off")
        fig.suptitle("Local SHAP Feature Contributions Across Real Validation Cases", fontsize=12.5)
        plt.tight_layout()
        fig.savefig(output_dir / "03_shap_local_waterfall_cases.png", dpi=180)
        plt.close(fig)

    # 4. Stability Heatmaps (Cross-Fold & Cross-Model Spearman Rank Correlation)
    fig, axes = plt.subplots(1, 2, figsize=(13.5, 5.4))
    fold_mat = np.asarray(cross_fold_stats["spearman_matrix"], dtype=float)
    im1 = axes[0].imshow(fold_mat, cmap="YlOrBr", vmin=0.5, vmax=1.0)
    n_f = len(fold_mat)
    axes[0].set_xticks(range(n_f))
    axes[0].set_yticks(range(n_f))
    axes[0].set_xticklabels([f"Fold {i}" for i in range(n_f)])
    axes[0].set_yticklabels([f"Fold {i}" for i in range(n_f)])
    axes[0].set_title(
        f"XGBoost SHAP Cross-Fold Stability\nMean Spearman rho={cross_fold_stats['mean_pairwise_spearman_rho']:.4f}, Top-5 Jaccard={cross_fold_stats['mean_top5_jaccard']:.3f}",
        fontsize=9.5,
    )
    for r in range(n_f):
        for c in range(n_f):
            axes[0].text(c, r, f"{fold_mat[r, c]:.3f}", ha="center", va="center", color="white" if fold_mat[r, c] > 0.78 else "black", fontsize=8.5, fontweight="bold")
    fig.colorbar(im1, ax=axes[0], fraction=0.046, pad=0.04)

    mod_mat = np.asarray(cross_model_stats["spearman_matrix"], dtype=float)
    mod_labels = [m.replace("_", "\n") for m in cross_model_stats["models_compared"]]
    im2 = axes[1].imshow(mod_mat, cmap="YlGnBu", vmin=0.0, vmax=1.0)
    n_m = len(mod_mat)
    axes[1].set_xticks(range(n_m))
    axes[1].set_yticks(range(n_m))
    axes[1].set_xticklabels(mod_labels, fontsize=8)
    axes[1].set_yticklabels(mod_labels, fontsize=8)
    axes[1].set_title("Cross-Model Global SHAP Rank Correlation (Spearman rho)", fontsize=9.5)
    for r in range(n_m):
        for c in range(n_m):
            axes[1].text(c, r, f"{mod_mat[r, c]:.2f}", ha="center", va="center", color="white" if mod_mat[r, c] > 0.55 else "black", fontsize=8.5, fontweight="bold")
    fig.colorbar(im2, ax=axes[1], fraction=0.046, pad=0.04)

    fig.suptitle("Day 14 Feature Importance Stability Across CV Folds & Model Families", fontsize=12.5)
    plt.tight_layout()
    fig.savefig(output_dir / "04_shap_stability_cross_fold_and_model.png", dpi=180)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Day 14 SHAP explainability & calibration experiments.")
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL_DIR)
    parser.add_argument("--metadata-dir", type=Path, default=DEFAULT_METADATA_DIR)
    parser.add_argument("--calibrated-dir", type=Path, default=DEFAULT_CALIBRATED_DIR)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--seed", type=int, default=DEFAULT_RANDOM_SEED)
    args = parser.parse_args()

    run_explainability_and_calibration_suite(
        data_dir=args.data_dir,
        model_dir=args.model_dir,
        metadata_dir=args.metadata_dir,
        calibrated_dir=args.calibrated_dir,
        output_dir=args.output_dir,
        random_seed=args.seed,
    )


if __name__ == "__main__":
    main()
