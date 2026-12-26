"""Day 13 advanced machine learning experiments for PHISHGUARD AI.

Implements comparative experiments strictly using locally trained models and
train/validation splits (never reading or touching the reserved test split):
1. Hyperparameter sensitivity analysis (CV metadata + targeted parameter sweeps)
2. Feature group comparison across 4 semantic feature groups
3. Leave-one-group-out ablation, Top-k feature reduction, and feature importance
4. Multi-model validation & 5-fold domain-grouped cross-validation consistency
5. Domain-grouped vs. stratified random evaluation (Experiment E)
6. Temporal evaluation readiness & negative-finding check (Experiment F)
7. Cross-dataset evaluation pipeline & availability check (Experiment G)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import joblib
import matplotlib
import numpy as np
import pandas as pd
from sklearn.inspection import permutation_importance
from sklearn.metrics import make_scorer, matthews_corrcoef, precision_recall_curve, roc_curve

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.ml.feature_extractor import FEATURE_SCHEMA_V3, FEATURE_SCHEMA_VERSION, LexicalFeatureExtractor  # noqa: E402
from app.ml.preprocessing import FeaturePreprocessor  # noqa: E402
from ml.evaluate import compute_classification_metrics  # noqa: E402
from ml.train import DEFAULT_RANDOM_SEED, MODEL_ORDER, MODEL_SPECS, _predict_positive_probability  # noqa: E402
from scripts.create_splits import create_temporal_splits  # noqa: E402
from scripts.extract_features import extract_features_for_dataframe  # noqa: E402

DEFAULT_DATA_DIR = PROJECT_ROOT / "data" / "cleaned" / "uci_phiusiil"
DEFAULT_MODEL_DIR = PROJECT_ROOT / "models" / "trained"
DEFAULT_METADATA_DIR = PROJECT_ROOT / "models" / "metadata"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "research" / "results" / "advanced_experiments"
DEFAULT_SPLIT_VERIFICATION = PROJECT_ROOT / "research" / "experiments" / "split_verification_uci_phiusiil.json"
DEFAULT_KAGGLE_RAW = PROJECT_ROOT / "data" / "raw" / "kaggle_malicious_urls" / "malicious_phish.csv"

FEATURE_GROUPS: dict[str, tuple[str, ...]] = {
    "structural_length_protocol": (
        "url_length",
        "domain_length",
        "num_subdomains",
        "num_query_params",
        "has_ip_address",
        "has_at_symbol",
        "has_https",
        "has_suspicious_port",
        "path_length",
        "has_excessive_subdomains",
        "has_double_slash_in_path",
        "has_unusual_structure",
        "domain_to_url_ratio",
        "query_length",
    ),
    "character_distribution": (
        "num_dots",
        "num_hyphens",
        "num_underscores",
        "num_digits",
        "num_special_chars",
        "num_slashes",
        "digit_ratio",
        "letter_ratio",
        "special_char_ratio",
        "uppercase_ratio",
        "domain_digit_ratio",
    ),
    "entropy": (
        "domain_entropy",
        "hostname_entropy",
        "url_entropy",
    ),
    "lexical_threats_similarity": (
        "suspicious_keyword_count",
        "login_keyword_count",
        "payment_keyword_count",
        "is_url_shortener",
        "has_punycode",
        "has_suspicious_tld",
        "has_redirect_param",
        "encoded_char_count",
        "has_hex_encoding",
        "has_suspicious_file_ext",
        "has_brand_impersonation",
        "max_brand_similarity",
    ),
}


def validate_feature_group_partition() -> None:
    """Verify FEATURE_GROUPS forms an exact disjoint partition of FEATURE_SCHEMA_V3."""
    grouped: list[str] = []
    for cols in FEATURE_GROUPS.values():
        grouped.extend(cols)
    if len(grouped) != len(set(grouped)):
        raise ValueError("FEATURE_GROUPS contains duplicate features across groups.")
    if set(grouped) != set(FEATURE_SCHEMA_V3):
        missing = set(FEATURE_SCHEMA_V3) - set(grouped)
        extra = set(grouped) - set(FEATURE_SCHEMA_V3)
        raise ValueError(f"FEATURE_GROUPS mismatch vs FEATURE_SCHEMA_V3: missing={missing}, extra={extra}")


def _fit_eval_subset(
    model_key: str,
    params: dict[str, Any],
    X_train_df: pd.DataFrame,
    y_train: np.ndarray,
    X_val_df: pd.DataFrame,
    y_val: np.ndarray,
    feature_cols: tuple[str, ...],
    random_seed: int = DEFAULT_RANDOM_SEED,
) -> tuple[dict[str, Any], FeaturePreprocessor, Any]:
    """Fit preprocessor & estimator strictly on X_train_df subset and evaluate on X_val_df."""
    prep = FeaturePreprocessor(
        expected_features=feature_cols,
        scale_features=True,
        drop_zero_variance=True,
    )
    X_tr = prep.fit_transform(X_train_df)
    X_va = prep.transform(X_val_df)

    estimator = MODEL_SPECS[model_key].factory(params, random_seed)
    t0 = time.perf_counter()
    estimator.fit(X_tr, y_train)
    fit_sec = round(time.perf_counter() - t0, 3)

    y_pred = estimator.predict(X_va)
    y_prob = _predict_positive_probability(estimator, X_va)
    metrics = compute_classification_metrics(y_val, y_pred, y_prob)
    metrics["fit_seconds"] = fit_sec
    metrics["active_feature_count"] = len(prep.selected_features_)
    return metrics, prep, estimator


def run_hyperparameter_sensitivity(
    X_train_df: pd.DataFrame,
    y_train: np.ndarray,
    X_val_df: pd.DataFrame,
    y_val: np.ndarray,
    metadata_by_model: dict[str, dict[str, Any]],
    *,
    sweep_specs: list[tuple[str, str, list[Any], dict[str, Any]]] | None = None,
    random_seed: int = DEFAULT_RANDOM_SEED,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Collect Day 12 CV tuning curves and run focused 1D sensitivity sweeps on train->val."""
    cv_rows: list[dict[str, Any]] = []
    for key in MODEL_ORDER:
        meta = metadata_by_model[key]
        best_params = meta["best_hyperparameters"]
        for cand in meta["cv_candidates_summary"]:
            mean_m = cand["cv_mean_metrics"]
            std_m = cand["cv_std_metrics"]
            cv_rows.append(
                {
                    "model_key": key,
                    "model_name": meta["model_name"],
                    "candidate_index": cand["candidate_index"],
                    "hyperparameters_json": json.dumps(cand["hyperparameters"], sort_keys=True),
                    "is_selected_best": cand["hyperparameters"] == best_params,
                    "cv_mean_mcc": mean_m["mcc"],
                    "cv_std_mcc": std_m["mcc"],
                    "cv_mean_recall": mean_m["recall"],
                    "cv_mean_specificity": mean_m["specificity"],
                    "cv_mean_fnr": mean_m["fnr"],
                    "cv_mean_fpr": mean_m["fpr"],
                    "cv_mean_macro_f1": mean_m["macro_f1"],
                }
            )

    if sweep_specs is None:
        sweep_specs = [
            (
                "xgboost",
                "max_depth",
                [2, 4, 6, 8, 10],
                {"n_estimators": 200, "learning_rate": 0.06, "subsample": 0.85, "colsample_bytree": 0.85},
            ),
            (
                "xgboost",
                "learning_rate",
                [0.02, 0.06, 0.10, 0.20],
                {"n_estimators": 200, "max_depth": 6, "subsample": 0.85, "colsample_bytree": 0.85},
            ),
            (
                "decision_tree",
                "max_depth",
                [4, 8, 12, 16, 20, None],
                {"min_samples_leaf": 10},
            ),
            (
                "random_forest",
                "max_depth",
                [8, 16, 24, None],
                {"n_estimators": 150, "min_samples_leaf": 2},
            ),
            (
                "logistic_regression",
                "C",
                [0.01, 0.1, 1.0, 10.0, 100.0],
                {"class_weight": None},
            ),
        ]

    sweep_rows: list[dict[str, Any]] = []
    feature_cols = tuple(FEATURE_SCHEMA_V3)
    for model_key, param_name, values, fixed_params in sweep_specs:
        for val in values:
            params = {**fixed_params, param_name: val}
            m, _, _ = _fit_eval_subset(
                model_key,
                params,
                X_train_df,
                y_train,
                X_val_df,
                y_val,
                feature_cols,
                random_seed=random_seed,
            )
            sweep_rows.append(
                {
                    "model_key": model_key,
                    "varied_param": param_name,
                    "param_value": "None" if val is None else str(val),
                    "accuracy": m["accuracy"],
                    "precision": m["precision"],
                    "recall": m["recall"],
                    "specificity": m["specificity"],
                    "macro_f1": m["macro_f1"],
                    "roc_auc": m["roc_auc"],
                    "pr_auc": m["pr_auc"],
                    "mcc": m["mcc"],
                    "fpr": m["fpr"],
                    "fnr": m["fnr"],
                    "brier_score": m["brier_score"],
                    "fit_seconds": m["fit_seconds"],
                }
            )

    return pd.DataFrame(cv_rows), pd.DataFrame(sweep_rows)


def run_feature_group_and_ablation(
    X_train_df: pd.DataFrame,
    y_train: np.ndarray,
    X_val_df: pd.DataFrame,
    y_val: np.ndarray,
    best_params_by_model: dict[str, dict[str, Any]],
    *,
    eval_models: tuple[str, ...] = ("xgboost", "logistic_regression"),
    random_seed: int = DEFAULT_RANDOM_SEED,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Run single-group comparison and leave-one-group-out ablation experiments."""
    validate_feature_group_partition()
    group_rows: list[dict[str, Any]] = []
    ablation_rows: list[dict[str, Any]] = []

    full_cols = tuple(FEATURE_SCHEMA_V3)
    baselines: dict[str, dict[str, Any]] = {}
    for model_key in eval_models:
        base_m, _, _ = _fit_eval_subset(
            model_key,
            best_params_by_model[model_key],
            X_train_df,
            y_train,
            X_val_df,
            y_val,
            full_cols,
            random_seed=random_seed,
        )
        baselines[model_key] = base_m
        ablation_rows.append(
            {
                "model_key": model_key,
                "experiment": "full_baseline",
                "dropped_group": "none",
                "raw_feature_count": len(full_cols),
                "active_feature_count": base_m["active_feature_count"],
                "accuracy": base_m["accuracy"],
                "precision": base_m["precision"],
                "recall": base_m["recall"],
                "specificity": base_m["specificity"],
                "macro_f1": base_m["macro_f1"],
                "roc_auc": base_m["roc_auc"],
                "pr_auc": base_m["pr_auc"],
                "mcc": base_m["mcc"],
                "fpr": base_m["fpr"],
                "fnr": base_m["fnr"],
                "delta_mcc_vs_full": 0.0,
                "delta_fnr_vs_full": 0.0,
            }
        )

    for group_name, group_cols in FEATURE_GROUPS.items():
        remaining_cols = tuple(c for c in FEATURE_SCHEMA_V3 if c not in set(group_cols))
        for model_key in eval_models:
            params = best_params_by_model[model_key]
            # Single-group performance
            gm, _, _ = _fit_eval_subset(
                model_key,
                params,
                X_train_df,
                y_train,
                X_val_df,
                y_val,
                group_cols,
                random_seed=random_seed,
            )
            group_rows.append(
                {
                    "model_key": model_key,
                    "feature_group": group_name,
                    "raw_feature_count": len(group_cols),
                    "active_feature_count": gm["active_feature_count"],
                    "accuracy": gm["accuracy"],
                    "precision": gm["precision"],
                    "recall": gm["recall"],
                    "specificity": gm["specificity"],
                    "macro_f1": gm["macro_f1"],
                    "roc_auc": gm["roc_auc"],
                    "pr_auc": gm["pr_auc"],
                    "mcc": gm["mcc"],
                    "fpr": gm["fpr"],
                    "fnr": gm["fnr"],
                    "brier_score": gm["brier_score"],
                }
            )

            # Leave-one-group-out ablation
            am, _, _ = _fit_eval_subset(
                model_key,
                params,
                X_train_df,
                y_train,
                X_val_df,
                y_val,
                remaining_cols,
                random_seed=random_seed,
            )
            base_m = baselines[model_key]
            ablation_rows.append(
                {
                    "model_key": model_key,
                    "experiment": f"drop_{group_name}",
                    "dropped_group": group_name,
                    "raw_feature_count": len(remaining_cols),
                    "active_feature_count": am["active_feature_count"],
                    "accuracy": am["accuracy"],
                    "precision": am["precision"],
                    "recall": am["recall"],
                    "specificity": am["specificity"],
                    "macro_f1": am["macro_f1"],
                    "roc_auc": am["roc_auc"],
                    "pr_auc": am["pr_auc"],
                    "mcc": am["mcc"],
                    "fpr": am["fpr"],
                    "fnr": am["fnr"],
                    "delta_mcc_vs_full": float(am["mcc"] - base_m["mcc"]),
                    "delta_fnr_vs_full": float(am["fnr"] - base_m["fnr"]),
                }
            )

    return pd.DataFrame(group_rows), pd.DataFrame(ablation_rows)


def compute_feature_importance_and_reduction(
    X_train_df: pd.DataFrame,
    y_train: np.ndarray,
    X_val_df: pd.DataFrame,
    y_val: np.ndarray,
    trained_bundles: dict[str, dict[str, Any]],
    best_params_by_model: dict[str, dict[str, Any]],
    *,
    top_k_grid: tuple[int, ...] = (5, 10, 15, 20, 30, 38),
    eval_models: tuple[str, ...] = ("xgboost", "logistic_regression"),
    n_perm_repeats: int = 5,
    random_seed: int = DEFAULT_RANDOM_SEED,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Extract train-fitted model feature importances, val permutation importance, and Top-k curves."""
    xgb_bundle = trained_bundles["xgboost"]
    active_features: list[str] = list(xgb_bundle["selected_features"])
    xgb_est = xgb_bundle["estimator"]
    xgb_prep: FeaturePreprocessor = xgb_bundle["preprocessor"]

    # Tree-based gain / Gini importances & LR standardized |coef| (all fitted strictly on train)
    gain_map: dict[str, dict[str, float]] = {}
    for key in ("xgboost", "gradient_boosting", "random_forest", "extra_trees"):
        est = trained_bundles[key]["estimator"]
        feats = trained_bundles[key]["selected_features"]
        imp = np.asarray(est.feature_importances_, dtype=float)
        if imp.sum() > 0:
            imp = imp / imp.sum()
        gain_map[key] = dict(zip(feats, imp))

    lr_est = trained_bundles["logistic_regression"]["estimator"]
    lr_feats = trained_bundles["logistic_regression"]["selected_features"]
    lr_coef = np.abs(np.asarray(lr_est.coef_[0], dtype=float))
    if lr_coef.sum() > 0:
        lr_coef = lr_coef / lr_coef.sum()
    gain_map["logistic_regression"] = dict(zip(lr_feats, lr_coef))

    # Validation permutation importance (MCC drop) on saved XGBoost model
    X_val_proc = xgb_prep.transform(X_val_df)
    mcc_scorer = make_scorer(matthews_corrcoef)
    perm = permutation_importance(
        xgb_est,
        X_val_proc,
        y_val,
        scoring=mcc_scorer,
        n_repeats=n_perm_repeats,
        random_state=random_seed,
        n_jobs=-1,
    )

    imp_rows: list[dict[str, Any]] = []
    for idx, feat in enumerate(active_features):
        imp_rows.append(
            {
                "feature": feat,
                "xgb_gain_importance": float(gain_map["xgboost"].get(feat, 0.0)),
                "gb_importance": float(gain_map["gradient_boosting"].get(feat, 0.0)),
                "rf_importance": float(gain_map["random_forest"].get(feat, 0.0)),
                "et_importance": float(gain_map["extra_trees"].get(feat, 0.0)),
                "lr_norm_abs_coef": float(gain_map["logistic_regression"].get(feat, 0.0)),
                "val_perm_mcc_mean": float(perm.importances_mean[idx]),
                "val_perm_mcc_std": float(perm.importances_std[idx]),
            }
        )

    imp_df = pd.DataFrame(imp_rows).sort_values(
        by=["xgb_gain_importance", "val_perm_mcc_mean"], ascending=False
    ).reset_index(drop=True)

    # Leakage-safe feature reduction: rank features ONLY from train-fitted XGBoost gain!
    train_ranked_features = imp_df["feature"].tolist()
    valid_ks = [k for k in top_k_grid if k <= len(train_ranked_features)]
    if len(train_ranked_features) not in valid_ks:
        valid_ks.append(len(train_ranked_features))

    reduction_rows: list[dict[str, Any]] = []
    for k in valid_ks:
        top_cols = tuple(train_ranked_features[:k])
        for model_key in eval_models:
            rm, _, _ = _fit_eval_subset(
                model_key,
                best_params_by_model[model_key],
                X_train_df,
                y_train,
                X_val_df,
                y_val,
                top_cols,
                random_seed=random_seed,
            )
            reduction_rows.append(
                {
                    "model_key": model_key,
                    "top_k_features": int(k),
                    "accuracy": rm["accuracy"],
                    "precision": rm["precision"],
                    "recall": rm["recall"],
                    "specificity": rm["specificity"],
                    "macro_f1": rm["macro_f1"],
                    "roc_auc": rm["roc_auc"],
                    "pr_auc": rm["pr_auc"],
                    "mcc": rm["mcc"],
                    "fpr": rm["fpr"],
                    "fnr": rm["fnr"],
                    "brier_score": rm["brier_score"],
                }
            )

    return imp_df, pd.DataFrame(reduction_rows)


def evaluate_saved_models_cv_and_val(
    X_val_df: pd.DataFrame,
    y_val: np.ndarray,
    val_domains: pd.Series,
    trained_bundles: dict[str, dict[str, Any]],
    metadata_by_model: dict[str, dict[str, Any]],
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, dict[str, np.ndarray]]]:
    """Compare CV vs Validation consistency and unseen-domain sub-cohort error rates."""
    consistency_rows: list[dict[str, Any]] = []
    cohort_rows: list[dict[str, Any]] = []
    curve_data: dict[str, dict[str, np.ndarray]] = {}

    domain_counts = val_domains.value_counts()
    is_multi_url_domain = val_domains.map(domain_counts) >= 2
    singleton_mask = (~is_multi_url_domain).to_numpy()
    multi_mask = is_multi_url_domain.to_numpy()

    for key in MODEL_ORDER:
        bundle = trained_bundles[key]
        meta = metadata_by_model[key]
        prep: FeaturePreprocessor = bundle["preprocessor"]
        est = bundle["estimator"]
        X_val_proc = prep.transform(X_val_df)

        val_pred = est.predict(X_val_proc)
        val_prob = _predict_positive_probability(est, X_val_proc)
        val_m = compute_classification_metrics(y_val, val_pred, val_prob)
        cv_mean = meta["cv_best_mean_metrics"]
        cv_std = meta["cv_best_std_metrics"]

        curve_data[key] = {
            "y_pred": np.asarray(val_pred, dtype=int),
            "y_prob": np.asarray(val_prob, dtype=float),
        }

        consistency_rows.append(
            {
                "model_key": key,
                "model_name": meta["model_name"],
                "cv_mean_mcc": cv_mean["mcc"],
                "cv_std_mcc": cv_std["mcc"],
                "val_mcc": val_m["mcc"],
                "mcc_generalization_gap": float(cv_mean["mcc"] - val_m["mcc"]),
                "cv_mean_recall": cv_mean["recall"],
                "val_recall": val_m["recall"],
                "cv_mean_specificity": cv_mean["specificity"],
                "val_specificity": val_m["specificity"],
                "val_precision": val_m["precision"],
                "val_accuracy": val_m["accuracy"],
                "val_f1": val_m["f1"],
                "val_macro_f1": val_m["macro_f1"],
                "val_roc_auc": val_m["roc_auc"],
                "val_pr_auc": val_m["pr_auc"],
                "val_fpr": val_m["fpr"],
                "val_fnr": val_m["fnr"],
                "val_brier_score": val_m["brier_score"],
                "tn": val_m["confusion_matrix"]["tn"],
                "fp": val_m["confusion_matrix"]["fp"],
                "fn": val_m["confusion_matrix"]["fn"],
                "tp": val_m["confusion_matrix"]["tp"],
            }
        )

        # Unseen-domain sub-cohorts inside domain-grouped validation set
        for cohort_name, mask in (
            ("unseen_singleton_domains", singleton_mask),
            ("unseen_multi_url_domains", multi_mask),
        ):
            if int(mask.sum()) > 0 and len(np.unique(y_val[mask])) == 2:
                cm = compute_classification_metrics(y_val[mask], val_pred[mask], val_prob[mask])
                cohort_rows.append(
                    {
                        "model_key": key,
                        "model_name": meta["model_name"],
                        "cohort": cohort_name,
                        "rows": int(mask.sum()),
                        "mcc": cm["mcc"],
                        "recall": cm["recall"],
                        "specificity": cm["specificity"],
                        "fpr": cm["fpr"],
                        "fnr": cm["fnr"],
                    }
                )

    consistency_df = pd.DataFrame(consistency_rows).sort_values(by="val_mcc", ascending=False).reset_index(drop=True)
    return consistency_df, pd.DataFrame(cohort_rows), curve_data


def run_domain_grouped_vs_random_experiment(
    *,
    splits_root: Path,
    domain_val_consistency_df: pd.DataFrame,
    best_params_by_model: dict[str, dict[str, Any]],
    model_keys: tuple[str, ...] = MODEL_ORDER,
    random_seed: int = DEFAULT_RANDOM_SEED,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Compare Stratified Random evaluation (leaked domains) vs Domain-Grouped unseen evaluation.

    Only reads stratified_random/train.csv and stratified_random/val.csv; never reads test.csv.
    """
    rand_train_path = splits_root / "stratified_random" / "train.csv"
    rand_val_path = splits_root / "stratified_random" / "val.csv"
    if not rand_train_path.exists() or not rand_val_path.exists():
        return pd.DataFrame(), {"status": "skipped_missing_stratified_random_splits"}

    rand_train_raw = pd.read_csv(rand_train_path)
    rand_val_raw = pd.read_csv(rand_val_path)

    overlap_domains = set(rand_train_raw["domain"].astype(str)) & set(rand_val_raw["domain"].astype(str))
    overlap_urls = set(rand_train_raw["normalized_url"].astype(str)) & set(rand_val_raw["normalized_url"].astype(str))

    extractor = LexicalFeatureExtractor()
    rand_train_feat = extract_features_for_dataframe(rand_train_raw, url_column="raw_url", extractor=extractor)
    rand_val_feat = extract_features_for_dataframe(rand_val_raw, url_column="raw_url", extractor=extractor)

    feature_cols = tuple(FEATURE_SCHEMA_V3)
    X_tr = rand_train_feat[list(feature_cols)]
    y_tr = rand_train_feat["label"].to_numpy(dtype=int)
    X_va = rand_val_feat[list(feature_cols)]
    y_va = rand_val_feat["label"].to_numpy(dtype=int)

    dom_lookup = domain_val_consistency_df.set_index("model_key").to_dict(orient="index")
    rows: list[dict[str, Any]] = []
    for key in model_keys:
        rm, _, _ = _fit_eval_subset(
            key,
            best_params_by_model[key],
            X_tr,
            y_tr,
            X_va,
            y_va,
            feature_cols,
            random_seed=random_seed,
        )
        dm = dom_lookup[key]
        rows.append(
            {
                "model_key": key,
                "model_name": MODEL_SPECS[key].display_name,
                "random_val_mcc": rm["mcc"],
                "domain_grouped_val_mcc": dm["val_mcc"],
                "mcc_inflation_from_leakage": float(rm["mcc"] - dm["val_mcc"]),
                "random_val_recall": rm["recall"],
                "domain_grouped_val_recall": dm["val_recall"],
                "random_val_fnr": rm["fnr"],
                "domain_grouped_val_fnr": dm["val_fnr"],
                "random_val_fpr": rm["fpr"],
                "domain_grouped_val_fpr": dm["val_fpr"],
                "random_val_accuracy": rm["accuracy"],
                "domain_grouped_val_accuracy": dm["val_accuracy"],
            }
        )

    audit = {
        "status": "completed",
        "stratified_random_train_rows": int(len(rand_train_raw)),
        "stratified_random_val_rows": int(len(rand_val_raw)),
        "stratified_random_train_val_domain_overlap": len(overlap_domains),
        "stratified_random_train_val_url_overlap": len(overlap_urls),
        "domain_grouped_train_val_domain_overlap": 0,
    }
    return pd.DataFrame(rows), audit


def run_temporal_evaluation_check(
    data_df: pd.DataFrame,
    *,
    timestamp_col: str | None = None,
    trained_bundle: dict[str, Any] | None = None,
    best_params: dict[str, Any] | None = None,
    random_seed: int = DEFAULT_RANDOM_SEED,
) -> dict[str, Any]:
    """Run chronological temporal validation when a valid timestamp column exists; else report unavailable."""
    candidate_cols = [c for c in data_df.columns if "time" in c.lower() or "date" in c.lower()]
    if timestamp_col is None:
        timestamp_col = candidate_cols[0] if candidate_cols else None

    if not timestamp_col or timestamp_col not in data_df.columns:
        return {
            "status": "not_applicable_no_timestamp_column",
            "reason": (
                "Cleaned dataset contains no URL collection timestamp column "
                "(matches split_verification_uci_phiusiil.json: skipped_no_timestamp_column)."
            ),
            "timestamp_columns_detected": candidate_cols,
            "val_metrics": None,
        }

    df_tr, df_va, _ = create_temporal_splits(data_df, timestamp_col=timestamp_col)
    feature_cols = tuple(FEATURE_SCHEMA_V3)
    if all(col in df_tr.columns for col in feature_cols):
        X_tr, X_va = df_tr[list(feature_cols)], df_va[list(feature_cols)]
    else:
        extractor = LexicalFeatureExtractor()
        url_col = "raw_url" if "raw_url" in df_tr.columns else "url"
        X_tr = extract_features_for_dataframe(df_tr, url_column=url_col, extractor=extractor)[list(feature_cols)]
        X_va = extract_features_for_dataframe(df_va, url_column=url_col, extractor=extractor)[list(feature_cols)]

    y_tr = df_tr["label"].to_numpy(dtype=int)
    y_va = df_va["label"].to_numpy(dtype=int)
    params = best_params or MODEL_SPECS["xgboost"].default_candidates[0]
    metrics, _, _ = _fit_eval_subset(
        "xgboost", params, X_tr, y_tr, X_va, y_va, feature_cols, random_seed=random_seed
    )
    return {
        "status": "completed",
        "timestamp_column": timestamp_col,
        "temporal_train_rows": int(len(df_tr)),
        "temporal_val_rows": int(len(df_va)),
        "val_metrics": metrics,
    }


def evaluate_cross_dataset(
    external_csv_path: Path,
    trained_bundles: dict[str, dict[str, Any]],
    train_domains: set[str],
    *,
    max_rows: int = 50000,
) -> dict[str, Any]:
    """Evaluate locked locally trained models on a compatible external raw-URL benchmark if present."""
    if not external_csv_path.exists():
        return {
            "status": "skipped_external_dataset_not_present",
            "expected_path": str(external_csv_path),
            "reason": (
                "Kaggle Malicious URLs dataset (sid321axn/malicious-urls-dataset) requires user Kaggle "
                "credentials/manual download per DATASET_SOURCES.md and is not present locally. "
                "UCI Phishing Websites (id=327) was excluded because it has no raw URLs and uses "
                "non-offline HTML/WHOIS columns."
            ),
            "results": [],
        }

    ext_df = pd.read_csv(external_csv_path)
    col_map = {c.lower(): c for c in ext_df.columns}
    url_col = col_map.get("url") or col_map.get("raw_url")
    label_col = col_map.get("type") or col_map.get("label")
    if not url_col or not label_col:
        return {"status": "incompatible_schema", "columns": list(ext_df.columns), "results": []}

    work = ext_df[[url_col, label_col]].dropna().copy()
    work["label_str"] = work[label_col].astype(str).str.strip().str.lower()
    work = work[work["label_str"].isin({"benign", "phishing", "0", "1", "good", "bad"})].copy()
    work["label"] = work["label_str"].map(
        {"benign": 0, "0": 0, "good": 0, "phishing": 1, "1": 1, "bad": 1}
    )
    if len(work) > max_rows:
        work = work.sample(n=max_rows, random_state=DEFAULT_RANDOM_SEED).reset_index(drop=True)

    extractor = LexicalFeatureExtractor()
    parsed_rows = []
    for raw_u, lbl in zip(work[url_col].astype(str), work["label"].astype(int)):
        u = raw_u if "://" in raw_u else f"http://{raw_u}"
        try:
            feats = extractor.extract(u)
            host = (urlsplit(u).hostname or "").lower()
            if host in train_domains:
                continue
            feats["label"] = lbl
            parsed_rows.append(feats)
        except ValueError:
            continue

    if not parsed_rows:
        return {"status": "no_valid_non_overlapping_rows", "results": []}

    ext_feat_df = pd.DataFrame(parsed_rows)
    X_ext = ext_feat_df[list(FEATURE_SCHEMA_V3)]
    y_ext = ext_feat_df["label"].to_numpy(dtype=int)

    results: list[dict[str, Any]] = []
    for key in MODEL_ORDER:
        bundle = trained_bundles[key]
        X_proc = bundle["preprocessor"].transform(X_ext)
        y_pred = bundle["estimator"].predict(X_proc)
        y_prob = _predict_positive_probability(bundle["estimator"], X_proc)
        m = compute_classification_metrics(y_ext, y_pred, y_prob)
        results.append({"model_key": key, **m})

    return {
        "status": "completed",
        "evaluated_rows": int(len(ext_feat_df)),
        "results": results,
    }


def _generate_day13_plots(
    *,
    sweep_df: pd.DataFrame,
    group_df: pd.DataFrame,
    ablation_df: pd.DataFrame,
    imp_df: pd.DataFrame,
    reduction_df: pd.DataFrame,
    consistency_df: pd.DataFrame,
    domain_vs_rand_df: pd.DataFrame,
    curve_data: dict[str, dict[str, np.ndarray]],
    y_val: np.ndarray,
    output_dir: Path,
) -> dict[str, Path]:
    """Generate clean Matplotlib figures for all Day 13 analyses."""
    output_dir.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"figure.facecolor": "#ffffff", "axes.grid": True, "grid.alpha": 0.3})
    plots: dict[str, Path] = {}

    # 1. Hyperparameter sensitivity plot (XGBoost depth/lr, DT depth, LR C)
    fig, axes = plt.subplots(2, 2, figsize=(13, 9))
    sweep_panels = [
        (axes[0, 0], "xgboost", "max_depth", "XGBoost: max_depth vs MCC / FNR"),
        (axes[0, 1], "xgboost", "learning_rate", "XGBoost: learning_rate vs MCC / FNR"),
        (axes[1, 0], "decision_tree", "max_depth", "Decision Tree: max_depth vs MCC / FNR"),
        (axes[1, 1], "logistic_regression", "C", "Logistic Regression: C vs MCC / FNR"),
    ]
    for ax, mkey, param_col, title in sweep_panels:
        sub = sweep_df[(sweep_df["model_key"] == mkey) & (sweep_df["varied_param"] == param_col)]
        x_labels = sub["param_value"].tolist()
        x_idx = np.arange(len(x_labels))
        ax2 = ax.twinx()
        l1 = ax.plot(x_idx, sub["mcc"], marker="o", color="#B8860B", linewidth=2, label="Val MCC")
        l2 = ax2.plot(x_idx, sub["fnr"], marker="s", linestyle="--", color="#DC2626", linewidth=1.8, label="Val FNR")
        ax.set_xticks(x_idx)
        ax.set_xticklabels(x_labels)
        ax.set_ylabel("MCC", color="#B8860B")
        ax2.set_ylabel("False Negative Rate", color="#DC2626")
        ax.set_title(title, fontsize=10.5)
        lines = l1 + l2
        labels = [line.get_label() for line in lines]
        ax.legend(lines, labels, loc="center right", fontsize=8.5)
    fig.suptitle("Experiment 1: Hyperparameter Sensitivity Analysis (Validation Split)", fontsize=12.5)
    plt.tight_layout()
    p1 = output_dir / "01_hyperparameter_sensitivity.png"
    fig.savefig(p1, dpi=180)
    plt.close(fig)
    plots["hyperparameter_sensitivity"] = p1

    # 2. Feature group comparison (Single-Group MCC & FNR)
    fig, axes = plt.subplots(1, 2, figsize=(13, 5.2))
    groups = list(FEATURE_GROUPS.keys())
    x = np.arange(len(groups))
    width = 0.35
    xgb_g = group_df[group_df["model_key"] == "xgboost"].set_index("feature_group").loc[groups]
    lr_g = group_df[group_df["model_key"] == "logistic_regression"].set_index("feature_group").loc[groups]

    axes[0].bar(x - width / 2, xgb_g["mcc"], width, label="XGBoost", color="#D4AF37")
    axes[0].bar(x + width / 2, lr_g["mcc"], width, label="Logistic Regression", color="#334155")
    axes[0].set_xticks(x)
    axes[0].set_xticklabels([g.replace("_", "\n") for g in groups], fontsize=9)
    axes[0].set_ylim(0.0, 1.08)
    axes[0].set_ylabel("Validation MCC")
    axes[0].set_title("Single Feature Group Predictive Power (MCC)")
    axes[0].legend()

    axes[1].bar(x - width / 2, xgb_g["fnr"], width, label="XGBoost FNR", color="#DC2626")
    axes[1].bar(x + width / 2, lr_g["fnr"], width, label="Logistic Regression FNR", color="#F59E0B")
    axes[1].set_xticks(x)
    axes[1].set_xticklabels([g.replace("_", "\n") for g in groups], fontsize=9)
    axes[1].set_ylabel("False Negative Rate (Lower is Better)")
    axes[1].set_title("Single Feature Group Miss Rate (FNR)")
    axes[1].legend()

    fig.suptitle("Experiment 2: Feature Group Comparison", fontsize=12.5)
    plt.tight_layout()
    p2 = output_dir / "02_feature_group_comparison.png"
    fig.savefig(p2, dpi=180)
    plt.close(fig)
    plots["feature_group_comparison"] = p2

    # 3. Top-20 Feature Importance (XGBoost Gain & Val Permutation MCC Drop)
    top20 = imp_df.head(20).iloc[::-1]
    fig, axes = plt.subplots(1, 2, figsize=(14, 7.5))
    axes[0].barh(top20["feature"], top20["xgb_gain_importance"], color="#D4AF37")
    axes[0].set_title("Top 20 Features: XGBoost Split Gain Share (Train)")
    axes[0].set_xlabel("Normalized Gain Importance")

    axes[1].barh(
        top20["feature"],
        top20["val_perm_mcc_mean"],
        xerr=top20["val_perm_mcc_std"],
        color="#2B7A78",
        ecolor="#1E293B",
        capsize=3,
    )
    axes[1].set_title("Validation Permutation Importance (MCC Drop)")
    axes[1].set_xlabel("Mean MCC Decrease When Permuted")

    fig.suptitle("Experiment 3A: Feature Importance (XGBoost Gain vs Permutation MCC)", fontsize=12.5)
    plt.tight_layout()
    p3 = output_dir / "03_feature_importance_top20.png"
    fig.savefig(p3, dpi=180)
    plt.close(fig)
    plots["feature_importance"] = p3

    # 4. Leave-One-Group-Out Ablation & Top-k Feature Reduction
    fig, axes = plt.subplots(1, 2, figsize=(13.5, 5.2))
    abl_sub = ablation_df[ablation_df["dropped_group"] != "none"]
    g_names = list(FEATURE_GROUPS.keys())
    ax_x = np.arange(len(g_names))
    xgb_ab = abl_sub[abl_sub["model_key"] == "xgboost"].set_index("dropped_group").loc[g_names]
    lr_ab = abl_sub[abl_sub["model_key"] == "logistic_regression"].set_index("dropped_group").loc[g_names]

    axes[0].bar(ax_x - width / 2, xgb_ab["delta_mcc_vs_full"], width, label="XGBoost", color="#D4AF37")
    axes[0].bar(ax_x + width / 2, lr_ab["delta_mcc_vs_full"], width, label="Logistic Regression", color="#334155")
    axes[0].axhline(0.0, color="black", linewidth=1.0)
    axes[0].set_xticks(ax_x)
    axes[0].set_xticklabels([f"-{g}".replace("_", "\n") for g in g_names], fontsize=8.5)
    axes[0].set_ylabel("Delta Validation MCC vs Full (38 features)")
    axes[0].set_title("Leave-One-Group-Out Ablation Impact")
    axes[0].legend()

    for mkey, color, label in (
        ("xgboost", "#B8860B", "XGBoost"),
        ("logistic_regression", "#2563EB", "Logistic Regression"),
    ):
        rsub = reduction_df[reduction_df["model_key"] == mkey]
        axes[1].plot(rsub["top_k_features"], rsub["mcc"], marker="o", linewidth=2, color=color, label=label)
    axes[1].set_xlabel("Top-k Train-Selected Features Retained")
    axes[1].set_ylabel("Validation MCC")
    axes[1].set_title("Feature Reduction Curve (Top-k Features)")
    axes[1].legend()

    fig.suptitle("Experiment 3B: Ablation & Dimensionality Reduction", fontsize=12.5)
    plt.tight_layout()
    p4 = output_dir / "04_feature_ablation_and_reduction.png"
    fig.savefig(p4, dpi=180)
    plt.close(fig)
    plots["ablation_and_reduction"] = p4

    # 5. CV Mean MCC vs Validation MCC + FNR Comparison
    fig, axes = plt.subplots(1, 2, figsize=(13.5, 5.5))
    models_x = np.arange(len(consistency_df))
    w = 0.36
    axes[0].bar(
        models_x - w / 2,
        consistency_df["cv_mean_mcc"],
        w,
        yerr=consistency_df["cv_std_mcc"],
        capsize=3,
        label="5-Fold CV Mean MCC (±std)",
        color="#2B7A78",
    )
    axes[0].bar(models_x + w / 2, consistency_df["val_mcc"], w, label="Validation MCC", color="#D4AF37")
    axes[0].set_xticks(models_x)
    axes[0].set_xticklabels(consistency_df["model_key"].tolist(), rotation=25, ha="right", fontsize=8.5)
    axes[0].set_ylim(0.985, 1.0005)
    axes[0].set_ylabel("MCC")
    axes[0].set_title("5-Fold Grouped CV vs Unseen-Domain Validation MCC")
    axes[0].legend(fontsize=8.5)

    axes[1].bar(models_x - w / 2, consistency_df["val_fnr"] * 100, w, label="Val FNR (%)", color="#DC2626")
    axes[1].bar(models_x + w / 2, consistency_df["val_fpr"] * 100, w, label="Val FPR (%)", color="#64748B")
    axes[1].set_xticks(models_x)
    axes[1].set_xticklabels(consistency_df["model_key"].tolist(), rotation=25, ha="right", fontsize=8.5)
    axes[1].set_ylabel("Error Rate (%)")
    axes[1].set_title("Security Error Profile: Miss Rate (FNR) vs False Alarm Rate (FPR)")
    axes[1].legend(fontsize=8.5)

    fig.suptitle("Experiments 4 & 5: Model Consistency & Error Profile", fontsize=12.5)
    plt.tight_layout()
    p5 = output_dir / "05_cv_vs_val_consistency.png"
    fig.savefig(p5, dpi=180)
    plt.close(fig)
    plots["cv_vs_val"] = p5

    # 6. ROC and PR Curves across all 7 models
    fig, axes = plt.subplots(1, 2, figsize=(14, 6))
    pos_rate = float(np.mean(y_val))
    for _, row in consistency_df.iterrows():
        key = row["model_key"]
        probs = curve_data[key]["y_prob"]
        fpr_c, tpr_c, _ = roc_curve(y_val, probs)
        prec_c, rec_c, _ = precision_recall_curve(y_val, probs)
        axes[0].plot(fpr_c, tpr_c, linewidth=1.8, label=f"{key} ({row['val_roc_auc']:.4f})")
        axes[1].plot(rec_c, prec_c, linewidth=1.8, label=f"{key} ({row['val_pr_auc']:.4f})")
    axes[0].plot([0, 1], [0, 1], "--", color="gray", linewidth=1)
    axes[0].set_title("Validation ROC Curves (All 7 Models)")
    axes[0].set_xlabel("False Positive Rate")
    axes[0].set_ylabel("True Positive Rate")
    axes[0].legend(loc="lower right", fontsize=8)

    axes[1].axhline(pos_rate, linestyle="--", color="gray", linewidth=1, label=f"Baseline ({pos_rate:.3f})")
    axes[1].set_title("Validation Precision-Recall Curves (All 7 Models)")
    axes[1].set_xlabel("Recall")
    axes[1].set_ylabel("Precision")
    axes[1].legend(loc="lower left", fontsize=8)

    plt.tight_layout()
    p6 = output_dir / "06_val_roc_pr_curves.png"
    fig.savefig(p6, dpi=180)
    plt.close(fig)
    plots["roc_pr_curves"] = p6

    # 7. Confusion Matrices across all 7 models
    n_models = len(consistency_df)
    ncols = 4
    nrows = int(np.ceil(n_models / ncols))
    fig, axes = plt.subplots(nrows, ncols, figsize=(15, 3.8 * nrows))
    axes_flat = np.asarray(axes).reshape(-1)
    for idx, (_, row) in enumerate(consistency_df.iterrows()):
        ax = axes_flat[idx]
        cm_mat = np.array([[row["tn"], row["fp"]], [row["fn"], row["tp"]]], dtype=int)
        ax.imshow(cm_mat, cmap="YlOrBr", aspect="auto")
        ax.set_title(f"{row['model_key']}\nFNR={row['val_fnr']*100:.2f}%, MCC={row['val_mcc']:.4f}", fontsize=9.5)
        ax.set_xticks([0, 1])
        ax.set_yticks([0, 1])
        ax.set_xticklabels(["Pred Legit", "Pred Phish"], fontsize=8)
        ax.set_yticklabels(["True Legit", "True Phish"], fontsize=8)
        thresh = cm_mat.max() / 2.0
        for r in range(2):
            for c in range(2):
                color_txt = "white" if cm_mat[r, c] > thresh else "black"
                ax.text(c, r, f"{cm_mat[r, c]:,}", ha="center", va="center", color=color_txt, fontweight="bold")
    for extra in range(n_models, len(axes_flat)):
        axes_flat[extra].axis("off")
    fig.suptitle("Validation Confusion Matrices Across All 7 Local Models", fontsize=12)
    plt.tight_layout()
    p7 = output_dir / "07_val_confusion_matrices.png"
    fig.savefig(p7, dpi=180)
    plt.close(fig)
    plots["confusion_matrices"] = p7

    # 8. Domain-Grouped vs Stratified Random comparison
    if not domain_vs_rand_df.empty:
        fig, axes = plt.subplots(1, 2, figsize=(13.5, 5.2))
        dx = np.arange(len(domain_vs_rand_df))
        axes[0].bar(
            dx - w / 2,
            domain_vs_rand_df["random_val_mcc"],
            w,
            label="Stratified Random Val (1,364 Leaked Domains)",
            color="#94A3B8",
        )
        axes[0].bar(
            dx + w / 2,
            domain_vs_rand_df["domain_grouped_val_mcc"],
            w,
            label="Domain-Grouped Val (0 Leaked Domains)",
            color="#D4AF37",
        )
        axes[0].set_xticks(dx)
        axes[0].set_xticklabels(domain_vs_rand_df["model_key"].tolist(), rotation=25, ha="right", fontsize=8.5)
        axes[0].set_ylim(0.985, 1.0005)
        axes[0].set_ylabel("Validation MCC")
        axes[0].set_title("Random vs Unseen-Domain MCC")
        axes[0].legend(fontsize=8)

        axes[1].bar(
            dx - w / 2,
            domain_vs_rand_df["random_val_fnr"] * 100,
            w,
            label="Random Val FNR (%)",
            color="#FCA5A5",
        )
        axes[1].bar(
            dx + w / 2,
            domain_vs_rand_df["domain_grouped_val_fnr"] * 100,
            w,
            label="Domain-Grouped Val FNR (%)",
            color="#DC2626",
        )
        axes[1].set_xticks(dx)
        axes[1].set_xticklabels(domain_vs_rand_df["model_key"].tolist(), rotation=25, ha="right", fontsize=8.5)
        axes[1].set_ylabel("False Negative Rate (%)")
        axes[1].set_title("False Negative Rate: Random vs Unseen-Domain")
        axes[1].legend(fontsize=8)

        fig.suptitle("Experiment 6: Domain Leakage Bias vs True Unseen-Domain Performance", fontsize=12.5)
        plt.tight_layout()
        p8 = output_dir / "08_domain_grouped_vs_random.png"
        fig.savefig(p8, dpi=180)
        plt.close(fig)
        plots["domain_grouped_vs_random"] = p8

    return plots


def run_all_day13_experiments(
    *,
    data_dir: Path = DEFAULT_DATA_DIR,
    model_dir: Path = DEFAULT_MODEL_DIR,
    metadata_dir: Path = DEFAULT_METADATA_DIR,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    kaggle_raw_path: Path = DEFAULT_KAGGLE_RAW,
    random_seed: int = DEFAULT_RANDOM_SEED,
) -> dict[str, Any]:
    """Execute the full Day 13 suite cleanly while keeping test_features.csv untouched."""
    validate_feature_group_partition()
    output_dir.mkdir(parents=True, exist_ok=True)

    train_path = data_dir / "train_features.csv"
    val_path = data_dir / "val_features.csv"
    if not train_path.exists() or not val_path.exists():
        raise FileNotFoundError(f"Expected train_features.csv and val_features.csv in {data_dir}")

    print("[Day 13] Loading train and validation feature matrices (test untouched)...", flush=True)
    train_df = pd.read_csv(train_path)
    val_df = pd.read_csv(val_path)

    feature_cols = list(FEATURE_SCHEMA_V3)
    X_train_df = train_df[feature_cols]
    y_train = train_df["label"].to_numpy(dtype=int)
    train_domains_set = set(train_df["domain"].astype(str))

    X_val_df = val_df[feature_cols]
    y_val = val_df["label"].to_numpy(dtype=int)
    val_domains = val_df["domain"].astype(str)

    if train_domains_set & set(val_domains):
        raise ValueError("Domain overlap detected between train_features.csv and val_features.csv")

    trained_bundles: dict[str, dict[str, Any]] = {}
    metadata_by_model: dict[str, dict[str, Any]] = {}
    best_params_by_model: dict[str, dict[str, Any]] = {}
    for key in MODEL_ORDER:
        trained_bundles[key] = joblib.load(model_dir / f"{key}.joblib")
        meta = json.loads((metadata_dir / f"{key}_metadata.json").read_text(encoding="utf-8"))
        metadata_by_model[key] = meta
        best_params_by_model[key] = meta["best_hyperparameters"]

    print("[Day 13] 1/7 Hyperparameter sensitivity analysis...", flush=True)
    cv_cand_df, sweep_df = run_hyperparameter_sensitivity(
        X_train_df, y_train, X_val_df, y_val, metadata_by_model, random_seed=random_seed
    )

    print("[Day 13] 2/7 Feature group comparison & leave-one-group-out ablation...", flush=True)
    group_df, ablation_df = run_feature_group_and_ablation(
        X_train_df, y_train, X_val_df, y_val, best_params_by_model, random_seed=random_seed
    )

    print("[Day 13] 3/7 Feature importance, val permutation MCC & Top-k reduction...", flush=True)
    imp_df, reduction_df = compute_feature_importance_and_reduction(
        X_train_df,
        y_train,
        X_val_df,
        y_val,
        trained_bundles,
        best_params_by_model,
        random_seed=random_seed,
    )

    print("[Day 13] 4/7 Model performance, CV consistency & unseen-domain cohorts...", flush=True)
    consistency_df, cohort_df, curve_data = evaluate_saved_models_cv_and_val(
        X_val_df, y_val, val_domains, trained_bundles, metadata_by_model
    )

    print("[Day 13] 5/7 Domain-grouped vs Stratified Random evaluation...", flush=True)
    domain_vs_rand_df, domain_vs_rand_audit = run_domain_grouped_vs_random_experiment(
        splits_root=data_dir / "splits",
        domain_val_consistency_df=consistency_df,
        best_params_by_model=best_params_by_model,
        random_seed=random_seed,
    )

    print("[Day 13] 6/7 Temporal evaluation availability check...", flush=True)
    temporal_result = run_temporal_evaluation_check(train_df)

    print("[Day 13] 7/7 Cross-dataset evaluation check & saving tables/plots...", flush=True)
    cross_dataset_result = evaluate_cross_dataset(kaggle_raw_path, trained_bundles, train_domains_set)

    # Save CSV comparison tables
    cv_cand_df.to_csv(output_dir / "cv_candidates_all_models.csv", index=False)
    sweep_df.to_csv(output_dir / "hyperparameter_sensitivity.csv", index=False)
    group_df.to_csv(output_dir / "feature_group_comparison.csv", index=False)
    ablation_df.to_csv(output_dir / "feature_ablation.csv", index=False)
    imp_df.to_csv(output_dir / "feature_importance.csv", index=False)
    reduction_df.to_csv(output_dir / "feature_reduction.csv", index=False)
    consistency_df.to_csv(output_dir / "cv_vs_val_consistency.csv", index=False)
    cohort_df.to_csv(output_dir / "unseen_domain_cohorts.csv", index=False)
    domain_vs_rand_df.to_csv(output_dir / "domain_grouped_vs_random.csv", index=False)

    plots = _generate_day13_plots(
        sweep_df=sweep_df,
        group_df=group_df,
        ablation_df=ablation_df,
        imp_df=imp_df,
        reduction_df=reduction_df,
        consistency_df=consistency_df,
        domain_vs_rand_df=domain_vs_rand_df,
        curve_data=curve_data,
        y_val=y_val,
        output_dir=output_dir,
    )

    summary = {
        "experiment_batch_id": "EXP-DAY13-ADVANCED-ANALYSES",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "random_seed": random_seed,
        "test_set_status": "UNTOUCHED_RESERVED_FOR_FINAL_EVALUATION",
        "domain_grouped_vs_random_audit": domain_vs_rand_audit,
        "temporal_evaluation": temporal_result,
        "cross_dataset_evaluation": cross_dataset_result,
        "top_10_features_xgb_gain": imp_df.head(10).to_dict(orient="records"),
        "feature_group_summary": group_df.to_dict(orient="records"),
        "feature_ablation_summary": ablation_df.to_dict(orient="records"),
        "feature_reduction_summary": reduction_df.to_dict(orient="records"),
        "cv_vs_val_consistency": consistency_df.to_dict(orient="records"),
        "unseen_domain_cohorts": cohort_df.to_dict(orient="records"),
        "domain_grouped_vs_random": domain_vs_rand_df.to_dict(orient="records"),
        "generated_plots": {k: str(v) for k, v in plots.items()},
    }
    (output_dir / "advanced_experiment_summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    print(f"[Day 13] Complete! Results saved to {output_dir}", flush=True)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Day 13 advanced phishing ML experiments.")
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL_DIR)
    parser.add_argument("--metadata-dir", type=Path, default=DEFAULT_METADATA_DIR)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--kaggle-raw", type=Path, default=DEFAULT_KAGGLE_RAW)
    parser.add_argument("--seed", type=int, default=DEFAULT_RANDOM_SEED)
    args = parser.parse_args()

    run_all_day13_experiments(
        data_dir=args.data_dir,
        model_dir=args.model_dir,
        metadata_dir=args.metadata_dir,
        output_dir=args.output_dir,
        kaggle_raw_path=args.kaggle_raw,
        random_seed=args.seed,
    )


if __name__ == "__main__":
    main()
