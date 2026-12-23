"""Local ML training, domain-grouped cross-validation, tuning, and serialization."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import joblib
import numpy as np
import pandas as pd
import sklearn
import xgboost
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import (
    ExtraTreesClassifier,
    GradientBoostingClassifier,
    RandomForestClassifier,
)
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier
from xgboost import XGBClassifier

from app.ml.feature_extractor import FEATURE_SCHEMA_V3, FEATURE_SCHEMA_VERSION
from app.ml.preprocessing import FeaturePreprocessor
from ml.evaluate import compute_classification_metrics

DEFAULT_RANDOM_SEED = 42

MODEL_ORDER: tuple[str, ...] = (
    "logistic_regression",
    "decision_tree",
    "random_forest",
    "extra_trees",
    "svm",
    "gradient_boosting",
    "xgboost",
)


@dataclass(frozen=True)
class ModelSpec:
    """Definition of a locally trained model family and its tuning space."""

    key: str
    display_name: str
    library: str
    default_candidates: tuple[dict[str, Any], ...]
    factory: Callable[[dict[str, Any], int], Any]


def _build_logistic_regression(params: dict[str, Any], seed: int) -> LogisticRegression:
    return LogisticRegression(
        C=params["C"],
        class_weight=params["class_weight"],
        max_iter=1000,
        random_state=seed,
    )


def _build_decision_tree(params: dict[str, Any], seed: int) -> DecisionTreeClassifier:
    return DecisionTreeClassifier(
        max_depth=params["max_depth"],
        min_samples_leaf=params["min_samples_leaf"],
        criterion=params.get("criterion", "gini"),
        random_state=seed,
    )


def _build_random_forest(params: dict[str, Any], seed: int) -> RandomForestClassifier:
    return RandomForestClassifier(
        n_estimators=params["n_estimators"],
        max_depth=params["max_depth"],
        min_samples_leaf=params["min_samples_leaf"],
        n_jobs=-1,
        random_state=seed,
    )


def _build_extra_trees(params: dict[str, Any], seed: int) -> ExtraTreesClassifier:
    return ExtraTreesClassifier(
        n_estimators=params["n_estimators"],
        max_depth=params["max_depth"],
        min_samples_leaf=params["min_samples_leaf"],
        n_jobs=-1,
        random_state=seed,
    )


def _build_svm(params: dict[str, Any], seed: int) -> CalibratedClassifierCV:
    """Linear SVM wrapped with Platt sigmoid calibration for probability output."""
    base_svc = LinearSVC(
        C=params["C"],
        class_weight=params["class_weight"],
        max_iter=5000,
        dual="auto",
        random_state=seed,
    )
    return CalibratedClassifierCV(
        estimator=base_svc,
        method="sigmoid",
        cv=params.get("calibration_cv", 3),
    )


def _build_gradient_boosting(params: dict[str, Any], seed: int) -> GradientBoostingClassifier:
    return GradientBoostingClassifier(
        n_estimators=params["n_estimators"],
        learning_rate=params["learning_rate"],
        max_depth=params["max_depth"],
        subsample=params["subsample"],
        random_state=seed,
    )


def _build_xgboost(params: dict[str, Any], seed: int) -> XGBClassifier:
    return XGBClassifier(
        n_estimators=params["n_estimators"],
        learning_rate=params["learning_rate"],
        max_depth=params["max_depth"],
        subsample=params["subsample"],
        colsample_bytree=params["colsample_bytree"],
        tree_method="hist",
        eval_metric="logloss",
        n_jobs=-1,
        random_state=seed,
    )


MODEL_SPECS: dict[str, ModelSpec] = {
    "logistic_regression": ModelSpec(
        key="logistic_regression",
        display_name="Logistic Regression",
        library=f"scikit-learn {sklearn.__version__}",
        default_candidates=(
            {"C": 0.1, "class_weight": None},
            {"C": 1.0, "class_weight": None},
            {"C": 10.0, "class_weight": None},
            {"C": 1.0, "class_weight": "balanced"},
        ),
        factory=_build_logistic_regression,
    ),
    "decision_tree": ModelSpec(
        key="decision_tree",
        display_name="Decision Tree",
        library=f"scikit-learn {sklearn.__version__}",
        default_candidates=(
            {"max_depth": 8, "min_samples_leaf": 5},
            {"max_depth": 14, "min_samples_leaf": 5},
            {"max_depth": 20, "min_samples_leaf": 10},
            {"max_depth": None, "min_samples_leaf": 15},
        ),
        factory=_build_decision_tree,
    ),
    "random_forest": ModelSpec(
        key="random_forest",
        display_name="Random Forest",
        library=f"scikit-learn {sklearn.__version__}",
        default_candidates=(
            {"n_estimators": 150, "max_depth": 16, "min_samples_leaf": 2},
            {"n_estimators": 200, "max_depth": 24, "min_samples_leaf": 2},
            {"n_estimators": 200, "max_depth": None, "min_samples_leaf": 5},
        ),
        factory=_build_random_forest,
    ),
    "extra_trees": ModelSpec(
        key="extra_trees",
        display_name="Extra Trees",
        library=f"scikit-learn {sklearn.__version__}",
        default_candidates=(
            {"n_estimators": 150, "max_depth": 18, "min_samples_leaf": 2},
            {"n_estimators": 200, "max_depth": 28, "min_samples_leaf": 2},
            {"n_estimators": 200, "max_depth": None, "min_samples_leaf": 5},
        ),
        factory=_build_extra_trees,
    ),
    "svm": ModelSpec(
        key="svm",
        display_name="Support Vector Machine (LinearSVC + Calibrated)",
        library=f"scikit-learn {sklearn.__version__}",
        default_candidates=(
            {"C": 0.1, "class_weight": None, "calibration_cv": 3},
            {"C": 1.0, "class_weight": None, "calibration_cv": 3},
            {"C": 10.0, "class_weight": None, "calibration_cv": 3},
            {"C": 1.0, "class_weight": "balanced", "calibration_cv": 3},
        ),
        factory=_build_svm,
    ),
    "gradient_boosting": ModelSpec(
        key="gradient_boosting",
        display_name="Gradient Boosting",
        library=f"scikit-learn {sklearn.__version__}",
        default_candidates=(
            {"n_estimators": 80, "learning_rate": 0.1, "max_depth": 3, "subsample": 0.8},
            {"n_estimators": 120, "learning_rate": 0.1, "max_depth": 4, "subsample": 0.8},
            {"n_estimators": 120, "learning_rate": 0.08, "max_depth": 5, "subsample": 0.8},
        ),
        factory=_build_gradient_boosting,
    ),
    "xgboost": ModelSpec(
        key="xgboost",
        display_name="XGBoost",
        library=f"xgboost {xgboost.__version__}",
        default_candidates=(
            {"n_estimators": 150, "learning_rate": 0.1, "max_depth": 4, "subsample": 0.8, "colsample_bytree": 0.8},
            {"n_estimators": 200, "learning_rate": 0.1, "max_depth": 6, "subsample": 0.8, "colsample_bytree": 0.8},
            {"n_estimators": 250, "learning_rate": 0.06, "max_depth": 6, "subsample": 0.85, "colsample_bytree": 0.85},
            {"n_estimators": 200, "learning_rate": 0.08, "max_depth": 8, "subsample": 0.8, "colsample_bytree": 0.8},
        ),
        factory=_build_xgboost,
    ),
}


def compute_file_sha256(file_path: Path) -> str:
    """Compute SHA-256 checksum for a serialized model artifact or dataset file."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _predict_positive_probability(estimator: Any, X: np.ndarray) -> np.ndarray:
    """Return positive-class (label=1) probability estimates from a fitted estimator."""
    if hasattr(estimator, "predict_proba"):
        probs = estimator.predict_proba(X)
        return np.asarray(probs[:, 1], dtype=float)
    if hasattr(estimator, "decision_function"):
        scores = np.asarray(estimator.decision_function(X), dtype=float)
        return 1.0 / (1.0 + np.exp(-np.clip(scores, -30.0, 30.0)))
    return np.asarray(estimator.predict(X), dtype=float)


def _summarize_cv_metrics(fold_metrics: list[dict[str, Any]]) -> tuple[dict[str, float], dict[str, float]]:
    """Aggregate mean and standard deviation across CV folds for numeric metrics."""
    scalar_keys = [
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
    ]
    means: dict[str, float] = {}
    stds: dict[str, float] = {}
    for key in scalar_keys:
        vals = [float(m[key]) for m in fold_metrics if m[key] is not None]
        if vals:
            means[key] = float(np.mean(vals))
            stds[key] = float(np.std(vals, ddof=0))
    return means, stds


def train_and_tune_model(
    model_key: str,
    X_train_df: pd.DataFrame,
    y_train: np.ndarray,
    train_domains: pd.Series | np.ndarray,
    X_val_df: pd.DataFrame,
    y_val: np.ndarray,
    *,
    model_dir: Path,
    metadata_dir: Path,
    feature_names: tuple[str, ...] = FEATURE_SCHEMA_V3,
    n_cv_splits: int = 5,
    random_seed: int = DEFAULT_RANDOM_SEED,
    candidates_override: list[dict[str, Any]] | None = None,
    dataset_provenance: dict[str, Any] | None = None,
    log_callback: Callable[[dict[str, Any]], None] | None = None,
) -> tuple[dict[str, Any], np.ndarray]:
    """Tune hyperparameters via domain-grouped CV on train, fit on train, evaluate on val.

    The final test split is NEVER passed to or touched by this function.
    """
    if model_key not in MODEL_SPECS:
        raise KeyError(f"Unknown model key '{model_key}'. Expected one of {MODEL_ORDER}.")

    spec = MODEL_SPECS[model_key]
    candidates = list(candidates_override or spec.default_candidates)
    domains_arr = np.asarray(train_domains)
    y_train_arr = np.asarray(y_train, dtype=int)
    y_val_arr = np.asarray(y_val, dtype=int)

    cv = StratifiedGroupKFold(n_splits=n_cv_splits, shuffle=True, random_state=random_seed)
    folds = list(cv.split(X_train_df, y_train_arr, groups=domains_arr))

    start_time = time.perf_counter()
    candidate_records: list[dict[str, Any]] = []
    best_score: tuple[float, float] = (-float("inf"), -float("inf"))
    best_params: dict[str, Any] = candidates[0]
    best_cv_means: dict[str, float] = {}
    best_cv_stds: dict[str, float] = {}

    for cand_idx, params in enumerate(candidates):
        cand_start = time.perf_counter()
        fold_metrics: list[dict[str, Any]] = []
        for tr_idx, va_idx in folds:
            # Strict leakage prevention: fit preprocessor inside each fold only on tr_idx
            prep = FeaturePreprocessor(
                expected_features=feature_names,
                scale_features=True,
                drop_zero_variance=True,
            )
            X_tr_fold = prep.fit_transform(X_train_df.iloc[tr_idx])
            X_va_fold = prep.transform(X_train_df.iloc[va_idx])

            estimator = spec.factory(params, random_seed)
            estimator.fit(X_tr_fold, y_train_arr[tr_idx])
            va_pred = estimator.predict(X_va_fold)
            va_prob = _predict_positive_probability(estimator, X_va_fold)
            fold_metrics.append(compute_classification_metrics(y_train_arr[va_idx], va_pred, va_prob))

        cv_means, cv_stds = _summarize_cv_metrics(fold_metrics)
        cand_duration = time.perf_counter() - cand_start
        candidate_records.append(
            {
                "candidate_index": cand_idx,
                "hyperparameters": params,
                "cv_mean_metrics": cv_means,
                "cv_std_metrics": cv_stds,
                "duration_seconds": round(cand_duration, 3),
            }
        )

        if log_callback is not None:
            log_callback(
                {
                    "event": "cv_candidate_complete",
                    "model_key": model_key,
                    "candidate_index": cand_idx,
                    "hyperparameters": params,
                    "cv_mean_mcc": round(cv_means.get("mcc", 0.0), 6),
                    "cv_mean_macro_f1": round(cv_means.get("macro_f1", 0.0), 6),
                    "cv_mean_recall": round(cv_means.get("recall", 0.0), 6),
                    "duration_seconds": round(cand_duration, 3),
                }
            )

        score_tuple = (cv_means.get("mcc", -1.0), cv_means.get("macro_f1", -1.0))
        if score_tuple > best_score:
            best_score = score_tuple
            best_params = params
            best_cv_means = cv_means
            best_cv_stds = cv_stds

    # Fit final preprocessor & best model strictly on full training split
    final_preprocessor = FeaturePreprocessor(
        expected_features=feature_names,
        scale_features=True,
        drop_zero_variance=True,
    )
    X_train_proc = final_preprocessor.fit_transform(X_train_df)
    X_val_proc = final_preprocessor.transform(X_val_df)

    final_estimator = spec.factory(best_params, random_seed)
    final_estimator.fit(X_train_proc, y_train_arr)

    val_pred = final_estimator.predict(X_val_proc)
    val_prob = _predict_positive_probability(final_estimator, X_val_proc)
    val_metrics = compute_classification_metrics(y_val_arr, val_pred, val_prob)

    total_duration = round(time.perf_counter() - start_time, 3)
    trained_at = datetime.now(timezone.utc).isoformat()

    model_dir.mkdir(parents=True, exist_ok=True)
    metadata_dir.mkdir(parents=True, exist_ok=True)

    artifact_path = model_dir / f"{model_key}.joblib"
    bundle = {
        "model_key": model_key,
        "model_name": spec.display_name,
        "estimator": final_estimator,
        "preprocessor": final_preprocessor,
        "feature_names": list(feature_names),
        "selected_features": list(final_preprocessor.selected_features_),
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "random_seed": random_seed,
        "hyperparameters": best_params,
        "trained_at_utc": trained_at,
    }
    joblib.dump(bundle, artifact_path, compress=3)

    artifact_sha256 = compute_file_sha256(artifact_path)
    artifact_size = artifact_path.stat().st_size
    dropped_features = [f for f in feature_names if f not in set(final_preprocessor.selected_features_)]

    metadata: dict[str, Any] = {
        "experiment_id": f"EXP-DAY12-{model_key.upper()}",
        "model_key": model_key,
        "model_name": spec.display_name,
        "library": spec.library,
        "estimator_class": type(final_estimator).__name__,
        "artifact_path": str(artifact_path.as_posix()),
        "artifact_sha256": artifact_sha256,
        "artifact_size_bytes": artifact_size,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "raw_feature_count": len(feature_names),
        "selected_feature_count": len(final_preprocessor.selected_features_),
        "selected_features": list(final_preprocessor.selected_features_),
        "dropped_zero_variance_features": dropped_features,
        "preprocessing_config": {
            "scale_features": final_preprocessor.scale_features,
            "drop_zero_variance": final_preprocessor.drop_zero_variance,
            "fitted_on": "train_split_only",
        },
        "dataset_provenance": dataset_provenance or {},
        "cv_protocol": {
            "method": "StratifiedGroupKFold",
            "n_splits": n_cv_splits,
            "group_column": "domain",
            "selection_metric": "mcc_then_macro_f1",
            "random_seed": random_seed,
        },
        "random_seed": random_seed,
        "trained_at_utc": trained_at,
        "training_duration_seconds": total_duration,
        "best_hyperparameters": best_params,
        "cv_candidates_tested": len(candidate_records),
        "cv_candidates_summary": candidate_records,
        "cv_best_mean_metrics": best_cv_means,
        "cv_best_std_metrics": best_cv_stds,
        "validation_metrics": val_metrics,
        "test_set_status": "UNTOUCHED_RESERVED_FOR_FINAL_EVALUATION",
    }

    metadata_path = metadata_dir / f"{model_key}_metadata.json"
    metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    return metadata, val_prob
