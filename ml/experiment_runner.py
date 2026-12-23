"""End-to-end experiment runner for Day 12 local phishing model training & comparison."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.ml.feature_extractor import FEATURE_SCHEMA_V3, FEATURE_SCHEMA_VERSION  # noqa: E402
from ml.evaluate import (  # noqa: E402
    rank_models_multi_metric,
    save_comparison_plots,
    save_comparison_table,
)
from ml.train import (  # noqa: E402
    DEFAULT_RANDOM_SEED,
    MODEL_ORDER,
    compute_file_sha256,
    train_and_tune_model,
)

DEFAULT_DATA_DIR = PROJECT_ROOT / "data" / "cleaned" / "uci_phiusiil"
DEFAULT_MODEL_DIR = PROJECT_ROOT / "models" / "trained"
DEFAULT_METADATA_DIR = PROJECT_ROOT / "models" / "metadata"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "research" / "results" / "model_comparison"


def run_experiments(
    *,
    data_dir: Path = DEFAULT_DATA_DIR,
    model_dir: Path = DEFAULT_MODEL_DIR,
    metadata_dir: Path = DEFAULT_METADATA_DIR,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    model_keys: tuple[str, ...] = MODEL_ORDER,
    n_cv_splits: int = 5,
    random_seed: int = DEFAULT_RANDOM_SEED,
    candidates_by_model: dict[str, list[dict[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Load train and validation feature matrices only, train all models, and save comparison artifacts.

    Notice: test_features.csv is intentionally NEVER loaded here so the final test
    set remains completely untouched during model development and selection.
    """
    train_path = data_dir / "train_features.csv"
    val_path = data_dir / "val_features.csv"

    if not train_path.exists() or not val_path.exists():
        raise FileNotFoundError(
            f"Prepared feature splits not found in {data_dir}. "
            "Run Day 10/11 feature extraction and split generation first."
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    log_path = output_dir / "training_log.jsonl"

    def append_log(event: dict[str, Any]) -> None:
        payload = {"timestamp_utc": datetime.now(timezone.utc).isoformat(), **event}
        with log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload) + "\n")

    # Reset log file cleanly for this experiment batch
    log_path.write_text("", encoding="utf-8")

    train_df = pd.read_csv(train_path)
    val_df = pd.read_csv(val_path)

    feature_cols = list(FEATURE_SCHEMA_V3)
    X_train_df = train_df[feature_cols]
    y_train = train_df["label"].to_numpy(dtype=int)
    train_domains = train_df["domain"].astype(str)

    X_val_df = val_df[feature_cols]
    y_val = val_df["label"].to_numpy(dtype=int)
    val_domains = val_df["domain"].astype(str)

    # Sanity assertion: zero domain overlap between train and val
    overlap_domains = set(train_domains) & set(val_domains)
    if overlap_domains:
        raise ValueError(
            f"Domain leakage detected between train and validation splits ({len(overlap_domains)} domains)."
        )

    dataset_provenance = {
        "dataset_name": "UCI PhiUSIIL Phishing URL Dataset (Cleaned & Domain-Grouped)",
        "dataset_version": "uci_phiusiil_v1_cleaned",
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "train_file": str(train_path.relative_to(PROJECT_ROOT).as_posix())
        if train_path.is_relative_to(PROJECT_ROOT)
        else str(train_path),
        "train_sha256": compute_file_sha256(train_path),
        "val_file": str(val_path.relative_to(PROJECT_ROOT).as_posix())
        if val_path.is_relative_to(PROJECT_ROOT)
        else str(val_path),
        "val_sha256": compute_file_sha256(val_path),
        "train_rows": int(len(train_df)),
        "train_unique_domains": int(train_domains.nunique()),
        "train_positive_rate": round(float(np.mean(y_train)), 6),
        "val_rows": int(len(val_df)),
        "val_unique_domains": int(val_domains.nunique()),
        "val_positive_rate": round(float(np.mean(y_val)), 6),
        "domain_overlap_train_val": 0,
    }

    append_log({"event": "experiment_batch_started", "models": list(model_keys), "provenance": dataset_provenance})

    all_results: list[dict[str, Any]] = []
    curve_data: dict[str, dict[str, np.ndarray]] = {}

    for model_key in model_keys:
        print(f"[PhishGuard AI] Training & tuning '{model_key}' ({n_cv_splits}-fold StratifiedGroupKFold)...", flush=True)
        append_log({"event": "model_started", "model_key": model_key})
        overrides = candidates_by_model.get(model_key) if candidates_by_model else None

        metadata, val_prob = train_and_tune_model(
            model_key=model_key,
            X_train_df=X_train_df,
            y_train=y_train,
            train_domains=train_domains,
            X_val_df=X_val_df,
            y_val=y_val,
            model_dir=model_dir,
            metadata_dir=metadata_dir,
            feature_names=FEATURE_SCHEMA_V3,
            n_cv_splits=n_cv_splits,
            random_seed=random_seed,
            candidates_override=overrides,
            dataset_provenance=dataset_provenance,
            log_callback=append_log,
        )
        all_results.append(metadata)
        curve_data[model_key] = {"y_prob": val_prob}

        val_m = metadata["validation_metrics"]
        append_log(
            {
                "event": "model_completed",
                "model_key": model_key,
                "best_hyperparameters": metadata["best_hyperparameters"],
                "val_mcc": round(val_m["mcc"], 6),
                "val_macro_f1": round(val_m["macro_f1"], 6),
                "val_recall": round(val_m["recall"], 6),
                "val_specificity": round(val_m["specificity"], 6),
                "val_pr_auc": round(val_m["pr_auc"] or 0.0, 6),
                "duration_seconds": metadata["training_duration_seconds"],
            }
        )
        print(
            f"  -> Done in {metadata['training_duration_seconds']:.2f}s | "
            f"Val MCC={val_m['mcc']:.4f}, Recall={val_m['recall']:.4f}, "
            f"Spec={val_m['specificity']:.4f}, MacroF1={val_m['macro_f1']:.4f}",
            flush=True,
        )

    comparison_df = rank_models_multi_metric(all_results)
    csv_path = save_comparison_table(comparison_df, output_dir / "model_comparison_val.csv")
    plots = save_comparison_plots(comparison_df, curve_data, y_val, output_dir)

    top_row = comparison_df.iloc[0].to_dict() if not comparison_df.empty else {}
    summary_payload = {
        "experiment_batch_id": "EXP-DAY12-UCI-PHIUSIIL-V1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "random_seed": random_seed,
        "dataset_provenance": dataset_provenance,
        "selection_policy": "Multi-metric composite (MCC 0.30, Macro F1 0.20, Recall 0.20, PR-AUC 0.15, Specificity 0.15); never accuracy alone.",
        "top_validation_candidate": top_row,
        "ranked_comparison": comparison_df.to_dict(orient="records"),
        "artifacts": {
            "comparison_csv": str(csv_path),
            "training_log": str(log_path),
            "plots": {k: str(v) for k, v in plots.items()},
        },
        "models": all_results,
    }

    records_path = output_dir / "experiment_records.json"
    records_path.write_text(json.dumps(summary_payload, indent=2), encoding="utf-8")
    append_log({"event": "experiment_batch_completed", "top_model": top_row.get("model_key")})

    return summary_payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Day 12 local ML training experiments.")
    parser.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--model-dir", type=Path, default=DEFAULT_MODEL_DIR)
    parser.add_argument("--metadata-dir", type=Path, default=DEFAULT_METADATA_DIR)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--cv-splits", type=int, default=5)
    parser.add_argument("--seed", type=int, default=DEFAULT_RANDOM_SEED)
    args = parser.parse_args()

    summary = run_experiments(
        data_dir=args.data_dir,
        model_dir=args.model_dir,
        metadata_dir=args.metadata_dir,
        output_dir=args.output_dir,
        n_cv_splits=args.cv_splits,
        random_seed=args.seed,
    )
    top = summary["top_validation_candidate"]
    print(
        f"\n[PhishGuard AI] Top validation candidate (multi-metric): "
        f"{top.get('model_name')} (Composite={top.get('composite_score', 0.0):.4f}, MCC={top.get('mcc', 0.0):.4f})"
    )


if __name__ == "__main__":
    main()
