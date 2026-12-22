"""Batch feature extraction and training-split analysis script for PHISHGUARD AI.

Applies the exact same LexicalFeatureExtractor used during live Flask inference
to cleaned split CSVs (train/val/test) without touching raw files or leaking
test/validation statistics into training summaries.
"""

import argparse
import json
from pathlib import Path
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.ml.feature_extractor import FEATURE_SCHEMA_V3, LexicalFeatureExtractor
from scripts.preprocess_dataset import DEFAULT_CLEANED_ROOT

DEFAULT_FEATURE_RESULTS_DIR = PROJECT_ROOT / "research" / "results" / "feature_engineering"


def extract_features_for_dataframe(
    df: pd.DataFrame,
    url_column: str = "raw_url",
    extractor: LexicalFeatureExtractor | None = None,
) -> pd.DataFrame:
    """Extract all FEATURE_SCHEMA_V3 columns deterministically from a split DataFrame."""
    fe = extractor or LexicalFeatureExtractor()
    rows = [fe.extract(u) for u in df[url_column].astype(str).tolist()]
    feat_df = pd.DataFrame(rows, columns=list(fe.feature_names))
    if "label" in df.columns:
        feat_df["label"] = df["label"].astype(int).values
    if "domain" in df.columns:
        feat_df["domain"] = df["domain"].astype(str).values
    return feat_df


def compute_training_feature_summary(
    train_feat_df: pd.DataFrame,
    output_dir: Path = DEFAULT_FEATURE_RESULTS_DIR,
    dataset_key: str = "uci_phiusiil",
) -> dict:
    """Compute feature statistics and correlations strictly on the training split."""
    output_dir.mkdir(parents=True, exist_ok=True)
    feature_cols = list(FEATURE_SCHEMA_V3)

    phish_df = train_feat_df[train_feat_df["label"] == 1]
    benign_df = train_feat_df[train_feat_df["label"] == 0]

    stats_rows = []
    for col in feature_cols:
        series = train_feat_df[col].astype(float)
        std_val = float(series.std(ddof=0))
        corr = float(series.corr(train_feat_df["label"])) if std_val > 0 else 0.0
        if np.isnan(corr):
            corr = 0.0
        stats_rows.append(
            {
                "feature": col,
                "train_mean": round(float(series.mean()), 4),
                "train_std": round(std_val, 4),
                "phishing_mean": round(float(phish_df[col].mean()), 4),
                "benign_mean": round(float(benign_df[col].mean()), 4),
                "pearson_corr_with_label": round(corr, 4),
            }
        )

    sorted_by_abs_corr = sorted(
        stats_rows, key=lambda r: abs(r["pearson_corr_with_label"]), reverse=True
    )

    figures = _generate_feature_figures(
        train_feat_df=train_feat_df,
        sorted_stats=sorted_by_abs_corr,
        output_dir=output_dir,
    )

    summary = {
        "dataset_key": dataset_key,
        "schema_version": LexicalFeatureExtractor.schema_version,
        "feature_count": len(feature_cols),
        "train_rows_analyzed": int(len(train_feat_df)),
        "note": "Statistics computed strictly on train split only; val and test splits untouched.",
        "top_15_correlated_features": sorted_by_abs_corr[:15],
        "all_feature_stats": stats_rows,
        "generated_figures": figures,
    }
    out_json = output_dir / f"feature_summary_{dataset_key}.json"
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    summary["summary_path"] = str(out_json)
    return summary


def _generate_feature_figures(
    train_feat_df: pd.DataFrame,
    sorted_stats: list[dict],
    output_dir: Path,
) -> list[str]:
    """Generate Matplotlib charts for training-split feature correlations and char distributions."""
    plt.rcParams.update(
        {
            "figure.facecolor": "#ffffff",
            "axes.facecolor": "#fbf9f4",
            "axes.edgecolor": "#cfc7b4",
            "axes.grid": True,
            "grid.alpha": 0.35,
            "font.size": 9.5,
        }
    )
    saved: list[str] = []

    # 1. Top 15 features by absolute correlation with phishing label (train split)
    top15 = list(reversed(sorted_stats[:15]))
    names = [r["feature"] for r in top15]
    corrs = [r["pearson_corr_with_label"] for r in top15]
    colors = ["#b58512" if c >= 0 else "#2b4c7e" for c in corrs]

    fig, ax = plt.subplots(figsize=(9, 5.5))
    ax.barh(names, corrs, color=colors)
    ax.axvline(0.0, color="#14161c", linewidth=0.9)
    ax.set_title("Top 15 Offline Lexical Features by Correlation with Phishing Label (Train Split)")
    ax.set_xlabel("Pearson Correlation with Label (1=Phishing, 0=Benign)")
    fig.tight_layout()
    p1 = output_dir / "01_feature_correlations_train.png"
    fig.savefig(p1, dpi=150)
    plt.close(fig)
    saved.append(p1.name)

    # 2. Character distribution ratios by class (train split)
    dist_cols = ["letter_ratio", "digit_ratio", "special_char_ratio", "uppercase_ratio"]
    phish_means = [float(train_feat_df[train_feat_df["label"] == 1][c].mean()) for c in dist_cols]
    benign_means = [float(train_feat_df[train_feat_df["label"] == 0][c].mean()) for c in dist_cols]

    x = np.arange(len(dist_cols))
    width = 0.36
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.bar(x - width / 2, benign_means, width, label="Benign Mean", color="#2b4c7e")
    ax.bar(x + width / 2, phish_means, width, label="Phishing Mean", color="#b58512")
    ax.set_xticks(x)
    ax.set_xticklabels(dist_cols)
    ax.set_ylabel("Mean Ratio")
    ax.set_title("URL Character Distribution Ratios by Class (Train Split)")
    ax.legend()
    fig.tight_layout()
    p2 = output_dir / "02_character_distribution_train.png"
    fig.savefig(p2, dpi=150)
    plt.close(fig)
    saved.append(p2.name)

    return saved


def run_feature_extraction_pipeline(
    dataset_key: str = "uci_phiusiil",
    cleaned_root: Path = DEFAULT_CLEANED_ROOT,
    results_dir: Path = DEFAULT_FEATURE_RESULTS_DIR,
) -> dict:
    """Extract FEATURE_SCHEMA_V3 features for train, val, and test splits."""
    split_dir = cleaned_root / dataset_key
    extractor = LexicalFeatureExtractor()

    split_outputs: dict[str, str] = {}
    train_feat_df = None

    for split_name in ("train", "val", "test"):
        in_csv = split_dir / f"{split_name}.csv"
        if not in_csv.is_file():
            raise FileNotFoundError(f"Expected cleaned split not found: {in_csv}")
        df_split = pd.read_csv(in_csv, keep_default_na=False)
        feat_df = extract_features_for_dataframe(df_split, url_column="raw_url", extractor=extractor)
        out_csv = split_dir / f"{split_name}_features.csv"
        feat_df.to_csv(out_csv, index=False)
        split_outputs[split_name] = str(out_csv)
        if split_name == "train":
            train_feat_df = feat_df

    summary = compute_training_feature_summary(
        train_feat_df=train_feat_df,
        output_dir=results_dir,
        dataset_key=dataset_key,
    )
    summary["split_feature_files"] = split_outputs
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Extract 40 offline lexical features across cleaned train/val/test splits."
    )
    parser.add_argument("--dataset", default="uci_phiusiil")
    args = parser.parse_args()

    summary = run_feature_extraction_pipeline(dataset_key=args.dataset)
    print(f"Schema Version : {summary['schema_version']} ({summary['feature_count']} features)")
    print(f"Train Analyzed : {summary['train_rows_analyzed']} rows")
    print(f"Summary Saved  : {summary['summary_path']}")
    print(f"Figures        : {summary['generated_figures']}")
    print("Top 5 Correlated Features (Train Only):")
    for row in summary["top_15_correlated_features"][:5]:
        print(" ", row)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
