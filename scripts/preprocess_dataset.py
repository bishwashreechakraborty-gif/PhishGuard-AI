"""Reproducible, leakage-free dataset preprocessing pipeline for PHISHGUARD AI.

Reads raw data strictly from data/raw/ (never modifying raw files) and writes
cleaned, deduplicated, domain-grouped train/val/test splits into data/cleaned/.

CRITICAL INTEGRITY RULES:
1. Never perform oversampling or feature scaling before splitting.
2. Standardize labels explicitly (1 = phishing, 0 = benign).
3. Remove conflicting-label normalized URLs and duplicate normalized URLs.
4. Split using domain-grouped stratification (StratifiedGroupKFold / GroupShuffleSplit)
   so zero domains leak between train, validation, and test splits.
"""

import argparse
import json
from pathlib import Path
import sys

import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.services.url_validator import URLValidationService
from scripts.download_dataset import DEFAULT_RAW_ROOT, compute_sha256
from scripts.inspect_dataset import find_primary_csv
from scripts.run_eda import DEFAULT_ANALYSIS_DIR, load_raw_phiusiil_dataframe

DEFAULT_CLEANED_ROOT = PROJECT_ROOT / "data" / "cleaned"
RANDOM_SEED = 42


def preprocess_dataset(
    csv_path: Path,
    dataset_key: str = "uci_phiusiil",
    cleaned_root: Path = DEFAULT_CLEANED_ROOT,
    analysis_dir: Path = DEFAULT_ANALYSIS_DIR,
    random_state: int = RANDOM_SEED,
) -> dict:
    """Clean, normalize, deduplicate, and domain-group split raw URLs safely."""
    df_raw = load_raw_phiusiil_dataframe(csv_path)
    raw_count = len(df_raw)

    # 1. Label standardization & consistency check (raw PhiUSIIL: 0=phishing, 1=legitimate)
    raw_labels = df_raw["label"].astype(str).str.strip()
    valid_label_mask = raw_labels.isin({"0", "1"})
    dropped_invalid_labels = int((~valid_label_mask).sum())
    df_valid_labels = df_raw.loc[valid_label_mask].copy()
    df_valid_labels["std_label"] = (df_valid_labels["label"].astype(str).str.strip() == "0").astype(int)

    # 2. Offline URL validation, normalization & domain extraction
    validator = URLValidationService()
    records: list[dict] = []
    dropped_malformed_urls = 0

    for raw_url, std_label in zip(
        df_valid_labels["URL"].astype(str).tolist(),
        df_valid_labels["std_label"].tolist(),
    ):
        res = validator.validate(raw_url)
        if not res.is_valid:
            dropped_malformed_urls += 1
            continue
        records.append(
            {
                "raw_url": res.raw_url,
                "normalized_url": res.normalized_url,
                "domain": res.domain,
                "host_type": res.host_type,
                "is_punycode": int(res.is_punycode),
                "is_ip_address": int(res.is_ip_address),
                "label": int(std_label),
            }
        )

    df_valid = pd.DataFrame.from_records(records)

    # 3. Detect and drop normalized URLs with conflicting labels (never guess labels!)
    label_nunique_per_url = df_valid.groupby("normalized_url")["label"].nunique()
    conflicting_urls = set(label_nunique_per_url[label_nunique_per_url > 1].index)
    conflicting_url_rows_dropped = int(df_valid["normalized_url"].isin(conflicting_urls).sum())
    df_consistent = df_valid[~df_valid["normalized_url"].isin(conflicting_urls)].copy()

    # 4. Deduplicate identical normalized URLs (keep first deterministic occurrence)
    before_dedup = len(df_consistent)
    df_dedup = df_consistent.drop_duplicates(subset=["normalized_url"], keep="first").reset_index(
        drop=True
    )
    duplicate_url_rows_dropped = before_dedup - len(df_dedup)

    # 5. Cross-class domain conflict audit (domains present in both classes)
    dom_nunique = df_dedup.groupby("domain")["label"].nunique()
    conflicting_domains = set(dom_nunique[dom_nunique > 1].index)
    conflicting_domain_rows = int(df_dedup["domain"].isin(conflicting_domains).sum())
    # Exclude cross-class conflicting domains from modeling splits so domain-grouped
    # split labels remain pure and unambiguous, while logging exact counts transparently.
    df_clean = df_dedup[~df_dedup["domain"].isin(conflicting_domains)].reset_index(drop=True)

    # 6. Domain-grouped stratified split BEFORE any resampling (70% train / 15% val / 15% test)
    # Using 5-fold StratifiedGroupKFold (~80/20) then splitting train fold ~81.25/18.75 -> ~65/15/20
    # or 7-fold StratifiedGroupKFold (~71.4% / 14.3% / 14.3%)!
    sgkf_outer = StratifiedGroupKFold(n_splits=7, shuffle=True, random_state=random_state)
    folds = list(sgkf_outer.split(df_clean, df_clean["label"], groups=df_clean["domain"]))
    # Fold 0 -> test (~14.3%), Fold 1 -> val (~14.3%), Folds 2..6 -> train (~71.4%)
    test_idx = folds[0][1]
    val_idx = folds[1][1]
    train_mask = ~df_clean.index.isin(test_idx) & ~df_clean.index.isin(val_idx)

    df_train = df_clean.loc[train_mask].reset_index(drop=True)
    df_val = df_clean.iloc[val_idx].reset_index(drop=True)
    df_test = df_clean.iloc[test_idx].reset_index(drop=True)

    # Verify zero domain & URL leakage across splits
    train_domains = set(df_train["domain"])
    val_domains = set(df_val["domain"])
    test_domains = set(df_test["domain"])
    train_urls = set(df_train["normalized_url"])
    val_urls = set(df_val["normalized_url"])
    test_urls = set(df_test["normalized_url"])

    leakage_checks = {
        "train_val_domain_overlap": len(train_domains & val_domains),
        "train_test_domain_overlap": len(train_domains & test_domains),
        "val_test_domain_overlap": len(val_domains & test_domains),
        "train_val_url_overlap": len(train_urls & val_urls),
        "train_test_url_overlap": len(train_urls & test_urls),
        "val_test_url_overlap": len(val_urls & test_urls),
    }

    # 7. Save cleaned dataset and splits strictly to data/cleaned/<dataset_key>/
    out_dir = cleaned_root / dataset_key
    out_dir.mkdir(parents=True, exist_ok=True)
    cleaned_path = out_dir / "cleaned_urls.csv"
    train_path = out_dir / "train.csv"
    val_path = out_dir / "val.csv"
    test_path = out_dir / "test.csv"

    df_clean.to_csv(cleaned_path, index=False)
    df_train.to_csv(train_path, index=False)
    df_val.to_csv(val_path, index=False)
    df_test.to_csv(test_path, index=False)

    summary = {
        "dataset_key": dataset_key,
        "source_csv": str(csv_path),
        "source_sha256": compute_sha256(csv_path),
        "random_seed": random_state,
        "oversampling_before_split": False,
        "label_mapping": {"raw_0": "1 (phishing)", "raw_1": "0 (benign)"},
        "counts": {
            "raw_rows": raw_count,
            "dropped_invalid_labels": dropped_invalid_labels,
            "dropped_malformed_urls": dropped_malformed_urls,
            "dropped_conflicting_url_rows": conflicting_url_rows_dropped,
            "dropped_duplicate_normalized_urls": duplicate_url_rows_dropped,
            "dropped_cross_class_domain_rows": conflicting_domain_rows,
            "conflicting_domains_count": len(conflicting_domains),
            "cleaned_total_rows": len(df_clean),
        },
        "splits": {
            "strategy": "7-fold StratifiedGroupKFold grouped by normalized domain (1 fold val, 1 fold test, 5 folds train)",
            "train": _split_stats(df_train),
            "val": _split_stats(df_val),
            "test": _split_stats(df_test),
        },
        "leakage_checks": leakage_checks,
        "output_files": {
            "cleaned_urls": str(cleaned_path),
            "train": str(train_path),
            "val": str(val_path),
            "test": str(test_path),
        },
    }

    analysis_dir.mkdir(parents=True, exist_ok=True)
    summary_out_cleaned = out_dir / "preprocessing_summary.json"
    summary_out_research = analysis_dir / f"preprocessing_summary_{dataset_key}.json"
    summary_text = json.dumps(summary, indent=2)
    summary_out_cleaned.write_text(summary_text, encoding="utf-8")
    summary_out_research.write_text(summary_text, encoding="utf-8")
    summary["summary_path"] = str(summary_out_research)
    return summary


def _split_stats(df_split: pd.DataFrame) -> dict:
    total = len(df_split)
    phish = int((df_split["label"] == 1).sum())
    benign = int((df_split["label"] == 0).sum())
    return {
        "rows": total,
        "unique_domains": int(df_split["domain"].nunique()),
        "phishing_count": phish,
        "benign_count": benign,
        "phishing_pct": round((phish / total) * 100, 2) if total else 0.0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run leakage-free PHISHGUARD AI preprocessing pipeline."
    )
    parser.add_argument("--dataset", default="uci_phiusiil")
    parser.add_argument("--cleaned-root", type=Path, default=DEFAULT_CLEANED_ROOT)
    parser.add_argument("--analysis-dir", type=Path, default=DEFAULT_ANALYSIS_DIR)
    args = parser.parse_args()

    csv_path = find_primary_csv(DEFAULT_RAW_ROOT / args.dataset)
    summary = preprocess_dataset(
        csv_path=csv_path,
        dataset_key=args.dataset,
        cleaned_root=args.cleaned_root,
        analysis_dir=args.analysis_dir,
    )
    print(f"Preprocessing Summary : {summary['summary_path']}")
    print(f"Counts                : {summary['counts']}")
    print(f"Splits                : {summary['splits']}")
    print(f"Leakage Checks        : {summary['leakage_checks']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
