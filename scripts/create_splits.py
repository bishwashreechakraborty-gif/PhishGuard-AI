"""Reproducible, leakage-free dataset splitting and cross-validation protocol.

Implements:
1. Stratified random splitting (baseline comparison only).
2. Domain-grouped train/val/test splitting (primary unseen-domain evaluation).
3. Chronological temporal splitting (when reliable timestamps exist).
4. Domain-grouped inner cross-validation on the training split only.
5. Automated URL, domain, and temporal leakage verification checks.
"""

import argparse
import json
from pathlib import Path
import sys

import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold, StratifiedShuffleSplit
import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

DEFAULT_SPLIT_CONFIG = PROJECT_ROOT / "research" / "experiments" / "split_config.yaml"
DEFAULT_VERIFICATION_OUT = (
    PROJECT_ROOT / "research" / "experiments" / "split_verification_uci_phiusiil.json"
)


def load_split_config(config_path: Path = DEFAULT_SPLIT_CONFIG) -> dict:
    """Load split ratios, seeds, and leakage guards from YAML config."""
    with config_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def audit_split_leakage(
    df_train: pd.DataFrame,
    df_val: pd.DataFrame,
    df_test: pd.DataFrame,
    url_col: str = "normalized_url",
    domain_col: str = "domain",
    timestamp_col: str | None = None,
) -> dict:
    """Verify URL, domain, and (optional) temporal separation across splits."""
    train_urls = set(df_train[url_col].astype(str))
    val_urls = set(df_val[url_col].astype(str))
    test_urls = set(df_test[url_col].astype(str))

    train_doms = set(df_train[domain_col].astype(str))
    val_doms = set(df_val[domain_col].astype(str))
    test_doms = set(df_test[domain_col].astype(str))

    report = {
        "train_val_url_overlap": len(train_urls & val_urls),
        "train_test_url_overlap": len(train_urls & test_urls),
        "val_test_url_overlap": len(val_urls & test_urls),
        "train_val_domain_overlap": len(train_doms & val_doms),
        "train_test_domain_overlap": len(train_doms & test_doms),
        "val_test_domain_overlap": len(val_doms & test_doms),
    }

    if timestamp_col and timestamp_col in df_train.columns:
        tr_max = pd.to_datetime(df_train[timestamp_col]).max()
        va_min = pd.to_datetime(df_val[timestamp_col]).min()
        va_max = pd.to_datetime(df_val[timestamp_col]).max()
        te_min = pd.to_datetime(df_test[timestamp_col]).min()
        report["temporal_order_valid"] = bool(tr_max <= va_min and va_max <= te_min)

    return report


def create_stratified_random_splits(
    df: pd.DataFrame,
    label_col: str = "label",
    train_ratio: float = 0.70,
    val_ratio: float = 0.15,
    test_ratio: float = 0.15,
    random_state: int = 42,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Create baseline stratified random train/val/test splits (not domain-grouped)."""
    if round(train_ratio + val_ratio + test_ratio, 6) != 1.0:
        raise ValueError("Split ratios must sum to 1.0.")

    holdout_ratio = val_ratio + test_ratio
    sss_outer = StratifiedShuffleSplit(
        n_splits=1, test_size=holdout_ratio, random_state=random_state
    )
    train_idx, holdout_idx = next(sss_outer.split(df, df[label_col]))
    df_train = df.iloc[train_idx].reset_index(drop=True)
    df_holdout = df.iloc[holdout_idx].reset_index(drop=True)

    relative_test_ratio = test_ratio / holdout_ratio
    sss_inner = StratifiedShuffleSplit(
        n_splits=1, test_size=relative_test_ratio, random_state=random_state
    )
    val_idx, test_idx = next(sss_inner.split(df_holdout, df_holdout[label_col]))
    df_val = df_holdout.iloc[val_idx].reset_index(drop=True)
    df_test = df_holdout.iloc[test_idx].reset_index(drop=True)

    return df_train, df_val, df_test


def create_domain_grouped_splits(
    df: pd.DataFrame,
    label_col: str = "label",
    domain_col: str = "domain",
    n_splits: int = 7,
    random_state: int = 42,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Create unseen-domain stratified splits using StratifiedGroupKFold on domain."""
    if n_splits < 3:
        raise ValueError("n_splits must be >= 3 to allocate train, val, and test folds.")

    sgkf = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=random_state)
    folds = list(sgkf.split(df, df[label_col], groups=df[domain_col]))
    test_idx = folds[0][1]
    val_idx = folds[1][1]
    train_mask = ~df.index.isin(test_idx) & ~df.index.isin(val_idx)

    df_train = df.loc[train_mask].reset_index(drop=True)
    df_val = df.iloc[val_idx].reset_index(drop=True)
    df_test = df.iloc[test_idx].reset_index(drop=True)

    return df_train, df_val, df_test


def create_temporal_splits(
    df: pd.DataFrame,
    timestamp_col: str,
    train_ratio: float = 0.70,
    val_ratio: float = 0.15,
    test_ratio: float = 0.15,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Create chronological train/val/test splits when reliable timestamps exist."""
    if not timestamp_col or timestamp_col not in df.columns:
        raise ValueError(
            f"Reliable timestamp column '{timestamp_col}' not found; cannot perform temporal split."
        )
    if round(train_ratio + val_ratio + test_ratio, 6) != 1.0:
        raise ValueError("Split ratios must sum to 1.0.")

    parsed_ts = pd.to_datetime(df[timestamp_col], errors="coerce", utc=True)
    if parsed_ts.isna().any():
        bad_count = int(parsed_ts.isna().sum())
        raise ValueError(
            f"Timestamp column '{timestamp_col}' contains {bad_count} unparseable values."
        )

    df_sorted = df.assign(_parsed_ts=parsed_ts).sort_values("_parsed_ts", kind="mergesort")
    df_sorted = df_sorted.drop(columns=["_parsed_ts"]).reset_index(drop=True)

    n = len(df_sorted)
    train_end = int(n * train_ratio)
    val_end = int(n * (train_ratio + val_ratio))

    df_train = df_sorted.iloc[:train_end].reset_index(drop=True)
    df_val = df_sorted.iloc[train_end:val_end].reset_index(drop=True)
    df_test = df_sorted.iloc[val_end:].reset_index(drop=True)
    return df_train, df_val, df_test


def build_train_only_cv_folds(
    df_train: pd.DataFrame,
    label_col: str = "label",
    domain_col: str = "domain",
    n_splits: int = 5,
    random_state: int = 42,
) -> list[tuple[pd.DataFrame, pd.DataFrame]]:
    """Generate domain-grouped CV folds strictly within the training split only."""
    sgkf = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=random_state)
    folds = []
    for tr_idx, va_idx in sgkf.split(df_train, df_train[label_col], groups=df_train[domain_col]):
        cv_tr = df_train.iloc[tr_idx].reset_index(drop=True)
        cv_va = df_train.iloc[va_idx].reset_index(drop=True)
        folds.append((cv_tr, cv_va))
    return folds


def _summarize_split_frame(df_split: pd.DataFrame) -> dict:
    total = len(df_split)
    phish = int((df_split["label"] == 1).sum())
    return {
        "rows": total,
        "unique_domains": int(df_split["domain"].nunique()),
        "phishing_count": phish,
        "benign_count": total - phish,
        "phishing_pct": round((phish / total) * 100, 2) if total else 0.0,
    }


def run_split_protocol(
    config_path: Path = DEFAULT_SPLIT_CONFIG,
    output_json: Path = DEFAULT_VERIFICATION_OUT,
    write_split_csvs: bool = True,
) -> dict:
    """Execute the documented split & leakage-audit protocol from split_config.yaml."""
    cfg = load_split_config(config_path)
    seed = int(cfg["random_seed"])
    ratios = cfg["split_ratios"]
    cleaned_path = PROJECT_ROOT / cfg["dataset"]["cleaned_urls_path"]
    if not cleaned_path.is_file():
        raise FileNotFoundError(f"Cleaned dataset not found: {cleaned_path}")

    df_clean = pd.read_csv(cleaned_path, keep_default_na=False)
    splits_root = cleaned_path.parent / "splits"

    # 1. Stratified Random Baseline (demonstrates domain leakage risk)
    rnd_tr, rnd_va, rnd_te = create_stratified_random_splits(
        df_clean,
        train_ratio=ratios["train"],
        val_ratio=ratios["validation"],
        test_ratio=ratios["test"],
        random_state=seed,
    )
    rnd_audit = audit_split_leakage(rnd_tr, rnd_va, rnd_te)

    # 2. Domain-Grouped Primary Split (unseen-domain evaluation)
    n_outer = int(cfg["strategies"]["domain_grouped_primary"]["n_splits"])
    grp_tr, grp_va, grp_te = create_domain_grouped_splits(
        df_clean, n_splits=n_outer, random_state=seed
    )
    grp_audit = audit_split_leakage(grp_tr, grp_va, grp_te)

    # 3. 5-Fold CV inside domain-grouped Train split ONLY
    cv_cfg = cfg["cross_validation"]
    cv_folds = build_train_only_cv_folds(
        grp_tr, n_splits=int(cv_cfg["n_splits"]), random_state=seed
    )
    cv_domain_overlaps = [
        len(set(tr["domain"]) & set(va["domain"])) for tr, va in cv_folds
    ]

    if write_split_csvs:
        for name, triplet in (
            ("stratified_random", (rnd_tr, rnd_va, rnd_te)),
            ("domain_grouped", (grp_tr, grp_va, grp_te)),
        ):
            out_dir = splits_root / name
            out_dir.mkdir(parents=True, exist_ok=True)
            triplet[0].to_csv(out_dir / "train.csv", index=False)
            triplet[1].to_csv(out_dir / "val.csv", index=False)
            triplet[2].to_csv(out_dir / "test.csv", index=False)

    report = {
        "protocol_version": cfg["protocol_version"],
        "dataset": cfg["dataset"],
        "random_seed": seed,
        "stratified_random_baseline": {
            "train": _summarize_split_frame(rnd_tr),
            "val": _summarize_split_frame(rnd_va),
            "test": _summarize_split_frame(rnd_te),
            "leakage_audit": rnd_audit,
        },
        "domain_grouped_primary": {
            "train": _summarize_split_frame(grp_tr),
            "val": _summarize_split_frame(grp_va),
            "test": _summarize_split_frame(grp_te),
            "leakage_audit": grp_audit,
        },
        "train_only_cross_validation": {
            "n_splits": int(cv_cfg["n_splits"]),
            "fold_sizes": [{"train": len(tr), "val": len(va)} for tr, va in cv_folds],
            "fold_domain_overlaps": cv_domain_overlaps,
            "max_fold_domain_overlap": max(cv_domain_overlaps),
        },
        "temporal_split": {
            "enabled": bool(cfg["strategies"]["temporal"]["enabled"]),
            "status": "skipped_no_timestamp_column",
            "reason": cfg["strategies"]["temporal"]["reason"],
        },
    }

    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    report["verification_report_path"] = str(output_json)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Execute and audit Day 11 split protocol.")
    parser.add_argument("--config", type=Path, default=DEFAULT_SPLIT_CONFIG)
    parser.add_argument("--no-write-csvs", action="store_true")
    args = parser.parse_args()

    report = run_split_protocol(config_path=args.config, write_split_csvs=not args.no_write_csvs)
    print("Verification Report :", report["verification_report_path"])
    print("Random Baseline Audit:", report["stratified_random_baseline"]["leakage_audit"])
    print("Domain-Grouped Audit :", report["domain_grouped_primary"]["leakage_audit"])
    print("Train-Only CV Overlap:", report["train_only_cross_validation"]["fold_domain_overlaps"])
    print("Temporal Split       :", report["temporal_split"]["status"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
