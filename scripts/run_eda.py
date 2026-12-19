"""Exploratory Data Analysis (EDA) and Matplotlib visualization script for PHISHGUARD AI.

Reads exclusively from immutable raw datasets under data/raw/ and writes
structured JSON metrics and Matplotlib figures into research/results/dataset_analysis/.
"""

import argparse
from collections import Counter, defaultdict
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

from app.services.url_validator import URLValidationService
from scripts.download_dataset import DEFAULT_RAW_ROOT, compute_sha256
from scripts.inspect_dataset import find_primary_csv

DEFAULT_ANALYSIS_DIR = PROJECT_ROOT / "research" / "results" / "dataset_analysis"


def load_raw_phiusiil_dataframe(csv_path: Path) -> pd.DataFrame:
    """Load raw PhiUSIIL CSV without modifying raw files or corrupting '.na' TLDs."""
    return pd.read_csv(csv_path, encoding="utf-8-sig", keep_default_na=False)


def compute_cross_dataset_overlap(
    primary_urls: set[str],
    primary_domains: set[str],
    secondary_urls: set[str],
    secondary_domains: set[str],
) -> dict:
    """Compute URL and domain overlap between two datasets for leakage auditing."""
    shared_urls = primary_urls & secondary_urls
    shared_domains = primary_domains & secondary_domains
    return {
        "primary_unique_urls": len(primary_urls),
        "secondary_unique_urls": len(secondary_urls),
        "overlapping_urls": len(shared_urls),
        "primary_unique_domains": len(primary_domains),
        "secondary_unique_domains": len(secondary_domains),
        "overlapping_domains": len(shared_domains),
        "sample_overlapping_domains": sorted(shared_domains)[:15],
    }


def analyze_dataset(
    csv_path: Path,
    dataset_key: str = "uci_phiusiil",
    output_dir: Path = DEFAULT_ANALYSIS_DIR,
) -> dict:
    """Run comprehensive 12-point EDA and save JSON + Matplotlib visualizations."""
    output_dir.mkdir(parents=True, exist_ok=True)
    df = load_raw_phiusiil_dataframe(csv_path)

    # 1. Shape & Memory
    row_count, col_count = df.shape
    memory_mb = round(float(df.memory_usage(deep=True).sum()) / (1024 * 1024), 2)

    # 2. Column Analysis
    numeric_cols = [
        col for col in df.columns if col not in {"FILENAME", "URL", "Domain", "TLD", "Title"}
    ]
    string_cols = [col for col in df.columns if col not in numeric_cols]

    # 3 & 8 & 9. Label Distribution, Consistency & Class Imbalance
    # Raw PhiUSIIL: 1 = legitimate, 0 = phishing. Standardize for analysis: 1 = phishing, 0 = benign.
    raw_label_values = df["label"].astype(str).str.strip()
    valid_label_mask = raw_label_values.isin({"0", "1"})
    invalid_label_count = int((~valid_label_mask).sum())

    # Standardize: raw '0' -> phishing (1), raw '1' -> benign (0)
    phishing_mask = raw_label_values == "0"
    phishing_count = int(phishing_mask.sum())
    benign_count = int((raw_label_values == "1").sum())
    minority_count = min(phishing_count, benign_count)
    majority_count = max(phishing_count, benign_count)
    imbalance_ratio = round(minority_count / majority_count, 4) if majority_count else 0.0

    # 4. Missing-value Analysis (true empty strings vs literal 'NA'-like strings)
    empty_string_counts = {
        col: int((df[col].astype(str).str.strip() == "").sum())
        for col in df.columns
    }
    na_token_counts = {
        col: int(df[col].astype(str).str.strip().str.lower().isin({"na", "nan", "null", "none"}).sum())
        for col in df.columns
    }

    # 5. Duplicate Detection (Raw)
    duplicate_rows = int(df.duplicated().sum())
    raw_urls = df["URL"].astype(str).str.strip()
    duplicate_raw_urls = int(raw_urls.duplicated().sum())

    # 6, 7, 10, 11. URL Validation, Normalization, Domain Extraction & Suspicious/Malformed Analysis
    validator = URLValidationService()
    valid_flags: list[bool] = []
    normalized_urls: list[str] = []
    domains: list[str] = []
    host_types: Counter[str] = Counter()
    error_codes: Counter[str] = Counter()
    suspicious_flag_counts_by_class: dict[str, Counter[str]] = {
        "phishing": Counter(),
        "benign": Counter(),
    }
    url_lengths_phishing: list[int] = []
    url_lengths_benign: list[int] = []

    norm_url_to_labels: dict[str, set[int]] = defaultdict(set)
    domain_to_labels: dict[str, set[int]] = defaultdict(set)
    domain_counts: Counter[str] = Counter()
    tld_counts: Counter[str] = Counter()
    norm_url_counts: Counter[str] = Counter()

    for raw_u, is_phish in zip(raw_urls.tolist(), phishing_mask.tolist()):
        std_label = 1 if is_phish else 0
        cls_name = "phishing" if is_phish else "benign"
        res = validator.validate(raw_u)
        valid_flags.append(res.is_valid)

        if cls_name == "phishing":
            url_lengths_phishing.append(len(raw_u))
        else:
            url_lengths_benign.append(len(raw_u))

        if res.is_valid:
            normalized_urls.append(res.normalized_url)
            domains.append(res.domain)
            host_types[res.host_type] += 1
            norm_url_counts[res.normalized_url] += 1
            norm_url_to_labels[res.normalized_url].add(std_label)
            if res.domain:
                domain_counts[res.domain] += 1
                domain_to_labels[res.domain].add(std_label)
            if res.tld:
                tld_counts[res.tld] += 1
            for flag in res.suspicious_flags:
                suspicious_flag_counts_by_class[cls_name][flag] += 1
        else:
            normalized_urls.append("")
            domains.append("")
            error_codes[res.error_code] += 1

    valid_url_count = sum(valid_flags)
    malformed_url_count = row_count - valid_url_count
    duplicate_normalized_urls = sum(cnt - 1 for cnt in norm_url_counts.values() if cnt > 1)
    conflicting_normalized_urls = sum(
        1 for labels in norm_url_to_labels.values() if len(labels) > 1
    )
    cross_class_domains = sorted(
        dom for dom, labels in domain_to_labels.items() if len(labels) > 1
    )
    single_url_domains = sum(1 for cnt in domain_counts.values() if cnt == 1)

    # 12. Multi-source Dataset Overlap Analysis
    other_sources = [
        p
        for p in DEFAULT_RAW_ROOT.iterdir()
        if p.is_dir() and p.name != dataset_key
    ] if DEFAULT_RAW_ROOT.exists() else []
    overlap_analysis = {
        "secondary_datasets_found": [p.name for p in other_sources],
        "status": "no_secondary_raw_dataset_present" if not other_sources else "evaluated",
        "comparisons": {},
    }
    primary_url_set = set(norm_url_counts.keys())
    primary_domain_set = set(domain_counts.keys())
    for other_dir in other_sources:
        try:
            other_csv = find_primary_csv(other_dir)
            other_df = pd.read_csv(other_csv, encoding="utf-8-sig", keep_default_na=False)
            url_col = "URL" if "URL" in other_df.columns else ("url" if "url" in other_df.columns else None)
            if url_col:
                sec_urls = set()
                sec_domains = set()
                for u in other_df[url_col].astype(str).tolist():
                    v = validator.validate(u)
                    if v.is_valid:
                        sec_urls.add(v.normalized_url)
                        if v.domain:
                            sec_domains.add(v.domain)
                overlap_analysis["comparisons"][other_dir.name] = compute_cross_dataset_overlap(
                    primary_url_set, primary_domain_set, sec_urls, sec_domains
                )
        except Exception as exc:  # pragma: no cover - defensive file check
            overlap_analysis["comparisons"][other_dir.name] = {"error": str(exc)}

    # Generate Matplotlib Figures
    figures = _generate_eda_figures(
        output_dir=output_dir,
        phishing_count=phishing_count,
        benign_count=benign_count,
        url_lengths_phishing=url_lengths_phishing,
        url_lengths_benign=url_lengths_benign,
        top_domains=domain_counts.most_common(12),
        duplicate_raw_urls=duplicate_raw_urls,
        duplicate_normalized_urls=duplicate_normalized_urls,
        malformed_url_count=malformed_url_count,
        conflicting_normalized_urls=conflicting_normalized_urls,
        cross_class_domain_count=len(cross_class_domains),
        suspicious_by_class=suspicious_flag_counts_by_class,
    )

    # Identify Leakage & Bias Risks explicitly
    top_domain_share = (
        round((sum(cnt for _, cnt in domain_counts.most_common(10)) / valid_url_count) * 100, 2)
        if valid_url_count
        else 0.0
    )

    summary = {
        "dataset_key": dataset_key,
        "source_csv": str(csv_path),
        "source_sha256": compute_sha256(csv_path),
        "shape": {"rows": row_count, "columns": col_count, "memory_mb": memory_mb},
        "columns": {
            "total": col_count,
            "string_metadata_columns": string_cols,
            "numeric_precomputed_columns_count": len(numeric_cols),
            "note": "Precomputed HTML/DOM/similarity columns are excluded from live offline ML.",
        },
        "label_analysis": {
            "raw_convention": "0=phishing, 1=legitimate",
            "standardized_convention": "1=phishing, 0=benign",
            "invalid_label_count": invalid_label_count,
            "phishing_count": phishing_count,
            "benign_count": benign_count,
            "phishing_pct": round((phishing_count / row_count) * 100, 2),
            "benign_pct": round((benign_count / row_count) * 100, 2),
            "minority_to_majority_ratio": imbalance_ratio,
        },
        "missing_values": {
            "empty_strings_total": sum(empty_string_counts.values()),
            "empty_strings_nonzero_cols": {k: v for k, v in empty_string_counts.items() if v > 0},
            "na_like_tokens_nonzero_cols": {k: v for k, v in na_token_counts.items() if v > 0},
        },
        "duplicates_and_consistency": {
            "duplicate_raw_rows": duplicate_rows,
            "duplicate_raw_urls": duplicate_raw_urls,
            "duplicate_normalized_urls": duplicate_normalized_urls,
            "conflicting_label_normalized_urls": conflicting_normalized_urls,
        },
        "url_validation_and_domains": {
            "valid_http_https_urls": valid_url_count,
            "malformed_or_unsupported_urls": malformed_url_count,
            "validation_error_breakdown": dict(error_codes),
            "host_type_breakdown": dict(host_types),
            "unique_domains": len(domain_counts),
            "single_url_domains": single_url_domains,
            "multi_url_domains": len(domain_counts) - single_url_domains,
            "top_10_domains": [{"domain": d, "count": c} for d, c in domain_counts.most_common(10)],
            "top_10_domain_share_pct": top_domain_share,
            "top_10_tlds": [{"tld": t, "count": c} for t, c in tld_counts.most_common(10)],
            "cross_class_overlapping_domain_count": len(cross_class_domains),
            "sample_cross_class_domains": cross_class_domains[:15],
        },
        "suspicious_signals_by_class": {
            "phishing": dict(suspicious_flag_counts_by_class["phishing"]),
            "benign": dict(suspicious_flag_counts_by_class["benign"]),
        },
        "url_length_stats": {
            "phishing": _length_summary(url_lengths_phishing),
            "benign": _length_summary(url_lengths_benign),
        },
        "multi_source_overlap": overlap_analysis,
        "generated_figures": figures,
    }

    summary_path = output_dir / f"eda_summary_{dataset_key}.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    summary["summary_path"] = str(summary_path)
    return summary


def _length_summary(lengths: list[int]) -> dict:
    if not lengths:
        return {"min": 0, "median": 0.0, "mean": 0.0, "p95": 0.0, "max": 0}
    arr = np.array(lengths, dtype=np.int64)
    return {
        "min": int(arr.min()),
        "median": round(float(np.median(arr)), 2),
        "mean": round(float(arr.mean()), 2),
        "p95": round(float(np.percentile(arr, 95)), 2),
        "max": int(arr.max()),
    }


def _generate_eda_figures(
    output_dir: Path,
    phishing_count: int,
    benign_count: int,
    url_lengths_phishing: list[int],
    url_lengths_benign: list[int],
    top_domains: list[tuple[str, int]],
    duplicate_raw_urls: int,
    duplicate_normalized_urls: int,
    malformed_url_count: int,
    conflicting_normalized_urls: int,
    cross_class_domain_count: int,
    suspicious_by_class: dict[str, Counter[str]],
) -> list[str]:
    """Generate publication-clean Matplotlib EDA figures in output_dir."""
    plt.rcParams.update(
        {
            "figure.facecolor": "#ffffff",
            "axes.facecolor": "#fbf9f4",
            "axes.edgecolor": "#cfc7b4",
            "axes.grid": True,
            "grid.alpha": 0.35,
            "font.size": 10,
        }
    )
    saved: list[str] = []

    # 1. Class distribution
    fig, ax = plt.subplots(figsize=(7, 4.5))
    labels = ["Benign (Std=0, Raw=1)", "Phishing (Std=1, Raw=0)"]
    counts = [benign_count, phishing_count]
    colors = ["#2b4c7e", "#b58512"]
    bars = ax.bar(labels, counts, color=colors, width=0.52)
    ax.set_title("UCI PhiUSIIL Standardized Label Distribution")
    ax.set_ylabel("Number of URLs")
    for bar, cnt in zip(bars, counts):
        pct = (cnt / max(1, sum(counts))) * 100
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height(),
            f"{cnt:,}\n({pct:.2f}%)",
            ha="center",
            va="bottom",
            fontsize=9,
        )
    ax.set_ylim(0, max(counts) * 1.18 if counts else 1)
    p1 = output_dir / "01_class_distribution.png"
    fig.tight_layout()
    fig.savefig(p1, dpi=150)
    plt.close(fig)
    saved.append(p1.name)

    # 2. URL length distribution (clipped at 99th percentile for readability)
    fig, ax = plt.subplots(figsize=(8, 4.5))
    all_len = url_lengths_benign + url_lengths_phishing
    upper = int(np.percentile(all_len, 99)) if all_len else 200
    bins = np.linspace(0, max(upper, 50), 40)
    ax.hist(
        [min(x, upper) for x in url_lengths_benign],
        bins=bins,
        alpha=0.65,
        label="Benign",
        color="#2b4c7e",
        density=True,
    )
    ax.hist(
        [min(x, upper) for x in url_lengths_phishing],
        bins=bins,
        alpha=0.65,
        label="Phishing",
        color="#b58512",
        density=True,
    )
    ax.set_title(f"URL Character Length Density (Clipped at 99th Percentile = {upper})")
    ax.set_xlabel("URL Length (characters)")
    ax.set_ylabel("Density")
    ax.legend()
    p2 = output_dir / "02_url_length_by_class.png"
    fig.tight_layout()
    fig.savefig(p2, dpi=150)
    plt.close(fig)
    saved.append(p2.name)

    # 3. Top repeated domains (hosting bias)
    fig, ax = plt.subplots(figsize=(8.5, 5))
    if top_domains:
        doms = [d for d, _ in reversed(top_domains)]
        dom_cnts = [c for _, c in reversed(top_domains)]
        ax.barh(doms, dom_cnts, color="#14161c")
    ax.set_title("Top 12 Most Frequent Domains (Shared Hosting Concentration)")
    ax.set_xlabel("Record Count")
    p3 = output_dir / "03_top_domains_concentration.png"
    fig.tight_layout()
    fig.savefig(p3, dpi=150)
    plt.close(fig)
    saved.append(p3.name)

    # 4. Data quality & leakage audit counts
    fig, ax = plt.subplots(figsize=(8, 4.5))
    audit_labels = [
        "Dup Raw URLs",
        "Dup Norm URLs",
        "Malformed URLs",
        "Label Conflicts",
        "Cross-Class Domains",
    ]
    audit_vals = [
        duplicate_raw_urls,
        duplicate_normalized_urls,
        malformed_url_count,
        conflicting_normalized_urls,
        cross_class_domain_count,
    ]
    bars = ax.bar(audit_labels, audit_vals, color="#9a6f08", width=0.55)
    ax.set_title("Data Quality, Malformed URL, and Leakage Audit Summary")
    ax.set_ylabel("Count")
    for bar, val in zip(bars, audit_vals):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height(),
            f"{val:,}",
            ha="center",
            va="bottom",
            fontsize=9,
        )
    ax.set_ylim(0, max(audit_vals, default=1) * 1.18 + 1)
    p4 = output_dir / "04_data_quality_and_leakage_audit.png"
    fig.tight_layout()
    fig.savefig(p4, dpi=150)
    plt.close(fig)
    saved.append(p4.name)

    # 5. Structural flags rate (%) by class
    flags = [
        "ip_address_host",
        "punycode_domain",
        "excessive_subdomains",
        "unusually_long_url",
        "percent_encoding",
        "excessive_hyphens_in_domain",
    ]
    phish_rates = [
        (suspicious_by_class["phishing"][fl] / max(1, phishing_count)) * 100 for fl in flags
    ]
    benign_rates = [
        (suspicious_by_class["benign"][fl] / max(1, benign_count)) * 100 for fl in flags
    ]
    x = np.arange(len(flags))
    width = 0.36
    fig, ax = plt.subplots(figsize=(9.5, 4.8))
    ax.bar(x - width / 2, benign_rates, width, label="Benign (%)", color="#2b4c7e")
    ax.bar(x + width / 2, phish_rates, width, label="Phishing (%)", color="#b58512")
    ax.set_xticks(x)
    ax.set_xticklabels(flags, rotation=20, ha="right")
    ax.set_ylabel("Prevalence (%)")
    ax.set_title("Offline Structural Indicator Prevalence by Class")
    ax.legend()
    p5 = output_dir / "05_offline_structural_signals_by_class.png"
    fig.tight_layout()
    fig.savefig(p5, dpi=150)
    plt.close(fig)
    saved.append(p5.name)

    return saved


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Day 9 EDA on raw PHISHGUARD AI datasets.")
    parser.add_argument("--dataset", default="uci_phiusiil", help="Dataset directory under data/raw/.")
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_ANALYSIS_DIR)
    args = parser.parse_args()

    csv_path = find_primary_csv(DEFAULT_RAW_ROOT / args.dataset)
    summary = analyze_dataset(csv_path=csv_path, dataset_key=args.dataset, output_dir=args.output_dir)
    print(f"EDA Summary Saved : {summary['summary_path']}")
    print(f"Shape             : {summary['shape']}")
    print(f"Labels            : {summary['label_analysis']}")
    print(f"Duplicates        : {summary['duplicates_and_consistency']}")
    print(f"Validation/Domains: valid={summary['url_validation_and_domains']['valid_http_https_urls']}, malformed={summary['url_validation_and_domains']['malformed_or_unsupported_urls']}, cross_class_domains={summary['url_validation_and_domains']['cross_class_overlapping_domain_count']}")
    print(f"Figures Generated : {summary['generated_figures']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
