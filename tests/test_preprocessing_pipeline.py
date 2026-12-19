"""Unit tests for Day 9 EDA and leakage-free preprocessing pipeline."""

from pathlib import Path

import pandas as pd

from scripts.download_dataset import compute_sha256
from scripts.preprocess_dataset import preprocess_dataset
from scripts.run_eda import (
    analyze_dataset,
    compute_cross_dataset_overlap,
    load_raw_phiusiil_dataframe,
)


def _build_synthetic_phiusiil_csv(csv_path: Path) -> Path:
    """Create a realistic synthetic PhiUSIIL-like CSV covering edge cases."""
    rows = []
    # 12 benign domains (raw label=1 -> std=0)
    for i in range(12):
        rows.append(
            {
                "FILENAME": f"b_{i}.txt",
                "URL": f"https://benign{i}.example.org/home",
                "Domain": f"benign{i}.example.org",
                "TLD": "org",
                "Title": "Home",
                "label": 1,
            }
        )
    # 10 phishing domains (raw label=0 -> std=1)
    for i in range(10):
        rows.append(
            {
                "FILENAME": f"p_{i}.txt",
                "URL": f"http://phish{i}.evil-site.tk/login?next=https://evil.tk",
                "Domain": f"phish{i}.evil-site.tk",
                "TLD": "tk",
                "Title": "Login",
                "label": 0,
            }
        )
    # Duplicate normalized URL (case & default port variation)
    rows.append(
        {
            "FILENAME": "dup.txt",
            "URL": "HTTPS://BENIGN0.EXAMPLE.ORG:443/home",
            "Domain": "benign0.example.org",
            "TLD": "org",
            "Title": "Home",
            "label": 1,
        }
    )
    # Conflicting-label normalized URL (same URL labeled both benign and phishing)
    rows.append(
        {
            "FILENAME": "conflict_a.txt",
            "URL": "https://conflict-url.example.net/page",
            "Domain": "conflict-url.example.net",
            "TLD": "net",
            "Title": "Page",
            "label": 1,
        }
    )
    rows.append(
        {
            "FILENAME": "conflict_b.txt",
            "URL": "https://conflict-url.example.net/page",
            "Domain": "conflict-url.example.net",
            "TLD": "net",
            "Title": "Page",
            "label": 0,
        }
    )
    # Cross-class overlapping domain (different URLs, same domain across classes)
    rows.append(
        {
            "FILENAME": "shared_b.txt",
            "URL": "https://shared-host.example.com/legit",
            "Domain": "shared-host.example.com",
            "TLD": "com",
            "Title": "Legit",
            "label": 1,
        }
    )
    rows.append(
        {
            "FILENAME": "shared_p.txt",
            "URL": "https://shared-host.example.com/phish",
            "Domain": "shared-host.example.com",
            "TLD": "com",
            "Title": "Phish",
            "label": 0,
        }
    )
    # Malformed URL and Namibia .na TLD test
    rows.append(
        {
            "FILENAME": "malformed.txt",
            "URL": "javascript:alert(1)",
            "Domain": "invalid",
            "TLD": "na",
            "Title": "",
            "label": 0,
        }
    )

    pd.DataFrame(rows).to_csv(csv_path, index=False)
    return csv_path


def test_load_raw_preserves_na_tld_and_cross_overlap():
    """Cross-dataset overlap helper counts shared URLs and domains accurately."""
    overlap = compute_cross_dataset_overlap(
        primary_urls={"https://a.com/", "https://b.com/"},
        primary_domains={"a.com", "b.com"},
        secondary_urls={"https://b.com/", "https://c.com/"},
        secondary_domains={"b.com", "c.com"},
    )
    assert overlap["overlapping_urls"] == 1
    assert overlap["overlapping_domains"] == 1
    assert overlap["sample_overlapping_domains"] == ["b.com"]


def test_eda_and_preprocessing_pipeline_preserve_raw_and_prevent_leakage(tmp_path: Path):
    """EDA generates figures/summary and preprocessing splits without domain or URL leakage."""
    raw_csv = _build_synthetic_phiusiil_csv(tmp_path / "raw_phiusiil.csv")
    sha_before = compute_sha256(raw_csv)

    df_loaded = load_raw_phiusiil_dataframe(raw_csv)
    assert "na" in set(df_loaded["TLD"].tolist())

    analysis_dir = tmp_path / "dataset_analysis"
    eda = analyze_dataset(csv_path=raw_csv, dataset_key="sample_uci", output_dir=analysis_dir)
    assert eda["shape"]["rows"] == 28
    assert eda["duplicates_and_consistency"]["duplicate_normalized_urls"] == 2
    assert eda["duplicates_and_consistency"]["conflicting_label_normalized_urls"] == 1
    assert eda["url_validation_and_domains"]["malformed_or_unsupported_urls"] == 1
    assert eda["url_validation_and_domains"]["cross_class_overlapping_domain_count"] == 2
    assert len(eda["generated_figures"]) == 5
    for fig_name in eda["generated_figures"]:
        assert (analysis_dir / fig_name).is_file()

    cleaned_root = tmp_path / "cleaned"
    prep = preprocess_dataset(
        csv_path=raw_csv,
        dataset_key="sample_uci",
        cleaned_root=cleaned_root,
        analysis_dir=analysis_dir,
    )
    assert prep["oversampling_before_split"] is False
    assert prep["counts"]["dropped_malformed_urls"] == 1
    assert prep["counts"]["dropped_conflicting_url_rows"] == 2
    assert prep["counts"]["dropped_duplicate_normalized_urls"] == 1
    assert prep["counts"]["dropped_cross_class_domain_rows"] == 2
    assert prep["counts"]["cleaned_total_rows"] == 22

    # Zero domain or URL overlap across train/val/test
    assert all(val == 0 for val in prep["leakage_checks"].values())

    # Raw CSV remains strictly untouched
    assert compute_sha256(raw_csv) == sha_before
