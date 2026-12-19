"""Unit tests for reproducible dataset acquisition, integrity, and audit scripts."""

import json
from pathlib import Path
import zipfile

import pytest

from scripts.download_dataset import (
    compute_sha256,
    register_local_dataset,
    safe_extract_zip,
    verify_dataset_integrity,
)
from scripts.inspect_dataset import inspect_csv_file


def test_register_and_verify_local_dataset_preserves_checksum(tmp_path: Path):
    """Registering a local CSV computes SHA-256 and detects tampering on verify."""
    src_csv = tmp_path / "sample_urls.csv"
    src_csv.write_text("url,label\nhttps://example.com,benign\n", encoding="utf-8")
    expected_hash = compute_sha256(src_csv)

    raw_root = tmp_path / "raw"
    manifest_root = tmp_path / "manifests"
    manifest = register_local_dataset(
        dataset_key="kaggle_malicious_urls",
        source_file=src_csv,
        raw_root=raw_root,
        manifest_root=manifest_root,
    )

    assert manifest["files"][0]["sha256"] == expected_hash
    ok, errors = verify_dataset_integrity(
        "kaggle_malicious_urls", raw_root=raw_root, manifest_root=manifest_root
    )
    assert ok is True
    assert errors == []

    # Simulate unintended modification of raw data -> integrity check must fail
    raw_copy = raw_root / "kaggle_malicious_urls" / "sample_urls.csv"
    raw_copy.write_text("url,label\nhttps://tampered.example,phishing\n", encoding="utf-8")
    ok_after, errors_after = verify_dataset_integrity(
        "kaggle_malicious_urls", raw_root=raw_root, manifest_root=manifest_root
    )
    assert ok_after is False
    assert any("mismatch" in err.lower() for err in errors_after)


def test_safe_extract_zip_blocks_path_traversal(tmp_path: Path):
    """ZIP archives with '../' path traversal entries are rejected safely."""
    bad_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../escape.txt", "malicious")

    with pytest.raises(ValueError, match="Unsafe ZIP entry"):
        safe_extract_zip(bad_zip, tmp_path / "extract")


def test_inspect_csv_file_reports_duplicates_missing_and_domain_overlap(tmp_path: Path):
    """Read-only CSV audit reports exact row/class/duplicate/missing/domain metrics."""
    csv_file = tmp_path / "audit_sample.csv"
    csv_file.write_text(
        "\n".join(
            [
                "URL,label,notes",
                "https://example.com/home,1,ok",
                "https://example.com/home,1,ok",  # exact duplicate row & URL
                "https://example.com/phish,0,",  # same domain across classes + missing note
                "https://evil.tk/login,0,lure",
            ]
        ),
        encoding="utf-8",
    )

    report = inspect_csv_file(csv_file, dataset_name="sample_audit")
    assert report["row_count"] == 4
    assert report["column_count"] == 3
    assert report["duplicate_row_count"] == 1
    assert report["total_missing_cells"] == 1
    assert report["label_column"] == "label"
    assert report["class_distribution"]["1"]["count"] == 2
    assert report["class_distribution"]["0"]["count"] == 2

    url_audit = report["url_audit"]
    assert url_audit["url_column"] == "URL"
    assert url_audit["unique_url_count"] == 3
    assert url_audit["duplicate_url_count"] == 1
    assert url_audit["unique_domain_count"] == 2
    assert url_audit["cross_class_overlapping_domain_count"] == 1
    assert "example.com" in url_audit["sample_overlapping_domains"]
    # Ensure report is strictly JSON-serializable
    json.dumps(report)
