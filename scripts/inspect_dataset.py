"""Reproducible, read-only dataset loading and quality audit script.

Inspects raw CSV datasets without modifying source files and without fabricating
missing records, labels, or synthetic splits.
"""

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from urllib.parse import urlparse

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.download_dataset import DEFAULT_RAW_ROOT, compute_sha256

DEFAULT_AUDIT_OUTPUT_DIR = PROJECT_ROOT / "research" / "results"

URL_COLUMN_CANDIDATES = ("url", "URL", "Url")
LABEL_COLUMN_CANDIDATES = ("label", "Label", "type", "Result", "class", "target")


def find_primary_csv(dataset_dir: Path) -> Path:
    """Locate the primary CSV file inside a dataset directory."""
    csv_files = sorted(dataset_dir.rglob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(f"No CSV file found inside {dataset_dir}")
    # Prefer largest CSV if multiple exist
    return max(csv_files, key=lambda p: p.stat().st_size)


def detect_column(columns: list[str], candidates: tuple[str, ...]) -> str | None:
    """Return the first matching column name from candidates (case-sensitive then insensitive)."""
    for cand in candidates:
        if cand in columns:
            return cand
    lower_map = {col.lower(): col for col in columns}
    for cand in candidates:
        if cand.lower() in lower_map:
            return lower_map[cand.lower()]
    return None


def infer_value_kind(value: str) -> str:
    """Classify a single non-empty CSV cell string as integer, float, or string."""
    try:
        int(value)
        return "integer"
    except ValueError:
        pass
    try:
        float(value)
        return "float"
    except ValueError:
        return "string"


def extract_domain_for_audit(raw_url: str) -> str:
    """Extract normalized lowercase domain from a URL string safely without network calls."""
    cleaned = raw_url.strip()
    if not cleaned:
        return ""
    candidate = cleaned if "://" in cleaned else f"http://{cleaned}"
    try:
        host = urlparse(candidate).hostname or ""
    except ValueError:
        return ""
    return host.lower().rstrip(".")


def inspect_csv_file(
    csv_path: Path,
    dataset_name: str | None = None,
    url_col: str | None = None,
    label_col: str | None = None,
) -> dict:
    """Load a raw CSV read-only and compute schema, quality, duplicate, and leakage stats."""
    if not csv_path.is_file():
        raise FileNotFoundError(f"CSV file not found: {csv_path}")

    encoding_used = "utf-8-sig"
    try:
        with csv_path.open("r", encoding=encoding_used, newline="") as handle:
            handle.read(4096)
    except UnicodeDecodeError:
        encoding_used = "latin-1"

    row_count = 0
    duplicate_rows = 0
    seen_row_hashes: set[int] = set()

    missing_counts: Counter[str] = Counter()
    observed_kinds: dict[str, set[str]] = defaultdict(set)

    class_counts: Counter[str] = Counter()
    url_counts: Counter[str] = Counter()
    domain_counts: Counter[str] = Counter()
    domain_to_labels: dict[str, set[str]] = defaultdict(set)

    with csv_path.open("r", encoding=encoding_used, newline="") as handle:
        reader = csv.DictReader(handle)
        columns = list(reader.fieldnames or [])
        if not columns:
            raise ValueError(f"CSV file has no header columns: {csv_path}")

        resolved_url_col = url_col or detect_column(columns, URL_COLUMN_CANDIDATES)
        resolved_label_col = label_col or detect_column(columns, LABEL_COLUMN_CANDIDATES)

        for row in reader:
            row_count += 1
            row_tuple = tuple(row.get(col, "") for col in columns)
            row_hash = hash(row_tuple)
            if row_hash in seen_row_hashes:
                duplicate_rows += 1
            else:
                seen_row_hashes.add(row_hash)

            for col in columns:
                val = (row.get(col) or "").strip()
                if val == "" or val.lower() in {"na", "nan", "null", "none"}:
                    missing_counts[col] += 1
                else:
                    if len(observed_kinds[col]) < 3:
                        observed_kinds[col].add(infer_value_kind(val))

            label_val = ""
            if resolved_label_col:
                label_val = (row.get(resolved_label_col) or "").strip()
                class_counts[label_val if label_val else "<MISSING>"] += 1

            if resolved_url_col:
                url_val = (row.get(resolved_url_col) or "").strip()
                if url_val:
                    url_counts[url_val] += 1
                    domain = extract_domain_for_audit(url_val)
                    if domain:
                        domain_counts[domain] += 1
                        if label_val:
                            domain_to_labels[domain].add(label_val)

    column_summary = []
    for col in columns:
        kinds = observed_kinds[col]
        if not kinds:
            inferred = "empty"
        elif kinds == {"integer"}:
            inferred = "integer"
        elif kinds <= {"integer", "float"}:
            inferred = "float"
        else:
            inferred = "string"
        column_summary.append(
            {
                "name": col,
                "inferred_type": inferred,
                "missing_count": missing_counts[col],
            }
        )

    class_distribution = {
        label: {
            "count": count,
            "percentage": round((count / row_count) * 100, 3) if row_count else 0.0,
        }
        for label, count in sorted(class_counts.items())
    }

    url_audit = None
    if resolved_url_col:
        total_non_empty_urls = sum(url_counts.values())
        unique_urls = len(url_counts)
        overlapping_domains = sorted(
            dom for dom, labels in domain_to_labels.items() if len(labels) > 1
        )
        url_audit = {
            "url_column": resolved_url_col,
            "non_empty_url_count": total_non_empty_urls,
            "unique_url_count": unique_urls,
            "duplicate_url_count": total_non_empty_urls - unique_urls,
            "unique_domain_count": len(domain_counts),
            "top_10_domains": [
                {"domain": dom, "count": cnt}
                for dom, cnt in domain_counts.most_common(10)
            ],
            "cross_class_overlapping_domain_count": len(overlapping_domains),
            "sample_overlapping_domains": overlapping_domains[:10],
        }

    return {
        "dataset_name": dataset_name or csv_path.stem,
        "file_path": str(csv_path),
        "file_size_bytes": csv_path.stat().st_size,
        "file_sha256": compute_sha256(csv_path),
        "inspected_at_utc": datetime.now(timezone.utc).isoformat(),
        "encoding": encoding_used,
        "row_count": row_count,
        "column_count": len(columns),
        "duplicate_row_count": duplicate_rows,
        "total_missing_cells": sum(missing_counts.values()),
        "label_column": resolved_label_col,
        "class_distribution": class_distribution,
        "url_audit": url_audit,
        "columns": column_summary,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Read-only dataset loader and quality auditor for PHISHGUARD AI."
    )
    parser.add_argument(
        "--dataset",
        default=None,
        help="Dataset directory name under data/raw/ (e.g., uci_phiusiil).",
    )
    parser.add_argument(
        "--file",
        type=Path,
        default=None,
        help="Direct path to a CSV file to inspect.",
    )
    parser.add_argument("--url-col", default=None, help="Explicit URL column name.")
    parser.add_argument("--label-col", default=None, help="Explicit label column name.")
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="Do not write JSON audit report to research/results/.",
    )
    args = parser.parse_args()

    if not args.dataset and not args.file:
        print("Provide either --dataset <name> or --file <path>.", file=sys.stderr)
        return 2

    target_csv = args.file if args.file else find_primary_csv(DEFAULT_RAW_ROOT / args.dataset)
    report = inspect_csv_file(
        target_csv,
        dataset_name=args.dataset,
        url_col=args.url_col,
        label_col=args.label_col,
    )

    print(f"Dataset        : {report['dataset_name']}")
    print(f"File           : {report['file_path']} ({report['file_size_bytes']} bytes)")
    print(f"SHA-256        : {report['file_sha256']}")
    print(f"Rows / Cols    : {report['row_count']} rows x {report['column_count']} cols")
    print(f"Duplicate Rows : {report['duplicate_row_count']}")
    print(f"Missing Cells  : {report['total_missing_cells']}")
    print(f"Classes ({report['label_column']}): {report['class_distribution']}")
    if report["url_audit"]:
        ua = report["url_audit"]
        print(
            f"URL Audit ({ua['url_column']}): unique_urls={ua['unique_url_count']}, "
            f"dup_urls={ua['duplicate_url_count']}, unique_domains={ua['unique_domain_count']}, "
            f"cross_class_domain_overlap={ua['cross_class_overlapping_domain_count']}"
        )

    if not args.no_save:
        DEFAULT_AUDIT_OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        out_name = f"dataset_audit_{report['dataset_name']}.json"
        out_path = DEFAULT_AUDIT_OUTPUT_DIR / out_name
        out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"Audit Saved    : {out_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
