"""Reproducible dataset acquisition, checksum, and manifest script for PHISHGUARD AI.

Keeps original downloaded data untouched inside data/raw/ and records SHA-256
checksums, download timestamps (UTC), and source URLs in data/manifests/.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import sys
import urllib.request
import zipfile

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RAW_ROOT = PROJECT_ROOT / "data" / "raw"
DEFAULT_MANIFEST_ROOT = PROJECT_ROOT / "data" / "manifests"

DATASET_REGISTRY: dict[str, dict] = {
    "uci_phiusiil": {
        "name": "UCI PhiUSIIL Phishing URL Dataset",
        "source_url": "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
        "download_url": "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip",
        "archive_filename": "phiusiil_phishing_url_dataset.zip",
        "license": "CC BY 4.0",
        "requires_auth": False,
        "has_raw_urls": True,
    },
    "uci_phishing_websites": {
        "name": "UCI Phishing Websites Dataset",
        "source_url": "https://archive.ics.uci.edu/dataset/327/phishing+websites",
        "download_url": "https://archive.ics.uci.edu/static/public/327/phishing+websites.zip",
        "archive_filename": "uci_phishing_websites.zip",
        "license": "CC BY 4.0",
        "requires_auth": False,
        "has_raw_urls": False,
    },
    "kaggle_malicious_urls": {
        "name": "Kaggle Malicious URLs Dataset (sid321axn/malicious-urls-dataset)",
        "source_url": "https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset",
        "download_url": None,
        "kaggle_slug": "sid321axn/malicious-urls-dataset",
        "expected_filename": "malicious_phish.csv",
        "license": "CC0: Public Domain",
        "requires_auth": True,
        "has_raw_urls": True,
    },
    "kaggle_phishing_site_urls": {
        "name": "Kaggle Phishing Site URLs (taruntiwarihp/phishing-site-urls)",
        "source_url": "https://www.kaggle.com/datasets/taruntiwarihp/phishing-site-urls",
        "download_url": None,
        "kaggle_slug": "taruntiwarihp/phishing-site-urls",
        "expected_filename": "phishing_site_urls.csv",
        "license": "Open Database / Database Contents (Kaggle)",
        "requires_auth": True,
        "has_raw_urls": True,
    },
}


def compute_sha256(file_path: Path, chunk_size: int = 65536) -> str:
    """Compute hex SHA-256 checksum for a file using streaming reads."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def safe_extract_zip(archive_path: Path, target_dir: Path) -> list[Path]:
    """Extract ZIP contents safely, preventing path-traversal attacks."""
    target_dir.mkdir(parents=True, exist_ok=True)
    target_resolved = target_dir.resolve()
    extracted_files: list[Path] = []

    with zipfile.ZipFile(archive_path, "r") as zf:
        for member in zf.infolist():
            dest_path = (target_dir / member.filename).resolve()
            if not str(dest_path).startswith(str(target_resolved)):
                raise ValueError(f"Unsafe ZIP entry path detected: {member.filename}")
            if member.is_dir():
                dest_path.mkdir(parents=True, exist_ok=True)
                continue
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member, "r") as src, dest_path.open("wb") as dst:
                shutil.copyfileobj(src, dst)
            extracted_files.append(dest_path)

    return sorted(extracted_files)


def write_manifest(manifest_root: Path, dataset_key: str, manifest_data: dict) -> Path:
    """Write dataset provenance manifest JSON."""
    manifest_root.mkdir(parents=True, exist_ok=True)
    manifest_path = manifest_root / f"{dataset_key}_manifest.json"
    manifest_path.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")
    return manifest_path


def build_file_records(files: list[Path], base_dir: Path) -> list[dict]:
    """Compute sizes and SHA-256 hashes for a list of files."""
    records = []
    for path in files:
        if path.is_file():
            records.append(
                {
                    "relative_path": path.relative_to(base_dir).as_posix(),
                    "size_bytes": path.stat().st_size,
                    "sha256": compute_sha256(path),
                }
            )
    return records


def download_uci_dataset(
    dataset_key: str,
    raw_root: Path = DEFAULT_RAW_ROOT,
    manifest_root: Path = DEFAULT_MANIFEST_ROOT,
    force: bool = False,
) -> dict:
    """Download a public UCI dataset ZIP, extract safely, and record its manifest."""
    meta = DATASET_REGISTRY[dataset_key]
    download_url = meta.get("download_url")
    if not download_url:
        raise ValueError(f"Dataset '{dataset_key}' does not have a direct download URL.")

    dataset_dir = raw_root / dataset_key
    dataset_dir.mkdir(parents=True, exist_ok=True)
    archive_path = dataset_dir / meta["archive_filename"]
    extract_dir = dataset_dir / "extracted"

    if archive_path.exists() and not force:
        raise FileExistsError(
            f"Raw archive already exists at {archive_path}. "
            "Original raw data is kept immutable; pass --force only if you intentionally want to re-download."
        )

    req = urllib.request.Request(
        download_url,
        headers={"User-Agent": "PHISHGUARD-AI-Research-Downloader/1.0"},
    )
    with urllib.request.urlopen(req, timeout=120) as resp, archive_path.open("wb") as out:
        shutil.copyfileobj(resp, out)

    extracted = safe_extract_zip(archive_path, extract_dir)
    manifest = {
        "dataset_key": dataset_key,
        "dataset_name": meta["name"],
        "source_url": meta["source_url"],
        "download_url": download_url,
        "license": meta["license"],
        "has_raw_urls": meta["has_raw_urls"],
        "downloaded_at_utc": datetime.now(timezone.utc).isoformat(),
        "archive": {
            "relative_path": archive_path.relative_to(dataset_dir).as_posix(),
            "size_bytes": archive_path.stat().st_size,
            "sha256": compute_sha256(archive_path),
        },
        "files": build_file_records(extracted, dataset_dir),
    }
    manifest_path = write_manifest(manifest_root, dataset_key, manifest)
    manifest["manifest_path"] = str(manifest_path)
    return manifest


def register_local_dataset(
    dataset_key: str,
    source_file: Path,
    raw_root: Path = DEFAULT_RAW_ROOT,
    manifest_root: Path = DEFAULT_MANIFEST_ROOT,
) -> dict:
    """Register a manually downloaded local dataset file into data/raw/ with SHA-256."""
    if not source_file.is_file():
        raise FileNotFoundError(f"Dataset file not found: {source_file}")

    meta = DATASET_REGISTRY[dataset_key]
    dataset_dir = raw_root / dataset_key
    dataset_dir.mkdir(parents=True, exist_ok=True)
    dest_path = dataset_dir / source_file.name

    if source_file.resolve() != dest_path.resolve():
        if dest_path.exists():
            raise FileExistsError(
                f"Target raw file already exists at {dest_path}; refusing to overwrite immutable raw data."
            )
        shutil.copy2(source_file, dest_path)

    manifest = {
        "dataset_key": dataset_key,
        "dataset_name": meta["name"],
        "source_url": meta["source_url"],
        "download_url": meta.get("download_url"),
        "license": meta["license"],
        "has_raw_urls": meta["has_raw_urls"],
        "downloaded_at_utc": datetime.now(timezone.utc).isoformat(),
        "archive": None,
        "files": build_file_records([dest_path], dataset_dir),
    }
    manifest_path = write_manifest(manifest_root, dataset_key, manifest)
    manifest["manifest_path"] = str(manifest_path)
    return manifest


def verify_dataset_integrity(
    dataset_key: str,
    raw_root: Path = DEFAULT_RAW_ROOT,
    manifest_root: Path = DEFAULT_MANIFEST_ROOT,
) -> tuple[bool, list[str]]:
    """Verify every raw file matches its recorded SHA-256 checksum in the manifest."""
    manifest_path = manifest_root / f"{dataset_key}_manifest.json"
    if not manifest_path.is_file():
        return False, [f"Manifest not found: {manifest_path}"]

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    dataset_dir = raw_root / dataset_key
    errors: list[str] = []

    archive = manifest.get("archive")
    if archive:
        archive_path = dataset_dir / archive["relative_path"]
        if not archive_path.is_file():
            errors.append(f"Missing archive: {archive_path}")
        elif compute_sha256(archive_path) != archive["sha256"]:
            errors.append(f"Archive checksum mismatch: {archive_path}")

    for entry in manifest.get("files", []):
        file_path = dataset_dir / entry["relative_path"]
        if not file_path.is_file():
            errors.append(f"Missing raw file: {file_path}")
        elif compute_sha256(file_path) != entry["sha256"]:
            errors.append(f"Checksum mismatch: {file_path}")

    return len(errors) == 0, errors


def _print_kaggle_instructions(dataset_key: str) -> None:
    meta = DATASET_REGISTRY[dataset_key]
    slug = meta.get("kaggle_slug", "<owner>/<dataset>")
    expected = meta.get("expected_filename", "<dataset.csv>")
    print(f"Dataset '{dataset_key}' requires Kaggle authentication and cannot be fetched anonymously.")
    print("Follow these steps:")
    print(f"  1. Download via Kaggle CLI: kaggle datasets download -d {slug} -p data/raw/{dataset_key} --unzip")
    print(f"     OR download manually from: {meta['source_url']}")
    print(f"  2. Register checksum & manifest:")
    print(f"     python scripts/download_dataset.py --register-local --dataset {dataset_key} --file data/raw/{dataset_key}/{expected}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Download or verify PHISHGUARD AI datasets.")
    parser.add_argument(
        "--dataset",
        choices=sorted(DATASET_REGISTRY.keys()),
        required=True,
        help="Registered dataset key.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify existing raw files against the saved SHA-256 manifest.",
    )
    parser.add_argument(
        "--register-local",
        action="store_true",
        help="Register a manually downloaded file into data/raw/ and write its manifest.",
    )
    parser.add_argument(
        "--file",
        type=Path,
        default=None,
        help="Path to local file when using --register-local.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing raw archive during download.",
    )
    args = parser.parse_args()

    if args.verify:
        ok, errors = verify_dataset_integrity(args.dataset)
        if ok:
            print(f"[OK] Raw dataset '{args.dataset}' matches recorded SHA-256 checksums.")
            return 0
        print(f"[FAIL] Integrity check failed for '{args.dataset}':")
        for err in errors:
            print(f"  - {err}")
        return 1

    if args.register_local:
        if not args.file:
            print("--file is required when using --register-local.", file=sys.stderr)
            return 2
        manifest = register_local_dataset(args.dataset, args.file)
        print(f"Registered '{args.dataset}' -> {manifest['manifest_path']}")
        for f in manifest["files"]:
            print(f"  {f['relative_path']} ({f['size_bytes']} bytes) sha256={f['sha256']}")
        return 0

    meta = DATASET_REGISTRY[args.dataset]
    if meta["requires_auth"]:
        _print_kaggle_instructions(args.dataset)
        return 1

    manifest = download_uci_dataset(args.dataset, force=args.force)
    print(f"Downloaded '{args.dataset}' -> {manifest['manifest_path']}")
    print(f"  Archive: {manifest['archive']['relative_path']} sha256={manifest['archive']['sha256']}")
    for f in manifest["files"]:
        print(f"  File   : {f['relative_path']} ({f['size_bytes']} bytes) sha256={f['sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
