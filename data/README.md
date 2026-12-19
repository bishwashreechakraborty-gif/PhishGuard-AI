# PHISHGUARD AI – Data Workspace Guide

This directory stores local dataset files and provenance manifests while keeping **raw original data strictly immutable**.

## Directory Layout

```text
data/
├── README.md        # This guide and data-handling rules
├── raw/             # Immutable downloaded datasets (git-ignored)
├── cleaned/         # Cleaned, deduplicated, leakage-checked datasets (git-ignored)
└── manifests/       # Provenance JSON manifests (source URL, download date, SHA-256)
```

*(Note: Research documentation, dataset cards, notebooks, and experiment reports remain organized under `research/`.)*

## Strict Data Integrity Rules

1. **Never modify files in `data/raw/`.** Always verify integrity against `data/manifests/<dataset>_manifest.json` using `scripts/download_dataset.py --verify <dataset>`.
2. **All cleaning outputs go to `data/cleaned/`.** Cleaning, deduplication, label standardization, and split generation must read from `data/raw/` and write new files into `data/cleaned/`.
3. **Never merge incompatible schemas automatically.** Datasets with raw URL strings (`URL`, `url`) may be processed by PHISHGUARD AI's shared `LexicalFeatureExtractor` (`FEATURE_SCHEMA_V2`), whereas precomputed-only datasets (like UCI Phishing Websites ID 327) must never be concatenated onto raw-URL feature tables.
4. **Never fabricate missing records or labels.** Missing values, ambiguous labels, and duplicate URLs must be audited and documented explicitly via `scripts/inspect_dataset.py`.
5. **Never assume precomputed webpage features can be recreated offline.** Features requiring live HTML/DOM/WHOIS/traffic queries (such as `URLTitleMatchScore` or `web_traffic`) are excluded from PHISHGUARD AI's offline URL scanner.

## Quick Commands

**Windows (PowerShell):**
```powershell
.\.venv\Scripts\python.exe scripts/download_dataset.py --dataset uci_phiusiil
.\.venv\Scripts\python.exe scripts/download_dataset.py --verify uci_phiusiil
.\.venv\Scripts\python.exe scripts/inspect_dataset.py --dataset uci_phiusiil
```

**Ubuntu / Linux (Bash):**
```bash
python3 scripts/download_dataset.py --dataset uci_phiusiil
python3 scripts/download_dataset.py --verify uci_phiusiil
python3 scripts/inspect_dataset.py --dataset uci_phiusiil
```
