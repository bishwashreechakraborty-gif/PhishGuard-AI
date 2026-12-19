# PHISHGUARD AI – Dataset Card

This document records verified provenance, licensing, schema, quality audits, and scientific limitations for the datasets selected in PHISHGUARD AI.

---

## Card 1: Primary Dataset — UCI PhiUSIIL Phishing URL Dataset (`uci_phiusiil`)

### 1.1 Dataset Overview

- **Dataset Name:** PhiUSIIL Phishing URL Dataset (UCI Dataset ID `967`)
- **Authors:** Arvind Prasad, Shalini Chandra
- **Published Study:** *PhiUSIIL: A diverse security profile empowered phishing URL detection framework based on similarity index and incremental learning* (*Computers & Security*, 2023/2024)
- **Source Page:** `https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset`
- **Direct Download URL:** `https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip`
- **Download Date (UTC):** `2026-12-19T06:54:03.426070+00:00`
- **License:** Creative Commons Attribution 4.0 International (**CC BY 4.0**)
- **Raw Archive (`data/raw/uci_phiusiil/phiusiil_phishing_url_dataset.zip`):**
  - Size: `15,376,007` bytes
  - SHA-256: `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a`
- **Extracted Raw CSV (`data/raw/uci_phiusiil/extracted/PhiUSIIL_Phishing_URL_Dataset.csv`):**
  - Size: `56,854,345` bytes
  - SHA-256: `a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6`
- **Provenance Manifest:** `data/manifests/uci_phiusiil_manifest.json`
- **Audit Report:** `research/results/dataset_audit_uci_phiusiil.json`

### 1.2 Collection Methodology, Labels & Scope Limitations

- **Collection Methodology:** Combines phishing and legitimate URLs paired with precomputed URL-lexical and live webpage HTML/DOM similarity attributes.
- **Raw Label Convention (`label` column):**
  - `1` = Legitimate (`134,850` records, `57.19%`)
  - `0` = Phishing (`100,945` records, `42.81%`)
  - *(Note: PHISHGUARD AI's binary ML pipeline will standardize `1 = phishing` and `0 = benign` in `data/cleaned/` via explicit inversion during preprocessing.)*
- **Raw URLs vs. Precomputed Features:**
  - Contains raw `URL` strings (`235,795` non-empty URLs) **plus** 54 metadata/precomputed URL and webpage HTML attributes (`LineOfCode`, `Title`, `NoOfImage`, `NoOfCSS`, `NoOfJS`, `URLTitleMatchScore`, etc.).
  - **Strict Isolation Rule:** Precomputed webpage/DOM columns **cannot** be computed offline without visiting target pages and are **excluded** from PHISHGUARD AI's live inference features (`FEATURE_SCHEMA_V2`). Only `URL` and `label` will be used to compute our 33 offline lexical features deterministically.
- **Known Scope Limitations:**
  - Does not represent all real-world phishing traffic, short-lived spear-phishing campaigns, or newly emerging TLDs/URL patterns after dataset collection.
  - Shared hosting/IPFS domains appear frequently in the top domains (e.g., `ipfs.io`: `1,197` rows, `docs.google.com`: `526` rows, `cloudflare-ipfs.com`: `359` rows), making **domain-grouped evaluation** essential.

### 1.3 Verified Data Quality & Leakage Audit (`2026-12-19`)

- **Raw Record Count:** `235,795` rows × `56` columns (`utf-8-sig`)
- **Missing Values:**
  - `URL`: `0` missing
  - `label`: `0` missing
  - `TLD`: `19` entries matched `NA`-like string tokens (caution: Namibia's `.na` TLD can be misread as missing if `keep_default_na=True` in Pandas)
  - `Title`: `5` missing/NA-like values (webpage title column, unused in offline lexical ML)
- **Duplicate Records & URLs:**
  - Exact duplicate rows: `0`
  - Unique URLs: `235,370` (**`425` duplicate `URL` strings** with differing auxiliary columns)
- **Domain Overlap / Leakage Risk:**
  - Unique extracted domains: `220,077`
  - **Cross-class overlapping domains:** `54` domains appear under both `label=0` and `label=1` (e.g., `www.1x.com`, `www.bestdoctors.com`, `www.coinmama.com`). Cleaning and domain-grouped splitting must resolve/isolate these before training.

---

## Card 2: Recommended Independent Benchmark — Kaggle Malicious URLs (`kaggle_malicious_urls`)

> **Status:** `PENDING_MANUAL_OR_KAGGLE_CLI_DOWNLOAD` (Requires Kaggle authentication; instructions in [DATASET_SOURCES.md](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/DATASET_SOURCES.md)).

- **Dataset Name:** Malicious URLs Dataset (`sid321axn/malicious-urls-dataset`)
- **Source URL:** `https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset`
- **License:** **CC0: Public Domain**
- **Published Composition (Source Listing):** `651,191` URLs (`benign`: `428,103`, `defacement`: `96,457`, `phishing`: `94,111`, `malware`: `32,520`)
- **Schema:** Raw `url` string + `type` label only (no precomputed features).
- **Intended Role:** Independent cross-dataset generalization benchmark (`Experiment G`) using `phishing` vs `benign` subsets after URL deduplication and cross-dataset domain overlap checks against `uci_phiusiil`.
- **Download Date / SHA-256 / Local Audit:** `PENDING_DOWNLOAD` (will be recorded automatically in `data/manifests/kaggle_malicious_urls_manifest.json` upon running `scripts/download_dataset.py --register-local`).

---

## Card 3: Historical Reference Only — UCI Phishing Websites (`uci_phishing_websites`)

- **Dataset Name:** Phishing Websites Dataset (UCI Dataset ID `327`)
- **Donors:** Rami Mohammad, Fadi Thabtah, Lee McCluskey
- **Source URL:** `https://archive.ics.uci.edu/dataset/327/phishing+websites`
- **License:** **CC BY 4.0**
- **Published Composition:** `11,055` instances, `30` discrete categorical features (`-1`, `0`, `1`) + `Result` target (`-1 = phishing`, `1 = legitimate`).
- **Incompatibility & Exclusion Reason:** Contains **no raw URL strings** and relies heavily on WHOIS, DNS, search-engine index, web-traffic, and live HTML/JS features unavailable offline. Cannot be merged with raw-URL datasets or used to train PHISHGUARD AI's offline `FEATURE_SCHEMA_V2` models.

---

## Storage & Immutability Policy

- Original downloaded archives and files reside exclusively under `data/raw/` (git-ignored) and must never be edited.
- Provenance manifests (`source_url`, `downloaded_at_utc`, `sha256`) reside in `data/manifests/`.
- Cleaned, label-standardized, and deduplicated outputs will be written strictly to `data/cleaned/` (git-ignored).
