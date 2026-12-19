# PHISHGUARD AI – Dataset Sources & Acquisition Guide

This document compares candidate public phishing datasets from the **UCI Machine Learning Repository** and **Kaggle**, documents their licensing and feature schemas, recommends a **Primary Dataset** and **Independent Cross-Dataset Benchmark**, and provides exact acquisition instructions.

---

## 1. Candidate Dataset Comparison

| Dataset | Source & ID | Raw URLs Included? | Precomputed Features Included? | Instances | License | Label Convention | Suitability for PHISHGUARD AI |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **UCI PhiUSIIL Phishing URL Dataset** | UCI ML Repo (`id=967`) | **Yes (`URL` column)** | **Yes** (~54 URL + webpage HTML/similarity attributes) | `235,795` (`134,850` legitimate, `100,945` phishing) | **CC BY 4.0** | `1 = legitimate`, `0 = phishing` *(requires explicit mapping to `1 = phishing`)* | **Recommended Primary Dataset** (using raw `URL` + `label` for offline lexical extraction; webpage HTML columns excluded from live inference) |
| **Kaggle Malicious URLs Dataset** | Kaggle (`sid321axn/malicious-urls-dataset`) | **Yes (`url` column)** | **No** (raw URL + class label only) | `651,191` (`428,103` benign, `96,457` defacement, `94,111` phishing, `32,520` malware) | **CC0: Public Domain** | `type` string (`benign`, `phishing`, `defacement`, `malware`) | **Recommended Independent Benchmark** (filter `phishing` vs `benign` for cross-dataset generalization after domain deduplication) |
| **Kaggle Phishing Site URLs** | Kaggle (`taruntiwarihp/phishing-site-urls`) | **Yes (`URL` column)** | **No** (raw URL + class label only) | `549,346` | Open Database / Database Contents (Kaggle listing) | `Label` (`Good`, `Bad`) | **Secondary Raw-URL Candidate** (useful if additional cross-dataset scale is needed after duplicate/overlap audit) |
| **UCI Phishing Websites Dataset** | UCI ML Repo (`id=327`) | **No** | **Yes** (`30` discrete `{-1, 0, 1}` URL + HTML + WHOIS/traffic features) | `11,055` | **CC BY 4.0** | `Result` (`-1 = phishing`, `1 = legitimate`) | **Reference Only – Not Compatible** (no raw URLs; relies on WHOIS, DNS, search-index, and DOM features unavailable offline) |

---

## 2. Critical Scientific Constraints

1. **Raw URLs vs. Precomputed Features:**
   - PHISHGUARD AI's live scanner analyzes URLs **offline without visiting target websites**.
   - Therefore, precomputed features in UCI PhiUSIIL (e.g., `URLTitleMatchScore`, `NoOfImage`, `HasTitle`) and UCI Phishing Websites (e.g., `age_of_domain`, `web_traffic`, `google_index`, `iframe`) **cannot** be recreated from raw URLs alone and **must not** be used in the live inference pipeline.
   - Instead, we extract our own `FEATURE_SCHEMA_V2` (33 deterministic offline lexical features) uniformly from the raw `URL` strings of our selected datasets.
2. **No Blind Merging of Incompatible Schemas:**
   - UCI Phishing Websites (`id=327`) has a fixed 30-column `{-1, 0, 1}` schema without raw URLs and must never be concatenated with raw-URL datasets.
   - Even between raw-URL datasets (UCI PhiUSIIL and Kaggle Malicious URLs), merging requires explicit label normalization, URL canonicalization, and domain-overlap checks so cross-dataset evaluation stays free of leakage.
3. **Dataset Scope Realism:**
   - No static benchmark dataset represents all real-world phishing websites (phishing kits, shorteners, targeted spear-phishing, and TLDs evolve continuously). Cross-dataset and temporal/domain-grouped evaluations are mandatory.

---

## 3. Recommended Primary & Benchmark Selection

- **Primary Training & Internal Evaluation Dataset:** **UCI PhiUSIIL Phishing URL Dataset (`uci_phiusiil`, UCI ID 967)**
  - **Source URL:** `https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset`
  - **Direct Archive URL:** `https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip`
  - **Rationale:** Peer-reviewed academic provenance (*Computers & Security*, Prasad & Chandra), CC BY 4.0 license, large sample size (`235,795`), and explicit raw `URL` strings enabling reproducible extraction of PHISHGUARD AI's 33 offline lexical features.
- **Independent Cross-Dataset Benchmark:** **Kaggle Malicious URLs Dataset (`sid321axn/malicious-urls-dataset`)**
  - **Source URL:** `https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset`
  - **Rationale:** CC0 Public Domain license, raw URL strings, completely independent collection origin from PhiUSIIL, enabling realistic cross-dataset generalization testing (`Experiment G`) on `phishing` vs `benign` URLs.

---

## 4. Dataset Acquisition Guide

### A. Automated Download (UCI Datasets — No Auth Required)

Run from the project root:

**Windows (PowerShell):**
```powershell
.\.venv\Scripts\python.exe scripts/download_dataset.py --dataset uci_phiusiil
.\.venv\Scripts\python.exe scripts/inspect_dataset.py --dataset uci_phiusiil
```

**Ubuntu / Linux (Bash):**
```bash
python3 scripts/download_dataset.py --dataset uci_phiusiil
python3 scripts/inspect_dataset.py --dataset uci_phiusiil
```

To also download the historical UCI Phishing Websites (`id=327`) reference archive:
```powershell
.\.venv\Scripts\python.exe scripts/download_dataset.py --dataset uci_phishing_websites
```

### B. Kaggle Dataset Acquisition (Authentication Required)

Kaggle datasets cannot be downloaded anonymously via direct static links. Choose one of the two sanctioned options below:

#### Option 1: Official Kaggle CLI (Recommended)
1. Sign in to Kaggle and go to **Settings → API → Create New Token** to download `kaggle.json`.
2. Place `kaggle.json` in:
   - **Windows:** `%USERPROFILE%\.kaggle\kaggle.json`
   - **Ubuntu/Linux:** `~/.kaggle/kaggle.json` (and run `chmod 600 ~/.kaggle/kaggle.json`)
3. Install the Kaggle CLI inside `.venv` (`pip install kaggle`) and download into `data/raw/kaggle_malicious_urls/`:
   ```powershell
   kaggle datasets download -d sid321axn/malicious-urls-dataset -p data/raw/kaggle_malicious_urls --unzip
   ```
4. Register the file's SHA-256 checksum and provenance manifest without modifying raw data:
   ```powershell
   .\.venv\Scripts\python.exe scripts/download_dataset.py --register-local --dataset kaggle_malicious_urls --file data/raw/kaggle_malicious_urls/malicious_phish.csv
   ```

#### Option 2: Manual Browser Download
1. Visit `https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset` while signed into Kaggle.
2. Click **Download** to save the ZIP archive, extract `malicious_phish.csv` into `data/raw/kaggle_malicious_urls/malicious_phish.csv`.
3. Register its checksum and manifest:
   ```powershell
   .\.venv\Scripts\python.exe scripts/download_dataset.py --register-local --dataset kaggle_malicious_urls --file data/raw/kaggle_malicious_urls/malicious_phish.csv
   ```
4. Run the read-only audit script:
   ```powershell
   .\.venv\Scripts\python.exe scripts/inspect_dataset.py --dataset kaggle_malicious_urls
   ```
