# PHISHGUARD AI

An AI-powered, explainable phishing website detection and threat intelligence platform built around independently trained, local machine learning models.

## Problem Statement

Phishing URLs deceive users into disclosing credentials, financial data, or sensitive access by mimicking legitimate brands and infrastructure. Effective detection requires reproducible feature engineering, careful prevention of dataset leakage, calibrated risk scoring, and transparent model explanations—without relying on opaque external prediction APIs or automatically visiting potentially malicious links.

## Main Objectives

- Build an offline-capable phishing URL classification platform using **locally trained machine learning models** only (zero external AI or hosted prediction APIs).
- Develop a deterministic lexical URL feature extraction pipeline that maintains strict parity between training and inference.
- Maintain a scientifically rigorous research workspace covering dataset provenance, leakage-free evaluation, probability calibration, adversarial robustness, and SHAP explainability.
- Deliver a secure Flask + SQLite web application with the **Obsidian Gold** UI (Light Mode default, persistent Dark Mode toggle).

## Technology Stack

- **Backend:** Python 3.12, Flask, Flask-SQLAlchemy, SQLite, python-dotenv
- **Machine Learning (planned incrementally):** Scikit-learn, Pandas, NumPy, XGBoost, SHAP, Joblib
- **Frontend:** HTML5, CSS3, JavaScript, Bootstrap 5.3.3 (bundled locally for offline support), Obsidian Gold Light/Dark UI
- **Testing:** pytest
- **Research & Deployment (planned incrementally):** Jupyter Notebook, Matplotlib, Seaborn, Git, Docker

## Current Project Architecture

```text
PhishGuard Ai/
├── app/
│   ├── __init__.py              # Flask application factory & error handlers (400/404/405/500)
│   ├── models/                  # SQLAlchemy models (User, URLScanHistory) & DB initialization
│   ├── ml/                      # Offline feature extractor, preprocessor, local model loader boundaries
│   ├── services/                # URL validation, rule-based heuristic engine, prediction & explanation boundaries
│   ├── routes/                  # Web UI (main_routes.py) and REST API (api_routes.py)
│   ├── templates/               # Jinja2 HTML templates (base.html, index.html)
│   └── static/                  # Obsidian Gold CSS, theme JS, local Bootstrap 5, and assets
├── research/                    # Datasets, docs, notebooks, experiments, results, figures, paper drafts
├── models/                      # Local trained artifacts, metadata, and archives
├── tests/                       # Automated pytest suite
├── scripts/                     # Database initialization (init_db.py) & future training scripts
├── docs/                        # Extended documentation (upcoming)
├── instance/                    # Local SQLite database directory (git-ignored)
├── config.py                    # Centralized environment configuration
├── run.py                       # Flask application entry point
└── requirements.txt             # Initial foundation dependencies
```

## Installation & Virtual Environment Setup

### Windows (PowerShell)

1. Create a virtual environment using Python 3.12:
   ```powershell
   & "C:\Users\bishw\AppData\Local\Programs\Python\Python312\python.exe" -m venv .venv
   ```
   *(If `python` on your `PATH` already points to Python 3.10+, `python -m venv .venv` also works.)*
2. Activate the virtual environment:
   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```
3. Install the initial dependencies:
   ```powershell
   python -m pip install -r requirements.txt
   ```
4. Copy `.env.example` to `.env` and set a strong `SECRET_KEY`:
   ```powershell
   Copy-Item .env.example .env
   ```

### Ubuntu / Linux (Bash)

1. Ensure `python3`, `python3-venv`, and `python3-pip` are available:
   ```bash
   sudo apt update && sudo apt install -y python3 python3-venv python3-pip
   ```
2. Create and activate a virtual environment:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```
3. Install the initial dependencies:
   ```bash
   python -m pip install -r requirements.txt
   ```
4. Copy `.env.example` to `.env` and set a strong `SECRET_KEY`:
   ```bash
   cp .env.example .env
   ```

## Database Initialization

Initialize (or verify) the local SQLite schema (`users` and `url_scan_history` tables):

- **Windows (PowerShell):**
  ```powershell
  .\.venv\Scripts\python.exe scripts/init_db.py
  ```
- **Ubuntu / Linux (Bash, inside `.venv`):**
  ```bash
  python3 scripts/init_db.py
  ```

## Running the Application

With the virtual environment activated:

- **Windows (PowerShell):**
  ```powershell
  python run.py
  ```
- **Ubuntu / Linux (Bash):**
  ```bash
  python3 run.py
  ```

Then visit `http://127.0.0.1:5000/` for the Obsidian Gold landing page, or `http://127.0.0.1:5000/api/health` (also available at `/health`) for the JSON health check.

## Running Tests

- **Windows (PowerShell):**
  ```powershell
  .\.venv\Scripts\python.exe -m pytest -v
  ```
- **Ubuntu / Linux (Bash, inside `.venv`):**
  ```bash
  pytest -v
  ```

## Current Development Status

<<<<<<< HEAD
**Phase:** Advanced Feature Extraction (Complete 33-Feature Pipeline) complete.
- Extended `LexicalFeatureExtractor` (`app/ml/feature_extractor.py`) to `FEATURE_SCHEMA_V2` (`v2.0.0`) with 33 deterministic offline features covering structural counts, Shannon entropy (`domain`, `hostname`, `url`), disjoint keyword groups, shorteners, Punycode, suspicious TLDs, redirects, percent/hex encoding, risky file extensions, brand impersonation, and structural anomalies—fully documented in `FEATURE_DICTIONARY.md`.
- Offline `URLValidationService`, SQLite `User` and `URLScanHistory` models, and Obsidian Gold Light/Dark UI remain active; no ML models have been trained yet (`POST /api/scan` safely returns `503 model_unavailable`).
=======
**Phase:** Day 7 – Rule-Based Phishing Detection Engine complete.
- Implemented `RuleBasedPhishingEngine` (`app/services/rule_engine.py`) with 14 documented heuristic rules, fixed severity-tier weights (`low=5`, `medium=10`, `high=15`, `critical=20`), explainable detection signals, and reproducible `signal_level` thresholds driven strictly by `LexicalFeatureExtractor` (`v2.0.0`).
- Added Flask endpoints `GET /api/rules` and `POST /api/rule-check` for heuristic inspection while keeping `POST /api/scan` strictly isolated (`503 model_unavailable`) until locally trained ML models exist.
>>>>>>> 73de074 (Rule-Based Phishing Detection)
