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
- **Machine Learning:** Scikit-learn, Pandas, NumPy, XGBoost, SHAP, Joblib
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
├── data/                        # Immutable raw datasets (raw/), manifests/, and cleaned/ outputs
├── models/                      # Local trained artifacts, metadata, and archives
├── tests/                       # Automated pytest suite
├── scripts/                     # DB init (init_db.py), dataset acquisition & audit scripts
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

**Phase:** Day 16 – Frontend & Backend Integration complete.
- Connected the Obsidian Gold UI ([app/templates/index.html](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/app/templates/index.html), [app/static/js/main.js](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/app/static/js/main.js), [app/static/css/style.css](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/app/static/css/style.css)) to `POST /api/scan` ([app/routes/api_routes.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/app/routes/api_routes.py)), executing 100% offline URL validation, 40-feature lexical extraction (`raw_url` parity), local calibrated XGBoost scoring (`1.0.0-xgb-platt`), deterministic heuristic rules, local SHAP TreeExplainer top-5 attributions, and SQLite `URLScanHistory` persistence.
- Supports interactive sensitivity threshold switching (`balanced` `0.39` vs `high_recall` `0.22`), strict 4-tier score separation (`model_decision`, `calibrated_probability`, `raw_model_score`, `application_risk_score`), XSS-safe DOM rendering, and honest missing-model HTTP `503` behavior.
- Held-out evaluation and dataset scope remain documented in [MODEL_CARD.md](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/MODEL_CARD.md).
