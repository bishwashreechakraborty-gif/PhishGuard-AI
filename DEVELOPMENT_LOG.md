# PHISHGUARD AI – Development Log

## Initialization Phase (2026-12-17)

### Status
Project initialization and foundation setup completed. No ML models have been trained, no datasets have been downloaded, and Day 1 feature engineering/dataset tasks have not started.

### Workspace Inspection Summary
- Workspace `c:\Users\bishw\OneDrive\Documents\PhishGuard Ai` was initially empty (0 files, no existing virtual environment, no `.git` repository).
- Host toolchain verified: Git `2.56.1.windows.2` and Python `3.12.3` (`C:\Users\bishw\AppData\Local\Programs\Python\Python312\python.exe`).

### Files Created
- Configuration & Entry: `config.py`, `run.py`, `requirements.txt`, `.env.example`, `.gitignore`
- Flask Application: `app/__init__.py`, `app/models/__init__.py`, `app/routes/__init__.py`, `app/routes/main_routes.py`, `app/routes/api_routes.py`
- ML & Service Boundaries: `app/ml/__init__.py`, `app/ml/feature_extractor.py`, `app/ml/preprocessing.py`, `app/ml/model_loader.py`, `app/services/__init__.py`, `app/services/prediction_service.py`, `app/services/explanation_service.py`
- Frontend Shell (Obsidian Gold): `app/templates/base.html`, `app/templates/index.html`, `app/static/css/style.css`, `app/static/js/main.js`
- Tests: `tests/__init__.py`, `tests/test_app.py`, `tests/test_features.py`
- Documentation & Research Templates: `README.md`, `DEVELOPMENT_LOG.md`, `RESEARCH_LOG.md`, `DATASET_CARD.md`, `FEATURE_DICTIONARY.md`, `EXPERIMENT_PROTOCOL.md`, `MODEL_CARD.md`, `RESULTS_SUMMARY.md`, `LITERATURE_REVIEW.md`, `CITATIONS.bib`, `research/research_questions/RESEARCH_QUESTIONS.md`, `research/dataset_documentation/PROVENANCE_TEMPLATE.md`, `research/methodology/METHODOLOGY_TEMPLATE.md`
- Directory Keepers: `.gitkeep` in `research/datasets/raw/`, `research/datasets/processed/`, `research/datasets/external/`, `models/archives/`

### Files Modified
- None (clean workspace initialization).

### Tests & Verification Performed
- `.\.venv\Scripts\python.exe -m pytest -v`: **7 passed** (`tests/test_app.py` 5 tests, `tests/test_features.py` 2 tests).
- Live Flask server startup (`run.py` on `127.0.0.1:5055`): **Passed** — `GET /` (200), `GET /health` (200), `GET /api/health` (200, SQLite `connected`, `ml_model.available: false`), `GET /static/css/style.css` (200), `GET /static/js/main.js` (200).
- SQLite initialization: **Passed** — `instance/phishguard.db` created and verified via `SELECT 1`.
- `.gitignore` verification (`git check-ignore -v`): **Passed** for `.env`, `.venv/`, `__pycache__/`, `.pytest_cache/`, `instance/phishguard.db`, `models/trained/*.joblib`, and `research/datasets/raw/*`.
- Interactive browser DOM verification of Light/Dark toggle click & `localStorage`: **Not executed in a live browser** (verified in HTML/CSS/JS source and HTTP responses; ready for manual browser check).

### Known Issues & Limitations
- Bare `python` on Windows PATH resolves to the WindowsApps store alias (`Access is denied`); use `.venv\Scripts\python.exe` (after activating `.venv`) or `C:\Users\bishw\AppData\Local\Programs\Python\Python312\python.exe`.
- No database tables, ML models, or lexical feature extractors exist yet (intentional for initialization).

### Next Implementation Requirements (Day 1)
- Await explicit Day 1 authorization to begin dataset discovery/provenance auditing, literature review setup, or initial database/feature schema planning.

---

## Day 1 – Project Foundation (2026-12-17)

### Status
Completed and verified. All Day 1 deliverables are present, working, and ready for the first GitHub commit. No ML functionality was added today.

### Inspection & Preservation Summary
- Inspected the existing foundation created during initialization (`config.py`, `run.py`, `app/`, `tests/`, `research/`, `models/`, `.gitignore`, `.env.example`, `requirements.txt`, `README.md`, `DEVELOPMENT_LOG.md`, `RESEARCH_LOG.md`).
- Preserved all existing working modules, routes, templates, and tests without overwriting working code.

### Files Created
- None (directory structure, `.venv`, `requirements.txt`, `.gitignore`, `.env.example`, Flask core, SQLite config, homepage, and initial docs were already created in the initialization step).

### Files Modified
- `README.md`: Added side-by-side Windows (PowerShell) and Ubuntu/Linux (Bash) setup, activation, server startup, and test execution instructions, and updated the status section to Day 1.
- `DEVELOPMENT_LOG.md`: Added Day 1 inspection, verification, and commit readiness log.
- `RESEARCH_LOG.md`: Added Day 1 confirmation that no ML training or dataset ingestion was started yet.

### Tests & Verification Performed
- `.\.venv\Scripts\python.exe -m pytest -v`: **7 passed, 0 failed, 0 skipped** (`1.25s` on pre-log run; re-verified after final documentation edit).
- Live Flask server check (`run.py` on `127.0.0.1:5056`): **Passed** (`GET /` 200, `GET /health` 200, `GET /api/health` 200, `GET /static/css/style.css` 200, `GET /static/js/main.js` 200).
- Git status check (`git status --short`): Verified only tracked/intended project files appear as untracked and `.venv/`, `instance/`, `.pytest_cache/`, `__pycache__/` are ignored.

### Remaining Issues
- Bare `python` on Windows `PATH` still hits the Windows Store stub (`Access is denied`); always activate `.venv` or use `.\.venv\Scripts\python.exe`.
- No `.env` file has been created yet (intentional; copy `.env.example` to `.env` locally when needed).
- Interactive browser click verification of the Light/Dark theme toggle remains untested in a live browser UI.

### Next Implementation Requirements (Day 2)
- Await Day 2 authorization (e.g., dataset exploration/provenance auditing, literature review, or database/URL validation model design).
