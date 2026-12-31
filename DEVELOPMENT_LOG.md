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

---

## Day 2 – Professional UI Development (2026-12-17)

### Status
Completed and verified. Built the responsive **Obsidian Gold** landing page using locally bundled Bootstrap 5.3.3, modern HTML5/CSS3/JS, Light Mode default with persistent Dark Cybersecurity Mode toggle, and an honest URL scanner connected to `POST /api/scan` (no fake predictions).

### Inspection & Preservation Summary
- Inspected Day 1 templates (`base.html`, `index.html`), CSS (`style.css`), JS (`main.js`), routes (`main_routes.py`, `api_routes.py`), and `tests/test_app.py`.
- Preserved Flask factory, SQLite readiness, ML boundaries, and existing `/health` and `/api/health` contracts.

### Files Created
- `app/static/vendor/bootstrap/bootstrap.min.css` (Bootstrap 5.3.3 CSS, bundled locally for offline support)
- `app/static/vendor/bootstrap/bootstrap.bundle.min.js` (Bootstrap 5.3.3 JS bundle, bundled locally for offline support)

### Files Modified
- `app/templates/base.html`: Integrated local Bootstrap 5.3.3, responsive sticky navbar with mobile collapse toggler, working section/API links, Light/Dark toggle, and multi-column responsive footer.
- `app/templates/index.html`: Built the complete landing page with Hero section, Architecture Telemetry panel, URL Input & Scan section (`#url-scan-form`), Feature Showcase (6 cards), How-It-Works 4-step pipeline, and System Readiness section.
- `app/static/css/style.css`: Styled all Day 2 sections using Obsidian Gold Light Mode (default) and Dark Cybersecurity Mode tokens, plus reduced-motion accessibility support.
- `app/static/js/main.js`: Added `data-bs-theme` synchronization, mobile navbar auto-collapse, Sample URL quick-fill button, and `fetch('/api/scan')` handling with loading spinner and honest `Model Training Required` / validation feedback.
- `app/routes/api_routes.py`: Added offline `validate_submitted_url()` helper and `POST /api/scan` endpoint returning `400` on invalid input and `503` (`ModelNotTrainedError`) when no trained model exists.
- `tests/test_app.py`: Expanded test suite to verify Day 2 landing sections, navigation links, local Bootstrap assets, and `POST /api/scan` validation/no-fake-prediction behavior.
- `README.md` & `DEVELOPMENT_LOG.md`: Updated frontend stack and Day 2 status.

### Tests & Verification Performed
- `.\.venv\Scripts\python.exe -m pytest -v`: Run after final edits (see output recorded in Day 2 report).
- Live Flask server probe (`run.py`): Verified HTTP 200 on `/`, `/health`, `/api/health`, Bootstrap CSS/JS, `style.css`, `main.js`, plus `400` and `503` on `POST /api/scan`.
- Untested in live browser viewport: Interactive mobile drawer collapse and Light/Dark visual inspection in a desktop/mobile browser window.

### Remaining Issues
- Predictions remain disabled (`503 model_unavailable`) until datasets are audited and local ML models are trained.
- Visual layout responsiveness and interactive theme toggle should be visually spot-checked in a local browser.

### Next Implementation Requirements (Day 3)
- Await Day 3 authorization (e.g., dataset selection/provenance auditing, database schema design, or offline lexical feature design).

---

## Day 3 – Backend and Database (2026-12-18)

### Status
Completed and verified. Implemented SQLAlchemy `User` and `URLScanHistory` models, database initialization script (`scripts/init_db.py`), hardened development/production configuration, centralized `400`/`404`/`405`/`500` error handlers, and table diagnostics in `/health` and `/api/health`.

### Inspection & Preservation Summary
- Inspected Day 2 `config.py`, `app/__init__.py`, `app/models/__init__.py`, `app/routes/api_routes.py`, `scripts/`, `README.md`, and `tests/test_app.py`.
- Preserved all Day 2 UI templates, Bootstrap vendor assets, and existing API route contracts.

### Files Created
- `app/models/base.py`: Shared `db` SQLAlchemy instance and `utc_now()` helper.
- `app/models/user.py`: `User` model (`users` table) with Werkzeug password hashing and safe `to_dict()`.
- `app/models/scan_history.py`: `URLScanHistory` model (`url_scan_history` table) with separated model decision, raw score, calibrated probability, risk score, provenance, and `User` foreign key.
- `scripts/__init__.py`: Package marker for scripts.
- `scripts/init_db.py`: CLI and importable database initialization script (`initialize_database()`).
- `tests/test_database.py`: Tests for schema creation, `User` CRUD/password hashing, `URLScanHistory` CRUD/relationship, `scripts/init_db.py`, and development/production configuration settings.

### Files Modified
- `app/models/__init__.py`: Registered `User` and `URLScanHistory` and added `get_table_names()`.
- `config.py`: Refined `DevelopmentConfig`, `TestingConfig`, and `ProductionConfig` (`SESSION_COOKIE_HTTPONLY`, `SESSION_COOKIE_SAMESITE`, `SESSION_COOKIE_SECURE`, `SQLALCHEMY_ENGINE_OPTIONS`).
- `.env.example`: Documented `SESSION_COOKIE_SECURE=false` for local HTTP development.
- `app/__init__.py`: Added production default-`SECRET_KEY` warning and unified `400`/`404`/`405`/`500` JSON & HTML error handlers with session rollback on `500`.
- `app/routes/api_routes.py`: Included environment name and initialized database `tables` in `build_health_payload()`.
- `tests/test_app.py`: Verified `tables` in `/health` and `/api/health` and added `405` JSON/HTML error handler checks.
- `README.md` & `DEVELOPMENT_LOG.md`: Documented `scripts/init_db.py` and Day 3 status.

### Tests & Verification Performed
- Executed `.\.venv\Scripts\python.exe scripts/init_db.py`, `.\.venv\Scripts\python.exe -m pytest -v`, and live Flask probe after final edits (see Day 3 completion report for exact results).

### Remaining Issues
- `POST /api/scan` does not persist `URLScanHistory` rows yet (no fabricated scan history inserted; scan persistence will be wired alongside user/scan history endpoints when authorized).
- Predictions remain disabled (`503 model_unavailable`) until ML datasets and training are implemented.

### Next Implementation Requirements (Day 4)
- Await Day 4 authorization (e.g., scan history persistence/endpoints, authentication, or dataset research/feature engineering).

---

## Day 4 – URL Validation Engine (2026-12-18)

### Status
Completed and verified. Built the offline `URLValidationService` (`app/services/url_validator.py`) and integrated it into `/api/scan`, `/api/validate-url`, and frontend diagnostics without ever visiting submitted URLs.

### Inspection & Preservation Summary
- Inspected `app/services/__init__.py`, `app/services/prediction_service.py`, `app/routes/api_routes.py`, `app/static/js/main.js`, `requirements.txt`, and ran the 13 existing Day 3 tests.
- Preserved existing database models, health endpoints, and safe missing-model `503` behavior.

### Files Created
- `app/services/url_validator.py`: Offline `URLValidationService` and `URLValidationResult` implementing format validation, `http`/`https` scheme validation, domain/TLD/subdomain extraction, IPv4 & IPv6 parsing, IDN (`idna`) handling, Punycode (`xn--`) detection, URL normalization, suspicious structure detection, and detailed error messages/codes.
- `tests/test_url_validator.py`: Comprehensive Pytest unit suite covering legitimate, IPv4/IPv6, IDN/Punycode, malformed/dangerous-scheme, and structurally suspicious URLs.

### Files Modified
- `app/services/__init__.py`: Exported `URLValidationService` and `URLValidationResult`.
- `app/routes/api_routes.py`: Replaced the basic Day 2 URL check with `URLValidationService`, added `POST /api/validate-url`, and returned structured `validation` metadata in `POST /api/scan` (`503 model_unavailable`) and `error_code` (`400 invalid_input`).
- `app/static/js/main.js`: Displayed normalized URL, host/host_type, and structural flags from `/api/scan` while keeping honest `Local ML Model Required` messaging.
- `tests/test_app.py`: Added `test_api_validate_url_endpoint` and verified `validation` payload on `POST /api/scan`.
- `README.md` & `DEVELOPMENT_LOG.md`: Updated architecture summary and Day 4 log.

### Tests & Verification Performed
- Executed `.\.venv\Scripts\python.exe -m pytest -v` and live Flask HTTP probes against `/api/validate-url` and `/api/scan` after final edits (see Day 4 completion report for exact counts and output).

### Remaining Issues
- URL validation runs strictly offline on lexical syntax (no DNS/WHOIS/HTTP checks by design).
- Phishing classification remains disabled (`503 model_unavailable`) until datasets and local ML models are built.

### Next Implementation Requirements (Day 5)
- Await Day 5 authorization (e.g., security hardening/headers/rate limiting, scan history persistence, or dataset/feature research).

---

## Day 5 – Advanced URL Feature Extraction (2026-12-18)

### Status
Completed and verified. Implemented Part 1 of the offline lexical URL feature extraction engine (`FEATURE_SCHEMA_V1`, version `1.0.0`, 15 locked features) in `app/ml/feature_extractor.py` and documented all 15 features in `FEATURE_DICTIONARY.md`.

### Inspection & Preservation Summary
- Inspected `app/ml/__init__.py`, `app/ml/feature_extractor.py`, `FEATURE_DICTIONARY.md`, `tests/test_features.py`, and ran the 45 existing Day 4 tests.
- Preserved `FeaturePreprocessor`, `LocalModelLoader`, `PredictionService`, `ExplanationService`, and `URLValidationService`.

### Files Created
- None (implemented within existing `app/ml/feature_extractor.py` and `tests/test_features.py` boundaries).

### Files Modified
- `app/ml/feature_extractor.py`: Added reusable helper functions (`count_char`, `count_digits`, `count_special_chars`, `is_ip_literal`, `count_subdomains`, `count_query_params`, `has_suspicious_port`), locked `FEATURE_SCHEMA_V1` (`1.0.0`), and implemented `LexicalFeatureExtractor.extract()`, `extract_vector()`, and `extract_batch()`.
- `app/ml/__init__.py`: Exported `FEATURE_SCHEMA_V1` and `FEATURE_SCHEMA_VERSION`.
- `FEATURE_DICTIONARY.md`: Documented all 15 v1.0.0 features with data types, extraction procedures, cybersecurity interpretations, and known limitations.
- `tests/test_features.py`: Added deterministic unit tests covering exact counts, schema ordering, IPv4/IPv6, batch extraction, invalid inputs, and safe missing-model boundaries.
- `README.md`, `RESEARCH_LOG.md`, & `DEVELOPMENT_LOG.md`: Updated feature extraction status and Day 5 logs.

### Tests & Verification Performed
- Executed `.\.venv\Scripts\python.exe -m pytest -v` after final edits (see Day 5 completion report for exact counts).

### Remaining Issues
- Part 2 lexical features (e.g., URL/domain entropy, suspicious TLDs, keyword/brand/shortener indicators) remain `TODO` for upcoming feature engineering work.
- No datasets have been ingested and no ML models have been trained yet.

### Next Implementation Requirements (Day 6)
- Await Day 6 authorization (e.g., Part 2 lexical features such as entropy/keywords/TLDs, dataset collection/auditing, or security/history features).

---

## Day 6 – Advanced Feature Extraction (2026-12-19)

### Status
Completed and verified. Extended `LexicalFeatureExtractor` into a unified 33-feature offline pipeline (`FEATURE_SCHEMA_V2`, schema version `2.0.0`) preserving all 15 Part 1 features in exact order and adding 18 entropy, keyword, encoding, TLD, shortener, redirect, file extension, brand impersonation, and structural features.

### Inspection & Preservation Summary
- Inspected `app/ml/feature_extractor.py`, `FEATURE_DICTIONARY.md`, `tests/test_features.py`, and ran all 53 existing Day 5 tests.
- Preserved `FEATURE_SCHEMA_V1` exact names and ordering as the prefix (`FEATURE_SCHEMA_V2[:15]`) and kept missing-model safety intact.

### Files Created
- None (extended existing `app/ml/feature_extractor.py`, `FEATURE_DICTIONARY.md`, and `tests/test_features.py`).

### Files Modified
- `app/ml/feature_extractor.py`: Added `shannon_entropy`, `extract_registrable_domain`, `tokenize_url`, `count_keyword_matches`, `is_url_shortener_host`, `has_punycode_indicator`, `has_suspicious_tld_indicator`, `has_redirect_parameter`, `count_encoded_chars`, `has_hex_encoding_indicator`, `has_suspicious_file_extension`, `has_brand_impersonation_indicator`, and locked `FEATURE_SCHEMA_V2` (`2.0.0`, 33 features).
- `app/ml/__init__.py`: Exported `FEATURE_SCHEMA_V2`.
- `FEATURE_DICTIONARY.md`: Documented all 33 v2.0.0 features with definitions, extraction logic, interpretations, limitations, and the rule that no single feature is conclusive evidence of phishing.
- `tests/test_features.py`: Expanded unit tests covering schema v2.0.0 count/order, entropy, disjoint keyword sets, shorteners, Punycode/IDN, suspicious TLDs, redirects, percent/hex encoding, risky file extensions, brand impersonation, edge cases, and invalid inputs.
- `README.md`, `RESEARCH_LOG.md`, & `DEVELOPMENT_LOG.md`: Updated status and Day 6 records.

### Tests & Verification Performed
- Executed `.\.venv\Scripts\python.exe -m pytest -v` after final edits (see Day 6 completion report for exact counts).

### Remaining Issues
- Feature schema `v2.0.0` is ready for dataset feature generation; no datasets have been downloaded and no ML models have been trained yet.

### Next Implementation Requirements (Day 7)
- Await Day 7 authorization (e.g., dataset collection/auditing, literature review, or ML preprocessing/training pipeline setup).

---

## Day 7 – Rule-Based Phishing Detection (2026-12-19)

### Status
Completed and verified. Implemented `RuleBasedPhishingEngine` (`app/services/rule_engine.py`) using the 33 extracted lexical features (`v2.0.0`), documented severity weights, explainable rule signals, and Flask test endpoints (`GET /api/rules`, `POST /api/rule-check`).

### Inspection & Preservation Summary
- Inspected `app/services/__init__.py`, `app/routes/api_routes.py`, `app/services/prediction_service.py`, `tests/test_app.py`, and verified all 56 existing Day 6 tests passed.
- Preserved `POST /api/scan` (`503 model_unavailable`) so rule-based heuristics never masquerade as trained ML predictions.

### Files Created
- `app/services/rule_engine.py`: Documented 14-rule `RULE_CATALOG`, fixed `SEVERITY_WEIGHTS` (`low=5`, `medium=10`, `high=15`, `critical=20`), `SIGNAL_LEVEL_THRESHOLDS`, `RuleSignal`, `RuleEvaluationResult`, and `RuleBasedPhishingEngine`.
- `tests/test_rule_engine.py`: Unit tests covering catalog integrity, legitimate URLs (including official brand sites), all rule categories, multi-signal suspicious URLs, and invalid feature dictionary rejection.

### Files Modified
- `app/services/__init__.py`: Exported `RuleBasedPhishingEngine`, `RuleEvaluationResult`, `RuleSignal`, `RULE_CATALOG`, and `SEVERITY_WEIGHTS`.
- `app/routes/api_routes.py`: Added `GET /api/rules` and `POST /api/rule-check` (validating via `URLValidationService`, extracting features via `LexicalFeatureExtractor`, and evaluating `RuleBasedPhishingEngine`).
- `tests/test_app.py`: Added `test_api_rules_and_rule_check_endpoints`.
- `README.md` & `DEVELOPMENT_LOG.md`: Documented rule-based detection endpoints and Day 7 status.

### Tests & Verification Performed
- Executed `.\.venv\Scripts\python.exe -m pytest -v` and live Flask HTTP probes on `/api/rules` and `/api/rule-check` after final edits (see Day 7 completion report for exact results).

### Remaining Issues
- Rule-based heuristics are strictly deterministic explainable indicators and do not replace trained ML models or calibrated probabilities.
- Dataset collection, preprocessing, and local ML training remain upcoming.

### Next Implementation Requirements (Day 8)
- Await Day 8 authorization (e.g., dataset collection & auditing in `research/`, literature review, or ML preprocessing/baseline modeling).

---

## Day 8 – Research Dataset Acquisition (2026-12-19)

### Status
Completed and verified. Investigated and compared UCI and Kaggle phishing datasets, documented dataset sources and acquisition workflows (`DATASET_SOURCES.md`, `DATASET_CARD.md`, `data/README.md`), implemented reproducible download/verification/audit scripts (`scripts/download_dataset.py`, `scripts/inspect_dataset.py`), downloaded and verified **UCI PhiUSIIL** (`235,795` rows) into `data/raw/`, and audited its schema, duplicates, missing values, and cross-class domain overlap.

### Inspection & Preservation Summary
- Inspected `DATASET_CARD.md`, `RESEARCH_LOG.md`, `.gitignore`, `requirements.txt`, `research/datasets/`, and ran all 62 existing Day 7 tests.
- Preserved all existing application, validation, feature extraction, and rule-engine modules.

### Files Created
- `DATASET_SOURCES.md`: Comparison of UCI PhiUSIIL, Kaggle Malicious URLs (`sid321axn/malicious-urls-dataset`), Kaggle Phishing Site URLs (`taruntiwarihp/phishing-site-urls`), and UCI Phishing Websites (ID 327), plus Primary/Benchmark recommendations and exact UCI/Kaggle acquisition instructions.
- `data/README.md`: Data immutability rules and directory guide for `data/raw/`, `data/cleaned/`, and `data/manifests/`.
- `data/raw/.gitkeep`, `data/cleaned/.gitkeep`: Directory keepers (actual raw/cleaned datasets are git-ignored).
- `data/manifests/uci_phiusiil_manifest.json`: Verified download timestamp (`2026-12-19T06:54:03.426070+00:00`), source URL, license, and SHA-256 checksums for UCI PhiUSIIL archive and CSV.
- `research/results/dataset_audit_uci_phiusiil.json`: Full read-only audit output (`235,795` rows × `56` cols, `425` duplicate URLs, `54` cross-class overlapping domains).
- `scripts/download_dataset.py`: Reproducible UCI downloader, local Kaggle registration helper, zip-slip guard, SHA-256 checksum calculator, and integrity verifier.
- `scripts/inspect_dataset.py`: Read-only CSV loader and quality/duplicate/leakage auditor.
- `tests/test_dataset_scripts.py`: Unit tests for checksum verification, tampering detection, ZIP path-traversal safety, and CSV quality/leakage auditing.

### Files Modified
- `.gitignore`: Added `data/raw/*` and `data/cleaned/*` (keeping `.gitkeep`).
- `DATASET_CARD.md`: Populated verified provenance, SHA-256 checksums, label definitions, quality audit findings, and benchmark/reference cards.
- `README.md`, `RESEARCH_LOG.md`, & `DEVELOPMENT_LOG.md`: Updated dataset acquisition documentation and Day 8 status.

### Tests & Verification Performed
- Downloaded `uci_phiusiil` via `scripts/download_dataset.py`, verified checksums via `--verify`, audited CSV via `scripts/inspect_dataset.py`, and executed `.\.venv\Scripts\python.exe -m pytest -v` after final edits (see Day 8 completion report).

### Remaining Issues
- Kaggle benchmark (`sid321axn/malicious-urls-dataset`) requires Kaggle API credentials or manual browser download before local registration (`--register-local`).
- Data cleaning, label inversion (`uci_phiusiil` `0/1` -> `1=phishing`), URL deduplication, and domain-grouped splitting into `data/cleaned/` are deferred to the preprocessing phase.

### Next Implementation Requirements (Day 9)
- Await Day 9 authorization (e.g., dataset cleaning & leakage-free preprocessing into `data/cleaned/`, or literature review/citations).

---

## Day 9 – Exploratory Data Analysis and Preprocessing (2026-12-19)

### Status
Completed and verified. Performed full 12-point EDA with Matplotlib visualizations (`research/results/dataset_analysis/`), built a reproducible leakage-free preprocessing pipeline (`scripts/preprocess_dataset.py`), generated cleaned domain-grouped splits (`data/cleaned/uci_phiusiil/`), created Jupyter notebooks (`notebooks/01_dataset_exploration.ipynb`, `notebooks/02_data_preprocessing.ipynb`), and wrote `DATA_PREPROCESSING_REPORT.md`.

### Inspection & Preservation Summary
- Inspected Day 8 raw manifest, `data/`, `requirements.txt`, `app/ml/preprocessing.py`, and ran all 65 existing tests before adding Day 9 code.
- Preserved raw `data/raw/uci_phiusiil/` unchanged (verified via SHA-256 before and after).

### Files Created
- `scripts/run_eda.py`: 12-point EDA and Matplotlib figure generator (`research/results/dataset_analysis/`).
- `scripts/preprocess_dataset.py`: Leakage-free label standardization, URL normalization, deduplication, cross-class domain isolation, and domain-grouped `StratifiedGroupKFold` splitting into `data/cleaned/`.
- `DATA_PREPROCESSING_REPORT.md`: Detailed EDA findings, dataset bias/leakage analysis, and documented preprocessing decisions.
- `notebooks/01_dataset_exploration.ipynb` & `notebooks/02_data_preprocessing.ipynb`: Reproducible exploration and preprocessing notebooks.
- `research/results/dataset_analysis/`: `eda_summary_uci_phiusiil.json`, `preprocessing_summary_uci_phiusiil.json`, and 5 Matplotlib `.png` plots.
- `tests/test_preprocessing_pipeline.py`: Unit tests for EDA, `.na` TLD preservation, cross-dataset overlap, raw-file immutability, and zero-leakage splitting.

### Files Modified
- `requirements.txt`: Added `pandas`, `numpy`, `matplotlib`, `scikit-learn`, `nbformat`, `nbconvert`, and `ipykernel`.
- `README.md`, `RESEARCH_LOG.md`, & `DEVELOPMENT_LOG.md`: Updated EDA/preprocessing docs and Day 9 logs.

### Tests & Verification Performed
- Executed `scripts/run_eda.py`, `scripts/preprocess_dataset.py`, `scripts/download_dataset.py --verify`, notebook execution, and `.\.venv\Scripts\python.exe -m pytest -v` (see Day 9 completion report).

### Remaining Issues
- Multi-source overlap against `kaggle_malicious_urls` remains pending Kaggle download; `compute_cross_dataset_overlap()` is ready and unit-tested.
- Local ML model training has not started yet (scheduled for upcoming baseline modeling).

### Next Implementation Requirements (Day 10)
- Await Day 10 authorization (e.g., baseline ML model training and evaluation on the cleaned `train`/`val` splits).

---

## Day 10 – Independent URL Feature Engineering (2026-12-22)

### Status
Completed and verified. Extended the offline feature extractor to `FEATURE_SCHEMA_V3` (`v3.0.0`, 40 locked features), added root re-export `feature_extractor.py`, extracted 40-feature matrices across `train`/`val`/`test`, computed training-split-only correlations and visualizations, documented all 40 features, and executed `notebooks/03_feature_engineering.ipynb`.

### Inspection & Preservation Summary
- Inspected `app/ml/feature_extractor.py`, `FEATURE_DICTIONARY.md`, `RESEARCH_LOG.md`, `tests/test_features.py`, `app/services/rule_engine.py`, and ran all 67 existing tests.
- Preserved `FEATURE_SCHEMA_V1` (0–14) and `FEATURE_SCHEMA_V2` (0–32) in exact order inside `FEATURE_SCHEMA_V3` (0–39).

### Files Created
- `feature_extractor.py`: Zero-duplication root re-export of `app.ml.feature_extractor`.
- `scripts/extract_features.py`: Deterministic batch feature extraction and training-split-only statistical analysis + chart generator.
- `FEATURE_ENGINEERING_REPORT.md`: Independent methodology, parity guarantees, training-split empirical findings, and bias/zero-variance observations.
- `notebooks/03_feature_engineering.ipynb`: Executed notebook verifying 100% training/inference parity and displaying training-split correlations and charts.
- `research/results/feature_engineering/`: `feature_summary_uci_phiusiil.json`, `01_feature_correlations_train.png`, `02_character_distribution_train.png`.

### Files Modified
- `app/ml/feature_extractor.py`: Added `count_letters`, `count_uppercase`, `levenshtein_distance`, `compute_max_brand_similarity`, and 7 new features (`letter_ratio`, `special_char_ratio`, `uppercase_ratio`, `domain_digit_ratio`, `domain_to_url_ratio`, `query_length`, `max_brand_similarity`) to lock `FEATURE_SCHEMA_V3` (`v3.0.0`).
- `app/ml/__init__.py`: Exported `FEATURE_SCHEMA_V3`.
- `app/services/rule_engine.py`: Validated extracted features against `self.feature_extractor.feature_names`.
- `FEATURE_DICTIONARY.md`: Added mathematical/logical definitions, extraction procedures, expected usefulness, and limitations for all 40 features.
- `tests/test_features.py` & `tests/test_app.py`: Added unit tests for `v3.0.0`, Levenshtein brand similarity, character distribution ratios, root shim identity, training/inference DataFrame parity, and updated schema version assertion.
- `RESEARCH_LOG.md`, `README.md`, & `DEVELOPMENT_LOG.md`: Logged Day 10 completion.

### Tests & Verification Performed
- Executed `scripts/extract_features.py --dataset uci_phiusiil`, `notebooks/03_feature_engineering.ipynb`, and `.\.venv\Scripts\python.exe -m pytest -v` after final edits (see Day 10 report).

### Remaining Issues
- Feature matrices for `kaggle_malicious_urls` await Kaggle dataset acquisition.
- Baseline ML model training and evaluation on `train_features.csv` / `val_features.csv` are ready to begin when authorized.

### Next Implementation Requirements (Day 11)
- Await Day 11 authorization (e.g., baseline local ML model training, evaluation metrics, and experiment tracking).

---

## Day 11 – Experimental Design and Data Leakage Prevention (2026-12-22)

### Status
Completed and verified. Formalized `EXPERIMENT_PROTOCOL.md` and `research/experiments/split_config.yaml`, built `scripts/create_splits.py` (stratified random baseline, domain-grouped primary split, chronological temporal split, and train-only 5-fold CV), implemented train-only `FeaturePreprocessor` (`app/ml/preprocessing.py`), executed the split verification audit, and added comprehensive leakage tests (`tests/test_data_leakage.py`).

### Inspection & Preservation Summary
- Inspected `EXPERIMENT_PROTOCOL.md`, `app/ml/preprocessing.py`, `RESEARCH_LOG.md`, `requirements.txt`, and ran all 68 existing tests before changes.
- Preserved `PreprocessingNotReadyError` and schema validation contracts while adding train-only `fit` / `transform` / `fit_transform`.

### Files Created
- `research/experiments/split_config.yaml`: Reproducible YAML split, seed (`42`), CV, and leakage-guard configuration.
- `scripts/create_splits.py`: Implements stratified random baseline, domain-grouped primary split, chronological temporal split, train-only 5-fold CV, and `audit_split_leakage()`.
- `research/experiments/split_verification_uci_phiusiil.json`: Empirical split audit proving random splitting leaks `1,363` domains into `test` while domain-grouped splitting & 5-fold CV achieve `0` domain overlap.
- `tests/test_data_leakage.py`: Unit tests covering random vs. unseen-domain leakage, temporal ordering & missing-timestamp rejection, train-only CV isolation, duplicate URL/domain detection, feature leakage exclusion, train-only `FeaturePreprocessor` fitting, and `split_config.yaml` invariants.

### Files Modified
- `requirements.txt`: Added `PyYAML>=6.0,<7.0` and installed into `.venv`.
- `EXPERIMENT_PROTOCOL.md`: Documented ratios, seeds, grouping strategy, random vs. unseen-domain evaluation, 4 leakage-prevention controls, empirical verification table, and limitations.
- `app/ml/preprocessing.py`: Implemented train-only `VarianceThreshold` + `StandardScaler` fitting and transformation.
- `RESEARCH_LOG.md`, `README.md`, & `DEVELOPMENT_LOG.md`: Logged Day 11 completion.

### Tests & Verification Performed
- Executed `.\.venv\Scripts\python.exe scripts/create_splits.py` and `.\.venv\Scripts\python.exe -m pytest -v` after final edits (see Day 11 report).

### Remaining Issues
- Temporal evaluation remains disabled on `uci_phiusiil` (`skipped_no_timestamp_column`) until a timestamped external source is acquired.
- Local baseline model training begins on Day 12 using only `train` and inner CV / `val` splits, keeping `test` untouched.

### Next Implementation Requirements (Day 12)
- Await Day 12 authorization (e.g., baseline ML model training and evaluation on `domain_grouped` train/CV/val splits).

---

## Day 12 – Train Local Machine Learning Models (2026-12-22)

### Status
Completed and verified. Trained and tuned all 7 local machine learning algorithms (`logistic_regression`, `decision_tree`, `random_forest`, `extra_trees`, `svm`, `gradient_boosting`, `xgboost`) using `StratifiedGroupKFold` (`domain`-grouped CV) on `train_features.csv`, evaluated on `val_features.csv` with `test_features.csv` untouched, serialized all model artifacts + SHA-256 metadata, and generated comparison figures and `MODEL_TRAINING_REPORT.md`.

### Inspection & Preservation Summary
- Inspected `data/cleaned/uci_phiusiil/`, `models/trained/`, `models/metadata/`, `requirements.txt`, `app/ml/model_loader.py`, `app/ml/preprocessing.py`, and `config.py`.
- Preserved Flask `app/` missing-model boundaries and isolated `TestingConfig.MODEL_DIR` / `TestingConfig.MODEL_METADATA_DIR` in `config.py` so automated app boundary tests remain decoupled from trained local research artifacts until Flask ML integration day.

### Files Created
- `ml/__init__.py`: Package exports for local ML training & evaluation modules.
- `ml/evaluate.py`: Computes Accuracy, Precision, Recall, Specificity, F1, Macro F1, ROC-AUC, PR-AUC, MCC, FPR, FNR, Brier Score, confusion matrix counts, multi-metric composite ranking, and Matplotlib figures (`01_model_comparison_metrics.png`, `02_roc_curves_val.png`, `03_pr_curves_val.png`, `04_confusion_matrices_val.png`).
- `ml/train.py`: Implements all 7 model specs, fold-isolated `FeaturePreprocessor` fitting inside 5-fold `StratifiedGroupKFold`, hyperparameter tuning by CV MCC, separate `.joblib` serialization (`models/trained/*.joblib`), and SHA-256 checksummed metadata JSONs (`models/metadata/*_metadata.json`).
- `ml/experiment_runner.py`: Orchestrates train/validation experiment batch execution, JSONL training logging, CSV/JSON result tracking, and plot generation while never reading `test_features.csv`.
- `research/results/model_comparison/`: Generated `model_comparison_val.csv`, `experiment_records.json`, `training_log.jsonl`, and 4 PNG evaluation plots.
- `MODEL_TRAINING_REPORT.md`: Complete Day 12 report documenting protocol, actual observed validation metrics, confusion matrices, artifact hashes, and dataset-bias caveats.
- `tests/test_ml_training.py`: Unit & integration tests verifying exact metric calculations, 7-model training/serialization parity, and untouched test-split isolation.

### Files Modified
- `requirements.txt`: Added `xgboost>=2.0.0,<3.0.0` and `joblib>=1.3.0,<2.0.0` (installed `xgboost==2.1.4` and verified `joblib==1.6.0`).
- `config.py`: Isolated `TestingConfig.MODEL_DIR` and `TestingConfig.MODEL_METADATA_DIR` to `instance/testing_models_empty` and `instance/testing_metadata_empty`.
- `RESEARCH_LOG.md`, `README.md`, & `DEVELOPMENT_LOG.md`: Logged Day 12 completion and observed experimental results.

### Tests & Verification Performed
- Executed `.\.venv\Scripts\python.exe ml/experiment_runner.py` across all 167,549 training rows and 33,510 validation rows (`xgboost` ranked #1 on validation composite score `0.9962`, MCC `0.9943`, Recall `0.9939`, Specificity `0.9996`, FNR `0.00610`, FPR `0.00036`).
- Executed `.\.venv\Scripts\python.exe -m pytest -v` after final edits.

### Remaining Issues
- `test_features.csv` remains reserved and untouched until calibration, threshold selection, and final model evaluation.
- Flask prediction endpoints still intentionally return `503 model_unavailable` until Flask ML integration is explicitly scheduled; probability calibration, threshold optimization, cross-dataset testing, and SHAP explainability remain pending upcoming days.

### Next Implementation Requirements (Day 13)
- Await Day 13 authorization (e.g., deeper model evaluation / calibration / threshold selection or explainability experiments).

---

## Day 13 – Advanced Machine Learning Experiments (2026-12-26)

### Status
Completed and verified. Built and executed the Day 13 comparative experiment suite ([ml/advanced_experiments.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/ml/advanced_experiments.py)), generated 9 CSV tables + 8 Matplotlib figures under `research/results/advanced_experiments/`, authored [EXPERIMENT_RESULTS.md](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/EXPERIMENT_RESULTS.md), added unit/integration tests (`tests/test_advanced_experiments.py`), and kept all `test` splits strictly untouched.

### Inspection & Preservation Summary
- Inspected workspace structure, `RESEARCH_LOG.md`, `EXPERIMENT_PROTOCOL.md`, `FEATURE_DICTIONARY.md`, `DATASET_SOURCES.md`, `ml/train.py`, `ml/evaluate.py`, `app/ml/preprocessing.py`, and ran all 77 existing tests (`77 passed`) before modifications.
- Preserved all Day 12 `.joblib` artifacts, `models/metadata/` JSONs, and untouched `test` splits.

### Files Created
- `ml/advanced_experiments.py`: Implements hyperparameter sensitivity sweeps, 4-group semantic partition (`FEATURE_GROUPS`), single-group & leave-one-group-out ablation, tree gain + validation permutation importance, train-ranked Top-$k$ reduction curves, 5-fold CV vs. validation consistency, domain-grouped vs. stratified random evaluation, unseen-domain sub-cohort breakdown, temporal readiness check, cross-dataset evaluation pipeline, and 8 Matplotlib plots.
- `research/results/advanced_experiments/`: `cv_candidates_all_models.csv`, `hyperparameter_sensitivity.csv`, `feature_group_comparison.csv`, `feature_ablation.csv`, `feature_importance.csv`, `feature_reduction.csv`, `cv_vs_val_consistency.csv`, `unseen_domain_cohorts.csv`, `domain_grouped_vs_random.csv`, `advanced_experiment_summary.json`, and figures `01_hyperparameter_sensitivity.png` through `08_domain_grouped_vs_random.png`.
- `EXPERIMENT_RESULTS.md`: Full Day 13 report documenting empirical findings, comparison tables, visualizations, and negative findings/limitations.
- `tests/test_advanced_experiments.py`: Unit & integration tests covering 40-feature group partitioning, temporal split verification, cross-dataset filtering & missing-path handling, and untouched test-split isolation.

### Files Modified
- `ml/__init__.py`: Exported Day 13 experiment helpers (`FEATURE_GROUPS`, `run_all_day13_experiments`, `run_temporal_evaluation_check`, `evaluate_cross_dataset`, `validate_feature_group_partition`).
- `RESEARCH_LOG.md`, `README.md`, & `DEVELOPMENT_LOG.md`: Logged Day 13 experimental findings and updated project status.

### Tests & Verification Performed
- Executed `.\.venv\Scripts\python.exe ml/advanced_experiments.py` cleanly across all `uci_phiusiil` train (`167,549`) and validation (`33,510`) records plus `stratified_random` (`164,198` train / `35,185` val).
- Executed `.\.venv\Scripts\python.exe -m pytest -v` after final edits.

### Remaining Issues
- Temporal evaluation remains blocked on `uci_phiusiil` (`not_applicable_no_timestamp_column`).
- Cross-dataset evaluation on Kaggle Malicious URLs awaits user download of `data/raw/kaggle_malicious_urls/malicious_phish.csv`.
- Final `test_features.csv` evaluation remains deferred until probability calibration, threshold selection, and adversarial testing are completed.

### Next Implementation Requirements (Day 14)
- Await Day 14 authorization (e.g., probability calibration, threshold optimization, or SHAP explainability).

---

## Day 14 – Explainable Machine Learning & Probability Calibration (2026-12-26)

### Status
Completed and verified. Installed `shap==0.54.1`, implemented [ml/calibration.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/ml/calibration.py) and [ml/explain.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/ml/explain.py), executed full validation calibration, threshold optimization, global/local SHAP explanations, and cross-fold/cross-model stability into `research/results/explainability/`, and documented all results in [MODEL_EXPLAINABILITY_REPORT.md](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/MODEL_EXPLAINABILITY_REPORT.md).

### Inspection & Preservation Summary
- Inspected `requirements.txt`, `app/services/explanation_service.py`, `app/services/prediction_service.py`, `ml/train.py`, and `.gitignore`.
- Preserved Flask `ExplanationService` and `PredictionService` boundary contracts until Flask ML integration day, and saved calibrated `.joblib` bundles separately in `models/calibrated/` (git-ignored) without overwriting Day 12 raw model artifacts or touching `test_features.csv`.

### Files Created
- `ml/calibration.py`: Implements `extract_raw_model_score`, out-of-fold validation calibration comparison (`Platt sigmoid` & `Isotonic`), ECE/MCE/Brier/Log-Loss diagnostics, threshold sweeps (`optimize_thresholds`), documented 0–100 `compute_application_risk_score`, `format_prediction_outputs` separating all 4 score concepts, and plots `05–07`.
- `ml/explain.py`: Implements normalized `TreeExplainer` / `LinearExplainer` attributions, `explain_single_url`, top-5 + positive/negative local attributions, 5-fold domain-grouped CV SHAP stability (`rho=0.9939`), 5-model SHAP stability, and plots `01–04`.
- `research/results/explainability/`: `calibration_comparison.csv`, `calibration_summary.json`, `threshold_sweep_xgboost.csv`, `global_shap_xgboost.csv`, `local_explanations_cases.json`, `shap_stability_cross_fold.csv`, `shap_stability_cross_model.csv`, `explainability_summary.json`, and 7 PNG figures (`01_shap_global_summary_xgboost.png` through `07_score_vs_prob_vs_risk_mapping.png`).
- `models/calibrated/*.joblib` (git-ignored): Calibrated model bundles fitted on validation data for all 7 models.
- `MODEL_EXPLAINABILITY_REPORT.md`: Complete Day 14 scientific & engineering report.
- `tests/test_explain_and_calibration.py`: Unit & integration tests covering 4-tier score separation, out-of-fold calibration improvement, threshold optimization, single-URL SHAP explanation parity, SHAP additivity, and test-split preservation.

### Files Modified
- `requirements.txt`: Added `shap>=0.45.0,<1.0.0` (`shap==0.54.1` installed).
- `.gitignore`: Added `models/calibrated/*.joblib`.
- `ml/__init__.py`: Exported Day 14 calibration and SHAP functions.
- `RESEARCH_LOG.md`, `README.md`, & `DEVELOPMENT_LOG.md`: Logged Day 14 findings and verification.

### Tests & Verification Performed
- Executed `.\.venv\Scripts\python.exe ml/explain.py` cleanly on validation data (`33,510` rows) while leaving `test_features.csv` untouched.
- Executed `.\.venv\Scripts\python.exe -m pytest -v` after final edits.

### Remaining Issues
- `test_features.csv` stays untouched until final locked-model evaluation.
- Flask `PredictionService` and `ExplanationService` intentionally retain their unconfigured boundaries until Flask integration day.

### Next Implementation Requirements (Day 15)
- Await Day 15 authorization (e.g., final test-set evaluation, adversarial URL perturbation testing, or model card / management hardening).

---

## Day 15 – Final Research Model Registry & Local Inference Pipeline (2026-12-26)

### Status
Completed and verified. Built the versioned local model registry ([ml/model_registry.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/ml/model_registry.py), [ml/model_metadata.json](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/ml/model_metadata.json)) and end-to-end offline prediction pipeline ([ml/predict.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/ml/predict.py)), evaluated the locked candidate once on the held-out domain-grouped test split (`33,510` rows) + realistic URL examples, completed [MODEL_CARD.md](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/MODEL_CARD.md), and added comprehensive unit/parity tests (`tests/test_local_prediction.py`).

### Inspection & Preservation Summary
- Inspected `MODEL_CARD.md`, `app/ml/model_loader.py`, `app/services/url_validator.py`, `models/metadata/xgboost_metadata.json`, and `ml/train.py`.
- Preserved Flask `app/` boundary behavior until Flask integration day, keeping all 75+ prior app/feature tests isolated and passing.

### Files Created
- `ml/model_registry.py`: Implements `ModelRegistry`, `LocalModelUnavailableError`, SHA-256 verification, schema validation, and training recovery instructions.
- `ml/model_metadata.json`: Versioned model registry JSON (`1.0.0-xgb-platt`) containing provenance, ordered 40-feature schema, hyperparameters, CV/Validation metrics, locked Test metrics, SHA-256 checksums, and creation timestamp.
- `ml/predict.py`: Implements `LocalPhishingPredictor` (`load`, `predict_url`, `evaluate_feature_matrix`) and `run_final_heldout_evaluation`, enforcing offline URL validation, exact `raw_url` feature parity, calibration, threshold selection, 0–100 risk scoring, and local SHAP attributions.
- `research/results/final_test_evaluation.json`: Final locked held-out test metrics and realistic URL end-to-end inference traces.
- `tests/test_local_prediction.py`: Unit & integration tests verifying missing-model errors, checksum tampering detection, feature ordering checks, realistic URL predictions, SHAP additivity, held-out test metrics, and 25-row raw feature parity against `test.csv`/`test_features.csv`.

### Files Modified
- `MODEL_CARD.md`: Replaced initial template with verified identity, intended use, provenance, CV/Validation/Held-Out Test metrics, calibration rationale, and honest sub-page false-positive limitations.
- `ml/__init__.py`: Exported `LocalPhishingPredictor`, `ModelRegistry`, `LocalModelUnavailableError`, `register_default_model`, `run_final_heldout_evaluation`.
- `RESEARCH_LOG.md`, `README.md`, & `DEVELOPMENT_LOG.md`: Logged Day 15 held-out test results and parity findings.

### Tests & Verification Performed
- Executed `.\.venv\Scripts\python.exe ml/predict.py --eval-holdout`: Held-out test evaluation on `33,510` rows achieved `MCC = 0.9952`, `Recall = 0.9957`, `Specificity = 0.9991`, `FNR = 0.428%`, `FPR = 0.093%` (`tau = 0.39`).
- Executed `.\.venv\Scripts\python.exe -m pytest -v` after final edits.

### Remaining Issues
- Benign URLs with paths (`/wiki/Phishing`, `/login`) still suffer false positives under UCI PhiUSIIL-only training due to its root-URL benign bias; adding diverse benign inner-page URLs in future training rounds is recommended before public web deployment.
- Integration into Flask routes/UI (`app/ml/model_loader.py`, `app/services/prediction_service.py`, `app/services/explanation_service.py`) remains pending explicit Flask integration day authorization.

### Next Implementation Requirements (Day 16)
- Await Day 16 authorization (e.g., Flask backend prediction integration, REST API `/api/scan`, or database scan history wiring).

---

## Day 16 – Frontend and Backend Integration (2026-12-26)

### Status
Completed and verified. Connected the Obsidian Gold web frontend ([app/templates/index.html](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/app/templates/index.html), [app/static/js/main.js](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/app/static/js/main.js), [app/static/css/style.css](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/app/static/css/style.css)) to the offline Flask detection pipeline ([app/ml/model_loader.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/app/ml/model_loader.py), [app/services/prediction_service.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/app/services/prediction_service.py), [app/services/explanation_service.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/app/services/explanation_service.py), [app/routes/api_routes.py](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/app/routes/api_routes.py)) backed by the verified calibrated local model (`1.0.0-xgb-platt`), deterministic heuristic rules, local SHAP TreeExplainer attributions, and SQLite `URLScanHistory` persistence.

### Inspection & Preservation Summary
- Inspected `config.py`, `app/__init__.py`, `app/ml/model_loader.py`, `app/services/prediction_service.py`, `app/services/explanation_service.py`, `app/services/rule_engine.py`, `app/routes/main_routes.py`, `app/routes/api_routes.py`, `app/models/scan_history.py`, `app/templates/index.html`, `app/static/js/main.js`, `app/static/css/style.css`, and `tests/test_app.py`.
- Preserved missing-model safety in `TestingConfig` (`MODEL_REGISTRY_PATH` isolated to `instance/testing_model_metadata_missing.json`) so existing missing-model boundary tests (`test_app.py`, `test_features.py`) continue verifying honest HTTP `503` behavior when no trained artifact is configured.
- Fixed a package-level circular import (`app.ml.model_loader` -> `ml.__init__` -> `ml.advanced_experiments` -> `scripts.preprocess_dataset` -> `app.services`) by moving `ml.*` imports into execution methods in `model_loader.py`, `prediction_service.py`, and `explanation_service.py`.

### Files Created
- `tests/test_frontend_integration.py`: Integration test suite covering live homepage model status (`Artifact Ready`, `1.0.0-xgb-platt`), `/api/health` active registry check, offline static JS/CSS checks, end-to-end `POST /api/scan` benign and phishing assessments, SQLite `URLScanHistory` persistence, `high_recall` threshold mode (`0.22`), and HTTP `400` input validation.

### Files Modified
- `config.py`: Added `MODEL_REGISTRY_PATH` to `BaseConfig` (`ml/model_metadata.json`) and isolated `TestingConfig.MODEL_REGISTRY_PATH` to a non-existent path.
- `app/ml/model_loader.py`: Implemented registry-backed SHA-256 and `FEATURE_SCHEMA_V3` verification (`get_status`, `load_active_model`) with honest missing-model reporting.
- `app/services/prediction_service.py`: Coordinated offline `URLValidationService`, `raw_url` `LexicalFeatureExtractor` parity, `LocalModelLoader`, `PostHocCalibrator`, threshold mode selection (`balanced` `0.39` vs `high_recall` `0.22`), `RuleBasedPhishingEngine`, and `ExplanationService`.
- `app/services/explanation_service.py`: Connected `explain_prediction` to `ml.explain` local SHAP computation while preserving `ExplanationNotReadyError` when unloaded.
- `app/routes/main_routes.py` & `app/routes/api_routes.py`: Passed `MODEL_REGISTRY_PATH` to `LocalModelLoader`; updated `POST /api/scan` to validate `threshold_mode`, invoke full offline prediction + SHAP + rule analysis, and persist scans to `URLScanHistory`.
- `app/templates/index.html`, `app/static/js/main.js`, & `app/static/css/style.css`: Added sensitivity threshold selector, loading banner shimmer, 0–100 risk score meter, strict 4-metric separation tiles, Top-5 SHAP contribution bars, heuristic rule signal cards rendered via XSS-safe DOM APIs (`textContent`/`createElement`), and provenance footer while preserving Light Mode default, Dark Mode toggle, and `prefers-reduced-motion`.

### Tests & Verification Performed
- Ran live local HTTP server probe (`GET /`, `GET /static/js/main.js`, `GET /api/health`, `POST /api/scan` benign/phishing/invalid URLs): verified HTTP 200 on benign (`https://www.wikipedia.org` -> `legitimate`, `LOW`, calibrated probability `0.000636`, risk score `0.08`, `scan_id=1`) and phishing (`http://paypal-verify-login.tk/secure/confirm?next=http://evil.tk` -> `phishing`, `CRITICAL`, calibrated probability `0.999997`, risk score `100.0`, `6` heuristic rules, `scan_id=2`), plus HTTP 400 (`missing_scheme`) on malformed input.
- Executed `.\.venv\Scripts\python.exe -m pytest -v` across all test suites after final edits.

### Remaining Issues
- Scan history UI table (`history.html`), dedicated analytics dashboard (`dashboard.html`), and bulk CSV/URL scanning endpoints remain to be built on upcoming application days (backend currently persists each completed scan into SQLite `url_scan_history`).
- As documented in `MODEL_CARD.md`, legitimate deep inner-page URLs can still trigger false positives when trained solely on UCI PhiUSIIL (`train.csv`).

### Next Implementation Requirements (Day 17)
- Await Day 17 authorization (e.g., scan history UI, dashboard charts, bulk URL scanning, or API documentation/security hardening).

---

## Day 17 – Detailed Scan Result UI & Chart.js Visualization (2026-12-27)

### Status
Completed and verified. Built the dedicated, Obsidian Gold detailed scan result page ([app/templates/scan_result.html](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/app/templates/scan_result.html), [app/static/js/scan_result.js](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/app/static/js/scan_result.js), [app/static/css/style.css](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/app/static/css/style.css)) powered offline by vendored Chart.js (`chart.umd.min.js`), SQLite-backed backend routes (`GET /scan/<scan_id>`, `GET /api/scans/<scan_id>`), grouped 40-feature audit breakdown, and evidence-linked recommended security actions.

### Inspection & Preservation Summary
- Inspected `DEVELOPMENT_LOG.md`, `RESEARCH_LOG.md`, `app/templates/base.html`, `app/templates/index.html`, `app/routes/main_routes.py`, `app/routes/api_routes.py`, `app/models/scan_history.py`, `app/services/prediction_service.py`, `app/services/explanation_service.py`, and `ml/advanced_experiments.py` (`FEATURE_GROUPS`).
- Ran baseline tests (`tests/test_app.py`, `tests/test_frontend_integration.py`, `tests/test_database.py`: `20 passed in 32.65s`) before making changes.
- Preserved Day 15/16 `top_5_influential_features` compatibility while adding full per-feature SHAP contributions (`feature_contributions`), Top-10 SHAP ranking (`top_10_influential_features`), 4-group lexical analysis (`build_feature_analysis`), and deterministic security recommendations (`build_recommended_actions`), plus backwards-compatible reconstruction for legacy `URLScanHistory` rows.

### Files Created
- `app/static/vendor/chartjs/chart.umd.min.js`: Offline Chart.js v4.4.7 UMD bundle (`205,889` bytes) eliminating external CDN runtime dependencies.
- `app/services/scan_analysis_service.py`: Organizes extracted lexical features into the 4 research-aligned feature families with SHAP delta annotations and generates deterministic evidence-backed recommended actions.
- `app/templates/scan_result.html`: Responsive, WCAG AA-contrast scan result report page displaying risk score gauge, classification & calibrated/raw score breakdown, detection signals, interactive 40-feature table, local SHAP explanation charts, recommended actions, and model provenance.
- `app/static/js/scan_result.js`: Renders Chart.js risk gauge, Top-10 SHAP horizontal bar chart, and Feature-Family net SHAP chart with live Light/Dark theme re-theming, `prefers-reduced-motion` compliance, live feature search/group/status filtering, JSON export, and threshold re-scan action.
- `tests/test_scan_result_page.py`: Automated tests covering enriched `POST /api/scan`, `GET /scan/<id>` phishing/legitimate reports, `GET /api/scans/<id>`, offline Chart.js asset checks, 404 handling, and legacy SQLite row compatibility.

### Files Modified
- `app/services/explanation_service.py`: Added `feature_contributions` (all active selected features) and `top_10_influential_features` alongside existing `top_5_influential_features`.
- `app/services/prediction_service.py` & `app/services/__init__.py`: Returned `extracted_features`, `feature_analysis`, and `recommended_actions` from `PredictionService.predict_url`.
- `app/routes/api_routes.py` & `app/routes/main_routes.py`: Enriched `POST /api/scan` persistence & `detail_url`, implemented `build_scan_detail_payload` + `GET /api/scans/<scan_id>`, and added `GET /scan/<scan_id>`.
- `app/templates/base.html`: Added optional `{% block scripts %}` block for page-specific JS bundles.
- `app/templates/index.html` & `app/static/js/main.js`: Added `"View Detailed Report ->"` button (`#scan-detail-link`) on completed homepage scans and dispatched `phishguard:theme-changed` on theme toggle.
- `app/static/css/style.css`: Added responsive Chart.js containers, gauge centering, action/chip cards, and accessible Light/Dark `.pg-feature-table` styling.
- `README.md` & `DEVELOPMENT_LOG.md`: Documented Day 17 scan result UI, endpoints, and verification results.

### Tests & Verification Performed
- Ran live Day 17 HTTP probe against `create_app("development")` + isolated temp SQLite: verified HTTP `200` on `POST /api/scan`, `GET /scan/2`, `GET /api/scans/2` (`40` features, `5` recommended actions), and offline `chart.umd.min.js` (`205,889` bytes) + `scan_result.js`.
- Ran full automated suite `.\.venv\Scripts\python.exe -m pytest -v` after final edits.

### Remaining Issues
- Scan history list/search UI (`history.html`), multi-scan analytics dashboard (`dashboard.html`), and bulk URL/CSV scanning remain for upcoming development days.
- Dataset lexical bias noted in `MODEL_CARD.md` still applies to deep benign sub-paths until broader benign training data is added.

### Next Implementation Requirements (Day 18)
- Await Day 18 authorization (e.g., scan history page, analytics dashboard, bulk scanning, or security hardening).

---

## Day 18 – User Authentication, RBAC & CSRF Protection (2026-12-27)

### Status
Completed and verified. Implemented full user authentication, session security, CSRF protection, role-based access control (`analyst` vs `admin`), protected personal dashboard (`GET /dashboard`), admin governance console (`GET /admin`), and strict per-user private scan record isolation (`401`/`403` IDOR protection) using `Flask-Login`, `Flask-WTF`, `WTForms`, and `email-validator`.

### Inspection & Preservation Summary
- Inspected `requirements.txt`, `config.py`, `app/__init__.py`, `app/models/user.py`, `app/models/scan_history.py`, `app/routes/__init__.py`, `app/routes/main_routes.py`, `app/routes/api_routes.py`, `app/templates/base.html`, `tests/test_app.py`, and `tests/test_database.py`.
- Installed `Flask-Login==0.6.3`, `Flask-WTF==1.3.0`, and `email-validator==2.4.0` into `.venv` and pinned minimum/upper compatible bounds in `requirements.txt`.
- Enabled `WTF_CSRF_ENABLED = True` across `BaseConfig`, `DevelopmentConfig`, and `ProductionConfig` (including `<meta name="csrf-token">` + `X-CSRFToken` AJAX headers in `main.js` and `scan_result.js`), while preserving `TestingConfig.WTF_CSRF_ENABLED = False` for prior non-auth unit suites and explicitly testing real CSRF rejection/validation under `WTF_CSRF_ENABLED = True` in `tests/test_auth.py`.

### Files Created
- `app/extensions.py`: Shared `login_manager` (`LoginManager`) and `csrf` (`CSRFProtect`) instances.
- `app/auth/__init__.py`, `app/auth/decorators.py`, & `app/auth/forms.py`: Implemented `RegistrationForm` (regex username, email syntax, uppercase/lowercase/digit password policy, case-insensitive duplicate checks), `LoginForm`, `ActionForm`, `@roles_required`, and same-origin `is_safe_redirect_url` open-redirect guard.
- `app/routes/auth_routes.py`: Implemented `auth_bp` (`/auth/register`, `/auth/login`, POST-only `/auth/logout`) forcing server-side `role="analyst"` registration and safe redirect handling.
- `app/templates/auth/login.html` & `app/templates/auth/register.html`: Obsidian Gold authentication pages with CSRF tokens and field-level validation feedback.
- `app/templates/dashboard.html`: Protected `@login_required` analyst workspace showing strictly `current_user`'s own KPIs and private `URLScanHistory` records.
- `app/templates/admin.html`: RBAC-protected `@roles_required("admin")` governance console for viewing users/scans and safely toggling user activation or role without self-lockout.
- `tests/test_auth.py`: Comprehensive security suite testing validation, password hashing, mass-assignment role prevention, disabled-user blocking, open-redirect blocking, POST-only logout, IDOR isolation (`401`/`403`), RBAC (`403`), active-session revocation, and live CSRF enforcement (`400` without token).

### Files Modified
- `requirements.txt`: Added `Flask-Login`, `Flask-WTF`, and `email-validator`.
- `config.py`: Configured `pg_session`, `SESSION_COOKIE_HTTPONLY`, `SESSION_COOKIE_SAMESITE="Lax"`, `PERMANENT_SESSION_LIFETIME` (8h), `REMEMBER_COOKIE_*` (7d, HttpOnly/Lax), and `WTF_CSRF_*` headers/limits.
- `app/models/user.py`: Added `UserMixin`, `VALID_ROLES`, and `has_role()` while preserving salted scrypt/PBKDF2 hashing in `set_password()` / `check_password()`.
- `app/__init__.py`: Initialized `CSRFProtect`, `LoginManager` (`session_protection="strong"`), active-account `user_loader`, JSON/redirect `unauthorized_handler`, and `401`/`403`/`CSRFError` error handlers.
- `app/routes/__init__.py`: Registered `auth_bp`.
- `app/routes/api_routes.py` & `app/routes/main_routes.py`: Attached `current_user.id` to authenticated `/api/scan` rows, enforced `enforce_scan_access()` on `/scan/<id>` and `/api/scans/<id>`, added `GET /api/scans`, `GET /api/auth/me`, `GET /api/admin/overview`, `/dashboard`, `/admin`, and admin POST actions.
- `app/templates/base.html`, `app/static/js/main.js`, `app/static/js/scan_result.js`, & `app/static/css/style.css`: Added CSRF `<meta>` header, navbar user/role/logout controls, flash alerts banner, `X-CSRFToken` AJAX headers, and Obsidian Gold auth/governance styles.
- `DEVELOPMENT_LOG.md` & `README.md`: Updated documentation with Day 18 security architecture and verified results.

### Tests & Verification Performed
- Ran `.\.venv\Scripts\python.exe -m pytest tests/test_auth.py tests/test_app.py tests/test_frontend_integration.py tests/test_scan_result_page.py tests/test_database.py -v` (`30 passed in 26.61s`).
- Ran full `.\.venv\Scripts\python.exe -m pytest -v` across all test suites after final edits.

### Remaining Issues
- Multi-URL bulk scanning, CSV export, and dedicated rate-limiting middleware remain scheduled for upcoming security/application days.
- Public/anonymous scans initiated before login remain `user_id IS NULL` so unauthenticated landing-page demo/testing still functions cleanly without private data leakage.

### Next Implementation Requirements (Day 19)
- Await Day 19 authorization (e.g., full scan history filtering/search UI, bulk URL scanning, API rate limiting, or threat analytics dashboard).

---

## Day 19 – User Scan History (2026-12-31)

### Status
Completed and verified. Implemented full authenticated scan history management (`GET /history`, `GET /api/scans`, `POST /history/<scan_id>/delete`, `DELETE /api/scans/<scan_id>`) storing `user_id`, submitted URL, scan timestamp (`created_at`), risk score, classification (`model_decision`), `model_version`, and compact `important_detection_signals`, with parameterized search, multi-facet filtering, sorting, pagination, detailed report navigation, CSRF-protected individual deletion, and strict per-user access isolation.

### Inspection & Preservation Summary
- Inspected `DEVELOPMENT_LOG.md`, `app/models/scan_history.py`, `app/routes/main_routes.py`, `app/routes/api_routes.py`, and ran baseline suites (`tests/test_auth.py`, `tests/test_database.py`, `tests/test_scan_result_page.py`: `15 passed in 44.68s`).
- Preserved full backwards compatibility on existing SQLite tables (`url_scan_history`) by storing `important_detection_signals` inside `explanation_json` and exposing `URLScanHistory.get_important_signals()` / `to_dict(include_signals=True)` without breaking existing databases or `tests/test_auth.py` assertions.

### Files Created
- `app/services/scan_history_service.py`: Parameterized history query engine (`parse_history_filters`, `query_user_scan_history`, `_escape_like` wildcard sanitization, UTC date/risk bounds, whitelist sorting/pagination) and `extract_important_signals_from_payload` helper.
- `app/templates/history.html`: Protected scan history archive UI displaying search bar (`q`), classification (`decision`), risk category (`risk_level`), UTC date-range filters (`date_from`, `date_to`), sort order, per-page rows selector, signal chips, View Report link (`/scan/<id>`), CSRF-protected per-row Delete form, and filter-preserving pagination.
- `tests/test_scan_history.py`: 6 comprehensive tests covering unauthenticated rejection (`302`/`401`), live field + signal persistence, LIKE wildcard & SQL injection safety, classification/risk/date/sort filtering, pagination clamping, cross-user IDOR blocking (`403 Forbidden`), and live CSRF deletion validation (`WTF_CSRF_ENABLED=True`).

### Files Modified
- `app/models/scan_history.py`: Added `get_important_signals()` and optional `include_signals` serialization in `to_dict()`.
- `app/services/__init__.py`: Exported scan history query and signal helpers.
- `app/routes/api_routes.py`: Persisted `important_detection_signals` during `POST /api/scan`, upgraded `GET /api/scans` with search/filter/pagination metadata, and added ownership-protected `DELETE /api/scans/<scan_id>` via `enforce_scan_delete_access()`.
- `app/routes/main_routes.py`: Added `GET /history` and CSRF/ownership-protected `POST /history/<scan_id>/delete`.
- `app/templates/base.html`, `app/templates/dashboard.html`, `app/templates/scan_result.html`, & `app/static/css/style.css`: Added `Scan History` navigation links and Obsidian Gold Light/Dark pagination & delete button styles.
- `DEVELOPMENT_LOG.md` & `README.md`: Logged Day 19 implementation and verification results.

### Tests & Verification Performed
- Executed `.\.venv\Scripts\python.exe -m pytest tests/test_scan_history.py tests/test_auth.py tests/test_database.py -v` (`16 passed in 43.92s`).
- Executed full `.\.venv\Scripts\python.exe -m pytest -v` across all project suites after final edits.

### Remaining Issues
- Multi-scan aggregate dashboard charts (`dashboard` analytics expansion), bulk URL/CSV scanning, and dedicated API rate limiting remain for subsequent application/security days.
- Individual scan deletion deletes records permanently from SQLite (with confirmation prompt on UI); soft-delete / audit archival is not enabled by design.

### Next Implementation Requirements (Day 20)
- Await Day 20 authorization (e.g., threat analytics dashboard charts, bulk URL scanning, API rate limiting, or model/system management).

---

## Day 20 – Cybersecurity Analytics Dashboard (2026-12-31)

### Status
Completed and verified. Upgraded the protected main dashboard (`GET /dashboard`) and added a JSON telemetry endpoint (`GET /api/dashboard/analytics`) powered by exact SQLite aggregations across all user-owned scan records (`URLScanHistory`), real registered model evaluation metrics (`ml/model_metadata.json`), and interactive offline Chart.js visualizations ([app/static/js/dashboard.js](file:///c:/Users/bishw/OneDrive/Documents/PhishGuard%20Ai/app/static/js/dashboard.js)).

### Inspection & Preservation Summary
- Inspected `DEVELOPMENT_LOG.md`, `app/routes/main_routes.py`, `app/routes/api_routes.py`, `app/templates/dashboard.html`, and `ml/model_metadata.json`; ran baseline tests (`tests/test_scan_history.py`, `tests/test_auth.py`, `tests/test_database.py`: `16 passed in 22.08s`).
- Fixed prior 50-record average-score truncation in `dashboard()` so `total_scans`, `phishing_count`, `legitimate_count`, `high_risk_count`, `avg_risk_score`, `min/max_risk_score`, and `risk_distribution` now aggregate directly in SQL across ALL records belonging to `current_user.id`.
- Preserved strict per-user isolation (`URLScanHistory.user_id == current_user.id`) and honest missing-model behavior (never showing fabricated evaluation metrics when `MODEL_REGISTRY_PATH` is unavailable).

### Files Created
- `app/services/dashboard_analytics_service.py`: Exact SQL aggregation (`compute_user_scan_analytics` with continuous zero-filled `7D`/`14D`/`30D` UTC daily activity buckets, exact tier distribution, min/max/avg risk scores, and recent scans) plus `load_model_performance_summary()` reading real SHA-256 verified held-out/CV metrics from `ml/model_metadata.json`.
- `app/static/js/dashboard.js`: Renders interactive Chart.js Risk Distribution doughnut (`#chart-dashboard-risk-dist`), Daily Scan Activity stacked bar chart (`#chart-dashboard-daily-activity`) with live `7D`/`14D`/`30D` timeframe toggling, and Held-Out Model Operating Metrics comparison chart (`#chart-dashboard-model-metrics`), honoring `phishguard:theme-changed` and `prefers-reduced-motion`.
- `tests/test_dashboard_analytics.py`: Verifies authentication checks (`302`/`401`), exact analytics across `55` seeded scans (`> 50`) isolated from other users' records, continuous UTC day bucketing (`14D` vs `30D`), real `33,510`-row held-out evaluation metrics (`MCC = 0.995179`), and honest empty/missing-model handling.

### Files Modified
- `app/services/__init__.py`: Exported `compute_user_scan_analytics`, `load_model_performance_summary`, and `parse_analytics_window_days`.
- `app/routes/main_routes.py`: Updated `GET /dashboard` to render full analytics KPIs, Chart.js payloads, recent scan signals, and verified model performance metrics.
- `app/routes/api_routes.py`: Added `@login_required` `GET /api/dashboard/analytics` supporting `?days=7|14|30`.
- `app/templates/dashboard.html`: Built the 5-card KPI grid (Total, Phishing, Legitimate, High-Risk, Avg Risk), Risk Distribution chart card, Daily Scan Activity card with `7D`/`14D`/`30D` buttons, Model Performance Summary card with confusion matrix & operating metrics, and Recent Scans feed.
- `DEVELOPMENT_LOG.md` & `README.md`: Documented Day 20 analytics dashboard implementation and verification results.

### Tests & Verification Performed
- Executed `.\.venv\Scripts\python.exe -m pytest tests/test_dashboard_analytics.py tests/test_scan_history.py tests/test_auth.py tests/test_database.py -v` (`19 passed in 23.29s`).
- Executed full `.\.venv\Scripts\python.exe -m pytest -v` across the entire repository after final edits.

### Remaining Issues
- Multi-URL bulk scanning, CSV export from dashboard, and dedicated rate-limiting middleware remain scheduled for upcoming development days.
- Dashboard scope intentionally displays each authenticated user's own private SQLite scans (system-wide telemetry remains restricted to `role="admin"` via `/admin`).

### Next Implementation Requirements (Day 21)
- Await Day 21 authorization (e.g., bulk URL/CSV scanning, API rate limiting & HTTP security headers, or model management endpoints).

---

## Day 21 – Bulk CSV URL Scanner (2026-12-31)

### Status
Completed and verified. Implemented offline CSV bulk URL scanning (`GET/POST /bulk-scan` and `POST /api/bulk-scan`) with strict `.csv` validation, upload byte limits (`BULK_MAX_FILE_BYTES`, HTTP `413`), maximum row caps (`BULK_MAX_ROWS`), URL column validation, vectorized batch feature extraction & calibrated ML inference, individual risk scoring, summary statistics, optional authenticated history saving, and OWASP CWE-1236 formula-injection-safe `.csv` download.

### Inspection & Preservation Summary
- Inspected `DEVELOPMENT_LOG.md`, `config.py`, `app/__init__.py`, `app/ml/preprocessing.py` (verified native `Sequence[dict]` matrix batching in `FeaturePreprocessor.transform`), `app/services/prediction_service.py`, `app/templates/base.html`, and ran baseline checks (`18 passed in 15.92s`).
- Preserved offline-only guarantees (zero live URL fetching, honest HTTP `503` when no registered local model is installed) and existing CSRF/auth protections (`WTF_CSRF_ENABLED=True` tested explicitly on `/bulk-scan` and `/api/bulk-scan`).

### Files Created
- `app/services/bulk_scan_service.py`: Implemented `BulkScanValidationError`, `parse_and_validate_csv_upload` (extension, empty check, max bytes `413`, NUL-byte rejection, UTF-8 check, header & URL column resolution, max row cap), `BulkScanService.scan_csv` (offline row validation, vectorized batch feature extraction + `extract_raw_model_score` + Platt calibration, individual risk tiers, batch summary statistics, optional SQLite `bulk_csv` batch save), and `sanitize_csv_cell` / `build_sanitized_csv_export` (neutralizing `=`, `+`, `-`, `@`, `\t`, `\r` prefixes cleanly).
- `app/templates/bulk_scan.html` & `app/static/js/bulk_scan.js`: Obsidian Gold bulk CSV upload workspace with CSRF support, progressive JS `fetch` submission, loading banner, clear upload error feedback, summary KPI grid, row filter (`All`, `Phishing`, `Legitimate`, `Invalid URL`), XSS-safe `textContent` results table, and sanitized `.csv` Blob download.
- `tests/test_bulk_scanner.py`: 5 test suites covering page/JS loading, 8 invalid upload error paths (`400`/`413`), mixed legitimate/phishing/malformed/formula-injection batch scoring + `?download=1` `.csv` neutralization check, custom URL column + SQLite batch save + `503` untrained model check, and live CSRF validation (`WTF_CSRF_ENABLED=True`).

### Files Modified
- `config.py`: Added `BULK_MAX_FILE_BYTES` (`1 MB`), `BULK_MAX_ROWS` (`500`), and `MAX_CONTENT_LENGTH` (`2 MB`).
- `app/__init__.py`: Registered `@app.errorhandler(413)` for clean JSON/HTML oversized-payload responses.
- `app/services/__init__.py`: Exported `BulkScanService`, `BulkScanValidationError`, `parse_and_validate_csv_upload`, `build_sanitized_csv_export`, and `sanitize_csv_cell`.
- `app/routes/api_routes.py` & `app/routes/main_routes.py`: Added `POST /api/bulk-scan` (supporting JSON and `?download=1` `.csv` attachment with `X-Content-Type-Options: nosniff`) and `GET/POST /bulk-scan`.
- `app/templates/base.html` & `app/templates/dashboard.html`: Added `Bulk Scan` navbar and dashboard links.
- `DEVELOPMENT_LOG.md` & `README.md`: Updated documentation with Day 21 bulk scanner capabilities and test results.

### Tests & Verification Performed
- Executed `.\.venv\Scripts\python.exe -m pytest tests/test_bulk_scanner.py tests/test_app.py tests/test_dashboard_analytics.py -v` and full `.\.venv\Scripts\python.exe -m pytest -v` across all project test suites after final edits.

### Remaining Issues
- API rate limiting, HTTP security headers (CSP / `X-Frame-Options`), Docker deployment packaging, and final model management / security testing remain for upcoming days.
- Large batches (>500 rows) intentionally require splitting to protect synchronous request latency without an external worker queue.

### Next Implementation Requirements (Day 22)
- Await Day 22 authorization (e.g., API rate limiting & security headers hardening, model management dashboard, or Docker deployment setup).
