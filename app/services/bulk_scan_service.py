"""Offline CSV bulk URL scanning, validation, batch ML inference & safe export."""

from __future__ import annotations

import csv
import io
import json
import re
from typing import Any

from werkzeug.datastructures import FileStorage

from app.ml.feature_extractor import LexicalFeatureExtractor
from app.ml.model_loader import LocalModelLoader, ModelNotTrainedError
from app.ml.preprocessing import FeaturePreprocessor
from app.models import URLScanHistory, db
from app.services.rule_engine import RuleBasedPhishingEngine
from app.services.scan_history_service import extract_important_signals_from_payload
from app.services.url_validator import URLValidationResult, URLValidationService

URL_COLUMN_ALIASES: tuple[str, ...] = ("url", "urls", "submitted_url", "target_url", "link")
DANGEROUS_CSV_PREFIX_RE = re.compile(r"^[ \t\r\n]*[=+\-@]|^[\t\r]")

EXPORT_COLUMNS: tuple[str, ...] = (
    "row_number",
    "submitted_url",
    "normalized_url",
    "domain",
    "status",
    "model_decision",
    "risk_tier",
    "risk_score",
    "calibrated_probability",
    "decision_threshold",
    "triggered_rules_count",
    "important_signals",
    "model_version",
    "error_message",
)


class BulkScanValidationError(ValueError):
    """Raised when an uploaded CSV fails file, encoding, schema, size, or row limits."""

    def __init__(self, error_code: str, message: str, http_status: int = 400) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.http_status = http_status


def sanitize_csv_cell(value: Any, *, neutralize_formulas: bool = True) -> str:
    """Safely format a CSV export cell and prevent CWE-1236 formula injection.

    Any text beginning with '=', '+', '-', '@', '\\t', or '\\r' (including after leading
    whitespace) is prefixed with a single quote so spreadsheet applications treat it
    strictly as literal text.
    """
    if value is None:
        return ""
    text = str(value).replace("\x00", "").replace("\r", " ").replace("\n", " ")
    if neutralize_formulas and DANGEROUS_CSV_PREFIX_RE.match(text):
        return "'" + text
    return text


def build_sanitized_csv_export(results: list[dict[str, Any]]) -> str:
    """Serialize bulk scan rows into a formula-injection-safe CSV string."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(EXPORT_COLUMNS)

    for row in results:
        signals_joined = "; ".join(row.get("important_signals") or [])
        prob = row.get("calibrated_probability")
        risk = row.get("risk_score")
        thresh = row.get("decision_threshold")

        writer.writerow(
            [
                row.get("row_number", ""),
                sanitize_csv_cell(row.get("submitted_url"), neutralize_formulas=True),
                sanitize_csv_cell(row.get("normalized_url"), neutralize_formulas=True),
                sanitize_csv_cell(row.get("domain"), neutralize_formulas=True),
                sanitize_csv_cell(row.get("status"), neutralize_formulas=True),
                sanitize_csv_cell(row.get("model_decision"), neutralize_formulas=True),
                sanitize_csv_cell(row.get("risk_tier"), neutralize_formulas=True),
                f"{float(risk):.2f}" if risk is not None else "",
                f"{float(prob):.6f}" if prob is not None else "",
                f"{float(thresh):.4f}" if thresh is not None else "",
                row.get("triggered_rules_count", 0) if row.get("status") == "completed" else "",
                sanitize_csv_cell(signals_joined, neutralize_formulas=True),
                sanitize_csv_cell(row.get("model_version"), neutralize_formulas=True),
                sanitize_csv_cell(row.get("error_message"), neutralize_formulas=True),
            ]
        )
    return buf.getvalue()


def _resolve_url_column(
    fieldnames: list[str] | None, preferred_column: str | None = None
) -> str:
    """Locate the URL column name cleanly (case-insensitive) or raise clear error."""
    if not fieldnames:
        raise BulkScanValidationError(
            "MISSING_HEADERS",
            "CSV file is missing a header row.",
            http_status=400,
        )

    cleaned_headers = [str(h).strip() for h in fieldnames if h is not None and str(h).strip()]
    if not cleaned_headers:
        raise BulkScanValidationError(
            "EMPTY_HEADERS",
            "CSV header row contains no valid column names.",
            http_status=400,
        )

    lower_to_actual: dict[str, str] = {}
    for raw_h in fieldnames:
        if raw_h is None:
            continue
        stripped = str(raw_h).strip()
        if stripped and stripped.lower() not in lower_to_actual:
            lower_to_actual[stripped.lower()] = raw_h

    if preferred_column and preferred_column.strip():
        pref_key = preferred_column.strip().lower()
        if pref_key not in lower_to_actual:
            raise BulkScanValidationError(
                "MISSING_URL_COLUMN",
                f"Requested URL column '{preferred_column.strip()}' was not found. "
                f"Detected columns: {', '.join(cleaned_headers)}.",
                http_status=400,
            )
        return lower_to_actual[pref_key]

    for alias in URL_COLUMN_ALIASES:
        if alias in lower_to_actual:
            return lower_to_actual[alias]

    raise BulkScanValidationError(
        "MISSING_URL_COLUMN",
        f"CSV must contain a 'url' column (found columns: {', '.join(cleaned_headers)}).",
        http_status=400,
    )


def parse_and_validate_csv_upload(
    file_storage: FileStorage | None,
    *,
    max_bytes: int = 1 * 1024 * 1024,
    max_rows: int = 500,
    preferred_url_column: str | None = None,
) -> dict[str, Any]:
    """Validate uploaded CSV file extension, size, encoding, headers, URL column & row limit."""
    if file_storage is None or not (file_storage.filename or "").strip():
        raise BulkScanValidationError(
            "NO_FILE",
            "Please select a .csv file to upload.",
            http_status=400,
        )

    filename = str(file_storage.filename).strip()
    if not filename.lower().endswith(".csv"):
        raise BulkScanValidationError(
            "INVALID_FILE_TYPE",
            "Only .csv files are accepted for bulk URL scanning.",
            http_status=400,
        )

    stream = file_storage.stream
    try:
        stream.seek(0)
    except Exception:
        pass

    raw_bytes = stream.read(max_bytes + 1)
    if len(raw_bytes) == 0:
        raise BulkScanValidationError(
            "EMPTY_FILE",
            "Uploaded CSV file is empty.",
            http_status=400,
        )

    if len(raw_bytes) > max_bytes:
        max_kb = max(1, max_bytes // 1024)
        raise BulkScanValidationError(
            "FILE_TOO_LARGE",
            f"Uploaded CSV exceeds maximum size limit of {max_kb} KB.",
            http_status=413,
        )

    if b"\x00" in raw_bytes:
        raise BulkScanValidationError(
            "BINARY_FILE_REJECTED",
            "Uploaded file contains binary null bytes and is not a valid text CSV.",
            http_status=400,
        )

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise BulkScanValidationError(
            "INVALID_ENCODING",
            "CSV file must be UTF-8 encoded plain text.",
            http_status=400,
        ) from exc

    if not text.strip():
        raise BulkScanValidationError(
            "EMPTY_FILE",
            "Uploaded CSV contains no readable data.",
            http_status=400,
        )

    reader = csv.DictReader(io.StringIO(text))
    url_col = _resolve_url_column(reader.fieldnames, preferred_column=preferred_url_column)

    rows: list[tuple[int, str]] = []
    for idx, record in enumerate(reader, start=1):
        # Skip completely blank lines safely
        if not record or all((v is None or str(v).strip() == "") for v in record.values()):
            continue
        if len(rows) >= max_rows:
            raise BulkScanValidationError(
                "ROW_LIMIT_EXCEEDED",
                f"CSV exceeds maximum allowed limit of {max_rows} URL rows.",
                http_status=400,
            )
        cell_val = record.get(url_col)
        rows.append((idx, "" if cell_val is None else str(cell_val).strip()))

    if not rows:
        raise BulkScanValidationError(
            "NO_URL_ROWS",
            "CSV contains valid headers but zero URL rows to scan.",
            http_status=400,
        )

    return {
        "filename": filename,
        "file_bytes": len(raw_bytes),
        "url_column": url_col,
        "rows": rows,
    }


class BulkScanService:
    """Executes offline CSV validation, vectorized batch feature extraction, and batch ML scoring."""

    def __init__(
        self,
        model_loader: LocalModelLoader,
        feature_extractor: LexicalFeatureExtractor | None = None,
        rule_engine: RuleBasedPhishingEngine | None = None,
        url_validator: URLValidationService | None = None,
    ) -> None:
        self.model_loader = model_loader
        self.feature_extractor = feature_extractor or LexicalFeatureExtractor()
        self.rule_engine = rule_engine or RuleBasedPhishingEngine(
            feature_extractor=self.feature_extractor
        )
        self.url_validator = url_validator or URLValidationService()

    def scan_csv(
        self,
        file_storage: FileStorage | None,
        *,
        threshold_mode: str = "balanced",
        max_bytes: int = 1 * 1024 * 1024,
        max_rows: int = 500,
        preferred_url_column: str | None = None,
        save_to_history: bool = False,
        user_id: int | None = None,
    ) -> dict[str, Any]:
        """Validate uploaded CSV and run vectorized offline batch ML prediction.

        Never visits submitted URLs and never fabricates fallback scores when a model is absent.
        """
        if threshold_mode not in {"balanced", "high_recall"}:
            raise BulkScanValidationError(
                "INVALID_THRESHOLD_MODE",
                "threshold_mode must be 'balanced' or 'high_recall'.",
                http_status=400,
            )

        parsed = parse_and_validate_csv_upload(
            file_storage,
            max_bytes=max_bytes,
            max_rows=max_rows,
            preferred_url_column=preferred_url_column,
        )

        status = self.model_loader.get_status()
        if not status["available"]:
            raise ModelNotTrainedError(status["message"])

        loaded = self.model_loader.load_active_model()
        registry_entry = loaded["registry_entry"]
        bundle = loaded["bundle"]

        # Step 1: Offline URL syntax validation for every row
        validations: list[tuple[int, str, URLValidationResult]] = []
        valid_indices: list[int] = []
        for list_idx, (row_num, raw_url) in enumerate(parsed["rows"]):
            val_res = self.url_validator.validate(raw_url)
            validations.append((row_num, raw_url, val_res))
            if val_res.is_valid:
                valid_indices.append(list_idx)

        # Step 2: True batch feature extraction & vectorized ML scoring across all valid URLs
        valid_predictions: dict[int, dict[str, Any]] = {}
        train_cfg = registry_entry.get("training_configuration", {})
        tau = float(
            train_cfg.get("security_high_recall_threshold", 0.22)
            if threshold_mode == "high_recall"
            else train_cfg.get("default_threshold_balanced_mcc", 0.39)
        )

        if valid_indices:
            batch_feature_dicts = [
                self.feature_extractor.extract(validations[idx][2].raw_url)
                for idx in valid_indices
            ]

            preprocessor: FeaturePreprocessor = bundle["preprocessor"]
            expected_features = list(bundle["feature_names"])
            if not preprocessor.validate_schema(
                list(batch_feature_dicts[0].keys()), expected_features
            ):
                raise ModelNotTrainedError(
                    "Extracted feature schema ordering does not match the registered local model."
                )

            from ml.calibration import extract_raw_model_score, format_prediction_outputs

            X_proc_batch = preprocessor.transform(batch_feature_dicts)
            raw_margins, uncal_scores = extract_raw_model_score(
                bundle["estimator"], X_proc_batch
            )
            calibrator = bundle.get("calibrator")
            if calibrator is not None:
                cal_probs = calibrator.predict_calibrated_probability(uncal_scores)
                cal_method = str(calibrator.method)
            else:
                cal_probs = uncal_scores
                cal_method = "uncalibrated"

            for pos, orig_idx in enumerate(valid_indices):
                val_res = validations[orig_idx][2]
                feats = batch_feature_dicts[pos]
                pred_dict = format_prediction_outputs(
                    raw_model_score=float(raw_margins[pos]),
                    uncalibrated_score=float(uncal_scores[pos]),
                    calibrated_probability=float(cal_probs[pos]),
                    decision_threshold=tau,
                )
                rule_dict = self.rule_engine.evaluate(
                    url=val_res.raw_url, features=feats
                ).to_dict()
                sig_items = extract_important_signals_from_payload(
                    rule_assessment=rule_dict,
                    validation=val_res.to_dict(),
                    limit=3,
                )
                valid_predictions[orig_idx] = {
                    "prediction": pred_dict,
                    "rule_assessment": rule_dict,
                    "important_signals": sig_items,
                    "calibration_method": cal_method,
                }

        # Step 3: Assemble ordered per-row results & optional DB batch insert
        results: list[dict[str, Any]] = []
        history_objects: list[URLScanHistory] = []
        phishing_count = 0
        legitimate_count = 0
        high_risk_count = 0
        tier_counts = {"LOW": 0, "MODERATE": 0, "HIGH": 0, "CRITICAL": 0}
        risk_scores: list[float] = []

        for list_idx, (row_num, raw_url, val_res) in enumerate(validations):
            if not val_res.is_valid:
                results.append(
                    {
                        "row_number": row_num,
                        "submitted_url": raw_url,
                        "normalized_url": "",
                        "domain": "",
                        "status": "invalid_url",
                        "model_decision": None,
                        "risk_tier": "INVALID",
                        "risk_score": None,
                        "raw_model_score": None,
                        "calibrated_probability": None,
                        "decision_threshold": None,
                        "triggered_rules_count": 0,
                        "important_signals": [],
                        "model_version": registry_entry["model_version"],
                        "error_code": val_res.error_code,
                        "error_message": val_res.error_message,
                    }
                )
                continue

            item_bundle = valid_predictions[list_idx]
            pred = item_bundle["prediction"]
            rules = item_bundle["rule_assessment"]
            sig_items = item_bundle["important_signals"]
            sig_labels = [s["label"] for s in sig_items]

            decision = pred["model_decision"]
            tier = pred["risk_tier"]
            risk = float(pred["application_risk_score"])
            risk_scores.append(risk)

            if decision == "phishing":
                phishing_count += 1
            else:
                legitimate_count += 1
            if tier in {"HIGH", "CRITICAL"}:
                high_risk_count += 1
            if tier in tier_counts:
                tier_counts[tier] += 1

            results.append(
                {
                    "row_number": row_num,
                    "submitted_url": val_res.raw_url,
                    "normalized_url": val_res.normalized_url,
                    "domain": val_res.domain,
                    "status": "completed",
                    "model_decision": decision,
                    "risk_tier": tier,
                    "risk_score": risk,
                    "raw_model_score": pred["raw_model_score"],
                    "calibrated_probability": pred["calibrated_probability"],
                    "decision_threshold": pred["decision_threshold"],
                    "triggered_rules_count": int(rules.get("triggered_count") or 0),
                    "important_signals": sig_labels,
                    "model_version": registry_entry["model_version"],
                    "error_code": None,
                    "error_message": "",
                }
            )

            if save_to_history and user_id is not None:
                history_objects.append(
                    URLScanHistory(
                        user_id=user_id,
                        submitted_url=val_res.raw_url,
                        normalized_url=val_res.normalized_url,
                        domain=(val_res.domain or "")[:255] or None,
                        scan_status="completed",
                        model_decision=decision,
                        raw_model_score=pred["raw_model_score"],
                        calibrated_probability=pred["calibrated_probability"],
                        risk_score=risk,
                        risk_level=tier,
                        model_name=registry_entry["model_name"][:120],
                        model_version=registry_entry["model_version"][:64],
                        feature_schema_version=bundle["feature_schema_version"][:64],
                        explanation_json=json.dumps(
                            {
                                "rule_assessment": rules,
                                "threshold_mode": threshold_mode,
                                "decision_threshold": pred["decision_threshold"],
                                "uncalibrated_model_score_0_1": pred["uncalibrated_model_score_0_1"],
                                "validation": val_res.to_dict(),
                                "important_detection_signals": sig_items,
                                "model_metadata": {
                                    "model_name": registry_entry["model_name"],
                                    "model_version": registry_entry["model_version"],
                                    "feature_schema_version": bundle["feature_schema_version"],
                                    "threshold_mode": threshold_mode,
                                },
                            }
                        ),
                        source="bulk_csv",
                    )
                )

        saved_count = 0
        if history_objects:
            try:
                db.session.add_all(history_objects)
                db.session.commit()
                saved_count = len(history_objects)
            except Exception:
                db.session.rollback()

        valid_total = len(valid_indices)
        invalid_total = len(validations) - valid_total
        avg_risk = round(sum(risk_scores) / len(risk_scores), 2) if risk_scores else 0.0
        max_risk = round(max(risk_scores), 2) if risk_scores else 0.0

        summary = {
            "filename": parsed["filename"],
            "file_bytes": parsed["file_bytes"],
            "url_column": parsed["url_column"],
            "total_rows": len(validations),
            "valid_urls": valid_total,
            "invalid_urls": invalid_total,
            "phishing_count": phishing_count,
            "legitimate_count": legitimate_count,
            "phishing_rate_pct": round((phishing_count / valid_total) * 100.0, 2)
            if valid_total
            else 0.0,
            "high_risk_count": high_risk_count,
            "risk_tier_counts": tier_counts,
            "avg_risk_score": avg_risk,
            "max_risk_score": max_risk,
            "threshold_mode": threshold_mode,
            "decision_threshold": round(tau, 4),
            "model_version": registry_entry["model_version"],
            "feature_schema_version": bundle["feature_schema_version"],
            "saved_to_history_count": saved_count,
        }

        return {
            "status": "ok",
            "offline_mode": True,
            "summary": summary,
            "results": results,
            "csv_export": build_sanitized_csv_export(results),
        }
