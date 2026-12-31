"""Comprehensive tests for Day 21 CSV Bulk URL Scanner, validation & CSV injection defense."""

from __future__ import annotations

import csv
import io
import re

import pytest

from app import create_app
from app.models import URLScanHistory, User, db
from app.services.bulk_scan_service import sanitize_csv_cell
from config import BASE_DIR


def _make_csv_file(content: str | bytes, filename: str = "urls.csv"):
    raw = content.encode("utf-8") if isinstance(content, str) else content
    return (io.BytesIO(raw), filename)


def _extract_meta_csrf(html: str) -> str:
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert match is not None
    return match.group(1)


@pytest.fixture()
def bulk_app():
    app = create_app("testing")
    app.config["MODEL_REGISTRY_PATH"] = BASE_DIR / "ml" / "model_metadata.json"
    return app


@pytest.fixture()
def bulk_client(bulk_app):
    return bulk_app.test_client()


def test_bulk_scan_page_and_static_js_load(bulk_client):
    """GET /bulk-scan and /static/js/bulk_scan.js render cleanly offline."""
    resp = bulk_client.get("/bulk-scan")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "Bulk CSV URL Scanner" in html
    assert 'id="bulk-scan-form"' in html
    assert 'id="bulk-file-input"' in html

    js_resp = bulk_client.get("/static/js/bulk_scan.js")
    assert js_resp.status_code == 200
    assert "renderBulkPayload" in js_resp.get_data(as_text=True)


def test_invalid_file_uploads_rejected_cleanly(bulk_app, bulk_client):
    """Missing, wrong-extension, empty, binary, oversized, missing-column & excess-row CSVs fail cleanly."""
    # 1. Missing file
    assert bulk_client.post("/api/bulk-scan", data={}).get_json()["error_code"] == "NO_FILE"

    # 2. Invalid extension
    bad_ext = bulk_client.post("/api/bulk-scan", data={"file": _make_csv_file("url\nhttps://example.org", "bad.txt")})
    assert bad_ext.status_code == 400
    assert bad_ext.get_json()["error_code"] == "INVALID_FILE_TYPE"

    # 3. Empty file
    empty = bulk_client.post("/api/bulk-scan", data={"file": _make_csv_file(b"", "empty.csv")})
    assert empty.status_code == 400
    assert empty.get_json()["error_code"] == "EMPTY_FILE"

    # 4. Binary null bytes inside .csv
    binary = bulk_client.post("/api/bulk-scan", data={"file": _make_csv_file(b"url\n\x00\x01\x02", "bin.csv")})
    assert binary.status_code == 400
    assert binary.get_json()["error_code"] == "BINARY_FILE_REJECTED"

    # 5. Non-UTF-8 encoding
    bad_enc = bulk_client.post("/api/bulk-scan", data={"file": _make_csv_file(b"\xff\xfe\xfd\x80", "enc.csv")})
    assert bad_enc.status_code == 400
    assert bad_enc.get_json()["error_code"] == "INVALID_ENCODING"

    # 6. Missing URL column
    no_col = bulk_client.post("/api/bulk-scan", data={"file": _make_csv_file("domain,label\nexample.org,0\n")})
    assert no_col.status_code == 400
    assert no_col.get_json()["error_code"] == "MISSING_URL_COLUMN"

    # 7. Header-only CSV (zero rows)
    no_rows = bulk_client.post("/api/bulk-scan", data={"file": _make_csv_file("url\n")})
    assert no_rows.status_code == 400
    assert no_rows.get_json()["error_code"] == "NO_URL_ROWS"

    # 8. Upload byte limit & row limit enforcement
    bulk_app.config["BULK_MAX_FILE_BYTES"] = 80
    too_big = bulk_client.post(
        "/api/bulk-scan",
        data={"file": _make_csv_file("url\n" + "https://example.org/a/very/long/path\n" * 4)},
    )
    assert too_big.status_code == 413
    assert too_big.get_json()["error_code"] == "FILE_TOO_LARGE"

    bulk_app.config["BULK_MAX_FILE_BYTES"] = 1024 * 1024
    bulk_app.config["BULK_MAX_ROWS"] = 2
    too_many_rows = bulk_client.post(
        "/api/bulk-scan",
        data={"file": _make_csv_file("url\nhttps://a.org\nhttps://b.org\nhttps://c.org\n")},
    )
    assert too_many_rows.status_code == 400
    assert too_many_rows.get_json()["error_code"] == "ROW_LIMIT_EXCEEDED"


def test_mixed_dataset_batch_scan_summary_and_csv_injection_neutralization(bulk_client):
    """Processes legitimate, suspicious, malformed, and CSV-injection payloads safely in batch."""
    csv_body = "\n".join(
        [
            "url,note",
            "https://www.wikipedia.org,benign",
            "http://paypal-verify-login.tk/secure/confirm?next=http://evil.tk,phish",
            "ftp://invalid.example.org/file,bad_scheme",
            '"=cmd|\' /C calc\'!A0",formula_eq',
            "+1+1,formula_plus",
            "@SUM(A1:A2),formula_at",
            "-2+3,formula_minus",
            '"\t=HYPERLINK(""http://evil.example"",""click"")",formula_tab',
        ]
    )

    resp = bulk_client.post(
        "/api/bulk-scan",
        data={"file": _make_csv_file(csv_body, "mixed_test.csv"), "threshold_mode": "balanced"},
    )
    assert resp.status_code == 200
    payload = resp.get_json()

    assert payload["offline_mode"] is True
    summary = payload["summary"]
    assert summary["total_rows"] == 8
    assert summary["valid_urls"] == 2
    assert summary["invalid_urls"] == 6
    assert summary["phishing_count"] == 1
    assert summary["legitimate_count"] == 1
    assert summary["high_risk_count"] == 1
    assert summary["phishing_rate_pct"] == 50.0
    assert summary["model_version"] == "1.0.0-xgb-platt"
    assert summary["avg_risk_score"] > 40.0
    assert summary["max_risk_score"] == 100.0

    rows = payload["results"]
    assert rows[0]["model_decision"] == "legitimate"
    assert rows[0]["risk_tier"] == "LOW"
    assert rows[1]["model_decision"] == "phishing"
    assert rows[1]["risk_tier"] == "CRITICAL"
    assert rows[1]["triggered_rules_count"] >= 2
    assert rows[2]["status"] == "invalid_url"
    assert rows[2]["risk_tier"] == "INVALID"

    # Downloadable CSV attachment endpoint & CWE-1236 formula injection neutralization
    dl_resp = bulk_client.post(
        "/api/bulk-scan?download=1",
        data={"file": _make_csv_file(csv_body, "mixed_test.csv"), "threshold_mode": "high_recall"},
    )
    assert dl_resp.status_code == 200
    assert "text/csv" in dl_resp.content_type
    assert "phishguard_bulk_results.csv" in dl_resp.headers["Content-Disposition"]
    assert dl_resp.headers["X-Content-Type-Options"] == "nosniff"

    csv_text = dl_resp.get_data(as_text=True)
    parsed_rows = list(csv.DictReader(io.StringIO(csv_text)))
    assert len(parsed_rows) == 8
    assert parsed_rows[3]["submitted_url"].startswith("'=")
    assert parsed_rows[4]["submitted_url"].startswith("'+")
    assert parsed_rows[5]["submitted_url"].startswith("'@")
    assert parsed_rows[6]["submitted_url"].startswith("'-")
    assert parsed_rows[7]["submitted_url"].startswith("'=")
    assert sanitize_csv_cell("  =2+2") == "'  =2+2"
    assert sanitize_csv_cell("\t=1+1") == "'\t=1+1"


def test_bulk_scan_custom_column_optional_history_save_and_missing_model(bulk_app, bulk_client):
    """Supports custom URL column override, authenticated history saving, and honest 503 if untrained."""
    with bulk_app.app_context():
        user = User(username="bulk_analyst", email="bulk@example.org", role="analyst")
        user.set_password("BulkPass1!")
        db.session.add(user)
        db.session.commit()
        uid = user.id

    bulk_client.post("/auth/login", data={"identifier": "bulk_analyst", "password": "BulkPass1!"})
    custom_csv = "id,destination_link\n1,https://www.wikipedia.org\n2,http://paypal-verify-login.tk/login\n"

    resp = bulk_client.post(
        "/api/bulk-scan",
        data={
            "file": _make_csv_file(custom_csv, "custom.csv"),
            "url_column": "destination_link",
            "save_to_history": "1",
        },
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["summary"]["url_column"] == "destination_link"
    assert data["summary"]["saved_to_history_count"] == 2

    with bulk_app.app_context():
        saved = URLScanHistory.query.filter_by(user_id=uid, source="bulk_csv").all()
        assert len(saved) == 2

    # Missing model must return honest HTTP 503 without fake scores
    untrained_app = create_app("testing")
    untrained_client = untrained_app.test_client()
    r503 = untrained_client.post(
        "/api/bulk-scan",
        data={"file": _make_csv_file("url\nhttps://www.wikipedia.org\n")},
    )
    assert r503.status_code == 503
    assert r503.get_json()["status"] == "model_unavailable"


def test_bulk_scan_web_csrf_enforcement():
    """Verify web POST /bulk-scan and /api/bulk-scan reject missing CSRF when WTF_CSRF_ENABLED=True."""
    app = create_app("testing")
    app.config["WTF_CSRF_ENABLED"] = True
    app.config["MODEL_REGISTRY_PATH"] = BASE_DIR / "ml" / "model_metadata.json"
    client = app.test_client()

    # Missing CSRF rejected
    assert client.post("/bulk-scan", data={"file": _make_csv_file("url\nhttps://www.wikipedia.org\n")}).status_code == 400
    assert client.post("/api/bulk-scan", data={"file": _make_csv_file("url\nhttps://www.wikipedia.org\n")}).status_code == 400

    # Valid CSRF token from /bulk-scan succeeds
    token = _extract_meta_csrf(client.get("/bulk-scan").get_data(as_text=True))
    ok = client.post(
        "/bulk-scan",
        data={
            "csrf_token": token,
            "file": _make_csv_file("url\nhttps://www.wikipedia.org\n"),
        },
    )
    assert ok.status_code == 200
    assert "Batch Summary" in ok.get_data(as_text=True)
