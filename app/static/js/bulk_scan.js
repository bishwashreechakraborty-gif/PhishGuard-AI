/**
 * PHISHGUARD AI - Day 21 Bulk CSV Scanner UI
 * Executes offline batch prediction via POST /api/bulk-scan and provides sanitized CSV download.
 */

(function () {
    let latestCsvExport = "";
    let latestFilename = "phishguard_bulk_results.csv";
    let allRows = [];

    function tierBadgeClass(tier) {
        switch (String(tier || "").toUpperCase()) {
            case "CRITICAL":
                return "pg-status-danger";
            case "HIGH":
            case "INVALID":
                return "pg-status-warn";
            case "MODERATE":
                return "pg-status-pending";
            default:
                return "pg-status-ok";
        }
    }

    function clearElement(node) {
        while (node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function renderRowsTable(rows, filterMode) {
        const tbody = document.getElementById("bulk-results-tbody");
        if (!tbody) return;
        clearElement(tbody);

        const filtered = rows.filter(function (row) {
            if (filterMode === "phishing") {
                return row.status === "completed" && row.model_decision === "phishing";
            }
            if (filterMode === "legitimate") {
                return row.status === "completed" && row.model_decision === "legitimate";
            }
            if (filterMode === "invalid_url") {
                return row.status !== "completed";
            }
            return true;
        });

        if (!filtered.length) {
            const tr = document.createElement("tr");
            const td = document.createElement("td");
            td.colSpan = 8;
            td.className = "small pg-muted text-center py-3";
            td.textContent = "No rows match the selected filter.";
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }

        filtered.forEach(function (item) {
            const tr = document.createElement("tr");

            const tdRow = document.createElement("td");
            const codeRow = document.createElement("code");
            codeRow.textContent = "#" + String(item.row_number);
            tdRow.appendChild(codeRow);

            const tdUrl = document.createElement("td");
            tdUrl.className = "pg-url-break";
            tdUrl.style.maxWidth = "260px";
            tdUrl.textContent = String(item.submitted_url || "");

            const tdDom = document.createElement("td");
            tdDom.className = "small pg-muted";
            tdDom.textContent = item.domain ? String(item.domain) : "n/a";

            const tdDec = document.createElement("td");
            const decPill = document.createElement("span");
            if (item.status === "completed") {
                decPill.className =
                    "pg-status-pill " +
                    (item.model_decision === "phishing" ? "pg-status-danger" : "pg-status-ok");
                decPill.textContent = String(item.model_decision || "unknown").toUpperCase();
            } else {
                decPill.className = "pg-status-pill pg-status-warn";
                decPill.textContent = "INVALID URL";
            }
            tdDec.appendChild(decPill);

            const tdTier = document.createElement("td");
            const tierPill = document.createElement("span");
            tierPill.className = "pg-status-pill " + tierBadgeClass(item.risk_tier);
            tierPill.textContent = String(item.risk_tier || "INVALID").toUpperCase();
            tdTier.appendChild(tierPill);

            const tdRisk = document.createElement("td");
            tdRisk.className = "text-end fw-semibold";
            tdRisk.textContent =
                item.risk_score !== null && item.risk_score !== undefined
                    ? Number(item.risk_score).toFixed(2)
                    : "\u2014";

            const tdProb = document.createElement("td");
            tdProb.className = "text-end small pg-muted";
            tdProb.textContent =
                item.calibrated_probability !== null && item.calibrated_probability !== undefined
                    ? (Number(item.calibrated_probability) * 100).toFixed(2) + "%"
                    : "\u2014";

            const tdNote = document.createElement("td");
            tdNote.className = "small pg-muted";
            tdNote.style.maxWidth = "250px";
            if (item.status !== "completed") {
                tdNote.textContent = String(item.error_message || "Invalid URL syntax.");
            } else if (Array.isArray(item.important_signals) && item.important_signals.length) {
                tdNote.textContent = item.important_signals.join(", ");
            } else {
                tdNote.textContent = "No elevated heuristic cues";
            }

            tr.appendChild(tdRow);
            tr.appendChild(tdUrl);
            tr.appendChild(tdDom);
            tr.appendChild(tdDec);
            tr.appendChild(tdTier);
            tr.appendChild(tdRisk);
            tr.appendChild(tdProb);
            tr.appendChild(tdNote);
            tbody.appendChild(tr);
        });
    }

    function renderBulkPayload(payload) {
        const section = document.getElementById("bulk-results-section");
        if (!section) return;

        const sum = payload.summary || {};
        allRows = Array.isArray(payload.results) ? payload.results : [];
        latestCsvExport = String(payload.csv_export || "");
        latestFilename = sum.filename
            ? "results_" + String(sum.filename).replace(/[^A-Za-z0-9._-]/g, "_")
            : "phishguard_bulk_results.csv";

        const setText = function (id, val) {
            const el = document.getElementById(id);
            if (el) el.textContent = val;
        };

        setText("bulk-filename-label", String(sum.filename || "uploaded.csv"));
        setText("bulk-stat-total", String(sum.total_rows || 0));
        setText(
            "bulk-stat-validity",
            String(sum.valid_urls || 0) + " valid \u00b7 " + String(sum.invalid_urls || 0) + " invalid"
        );
        setText("bulk-stat-phishing", String(sum.phishing_count || 0));
        setText(
            "bulk-stat-phish-rate",
            Number(sum.phishing_rate_pct || 0).toFixed(1) + "% of valid"
        );
        setText("bulk-stat-legit", String(sum.legitimate_count || 0));
        setText("bulk-stat-high", String(sum.high_risk_count || 0));
        setText("bulk-stat-avg", Number(sum.avg_risk_score || 0).toFixed(1));
        setText(
            "bulk-stat-max",
            "Max: " + Number(sum.max_risk_score || 0).toFixed(1) + " / 100"
        );

        const filterSelect = document.getElementById("bulk-row-filter");
        const mode = filterSelect ? filterSelect.value : "all";
        renderRowsTable(allRows, mode);
        section.classList.remove("d-none");
    }

    document.addEventListener("DOMContentLoaded", function () {
        const initNode = document.getElementById("bulk-initial-data");
        if (initNode) {
            try {
                const initPayload = JSON.parse(initNode.textContent || "{}");
                allRows = Array.isArray(initPayload.results) ? initPayload.results : [];
                latestCsvExport = String(initPayload.csv_export || "");
            } catch (_err) {
                // ignore malformed initial block
            }
        }

        const form = document.getElementById("bulk-scan-form");
        const fileInput = document.getElementById("bulk-file-input");
        const thresholdSelect = document.getElementById("bulk-threshold-select");
        const urlColInput = document.getElementById("bulk-url-column");
        const saveCheckbox = document.getElementById("bulk-save-history");
        const submitBtn = document.getElementById("bulk-submit-btn");
        const spinner = document.getElementById("bulk-spinner");
        const btnText = document.getElementById("bulk-btn-text");
        const loadingBanner = document.getElementById("bulk-loading-banner");
        const errorAlert = document.getElementById("bulk-error-alert");
        const filterSelect = document.getElementById("bulk-row-filter");
        const downloadBtn = document.getElementById("bulk-download-btn");

        if (filterSelect) {
            filterSelect.addEventListener("change", function () {
                renderRowsTable(allRows, filterSelect.value);
            });
        }

        if (downloadBtn) {
            downloadBtn.addEventListener("click", function () {
                if (!latestCsvExport) return;
                const blob = new Blob([latestCsvExport], {
                    type: "text/csv;charset=utf-8",
                });
                const url = URL.createObjectURL(blob);
                const anchor = document.createElement("a");
                anchor.href = url;
                anchor.download = latestFilename;
                document.body.appendChild(anchor);
                anchor.click();
                document.body.removeChild(anchor);
                URL.revokeObjectURL(url);
            });
        }

        if (form && fileInput && submitBtn) {
            form.addEventListener("submit", async function (event) {
                event.preventDefault();
                if (errorAlert) {
                    errorAlert.classList.add("d-none");
                    errorAlert.textContent = "";
                }

                if (!fileInput.files || !fileInput.files.length) {
                    if (errorAlert) {
                        errorAlert.textContent = "Please choose a .csv file before running a batch scan.";
                        errorAlert.classList.remove("d-none");
                    }
                    return;
                }

                const formData = new FormData();
                formData.append("file", fileInput.files[0]);
                if (thresholdSelect) {
                    formData.append("threshold_mode", thresholdSelect.value);
                }
                if (urlColInput && urlColInput.value.trim()) {
                    formData.append("url_column", urlColInput.value.trim());
                }
                if (saveCheckbox && saveCheckbox.checked) {
                    formData.append("save_to_history", "1");
                }

                const headers = {};
                const csrfMeta = document.querySelector('meta[name="csrf-token"]');
                if (csrfMeta && csrfMeta.getAttribute("content")) {
                    headers["X-CSRFToken"] = csrfMeta.getAttribute("content");
                }

                submitBtn.disabled = true;
                if (spinner) spinner.classList.remove("d-none");
                if (btnText) btnText.textContent = "Scanning...";
                if (loadingBanner) loadingBanner.classList.remove("d-none");

                try {
                    const resp = await fetch("/api/bulk-scan", {
                        method: "POST",
                        headers: headers,
                        body: formData,
                    });
                    const payload = await resp.json();
                    if (!resp.ok) {
                        if (errorAlert) {
                            errorAlert.textContent = payload.message || "Bulk CSV scan failed.";
                            errorAlert.classList.remove("d-none");
                        }
                        return;
                    }
                    renderBulkPayload(payload);
                } catch (_err) {
                    if (errorAlert) {
                        errorAlert.textContent = "Unable to reach the local /api/bulk-scan endpoint.";
                        errorAlert.classList.remove("d-none");
                    }
                } finally {
                    submitBtn.disabled = false;
                    if (spinner) spinner.classList.add("d-none");
                    if (btnText) btnText.textContent = "Run Batch Scan";
                    if (loadingBanner) loadingBanner.classList.add("d-none");
                }
            });
        }
    });
})();
