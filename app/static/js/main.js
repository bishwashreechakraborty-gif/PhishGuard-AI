/**
 * PHISHGUARD AI - Theme Persistence, Navigation & Honest URL Scan Form
 * Light Mode is always the default for first-time visitors.
 */

(function () {
    const STORAGE_KEY = "phishguard-theme";
    const DEFAULT_THEME = "light";
    const SAMPLE_URL = "https://example.org/account/login";

    function getSavedTheme() {
        try {
            const saved = window.localStorage.getItem(STORAGE_KEY);
            return saved === "dark" || saved === "light" ? saved : DEFAULT_THEME;
        } catch (_err) {
            return DEFAULT_THEME;
        }
    }

    function applyTheme(theme) {
        const normalized = theme === "dark" ? "dark" : "light";
        document.documentElement.setAttribute("data-theme", normalized);
        document.documentElement.setAttribute("data-bs-theme", normalized);

        const toggleBtn = document.getElementById("theme-toggle");
        const toggleLabel = document.getElementById("theme-toggle-label");
        if (toggleBtn && toggleLabel) {
            const isDark = normalized === "dark";
            toggleBtn.setAttribute("aria-pressed", String(isDark));
            toggleLabel.textContent = isDark ? "Light Mode" : "Dark Mode";
        }
        document.dispatchEvent(
            new CustomEvent("phishguard:theme-changed", { detail: { theme: normalized } })
        );
    }

    function persistTheme(theme) {
        try {
            window.localStorage.setItem(STORAGE_KEY, theme);
        } catch (_err) {
            // Storage may be unavailable in restricted contexts; fail silently.
        }
    }

    function setResultPanel(panel, elements, opts) {
        panel.classList.remove("d-none");
        elements.title.textContent = opts.title;
        elements.badge.textContent = opts.badgeText;
        elements.badge.className = "pg-status-pill " + opts.badgeClass;
        elements.message.textContent = opts.message;
        elements.meta.textContent = opts.meta || "";
        if (elements.analysisGrid) {
            if (opts.showAnalysis) {
                elements.analysisGrid.classList.remove("d-none");
            } else {
                elements.analysisGrid.classList.add("d-none");
            }
        }
        if (elements.detailLink && !opts.showAnalysis) {
            elements.detailLink.classList.add("d-none");
            elements.detailLink.removeAttribute("href");
        }
    }

    function riskTierToClass(tier) {
        switch (String(tier || "").toUpperCase()) {
            case "CRITICAL":
                return "pg-status-danger";
            case "HIGH":
                return "pg-status-warn";
            case "MODERATE":
                return "pg-status-pending";
            default:
                return "pg-status-ok";
        }
    }

    function riskTierToBarClass(tier) {
        switch (String(tier || "").toUpperCase()) {
            case "CRITICAL":
                return "pg-risk-bar pg-risk-critical";
            case "HIGH":
                return "pg-risk-bar pg-risk-high";
            case "MODERATE":
                return "pg-risk-bar pg-risk-moderate";
            default:
                return "pg-risk-bar pg-risk-low";
        }
    }

    function clearContainer(node) {
        while (node.firstChild) {
            node.removeChild(node.firstChild);
        }
    }

    function formatEvidenceSummary(evidence) {
        if (!evidence || typeof evidence !== "object") {
            return "";
        }
        return Object.keys(evidence)
            .map(function (key) {
                const val = evidence[key];
                const rendered = Array.isArray(val) ? val.join(", ") : String(val);
                return key + ": " + rendered;
            })
            .join(" | ");
    }

    function renderShapList(container, explanation) {
        clearContainer(container);
        const topFeatures =
            explanation && Array.isArray(explanation.top_5_influential_features)
                ? explanation.top_5_influential_features
                : [];

        if (!topFeatures.length) {
            const emptyMsg = document.createElement("p");
            emptyMsg.className = "small pg-muted mb-0";
            emptyMsg.textContent = "No SHAP feature attributions were returned for this scan.";
            container.appendChild(emptyMsg);
            return;
        }

        const maxAbs = topFeatures.reduce(function (acc, item) {
            const val = Math.abs(Number(item.shap_contribution) || 0);
            return val > acc ? val : acc;
        }, 0.0001);

        topFeatures.forEach(function (item) {
            const row = document.createElement("div");
            row.className = "pg-shap-row";

            const header = document.createElement("div");
            header.className = "d-flex justify-content-between align-items-baseline gap-2 mb-1";

            const nameWrap = document.createElement("div");
            const featCode = document.createElement("code");
            featCode.className = "pg-shap-feature";
            featCode.textContent = String(item.feature || "unknown");

            const valSpan = document.createElement("span");
            valSpan.className = "small pg-muted ms-2";
            valSpan.textContent = "value=" + String(item.feature_value);

            nameWrap.appendChild(featCode);
            nameWrap.appendChild(valSpan);

            const contribVal = Number(item.shap_contribution) || 0;
            const contribSpan = document.createElement("span");
            contribSpan.className =
                "pg-shap-contrib " + (contribVal > 0 ? "pg-shap-pos" : "pg-shap-neg");
            contribSpan.textContent =
                (contribVal >= 0 ? "+" : "") + contribVal.toFixed(4) + (contribVal > 0 ? " (Risk)" : " (Safe)");

            header.appendChild(nameWrap);
            header.appendChild(contribSpan);

            const track = document.createElement("div");
            track.className = "pg-shap-track";

            const fill = document.createElement("div");
            const pct = Math.max(4, Math.min(100, (Math.abs(contribVal) / maxAbs) * 100));
            fill.className = "pg-shap-fill " + (contribVal > 0 ? "pg-shap-fill-pos" : "pg-shap-fill-neg");
            fill.style.width = pct.toFixed(1) + "%";

            track.appendChild(fill);
            row.appendChild(header);
            row.appendChild(track);
            container.appendChild(row);
        });
    }

    function renderRulesList(container, ruleAssessment) {
        clearContainer(container);
        const signals =
            ruleAssessment && Array.isArray(ruleAssessment.triggered_signals)
                ? ruleAssessment.triggered_signals
                : [];

        if (!signals.length) {
            const emptyCard = document.createElement("div");
            emptyCard.className = "pg-rule-empty small pg-muted";
            emptyCard.textContent =
                "No deterministic heuristic anomaly rules triggered on this URL string.";
            container.appendChild(emptyCard);
            return;
        }

        signals.forEach(function (sig) {
            const card = document.createElement("article");
            card.className = "pg-rule-item";

            const top = document.createElement("div");
            top.className = "d-flex align-items-center justify-content-between gap-2 mb-1";

            const title = document.createElement("strong");
            title.className = "small";
            title.textContent = String(sig.name || sig.rule_id || "Heuristic Signal");

            const sevPill = document.createElement("span");
            const sev = String(sig.severity || "low").toLowerCase();
            const sevClass =
                sev === "critical" || sev === "high"
                    ? "pg-status-warn"
                    : sev === "medium"
                    ? "pg-status-pending"
                    : "pg-status-ok";
            sevPill.className = "pg-status-pill " + sevClass;
            sevPill.textContent = sev.toUpperCase() + " (+" + String(sig.weight || 0) + ")";

            top.appendChild(title);
            top.appendChild(sevPill);

            const expl = document.createElement("p");
            expl.className = "small pg-muted mb-1";
            expl.textContent = String(sig.explanation || "");

            card.appendChild(top);
            card.appendChild(expl);

            const evidenceText = formatEvidenceSummary(sig.evidence);
            if (evidenceText) {
                const ev = document.createElement("div");
                ev.className = "pg-rule-evidence small";
                ev.textContent = "Evidence: " + evidenceText;
                card.appendChild(ev);
            }

            container.appendChild(card);
        });
    }

    function renderCompletedScan(panel, elements, data, submittedRawUrl) {
        const pred = data.prediction || {};
        const meta = data.model_metadata || {};
        const rules = data.rule_assessment || {};
        const explanation = data.explanation || {};

        const decision = String(pred.model_decision || "unknown").toLowerCase();
        const isPhishing = decision === "phishing";
        const riskScore = Number(pred.application_risk_score) || 0;
        const calProbPct = ((Number(pred.calibrated_probability) || 0) * 100).toFixed(2);
        const rawScore = Number(pred.raw_model_score) || 0;
        const tau = Number(pred.decision_threshold) || 0.39;
        const riskTier = String(pred.risk_tier || "LOW").toUpperCase();

        setResultPanel(panel, elements, {
            title: isPhishing ? "Phishing Risk Detected" : "Assessment: Likely Legitimate",
            badgeText: isPhishing ? "PHISHING" : "LEGITIMATE",
            badgeClass: isPhishing ? riskTierToClass(riskTier) : "pg-status-ok",
            message:
                "Offline assessment completed for " +
                (data.submitted_url || submittedRawUrl) +
                " (domain: " +
                (data.domain || "n/a") +
                ").",
            meta:
                "Normalized URL: " +
                (data.normalized_url || data.submitted_url || submittedRawUrl) +
                " | Active features: " +
                String((data.features_summary && data.features_summary.active_model_features) || "n/a") +
                " / " +
                String((data.features_summary && data.features_summary.total_extracted) || "n/a"),
            showAnalysis: true,
        });

        if (elements.riskValue) {
            elements.riskValue.textContent = riskScore.toFixed(2);
        }
        if (elements.riskTierBadge) {
            elements.riskTierBadge.textContent = riskTier;
            elements.riskTierBadge.className = "pg-status-pill " + riskTierToClass(riskTier);
        }
        if (elements.riskProgressbar) {
            elements.riskProgressbar.setAttribute("aria-valuenow", String(Math.round(riskScore)));
        }
        if (elements.riskBar) {
            elements.riskBar.className = riskTierToBarClass(riskTier);
            elements.riskBar.style.width = Math.max(2, Math.min(100, riskScore)).toFixed(1) + "%";
        }
        if (elements.thresholdMarker) {
            elements.thresholdMarker.textContent = "Threshold \u03c4 = " + tau.toFixed(2) + " \u2192 50.0";
        }

        if (elements.metricDecision) {
            elements.metricDecision.textContent = decision.toUpperCase();
        }
        if (elements.metricProb) {
            elements.metricProb.textContent = calProbPct + "%";
        }
        if (elements.metricRaw) {
            elements.metricRaw.textContent = rawScore.toFixed(4);
        }
        if (elements.metricThreshold) {
            elements.metricThreshold.textContent =
                tau.toFixed(2) + " (" + String(meta.threshold_mode || "balanced") + ")";
        }

        if (elements.shapMethod) {
            elements.shapMethod.textContent = String(explanation.explainer_method || "Local SHAP");
        }
        if (elements.shapSummary) {
            const baseVal = Number(explanation.base_value) || 0;
            const shapSum = Number(explanation.shap_sum) || 0;
            elements.shapSummary.textContent =
                "Base log-odds: " +
                baseVal.toFixed(3) +
                " | Net SHAP shift: " +
                (shapSum >= 0 ? "+" : "") +
                shapSum.toFixed(3);
        }
        if (elements.shapList) {
            renderShapList(elements.shapList, explanation);
        }

        if (elements.rulesBadge) {
            const trigCount = Number(rules.triggered_count) || 0;
            const evalCount = Number(rules.rules_evaluated) || 0;
            elements.rulesBadge.textContent = String(trigCount) + " / " + String(evalCount) + " Triggered";
            elements.rulesBadge.className =
                "pg-status-pill " + (trigCount > 0 ? "pg-status-warn" : "pg-status-ok");
        }
        if (elements.rulesSummary) {
            elements.rulesSummary.textContent =
                "Heuristic signal level: " +
                String(rules.signal_level || "none").toUpperCase() +
                " (severity weight: " +
                String(rules.total_weight || 0) +
                " / " +
                String(rules.max_possible_weight || 0) +
                ").";
        }
        if (elements.rulesList) {
            renderRulesList(elements.rulesList, rules);
        }
        if (elements.rulesDisclaimer) {
            elements.rulesDisclaimer.textContent = String(rules.disclaimer || "");
        }

        if (elements.provenanceFooter) {
            const historyNote =
                data.saved_to_history && data.scan_id
                    ? "Saved to local SQLite history (Scan #" + String(data.scan_id) + ")"
                    : "Not persisted to history";
            elements.provenanceFooter.textContent =
                "Model: " +
                String(meta.model_name || "Unknown") +
                " v" +
                String(meta.model_version || "?") +
                " | Schema: " +
                String(meta.feature_schema_version || "?") +
                " | Calibration: " +
                String(meta.calibration_method || "?") +
                " | " +
                historyNote;
        }

        if (elements.detailLink) {
            if (data.detail_url) {
                elements.detailLink.href = String(data.detail_url);
                elements.detailLink.classList.remove("d-none");
            } else {
                elements.detailLink.classList.add("d-none");
                elements.detailLink.removeAttribute("href");
            }
        }
    }

    // Apply initial theme before DOM content paints when script loads in <head>.
    applyTheme(getSavedTheme());

    document.addEventListener("DOMContentLoaded", function () {
        applyTheme(getSavedTheme());

        const toggleBtn = document.getElementById("theme-toggle");
        if (toggleBtn) {
            toggleBtn.addEventListener("click", function () {
                const current = document.documentElement.getAttribute("data-theme");
                const next = current === "dark" ? "light" : "dark";
                applyTheme(next);
                persistTheme(next);
            });
        }

        // Collapse mobile navbar automatically when a nav link is clicked.
        const navCollapseEl = document.getElementById("pgNavbarContent");
        if (navCollapseEl && window.bootstrap && window.bootstrap.Collapse) {
            navCollapseEl.querySelectorAll("a.nav-link").forEach(function (link) {
                link.addEventListener("click", function () {
                    if (navCollapseEl.classList.contains("show")) {
                        const instance = window.bootstrap.Collapse.getOrCreateInstance(navCollapseEl);
                        instance.hide();
                    }
                });
            });
        }

        // URL Scanner Form (validates locally, submits to /api/scan, renders calibrated ML + SHAP + heuristics)
        const scanForm = document.getElementById("url-scan-form");
        const urlInput = document.getElementById("url-input");
        const thresholdSelect = document.getElementById("threshold-mode-select");
        const sampleBtn = document.getElementById("sample-url-btn");
        const submitBtn = document.getElementById("scan-submit-btn");
        const spinner = document.getElementById("scan-spinner");
        const btnText = document.getElementById("scan-btn-text");
        const loadingNote = document.getElementById("scan-loading-note");
        const resultPanel = document.getElementById("scan-result-panel");

        const resultElements = {
            title: document.getElementById("scan-result-title"),
            badge: document.getElementById("scan-result-badge"),
            message: document.getElementById("scan-result-message"),
            meta: document.getElementById("scan-result-meta"),
            analysisGrid: document.getElementById("scan-analysis-grid"),
            riskValue: document.getElementById("scan-risk-score-value"),
            riskTierBadge: document.getElementById("scan-risk-tier-badge"),
            riskProgressbar: document.getElementById("scan-risk-progressbar"),
            riskBar: document.getElementById("scan-risk-bar"),
            thresholdMarker: document.getElementById("scan-threshold-marker"),
            metricDecision: document.getElementById("metric-model-decision"),
            metricProb: document.getElementById("metric-calibrated-prob"),
            metricRaw: document.getElementById("metric-raw-score"),
            metricThreshold: document.getElementById("metric-threshold"),
            shapMethod: document.getElementById("scan-shap-method"),
            shapSummary: document.getElementById("scan-shap-summary"),
            shapList: document.getElementById("scan-shap-list"),
            rulesBadge: document.getElementById("scan-rules-badge"),
            rulesSummary: document.getElementById("scan-rules-summary"),
            rulesList: document.getElementById("scan-rules-list"),
            rulesDisclaimer: document.getElementById("scan-rules-disclaimer"),
            provenanceFooter: document.getElementById("scan-provenance-footer"),
            detailLink: document.getElementById("scan-detail-link"),
        };

        if (sampleBtn && urlInput) {
            sampleBtn.addEventListener("click", function () {
                urlInput.value = SAMPLE_URL;
                urlInput.focus();
            });
        }

        if (scanForm && urlInput && submitBtn && resultPanel) {
            scanForm.addEventListener("submit", async function (event) {
                event.preventDefault();
                const rawUrl = urlInput.value.trim();
                const thresholdMode = thresholdSelect ? thresholdSelect.value : "balanced";

                if (!rawUrl) {
                    setResultPanel(resultPanel, resultElements, {
                        title: "Input Validation",
                        badgeText: "Invalid Input",
                        badgeClass: "pg-status-warn",
                        message: "Please enter a URL before clicking Scan URL.",
                        meta: "No network request was made to any external host.",
                        showAnalysis: false,
                    });
                    return;
                }

                submitBtn.disabled = true;
                if (spinner) spinner.classList.remove("d-none");
                if (btnText) btnText.textContent = "Analyzing...";
                if (loadingNote) loadingNote.classList.remove("d-none");

                try {
                    const csrfMeta = document.querySelector('meta[name="csrf-token"]');
                    const headers = { "Content-Type": "application/json" };
                    if (csrfMeta && csrfMeta.getAttribute("content")) {
                        headers["X-CSRFToken"] = csrfMeta.getAttribute("content");
                    }
                    const response = await fetch("/api/scan", {
                        method: "POST",
                        headers: headers,
                        body: JSON.stringify({
                            url: rawUrl,
                            threshold_mode: thresholdMode,
                            source: "web",
                        }),
                    });
                    const data = await response.json();

                    if (response.status === 400) {
                        setResultPanel(resultPanel, resultElements, {
                            title: "URL Validation Failed",
                            badgeText: "Invalid URL",
                            badgeClass: "pg-status-warn",
                            message: data.message || "The submitted URL format is invalid.",
                            meta: "Validation runs locally without visiting the URL.",
                            showAnalysis: false,
                        });
                    } else if (response.status === 503 || data.status === "model_unavailable") {
                        const val = data.validation || {};
                        const flags = Array.isArray(val.suspicious_flags) && val.suspicious_flags.length
                            ? " | Structural flags: " + val.suspicious_flags.join(", ")
                            : " | Structural flags: none";
                        const domainInfo = val.domain
                            ? " | Host: " + val.domain + " (" + (val.host_type || "domain") + ")"
                            : "";
                        setResultPanel(resultPanel, resultElements, {
                            title: "Local ML Model Required",
                            badgeText: "Model Not Trained",
                            badgeClass: "pg-status-pending",
                            message: data.message || "No locally trained model is installed.",
                            meta:
                                "Normalized URL: " +
                                (data.submitted_url || rawUrl) +
                                domainInfo +
                                flags +
                                " — Zero external AI APIs or live URL fetches occurred, and no fake prediction was generated.",
                            showAnalysis: false,
                        });
                    } else if (response.ok && data.prediction) {
                        renderCompletedScan(resultPanel, resultElements, data, rawUrl);
                    } else {
                        setResultPanel(resultPanel, resultElements, {
                            title: "Scan Response",
                            badgeText: "Status " + response.status,
                            badgeClass: "pg-status-warn",
                            message: data.message || "Unexpected scan response.",
                            meta: "",
                            showAnalysis: false,
                        });
                    }
                } catch (_err) {
                    setResultPanel(resultPanel, resultElements, {
                        title: "Request Error",
                        badgeText: "Unavailable",
                        badgeClass: "pg-status-warn",
                        message: "Could not reach the local /api/scan endpoint.",
                        meta: "Ensure the local Flask server is running.",
                        showAnalysis: false,
                    });
                } finally {
                    submitBtn.disabled = false;
                    if (spinner) spinner.classList.add("d-none");
                    if (btnText) btnText.textContent = "Scan URL";
                    if (loadingNote) loadingNote.classList.add("d-none");
                }
            });
        }
    });
})();
