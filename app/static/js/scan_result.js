/**
 * PHISHGUARD AI - Day 17 Detailed Scan Result Interactive Visualizations
 * Uses vendored offline Chart.js + real SQLite-backed backend payload.
 */

(function () {
    const chartInstances = {};

    function prefersReducedMotion() {
        return Boolean(
            window.matchMedia &&
                window.matchMedia("(prefers-reduced-motion: reduce)").matches
        );
    }

    function readThemeTokens() {
        const isDark = document.documentElement.getAttribute("data-theme") === "dark";
        if (isDark) {
            return {
                text: "#f3efe6",
                muted: "#a6aab8",
                grid: "rgba(255, 255, 255, 0.09)",
                track: "#242834",
                gold: "#d4af37",
                low: "#22c55e",
                moderate: "#d4af37",
                high: "#ea580c",
                critical: "#ef4444",
                pos: "#ef4444",
                neg: "#22c55e",
            };
        }
        return {
            text: "#14161c",
            muted: "#525663",
            grid: "rgba(20, 22, 28, 0.09)",
            track: "#e8e3d6",
            gold: "#9a6f08",
            low: "#15803d",
            moderate: "#9a6f08",
            high: "#c2410c",
            critical: "#b91c1c",
            pos: "#b91c1c",
            neg: "#15803d",
        };
    }

    function tierColor(tier, tokens) {
        switch (String(tier || "LOW").toUpperCase()) {
            case "CRITICAL":
                return tokens.critical;
            case "HIGH":
                return tokens.high;
            case "MODERATE":
                return tokens.moderate;
            default:
                return tokens.low;
        }
    }

    function renderRiskGauge(scanData, tokens) {
        const canvas = document.getElementById("chart-risk-gauge");
        if (!canvas || !window.Chart) return;

        if (chartInstances.gauge) {
            chartInstances.gauge.destroy();
        }

        const pred = scanData.prediction || {};
        const score = Math.max(0, Math.min(100, Number(pred.application_risk_score) || 0));
        const remaining = Math.max(0, 100 - score);
        const activeColor = tierColor(pred.risk_tier, tokens);

        chartInstances.gauge = new window.Chart(canvas.getContext("2d"), {
            type: "doughnut",
            data: {
                labels: ["Risk Score", "Remaining Capacity"],
                datasets: [
                    {
                        data: [score, remaining],
                        backgroundColor: [activeColor, tokens.track],
                        borderWidth: 0,
                        hoverOffset: 2,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                rotation: -90,
                circumference: 180,
                cutout: "74%",
                animation: prefersReducedMotion() ? false : { duration: 450 },
                plugins: {
                    legend: { display: false },
                    tooltip: {
                        callbacks: {
                            label: function (ctx) {
                                return ctx.label + ": " + Number(ctx.raw).toFixed(2) + " / 100";
                            },
                        },
                    },
                },
            },
        });
    }

    function renderShapChart(scanData, tokens) {
        const canvas = document.getElementById("chart-shap-contributions");
        if (!canvas || !window.Chart) return;

        if (chartInstances.shap) {
            chartInstances.shap.destroy();
        }

        const expl = scanData.explanation || {};
        const items =
            Array.isArray(expl.top_10_influential_features) && expl.top_10_influential_features.length
                ? expl.top_10_influential_features
                : Array.isArray(expl.top_5_influential_features)
                ? expl.top_5_influential_features
                : [];

        const labels = items.map(function (r) {
            return String(r.feature);
        });
        const values = items.map(function (r) {
            return Number(r.shap_contribution) || 0;
        });
        const rawMap = items.map(function (r) {
            return r.feature_value;
        });
        const colors = values.map(function (v) {
            return v >= 0 ? tokens.pos : tokens.neg;
        });

        chartInstances.shap = new window.Chart(canvas.getContext("2d"), {
            type: "bar",
            data: {
                labels: labels,
                datasets: [
                    {
                        label: "SHAP Log-Odds Shift",
                        data: values,
                        backgroundColor: colors,
                        borderRadius: 5,
                    },
                ],
            },
            options: {
                indexAxis: "y",
                responsive: true,
                maintainAspectRatio: false,
                animation: prefersReducedMotion() ? false : { duration: 450 },
                scales: {
                    x: {
                        grid: { color: tokens.grid },
                        ticks: { color: tokens.muted },
                        title: {
                            display: true,
                            text: "Log-Odds Contribution (-Safe  |  +Phishing)",
                            color: tokens.muted,
                        },
                    },
                    y: {
                        grid: { display: false },
                        ticks: { color: tokens.text, font: { weight: "600" } },
                    },
                },
                plugins: {
                    legend: { display: false },
                    tooltip: {
                        callbacks: {
                            label: function (ctx) {
                                const val = Number(ctx.raw);
                                const rawVal = rawMap[ctx.dataIndex];
                                const dir = val >= 0 ? "increases phishing risk" : "decreases phishing risk";
                                return (
                                    (val >= 0 ? "+" : "") +
                                    val.toFixed(4) +
                                    " log-odds (" +
                                    dir +
                                    "; feature value=" +
                                    String(rawVal) +
                                    ")"
                                );
                            },
                        },
                    },
                },
            },
        });
    }

    function renderGroupChart(scanData, tokens) {
        const canvas = document.getElementById("chart-feature-groups");
        if (!canvas || !window.Chart) return;

        if (chartInstances.groups) {
            chartInstances.groups.destroy();
        }

        const groups =
            scanData.feature_analysis && Array.isArray(scanData.feature_analysis.groups)
                ? scanData.feature_analysis.groups
                : [];

        const labels = groups.map(function (g) {
            return String(g.label);
        });
        const values = groups.map(function (g) {
            return Number(g.net_shap_contribution) || 0;
        });
        const colors = values.map(function (v) {
            return v >= 0 ? tokens.pos : tokens.neg;
        });

        chartInstances.groups = new window.Chart(canvas.getContext("2d"), {
            type: "bar",
            data: {
                labels: labels,
                datasets: [
                    {
                        label: "Net Group SHAP",
                        data: values,
                        backgroundColor: colors,
                        borderRadius: 6,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                animation: prefersReducedMotion() ? false : { duration: 450 },
                scales: {
                    x: {
                        grid: { display: false },
                        ticks: { color: tokens.text, maxRotation: 20, minRotation: 0 },
                    },
                    y: {
                        grid: { color: tokens.grid },
                        ticks: { color: tokens.muted },
                        title: {
                            display: true,
                            text: "Net SHAP Shift",
                            color: tokens.muted,
                        },
                    },
                },
                plugins: {
                    legend: { display: false },
                    tooltip: {
                        callbacks: {
                            label: function (ctx) {
                                const grp = groups[ctx.dataIndex] || {};
                                const v = Number(ctx.raw);
                                return (
                                    "Net SHAP: " +
                                    (v >= 0 ? "+" : "") +
                                    v.toFixed(4) +
                                    " | Elevated signals: " +
                                    String(grp.elevated_count || 0)
                                );
                            },
                        },
                    },
                },
            },
        });
    }

    function renderAllCharts(scanData) {
        const tokens = readThemeTokens();
        renderRiskGauge(scanData, tokens);
        renderShapChart(scanData, tokens);
        renderGroupChart(scanData, tokens);
    }

    function setupFeatureFilters() {
        const searchInput = document.getElementById("feature-search-input");
        const groupSelect = document.getElementById("feature-group-filter");
        const statusSelect = document.getElementById("feature-status-filter");
        const tableBody = document.getElementById("feature-table-body");
        const countLabel = document.getElementById("feature-filter-count");

        if (!tableBody) return;
        const rows = Array.prototype.slice.call(tableBody.querySelectorAll("tr"));

        function applyFilters() {
            const query = searchInput ? searchInput.value.trim().toLowerCase() : "";
            const group = groupSelect ? groupSelect.value : "all";
            const status = statusSelect ? statusSelect.value : "all";

            let visibleCount = 0;
            rows.forEach(function (row) {
                const featName = (row.getAttribute("data-feature") || "").toLowerCase();
                const rowGroup = row.getAttribute("data-group") || "";
                const isElevated = row.getAttribute("data-elevated") === "true";
                const isActive = row.getAttribute("data-active") === "true";

                let show = true;
                if (query && featName.indexOf(query) === -1) show = false;
                if (group !== "all" && rowGroup !== group) show = false;
                if (status === "elevated" && !isElevated) show = false;
                if (status === "active" && !isActive) show = false;

                row.style.display = show ? "" : "none";
                if (show) visibleCount += 1;
            });

            if (countLabel) {
                countLabel.textContent =
                    "Showing " + String(visibleCount) + " of " + String(rows.length) + " features.";
            }
        }

        if (searchInput) searchInput.addEventListener("input", applyFilters);
        if (groupSelect) groupSelect.addEventListener("change", applyFilters);
        if (statusSelect) statusSelect.addEventListener("change", applyFilters);
    }

    function setupReportActions(scanData) {
        const exportBtn = document.getElementById("export-report-btn");
        if (exportBtn) {
            exportBtn.addEventListener("click", function () {
                const blob = new Blob([JSON.stringify(scanData, null, 2)], {
                    type: "application/json",
                });
                const url = URL.createObjectURL(blob);
                const anchor = document.createElement("a");
                anchor.href = url;
                anchor.download = "phishguard-scan-" + String(scanData.scan_id || "report") + ".json";
                document.body.appendChild(anchor);
                anchor.click();
                document.body.removeChild(anchor);
                URL.revokeObjectURL(url);
            });
        }

        const rescanBtn = document.getElementById("rescan-mode-btn");
        const alertBox = document.getElementById("rescan-status-alert");
        if (rescanBtn) {
            rescanBtn.addEventListener("click", async function () {
                const targetUrl = rescanBtn.getAttribute("data-url");
                const nextMode = rescanBtn.getAttribute("data-next-mode") || "high_recall";
                if (!targetUrl) return;

                rescanBtn.disabled = true;
                if (alertBox) {
                    alertBox.className = "alert alert-secondary mb-4";
                    alertBox.textContent = "Re-scanning offline using '" + nextMode + "' sensitivity threshold...";
                }

                try {
                    const csrfMeta = document.querySelector('meta[name="csrf-token"]');
                    const headers = { "Content-Type": "application/json" };
                    if (csrfMeta && csrfMeta.getAttribute("content")) {
                        headers["X-CSRFToken"] = csrfMeta.getAttribute("content");
                    }
                    const resp = await fetch("/api/scan", {
                        method: "POST",
                        headers: headers,
                        body: JSON.stringify({
                            url: targetUrl,
                            threshold_mode: nextMode,
                            source: "detail_rescan",
                        }),
                    });
                    const payload = await resp.json();
                    if (resp.ok && payload.detail_url) {
                        window.location.href = payload.detail_url;
                        return;
                    }
                    if (alertBox) {
                        alertBox.className = "alert alert-warning mb-4";
                        alertBox.textContent = payload.message || "Could not complete re-scan.";
                    }
                } catch (_err) {
                    if (alertBox) {
                        alertBox.className = "alert alert-danger mb-4";
                        alertBox.textContent = "Failed to connect to local /api/scan endpoint.";
                    }
                } finally {
                    rescanBtn.disabled = false;
                }
            });
        }
    }

    document.addEventListener("DOMContentLoaded", function () {
        const dataEl = document.getElementById("scan-result-data");
        if (!dataEl) return;

        let scanData = null;
        try {
            scanData = JSON.parse(dataEl.textContent || "{}");
        } catch (_err) {
            return;
        }

        renderAllCharts(scanData);
        setupFeatureFilters();
        setupReportActions(scanData);

        document.addEventListener("phishguard:theme-changed", function () {
            renderAllCharts(scanData);
        });
    });
})();
