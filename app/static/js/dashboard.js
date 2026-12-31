/**
 * PHISHGUARD AI - Day 20 Cybersecurity Analytics Dashboard Charts
 * Powered offline by vendored Chart.js using real SQLite analytics and model metrics.
 */

(function () {
    const dashboardCharts = {};

    function prefersReducedMotion() {
        return Boolean(
            window.matchMedia &&
                window.matchMedia("(prefers-reduced-motion: reduce)").matches
        );
    }

    function getThemePalette() {
        const isDark = document.documentElement.getAttribute("data-theme") === "dark";
        if (isDark) {
            return {
                text: "#f3efe6",
                muted: "#a6aab8",
                grid: "rgba(255, 255, 255, 0.09)",
                low: "#22c55e",
                moderate: "#d4af37",
                high: "#ea580c",
                critical: "#ef4444",
                phishing: "#ef4444",
                legitimate: "#22c55e",
                gold: "#d4af37",
                blue: "#60a5fa",
                border: "#13151c",
            };
        }
        return {
            text: "#14161c",
            muted: "#525663",
            grid: "rgba(20, 22, 28, 0.09)",
            low: "#15803d",
            moderate: "#9a6f08",
            high: "#c2410c",
            critical: "#b91c1c",
            phishing: "#b91c1c",
            legitimate: "#15803d",
            gold: "#9a6f08",
            blue: "#1d4ed8",
            border: "#ffffff",
        };
    }

    function renderRiskDistributionChart(payload, palette) {
        const canvas = document.getElementById("chart-dashboard-risk-dist");
        if (!canvas || !window.Chart) return;

        if (dashboardCharts.riskDist) {
            dashboardCharts.riskDist.destroy();
        }

        const dist = Array.isArray(payload.risk_distribution) ? payload.risk_distribution : [];
        const total = dist.reduce(function (acc, item) {
            return acc + (Number(item.count) || 0);
        }, 0);

        const labels = total > 0 ? dist.map(function (d) { return d.tier; }) : ["No Scans Yet"];
        const counts = total > 0 ? dist.map(function (d) { return Number(d.count) || 0; }) : [1];
        const colors =
            total > 0
                ? [palette.low, palette.moderate, palette.high, palette.critical]
                : [palette.grid];

        dashboardCharts.riskDist = new window.Chart(canvas.getContext("2d"), {
            type: "doughnut",
            data: {
                labels: labels,
                datasets: [
                    {
                        data: counts,
                        backgroundColor: colors,
                        borderColor: palette.border,
                        borderWidth: 2,
                        hoverOffset: 4,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: "62%",
                animation: prefersReducedMotion() ? false : { duration: 400 },
                plugins: {
                    legend: {
                        position: "bottom",
                        labels: { color: palette.text, padding: 14, boxWidth: 12 },
                    },
                    tooltip: {
                        callbacks: {
                            label: function (ctx) {
                                if (total === 0) return "No scans recorded yet";
                                const entry = dist[ctx.dataIndex] || {};
                                return (
                                    String(entry.tier) +
                                    ": " +
                                    String(entry.count) +
                                    " (" +
                                    Number(entry.percentage || 0).toFixed(1) +
                                    "%)"
                                );
                            },
                        },
                    },
                },
            },
        });
    }

    function renderDailyActivityChart(payload, palette) {
        const canvas = document.getElementById("chart-dashboard-daily-activity");
        if (!canvas || !window.Chart) return;

        if (dashboardCharts.daily) {
            dashboardCharts.daily.destroy();
        }

        const series = Array.isArray(payload.daily_activity) ? payload.daily_activity : [];
        const labels = series.map(function (d) {
            return String(d.date).slice(5);
        });
        const phishCounts = series.map(function (d) {
            return Number(d.phishing) || 0;
        });
        const legitCounts = series.map(function (d) {
            return Number(d.legitimate) || 0;
        });

        dashboardCharts.daily = new window.Chart(canvas.getContext("2d"), {
            type: "bar",
            data: {
                labels: labels,
                datasets: [
                    {
                        label: "Phishing",
                        data: phishCounts,
                        backgroundColor: palette.phishing,
                        borderRadius: 4,
                    },
                    {
                        label: "Legitimate",
                        data: legitCounts,
                        backgroundColor: palette.legitimate,
                        borderRadius: 4,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                animation: prefersReducedMotion() ? false : { duration: 400 },
                scales: {
                    x: {
                        stacked: true,
                        grid: { display: false },
                        ticks: { color: palette.muted, maxRotation: 35, minRotation: 0 },
                    },
                    y: {
                        stacked: true,
                        beginAtZero: true,
                        ticks: { color: palette.muted, precision: 0 },
                        grid: { color: palette.grid },
                        title: {
                            display: true,
                            text: "Scans / Day (UTC)",
                            color: palette.muted,
                        },
                    },
                },
                plugins: {
                    legend: {
                        position: "top",
                        labels: { color: palette.text, boxWidth: 12 },
                    },
                    tooltip: {
                        callbacks: {
                            afterBody: function (items) {
                                if (!items.length) return "";
                                const row = series[items[0].dataIndex];
                                if (!row) return "";
                                return (
                                    "Total: " +
                                    row.total +
                                    " | High-Risk: " +
                                    row.high_risk +
                                    " | Avg Score: " +
                                    Number(row.avg_risk_score || 0).toFixed(1)
                                );
                            },
                        },
                    },
                },
            },
        });
    }

    function renderModelMetricsChart(payload, palette) {
        const canvas = document.getElementById("chart-dashboard-model-metrics");
        if (!canvas || !window.Chart) return;

        const perf = payload.model_performance || {};
        if (!perf.available) return;

        if (dashboardCharts.modelMetrics) {
            dashboardCharts.modelMetrics.destroy();
        }

        const bal = perf.held_out_balanced || {};
        const hr = perf.held_out_high_recall || {};

        const labels = ["Precision", "Recall", "Specificity", "Macro F1", "MCC", "PR-AUC"];
        const balVals = [
            Number(bal.precision || 0) * 100,
            Number(bal.recall || 0) * 100,
            Number(bal.specificity || 0) * 100,
            Number(bal.macro_f1 || 0) * 100,
            Number(bal.mcc || 0) * 100,
            Number(bal.pr_auc || 0) * 100,
        ];
        const hrVals = [
            Number(hr.precision || 0) * 100,
            Number(hr.recall || 0) * 100,
            Number(hr.specificity || 0) * 100,
            Number(hr.macro_f1 || 0) * 100,
            Number(hr.mcc || 0) * 100,
            Number(hr.pr_auc || 0) * 100,
        ];

        dashboardCharts.modelMetrics = new window.Chart(canvas.getContext("2d"), {
            type: "bar",
            data: {
                labels: labels,
                datasets: [
                    {
                        label: "Balanced (tau=" + String(perf.balanced_threshold || 0.39) + ")",
                        data: balVals,
                        backgroundColor: palette.gold,
                        borderRadius: 5,
                    },
                    {
                        label: "High-Recall (tau=" + String(perf.high_recall_threshold || 0.22) + ")",
                        data: hrVals,
                        backgroundColor: palette.blue,
                        borderRadius: 5,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                animation: prefersReducedMotion() ? false : { duration: 400 },
                scales: {
                    x: {
                        grid: { display: false },
                        ticks: { color: palette.text },
                    },
                    y: {
                        min: 98,
                        max: 100,
                        grid: { color: palette.grid },
                        ticks: {
                            color: palette.muted,
                            callback: function (v) {
                                return Number(v).toFixed(1) + "%";
                            },
                        },
                        title: {
                            display: true,
                            text: "Held-Out Score (%)",
                            color: palette.muted,
                        },
                    },
                },
                plugins: {
                    legend: {
                        position: "top",
                        labels: { color: palette.text, boxWidth: 12 },
                    },
                    tooltip: {
                        callbacks: {
                            label: function (ctx) {
                                return ctx.dataset.label + ": " + Number(ctx.raw).toFixed(3) + "%";
                            },
                        },
                    },
                },
            },
        });
    }

    function renderAllDashboardCharts(payload) {
        const palette = getThemePalette();
        renderRiskDistributionChart(payload, palette);
        renderDailyActivityChart(payload, palette);
        renderModelMetricsChart(payload, palette);
    }

    function setupWindowSwitcher(state) {
        const buttons = document.querySelectorAll(".pg-window-btn");
        const subtitle = document.getElementById("daily-activity-subtitle");
        if (!buttons.length) return;

        buttons.forEach(function (btn) {
            btn.addEventListener("click", async function () {
                const days = Number(btn.getAttribute("data-days")) || 14;
                buttons.forEach(function (other) {
                    const active = other === btn;
                    other.classList.toggle("pg-btn-primary", active);
                    other.classList.toggle("pg-btn-outline", !active);
                    other.setAttribute("aria-pressed", String(active));
                });

                try {
                    const resp = await fetch("/api/dashboard/analytics?days=" + encodeURIComponent(String(days)));
                    if (!resp.ok) return;
                    const updated = await resp.json();
                    state.daily_activity = updated.daily_activity || [];
                    state.window_days = updated.window_days || days;
                    if (subtitle) {
                        subtitle.textContent =
                            "Daily phishing vs. legitimate scan volume over the past " +
                            String(state.window_days) +
                            " UTC calendar days.";
                    }
                    renderDailyActivityChart(state, getThemePalette());
                } catch (_err) {
                    // Preserve current chart cleanly if request fails
                }
            });
        });
    }

    document.addEventListener("DOMContentLoaded", function () {
        const dataNode = document.getElementById("dashboard-analytics-data");
        if (!dataNode) return;

        let payload = null;
        try {
            payload = JSON.parse(dataNode.textContent || "{}");
        } catch (_err) {
            return;
        }

        renderAllDashboardCharts(payload);
        setupWindowSwitcher(payload);

        document.addEventListener("phishguard:theme-changed", function () {
            renderAllDashboardCharts(payload);
        });
    });
})();
