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

        // URL Scanner Form (validates locally & reports real ML availability without fake results)
        const scanForm = document.getElementById("url-scan-form");
        const urlInput = document.getElementById("url-input");
        const sampleBtn = document.getElementById("sample-url-btn");
        const submitBtn = document.getElementById("scan-submit-btn");
        const spinner = document.getElementById("scan-spinner");
        const btnText = document.getElementById("scan-btn-text");
        const resultPanel = document.getElementById("scan-result-panel");

        const resultElements = {
            title: document.getElementById("scan-result-title"),
            badge: document.getElementById("scan-result-badge"),
            message: document.getElementById("scan-result-message"),
            meta: document.getElementById("scan-result-meta"),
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

                if (!rawUrl) {
                    setResultPanel(resultPanel, resultElements, {
                        title: "Input Validation",
                        badgeText: "Invalid Input",
                        badgeClass: "pg-status-warn",
                        message: "Please enter a URL before clicking Scan URL.",
                        meta: "No network request was made to any external host.",
                    });
                    return;
                }

                submitBtn.disabled = true;
                if (spinner) spinner.classList.remove("d-none");
                if (btnText) btnText.textContent = "Checking...";

                try {
                    const response = await fetch("/api/scan", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ url: rawUrl }),
                    });
                    const data = await response.json();

                    if (response.status === 400) {
                        setResultPanel(resultPanel, resultElements, {
                            title: "URL Validation Failed",
                            badgeText: "Invalid URL",
                            badgeClass: "pg-status-warn",
                            message: data.message || "The submitted URL format is invalid.",
                            meta: "Validation runs locally without visiting the URL.",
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
                        });
                    } else {
                        setResultPanel(resultPanel, resultElements, {
                            title: "Scan Response",
                            badgeText: "Status " + response.status,
                            badgeClass: "pg-status-ok",
                            message: data.message || "Scan completed.",
                            meta: "",
                        });
                    }
                } catch (_err) {
                    setResultPanel(resultPanel, resultElements, {
                        title: "Request Error",
                        badgeText: "Unavailable",
                        badgeClass: "pg-status-warn",
                        message: "Could not reach the local /api/scan endpoint.",
                        meta: "Ensure the local Flask server is running.",
                    });
                } finally {
                    submitBtn.disabled = false;
                    if (spinner) spinner.classList.add("d-none");
                    if (btnText) btnText.textContent = "Scan URL";
                }
            });
        }
    });
})();
