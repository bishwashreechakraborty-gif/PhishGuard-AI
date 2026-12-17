/**
 * PHISHGUARD AI - Theme Persistence & Foundation UI Interactions
 * Light Mode is always the default for first-time visitors.
 */

(function () {
    const STORAGE_KEY = "phishguard-theme";
    const DEFAULT_THEME = "light";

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

    // Apply initial theme before DOM content paints when script loads in <head>.
    const initialTheme = getSavedTheme();
    applyTheme(initialTheme);

    document.addEventListener("DOMContentLoaded", function () {
        applyTheme(getSavedTheme());

        const toggleBtn = document.getElementById("theme-toggle");
        if (!toggleBtn) {
            return;
        }

        toggleBtn.addEventListener("click", function () {
            const current = document.documentElement.getAttribute("data-theme");
            const next = current === "dark" ? "light" : "dark";
            applyTheme(next);
            persistTheme(next);
        });
    });
})();
