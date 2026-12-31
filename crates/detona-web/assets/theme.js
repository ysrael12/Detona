// Runs before first paint (loaded synchronously in <head>) so the saved theme never flashes.
(function () {
  "use strict";

  const KEY = "detona-theme";
  const root = document.documentElement;
  const systemLight = window.matchMedia("(prefers-color-scheme: light)");

  function saved() {
    try {
      const value = window.localStorage.getItem(KEY);
      return value === "light" || value === "dark" ? value : null;
    } catch (_) {
      return null;
    }
  }

  function apply(theme) {
    root.dataset.theme = theme;
    document.dispatchEvent(new CustomEvent("detona:theme", { detail: { theme } }));
  }

  window.detonaTheme = {
    current: () => root.dataset.theme,
    toggle() {
      const next = root.dataset.theme === "light" ? "dark" : "light";
      try {
        window.localStorage.setItem(KEY, next);
      } catch (_) {
        // Storage can be blocked; the theme still applies to this page.
      }
      apply(next);
    },
  };

  apply(saved() || (systemLight.matches ? "light" : "dark"));
  systemLight.addEventListener("change", (ev) => {
    if (!saved()) apply(ev.matches ? "light" : "dark");
  });
})();
