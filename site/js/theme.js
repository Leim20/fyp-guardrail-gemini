// Dark and light share one key with the console, so the whole product keeps one theme.
(function () {
  const root = document.documentElement;
  try { root.dataset.theme = localStorage.getItem("console-theme") || "dark"; } catch (e) { root.dataset.theme = "dark"; }
  window.toggleTheme = function () {
    const next = root.dataset.theme === "dark" ? "light" : "dark";
    const apply = () => { root.dataset.theme = next; try { localStorage.setItem("console-theme", next); } catch (e) {} };
    if (document.startViewTransition && !matchMedia("(prefers-reduced-motion: reduce)").matches) document.startViewTransition(apply);
    else apply();
  };
  document.addEventListener("click", (e) => { if (e.target.closest("[data-theme-toggle]")) window.toggleTheme(); });
  // copy buttons on code blocks
  document.addEventListener("click", (e) => {
    const button = e.target.closest(".copy");
    if (!button) return;
    const text = button.parentElement.querySelector("code, pre")?.innerText || button.dataset.copy || "";
    navigator.clipboard?.writeText(text.trim()).then(() => { button.textContent = "copied"; setTimeout(() => (button.textContent = "copy"), 1400); });
  });
})();
