// Apply saved theme before first paint (loaded in <head>, no inline JS because of CSP).
(function () {
  "use strict";
  var saved = null;
  try { saved = localStorage.getItem("siberia-theme"); } catch (e) { saved = null; }
  if (saved === "light" || saved === "dark") document.documentElement.setAttribute("data-theme", saved);
})();
