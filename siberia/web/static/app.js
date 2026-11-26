// SIBERIA SANDBOX UI helpers (no external deps)
(function () {
  "use strict";

  // Theme toggle (dark <-> light), remembered per browser
  const toggle = document.getElementById("theme-toggle");
  if (toggle) toggle.addEventListener("click", () => {
    const root = document.documentElement;
    const current = root.getAttribute("data-theme") ||
      (window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
    const next = current === "light" ? "dark" : "light";
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("siberia-theme", next); } catch (e) { /* storage blocked: theme lasts for this page */ }
  });

  // Role selector submits on change
  document.querySelectorAll("select.auto-submit").forEach((s) => s.addEventListener("change", () => s.form.submit()));

  // Tabs with URL hash memory
  const tabs = document.querySelectorAll(".tab");
  function openTab(id) {
    tabs.forEach((t) => t.classList.toggle("active", t.dataset.tab === id));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === "tab-" + id));
  }
  tabs.forEach((t) => t.addEventListener("click", () => { openTab(t.dataset.tab); history.replaceState(null, "", "#" + t.dataset.tab); }));
  if (location.hash && document.getElementById("tab-" + location.hash.slice(1))) openTab(location.hash.slice(1));

  // Clickable table rows
  document.querySelectorAll(".row-link").forEach((row) => row.addEventListener("click", (e) => {
    if (e.target.closest("a")) return;
    location.href = row.dataset.href;
  }));

  // Copy to clipboard
  document.querySelectorAll(".copy").forEach((el) => el.addEventListener("click", () => {
    const value = el.dataset.copy || el.textContent.trim();
    if (navigator.clipboard) navigator.clipboard.writeText(value).catch(() => {});
    el.classList.add("copied");
    setTimeout(() => el.classList.remove("copied"), 700);
  }));

  // Live filters for long lists / tables
  document.querySelectorAll("input.filter").forEach((input) => {
    const target = document.querySelector(input.dataset.filter);
    if (!target) return;
    input.addEventListener("input", () => {
      const q = input.value.toLowerCase();
      Array.from(target.children).forEach((row) => {
        row.style.display = !q || row.textContent.toLowerCase().includes(q) ? "" : "none";
      });
    });
  });

  // Confirm destructive forms
  document.querySelectorAll("form[data-confirm]").forEach((f) => f.addEventListener("submit", (e) => {
    if (!confirm(f.dataset.confirm)) e.preventDefault();
  }));

  // Drag & drop upload
  const drop = document.getElementById("drop");
  const input = document.getElementById("file-input");
  const text = document.getElementById("drop-text");
  if (drop && input) {
    ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
    ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, () => drop.classList.remove("over")));
    drop.addEventListener("drop", (e) => {
      e.preventDefault();
      if (e.dataTransfer.files.length) { input.files = e.dataTransfer.files; input.dispatchEvent(new Event("change")); }
    });
    input.addEventListener("change", () => {
      if (input.files.length) text.textContent = input.files[0].name + " · " + Math.ceil(input.files[0].size / 1024) + " КБ";
    });
  }

  // Auto-refresh a report while the task is queued or running
  const head = document.querySelector(".report-head");
  if (head && (head.dataset.status === "pending" || head.dataset.status === "running")) {
    const id = head.dataset.task;
    const timer = setInterval(async () => {
      try {
        const res = await fetch("/api/task/" + id, { credentials: "same-origin" });
        if (!res.ok) return;
        const data = await res.json();
        if (data.task.status !== head.dataset.status) { clearInterval(timer); location.reload(); }
      } catch (err) { /* transient network error: keep polling */ }
    }, 3000);
  }
})();
