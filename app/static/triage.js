// LedgerSync — Keyboard-driven PR-style diff triage (vanilla JS, zero deps)
(() => {
  const root = document.getElementById("triage-app");
  if (!root) return;
  const { runId, filter = "OPEN" } = root.dataset, canWrite = root.dataset.canWrite === "true";
  const pane = document.getElementById("inspector-pane"), modal = document.getElementById("shortcut-modal");
  const rows = () => [...document.querySelectorAll(".queue-row:not(.collapsing)")];
  const toast = (msg, ok = true) => {
    const el = document.getElementById("toast"); el.textContent = msg;
    el.className = `fixed bottom-5 right-5 z-50 px-3.5 py-2 rounded-lg text-xs font-medium border shadow-xl ${ok ? "bg-[#161626] border-[#7C3AED]/60 text-slate-100" : "bg-rose-950/90 border-rose-500/60 text-rose-100"}`;
    clearTimeout(window._t); window._t = setTimeout(() => el.classList.add("hidden-toast"), 2200);
  };
  async function selectRow(el) {
    if (!el) return;
    document.querySelectorAll(".queue-row.active").forEach(r => r.classList.remove("active"));
    el.classList.add("active"); el.scrollIntoView({ block: "nearest", behavior: "smooth" });
    const res = await fetch(`/triage/${runId}/item/${el.dataset.itemId}`);
    if (!res.ok) return;
    pane.innerHTML = await res.text(); pane.classList.remove("pane-enter"); void pane.offsetWidth; pane.classList.add("pane-enter");
    if (window.lucide) lucide.createIcons();
    history.replaceState(null, "", `?run_id=${runId}&filter=${filter}&item=${el.dataset.itemId}`);
  }
  const step = d => { const l = rows(); if (l.length) selectRow(l[Math.max(0, Math.min(l.length - 1, l.findIndex(r => r.classList.contains("active")) + d))]); };
  const syncStats = s => {
    document.getElementById("progress-label").textContent = `${s.cleared_exceptions} / ${s.total_exceptions} cleared`;
    document.getElementById("progress-fill").style.width = `${s.progress_pct}%`;
    Object.entries(s.counts).forEach(([k, v]) => { const b = document.getElementById(`cnt-${k}`); if (b) b.textContent = v; });
  };
  async function mutate(action) {
    if (!canWrite) return toast("Read-only Auditor role cannot modify records.", false);
    const active = document.querySelector(".queue-row.active"); if (!active) return;
    if (action === "FUZZY_APPROVE" && !document.querySelector("[data-fuzzy-btn]")) return toast("No fuzzy match suggested.", false);
    const note = (document.getElementById("resolution-note")?.value || "").trim();
    const res = await fetch(`/api/runs/${runId}/items/${active.dataset.itemId}/action`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ action, note }) });
    const data = await res.json(); if (!res.ok) return toast(data.detail || "Action failed", false);
    syncStats(data.stats); toast(data.toast);
    const curIdx = rows().indexOf(active), rem = rows().filter(r => !data.affected_ids.includes(Number(r.dataset.itemId)));
    data.affected_ids.forEach(id => { const r = document.querySelector(`.queue-row[data-item-id="${id}"]`); if (r) { r.classList.add("collapsing"); setTimeout(() => r.remove(), 250); } });
    if (filter !== "RESOLVED" && filter !== "MATCHED") {
      if (rem.length) selectRow(rem[Math.min(curIdx, rem.length - 1)]);
      else if (data.stats.inbox_zero) { const z = await fetch(`/triage/${runId}/inbox-zero`); if (z.ok) { pane.innerHTML = await z.text(); lucide?.createIcons(); } }
      else pane.innerHTML = `<div class="h-full flex items-center justify-center text-sm text-slate-400">No remaining items in this filter.</div>`;
    } else selectRow(active);
  }
  document.addEventListener("click", e => {
    const r = e.target.closest(".queue-row"); if (r) return selectRow(r);
    const a = e.target.closest("[data-action]"); if (a) return mutate(a.dataset.action);
    if (e.target.closest("[data-toggle-help]")) modal?.classList.toggle("hidden");
  });
  document.addEventListener("keydown", e => {
    if (e.key === "Escape") { modal?.classList.add("hidden"); document.activeElement?.blur(); return; }
    if (["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName) || e.metaKey || e.ctrlKey || e.altKey) return;
    const map = { j: () => step(1), arrowdown: () => step(1), k: () => step(-1), arrowup: () => step(-1), r: () => mutate("RESOLVE"), i: () => mutate("IGNORE"), f: () => mutate("FUZZY_APPROVE"), n: () => document.getElementById("resolution-note")?.focus(), "/": () => document.getElementById("queue-search")?.focus(), "?": () => modal?.classList.toggle("hidden") };
    const fn = map[e.key.toLowerCase()]; if (fn) { e.preventDefault(); fn(); }
  });
  document.querySelector(".queue-row.active")?.scrollIntoView({ block: "nearest" });
})();
