"use strict";
const $ = (s) => document.querySelector(s);
const api = async (url, opts) => {
  const r = await fetch(url, opts && { method: opts.method || "GET",
    headers: { "Content-Type": "application/json" },
    body: opts.body ? JSON.stringify(opts.body) : undefined });
  return r.json();
};
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const lines = (t) => (t || "").split("\n").map((x) => x.trim()).filter(Boolean);

// --- tabs -------------------------------------------------------------------
document.querySelectorAll("nav button").forEach((b) =>
  b.addEventListener("click", () => {
    document.querySelectorAll("nav button").forEach((x) => x.classList.remove("active"));
    document.querySelectorAll(".tab").forEach((x) => x.classList.remove("active"));
    b.classList.add("active");
    $("#" + b.dataset.tab).classList.add("active");
    if (b.dataset.tab === "scan") loadProgramOptions();
    if (b.dataset.tab === "runs") loadRuns();
    if (b.dataset.tab === "programs") loadPrograms();
  }));

// --- programs ---------------------------------------------------------------
async function loadPrograms() {
  const progs = await api("/api/programs");
  $("#progList").innerHTML = progs.length ? progs.map((p) => `
    <div class="item">
      <div><b>${esc(p.name)}</b>
        <div class="meta">${(p.in_scope || []).length} in-scope · ${(p.out_scope || []).length} out</div></div>
      <div class="row">
        <button class="ghost sm" data-edit="${p.id}">edit</button>
        <button class="ghost sm" data-del="${p.id}">del</button>
      </div>
    </div>`).join("") : '<p class="muted">No programs yet.</p>';
  progs.forEach((p) => {
    const e = $(`[data-edit="${p.id}"]`); if (e) e.onclick = () => fillForm(p);
    const d = $(`[data-del="${p.id}"]`); if (d) d.onclick = async () => {
      if (confirm("Delete program " + p.name + "?")) { await api("/api/programs/" + p.id, { method: "DELETE" }); loadPrograms(); }
    };
  });
}
function fillForm(p) {
  $("#progId").value = p.id; $("#progName").value = p.name;
  $("#inScope").value = (p.in_scope || []).join("\n");
  $("#outScope").value = (p.out_scope || []).join("\n");
}
$("#progReset").onclick = () => { $("#progForm").reset(); $("#progId").value = ""; };
$("#progForm").onsubmit = async (e) => {
  e.preventDefault();
  const payload = { name: $("#progName").value.trim(),
    in_scope: lines($("#inScope").value), out_scope: lines($("#outScope").value) };
  const id = $("#progId").value;
  if (id) await api("/api/programs/" + id, { method: "PUT", body: payload });
  else await api("/api/programs", { method: "POST", body: payload });
  $("#progForm").reset(); $("#progId").value = ""; loadPrograms();
};

// --- scan launch ------------------------------------------------------------
async function loadProgramOptions() {
  const progs = await api("/api/programs");
  $("#scanProgram").innerHTML = progs.map((p) =>
    `<option value="${p.id}">${esc(p.name)}</option>`).join("")
    || '<option value="">(add a program first)</option>';
}
$("#optAuth").onchange = () => { $("#launchBtn").disabled = !$("#optAuth").checked; };
$("#launchBtn").onclick = async () => {
  const programId = $("#scanProgram").value;
  if (!programId) { $("#scanMsg").textContent = "Add a program first."; return; }
  $("#launchBtn").disabled = true; $("#scanMsg").textContent = "Launching…";
  const res = await api("/api/runs", { method: "POST", body: {
    programId, authorized: true,
    options: { active: $("#optActive").checked, ports: $("#optPorts").checked,
      rate: Number($("#optRate").value) || 20, severity: $("#optSeverity").value.trim() } } });
  if (res.error) { $("#scanMsg").textContent = "Error: " + res.error; $("#launchBtn").disabled = false; return; }
  $("#scanMsg").textContent = "Started: " + res.name;
  $("#optAuth").checked = false;
  document.querySelector('nav [data-tab="runs"]').click();
  openRun(res.id);
};

// --- runs -------------------------------------------------------------------
let pollTimer = null;
async function loadRuns() {
  const runs = await api("/api/runs");
  $("#runList").innerHTML = runs.length ? runs.map((r) => `
    <div class="item" data-run="${r.id}">
      <div><b>${esc(r.program)}</b><div class="meta">${esc(r.name)}<br>${esc(r.startedAt)}</div></div>
      <span class="badge ${r.status}">${r.status}</span>
    </div>`).join("") : '<p class="muted">No runs yet.</p>';
  runs.forEach((r) => { const el = $(`[data-run="${r.id}"]`); if (el) el.onclick = () => openRun(r.id); });
}
async function openRun(id) {
  if (pollTimer) clearInterval(pollTimer);
  const render = async () => {
    const [logR, find] = await Promise.all([
      api("/api/runs/" + id + "/log"), api("/api/runs/" + id + "/findings")]);
    const st = find.state || {};
    const conf = (st.findings || []).filter((f) => ["nuclei-dast", "dalfox", "open-redirect-check"].includes(f.source));
    const passive = (st.findings || []).filter((f) => !["nuclei-dast", "dalfox", "open-redirect-check"].includes(f.source));
    const vq = st.verify_queue || [];
    const byType = {}; vq.forEach((i) => (byType[i.type] = byType[i.type] || []).push(i.url));
    $("#runDetail").innerHTML = `
      <div class="row" style="justify-content:space-between">
        <h3 style="margin:0">${esc(st.started ? "run" : id.slice(0, 8))} · <span class="badge ${logR.status}">${logR.status}</span></h3>
        ${logR.status === "running" ? '<button class="ghost sm" id="stopBtn">stop</button>' : ""}
      </div>
      <div class="meta">subs ${st.subdomains ?? "–"} · live ${st.live ?? "–"} · urls ${st.urls ?? "–"} · findings ${(st.findings || []).length} · verify ${vq.length}</div>
      ${conf.length ? `<h4 style="color:var(--danger)">Confirmed by active testing</h4>${tbl(conf, true)}` : ""}
      ${passive.length ? `<h4>Known-vuln / misconfig</h4>${tbl(passive, false)}` : ""}
      ${Object.keys(byType).length ? `<h4 style="color:var(--warn)">Manual-verify queue</h4>${
        Object.entries(byType).map(([t, us]) => `<div class="qgroup"><h4>${esc(t)} (${us.length})</h4>${
          us.slice(0, 25).map((u) => `<div>${esc(u)}</div>`).join("")}${us.length > 25 ? `<div>…+${us.length - 25} more</div>` : ""}</div>`).join("")}` : ""}
      <details><summary>Live log</summary><pre class="log">${esc(logR.log) || "(waiting…)"}</pre></details>`;
    const sb = $("#stopBtn"); if (sb) sb.onclick = async () => { await api("/api/runs/" + id + "/stop", { method: "POST" }); };
    if (logR.status !== "running" && pollTimer) { clearInterval(pollTimer); pollTimer = null; loadRuns(); }
  };
  await render();
  pollTimer = setInterval(render, 2500);
}
function tbl(rows, confirmed) {
  return `<table><tr><th>Sev</th><th>${confirmed ? "Bug" : "Name"}</th><th>URL</th><th>Src</th></tr>${
    rows.map((f) => `<tr><td><span class="sev ${f.severity}">${esc(f.severity)}</span></td>
      <td>${esc(f.name)}</td><td style="word-break:break-all">${esc(f.url)}</td>
      <td>${esc(f.source || f.template || "")}</td></tr>`).join("")}</table>`;
}

// init
loadPrograms();
