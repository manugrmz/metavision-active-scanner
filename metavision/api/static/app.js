/* ============================================================
   METAVISION · dashboard logic
   ============================================================ */
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const SEVERITY_LABEL = {
  critical: "Crítica", high: "Alta", medium: "Media", low: "Baja", info: "Informativa",
};
const STATUS_LABEL = {
  queued: "en cola", running: "escaneando", finished: "completado",
  failed: "fallido", cancelled: "cancelado",
};
const TRIAGE_LABEL = {
  open: "Abierto", confirmed: "Confirmado", false_positive: "Falso positivo",
  fixed: "Corregido", accepted: "Aceptado",
};

const state = {
  catalog: [],
  selectedModules: new Set(),
  profile: "normal",
  scans: [],
  current: null,
  currentId: null,
  filter: "all",
  query: "",
  moduleFilter: "",
  stream: null,
  logLines: [],
};

/* ------------------------------------------------------------ helpers */
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key === "html") node.innerHTML = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value);
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const body = await response.json();
      detail = body.detail || detail;
    } catch { /* ignore */ }
    throw new Error(detail);
  }
  return response.status === 204 ? null : response.json();
}

function toast(message, kind = "info") {
  const node = el("div", { class: `toast ${kind}`, text: message });
  document.body.append(node);
  requestAnimationFrame(() => node.classList.add("show"));
  setTimeout(() => {
    node.classList.remove("show");
    setTimeout(() => node.remove(), 300);
  }, 4200);
}

function fmtTime(timestamp) {
  if (!timestamp) return "—";
  return new Date(timestamp * 1000).toLocaleString("es-ES", {
    day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit",
  });
}

function shortHost(target) {
  try { return new URL(target).host; } catch { return target; }
}

/* ------------------------------------------------------------ init */
async function init() {
  bindForm();
  bindFilters();
  await Promise.all([loadCatalog(), loadScans(), checkHealth()]);
  setInterval(() => { checkHealth(); }, 15000);
  setInterval(() => {
    if (state.scans.some((s) => s.status === "running" || s.status === "queued")) loadScans();
  }, 4000);
}

async function checkHealth() {
  const pill = $("#api-status");
  try {
    const health = await api("/api/health");
    pill.className = "pill online";
    pill.innerHTML = "";
    pill.append(el("i", { class: "led" }), document.createTextNode(`API v${health.version}`));
  } catch {
    pill.className = "pill offline";
    pill.innerHTML = "";
    pill.append(el("i", { class: "led" }), document.createTextNode("API no disponible"));
  }
}

async function loadCatalog() {
  state.catalog = await api("/api/modules");
  const chips = $("#module-chips");
  chips.innerHTML = "";
  for (const mod of state.catalog) {
    state.selectedModules.add(mod.name);
    const chip = el("button", {
      type: "button",
      class: "chip active",
      title: mod.title,
      text: mod.name,
      onclick: () => {
        if (state.selectedModules.has(mod.name)) {
          state.selectedModules.delete(mod.name);
        } else {
          state.selectedModules.add(mod.name);
        }
        syncModuleChips();
      },
    });
    chips.append(chip);
  }
  syncModuleChips();
  $("#toggle-modules").addEventListener("click", () => {
    const allSelected = state.selectedModules.size === state.catalog.length;
    state.selectedModules.clear();
    if (!allSelected) state.catalog.forEach((m) => state.selectedModules.add(m.name));
    syncModuleChips();
  });
}

function syncModuleChips() {
  $$("#module-chips .chip").forEach((chip, index) => {
    const name = state.catalog[index] && state.catalog[index].name;
    chip.classList.toggle("active", Boolean(name && state.selectedModules.has(name)));
  });
  const total = state.catalog.length;
  const selected = state.selectedModules.size;
  $("#toggle-modules").textContent = selected === total ? "todos" : `${selected}/${total}`;
}

/* ------------------------------------------------------------ form */
function bindForm() {
  const hints = {
    safe: "Solo reconocimiento y comprobaciones no intrusivas. Sin esperas ciegas.",
    normal: "Recon + inyección con confirmación por tiempo y OOB. Recomendado.",
    aggressive: "Más payloads, más profundidad y mayor concurrencia. Úsalo con cuidado.",
  };
  $$("#profile-group button").forEach((button) => {
    button.addEventListener("click", () => {
      $$("#profile-group button").forEach((b) => b.classList.remove("active"));
      button.classList.add("active");
      state.profile = button.dataset.profile;
      $("#profile-hint").textContent = hints[state.profile];
    });
  });

  $("#authorized").addEventListener("change", (event) => {
    $("#start-btn").disabled = !event.target.checked;
  });

  $("#scan-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const target = $("#target").value.trim();
    if (!/^https?:\/\//i.test(target)) {
      toast("El objetivo debe empezar por http:// o https://", "error");
      return;
    }
    if (!state.selectedModules.size) {
      toast("Selecciona al menos un módulo", "error");
      return;
    }
    const button = $("#start-btn");
    button.disabled = true;
    button.querySelector(".btn-label").textContent = "Lanzando…";
    button.querySelector(".spinner").hidden = false;

    const payload = {
      target,
      profile: state.profile,
      modules: [...state.selectedModules],
      authorized: true,
      allow_private: $("#opt-private").checked,
      oob: $("#opt-oob").checked,
      time_based: $("#opt-time").checked,
      verify_tls: $("#opt-tls").checked,
      concurrency: Number($("#opt-concurrency").value) || 10,
      rps: Number($("#opt-rps").value) || 0,
      max_pages: Number($("#opt-pages").value) || 30,
      timeout: Number($("#opt-timeout").value) || 12,
      browser: $("#opt-browser").checked,
      screenshots: $("#opt-screenshots").checked,
      openapi: $("#opt-openapi").value.trim() || null,
      wordlist: $("#opt-wordlist").value || null,
    };
    const loginUrl = $("#opt-login-url").value.trim();
    if (loginUrl) {
      payload.login_url = loginUrl;
      payload.login_data = {
        user: $("#opt-login-user").value,
        password: $("#opt-login-pass").value,
      };
      const check = $("#opt-login-check").value.trim();
      if (check) payload.login_check = check;
    }

    try {
      const created = await api("/api/scans", { method: "POST", body: JSON.stringify(payload) });
      toast(`Escaneo ${created.id} encolado`, "ok");
      await loadScans();
      selectScan(created.id);
    } catch (error) {
      toast(error.message, "error");
    } finally {
      button.disabled = !$("#authorized").checked;
      button.querySelector(".btn-label").textContent = "Iniciar escaneo";
      button.querySelector(".spinner").hidden = true;
    }
  });

  $("#refresh-scans").addEventListener("click", loadScans);
}

function bindFilters() {
  $("#search").addEventListener("input", (event) => {
    state.query = event.target.value.toLowerCase().trim();
    renderFindings();
  });
  $("#module-filter").addEventListener("change", (event) => {
    state.moduleFilter = event.target.value;
    renderFindings();
  });
}

/* ------------------------------------------------------------ scans list */
async function loadScans() {
  try {
    state.scans = await api("/api/scans?limit=60");
  } catch (error) {
    console.warn(error);
    return;
  }
  renderScanList();
}

function renderScanList() {
  const list = $("#scan-list");
  list.innerHTML = "";
  if (!state.scans.length) {
    list.append(el("p", { class: "empty-mini", text: "Sin escaneos todavía." }));
    return;
  }
  for (const scan of state.scans) {
    const counts = scan.summary && scan.summary.counts ? scan.summary.counts : {};
    const badges = SEVERITIES.filter((s) => counts[s] > 0).map((sev) =>
      el("span", { class: `si-count ${sev}`, text: `${counts[sev]} ${SEVERITY_LABEL[sev]}` })
    );
    const item = el(
      "div",
      {
        class: `scan-item${scan.id === state.currentId ? " active" : ""}`,
        onclick: () => selectScan(scan.id),
      },
      el("div", { class: "si-top" },
        el("span", { class: "si-target", title: scan.target, text: shortHost(scan.target) }),
        el("span", { class: `status-dot ${scan.status}` }),
      ),
      el("div", { class: "si-meta" },
        el("span", { text: STATUS_LABEL[scan.status] || scan.status }),
        el("span", { text: fmtTime(scan.started_at || scan.created_at) }),
      ),
      badges.length ? el("div", { class: "si-counts" }, ...badges) : null,
    );
    list.append(item);
  }
}

/* ------------------------------------------------------------ selection */
async function selectScan(id) {
  state.currentId = id;
  closeStream();
  renderScanList();
  try {
    const scan = await api(`/api/scans/${id}`);
    state.current = scan;
    renderScan(scan);
    if (scan.status === "running" || scan.status === "queued") openStream(id);
  } catch (error) {
    toast(error.message, "error");
  }
}

function closeStream() {
  if (state.stream) {
    state.stream.close();
    state.stream = null;
  }
}

function openStream(id) {
  if (!window.EventSource) return;
  const source = new EventSource(`/api/scans/${id}/events`);
  state.stream = source;
  source.onmessage = (event) => {
    let data;
    try { data = JSON.parse(event.data); } catch { return; }
    if (data.type === "progress") {
      updateProgress(data);
    } else if (data.type === "done") {
      closeStream();
      setTimeout(() => selectScan(id), 400);
      setTimeout(loadScans, 500);
    }
  };
  source.onerror = () => { closeStream(); };
}

function updateProgress(event) {
  $("#progress-panel").hidden = false;
  $("#progress-percent").textContent = `${event.percent || 0}%`;
  $("#progress-phase").textContent = event.message || event.phase || "…";
  $("#progress-bar").style.width = `${event.percent || 0}%`;
  if (event.message) {
    state.logLines.push(event.message);
    if (state.logLines.length > 9) state.logLines.shift();
    const log = $("#live-log");
    log.innerHTML = "";
    for (const line of state.logLines) log.append(el("div", { text: `› ${line}` }));
    log.scrollTop = log.scrollHeight;
  }
}

/* ------------------------------------------------------------ render scan */
function renderScan(scan) {
  $("#empty-state").hidden = true;
  $("#scan-view").hidden = false;
  $("#scan-target").textContent = scan.target;
  $("#scan-target").title = scan.target;

  const meta = $("#scan-meta");
  meta.innerHTML = "";
  meta.append(
    el("span", { text: `perfil ${scan.profile}` }),
    el("span", { text: `estado: ${STATUS_LABEL[scan.status] || scan.status}` }),
    el("span", { text: `inicio ${fmtTime(scan.started_at || scan.created_at)}` }),
  );
  if (scan.summary) {
    meta.append(
      el("span", { text: `${scan.summary.total} hallazgos` }),
      el("span", { text: `riesgo ${scan.summary.risk_score}/100` }),
      el("span", { text: `${scan.summary.duration_s}s` }),
    );
  }
  const options = scan.options || {};
  if (options.browser) meta.append(el("span", { text: "navegador" }));
  if (options.authenticated) meta.append(el("span", { text: "autenticado" }));
  if (options.openapi) meta.append(el("span", { text: "openapi" }));
  if (options.wordlist) meta.append(el("span", { text: "wordlist" }));

  $("#export-json").href = `/api/scans/${scan.id}/report.json`;
  $("#export-html").href = `/api/scans/${scan.id}/report.html`;
  $("#export-md").href = `/api/scans/${scan.id}/report.md`;
  $("#delete-scan").onclick = () => deleteScan(scan.id);
  setupDiff(scan);

  const running = scan.status === "running" || scan.status === "queued";
  $("#progress-panel").hidden = !running;
  if (running) {
    state.logLines = [];
    $("#live-log").innerHTML = "";
    $("#progress-bar").style.width = "2%";
    $("#progress-phase").textContent = "Escaneo en curso…";
    $("#progress-percent").textContent = "0%";
  }

  const result = scan.result;
  if (!result || !result.findings) {
    $("#summary").hidden = true;
    $("#results").hidden = true;
    if (scan.status === "failed") {
      toast(scan.error || "El escaneo falló", "error");
    }
    return;
  }

  state.currentFindings = result.findings;
  renderSummary(result.summary);
  renderModuleFilter(result.findings);
  renderSeverityFilter(result.summary.counts);
  renderFindings();
}

/* ------------------------------------------------------------ diff */
function setupDiff(scan) {
  const select = $("#diff-select");
  select.innerHTML = "";
  select.append(el("option", { value: "", text: "Comparar con…" }));
  for (const other of state.scans) {
    if (other.id === scan.id || other.status !== "finished" || !other.summary) continue;
    select.append(
      el("option", {
        value: other.id,
        text: `${shortHost(other.target)} · ${fmtTime(other.started_at || other.created_at)}`,
      })
    );
  }
  select.onchange = () => loadDiff(scan.id, select.value);
  if (select.options.length === 1) select.disabled = true;
  else select.disabled = false;
  $("#diff-panel").hidden = true;
}

async function loadDiff(scanId, otherId) {
  const panel = $("#diff-panel");
  if (!otherId) {
    panel.hidden = true;
    return;
  }
  try {
    const diff = await api(`/api/scans/${scanId}/diff?against=${encodeURIComponent(otherId)}`);
    renderDiff(diff, otherId);
  } catch (error) {
    toast(error.message, "error");
  }
}

function renderDiff(diff, otherId) {
  const panel = $("#diff-panel");
  const other = state.scans.find((scan) => scan.id === otherId);
  panel.innerHTML = "";
  panel.append(
    el("div", { class: "diff-head" },
      `Comparado con ${other ? shortHost(other.target) : otherId} · `,
      el("b", { text: String(diff.counts.new) }), " nuevos · ",
      el("b", { text: String(diff.counts.fixed) }), " corregidos · ",
      el("b", { text: String(diff.counts.persistent) }), " persisten",
    ),
    el("div", { class: "diff-cards" },
      el("div", { class: "diff-card new" }, el("b", { text: String(diff.counts.new) }), "nuevos"),
      el("div", { class: "diff-card fixed" }, el("b", { text: String(diff.counts.fixed) }), "corregidos"),
      el("div", { class: "diff-card" }, el("b", { text: String(diff.counts.persistent) }), "persistentes"),
    ),
  );
  for (const [key, label] of [["new", "Nuevos"], ["fixed", "Corregidos"]]) {
    const items = diff[key] || [];
    if (!items.length) continue;
    const details = el("details", {}, el("summary", { text: `${label} (${items.length})` }));
    for (const finding of items.slice(0, 12)) {
      details.append(
        el("div", { class: "diff-item" },
          el("span", { class: `sev-badge ${finding.severity}`, text: finding.severity_label || finding.severity }),
          el("span", { text: finding.title }),
          el("span", { class: "diff-url", text: finding.url }),
        )
      );
    }
    panel.append(details);
  }
  panel.hidden = false;
}

function renderSummary(summary) {  const box = $("#summary");
  box.innerHTML = "";
  const risk = summary.risk_score || 0;
  const riskClass = risk >= 70 ? "critical-risk" : risk >= 40 ? "high-risk" : "";
  box.append(
    el("div", { class: `stat risk ${riskClass}` },
      el("div", { class: "n", text: `${risk}` }),
      el("div", { class: "l", text: `riesgo · ${summary.risk_level}` }),
    ),
    ...SEVERITIES.map((sev) =>
      el("div", { class: `stat ${sev}` },
        el("div", { class: "n", text: String(summary.counts[sev] || 0) }),
        el("div", { class: "l", text: SEVERITY_LABEL[sev] }),
      ),
    ),
  );
  box.hidden = false;
}

function renderSeverityFilter(counts) {
  const box = $("#sev-filters");
  box.innerHTML = "";
  const options = [{ key: "all", label: "Todos", count: Object.values(counts).reduce((a, b) => a + b, 0) }]
    .concat(SEVERITIES.map((sev) => ({ key: sev, label: SEVERITY_LABEL[sev], count: counts[sev] || 0 })));
  for (const option of options) {
    const button = el("button", {
      type: "button",
      class: `sev-btn${state.filter === option.key ? " active" : ""}`,
      onclick: () => {
        state.filter = option.key;
        $$("#sev-filters .sev-btn").forEach((b) => b.classList.remove("active"));
        button.classList.add("active");
        renderFindings();
      },
    }, option.label, el("span", { class: "count", text: String(option.count) }));
    box.append(button);
  }
}

function renderModuleFilter(findings) {
  const select = $("#module-filter");
  const modules = [...new Set(findings.map((f) => f.module))].sort();
  select.innerHTML = "";
  select.append(el("option", { value: "", text: "Todos los módulos" }));
  for (const mod of modules) {
    select.append(el("option", { value: mod, text: mod }));
  }
}

function renderFindings() {
  const box = $("#findings");
  box.innerHTML = "";
  const findings = (state.currentFindings || []).filter((finding) => {
    if (state.filter !== "all" && finding.severity !== state.filter) return false;
    if (state.moduleFilter && finding.module !== state.moduleFilter) return false;
    if (state.query) {
      const haystack = [
        finding.title, finding.url, finding.module, finding.cwe,
        finding.owasp, finding.description, finding.parameter,
      ].join(" ").toLowerCase();
      if (!haystack.includes(state.query)) return false;
    }
    return true;
  });

  $("#results").hidden = false;
  if (!findings.length) {
    box.append(el("div", { class: "no-results", text: "Ningún hallazgo coincide con el filtro." }));
    return;
  }
  for (const finding of findings) {
    box.append(renderFinding(finding));
  }
}

function renderFinding(finding) {
  const template = $("#finding-template");
  const node = template.content.firstElementChild.cloneNode(true);
  node.classList.add(`sev-${finding.severity}`);

  $(".sev-badge", node).textContent = SEVERITY_LABEL[finding.severity] || finding.severity;
  $(".sev-badge", node).classList.add(finding.severity);
  $(".finding-title", node).textContent = finding.title;

  const sub = $(".finding-sub", node);
  sub.append(
    el("span", { class: "mod", text: finding.module }),
    el("span", { text: finding.method }),
    el("span", { text: finding.url, title: finding.url }),
  );
  if (finding.parameter) sub.append(el("span", { text: `parámetro: ${finding.parameter}` }));

  $(".conf", node).textContent = finding.confidence_label || finding.confidence;
  $(".cvss", node).textContent = finding.cvss || "—";
  $(".cwe", node).textContent = finding.cwe || "—";
  $(".owasp", node).textContent = finding.owasp || "—";
  $(".finding-desc", node).textContent = finding.description || "";

  const triageState = $(".triage-state", node);
  const applyTriage = () => {
    const status = (finding.state && finding.state.status) || "open";
    triageState.textContent = TRIAGE_LABEL[status] || status;
    triageState.className = `triage-state ${status}`;
    $$(".triage-btn", node).forEach((button) =>
      button.classList.toggle("active", button.dataset.status === status)
    );
  };
  for (const button of $$(".triage-btn", node)) {
    button.addEventListener("click", async (event) => {
      event.stopPropagation();
      if (!state.currentId) return;
      try {
        await api(`/api/scans/${state.currentId}/findings/${finding.id}`, {
          method: "PATCH",
          body: JSON.stringify({ status: button.dataset.status }),
        });
        finding.state = { status: button.dataset.status, note: null };
        applyTriage();
        toast(`Marcado como ${TRIAGE_LABEL[button.dataset.status]}`, "ok");
      } catch (error) {
        toast(error.message, "error");
      }
    });
  }
  applyTriage();

  const impact = $(".impact-block", node);
  if (finding.impact) $("p", impact).textContent = finding.impact;
  else impact.remove();

  const remediation = $(".remediation", node);
  remediation.textContent = finding.remediation || "—";
  $(".payload-block", node).querySelector("pre").textContent = finding.payload || "—";
  if (!finding.payload) $(".payload-block", node).hidden = true;

  const pocBlock = $(".poc-block", node);
  if (finding.poc) {
    $("pre", pocBlock).textContent = finding.poc;
    $(".copy-btn", pocBlock).addEventListener("click", async (event) => {
      event.stopPropagation();
      try {
        await navigator.clipboard.writeText(finding.poc);
        event.target.textContent = "copiado";
        setTimeout(() => { event.target.textContent = "copiar"; }, 1500);
      } catch {
        toast("No se pudo copiar", "error");
      }
    });
  } else {
    pocBlock.remove();
  }

  const evidenceBox = $(".evidence", node);
  if (finding.evidence && finding.evidence.length) {
    for (const exchange of finding.evidence.slice(0, 2)) {
      evidenceBox.append(renderEvidence(exchange));
    }
  } else {
    $(".evidence-block", node).remove();
  }

  const tags = $(".tags", node);
  if (finding.tags && finding.tags.length) {
    for (const tag of finding.tags) tags.append(el("span", { class: "tag-chip", text: tag }));
  }
  if (finding.screenshots && finding.screenshots.length) {
    const block = el("div", { class: "block" }, el("h4", { text: "Capturas de evidencia" }));
    for (const shot of finding.screenshots) {
      block.append(el("div", { class: "kv", text: shot }));
    }
    $(".finding-body", node).append(block);
  }

  const body = $(".finding-body", node);
  const toggle = () => {
    body.hidden = !body.hidden;
    node.classList.toggle("open", !body.hidden);
  };
  $(".finding-top", node).addEventListener("click", toggle);
  $(".chev", node).addEventListener("click", (event) => { event.stopPropagation(); toggle(); });
  return node;
}

function renderEvidence(exchange) {
  const details = el("details");
  const summary = el("summary", {
    text: `${exchange.method} · HTTP ${exchange.status} · ${Math.round(exchange.elapsed_ms || 0)} ms`,
  });
  const pre = el("pre");
  const lines = [`${exchange.method} ${exchange.url}`];
  for (const [key, value] of Object.entries(exchange.request_headers || {})) {
    lines.push(`${key}: ${value}`);
  }
  if (exchange.request_body) lines.push("", exchange.request_body);
  lines.push("", `HTTP ${exchange.status}`);
  for (const [key, value] of Object.entries(exchange.response_headers || {})) {
    lines.push(`${key}: ${value}`);
  }
  if (exchange.response_excerpt) lines.push("", exchange.response_excerpt);
  if (exchange.error) lines.push("", `ERROR: ${exchange.error}`);
  pre.textContent = lines.join("\n");
  details.append(summary, pre);
  return details;
}

async function deleteScan(id) {
  if (!window.confirm("¿Borrar este escaneo y sus resultados?")) return;
  try {
    await api(`/api/scans/${id}`, { method: "DELETE" });
    toast("Escaneo borrado", "ok");
    closeStream();
    state.currentId = null;
    state.current = null;
    state.currentFindings = [];
    $("#scan-view").hidden = true;
    $("#empty-state").hidden = false;
    await loadScans();
  } catch (error) {
    toast(error.message, "error");
  }
}

init();
