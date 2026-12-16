const state = {
  authenticated: false,
  csrfToken: "",
  nodes: [],
  selectedNodeId: null,
  selectedMetrics: [],
  selectedProbes: [],
  liveStream: null,
  publicStatus: null,
  mode: "auto", // auto | admin | public
  autoRefresh: true,
  lastUpdatedAt: null,
  banner: null,
};

let refreshTimer = null;

const viewRoot = document.getElementById("view-root");
const navActions = document.getElementById("nav-actions");
const modalRoot = document.getElementById("modal-root");
const bannerRoot = document.getElementById("banner-root");

async function apiFetch(url, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (opts.body && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }
  if (["POST", "PATCH", "PUT", "DELETE"].includes((opts.method || "GET").toUpperCase()) && state.csrfToken) {
    headers["X-CSRF-Token"] = state.csrfToken;
  }
  const resp = await fetch(url, { ...opts, headers, credentials: "same-origin" });
  if (resp.status === 204) return null;
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(data?.error?.message || `HTTP ${resp.status}`);
  }
  return data;
}

function showBanner(message, type = "info") {
  state.banner = { message, type };
  renderBanner();
}

function clearBanner() {
  state.banner = null;
  renderBanner();
}

function renderBanner() {
  if (!state.banner) {
    bannerRoot.innerHTML = "";
    return;
  }
  bannerRoot.innerHTML = `
    <div class="banner ${state.banner.type}" role="status">
      <span>${escapeHTML(state.banner.message)}</span>
      <button type="button" class="icon-btn" id="btn-dismiss-banner" aria-label="Dismiss notification">✕</button>
    </div>
  `;
  document.getElementById("btn-dismiss-banner").onclick = clearBanner;
}

function applyThemePreference() {
  if (state.mode === "public" && state.publicStatus && (state.publicStatus.theme === "light" || state.publicStatus.theme === "dark")) {
    document.documentElement.setAttribute("data-theme", state.publicStatus.theme);
  } else {
    document.documentElement.removeAttribute("data-theme");
  }
}

function fmtPct(v) {
  return v == null || Number.isNaN(Number(v)) ? "--" : `${Number(v).toFixed(1)}%`;
}

function fmtNum(v, digits = 2) {
  return v == null || Number.isNaN(Number(v)) ? "--" : Number(v).toFixed(digits);
}

function fmtBytes(bytes) {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  let n = bytes;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n.toFixed(n >= 100 ? 0 : 1)} ${units[i]}`;
}

function fmtUptime(sec) {
  if (!sec || sec <= 0) return "--";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${sec % 60}s`;
}

function coreColor(pct) {
  if (pct >= 85) return "var(--red)";
  if (pct >= 60) return "var(--amber)";
  return "var(--green)";
}

function escapeHTML(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function openModal(html, focusSelector) {
  modalRoot.innerHTML = html;
  modalRoot.classList.remove("hidden");
  const dialog = modalRoot.querySelector(".modal");
  if (dialog) {
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
  }
  if (focusSelector) {
    const target = modalRoot.querySelector(focusSelector);
    if (target) target.focus();
  }
}

function closeModal() {
  modalRoot.classList.add("hidden");
  modalRoot.innerHTML = "";
}

modalRoot.addEventListener("click", (e) => {
  if (e.target === modalRoot) closeModal();
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !modalRoot.classList.contains("hidden")) {
    closeModal();
  }
});

function syncRefreshTimer() {
  if (refreshTimer) {
    clearInterval(refreshTimer);
    refreshTimer = null;
  }
  if (state.authenticated && state.mode === "admin" && state.autoRefresh) {
    refreshTimer = setInterval(async () => {
      try {
        await loadAdminNodes();
        render();
      } catch {
        // Ignore transient poll errors
      }
    }, 10000);
  }
}

async function init() {
  try {
    const me = await apiFetch("/api/v1/admin/auth/me");
    state.authenticated = true;
    state.csrfToken = me.csrf_token || "";
    state.mode = "admin";
    await loadAdminNodes();
  } catch {
    state.authenticated = false;
    await tryLoadPublic();
  }
  render();
  syncRefreshTimer();
}

async function tryLoadPublic() {
  try {
    state.publicStatus = await apiFetch("/api/v1/public/status");
    if (state.mode === "auto") state.mode = "public";
  } catch {
    state.publicStatus = null;
    state.mode = "admin";
  }
}

async function loadAdminNodes() {
  const res = await apiFetch("/api/v1/admin/nodes");
  state.nodes = res.nodes || [];
  if (!state.selectedNodeId && state.nodes.length > 0) {
    state.selectedNodeId = state.nodes[0].id;
  }
  if (state.selectedNodeId) {
    const [m, p] = await Promise.all([
      apiFetch(`/api/v1/admin/nodes/${encodeURIComponent(state.selectedNodeId)}/metrics`),
      apiFetch(`/api/v1/admin/probes?node_id=${encodeURIComponent(state.selectedNodeId)}`),
    ]);
    state.selectedMetrics = m.metrics || [];
    state.selectedProbes = p.probes || [];
  } else {
    state.selectedMetrics = [];
    state.selectedProbes = [];
  }
  state.lastUpdatedAt = new Date();
}

function render() {
  applyThemePreference();
  renderBanner();
  renderNav();
  if (state.mode === "public" && state.publicStatus) {
    renderPublicView();
    return;
  }
  if (!state.authenticated) {
    renderLoginView();
    return;
  }
  renderAdminView();
}

function renderNav() {
  if (state.authenticated) {
    const timeLabel = state.lastUpdatedAt ? state.lastUpdatedAt.toLocaleTimeString([], { hour12: false }) : "--:--:--";
    navActions.innerHTML = `
      <span class="small mono" title="Last synced">${timeLabel}</span>
      <button type="button" id="btn-auto" aria-pressed="${state.autoRefresh}" class="${state.autoRefresh ? "active" : ""}">Auto 10s: ${state.autoRefresh ? "On" : "Off"}</button>
      <button type="button" id="btn-refresh">Refresh</button>
      <button type="button" id="btn-alerts">Alerts</button>
      <button type="button" id="btn-api-keys">API Keys</button>
      <button type="button" id="btn-backup-db">Backup DB</button>
      <button type="button" id="btn-public-view">Public View</button>
      <button type="button" id="btn-public-cfg">Public Settings</button>
      <button type="button" id="btn-add-node" class="primary">+ Add Node</button>
      <button type="button" id="btn-logout">Sign Out</button>
    `;
    document.getElementById("btn-auto").onclick = () => {
      state.autoRefresh = !state.autoRefresh;
      syncRefreshTimer();
      renderNav();
    };
    document.getElementById("btn-refresh").onclick = async () => {
      try {
        await loadAdminNodes();
        clearBanner();
        render();
      } catch (err) {
        showBanner(err.message, "error");
      }
    };
    document.getElementById("btn-alerts").onclick = () => openAlertsModal("channels");
    document.getElementById("btn-api-keys").onclick = openAPIKeysModal;
    document.getElementById("btn-backup-db").onclick = downloadHotBackup;
    document.getElementById("btn-public-view").onclick = async () => {
      await tryLoadPublic();
      if (!state.publicStatus) {
        showBanner("Public status page is currently disabled. Enable it in Public Settings first.", "info");
        return;
      }
      clearBanner();
      state.mode = "public";
      syncRefreshTimer();
      render();
    };
    document.getElementById("btn-public-cfg").onclick = openPublicConfigModal;
    document.getElementById("btn-add-node").onclick = openAddNodeModal;
    document.getElementById("btn-logout").onclick = async () => {
      await apiFetch("/api/v1/admin/auth/logout", { method: "POST" });
      state.authenticated = false;
      state.csrfToken = "";
      state.selectedNodeId = null;
      state.mode = "admin";
      clearBanner();
      syncRefreshTimer();
      render();
    };
  } else if (state.mode === "public") {
    navActions.innerHTML = `<button type="button" id="btn-admin-login">Admin Sign In</button>`;
    document.getElementById("btn-admin-login").onclick = () => {
      state.mode = "admin";
      clearBanner();
      render();
    };
  } else {
    navActions.innerHTML = state.publicStatus ? `<button type="button" id="btn-back-public">Public Status</button>` : "";
    const btn = document.getElementById("btn-back-public");
    if (btn) btn.onclick = () => { state.mode = "public"; render(); };
  }
}

function renderLoginView() {
  viewRoot.innerHTML = `
    <div class="card auth-box">
      <h2 style="margin-top:0;margin-bottom:6px;">Admin Sign In</h2>
      <p class="small" style="margin-top:0;">Pit-Viper is private by default. Sign in with your administrator password.</p>
      <form id="login-form">
        <label for="login-password">Password</label>
        <input id="login-password" type="password" required autocomplete="current-password" />
        <div id="login-err" class="err" role="alert"></div>
        <div class="row-end">
          <button type="submit" class="primary">Sign In</button>
        </div>
      </form>
    </div>
  `;
  document.getElementById("login-form").onsubmit = async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("login-err");
    errEl.textContent = "";
    try {
      const res = await apiFetch("/api/v1/admin/auth/login", {
        method: "POST",
        body: JSON.stringify({ username: "admin", password: document.getElementById("login-password").value }),
      });
      state.authenticated = true;
      state.csrfToken = res.csrf_token || "";
      state.mode = "admin";
      await loadAdminNodes();
      syncRefreshTimer();
      render();
    } catch (err) {
      errEl.textContent = err.message;
    }
  };
}

function renderProgressRow(label, pct, rightExtra, subText) {
  const safePct = pct == null || Number.isNaN(Number(pct)) ? 0 : Math.min(100, Math.max(0, Number(pct)));
  return `
    <div class="prog-row">
      <div class="prog-head">
        <span class="kv-label">${escapeHTML(label)}</span>
        <span class="kv-val mono">${rightExtra ? `<span class="small" style="margin-right:6px;">${escapeHTML(rightExtra)}</span>` : ""}<strong>${fmtPct(pct)}</strong></span>
      </div>
      <div class="prog-track" role="progressbar" aria-label="${escapeHTML(label)}" aria-valuenow="${safePct.toFixed(1)}" aria-valuemin="0" aria-valuemax="100">
        <div class="prog-fill" style="width:${safePct}%;background:${coreColor(safePct)}"></div>
      </div>
      ${subText ? `<div class="prog-sub mono">${escapeHTML(subText)}</div>` : ""}
    </div>
  `;
}

function renderAdminView() {
  if (state.nodes.length === 0) {
    viewRoot.innerHTML = `
      <div class="card">
        <h3 style="margin-top:0;">No nodes registered yet</h3>
        <p class="small">Click <strong>+ Add Node</strong> to generate a node ID and read-only agent secret.</p>
      </div>
    `;
    return;
  }

  const cards = state.nodes.map((n) => {
    const m = n.latest_metric;
    const d = m?.detail || {};
    const memSub = (m && n.mem_total_bytes > 0)
      ? `(${fmtBytes((m.mem_avg_pct / 100) * n.mem_total_bytes)} / ${fmtBytes(n.mem_total_bytes)})`
      : "";
    const diskSub = (m && n.disk_total_bytes > 0)
      ? `(${fmtBytes((m.disk_avg_pct / 100) * n.disk_total_bytes)} / ${fmtBytes(n.disk_total_bytes)})`
      : "";
    const osText = n.os_info
      ? (n.cpu_cores > 0 ? `${n.os_info} · ${n.cpu_cores}C` : n.os_info)
      : (n.cpu_cores > 0 ? `${n.cpu_cores} vCPU` : "--");
    const cpuExtra = m ? `peak ${fmtPct(m.cpu_max_pct)}` : "";
    const trafficText = n.traffic_quota_bytes > 0
      ? `↑ ${fmtBytes(n.used_tx_bytes || 0)}  ↓ ${fmtBytes(n.used_rx_bytes || 0)} (${fmtPct(n.traffic_used_pct)})`
      : `↑ ${fmtBytes(n.used_tx_bytes || 0)}  ↓ ${fmtBytes(n.used_rx_bytes || 0)}`;
    const netText = `↑ ${fmtBytes(m?.net_tx_rate || 0)}/s  ↓ ${fmtBytes(m?.net_rx_rate || 0)}/s`;
    const isSelected = state.selectedNodeId === n.id;

    return `
      <article class="card clickable ${isSelected ? "selected" : ""}" role="button" tabindex="0" aria-pressed="${isSelected}" data-node-id="${escapeHTML(n.id)}">
        <div class="card-head">
          <div class="node-title-wrap">
            ${n.public_region ? `<span class="region-pill">${escapeHTML(n.public_region)}</span>` : ""}
            <span class="node-title">${escapeHTML(n.name)}</span>
          </div>
          <div class="head-right">
            <span class="badge ${n.online ? "online" : "offline"}">${n.online ? "Online" : "Offline"}</span>
            <button type="button" class="icon-btn btn-del" aria-label="Delete ${escapeHTML(n.name)}" title="Delete node" data-del-id="${escapeHTML(n.id)}" data-del-name="${escapeHTML(n.name)}">✕</button>
          </div>
        </div>
        <div class="kv-row"><span class="kv-label">OS</span><span class="kv-val mono">${escapeHTML(osText)}</span></div>
        ${renderProgressRow("CPU", m?.cpu_avg_pct, cpuExtra, "")}
        ${renderProgressRow("Memory", m?.mem_avg_pct, "", memSub)}
        ${renderProgressRow("Disk", m?.disk_avg_pct, "", diskSub)}
        <div class="kv-row" style="margin-top:10px;"><span class="kv-label">Traffic</span><span class="kv-val mono">${escapeHTML(trafficText)}</span></div>
        <div class="kv-row"><span class="kv-label">Network</span><span class="kv-val mono">${escapeHTML(netText)}</span></div>
        <div class="kv-row" style="margin-bottom:0;"><span class="kv-label">Uptime</span><span class="kv-val mono">${escapeHTML(fmtUptime(d.uptime_sec))}</span></div>
      </article>
    `;
  }).join("");

  const detailHTML = renderBtopCockpit();
  viewRoot.innerHTML = `<div class="grid">${cards}</div>${detailHTML}`;

  const selectNode = async (id) => {
    stopLiveStream();
    state.selectedNodeId = id;
    await loadAdminNodes();
    render();
  };

  for (const el of viewRoot.querySelectorAll("[data-node-id]")) {
    el.onclick = (e) => {
      if (e.target.closest(".btn-del")) return;
      selectNode(el.getAttribute("data-node-id"));
    };
    el.onkeydown = (e) => {
      if ((e.key === "Enter" || e.key === " ") && !e.target.closest(".btn-del")) {
        e.preventDefault();
        selectNode(el.getAttribute("data-node-id"));
      }
    };
  }
  for (const btn of viewRoot.querySelectorAll(".btn-del")) {
    btn.onclick = (e) => {
      e.stopPropagation();
      openDeleteConfirmModal(btn.getAttribute("data-del-id"), btn.getAttribute("data-del-name"));
    };
  }
  const closeBtn = document.getElementById("btn-close-detail");
  if (closeBtn) closeBtn.onclick = () => { stopLiveStream(); state.selectedNodeId = null; render(); };
  const liveBtn = document.getElementById("btn-live-stream");
  if (liveBtn) liveBtn.onclick = () => startLiveStream(liveBtn.getAttribute("data-node-id"));
  const rotateBtn = document.getElementById("btn-rotate-secret");
  if (rotateBtn) {
    rotateBtn.onclick = () => openRotateSecretModal(rotateBtn.getAttribute("data-node-id"), rotateBtn.getAttribute("data-node-name"));
  }
  const addProbeBtn = document.getElementById("btn-add-probe");
  if (addProbeBtn) {
    addProbeBtn.onclick = () => openAddProbeModal(addProbeBtn.getAttribute("data-node-id"), addProbeBtn.getAttribute("data-node-name"));
  }
  for (const pDel of viewRoot.querySelectorAll(".btn-del-probe")) {
    pDel.onclick = async () => {
      const id = pDel.getAttribute("data-probe-id");
      try {
        await apiFetch(`/api/v1/admin/probes/${encodeURIComponent(id)}`, { method: "DELETE" });
        await loadAdminNodes();
        render();
        showBanner("Probe deleted. Agent will sync on next report.", "info");
      } catch (err) {
        showBanner(err.message, "error");
      }
    };
  }
}

function renderBtopCockpit() {
  if (!state.selectedNodeId) return "";
  const node = state.nodes.find((x) => x.id === state.selectedNodeId);
  if (!node) return "";

  const samples = state.selectedMetrics || [];
  const latest = node.latest_metric || samples[samples.length - 1] || {};
  const d = latest.detail || {};

  const cpuPeak = Math.max(0, ...samples.map((x) => x.cpu_max_pct || 0));
  const userPct = d.cpu_user_pct || 0;
  const sysPct = d.cpu_sys_pct || 0;
  const ioPct = d.cpu_iowait_pct || 0;
  const stealPct = d.cpu_steal_pct || 0;
  const corePcts = d.core_cpu_pcts || [];
  const coresHTML = corePcts.length > 0
    ? `<div class="cores-grid">${corePcts.map((pct, i) => `
        <div class="core-cell mono">
          <div class="core-top"><span>C${i}</span><span>${pct.toFixed(0)}%</span></div>
          <div class="core-bar"><div class="core-fill" style="width:${Math.min(100, pct)}%;background:${coreColor(pct)}"></div></div>
        </div>`).join("")}</div>`
    : `<div class="small" style="margin-bottom:10px;">Waiting for per-core breakdown...</div>`;

  const memTotal = node.mem_total_bytes || 0;
  const memUsedBytes = memTotal > 0 ? ((latest.mem_avg_pct || 0) / 100) * memTotal : 0;
  const memCachedBytes = d.mem_cached_bytes || 0;
  const memBufBytes = d.mem_buffers_bytes || 0;
  const usedBarPct = memTotal > 0 ? Math.min(100, (memUsedBytes / memTotal) * 100) : (latest.mem_avg_pct || 0);
  const cacheBarPct = memTotal > 0 ? Math.min(100 - usedBarPct, ((memCachedBytes + memBufBytes) / memTotal) * 100) : 0;
  const swapTotal = d.swap_total_bytes || 0;
  const swapUsed = d.swap_used_bytes || 0;
  const swapPct = swapTotal > 0 ? Math.min(100, (swapUsed / swapTotal) * 100) : 0;
  const memPeak = Math.max(0, ...samples.map((x) => x.mem_max_pct || 0));

  const diskTotal = node.disk_total_bytes || 0;
  const diskUsedBytes = diskTotal > 0 ? ((latest.disk_avg_pct || 0) / 100) * diskTotal : 0;
  const diskReadRates = samples.map((x) => x.detail?.disk_read_rate || 0);
  const diskWriteRates = samples.map((x) => x.detail?.disk_write_rate || 0);

  const netRxRates = samples.map((x) => x.net_rx_rate || 0);
  const netTxRates = samples.map((x) => x.net_tx_rate || 0);
  const totalTrafficUsed = (node.used_rx_bytes || 0) + (node.used_tx_bytes || 0);
  const trafficBarPct = node.traffic_used_pct != null ? Math.min(100, node.traffic_used_pct) : 0;

  return `
    <section class="btop-panel" aria-label="Node telemetry detail">
      <div class="btop-header">
        <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
          <h2 style="margin:0;font-size:1.1rem;">${escapeHTML(node.name)}</h2>
          <span class="badge ${node.online ? "online" : "offline"}">${node.online ? "Online" : "Offline"}</span>
          <span class="small mono">${samples.length} samples (1h)</span>
        </div>
        <div class="btop-pills mono">
          <span class="btop-pill">Up: ${fmtUptime(d.uptime_sec)}</span>
          <span class="btop-pill">Load: ${fmtNum(latest.load1_avg, 2)} / ${fmtNum(d.load5, 2)} / ${fmtNum(d.load15, 2)}</span>
          <span class="btop-pill">Tasks: ${d.tasks_running || 0}/${d.tasks_total || 0}</span>
          ${d.temp_c ? `<span class="btop-pill">Temp: ${d.temp_c.toFixed(1)}°C</span>` : ""}
          <button type="button" id="btn-rotate-secret" data-node-id="${escapeHTML(node.id)}" data-node-name="${escapeHTML(node.name)}">Rotate Secret</button>
          <button type="button" id="btn-close-detail">Close</button>
        </div>
      </div>
      <div class="btop-header">
        <button type="button" id="btn-live-stream" data-node-id="${escapeHTML(node.id)}">Start 1s Live Stream</button>
        <span id="live-stream-output" class="small" aria-live="polite">Live stream is off.</span>
      </div>

      <div class="btop-grid">
        <div class="btop-box">
          <div class="btop-box-title">
            <span>CPU (${node.cpu_cores || corePcts.length || "--"} vCPU)</span>
            <span class="mono">Avg ${fmtPct(latest.cpu_avg_pct)} · Peak ${fmtPct(cpuPeak)}</span>
          </div>
          <div class="bar-wrap" style="margin-bottom:8px;">
            <div class="bar-fill" style="width:${Math.min(100, userPct)}%;background:var(--accent)"></div>
            <div class="bar-fill" style="width:${Math.min(100, sysPct)}%;background:var(--purple)"></div>
            <div class="bar-fill" style="width:${Math.min(100, ioPct)}%;background:var(--amber)"></div>
            <div class="bar-fill" style="width:${Math.min(100, stealPct)}%;background:var(--red)"></div>
          </div>
          <div class="legend-row mono">
            <span class="legend-item"><span class="swatch" style="background:var(--accent)"></span>user ${userPct.toFixed(1)}%</span>
            <span class="legend-item"><span class="swatch" style="background:var(--purple)"></span>sys ${sysPct.toFixed(1)}%</span>
            <span class="legend-item"><span class="swatch" style="background:var(--amber)"></span>iowait ${ioPct.toFixed(1)}%</span>
            <span class="legend-item"><span class="swatch" style="background:var(--red)"></span>steal ${stealPct.toFixed(1)}%</span>
          </div>
          ${coresHTML}
          ${renderDualChart(samples.map((x) => x.cpu_avg_pct || 0), samples.map((x) => x.cpu_max_pct || 0), "var(--accent)", "var(--accent)", 100, true, (v) => `${v.toFixed(0)}%`)}
        </div>

        <div class="btop-box">
          <div class="btop-box-title">
            <span>Memory &amp; Swap</span>
            <span class="mono">${fmtBytes(memUsedBytes)} / ${fmtBytes(memTotal)} (${fmtPct(latest.mem_avg_pct)})</span>
          </div>
          <div class="bar-wrap" style="margin-bottom:8px;">
            <div class="bar-fill" style="width:${usedBarPct}%;background:var(--green)"></div>
            <div class="bar-fill" style="width:${cacheBarPct}%;background:var(--teal)"></div>
          </div>
          <div class="legend-row mono">
            <span class="legend-item"><span class="swatch" style="background:var(--green)"></span>Used ${fmtBytes(memUsedBytes)}</span>
            <span class="legend-item"><span class="swatch" style="background:var(--teal)"></span>Cache/Buf ${fmtBytes(memCachedBytes + memBufBytes)}</span>
            <span class="legend-item">Peak ${fmtPct(memPeak)}</span>
          </div>
          <div class="small mono" style="margin-bottom:4px;">Swap: ${swapTotal > 0 ? `${fmtBytes(swapUsed)} / ${fmtBytes(swapTotal)} (${swapPct.toFixed(1)}%)` : "None"}</div>
          <div class="bar-wrap" style="margin-bottom:10px;">
            <div class="bar-fill" style="width:${swapPct}%;background:var(--amber)"></div>
          </div>
          ${renderDualChart(samples.map((x) => x.mem_avg_pct || 0), samples.map((x) => x.mem_max_pct || 0), "var(--green)", "var(--green)", 100, true, (v) => `${v.toFixed(0)}%`)}
        </div>

        <div class="btop-box">
          <div class="btop-box-title">
            <span>Disk &amp; Block I/O</span>
            <span class="mono">${fmtBytes(diskUsedBytes)} / ${fmtBytes(diskTotal)} (${fmtPct(latest.disk_avg_pct)})</span>
          </div>
          <div class="bar-wrap" style="margin-bottom:8px;">
            <div class="bar-fill" style="width:${Math.min(100, latest.disk_avg_pct || 0)}%;background:var(--amber)"></div>
          </div>
          <div class="legend-row mono">
            <span class="legend-item"><span class="swatch" style="background:var(--teal)"></span>Read ${fmtBytes(d.disk_read_rate || 0)}/s</span>
            <span class="legend-item"><span class="swatch" style="background:var(--amber)"></span>Write ${fmtBytes(d.disk_write_rate || 0)}/s</span>
          </div>
          ${renderDualChart(diskReadRates, diskWriteRates, "var(--teal)", "var(--amber)", null, false, (v) => `${fmtBytes(v)}/s`)}
        </div>

        <div class="btop-box">
          <div class="btop-box-title">
            <span>Network &amp; Billing Cycle</span>
            <span class="mono">↓ ${fmtBytes(latest.net_rx_rate || 0)}/s · ↑ ${fmtBytes(latest.net_tx_rate || 0)}/s</span>
          </div>
          <div class="legend-row mono">
            <span class="legend-item"><span class="swatch" style="background:var(--green)"></span>Rx ${fmtBytes(node.used_rx_bytes || 0)}</span>
            <span class="legend-item"><span class="swatch" style="background:var(--purple)"></span>Tx ${fmtBytes(node.used_tx_bytes || 0)}</span>
            <span class="legend-item">Cycle: ${fmtBytes(totalTrafficUsed)}${node.traffic_quota_bytes > 0 ? ` / ${fmtBytes(node.traffic_quota_bytes)}` : ""} (Day ${node.billing_reset_day})</span>
          </div>
          ${node.traffic_quota_bytes > 0 ? `<div class="bar-wrap" style="margin-bottom:10px;"><div class="bar-fill" style="width:${trafficBarPct}%;background:var(--accent)"></div></div>` : ""}
          ${renderDualChart(netRxRates, netTxRates, "var(--green)", "var(--purple)", null, false, (v) => `${fmtBytes(v)}/s`)}
        </div>
      </div>

      ${renderProbesSection(node)}
    </section>
  `;
}

function stopLiveStream() {
  if (state.liveStream) state.liveStream.close();
  state.liveStream = null;
}

function startLiveStream(nodeID) {
  stopLiveStream();
  const target = document.getElementById("live-stream-output");
  if (!target) return;
  target.textContent = "Connecting…";
  const stream = new EventSource(`/api/v1/admin/nodes/${encodeURIComponent(nodeID)}/stream`);
  state.liveStream = stream;
  stream.onmessage = (event) => {
    const m = JSON.parse(event.data);
    const containers = m.containers || [];
    target.textContent = `CPU ${fmtPct(m.cpu_avg_pct)} · RAM ${fmtPct(m.mem_avg_pct)} · Load ${Number(m.load1_avg || 0).toFixed(2)} · ${containers.length} containers · ${new Date(Number(m.ts)*1000).toLocaleTimeString()}`;
  };
  stream.onerror = () => { if (target.isConnected) target.textContent = "Live stream reconnecting…"; };
}

function renderProbesSection(node) {
  const probes = state.selectedProbes || [];
  const rows = probes.map((p) => {
    let statusBadge = `<span class="region-pill">Pending</span>`;
    if (p.latest_ok === true) {
      statusBadge = `<span class="badge online">${p.latest_latency_ms ?? 0} ms</span>`;
    } else if (p.latest_ok === false) {
      statusBadge = `<span class="badge offline">Down</span>`;
    }
    let tlsBadge = "";
    if (p.latest_tls_expire_days != null) {
      const days = p.latest_tls_expire_days;
      const cls = days <= 3 ? "bad" : (days <= 14 ? "warn" : "ok");
      tlsBadge = `<span class="tls-pill ${cls} mono">TLS ${days}d</span>`;
    }
    return `
      <div class="probe-row">
        <div class="probe-main">
          <span class="region-pill mono">${escapeHTML(p.kind.toUpperCase())}</span>
          <strong>${escapeHTML(p.name)}</strong>
          <span class="small mono">${escapeHTML(p.target)}</span>
          <span class="small mono">(${p.interval_sec}s)</span>
        </div>
        <div class="probe-meta">
          ${tlsBadge}
          ${statusBadge}
          <button type="button" class="icon-btn btn-del-probe" data-probe-id="${escapeHTML(p.id)}" aria-label="Delete probe ${escapeHTML(p.name)}" title="Delete probe">✕</button>
        </div>
      </div>
    `;
  }).join("");

  return `
    <div class="btop-box" style="margin-top:14px;">
      <div class="btop-box-title">
        <span>Network &amp; TLS Probes (${probes.length} / 32)</span>
        <button type="button" id="btn-add-probe" data-node-id="${escapeHTML(node.id)}" data-node-name="${escapeHTML(node.name)}">+ Add Probe</button>
      </div>
      ${probes.length > 0 ? `<div class="probe-list">${rows}</div>` : `<div class="small">No probes configured for this node. Add ICMP, TCP, HTTP, or HTTPS probes (min interval 15s).</div>`}
    </div>
  `;
}

function renderDualChart(seriesA, seriesB, colorA, colorB, fixedMax, dashedB, formatAxis) {
  if (!seriesA || seriesA.length === 0) {
    return `<svg class="spark" viewBox="0 0 300 100"><text x="12" y="55" fill="currentColor" opacity="0.55" font-size="12">Waiting for telemetry...</text></svg>`;
  }
  const maxVal = fixedMax || Math.max(1, ...seriesA, ...(seriesB || []));
  const toPoints = (arr) => {
    const step = arr.length > 1 ? 300 / (arr.length - 1) : 300;
    return arr.map((v, i) => {
      const x = (i * step).toFixed(1);
      const y = (92 - (Math.max(0, v || 0) / maxVal) * 80).toFixed(1);
      return `${x},${y}`;
    }).join(" ");
  };
  const gridLines = `
    <line x1="0" y1="52" x2="300" y2="52" stroke="currentColor" stroke-opacity="0.08" stroke-dasharray="3 3" />
    <line x1="0" y1="12" x2="300" y2="12" stroke="currentColor" stroke-opacity="0.08" stroke-dasharray="3 3" />
  `;
  const lineB = seriesB && seriesB.length === seriesA.length
    ? `<polyline fill="none" stroke="${colorB}" stroke-opacity="${dashedB ? "0.45" : "0.9"}" stroke-width="${dashedB ? "1.5" : "2"}" ${dashedB ? 'stroke-dasharray="4 3"' : ""} points="${toPoints(seriesB)}" />`
    : "";
  return `
    <div class="chart-wrap">
      <svg class="spark" viewBox="0 0 300 100" preserveAspectRatio="none">${gridLines}${lineB}<polyline fill="none" stroke="${colorA}" stroke-width="2" points="${toPoints(seriesA)}" /></svg>
      <div class="chart-axis mono"><span>0</span><span>1h window</span><span>Max ${escapeHTML(formatAxis(maxVal))}</span></div>
    </div>
  `;
}

function renderPublicView() {
  const pub = state.publicStatus;
  const cards = (pub.nodes || []).map((n) => `
    <div class="card">
      <div class="card-head">
        <div class="node-title-wrap">
          <span class="region-pill">${escapeHTML(n.region || "Global")}</span>
          <span class="node-title">${escapeHTML(n.alias)}</span>
        </div>
        <span class="badge ${n.online ? "online" : "offline"}">${n.online ? "Online" : "Offline"}</span>
      </div>
      ${renderProgressRow("CPU", n.cpu_pct, "", "")}
      ${renderProgressRow("Memory", n.mem_pct, "", "")}
      ${renderProgressRow("Disk", n.disk_pct, "", "")}
      ${n.traffic_used_pct != null ? renderProgressRow("Traffic Quota", n.traffic_used_pct, "", "") : ""}
      <div class="kv-row" style="margin-bottom:0;margin-top:8px;"><span class="kv-label">24h Uptime</span><span class="kv-val mono">${fmtPct(n.uptime_24h_pct)}</span></div>
      ${(n.probes && n.probes.length > 0) ? `
        <div class="probe-chips">
          ${n.probes.map((p) => `<span class="probe-chip ${p.ok ? "" : "down"}"><span class="dot"></span><span>${escapeHTML(p.name)}</span><span class="mono small">${p.ok ? `${p.latency_ms}ms` : "down"}</span></span>`).join("")}
        </div>` : ""}
    </div>
  `).join("");

  viewRoot.innerHTML = `
    <div style="margin-bottom:18px;">
      <h2 style="margin:0 0 4px 0;font-size:1.3rem;">${escapeHTML(pub.site_title)}</h2>
      ${pub.announcement ? `<div class="small">${escapeHTML(pub.announcement)}</div>` : ""}
    </div>
    <div class="grid">${cards || '<div class="card">No public nodes enabled.</div>'}</div>
  `;
}

function openDeleteConfirmModal(id, name) {
  openModal(`
    <div class="modal">
      <h3>Delete Node</h3>
      <p class="small">Remove <strong>${escapeHTML(name)}</strong> (<code>${escapeHTML(id)}</code>) and all its recorded metrics? This action cannot be undone.</p>
      <div class="row-end">
        <button type="button" id="del-cancel">Cancel</button>
        <button type="button" id="del-confirm" class="danger">Delete Node</button>
      </div>
    </div>
  `, "#del-cancel");
  document.getElementById("del-cancel").onclick = closeModal;
  document.getElementById("del-confirm").onclick = async () => {
    try {
      await apiFetch(`/api/v1/admin/nodes/${encodeURIComponent(id)}`, { method: "DELETE" });
      if (state.selectedNodeId === id) state.selectedNodeId = null;
      closeModal();
      await loadAdminNodes();
      render();
      showBanner(`Node "${name}" deleted.`, "info");
    } catch (err) {
      closeModal();
      showBanner(err.message, "error");
    }
  };
}

function showNodeEnvModal(title, subtitle, nodeID, secret) {
  const envSnippet = `PITVIPER_SERVER_URL=${location.origin}\nPITVIPER_NODE_ID=${nodeID}\nPITVIPER_AGENT_SECRET=${secret}`;
  openModal(`
    <div class="modal">
      <h3>${escapeHTML(title)}</h3>
      <p class="small">${escapeHTML(subtitle)}</p>
      <pre class="code mono" id="env-snippet">${escapeHTML(envSnippet)}</pre>
      <div class="row-end">
        <button type="button" id="n-copy">Copy Env</button>
        <button type="button" id="n-done" class="primary">Done</button>
      </div>
    </div>
  `, "#n-copy");
  document.getElementById("n-copy").onclick = async () => {
    try {
      await navigator.clipboard.writeText(envSnippet);
      document.getElementById("n-copy").textContent = "Copied!";
    } catch {
      document.getElementById("n-copy").textContent = "Select & Copy Above";
    }
  };
  document.getElementById("n-done").onclick = closeModal;
}

function openRotateSecretModal(id, name) {
  openModal(`
    <div class="modal">
      <h3>Rotate Agent Secret</h3>
      <p class="small">Issue a new HMAC secret for <strong>${escapeHTML(name)}</strong>? The previous secret stops working immediately, and you will need to update <code>/etc/pit-viper/agent.env</code> on that host.</p>
      <div class="row-end">
        <button type="button" id="rot-cancel">Cancel</button>
        <button type="button" id="rot-confirm" class="danger">Rotate Secret</button>
      </div>
    </div>
  `, "#rot-cancel");
  document.getElementById("rot-cancel").onclick = closeModal;
  document.getElementById("rot-confirm").onclick = async () => {
    try {
      const res = await apiFetch(`/api/v1/admin/nodes/${encodeURIComponent(id)}/rotate-secret`, { method: "POST" });
      showNodeEnvModal("Secret Rotated", "Update /etc/pit-viper/agent.env and restart the agent:", res.id, res.agent_secret);
    } catch (err) {
      closeModal();
      showBanner(err.message, "error");
    }
  };
}

function openAddNodeModal() {
  openModal(`
    <div class="modal">
      <h3>Register New Node</h3>
      <form id="add-node-form">
        <label for="n-name">Node Name</label>
        <input id="n-name" required placeholder="tokyo-vps-256m" />
        <label for="n-quota">Monthly Quota (GiB, 0 = unlimited)</label>
        <input id="n-quota" type="number" min="0" value="1000" />
        <label for="n-reset">Billing Reset Day (1-28)</label>
        <input id="n-reset" type="number" min="1" max="28" value="1" />
        <label for="n-alias">Public Alias (optional)</label>
        <input id="n-alias" placeholder="tokyo-edge" />
        <label class="check-label"><input id="n-pub" type="checkbox" /> Show on Public Status Page</label>
        <div id="n-err" class="err" role="alert"></div>
        <div class="row-end">
          <button type="button" id="n-cancel">Cancel</button>
          <button type="submit" class="primary">Create Node</button>
        </div>
      </form>
    </div>
  `, "#n-name");
  document.getElementById("n-cancel").onclick = closeModal;
  document.getElementById("add-node-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const quotaGiB = Number(document.getElementById("n-quota").value || 0);
      const created = await apiFetch("/api/v1/admin/nodes", {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("n-name").value,
          traffic_quota_bytes: Math.round(quotaGiB * 1024 * 1024 * 1024),
          billing_reset_day: Number(document.getElementById("n-reset").value || 1),
          public_enabled: document.getElementById("n-pub").checked,
          public_alias: document.getElementById("n-alias").value,
        }),
      });
      await loadAdminNodes();
      render();
      showNodeEnvModal("Node Created", "Save this secret now—it is shown only once. Add it to /etc/pit-viper/agent.env:", created.id, created.agent_secret);
    } catch (err) {
      document.getElementById("n-err").textContent = err.message;
    }
  };
}

async function openPublicConfigModal() {
  const cfg = await apiFetch("/api/v1/admin/public-config");
  openModal(`
    <div class="modal">
      <h3>Public Status Page Settings</h3>
      <form id="pub-cfg-form">
        <label class="check-label"><input id="p-enabled" type="checkbox" ${cfg.enabled ? "checked" : ""} /> Enable Public Status Page</label>
        <label for="p-title">Site Title</label>
        <input id="p-title" value="${escapeHTML(cfg.site_title)}" />
        <label for="p-ann">Announcement</label>
        <input id="p-ann" value="${escapeHTML(cfg.announcement)}" />
        <label for="p-theme">Public Theme</label>
        <select id="p-theme">
          <option value="system" ${cfg.theme === "system" ? "selected" : ""}>System (Auto Light/Dark)</option>
          <option value="light" ${cfg.theme === "light" ? "selected" : ""}>Light</option>
          <option value="dark" ${cfg.theme === "dark" ? "selected" : ""}>Dark</option>
        </select>
        <div class="row-end">
          <button type="button" id="p-cancel">Cancel</button>
          <button type="submit" class="primary">Save</button>
        </div>
      </form>
    </div>
  `, "#p-title");
  document.getElementById("p-cancel").onclick = closeModal;
  document.getElementById("pub-cfg-form").onsubmit = async (e) => {
    e.preventDefault();
    await apiFetch("/api/v1/admin/public-config", {
      method: "PATCH",
      body: JSON.stringify({
        enabled: document.getElementById("p-enabled").checked,
        site_title: document.getElementById("p-title").value,
        announcement: document.getElementById("p-ann").value,
        theme: document.getElementById("p-theme").value,
      }),
    });
    closeModal();
    showBanner("Public status page settings saved.", "info");
  };
}

async function downloadHotBackup() {
  const btn = document.getElementById("btn-backup-db");
  if (btn) btn.disabled = true;
  try {
    const resp = await fetch("/api/v1/admin/system/backup", {
      method: "POST",
      headers: state.csrfToken ? { "X-CSRF-Token": state.csrfToken } : {},
      credentials: "same-origin",
    });
    if (!resp.ok) {
      const errData = await resp.json().catch(() => ({}));
      throw new Error(errData?.error?.message || `Backup failed (HTTP ${resp.status})`);
    }
    const blob = await resp.blob();
    const disp = resp.headers.get("Content-Disposition") || "";
    const match = disp.match(/filename="([^"]+)"/);
    const filename = match ? match[1] : `pit-viper-backup-${Date.now()}.db`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showBanner(`Hot SQLite backup downloaded (${filename}).`, "info");
  } catch (err) {
    showBanner(err.message, "error");
  } finally {
    if (btn) btn.disabled = false;
  }
}

function openAddProbeModal(nodeId, nodeName) {
  openModal(`
    <div class="modal">
      <h3>Add Probe · ${escapeHTML(nodeName)}</h3>
      <form id="add-probe-form">
        <label for="prb-name">Display Name (safe for public page)</label>
        <input id="prb-name" required placeholder="Main HTTPS" />
        <div class="form-grid-2">
          <div>
            <label for="prb-kind">Type</label>
            <select id="prb-kind">
              <option value="https">HTTPS (+ TLS Expiry)</option>
              <option value="http">HTTP</option>
              <option value="tcp">TCP Port</option>
              <option value="icmp">ICMP Ping</option>
            </select>
          </div>
          <div>
            <label for="prb-interval">Interval (sec, min 15)</label>
            <input id="prb-interval" type="number" min="15" value="60" />
          </div>
        </div>
        <label for="prb-target">Target (URL / host:port / IP)</label>
        <input id="prb-target" required placeholder="https://example.com" />
        <label for="prb-timeout">Timeout (ms)</label>
        <input id="prb-timeout" type="number" min="500" max="30000" value="5000" />
        <div id="prb-err" class="err" role="alert"></div>
        <div class="row-end">
          <button type="button" id="prb-cancel">Cancel</button>
          <button type="submit" class="primary">Add Probe</button>
        </div>
      </form>
    </div>
  `, "#prb-name");
  document.getElementById("prb-cancel").onclick = closeModal;
  document.getElementById("add-probe-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/v1/admin/probes", {
        method: "POST",
        body: JSON.stringify({
          node_id: nodeId,
          name: document.getElementById("prb-name").value,
          kind: document.getElementById("prb-kind").value,
          target: document.getElementById("prb-target").value,
          interval_sec: Number(document.getElementById("prb-interval").value || 60),
          timeout_ms: Number(document.getElementById("prb-timeout").value || 5000),
        }),
      });
      closeModal();
      await loadAdminNodes();
      render();
      showBanner("Probe added. Agent will sync on next report.", "info");
    } catch (err) {
      document.getElementById("prb-err").textContent = err.message;
    }
  };
}

async function openAPIKeysModal(createdToken = "") {
  try {
    const res = await apiFetch("/api/v1/admin/api-keys");
    const keys = res.keys || [];
    const rows = keys.map((k) => `<div class="list-item"><div><strong>${escapeHTML(k.name)}</strong><div class="small mono">${escapeHTML(k.prefix)}… · created ${new Date(k.created_ts*1000).toLocaleDateString()}</div></div><button type="button" class="danger btn-delete-api-key" data-id="${escapeHTML(k.id)}">Revoke</button></div>`).join("");
    openModal(`<div class="modal"><div class="modal-head"><div><h2>Read-only API Keys</h2><p class="small">Tokens can read node and history endpoints. Full token is shown only once.</p></div><button type="button" id="api-keys-close">Close</button></div>${createdToken ? `<div class="list-item"><div><strong>Copy this token now</strong><pre class="mono">${escapeHTML(createdToken)}</pre></div></div>` : ""}<div class="list-stack">${rows || '<div class="small">No API keys created.</div>'}</div><form id="api-key-form" style="border-top:1px solid var(--border);padding-top:12px;"><label for="api-key-name">Key name</label><input id="api-key-name" maxlength="80" required placeholder="Monitoring integration"/><div id="api-key-error" class="err" role="alert"></div><div class="row-end"><button type="submit" class="primary">Create read-only key</button></div></form></div>`, "#api-key-name");
    document.getElementById("api-keys-close").onclick = closeModal;
    document.getElementById("api-key-form").onsubmit = async (e) => { e.preventDefault(); try { const out=await apiFetch("/api/v1/admin/api-keys",{method:"POST",body:JSON.stringify({name:document.getElementById("api-key-name").value})}); openAPIKeysModal(out.token); } catch(err) { document.getElementById("api-key-error").textContent=err.message; } };
    for (const btn of modalRoot.querySelectorAll(".btn-delete-api-key")) btn.onclick = async () => { await apiFetch(`/api/v1/admin/api-keys/${encodeURIComponent(btn.dataset.id)}`,{method:"DELETE"}); openAPIKeysModal(); };
  } catch(err) { showBanner(err.message,"error"); }
}

async function openAlertsModal(activeTab = "channels") {
  try {
    const [chRes, ruleRes, evRes] = await Promise.all([
      apiFetch("/api/v1/admin/alerts/channels"),
      apiFetch("/api/v1/admin/alerts/rules"),
      apiFetch("/api/v1/admin/alerts/events?limit=30"),
    ]);
    const channels = chRes.channels || [];
    const rules = ruleRes.rules || [];
    const events = evRes.events || [];

    const tabsHTML = `
      <div class="tab-row">
        <button type="button" class="tab-btn ${activeTab === "channels" ? "active" : ""}" data-tab="channels">Channels (${channels.length})</button>
        <button type="button" class="tab-btn ${activeTab === "rules" ? "active" : ""}" data-tab="rules">Rules (${rules.length})</button>
        <button type="button" class="tab-btn ${activeTab === "events" ? "active" : ""}" data-tab="events">Events (${events.length})</button>
      </div>
    `;

    let bodyHTML = "";
    if (activeTab === "channels") {
      const list = channels.map((c) => {
        const summary = c.kind === "webhook"
          ? `${c.config?.url || ""}${c.config?.has_secret ? " · signed" : ""}`
          : `chat ${c.config?.chat_id || ""} · ${c.config?.bot_token || ""}`;
        return `
          <div class="list-item">
            <div>
              <strong>${escapeHTML(c.name)}</strong>
              <span class="region-pill">${escapeHTML(c.kind)}</span>
              <div class="small mono">${escapeHTML(summary)}</div>
            </div>
            <div class="probe-meta">
              <button type="button" class="btn-test-ch" data-ch-id="${escapeHTML(c.id)}">Test</button>
              <button type="button" class="danger btn-del-ch" data-ch-id="${escapeHTML(c.id)}">Delete</button>
            </div>
          </div>
        `;
      }).join("");
      bodyHTML = `
        <div class="list-stack">${list || '<div class="small">No notification channels configured yet.</div>'}</div>
        <form id="add-ch-form" style="border-top:1px solid var(--border);padding-top:12px;">
          <strong>Add Notification Channel</strong>
          <div class="form-grid-2">
            <div>
              <label for="ch-name">Name</label>
              <input id="ch-name" required placeholder="Ops Telegram" />
            </div>
            <div>
              <label for="ch-kind">Kind</label>
              <select id="ch-kind">
                <option value="webhook">Webhook (JSON)</option>
                <option value="telegram">Telegram Bot</option>
              </select>
            </div>
          </div>
          <div id="ch-wh-fields">
            <label for="ch-url">Webhook URL</label>
            <input id="ch-url" placeholder="https://ntfy.sh/my-topic" />
            <label for="ch-secret">HMAC Secret (optional)</label>
            <input id="ch-secret" placeholder="optional signing secret" />
          </div>
          <div id="ch-tg-fields" style="display:none;">
            <label for="ch-token">Bot Token</label>
            <input id="ch-token" placeholder="123456:ABC-DEF..." />
            <label for="ch-chat">Chat ID</label>
            <input id="ch-chat" placeholder="-100123456789" />
          </div>
          <div id="ch-err" class="err" role="alert"></div>
          <div class="row-end">
            <button type="button" id="alerts-close">Close</button>
            <button type="submit" class="primary">Add Channel</button>
          </div>
        </form>
      `;
    } else if (activeTab === "rules") {
      const nodeOptions = state.nodes.map((n) => `<option value="${escapeHTML(n.id)}">${escapeHTML(n.name)}</option>`).join("");
      const list = rules.map((r) => {
        const nodeLabel = r.node_id ? (state.nodes.find((n) => n.id === r.node_id)?.name || r.node_id) : "All Nodes";
        return `
          <div class="list-item">
            <div>
              <strong>${escapeHTML(r.metric)}</strong>
              <span class="region-pill">${escapeHTML(nodeLabel)}</span>
              <div class="small mono">threshold ${r.threshold} · debounce ${r.duration_sec}s · cooldown ${r.cooldown_sec}s</div>
            </div>
            <div class="probe-meta">
              <button type="button" class="danger btn-del-rule" data-rule-id="${escapeHTML(r.id)}">Delete</button>
            </div>
          </div>
        `;
      }).join("");
      bodyHTML = `
        <div class="list-stack">${list || '<div class="small">No alert rules configured yet.</div>'}</div>
        <form id="add-rule-form" style="border-top:1px solid var(--border);padding-top:12px;">
          <strong>Add Alert Rule</strong>
          <div class="form-grid-2">
            <div>
              <label for="rl-metric">Metric</label>
              <select id="rl-metric">
                <option value="offline">Offline (sec, 0=auto)</option>
                <option value="cpu">CPU Avg % (&gt;=)</option>
                <option value="mem">Memory Avg % (&gt;=)</option>
                <option value="disk">Disk Avg % (&gt;=)</option>
                <option value="traffic_quota_pct">Traffic Quota % (&gt;=)</option>
                <option value="tls_expire_days">TLS Expire Days (&lt;=)</option>
                <option value="probe_down">Probe Down (&gt;= 1)</option>
              </select>
            </div>
            <div>
              <label for="rl-node">Target Node</label>
              <select id="rl-node">
                <option value="">All Nodes</option>
                ${nodeOptions}
              </select>
            </div>
          </div>
          <div class="form-grid-2">
            <div>
              <label for="rl-threshold">Threshold</label>
              <input id="rl-threshold" type="number" step="any" value="85" />
            </div>
            <div>
              <label for="rl-duration">Debounce Duration (sec)</label>
              <input id="rl-duration" type="number" min="0" value="60" />
            </div>
          </div>
          <label for="rl-cooldown">Cooldown Window (sec)</label>
          <input id="rl-cooldown" type="number" min="0" value="300" />
          <div id="rl-err" class="err" role="alert"></div>
          <div class="row-end">
            <button type="button" id="alerts-close">Close</button>
            <button type="submit" class="primary">Add Rule</button>
          </div>
        </form>
      `;
    } else {
      const list = events.map((ev) => `
        <div class="list-item">
          <div>
            <span class="badge ${ev.status === "resolved" ? "online" : "offline"}">${escapeHTML(ev.status)}</span>
            <strong style="margin-left:6px;">${escapeHTML(ev.node_name || ev.node_id)}</strong>
            <span class="small mono" style="margin-left:6px;">${escapeHTML(ev.metric || "")}</span>
            <div class="small" style="margin-top:4px;">${escapeHTML(ev.message)}</div>
          </div>
          <div class="small mono">${new Date(ev.fired_ts * 1000).toLocaleString()}</div>
        </div>
      `).join("");
      bodyHTML = `
        <div class="list-stack">${list || '<div class="small">No alert events recorded yet.</div>'}</div>
        <div class="row-end"><button type="button" id="alerts-close">Close</button></div>
      `;
    }

    openModal(`
      <div class="modal modal-wide">
        <h3>Alerts &amp; Notifications</h3>
        ${tabsHTML}
        ${bodyHTML}
      </div>
    `, "#alerts-close");

    document.getElementById("alerts-close").onclick = closeModal;
    for (const tab of modalRoot.querySelectorAll(".tab-btn")) {
      tab.onclick = () => openAlertsModal(tab.getAttribute("data-tab"));
    }

    if (activeTab === "channels") {
      const kindSel = document.getElementById("ch-kind");
      kindSel.onchange = () => {
        const isTG = kindSel.value === "telegram";
        document.getElementById("ch-wh-fields").style.display = isTG ? "none" : "block";
        document.getElementById("ch-tg-fields").style.display = isTG ? "block" : "none";
      };
      for (const btn of modalRoot.querySelectorAll(".btn-test-ch")) {
        btn.onclick = async () => {
          const id = btn.getAttribute("data-ch-id");
          btn.disabled = true;
          try {
            await apiFetch(`/api/v1/admin/alerts/channels/${encodeURIComponent(id)}/test`, { method: "POST" });
            showBanner("Test notification sent successfully.", "info");
          } catch (err) {
            showBanner(`Test failed: ${err.message}`, "error");
          } finally {
            btn.disabled = false;
          }
        };
      }
      for (const btn of modalRoot.querySelectorAll(".btn-del-ch")) {
        btn.onclick = async () => {
          await apiFetch(`/api/v1/admin/alerts/channels/${encodeURIComponent(btn.getAttribute("data-ch-id"))}`, { method: "DELETE" });
          openAlertsModal("channels");
        };
      }
      document.getElementById("add-ch-form").onsubmit = async (e) => {
        e.preventDefault();
        try {
          const kind = kindSel.value;
          const config = kind === "telegram"
            ? { bot_token: document.getElementById("ch-token").value, chat_id: document.getElementById("ch-chat").value }
            : { url: document.getElementById("ch-url").value, secret: document.getElementById("ch-secret").value };
          await apiFetch("/api/v1/admin/alerts/channels", {
            method: "POST",
            body: JSON.stringify({ name: document.getElementById("ch-name").value, kind, config }),
          });
          openAlertsModal("channels");
        } catch (err) {
          document.getElementById("ch-err").textContent = err.message;
        }
      };
    } else if (activeTab === "rules") {
      for (const btn of modalRoot.querySelectorAll(".btn-del-rule")) {
        btn.onclick = async () => {
          await apiFetch(`/api/v1/admin/alerts/rules/${encodeURIComponent(btn.getAttribute("data-rule-id"))}`, { method: "DELETE" });
          openAlertsModal("rules");
        };
      }
      document.getElementById("add-rule-form").onsubmit = async (e) => {
        e.preventDefault();
        try {
          const nodeVal = document.getElementById("rl-node").value;
          await apiFetch("/api/v1/admin/alerts/rules", {
            method: "POST",
            body: JSON.stringify({
              metric: document.getElementById("rl-metric").value,
              node_id: nodeVal || null,
              threshold: Number(document.getElementById("rl-threshold").value || 0),
              duration_sec: Number(document.getElementById("rl-duration").value || 0),
              cooldown_sec: Number(document.getElementById("rl-cooldown").value || 0),
            }),
          });
          openAlertsModal("rules");
        } catch (err) {
          document.getElementById("rl-err").textContent = err.message;
        }
      };
    }
  } catch (err) {
    showBanner(err.message, "error");
  }
}

init();
