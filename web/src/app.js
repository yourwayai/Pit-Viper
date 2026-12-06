const state = {
  authenticated: false,
  csrfToken: "",
  nodes: [],
  selectedNodeId: null,
  selectedMetrics: [],
  publicStatus: null,
  mode: "auto", // auto | admin | public
};

const viewRoot = document.getElementById("view-root");
const navActions = document.getElementById("nav-actions");
const modalRoot = document.getElementById("modal-root");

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

function fmtPct(v) {
  return v == null || Number.isNaN(Number(v)) ? "--" : `${Number(v).toFixed(1)}%`;
}

function fmtNum(v, digits = 2) {
  return v == null || Number.isNaN(Number(v)) ? "--" : Number(v).toFixed(digits);
}

function fmtBytes(bytes) {
  if (!bytes) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  let n = bytes;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n.toFixed(n >= 100 ? 0 : 1)} ${units[i]}`;
}

function escapeHTML(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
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
  if (state.selectedNodeId) {
    const m = await apiFetch(`/api/v1/admin/nodes/${encodeURIComponent(state.selectedNodeId)}/metrics`);
    state.selectedMetrics = m.metrics || [];
  }
}

function render() {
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
    navActions.innerHTML = `
      <button id="btn-refresh">Refresh</button>
      <button id="btn-public-view">Public View</button>
      <button id="btn-public-cfg">Public Settings</button>
      <button id="btn-add-node" class="primary">+ Add Node</button>
      <button id="btn-logout">Logout</button>
    `;
    document.getElementById("btn-refresh").onclick = async () => { await loadAdminNodes(); render(); };
    document.getElementById("btn-public-view").onclick = async () => {
      await tryLoadPublic();
      state.mode = state.publicStatus ? "public" : "admin";
      if (!state.publicStatus) alert("Public status page is currently disabled in Public Settings.");
      render();
    };
    document.getElementById("btn-public-cfg").onclick = openPublicConfigModal;
    document.getElementById("btn-add-node").onclick = openAddNodeModal;
    document.getElementById("btn-logout").onclick = async () => {
      await apiFetch("/api/v1/admin/auth/logout", { method: "POST" });
      state.authenticated = false;
      state.csrfToken = "";
      state.mode = "admin";
      render();
    };
  } else if (state.mode === "public") {
    navActions.innerHTML = `<button id="btn-admin-login">Admin Login</button>`;
    document.getElementById("btn-admin-login").onclick = () => {
      state.mode = "admin";
      render();
    };
  } else {
    navActions.innerHTML = state.publicStatus ? `<button id="btn-back-public">Public Status</button>` : "";
    const btn = document.getElementById("btn-back-public");
    if (btn) btn.onclick = () => { state.mode = "public"; render(); };
  }
}

function renderLoginView() {
  viewRoot.innerHTML = `
    <div class="card auth-box">
      <h2>Admin Sign In</h2>
      <p class="small">Pit-Viper is private by default. Sign in with your administrator password.</p>
      <form id="login-form">
        <label>Password</label>
        <input id="login-password" type="password" required autocomplete="current-password" />
        <div id="login-err" class="err"></div>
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
      render();
    } catch (err) {
      errEl.textContent = err.message;
    }
  };
}

function renderAdminView() {
  if (state.nodes.length === 0) {
    viewRoot.innerHTML = `
      <div class="card">
        <h3>No nodes registered yet</h3>
        <p class="small">Click <strong>+ Add Node</strong> to generate a node ID and read-only agent secret.</p>
      </div>
    `;
    return;
  }

  const cards = state.nodes.map((n) => {
    const m = n.latest_metric;
    const totalUsed = (n.used_rx_bytes || 0) + (n.used_tx_bytes || 0);
    const quotaText = n.traffic_quota_bytes > 0
      ? `${fmtBytes(totalUsed)} / ${fmtBytes(n.traffic_quota_bytes)} (${fmtPct(n.traffic_used_pct)})`
      : `${fmtBytes(totalUsed)} (Reset day ${n.billing_reset_day})`;
    const barPct = n.traffic_used_pct != null ? Math.min(100, n.traffic_used_pct) : 0;

    const memUsedText = (m && n.mem_total_bytes > 0)
      ? `${fmtBytes((m.mem_avg_pct / 100) * n.mem_total_bytes)} / ${fmtBytes(n.mem_total_bytes)}`
      : (m ? `peak ${fmtPct(m.mem_max_pct)}` : "--");
    const diskUsedText = (m && n.disk_total_bytes > 0)
      ? `${fmtBytes((m.disk_avg_pct / 100) * n.disk_total_bytes)} / ${fmtBytes(n.disk_total_bytes)}`
      : (m ? `peak ${fmtPct(m.disk_max_pct)}` : "--");
    const cpuSubText = m ? `peak ${fmtPct(m.cpu_max_pct)}` : "--";
    const loadSubText = n.cpu_cores > 0 ? `${n.cpu_cores} vCPU` : "--";

    return `
      <div class="card clickable" data-node-id="${escapeHTML(n.id)}">
        <div class="card-head">
          <div>
            <div class="node-title">${escapeHTML(n.name)}</div>
            <div class="small">${escapeHTML(n.id)} ${n.public_enabled ? `· Public: ${escapeHTML(n.public_alias || n.name)}` : ""}</div>
          </div>
          <span class="badge ${n.online ? "online" : "offline"}">${n.online ? "Online" : "Offline"}</span>
        </div>
        <div class="metrics-row">
          <div class="metric-box"><div class="metric-label">CPU</div><div class="metric-val">${fmtPct(m?.cpu_avg_pct)}</div><div class="metric-sub">${cpuSubText}</div></div>
          <div class="metric-box"><div class="metric-label">Mem</div><div class="metric-val">${fmtPct(m?.mem_avg_pct)}</div><div class="metric-sub">${memUsedText}</div></div>
          <div class="metric-box"><div class="metric-label">Disk</div><div class="metric-val">${fmtPct(m?.disk_avg_pct)}</div><div class="metric-sub">${diskUsedText}</div></div>
          <div class="metric-box"><div class="metric-label">Load1</div><div class="metric-val">${fmtNum(m?.load1_avg, 2)}</div><div class="metric-sub">${loadSubText}</div></div>
        </div>
        <div class="small">Net: ↓ ${fmtBytes(m?.net_rx_rate || 0)}/s · ↑ ${fmtBytes(m?.net_tx_rate || 0)}/s</div>
        <div class="small" style="margin-top:6px;">Traffic: ${quotaText}</div>
        ${n.traffic_quota_bytes > 0 ? `<div class="bar-wrap"><div class="bar-fill" style="width:${barPct}%"></div></div>` : ""}
        <div class="row-end">
          <button class="danger btn-del" data-del-id="${escapeHTML(n.id)}">Delete</button>
        </div>
      </div>
    `;
  }).join("");

  let detailHTML = "";
  if (state.selectedNodeId) {
    const node = state.nodes.find((x) => x.id === state.selectedNodeId);
    if (node) {
      const cpuPeak = Math.max(0, ...state.selectedMetrics.map((x) => x.cpu_max_pct || 0));
      const memPeak = Math.max(0, ...state.selectedMetrics.map((x) => x.mem_max_pct || 0));
      const diskPeak = Math.max(0, ...state.selectedMetrics.map((x) => x.disk_max_pct || 0));
      detailHTML = `
        <div class="card chart-panel">
          <div class="card-head">
            <h3>${escapeHTML(node.name)} · Last Hour Telemetry (${state.selectedMetrics.length} samples)</h3>
            <button id="btn-close-detail">Close</button>
          </div>
          <div class="charts-grid">
            <div><div class="small">CPU Avg % (dashed peak: ${fmtPct(cpuPeak)})</div>${renderSparkline(state.selectedMetrics.map((x) => x.cpu_avg_pct), state.selectedMetrics.map((x) => x.cpu_max_pct), "#58a6ff", 100)}</div>
            <div><div class="small">Memory Avg % (dashed peak: ${fmtPct(memPeak)})</div>${renderSparkline(state.selectedMetrics.map((x) => x.mem_avg_pct), state.selectedMetrics.map((x) => x.mem_max_pct), "#56d364", 100)}</div>
            <div><div class="small">Disk Avg % (dashed peak: ${fmtPct(diskPeak)})</div>${renderSparkline(state.selectedMetrics.map((x) => x.disk_avg_pct), state.selectedMetrics.map((x) => x.disk_max_pct), "#d29922", 100)}</div>
          </div>
        </div>
      `;
    }
  }

  viewRoot.innerHTML = `<div class="grid">${cards}</div>${detailHTML}`;

  for (const el of viewRoot.querySelectorAll("[data-node-id]")) {
    el.onclick = async (e) => {
      if (e.target.closest(".btn-del")) return;
      state.selectedNodeId = el.getAttribute("data-node-id");
      await loadAdminNodes();
      render();
    };
  }
  for (const btn of viewRoot.querySelectorAll(".btn-del")) {
    btn.onclick = async (e) => {
      e.stopPropagation();
      const id = btn.getAttribute("data-del-id");
      if (!confirm(`Delete node ${id} and its metrics?`)) return;
      await apiFetch(`/api/v1/admin/nodes/${encodeURIComponent(id)}`, { method: "DELETE" });
      if (state.selectedNodeId === id) state.selectedNodeId = null;
      await loadAdminNodes();
      render();
    };
  }
  const closeBtn = document.getElementById("btn-close-detail");
  if (closeBtn) closeBtn.onclick = () => { state.selectedNodeId = null; render(); };
}

function renderSparkline(values, peakValues, color, fixedMax) {
  if (!values || values.length === 0) {
    return `<svg class="spark" viewBox="0 0 300 100"><text x="12" y="55" fill="#8b9bb4" font-size="12">No data yet</text></svg>`;
  }
  const maxVal = fixedMax || Math.max(1, ...values, ...(peakValues || []));
  const toPoints = (arr) => {
    const step = arr.length > 1 ? 300 / (arr.length - 1) : 300;
    return arr.map((v, i) => {
      const x = (i * step).toFixed(1);
      const y = (95 - (Math.max(0, v || 0) / maxVal) * 85).toFixed(1);
      return `${x},${y}`;
    }).join(" ");
  };
  const peakLine = peakValues && peakValues.length === values.length
    ? `<polyline fill="none" stroke="${color}" stroke-opacity="0.45" stroke-width="1.5" stroke-dasharray="4 3" points="${toPoints(peakValues)}" />`
    : "";
  return `<svg class="spark" viewBox="0 0 300 100" preserveAspectRatio="none">${peakLine}<polyline fill="none" stroke="${color}" stroke-width="2" points="${toPoints(values)}" /></svg>`;
}

function renderPublicView() {
  const pub = state.publicStatus;
  const cards = (pub.nodes || []).map((n) => `
    <div class="card">
      <div class="card-head">
        <div>
          <div class="node-title">${escapeHTML(n.alias)}</div>
          <div class="small">${escapeHTML(n.region || "Global")}</div>
        </div>
        <span class="badge ${n.online ? "online" : "offline"}">${n.online ? "Online" : "Offline"}</span>
      </div>
      <div class="metrics-row">
        <div class="metric-box"><div class="metric-label">CPU</div><div class="metric-val">${fmtPct(n.cpu_pct)}</div></div>
        <div class="metric-box"><div class="metric-label">Mem</div><div class="metric-val">${fmtPct(n.mem_pct)}</div></div>
        <div class="metric-box"><div class="metric-label">Disk</div><div class="metric-val">${fmtPct(n.disk_pct)}</div></div>
        <div class="metric-box"><div class="metric-label">Quota</div><div class="metric-val">${fmtPct(n.traffic_used_pct)}</div></div>
      </div>
    </div>
  `).join("");

  viewRoot.innerHTML = `
    <div style="margin-bottom:16px;">
      <h2 style="margin:0 0 4px 0;">${escapeHTML(pub.site_title)}</h2>
      ${pub.announcement ? `<div class="small">${escapeHTML(pub.announcement)}</div>` : ""}
    </div>
    <div class="grid">${cards || '<div class="card">No public nodes enabled.</div>'}</div>
  `;
}

function openAddNodeModal() {
  modalRoot.classList.remove("hidden");
  modalRoot.innerHTML = `
    <div class="modal">
      <h3>Register New Node</h3>
      <form id="add-node-form">
        <label>Node Name</label>
        <input id="n-name" required placeholder="tokyo-vps-256m" />
        <label>Monthly Quota (GiB, 0 = unlimited)</label>
        <input id="n-quota" type="number" min="0" value="1000" />
        <label>Billing Reset Day (1-28)</label>
        <input id="n-reset" type="number" min="1" max="28" value="1" />
        <label>Public Alias (optional, enables public view if checked)</label>
        <input id="n-alias" placeholder="tokyo-edge" />
        <label><input id="n-pub" type="checkbox" style="width:auto;" /> Show on Public Status Page</label>
        <div id="n-err" class="err"></div>
        <div class="row-end">
          <button type="button" id="n-cancel">Cancel</button>
          <button type="submit" class="primary">Create</button>
        </div>
      </form>
    </div>
  `;
  document.getElementById("n-cancel").onclick = () => modalRoot.classList.add("hidden");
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
      modalRoot.innerHTML = `
        <div class="modal">
          <h3>Node Created (Save Secret Now)</h3>
          <p class="small">This secret is shown only once. Write it into <code>/etc/pit-viper/agent.env</code>:</p>
          <pre class="code">PITVIPER_SERVER_URL=${escapeHTML(location.origin)}
PITVIPER_NODE_ID=${escapeHTML(created.id)}
PITVIPER_AGENT_SECRET=${escapeHTML(created.agent_secret)}</pre>
          <div class="row-end"><button id="n-done" class="primary">Done</button></div>
        </div>
      `;
      document.getElementById("n-done").onclick = () => modalRoot.classList.add("hidden");
    } catch (err) {
      document.getElementById("n-err").textContent = err.message;
    }
  };
}

async function openPublicConfigModal() {
  const cfg = await apiFetch("/api/v1/admin/public-config");
  modalRoot.classList.remove("hidden");
  modalRoot.innerHTML = `
    <div class="modal">
      <h3>Public Status Page Settings</h3>
      <form id="pub-cfg-form">
        <label><input id="p-enabled" type="checkbox" style="width:auto;" ${cfg.enabled ? "checked" : ""} /> Enable Public Status Page</label>
        <label>Site Title</label>
        <input id="p-title" value="${escapeHTML(cfg.site_title)}" />
        <label>Announcement</label>
        <input id="p-ann" value="${escapeHTML(cfg.announcement)}" />
        <div class="row-end">
          <button type="button" id="p-cancel">Cancel</button>
          <button type="submit" class="primary">Save</button>
        </div>
      </form>
    </div>
  `;
  document.getElementById("p-cancel").onclick = () => modalRoot.classList.add("hidden");
  document.getElementById("pub-cfg-form").onsubmit = async (e) => {
    e.preventDefault();
    await apiFetch("/api/v1/admin/public-config", {
      method: "PATCH",
      body: JSON.stringify({
        enabled: document.getElementById("p-enabled").checked,
        site_title: document.getElementById("p-title").value,
        announcement: document.getElementById("p-ann").value,
      }),
    });
    modalRoot.classList.add("hidden");
  };
}

init();
