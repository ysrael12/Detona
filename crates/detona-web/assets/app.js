(function () {
  "use strict";

  const authCard = document.getElementById("auth-card");
  const dashboard = document.getElementById("dashboard");
  const navTabs = document.getElementById("nav-tabs");
  const sessionPill = document.getElementById("session-pill");
  const loginForm = document.getElementById("login-form");
  const mfaForm = document.getElementById("mfa-form");
  const authError = document.getElementById("auth-error");

  let challengeToken = "";

  function showError(msg) {
    authError.textContent = msg;
    authError.hidden = false;
  }

  function clearError() {
    authError.hidden = true;
    authError.textContent = "";
  }

  function setActiveTab(name) {
    document.querySelectorAll("#nav-tabs button").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === name);
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.hidden = panel.id !== "tab-" + name;
    });
  }

  navTabs.addEventListener("click", (ev) => {
    const btn = ev.target.closest("button[data-tab]");
    if (!btn) return;
    setActiveTab(btn.dataset.tab);
    if (btn.dataset.tab === "metrics") {
      loadMetrics();
    }
  });

  loginForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearError();
    const username = document.getElementById("username").value;
    const password = document.getElementById("password").value;

    const resp = await fetch("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      showError("Login failed: " + (data.error || resp.status));
      return;
    }

    if (data.mfa_required && data.mfa_challenge_token) {
      challengeToken = data.mfa_challenge_token;
      loginForm.hidden = true;
      mfaForm.hidden = false;
      document.getElementById("mfa-code").focus();
    } else {
      await unlockConsole(username);
    }
  });

  mfaForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    clearError();
    const code = document.getElementById("mfa-code").value.trim();

    const resp = await fetch("/api/v1/auth/mfa/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mfa_challenge_token: challengeToken, code }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      showError("MFA verification failed: " + (data.error || resp.status));
      return;
    }
    await unlockConsole(data.username || "admin");
  });

  async function unlockConsole(username) {
    authCard.hidden = true;
    dashboard.hidden = false;
    navTabs.hidden = false;
    sessionPill.textContent = "Signed in: " + username;
    await Promise.all([loadOverview(), loadPolicies(), loadFeeds(), loadMetrics()]);
  }

  async function loadOverview() {
    const resp = await fetch("/api/v1/overview");
    if (!resp.ok) return;
    const data = await resp.json();

    const kpis = [
      ["Zones", data.zones],
      ["Policies", data.policies],
      ["NAT Rules", data.nat_rules],
      ["WireGuard Tunnels", data.vpn_tunnels],
      ["Threat Feeds", data.threat_feeds],
      ["Conntrack Active", data.conntrack_active],
      ["DPI Blocks", data.dpi_blocks],
      ["DoS Drops", data.dos_drops],
    ];

    const grid = document.getElementById("kpi-grid");
    grid.textContent = "";
    kpis.forEach(([label, val]) => {
      const card = document.createElement("div");
      card.className = "kpi";
      const l = document.createElement("div");
      l.className = "kpi-label";
      l.textContent = label;
      const v = document.createElement("div");
      v.className = "kpi-value";
      v.textContent = String(val);
      card.append(l, v);
      grid.append(card);
    });

    document.getElementById("posture-summary").textContent =
      "Default action: " +
      data.default_action +
      " | Bind policy: " +
      data.bind_policy +
      " | Schema v" +
      data.schema_version;
  }

  async function loadPolicies() {
    const resp = await fetch("/api/v1/policies");
    if (!resp.ok) return;
    const rules = await resp.json();
    const tbody = document.getElementById("policies-body");
    tbody.textContent = "";
    rules.forEach((r) => {
      const tr = document.createElement("tr");
      [
        r.id,
        r.name,
        r.src_zone || "*",
        r.dst_zone || "*",
        r.protocol || "any",
        typeof r.action === "string" ? r.action : JSON.stringify(r.action),
        r.log ? "yes" : "no",
      ].forEach((cell) => {
        const td = document.createElement("td");
        td.textContent = String(cell);
        tr.append(td);
      });
      tbody.append(tr);
    });
  }

  async function loadFeeds() {
    const resp = await fetch("/api/v1/feeds");
    if (!resp.ok) return;
    const feeds = await resp.json();
    const tbody = document.getElementById("feeds-body");
    tbody.textContent = "";
    feeds.forEach((f) => {
      const tr = document.createElement("tr");
      [
        f.name,
        f.profile,
        f.format,
        f.direction,
        f.refresh_interval_secs + "s",
        typeof f.action === "string" ? f.action : JSON.stringify(f.action),
      ].forEach((cell) => {
        const td = document.createElement("td");
        td.textContent = String(cell);
        tr.append(td);
      });
      tbody.append(tr);
    });
  }

  async function loadMetrics() {
    const resp = await fetch("/metrics");
    if (!resp.ok) return;
    document.getElementById("metrics-output").textContent = await resp.text();
  }

  const refreshBtn = document.getElementById("refresh-metrics");
  if (refreshBtn) {
    refreshBtn.addEventListener("click", loadMetrics);
  }
})();
