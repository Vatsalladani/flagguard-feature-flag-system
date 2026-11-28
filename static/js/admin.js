/**
 * FlagGuard Phase 2: Administrator Dashboard & Platform Governance Module
 * Pure Vanilla JavaScript (Fetch API, zero external framework dependencies).
 */

const FlagGuardAdmin = (() => {
  let currentUser = null;
  let activeTab = "overview";
  let auditLogsOffset = 0;
  const auditLogsLimit = 20;

  // Selected developer for status modal action
  let pendingUserAction = {
    userId: null,
    userName: "",
    userEmail: "",
    isSuspending: true
  };

  // Selected user for role change modal action
  let pendingRoleAction = {
    userId: null,
    userName: "",
    userEmail: "",
    targetRole: "admin"
  };

  // ---------------------------------------------------------------------------
  // Helper: Format Date/Time & Escapes
  // ---------------------------------------------------------------------------
  function formatDateTime(isoString) {
    if (!isoString) return "—";
    try {
      const date = new Date(isoString);
      return date.toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit"
      });
    } catch {
      return isoString;
    }
  }

  function escapeHtml(str) {
    if (!str) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  function getAuthHeaders() {
    const token = FlagGuardAuth.getToken();
    return {
      "Authorization": `Bearer ${token}`,
      "Accept": "application/json",
      "Content-Type": "application/json"
    };
  }

  // ---------------------------------------------------------------------------
  // Network Client with no-store caching & Suspension Interception
  // ---------------------------------------------------------------------------
  async function apiFetch(url, options = {}) {
    const defaultHeaders = getAuthHeaders();
    const mergedHeaders = {
      ...defaultHeaders,
      ...(options.headers || {})
    };
    const mergedOptions = {
      ...options,
      headers: mergedHeaders,
      cache: "no-store"
    };

    const res = await fetch(url, mergedOptions);

    if (res.status === 401) {
      FlagGuardAuth.clearSession();
      window.location.href = "/";
      throw new Error("Unauthorized session");
    }

    if (res.status === 403) {
      let detail = "";
      try {
        const errJson = await res.clone().json();
        detail = errJson.detail || "";
      } catch (e) {}

      FlagGuardAuth.clearSession();
      if (detail.toLowerCase().includes("suspended")) {
        FlagGuardAuth.showToast("Your account has been suspended by an administrator.", "error", "Account Suspended");
      }
      setTimeout(() => {
        window.location.href = "/";
      }, 800);
      throw new Error("Account suspended");
    }

    return res;
  }

  // ---------------------------------------------------------------------------
  // Human-Readable Audit & Activity Details Formatter
  // ---------------------------------------------------------------------------
  function formatAuditDetails(action, details) {
    if (!details) return "—";
    let data = details;
    if (typeof details === "string") {
      try {
        data = JSON.parse(details);
      } catch {
        return escapeHtml(details);
      }
    }

    if (typeof data !== "object" || data === null) {
      return escapeHtml(String(data));
    }

    switch (action) {
      case "USER_SUSPENDED": {
        const target = escapeHtml(data.target_user_email || data.target_user_name || "User");
        return `Suspended user account: <strong>${target}</strong>`;
      }
      case "USER_ACTIVATED": {
        const target = escapeHtml(data.target_user_email || data.target_user_name || "User");
        return `Reactivated user account: <strong>${target}</strong>`;
      }
      case "USER_ROLE_UPDATED": {
        const target = escapeHtml(data.target_user_email || data.target_user_name || "User");
        const prevRole = escapeHtml((data.previous_role || "").toUpperCase());
        const newRole = escapeHtml((data.new_role || "").toUpperCase());
        return `Role for <strong>${target}</strong> changed from <code>${prevRole}</code> to <strong>${newRole}</strong>`;
      }
      case "PROJECT_CREATED": {
        const pName = escapeHtml(data.project_name || "Project");
        const env = escapeHtml((data.environment || "dev").toUpperCase());
        return `Created project <strong>${pName}</strong> (${env})`;
      }
      case "API_KEY_ROTATED": {
        const pName = escapeHtml(data.project_name || "Project");
        const env = escapeHtml((data.environment || "dev").toUpperCase());
        return `Rotated API credentials for <strong>${pName}</strong> (${env})`;
      }
      case "PROJECT_DELETED": {
        const pName = escapeHtml(data.project_name || "Project");
        return `Deleted project <strong>${pName}</strong>`;
      }
      case "FLAG_CREATED": {
        const fKey = escapeHtml(data.flag_key || "");
        const rollout = data.rollout_percentage !== undefined ? `${data.rollout_percentage}%` : "0%";
        const state = data.is_enabled ? "Enabled" : "Disabled";
        return `Created flag <code>${fKey}</code> (${rollout} rollout &bull; ${state})`;
      }
      case "FLAG_TOGGLED": {
        const fKey = escapeHtml(data.flag_key || "");
        const state = data.is_enabled ? "Enabled" : "Disabled";
        return `Toggled flag <code>${fKey}</code> &rarr; <strong>${state}</strong>`;
      }
      case "FLAG_RECOVERED": {
        const fKey = escapeHtml(data.flag_key || "");
        return `Recovered auto-killed flag <code>${fKey}</code> back to active status`;
      }
      case "FLAG_UPDATED": {
        const fKey = escapeHtml(data.flag_key || "");
        const changeKeys = data.changes ? Object.keys(data.changes) : [];
        if (changeKeys.length > 0) {
          return `Updated flag <code>${fKey}</code> (${escapeHtml(changeKeys.join(", "))})`;
        }
        return `Updated configuration for flag <code>${fKey}</code>`;
      }
      case "FLAG_DELETED": {
        const fKey = escapeHtml(data.flag_key || "");
        return `Deleted feature flag <code>${fKey}</code>`;
      }
      case "AUTO_KILL_TRIGGERED": {
        const fKey = escapeHtml(data.flag_key || "");
        const errors = data.errors_last_1m !== undefined ? data.errors_last_1m : "Spike";
        const thresh = data.error_threshold || 5;
        return `<span style="color: #f87171; font-weight: 500;">Kill-switch tripped:</span> <code>${fKey}</code> auto-disabled (${errors}/${thresh} errors/min)`;
      }
      default: {
        const parts = [];
        for (const [k, v] of Object.entries(data)) {
          if (typeof v === "object" && v !== null) {
            parts.push(`<span>${escapeHtml(k)}: ${escapeHtml(JSON.stringify(v))}</span>`);
          } else {
            parts.push(`<span>${escapeHtml(k)}: <strong>${escapeHtml(String(v))}</strong></span>`);
          }
        }
        return parts.length > 0 ? parts.join(" &bull; ") : "—";
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Live Sync & Real-Time Auto-Recovery
  // ---------------------------------------------------------------------------
  let syncIntervalId = null;

  function isUserInteracting() {
    if (document.querySelector(".modal-overlay.open, .modal-overlay.active")) return true;
    const activeEl = document.activeElement;
    if (activeEl && (activeEl.tagName === "INPUT" || activeEl.tagName === "TEXTAREA" || (activeEl.tagName === "SELECT" && activeEl.matches(":focus")))) {
      return true;
    }
    return false;
  }

  async function verifyAdminSession() {
    const token = FlagGuardAuth.getToken();
    if (!token) {
      FlagGuardAuth.logout();
      return false;
    }
    try {
      const res = await fetch("/api/auth/me", {
        headers: { "Authorization": `Bearer ${token}`, "Accept": "application/json" },
        cache: "no-store"
      });

      if (res.status === 401) {
        FlagGuardAuth.clearSession();
        window.location.href = "/";
        return false;
      }

      if (res.status === 403) {
        FlagGuardAuth.clearSession();
        FlagGuardAuth.showToast("Your account has been suspended by an administrator.", "error", "Account Suspended");
        setTimeout(() => { window.location.href = "/"; }, 800);
        return false;
      }

      if (!res.ok) {
        FlagGuardAuth.logout();
        return false;
      }

      const freshUser = await res.json();
      localStorage.setItem("fg_user", JSON.stringify(freshUser));
      currentUser = freshUser;

      // Role demoted to developer
      if (freshUser.role !== "admin") {
        FlagGuardAuth.showToast("Your role has been updated to Developer. Redirecting...", "info", "Role Updated");
        setTimeout(() => {
          window.location.href = "/dashboard.html";
        }, 1200);
        return false;
      }

      return true;
    } catch (e) {
      return false;
    }
  }

  async function triggerSilentSync() {
    if (document.visibilityState !== "visible") return;
    if (isUserInteracting()) return;

    const isValid = await verifyAdminSession();
    if (!isValid) return;

    await loadActiveTabData(true);
    if (activeTab !== "overview") {
      updateIncidentBadgeSilently();
    }
  }

  function setupLiveSync() {
    if (syncIntervalId) clearInterval(syncIntervalId);
    syncIntervalId = setInterval(() => {
      triggerSilentSync();
    }, 8000);

    window.addEventListener("focus", () => {
      triggerSilentSync();
    });

    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible") {
        triggerSilentSync();
      }
    });
  }

  async function updateIncidentBadgeSilently() {
    try {
      const res = await apiFetch("/api/admin/stats");
      if (!res.ok) return;
      const data = await res.json();
      const incidentBadge = document.getElementById("nav-incident-badge");
      if (incidentBadge) {
        if (data.auto_disabled_flags > 0) {
          incidentBadge.textContent = data.auto_disabled_flags;
          incidentBadge.style.display = "inline-block";
        } else {
          incidentBadge.style.display = "none";
        }
      }
    } catch (e) {}
  }

  // ---------------------------------------------------------------------------
  // 1. Initial Page Load & Auth Guard
  // ---------------------------------------------------------------------------
  async function init() {
    // 1. ALWAYS attach synchronous UI event listeners FIRST on DOMContentLoaded
    // so Sign Out, tabs, filters, and modals are instantly responsive even if network lags/fails
    setupNavigation();
    setupFilters();
    setupModal();
    setupRoleModal();
    setupMobileDrawer();

    const logoutBtn = document.getElementById("btn-admin-logout");
    if (logoutBtn) {
      logoutBtn.addEventListener("click", () => FlagGuardAuth.logout());
    }

    const refreshBtn = document.getElementById("btn-refresh-data");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", () => {
        refreshBtn.classList.add("spin-anim");
        loadActiveTabData().finally(() => {
          setTimeout(() => refreshBtn.classList.remove("spin-anim"), 600);
        });
      });
    }

    // 2. Hydrate cached user info immediately (no blank/flicker)
    const cachedUser = FlagGuardAuth.getUser();
    if (cachedUser) {
      updateAdminProfileUI(cachedUser);
    }

    // 3. Authorize admin session via backend /api/auth/me
    currentUser = await FlagGuardAuth.guardPage("admin");
    if (!currentUser) return;

    // Refresh profile UI with authoritative user data
    updateAdminProfileUI(currentUser);

    // 4. Start background live sync
    setupLiveSync();

    // 5. Initial load
    switchTab("overview");
  }

  function updateAdminProfileUI(user) {
    if (!user) return;
    const userNameEl = document.getElementById("admin-user-name");
    const userAvatarEl = document.getElementById("admin-user-avatar");
    if (userNameEl && user.full_name) userNameEl.textContent = user.full_name;
    if (userAvatarEl && user.full_name) {
      const initials = user.full_name.split(" ").map(n => n[0]).join("").toUpperCase().substring(0, 2);
      userAvatarEl.textContent = initials || "A";
    }
  }

  // ---------------------------------------------------------------------------
  // 2. Navigation & View Routing
  // ---------------------------------------------------------------------------
  function setupNavigation() {
    document.querySelectorAll(".nav-link-btn").forEach(btn => {
      btn.addEventListener("click", () => {
        const targetTab = btn.dataset.tab;
        if (targetTab) {
          switchTab(targetTab);
          closeMobileDrawer();
        }
      });
    });
  }

  function switchTab(tabId) {
    activeTab = tabId;

    // Update nav links active styling
    document.querySelectorAll(".nav-link-btn").forEach(btn => {
      btn.classList.toggle("active", btn.dataset.tab === tabId);
    });

    // Update tab panes visibility
    document.querySelectorAll(".tab-pane").forEach(pane => {
      pane.classList.toggle("active", pane.id === `tab-pane-${tabId}`);
    });

    // Update topbar header title
    const titles = {
      overview: "Platform Overview",
      developers: "Users & Roles",
      projects: "All Projects",
      "audit-logs": "Audit Trail & Compliance",
      incidents: "Auto-Kill Incidents"
    };
    const titleEl = document.getElementById("admin-view-title");
    if (titleEl) {
      titleEl.textContent = titles[tabId] || "Administrator Console";
    }

    // Load data for active tab
    loadActiveTabData();
  }

  function loadActiveTabData(silent = false) {
    switch (activeTab) {
      case "overview":
        return Promise.all([loadStats(silent), loadRecentAuditFeed(silent)]);
      case "developers":
        return loadDevelopers(silent);
      case "projects":
        return loadProjects(silent);
      case "audit-logs":
        return loadAuditLogs(false, silent);
      case "incidents":
        return loadIncidents(silent);
      default:
        return Promise.resolve();
    }
  }

  // ---------------------------------------------------------------------------
  // 3. Overview Tab
  // ---------------------------------------------------------------------------
  async function loadStats(silent = false) {
    try {
      const res = await apiFetch("/api/admin/stats");
      if (!res.ok) throw new Error("Failed to load platform stats");
      const data = await res.json();

      // Populate KPI cards
      document.getElementById("stat-total-devs").textContent = data.total_developers;
      document.getElementById("stat-active-devs").textContent = `${data.active_developers} active • ${data.suspended_developers} suspended`;

      document.getElementById("stat-total-projects").textContent = data.total_projects;
      document.getElementById("stat-projects-breakdown").textContent = `${data.prod_projects} prod • ${data.dev_projects} dev`;

      document.getElementById("stat-total-flags").textContent = data.total_flags;
      document.getElementById("stat-flags-enabled").textContent = `${data.enabled_flags} enabled`;

      document.getElementById("stat-auto-killed").textContent = data.auto_disabled_flags;
      document.getElementById("stat-errors-24h").textContent = data.errors_last_24h;

      // Update sidebar incident count badge
      const incidentBadge = document.getElementById("nav-incident-badge");
      if (incidentBadge) {
        if (data.auto_disabled_flags > 0) {
          incidentBadge.textContent = data.auto_disabled_flags;
          incidentBadge.style.display = "inline-block";
        } else {
          incidentBadge.style.display = "none";
        }
      }

      // Incident warning banner in overview
      const alertBanner = document.getElementById("overview-incident-banner");
      if (alertBanner) {
        if (data.auto_disabled_flags > 0) {
          alertBanner.style.display = "flex";
          document.getElementById("overview-incident-count").textContent = data.auto_disabled_flags;
        } else {
          alertBanner.style.display = "none";
        }
      }
    } catch (err) {
      console.error("Stats load error:", err);
      if (!silent) FlagGuardAuth.showToast("Failed to fetch dashboard metrics.", "error");
    }
  }

  async function loadRecentAuditFeed(silent = false) {
    try {
      const res = await apiFetch("/api/admin/audit-logs?limit=5&offset=0");
      if (!res.ok) return;
      const data = await res.json();
      const feedContainer = document.getElementById("overview-audit-feed");
      if (!feedContainer) return;

      if (!data.logs || data.logs.length === 0) {
        feedContainer.innerHTML = `<div style="color: var(--text-muted); font-size: 0.85rem; padding: 12px 0;">No audit events recorded yet.</div>`;
        return;
      }

      feedContainer.innerHTML = data.logs.map(log => {
        let pillClass = "action-pill-indigo";
        if (log.action.includes("SUSPEND") || log.action.includes("KILL")) pillClass = "action-pill-red";
        else if (log.action.includes("ACTIVATE") || log.action.includes("CREATE")) pillClass = "action-pill-green";
        else if (log.action.includes("ROLE")) pillClass = "action-pill-purple";

        return `
          <div style="display: flex; align-items: center; justify-content: space-between; padding: 10px 0; border-bottom: 1px solid var(--border-subtle); gap: 12px;">
            <div style="display: flex; align-items: center; gap: 12px; min-width: 0;">
              <span class="action-pill ${pillClass}">${log.action}</span>
              <span style="font-size: 0.84rem; color: var(--text-secondary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">
                ${formatAuditDetails(log.action, log.details)} <span style="color: var(--text-muted); font-size: 0.76rem;">(${escapeHtml(log.actor_name || log.actor_email)})</span>
              </span>
            </div>
            <span style="font-size: 0.76rem; color: var(--text-muted); white-space: nowrap;">${formatDateTime(log.created_at)}</span>
          </div>
        `;
      }).join("");
    } catch (err) {
      console.error("Recent audit feed error:", err);
    }
  }

  // ---------------------------------------------------------------------------
  // 4. User & Role Management Tab
  // ---------------------------------------------------------------------------
  let devSearchTimeout = null;

  async function loadDevelopers(silent = false) {
    const tbody = document.getElementById("developers-table-body");
    if (!tbody) return;

    const searchInput = document.getElementById("dev-search-input");
    const statusSelect = document.getElementById("dev-status-select");
    const roleSelect = document.getElementById("dev-role-select");

    const search = searchInput ? searchInput.value.trim() : "";
    const status = statusSelect ? statusSelect.value : "all";
    const role = roleSelect ? roleSelect.value : "all";

    if (!silent) {
      tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; padding: 32px;"><span class="btn-spinner"></span> Loading users...</td></tr>`;
    }

    try {
      const url = new URL("/api/admin/users", window.location.origin);
      if (search) url.searchParams.set("search", search);
      if (status !== "all") url.searchParams.set("status", status);
      if (role !== "all") url.searchParams.set("role", role);

      const res = await apiFetch(url);
      if (!res.ok) throw new Error("Failed to load user accounts");
      const users = await res.json();

      if (users.length === 0) {
        tbody.innerHTML = `
          <tr>
            <td colspan="7">
              <div class="empty-state-box">
                <div class="empty-state-title">No Users Found</div>
                <div class="empty-state-desc">No user accounts match your active search and filter criteria.</div>
              </div>
            </td>
          </tr>
        `;
        return;
      }

      tbody.innerHTML = users.map(user => {
        const initials = user.full_name.split(" ").map(n => n[0]).join("").toUpperCase().substring(0, 2) || "U";
        const isSuspended = !user.is_active;
        const isAdmin = user.role === "admin";
        const isSelf = currentUser && (user.id === currentUser.id || user.email === currentUser.email);

        const avatarBg = isSuspended ? '#7f1d1d' : (isAdmin ? '#4c1d95' : '#1e293b');
        const avatarColor = isSuspended ? '#fca5a5' : (isAdmin ? '#d8b4fe' : '#e2e8f0');

        return `
          <tr>
            <td>
              <div class="user-identity-cell">
                <div class="user-avatar" style="background: ${avatarBg}; color: ${avatarColor};">
                  ${initials}
                </div>
                <div class="user-cell-info">
                  <span class="user-cell-name">${user.full_name}</span>
                  <span class="user-cell-email">${user.email}</span>
                </div>
              </div>
            </td>
            <td>
              ${isAdmin ? `
                <span class="badge badge-role-admin">
                  <span class="status-dot" style="background: #c084fc;"></span>
                  <span>Admin</span>
                </span>
              ` : `
                <span class="badge badge-role-dev">
                  <span>Developer</span>
                </span>
              `}
            </td>
            <td><strong>${user.project_count}</strong></td>
            <td><strong>${user.flag_count}</strong></td>
            <td>
              <span class="badge ${isSuspended ? 'badge-suspended' : 'badge-active'}">
                <span class="status-dot"></span>
                <span>${isSuspended ? 'Suspended' : 'Active'}</span>
              </span>
            </td>
            <td style="color: var(--text-muted); font-size: 0.82rem;">${formatDateTime(user.created_at)}</td>
            <td style="white-space: nowrap;">
              ${isSelf ? `
                <span class="badge-current-user" title="Your active account session">
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"></path><circle cx="12" cy="7" r="4"></circle></svg>
                  <span>You (Current Session)</span>
                </span>
              ` : `
                <div style="display: inline-flex; align-items: center; gap: 8px;">
                  ${user.role === 'developer' ? `
                    <button
                      type="button"
                      class="btn btn-purple"
                      style="padding: 5px 10px; font-size: 0.76rem;"
                      onclick="FlagGuardAdmin.openRoleModal(${user.id}, '${escapeQuotes(user.full_name)}', '${user.email}', 'admin')"
                    >
                      Make Admin
                    </button>
                  ` : `
                    <button
                      type="button"
                      class="btn btn-warning"
                      style="padding: 5px 10px; font-size: 0.76rem;"
                      onclick="FlagGuardAdmin.openRoleModal(${user.id}, '${escapeQuotes(user.full_name)}', '${user.email}', 'developer')"
                    >
                      Revoke Admin
                    </button>
                  `}
                  <button
                    type="button"
                    class="btn ${isSuspended ? 'btn-primary' : 'btn-danger'}"
                    style="padding: 5px 10px; font-size: 0.76rem;"
                    ${isAdmin ? 'disabled title="Administrator accounts cannot be suspended"' : ''}
                    onclick="FlagGuardAdmin.openStatusModal(${user.id}, '${escapeQuotes(user.full_name)}', '${user.email}', ${user.is_active})"
                  >
                    ${isSuspended ? 'Activate' : 'Suspend'}
                  </button>
                </div>
              `}
            </td>
          </tr>
        `;
      }).join("");
    } catch (err) {
      console.error("Users load error:", err);
      tbody.innerHTML = `<tr><td colspan="7" style="text-align: center; color: var(--error); padding: 24px;">Failed to load user accounts.</td></tr>`;
      FlagGuardAuth.showToast("Failed to load users.", "error");
    }
  }

  function escapeQuotes(str) {
    if (!str) return "";
    return str.replace(/'/g, "\\'").replace(/"/g, "&quot;");
  }

  // ---------------------------------------------------------------------------
  // 5. Projects Tab
  // ---------------------------------------------------------------------------
  let projectSearchTimeout = null;

  async function loadProjects(silent = false) {
    const tbody = document.getElementById("projects-table-body");
    if (!tbody) return;

    const searchInput = document.getElementById("project-search-input");
    const envSelect = document.getElementById("project-env-select");

    const search = searchInput ? searchInput.value.trim() : "";
    const env = envSelect ? envSelect.value : "all";

    if (!silent) {
      tbody.innerHTML = `<tr><td colspan="6" style="text-align: center; padding: 32px;"><span class="btn-spinner"></span> Loading projects...</td></tr>`;
    }

    try {
      const url = new URL("/api/admin/projects", window.location.origin);
      if (search) url.searchParams.set("search", search);
      if (env !== "all") url.searchParams.set("environment", env);

      const res = await apiFetch(url);
      if (!res.ok) throw new Error("Failed to load projects");
      const projects = await res.json();

      if (projects.length === 0) {
        tbody.innerHTML = `
          <tr>
            <td colspan="6">
              <div class="empty-state-box">
                <div class="empty-state-title">No Projects Found</div>
                <div class="empty-state-desc">No projects found matching the specified environment or search term.</div>
              </div>
            </td>
          </tr>
        `;
        return;
      }

      tbody.innerHTML = projects.map(proj => {
        const isProd = proj.environment === "prod";

        return `
          <tr>
            <td>
              <strong style="color: var(--text-primary); font-size: 0.92rem;">${proj.name}</strong>
            </td>
            <td>
              <div style="display: flex; flex-direction: column;">
                <span style="font-weight: 500;">${proj.owner_name}</span>
                <span style="font-size: 0.78rem; color: var(--text-muted);">${proj.owner_email}</span>
              </div>
            </td>
            <td>
              <span class="badge ${isProd ? 'badge-prod' : 'badge-dev'}">
                ${proj.environment.toUpperCase()}
              </span>
            </td>
            <td>
              <div class="api-key-pill">
                <span>${proj.api_key_masked}</span>
              </div>
            </td>
            <td>
              <strong>${proj.flag_count}</strong>
            </td>
            <td style="color: var(--text-muted); font-size: 0.82rem;">
              ${formatDateTime(proj.created_at)}
            </td>
          </tr>
        `;
      }).join("");
    } catch (err) {
      console.error("Projects load error:", err);
      if (!silent) {
        tbody.innerHTML = `<tr><td colspan="6" style="text-align: center; color: var(--error); padding: 24px;">Failed to load projects.</td></tr>`;
        FlagGuardAuth.showToast("Failed to load projects.", "error");
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 6. Audit Logs Tab
  // ---------------------------------------------------------------------------
  let auditSearchTimeout = null;

  async function loadAuditLogs(resetOffset = false, silent = false) {
    if (resetOffset) auditLogsOffset = 0;

    const tbody = document.getElementById("audit-logs-table-body");
    if (!tbody) return;

    const actionSelect = document.getElementById("audit-action-select");
    const searchInput = document.getElementById("audit-search-input");

    const action = actionSelect ? actionSelect.value : "all";
    const search = searchInput ? searchInput.value.trim() : "";

    if (!silent) {
      tbody.innerHTML = `<tr><td colspan="5" style="text-align: center; padding: 32px;"><span class="btn-spinner"></span> Loading audit trail...</td></tr>`;
    }

    try {
      const url = new URL("/api/admin/audit-logs", window.location.origin);
      url.searchParams.set("limit", auditLogsLimit);
      url.searchParams.set("offset", auditLogsOffset);
      if (action !== "all") url.searchParams.set("action", action);
      if (search) url.searchParams.set("search", search);

      const res = await apiFetch(url);
      if (!res.ok) throw new Error("Failed to load audit trail");
      const data = await res.json();

      // Pagination indicators
      const startRecord = data.total > 0 ? auditLogsOffset + 1 : 0;
      const endRecord = Math.min(auditLogsOffset + auditLogsLimit, data.total);
      document.getElementById("audit-pagination-info").textContent = `Showing ${startRecord}–${endRecord} of ${data.total} audit events`;

      const prevBtn = document.getElementById("btn-audit-prev");
      const nextBtn = document.getElementById("btn-audit-next");
      if (prevBtn) prevBtn.disabled = auditLogsOffset === 0;
      if (nextBtn) nextBtn.disabled = endRecord >= data.total;

      if (!data.logs || data.logs.length === 0) {
        tbody.innerHTML = `
          <tr>
            <td colspan="5">
              <div class="empty-state-box">
                <div class="empty-state-title">No Audit Logs Found</div>
                <div class="empty-state-desc">No events found matching your filter criteria.</div>
              </div>
            </td>
          </tr>
        `;
        return;
      }

      tbody.innerHTML = data.logs.map(log => {
        let pillClass = "action-pill-indigo";
        if (log.action.includes("SUSPEND") || log.action.includes("KILL")) pillClass = "action-pill-red";
        else if (log.action.includes("ACTIVATE") || log.action.includes("CREATE")) pillClass = "action-pill-green";
        else if (log.action.includes("ROLE")) pillClass = "action-pill-purple";

        return `
          <tr>
            <td>
              <span class="action-pill ${pillClass}">${log.action}</span>
            </td>
            <td>
              <div style="display: flex; flex-direction: column;">
                <span style="font-weight: 500;">${log.actor_name}</span>
                <span style="font-size: 0.78rem; color: var(--text-muted);">${log.actor_email}</span>
              </div>
            </td>
            <td>
              ${log.project_name ? `<strong>${log.project_name}</strong>` : '<span style="color: var(--text-muted);">Platform</span>'}
            </td>
            <td style="max-width: 420px; word-break: break-word; font-size: 0.84rem; line-height: 1.45;">
              ${formatAuditDetails(log.action, log.details)}
            </td>
            <td style="color: var(--text-muted); font-size: 0.82rem; white-space: nowrap;">
              ${formatDateTime(log.created_at)}
            </td>
          </tr>
        `;
      }).join("");
    } catch (err) {
      console.error("Audit load error:", err);
      if (!silent) {
        tbody.innerHTML = `<tr><td colspan="5" style="text-align: center; color: var(--error); padding: 24px;">Failed to load audit logs.</td></tr>`;
        FlagGuardAuth.showToast("Failed to load audit trail.", "error");
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 7. Auto-Kill Incidents Tab
  // ---------------------------------------------------------------------------
  async function loadIncidents(silent = false) {
    const container = document.getElementById("incidents-list-container");
    if (!container) return;

    if (!silent) {
      container.innerHTML = `<div style="text-align: center; padding: 48px;"><span class="btn-spinner"></span> Scanning for auto-kill incidents...</div>`;
    }

    try {
      const res = await apiFetch("/api/admin/incidents");
      if (!res.ok) throw new Error("Failed to load incidents");
      const incidents = await res.json();

      if (incidents.length === 0) {
        container.innerHTML = `
          <div class="empty-state-box">
            <div class="empty-state-icon success">
              <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2">
                <path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
              </svg>
            </div>
            <div class="empty-state-title">Zero Auto-Kill Incidents</div>
            <div class="empty-state-desc">All feature flags are operating normally within their designated error rate thresholds.</div>
          </div>
        `;
        return;
      }

      container.innerHTML = incidents.map(inc => {
        return `
          <div class="incident-card">
            <div class="incident-header">
              <div class="incident-title-box">
                <span class="badge badge-danger">
                  <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"></polygon></svg>
                  AUTO-DISABLED BY KILL SWITCH
                </span>
                <span class="incident-flag-key">${inc.flag_key}</span>
              </div>
              <span style="font-size: 0.78rem; color: var(--text-muted);">Triggered: ${formatDateTime(inc.updated_at)}</span>
            </div>

            <p style="font-size: 0.88rem; color: var(--text-secondary); margin-bottom: 8px;">
              ${inc.description || 'No flag description provided.'}
            </p>

            <div class="incident-meta-grid">
              <div class="incident-meta-item">
                <span class="incident-meta-label">Associated Project</span>
                <span class="incident-meta-val">${inc.project_name} <span class="badge ${inc.project_environment === 'prod' ? 'badge-prod' : 'badge-dev'}">${inc.project_environment.toUpperCase()}</span></span>
              </div>

              <div class="incident-meta-item">
                <span class="incident-meta-label">Project Owner</span>
                <span class="incident-meta-val">${inc.owner_name} <small style="color: var(--text-muted); font-weight: 400;">(${inc.owner_email})</small></span>
              </div>

              <div class="incident-meta-item">
                <span class="incident-meta-label">Error Spike (Past 1 Hour)</span>
                <span class="incident-meta-val" style="color: #f87171;">${inc.recent_errors_1h} errors</span>
              </div>

              <div class="incident-meta-item">
                <span class="incident-meta-label">Configured Threshold</span>
                <span class="incident-meta-val">${inc.error_threshold} errors / min</span>
              </div>
            </div>
          </div>
        `;
      }).join("");
    } catch (err) {
      console.error("Incidents load error:", err);
      container.innerHTML = `<div style="text-align: center; color: var(--error); padding: 32px;">Failed to scan for auto-kill incidents.</div>`;
      FlagGuardAuth.showToast("Failed to load auto-kill incidents.", "error");
    }
  }

  // ---------------------------------------------------------------------------
  // 8. Filters & Search Handlers
  // ---------------------------------------------------------------------------
  function setupFilters() {
    // Developers filters
    const devSearch = document.getElementById("dev-search-input");
    const devStatus = document.getElementById("dev-status-select");
    const devRole = document.getElementById("dev-role-select");
    if (devSearch) {
      devSearch.addEventListener("input", () => {
        clearTimeout(devSearchTimeout);
        devSearchTimeout = setTimeout(loadDevelopers, 300);
      });
    }
    if (devStatus) {
      devStatus.addEventListener("change", loadDevelopers);
    }
    if (devRole) {
      devRole.addEventListener("change", loadDevelopers);
    }

    // Projects filters
    const projSearch = document.getElementById("project-search-input");
    const projEnv = document.getElementById("project-env-select");
    if (projSearch) {
      projSearch.addEventListener("input", () => {
        clearTimeout(projectSearchTimeout);
        projectSearchTimeout = setTimeout(loadProjects, 300);
      });
    }
    if (projEnv) {
      projEnv.addEventListener("change", loadProjects);
    }

    // Audit logs filters
    const auditAction = document.getElementById("audit-action-select");
    const auditSearch = document.getElementById("audit-search-input");
    if (auditAction) {
      auditAction.addEventListener("change", () => loadAuditLogs(true));
    }
    if (auditSearch) {
      auditSearch.addEventListener("input", () => {
        clearTimeout(auditSearchTimeout);
        auditSearchTimeout = setTimeout(() => loadAuditLogs(true), 350);
      });
    }

    // Audit Pagination
    const prevBtn = document.getElementById("btn-audit-prev");
    const nextBtn = document.getElementById("btn-audit-next");
    if (prevBtn) {
      prevBtn.addEventListener("click", () => {
        if (auditLogsOffset >= auditLogsLimit) {
          auditLogsOffset -= auditLogsLimit;
          loadAuditLogs();
        }
      });
    }
    if (nextBtn) {
      nextBtn.addEventListener("click", () => {
        auditLogsOffset += auditLogsLimit;
        loadAuditLogs();
      });
    }
  }

  // ---------------------------------------------------------------------------
  // 9. Status Confirmation Modal (Suspend / Activate)
  // ---------------------------------------------------------------------------
  function setupModal() {
    const modal = document.getElementById("status-confirm-modal");
    const cancelBtn = document.getElementById("btn-modal-cancel");
    const confirmBtn = document.getElementById("btn-modal-confirm");

    if (cancelBtn) {
      cancelBtn.addEventListener("click", closeModal);
    }

    if (modal) {
      modal.addEventListener("click", (e) => {
        if (e.target === modal) closeModal();
      });
    }

    if (confirmBtn) {
      confirmBtn.addEventListener("click", async () => {
        if (!pendingUserAction.userId) return;

        confirmBtn.disabled = true;
        confirmBtn.innerHTML = `<span class="btn-spinner"></span> Updating...`;

        try {
          const res = await apiFetch(`/api/admin/users/${pendingUserAction.userId}/status`, {
            method: "PATCH",
            body: JSON.stringify({ is_active: !pendingUserAction.isSuspending })
          });

          const data = await res.json();
          if (!res.ok) {
            throw new Error(data.detail || "Failed to update developer status");
          }

          closeModal();
          FlagGuardAuth.showToast(data.message, "success", "Developer Status Updated");

          // Refresh developers list and stats
          loadDevelopers();
          loadStats();

        } catch (err) {
          console.error("Status update error:", err);
          FlagGuardAuth.showToast(err.message, "error", "Operation Failed");
        } finally {
          confirmBtn.disabled = false;
        }
      });
    }
  }

  function openStatusModal(userId, userName, userEmail, currentlyActive) {
    const modal = document.getElementById("status-confirm-modal");
    if (!modal) return;

    const isSuspending = currentlyActive;
    pendingUserAction = { userId, userName, userEmail, isSuspending };

    const titleEl = document.getElementById("modal-title");
    const bodyEl = document.getElementById("modal-body-text");
    const iconBadge = document.getElementById("modal-icon-badge");
    const confirmBtn = document.getElementById("btn-modal-confirm");

    if (isSuspending) {
      titleEl.textContent = "Suspend Developer Account";
      bodyEl.innerHTML = `Are you sure you want to suspend <strong>${userName}</strong> (${userEmail})?<br><br>The developer will immediately lose access to evaluate feature flags, log into the dashboard, and invoke protected APIs.`;
      iconBadge.className = "modal-icon-badge danger";
      confirmBtn.className = "btn btn-danger";
      confirmBtn.textContent = "Confirm Suspend";
    } else {
      titleEl.textContent = "Activate Developer Account";
      bodyEl.innerHTML = `Are you sure you want to reactivate <strong>${userName}</strong> (${userEmail})?<br><br>The developer will regain full access to evaluate feature flags and manage projects.`;
      iconBadge.className = "modal-icon-badge success";
      confirmBtn.className = "btn btn-primary";
      confirmBtn.textContent = "Confirm Reactivation";
    }

    modal.classList.add("open");
  }

  function closeModal() {
    const modal = document.getElementById("status-confirm-modal");
    if (modal) modal.classList.remove("open");
  }

  // ---------------------------------------------------------------------------
  // 10. Role Change Confirmation Modal (Promote to Admin / Revoke Admin)
  // ---------------------------------------------------------------------------
  function setupRoleModal() {
    const modal = document.getElementById("role-confirm-modal");
    const cancelBtn = document.getElementById("btn-role-modal-cancel");
    const confirmBtn = document.getElementById("btn-role-modal-confirm");

    if (cancelBtn) {
      cancelBtn.addEventListener("click", closeRoleModal);
    }

    if (modal) {
      modal.addEventListener("click", (e) => {
        if (e.target === modal) closeRoleModal();
      });
    }

    if (confirmBtn) {
      confirmBtn.addEventListener("click", async () => {
        if (!pendingRoleAction.userId) return;

        confirmBtn.disabled = true;
        confirmBtn.innerHTML = `<span class="btn-spinner"></span> Updating...`;

        try {
          const res = await apiFetch(`/api/admin/users/${pendingRoleAction.userId}/role`, {
            method: "PATCH",
            body: JSON.stringify({ role: pendingRoleAction.targetRole })
          });

          const data = await res.json();
          if (!res.ok) {
            throw new Error(data.detail || "Failed to update user role");
          }

          closeRoleModal();
          FlagGuardAuth.showToast(data.message, "success", "Role Updated Successfully");

          // Refresh users list, overview metrics, and recent audit feed
          loadDevelopers();
          loadStats();
          loadRecentAuditFeed();

        } catch (err) {
          console.error("Role update error:", err);
          FlagGuardAuth.showToast(err.message, "error", "Role Update Failed");
        } finally {
          confirmBtn.disabled = false;
        }
      });
    }
  }

  function openRoleModal(userId, userName, userEmail, targetRole) {
    const modal = document.getElementById("role-confirm-modal");
    if (!modal) return;

    pendingRoleAction = { userId, userName, userEmail, targetRole };

    const titleEl = document.getElementById("role-modal-title");
    const bodyEl = document.getElementById("role-modal-body-text");
    const iconBadge = document.getElementById("role-modal-icon-badge");
    const confirmBtn = document.getElementById("btn-role-modal-confirm");

    if (targetRole === "admin") {
      titleEl.textContent = "Promote to Administrator";
      bodyEl.innerHTML = `Are you sure you want to promote <strong>${userName}</strong> (${userEmail}) to <strong>Admin</strong>?<br><br>They will gain full access to the Administrator Console, user management, and platform governance.`;
      iconBadge.className = "modal-icon-badge purple";
      confirmBtn.className = "btn btn-primary";
      confirmBtn.textContent = "Confirm Promotion";
    } else {
      titleEl.textContent = "Revoke Administrator Role";
      bodyEl.innerHTML = `Are you sure you want to revoke Admin rights from <strong>${userName}</strong> (${userEmail}) and set their role to <strong>Developer</strong>?<br><br>They will lose access to the Administrator Console and will only be able to access the Developer Dashboard.`;
      iconBadge.className = "modal-icon-badge warning";
      confirmBtn.className = "btn btn-danger";
      confirmBtn.textContent = "Confirm Revocation";
    }

    modal.classList.add("open");
  }

  function closeRoleModal() {
    const modal = document.getElementById("role-confirm-modal");
    if (modal) modal.classList.remove("open");
  }

  // ---------------------------------------------------------------------------
  // 11. Mobile Drawer
  // ---------------------------------------------------------------------------
  function setupMobileDrawer() {
    const toggleBtn = document.getElementById("btn-mobile-sidebar-toggle");
    const backdrop = document.getElementById("sidebar-backdrop");

    if (toggleBtn) {
      toggleBtn.addEventListener("click", () => {
        const sidebar = document.querySelector(".admin-sidebar");
        if (sidebar) sidebar.classList.toggle("drawer-open");
        if (backdrop) backdrop.classList.toggle("active");
      });
    }

    if (backdrop) {
      backdrop.addEventListener("click", closeMobileDrawer);
    }
  }

  function closeMobileDrawer() {
    const sidebar = document.querySelector(".admin-sidebar");
    const backdrop = document.getElementById("sidebar-backdrop");
    if (sidebar) sidebar.classList.remove("drawer-open");
    if (backdrop) backdrop.classList.remove("active");
  }

  // Public API
  return {
    init,
    openStatusModal,
    openRoleModal
  };
})();
