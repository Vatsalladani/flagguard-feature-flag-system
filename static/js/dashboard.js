/**
 * FlagGuard Phase 3: Developer Dashboard & Interactive Evaluation Simulator
 * Pure Vanilla JavaScript (Fetch API, zero external dependencies).
 */

const FlagGuardDashboard = (() => {
  let currentUser = null;
  let activeTab = "flags";
  let projectsList = [];
  let activeProject = null;
  let flagsList = [];

  // ---------------------------------------------------------------------------
  // Date, Escapes & Header Helpers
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
  // Human-Readable Activity & Audit Details Formatter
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

  async function verifyDeveloperSession() {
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
      const previousRole = currentUser ? currentUser.role : null;
      localStorage.setItem("fg_user", JSON.stringify(freshUser));
      currentUser = freshUser;

      // Role promoted to admin check
      if (previousRole === "developer" && freshUser.role === "admin") {
        FlagGuardAuth.showToast("Your role has been updated to Admin. Redirecting to Admin Console...", "info", "Role Updated");
        setTimeout(() => {
          window.location.href = "/admin.html";
        }, 1200);
        return false;
      }

      // If user is admin, guarantee navigation link is visible
      if (freshUser.role === "admin") {
        const adminLink = document.getElementById("nav-admin-console-link");
        if (adminLink) adminLink.style.display = "inline-flex";
      }

      return true;
    } catch (e) {
      return false;
    }
  }

  async function triggerSilentSync() {
    if (document.visibilityState !== "visible") return;
    if (isUserInteracting()) return;

    const isValid = await verifyDeveloperSession();
    if (!isValid) return;

    await loadActiveTabData(true);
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

  // ---------------------------------------------------------------------------
  // 1. Initial Page Load & Auth Guard
  // ---------------------------------------------------------------------------
  async function init() {
    // 1. ALWAYS attach synchronous UI event listeners FIRST on DOMContentLoaded
    // so Sign Out, tabs, and modals are instantly responsive even if network lags/fails
    setupNavigation();
    setupModals();
    setupMobileDrawer();

    const logoutBtn = document.getElementById("btn-dev-logout");
    if (logoutBtn) {
      logoutBtn.addEventListener("click", () => FlagGuardAuth.logout());
    }

    const refreshBtn = document.getElementById("btn-dev-refresh");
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
      updateUserProfileUI(cachedUser);
    }

    // 3. Authorize session via backend /api/auth/me
    currentUser = await FlagGuardAuth.guardPage();
    if (!currentUser) return;

    // Refresh profile UI with authoritative user data
    updateUserProfileUI(currentUser);

    // If user is also an Admin, offer navigation to Admin Console
    if (currentUser.role === "admin") {
      const adminLink = document.getElementById("nav-admin-console-link");
      if (adminLink) adminLink.style.display = "inline-flex";
    }

    // 4. Load initial projects list & switch to flags
    await loadProjects(true);
    switchTab("flags");

    // 5. Start background live sync
    setupLiveSync();
  }

  function updateUserProfileUI(user) {
    if (!user) return;
    const userNameEl = document.getElementById("dev-user-name");
    const userAvatarEl = document.getElementById("dev-user-avatar");
    if (userNameEl && user.full_name) userNameEl.textContent = user.full_name;
    if (userAvatarEl && user.full_name) {
      const initials = user.full_name.split(" ").map(n => n[0]).join("").toUpperCase().substring(0, 2);
      userAvatarEl.textContent = initials || "D";
    }
  }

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

    document.querySelectorAll(".nav-link-btn").forEach(btn => {
      btn.classList.toggle("active", btn.dataset.tab === tabId);
    });

    document.querySelectorAll(".tab-pane").forEach(pane => {
      pane.classList.toggle("active", pane.id === `tab-pane-${tabId}`);
    });

    const titles = {
      projects: "Projects & API Credentials",
      flags: "Feature Flags Manager",
      simulator: "Live Simulator & Kill-Switch Tester",
      "audit-logs": "Developer Activity Logs"
    };
    const titleEl = document.getElementById("dev-view-title");
    if (titleEl) {
      titleEl.textContent = titles[tabId] || "Developer Workspace";
    }

    loadActiveTabData();
  }

  function loadActiveTabData(silent = false) {
    switch (activeTab) {
      case "projects":
        return loadProjects(false, silent);
      case "flags":
        return loadFlags(silent);
      case "simulator":
        return setupSimulatorView(silent);
      case "audit-logs":
        return loadAuditLogs(silent);
      default:
        return Promise.resolve();
    }
  }

  // ---------------------------------------------------------------------------
  // 3. Projects Management
  // ---------------------------------------------------------------------------
  async function loadProjects(initial = false, silent = false) {
    try {
      const res = await apiFetch("/api/dev/projects");
      if (!res.ok) throw new Error("Failed to load projects");
      projectsList = await res.json();

      // Maintain active project
      if (projectsList.length > 0) {
        const savedId = localStorage.getItem("fg_selected_project_id");
        activeProject = projectsList.find(p => p.id == savedId) || projectsList[0];
        localStorage.setItem("fg_selected_project_id", activeProject.id);
      } else {
        activeProject = null;
      }

      renderProjectSelector();
      renderProjectsCards();

      if (initial) {
        loadFlags(silent);
      }
    } catch (err) {
      console.error("Projects error:", err);
      if (!silent) FlagGuardAuth.showToast("Could not load developer projects.", "error");
      if (initial) {
        loadFlags(silent);
      }
    }
  }

  function renderProjectSelector() {
    const container = document.getElementById("project-selector-chips");
    if (!container) return;

    if (projectsList.length === 0) {
      container.innerHTML = `<span style="font-size: 0.84rem; color: var(--text-muted);">No projects created yet.</span>`;
      return;
    }

    container.innerHTML = projectsList.map(proj => {
      const isSelected = activeProject && activeProject.id === proj.id;
      const isProd = proj.environment === "prod";

      return `
        <button
          type="button"
          class="project-select-chip ${isSelected ? 'active' : ''}"
          onclick="FlagGuardDashboard.selectProject(${proj.id})"
        >
          <span class="badge ${isProd ? 'badge-prod' : 'badge-dev'}" style="font-size: 0.68rem; padding: 2px 6px;">
            ${proj.environment.toUpperCase()}
          </span>
          <span>${escapeHtml(proj.name)}</span>
        </button>
      `;
    }).join("");
  }

  function selectProject(projectId) {
    activeProject = projectsList.find(p => p.id === projectId);
    if (activeProject) {
      localStorage.setItem("fg_selected_project_id", activeProject.id);
      renderProjectSelector();
      renderProjectsCards();
      if (activeTab === "flags") loadFlags();
      if (activeTab === "simulator") setupSimulatorView();
    }
  }

  function renderProjectsCards() {
    const container = document.getElementById("projects-card-grid");
    if (!container) return;

    if (projectsList.length === 0) {
      container.innerHTML = `
        <div class="empty-state-box" style="grid-column: 1 / -1;">
          <div class="empty-state-title">No Projects Found</div>
          <div class="empty-state-desc">Create your first project to start creating feature flags and generating SDK API keys.</div>
          <button type="button" class="btn btn-primary" style="margin-top: 16px;" onclick="FlagGuardDashboard.openCreateProjectModal()">
            + Create New Project
          </button>
        </div>
      `;
      return;
    }

    container.innerHTML = projectsList.map(proj => {
      const isProd = proj.environment === "prod";
      const isSelected = activeProject && activeProject.id === proj.id;

      return `
        <div class="metric-card" style="border-color: ${isSelected ? 'var(--accent-primary)' : 'var(--border-subtle)'};">
          <div class="metric-header">
            <div>
              <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 4px;">
                <span class="badge ${isProd ? 'badge-prod' : 'badge-dev'}">${proj.environment.toUpperCase()}</span>
                <strong style="font-size: 1.05rem; color: var(--text-primary);">${escapeHtml(proj.name)}</strong>
              </div>
              <span style="font-size: 0.78rem; color: var(--text-muted);">Created ${formatDateTime(proj.created_at)}</span>
            </div>
            ${isSelected ? '<span class="status-badge active" style="font-size: 0.72rem;">Selected</span>' : ''}
          </div>

          <!-- API Key Box -->
          <div style="background: rgba(0, 0, 0, 0.35); border: 1px solid var(--border-subtle); border-radius: var(--radius-sm); padding: 12px; margin: 14px 0;">
            <div style="font-size: 0.72rem; text-transform: uppercase; color: var(--text-muted); margin-bottom: 6px; display: flex; justify-content: space-between;">
              <span>SDK API Key</span>
              <button type="button" class="btn-copy-key" style="font-size: 0.72rem; color: #a5b4fc;" onclick="FlagGuardDashboard.toggleApiKeyMask(${proj.id})">
                Show / Hide
              </button>
            </div>
            <div style="display: flex; align-items: center; justify-content: space-between; gap: 8px;">
              <code id="api-key-text-${proj.id}" class="api-key-pill" style="font-size: 0.8rem; word-break: break-all; flex: 1;">
                ••••••••••••••••••••••••••••••••
              </code>
              <button type="button" class="btn btn-secondary" style="padding: 5px 10px; font-size: 0.75rem;" onclick="FlagGuardDashboard.copyToClipboard('${proj.api_key}', 'API Key copied to clipboard!')">
                Copy
              </button>
            </div>
          </div>

          <!-- Quick Stats -->
          <div style="display: flex; gap: 16px; font-size: 0.82rem; color: var(--text-secondary); margin-bottom: 16px;">
            <span><strong>${proj.total_flags}</strong> flags</span>
            <span><strong>${proj.enabled_flags}</strong> enabled</span>
            <span style="color: ${proj.auto_disabled_flags > 0 ? '#f87171' : 'inherit'};">
              <strong>${proj.auto_disabled_flags}</strong> auto-killed
            </span>
          </div>

          <!-- Card Actions -->
          <div style="display: flex; align-items: center; justify-content: space-between; border-top: 1px solid var(--border-subtle); padding-top: 12px;">
            <button type="button" class="btn btn-secondary" style="font-size: 0.78rem; padding: 6px 12px;" onclick="FlagGuardDashboard.rotateApiKey(${proj.id})">
              Rotate Key
            </button>
            <div style="display: flex; gap: 8px;">
              <button type="button" class="btn btn-secondary" style="font-size: 0.78rem; padding: 6px 12px;" onclick="FlagGuardDashboard.selectProject(${proj.id}); FlagGuardDashboard.switchTab('flags');">
                Manage Flags &rarr;
              </button>
              <button type="button" class="btn btn-danger" style="font-size: 0.78rem; padding: 6px 10px;" onclick="FlagGuardDashboard.deleteProject(${proj.id}, '${escapeQuotes(proj.name)}')">
                Delete
              </button>
            </div>
          </div>
        </div>
      `;
    }).join("");
  }

  function toggleApiKeyMask(projectId) {
    const proj = projectsList.find(p => p.id === projectId);
    if (!proj) return;
    const el = document.getElementById(`api-key-text-${projectId}`);
    if (!el) return;

    if (el.textContent.includes("••••")) {
      el.textContent = proj.api_key;
    } else {
      el.textContent = "••••••••••••••••••••••••••••••••";
    }
  }

  async function rotateApiKey(projectId) {
    if (!confirm("Are you sure you want to rotate this project's API key? Any applications using the existing key will immediately fail authentication.")) {
      return;
    }

    try {
      const res = await apiFetch(`/api/dev/projects/${projectId}/rotate-key`, {
        method: "POST"
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Rotation failed");

      FlagGuardAuth.showToast("API key rotated successfully!", "success", "Security Update");
      await loadProjects();
    } catch (err) {
      console.error("Rotate error:", err);
      FlagGuardAuth.showToast(err.message, "error");
    }
  }

  async function deleteProject(projectId, projectName) {
    if (!confirm(`Are you sure you want to delete project '${projectName}'? All feature flags and error records will be permanently removed.`)) {
      return;
    }

    try {
      const res = await apiFetch(`/api/dev/projects/${projectId}`, {
        method: "DELETE"
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Deletion failed");

      FlagGuardAuth.showToast(data.message, "success");
      await loadProjects();
    } catch (err) {
      console.error("Delete error:", err);
      FlagGuardAuth.showToast(err.message, "error");
    }
  }

  // ---------------------------------------------------------------------------
  // 4. Feature Flags Management
  // ---------------------------------------------------------------------------
  async function loadFlags(silent = false) {
    const container = document.getElementById("flags-list-container");
    const activeProjTitle = document.getElementById("flags-active-project-name");
    if (!container) return;

    if (!activeProject) {
      container.innerHTML = `
        <div class="empty-state-box">
          <div class="empty-state-title">No Project Selected</div>
          <div class="empty-state-desc">Please create or select a project from the top bar to manage feature flags.</div>
        </div>
      `;
      if (activeProjTitle) activeProjTitle.textContent = "No Project Selected";
      return;
    }

    if (activeProjTitle) {
      activeProjTitle.innerHTML = `
        <span>${escapeHtml(activeProject.name)}</span>
        <span class="badge ${activeProject.environment === 'prod' ? 'badge-prod' : 'badge-dev'}">
          ${activeProject.environment.toUpperCase()}
        </span>
      `;
    }

    if (!silent) {
      container.innerHTML = `<div style="text-align: center; padding: 48px;"><span class="btn-spinner"></span> Loading flags...</div>`;
    }

    try {
      const res = await apiFetch(`/api/dev/projects/${activeProject.id}/flags`);
      if (!res.ok) throw new Error("Failed to load feature flags");
      flagsList = await res.json();

      if (flagsList.length === 0) {
        container.innerHTML = `
          <div class="empty-state-box">
            <div class="empty-state-title">No Feature Flags Yet</div>
            <div class="empty-state-desc">Define your first feature flag with percentage rollout or auto-kill switch protection.</div>
            <button type="button" class="btn btn-primary" style="margin-top: 16px;" onclick="FlagGuardDashboard.openCreateFlagModal()">
              + New Feature Flag
            </button>
          </div>
        `;
        return;
      }

      container.innerHTML = flagsList.map(flag => {
        const isAutoKilled = flag.auto_disabled;

        let scheduleBadge = `<span class="badge" style="background: rgba(255,255,255,0.05); color: var(--text-muted);">ALWAYS ACTIVE</span>`;
        if (flag.schedule_status === "scheduled") {
          scheduleBadge = `<span class="badge badge-dev">SCHEDULED</span>`;
        } else if (flag.schedule_status === "active_window") {
          scheduleBadge = `<span class="badge badge-active">WINDOW ACTIVE</span>`;
        } else if (flag.schedule_status === "expired") {
          scheduleBadge = `<span class="badge badge-suspended">WINDOW EXPIRED</span>`;
        }

        return `
          <div class="flag-card ${isAutoKilled ? 'auto-killed' : ''}" id="flag-card-${flag.id}">
            <div class="flag-card-header">
              <div class="flag-title-group">
                <span class="flag-key-text">${flag.flag_key}</span>
                ${isAutoKilled ? '<span class="badge badge-danger">⚡ AUTO-KILLED (Error Spike)</span>' : ''}
                ${scheduleBadge}
              </div>

              <!-- Main On/Off Toggle -->
              <div style="display: flex; align-items: center; gap: 10px;">
                <span style="font-size: 0.8rem; font-weight: 600; color: ${flag.is_enabled ? 'var(--success)' : 'var(--text-muted)'};">
                  ${flag.is_enabled ? 'ENABLED' : 'DISABLED'}
                </span>
                <label class="toggle-switch">
                  <input
                    type="checkbox"
                    ${flag.is_enabled ? 'checked' : ''}
                    onchange="FlagGuardDashboard.toggleFlagStatus(${flag.id}, this.checked)"
                  >
                  <span class="toggle-slider"></span>
                </label>
              </div>
            </div>

            <p class="flag-desc-text">
              ${escapeHtml(flag.description) || '<em style="color: var(--text-muted);">No description provided.</em>'}
            </p>

            <!-- Inline Controls Grid -->
            <div class="flag-controls-grid">
              <!-- Rollout Percentage Slider -->
              <div>
                <div style="display: flex; justify-content: space-between; font-size: 0.78rem; margin-bottom: 6px;">
                  <span style="color: var(--text-muted); text-transform: uppercase; font-weight: 600;">Rollout Percentage</span>
                  <span class="slider-val-badge" id="slider-val-${flag.id}">${flag.rollout_percentage}%</span>
                </div>
                <div class="range-slider-wrapper">
                  <input
                    type="range"
                    class="range-slider"
                    min="0"
                    max="100"
                    value="${flag.rollout_percentage}"
                    id="slider-input-${flag.id}"
                    oninput="document.getElementById('slider-val-${flag.id}').textContent = this.value + '%'"
                  >
                  <button
                    type="button"
                    class="btn btn-secondary"
                    style="padding: 4px 10px; font-size: 0.72rem;"
                    onclick="FlagGuardDashboard.saveRolloutPercentage(${flag.id})"
                  >
                    Save
                  </button>
                </div>
              </div>

              <!-- Kill Switch Metrics -->
              <div style="display: flex; align-items: center; justify-content: space-around; text-align: center;">
                <div>
                  <div style="font-size: 0.7rem; color: var(--text-muted); text-transform: uppercase;">1-Min Errors</div>
                  <strong style="font-size: 1.1rem; color: ${flag.errors_last_1m > 0 ? '#f87171' : 'var(--text-primary)'};">
                    ${flag.errors_last_1m}
                  </strong>
                </div>
                <div>
                  <div style="font-size: 0.7rem; color: var(--text-muted); text-transform: uppercase;">Threshold</div>
                  <strong style="font-size: 1.1rem; color: #a5b4fc;">
                    ${flag.error_threshold}/m
                  </strong>
                </div>
                <div>
                  <div style="font-size: 0.7rem; color: var(--text-muted); text-transform: uppercase;">Total Errors</div>
                  <strong style="font-size: 1.1rem; color: var(--text-secondary);">
                    ${flag.total_errors}
                  </strong>
                </div>
              </div>
            </div>

            <!-- Bottom Actions Bar -->
            <div class="flag-actions-bar">
              <div>
                ${flag.start_time || flag.end_time ? `
                  <span style="font-size: 0.76rem; color: var(--text-muted);">
                    Window: ${formatDateTime(flag.start_time)} &rarr; ${formatDateTime(flag.end_time)}
                  </span>
                ` : `
                  <span style="font-size: 0.76rem; color: var(--text-muted);">
                    Updated ${formatDateTime(flag.updated_at)}
                  </span>
                `}
              </div>

              <div style="display: flex; align-items: center; gap: 8px;">
                ${isAutoKilled ? `
                  <button
                    type="button"
                    class="btn btn-primary"
                    style="padding: 5px 12px; font-size: 0.78rem; background: linear-gradient(135deg, #10b981 0%, #059669 100%);"
                    onclick="FlagGuardDashboard.recoverFlag(${flag.id})"
                  >
                    ⚡ Recover &amp; Re-enable
                  </button>
                ` : ''}

                <button
                  type="button"
                  class="btn btn-secondary"
                  style="padding: 5px 12px; font-size: 0.78rem;"
                  onclick="FlagGuardDashboard.openSnippetModal('${flag.flag_key}')"
                >
                  &lt;/&gt; Code Snippet
                </button>

                <button
                  type="button"
                  class="btn btn-secondary"
                  style="padding: 5px 10px; font-size: 0.78rem; color: #f87171;"
                  onclick="FlagGuardDashboard.deleteFlag(${flag.id}, '${flag.flag_key}')"
                >
                  Delete
                </button>
              </div>
            </div>
          </div>
        `;
      }).join("");
    } catch (err) {
      console.error("Flags error:", err);
      container.innerHTML = `<div style="text-align: center; color: var(--error); padding: 32px;">Failed to load feature flags.</div>`;
      FlagGuardAuth.showToast("Failed to load flags.", "error");
    }
  }

  async function toggleFlagStatus(flagId, isEnabled) {
    try {
      const res = await apiFetch(`/api/dev/flags/${flagId}`, {
        method: "PATCH",
        body: JSON.stringify({ is_enabled: isEnabled })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Update failed");

      FlagGuardAuth.showToast(`Flag is now ${isEnabled ? 'ENABLED' : 'DISABLED'}`, "success");
      loadFlags();
    } catch (err) {
      console.error("Toggle error:", err);
      FlagGuardAuth.showToast(err.message, "error");
      loadFlags();
    }
  }

  async function saveRolloutPercentage(flagId) {
    const input = document.getElementById(`slider-input-${flagId}`);
    if (!input) return;
    const percentage = parseInt(input.value, 10);

    try {
      const res = await apiFetch(`/api/dev/flags/${flagId}`, {
        method: "PATCH",
        body: JSON.stringify({ rollout_percentage: percentage })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Update failed");

      FlagGuardAuth.showToast(`Rollout percentage updated to ${percentage}%`, "success");
    } catch (err) {
      console.error("Rollout update error:", err);
      FlagGuardAuth.showToast(err.message, "error");
    }
  }

  async function recoverFlag(flagId) {
    try {
      const res = await apiFetch(`/api/dev/flags/${flagId}`, {
        method: "PATCH",
        body: JSON.stringify({ is_enabled: true })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Recovery failed");

      FlagGuardAuth.showToast("Circuit breaker reset! Flag recovered.", "success", "Flag Recovered");
      loadFlags();
    } catch (err) {
      console.error("Recovery error:", err);
      FlagGuardAuth.showToast(err.message, "error");
    }
  }

  async function deleteFlag(flagId, flagKey) {
    if (!confirm(`Are you sure you want to delete feature flag '${flagKey}'?`)) return;

    try {
      const res = await apiFetch(`/api/dev/flags/${flagId}`, {
        method: "DELETE"
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Delete failed");

      FlagGuardAuth.showToast(data.message, "success");
      loadFlags();
    } catch (err) {
      console.error("Delete flag error:", err);
      FlagGuardAuth.showToast(err.message, "error");
    }
  }

  // ---------------------------------------------------------------------------
  // 5. Live Flag Simulator & Auto-Kill Tester
  // ---------------------------------------------------------------------------
  async function setupSimulatorView(silent = false) {
    const evalFlagSelect = document.getElementById("sim-eval-flag-select");
    const killFlagSelect = document.getElementById("sim-kill-flag-select");
    const simApiKeyInput = document.getElementById("sim-api-key-input");

    if (!activeProject) {
      if (evalFlagSelect) evalFlagSelect.innerHTML = `<option value="">No Project Selected</option>`;
      if (killFlagSelect) killFlagSelect.innerHTML = `<option value="">No Project Selected</option>`;
      return;
    }

    if (simApiKeyInput) {
      simApiKeyInput.value = activeProject.api_key;
    }

    // Refresh flags list if needed
    if (flagsList.length === 0 || silent) {
      try {
        const res = await apiFetch(`/api/dev/projects/${activeProject.id}/flags`);
        if (res.ok) flagsList = await res.json();
      } catch (e) {}
    }

    const optionsHtml = flagsList.map(f => {
      return `<option value="${f.flag_key}">${f.flag_key} (${f.rollout_percentage}% rollout)</option>`;
    }).join("");

    if (!silent) {
      if (evalFlagSelect) evalFlagSelect.innerHTML = optionsHtml || `<option value="">No flags in project</option>`;
      if (killFlagSelect) {
        killFlagSelect.innerHTML = optionsHtml || `<option value="">No flags in project</option>`;
        updateKillSwitchProgress();
      }
    } else {
      // In silent mode, only update kill switch progress and options if selection not changed
      updateKillSwitchProgress();
    }
  }

  async function evaluateSimulator() {
    if (!activeProject) return;
    const flagKey = document.getElementById("sim-eval-flag-select").value;
    const userId = document.getElementById("sim-eval-user-id").value.trim() || "anonymous";
    const resultBox = document.getElementById("sim-eval-result-json");
    const statusPill = document.getElementById("sim-eval-status-pill");

    if (!flagKey) {
      FlagGuardAuth.showToast("Please select a feature flag to evaluate.", "error");
      return;
    }

    resultBox.textContent = "Evaluating...";

    try {
      const url = `/api/v1/evaluate?flag=${encodeURIComponent(flagKey)}&user_id=${encodeURIComponent(userId)}`;
      const res = await fetch(url, {
        headers: { "X-API-Key": activeProject.api_key }
      });
      const data = await res.json();

      resultBox.textContent = JSON.stringify(data, null, 2);

      if (data.enabled) {
        statusPill.className = "badge badge-active";
        statusPill.textContent = "ENABLED";
      } else {
        statusPill.className = "badge badge-suspended";
        statusPill.textContent = "DISABLED";
      }
    } catch (err) {
      console.error("Evaluation error:", err);
      resultBox.textContent = "Evaluation request failed.";
    }
  }

  async function runBatchUserSimulation() {
    if (!activeProject) return;
    const flagKey = document.getElementById("sim-eval-flag-select").value;
    const tableBody = document.getElementById("sim-batch-results-body");
    const tableContainer = document.getElementById("sim-batch-container");

    if (!flagKey) {
      FlagGuardAuth.showToast("Select a flag to test distribution.", "error");
      return;
    }

    tableContainer.style.display = "block";
    tableBody.innerHTML = `<tr><td colspan="4" style="text-align:center;">Evaluating 10 deterministic users...</td></tr>`;

    let rowsHtml = "";
    let enabledCount = 0;

    for (let i = 1; i <= 10; i++) {
      const testUserId = `user_sample_${i}`;
      try {
        const res = await fetch(`/api/v1/evaluate?flag=${encodeURIComponent(flagKey)}&user_id=${encodeURIComponent(testUserId)}`, {
          headers: { "X-API-Key": activeProject.api_key }
        });
        const data = await res.json();
        if (data.enabled) enabledCount++;

        rowsHtml += `
          <tr>
            <td><code>${testUserId}</code></td>
            <td><strong>${data.bucket !== null ? data.bucket : '—'}</strong></td>
            <td>
              <span class="badge ${data.enabled ? 'badge-active' : 'badge-suspended'}">
                ${data.enabled ? 'ENABLED' : 'DISABLED'}
              </span>
            </td>
            <td style="font-size: 0.76rem; color: var(--text-muted);">${data.reason}</td>
          </tr>
        `;
      } catch (e) {
        // Continue
      }
    }

    tableBody.innerHTML = rowsHtml;
    FlagGuardAuth.showToast(`Batch test completed: ${enabledCount}/10 users evaluated as ENABLED.`, "info", "Rollout Distribution");
  }

  function updateKillSwitchProgress() {
    const flagKey = document.getElementById("sim-kill-flag-select").value;
    const targetFlag = flagsList.find(f => f.flag_key === flagKey);
    const progressFill = document.getElementById("sim-error-progress-fill");
    const progressLabel = document.getElementById("sim-error-progress-label");
    const badgeEl = document.getElementById("sim-kill-status-badge");

    if (!targetFlag) {
      if (progressFill) progressFill.style.width = "0%";
      if (progressLabel) progressLabel.textContent = "0 / 5 errors in last 60s";
      return;
    }

    const currentErrors = targetFlag.errors_last_1m || 0;
    const threshold = targetFlag.error_threshold || 5;
    const pct = Math.min(100, Math.round((currentErrors / threshold) * 100));

    if (progressFill) progressFill.style.width = `${pct}%`;
    if (progressLabel) progressLabel.textContent = `${currentErrors} / ${threshold} errors in last 60s`;

    if (badgeEl) {
      if (targetFlag.auto_disabled) {
        badgeEl.className = "badge badge-danger";
        badgeEl.textContent = "CIRCUIT BREAKER: TRIPPED";
      } else {
        badgeEl.className = "badge badge-active";
        badgeEl.textContent = "CIRCUIT BREAKER: ARMED";
      }
    }
  }

  async function sendSimulatedError(single = true) {
    if (!activeProject) return;
    const flagKey = document.getElementById("sim-kill-flag-select").value;
    const errorMsg = document.getElementById("sim-error-msg-input").value.trim() || "Payment gateway timeout 504";

    if (!flagKey) {
      FlagGuardAuth.showToast("Select a flag to report errors against.", "error");
      return;
    }

    const targetFlag = flagsList.find(f => f.flag_key === flagKey);
    const burstCount = single ? 1 : (targetFlag ? targetFlag.error_threshold : 3);

    for (let i = 0; i < burstCount; i++) {
      try {
        const res = await fetch("/api/v1/report-error", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": activeProject.api_key
          },
          body: JSON.stringify({
            flag_key: flagKey,
            error_message: `${errorMsg} [Event #${i + 1}]`
          })
        });

        const data = await res.json();

        // Update local state
        if (targetFlag) {
          targetFlag.errors_last_1m = data.recent_errors;
          targetFlag.auto_disabled = data.auto_killed;
          targetFlag.is_enabled = data.is_enabled;
        }

        updateKillSwitchProgress();

        if (data.circuit_breaker_tripped) {
          FlagGuardAuth.showToast(data.message, "error", "Circuit Breaker Tripped!");
          break;
        }
      } catch (err) {
        console.error("Error simulation error:", err);
      }
    }

    // Refresh flags list in background
    try {
      const fRes = await apiFetch(`/api/dev/projects/${activeProject.id}/flags`);
      if (fRes.ok) {
        flagsList = await fRes.json();
        updateKillSwitchProgress();
      }
    } catch (e) {}
  }

  // ---------------------------------------------------------------------------
  // 6. Developer Audit Logs
  // ---------------------------------------------------------------------------
  async function loadAuditLogs(silent = false) {
    const tbody = document.getElementById("dev-audit-table-body");
    if (!tbody) return;

    if (!silent) {
      tbody.innerHTML = `<tr><td colspan="4" style="text-align: center; padding: 32px;"><span class="btn-spinner"></span> Loading activity...</td></tr>`;
    }

    try {
      const res = await apiFetch("/api/dev/audit-logs");
      if (!res.ok) throw new Error("Failed to load audit logs");
      const logs = await res.json();

      if (logs.length === 0) {
        tbody.innerHTML = `
          <tr>
            <td colspan="4">
              <div class="empty-state-box">
                <div class="empty-state-title">No Activity Recorded</div>
                <div class="empty-state-desc">Your project creation, flag toggles, and auto-kill events will be logged here.</div>
              </div>
            </td>
          </tr>
        `;
        return;
      }

      tbody.innerHTML = logs.map(log => {
        let pillClass = "action-pill-indigo";
        if (log.action.includes("KILL") || log.action.includes("DELETED")) pillClass = "action-pill-red";
        else if (log.action.includes("CREATED") || log.action.includes("RECOVERED")) pillClass = "action-pill-green";

        return `
          <tr>
            <td><span class="action-pill ${pillClass}">${log.action}</span></td>
            <td><strong>${escapeHtml(log.project_name)}</strong></td>
            <td style="max-width: 440px; word-break: break-word; font-size: 0.84rem; line-height: 1.45;">${formatAuditDetails(log.action, log.details)}</td>
            <td style="color: var(--text-muted); font-size: 0.82rem; white-space: nowrap;">${formatDateTime(log.created_at)}</td>
          </tr>
        `;
      }).join("");
    } catch (err) {
      console.error("Audit load error:", err);
      if (!silent) {
        tbody.innerHTML = `<tr><td colspan="4" style="text-align: center; color: var(--error); padding: 24px;">Failed to load activity log.</td></tr>`;
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 7. Modals: Create Project, Create Flag, Snippets
  // ---------------------------------------------------------------------------
  function setupModals() {
    // Create Project Form
    const projectForm = document.getElementById("form-create-project");
    if (projectForm) {
      projectForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const nameInput = document.getElementById("new-project-name");
        const envInput = document.getElementById("new-project-env");
        const submitBtn = document.getElementById("btn-submit-new-project");

        const name = nameInput.value.trim();
        const environment = envInput.value;

        if (!name) {
          FlagGuardAuth.showToast("Project name is required.", "error");
          return;
        }

        submitBtn.disabled = true;
        submitBtn.innerHTML = `<span class="btn-spinner"></span> Creating...`;

        try {
          const res = await apiFetch("/api/dev/projects", {
            method: "POST",
            body: JSON.stringify({ name, environment })
          });
          const data = await res.json();
          if (!res.ok) throw new Error(data.detail || "Failed to create project");

          closeModal("modal-create-project");
          FlagGuardAuth.showToast(data.message, "success", "Project Created");
          nameInput.value = "";
          await loadProjects();
        } catch (err) {
          console.error("Project creation error:", err);
          FlagGuardAuth.showToast(err.message, "error");
        } finally {
          submitBtn.disabled = false;
          submitBtn.innerHTML = "Create Project";
        }
      });
    }

    // Create Flag Form
    const flagForm = document.getElementById("form-create-flag");
    if (flagForm) {
      flagForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (!activeProject) return;

        const keyInput = document.getElementById("new-flag-key");
        const descInput = document.getElementById("new-flag-desc");
        const rolloutInput = document.getElementById("new-flag-rollout");
        const enabledInput = document.getElementById("new-flag-enabled");
        const thresholdInput = document.getElementById("new-flag-threshold");
        const startInput = document.getElementById("new-flag-start");
        const endInput = document.getElementById("new-flag-end");
        const submitBtn = document.getElementById("btn-submit-new-flag");

        const flag_key = keyInput.value.trim().toLowerCase();
        const description = descInput.value.trim();
        const rollout_percentage = parseInt(rolloutInput.value, 10);
        const is_enabled = enabledInput.checked;
        const error_threshold = parseInt(thresholdInput.value, 10) || 5;

        // Convert local datetime inputs to UTC ISO string
        let start_time = null;
        let end_time = null;
        if (startInput.value) {
          start_time = new Date(startInput.value).toISOString();
        }
        if (endInput.value) {
          end_time = new Date(endInput.value).toISOString();
        }

        submitBtn.disabled = true;
        submitBtn.innerHTML = `<span class="btn-spinner"></span> Creating...`;

        try {
          const res = await apiFetch(`/api/dev/projects/${activeProject.id}/flags`, {
            method: "POST",
            body: JSON.stringify({
              flag_key,
              description,
              rollout_percentage,
              is_enabled,
              error_threshold,
              start_time,
              end_time
            })
          });

          const data = await res.json();
          if (!res.ok) throw new Error(data.detail || "Failed to create flag");

          closeModal("modal-create-flag");
          FlagGuardAuth.showToast(data.message, "success", "Flag Created");

          // Reset inputs
          keyInput.value = "";
          descInput.value = "";
          startInput.value = "";
          endInput.value = "";

          await loadFlags();
        } catch (err) {
          console.error("Flag create error:", err);
          FlagGuardAuth.showToast(err.message, "error");
        } finally {
          submitBtn.disabled = false;
          submitBtn.innerHTML = "Create Feature Flag";
        }
      });
    }

    // Modal background click dismissal
    document.querySelectorAll(".modal-overlay").forEach(modal => {
      modal.addEventListener("click", (e) => {
        if (e.target === modal) closeModal(modal.id);
      });
    });
  }

  function openCreateProjectModal() {
    openModal("modal-create-project");
  }

  function openCreateFlagModal() {
    if (!activeProject) {
      FlagGuardAuth.showToast("Please create or select a project first.", "info");
      return;
    }
    openModal("modal-create-flag");
  }

  function openSnippetModal(flagKey) {
    if (!activeProject) return;

    const modal = document.getElementById("modal-code-snippet");
    if (!modal) return;

    const origin = window.location.origin;
    const apiKey = activeProject.api_key;

    // Pre-fill snippets
    document.getElementById("snippet-curl").textContent =
`# Evaluate Flag
curl -X GET "${origin}/api/v1/evaluate?flag=${flagKey}&user_id=user_123" \\
  -H "X-API-Key: ${apiKey}"

# Report Error (Auto-Kill Switch)
curl -X POST "${origin}/api/v1/report-error" \\
  -H "X-API-Key: ${apiKey}" \\
  -H "Content-Type: application/json" \\
  -d '{"flag_key": "${flagKey}", "error_message": "Timeout 504"}'`;

    document.getElementById("snippet-js").textContent =
`// FlagGuard JavaScript SDK Integration
async function checkFeature() {
  const res = await fetch("${origin}/api/v1/evaluate?flag=${flagKey}&user_id=" + currentUserId, {
    headers: { "X-API-Key": "${apiKey}" }
  });
  const { enabled, reason } = await res.json();
  if (enabled) {
    // Render new feature
  }
}`;

    document.getElementById("snippet-python").textContent =
`import requests

response = requests.get(
    "${origin}/api/v1/evaluate",
    params={"flag": "${flagKey}", "user_id": user_id},
    headers={"X-API-Key": "${apiKey}"}
)
decision = response.json()
if decision.get("enabled"):
    # Execute new feature logic
    pass`;

    openModal("modal-code-snippet");
  }

  function switchSnippetTab(lang) {
    document.querySelectorAll(".snippet-tab-btn").forEach(btn => {
      btn.classList.toggle("active", btn.dataset.lang === lang);
    });
    document.querySelectorAll(".snippet-code-pane").forEach(pane => {
      pane.style.display = pane.id === `snippet-pane-${lang}` ? "block" : "none";
    });
  }

  function openModal(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) modal.classList.add("open");
  }

  function closeModal(modalId) {
    const modal = document.getElementById(modalId);
    if (modal) modal.classList.remove("open");
  }

  function copyToClipboard(text, successMsg = "Copied to clipboard!") {
    navigator.clipboard.writeText(text).then(() => {
      FlagGuardAuth.showToast(successMsg, "info");
    }).catch(() => {
      FlagGuardAuth.showToast("Failed to copy automatically.", "error");
    });
  }

  function escapeQuotes(str) {
    if (!str) return "";
    return str.replace(/'/g, "\\'").replace(/"/g, "&quot;");
  }

  // Public API
  return {
    init,
    switchTab,
    selectProject,
    toggleApiKeyMask,
    rotateApiKey,
    deleteProject,
    toggleFlagStatus,
    saveRolloutPercentage,
    recoverFlag,
    deleteFlag,
    openCreateProjectModal,
    openCreateFlagModal,
    openSnippetModal,
    switchSnippetTab,
    closeModal,
    copyToClipboard,
    evaluateSimulator,
    runBatchUserSimulation,
    sendSimulatedError,
    updateKillSwitchProgress
  };
})();
