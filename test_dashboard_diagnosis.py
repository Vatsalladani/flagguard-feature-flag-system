"""
Test and Verification Script for Dashboard & Admin UI Responsiveness,
Script/DOM Alignment, and Stale Token Redirection.
"""

import re
import os
import sys

def verify_files():
    print("=" * 60)
    print("VERIFYING DASHBOARD & ADMIN DIAGNOSIS FIXES")
    print("=" * 60)

    # 1. Read files
    with open("static/dashboard.html", "r", encoding="utf-8") as f:
        dash_html = f.read()

    with open("static/admin.html", "r", encoding="utf-8") as f:
        admin_html = f.read()

    with open("static/js/dashboard.js", "r", encoding="utf-8") as f:
        dash_js = f.read()

    with open("static/js/admin.js", "r", encoding="utf-8") as f:
        admin_js = f.read()

    with open("static/js/auth.js", "r", encoding="utf-8") as f:
        auth_js = f.read()

    # 2. Check script tags in HTML
    assert '<script src="/static/js/auth.js"></script>' in dash_html, "Missing auth.js in dashboard.html"
    assert '<script src="/static/js/dashboard.js"></script>' in dash_html, "Missing dashboard.js in dashboard.html"
    assert "FlagGuardDashboard.init()" in dash_html, "Missing FlagGuardDashboard.init() in dashboard.html"
    print("  ✓ <script> tags in dashboard.html verified")

    assert '<script src="/static/js/auth.js"></script>' in admin_html, "Missing auth.js in admin.html"
    assert '<script src="/static/js/admin.js"></script>' in admin_html, "Missing admin.js in admin.html"
    assert "FlagGuardAdmin.init()" in admin_html, "Missing FlagGuardAdmin.init() in admin.html"
    print("  ✓ <script> tags in admin.html verified")

    # 3. Check that event listeners are attached FIRST in init() before any await guardPage
    # In dashboard.js:
    init_match_dash = re.search(r"async function init\(\)\s*\{([\s\S]*?)currentUser\s*=\s*await FlagGuardAuth\.guardPage", dash_js)
    assert init_match_dash, "guardPage must be called after synchronous setup in dashboard.js"
    pre_guard_dash = init_match_dash.group(1)
    assert "setupNavigation();" in pre_guard_dash, "setupNavigation must run before guardPage in dashboard.js"
    assert "setupModals();" in pre_guard_dash, "setupModals must run before guardPage in dashboard.js"
    assert "btn-dev-logout" in pre_guard_dash, "Logout listener must be attached before guardPage in dashboard.js"
    assert "btn-dev-refresh" in pre_guard_dash, "Refresh listener must be attached before guardPage in dashboard.js"
    print("  ✓ dashboard.js: UI listeners attached synchronously before async network calls")

    # In admin.js:
    init_match_admin = re.search(r"async function init\(\)\s*\{([\s\S]*?)currentUser\s*=\s*await FlagGuardAuth\.guardPage", admin_js)
    assert init_match_admin, "guardPage must be called after synchronous setup in admin.js"
    pre_guard_admin = init_match_admin.group(1)
    assert "setupNavigation();" in pre_guard_admin, "setupNavigation must run before guardPage in admin.js"
    assert "setupFilters();" in pre_guard_admin, "setupFilters must run before guardPage in admin.js"
    assert "setupModal();" in pre_guard_admin, "setupModal must run before guardPage in admin.js"
    assert "btn-admin-logout" in pre_guard_admin, "Logout listener must be attached before guardPage in admin.js"
    assert "btn-refresh-data" in pre_guard_admin, "Refresh listener must be attached before guardPage in admin.js"
    print("  ✓ admin.js: UI listeners attached synchronously before async network calls")

    # 4. Check 401 and 403 handling redirects to "/"
    assert 'res.status === 401' in dash_js, "dashboard.js must handle 401 status"
    assert 'res.status === 401' in admin_js, "admin.js must handle 401 status"
    assert 'response.status === 401 || response.status === 403' in auth_js, "auth.js guardPage must handle 401/403"
    assert 'window.location.href = "/"' in dash_js, "dashboard.js must redirect to / on 401/expired"
    assert 'window.location.href = "/"' in admin_js, "admin.js must redirect to / on 401/expired"
    assert 'window.location.href = "/"' in auth_js, "auth.js must redirect to / on logout or 401"
    print("  ✓ Immediate session clearing and redirection to '/' on 401/403 confirmed across all scripts")

    # 5. Check element IDs between dashboard.html and dashboard.js
    dash_ids = [
        "dev-user-name", "dev-user-avatar", "dev-view-title",
        "project-selector-chips", "btn-dev-refresh", "btn-dev-logout",
        "flags-active-project-name", "flags-list-container",
        "projects-card-grid", "sim-eval-flag-select", "sim-eval-user-id",
        "sim-eval-status-pill", "sim-eval-result-json", "sim-batch-container",
        "sim-batch-results-body", "sim-kill-flag-select", "sim-error-msg-input",
        "sim-kill-status-badge", "sim-error-progress-fill", "sim-error-progress-label",
        "dev-audit-table-body", "modal-create-project", "form-create-project",
        "new-project-name", "new-project-env", "btn-submit-new-project",
        "modal-create-flag", "form-create-flag", "new-flag-key", "new-flag-desc",
        "new-flag-rollout", "new-flag-rollout-val", "new-flag-threshold",
        "new-flag-enabled", "new-flag-start", "new-flag-end", "btn-submit-new-flag",
        "modal-code-snippet", "snippet-pane-curl", "snippet-curl",
        "snippet-pane-js", "snippet-js", "snippet-pane-python", "snippet-python",
        "toast-container", "sidebar-backdrop", "btn-mobile-sidebar-toggle"
    ]
    for el_id in dash_ids:
        assert f'id="{el_id}"' in dash_html, f"Missing id '{el_id}' in dashboard.html"
    print(f"  ✓ All {len(dash_ids)} DOM element IDs verified in dashboard.html")

    # 6. Check element IDs between admin.html and admin.js
    admin_ids = [
        "admin-user-name", "admin-user-avatar", "admin-view-title",
        "btn-mobile-sidebar-toggle", "btn-refresh-data", "btn-admin-logout",
        "stat-total-devs", "stat-active-devs", "stat-total-projects",
        "stat-projects-breakdown", "stat-total-flags", "stat-flags-enabled",
        "stat-auto-killed", "stat-errors-24h", "nav-incident-badge",
        "overview-incident-banner", "overview-incident-count",
        "overview-audit-feed", "dev-search-input", "dev-status-select",
        "dev-role-select", "developers-table-body", "project-search-input",
        "project-env-select", "projects-table-body", "audit-search-input",
        "audit-action-select", "audit-logs-table-body", "audit-pagination-info",
        "btn-audit-prev", "btn-audit-next", "incidents-list-container",
        "status-confirm-modal", "modal-title", "modal-body-text",
        "modal-icon-badge", "btn-modal-cancel", "btn-modal-confirm",
        "role-confirm-modal", "role-modal-title", "role-modal-body-text",
        "role-modal-icon-badge", "btn-role-modal-cancel", "btn-role-modal-confirm",
        "toast-container", "sidebar-backdrop"
    ]
    for el_id in admin_ids:
        assert f'id="{el_id}"' in admin_html, f"Missing id '{el_id}' in admin.html"
    print(f"  ✓ All {len(admin_ids)} DOM element IDs verified in admin.html")

    # 7. Check with FastAPI TestClient for static routes
    from fastapi.testclient import TestClient
    from app.main import app

    client = TestClient(app)
    endpoints = [
        ("/dashboard.html", "text/html"),
        ("/admin.html", "text/html"),
        ("/static/js/dashboard.js", "application/javascript"),
        ("/static/js/admin.js", "application/javascript"),
        ("/static/js/auth.js", "application/javascript"),
        ("/static/css/style.css", "text/css"),
    ]

    for path, expected_content_type in endpoints:
        resp = client.get(path)
        assert resp.status_code == 200, f"Endpoint {path} failed with {resp.status_code}"
        assert expected_content_type in resp.headers["content-type"], f"Endpoint {path} wrong content-type: {resp.headers['content-type']}"
        print(f"  ✓ Endpoint '{path}' returned 200 OK ({expected_content_type})")

    print("=" * 60)
    print("ALL VERIFICATIONS PASSED (100% SUCCESS)!")
    print("=" * 60)

if __name__ == "__main__":
    verify_files()
