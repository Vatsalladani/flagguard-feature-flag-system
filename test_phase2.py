"""
FlagGuard Phase 2 Comprehensive Admin Backend Verification Test Suite
Tests all /api/admin/* endpoints, role security, aggregation stats, status toggles,
audit logging, project governance, and auto-kill incident queries.
Runs on an isolated local SQLite test database, guaranteeing zero pollution of production/demo databases.
"""

import os
import sys

# Isolate database for tests to local SQLite
TEST_DB_FILE = "test_phase2.db"
os.environ["DATABASE_URL"] = f"sqlite:///./{TEST_DB_FILE}"

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from fastapi.testclient import TestClient
from app.main import app, seed_default_admin
from app.database import engine, Base, SessionLocal
from app.models import User, Project, FeatureFlag, FlagError, AuditLog
from app.auth import hash_password
from datetime import datetime, timezone, timedelta

client = TestClient(app)


def setup_test_data():
    """Populates clean test data for Phase 2 admin verification."""
    Base.metadata.create_all(bind=engine)
    seed_default_admin()

    db = SessionLocal()
    try:
        # 1. Ensure test admin
        admin = db.query(User).filter(User.email == "admin@flagguard.io").first()

        # 2. Ensure test developers
        dev1 = db.query(User).filter(User.email == "dev1@flagguard.io").first()
        if not dev1:
            dev1 = User(
                full_name="Sarah Connor",
                email="dev1@flagguard.io",
                password_hash=hash_password("DevPass@123"),
                role="developer",
                is_active=True
            )
            db.add(dev1)
            db.flush()

        dev2 = db.query(User).filter(User.email == "dev2@flagguard.io").first()
        if not dev2:
            dev2 = User(
                full_name="John Doe",
                email="dev2@flagguard.io",
                password_hash=hash_password("DevPass@123"),
                role="developer",
                is_active=False  # suspended test user
            )
            db.add(dev2)
            db.flush()

        # 3. Ensure test projects
        proj_prod = db.query(Project).filter(Project.api_key == "fg_live_prod_secret_key_1234567890").first()
        if not proj_prod:
            proj_prod = Project(
                user_id=dev1.id,
                name="Payment Gateway Service",
                environment="prod",
                api_key="fg_live_prod_secret_key_1234567890"
            )
            db.add(proj_prod)
            db.flush()

        proj_dev = db.query(Project).filter(Project.api_key == "fg_test_dev_secret_key_0987654321").first()
        if not proj_dev:
            proj_dev = Project(
                user_id=dev1.id,
                name="Analytics Service",
                environment="dev",
                api_key="fg_test_dev_secret_key_0987654321"
            )
            db.add(proj_dev)
            db.flush()

        # 4. Ensure test flags
        flag_active = db.query(FeatureFlag).filter(FeatureFlag.flag_key == "new_checkout_flow").first()
        if not flag_active:
            flag_active = FeatureFlag(
                project_id=proj_prod.id,
                flag_key="new_checkout_flow",
                description="New Stripe Elements 2026",
                is_enabled=True,
                rollout_percentage=50,
                error_threshold=5,
                auto_disabled=False
            )
            db.add(flag_active)
            db.flush()

        flag_incident = db.query(FeatureFlag).filter(FeatureFlag.flag_key == "crypto_billing").first()
        if not flag_incident:
            flag_incident = FeatureFlag(
                project_id=proj_prod.id,
                flag_key="crypto_billing",
                description="Crypto payment gateway",
                is_enabled=False,
                rollout_percentage=10,
                error_threshold=3,
                auto_disabled=True  # Triggered auto-kill flag
            )
            db.add(flag_incident)
            db.flush()

            # Add flag errors for incident flag
            err1 = FlagError(
                flag_id=flag_incident.id,
                error_message="Connection timeout to crypto node",
                created_at=datetime.now(timezone.utc) - timedelta(minutes=10)
            )
            err2 = FlagError(
                flag_id=flag_incident.id,
                error_message="Invalid signature from provider",
                created_at=datetime.now(timezone.utc) - timedelta(minutes=5)
            )
            db.add_all([err1, err2])

        db.commit()
    finally:
        db.close()


def run_phase2_tests():
    print("=" * 65)
    print("FLAGGUARD PHASE 2 AUTOMATED VERIFICATION SUITE (ADMIN PANEL)")
    print("=" * 65)

    setup_test_data()

    # Obtain Admin token
    login_admin = client.post("/api/auth/login", json={
        "email": "admin@flagguard.io",
        "password": "Admin@123"
    })
    assert login_admin.status_code == 200, f"Admin login failed: {login_admin.text}"
    admin_token = login_admin.json()["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # Obtain Developer token
    login_dev = client.post("/api/auth/login", json={
        "email": "dev1@flagguard.io",
        "password": "DevPass@123"
    })
    assert login_dev.status_code == 200, f"Dev login failed: {login_dev.text}"
    dev_token = login_dev.json()["access_token"]
    dev_headers = {"Authorization": f"Bearer {dev_token}"}

    # 1. Test Security / Role Protection
    print("\n[1] Testing Security: Role Protection on /api/admin/* endpoints...")
    # Missing token -> 401
    unauth = client.get("/api/admin/stats")
    assert unauth.status_code == 401, f"Expected 401 for unauthenticated request, got {unauth.status_code}"

    # Developer token -> 403 Forbidden
    forbidden = client.get("/api/admin/stats", headers=dev_headers)
    assert forbidden.status_code == 403, f"Expected 403 for developer role, got {forbidden.status_code}"
    print("  ✓ Correctly enforced: 401 for unauthenticated and 403 for developer role")

    # 2. Test GET /api/admin/stats
    print("\n[2] Testing GET /api/admin/stats...")
    stats_res = client.get("/api/admin/stats", headers=admin_headers)
    assert stats_res.status_code == 200, f"Stats failed: {stats_res.text}"
    stats = stats_res.json()
    assert "total_developers" in stats
    assert "total_projects" in stats
    assert "total_flags" in stats
    assert "auto_disabled_flags" in stats
    assert "errors_last_24h" in stats
    assert stats["total_developers"] >= 2
    assert stats["prod_projects"] >= 1
    assert stats["dev_projects"] >= 1
    assert stats["auto_disabled_flags"] >= 1
    assert stats["errors_last_24h"] >= 2
    print(f"  ✓ Stats returned successfully: {stats['total_developers']} developers, {stats['total_projects']} projects, {stats['auto_disabled_flags']} incidents, {stats['errors_last_24h']} errors last 24h")

    # 3. Test GET /api/admin/users
    print("\n[3] Testing GET /api/admin/users (List Developers with aggregation)...")
    users_res = client.get("/api/admin/users", headers=admin_headers)
    assert users_res.status_code == 200, f"Users failed: {users_res.text}"
    users = users_res.json()
    assert isinstance(users, list)
    assert len(users) >= 2

    # Check developer with projects
    dev_with_projects = next((u for u in users if u["email"] == "dev1@flagguard.io"), None)
    assert dev_with_projects is not None
    assert dev_with_projects["project_count"] >= 2
    assert dev_with_projects["flag_count"] >= 2
    print(f"  ✓ Aggregation verified: dev1 has {dev_with_projects['project_count']} projects and {dev_with_projects['flag_count']} flags")

    # Test status filter: active
    active_users = client.get("/api/admin/users?status=active", headers=admin_headers).json()
    assert all(u["is_active"] is True for u in active_users)

    # Test status filter: suspended
    suspended_users = client.get("/api/admin/users?status=suspended", headers=admin_headers).json()
    assert all(u["is_active"] is False for u in suspended_users)

    # Test search query
    search_users = client.get("/api/admin/users?search=Connor", headers=admin_headers).json()
    assert len(search_users) == 1
    assert search_users[0]["email"] == "dev1@flagguard.io"
    print("  ✓ Filters verified: status ('active', 'suspended') and search ('Connor') work accurately")

    # 4. Test PATCH /api/admin/users/{user_id}/status (Suspend / Activate + Audit Log)
    print("\n[4] Testing PATCH /api/admin/users/{user_id}/status...")
    dev1_id = dev_with_projects["id"]

    # Suspend dev1
    suspend_res = client.patch(
        f"/api/admin/users/{dev1_id}/status",
        headers=admin_headers,
        json={"is_active": False}
    )
    assert suspend_res.status_code == 200, f"Suspend failed: {suspend_res.text}"
    assert suspend_res.json()["user"]["is_active"] is False

    # Verify suspended developer can no longer log in
    blocked_login = client.post("/api/auth/login", json={
        "email": "dev1@flagguard.io",
        "password": "DevPass@123"
    })
    assert blocked_login.status_code == 403, f"Expected 403 for suspended user, got {blocked_login.status_code}"
    print("  ✓ Developer suspended successfully; login correctly blocked with 403 Forbidden")

    # Activate dev1 back
    activate_res = client.patch(
        f"/api/admin/users/{dev1_id}/status",
        headers=admin_headers,
        json={"is_active": True}
    )
    assert activate_res.status_code == 200
    assert activate_res.json()["user"]["is_active"] is True

    # Test Self-Suspension prevention
    with SessionLocal() as s:
        admin_obj = s.query(User).filter(User.email == "admin@flagguard.io").first()
        admin_id = admin_obj.id

    self_suspend = client.patch(
        f"/api/admin/users/{admin_id}/status",
        headers=admin_headers,
        json={"is_active": False}
    )
    assert self_suspend.status_code in (400, 403), f"Admin self-suspension should be blocked, got {self_suspend.status_code}"
    print("  ✓ Admin self-suspension prevented with proper error code")

    # 5. Test GET /api/admin/projects
    print("\n[5] Testing GET /api/admin/projects...")
    projects_res = client.get("/api/admin/projects", headers=admin_headers)
    assert projects_res.status_code == 200, f"Projects list failed: {projects_res.text}"
    projects = projects_res.json()
    assert len(projects) >= 2
    prod_p = next((p for p in projects if p["environment"] == "prod" and p["owner_email"] == "dev1@flagguard.io"), None)
    assert prod_p is not None
    assert "••••" in prod_p["api_key_masked"]
    assert prod_p["owner_email"] == "dev1@flagguard.io"
    assert prod_p["flag_count"] >= 2
    print(f"  ✓ Projects returned with masked API key ({prod_p['api_key_masked']}) and owner details")

    # Test environment filter
    prod_only = client.get("/api/admin/projects?environment=prod", headers=admin_headers).json()
    assert all(p["environment"] == "prod" for p in prod_only)
    print("  ✓ Environment filter ('prod') verified")

    # 6. Test GET /api/admin/audit-logs
    print("\n[6] Testing GET /api/admin/audit-logs...")
    logs_res = client.get("/api/admin/audit-logs", headers=admin_headers)
    assert logs_res.status_code == 200, f"Audit logs failed: {logs_res.text}"
    log_data = logs_res.json()
    assert "total" in log_data
    assert "logs" in log_data
    assert log_data["total"] >= 2

    # Check for recent status change audit entry
    suspend_log = next((l for l in log_data["logs"] if l["action"] in ("USER_SUSPENDED", "USER_ACTIVATED")), None)
    assert suspend_log is not None, "Did not find expected USER_SUSPENDED or USER_ACTIVATED audit log"
    assert suspend_log["actor_email"] == "admin@flagguard.io"
    print(f"  ✓ Audit log confirmed: action '{suspend_log['action']}' recorded by actor '{suspend_log['actor_email']}'")

    # 7. Test GET /api/admin/incidents
    print("\n[7] Testing GET /api/admin/incidents (Auto-Kill monitoring)...")
    incidents_res = client.get("/api/admin/incidents", headers=admin_headers)
    assert incidents_res.status_code == 200, f"Incidents failed: {incidents_res.text}"
    incidents = incidents_res.json()
    assert len(incidents) >= 1
    incident_flag = next((i for i in incidents if i["flag_key"] == "crypto_billing"), None)
    assert incident_flag is not None
    assert incident_flag["auto_disabled"] is True
    assert incident_flag["error_threshold"] == 3
    assert incident_flag["recent_errors_1h"] >= 2
    assert incident_flag["project_name"] == "Payment Gateway Service"
    print(f"  ✓ Incident correctly flagged: '{incident_flag['flag_key']}' with {incident_flag['recent_errors_1h']} errors in last hour")

    print("\n" + "=" * 65)
    print("ALL PHASE 2 ADMIN BACKEND TESTS PASSED (100% SUCCESS)!")
    print("=" * 65)


if __name__ == "__main__":
    run_phase2_tests()
