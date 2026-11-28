"""
FlagGuard Phase 1 Comprehensive Verification Test Suite
Tests schema auto-creation, admin seeding, JWT auth, role enforcement, and static file serving.
Runs on an isolated local SQLite test database, guaranteeing zero pollution of production/demo databases.
"""

import os
import sys

# Isolate database for tests to local SQLite
TEST_DB_FILE = "test_phase1.db"
os.environ["DATABASE_URL"] = f"sqlite:///./{TEST_DB_FILE}"

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from fastapi.testclient import TestClient
from app.main import app, seed_default_admin
from app.database import engine, Base, SessionLocal
from app.models import User, Project, FeatureFlag, FlagError, AuditLog
from app.auth import require_admin, get_current_user
from fastapi import Depends

client = TestClient(app)


def run_tests():
    print("=" * 60)
    print("FLAGGUARD PHASE 1 AUTOMATED VERIFICATION SUITE")
    print("=" * 60)

    # 1. Verify Database Initialization & Seeding
    print("\n[1] Testing Database Schema & Admin Seeding...")
    Base.metadata.create_all(bind=engine)
    seed_default_admin()

    db = SessionLocal()
    admin = db.query(User).filter(User.email == "admin@flagguard.io").first()
    assert admin is not None, "Admin user was not found in the database!"
    assert admin.role == "admin", f"Expected role 'admin', got '{admin.role}'"
    assert admin.is_active is True, "Admin user is not active"
    print(f"  ✓ Admin seeded successfully: {admin.email} (Role: {admin.role}, Active: {admin.is_active})")

    # Verify tables in metadata
    expected_tables = {"users", "projects", "feature_flags", "flag_errors", "audit_logs"}
    created_tables = set(Base.metadata.tables.keys())
    for tbl in expected_tables:
        assert tbl in created_tables, f"Missing table '{tbl}' in metadata!"
    print(f"  ✓ All 5 tables confirmed: {', '.join(sorted(expected_tables))}")
    db.close()

    # 2. Test Admin Login
    print("\n[2] Testing POST /api/auth/login with Admin credentials...")
    res = client.post("/api/auth/login", json={
        "email": "admin@flagguard.io",
        "password": "Admin@123"
    })
    assert res.status_code == 200, f"Admin login failed: {res.text}"
    admin_data = res.json()
    assert "access_token" in admin_data, "No access token in response"
    assert admin_data["user"]["role"] == "admin"
    admin_token = admin_data["access_token"]
    print(f"  ✓ Admin login successful! Access token generated (type: {admin_data['token_type']})")

    # 3. Test Invalid Login
    print("\n[3] Testing POST /api/auth/login with invalid credentials...")
    bad_res = client.post("/api/auth/login", json={
        "email": "admin@flagguard.io",
        "password": "WrongPassword!"
    })
    assert bad_res.status_code == 401, f"Expected 401, got {bad_res.status_code}"
    print("  ✓ Invalid password rejected with 401 Unauthorized")

    # 4. Test Developer Registration
    print("\n[4] Testing POST /api/auth/register for new developer...")
    dev_email = "developer@flagguard.io"
    # Ensure clean state for test rerun
    with SessionLocal() as s:
        existing = s.query(User).filter(User.email == dev_email).first()
        if existing:
            s.delete(existing)
            s.commit()

    reg_res = client.post("/api/auth/register", json={
        "full_name": "Jane Developer",
        "email": dev_email,
        "password": "DevPassword@123"
    })
    assert reg_res.status_code == 201, f"Registration failed: {reg_res.text}"
    reg_data = reg_res.json()
    assert reg_data["user"]["role"] == "developer"
    assert reg_data["user"]["email"] == dev_email
    print(f"  ✓ Developer registered: {dev_email} (Role: {reg_data['user']['role']})")

    # 5. Test Duplicate Registration Prevention
    print("\n[5] Testing duplicate email registration prevention...")
    dup_res = client.post("/api/auth/register", json={
        "full_name": "Duplicate Jane",
        "email": dev_email,
        "password": "DevPassword@123"
    })
    assert dup_res.status_code == 400, f"Expected 400 for duplicate, got {dup_res.status_code}"
    print("  ✓ Duplicate email rejected with 400 Bad Request")

    # 6. Test Developer Login
    print("\n[6] Testing POST /api/auth/login for developer...")
    dev_login_res = client.post("/api/auth/login", json={
        "email": dev_email,
        "password": "DevPassword@123"
    })
    assert dev_login_res.status_code == 200, f"Developer login failed: {dev_login_res.text}"
    dev_data = dev_login_res.json()
    assert dev_data["user"]["role"] == "developer"
    dev_token = dev_data["access_token"]
    print(f"  ✓ Developer login successful! Role: {dev_data['user']['role']}")

    # 7. Test Protected GET /api/auth/me
    print("\n[7] Testing GET /api/auth/me (Protected route)...")
    # With valid token
    me_res = client.get("/api/auth/me", headers={"Authorization": f"Bearer {dev_token}"})
    assert me_res.status_code == 200, f"Auth me failed: {me_res.text}"
    me_data = me_res.json()
    assert me_data["email"] == dev_email
    print(f"  ✓ GET /api/auth/me returned profile for {me_data['email']}")

    # Without token
    unauth_res = client.get("/api/auth/me")
    assert unauth_res.status_code == 401, f"Expected 401, got {unauth_res.status_code}"
    print("  ✓ Missing token rejected with 401 Unauthorized")

    # 8. Test Role-Based Access Dependency (require_admin)
    print("\n[8] Testing require_admin authorization enforcement...")
    # Add a temporary test endpoint to verify require_admin dependency
    @app.get("/api/test-admin-only")
    def admin_only_endpoint(admin_user: User = Depends(require_admin)):
        return {"secret": "admin_verified"}

    # Call with developer token -> Should be 403 Forbidden
    dev_forbidden = client.get("/api/test-admin-only", headers={"Authorization": f"Bearer {dev_token}"})
    assert dev_forbidden.status_code == 403, f"Expected 403 Forbidden for developer, got {dev_forbidden.status_code}"
    print("  ✓ Developer token correctly forbidden (403) from accessing admin route")

    # Call with admin token -> Should be 200 OK
    admin_success = client.get("/api/test-admin-only", headers={"Authorization": f"Bearer {admin_token}"})
    assert admin_success.status_code == 200, f"Expected 200 OK for admin, got {admin_success.status_code}"
    print("  ✓ Admin token authorized (200 OK) for admin route")

    # 9. Test Static HTML & CSS/JS Endpoints
    print("\n[9] Testing Static & UI Endpoints...")
    endpoints = ["/", "/index.html", "/admin.html", "/dashboard.html", "/static/css/style.css", "/static/js/auth.js", "/api/health"]
    for ep in endpoints:
        r = client.get(ep)
        assert r.status_code == 200, f"Endpoint '{ep}' returned status {r.status_code}"
        print(f"  ✓ Endpoint '{ep}' returned 200 OK (Content-Type: {r.headers.get('content-type', 'unknown')})")

    print("\n" + "=" * 60)
    print("ALL PHASE 1 TESTS PASSED PERFECTLY (100% SUCCESS)!")
    print("=" * 60)


if __name__ == "__main__":
    run_tests()
