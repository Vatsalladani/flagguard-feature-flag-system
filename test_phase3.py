"""
FlagGuard Phase 3 Comprehensive Verification Test Suite
Tests developer project lifecycle, API key rotation, flag management,
deterministic hash bucketing, time-window rollouts, error reporting,
auto-kill circuit breaker tripping, recovery, and account suspension enforcement.
Runs on an isolated local SQLite test database, guaranteeing zero pollution of production/demo databases.
"""

import os
import sys

# Isolate database for tests to local SQLite
TEST_DB_FILE = "test_phase3.db"
os.environ["DATABASE_URL"] = f"sqlite:///./{TEST_DB_FILE}"

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from datetime import datetime, timezone, timedelta
from fastapi.testclient import TestClient

from app.main import app, seed_default_admin
from app.database import engine, Base, SessionLocal
from app.models import User, Project, FeatureFlag, FlagError, AuditLog

client = TestClient(app)


def run_phase3_tests():
    print("=" * 65)
    print("FLAGGUARD PHASE 3 AUTOMATED VERIFICATION SUITE")
    print("=" * 65)

    Base.metadata.create_all(bind=engine)
    seed_default_admin()

    # 1. Register & Authenticate a Developer
    print("\n[1] Registering and authenticating developer...")
    dev_email = "phase3_dev@flagguard.io"

    # Clean previous run state
    with SessionLocal() as s:
        old_user = s.query(User).filter(User.email == dev_email).first()
        if old_user:
            s.delete(old_user)
            s.commit()

    reg = client.post("/api/auth/register", json={
        "full_name": "Marcus Developer",
        "email": dev_email,
        "password": "DevPassword@123"
    })
    assert reg.status_code == 201, f"Reg failed: {reg.text}"

    login_res = client.post("/api/auth/login", json={
        "email": dev_email,
        "password": "DevPassword@123"
    })
    assert login_res.status_code == 200, f"Login failed: {login_res.text}"
    dev_token = login_res.json()["access_token"]
    dev_id = login_res.json()["user"]["id"]
    dev_headers = {"Authorization": f"Bearer {dev_token}"}
    print(f"  ✓ Developer registered & authenticated: ID {dev_id} ({dev_email})")

    # 2. Project Creation & API Key Generation
    print("\n[2] Testing POST /api/dev/projects (Create Prod & Dev Projects)...")
    proj_prod_res = client.post(
        "/api/dev/projects",
        headers=dev_headers,
        json={"name": "Core Banking API", "environment": "prod"}
    )
    assert proj_prod_res.status_code == 201, f"Project creation failed: {proj_prod_res.text}"
    prod_project = proj_prod_res.json()["project"]
    prod_project_id = prod_project["id"]
    prod_api_key = prod_project["api_key"]
    assert prod_api_key.startswith("fg_live_"), f"Prod API key should start with fg_live_, got {prod_api_key}"
    print(f"  ✓ Prod Project created: '{prod_project['name']}' (API Key: {prod_api_key[:12]}••••)")

    proj_dev_res = client.post(
        "/api/dev/projects",
        headers=dev_headers,
        json={"name": "Staging Sandbox", "environment": "dev"}
    )
    assert proj_dev_res.status_code == 201
    dev_project = proj_dev_res.json()["project"]
    dev_api_key = dev_project["api_key"]
    assert dev_api_key.startswith("fg_dev_"), f"Dev API key should start with fg_dev_, got {dev_api_key}"
    print(f"  ✓ Dev Project created: '{dev_project['name']}' (API Key: {dev_api_key[:12]}••••)")

    # 3. Rotate API Key
    print("\n[3] Testing POST /api/dev/projects/{id}/rotate-key...")
    rotate_res = client.post(f"/api/dev/projects/{prod_project_id}/rotate-key", headers=dev_headers)
    assert rotate_res.status_code == 200, f"Rotate failed: {rotate_res.text}"
    rotated_api_key = rotate_res.json()["api_key"]
    assert rotated_api_key != prod_api_key
    assert rotated_api_key.startswith("fg_live_")
    prod_api_key = rotated_api_key  # Update active key
    print(f"  ✓ API Key rotated successfully: {prod_api_key[:12]}••••")

    # 4. List Projects
    print("\n[4] Testing GET /api/dev/projects...")
    list_p_res = client.get("/api/dev/projects", headers=dev_headers)
    assert list_p_res.status_code == 200
    my_projects = list_p_res.json()
    assert len(my_projects) == 2
    print(f"  ✓ Developer projects listed: {len(my_projects)} found")

    # 5. Feature Flags Creation & Validation
    print("\n[5] Testing POST /api/dev/projects/{id}/flags...")

    # A. Active percentage flag with error threshold 3
    flag1_res = client.post(
        f"/api/dev/projects/{prod_project_id}/flags",
        headers=dev_headers,
        json={
            "flag_key": "v2_checkout_payment",
            "description": "Next generation checkout payment widget",
            "is_enabled": True,
            "rollout_percentage": 50,
            "error_threshold": 3
        }
    )
    assert flag1_res.status_code == 201, f"Flag1 failed: {flag1_res.text}"
    flag1 = flag1_res.json()["flag"]
    flag1_id = flag1["id"]
    print("  ✓ Created Flag 1: 'v2_checkout_payment' (50% rollout, threshold: 3)")

    # B. Time-window scheduled flag: future start_time
    future_start = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
    future_end = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
    flag_future_res = client.post(
        f"/api/dev/projects/{prod_project_id}/flags",
        headers=dev_headers,
        json={
            "flag_key": "black_friday_deals",
            "description": "Deals locked until event start",
            "is_enabled": True,
            "rollout_percentage": 100,
            "start_time": future_start,
            "end_time": future_end,
            "error_threshold": 5
        }
    )
    assert flag_future_res.status_code == 201
    print("  ✓ Created Flag 2: 'black_friday_deals' (Scheduled for future)")

    # C. Time-window scheduled flag: expired end_time
    past_start = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
    past_end = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    flag_past_res = client.post(
        f"/api/dev/projects/{prod_project_id}/flags",
        headers=dev_headers,
        json={
            "flag_key": "expired_halloween_theme",
            "description": "Halloween theme already ended",
            "is_enabled": True,
            "rollout_percentage": 100,
            "start_time": past_start,
            "end_time": past_end,
            "error_threshold": 5
        }
    )
    assert flag_past_res.status_code == 201
    print("  ✓ Created Flag 3: 'expired_halloween_theme' (Expired window)")

    # D. Manually disabled flag
    flag_off_res = client.post(
        f"/api/dev/projects/{prod_project_id}/flags",
        headers=dev_headers,
        json={
            "flag_key": "experimental_ai_search",
            "description": "Experimental search disabled for now",
            "is_enabled": False,
            "rollout_percentage": 100,
            "error_threshold": 5
        }
    )
    assert flag_off_res.status_code == 201
    print("  ✓ Created Flag 4: 'experimental_ai_search' (Manually disabled)")

    # E. Test Duplicate key prevention
    dup_res = client.post(
        f"/api/dev/projects/{prod_project_id}/flags",
        headers=dev_headers,
        json={"flag_key": "v2_checkout_payment", "is_enabled": True}
    )
    assert dup_res.status_code == 400
    print("  ✓ Duplicate flag key correctly rejected (400 Bad Request)")

    # 6. Core Public SDK: Flag Evaluation Engine
    print("\n[6] Testing Public SDK: GET /api/v1/evaluate...")

    # Missing API key -> 401
    unauth_eval = client.get("/api/v1/evaluate?flag=v2_checkout_payment")
    assert unauth_eval.status_code == 401

    # Invalid API key -> 401
    bad_key_eval = client.get("/api/v1/evaluate?flag=v2_checkout_payment", headers={"X-API-Key": "fg_live_invalid_key"})
    assert bad_key_eval.status_code == 401

    sdk_headers = {"X-API-Key": prod_api_key}

    # Non-existent flag -> 404
    nf_eval = client.get("/api/v1/evaluate?flag=non_existent_flag", headers=sdk_headers)
    assert nf_eval.status_code == 404

    # Manually disabled flag -> enabled: false, reason: "flag_manually_disabled"
    off_eval = client.get("/api/v1/evaluate?flag=experimental_ai_search&user_id=user_123", headers=sdk_headers)
    assert off_eval.status_code == 200
    assert off_eval.json()["enabled"] is False
    assert off_eval.json()["reason"] == "flag_manually_disabled"
    print("  ✓ Manually disabled flag evaluation confirmed (reason: flag_manually_disabled)")

    # Future scheduled window flag -> enabled: false, reason: "outside_scheduled_time_window"
    future_eval = client.get("/api/v1/evaluate?flag=black_friday_deals&user_id=user_123", headers=sdk_headers)
    assert future_eval.status_code == 200
    assert future_eval.json()["enabled"] is False
    assert future_eval.json()["reason"] == "outside_scheduled_time_window"
    print("  ✓ Future scheduled flag evaluation confirmed (reason: outside_scheduled_time_window)")

    # Expired scheduled window flag -> enabled: false, reason: "outside_scheduled_time_window"
    expired_eval = client.get("/api/v1/evaluate?flag=expired_halloween_theme&user_id=user_123", headers=sdk_headers)
    assert expired_eval.status_code == 200
    assert expired_eval.json()["enabled"] is False
    assert expired_eval.json()["reason"] == "outside_scheduled_time_window"
    print("  ✓ Expired time window evaluation confirmed (reason: outside_scheduled_time_window)")

    # Deterministic Percentage Rollout on Flag 1 (50% rollout)
    print("\n[7] Testing Deterministic Percentage Rollout (SHA-256 Bucketing)...")
    user_eval_1 = client.get("/api/v1/evaluate?flag=v2_checkout_payment&user_id=alpha_user_1", headers=sdk_headers).json()
    user_eval_2 = client.get("/api/v1/evaluate?flag=v2_checkout_payment&user_id=alpha_user_1", headers=sdk_headers).json()
    assert user_eval_1["bucket"] == user_eval_2["bucket"], "Bucketing must be 100% deterministic"
    assert user_eval_1["enabled"] == user_eval_2["enabled"], "Evaluation result must be 100% deterministic"
    print(f"  ✓ Determinism confirmed: user 'alpha_user_1' mapped to bucket {user_eval_1['bucket']} (enabled: {user_eval_1['enabled']})")

    # Evaluate across 20 distinct users to test distribution
    enabled_count = 0
    total_samples = 20
    for i in range(total_samples):
        r = client.get(f"/api/v1/evaluate?flag=v2_checkout_payment&user_id=sample_user_{i}", headers=sdk_headers).json()
        if r["enabled"]:
            assert r["bucket"] < 50
            assert r["reason"] == "rollout_matched"
            enabled_count += 1
        else:
            assert r["bucket"] >= 50
            assert r["reason"] == "rollout_excluded"
    print(f"  ✓ Distribution tested: {enabled_count}/{total_samples} users enabled according to 50% rollout bucket check")

    # 8. Auto-Kill Switch: Error Reporting and Circuit Breaker Tripping
    print("\n[8] Testing Auto-Kill Switch Engine: POST /api/v1/report-error...")

    # Error 1
    err1 = client.post("/api/v1/report-error", headers=sdk_headers, json={
        "flag_key": "v2_checkout_payment",
        "error_message": "Null pointer in payment checkout widget"
    })
    assert err1.status_code == 200
    assert err1.json()["recent_errors"] >= 1
    assert err1.json()["auto_killed"] is False
    print(f"  ✓ Error 1 recorded (Recent 1m errors: {err1.json()['recent_errors']}/3)")

    # Error 2
    err2 = client.post("/api/v1/report-error", headers=sdk_headers, json={
        "flag_key": "v2_checkout_payment",
        "error_message": "Stripe token generation failed with timeout"
    })
    assert err2.status_code == 200
    assert err2.json()["auto_killed"] is False
    print(f"  ✓ Error 2 recorded (Recent 1m errors: {err2.json()['recent_errors']}/3)")

    # Error 3: Crosses threshold (threshold = 3) -> Triggers Circuit Breaker!
    err3 = client.post("/api/v1/report-error", headers=sdk_headers, json={
        "flag_key": "v2_checkout_payment",
        "error_message": "Uncaught syntax error in rendering flow"
    })
    assert err3.status_code == 200
    err3_data = err3.json()
    assert err3_data["auto_killed"] is True
    assert err3_data["circuit_breaker_tripped"] is True
    print(f"  ✓ Circuit Breaker Tripped! Flag auto-killed: {err3_data['message']}")

    # Verify evaluation immediately returns auto_disabled
    eval_after_kill = client.get("/api/v1/evaluate?flag=v2_checkout_payment&user_id=alpha_user_1", headers=sdk_headers).json()
    assert eval_after_kill["enabled"] is False
    assert eval_after_kill["reason"] == "auto_disabled_due_to_error_spike"
    print("  ✓ Immediate evaluation check confirmed: reason == 'auto_disabled_due_to_error_spike'")

    # 9. Developer Recovery
    print("\n[9] Testing Developer Recovery (PATCH /api/dev/flags/{id})...")
    recover_res = client.patch(
        f"/api/dev/flags/{flag1_id}",
        headers=dev_headers,
        json={"is_enabled": True}
    )
    assert recover_res.status_code == 200
    updated_flag = recover_res.json()["flag"]
    assert updated_flag["is_enabled"] is True
    assert updated_flag["auto_disabled"] is False
    print(f"  ✓ Flag recovered and re-enabled: auto_disabled={updated_flag['auto_disabled']}")

    # 10. Developer Audit Logs
    print("\n[10] Testing GET /api/dev/audit-logs...")
    dev_audit_res = client.get("/api/dev/audit-logs", headers=dev_headers)
    assert dev_audit_res.status_code == 200
    audit_items = dev_audit_res.json()
    assert len(audit_items) >= 4
    actions_found = [a["action"] for a in audit_items]
    assert "PROJECT_CREATED" in actions_found
    assert "FLAG_CREATED" in actions_found
    assert "AUTO_KILL_TRIGGERED" in actions_found
    assert "FLAG_RECOVERED" in actions_found
    print(f"  ✓ Developer audit trail verified: {', '.join(sorted(set(actions_found)))}")

    # 11. Account Suspension Enforcement
    print("\n[11] Testing Account Suspension Enforcement on Public SDK...")
    # Admin suspends this developer
    login_admin = client.post("/api/auth/login", json={"email": "admin@flagguard.io", "password": "Admin@123"}).json()
    admin_headers = {"Authorization": f"Bearer {login_admin['access_token']}"}

    client.patch(f"/api/admin/users/{dev_id}/status", headers=admin_headers, json={"is_active": False})

    # Public SDK should now reject with 403 Forbidden
    suspended_eval = client.get("/api/v1/evaluate?flag=v2_checkout_payment&user_id=user1", headers=sdk_headers)
    assert suspended_eval.status_code == 403, f"Expected 403 Forbidden, got {suspended_eval.status_code}"
    print("  ✓ Suspended account correctly blocked from Public SDK (403 Forbidden)")

    # Reactivate developer
    client.patch(f"/api/admin/users/{dev_id}/status", headers=admin_headers, json={"is_active": True})
    reactivated_eval = client.get("/api/v1/evaluate?flag=v2_checkout_payment&user_id=user1", headers=sdk_headers)
    assert reactivated_eval.status_code == 200
    print("  ✓ Reactivated account resumed normal Public SDK operation (200 OK)")

    print("\n" + "=" * 65)
    print("ALL PHASE 3 BACKEND & CORE SDK TESTS PASSED (100% SUCCESS)!")
    print("=" * 65)


if __name__ == "__main__":
    run_phase3_tests()
