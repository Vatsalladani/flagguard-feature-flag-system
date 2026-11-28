"""
Verification test for /api/health and SDK Rate Limiter (120 req / 60s per API key).
Runs on isolated SQLite.
"""

import os
import sys

TEST_DB_FILE = "test_rate_limiter.db"
os.environ["DATABASE_URL"] = f"sqlite:///./{TEST_DB_FILE}"

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from fastapi.testclient import TestClient
from app.main import app, seed_default_admin
from app.database import engine, Base, SessionLocal
from app.models import User, Project, FeatureFlag
from app.utils.rate_limiter import reset_rate_limiter

client = TestClient(app)


def test_health_and_rate_limiter():
    print("=" * 65)
    print("TESTING /api/health & SDK RATE LIMITER (120 req / 60s)")
    print("=" * 65)

    Base.metadata.create_all(bind=engine)
    seed_default_admin()
    reset_rate_limiter()

    # 1. Health check verification
    print("\n[1] Testing GET /api/health...")
    health_res = client.get("/api/health")
    assert health_res.status_code == 200, f"Health check failed: {health_res.text}"
    health_json = health_res.json()
    assert health_json["status"] == "healthy"
    assert health_json["database"] == "connected"
    print(f"  ✓ /api/health returned 200 OK: {health_json}")

    # 2. Setup project and flag for SDK tests
    print("\n[2] Setting up project and flag for SDK tests...")
    with SessionLocal() as db:
        user = db.query(User).filter(User.email == "rate_dev@test.com").first()
        if not user:
            user = User(full_name="Rate Dev", email="rate_dev@test.com", password_hash="hash", role="developer")
            db.add(user)
            db.commit()
            db.refresh(user)

        api_key = "fg_live_rate_test_key_1234567890"
        project = db.query(Project).filter(Project.api_key == api_key).first()
        if not project:
            project = Project(name="Rate Test Project", environment="prod", api_key=api_key, user_id=user.id)
            db.add(project)
            db.commit()
            db.refresh(project)

        flag = db.query(FeatureFlag).filter(FeatureFlag.project_id == project.id, FeatureFlag.flag_key == "search_v2").first()
        if not flag:
            flag = FeatureFlag(
                project_id=project.id,
                flag_key="search_v2",
                description="Search v2",
                is_enabled=True,
                rollout_percentage=100,
                error_threshold=10
            )
            db.add(flag)
            db.commit()

    headers = {"X-API-Key": api_key}

    # 3. Test GET /api/v1/evaluate with headers
    print("\n[3] Testing GET /api/v1/evaluate rate limit headers...")
    eval_res = client.get("/api/v1/evaluate?flag=search_v2&user_id=u1", headers=headers)
    assert eval_res.status_code == 200
    assert "x-ratelimit-limit" in eval_res.headers
    assert eval_res.headers["x-ratelimit-limit"] == "120"
    remaining = int(eval_res.headers["x-ratelimit-remaining"])
    assert remaining == 119
    print(f"  ✓ X-RateLimit-Limit: {eval_res.headers['x-ratelimit-limit']}, Remaining: {remaining}")

    # 4. Test GET /api/v1/flags/{flag_key} RESTful endpoint
    print("\n[4] Testing GET /api/v1/flags/search_v2 RESTful endpoint...")
    rest_res = client.get("/api/v1/flags/search_v2?user_id=u1", headers=headers)
    assert rest_res.status_code == 200
    assert rest_res.json()["enabled"] is True
    assert rest_res.headers["x-ratelimit-limit"] == "120"
    remaining = int(rest_res.headers["x-ratelimit-remaining"])
    assert remaining == 118
    print(f"  ✓ RESTful endpoint works: enabled={rest_res.json()['enabled']}, Remaining={remaining}")

    # 5. Test POST /api/v1/report-error
    print("\n[5] Testing POST /api/v1/report-error rate limit headers...")
    err_res = client.post("/api/v1/report-error", headers=headers, json={
        "flag_key": "search_v2",
        "error_message": "Sample error"
    })
    assert err_res.status_code == 200
    assert err_res.headers["x-ratelimit-limit"] == "120"
    remaining = int(err_res.headers["x-ratelimit-remaining"])
    assert remaining == 117
    print(f"  ✓ POST /report-error rate limit remaining: {remaining}")

    # 6. Test rate limit exhaustion (exhaust remaining 117 requests)
    print("\n[6] Testing 120 req / 60s rate limit enforcement...")
    for _ in range(117):
        r = client.get("/api/v1/evaluate?flag=search_v2&user_id=burst", headers=headers)
        assert r.status_code == 200

    # 121st request should receive 429
    blocked_res = client.get("/api/v1/evaluate?flag=search_v2&user_id=burst", headers=headers)
    assert blocked_res.status_code == 429, f"Expected 429, got {blocked_res.status_code}"
    assert "retry-after" in blocked_res.headers
    assert int(blocked_res.headers["retry-after"]) >= 1
    assert blocked_res.headers["x-ratelimit-remaining"] == "0"
    print(f"  ✓ Correctly rejected with 429 Too Many Requests (Retry-After: {blocked_res.headers['retry-after']}s)")

    print("\n" + "=" * 65)
    print("ALL HEALTH CHECK & RATE LIMITER TESTS PASSED (100% SUCCESS)!")
    print("=" * 65)

    engine.dispose()
    if os.path.exists(TEST_DB_FILE):
        try:
            os.remove(TEST_DB_FILE)
        except OSError:
            pass


if __name__ == "__main__":
    test_health_and_rate_limiter()
