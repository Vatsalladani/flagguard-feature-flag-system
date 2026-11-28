"""
FlagGuard - Demo Database Reset & Seeding Script
Resets the PostgreSQL database to a clean, production-ready demo state:
- 1 System Administrator: admin@flagguard.io / Admin@123
- 1 Lead Developer: dev1@test.com / Test@123 (Vatsal Dev)
- 1 Production Project: 'E-Commerce Platform' (prod)
- 2 Feature Flags:
    1. 'new_checkout_ui' (50% rollout, threshold 3, enabled)
    2. 'festive_sale_banner' (100% rollout, 7-day scheduled window, enabled)
- 1 Clean initial audit trail entry
"""

import os
import sys
import json
import secrets
from pathlib import Path
from datetime import datetime, timezone, timedelta

# Add parent directory to sys.path so app modules import cleanly
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from dotenv import load_dotenv
load_dotenv(dotenv_path=BASE_DIR / ".env")

from app.database import engine, Base, SessionLocal
from app.models import User, Project, FeatureFlag, FlagError, AuditLog
from app.auth import hash_password


def reset_demo_database():
    print("=" * 65)
    print("FLAGGUARD DATABASE SEED & RESET UTILITY")
    print(f"Target Database Engine: {engine.url.render_as_string(hide_password=True)}")
    print("=" * 65)

    # 1. Ensure all schema tables exist
    print("\n[1] Verifying schema tables...")
    Base.metadata.create_all(bind=engine)
    print("  ✓ Schema tables verified.")

    db = SessionLocal()
    try:
        # 2. Purge existing records in reverse dependency order
        print("\n[2] Purging existing records to pristine state...")
        deleted_errors = db.query(FlagError).delete()
        deleted_audit = db.query(AuditLog).delete()
        deleted_flags = db.query(FeatureFlag).delete()
        deleted_projects = db.query(Project).delete()
        deleted_users = db.query(User).delete()
        db.commit()

        print(f"  ✓ Purged: {deleted_errors} errors, {deleted_audit} audit logs, "
              f"{deleted_flags} flags, {deleted_projects} projects, {deleted_users} users.")

        # 3. Seed Administrator
        print("\n[3] Seeding System Administrator...")
        admin = User(
            full_name="Admin User",
            email="admin@flagguard.io",
            password_hash=hash_password("Admin@123"),
            role="admin",
            is_active=True
        )
        db.add(admin)
        db.flush()
        print(f"  ✓ Administrator created: {admin.email} (ID: {admin.id}, Role: {admin.role})")

        # 4. Seed Developer (Vatsal Dev)
        print("\n[4] Seeding Lead Developer...")
        dev = User(
            full_name="Vatsal Dev",
            email="dev1@test.com",
            password_hash=hash_password("Test@123"),
            role="developer",
            is_active=True
        )
        db.add(dev)
        db.flush()
        print(f"  ✓ Developer created: {dev.full_name} <{dev.email}> (ID: {dev.id}, Role: {dev.role})")

        # 5. Seed Demo Production Project
        print("\n[5] Seeding Production Project...")
        raw_key = secrets.token_urlsafe(32)
        api_key = f"fg_live_{raw_key}"

        project = Project(
            name="E-Commerce Platform",
            environment="prod",
            api_key=api_key,
            user_id=dev.id
        )
        db.add(project)
        db.flush()
        print(f"  ✓ Project created: '{project.name}' [{project.environment.upper()}] (ID: {project.id})")
        print(f"    API Key: {api_key[:12]}••••••••{api_key[-4:]}")

        # 6. Seed Feature Flags
        print("\n[6] Seeding Feature Flags...")
        now = datetime.now(timezone.utc)

        flag1 = FeatureFlag(
            project_id=project.id,
            flag_key="new_checkout_ui",
            description="New checkout UI flow with streamlined 1-click payment",
            is_enabled=True,
            rollout_percentage=50,
            error_threshold=3,
            auto_disabled=False
        )
        db.add(flag1)

        flag2 = FeatureFlag(
            project_id=project.id,
            flag_key="festive_sale_banner",
            description="Festive sale promotional banner and countdown timer",
            is_enabled=True,
            rollout_percentage=100,
            error_threshold=5,
            auto_disabled=False,
            start_time=now,
            end_time=now + timedelta(days=7)
        )
        db.add(flag2)
        db.flush()

        print(f"  ✓ Flag 1: '{flag1.flag_key}' (Rollout: {flag1.rollout_percentage}%, Auto-Kill Threshold: {flag1.error_threshold}/min)")
        print(f"  ✓ Flag 2: '{flag2.flag_key}' (Rollout: {flag2.rollout_percentage}%, Scheduled: 7 Days Window)")

        # 7. Seed Initial Project Creation Audit Log
        print("\n[7] Seeding initial audit trail entry...")
        audit_entry = AuditLog(
            user_id=dev.id,
            project_id=project.id,
            action="PROJECT_CREATED",
            details=json.dumps({
                "project_name": project.name,
                "environment": project.environment
            })
        )
        db.add(audit_entry)
        db.commit()
        print(f"  ✓ Audit log initialized: {audit_entry.action} for '{project.name}'")

        print("\n" + "=" * 65)
        print("DEMO DATABASE RESET COMPLETE (100% SUCCESS)!")
        print("=" * 65)
        print("Demo Credentials:")
        print("  • Admin:     admin@flagguard.io  /  Admin@123")
        print("  • Developer: dev1@test.com       /  Test@123")
        print("=" * 65)

    except Exception as exc:
        db.rollback()
        print(f"\n[ERROR] Database reset failed: {exc}")
        raise
    finally:
        db.close()


if __name__ == "__main__":
    reset_demo_database()
