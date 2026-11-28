"""
FlagGuard Admin Routes
Administrative endpoints for platform metrics, user management, project governance,
audit trail analysis, and auto-kill incident monitoring.
All routes are protected by the require_admin dependency.
"""

from datetime import datetime, timedelta, timezone
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy import func, or_, distinct
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User, Project, FeatureFlag, FlagError, AuditLog
from app.auth import require_admin
from app.utils.audit import log_audit_event

router = APIRouter(prefix="/api/admin", tags=["Admin Management"])


# -----------------------------------------------------------------------------
# Pydantic Schemas
# -----------------------------------------------------------------------------
class UserStatusUpdateRequest(BaseModel):
    is_active: Optional[bool] = None


class UserRoleUpdateRequest(BaseModel):
    role: str


# -----------------------------------------------------------------------------
# Helper Functions
# -----------------------------------------------------------------------------
def mask_api_key(api_key: Optional[str]) -> str:
    """Masks an API key showing only prefix and suffix characters for security."""
    if not api_key:
        return "••••••••"
    if len(api_key) <= 12:
        return f"{api_key[:3]}••••{api_key[-2:]}"
    return f"{api_key[:8]}••••{api_key[-4:]}"


# -----------------------------------------------------------------------------
# 1. System Statistics & Overview
# -----------------------------------------------------------------------------
@router.get(
    "/stats",
    summary="Fetch platform aggregation statistics",
    description="Returns aggregate counts for developers, projects, flags, and 24-hour error frequency."
)
def get_admin_stats(
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin)
):
    # Developers stats
    total_developers = db.query(func.count(User.id)).filter(User.role == "developer").scalar() or 0
    active_developers = db.query(func.count(User.id)).filter(User.role == "developer", User.is_active == True).scalar() or 0
    suspended_developers = db.query(func.count(User.id)).filter(User.role == "developer", User.is_active == False).scalar() or 0
    total_users = db.query(func.count(User.id)).scalar() or 0
    total_admins = db.query(func.count(User.id)).filter(User.role == "admin").scalar() or 0

    # Projects stats
    total_projects = db.query(func.count(Project.id)).scalar() or 0
    prod_projects = db.query(func.count(Project.id)).filter(Project.environment == "prod").scalar() or 0
    dev_projects = db.query(func.count(Project.id)).filter(Project.environment == "dev").scalar() or 0

    # Feature flags stats
    total_flags = db.query(func.count(FeatureFlag.id)).scalar() or 0
    enabled_flags = db.query(func.count(FeatureFlag.id)).filter(FeatureFlag.is_enabled == True).scalar() or 0
    auto_disabled_flags = db.query(func.count(FeatureFlag.id)).filter(FeatureFlag.auto_disabled == True).scalar() or 0

    # Errors recorded in the past 24 hours
    cutoff_24h = datetime.now(timezone.utc) - timedelta(hours=24)
    errors_last_24h = db.query(func.count(FlagError.id)).filter(FlagError.created_at >= cutoff_24h).scalar() or 0

    return {
        "total_developers": total_developers,
        "active_developers": active_developers,
        "suspended_developers": suspended_developers,
        "total_users": total_users,
        "total_admins": total_admins,
        "total_projects": total_projects,
        "prod_projects": prod_projects,
        "dev_projects": dev_projects,
        "total_flags": total_flags,
        "enabled_flags": enabled_flags,
        "auto_disabled_flags": auto_disabled_flags,
        "errors_last_24h": errors_last_24h,
        "developers": {
            "total": total_developers,
            "active": active_developers,
            "suspended": suspended_developers
        },
        "projects": {
            "total": total_projects,
            "prod": prod_projects,
            "dev": dev_projects
        },
        "flags": {
            "total": total_flags,
            "enabled": enabled_flags,
            "auto_disabled": auto_disabled_flags
        }
    }


# -----------------------------------------------------------------------------
# 2. Developer & Administrator User Management
# -----------------------------------------------------------------------------
@router.get(
    "/users",
    summary="List all users with project and flag counts",
    description="Returns developer and admin users with calculated project_count and flag_count, filterable by status, role, and search."
)
def list_developers(
    search: Optional[str] = Query(None, description="Search by user name or email"),
    status: Optional[str] = Query("all", pattern="^(all|active|suspended)$", description="Filter by account status"),
    role: Optional[str] = Query("all", pattern="^(all|developer|admin)$", description="Filter by user role"),
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin)
):
    query = (
        db.query(
            User.id,
            User.full_name,
            User.email,
            User.role,
            User.is_active,
            User.created_at,
            func.count(distinct(Project.id)).label("project_count"),
            func.count(distinct(FeatureFlag.id)).label("flag_count")
        )
        .outerjoin(Project, Project.user_id == User.id)
        .outerjoin(FeatureFlag, FeatureFlag.project_id == Project.id)
        .group_by(User.id)
    )

    if role in ("developer", "admin"):
        query = query.filter(User.role == role)

    if search:
        search_pattern = f"%{search.strip().lower()}%"
        query = query.filter(
            or_(
                func.lower(User.full_name).contains(search_pattern),
                func.lower(User.email).contains(search_pattern)
            )
        )

    if status == "active":
        query = query.filter(User.is_active == True)
    elif status == "suspended":
        query = query.filter(User.is_active == False)

    results = query.order_by(User.created_at.desc()).all()

    return [
        {
            "id": row.id,
            "full_name": row.full_name,
            "email": row.email,
            "role": row.role,
            "is_active": row.is_active,
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "project_count": row.project_count,
            "flag_count": row.flag_count
        }
        for row in results
    ]


@router.patch(
    "/users/{user_id}/status",
    summary="Toggle active/suspended status for a developer account",
    description="Suspends or activates a developer. Prevents self-suspension and administrator account modification. Logs audit event."
)
def update_user_status(
    user_id: int,
    payload: Optional[UserStatusUpdateRequest] = None,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin)
):
    target_user = db.query(User).filter(User.id == user_id).first()
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID {user_id} was not found."
        )

    # Security rule: Prevent admin from suspending themselves
    if target_user.id == current_admin.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot suspend their own account."
        )

    # Security rule: Prevent modification of other admin accounts via developer status endpoint
    if target_user.role == "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator accounts cannot be suspended via this endpoint."
        )

    # Determine target status
    if payload and payload.is_active is not None:
        new_status = payload.is_active
    else:
        new_status = not target_user.is_active

    old_status = target_user.is_active
    target_user.is_active = new_status
    db.commit()
    db.refresh(target_user)

    action_label = "USER_ACTIVATED" if new_status else "USER_SUSPENDED"
    action_text = "Activated" if new_status else "Suspended"

    # Automatically record in audit_logs
    log_audit_event(
        db=db,
        user_id=current_admin.id,
        project_id=None,
        action=action_label,
        details={
            "target_user_id": target_user.id,
            "target_user_name": target_user.full_name,
            "target_user_email": target_user.email,
            "previous_status": "Active" if old_status else "Suspended",
            "new_status": action_text,
            "performed_by": current_admin.email
        }
    )

    return {
        "message": f"User '{target_user.email}' was successfully {action_text.lower()}.",
        "user": target_user.to_dict()
    }


@router.patch(
    "/users/{user_id}/role",
    summary="Update role for a user account (Promote to Admin / Revoke Admin)",
    description="Updates a user's role to 'admin' or 'developer'. Prevents self-modification and demotion of the last active administrator."
)
def update_user_role(
    user_id: int,
    payload: UserRoleUpdateRequest,
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin)
):
    # Strict validation of role value
    if payload.role not in ("admin", "developer"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Role must be either 'admin' or 'developer'."
        )

    target_user = db.query(User).filter(User.id == user_id).first()
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID {user_id} was not found."
        )

    # Safety check a: Prevent an admin from changing their own role
    if target_user.id == current_admin.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot change your own role."
        )

    # Safety check b: Prevent demoting the last active admin in the system
    if target_user.role == "admin" and payload.role != "admin":
        active_admins_count = db.query(func.count(User.id)).filter(
            User.role == "admin",
            User.is_active == True
        ).scalar() or 0
        if target_user.is_active and active_admins_count <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot demote the last active admin."
            )

    previous_role = target_user.role
    target_user.role = payload.role
    db.commit()
    db.refresh(target_user)

    # Automatically record in audit_logs
    log_audit_event(
        db=db,
        user_id=current_admin.id,
        project_id=None,
        action="USER_ROLE_UPDATED",
        details={
            "target_user_id": target_user.id,
            "target_user_name": target_user.full_name,
            "target_user_email": target_user.email,
            "previous_role": previous_role,
            "new_role": target_user.role,
            "performed_by": current_admin.email
        }
    )

    return {
        "message": f"User '{target_user.email}' role updated to '{target_user.role}' successfully.",
        "user": target_user.to_dict()
    }


# -----------------------------------------------------------------------------
# 3. Global Project Governance
# -----------------------------------------------------------------------------
@router.get(
    "/projects",
    summary="List all projects across the platform",
    description="Returns all projects with owner details, environment, masked API key, and flag count."
)
def list_all_projects(
    environment: Optional[str] = Query("all", pattern="^(all|dev|prod)$", description="Filter by environment"),
    search: Optional[str] = Query(None, description="Search by project name or owner email"),
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin)
):
    query = (
        db.query(
            Project.id,
            Project.name,
            Project.environment,
            Project.api_key,
            Project.created_at,
            Project.user_id.label("owner_id"),
            User.full_name.label("owner_name"),
            User.email.label("owner_email"),
            func.count(distinct(FeatureFlag.id)).label("flag_count")
        )
        .join(User, User.id == Project.user_id)
        .outerjoin(FeatureFlag, FeatureFlag.project_id == Project.id)
        .group_by(Project.id, User.id)
    )

    if environment != "all":
        query = query.filter(Project.environment == environment.lower())

    if search:
        search_pattern = f"%{search.strip().lower()}%"
        query = query.filter(
            or_(
                func.lower(Project.name).contains(search_pattern),
                func.lower(User.full_name).contains(search_pattern),
                func.lower(User.email).contains(search_pattern)
            )
        )

    results = query.order_by(Project.created_at.desc()).all()

    return [
        {
            "id": row.id,
            "name": row.name,
            "environment": row.environment,
            "api_key_masked": mask_api_key(row.api_key),
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "owner_id": row.owner_id,
            "owner_name": row.owner_name,
            "owner_email": row.owner_email,
            "flag_count": row.flag_count
        }
        for row in results
    ]


# -----------------------------------------------------------------------------
# 4. Global Audit Trail & Compliance
# -----------------------------------------------------------------------------
@router.get(
    "/audit-logs",
    summary="List system audit logs with actor and project details",
    description="Provides searchable, filterable, and paginated audit records ordered by newest first."
)
def list_audit_logs(
    action: Optional[str] = Query("all", description="Filter by specific action type"),
    search: Optional[str] = Query(None, description="Search in details, actor email, or project name"),
    limit: int = Query(25, ge=1, le=100, description="Items per page"),
    offset: int = Query(0, ge=0, description="Pagination offset"),
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin)
):
    query = (
        db.query(
            AuditLog.id,
            AuditLog.action,
            AuditLog.details,
            AuditLog.created_at,
            AuditLog.user_id,
            AuditLog.project_id,
            User.email.label("actor_email"),
            User.full_name.label("actor_name"),
            Project.name.label("project_name")
        )
        .outerjoin(User, AuditLog.user_id == User.id)
        .outerjoin(Project, AuditLog.project_id == Project.id)
    )

    if action and action != "all":
        query = query.filter(AuditLog.action == action.strip().upper())

    if search:
        search_pattern = f"%{search.strip().lower()}%"
        query = query.filter(
            or_(
                func.lower(AuditLog.action).contains(search_pattern),
                func.lower(AuditLog.details).contains(search_pattern),
                func.lower(User.email).contains(search_pattern),
                func.lower(Project.name).contains(search_pattern)
            )
        )

    total = query.count()
    records = query.order_by(AuditLog.created_at.desc()).offset(offset).limit(limit).all()

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "logs": [
            {
                "id": row.id,
                "action": row.action,
                "details": row.details,
                "created_at": row.created_at.isoformat() if row.created_at else None,
                "user_id": row.user_id,
                "project_id": row.project_id,
                "actor_email": row.actor_email or "system",
                "actor_name": row.actor_name or "System Process",
                "project_name": row.project_name
            }
            for row in records
        ]
    }


# -----------------------------------------------------------------------------
# 5. Auto-Kill Incidents & Error Spikes
# -----------------------------------------------------------------------------
@router.get(
    "/incidents",
    summary="List all auto-disabled feature flags",
    description="Returns flags that have been automatically triggered by the kill-switch, along with recent 1-hour error spikes."
)
def list_auto_kill_incidents(
    db: Session = Depends(get_db),
    current_admin: User = Depends(require_admin)
):
    cutoff_1h = datetime.now(timezone.utc) - timedelta(hours=1)

    # Fetch all flags where auto_disabled = true
    incidents = (
        db.query(
            FeatureFlag.id.label("flag_id"),
            FeatureFlag.flag_key,
            FeatureFlag.description,
            FeatureFlag.is_enabled,
            FeatureFlag.rollout_percentage,
            FeatureFlag.error_threshold,
            FeatureFlag.auto_disabled,
            FeatureFlag.updated_at,
            Project.id.label("project_id"),
            Project.name.label("project_name"),
            Project.environment.label("project_environment"),
            User.full_name.label("owner_name"),
            User.email.label("owner_email")
        )
        .join(Project, Project.id == FeatureFlag.project_id)
        .join(User, User.id == Project.user_id)
        .filter(FeatureFlag.auto_disabled == True)
        .order_by(FeatureFlag.updated_at.desc())
        .all()
    )

    incident_list = []
    for inc in incidents:
        # Errors in the past 1 hour for this flag
        recent_errors_1h = (
            db.query(func.count(FlagError.id))
            .filter(FlagError.flag_id == inc.flag_id, FlagError.created_at >= cutoff_1h)
            .scalar() or 0
        )

        # Total lifetime errors
        total_errors = (
            db.query(func.count(FlagError.id))
            .filter(FlagError.flag_id == inc.flag_id)
            .scalar() or 0
        )

        incident_list.append({
            "flag_id": inc.flag_id,
            "flag_key": inc.flag_key,
            "description": inc.description,
            "is_enabled": inc.is_enabled,
            "rollout_percentage": inc.rollout_percentage,
            "error_threshold": inc.error_threshold,
            "auto_disabled": inc.auto_disabled,
            "updated_at": inc.updated_at.isoformat() if inc.updated_at else None,
            "project_id": inc.project_id,
            "project_name": inc.project_name,
            "project_environment": inc.project_environment,
            "owner_name": inc.owner_name,
            "owner_email": inc.owner_email,
            "recent_errors_1h": recent_errors_1h,
            "total_errors": total_errors
        })

    return incident_list
