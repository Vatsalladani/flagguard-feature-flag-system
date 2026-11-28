"""
FlagGuard Developer Routes
APIs for project lifecycle, API key management, feature flag configurations,
and developer-scoped audit activity. Protected by get_current_user dependency.
"""

import re
import secrets
from datetime import datetime, timezone, timedelta
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, distinct
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User, Project, FeatureFlag, FlagError, AuditLog
from app.auth import get_current_user
from app.utils.audit import log_audit_event

router = APIRouter(prefix="/api/dev", tags=["Developer Management"])

FLAG_KEY_REGEX = re.compile(r"^[a-z0-9_]{2,64}$")


def ensure_utc_aware(dt: Optional[datetime]) -> Optional[datetime]:
    """Ensures datetime object is timezone-aware in UTC."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


# -----------------------------------------------------------------------------
# Pydantic Schemas
# -----------------------------------------------------------------------------
class ProjectCreateRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=100, description="Project name")
    environment: str = Field(..., pattern="^(dev|prod)$", description="Environment: dev or prod")


class FlagCreateRequest(BaseModel):
    flag_key: str = Field(..., description="Unique lowercase alphanumeric + underscore key (e.g. new_checkout_flow)")
    description: Optional[str] = Field(None, max_length=500)
    is_enabled: bool = False
    rollout_percentage: int = Field(0, ge=0, le=100)
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    error_threshold: int = Field(5, ge=1, le=1000)


class FlagUpdateRequest(BaseModel):
    is_enabled: Optional[bool] = None
    rollout_percentage: Optional[int] = Field(None, ge=0, le=100)
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    clear_time_window: Optional[bool] = False
    error_threshold: Optional[int] = Field(None, ge=1, le=1000)
    description: Optional[str] = None


# -----------------------------------------------------------------------------
# 1. Projects Management
# -----------------------------------------------------------------------------
@router.get("/projects", summary="List logged-in developer's projects with flag stats")
def list_developer_projects(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    projects = (
        db.query(Project)
        .filter(Project.user_id == current_user.id)
        .order_by(Project.created_at.desc())
        .all()
    )

    result = []
    for proj in projects:
        total_flags = db.query(func.count(FeatureFlag.id)).filter(FeatureFlag.project_id == proj.id).scalar() or 0
        enabled_flags = db.query(func.count(FeatureFlag.id)).filter(FeatureFlag.project_id == proj.id, FeatureFlag.is_enabled == True).scalar() or 0
        auto_disabled_flags = db.query(func.count(FeatureFlag.id)).filter(FeatureFlag.project_id == proj.id, FeatureFlag.auto_disabled == True).scalar() or 0

        result.append({
            "id": proj.id,
            "name": proj.name,
            "environment": proj.environment,
            "api_key": proj.api_key,
            "created_at": proj.created_at.isoformat() if proj.created_at else None,
            "total_flags": total_flags,
            "enabled_flags": enabled_flags,
            "auto_disabled_flags": auto_disabled_flags
        })

    return result


@router.post("/projects", status_code=status.HTTP_201_CREATED, summary="Create a new project with cryptographically secure API key")
def create_project(
    payload: ProjectCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    clean_name = payload.name.strip()
    if not clean_name:
        raise HTTPException(status_code=400, detail="Project name cannot be empty.")

    prefix = "fg_live_" if payload.environment == "prod" else "fg_dev_"
    generated_api_key = f"{prefix}{secrets.token_urlsafe(32)}"

    project = Project(
        user_id=current_user.id,
        name=clean_name,
        environment=payload.environment,
        api_key=generated_api_key
    )

    db.add(project)
    db.commit()
    db.refresh(project)

    log_audit_event(
        db=db,
        user_id=current_user.id,
        project_id=project.id,
        action="PROJECT_CREATED",
        details={
            "project_name": project.name,
            "environment": project.environment,
            "api_key_prefix": prefix
        }
    )

    return {
        "message": f"Project '{project.name}' created successfully.",
        "project": {
            "id": project.id,
            "name": project.name,
            "environment": project.environment,
            "api_key": project.api_key,
            "created_at": project.created_at.isoformat() if project.created_at else None,
            "total_flags": 0,
            "enabled_flags": 0,
            "auto_disabled_flags": 0
        }
    }


@router.post("/projects/{project_id}/rotate-key", summary="Regenerate project API key")
def rotate_project_api_key(
    project_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    project = db.query(Project).filter(Project.id == project_id, Project.user_id == current_user.id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found or access denied.")

    prefix = "fg_live_" if project.environment == "prod" else "fg_dev_"
    old_key_prefix = project.api_key[:12] if project.api_key else "unknown"
    new_api_key = f"{prefix}{secrets.token_urlsafe(32)}"

    project.api_key = new_api_key
    db.commit()
    db.refresh(project)

    log_audit_event(
        db=db,
        user_id=current_user.id,
        project_id=project.id,
        action="API_KEY_ROTATED",
        details={
            "project_name": project.name,
            "environment": project.environment,
            "old_key_preview": f"{old_key_prefix}••••",
            "new_key_preview": f"{new_api_key[:12]}••••"
        }
    )

    return {
        "message": "API key successfully rotated.",
        "project_id": project.id,
        "api_key": project.api_key
    }


@router.delete("/projects/{project_id}", summary="Delete project and cascade delete all flags & errors")
def delete_project(
    project_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    project = db.query(Project).filter(Project.id == project_id, Project.user_id == current_user.id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found or access denied.")

    project_name = project.name
    db.delete(project)
    db.commit()

    log_audit_event(
        db=db,
        user_id=current_user.id,
        project_id=None,
        action="PROJECT_DELETED",
        details={"deleted_project_id": project_id, "project_name": project_name}
    )

    return {"message": f"Project '{project_name}' and all associated flags were deleted successfully."}


# -----------------------------------------------------------------------------
# 2. Feature Flags Management
# -----------------------------------------------------------------------------
@router.get("/projects/{project_id}/flags", summary="List all flags for a project with 1-minute error counts")
def list_project_flags(
    project_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    project = db.query(Project).filter(Project.id == project_id, Project.user_id == current_user.id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found or access denied.")

    flags = db.query(FeatureFlag).filter(FeatureFlag.project_id == project_id).order_by(FeatureFlag.updated_at.desc()).all()

    cutoff_1m = datetime.now(timezone.utc) - timedelta(minutes=1)
    now_utc = datetime.now(timezone.utc)

    result = []
    for flag in flags:
        # Fast query for recent 1-minute errors (uses composite index)
        errors_last_1m = (
            db.query(func.count(FlagError.id))
            .filter(FlagError.flag_id == flag.id, FlagError.created_at >= cutoff_1m)
            .scalar() or 0
        )

        # Lifetime errors count
        total_errors = db.query(func.count(FlagError.id)).filter(FlagError.flag_id == flag.id).scalar() or 0

        # Calculate scheduling status
        start_utc = ensure_utc_aware(flag.start_time)
        end_utc = ensure_utc_aware(flag.end_time)

        schedule_status = "always_active"
        if start_utc or end_utc:
            if start_utc and now_utc < start_utc:
                schedule_status = "scheduled"
            elif end_utc and now_utc > end_utc:
                schedule_status = "expired"
            else:
                schedule_status = "active_window"

        result.append({
            "id": flag.id,
            "project_id": flag.project_id,
            "flag_key": flag.flag_key,
            "description": flag.description,
            "is_enabled": flag.is_enabled,
            "rollout_percentage": flag.rollout_percentage,
            "start_time": flag.start_time.isoformat() if flag.start_time else None,
            "end_time": flag.end_time.isoformat() if flag.end_time else None,
            "error_threshold": flag.error_threshold,
            "auto_disabled": flag.auto_disabled,
            "updated_at": flag.updated_at.isoformat() if flag.updated_at else None,
            "errors_last_1m": errors_last_1m,
            "total_errors": total_errors,
            "schedule_status": schedule_status
        })

    return result


@router.post("/projects/{project_id}/flags", status_code=status.HTTP_201_CREATED, summary="Create a new feature flag")
def create_feature_flag(
    project_id: int,
    payload: FlagCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    project = db.query(Project).filter(Project.id == project_id, Project.user_id == current_user.id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found or access denied.")

    clean_key = payload.flag_key.strip().lower()
    if not FLAG_KEY_REGEX.match(clean_key):
        raise HTTPException(
            status_code=400,
            detail="flag_key must be lowercase alphanumeric with underscores only (2-64 characters, e.g. new_checkout_v2)."
        )

    # Check duplicate flag_key within this project
    existing = db.query(FeatureFlag).filter(
        FeatureFlag.project_id == project_id,
        FeatureFlag.flag_key == clean_key
    ).first()
    if existing:
        raise HTTPException(status_code=400, detail=f"Flag key '{clean_key}' already exists in this project.")

    # Time-window sanity check
    start_utc = ensure_utc_aware(payload.start_time)
    end_utc = ensure_utc_aware(payload.end_time)
    if start_utc and end_utc and start_utc >= end_utc:
        raise HTTPException(status_code=400, detail="start_time must be strictly before end_time.")

    new_flag = FeatureFlag(
        project_id=project_id,
        flag_key=clean_key,
        description=payload.description.strip() if payload.description else None,
        is_enabled=payload.is_enabled,
        rollout_percentage=payload.rollout_percentage,
        start_time=start_utc,
        end_time=end_utc,
        error_threshold=payload.error_threshold,
        auto_disabled=False
    )

    db.add(new_flag)
    db.commit()
    db.refresh(new_flag)

    log_audit_event(
        db=db,
        user_id=current_user.id,
        project_id=project.id,
        action="FLAG_CREATED",
        details={
            "flag_key": new_flag.flag_key,
            "is_enabled": new_flag.is_enabled,
            "rollout_percentage": new_flag.rollout_percentage,
            "error_threshold": new_flag.error_threshold,
            "project_name": project.name
        }
    )

    return {
        "message": f"Feature flag '{new_flag.flag_key}' created successfully.",
        "flag": new_flag.to_dict()
    }


@router.patch("/flags/{flag_id}", summary="Update toggle, rollout %, scheduling, or recover auto-disabled flag")
def update_feature_flag(
    flag_id: int,
    payload: FlagUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    flag = (
        db.query(FeatureFlag)
        .join(Project, Project.id == FeatureFlag.project_id)
        .filter(FeatureFlag.id == flag_id, Project.user_id == current_user.id)
        .first()
    )
    if not flag:
        raise HTTPException(status_code=404, detail="Feature flag not found or access denied.")

    changes = {}

    # Recovery check: If flag was auto_disabled, and user enables it
    if flag.auto_disabled and payload.is_enabled is True:
        flag.auto_disabled = False
        flag.is_enabled = True
        changes["auto_disabled"] = {"from": True, "to": False}
        changes["is_enabled"] = {"from": False, "to": True}
        action_name = "FLAG_RECOVERED"
    else:
        action_name = "FLAG_UPDATED"
        if payload.is_enabled is not None and payload.is_enabled != flag.is_enabled:
            changes["is_enabled"] = {"from": flag.is_enabled, "to": payload.is_enabled}
            flag.is_enabled = payload.is_enabled
            action_name = "FLAG_TOGGLED"

    if payload.rollout_percentage is not None and payload.rollout_percentage != flag.rollout_percentage:
        changes["rollout_percentage"] = {"from": flag.rollout_percentage, "to": payload.rollout_percentage}
        flag.rollout_percentage = payload.rollout_percentage

    if payload.description is not None:
        flag.description = payload.description.strip()

    if payload.error_threshold is not None and payload.error_threshold != flag.error_threshold:
        changes["error_threshold"] = {"from": flag.error_threshold, "to": payload.error_threshold}
        flag.error_threshold = payload.error_threshold

    if payload.clear_time_window:
        flag.start_time = None
        flag.end_time = None
        changes["time_window"] = "cleared"
    else:
        new_start = ensure_utc_aware(payload.start_time) if payload.start_time is not None else flag.start_time
        new_end = ensure_utc_aware(payload.end_time) if payload.end_time is not None else flag.end_time
        if new_start and new_end and new_start >= new_end:
            raise HTTPException(status_code=400, detail="start_time must be strictly before end_time.")
        if payload.start_time is not None:
            flag.start_time = new_start
        if payload.end_time is not None:
            flag.end_time = new_end

    flag.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(flag)

    log_audit_event(
        db=db,
        user_id=current_user.id,
        project_id=flag.project_id,
        action=action_name,
        details={
            "flag_key": flag.flag_key,
            "changes": changes,
            "is_enabled": flag.is_enabled,
            "rollout_percentage": flag.rollout_percentage,
            "auto_disabled": flag.auto_disabled
        }
    )

    return {
        "message": f"Feature flag '{flag.flag_key}' updated successfully.",
        "flag": flag.to_dict()
    }


@router.delete("/flags/{flag_id}", summary="Delete feature flag")
def delete_feature_flag(
    flag_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    flag = (
        db.query(FeatureFlag)
        .join(Project, Project.id == FeatureFlag.project_id)
        .filter(FeatureFlag.id == flag_id, Project.user_id == current_user.id)
        .first()
    )
    if not flag:
        raise HTTPException(status_code=404, detail="Feature flag not found or access denied.")

    flag_key = flag.flag_key
    project_id = flag.project_id
    db.delete(flag)
    db.commit()

    log_audit_event(
        db=db,
        user_id=current_user.id,
        project_id=project_id,
        action="FLAG_DELETED",
        details={"deleted_flag_id": flag_id, "flag_key": flag_key}
    )

    return {"message": f"Feature flag '{flag_key}' was deleted successfully."}


# -----------------------------------------------------------------------------
# 3. Developer Audit Logs
# -----------------------------------------------------------------------------
@router.get("/audit-logs", summary="List latest 50 audit logs belonging to the logged-in developer")
def get_developer_audit_logs(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    # Retrieve project IDs belonging to the user
    user_project_ids = [p.id for p in db.query(Project.id).filter(Project.user_id == current_user.id).all()]

    query = (
        db.query(
            AuditLog.id,
            AuditLog.action,
            AuditLog.details,
            AuditLog.created_at,
            AuditLog.user_id,
            AuditLog.project_id,
            Project.name.label("project_name")
        )
        .outerjoin(Project, Project.id == AuditLog.project_id)
        .filter(
            or_(
                AuditLog.user_id == current_user.id,
                AuditLog.project_id.in_(user_project_ids) if user_project_ids else False
            )
        )
        .order_by(AuditLog.created_at.desc())
        .limit(50)
    )

    logs = query.all()

    return [
        {
            "id": log.id,
            "action": log.action,
            "details": log.details,
            "created_at": log.created_at.isoformat() if log.created_at else None,
            "project_name": log.project_name or "General"
        }
        for log in logs
    ]
