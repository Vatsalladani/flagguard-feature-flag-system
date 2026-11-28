"""
FlagGuard Public Client SDK APIs (Core Evaluation & Kill-Switch Engine)
High-performance endpoints for client flag evaluation and runtime error reporting.
Authenticated via X-API-Key HTTP header.
"""

import hashlib
from datetime import datetime, timezone, timedelta
from typing import Optional
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User, Project, FeatureFlag, FlagError
from app.utils.audit import log_audit_event
from app.utils.rate_limiter import check_rate_limit

router = APIRouter(prefix="/api/v1", tags=["Public Evaluation SDK"])


def ensure_utc_aware(dt: Optional[datetime]) -> Optional[datetime]:
    """Ensures datetime object is timezone-aware in UTC."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def authenticate_api_key(
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    db: Session = Depends(get_db)
) -> Project:
    """
    Validates X-API-Key header.
    Checks that the project exists and the project owner's account is active.
    Raises 401 if missing/invalid, and 403 if the owner account is suspended.
    """
    if not x_api_key or not x_api_key.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication failed: X-API-Key header is missing or empty."
        )

    project = db.query(Project).filter(Project.api_key == x_api_key.strip()).first()
    if not project:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication failed: Invalid API Key. No matching project found."
        )

    # Check that project owner is not suspended
    owner = db.query(User).filter(User.id == project.user_id).first()
    if not owner or not owner.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account suspended: All API evaluation and error reporting operations for this project are disabled."
        )

    return project


# -----------------------------------------------------------------------------
# Pydantic Schemas
# -----------------------------------------------------------------------------
class ReportErrorRequest(BaseModel):
    flag_key: str = Field(..., description="Target feature flag key")
    error_message: str = Field(..., min_length=1, max_length=2000, description="Runtime error details or traceback snippet")


# -----------------------------------------------------------------------------
# Internal Flag Evaluation Engine
# -----------------------------------------------------------------------------
def _execute_flag_evaluation(
    clean_flag_key: str,
    user_id: str,
    project: Project,
    db: Session
) -> dict:
    """
    Core flag evaluation logic:
    1. If flag does not exist -> 404
    2. If auto_disabled == True -> return enabled: false ("auto_disabled_due_to_error_spike")
    3. If is_enabled == False -> return enabled: false ("flag_manually_disabled")
    4. Time-window check -> if outside window -> return enabled: false ("outside_scheduled_time_window")
    5. Deterministic hash rollout -> SHA256(project.id:flag_key:user_id) % 100 -> rollout_matched or rollout_excluded
    """
    feature_flag = (
        db.query(FeatureFlag)
        .filter(FeatureFlag.project_id == project.id, FeatureFlag.flag_key == clean_flag_key)
        .first()
    )

    if not feature_flag:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Feature flag '{clean_flag_key}' not found in project '{project.name}'."
        )

    evaluated_at = datetime.now(timezone.utc).isoformat()

    # Rule 1: Circuit breaker auto-killed
    if feature_flag.auto_disabled:
        return {
            "enabled": False,
            "flag_key": feature_flag.flag_key,
            "reason": "auto_disabled_due_to_error_spike",
            "bucket": None,
            "rollout_percentage": feature_flag.rollout_percentage,
            "environment": project.environment,
            "evaluated_at": evaluated_at
        }

    # Rule 2: Flag is manually disabled
    if not feature_flag.is_enabled:
        return {
            "enabled": False,
            "flag_key": feature_flag.flag_key,
            "reason": "flag_manually_disabled",
            "bucket": None,
            "rollout_percentage": feature_flag.rollout_percentage,
            "environment": project.environment,
            "evaluated_at": evaluated_at
        }

    # Rule 3: Time-window scheduled rollout check
    now_utc = datetime.now(timezone.utc)
    start_utc = ensure_utc_aware(feature_flag.start_time)
    end_utc = ensure_utc_aware(feature_flag.end_time)

    if start_utc and now_utc < start_utc:
        return {
            "enabled": False,
            "flag_key": feature_flag.flag_key,
            "reason": "outside_scheduled_time_window",
            "bucket": None,
            "rollout_percentage": feature_flag.rollout_percentage,
            "environment": project.environment,
            "evaluated_at": evaluated_at
        }

    if end_utc and now_utc > end_utc:
        return {
            "enabled": False,
            "flag_key": feature_flag.flag_key,
            "reason": "outside_scheduled_time_window",
            "bucket": None,
            "rollout_percentage": feature_flag.rollout_percentage,
            "environment": project.environment,
            "evaluated_at": evaluated_at
        }

    # Rule 4: Deterministic percentage hash partitioning (SHA-256)
    # Using hashlib instead of built-in hash() ensures deterministic bucketing across cold starts
    hash_seed = f"{project.id}:{feature_flag.flag_key}:{user_id}".encode("utf-8")
    hash_digest = hashlib.sha256(hash_seed).hexdigest()
    # First 8 hex characters modulo 100 yields an integer 0..99
    bucket = int(hash_digest[:8], 16) % 100

    if bucket < feature_flag.rollout_percentage:
        return {
            "enabled": True,
            "flag_key": feature_flag.flag_key,
            "reason": "rollout_matched",
            "bucket": bucket,
            "rollout_percentage": feature_flag.rollout_percentage,
            "environment": project.environment,
            "evaluated_at": evaluated_at
        }
    else:
        return {
            "enabled": False,
            "flag_key": feature_flag.flag_key,
            "reason": "rollout_excluded",
            "bucket": bucket,
            "rollout_percentage": feature_flag.rollout_percentage,
            "environment": project.environment,
            "evaluated_at": evaluated_at
        }


# -----------------------------------------------------------------------------
# 1. Feature Flag Evaluation SDK Endpoints
# -----------------------------------------------------------------------------
@router.get("/evaluate", summary="Evaluate feature flag for a user/entity via query parameters")
def evaluate_flag(
    response: Response,
    flag: str = Query(..., description="Feature flag key to evaluate"),
    user_id: str = Query("anonymous", description="Unique user or entity identifier"),
    project: Project = Depends(authenticate_api_key),
    db: Session = Depends(get_db)
):
    """
    Evaluates a feature flag using sliding-window rate limiting (120 req / 60s per API key).
    Injects standard X-RateLimit headers into the response.
    """
    rate_headers = check_rate_limit(project.api_key)
    response.headers.update(rate_headers)

    clean_flag_key = flag.strip().lower()
    return _execute_flag_evaluation(clean_flag_key, user_id, project, db)


@router.get("/flags/{flag_key}", summary="Evaluate feature flag via RESTful path parameter")
def evaluate_flag_by_path(
    flag_key: str,
    response: Response,
    user_id: str = Query("anonymous", description="Unique user or entity identifier"),
    project: Project = Depends(authenticate_api_key),
    db: Session = Depends(get_db)
):
    """
    RESTful evaluation endpoint for client SDKs.
    Evaluates a feature flag using sliding-window rate limiting (120 req / 60s per API key).
    Injects standard X-RateLimit headers into the response.
    """
    rate_headers = check_rate_limit(project.api_key)
    response.headers.update(rate_headers)

    clean_flag_key = flag_key.strip().lower()
    return _execute_flag_evaluation(clean_flag_key, user_id, project, db)


# -----------------------------------------------------------------------------
# 2. Runtime Error Reporting & Auto-Kill Circuit Breaker
# -----------------------------------------------------------------------------
@router.post("/report-error", summary="Report runtime error and trigger auto-kill switch if threshold exceeded")
def report_flag_error(
    payload: ReportErrorRequest,
    response: Response,
    project: Project = Depends(authenticate_api_key),
    db: Session = Depends(get_db)
):
    """
    Records an error against a feature flag.
    Calculates error frequency in the rolling 1-minute window using indexed queries.
    If error frequency >= error_threshold, automatically flips the flag to is_enabled=False
    and auto_disabled=True, and logs an AUTO_KILL_TRIGGERED audit event.
    Protected by sliding-window rate limiting (120 req / 60s per API key).
    """
    rate_headers = check_rate_limit(project.api_key)
    response.headers.update(rate_headers)

    clean_flag_key = payload.flag_key.strip().lower()

    feature_flag = (
        db.query(FeatureFlag)
        .filter(FeatureFlag.project_id == project.id, FeatureFlag.flag_key == clean_flag_key)
        .first()
    )

    if not feature_flag:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Feature flag '{clean_flag_key}' not found in project '{project.name}'."
        )

    # 1. Insert error entry
    error_entry = FlagError(
        flag_id=feature_flag.id,
        error_message=payload.error_message.strip(),
        created_at=datetime.now(timezone.utc)
    )
    db.add(error_entry)
    db.commit()

    # 2. Fast query for errors in the past 1 minute window (Index Scan)
    cutoff_1m = datetime.now(timezone.utc) - timedelta(minutes=1)
    recent_errors = (
        db.query(func.count(FlagError.id))
        .filter(FlagError.flag_id == feature_flag.id, FlagError.created_at >= cutoff_1m)
        .scalar() or 0
    )

    # 3. Check if circuit breaker threshold is tripped
    tripped = False
    if recent_errors >= feature_flag.error_threshold and feature_flag.is_enabled:
        feature_flag.is_enabled = False
        feature_flag.auto_disabled = True
        feature_flag.updated_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(feature_flag)
        tripped = True

        log_audit_event(
            db=db,
            user_id=None,
            project_id=project.id,
            action="AUTO_KILL_TRIGGERED",
            details=f"Auto-disabled '{feature_flag.flag_key}' after {recent_errors} errors in 1 min (threshold: {feature_flag.error_threshold})"
        )

    return {
        "auto_killed": feature_flag.auto_disabled,
        "circuit_breaker_tripped": tripped,
        "recent_errors": recent_errors,
        "threshold": feature_flag.error_threshold,
        "flag_key": feature_flag.flag_key,
        "is_enabled": feature_flag.is_enabled,
        "message": (
            f"Circuit breaker tripped! Auto-disabled '{feature_flag.flag_key}' after {recent_errors} errors in 1 minute."
            if tripped else
            f"Error recorded. {recent_errors}/{feature_flag.error_threshold} errors in the last 60 seconds."
        )
    }
