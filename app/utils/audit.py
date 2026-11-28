"""
FlagGuard Audit Logging Utility
Provides consistent event recording across Admin, Developer, and Auto-Kill modules.
"""

import json
from typing import Optional, Union
from sqlalchemy.orm import Session
from app.models import AuditLog


def log_audit_event(
    db: Session,
    user_id: Optional[int],
    project_id: Optional[int],
    action: str,
    details: Union[str, dict, list, None] = None,
    commit: bool = True
) -> AuditLog:
    """
    Records an audit log entry in the database.

    Args:
        db: Active SQLAlchemy Session
        user_id: ID of the actor initiating the action (nullable)
        project_id: ID of the associated project (nullable)
        action: Identifier for the action (e.g. USER_SUSPENDED, AUTO_KILL_TRIGGERED)
        details: String or serializable dict/list containing contextual details
        commit: Whether to commit the transaction immediately (default: True)

    Returns:
        AuditLog: The persisted audit log entity
    """
    formatted_details: Optional[str] = None
    if details is not None:
        if isinstance(details, (dict, list)):
            formatted_details = json.dumps(details)
        else:
            formatted_details = str(details)

    log_entry = AuditLog(
        user_id=user_id,
        project_id=project_id,
        action=action.strip().upper(),
        details=formatted_details
    )

    db.add(log_entry)
    if commit:
        db.commit()
        db.refresh(log_entry)

    return log_entry
