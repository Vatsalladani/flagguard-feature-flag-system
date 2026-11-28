"""
FlagGuard Database Models (SQLAlchemy 2.0)
Defines all core entities: User, Project, FeatureFlag, FlagError, AuditLog.
"""

from datetime import datetime, timezone
from sqlalchemy import (
    Column,
    Integer,
    String,
    Boolean,
    DateTime,
    ForeignKey,
    Text,
    Index,
    UniqueConstraint,
    func
)
from sqlalchemy.orm import relationship
from app.database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    full_name = Column(String(120), nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), nullable=False, default="developer")  # 'admin' or 'developer'
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False
    )

    # Relationships
    projects = relationship("Project", back_populates="user", cascade="all, delete-orphan")
    audit_logs = relationship("AuditLog", back_populates="user")

    def to_dict(self):
        return {
            "id": self.id,
            "full_name": self.full_name,
            "email": self.email,
            "role": self.role,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat() if self.created_at else None
        }


class Project(Base):
    __tablename__ = "projects"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(100), nullable=False)
    environment = Column(String(20), nullable=False, default="dev")  # 'dev' or 'prod'
    api_key = Column(String(64), unique=True, index=True, nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False
    )

    # Relationships
    user = relationship("User", back_populates="projects")
    feature_flags = relationship("FeatureFlag", back_populates="project", cascade="all, delete-orphan")
    audit_logs = relationship("AuditLog", back_populates="project")

    def to_dict(self):
        return {
            "id": self.id,
            "user_id": self.user_id,
            "name": self.name,
            "environment": self.environment,
            "api_key": self.api_key,
            "created_at": self.created_at.isoformat() if self.created_at else None
        }


class FeatureFlag(Base):
    __tablename__ = "feature_flags"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    flag_key = Column(String(100), nullable=False, index=True)
    description = Column(Text, nullable=True)
    is_enabled = Column(Boolean, nullable=False, default=False, index=True)
    rollout_percentage = Column(Integer, nullable=False, default=0)  # 0 to 100
    start_time = Column(DateTime(timezone=True), nullable=True)
    end_time = Column(DateTime(timezone=True), nullable=True)
    error_threshold = Column(Integer, nullable=False, default=5)
    auto_disabled = Column(Boolean, nullable=False, default=False)
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False
    )

    # Table constraints
    __table_args__ = (
        UniqueConstraint("project_id", "flag_key", name="uq_project_flag_key"),
    )

    # Relationships
    project = relationship("Project", back_populates="feature_flags")
    errors = relationship("FlagError", back_populates="flag", cascade="all, delete-orphan")

    def to_dict(self):
        return {
            "id": self.id,
            "project_id": self.project_id,
            "flag_key": self.flag_key,
            "description": self.description,
            "is_enabled": self.is_enabled,
            "rollout_percentage": self.rollout_percentage,
            "start_time": self.start_time.isoformat() if self.start_time else None,
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "error_threshold": self.error_threshold,
            "auto_disabled": self.auto_disabled,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None
        }


class FlagError(Base):
    __tablename__ = "flag_errors"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    flag_id = Column(Integer, ForeignKey("feature_flags.id", ondelete="CASCADE"), nullable=False, index=True)
    error_message = Column(Text, nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
        index=True
    )

    # Composite index for fast 1-minute window queries
    __table_args__ = (
        Index("idx_flag_errors_flag_created", "flag_id", "created_at"),
    )

    # Relationships
    flag = relationship("FeatureFlag", back_populates="errors")

    def to_dict(self):
        return {
            "id": self.id,
            "flag_id": self.flag_id,
            "error_message": self.error_message,
            "created_at": self.created_at.isoformat() if self.created_at else None
        }


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    project_id = Column(Integer, ForeignKey("projects.id", ondelete="SET NULL"), nullable=True, index=True)
    action = Column(String(100), nullable=False)
    details = Column(Text, nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        server_default=func.now(),
        nullable=False,
        index=True
    )

    # Indexes
    __table_args__ = (
        Index("idx_audit_logs_project_created", "project_id", "created_at"),
        Index("idx_audit_logs_user_created", "user_id", "created_at"),
    )

    # Relationships
    user = relationship("User", back_populates="audit_logs")
    project = relationship("Project", back_populates="audit_logs")

    def to_dict(self):
        return {
            "id": self.id,
            "user_id": self.user_id,
            "project_id": self.project_id,
            "action": self.action,
            "details": self.details,
            "created_at": self.created_at.isoformat() if self.created_at else None
        }
