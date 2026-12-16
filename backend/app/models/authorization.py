"""Policy, policy versioning, and ACL grant/deny ORM models."""
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Integer,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.base import Base, TimestampMixin


class Policy(Base, TimestampMixin):
    __tablename__ = "policies"
    __table_args__ = (
        CheckConstraint("min_clearance BETWEEN 0 AND 4", name="policy_clearance_range"),
        CheckConstraint("version > 0", name="policy_version_positive"),
        ForeignKeyConstraint(
            ["tenant_id", "department_id"],
            ["rag.departments.tenant_id", "rag.departments.id"],
            name="fk_policies_department",
        ),
    )

    tenant_id: Mapped[str] = mapped_column(
        Text, ForeignKey("rag.tenants.id"), primary_key=True
    )
    id: Mapped[str] = mapped_column(Text, primary_key=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, server_default="")
    classification: Mapped[str] = mapped_column(Text, nullable=False, server_default="internal")
    department_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    allowed_departments: Mapped[list[str] | None] = mapped_column(JSONB, nullable=True)
    required_project: Mapped[str | None] = mapped_column(Text, nullable=True)
    min_clearance: Mapped[int] = mapped_column(Integer, nullable=False)
    allowed_actions: Mapped[list[str]] = mapped_column(
        JSONB, nullable=False, server_default='["read"]'
    )
    valid_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    valid_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    version: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="1")


class PolicyVersion(Base):
    __tablename__ = "policy_versions"
    __table_args__ = (
        CheckConstraint("version > 0", name="policy_version_history_positive"),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["rag.policies.tenant_id", "rag.policies.id"],
            name="fk_policy_versions_policy",
        ),
    )

    tenant_id: Mapped[str] = mapped_column(Text, primary_key=True)
    policy_id: Mapped[str] = mapped_column(Text, primary_key=True)
    version: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    snapshot: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_by: Mapped[str] = mapped_column(Text, nullable=False, server_default="system")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class PolicyRoleGrant(Base):
    __tablename__ = "policy_role_grants"
    __table_args__ = (
        CheckConstraint("effect IN ('allow', 'deny')", name="role_grant_effect"),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["rag.policies.tenant_id", "rag.policies.id"],
            name="fk_policy_role_grants_policy",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "role_name"],
            ["rag.roles.tenant_id", "rag.roles.name"],
            name="fk_policy_role_grants_role",
        ),
    )

    tenant_id: Mapped[str] = mapped_column(Text, primary_key=True)
    policy_id: Mapped[str] = mapped_column(Text, primary_key=True)
    role_name: Mapped[str] = mapped_column(Text, primary_key=True)
    effect: Mapped[str] = mapped_column(Text, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class PolicyUserGrant(Base):
    __tablename__ = "policy_user_grants"
    __table_args__ = (
        CheckConstraint("effect IN ('allow', 'deny')", name="user_grant_effect"),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["rag.policies.tenant_id", "rag.policies.id"],
            name="fk_policy_user_grants_policy",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["rag.users.tenant_id", "rag.users.id"],
            name="fk_policy_user_grants_user",
        ),
    )

    tenant_id: Mapped[str] = mapped_column(Text, primary_key=True)
    policy_id: Mapped[str] = mapped_column(Text, primary_key=True)
    user_id: Mapped[str] = mapped_column(Text, primary_key=True)
    effect: Mapped[str] = mapped_column(Text, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
