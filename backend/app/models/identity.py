"""Tenant, department, user, role, permission, and attribute ORM models."""
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.base import Base, TimestampMixin


class Tenant(Base, TimestampMixin):
    __tablename__ = "tenants"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")


class Department(Base, TimestampMixin):
    __tablename__ = "departments"

    tenant_id: Mapped[str] = mapped_column(
        Text, ForeignKey("rag.tenants.id"), primary_key=True
    )
    id: Mapped[str] = mapped_column(Text, primary_key=True)
    name: Mapped[str] = mapped_column(Text, nullable=False)


class User(Base, TimestampMixin):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("clearance BETWEEN 0 AND 4", name="user_clearance_range"),
        ForeignKeyConstraint(
            ["tenant_id", "department_id"],
            ["rag.departments.tenant_id", "rag.departments.id"],
            name="fk_users_tenant_department",
        ),
    )

    tenant_id: Mapped[str] = mapped_column(
        Text, ForeignKey("rag.tenants.id"), primary_key=True
    )
    id: Mapped[str] = mapped_column(Text, primary_key=True)
    db_login: Mapped[str | None] = mapped_column(String(63), unique=True, nullable=True)
    department_id: Mapped[str] = mapped_column(Text, nullable=False)
    clearance: Mapped[int] = mapped_column(Integer, nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")


class Role(Base, TimestampMixin):
    __tablename__ = "roles"

    tenant_id: Mapped[str] = mapped_column(
        Text, ForeignKey("rag.tenants.id"), primary_key=True
    )
    name: Mapped[str] = mapped_column(Text, primary_key=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, server_default="")


class Permission(Base):
    __tablename__ = "permissions"

    id: Mapped[str] = mapped_column(Text, primary_key=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class UserRole(Base):
    __tablename__ = "user_roles"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["rag.users.tenant_id", "rag.users.id"],
            name="fk_user_roles_user",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "role_name"],
            ["rag.roles.tenant_id", "rag.roles.name"],
            name="fk_user_roles_role",
        ),
    )

    tenant_id: Mapped[str] = mapped_column(Text, primary_key=True)
    user_id: Mapped[str] = mapped_column(Text, primary_key=True)
    role_name: Mapped[str] = mapped_column(Text, primary_key=True)
    assigned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class UserAttribute(Base, TimestampMixin):
    __tablename__ = "user_attributes"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["rag.users.tenant_id", "rag.users.id"],
            name="fk_user_attributes_user",
        ),
    )

    tenant_id: Mapped[str] = mapped_column(Text, primary_key=True)
    user_id: Mapped[str] = mapped_column(Text, primary_key=True)
    attribute_key: Mapped[str] = mapped_column(Text, primary_key=True)
    attribute_value: Mapped[str] = mapped_column(Text, primary_key=True)
