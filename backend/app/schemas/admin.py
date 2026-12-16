"""Administration API request and response schemas."""
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class AdminAttributeEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str
    value: str


class AdminUserResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    tenant_id: str
    department_id: str
    clearance: int
    active: bool
    roles: list[str]
    attributes: list[AdminAttributeEntry]


class UserStatusUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    active: bool
    tenant_id: str | None = Field(default=None, min_length=1, max_length=64)


class UserProfileAdminUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    department_id: str | None = Field(default=None, min_length=1, max_length=64)
    clearance: int | None = Field(default=None, ge=0, le=4)
    active: bool | None = None
    tenant_id: str | None = Field(default=None, min_length=1, max_length=64)


class AdminDepartmentResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    id: str
    name: str


class AdminDocumentItemResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    tenant_id: str
    department_id: str
    document_type: str
    title: str
    source_policy_id: str
    current_version: int
    active: bool
    created_at: str | None = None
    updated_at: str | None = None


class AdminDocumentUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_policy_id: str | None = Field(default=None, min_length=1, max_length=128)
    department_id: str | None = Field(default=None, min_length=1, max_length=64)
    active: bool | None = None
    title: str | None = Field(default=None, min_length=1, max_length=256)


class AdminOverviewResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    total_users: int
    active_users: int
    roles_count: int
    policies_count: int
    active_policies_count: int
    active_documents_count: int
    total_documents_count: int
    ingestion_jobs_count: int
    quarantined_jobs_count: int
    recent_audit_events_count: int


class RoleAssignmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role_name: str = Field(..., min_length=1, max_length=64)
    tenant_id: str | None = Field(default=None, min_length=1, max_length=64)


class UserAttributeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str = Field(..., min_length=1, max_length=64)
    value: str = Field(..., min_length=1, max_length=128)


class UserAttributeDeleteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str = Field(..., min_length=1, max_length=64)
    value: str | None = Field(default=None, min_length=1, max_length=128)


class AdminRoleResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    name: str
    description: str


class PolicyCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., min_length=2, max_length=128)
    tenant_id: str | None = Field(default=None, min_length=1, max_length=64)
    description: str = Field(default="", max_length=512)
    classification: str = Field(default="internal", min_length=1, max_length=64)
    department_id: str | None = Field(default=None, max_length=64)
    allowed_departments: list[str] | None = None
    required_project: str | None = Field(default=None, max_length=64)
    min_clearance: int = Field(default=1, ge=0, le=4)
    allowed_actions: list[str] = Field(default_factory=lambda: ["read"])
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    active: bool = True


class PolicyUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tenant_id: str | None = Field(default=None, min_length=1, max_length=64)
    description: str | None = Field(default=None, max_length=512)
    classification: str | None = Field(default=None, min_length=1, max_length=64)
    min_clearance: int | None = Field(default=None, ge=0, le=4)
    required_project: str | None = Field(default=None, max_length=64)
    allowed_departments: list[str] | None = None
    valid_from: datetime | None = None
    valid_until: datetime | None = None
    active: bool | None = None


class PolicyGrantRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    grant_type: Literal["user", "role"]
    principal: str = Field(..., min_length=1, max_length=128)
    effect: Literal["allow", "deny"]


class PolicyResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    tenant_id: str
    description: str = ""
    classification: str = "internal"
    department_id: str | None
    allowed_departments: list[str] | None
    required_project: str | None
    min_clearance: int
    allowed_actions: list[str]
    valid_from: Any | None = None
    valid_until: Any | None = None
    active: bool
    version: int
    role_allow: list[str]
    role_deny: list[str]
    user_allow: list[str]
    user_deny: list[str]


class AuditLogEntryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    tenant_id: str
    user_id: str
    action: str
    resource_type: str
    resource_id: str
    decision: str
    reason_code: str
    policy_version: int | None
    correlation_id: str | None = None
    details: dict[str, Any]
    created_at: str | None


class AuditLogPageResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[AuditLogEntryResponse]
    limit: int
    offset: int
