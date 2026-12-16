"""Identity and effective permissions response schemas."""
from pydantic import BaseModel, ConfigDict


class UserProfileResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str
    tenant_id: str
    department_id: str
    clearance: int
    active: bool
    roles: list[str]
    projects: list[str]
    oidc_sub: str


class AuthorizedPolicySummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_id: str
    classification: str
    allowed_actions: list[str]
    version: int


class PermissionSummaryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: str
    tenant_id: str
    roles: list[str]
    clearance: int
    admin_actions: list[str]
    authorized_policies: list[AuthorizedPolicySummary]
