"""Health and readiness response schemas."""
from pydantic import BaseModel, ConfigDict


class LivenessResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    service: str
    phase: str


class ReadinessResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str
    database_connected: bool
    database_name: str
    migration_revision: str | None
    vector_available: bool
    vector_status_reason: str
    oidc_issuer_configured: bool
