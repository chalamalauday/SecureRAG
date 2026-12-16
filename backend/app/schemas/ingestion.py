"""Pydantic request and response schemas for Phase 4 secure document ingestion."""
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class DocumentUploadResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    job_id: str
    tenant_id: str
    document_id: str
    document_version: int | None
    status: str
    duplicate_detected: bool = False
    chunk_count: int = 0
    security_region_count: int = 0
    quarantine_reason: str | None = None
    error_code: str | None = None


class IngestionJobResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    tenant_id: str
    submitted_by: str
    document_id: str
    document_version: int | None
    filename: str
    content_type: str
    file_extension: str
    file_size_bytes: int
    file_sha256: str
    status: str
    strategy: str
    error_code: str | None
    safe_error_message: str | None
    quarantine_reason: str | None
    chunk_count: int
    security_region_count: int
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: str | None
    updated_at: str | None


class IngestionJobListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[IngestionJobResponse]
    limit: int
    offset: int


class ReingestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_chunk_tokens: int = Field(default=512, ge=32, le=2048)
    target_chunk_tokens: int = Field(default=384, ge=16, le=2048)
    min_chunk_tokens: int = Field(default=64, ge=8, le=1024)
    overlap_tokens: int = Field(default=64, ge=0, le=256)
