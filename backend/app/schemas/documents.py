"""Authorized document, section, and chunk response schemas."""
from pydantic import BaseModel, ConfigDict


class DocumentSummaryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    tenant_id: str
    department_id: str
    document_type: str
    title: str
    source_policy_id: str
    current_version: int
    active: bool


class DocumentListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[DocumentSummaryResponse]
    total: int
    limit: int
    offset: int


class DocumentSectionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    document_id: str
    tenant_id: str
    title: str
    ordinal: int


class DocumentSectionListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    document_id: str
    items: list[DocumentSectionResponse]


class DocumentChunkResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    document_id: str
    document_version: int
    section_id: str
    ordinal: int
    policy_id: str
    policy_version: int
    classification: str
    content: str
    marker: str | None = None
    page_number: int | None = None
    source_offset_start: int | None = None
    source_offset_end: int | None = None
    source_span_ids: list[str] = []
    effective_policy_ids: list[str] = []
    security_region_id: str | None = None
    token_count: int | None = None
    strategy_version: str | None = None


class DocumentChunkListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    document_id: str
    items: list[DocumentChunkResponse]
