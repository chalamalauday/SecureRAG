"""Pydantic request and response schemas for secure conversations and citation revalidation."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from backend.app.schemas.ask import AskResponse, CitationItem


class ConversationCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(default="New conversation", min_length=1, max_length=200)


class ConversationUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=200)
    archived: bool | None = None


class ConversationSummaryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    tenant_id: str
    user_id: str
    title: str
    archived: bool
    archived_at: datetime | None = None
    created_at: datetime
    updated_at: datetime
    last_message_at: datetime
    message_count: int = 0
    invalidated_message_count: int = 0


class ConversationListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[ConversationSummaryResponse]
    total: int
    limit: int
    offset: int


class ConversationMessageResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", protected_namespaces=())

    id: uuid.UUID
    conversation_id: uuid.UUID
    role: Literal["user", "assistant", "system"]
    content: str
    status: Literal["active", "invalidated", "abstained"]
    invalidation_reason: str | None = None
    invalidated_at: datetime | None = None
    citations: list[CitationItem] = Field(default_factory=list)
    model_name: str | None = None
    model_digest: str | None = None
    retrieval_mode: str | None = None
    security_metadata: dict[str, Any] = Field(default_factory=dict)
    feedback: dict[str, Any] | None = None
    parent_message_id: uuid.UUID | None = None
    created_at: datetime
    dependency_count: int = 0


class ConversationMemoryStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_history_turns: int
    max_history_tokens: int
    active_history_turns: int
    excluded_invalidated_turns: int


class ConversationDetailResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    conversation: ConversationSummaryResponse
    messages: list[ConversationMessageResponse]
    memory_status: ConversationMemoryStatus


class ConversationAskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(..., min_length=1, max_length=4000)
    mode: Literal["dense", "lexical", "hybrid", "hybrid_rerank"] = "hybrid_rerank"
    top_k: int = Field(default=5, ge=1, le=20)
    dense_candidates: int = Field(default=20, ge=1, le=100)
    lexical_candidates: int = Field(default=20, ge=1, le=100)
    fused_candidates: int = Field(default=20, ge=1, le=100)
    min_similarity: float = Field(default=0.0, ge=-1.0, le=1.0)
    max_output_tokens: int | None = Field(default=None, ge=16, le=1024)
    temperature: float | None = Field(default=None, ge=0.0, le=0.5)
    allow_degraded_fallback: bool = False
    use_conversation_memory: bool = True
    parent_message_id: uuid.UUID | None = None


class ConversationAskResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    conversation: ConversationSummaryResponse
    user_message: ConversationMessageResponse
    assistant_message: ConversationMessageResponse
    ask_response: AskResponse


class MessageFeedbackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rating: Literal["up", "down"]
    note: str | None = Field(default=None, max_length=500)


class CitationRevalidateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    document_id: str = Field(..., min_length=1, max_length=128)
    section_id: str = Field(..., min_length=1, max_length=128)
    document_version: int = Field(..., ge=1)
    citation_id: str | None = Field(default=None, max_length=16)


class CitationRevalidateResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    authorized: bool
    citation_id: str | None = None
    document_id: str | None = None
    document_title: str | None = None
    section_id: str | None = None
    section_title: str | None = None
    document_version: int | None = None
    classification: str | None = None
    content: str | None = None
    page_number: int | None = None
    source_offset_start: int | None = None
    source_offset_end: int | None = None
    unavailable_reason: str | None = None
