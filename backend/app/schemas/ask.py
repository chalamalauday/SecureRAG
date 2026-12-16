"""Pydantic request and response schemas for Phase 7 grounded question answering (POST /api/v1/ask)."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class AskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(..., min_length=1, max_length=2000)
    mode: Literal["dense", "strict_pre", "lexical", "hybrid", "hybrid_rerank"] = "hybrid_rerank"
    top_k: int = Field(default=5, ge=1, le=20)
    dense_candidates: int = Field(default=20, ge=1, le=100)
    lexical_candidates: int = Field(default=20, ge=1, le=100)
    fused_candidates: int = Field(default=20, ge=1, le=100)
    min_similarity: float = Field(default=0.0, ge=-1.0, le=1.0)
    max_output_tokens: int | None = Field(default=None, ge=32, le=1024)
    temperature: float | None = Field(default=None, ge=0.0, le=1.0)
    allow_degraded_fallback: bool = False


class CitationItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    citation_id: str
    document_id: str
    document_version: int
    section_id: str
    page_number: int | None = None
    source_offset_start: int | None = None
    source_offset_end: int | None = None
    supported: bool
    support_score: float


class GenerationSecurityMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actual_retrieval_mode: str
    retrieved_authorized_candidates: int
    context_source_count: int
    unauthorized_context_sources: int | None = None
    llm_input_tokens: int
    llm_output_tokens: int
    invalid_citations: int
    unsupported_claims: int
    final_authorization_denials: int
    discarded_generations: int
    regeneration_attempts: int
    abstention_outcome: bool
    budget_dropped_sources: int
    retrieval_latency_ms: float
    context_build_latency_ms: float
    generation_latency_ms: float
    validation_latency_ms: float
    total_latency_ms: float


class AskResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", protected_namespaces=())

    request_id: str
    status: Literal["answered", "insufficient_evidence", "generation_unavailable"]
    answer: str
    evidence_sufficient: bool
    retrieval_mode: str
    model_name: str
    model_digest: str
    citations: list[CitationItem]
    security: GenerationSecurityMetadata
