"""Pydantic request and response schemas for Phase 5/6 strict dense, lexical, and hybrid search."""
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictSearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(..., min_length=1, max_length=2000)
    mode: Literal["dense", "strict_pre", "lexical", "hybrid", "hybrid_rerank"] = "dense"
    top_k: int = Field(default=5, ge=1, le=50)
    dense_candidates: int = Field(default=20, ge=1, le=100)
    lexical_candidates: int = Field(default=20, ge=1, le=100)
    fused_candidates: int = Field(default=20, ge=1, le=100)
    min_similarity: float = Field(default=0.0, ge=-1.0, le=1.0)
    verify_query_plan: bool = False
    allow_degraded_fallback: bool = False


class SearchChunkResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    chunk_id: str
    tenant_id: str
    document_id: str
    document_version: int
    section_id: str
    ordinal: int
    classification: str
    content: str
    similarity_score: float
    page_number: int | None = None
    source_offset_start: int | None = None
    source_offset_end: int | None = None
    effective_policy_ids: list[str]
    policy_version: int
    dense_rank: int | None = None
    dense_score: float | None = None
    lexical_rank: int | None = None
    lexical_score: float | None = None
    rrf_score: float | None = None
    rerank_score: float | None = None


class RetrievalSecurityMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    retrieval_mode: str
    actual_retrieval_mode: str = ""
    degraded_mode: bool = False
    returned_row_authorized: bool
    candidate_set_authorized: bool
    similarity_computation_authorized: bool
    total_stored_embeddings: int | None = None
    authorized_candidate_count: int
    unauthorized_candidate_count: int | None = None
    scored_candidate_count: int
    actual_similarity_computations: int = 0
    unauthorized_scoring_count: int | None = None
    unauthorized_similarity_computations: int | None = None
    authorized_dense_candidates: int | None = None
    authorized_lexical_candidates: int | None = None
    actual_dense_similarity_invocations: int | None = None
    actual_lexical_scoring_invocations: int | None = None
    unauthorized_dense_scoring: int | None = None
    unauthorized_lexical_scoring: int | None = None
    fused_candidate_count: int = 0
    cross_encoder_inference_pairs: int = 0
    unauthorized_reranking_pairs: int = 0
    ranked_results_count: int = 0
    returned_results_count: int = 0
    final_authorization_denials: int = 0
    dense_latency_ms: float = 0.0
    lexical_latency_ms: float = 0.0
    fusion_latency_ms: float = 0.0
    rerank_latency_ms: float = 0.0
    total_latency_ms: float = 0.0
    query_plan_verified: bool
    query_plan_summary: dict[str, Any] = Field(default_factory=dict)
    lexical_plan_verified: bool = False
    lexical_plan_summary: dict[str, Any] = Field(default_factory=dict)


class StrictSearchResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", protected_namespaces=())

    model_name: str
    model_revision: str
    reranker_model_name: str | None = None
    reranker_model_revision: str | None = None
    items: list[SearchChunkResult]
    security: RetrievalSecurityMetadata
