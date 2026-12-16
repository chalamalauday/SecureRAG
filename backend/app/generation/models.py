"""Dataclasses and security trace types for Phase 7 grounded RAG generation."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class TrustedContextSource:
    """Verified authorized source chunk carrying full internal security provenance (§10).

    Never serialized wholesale into prompts or user responses; `citation_id` (`S1`..`Sn`)
    is the safe response-local handle exposed to the LLM and API callers.
    """

    citation_id: str
    tenant_id: str
    document_id: str
    document_version: int
    section_id: str
    chunk_id: str
    source_span_ids: tuple[str, ...]
    content_hash: str
    effective_policy_ids: tuple[str, ...]
    effective_policy_versions: dict[str, int]
    source_policy_id: str
    chunk_policy_id: str
    security_region_id: str | None
    retrieval_rank: int
    inclusion_order: int
    content: str
    token_count: int
    classification: str
    page_number: int | None
    source_offset_start: int | None
    source_offset_end: int | None


@dataclass(frozen=True)
class ContextBuildResult:
    """Output of PermissionAwareContextBuilder including budget and rejection counts."""

    sources: tuple[TrustedContextSource, ...]
    evidence_tokens_used: int
    total_prompt_tokens_estimated: int
    available_evidence_budget: int
    rejected_count: int
    budget_dropped_count: int
    rejection_reasons: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class ValidatedCitation:
    """Validated safe citation entry exposed cleanly to callers without internal policy secrets."""

    citation_id: str
    document_id: str
    document_version: int
    section_id: str
    page_number: int | None
    source_offset_start: int | None
    source_offset_end: int | None
    supported: bool
    support_score: float


@dataclass(frozen=True)
class CitationValidationResult:
    """Structured outcome separating citation identity validity from factual support (§15)."""

    valid_citations: tuple[ValidatedCitation, ...]
    invalid_citation_ids: tuple[str, ...]
    unsupported_citations: tuple[str, ...]
    grounded_claim_ratio: float
    all_cited_sources_authorized: bool


@dataclass(frozen=True)
class GenerationSecurityTrace:
    """Observed generation security & latency telemetry (§21).

    Unobservable cross-database global counts under FORCE RLS report `None`.
    Never stores raw confidential prompts or passage bodies.
    """

    retrieval_mode: str
    actual_retrieval_mode: str
    retrieved_authorized_candidates: int
    context_source_count: int
    unauthorized_context_sources: int | None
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
    context_source_chunk_ids: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class GenerationOutcome:
    """Complete result returned by SecureRAGGenerationService prior to HTTP serialization."""

    request_id: str
    status: str  # answered | insufficient_evidence | generation_unavailable
    answer: str
    evidence_sufficient: bool
    retrieval_mode: str
    actual_retrieval_mode: str
    model_name: str
    model_digest: str
    citations: tuple[ValidatedCitation, ...]
    trace: GenerationSecurityTrace
    context_sources: tuple[TrustedContextSource, ...] = field(default_factory=tuple)
