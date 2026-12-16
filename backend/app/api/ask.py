"""Phase 7 permission-aware grounded question-answering endpoint (POST /api/v1/ask)."""
from __future__ import annotations

from fastapi import APIRouter, Depends

from backend.app.api.deps import (
    get_audit_service,
    get_correlation_id,
    get_current_subject,
    get_generation_service,
)
from backend.app.audit.service import AuditService
from backend.app.auth.identity import AuthenticatedSubject
from backend.app.core.exceptions import VectorUnavailableError
from backend.app.generation.service import SecureRAGGenerationService
from backend.app.llm.provider import LLMTimeoutError, LLMUnavailableError
from backend.app.retrieval.reranker import CrossEncoderUnavailableError
from backend.app.schemas.ask import (
    AskRequest,
    AskResponse,
    CitationItem,
    GenerationSecurityMetadata,
)

router = APIRouter(prefix="/api/v1", tags=["generation"])


@router.post("/ask", response_model=AskResponse)
def ask_question(
    payload: AskRequest,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    generation_service: SecureRAGGenerationService = Depends(get_generation_service),
    audit_service: AuditService = Depends(get_audit_service),
    correlation_id: str = Depends(get_correlation_id),
) -> AskResponse:
    """Execute strict permission-aware retrieval, context verification, grounded LLM generation,
    citation validation, and final post-generation authorization revalidation.

    Never returns raw embeddings, prompts, policy internals, or unauthorized candidates.
    """
    try:
        outcome = generation_service.ask(
            subject,
            payload.query,
            mode=payload.mode,
            top_k=payload.top_k,
            dense_candidates=payload.dense_candidates,
            lexical_candidates=payload.lexical_candidates,
            fused_candidates=payload.fused_candidates,
            min_similarity=payload.min_similarity,
            max_output_tokens=payload.max_output_tokens,
            temperature=payload.temperature,
            allow_degraded_fallback=payload.allow_degraded_fallback,
            correlation_id=correlation_id,
        )
    except (
        VectorUnavailableError,
        CrossEncoderUnavailableError,
        LLMUnavailableError,
        LLMTimeoutError,
    ) as exc:
        audit_service.record_event(
            tenant_id=subject.tenant_id,
            user_id=subject.user_id,
            action="generation:ask",
            resource_type="llm_generation",
            resource_id=subject.tenant_id,
            decision="deny",
            reason_code=exc.error_code,
            correlation_id=correlation_id,
            details={"mode": payload.mode},
        )
        raise

    audit_service.record_event(
        tenant_id=subject.tenant_id,
        user_id=subject.user_id,
        action="generation:ask",
        resource_type="llm_generation",
        resource_id=outcome.request_id,
        decision="allow",
        reason_code="GENERATION_COMPLETED" if outcome.status == "answered" else "GENERATION_ABSTAINED",
        correlation_id=outcome.request_id,
        details={
            "mode": payload.mode,
            "actual_mode": outcome.actual_retrieval_mode,
            "status": outcome.status,
            "context_source_count": outcome.trace.context_source_count,
            "citations_count": len(outcome.citations),
            "invalid_citations": outcome.trace.invalid_citations,
            "discarded_generations": outcome.trace.discarded_generations,
            "final_authorization_denials": outcome.trace.final_authorization_denials,
        },
    )

    tr = outcome.trace
    return AskResponse(
        request_id=outcome.request_id,
        status=outcome.status,  # type: ignore[arg-type]
        answer=outcome.answer,
        evidence_sufficient=outcome.evidence_sufficient,
        retrieval_mode=outcome.retrieval_mode,
        model_name=outcome.model_name,
        model_digest=outcome.model_digest,
        citations=[
            CitationItem(
                citation_id=c.citation_id,
                document_id=c.document_id,
                document_version=c.document_version,
                section_id=c.section_id,
                page_number=c.page_number,
                source_offset_start=c.source_offset_start,
                source_offset_end=c.source_offset_end,
                supported=c.supported,
                support_score=c.support_score,
            )
            for c in outcome.citations
        ],
        security=GenerationSecurityMetadata(
            actual_retrieval_mode=tr.actual_retrieval_mode,
            retrieved_authorized_candidates=tr.retrieved_authorized_candidates,
            context_source_count=tr.context_source_count,
            unauthorized_context_sources=tr.unauthorized_context_sources,
            llm_input_tokens=tr.llm_input_tokens,
            llm_output_tokens=tr.llm_output_tokens,
            invalid_citations=tr.invalid_citations,
            unsupported_claims=tr.unsupported_claims,
            final_authorization_denials=tr.final_authorization_denials,
            discarded_generations=tr.discarded_generations,
            regeneration_attempts=tr.regeneration_attempts,
            abstention_outcome=tr.abstention_outcome,
            budget_dropped_sources=tr.budget_dropped_sources,
            retrieval_latency_ms=tr.retrieval_latency_ms,
            context_build_latency_ms=tr.context_build_latency_ms,
            generation_latency_ms=tr.generation_latency_ms,
            validation_latency_ms=tr.validation_latency_ms,
            total_latency_ms=tr.total_latency_ms,
        ),
    )
