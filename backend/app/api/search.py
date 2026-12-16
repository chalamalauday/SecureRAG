"""Phase 5/6 strict authorization-first dense, lexical, and hybrid search endpoint (POST /api/v1/search)."""
from fastapi import APIRouter, Depends

from backend.app.api.deps import (
    get_audit_service,
    get_correlation_id,
    get_current_subject,
    get_embedding_provider,
    get_hybrid_retrieval_service,
)
from backend.app.audit.service import AuditService
from backend.app.auth.identity import AuthenticatedSubject
from backend.app.core.exceptions import VectorUnavailableError
from backend.app.embeddings.provider import EmbeddingProvider
from backend.app.retrieval.hybrid_service import HybridRetrievalService
from backend.app.retrieval.reranker import CrossEncoderUnavailableError
from backend.app.schemas.search import (
    RetrievalSecurityMetadata,
    SearchChunkResult,
    StrictSearchRequest,
    StrictSearchResponse,
)

router = APIRouter(prefix="/api/v1", tags=["retrieval"])


@router.post("/search", response_model=StrictSearchResponse)
def strict_search(
    payload: StrictSearchRequest,
    subject: AuthenticatedSubject = Depends(get_current_subject),
    hybrid_service: HybridRetrievalService = Depends(get_hybrid_retrieval_service),
    provider: EmbeddingProvider = Depends(get_embedding_provider),
    audit_service: AuditService = Depends(get_audit_service),
    correlation_id: str = Depends(get_correlation_id),
) -> StrictSearchResponse:
    """Execute strict authorization-first dense, lexical, hybrid RRF, or reranked search.

    Never exposes raw embedding vectors, never admits unauthorized candidates into scoring,
    fusion, or cross-encoder inference, and fails closed on unavailable required subsystems.
    """
    try:
        res = hybrid_service.search(
            subject,
            payload.query,
            mode=payload.mode,
            top_k=payload.top_k,
            dense_candidates=payload.dense_candidates,
            lexical_candidates=payload.lexical_candidates,
            fused_candidates=payload.fused_candidates,
            min_similarity=payload.min_similarity,
            correlation_id=correlation_id,
            verify_plan=payload.verify_query_plan,
            allow_degraded_fallback=payload.allow_degraded_fallback,
        )
    except (VectorUnavailableError, CrossEncoderUnavailableError) as exc:
        audit_service.record_event(
            tenant_id=subject.tenant_id,
            user_id=subject.user_id,
            action="search:strict",
            resource_type="vector_index" if isinstance(exc, VectorUnavailableError) else "cross_encoder",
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
        action="search:strict",
        resource_type="hybrid_index" if payload.mode in {"hybrid", "hybrid_rerank", "lexical"} else "vector_index",
        resource_id=subject.tenant_id,
        decision="allow",
        reason_code="STRICT_SEARCH_EXECUTED",
        correlation_id=correlation_id,
        details={
            "mode": payload.mode,
            "actual_mode": res.trace.actual_retrieval_mode or res.trace.retrieval_mode,
            "degraded_mode": res.trace.degraded_mode,
            "returned_count": len(res.items),
            "scored_count": res.trace.scored_candidate_count,
            "reranked_pairs": res.trace.cross_encoder_inference_pairs,
            "unauthorized_scoring_count": res.trace.unauthorized_scoring_count,
        },
    )

    used_reranker = res.trace.cross_encoder_inference_pairs > 0 or (
        res.trace.actual_retrieval_mode == "hybrid_rerank" and not res.trace.degraded_mode
    )

    return StrictSearchResponse(
        model_name=provider.model_name,
        model_revision=provider.model_revision,
        reranker_model_name=hybrid_service.reranker.model_name if used_reranker else None,
        reranker_model_revision=(
            hybrid_service.reranker.resolve_snapshot_revision() if used_reranker else None
        ),
        items=[
            SearchChunkResult(
                chunk_id=it.chunk_id,
                tenant_id=it.tenant_id,
                document_id=it.document_id,
                document_version=it.document_version,
                section_id=it.section_id,
                ordinal=it.ordinal,
                classification=it.classification,
                content=it.content,
                similarity_score=it.similarity_score,
                page_number=it.page_number,
                source_offset_start=it.source_offset_start,
                source_offset_end=it.source_offset_end,
                effective_policy_ids=list(it.effective_policy_ids),
                policy_version=it.policy_version,
                dense_rank=it.dense_rank,
                dense_score=it.dense_score,
                lexical_rank=it.lexical_rank,
                lexical_score=it.lexical_score,
                rrf_score=it.rrf_score,
                rerank_score=it.rerank_score,
            )
            for it in res.items
        ],
        security=RetrievalSecurityMetadata(
            retrieval_mode=res.trace.retrieval_mode,
            actual_retrieval_mode=res.trace.actual_retrieval_mode or res.trace.retrieval_mode,
            degraded_mode=res.trace.degraded_mode,
            returned_row_authorized=res.trace.returned_row_authorized,
            candidate_set_authorized=res.trace.candidate_set_authorized,
            similarity_computation_authorized=res.trace.similarity_computation_authorized,
            total_stored_embeddings=res.trace.total_stored_embeddings,
            authorized_candidate_count=res.trace.authorized_candidate_count,
            unauthorized_candidate_count=res.trace.unauthorized_candidate_count,
            scored_candidate_count=res.trace.scored_candidate_count,
            actual_similarity_computations=res.trace.actual_similarity_computations,
            unauthorized_scoring_count=res.trace.unauthorized_scoring_count,
            unauthorized_similarity_computations=res.trace.unauthorized_similarity_computations,
            authorized_dense_candidates=res.trace.authorized_dense_candidates,
            authorized_lexical_candidates=res.trace.authorized_lexical_candidates,
            actual_dense_similarity_invocations=res.trace.actual_dense_similarity_invocations,
            actual_lexical_scoring_invocations=res.trace.actual_lexical_scoring_invocations,
            unauthorized_dense_scoring=res.trace.unauthorized_dense_scoring,
            unauthorized_lexical_scoring=res.trace.unauthorized_lexical_scoring,
            fused_candidate_count=res.trace.fused_candidate_count,
            cross_encoder_inference_pairs=res.trace.cross_encoder_inference_pairs,
            unauthorized_reranking_pairs=res.trace.unauthorized_reranking_pairs,
            ranked_results_count=res.trace.ranked_results_count,
            returned_results_count=res.trace.returned_results_count,
            final_authorization_denials=res.trace.final_authorization_denials,
            dense_latency_ms=res.trace.dense_latency_ms,
            lexical_latency_ms=res.trace.lexical_latency_ms,
            fusion_latency_ms=res.trace.fusion_latency_ms,
            rerank_latency_ms=res.trace.rerank_latency_ms,
            total_latency_ms=res.trace.total_latency_ms,
            query_plan_verified=res.trace.query_plan_verified,
            query_plan_summary=res.trace.query_plan_summary,
            lexical_plan_verified=res.trace.lexical_plan_verified,
            lexical_plan_summary=res.trace.lexical_plan_summary,
        ),
    )
