"""Phase 6 secure hybrid retrieval orchestrator (dense + lexical + RRF + cross-encoder + revalidation)."""
from __future__ import annotations

import logging
from time import perf_counter
from typing import Any

from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import AuthorizationService
from backend.app.core.exceptions import VectorUnavailableError
from backend.app.retrieval.authz_context import SharedAuthorizationContext
from backend.app.retrieval.fusion import FusedCandidate, ReciprocalRankFusion
from backend.app.retrieval.reranker import CrossEncoderReranker, CrossEncoderUnavailableError
from backend.app.retrieval.strict_retriever import (
    RetrievalSecurityTrace,
    RetrievedChunk,
    StrictRetrievalResponse,
)

logger = logging.getLogger("securerag.retrieval.hybrid")

VALID_SEARCH_MODES = frozenset({"dense", "strict_pre", "lexical", "hybrid", "hybrid_rerank"})


def _annotate_fused_chunk(fc: FusedCandidate, *, rerank_score: float | None = None) -> RetrievedChunk:
    ch = fc.chunk
    return RetrievedChunk(
        chunk_id=ch.chunk_id,
        tenant_id=ch.tenant_id,
        document_id=ch.document_id,
        document_version=ch.document_version,
        section_id=ch.section_id,
        ordinal=ch.ordinal,
        classification=ch.classification,
        content=ch.content,
        similarity_score=round(rerank_score if rerank_score is not None else fc.rrf_score, 6),
        page_number=ch.page_number,
        source_offset_start=ch.source_offset_start,
        source_offset_end=ch.source_offset_end,
        effective_policy_ids=ch.effective_policy_ids,
        policy_version=ch.policy_version,
        source_policy_id=ch.source_policy_id,
        chunk_policy_id=ch.chunk_policy_id,
        effective_policy_versions=ch.effective_policy_versions,
        document_active=ch.document_active,
        chunk_active=ch.chunk_active,
        dense_rank=fc.dense_rank,
        dense_score=fc.dense_score,
        lexical_rank=fc.lexical_rank,
        lexical_score=fc.lexical_score,
        rrf_score=fc.rrf_score,
        rerank_score=rerank_score,
    )


class HybridRetrievalService:
    """Orchestrates authorized dense, lexical, RRF fusion, and local cross-encoder reranking."""

    def __init__(
        self,
        *,
        dense_retriever: Any,
        lexical_retriever: Any,
        authz_service: AuthorizationService,
        fusion: ReciprocalRankFusion | None = None,
        reranker: CrossEncoderReranker | None = None,
    ) -> None:
        self._dense = dense_retriever
        self._lexical = lexical_retriever
        self._authz = authz_service
        self._fusion = fusion or ReciprocalRankFusion(k=60)
        self._reranker = reranker or CrossEncoderReranker()

    @property
    def reranker(self) -> CrossEncoderReranker:
        return self._reranker

    def search(
        self,
        subject: AuthenticatedSubject,
        query: str,
        *,
        mode: str = "hybrid_rerank",
        top_k: int = 5,
        dense_candidates: int = 20,
        lexical_candidates: int = 20,
        fused_candidates: int = 20,
        min_similarity: float = 0.0,
        correlation_id: str = "",
        verify_plan: bool = False,
        allow_degraded_fallback: bool = False,
        policies_override: dict[str, dict[str, Any]] | None = None,
        evaluated_at: str | None = None,
        precomputed_query_vector: list[float] | None = None,
    ) -> StrictRetrievalResponse:
        if mode not in VALID_SEARCH_MODES:
            raise ValueError(f"Unsupported retrieval mode '{mode}'")
        if not query or not query.strip():
            raise ValueError("Search query cannot be empty")
        if top_k <= 0 or top_k > 50:
            raise ValueError("top_k must be between 1 and 50")

        t_total0 = perf_counter()
        normalized_mode = "dense" if mode == "strict_pre" else mode
        shared_ctx = SharedAuthorizationContext.create(
            subject,
            self._authz,
            correlation_id=correlation_id,
            policies_override=policies_override,
        )
        refresh_live = policies_override is None

        if normalized_mode == "dense":
            t_d0 = perf_counter()
            dense_kwargs: dict[str, Any] = {
                "top_k": top_k,
                "min_similarity": min_similarity,
                "correlation_id": correlation_id,
            }
            if precomputed_query_vector is not None:
                dense_kwargs["query_vector"] = precomputed_query_vector
            if evaluated_at is not None:
                dense_kwargs["evaluated_at"] = evaluated_at
            if hasattr(self._dense, "_STRICT_SQL"):
                dense_kwargs["verify_plan"] = verify_plan
                dense_kwargs["shared_authz"] = shared_ctx
            res = self._dense.search(subject, query, **dense_kwargs)
            dense_ms = round((perf_counter() - t_d0) * 1000.0, 3)
            total_ms = round((perf_counter() - t_total0) * 1000.0, 3)
            tr = res.trace
            return StrictRetrievalResponse(
                items=res.items,
                trace=RetrievalSecurityTrace(
                    retrieval_mode=mode,
                    returned_row_authorized=tr.returned_row_authorized,
                    candidate_set_authorized=tr.candidate_set_authorized,
                    similarity_computation_authorized=tr.similarity_computation_authorized,
                    llm_context_authorized=tr.llm_context_authorized,
                    authorized_candidate_count=tr.authorized_candidate_count,
                    unauthorized_candidate_count=tr.unauthorized_candidate_count,
                    scored_candidate_count=tr.scored_candidate_count,
                    unauthorized_scoring_count=tr.unauthorized_scoring_count,
                    query_plan_verified=tr.query_plan_verified,
                    query_plan_summary=tr.query_plan_summary,
                    total_stored_embeddings=tr.total_stored_embeddings,
                    actual_similarity_computations=tr.actual_similarity_computations,
                    unauthorized_similarity_computations=tr.unauthorized_similarity_computations,
                    ranked_results_count=tr.ranked_results_count,
                    returned_results_count=tr.returned_results_count,
                    final_authorization_denials=tr.final_authorization_denials,
                    actual_retrieval_mode="dense",
                    degraded_mode=False,
                    authorized_dense_candidates=tr.authorized_candidate_count,
                    actual_dense_similarity_invocations=tr.actual_similarity_computations,
                    unauthorized_dense_scoring=tr.unauthorized_similarity_computations,
                    dense_latency_ms=dense_ms,
                    total_latency_ms=total_ms,
                ),
            )

        if normalized_mode == "lexical":
            t_l0 = perf_counter()
            lex_kwargs: dict[str, Any] = {"top_k": top_k, "correlation_id": correlation_id}
            if evaluated_at is not None:
                lex_kwargs["evaluated_at"] = evaluated_at
            if hasattr(self._lexical, "_STRICT_LEXICAL_SQL"):
                lex_kwargs["verify_plan"] = verify_plan
                lex_kwargs["shared_authz"] = shared_ctx
            res = self._lexical.search(subject, query, **lex_kwargs)
            lex_ms = round((perf_counter() - t_l0) * 1000.0, 3)
            total_ms = round((perf_counter() - t_total0) * 1000.0, 3)
            tr = res.trace
            return StrictRetrievalResponse(
                items=res.items,
                trace=RetrievalSecurityTrace(
                    retrieval_mode="lexical",
                    returned_row_authorized=tr.returned_row_authorized,
                    candidate_set_authorized=tr.candidate_set_authorized,
                    similarity_computation_authorized=tr.similarity_computation_authorized,
                    llm_context_authorized=None,
                    authorized_candidate_count=tr.authorized_candidate_count,
                    unauthorized_candidate_count=tr.unauthorized_candidate_count,
                    scored_candidate_count=tr.scored_candidate_count,
                    unauthorized_scoring_count=tr.unauthorized_scoring_count,
                    query_plan_verified=tr.query_plan_verified,
                    query_plan_summary=tr.query_plan_summary,
                    total_stored_embeddings=tr.total_stored_embeddings,
                    actual_similarity_computations=tr.actual_similarity_computations,
                    unauthorized_similarity_computations=tr.unauthorized_similarity_computations,
                    ranked_results_count=tr.ranked_results_count,
                    returned_results_count=tr.returned_results_count,
                    final_authorization_denials=tr.final_authorization_denials,
                    actual_retrieval_mode="lexical",
                    degraded_mode=False,
                    authorized_lexical_candidates=tr.authorized_candidate_count,
                    actual_lexical_scoring_invocations=tr.actual_similarity_computations,
                    unauthorized_lexical_scoring=tr.unauthorized_scoring_count,
                    lexical_latency_ms=lex_ms,
                    total_latency_ms=total_ms,
                    lexical_plan_verified=tr.query_plan_verified,
                    lexical_plan_summary=tr.query_plan_summary,
                ),
            )

        # Stage 1 & 2: Strict Dense + Strict Lexical branches sharing trusted context
        degraded_mode = False
        actual_mode = normalized_mode

        t_d0 = perf_counter()
        dense_res: StrictRetrievalResponse | None = None
        try:
            d_kwargs: dict[str, Any] = {
                "top_k": dense_candidates,
                "min_similarity": min_similarity,
                "correlation_id": correlation_id,
            }
            if precomputed_query_vector is not None:
                d_kwargs["query_vector"] = precomputed_query_vector
            if evaluated_at is not None:
                d_kwargs["evaluated_at"] = evaluated_at
            if hasattr(self._dense, "_STRICT_SQL"):
                d_kwargs["verify_plan"] = verify_plan
                d_kwargs["shared_authz"] = shared_ctx
            dense_res = self._dense.search(subject, query, **d_kwargs)
        except VectorUnavailableError:
            if not allow_degraded_fallback:
                raise
            degraded_mode = True
            actual_mode = "lexical"
            logger.warning("Dense retrieval unavailable; degrading cleanly to authorized lexical-only")
        dense_ms = round((perf_counter() - t_d0) * 1000.0, 3)

        t_l0 = perf_counter()
        l_kwargs: dict[str, Any] = {
            "top_k": lexical_candidates,
            "correlation_id": correlation_id,
        }
        if evaluated_at is not None:
            l_kwargs["evaluated_at"] = evaluated_at
        if hasattr(self._lexical, "_STRICT_LEXICAL_SQL"):
            l_kwargs["verify_plan"] = verify_plan
            l_kwargs["shared_authz"] = shared_ctx
        lexical_res = self._lexical.search(subject, query, **l_kwargs)
        lex_ms = round((perf_counter() - t_l0) * 1000.0, 3)

        # Stage 3: Revalidate branch results under refreshed shared authorization snapshot BEFORE fusion
        t_f0 = perf_counter()
        dense_kept, denials_d = shared_ctx.revalidate_candidates(
            dense_res.items if dense_res is not None else (),
            refresh_from_db=refresh_live,
            evaluated_at=evaluated_at,
        )
        lex_kept, denials_l = shared_ctx.revalidate_candidates(
            lexical_res.items,
            refresh_from_db=False,
            evaluated_at=evaluated_at,
        )

        fused_list = self._fusion.fuse(
            {"dense": dense_kept, "lexical": lex_kept},
            expected_tenant_id=subject.tenant_id,
            max_candidates=fused_candidates,
        )
        # Revalidate fused candidates prior to cross-encoder or release
        fused_chunks_kept, denials_f = shared_ctx.revalidate_candidates(
            [fc.chunk for fc in fused_list],
            refresh_from_db=refresh_live,
            evaluated_at=evaluated_at,
        )
        kept_ids = {c.chunk_id for c in fused_chunks_kept}
        authorized_fused = [fc for fc in fused_list if fc.chunk.chunk_id in kept_ids]
        fusion_ms = round((perf_counter() - t_f0) * 1000.0, 3)

        # Stage 4: Optional local CPU CrossEncoderReranker
        rerank_ms = 0.0
        rerank_pairs = 0
        unauth_rerank_pairs = 0
        final_denials = (
            (dense_res.trace.final_authorization_denials if dense_res else 0)
            + lexical_res.trace.final_authorization_denials
            + denials_d
            + denials_l
            + denials_f
        )

        final_chunks: list[RetrievedChunk] = []
        if normalized_mode == "hybrid_rerank" and not degraded_mode and authorized_fused:
            t_r0 = perf_counter()
            try:
                rerank_pairs = len(authorized_fused)
                reranked = self._reranker.rerank(query, authorized_fused, top_k=len(authorized_fused))
                candidate_items = [
                    _annotate_fused_chunk(rc.fused, rerank_score=rc.rerank_logit) for rc in reranked
                ]
            except CrossEncoderUnavailableError:
                if not allow_degraded_fallback:
                    raise
                degraded_mode = True
                actual_mode = "hybrid"
                rerank_pairs = 0
                logger.warning("Cross-encoder unavailable; degrading cleanly to authorized RRF ranking")
                candidate_items = [_annotate_fused_chunk(fc) for fc in authorized_fused]
            rerank_ms = round((perf_counter() - t_r0) * 1000.0, 3)
        else:
            candidate_items = [_annotate_fused_chunk(fc) for fc in authorized_fused]

        # Stage 5: Final post-rerank authorization revalidation prior to release
        released, denials_final = shared_ctx.revalidate_candidates(
            candidate_items,
            refresh_from_db=refresh_live,
            evaluated_at=evaluated_at,
        )
        final_denials += denials_final
        final_chunks = list(released[:top_k])

        d_trace = dense_res.trace if dense_res is not None else None
        l_trace = lexical_res.trace
        auth_cand_total = max(
            d_trace.authorized_candidate_count if d_trace else 0,
            l_trace.authorized_candidate_count,
        )
        total_ms = round((perf_counter() - t_total0) * 1000.0, 3)
        unauth_dense = d_trace.unauthorized_similarity_computations if d_trace else None
        unauth_lex = l_trace.unauthorized_similarity_computations

        return StrictRetrievalResponse(
            items=tuple(final_chunks),
            trace=RetrievalSecurityTrace(
                retrieval_mode=mode,
                returned_row_authorized=True,
                candidate_set_authorized=(
                    (d_trace.candidate_set_authorized if d_trace else True) and l_trace.candidate_set_authorized
                ),
                similarity_computation_authorized=(
                    (d_trace.similarity_computation_authorized if d_trace else True)
                    and l_trace.similarity_computation_authorized
                ),
                llm_context_authorized=None,
                authorized_candidate_count=auth_cand_total,
                unauthorized_candidate_count=(
                    ((d_trace.unauthorized_candidate_count or 0) if d_trace is not None else 0)
                    + (l_trace.unauthorized_candidate_count or 0)
                    if (d_trace is None or d_trace.unauthorized_candidate_count is not None)
                    and l_trace.unauthorized_candidate_count is not None
                    else None
                ),
                scored_candidate_count=(
                    (d_trace.actual_similarity_computations if d_trace else 0)
                    + l_trace.actual_similarity_computations
                ),
                unauthorized_scoring_count=(
                    (unauth_dense or 0) + (unauth_lex or 0)
                    if (d_trace is None or unauth_dense is not None) and unauth_lex is not None
                    else None
                ),
                query_plan_verified=(
                    (d_trace.query_plan_verified if d_trace else True) and l_trace.query_plan_verified
                ),
                query_plan_summary=(d_trace.query_plan_summary if d_trace else {}),
                total_stored_embeddings=l_trace.total_stored_embeddings,
                actual_similarity_computations=(
                    (d_trace.actual_similarity_computations if d_trace else 0)
                    + l_trace.actual_similarity_computations
                ),
                unauthorized_similarity_computations=(
                    (unauth_dense or 0) + (unauth_lex or 0)
                    if (d_trace is None or unauth_dense is not None) and unauth_lex is not None
                    else None
                ),
                ranked_results_count=len(candidate_items),
                returned_results_count=len(final_chunks),
                final_authorization_denials=final_denials,
                actual_retrieval_mode=actual_mode,
                degraded_mode=degraded_mode,
                authorized_dense_candidates=(d_trace.authorized_candidate_count if d_trace else 0),
                authorized_lexical_candidates=l_trace.authorized_candidate_count,
                actual_dense_similarity_invocations=(d_trace.actual_similarity_computations if d_trace else 0),
                actual_lexical_scoring_invocations=l_trace.actual_similarity_computations,
                unauthorized_dense_scoring=unauth_dense,
                unauthorized_lexical_scoring=unauth_lex,
                fused_candidate_count=len(authorized_fused),
                cross_encoder_inference_pairs=rerank_pairs,
                unauthorized_reranking_pairs=unauth_rerank_pairs,
                dense_latency_ms=dense_ms,
                lexical_latency_ms=lex_ms,
                fusion_latency_ms=fusion_ms,
                rerank_latency_ms=rerank_ms,
                total_latency_ms=total_ms,
                lexical_plan_verified=l_trace.query_plan_verified,
                lexical_plan_summary=l_trace.query_plan_summary,
            ),
        )
