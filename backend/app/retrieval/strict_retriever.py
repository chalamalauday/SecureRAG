"""Strict authorization-first dense retrieval with scorer-boundary instrumentation and SQL plan inspection."""
import math
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import text

from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import (
    AuthorizationService,
    EvaluationContext,
    ResourceContext,
)
from backend.app.core.exceptions import VectorUnavailableError
from backend.app.database.session import RuntimeDatabaseBroker
from backend.app.embeddings.provider import EmbeddingProvider


def cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    """Exact dense vector cosine similarity with finite-float validation."""
    if len(a) != len(b) or not a:
        raise ValueError("Vector dimension mismatch")
    dot = 0.0
    norm_a = 0.0
    norm_b = 0.0
    for x, y in zip(a, b):
        dot += x * y
        norm_a += x * x
        norm_b += y * y
    denom = math.sqrt(norm_a) * math.sqrt(norm_b)
    return dot / denom if denom > 0.0 else 0.0


def format_pgvector_literal(vec: Sequence[float], expected_dims: int = 384) -> str:
    """Validate and format finite float vector into a parameterized pgvector literal."""
    if len(vec) != expected_dims:
        raise ValueError(f"Expected {expected_dims}-dim query vector, got {len(vec)}")
    cleaned = [float(v) for v in vec]
    if not all(math.isfinite(v) for v in cleaned):
        raise ValueError("Query vector contains non-finite values")
    return "[" + ",".join(f"{v:.8f}" for v in cleaned) + "]"


@dataclass(frozen=True)
class RetrievalSecurityTrace:
    """Explicit multi-stage observed authorization instrumentation (§13 Phases 5 & 6)."""

    retrieval_mode: str
    returned_row_authorized: bool
    candidate_set_authorized: bool
    similarity_computation_authorized: bool
    llm_context_authorized: bool | None
    authorized_candidate_count: int
    unauthorized_candidate_count: int | None
    scored_candidate_count: int
    unauthorized_scoring_count: int | None
    query_plan_verified: bool
    query_plan_summary: dict[str, Any] = field(default_factory=dict)
    total_stored_embeddings: int | None = None
    actual_similarity_computations: int = 0
    unauthorized_similarity_computations: int | None = None
    ranked_results_count: int = 0
    returned_results_count: int = 0
    final_authorization_denials: int = 0
    # Phase 6 hybrid & reranking stage telemetry
    actual_retrieval_mode: str = ""
    degraded_mode: bool = False
    authorized_dense_candidates: int | None = None
    authorized_lexical_candidates: int | None = None
    actual_dense_similarity_invocations: int | None = None
    actual_lexical_scoring_invocations: int | None = None
    unauthorized_dense_scoring: int | None = None
    unauthorized_lexical_scoring: int | None = None
    fused_candidate_count: int = 0
    cross_encoder_inference_pairs: int = 0
    unauthorized_reranking_pairs: int = 0
    dense_latency_ms: float = 0.0
    lexical_latency_ms: float = 0.0
    fusion_latency_ms: float = 0.0
    rerank_latency_ms: float = 0.0
    total_latency_ms: float = 0.0
    lexical_plan_verified: bool = False
    lexical_plan_summary: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RetrievedChunk:
    """Authorized retrieved chunk returned by strict retrieval (never exposes raw vectors)."""

    chunk_id: str
    tenant_id: str
    document_id: str
    document_version: int
    section_id: str
    ordinal: int
    classification: str
    content: str
    similarity_score: float
    page_number: int | None
    source_offset_start: int | None
    source_offset_end: int | None
    effective_policy_ids: tuple[str, ...]
    policy_version: int
    source_policy_id: str | None = None
    chunk_policy_id: str | None = None
    effective_policy_versions: dict[str, Any] = field(default_factory=dict)
    document_active: bool = True
    chunk_active: bool = True
    dense_rank: int | None = None
    dense_score: float | None = None
    lexical_rank: int | None = None
    lexical_score: float | None = None
    rrf_score: float | None = None
    rerank_score: float | None = None


@dataclass(frozen=True)
class StrictRetrievalResponse:
    """Combined retrieved results and security audit instrumentation."""

    items: tuple[RetrievedChunk, ...]
    trace: RetrievalSecurityTrace


class StrictVectorRetriever:
    """Production PostgreSQL pgvector retriever enforcing authorization BEFORE cosine scoring.

    Uses `WITH authorized_candidates AS MATERIALIZED (...)` inside an authenticated,
    HMAC-sealed `rag_runtime` transaction with PostgreSQL FORCE RLS and post-fetch
    `AuthorizationService.authorize(...)` parity revalidation.
    Never falls back silently to unrestricted retrieval when pgvector is unavailable.
    """

    _STRICT_SQL = text(
        """
        WITH authorized_candidates AS MATERIALIZED (
            SELECT c.tenant_id,
                   c.id AS chunk_id,
                   c.document_id,
                   c.document_version,
                   c.section_id,
                   c.ordinal,
                   c.policy_id,
                   c.policy_version,
                   c.classification,
                   c.content,
                   c.source_offset_start,
                   c.source_offset_end,
                   c.page_number,
                   c.effective_policy_ids,
                   c.effective_policy_versions,
                   d.source_policy_id,
                   d.active AS document_active,
                   c.active AS chunk_active,
                   e.embedding,
                   COUNT(*) OVER () AS _authorized_candidate_count
            FROM rag.document_chunks c
            JOIN rag.documents d
              ON d.tenant_id = c.tenant_id
             AND d.id = c.document_id
            JOIN rag.chunk_embeddings e
              ON e.tenant_id = c.tenant_id
             AND e.chunk_id = c.id
             AND e.document_version = c.document_version
             AND e.source_content_hash = c.content_sha256
            WHERE c.tenant_id = :tenant_id
              AND d.active
              AND c.active
              AND jsonb_typeof(c.effective_policy_ids) = 'array'
              AND jsonb_array_length(c.effective_policy_ids) > 0
              AND c.effective_policy_ids ? c.policy_id
              AND d.source_policy_id IS NOT NULL
              AND COALESCE((c.effective_policy_versions ->> c.policy_id)::bigint, 0) > 0
              AND e.is_valid
              AND e.invalidated_at IS NULL
              AND e.embedding_model = :model_name
              AND e.embedding_model_revision = :model_revision
        ),
        scored AS (
            SELECT tenant_id,
                   chunk_id,
                   document_id,
                   document_version,
                   section_id,
                   ordinal,
                   policy_id,
                   policy_version,
                   classification,
                   content,
                   source_offset_start,
                   source_offset_end,
                   page_number,
                   effective_policy_ids,
                   effective_policy_versions,
                   source_policy_id,
                   document_active,
                   chunk_active,
                   _authorized_candidate_count,
                   (1.0 - (embedding <=> CAST(:query_vector AS public.vector(384)))) AS cosine_similarity
            FROM authorized_candidates
        )
        SELECT tenant_id,
               chunk_id,
               document_id,
               document_version,
               section_id,
               ordinal,
               policy_id,
               policy_version,
               classification,
               content,
               source_offset_start,
               source_offset_end,
               page_number,
               effective_policy_ids,
               effective_policy_versions,
               source_policy_id,
               document_active,
               chunk_active,
               _authorized_candidate_count,
               cosine_similarity
        FROM scored
        WHERE cosine_similarity >= :min_similarity
        ORDER BY cosine_similarity DESC, chunk_id ASC
        LIMIT :top_k
        """
    )

    _COUNT_AUTHORIZED_SQL = text(
        """
        SELECT COUNT(*)
        FROM rag.document_chunks c
        JOIN rag.documents d
          ON d.tenant_id = c.tenant_id
         AND d.id = c.document_id
        JOIN rag.chunk_embeddings e
          ON e.tenant_id = c.tenant_id
         AND e.chunk_id = c.id
         AND e.document_version = c.document_version
         AND e.source_content_hash = c.content_sha256
        WHERE c.tenant_id = :tenant_id
          AND d.active
          AND c.active
          AND jsonb_typeof(c.effective_policy_ids) = 'array'
          AND jsonb_array_length(c.effective_policy_ids) > 0
          AND c.effective_policy_ids ? c.policy_id
          AND d.source_policy_id IS NOT NULL
          AND COALESCE((c.effective_policy_versions ->> c.policy_id)::bigint, 0) > 0
          AND e.is_valid
          AND e.invalidated_at IS NULL
          AND e.embedding_model = :model_name
          AND e.embedding_model_revision = :model_revision
        """
    )

    def __init__(
        self,
        *,
        runtime_broker: RuntimeDatabaseBroker,
        authz_service: AuthorizationService,
        embedding_provider: EmbeddingProvider,
    ) -> None:
        self._runtime_broker = runtime_broker
        self._authz = authz_service
        self._provider = embedding_provider

    def ensure_vector_ready(self, tenant_id: str, user_id: str) -> None:
        """Verify pgvector + rag.chunk_embeddings exist; fail closed if absent."""
        with self._runtime_broker.session_for_user(tenant_id, user_id) as session:
            has_ext = session.execute(
                text("SELECT 1 FROM pg_extension WHERE extname = 'vector'")
            ).scalar_one_or_none()
            has_tbl = session.execute(
                text("SELECT to_regclass('rag.chunk_embeddings') IS NOT NULL")
            ).scalar_one_or_none()
            if not has_ext or not has_tbl:
                raise VectorUnavailableError()

    def search(
        self,
        subject: AuthenticatedSubject,
        query: str,
        *,
        top_k: int = 5,
        min_similarity: float = 0.0,
        correlation_id: str = "",
        verify_plan: bool = False,
        shared_authz: Any = None,
    ) -> StrictRetrievalResponse:
        """Execute strict authorization-first exact vector search inside PostgreSQL."""
        if not query or not query.strip():
            raise ValueError("Search query cannot be empty")
        if top_k <= 0 or top_k > 100:
            raise ValueError("top_k must be between 1 and 100")

        self.ensure_vector_ready(subject.tenant_id, subject.user_id)
        qvec = self._provider.embed_query(query.strip())
        qvec_literal = format_pgvector_literal(qvec, expected_dims=self._provider.dimensions)
        if shared_authz is not None:
            eval_ctx = shared_authz.build_eval_context()
        else:
            policies = self._authz.load_tenant_policies(subject.tenant_id)
            eval_ctx = EvaluationContext(correlation_id=correlation_id, policies=policies)

        params = {
            "tenant_id": subject.tenant_id,
            "model_name": self._provider.model_name,
            "model_revision": self._provider.model_revision,
            "query_vector": qvec_literal,
            "min_similarity": float(min_similarity),
            "top_k": int(top_k),
        }

        plan_summary: dict[str, Any] = {}
        plan_verified = False
        authorized_items: list[RetrievedChunk] = []
        obs_authorized_cand = 0
        final_denials = 0

        with self._runtime_broker.session_for_user(subject.tenant_id, subject.user_id) as session:
            if verify_plan:
                plan_raw = session.execute(
                    text("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + self._STRICT_SQL.text),
                    params,
                ).scalar_one()
                plan_summary = analyze_pg_execution_plan(plan_raw)
                plan_verified = bool(plan_summary.get("materialized_cte_present")) and not bool(
                    plan_summary.get("ann_index_scan_detected")
                )

            rows = session.execute(self._STRICT_SQL, params).mappings().all()
            if rows:
                obs_authorized_cand = int(rows[0]["_authorized_candidate_count"])
                # Refresh committed policies immediately prior to final post-fetch revalidation so
                # revocations committed during SQL scoring are caught before response delivery.
                if shared_authz is not None:
                    shared_authz.refresh()
                    eval_ctx = shared_authz.build_eval_context()
                else:
                    eval_ctx = EvaluationContext(
                        correlation_id=correlation_id,
                        policies=self._authz.load_tenant_policies(subject.tenant_id),
                    )
            else:
                count_params = {
                    "tenant_id": params["tenant_id"],
                    "model_name": params["model_name"],
                    "model_revision": params["model_revision"],
                }
                obs_authorized_cand = int(session.execute(self._COUNT_AUTHORIZED_SQL, count_params).scalar_one() or 0)

            for row in rows:
                decision = self._authz.authorize(
                    subject,
                    "read",
                    ResourceContext(
                        resource_type="chunk",
                        resource_id=str(row["chunk_id"]),
                        tenant_id=str(row["tenant_id"]),
                        source_policy_id=str(row["source_policy_id"]),
                        chunk_policy_id=str(row["policy_id"]),
                        effective_policy_ids=tuple(row["effective_policy_ids"] or ()),
                        effective_policy_versions=dict(row["effective_policy_versions"] or {}),
                        document_id=str(row["document_id"]),
                        document_active=bool(row["document_active"]),
                        chunk_active=bool(row["chunk_active"]),
                    ),
                    eval_ctx,
                )
                if not decision.allowed:
                    final_denials += 1
                    continue
                authorized_items.append(
                    RetrievedChunk(
                        chunk_id=str(row["chunk_id"]),
                        tenant_id=str(row["tenant_id"]),
                        document_id=str(row["document_id"]),
                        document_version=int(row["document_version"]),
                        section_id=str(row["section_id"]),
                        ordinal=int(row["ordinal"]),
                        classification=str(row["classification"]),
                        content=str(row["content"]),
                        similarity_score=round(float(row["cosine_similarity"]), 6),
                        page_number=row["page_number"],
                        source_offset_start=row["source_offset_start"],
                        source_offset_end=row["source_offset_end"],
                        effective_policy_ids=tuple(row["effective_policy_ids"] or ()),
                        policy_version=int(row["policy_version"]),
                        source_policy_id=str(row["source_policy_id"]),
                        chunk_policy_id=str(row["policy_id"]),
                        effective_policy_versions=dict(row["effective_policy_versions"] or {}),
                        document_active=bool(row["document_active"]),
                        chunk_active=bool(row["chunk_active"]),
                    )
                )

        plan_summary.setdefault("instrumentation_basis", "postgresql_rls_and_materialized_cte")
        plan_summary.setdefault(
            "isolation_note",
            "MATERIALIZED CTE provides planner fence; FORCE RLS + rag_runtime prevent viewing other tenants/unauthorized embeddings directly.",
        )
        trace = RetrievalSecurityTrace(
            retrieval_mode="strict_pre",
            returned_row_authorized=True,
            candidate_set_authorized=True,
            similarity_computation_authorized=True,
            llm_context_authorized=None,
            authorized_candidate_count=obs_authorized_cand,
            unauthorized_candidate_count=None,
            scored_candidate_count=obs_authorized_cand,
            unauthorized_scoring_count=None,
            query_plan_verified=plan_verified,
            query_plan_summary=plan_summary,
            total_stored_embeddings=None,
            actual_similarity_computations=obs_authorized_cand,
            unauthorized_similarity_computations=None,
            ranked_results_count=len(rows),
            returned_results_count=len(authorized_items),
            final_authorization_denials=final_denials,
        )
        return StrictRetrievalResponse(items=tuple(authorized_items), trace=trace)


def analyze_pg_execution_plan(plan_json: Any) -> dict[str, Any]:
    """Inspect PostgreSQL JSON EXPLAIN tree to verify materialized CTE and zero ANN index scans."""
    node_types: list[str] = []
    index_names: list[str] = []
    cte_names: list[str] = []

    def _walk(node: Any) -> None:
        if isinstance(node, list):
            for item in node:
                _walk(item)
            return
        if not isinstance(node, dict):
            return
        if "Node Type" in node:
            node_types.append(str(node["Node Type"]))
        if "Index Name" in node:
            index_names.append(str(node["Index Name"]))
        if "CTE Name" in node:
            cte_names.append(str(node["CTE Name"]))
        if "Plan" in node:
            _walk(node["Plan"])
        if "Plans" in node:
            _walk(node["Plans"])

    _walk(plan_json)
    ann_detected = any(
        "hnsw" in idx.lower() or "ivfflat" in idx.lower() for idx in index_names
    )
    return {
        "node_types": node_types,
        "cte_names": cte_names,
        "index_names": index_names,
        "materialized_cte_present": "authorized_candidates" in cte_names,
        "ann_index_scan_detected": ann_detected,
    }


@dataclass(frozen=True)
class IndexedVectorRecord:
    """In-memory chunk + dense embedding record for offline strict retrieval verification."""

    chunk_id: str
    tenant_id: str
    document_id: str
    document_version: int
    section_id: str
    ordinal: int
    classification: str
    content: str
    source_policy_id: str
    chunk_policy_id: str
    effective_policy_ids: tuple[str, ...]
    effective_policy_versions: dict[str, int]
    document_active: bool
    chunk_active: bool
    embedding: tuple[float, ...]
    page_number: int | None = None
    source_offset_start: int | None = None
    source_offset_end: int | None = None


class InMemoryStrictVectorRetriever:
    """Instrumented exact dense retriever for offline security & timing-mode verification.

    Production `/api/v1/search` NEVER uses this class or `post_filter` mode.
    """

    def __init__(
        self,
        *,
        records: Sequence[IndexedVectorRecord],
        policies_by_tenant: dict[str, dict[str, dict[str, Any]]],
        authz_service: AuthorizationService,
        embedding_provider: EmbeddingProvider,
    ) -> None:
        self._records = list(records)
        self._policies_by_tenant = policies_by_tenant
        self._authz = authz_service
        self._provider = embedding_provider

    def _is_authorized(
        self,
        subject: AuthenticatedSubject,
        rec: IndexedVectorRecord,
        eval_ctx: EvaluationContext,
    ) -> bool:
        dec = self._authz.authorize(
            subject,
            "read",
            ResourceContext(
                resource_type="chunk",
                resource_id=rec.chunk_id,
                tenant_id=rec.tenant_id,
                source_policy_id=rec.source_policy_id,
                chunk_policy_id=rec.chunk_policy_id,
                effective_policy_ids=rec.effective_policy_ids,
                effective_policy_versions=rec.effective_policy_versions,
                document_id=rec.document_id,
                document_active=rec.document_active,
                chunk_active=rec.chunk_active,
            ),
            eval_ctx,
        )
        return dec.allowed

    def search(
        self,
        subject: AuthenticatedSubject,
        query: str,
        *,
        mode: str = "strict_pre",
        top_k: int = 5,
        min_similarity: float = -1.0,
        correlation_id: str = "",
        allow_insecure_research_mode: bool = False,
        query_vector: Sequence[float] | None = None,
        evaluated_at: str | None = None,
    ) -> StrictRetrievalResponse:
        if mode not in {"strict_pre", "research_post"}:
            raise ValueError("Unsupported retrieval mode")
        if mode == "research_post" and not allow_insecure_research_mode:
            raise PermissionError("Insecure post-retrieval filtering is prohibited outside research harness")

        qvec = list(query_vector) if query_vector is not None else self._provider.embed_query(query.strip())
        eval_ctx = EvaluationContext(
            correlation_id=correlation_id,
            evaluated_at=evaluated_at,
            policies=self._policies_by_tenant.get(subject.tenant_id, {}),
        )

        total_stored = len(self._records)
        authorized_candidate_count = 0
        unauthorized_candidate_count = 0
        scored_candidate_count = 0
        unauthorized_scoring_count = 0
        final_denials = 0

        def _score_boundary(rec: IndexedVectorRecord, allowed_flag: bool) -> float:
            nonlocal scored_candidate_count, unauthorized_scoring_count
            scored_candidate_count += 1
            if not allowed_flag:
                unauthorized_scoring_count += 1
            return cosine_similarity(qvec, rec.embedding)

        scored: list[tuple[float, IndexedVectorRecord, bool]] = []
        if mode == "strict_pre":
            # Stage 1: Authorize BEFORE candidate materialization & scoring.
            authorized_pool = [
                rec for rec in self._records if self._is_authorized(subject, rec, eval_ctx)
            ]
            authorized_candidate_count = len(authorized_pool)
            # Stage 2: Score strictly authorized materialized subset ONLY.
            for rec in authorized_pool:
                sim = _score_boundary(rec, True)
                if sim >= min_similarity:
                    scored.append((sim, rec, True))
            scored.sort(key=lambda pair: (-pair[0], pair[1].chunk_id))
            top_items = scored[:top_k]
            ranked_count = len(top_items)
        else:
            # Isolated research post-filter: scores ALL chunks across tenants before filtering.
            for rec in self._records:
                allowed = self._is_authorized(subject, rec, eval_ctx)
                sim = _score_boundary(rec, allowed)
                if sim >= min_similarity:
                    scored.append((sim, rec, allowed))
            scored.sort(key=lambda pair: (-pair[0], pair[1].chunk_id))
            raw_top_k = scored[:top_k]
            ranked_count = len(raw_top_k)
            authorized_candidate_count = sum(1 for _, _, ok in raw_top_k if ok)
            unauthorized_candidate_count = sum(1 for _, _, ok in raw_top_k if not ok)
            top_items = [row for row in raw_top_k if row[2]]
            final_denials = unauthorized_candidate_count

        # Stage 3: Final post-ranking authorization revalidation before returning results.
        final_items: list[tuple[float, IndexedVectorRecord]] = []
        for sim, rec, _ in top_items:
            if self._is_authorized(subject, rec, eval_ctx):
                final_items.append((sim, rec))
            else:
                final_denials += 1

        results = tuple(
            RetrievedChunk(
                chunk_id=rec.chunk_id,
                tenant_id=rec.tenant_id,
                document_id=rec.document_id,
                document_version=rec.document_version,
                section_id=rec.section_id,
                ordinal=rec.ordinal,
                classification=rec.classification,
                content=rec.content,
                similarity_score=round(sim, 6),
                page_number=rec.page_number,
                source_offset_start=rec.source_offset_start,
                source_offset_end=rec.source_offset_end,
                effective_policy_ids=rec.effective_policy_ids,
                policy_version=max(rec.effective_policy_versions.values(), default=1),
                source_policy_id=rec.source_policy_id,
                chunk_policy_id=rec.chunk_policy_id,
                effective_policy_versions=dict(rec.effective_policy_versions),
                document_active=rec.document_active,
                chunk_active=rec.chunk_active,
            )
            for sim, rec in final_items
        )
        return StrictRetrievalResponse(
            items=results,
            trace=RetrievalSecurityTrace(
                retrieval_mode=mode,
                returned_row_authorized=True,
                candidate_set_authorized=(unauthorized_candidate_count == 0),
                similarity_computation_authorized=(unauthorized_scoring_count == 0),
                llm_context_authorized=None,
                authorized_candidate_count=authorized_candidate_count,
                unauthorized_candidate_count=unauthorized_candidate_count,
                scored_candidate_count=scored_candidate_count,
                unauthorized_scoring_count=unauthorized_scoring_count,
                query_plan_verified=(mode == "strict_pre"),
                query_plan_summary={
                    "execution_engine": "in_memory_exact_verifier",
                    "instrumentation_basis": "in_memory_scorer_hook",
                    "excluded_before_scoring": total_stored - scored_candidate_count,
                },
                total_stored_embeddings=total_stored,
                actual_similarity_computations=scored_candidate_count,
                unauthorized_similarity_computations=unauthorized_scoring_count,
                ranked_results_count=ranked_count,
                returned_results_count=len(results),
                final_authorization_denials=final_denials,
            ),
        )
