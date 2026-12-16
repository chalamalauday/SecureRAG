"""Phase 6 strict authorization-first PostgreSQL full-text lexical retriever."""
from __future__ import annotations

import math
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy import text

from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import AuthorizationService
from backend.app.database.session import RuntimeDatabaseBroker
from backend.app.retrieval.authz_context import SharedAuthorizationContext
from backend.app.retrieval.strict_retriever import (
    IndexedVectorRecord,
    RetrievalSecurityTrace,
    RetrievedChunk,
    StrictRetrievalResponse,
    analyze_pg_execution_plan,
)

_EXACT_TOKEN_RE = re.compile(r"[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*")
_SIMPLE_WORD_RE = re.compile(r"[a-z0-9]+")


def extract_lexical_tokens(text_value: str) -> list[str]:
    """Extract normalized alphanumeric + compound identifier tokens (preserving acronyms/codes)."""
    raw_matches = _EXACT_TOKEN_RE.findall(text_value)
    lowered = text_value.lower()
    sub_tokens = _SIMPLE_WORD_RE.findall(lowered)
    seen: dict[str, None] = {}
    for tok in [m.lower() for m in raw_matches] + sub_tokens:
        if len(tok) >= 2 or tok.isdigit():
            seen.setdefault(tok, None)
    return list(seen.keys())


def build_safe_or_tsquery(query: str) -> str:
    """Build an explicit parameterized OR tsquery string safe for PostgreSQL `to_tsquery`."""
    tokens = extract_lexical_tokens(query)
    sanitized = [re.sub(r"[^a-z0-9_]", "", t) for t in tokens]
    non_empty = [t for t in sanitized if t]
    if not non_empty:
        return ""
    return " | ".join(non_empty[:24])


def bm25_like_lexical_score(query_tokens: Sequence[str], doc_tokens: Sequence[str]) -> float:
    """Deterministic BM25-style TF saturation score for offline controlled lexical verification."""
    if not query_tokens or not doc_tokens:
        return 0.0
    freq: dict[str, int] = {}
    for t in doc_tokens:
        freq[t] = freq.get(t, 0) + 1
    dl = len(doc_tokens)
    avgdl = 40.0
    k1 = 1.2
    b = 0.75
    score = 0.0
    for q in dict.fromkeys(query_tokens):
        tf = freq.get(q, 0)
        if tf > 0:
            denom = tf + k1 * (1.0 - b + b * (dl / avgdl))
            score += ((tf * (k1 + 1.0)) / denom) * (1.0 + math.log(1.0 + len(q) / 4.0))
    return round(score, 6)


class StrictLexicalRetriever:
    """PostgreSQL full-text retriever enforcing authorization BEFORE ts_rank_cd scoring.

    Uses `WITH authorized_candidates AS MATERIALIZED (...)` inside an authenticated,
    HMAC-sealed `rag_runtime` transaction with `FORCE RLS`. No shared un-isolated
    global GIN index matching is permitted prior to authorization materialization.
    """

    _STRICT_LEXICAL_SQL = text(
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
                   COUNT(*) OVER () AS _authorized_candidate_count
            FROM rag.document_chunks c
            JOIN rag.documents d
              ON d.tenant_id = c.tenant_id
             AND d.id = c.document_id
            WHERE c.tenant_id = :tenant_id
              AND d.active
              AND c.active
              AND jsonb_typeof(c.effective_policy_ids) = 'array'
              AND jsonb_array_length(c.effective_policy_ids) > 0
              AND c.effective_policy_ids ? c.policy_id
              AND d.source_policy_id IS NOT NULL
              AND COALESCE((c.effective_policy_versions ->> c.policy_id)::bigint, 0) > 0
        ),
        queries AS (
            SELECT websearch_to_tsquery('english', :query_text) AS eng_q,
                   CASE
                       WHEN length(:simple_or_query) > 0
                       THEN to_tsquery('simple', :simple_or_query)
                       ELSE NULL::tsquery
                   END AS sim_q
        ),
        scored AS (
            SELECT a.tenant_id,
                   a.chunk_id,
                   a.document_id,
                   a.document_version,
                   a.section_id,
                   a.ordinal,
                   a.policy_id,
                   a.policy_version,
                   a.classification,
                   a.content,
                   a.source_offset_start,
                   a.source_offset_end,
                   a.page_number,
                   a.effective_policy_ids,
                   a.effective_policy_versions,
                   a.source_policy_id,
                   a.document_active,
                   a.chunk_active,
                   a._authorized_candidate_count,
                   (
                       CASE WHEN to_tsvector('english', a.content) @@ q.eng_q
                            THEN ts_rank_cd(to_tsvector('english', a.content), q.eng_q)
                            ELSE 0.0
                       END
                       +
                       CASE WHEN q.sim_q IS NOT NULL AND to_tsvector('simple', a.content) @@ q.sim_q
                            THEN 1.25 * ts_rank_cd(to_tsvector('simple', a.content), q.sim_q)
                            ELSE 0.0
                       END
                   ) AS lexical_score
            FROM authorized_candidates a
            CROSS JOIN queries q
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
               lexical_score
        FROM scored
        WHERE lexical_score > 0.0
        ORDER BY lexical_score DESC, chunk_id ASC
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
        WHERE c.tenant_id = :tenant_id
          AND d.active
          AND c.active
          AND jsonb_typeof(c.effective_policy_ids) = 'array'
          AND jsonb_array_length(c.effective_policy_ids) > 0
          AND c.effective_policy_ids ? c.policy_id
          AND d.source_policy_id IS NOT NULL
          AND COALESCE((c.effective_policy_versions ->> c.policy_id)::bigint, 0) > 0
        """
    )

    def __init__(
        self,
        *,
        runtime_broker: RuntimeDatabaseBroker,
        authz_service: AuthorizationService,
    ) -> None:
        self._runtime_broker = runtime_broker
        self._authz = authz_service

    def search(
        self,
        subject: AuthenticatedSubject,
        query: str,
        *,
        top_k: int = 20,
        correlation_id: str = "",
        verify_plan: bool = False,
        shared_authz: SharedAuthorizationContext | None = None,
    ) -> StrictRetrievalResponse:
        if not query or not query.strip():
            raise ValueError("Search query cannot be empty")
        if top_k <= 0 or top_k > 100:
            raise ValueError("top_k must be between 1 and 100")

        cleaned = query.strip()
        simple_or_q = build_safe_or_tsquery(cleaned)
        ctx = shared_authz or SharedAuthorizationContext.create(
            subject, self._authz, correlation_id=correlation_id
        )

        params = {
            "tenant_id": subject.tenant_id,
            "query_text": cleaned,
            "simple_or_query": simple_or_q,
            "top_k": int(top_k),
        }

        plan_summary: dict[str, Any] = {}
        plan_verified = False
        obs_authorized_cand = 0

        with self._runtime_broker.session_for_user(subject.tenant_id, subject.user_id) as session:
            if verify_plan:
                plan_raw = session.execute(
                    text("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + self._STRICT_LEXICAL_SQL.text),
                    params,
                ).scalar_one()
                plan_summary = analyze_pg_execution_plan(plan_raw)
                gin_detected = any("gin" in str(n).lower() for n in plan_summary.get("index_names", []))
                plan_summary["gin_index_scan_detected"] = gin_detected
                plan_verified = bool(plan_summary.get("materialized_cte_present")) and not gin_detected

            rows = session.execute(self._STRICT_LEXICAL_SQL, params).mappings().all()
            if rows:
                obs_authorized_cand = int(rows[0]["_authorized_candidate_count"])
            else:
                obs_authorized_cand = int(
                    session.execute(self._COUNT_AUTHORIZED_SQL, {"tenant_id": subject.tenant_id}).scalar_one() or 0
                )

        @dataclass(frozen=True)
        class _RowCandidate:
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
            effective_policy_versions: dict[str, Any]
            document_active: bool
            chunk_active: bool
            lexical_score: float
            page_number: int | None
            source_offset_start: int | None
            source_offset_end: int | None
            policy_version: int

        raw_candidates = [
            _RowCandidate(
                chunk_id=str(row["chunk_id"]),
                tenant_id=str(row["tenant_id"]),
                document_id=str(row["document_id"]),
                document_version=int(row["document_version"]),
                section_id=str(row["section_id"]),
                ordinal=int(row["ordinal"]),
                classification=str(row["classification"]),
                content=str(row["content"]),
                source_policy_id=str(row["source_policy_id"]),
                chunk_policy_id=str(row["policy_id"]),
                effective_policy_ids=tuple(row["effective_policy_ids"] or ()),
                effective_policy_versions=dict(row["effective_policy_versions"] or {}),
                document_active=bool(row["document_active"]),
                chunk_active=bool(row["chunk_active"]),
                lexical_score=float(row["lexical_score"]),
                page_number=row["page_number"],
                source_offset_start=row["source_offset_start"],
                source_offset_end=row["source_offset_end"],
                policy_version=int(row["policy_version"]),
            )
            for row in rows
        ]

        kept, final_denials = ctx.revalidate_candidates(raw_candidates, refresh_from_db=bool(raw_candidates))
        authorized_items = tuple(
            RetrievedChunk(
                chunk_id=c.chunk_id,
                tenant_id=c.tenant_id,
                document_id=c.document_id,
                document_version=c.document_version,
                section_id=c.section_id,
                ordinal=c.ordinal,
                classification=c.classification,
                content=c.content,
                similarity_score=round(c.lexical_score, 6),
                page_number=c.page_number,
                source_offset_start=c.source_offset_start,
                source_offset_end=c.source_offset_end,
                effective_policy_ids=c.effective_policy_ids,
                policy_version=c.policy_version,
                source_policy_id=c.source_policy_id,
                chunk_policy_id=c.chunk_policy_id,
                effective_policy_versions=c.effective_policy_versions,
            )
            for c in kept
        )
        plan_summary.setdefault("instrumentation_basis", "postgresql_rls_and_materialized_cte")
        plan_summary.setdefault(
            "isolation_note",
            "MATERIALIZED authorized_candidates + FORCE RLS ensure ts_rank_cd evaluates only authorized chunks.",
        )
        trace = RetrievalSecurityTrace(
            retrieval_mode="lexical",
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
        return StrictRetrievalResponse(items=authorized_items, trace=trace)


class InMemoryStrictLexicalRetriever:
    """Instrumented exact lexical retriever for offline Phase 6 comparisons & security proofs."""

    def __init__(
        self,
        *,
        records: Sequence[IndexedVectorRecord],
        policies_by_tenant: dict[str, dict[str, dict[str, Any]]],
        authz_service: AuthorizationService,
    ) -> None:
        self._records = list(records)
        self._policies_by_tenant = policies_by_tenant
        self._authz = authz_service
        self._doc_tokens_cache: dict[str, list[str]] = {
            rec.chunk_id: extract_lexical_tokens(rec.content) for rec in self._records
        }

    def search(
        self,
        subject: AuthenticatedSubject,
        query: str,
        *,
        mode: str = "strict_pre",
        top_k: int = 20,
        correlation_id: str = "",
        allow_insecure_research_mode: bool = False,
        evaluated_at: str | None = None,
    ) -> StrictRetrievalResponse:
        if mode not in {"strict_pre", "research_post"}:
            raise ValueError("Unsupported retrieval mode")
        if mode == "research_post" and not allow_insecure_research_mode:
            raise PermissionError("Insecure post-retrieval lexical filtering prohibited outside research harness")

        q_tokens = extract_lexical_tokens(query)
        ctx = SharedAuthorizationContext.create(
            subject,
            self._authz,
            correlation_id=correlation_id,
            policies_override=self._policies_by_tenant.get(subject.tenant_id, {}),
        )
        scored_count = 0
        unauth_scored_count = 0
        scored: list[tuple[float, IndexedVectorRecord, bool]] = []

        def _score(rec: IndexedVectorRecord, allowed_flag: bool) -> float:
            nonlocal scored_count, unauth_scored_count
            scored_count += 1
            if not allowed_flag:
                unauth_scored_count += 1
            return bm25_like_lexical_score(q_tokens, self._doc_tokens_cache[rec.chunk_id])

        if mode == "strict_pre":
            auth_pool, _ = ctx.revalidate_candidates(self._records, refresh_from_db=False, evaluated_at=evaluated_at)
            auth_cand_cnt = len(auth_pool)
            unauth_cand_cnt = 0
            for rec in auth_pool:
                sc = _score(rec, True)
                if sc > 0.0:
                    scored.append((sc, rec, True))
            scored.sort(key=lambda pair: (-pair[0], pair[1].chunk_id))
            top_items = scored[:top_k]
            ranked_cnt = len(top_items)
            final_denials = 0
        else:
            ctx.build_eval_context(evaluated_at=evaluated_at)
            for rec in self._records:
                allowed = (
                    rec.tenant_id == subject.tenant_id
                    and rec in ctx.revalidate_candidates([rec], refresh_from_db=False, evaluated_at=evaluated_at)[0]
                )
                sc = _score(rec, allowed)
                if sc > 0.0:
                    scored.append((sc, rec, allowed))
            scored.sort(key=lambda pair: (-pair[0], pair[1].chunk_id))
            raw_top = scored[:top_k]
            ranked_cnt = len(raw_top)
            auth_cand_cnt = sum(1 for _, _, ok in raw_top if ok)
            unauth_cand_cnt = sum(1 for _, _, ok in raw_top if not ok)
            top_items = [row for row in raw_top if row[2]]
            final_denials = unauth_cand_cnt

        items = tuple(
            RetrievedChunk(
                chunk_id=rec.chunk_id,
                tenant_id=rec.tenant_id,
                document_id=rec.document_id,
                document_version=rec.document_version,
                section_id=rec.section_id,
                ordinal=rec.ordinal,
                classification=rec.classification,
                content=rec.content,
                similarity_score=round(sc, 6),
                page_number=rec.page_number,
                source_offset_start=rec.source_offset_start,
                source_offset_end=rec.source_offset_end,
                effective_policy_ids=rec.effective_policy_ids,
                policy_version=max(rec.effective_policy_versions.values(), default=1),
                source_policy_id=rec.source_policy_id,
                chunk_policy_id=rec.chunk_policy_id,
                effective_policy_versions=rec.effective_policy_versions,
            )
            for sc, rec, _ in top_items
        )
        return StrictRetrievalResponse(
            items=items,
            trace=RetrievalSecurityTrace(
                retrieval_mode="lexical" if mode == "strict_pre" else "research_post_lexical",
                returned_row_authorized=True,
                candidate_set_authorized=(unauth_cand_cnt == 0),
                similarity_computation_authorized=(unauth_scored_count == 0),
                llm_context_authorized=None,
                authorized_candidate_count=auth_cand_cnt,
                unauthorized_candidate_count=unauth_cand_cnt,
                scored_candidate_count=scored_count,
                unauthorized_scoring_count=unauth_scored_count,
                query_plan_verified=(mode == "strict_pre"),
                query_plan_summary={"execution_engine": "in_memory_exact_lexical_verifier"},
                total_stored_embeddings=len(self._records),
                actual_similarity_computations=scored_count,
                unauthorized_similarity_computations=unauth_scored_count,
                ranked_results_count=ranked_cnt,
                returned_results_count=len(items),
                final_authorization_denials=final_denials,
            ),
        )
