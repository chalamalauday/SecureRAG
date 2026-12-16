"""Permission-aware context construction with DB state verification and token budgeting (§8, §9, §10)."""
from __future__ import annotations

import hashlib
from collections.abc import Callable, Sequence
from typing import Any

from sqlalchemy import text

from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import AuthorizationService, ResourceContext
from backend.app.database.session import RuntimeDatabaseBroker
from backend.app.generation.models import ContextBuildResult, TrustedContextSource
from backend.app.llm.provider import estimate_token_count
from backend.app.retrieval.authz_context import SharedAuthorizationContext
from backend.app.retrieval.strict_retriever import RetrievedChunk


class PermissionAwareContextBuilder:
    """Constructs trusted, budget-bounded LLM evidence contexts exclusively from authorized chunks.

    - Refreshes authoritative tenant policies from PostgreSQL prior to inclusion.
    - When `runtime_broker` is configured, re-fetches live `rag.document_chunks` & `rag.documents`
      under `rag_runtime` `FORCE RLS` verifying `active`, `current_version`, `content_sha256`,
      `source_policy_id`, non-empty `effective_policy_ids`, and provenance (`source_span_ids`,
      `security_region_id`) directly from trusted PostgreSQL rows.
    - Never trusts caller-provided text/hashes/citations and never truncates chunks mid-sentence.
    """

    _VERIFY_CHUNK_SQL = text(
        """
        SELECT c.tenant_id,
               c.id AS chunk_id,
               c.document_id,
               c.document_version,
               c.section_id,
               c.policy_id,
               c.classification,
               c.content,
               c.content_sha256,
               c.source_span_ids,
               c.effective_policy_ids,
               c.effective_policy_versions,
               c.security_region_id,
               c.page_number,
               c.source_offset_start,
               c.source_offset_end,
               d.source_policy_id,
               d.current_version AS doc_current_version,
               d.active AS document_active,
               c.active AS chunk_active
        FROM rag.document_chunks c
        JOIN rag.documents d
          ON d.tenant_id = c.tenant_id
         AND d.id = c.document_id
        WHERE c.tenant_id = :tenant_id
          AND c.id = ANY(:chunk_ids)
          AND d.active
          AND c.active
          AND c.document_version = d.current_version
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
        authz_service: AuthorizationService,
        runtime_broker: RuntimeDatabaseBroker | None = None,
        token_counter: Callable[[str], int] | None = None,
        max_context_tokens: int = 4096,
        reserved_output_tokens: int = 384,
        system_overhead_tokens: int = 320,
        per_source_wrapper_tokens: int = 24,
    ) -> None:
        self._authz = authz_service
        self._runtime_broker = runtime_broker
        self._count_tokens = token_counter or estimate_token_count
        self.max_context_tokens = max_context_tokens
        self.reserved_output_tokens = reserved_output_tokens
        self.system_overhead_tokens = system_overhead_tokens
        self.per_source_wrapper_tokens = per_source_wrapper_tokens

    def _refetch_live_rows(
        self, subject: AuthenticatedSubject, chunk_ids: list[str]
    ) -> dict[str, dict[str, Any]]:
        if self._runtime_broker is None or not chunk_ids:
            return {}
        with self._runtime_broker.session_for_user(subject.tenant_id, subject.user_id) as session:
            rows = (
                session.execute(
                    self._VERIFY_CHUNK_SQL,
                    {"tenant_id": subject.tenant_id, "chunk_ids": chunk_ids},
                )
                .mappings()
                .all()
            )
        return {str(r["chunk_id"]): dict(r) for r in rows}

    def build_context(
        self,
        subject: AuthenticatedSubject,
        query: str,
        candidates: Sequence[RetrievedChunk],
        *,
        shared_authz: SharedAuthorizationContext | None = None,
        policies_override: dict[str, dict[str, Any]] | None = None,
        evaluated_at: str | None = None,
        verify_live_db: bool = True,
        max_sources: int = 5,
    ) -> ContextBuildResult:
        ctx = shared_authz or SharedAuthorizationContext.create(
            subject,
            self._authz,
            policies_override=policies_override,
        )
        if not subject or not subject.active:
            return ContextBuildResult(
                sources=(),
                evidence_tokens_used=0,
                total_prompt_tokens_estimated=0,
                available_evidence_budget=0,
                rejected_count=len(candidates),
                budget_dropped_count=0,
                rejection_reasons=("SUBJECT_INACTIVE_OR_MISSING",),
            )

        if policies_override is None:
            ctx.refresh()
        eval_ctx = ctx.build_eval_context(evaluated_at=evaluated_at)

        q_tokens = self._count_tokens(query)
        available_budget = max(
            0,
            self.max_context_tokens
            - self.reserved_output_tokens
            - self.system_overhead_tokens
            - q_tokens,
        )

        live_rows: dict[str, dict[str, Any]] = {}
        if verify_live_db and self._runtime_broker is not None and candidates:
            same_tenant_ids = [c.chunk_id for c in candidates if c.tenant_id == subject.tenant_id]
            live_rows = self._refetch_live_rows(subject, same_tenant_ids)

        sources: list[TrustedContextSource] = []
        rejection_reasons: list[str] = []
        rejected = 0
        budget_dropped = 0
        used_tokens = 0
        seen_ids: set[str] = set()

        for rank_idx, ch in enumerate(candidates, start=1):
            if ch.chunk_id in seen_ids:
                continue
            seen_ids.add(ch.chunk_id)

            if ch.tenant_id != subject.tenant_id:
                rejected += 1
                rejection_reasons.append("CROSS_TENANT_CANDIDATE_REJECTED")
                continue

            if verify_live_db and self._runtime_broker is not None:
                row = live_rows.get(ch.chunk_id)
                if row is None:
                    rejected += 1
                    rejection_reasons.append("MISSING_STALE_OR_RLS_DENIED_IN_DB")
                    continue
                db_content = str(row["content"])
                db_hash = str(row["content_sha256"])
                computed_hash = hashlib.sha256(db_content.encode("utf-8")).hexdigest()
                if db_hash != computed_hash or int(row["document_version"]) != int(row["doc_current_version"]):
                    rejected += 1
                    rejection_reasons.append("CONTENT_HASH_OR_VERSION_MISMATCH")
                    continue
                if int(row["document_version"]) != int(ch.document_version):
                    rejected += 1
                    rejection_reasons.append("STALE_CANDIDATE_VERSION")
                    continue

                doc_id = str(row["document_id"])
                doc_ver = int(row["document_version"])
                sec_id = str(row["section_id"])
                src_pol = str(row["source_policy_id"])
                chk_pol = str(row["policy_id"])
                eff_ids = tuple(str(x) for x in (row["effective_policy_ids"] or ()))
                eff_vers = {str(k): int(v) for k, v in (row["effective_policy_versions"] or {}).items()}
                span_ids = tuple(str(x) for x in (row["source_span_ids"] or ()))
                sec_region = row["security_region_id"]
                doc_active = bool(row["document_active"])
                chk_active = bool(row["chunk_active"])
                classification = str(row["classification"])
                page_num = row["page_number"]
                off_start = row["source_offset_start"]
                off_end = row["source_offset_end"]
                content_text = db_content
                content_hash = computed_hash
            else:
                if not ch.document_active or not ch.chunk_active or not ch.effective_policy_ids or not ch.source_policy_id:
                    rejected += 1
                    rejection_reasons.append("MALFORMED_OR_INACTIVE_SOURCE")
                    continue
                doc_id = ch.document_id
                doc_ver = ch.document_version
                sec_id = ch.section_id
                src_pol = ch.source_policy_id
                chk_pol = ch.chunk_policy_id or ch.effective_policy_ids[-1]
                eff_ids = tuple(ch.effective_policy_ids)
                eff_vers = {str(k): int(v) for k, v in (ch.effective_policy_versions or {}).items()}
                span_ids = ()
                sec_region = None
                doc_active = ch.document_active
                chk_active = ch.chunk_active
                classification = ch.classification
                page_num = ch.page_number
                off_start = ch.source_offset_start
                off_end = ch.source_offset_end
                content_text = ch.content
                content_hash = hashlib.sha256(content_text.encode("utf-8")).hexdigest()

            decision = self._authz.authorize(
                subject,
                "read",
                ResourceContext(
                    resource_type="chunk",
                    resource_id=ch.chunk_id,
                    tenant_id=subject.tenant_id,
                    document_id=doc_id,
                    source_policy_id=src_pol,
                    chunk_policy_id=chk_pol,
                    effective_policy_ids=eff_ids,
                    effective_policy_versions=eff_vers,
                    document_active=doc_active,
                    chunk_active=chk_active,
                ),
                eval_ctx,
            )
            if not decision.allowed:
                rejected += 1
                rejection_reasons.append(decision.internal_reason)
                continue

            if len(sources) >= max_sources:
                budget_dropped += 1
                continue

            toks = self._count_tokens(content_text)
            needed = toks + self.per_source_wrapper_tokens
            if needed > available_budget or (used_tokens + needed) > available_budget:
                # Never truncate chunk text mid-passage; skip over-budget tail entries cleanly.
                budget_dropped += 1
                continue

            inc_order = len(sources) + 1
            citation_id = f"S{inc_order}"
            used_tokens += needed
            sources.append(
                TrustedContextSource(
                    citation_id=citation_id,
                    tenant_id=subject.tenant_id,
                    document_id=doc_id,
                    document_version=doc_ver,
                    section_id=sec_id,
                    chunk_id=ch.chunk_id,
                    source_span_ids=span_ids,
                    content_hash=content_hash,
                    effective_policy_ids=eff_ids,
                    effective_policy_versions=eff_vers,
                    source_policy_id=src_pol,
                    chunk_policy_id=chk_pol,
                    security_region_id=str(sec_region) if sec_region else None,
                    retrieval_rank=rank_idx,
                    inclusion_order=inc_order,
                    content=content_text,
                    token_count=toks,
                    classification=classification,
                    page_number=page_num,
                    source_offset_start=off_start,
                    source_offset_end=off_end,
                )
            )

        total_prompt_est = self.system_overhead_tokens + q_tokens + used_tokens
        return ContextBuildResult(
            sources=tuple(sources),
            evidence_tokens_used=used_tokens,
            total_prompt_tokens_estimated=total_prompt_est,
            available_evidence_budget=available_budget,
            rejected_count=rejected,
            budget_dropped_count=budget_dropped,
            rejection_reasons=tuple(dict.fromkeys(rejection_reasons)),
        )
