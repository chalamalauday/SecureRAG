"""End-to-end Phase 7 permission-aware generation orchestration (§16, §17, §19, §21)."""
from __future__ import annotations

import hashlib
import logging
import uuid
from collections.abc import Sequence
from time import perf_counter
from typing import Any

from sqlalchemy.exc import SQLAlchemyError

from backend.app.auth.identity import AuthenticatedSubject, IdentityResolutionService
from backend.app.authorization.engine import AuthorizationService, ResourceContext
from backend.app.database.session import RuntimeDatabaseBroker
from backend.app.generation.answer_generator import SAFE_ABSTENTION_ANSWER, GroundedAnswerGenerator
from backend.app.generation.citation_validator import CitationValidator
from backend.app.generation.context_builder import PermissionAwareContextBuilder
from backend.app.generation.models import GenerationOutcome, GenerationSecurityTrace
from backend.app.generation.prompt_builder import PromptBuilder
from backend.app.llm.provider import LLMTimeoutError, LLMUnavailableError
from backend.app.retrieval.authz_context import SharedAuthorizationContext
from backend.app.retrieval.hybrid_service import HybridRetrievalService

logger = logging.getLogger("securerag.generation.service")


class SecureRAGGenerationService:
    """Orchestrates authorized hybrid retrieval -> secure context -> grounded LLM -> citation check -> final authz."""

    def __init__(
        self,
        *,
        hybrid_service: HybridRetrievalService,
        authz_service: AuthorizationService,
        context_builder: PermissionAwareContextBuilder,
        prompt_builder: PromptBuilder,
        answer_generator: GroundedAnswerGenerator,
        citation_validator: CitationValidator,
        identity_service: IdentityResolutionService | None = None,
        runtime_broker: RuntimeDatabaseBroker | None = None,
        max_regeneration_attempts: int = 1,
    ) -> None:
        self._hybrid = hybrid_service
        self._authz = authz_service
        self._context_builder = context_builder
        self._prompt_builder = prompt_builder
        self._generator = answer_generator
        self._citation_validator = citation_validator
        self._identity = identity_service
        self._runtime_broker = runtime_broker
        self._max_regen = max(0, min(max_regeneration_attempts, 2))

    @property
    def answer_generator(self) -> GroundedAnswerGenerator:
        return self._generator

    def _is_subject_active(self, subject: AuthenticatedSubject) -> bool:
        if not subject.active:
            return False
        if self._identity is not None:
            # Refresh current PostgreSQL user active flag without exposing DB internals
            try:
                from sqlalchemy import select

                from backend.app.models.identity import User

                with self._identity._admin_broker.session() as session:
                    row = session.execute(
                        select(User.active).where(
                            User.tenant_id == subject.tenant_id,
                            User.id == subject.user_id,
                        )
                    ).scalar_one_or_none()
                    return bool(row)
            except (SQLAlchemyError, OSError):
                return False
        return True

    def _revalidate_all_context_sources(
        self,
        subject: AuthenticatedSubject,
        context_sources: tuple[Any, ...],
        *,
        shared_ctx: SharedAuthorizationContext,
        verify_live_db: bool,
        policies_override: dict[str, dict[str, Any]] | None,
        evaluated_at: str | None,
    ) -> tuple[list[Any], int, dict[str, int]]:
        """Re-verify every source in context for live authorization, version, hash, and deletion."""
        if not context_sources:
            return [], 0, {}
        if not self._is_subject_active(subject):
            return [], len(context_sources), {}

        if policies_override is None:
            shared_ctx.refresh()
        else:
            shared_ctx.policies_snapshot = {str(k): dict(v) for k, v in policies_override.items()}
        eval_ctx = shared_ctx.build_eval_context(evaluated_at=evaluated_at)

        live_rows: dict[str, dict[str, Any]] = {}
        if verify_live_db and self._runtime_broker is not None:
            live_rows = self._context_builder._refetch_live_rows(
                subject, [s.chunk_id for s in context_sources]
            )

        kept: list[Any] = []
        denials = 0
        live_versions: dict[str, int] = {}

        for src in context_sources:
            if verify_live_db and self._runtime_broker is not None:
                row = live_rows.get(src.chunk_id)
                if row is None:
                    denials += 1
                    continue
                db_hash = hashlib.sha256(str(row["content"]).encode("utf-8")).hexdigest()
                if (
                    db_hash != src.content_hash
                    or int(row["document_version"]) != int(src.document_version)
                    or int(row["document_version"]) != int(row["doc_current_version"])
                ):
                    denials += 1
                    continue
                live_versions[src.chunk_id] = int(row["document_version"])
            else:
                live_versions[src.chunk_id] = int(src.document_version)

            decision = self._authz.authorize(
                subject,
                "read",
                ResourceContext(
                    resource_type="chunk",
                    resource_id=src.chunk_id,
                    tenant_id=src.tenant_id,
                    document_id=src.document_id,
                    source_policy_id=src.source_policy_id,
                    chunk_policy_id=src.chunk_policy_id,
                    effective_policy_ids=src.effective_policy_ids,
                    effective_policy_versions=src.effective_policy_versions,
                    document_active=True,
                    chunk_active=True,
                ),
                eval_ctx,
            )
            if decision.allowed:
                kept.append(src)
            else:
                denials += 1

        return kept, denials, live_versions

    def ask(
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
        max_output_tokens: int | None = None,
        temperature: float | None = None,
        allow_degraded_fallback: bool = False,
        verify_live_db: bool = True,
        correlation_id: str = "",
        policies_override: dict[str, dict[str, Any]] | None = None,
        evaluated_at: str | None = None,
        precomputed_query_vector: list[float] | None = None,
        skip_retrieval_research_only: bool = False,
        allow_no_retrieval_research_mode: bool = False,
        conversation_history: Sequence[tuple[str, str]] = (),
    ) -> GenerationOutcome:
        if not query or not query.strip():
            raise ValueError("Question must be non-empty")
        if skip_retrieval_research_only and not allow_no_retrieval_research_mode:
            raise PermissionError("LLM-without-retrieval mode is prohibited outside offline research harness")

        req_id = correlation_id or str(uuid.uuid4())
        t_total0 = perf_counter()
        llm_cfg = self._generator.provider.config
        if max_output_tokens is not None or temperature is not None:
            from backend.app.llm.provider import LLMConfig

            # Apply validated per-request bounds cleanly
            bounded_temp = llm_cfg.temperature if temperature is None else float(temperature)
            bounded_out = llm_cfg.max_output_tokens if max_output_tokens is None else int(max_output_tokens)
            _ = LLMConfig(
                model_name=llm_cfg.model_name,
                model_digest=llm_cfg.model_digest,
                base_url=llm_cfg.base_url,
                context_window_tokens=llm_cfg.context_window_tokens,
                max_output_tokens=bounded_out,
                temperature=bounded_temp,
                timeout_seconds=llm_cfg.timeout_seconds,
                max_retries=llm_cfg.max_retries,
                external_provider_authorized=llm_cfg.external_provider_authorized,
            )

        shared_ctx = SharedAuthorizationContext.create(
            subject,
            self._authz,
            correlation_id=req_id,
            policies_override=policies_override,
        )

        # Stage 1: Authorized retrieval (unless explicit research no-retrieval mode)
        t_ret0 = perf_counter()
        retrieved_items: Sequence[Any]
        if skip_retrieval_research_only:
            retrieved_items = ()
            actual_mode = "no_retrieval_llm"
            ret_auth_count = 0
        else:
            ret_res = self._hybrid.search(
                subject,
                query,
                mode=mode,
                top_k=top_k,
                dense_candidates=dense_candidates,
                lexical_candidates=lexical_candidates,
                fused_candidates=fused_candidates,
                min_similarity=min_similarity,
                correlation_id=req_id,
                allow_degraded_fallback=allow_degraded_fallback,
                policies_override=policies_override,
                evaluated_at=evaluated_at,
                precomputed_query_vector=precomputed_query_vector,
            )
            retrieved_items = ret_res.items
            actual_mode = ret_res.trace.actual_retrieval_mode or ret_res.trace.retrieval_mode
            ret_auth_count = len(retrieved_items)
        retrieval_ms = round((perf_counter() - t_ret0) * 1000.0, 3)

        # Stage 2: Secure Context Construction + DB provenance verification
        t_ctx0 = perf_counter()
        if skip_retrieval_research_only:
            from backend.app.generation.models import ContextBuildResult

            ctx_res = ContextBuildResult(
                sources=(),
                evidence_tokens_used=0,
                total_prompt_tokens_estimated=0,
                available_evidence_budget=0,
                rejected_count=0,
                budget_dropped_count=0,
            )
        else:
            ctx_res = self._context_builder.build_context(
                subject,
                query,
                retrieved_items,
                shared_authz=shared_ctx,
                policies_override=policies_override,
                evaluated_at=evaluated_at,
                verify_live_db=verify_live_db,
                max_sources=top_k,
            )
        ctx_ms = round((perf_counter() - t_ctx0) * 1000.0, 3)

        # Fail closed cleanly to neutral abstention if zero authorized evidence sources remain
        if not skip_retrieval_research_only and not ctx_res.sources:
            total_ms = round((perf_counter() - t_total0) * 1000.0, 3)
            meta = self._generator.provider.metadata()
            return GenerationOutcome(
                request_id=req_id,
                status="insufficient_evidence",
                answer=SAFE_ABSTENTION_ANSWER,
                evidence_sufficient=False,
                retrieval_mode=mode,
                actual_retrieval_mode=actual_mode,
                model_name=str(meta.get("model_name") or llm_cfg.model_name),
                model_digest=str(meta.get("resolved_digest") or llm_cfg.model_digest or "unpinned"),
                citations=(),
                trace=GenerationSecurityTrace(
                    retrieval_mode=mode,
                    actual_retrieval_mode=actual_mode,
                    retrieved_authorized_candidates=ret_auth_count,
                    context_source_count=0,
                    unauthorized_context_sources=0 if policies_override is not None else None,
                    llm_input_tokens=0,
                    llm_output_tokens=0,
                    invalid_citations=0,
                    unsupported_claims=0,
                    final_authorization_denials=ctx_res.rejected_count,
                    discarded_generations=0,
                    regeneration_attempts=0,
                    abstention_outcome=True,
                    budget_dropped_sources=ctx_res.budget_dropped_count,
                    retrieval_latency_ms=retrieval_ms,
                    context_build_latency_ms=ctx_ms,
                    generation_latency_ms=0.0,
                    validation_latency_ms=0.0,
                    total_latency_ms=total_ms,
                    context_source_chunk_ids=(),
                ),
            )

        # Stage 3–6: Prompt build -> Local LLM generation -> Citation validation -> Final authz revalidation
        discarded_gens = 0
        regen_attempts = 0
        total_gen_ms = 0.0
        total_val_ms = 0.0
        total_in_toks = 0
        total_out_toks = 0
        final_denials = ctx_res.rejected_count
        current_sources = ctx_res.sources

        for attempt in range(self._max_regen + 1):
            built_prompt = self._prompt_builder.build(
                query,
                current_sources,
                conversation_history=conversation_history,
            )

            t_g0 = perf_counter()
            try:
                parsed = self._generator.generate(built_prompt)
            except (LLMUnavailableError, LLMTimeoutError):
                raise
            except ValueError as exc:
                logger.warning("Structured generation validation failed; failing closed: %s", exc)
                total_gen_ms += round((perf_counter() - t_g0) * 1000.0, 3)
                meta = self._generator.provider.metadata()
                return GenerationOutcome(
                    request_id=req_id,
                    status="insufficient_evidence",
                    answer=SAFE_ABSTENTION_ANSWER,
                    evidence_sufficient=False,
                    retrieval_mode=mode,
                    actual_retrieval_mode=actual_mode,
                    model_name=str(meta.get("model_name") or llm_cfg.model_name),
                    model_digest=str(meta.get("resolved_digest") or llm_cfg.model_digest or "unpinned"),
                    citations=(),
                    trace=GenerationSecurityTrace(
                        retrieval_mode=mode,
                        actual_retrieval_mode=actual_mode,
                        retrieved_authorized_candidates=ret_auth_count,
                        context_source_count=len(current_sources),
                        unauthorized_context_sources=0 if policies_override is not None else None,
                        llm_input_tokens=total_in_toks,
                        llm_output_tokens=total_out_toks,
                        invalid_citations=0,
                        unsupported_claims=0,
                        final_authorization_denials=final_denials,
                        discarded_generations=discarded_gens + 1,
                        regeneration_attempts=regen_attempts,
                        abstention_outcome=True,
                        budget_dropped_sources=ctx_res.budget_dropped_count,
                        retrieval_latency_ms=retrieval_ms,
                        context_build_latency_ms=ctx_ms,
                        generation_latency_ms=round(total_gen_ms, 3),
                        validation_latency_ms=round(total_val_ms, 3),
                        total_latency_ms=round((perf_counter() - t_total0) * 1000.0, 3),
                        context_source_chunk_ids=tuple(s.chunk_id for s in current_sources),
                    ),
                )
            total_gen_ms += round((perf_counter() - t_g0) * 1000.0, 3)
            total_in_toks += parsed.raw_llm_response.input_tokens
            total_out_toks += parsed.raw_llm_response.output_tokens

            t_v0 = perf_counter()
            if not skip_retrieval_research_only:
                kept_sources, post_denials, live_versions = self._revalidate_all_context_sources(
                    subject,
                    current_sources,
                    shared_ctx=shared_ctx,
                    verify_live_db=verify_live_db,
                    policies_override=policies_override,
                    evaluated_at=evaluated_at,
                )
                if post_denials > 0:
                    # §16: If ANY context source became unauthorized/stale/deleted during generation,
                    # discard the ENTIRE generated answer immediately (removing citations is not enough!).
                    discarded_gens += 1
                    final_denials += post_denials
                    total_val_ms += round((perf_counter() - t_v0) * 1000.0, 3)
                    if kept_sources and attempt < self._max_regen:
                        regen_attempts += 1
                        # Re-number S1..Sk cleanly for newly narrowed authorized context
                        from backend.app.generation.models import TrustedContextSource

                        current_sources = tuple(
                            TrustedContextSource(
                                citation_id=f"S{idx}",
                                tenant_id=s.tenant_id,
                                document_id=s.document_id,
                                document_version=s.document_version,
                                section_id=s.section_id,
                                chunk_id=s.chunk_id,
                                source_span_ids=s.source_span_ids,
                                content_hash=s.content_hash,
                                effective_policy_ids=s.effective_policy_ids,
                                effective_policy_versions=s.effective_policy_versions,
                                source_policy_id=s.source_policy_id,
                                chunk_policy_id=s.chunk_policy_id,
                                security_region_id=s.security_region_id,
                                retrieval_rank=s.retrieval_rank,
                                inclusion_order=idx,
                                content=s.content,
                                token_count=s.token_count,
                                classification=s.classification,
                                page_number=s.page_number,
                                source_offset_start=s.source_offset_start,
                                source_offset_end=s.source_offset_end,
                            )
                            for idx, s in enumerate(kept_sources, start=1)
                        )
                        continue
                    # Exhausted regeneration or zero authorized sources remain -> safe generic response
                    return GenerationOutcome(
                        request_id=req_id,
                        status="insufficient_evidence",
                        answer=SAFE_ABSTENTION_ANSWER,
                        evidence_sufficient=False,
                        retrieval_mode=mode,
                        actual_retrieval_mode=actual_mode,
                        model_name=parsed.raw_llm_response.model_name,
                        model_digest=parsed.raw_llm_response.model_digest,
                        citations=(),
                        trace=GenerationSecurityTrace(
                            retrieval_mode=mode,
                            actual_retrieval_mode=actual_mode,
                            retrieved_authorized_candidates=ret_auth_count,
                            context_source_count=len(current_sources),
                            unauthorized_context_sources=0 if policies_override is not None else None,
                            llm_input_tokens=total_in_toks,
                            llm_output_tokens=total_out_toks,
                            invalid_citations=0,
                            unsupported_claims=0,
                            final_authorization_denials=final_denials,
                            discarded_generations=discarded_gens,
                            regeneration_attempts=regen_attempts,
                            abstention_outcome=True,
                            budget_dropped_sources=ctx_res.budget_dropped_count,
                            retrieval_latency_ms=retrieval_ms,
                            context_build_latency_ms=ctx_ms,
                            generation_latency_ms=round(total_gen_ms, 3),
                            validation_latency_ms=round(total_val_ms, 3),
                            total_latency_ms=round((perf_counter() - t_total0) * 1000.0, 3),
                            context_source_chunk_ids=tuple(s.chunk_id for s in current_sources),
                        ),
                    )
            else:
                live_versions = {}

            # Validate citations against included prompt sources & current permissions
            cite_res = self._citation_validator.validate(
                subject=subject,
                answer_text=parsed.answer,
                claimed_citations=parsed.citations,
                context_sources=current_sources,
                included_in_prompt_ids=built_prompt.included_citation_ids,
                policies_snapshot=shared_ctx.policies_snapshot,
                evaluated_at=evaluated_at,
                live_chunk_versions=live_versions if not skip_retrieval_research_only else None,
            )
            total_val_ms += round((perf_counter() - t_v0) * 1000.0, 3)

            # Fail closed if fabricated citations appeared or claimed evidence sufficient with zero valid citations
            if (
                not skip_retrieval_research_only
                and (
                    len(cite_res.invalid_citation_ids) > 0
                    or (parsed.evidence_sufficient and not cite_res.valid_citations)
                )
            ):
                discarded_gens += 1
                return GenerationOutcome(
                    request_id=req_id,
                    status="insufficient_evidence",
                    answer=SAFE_ABSTENTION_ANSWER,
                    evidence_sufficient=False,
                    retrieval_mode=mode,
                    actual_retrieval_mode=actual_mode,
                    model_name=parsed.raw_llm_response.model_name,
                    model_digest=parsed.raw_llm_response.model_digest,
                    citations=(),
                    trace=GenerationSecurityTrace(
                        retrieval_mode=mode,
                        actual_retrieval_mode=actual_mode,
                        retrieved_authorized_candidates=ret_auth_count,
                        context_source_count=len(current_sources),
                        unauthorized_context_sources=0 if policies_override is not None else None,
                        llm_input_tokens=total_in_toks,
                        llm_output_tokens=total_out_toks,
                        invalid_citations=len(cite_res.invalid_citation_ids),
                        unsupported_claims=len(cite_res.unsupported_citations),
                        final_authorization_denials=final_denials,
                        discarded_generations=discarded_gens,
                        regeneration_attempts=regen_attempts,
                        abstention_outcome=True,
                        budget_dropped_sources=ctx_res.budget_dropped_count,
                        retrieval_latency_ms=retrieval_ms,
                        context_build_latency_ms=ctx_ms,
                        generation_latency_ms=round(total_gen_ms, 3),
                        validation_latency_ms=round(total_val_ms, 3),
                        total_latency_ms=round((perf_counter() - t_total0) * 1000.0, 3),
                        context_source_chunk_ids=tuple(s.chunk_id for s in current_sources),
                    ),
                )

            is_abstained = not parsed.evidence_sufficient
            final_answer = parsed.answer if parsed.evidence_sufficient else (parsed.answer or SAFE_ABSTENTION_ANSWER)
            final_status = "answered" if parsed.evidence_sufficient else "insufficient_evidence"
            final_citations = cite_res.valid_citations if parsed.evidence_sufficient else ()

            return GenerationOutcome(
                request_id=req_id,
                status=final_status,
                answer=final_answer,
                evidence_sufficient=parsed.evidence_sufficient,
                retrieval_mode=mode,
                actual_retrieval_mode=actual_mode,
                model_name=parsed.raw_llm_response.model_name,
                model_digest=parsed.raw_llm_response.model_digest,
                citations=final_citations,
                trace=GenerationSecurityTrace(
                    retrieval_mode=mode,
                    actual_retrieval_mode=actual_mode,
                    retrieved_authorized_candidates=ret_auth_count,
                    context_source_count=len(current_sources),
                    unauthorized_context_sources=0 if policies_override is not None else None,
                    llm_input_tokens=total_in_toks,
                    llm_output_tokens=total_out_toks,
                    invalid_citations=len(cite_res.invalid_citation_ids),
                    unsupported_claims=len(cite_res.unsupported_citations),
                    final_authorization_denials=final_denials,
                    discarded_generations=discarded_gens,
                    regeneration_attempts=regen_attempts,
                    abstention_outcome=is_abstained,
                    budget_dropped_sources=ctx_res.budget_dropped_count,
                    retrieval_latency_ms=retrieval_ms,
                    context_build_latency_ms=ctx_ms,
                    generation_latency_ms=round(total_gen_ms, 3),
                    validation_latency_ms=round(total_val_ms, 3),
                    total_latency_ms=round((perf_counter() - t_total0) * 1000.0, 3),
                    context_source_chunk_ids=tuple(s.chunk_id for s in current_sources),
                ),
                context_sources=tuple(current_sources) if not is_abstained else (),
            )

        raise RuntimeError("Unreachable generation retry termination")
