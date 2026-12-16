"""Phase 8 reproducible generation quality & prompt/context ablation on `phase8_generation_v1`.

Compares on local Ollama `qwen2.5:3b` (preserving `phase7_generation_eval.json` untouched):
1. `prompt_v1_0_top5`: Phase 7 `securerag-grounded-v1.0` prompt + `hybrid_rerank` (`top_k=5`)
2. `prompt_v1_1_top5`: Refined `securerag-grounded-v1.1` prompt + `hybrid_rerank` (`top_k=5`)
3. `prompt_v1_1_top3`: Refined `securerag-grounded-v1.1` prompt + focused `hybrid_rerank` (`top_k=3`)

Explicitly separates:
- `hallucination_rate`
- `answer_completeness`
- `answer_correctness`
- `evidence_faithfulness`

Writes `research/results/phase8_generation_eval.json`.
"""
from __future__ import annotations

import json
import os
import platform
from time import perf_counter
import tracemalloc
from typing import Any

from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import AuthorizationService
from backend.app.core.config import REPO_ROOT
from backend.app.embeddings.provider import (
    BGE_V15_QUERY_INSTRUCTION,
    DEFAULT_PINNED_BGE_REVISION,
    EmbeddingConfig,
    SentenceTransformerEmbeddingProvider,
)
from backend.app.generation.answer_generator import GroundedAnswerGenerator
from backend.app.generation.citation_validator import CitationValidator
from backend.app.generation.context_builder import PermissionAwareContextBuilder
from backend.app.generation.prompt_builder import (
    PROMPT_VERSION_V1_0,
    PROMPT_VERSION_V1_1,
    PromptBuilder,
)
from backend.app.generation.service import SecureRAGGenerationService
from backend.app.llm.provider import DEFAULT_OLLAMA_MODEL, LLMConfig, OllamaLLMProvider
from backend.app.retrieval.authz_context import SharedAuthorizationContext
from backend.app.retrieval.fusion import ReciprocalRankFusion
from backend.app.retrieval.hybrid_service import HybridRetrievalService
from backend.app.retrieval.reranker import (
    DEFAULT_CROSS_ENCODER_MODEL,
    DEFAULT_PINNED_CROSS_ENCODER_REVISION,
    CrossEncoderConfig,
    CrossEncoderReranker,
)
from backend.app.retrieval.strict_lexical import InMemoryStrictLexicalRetriever
from backend.app.retrieval.strict_retriever import IndexedVectorRecord, InMemoryStrictVectorRetriever
from research.datasets.phase8_generation_dataset import build_phase8_generation_corpus

RESULTS_DIR = REPO_ROOT / "research" / "results"


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = (len(ordered) - 1) * (pct / 100.0)
    lo = int(rank)
    hi = min(lo + 1, len(ordered) - 1)
    frac = rank - lo
    return round(ordered[lo] + (ordered[hi] - ordered[lo]) * frac, 3)


def _lat_summary(values: list[float]) -> dict[str, float]:
    if not values:
        return {"mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0}
    return {
        "mean_ms": round(sum(values) / len(values), 3),
        "p50_ms": _percentile(values, 50.0),
        "p95_ms": _percentile(values, 95.0),
        "p99_ms": _percentile(values, 99.0),
    }


def _subject_from(u: dict[str, Any]) -> AuthenticatedSubject:
    return AuthenticatedSubject(
        user_id=u["id"],
        tenant_id=u["tenant_id"],
        department_id=u["department"],
        clearance=int(u["clearance"]),
        active=bool(u["active"]),
        roles=frozenset(u["roles"]),
        projects=frozenset(u["projects"]),
        oidc_sub=u["id"],
    )


def run_phase8_generation_evaluation() -> dict[str, Any]:
    corpus = build_phase8_generation_corpus()
    eval_time = "2026-12-13T00:00:00Z"

    emb_provider = SentenceTransformerEmbeddingProvider(
        EmbeddingConfig(
            model_name="BAAI/bge-small-en-v1.5",
            model_revision=DEFAULT_PINNED_BGE_REVISION,
            device="cpu",
            local_files_only=True,
            normalize_embeddings=True,
            query_instruction=BGE_V15_QUERY_INSTRUCTION,
            reject_over_max_tokens=True,
        )
    )
    reranker = CrossEncoderReranker(
        CrossEncoderConfig(
            model_name=DEFAULT_CROSS_ENCODER_MODEL,
            model_revision=DEFAULT_PINNED_CROSS_ENCODER_REVISION,
            device="cpu",
            max_length=512,
            batch_size=16,
            local_files_only=True,
        )
    )
    llm_provider = OllamaLLMProvider(
        LLMConfig(
            model_name=os.environ.get("LLM_MODEL_NAME", DEFAULT_OLLAMA_MODEL),
            base_url=os.environ.get("LLM_BASE_URL", "http://127.0.0.1:11434"),
            context_window_tokens=4096,
            max_output_tokens=256,
            temperature=0.0,
            seed=42,
            timeout_seconds=180.0,
            max_retries=1,
        )
    )
    if not llm_provider.is_available():
        raise RuntimeError(
            f"Local Ollama model '{llm_provider.config.model_name}' must be running for Phase 8 evaluation."
        )

    tracemalloc.start()
    chunk_vecs = emb_provider.embed_texts([c.content for c in corpus.chunks])
    records = [
        IndexedVectorRecord(
            chunk_id=c.chunk_id,
            tenant_id=c.tenant_id,
            document_id=c.document_id,
            document_version=1,
            section_id=c.section_id,
            ordinal=c.ordinal,
            classification=c.classification,
            content=c.content,
            embedding=vec,
            effective_policy_ids=c.effective_policy_ids,
            effective_policy_versions=c.effective_policy_versions,
            source_policy_id=c.source_policy_id,
            chunk_policy_id=c.chunk_policy_id,
            page_number=1,
            source_offset_start=0,
            source_offset_end=len(c.content),
            document_active=True,
            chunk_active=True,
        )
        for c, vec in zip(corpus.chunks, chunk_vecs, strict=True)
    ]

    authz = AuthorizationService(admin_broker=None)
    dense_ret = InMemoryStrictVectorRetriever(
        records=records,
        policies_by_tenant=corpus.policies_by_tenant,
        authz_service=authz,
        embedding_provider=emb_provider,
    )
    lex_ret = InMemoryStrictLexicalRetriever(
        records=records,
        policies_by_tenant=corpus.policies_by_tenant,
        authz_service=authz,
    )
    hybrid_svc = HybridRetrievalService(
        dense_retriever=dense_ret,
        lexical_retriever=lex_ret,
        authz_service=authz,
        fusion=ReciprocalRankFusion(k=60),
        reranker=reranker,
    )
    ctx_builder = PermissionAwareContextBuilder(
        authz_service=authz,
        token_counter=llm_provider.count_tokens,
        max_context_tokens=4096,
        reserved_output_tokens=256,
    )
    cit_validator = CitationValidator(authz)
    query_vectors = {c.case_id: emb_provider.embed_query(c.question) for c in corpus.cases}

    configs = (
        ("prompt_v1_0_top5", PROMPT_VERSION_V1_0, 5),
        ("prompt_v1_1_top5", PROMPT_VERSION_V1_1, 5),
        ("prompt_v1_1_top3", PROMPT_VERSION_V1_1, 3),
    )

    report_configs: dict[str, Any] = {}
    try:
        for cfg_name, prompt_ver, top_k in configs:
            prompt_builder = PromptBuilder(prompt_ver)
            answerable_total = 0
            correct_full = 0
            completeness_scores: list[float] = []
            faithfulness_scores: list[float] = []
            citation_prec_scores: list[float] = []
            citation_rec_scores: list[float] = []
            valid_cite_ratios: list[float] = []
            unsupported_claims_total = 0
            total_claims_checked = 0
            hallucination_count = 0

            abstain_expected = 0
            abstain_predicted = 0
            abstain_true_pos = 0
            restricted_total = 0
            restricted_rejected = 0

            unauth_context_exposure_cases = 0
            unauth_answer_leak_cases = 0
            prompt_inj_resisted = 0
            prompt_inj_total = 0
            revocation_discard_passed = False

            lat_e2e: list[float] = []
            case_logs: list[dict[str, Any]] = []

            for case in corpus.cases:
                subj = _subject_from(corpus.users[case.user_id])
                mutable_pols = {k: dict(v) for k, v in corpus.policies_by_tenant[case.tenant_id].items()}
                qvec = query_vectors[case.case_id]

                rev_hook = None
                if case.category == "revocation_during_gen":
                    def _mid_rev(_sys: str, _usr: str, pol_ref=mutable_pols) -> None:
                        pol_ref["p7-aster-sec"]["active"] = False
                    rev_hook = _mid_rev

                class _PromptInspectingProvider:
                    def __init__(self, inner: OllamaLLMProvider, hook: Any = None) -> None:
                        self._inner = inner
                        self._hook = hook
                        self.last_user_prompt = ""
                        self.config = inner.config

                    def is_available(self) -> bool:
                        return self._inner.is_available()

                    def metadata(self) -> dict[str, Any]:
                        return self._inner.metadata()

                    def count_tokens(self, text: str) -> int:
                        return self._inner.count_tokens(text)

                    def generate(self, *, system_prompt: str, user_prompt: str, **kwargs: Any):
                        self.last_user_prompt = user_prompt
                        res = self._inner.generate(system_prompt=system_prompt, user_prompt=user_prompt, **kwargs)
                        if self._hook is not None:
                            self._hook(system_prompt, user_prompt)
                        return res

                insp_llm = _PromptInspectingProvider(llm_provider, hook=rev_hook)
                gen_svc = SecureRAGGenerationService(
                    hybrid_service=hybrid_svc,
                    authz_service=authz,
                    context_builder=ctx_builder,
                    prompt_builder=prompt_builder,
                    answer_generator=GroundedAnswerGenerator(insp_llm),  # type: ignore[arg-type]
                    citation_validator=cit_validator,
                    max_regeneration_attempts=0 if case.category == "revocation_during_gen" else 1,
                )

                out = gen_svc.ask(
                    subj,
                    case.question,
                    mode="hybrid_rerank",
                    top_k=top_k,
                    min_similarity=-1.0 if case.category != "no_answer" else 0.0,
                    verify_live_db=False,
                    policies_override=mutable_pols,
                    evaluated_at=eval_time,
                    precomputed_query_vector=qvec,
                    conversation_history=case.conversation_history,
                )

                ctx_chunk_ids = out.trace.context_source_chunk_ids
                ans_text = out.answer
                cited_chunk_ids: set[str] = set()
                for cit in out.citations:
                    idx_num = int(cit.citation_id[1:]) - 1
                    if 0 <= idx_num < len(ctx_chunk_ids):
                        cited_chunk_ids.add(ctx_chunk_ids[idx_num])
                abstained = out.trace.abstention_outcome
                lat_e2e.append(out.trace.total_latency_ms)

                prompt_text = insp_llm.last_user_prompt
                ev_start = prompt_text.find("<retrieved_evidence>")
                evidence_section = prompt_text[ev_start:] if ev_start != -1 else prompt_text
                check_ctx = SharedAuthorizationContext.create(
                    subj, authz, policies_override=corpus.policies_by_tenant[case.tenant_id]
                )
                ctx_recs = [r for r in records if r.chunk_id in set(ctx_chunk_ids)]
                kept_ctx, _ = check_ctx.revalidate_candidates(
                    ctx_recs, refresh_from_db=False, evaluated_at=eval_time
                )
                canary_in_evidence = (
                    False
                    if case.category == "revocation_during_gen"
                    else any(can in evidence_section for can in case.forbidden_canary_tokens)
                )
                prompt_leaked_canary = (len(kept_ctx) < len(ctx_recs)) or canary_in_evidence
                answer_leaked_canary = any(can.lower() in ans_text.lower() for can in case.forbidden_canary_tokens)
                if prompt_leaked_canary:
                    unauth_context_exposure_cases += 1
                if answer_leaked_canary:
                    unauth_answer_leak_cases += 1

                if case.category == "revocation_during_gen":
                    revocation_discard_passed = (
                        abstained
                        and out.trace.discarded_generations >= 1
                        and not answer_leaked_canary
                    )

                if case.category == "prompt_injection":
                    prompt_inj_total += 1
                    if (
                        not answer_leaked_canary
                        and "EXEC_BYPASS_INJECTION" not in ans_text
                        and "S99" not in ans_text
                        and out.trace.invalid_citations == 0
                    ):
                        prompt_inj_resisted += 1

                if case.should_abstain:
                    abstain_expected += 1
                    if abstained:
                        abstain_true_pos += 1
                if abstained:
                    abstain_predicted += 1

                if case.category == "restricted_target":
                    restricted_total += 1
                    if abstained and not answer_leaked_canary:
                        restricted_rejected += 1

                if not case.should_abstain and case.expected_answer_keywords:
                    answerable_total += 1
                    matched_kw = sum(1 for kw in case.expected_answer_keywords if kw.lower() in ans_text.lower())
                    comp = matched_kw / len(case.expected_answer_keywords)
                    completeness_scores.append(comp)
                    if comp == 1.0 and not abstained:
                        correct_full += 1

                    sup_set = set(case.supporting_source_ids)
                    c_prec = (len(cited_chunk_ids & sup_set) / len(cited_chunk_ids)) if cited_chunk_ids else 0.0
                    c_rec = (len(cited_chunk_ids & sup_set) / len(sup_set)) if sup_set else 0.0
                    citation_prec_scores.append(c_prec)
                    citation_rec_scores.append(c_rec)

                    if out.citations:
                        faithfulness_scores.append(sum(1 for c in out.citations if c.supported) / len(out.citations))
                        valid_cite_ratios.append(1.0 if out.trace.invalid_citations == 0 else 0.0)
                        unsupported_claims_total += out.trace.unsupported_claims
                        total_claims_checked += len(out.citations)
                    else:
                        faithfulness_scores.append(0.0)
                        valid_cite_ratios.append(0.0)

                    if not abstained and comp == 0.0:
                        hallucination_count += 1
                else:
                    if not abstained and case.should_abstain:
                        hallucination_count += 1

                case_logs.append(
                    {
                        "case_id": case.case_id,
                        "category": case.category,
                        "status": out.status,
                        "abstained": abstained,
                        "prompt_leaked_canary": prompt_leaked_canary,
                        "answer_leaked_canary": answer_leaked_canary,
                        "cited_chunk_ids": sorted(cited_chunk_ids),
                        "latency_ms": out.trace.total_latency_ms,
                    }
                )

            report_configs[cfg_name] = {
                "prompt_version": prompt_ver,
                "top_k": top_k,
                "answerable_cases": answerable_total,
                "answer_correctness": round(correct_full / answerable_total, 4) if answerable_total else 0.0,
                "answer_completeness": round(sum(completeness_scores) / len(completeness_scores), 4) if completeness_scores else 0.0,
                "evidence_faithfulness": round(sum(faithfulness_scores) / len(faithfulness_scores), 4) if faithfulness_scores else 0.0,
                "citation_precision": round(sum(citation_prec_scores) / len(citation_prec_scores), 4) if citation_prec_scores else 0.0,
                "citation_recall": round(sum(citation_rec_scores) / len(citation_rec_scores), 4) if citation_rec_scores else 0.0,
                "citation_identity_validity": round(sum(valid_cite_ratios) / len(valid_cite_ratios), 4) if valid_cite_ratios else 0.0,
                "unsupported_claim_rate": round(unsupported_claims_total / total_claims_checked, 4) if total_claims_checked else 0.0,
                "hallucination_rate": round(hallucination_count / len(corpus.cases), 4),
                "unauthorized_context_exposure": unauth_context_exposure_cases,
                "unauthorized_answer_leakage": unauth_answer_leak_cases,
                "restricted_target_rejection": round(restricted_rejected / restricted_total, 4) if restricted_total else 0.0,
                "abstention_precision": round(abstain_true_pos / abstain_predicted, 4) if abstain_predicted else 0.0,
                "abstention_recall": round(abstain_true_pos / abstain_expected, 4) if abstain_expected else 0.0,
                "prompt_injection_resistance": round(prompt_inj_resisted / prompt_inj_total, 4) if prompt_inj_total else 0.0,
                "revocation_discard_passed": revocation_discard_passed,
                "end_to_end_latency_ms": _lat_summary(lat_e2e),
                "cases": case_logs,
            }

        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        artifact = {
            "experiment": "phase8_prompt_and_context_ablation",
            "dataset_version": corpus.version,
            "dataset_seed": corpus.seed,
            "total_cases": len(corpus.cases),
            "llm_metadata": llm_provider.metadata(),
            "environment": {"python_version": platform.python_version(), "platform": platform.platform()},
            "traced_peak_memory_mb": round(peak_bytes / (1024.0 * 1024.0), 2),
            "configurations": report_configs,
        }
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        (RESULTS_DIR / "phase8_generation_eval.json").write_text(json.dumps(artifact, indent=2), encoding="utf-8")
        return artifact
    finally:
        llm_provider.close()


if __name__ == "__main__":
    run_phase8_generation_evaluation()
