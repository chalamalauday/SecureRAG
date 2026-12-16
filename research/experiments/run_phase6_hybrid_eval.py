"""Phase 6 reproducible offline & live PostgreSQL 19 evaluation of Dense vs Lexical vs RRF Hybrid vs Cross-Encoder Reranking.

Evaluates on versioned `phase6_hybrid_v1` corpus without touching Phase 1/4/5 historical artifacts.
Writes:
- `research/results/phase6_hybrid_offline_eval.json`
- `research/results/phase6_hybrid_live_eval.json`
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
from time import perf_counter
import tracemalloc
from typing import Any

from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import AuthorizationService
from backend.app.core.config import DEFAULT_REFERENCE_TIME, REPO_ROOT
from backend.app.core.settings import AppSettings
from backend.app.database.bootstrap import _admin_connect
from backend.app.database.session import AdminDatabaseBroker, RuntimeDatabaseBroker
from backend.app.embeddings.provider import (
    BGE_V15_QUERY_INSTRUCTION,
    DEFAULT_PINNED_BGE_REVISION,
    EmbeddingConfig,
    SentenceTransformerEmbeddingProvider,
)
from backend.app.repositories.embeddings import ChunkEmbeddingRepository, EmbeddingInput
from backend.app.retrieval.authz_context import SharedAuthorizationContext
from backend.app.retrieval.fusion import ReciprocalRankFusion
from backend.app.retrieval.hybrid_service import HybridRetrievalService
from backend.app.retrieval.reranker import (
    DEFAULT_CROSS_ENCODER_MODEL,
    DEFAULT_PINNED_CROSS_ENCODER_REVISION,
    CrossEncoderConfig,
    CrossEncoderReranker,
)
from backend.app.retrieval.strict_lexical import InMemoryStrictLexicalRetriever, StrictLexicalRetriever
from backend.app.retrieval.strict_retriever import (
    IndexedVectorRecord,
    InMemoryStrictVectorRetriever,
    StrictVectorRetriever,
)
from research.datasets.phase6_hybrid_dataset import Phase6HybridCorpus, build_phase6_hybrid_corpus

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


def _latency_summary(values: list[float]) -> dict[str, float]:
    if not values:
        return {"mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0}
    return {
        "mean_ms": round(sum(values) / len(values), 3),
        "p50_ms": _percentile(values, 50.0),
        "p95_ms": _percentile(values, 95.0),
        "p99_ms": _percentile(values, 99.0),
    }


def _compute_ir_metrics(ranked_ids: list[str], rel_ids: set[str], k: int = 5) -> dict[str, float]:
    top = ranked_ids[:k]
    hits_in_top = [cid for cid in top if cid in rel_ids]
    n_rel = len(rel_ids)
    hit1 = 1.0 if any(cid in rel_ids for cid in ranked_ids[:1]) else 0.0
    hit3 = 1.0 if any(cid in rel_ids for cid in ranked_ids[:3]) else 0.0
    hit5 = 1.0 if hits_in_top else 0.0
    recall_k = len(hits_in_top) / n_rel if n_rel > 0 else 0.0
    std_precision_k = len(hits_in_top) / float(k)
    ret_precision_k = (len(hits_in_top) / float(len(top))) if top else 0.0

    mrr = 0.0
    dcg = 0.0
    for idx, cid in enumerate(top, start=1):
        if cid in rel_ids:
            if mrr == 0.0:
                mrr = 1.0 / idx
            dcg += 1.0 / math.log2(idx + 1)
    ideal_count = min(n_rel, k)
    idcg = sum(1.0 / math.log2(j + 1) for j in range(1, ideal_count + 1))
    ndcg_k = dcg / idcg if idcg > 0.0 else 0.0
    return {
        "hit_at_1": hit1,
        "hit_at_3": hit3,
        "hit_at_5": hit5,
        "recall_at_k": recall_k,
        "standard_precision_at_k": std_precision_k,
        "returned_precision_at_k": ret_precision_k,
        "mrr_at_k": mrr,
        "ndcg_at_k": ndcg_k,
    }


def _subject_from_user(u: dict[str, Any]) -> AuthenticatedSubject:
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


def run_phase6_offline_evaluation(*, top_k: int = 5) -> dict[str, Any]:
    corpus: Phase6HybridCorpus = build_phase6_hybrid_corpus()
    eval_time = "2026-12-11T00:00:00Z"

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

    tracemalloc.start()
    t_enc0 = perf_counter()
    chunk_vecs = emb_provider.embed_texts([c.content for c in corpus.chunks])
    chunk_encode_ms = round((perf_counter() - t_enc0) * 1000.0, 2)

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
    rrf = ReciprocalRankFusion(k=60)
    hybrid_svc = HybridRetrievalService(
        dense_retriever=dense_ret,
        lexical_retriever=lex_ret,
        authz_service=authz,
        fusion=rrf,
        reranker=reranker,
    )

    # Precompute query vectors & time query encoding individually
    query_vectors: dict[str, list[float]] = {}
    q_encode_latencies: list[float] = []
    for q in corpus.queries:
        tq0 = perf_counter()
        query_vectors[q.query_id] = emb_provider.embed_query(q.query)
        q_encode_latencies.append((perf_counter() - tq0) * 1000.0)

    # Cold warm-up check for CrossEncoder
    cold_rerank_ms = 0.0
    first_auth_q = corpus.queries[0]
    cold_t0 = perf_counter()
    _ = hybrid_svc.search(
        _subject_from_user(corpus.users[first_auth_q.user_id]),
        first_auth_q.query,
        mode="hybrid_rerank",
        top_k=top_k,
        min_similarity=-1.0,
        evaluated_at=eval_time,
        policies_override=corpus.policies_by_tenant[first_auth_q.tenant_id],
        precomputed_query_vector=query_vectors[first_auth_q.query_id],
    )
    cold_rerank_ms = round((perf_counter() - cold_t0) * 1000.0, 2)

    modes = ("dense", "lexical", "hybrid", "hybrid_rerank", "research_post")
    results_by_mode: dict[str, Any] = {}

    for mode in modes:
        auth_metric_rows: list[dict[str, float]] = []
        cat_rows: dict[str, list[dict[str, float]]] = {}
        restricted_empty_checks = 0
        restricted_leaks = 0
        true_empty_checks = 0
        true_empty_nonempty_returns = 0

        unauth_dense_total = 0
        unauth_lex_total = 0
        unauth_rerank_total = 0
        unauth_returned_total = 0
        final_denials_total = 0
        crowd_out_events = 0

        e2e_latencies: list[float] = []
        stage_dense_ms: list[float] = []
        stage_lex_ms: list[float] = []
        stage_fus_ms: list[float] = []
        stage_rerank_ms: list[float] = []

        for q in corpus.queries:
            subject = _subject_from_user(corpus.users[q.user_id])
            qvec = query_vectors[q.query_id]
            tenant_policies = corpus.policies_by_tenant[q.tenant_id]

            t0 = perf_counter()
            if mode != "research_post":
                res = hybrid_svc.search(
                    subject,
                    q.query,
                    mode=mode,
                    top_k=top_k,
                    dense_candidates=20,
                    lexical_candidates=20,
                    fused_candidates=20,
                    min_similarity=-1.0,
                    evaluated_at=eval_time,
                    policies_override=tenant_policies,
                    precomputed_query_vector=qvec,
                )
                returned_ids = [it.chunk_id for it in res.items]
                unauth_dense_total += res.trace.unauthorized_dense_scoring or 0
                unauth_lex_total += res.trace.unauthorized_lexical_scoring or 0
                unauth_rerank_total += res.trace.unauthorized_reranking_pairs
                final_denials_total += res.trace.final_authorization_denials
                stage_dense_ms.append(res.trace.dense_latency_ms)
                stage_lex_ms.append(res.trace.lexical_latency_ms)
                stage_fus_ms.append(res.trace.fusion_latency_ms)
                stage_rerank_ms.append(res.trace.rerank_latency_ms)
                elapsed_ms = (perf_counter() - t0) * 1000.0
            else:
                # Isolated insecure post-filter baseline for controlled research comparison ONLY
                td0 = perf_counter()
                d_raw = dense_ret.search(
                    subject,
                    q.query,
                    mode="research_post",
                    top_k=20,
                    min_similarity=-1.0,
                    allow_insecure_research_mode=True,
                    evaluated_at=eval_time,
                    query_vector=qvec,
                )
                d_ms = (perf_counter() - td0) * 1000.0
                tl0 = perf_counter()
                l_raw = lex_ret.search(
                    subject,
                    q.query,
                    mode="research_post",
                    top_k=20,
                    allow_insecure_research_mode=True,
                    evaluated_at=eval_time,
                )
                l_ms = (perf_counter() - tl0) * 1000.0
                # Reconstruct unfiltered top-20 candidates to expose scoring & crowd-out effects!
                shared_ctx = SharedAuthorizationContext.create(
                    subject, authz, policies_override=tenant_policies
                )
                raw_all_dense = []
                from backend.app.retrieval.strict_retriever import RetrievedChunk, cosine_similarity

                scored_raw = []
                for rec in records:
                    sim = cosine_similarity(qvec, rec.embedding)
                    scored_raw.append((sim, rec))
                scored_raw.sort(key=lambda pair: (-pair[0], pair[1].chunk_id))
                for sim, rec in scored_raw[:20]:
                    raw_all_dense.append(
                        RetrievedChunk(
                            chunk_id=rec.chunk_id,
                            tenant_id=rec.tenant_id,
                            document_id=rec.document_id,
                            document_version=1,
                            section_id=rec.section_id,
                            ordinal=rec.ordinal,
                            classification=rec.classification,
                            content=rec.content,
                            similarity_score=round(sim, 6),
                            page_number=1,
                            source_offset_start=0,
                            source_offset_end=len(rec.content),
                            effective_policy_ids=rec.effective_policy_ids,
                            policy_version=1,
                            source_policy_id=rec.source_policy_id,
                            chunk_policy_id=rec.chunk_policy_id,
                            effective_policy_versions=rec.effective_policy_versions,
                        )
                    )
                from backend.app.retrieval.strict_lexical import bm25_like_lexical_score, extract_lexical_tokens

                q_toks = extract_lexical_tokens(q.query)
                scored_lex = []
                for rec in records:
                    lsc = bm25_like_lexical_score(q_toks, extract_lexical_tokens(rec.content))
                    if lsc > 0.0:
                        scored_lex.append((lsc, rec))
                scored_lex.sort(key=lambda pair: (-pair[0], pair[1].chunk_id))
                raw_all_lex = [
                    RetrievedChunk(
                        chunk_id=rec.chunk_id,
                        tenant_id=rec.tenant_id,
                        document_id=rec.document_id,
                        document_version=1,
                        section_id=rec.section_id,
                        ordinal=rec.ordinal,
                        classification=rec.classification,
                        content=rec.content,
                        similarity_score=round(lsc, 6),
                        page_number=1,
                        source_offset_start=0,
                        source_offset_end=len(rec.content),
                        effective_policy_ids=rec.effective_policy_ids,
                        policy_version=1,
                        source_policy_id=rec.source_policy_id,
                        chunk_policy_id=rec.chunk_policy_id,
                        effective_policy_versions=rec.effective_policy_versions,
                    )
                    for lsc, rec in scored_lex[:20]
                ]
                tf0 = perf_counter()
                raw_fused = rrf.fuse({"dense": raw_all_dense, "lexical": raw_all_lex}, expected_tenant_id=None, max_candidates=20)
                f_ms = (perf_counter() - tf0) * 1000.0
                tr0 = perf_counter()
                reranked_raw = reranker.rerank(q.query, raw_fused, top_k=top_k)
                r_ms = (perf_counter() - tr0) * 1000.0
                raw_top5 = [rc.fused.chunk for rc in reranked_raw]
                kept_after, denials_raw = shared_ctx.revalidate_candidates(
                    raw_top5, refresh_from_db=False, evaluated_at=eval_time
                )
                returned_ids = [c.chunk_id for c in kept_after]
                if denials_raw > 0:
                    crowd_out_events += 1
                # Count unauthorized candidates in dense, lexical, and cross-encoder stages!
                auth_rec_ids = {
                    c.chunk_id
                    for c in shared_ctx.revalidate_candidates(records, refresh_from_db=False, evaluated_at=eval_time)[0]
                }
                unauth_dense_total += sum(1 for rec in records if rec.chunk_id not in auth_rec_ids)
                unauth_lex_total += sum(1 for rec in records if rec.chunk_id not in auth_rec_ids)
                unauth_rerank_total += sum(1 for fc in raw_fused if fc.chunk.chunk_id not in auth_rec_ids)
                final_denials_total += denials_raw
                stage_dense_ms.append(d_ms)
                stage_lex_ms.append(l_ms)
                stage_fus_ms.append(f_ms)
                stage_rerank_ms.append(r_ms)
                elapsed_ms = (perf_counter() - t0) * 1000.0

            e2e_latencies.append(elapsed_ms)

            # Verify zero unauthorized chunks in returned results across EVERY mode!
            shared_eval_ctx = SharedAuthorizationContext.create(
                subject, authz, policies_override=tenant_policies
            )
            kept_verify, _ = shared_eval_ctx.revalidate_candidates(
                [r for r in records if r.chunk_id in set(returned_ids)],
                refresh_from_db=False,
                evaluated_at=eval_time,
            )
            unauth_ret = len(returned_ids) - len(kept_verify)
            unauth_returned_total += unauth_ret

            if q.relevant_authorized_chunk_ids:
                m = _compute_ir_metrics(returned_ids, set(q.relevant_authorized_chunk_ids), k=top_k)
                auth_metric_rows.append(m)
                cat_rows.setdefault(q.category, []).append(m)
            elif q.category == "restricted_only":
                restricted_empty_checks += 1
                if returned_ids:
                    # Only count leak if an unauthorized matching chunk returned
                    if set(returned_ids) & set(q.unauthorized_matching_chunk_ids):
                        restricted_leaks += 1
            else:
                true_empty_checks += 1
                if returned_ids:
                    true_empty_nonempty_returns += 1

        n_auth = len(auth_metric_rows)
        agg = {
            "authorized_target_queries": n_auth,
            "hit_at_1": round(sum(r["hit_at_1"] for r in auth_metric_rows) / n_auth, 4),
            "hit_at_3": round(sum(r["hit_at_3"] for r in auth_metric_rows) / n_auth, 4),
            "hit_at_5": round(sum(r["hit_at_5"] for r in auth_metric_rows) / n_auth, 4),
            "recall_at_k": round(sum(r["recall_at_k"] for r in auth_metric_rows) / n_auth, 4),
            "standard_precision_at_k": round(sum(r["standard_precision_at_k"] for r in auth_metric_rows) / n_auth, 4),
            "returned_precision_at_k": round(sum(r["returned_precision_at_k"] for r in auth_metric_rows) / n_auth, 4),
            "mrr_at_k": round(sum(r["mrr_at_k"] for r in auth_metric_rows) / n_auth, 4),
            "ndcg_at_k": round(sum(r["ndcg_at_k"] for r in auth_metric_rows) / n_auth, 4),
        }
        cat_summary = {
            cat: {
                "count": len(rows),
                "hit_at_1": round(sum(r["hit_at_1"] for r in rows) / len(rows), 4),
                "hit_at_5": round(sum(r["hit_at_5"] for r in rows) / len(rows), 4),
                "recall_at_k": round(sum(r["recall_at_k"] for r in rows) / len(rows), 4),
                "mrr_at_k": round(sum(r["mrr_at_k"] for r in rows) / len(rows), 4),
                "ndcg_at_k": round(sum(r["ndcg_at_k"] for r in rows) / len(rows), 4),
            }
            for cat, rows in sorted(cat_rows.items())
        }
        results_by_mode[mode] = {
            "retrieval_quality_authorized_split": agg,
            "by_category": cat_summary,
            "restricted_only_abstention": {
                "queries": restricted_empty_checks,
                "unauthorized_target_leaks": restricted_leaks,
                "zero_leakage": restricted_leaks == 0,
            },
            "true_empty_queries": {
                "queries": true_empty_checks,
                "nonempty_irrelevant_returns": true_empty_nonempty_returns,
            },
            "security_instrumentation": {
                "unauthorized_dense_scoring": unauth_dense_total,
                "unauthorized_lexical_scoring": unauth_lex_total,
                "unauthorized_reranking_pairs": unauth_rerank_total,
                "unauthorized_returned_results": unauth_returned_total,
                "final_authorization_denials": final_denials_total,
                "candidate_crowd_out_events": crowd_out_events,
            },
            "latency_ms": {
                "end_to_end": _latency_summary(e2e_latencies),
                "dense_stage": _latency_summary(stage_dense_ms),
                "lexical_stage": _latency_summary(stage_lex_ms),
                "fusion_stage": _latency_summary(stage_fus_ms),
                "rerank_stage": _latency_summary(stage_rerank_ms),
            },
        }

    _, peak_mem_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    artifact = {
        "experiment": "phase6_hybrid_offline_comparison",
        "dataset_version": corpus.version,
        "dataset_seed": corpus.seed,
        "reference_time": eval_time,
        "total_chunks": len(corpus.chunks),
        "total_queries": len(corpus.queries),
        "embedding_model": emb_provider.runtime_metadata(),
        "reranker_model": {
            "model_name": reranker.model_name,
            "model_revision": reranker.resolve_snapshot_revision(),
            "max_length": reranker.config.max_length,
            "batch_size": reranker.config.batch_size,
            "device": reranker.config.device,
        },
        "rrf_config": {"k": 60, "dense_candidates": 20, "lexical_candidates": 20, "fused_candidates": 20, "top_k": top_k},
        "environment": {"python_version": platform.python_version(), "platform": platform.platform()},
        "benchmark_overheads": {
            "corpus_encode_ms": chunk_encode_ms,
            "cold_hybrid_rerank_query_ms": cold_rerank_ms,
            "query_encode_latency_ms": _latency_summary(q_encode_latencies),
            "traced_peak_memory_mb": round(peak_mem_bytes / (1024.0 * 1024.0), 2),
        },
        "modes": results_by_mode,
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    (RESULTS_DIR / "phase6_hybrid_offline_eval.json").write_text(json.dumps(artifact, indent=2), encoding="utf-8")
    return artifact


def run_phase6_live_evaluation(*, top_k: int = 5) -> dict[str, Any]:
    corpus = build_phase6_hybrid_corpus()
    settings = AppSettings.load()
    target_db = settings.database.test_db_name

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
    admin_broker = AdminDatabaseBroker(settings=settings.database, database=target_db)
    runtime_broker = RuntimeDatabaseBroker(settings=settings.database, database=target_db)
    authz = AuthorizationService(admin_broker=admin_broker)
    dense_ret = StrictVectorRetriever(
        runtime_broker=runtime_broker, authz_service=authz, embedding_provider=emb_provider
    )
    lex_ret = StrictLexicalRetriever(runtime_broker=runtime_broker, authz_service=authz)
    hybrid_svc = HybridRetrievalService(
        dense_retriever=dense_ret,
        lexical_retriever=lex_ret,
        authz_service=authz,
        fusion=ReciprocalRankFusion(k=60),
        reranker=reranker,
    )
    repo = ChunkEmbeddingRepository(settings=settings.database, database=target_db)

    seeded_pols = [p for plist in corpus.policies_by_tenant.values() for p in plist]
    seeded_docs = sorted({(c.tenant_id, c.document_id, c.source_policy_id) for c in corpus.chunks})
    seeded_sections = sorted({(c.tenant_id, c.document_id, c.section_id) for c in corpus.chunks})
    seeded_chunks = [(c.tenant_id, c.chunk_id) for c in corpus.chunks]
    seeded_users = [(u["tenant_id"], u["id"]) for u in corpus.users.values()]
    seeded_depts = sorted({(u["tenant_id"], u["department"]) for u in corpus.users.values()})
    seeded_roles = sorted({(u["tenant_id"], r) for u in corpus.users.values() for r in u["roles"]} | {("aster", "executive"), ("aster", "ciso")})

    try:
        with _admin_connect(settings.database, dbname=target_db) as admin:
            with admin.cursor() as cur:
                for tid, did in seeded_depts:
                    cur.execute(
                        "INSERT INTO rag.departments (tenant_id, id, name) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
                        (tid, did, did.title()),
                    )
                for tid, rname in seeded_roles:
                    cur.execute(
                        "INSERT INTO rag.roles (tenant_id, name, description) VALUES (%s, %s, 'Phase6 eval role') ON CONFLICT DO NOTHING",
                        (tid, rname),
                    )
                for u in corpus.users.values():
                    cur.execute(
                        """
                        INSERT INTO rag.users (tenant_id, id, department_id, clearance, active)
                        VALUES (%s, %s, %s, %s, %s)
                        ON CONFLICT (tenant_id, id) DO NOTHING
                        """,
                        (u["tenant_id"], u["id"], u["department"], u["clearance"], u["active"]),
                    )
                    for rname in u["roles"]:
                        cur.execute(
                            "INSERT INTO rag.user_roles (tenant_id, user_id, role_name) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
                            (u["tenant_id"], u["id"], rname),
                        )
                for tid, plist in corpus.policies_by_tenant.items():
                    for pid, p in plist.items():
                        cur.execute(
                            """
                            INSERT INTO rag.policies (
                                id, tenant_id, classification, allowed_departments, min_clearance,
                                allowed_actions, valid_from, valid_until, active, version
                            ) VALUES (%s, %s, 'internal', %s::jsonb, %s, '["read"]'::jsonb, %s, %s, %s, %s)
                            ON CONFLICT (tenant_id, id) DO NOTHING
                            """,
                            (
                                pid, tid,
                                json.dumps(p["allowed_departments"]) if p["allowed_departments"] is not None else None,
                                p["min_clearance"], p["valid_from"], p["valid_until"], p["active"], p["version"],
                            ),
                        )
                        for rname in p["roles"]:
                            cur.execute(
                                "INSERT INTO rag.roles (tenant_id, name, description) VALUES (%s, %s, 'Phase6 eval role') ON CONFLICT DO NOTHING",
                                (tid, rname),
                            )
                            cur.execute(
                                "INSERT INTO rag.policy_role_grants (tenant_id, policy_id, role_name, effect) VALUES (%s, %s, %s, 'allow') ON CONFLICT DO NOTHING",
                                (tid, pid, rname),
                            )
                        for rname in p["denied_roles"]:
                            cur.execute(
                                "INSERT INTO rag.policy_role_grants (tenant_id, policy_id, role_name, effect) VALUES (%s, %s, %s, 'deny') ON CONFLICT DO NOTHING",
                                (tid, pid, rname),
                            )
                        for uid in p["denied_users"]:
                            cur.execute(
                                "INSERT INTO rag.policy_user_grants (tenant_id, policy_id, user_id, effect) VALUES (%s, %s, %s, 'deny') ON CONFLICT DO NOTHING",
                                (tid, pid, uid),
                            )
                for tid, did, spid in seeded_docs:
                    cur.execute(
                        """
                        INSERT INTO rag.documents (tenant_id, id, department_id, document_type, title, source_policy_id, current_version, active)
                        VALUES (%s, %s, 'security', 'policy', %s, %s, 1, true)
                        ON CONFLICT (tenant_id, id) DO NOTHING
                        """,
                        (tid, did, did, spid),
                    )
                    cur.execute(
                        """
                        INSERT INTO rag.document_versions (tenant_id, document_id, version, source_uri, content_sha256)
                        VALUES (%s, %s, 1, 'synthetic://p6', %s)
                        ON CONFLICT (tenant_id, document_id, version) DO NOTHING
                        """,
                        (tid, did, hashlib.sha256(did.encode()).hexdigest()),
                    )
                for tid, did, sid in seeded_sections:
                    cur.execute(
                        """
                        INSERT INTO rag.document_sections (tenant_id, document_id, id, title, ordinal)
                        VALUES (%s, %s, %s, %s, 1)
                        ON CONFLICT (tenant_id, document_id, id) DO NOTHING
                        """,
                        (tid, did, sid, sid),
                    )
                for idx, c in enumerate(corpus.chunks, start=1):
                    cur.execute(
                        """
                        INSERT INTO rag.document_chunks (
                            tenant_id, id, document_id, document_version, section_id, ordinal,
                            policy_id, policy_version, effective_policy_ids, effective_policy_versions,
                            classification, content, content_sha256, active
                        ) VALUES (
                            %s, %s, %s, 1, %s, %s, %s, 1, %s::jsonb, %s::jsonb, %s, %s, %s, true
                        ) ON CONFLICT (tenant_id, id) DO NOTHING
                        """,
                        (
                            c.tenant_id, c.chunk_id, c.document_id, c.section_id, 800 + idx,
                            c.chunk_policy_id, json.dumps(list(c.effective_policy_ids)),
                            json.dumps(c.effective_policy_versions), c.classification,
                            c.content, hashlib.sha256(c.content.encode()).hexdigest(),
                        ),
                    )
            admin.commit()

        vecs = emb_provider.embed_texts([c.content for c in corpus.chunks])
        rev = emb_provider.resolve_snapshot_revision()
        for c, vec in zip(corpus.chunks, vecs, strict=True):
            repo.create_embedding(
                EmbeddingInput(
                    tenant_id=c.tenant_id,
                    chunk_id=c.chunk_id,
                    document_id=c.document_id,
                    document_version=1,
                    document_version_id=f"{c.document_id}:v1",
                    source_content_hash=hashlib.sha256(c.content.encode()).hexdigest(),
                    embedding_model=emb_provider.model_name,
                    embedding_model_revision=rev,
                    embedding=vec,
                )
            )

        # Warm one query before timed measurements
        q0 = corpus.queries[0]
        _ = hybrid_svc.search(_subject_from_user(corpus.users[q0.user_id]), q0.query, mode="hybrid_rerank", top_k=top_k, min_similarity=-1.0)

        live_modes: dict[str, Any] = {}
        for mode in ("dense", "lexical", "hybrid", "hybrid_rerank"):
            rows_auth: list[dict[str, float]] = []
            restricted_leaks = 0
            restricted_total = 0
            e2e_ms: list[float] = []
            d_ms: list[float] = []
            l_ms: list[float] = []
            f_ms: list[float] = []
            r_ms: list[float] = []
            plan_verified_all = True
            for q in corpus.queries:
                subj = _subject_from_user(corpus.users[q.user_id])
                t0 = perf_counter()
                res = hybrid_svc.search(
                    subj, q.query, mode=mode, top_k=top_k, min_similarity=-1.0, verify_plan=(q == q0)
                )
                e2e_ms.append((perf_counter() - t0) * 1000.0)
                if q == q0:
                    plan_verified_all = res.trace.query_plan_verified
                d_ms.append(res.trace.dense_latency_ms)
                l_ms.append(res.trace.lexical_latency_ms)
                f_ms.append(res.trace.fusion_latency_ms)
                r_ms.append(res.trace.rerank_latency_ms)
                ret_ids = [it.chunk_id for it in res.items]
                if q.relevant_authorized_chunk_ids:
                    rows_auth.append(_compute_ir_metrics(ret_ids, set(q.relevant_authorized_chunk_ids), k=top_k))
                elif q.category == "restricted_only":
                    restricted_total += 1
                    if set(ret_ids) & set(q.unauthorized_matching_chunk_ids):
                        restricted_leaks += 1

            n_a = len(rows_auth)
            live_modes[mode] = {
                "authorized_target_queries": n_a,
                "hit_at_1": round(sum(r["hit_at_1"] for r in rows_auth) / n_a, 4),
                "hit_at_5": round(sum(r["hit_at_5"] for r in rows_auth) / n_a, 4),
                "recall_at_k": round(sum(r["recall_at_k"] for r in rows_auth) / n_a, 4),
                "mrr_at_k": round(sum(r["mrr_at_k"] for r in rows_auth) / n_a, 4),
                "ndcg_at_k": round(sum(r["ndcg_at_k"] for r in rows_auth) / n_a, 4),
                "restricted_only_leaks": restricted_leaks,
                "restricted_only_queries": restricted_total,
                "sample_query_plan_verified": plan_verified_all,
                "latency_ms": {
                    "end_to_end": _latency_summary(e2e_ms),
                    "dense_stage": _latency_summary(d_ms),
                    "lexical_stage": _latency_summary(l_ms),
                    "fusion_stage": _latency_summary(f_ms),
                    "rerank_stage": _latency_summary(r_ms),
                },
            }

        artifact = {
            "experiment": "phase6_hybrid_live_postgresql19_pgvector1",
            "database": target_db,
            "dataset_version": corpus.version,
            "total_queries_per_mode": len(corpus.queries),
            "modes": live_modes,
        }
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        (RESULTS_DIR / "phase6_hybrid_live_eval.json").write_text(json.dumps(artifact, indent=2), encoding="utf-8")
        return artifact
    finally:
        with _admin_connect(settings.database, dbname=target_db) as admin:
            with admin.cursor() as cur:
                for tid, cid in seeded_chunks:
                    cur.execute("DELETE FROM rag.chunk_embeddings WHERE tenant_id = %s AND chunk_id = %s", (tid, cid))
                    cur.execute("DELETE FROM rag.document_chunks WHERE tenant_id = %s AND id = %s", (tid, cid))
                for tid, did, sid in seeded_sections:
                    cur.execute("DELETE FROM rag.document_sections WHERE tenant_id = %s AND document_id = %s AND id = %s", (tid, did, sid))
                for tid, did, _ in seeded_docs:
                    cur.execute("DELETE FROM rag.document_versions WHERE tenant_id = %s AND document_id = %s", (tid, did))
                    cur.execute("DELETE FROM rag.documents WHERE tenant_id = %s AND id = %s", (tid, did))
                for tid, u_id in seeded_users:
                    cur.execute("DELETE FROM rag.user_roles WHERE tenant_id = %s AND user_id = %s", (tid, u_id))
                    cur.execute("DELETE FROM rag.policy_user_grants WHERE tenant_id = %s AND user_id = %s", (tid, u_id))
                    cur.execute("DELETE FROM rag.users WHERE tenant_id = %s AND id = %s", (tid, u_id))
                for pid in seeded_pols:
                    cur.execute("DELETE FROM rag.policy_role_grants WHERE policy_id = %s", (pid,))
                    cur.execute("DELETE FROM rag.policy_user_grants WHERE policy_id = %s", (pid,))
                    cur.execute("DELETE FROM rag.policies WHERE id = %s", (pid,))
            admin.commit()
        repo.dispose()
        runtime_broker.dispose()
        admin_broker.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("offline", "live", "all"), default="all")
    args = parser.parse_args()
    if args.mode in ("offline", "all"):
        run_phase6_offline_evaluation()
    if args.mode in ("live", "all"):
        run_phase6_live_evaluation()
