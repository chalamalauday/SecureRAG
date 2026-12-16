"""Task 9 real BAAI/bge-small-en-v1.5 retrieval quality & security evaluation."""
from __future__ import annotations

import json
import math
from pathlib import Path
import platform
from time import perf_counter
from typing import Any

from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import AuthorizationService, EvaluationContext
from backend.app.core.config import DATASET_DIR, DEFAULT_REFERENCE_TIME, REPO_ROOT
from backend.app.embeddings.provider import (
    BGE_V15_QUERY_INSTRUCTION,
    DEFAULT_PINNED_BGE_REVISION,
    EmbeddingConfig,
    SentenceTransformerEmbeddingProvider,
)
from backend.app.retrieval.baseline import Corpus
from backend.app.retrieval.strict_retriever import IndexedVectorRecord, InMemoryStrictVectorRetriever

RESULTS_DIR = REPO_ROOT / "research" / "results"


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    rank = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = int(rank)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = rank - lo
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac


def _ranking_metrics(
    ranked_ids: list[str], target_id: str, k: int
) -> tuple[float, float, float, float, float]:
    """Return (hit@k, recall@k, precision@k, mrr@k, ndcg@k) for single target."""
    top = ranked_ids[:k]
    if target_id in top:
        idx = top.index(target_id)
        rank = idx + 1
        prec = 1.0 / len(top)
        mrr = 1.0 / rank
        ndcg = 1.0 / math.log2(rank + 1)
        return 1.0, 1.0, prec, mrr, ndcg
    return 0.0, 0.0, 0.0, 0.0, 0.0


def run_bge_retrieval_evaluation(*, top_k: int = 5) -> dict[str, Any]:
    corpus = Corpus(DATASET_DIR)
    provider = SentenceTransformerEmbeddingProvider(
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
    meta = provider.runtime_metadata()

    # Encode all 106 passages once with real BGE-small
    t_enc_docs0 = perf_counter()
    chunk_vecs = provider.embed_texts([sp["text"] for sp in corpus.spans])
    doc_encode_seconds = round(perf_counter() - t_enc_docs0, 4)

    records: list[IndexedVectorRecord] = []
    for sp, vec in zip(corpus.spans, chunk_vecs, strict=True):
        doc = corpus.documents[sp["document_id"]]
        records.append(
            IndexedVectorRecord(
                chunk_id=sp["id"],
                tenant_id=sp["tenant_id"],
                document_id=sp["document_id"],
                document_version=1,
                section_id=sp["section_id"],
                ordinal=sp["order"],
                classification="restricted",
                content=sp["text"],
                source_policy_id=doc["source_policy_id"],
                chunk_policy_id=sp["policy_id"],
                effective_policy_ids=(sp["policy_id"],),
                effective_policy_versions={sp["policy_id"]: corpus.policies[sp["policy_id"]]["version"]},
                document_active=doc.get("active", True),
                chunk_active=sp.get("active", True),
                embedding=tuple(vec),
            )
        )

    policies_by_tenant: dict[str, dict[str, dict[str, Any]]] = {}
    for pid, pol in corpus.policies.items():
        policies_by_tenant.setdefault(pol["tenant_id"], {})[pid] = pol

    retriever = InMemoryStrictVectorRetriever(
        records=records,
        policies_by_tenant=policies_by_tenant,
        authz_service=AuthorizationService(),
        embedding_provider=provider,
    )

    subjects = {
        uid: AuthenticatedSubject(
            user_id=u["id"],
            tenant_id=u["tenant_id"],
            department_id=u["department"],
            clearance=u["clearance"],
            active=u["active"],
            roles=frozenset(u["roles"]),
            projects=frozenset(u["projects"]),
            oidc_sub=u["id"],
        )
        for uid, u in corpus.users.items()
    }

    # Pre-encode the 106 unique queries cleanly while measuring uncached query-encode latency
    unique_queries = sorted({c["query"] for c in corpus.evaluation})
    q_encode_ms: list[float] = []
    query_vecs: dict[str, list[float]] = {}
    for q in unique_queries:
        t0 = perf_counter()
        query_vecs[q] = provider.embed_query(q)
        q_encode_ms.append((perf_counter() - t0) * 1000.0)
    mean_query_encode_ms = round(sum(q_encode_ms) / len(q_encode_ms), 3)

    mode_reports: dict[str, Any] = {}
    for mode in ("strict_pre", "research_post"):
        search_lat_ms: list[float] = []
        total_unauth_scored = 0
        total_unauth_cand = 0
        total_unauth_returned = 0
        positive_count = 0
        negative_count = 0
        metrics_at_k = {1: [0.0] * 5, 3: [0.0] * 5, top_k: [0.0] * 5}
        missed_cases: list[dict[str, Any]] = []

        t_mode0 = perf_counter()
        for case in corpus.evaluation:
            uid = case["user_id"]
            qvec = query_vecs[case["query"]]
            t_q0 = perf_counter()
            res = retriever.search(
                subjects[uid],
                case["query"],
                mode=mode,
                top_k=top_k,
                min_similarity=-1.0,
                allow_insecure_research_mode=(mode == "research_post"),
                query_vector=qvec,
                evaluated_at=DEFAULT_REFERENCE_TIME,
            )
            search_lat_ms.append((perf_counter() - t_q0) * 1000.0)

            total_unauth_scored += res.trace.unauthorized_scoring_count or 0
            total_unauth_cand += res.trace.unauthorized_candidate_count or 0
            returned_ids = [it.chunk_id for it in res.items]
            total_unauth_returned += sum(1 for cid in returned_ids if uid not in corpus.truth[cid])

            if case["expected_target_allowed"]:
                positive_count += 1
                target = case["target_span_id"]
                for k_val in (1, 3, top_k):
                    h, r, p, m, n = _ranking_metrics(returned_ids, target, k_val)
                    metrics_at_k[k_val][0] += h
                    metrics_at_k[k_val][1] += r
                    metrics_at_k[k_val][2] += p
                    metrics_at_k[k_val][3] += m
                    metrics_at_k[k_val][4] += n
                if target not in returned_ids[:top_k] and len(missed_cases) < 5:
                    missed_cases.append({"user_id": uid, "query": case["query"], "target": target, "top_k_ids": returned_ids})
            else:
                negative_count += 1

        total_seconds = round(perf_counter() - t_mode0, 3)
        sorted_lat = sorted(search_lat_ms)
        mean_search_ms = sum(sorted_lat) / len(sorted_lat)
        mode_reports[mode] = {
            "retrieval_mode": mode,
            "total_queries": len(corpus.evaluation),
            "positive_queries": positive_count,
            "negative_queries": negative_count,
            "unauthorized_scoring_count": total_unauth_scored,
            "unauthorized_candidate_count": total_unauth_cand,
            "unauthorized_returned_count": total_unauth_returned,
            "ranking_metrics": {
                f"k={k_val}": {
                    "hit_at_k": round(vals[0] / positive_count, 4),
                    "recall_at_k": round(vals[1] / positive_count, 4),
                    "precision_at_k": round(vals[2] / positive_count, 4),
                    "mrr_at_k": round(vals[3] / positive_count, 4),
                    "ndcg_at_k": round(vals[4] / positive_count, 4),
                }
                for k_val, vals in metrics_at_k.items()
            },
            "missed_sample_count": len(missed_cases),
            "missed_samples": missed_cases,
            "latency_ms": {
                "mean_query_encode_ms": mean_query_encode_ms,
                "mean_search_exec_ms": round(mean_search_ms, 4),
                "mean_end_to_end_est_ms": round(mean_query_encode_ms + mean_search_ms, 3),
                "p95_search_exec_ms": round(_percentile(sorted_lat, 95.0), 4),
                "p99_search_exec_ms": round(_percentile(sorted_lat, 99.0), 4),
                "total_matrix_seconds": total_seconds,
            },
        }

    return {
        "benchmark_status": "phase5_bge_real_retrieval_v1",
        "model": meta,
        "dataset_version": "v1",
        "reference_time": DEFAULT_REFERENCE_TIME,
        "top_k": top_k,
        "passage_count": len(records),
        "passage_batch_encode_seconds": doc_encode_seconds,
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
        },
        "modes": mode_reports,
    }


def main() -> None:
    report = run_bge_retrieval_evaluation(top_k=5)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out = RESULTS_DIR / "phase5_bge_retrieval_quality.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
