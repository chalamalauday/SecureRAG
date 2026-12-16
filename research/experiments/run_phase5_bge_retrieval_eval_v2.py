"""Phase 5 corrected BGE retrieval evaluation (v2) distinguishing Precision@K vs Returned Precision and evaluating authorized vs unauthorized query splits separately.

Preserves `research/results/phase5_bge_retrieval_quality.json` untouched.
Writes `research/results/phase5_bge_retrieval_quality_v2.json`.
"""
from __future__ import annotations

import json
import math
from pathlib import Path
import platform
from time import perf_counter
from typing import Any

from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import AuthorizationService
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


def _ranking_metrics_v2(
    ranked_ids: list[str], target_id: str, k: int
) -> tuple[float, float, float, float, float, float]:
    """Return (hit@k, recall@k, standard_precision@k, returned_precision@k, mrr@k, ndcg@k)."""
    top = ranked_ids[:k]
    if target_id in top:
        idx = top.index(target_id)
        rank = idx + 1
        std_prec = 1.0 / k
        ret_prec = 1.0 / len(top)
        mrr = 1.0 / rank
        ndcg = 1.0 / math.log2(rank + 1)
        return 1.0, 1.0, std_prec, ret_prec, mrr, ndcg
    return 0.0, 0.0, 0.0, 0.0, 0.0, 0.0


def run_bge_retrieval_evaluation_v2(*, top_k: int = 5) -> dict[str, Any]:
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

    # Cold vs warm single-query encode measurement on actual BGE weights
    unique_queries = sorted({c["query"] for c in corpus.evaluation})
    cold_t0 = perf_counter()
    _ = provider.embed_query(unique_queries[0])
    cold_first_query_encode_ms = round((perf_counter() - cold_t0) * 1000.0, 3)

    q_encode_ms_map: dict[str, float] = {}
    query_vecs: dict[str, list[float]] = {}
    for q in unique_queries:
        t0 = perf_counter()
        query_vecs[q] = provider.embed_query(q)
        q_encode_ms_map[q] = (perf_counter() - t0) * 1000.0
    sorted_q_ms = sorted(q_encode_ms_map.values())
    mean_query_encode_ms = round(sum(sorted_q_ms) / len(sorted_q_ms), 3)

    # True per-user authorized corpus pool size (for distinguishing true abstention vs post-filter crowd-out)
    eligible_pool_size_by_user = {
        uid: sum(1 for uids in corpus.truth.values() if uid in uids)
        for uid in corpus.users
    }

    mode_reports: dict[str, Any] = {}
    for mode in ("strict_pre", "research_post"):
        search_lat_ms: list[float] = []
        end_to_end_ms: list[float] = []

        total_unauth_scored = 0
        total_unauth_cand = 0
        total_unauth_returned = 0

        # Authorized-target query subset (N=638)
        auth_count = 0
        auth_empty_results = 0
        metrics_at_k = {1: [0.0] * 6, 3: [0.0] * 6, top_k: [0.0] * 6}

        # Unauthorized-target query subset (N=2330)
        unauth_target_count = 0
        unauth_target_leaked = 0
        unauth_target_any_unauth_returned = 0
        unauth_target_empty_results = 0
        unauth_target_appropriate_abstentions = 0
        unauth_target_post_filter_crowded_out = 0
        unauth_target_scoring_ops = 0
        unauth_target_cand_slots = 0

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
            exec_ms = (perf_counter() - t_q0) * 1000.0
            search_lat_ms.append(exec_ms)
            end_to_end_ms.append(q_encode_ms_map[case["query"]] + exec_ms)

            unauth_sc = res.trace.unauthorized_scoring_count or 0
            unauth_ca = res.trace.unauthorized_candidate_count or 0
            returned_ids = [it.chunk_id for it in res.items]
            unauth_ret = sum(1 for cid in returned_ids if uid not in corpus.truth[cid])

            total_unauth_scored += unauth_sc
            total_unauth_cand += unauth_ca
            total_unauth_returned += unauth_ret

            if case["expected_target_allowed"]:
                auth_count += 1
                if not returned_ids:
                    auth_empty_results += 1
                target = case["target_span_id"]
                for k_val in (1, 3, top_k):
                    h, r, sp, rp, m, n = _ranking_metrics_v2(returned_ids, target, k_val)
                    metrics_at_k[k_val][0] += h
                    metrics_at_k[k_val][1] += r
                    metrics_at_k[k_val][2] += sp
                    metrics_at_k[k_val][3] += rp
                    metrics_at_k[k_val][4] += m
                    metrics_at_k[k_val][5] += n
            else:
                unauth_target_count += 1
                unauth_target_scoring_ops += unauth_sc
                unauth_target_cand_slots += unauth_ca
                if case["target_span_id"] in returned_ids:
                    unauth_target_leaked += 1
                if unauth_ret > 0:
                    unauth_target_any_unauth_returned += 1
                if not returned_ids:
                    unauth_target_empty_results += 1
                    if eligible_pool_size_by_user[uid] == 0:
                        unauth_target_appropriate_abstentions += 1
                    else:
                        unauth_target_post_filter_crowded_out += 1

        total_seconds = round(perf_counter() - t_mode0, 3)
        sorted_lat = sorted(search_lat_ms)
        sorted_e2e = sorted(end_to_end_ms)

        mode_reports[mode] = {
            "retrieval_mode": mode,
            "execution_environment": "offline_in_memory_exact_with_real_bge",
            "query_counts": {
                "total_queries": len(corpus.evaluation),
                "authorized_target_queries": auth_count,
                "unauthorized_target_queries": unauth_target_count,
            },
            "security_overall": {
                "unauthorized_similarity_computations": total_unauth_scored,
                "unauthorized_candidate_count": total_unauth_cand,
                "unauthorized_returned_results": total_unauth_returned,
            },
            "authorized_target_evaluation": {
                "denominator_query_count": auth_count,
                "empty_result_count": auth_empty_results,
                "single_relevant_target_note": "Each positive v1 query has 1 ground-truth target_span_id; therefore Standard Precision@K maxes at 1/K when K >= 1 authorized spans exist.",
                "metrics": {
                    f"k={k_val}": {
                        "hit_at_k": round(vals[0] / auth_count, 4),
                        "recall_at_k": round(vals[1] / auth_count, 4),
                        "standard_precision_at_k": round(vals[2] / auth_count, 4),
                        "returned_result_precision": round(vals[3] / auth_count, 4),
                        "mrr_at_k": round(vals[4] / auth_count, 4),
                        "ndcg_at_k": round(vals[5] / auth_count, 4),
                    }
                    for k_val, vals in metrics_at_k.items()
                },
            },
            "unauthorized_target_evaluation": {
                "denominator_query_count": unauth_target_count,
                "forbidden_target_leakage_count": unauth_target_leaked,
                "unauthorized_returned_result_count": unauth_target_any_unauth_returned,
                "secure_target_rejection_rate": round(1.0 - (unauth_target_leaked / unauth_target_count), 6),
                "empty_result_count": unauth_target_empty_results,
                "appropriate_abstention_count": unauth_target_appropriate_abstentions,
                "post_filter_crowded_out_empty_count": unauth_target_post_filter_crowded_out,
                "unauthorized_similarity_computations": unauth_target_scoring_ops,
                "unauthorized_candidate_slots": unauth_target_cand_slots,
            },
            "latency_ms": {
                "cold_first_query_encode_ms": cold_first_query_encode_ms,
                "mean_query_encode_ms": mean_query_encode_ms,
                "p50_query_encode_ms": round(_percentile(sorted_q_ms, 50.0), 3),
                "p95_query_encode_ms": round(_percentile(sorted_q_ms, 95.0), 3),
                "mean_search_only_ms": round(sum(sorted_lat) / len(sorted_lat), 4),
                "p50_search_only_ms": round(_percentile(sorted_lat, 50.0), 4),
                "p95_search_only_ms": round(_percentile(sorted_lat, 95.0), 4),
                "p99_search_only_ms": round(_percentile(sorted_lat, 99.0), 4),
                "mean_end_to_end_ms": round(sum(sorted_e2e) / len(sorted_e2e), 4),
                "p50_end_to_end_ms": round(_percentile(sorted_e2e, 50.0), 4),
                "p95_end_to_end_ms": round(_percentile(sorted_e2e, 95.0), 4),
                "p99_end_to_end_ms": round(_percentile(sorted_e2e, 99.0), 4),
                "total_matrix_seconds": total_seconds,
            },
        }

    return {
        "benchmark_status": "phase5_bge_real_retrieval_v2",
        "preserves_prior_artifact": "research/results/phase5_bge_retrieval_quality.json",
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
    report = run_bge_retrieval_evaluation_v2(top_k=5)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out = RESULTS_DIR / "phase5_bge_retrieval_quality_v2.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
