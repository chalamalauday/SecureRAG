"""Live PostgreSQL 19 + pgvector Task 9 benchmark using StrictVectorRetriever + BAAI/bge-small-en-v1.5."""
from __future__ import annotations

import json
import math
import platform
from time import perf_counter
from typing import Any

from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import AuthorizationService
from backend.app.core.config import DATASET_DIR, REPO_ROOT
from backend.app.core.settings import AppSettings
from backend.app.database.session import AdminDatabaseBroker, IngestorDatabaseBroker, RuntimeDatabaseBroker
from backend.app.embeddings.provider import (
    BGE_V15_QUERY_INSTRUCTION,
    DEFAULT_PINNED_BGE_REVISION,
    EmbeddingConfig,
    SentenceTransformerEmbeddingProvider,
)
from backend.app.embeddings.service import EmbeddingIndexingService
from backend.app.retrieval.baseline import Corpus
from backend.app.retrieval.strict_retriever import StrictVectorRetriever

RESULTS_DIR = REPO_ROOT / "research" / "results"


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    rank = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = int(rank)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = rank - lo
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac


def run_live_pgvector_benchmark(*, top_k: int = 5) -> dict[str, Any]:
    settings = AppSettings.load()
    target_db = settings.database.test_db_name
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
    admin_broker = AdminDatabaseBroker(settings=settings.database, database=target_db)
    ingestor_broker = IngestorDatabaseBroker(settings=settings.database, database=target_db)
    runtime_broker = RuntimeDatabaseBroker(settings=settings.database, database=target_db)
    indexer = EmbeddingIndexingService(
        db_settings=settings.database,
        database=target_db,
        ingestor_broker=ingestor_broker,
        provider=provider,
    )
    authz = AuthorizationService(admin_broker=admin_broker)
    retriever = StrictVectorRetriever(
        runtime_broker=runtime_broker,
        authz_service=authz,
        embedding_provider=provider,
    )

    try:
        for t_id in ("aster", "birch"):
            indexer.index_tenant_chunks(t_id, reembed_existing=True)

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

        # Measure live end-to-end PG retrieval over representative subset + all 638 positive queries
        # Warm single call first
        _ = retriever.search(subjects["aster-hr-employee"], "annual leave policy", top_k=top_k, min_similarity=-1.0)

        lat_ms: list[float] = []
        auth_count = 0
        hits_1 = hits_5 = mrr_sum = ndcg_sum = std_prec5_sum = ret_prec5_sum = 0.0
        unauth_returned = 0
        final_denials = 0
        sample_plan: dict[str, Any] = {}

        t_all0 = perf_counter()
        # Run all 638 positive queries + 212 inactive queries + 106 cross-tenant sample queries cleanly live against PostgreSQL
        eval_cases = [c for c in corpus.evaluation if c["expected_target_allowed"]]
        eval_cases += [c for c in corpus.evaluation if c["user_id"] in {"aster-inactive", "birch-inactive"}]
        eval_cases += [c for c in corpus.evaluation if c["user_id"] == "aster-hr-employee" and not c["expected_target_allowed"]][:106]

        for idx, case in enumerate(eval_cases):
            uid = case["user_id"]
            t0 = perf_counter()
            res = retriever.search(
                subjects[uid],
                case["query"],
                top_k=top_k,
                min_similarity=-1.0,
                verify_plan=(idx == 0),
            )
            lat_ms.append((perf_counter() - t0) * 1000.0)
            if idx == 0:
                sample_plan = res.trace.query_plan_summary
            final_denials += res.trace.final_authorization_denials
            ret_ids = [it.chunk_id for it in res.items]
            unauth_returned += sum(1 for cid in ret_ids if uid not in corpus.truth[cid])

            if case["expected_target_allowed"]:
                auth_count += 1
                target = case["target_span_id"]
                if target in ret_ids:
                    rank = ret_ids.index(target) + 1
                    hits_5 += 1.0
                    if rank == 1:
                        hits_1 += 1.0
                    mrr_sum += 1.0 / rank
                    ndcg_sum += 1.0 / math.log2(rank + 1)
                    std_prec5_sum += 1.0 / top_k
                    ret_prec5_sum += 1.0 / len(ret_ids)

        total_sec = round(perf_counter() - t_all0, 3)
        sorted_lat = sorted(lat_ms)
        return {
            "benchmark_status": "phase5b_pgvector_live_retrieval",
            "execution_environment": "live_postgresql_19_pgvector_1_0_0_strict_pre",
            "target_database": target_db,
            "model": meta,
            "queries_executed": len(eval_cases),
            "authorized_target_queries": auth_count,
            "unauthorized_returned_results": unauth_returned,
            "final_authorization_denials": final_denials,
            "authorized_target_metrics_at_k5": {
                "hit_at_1": round(hits_1 / auth_count, 4),
                "hit_at_5": round(hits_5 / auth_count, 4),
                "recall_at_5": round(hits_5 / auth_count, 4),
                "standard_precision_at_5": round(std_prec5_sum / auth_count, 4),
                "returned_result_precision": round(ret_prec5_sum / auth_count, 4),
                "mrr_at_5": round(mrr_sum / auth_count, 4),
                "ndcg_at_5": round(ndcg_sum / auth_count, 4),
            },
            "end_to_end_live_latency_ms": {
                "mean_ms": round(sum(sorted_lat) / len(sorted_lat), 2),
                "p50_ms": round(_percentile(sorted_lat, 50.0), 2),
                "p95_ms": round(_percentile(sorted_lat, 95.0), 2),
                "p99_ms": round(_percentile(sorted_lat, 99.0), 2),
                "total_elapsed_seconds": total_sec,
            },
            "verified_query_plan_summary": sample_plan,
            "environment": {
                "python_version": platform.python_version(),
                "platform": platform.platform(),
            },
        }
    finally:
        admin_broker.dispose()
        ingestor_broker.dispose()
        runtime_broker.dispose()


def main() -> None:
    report = run_live_pgvector_benchmark(top_k=5)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out = RESULTS_DIR / "phase5b_pgvector_live_benchmark.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
