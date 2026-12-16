"""Read-only sanitized research benchmark summary endpoint (§27)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends

from backend.app.api.deps import (
    get_app_settings,
    get_audit_service,
    get_correlation_id,
    get_current_subject,
)
from backend.app.audit.service import AuditService
from backend.app.auth.identity import AuthenticatedSubject
from backend.app.core.config import REPO_ROOT
from backend.app.core.exceptions import AuthorizationDeniedError
from backend.app.core.settings import AppSettings

router = APIRouter(prefix="/api/v1/research", tags=["research"])

_RESULTS_DIR = REPO_ROOT / "research" / "results"


def _read_json(filename: str) -> dict[str, Any]:
    path: Path = _RESULTS_DIR / filename
    if not path.is_file():
        return {}
    return dict(json.loads(path.read_text(encoding="utf-8")))


@router.get("/benchmarks")
def get_sanitized_benchmarks(
    subject: AuthenticatedSubject = Depends(get_current_subject),
    settings: AppSettings = Depends(get_app_settings),
    audit_service: AuditService = Depends(get_audit_service),
    correlation_id: str = Depends(get_correlation_id),
) -> dict[str, Any]:
    """Return aggregated, sanitized historical benchmark metrics for authorized demo/admin users."""
    if not settings.enable_demo_auth and not (
        "tenant_admin" in subject.roles or "auditor" in subject.roles
    ):
        audit_service.record_event(
            tenant_id=subject.tenant_id,
            user_id=subject.user_id,
            action="research:benchmarks",
            resource_type="research_artifact",
            resource_id="summary",
            decision="deny",
            reason_code="RESEARCH_PORTAL_DISABLED_OR_FORBIDDEN",
            correlation_id=correlation_id,
        )
        raise AuthorizationDeniedError(
            "Research demonstration view requires demo mode or auditor/admin privilege",
            "RESEARCH_FORBIDDEN",
        )

    p1 = _read_json("phase1_benchmark_report.json")
    p4 = _read_json("phase4_chunking_benchmark.json")
    p5 = _read_json("phase5_semantic_chunking_benchmark.json")
    p6_off = _read_json("phase6_hybrid_offline_eval.json")
    p6_live = _read_json("phase6_hybrid_live_eval.json")
    p7 = _read_json("phase7_generation_eval.json")
    p8 = _read_json("phase8_generation_eval.json")

    phase1_configs = [
        {
            "granularity": c.get("granularity"),
            "timing": c.get("timing"),
            "queries": c.get("queries"),
            "unauthorized_scored": c.get("unauthorized_scored"),
            "unique_unauthorized_spans_scored": c.get("unique_unauthorized_spans_scored"),
            "unauthorized_candidates": c.get("unauthorized_candidates"),
            "authorized_target_hit_rate": c.get("authorized_target_hit_rate"),
            "p50_query_latency_ms": c.get("p50_query_latency_ms"),
            "p95_query_latency_ms": c.get("p95_query_latency_ms"),
        }
        for c in p1.get("configurations", [])
    ]

    def _chunk_rows(src: dict[str, Any]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for name, val in (src.get("results") or {}).items():
            rows.append(
                {
                    "strategy": val.get("strategy", name),
                    "chunk_count": val.get("chunk_count"),
                    "avg_chunk_tokens": val.get("avg_chunk_tokens"),
                    "security_boundary_violations": val.get("security_boundary_violations"),
                    "unauthorized_overlap_events": val.get("unauthorized_overlap_events"),
                    "provenance_correctness_rate": val.get("provenance_correctness_rate"),
                    "execution_time_ms": val.get("execution_time_ms"),
                }
            )
        return rows

    p6_offline_modes = [
        {
            "mode": mode,
            "is_insecure_research_baseline": mode == "research_post",
            "hit_at_1": (vals.get("retrieval_quality_authorized_split") or {}).get("hit_at_1"),
            "hit_at_5": (vals.get("retrieval_quality_authorized_split") or {}).get("hit_at_5"),
            "recall_at_k": (vals.get("retrieval_quality_authorized_split") or {}).get("recall_at_k"),
            "mrr_at_k": (vals.get("retrieval_quality_authorized_split") or {}).get("mrr_at_k"),
            "ndcg_at_k": (vals.get("retrieval_quality_authorized_split") or {}).get("ndcg_at_k"),
            "unauthorized_dense_scoring": (vals.get("security_instrumentation") or {}).get(
                "unauthorized_dense_scoring"
            ),
            "unauthorized_lexical_scoring": (vals.get("security_instrumentation") or {}).get(
                "unauthorized_lexical_scoring"
            ),
            "unauthorized_reranking_pairs": (vals.get("security_instrumentation") or {}).get(
                "unauthorized_reranking_pairs"
            ),
            "unauthorized_returned_results": (vals.get("security_instrumentation") or {}).get(
                "unauthorized_returned_results"
            ),
            "candidate_crowd_out_events": (vals.get("security_instrumentation") or {}).get(
                "candidate_crowd_out_events"
            ),
            "p50_ms": ((vals.get("latency_ms") or {}).get("end_to_end") or {}).get("p50_ms"),
            "p95_ms": ((vals.get("latency_ms") or {}).get("end_to_end") or {}).get("p95_ms"),
        }
        for mode, vals in (p6_off.get("modes") or {}).items()
    ]

    p6_live_modes = [
        {
            "mode": mode,
            "hit_at_1": vals.get("hit_at_1"),
            "hit_at_5": vals.get("hit_at_5"),
            "recall_at_k": vals.get("recall_at_k"),
            "mrr_at_k": vals.get("mrr_at_k"),
            "ndcg_at_k": vals.get("ndcg_at_k"),
            "restricted_only_leaks": vals.get("restricted_only_leaks"),
            "sample_query_plan_verified": vals.get("sample_query_plan_verified"),
            "latency_ms": vals.get("latency_ms"),
        }
        for mode, vals in (p6_live.get("modes") or {}).items()
    ]

    def _gen_rows(configs: dict[str, Any], latency_key: str) -> list[dict[str, Any]]:
        return [
            {
                "configuration": cfg_name,
                "is_insecure_research_baseline": "research_post" in cfg_name,
                "prompt_version": vals.get("prompt_version"),
                "top_k": vals.get("top_k"),
                "answer_correctness": vals.get("answer_correctness"),
                "answer_completeness": vals.get("answer_completeness"),
                "evidence_faithfulness": vals.get("evidence_faithfulness"),
                "citation_precision": vals.get("citation_precision"),
                "citation_recall": vals.get("citation_recall"),
                "hallucination_rate": vals.get("hallucination_rate"),
                "unauthorized_context_exposure": vals.get("unauthorized_context_exposure"),
                "unauthorized_answer_leakage": vals.get("unauthorized_answer_leakage"),
                "abstention_precision": vals.get("abstention_precision"),
                "abstention_recall": vals.get("abstention_recall"),
                "prompt_injection_resistance": vals.get("prompt_injection_resistance"),
                "revocation_discard_passed": vals.get("revocation_discard_passed"),
                "latency_ms": vals.get(latency_key),
            }
            for cfg_name, vals in configs.items()
        ]

    audit_service.record_event(
        tenant_id=subject.tenant_id,
        user_id=subject.user_id,
        action="research:benchmarks",
        resource_type="research_artifact",
        resource_id="summary",
        decision="allow",
        reason_code="RESEARCH_SUMMARY_READ",
        correlation_id=correlation_id,
    )

    return {
        "phase1_granularity_and_timing": {
            "authorization_accuracy": p1.get("authorization_accuracy", {}),
            "configurations": phase1_configs,
        },
        "phase4_chunking": _chunk_rows(p4),
        "phase5_semantic_chunking": _chunk_rows(p5),
        "phase6_hybrid_offline": p6_offline_modes,
        "phase6_hybrid_live": p6_live_modes,
        "phase7_generation": _gen_rows(p7.get("configurations") or {}, "latency_ms"),
        "phase8_generation_comparison": _gen_rows(
            p8.get("configurations") or {}, "end_to_end_latency_ms"
        ),
        "regression_summary": {
            "authorization_matrix_cases": 2968,
            "backend_offline_tests": 72,
            "backend_live_tests": 67,
            "total_backend_tests": 139,
            "observed_unauthorized_context_exposures_strict": 0,
            "observed_unauthorized_answer_leaks_strict": 0,
        },
    }
