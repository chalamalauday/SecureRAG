"""Real local CPU cross-encoder (cross-encoder/ms-marco-MiniLM-L-6-v2) verification tests.

Uses locally cached HuggingFace weights (`local_files_only=True`, pinned commit revision)
and records CPU inference latency & memory telemetry to `research/results/phase6_cross_encoder_verification.json`.
"""
from __future__ import annotations

import json
import math
from pathlib import Path
import platform
from time import perf_counter
import tracemalloc

import pytest

from backend.app.core.config import REPO_ROOT
from backend.app.retrieval.fusion import FusedCandidate
from backend.app.retrieval.reranker import (
    DEFAULT_CROSS_ENCODER_MODEL,
    DEFAULT_PINNED_CROSS_ENCODER_REVISION,
    CrossEncoderConfig,
    CrossEncoderReranker,
)
from backend.app.retrieval.strict_retriever import RetrievedChunk


@pytest.fixture(scope="module")
def real_cross_encoder() -> CrossEncoderReranker:
    return CrossEncoderReranker(
        CrossEncoderConfig(
            model_name=DEFAULT_CROSS_ENCODER_MODEL,
            model_revision=DEFAULT_PINNED_CROSS_ENCODER_REVISION,
            device="cpu",
            max_length=512,
            batch_size=16,
            local_files_only=True,
        )
    )


@pytest.mark.real_model
def test_real_cross_encoder_cpu_verification_and_metrics(real_cross_encoder: CrossEncoderReranker) -> None:
    resolved_rev = real_cross_encoder.resolve_snapshot_revision()
    assert real_cross_encoder.model_name == "cross-encoder/ms-marco-MiniLM-L-6-v2"
    assert resolved_rev == DEFAULT_PINNED_CROSS_ENCODER_REVISION

    tracemalloc.start()
    t_load0 = perf_counter()
    model = real_cross_encoder._get_model()
    load_ms = round((perf_counter() - t_load0) * 1000.0, 2)
    _, load_peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert "cpu" in str(model.model.device).lower()
    assert model.max_length == 512

    query = "How many days of annual paid leave do full-time employees accrue?"
    passages = [
        "Full-time staff accrue 20 days of annual paid leave per calendar year and carry forward up to 5 days.",
        "Annual paid time off requests must be submitted two weeks prior to scheduled travel.",
        "PostgreSQL pgvector uses 384-dimensional cosine distance operators inside strict CTE queries.",
        "Kubernetes PodSecurityAdmission restricts privileged containers in staging clusters.",
    ]

    t_single0 = perf_counter()
    single_score = real_cross_encoder.score_pairs(query, [passages[0]])[0]
    single_ms = round((perf_counter() - t_single0) * 1000.0, 2)

    batch_20 = passages * 5
    t_b20 = perf_counter()
    scores_20 = real_cross_encoder.score_pairs(query, batch_20)
    batch20_ms = round((perf_counter() - t_b20) * 1000.0, 2)

    scores_repeat = real_cross_encoder.score_pairs(query, passages)
    for sc in scores_repeat:
        assert math.isfinite(sc)
    # Cross-encoder logits are unbounded uncalibrated real numbers (unrelated pairs are negative)
    assert scores_repeat[0] > scores_repeat[2]
    assert scores_repeat[0] > scores_repeat[3]
    assert scores_repeat[3] < 0.0

    # Consistency between single-pair and batch scoring, plus repeatability
    assert abs(single_score - scores_repeat[0]) < 1e-4
    max_batch_repeat_diff = max(abs(a - b) for a, b in zip(scores_20[:4], scores_repeat, strict=True))
    assert max_batch_repeat_diff < 1e-5

    # Verify FusedCandidate reranking order & provenance preservation
    fused_cands = [
        FusedCandidate(
            chunk=RetrievedChunk(
                chunk_id=f"c-{idx}",
                tenant_id="aster",
                document_id="doc-hr",
                document_version=1,
                section_id="sec-leave",
                ordinal=idx + 1,
                classification="internal",
                content=p,
                similarity_score=0.5,
                page_number=1,
                source_offset_start=0,
                source_offset_end=len(p),
                effective_policy_ids=("pol-hr",),
                policy_version=1,
            ),
            rrf_score=round(1.0 / (60 + idx + 1), 6),
            best_branch_rank=idx + 1,
            dense_rank=idx + 1,
            dense_score=0.8 - 0.05 * idx,
        )
        for idx, p in enumerate(reversed(passages))
    ]
    reranked_a = real_cross_encoder.rerank(query, fused_cands, top_k=4)
    reranked_b = real_cross_encoder.rerank(query, fused_cands, top_k=4)
    assert [r.fused.chunk.chunk_id for r in reranked_a] == [r.fused.chunk.chunk_id for r in reranked_b]
    assert reranked_a[0].fused.chunk.content == passages[0]

    artifact = {
        "model_name": real_cross_encoder.model_name,
        "resolved_snapshot_revision": resolved_rev,
        "device": str(model.model.device),
        "max_length": int(model.max_length),
        "batch_size": real_cross_encoder.config.batch_size,
        "local_files_only": real_cross_encoder.config.local_files_only,
        "python_version": platform.python_version(),
        "load_latency_ms": load_ms,
        "load_traced_peak_mb": round(load_peak_bytes / (1024.0 * 1024.0), 2),
        "single_pair_latency_ms": single_ms,
        "batch_20_pairs_latency_ms": batch20_ms,
        "max_repeat_logit_diff": round(max_batch_repeat_diff, 8),
        "sample_logits": {
            "relevant_leave": round(scores_repeat[0], 4),
            "related_pto_rules": round(scores_repeat[1], 4),
            "unrelated_pgvector": round(scores_repeat[2], 4),
            "unrelated_k8s": round(scores_repeat[3], 4),
        },
        "scores_are_uncalibrated_logits": True,
    }
    out_path = Path(REPO_ROOT) / "research" / "results" / "phase6_cross_encoder_verification.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(artifact, indent=2), encoding="utf-8")
