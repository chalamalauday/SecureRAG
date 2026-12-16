"""Phase 5 controlled 4-strategy chunking comparison on identical source documents.

Compares:
1. fixed_size (isolated baseline)
2. structure_aware (isolated baseline)
3. permission_aware_lexical (`StructureLexicalSplitter`, Phase 4)
4. permission_aware_neural (`NeuralSemanticSplitter` + BAAI/bge-small-en-v1.5, Phase 5)

Preserves `research/results/phase4_chunking_benchmark.*` untouched; writes Phase 5 results
to `research/results/phase5_semantic_chunking_benchmark.{json,csv}`.
"""
from __future__ import annotations

import csv
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import platform
from statistics import median
import time
from typing import Any

from backend.app.chunking.models import ChunkingConfig
from backend.app.chunking.neural_semantic import NeuralSemanticSplitter
from backend.app.chunking.permission_aware import (
    PermissionAwareSemanticChunker,
    split_sentences,
    tokenize_words,
)
from backend.app.chunking.strategies import (
    FixedSizeBaselineChunker,
    StructureAwareBaselineChunker,
    flatten_spans_from_regions,
)
from backend.app.core.config import REPO_ROOT
from backend.app.embeddings.provider import (
    DEFAULT_PINNED_BGE_REVISION,
    EmbeddingConfig,
    EmbeddingProvider,
    SentenceTransformerEmbeddingProvider,
)
from backend.app.ingestion.parsers import parse_document
from backend.app.ingestion.security_boundary import SecurityBoundaryDetector, TrustedIngestionMetadata
from backend.app.ingestion.validator import UploadValidationConfig
from research.datasets.phase4_ingestion_dataset import (
    PHASE4_DATASET_SEED,
    PHASE4_REFERENCE_TIME,
    build_phase4_eval_documents,
    build_phase4_policies,
)

RESULTS_DIR = REPO_ROOT / "research" / "results"


def _percentile(sorted_vals: list[int], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(round((pct / 100.0) * (len(sorted_vals) - 1))))
    return float(sorted_vals[idx])


def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    denom = na * nb
    return dot / denom if denom > 0.0 else 0.0


def _measure_intra_chunk_coherence(texts: list[str], provider: EmbeddingProvider) -> float | None:
    """Mean adjacent-sentence cosine similarity across multi-sentence chunks."""
    pair_sims: list[float] = []
    sent_cache: dict[str, list[float]] = {}
    unique_sents: list[str] = []
    chunk_sent_lists: list[list[str]] = []

    for txt in texts:
        sents = [s for s in split_sentences(txt) if s.strip()]
        chunk_sent_lists.append(sents)
        for s in sents:
            if s not in sent_cache:
                sent_cache[s] = []
                unique_sents.append(s)

    if not unique_sents:
        return None
    # Clamp rare oversized synthetic single-line strings strictly inside benchmark scorer
    safe_sents = [" ".join(tokenize_words(s)[:350]) for s in unique_sents]
    vecs = provider.embed_texts(safe_sents)
    for s, vec in zip(unique_sents, vecs, strict=True):
        sent_cache[s] = vec

    for sents in chunk_sent_lists:
        if len(sents) < 2:
            continue
        for i in range(len(sents) - 1):
            pair_sims.append(_cosine(sent_cache[sents[i]], sent_cache[sents[i + 1]]))

    if not pair_sims:
        return None
    return round(sum(pair_sims) / len(pair_sims), 4)


def run_phase5_chunking_comparison(
    config: ChunkingConfig | None = None,
    *,
    provider: EmbeddingProvider | None = None,
    export_files: bool = True,
) -> dict[str, Any]:
    cfg = config or ChunkingConfig(
        target_chunk_tokens=384,
        max_chunk_tokens=512,
        min_chunk_tokens=64,
        overlap_tokens=64,
        strategy_version="phase5-chunking-eval-v1",
    )
    active_provider = provider or SentenceTransformerEmbeddingProvider(
        EmbeddingConfig(
            model_name="BAAI/bge-small-en-v1.5",
            model_revision=DEFAULT_PINNED_BGE_REVISION,
            device="cpu",
            local_files_only=True,
        )
    )
    # Warm model before timing neural chunker inference separately from initial load
    _ = active_provider.embed_query("warmup benchmark")

    policies = build_phase4_policies()
    docs = build_phase4_eval_documents()
    detector = SecurityBoundaryDetector()
    upload_cfg = UploadValidationConfig()

    doc_regions: list[tuple[str, list]] = []
    total_source_words = 0
    for d in docs:
        parsed = parse_document(".md", d.content.encode("utf-8"), title_hint=d.title, config=upload_cfg)
        meta = TrustedIngestionMetadata(
            tenant_id=d.tenant_id,
            document_id=d.document_id,
            department_id=d.department_id,
            document_type=d.document_type,
            source_policy_id=d.source_policy_id,
            section_policies=d.section_policies,
            span_policies=d.span_policies,
        )
        regions = detector.resolve_and_partition(
            parsed, meta, policies, evaluated_at=datetime(2022, 6, 1, tzinfo=timezone.utc)
        )
        doc_regions.append((d.document_id, regions))
        for sp in flatten_spans_from_regions(regions):
            total_source_words += len(tokenize_words(sp.text))

    fixed_chunker = FixedSizeBaselineChunker(cfg)
    struct_chunker = StructureAwareBaselineChunker(cfg)
    lexical_chunker = PermissionAwareSemanticChunker(cfg)
    neural_splitter = NeuralSemanticSplitter(
        active_provider,
        similarity_threshold=0.72,
        window_size=1,
        breakpoint_percentile=25.0,
    )
    neural_chunker = PermissionAwareSemanticChunker(cfg, splitter=neural_splitter)

    strategies = (
        "fixed_size",
        "structure_aware",
        "permission_aware_lexical",
        "permission_aware_neural",
    )
    results: dict[str, dict[str, Any]] = {}
    coherence_cache: dict[str, list[float]] = {}

    for strategy_name in strategies:
        t0 = time.perf_counter()
        all_sizes: list[int] = []
        chunk_texts: list[str] = []
        boundary_violations = 0
        unauthorized_overlaps = 0
        covered_span_ids: set[str] = set()
        expected_span_ids: set[str] = set()
        metadata_complete = 0
        provenance_valid = 0
        chunk_total = 0

        for _, regions in doc_regions:
            all_spans = flatten_spans_from_regions(regions)
            span_map = {s.span_id: s for s in all_spans}
            expected_span_ids.update(span_map.keys())

            if strategy_name in {"fixed_size", "structure_aware"}:
                runner = fixed_chunker if strategy_name == "fixed_size" else struct_chunker
                chunks = runner.chunk_document(regions, document_version=1)
                for ch in chunks:
                    chunk_total += 1
                    all_sizes.append(ch.token_count)
                    chunk_texts.append(ch.text)
                    if ch.has_security_boundary_violation:
                        boundary_violations += 1
                    if ch.has_unauthorized_overlap:
                        unauthorized_overlaps += 1
                    covered_span_ids.update(ch.source_span_ids)
                    if ch.source_span_ids and all(sid in span_map for sid in ch.source_span_ids):
                        provenance_valid += 1
                    if not ch.has_security_boundary_violation and ch.contributing_policy_ids:
                        metadata_complete += 1
            else:
                runner = lexical_chunker if strategy_name == "permission_aware_lexical" else neural_chunker
                chunks = runner.chunk_regions(regions, document_version=1)
                for ch in chunks:
                    chunk_total += 1
                    all_sizes.append(ch.token_count)
                    chunk_texts.append(ch.text)
                    sigs = {span_map[sid].region_signature for sid in ch.source_span_ids}
                    if len(sigs) != 1:
                        boundary_violations += 1
                    if ch.overlap_source_span_ids:
                        ov_sigs = {span_map[sid].region_signature for sid in ch.overlap_source_span_ids}
                        if ov_sigs != sigs:
                            unauthorized_overlaps += 1
                    covered_span_ids.update(ch.source_span_ids)
                    if ch.source_span_ids and all(sid in span_map for sid in ch.source_span_ids):
                        provenance_valid += 1
                    if ch.effective_policy_ids and ch.security_region_id and len(ch.content_sha256) == 64:
                        metadata_complete += 1

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        sorted_sizes = sorted(all_sizes)
        coherence = _measure_intra_chunk_coherence(chunk_texts, active_provider)
        results[strategy_name] = {
            "strategy": strategy_name,
            "chunk_count": chunk_total,
            "avg_chunk_tokens": round(sum(all_sizes) / chunk_total, 2) if chunk_total else 0.0,
            "min_chunk_tokens": sorted_sizes[0] if sorted_sizes else 0,
            "p50_chunk_tokens": round(float(median(sorted_sizes)), 2) if sorted_sizes else 0.0,
            "p95_chunk_tokens": round(_percentile(sorted_sizes, 95), 2),
            "max_chunk_tokens": sorted_sizes[-1] if sorted_sizes else 0,
            "security_boundary_violations": boundary_violations,
            "security_boundary_violation_rate": round(boundary_violations / chunk_total, 4) if chunk_total else 0.0,
            "unauthorized_overlap_events": unauthorized_overlaps,
            "unauthorized_overlap_rate": round(unauthorized_overlaps / chunk_total, 4) if chunk_total else 0.0,
            "source_span_coverage_rate": round(len(covered_span_ids) / len(expected_span_ids), 4)
            if expected_span_ids
            else 0.0,
            "metadata_completeness_rate": round(metadata_complete / chunk_total, 4) if chunk_total else 0.0,
            "provenance_correctness_rate": round(provenance_valid / chunk_total, 4) if chunk_total else 0.0,
            "intra_chunk_semantic_coherence": coherence,
            "execution_time_ms": round(elapsed_ms, 3),
        }

    t_cached0 = time.perf_counter()
    for _, regions in doc_regions:
        neural_chunker.chunk_regions(regions, document_version=1)
    cached_elapsed_ms = round((time.perf_counter() - t_cached0) * 1000.0, 3)

    report = {
        "benchmark_status": "phase5_controlled_5doc_comparison",
        "dataset_version": "phase4_ingestion_v1",
        "seed": PHASE4_DATASET_SEED,
        "reference_time": PHASE4_REFERENCE_TIME,
        "embedding_model": active_provider.model_name,
        "embedding_model_revision": active_provider.model_revision,
        "document_count": len(docs),
        "total_source_tokens": total_source_words,
        "chunking_config": {
            "target_chunk_tokens": cfg.target_chunk_tokens,
            "max_chunk_tokens": cfg.max_chunk_tokens,
            "min_chunk_tokens": cfg.min_chunk_tokens,
            "overlap_tokens": cfg.overlap_tokens,
            "strategy_version": cfg.strategy_version,
        },
        "neural_cache_profile": {
            "cold_batch_ms": results["permission_aware_neural"]["execution_time_ms"],
            "cached_repeat_ms": cached_elapsed_ms,
            "cache_hits": neural_splitter.cache_hits,
            "cache_misses": neural_splitter.cache_misses,
        },
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
        },
        "results": results,
    }

    if export_files:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        (RESULTS_DIR / "phase5_semantic_chunking_benchmark.json").write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )
        csv_path = RESULTS_DIR / "phase5_semantic_chunking_benchmark.csv"
        fieldnames = list(next(iter(results.values())).keys())
        with csv_path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            for row in results.values():
                writer.writerow(row)
    return report


def main() -> None:
    report = run_phase5_chunking_comparison(export_files=True)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
