"""Controlled Phase 4 research experiment comparing three chunking strategies.

Compares:
1. fixed_size (isolated baseline)
2. structure_aware (isolated baseline)
3. permission_aware (production SecureRAG chunker)

Across identical documents (`phase4_ingestion_v1`) and ChunkingConfig parameters.
Exports reproducible JSON and CSV metrics to `research/results/`.
"""
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
from statistics import median
import time
from typing import Any

from backend.app.chunking.models import ChunkingConfig
from backend.app.chunking.permission_aware import PermissionAwareSemanticChunker, tokenize_words
from backend.app.chunking.strategies import (
    FixedSizeBaselineChunker,
    StructureAwareBaselineChunker,
    flatten_spans_from_regions,
)
from backend.app.core.config import REPO_ROOT
from backend.app.ingestion.parsers import parse_document
from backend.app.ingestion.security_boundary import SecurityBoundaryDetector, TrustedIngestionMetadata
from backend.app.ingestion.validator import UploadValidationConfig
from research.datasets.phase4_ingestion_dataset import (
    PHASE4_DATASET_SEED,
    PHASE4_REFERENCE_TIME,
    build_phase4_eval_documents,
    build_phase4_policies,
    export_phase4_dataset,
)

RESULTS_DIR = REPO_ROOT / "research" / "results"


def _percentile(sorted_vals: list[int], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(round((pct / 100.0) * (len(sorted_vals) - 1))))
    return float(sorted_vals[idx])


def run_chunking_experiment(
    config: ChunkingConfig | None = None,
    *,
    export_files: bool = True,
) -> dict[str, Any]:
    cfg = config or ChunkingConfig(
        target_chunk_tokens=384,
        max_chunk_tokens=512,
        min_chunk_tokens=64,
        overlap_tokens=64,
        strategy_version="phase4-boundary-v1",
    )
    export_phase4_dataset()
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
    perm_chunker = PermissionAwareSemanticChunker(cfg)

    strategies_output: dict[str, dict[str, Any]] = {}

    for strategy_name in ("fixed_size", "structure_aware", "permission_aware"):
        t0 = time.perf_counter()
        all_sizes: list[int] = []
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

            if strategy_name == "fixed_size":
                chunks = fixed_chunker.chunk_document(regions, document_version=1)
                for ch in chunks:
                    chunk_total += 1
                    all_sizes.append(ch.token_count)
                    if ch.has_security_boundary_violation:
                        boundary_violations += 1
                    if ch.has_unauthorized_overlap:
                        unauthorized_overlaps += 1
                    covered_span_ids.update(ch.source_span_ids)
                    # Naive fixed chunks mix policy boundaries -> fail strict single-region metadata checks.
                    if ch.source_span_ids and all(sid in span_map for sid in ch.source_span_ids):
                        provenance_valid += 1
                    if not ch.has_security_boundary_violation and ch.contributing_policy_ids:
                        metadata_complete += 1
            elif strategy_name == "structure_aware":
                chunks = struct_chunker.chunk_document(regions, document_version=1)
                for ch in chunks:
                    chunk_total += 1
                    all_sizes.append(ch.token_count)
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
                chunks = perm_chunker.chunk_regions(regions, document_version=1)
                for ch in chunks:
                    chunk_total += 1
                    all_sizes.append(ch.token_count)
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
        strategies_output[strategy_name] = {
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
            "execution_time_ms": round(elapsed_ms, 3),
        }

    report = {
        "benchmark_status": "preliminary_controlled_5doc",
        "dataset_version": "phase4_ingestion_v1",
        "seed": PHASE4_DATASET_SEED,
        "reference_time": PHASE4_REFERENCE_TIME,
        "document_count": len(docs),
        "total_source_tokens": total_source_words,
        "chunking_config": {
            "target_chunk_tokens": cfg.target_chunk_tokens,
            "max_chunk_tokens": cfg.max_chunk_tokens,
            "min_chunk_tokens": cfg.min_chunk_tokens,
            "overlap_tokens": cfg.overlap_tokens,
            "strategy_version": cfg.strategy_version,
        },
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
        },
        "results": strategies_output,
    }

    if export_files:
        RESULTS_DIR.mkdir(parents=True, exist_ok=True)
        (RESULTS_DIR / "phase4_chunking_benchmark.json").write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )
        csv_path = RESULTS_DIR / "phase4_chunking_benchmark.csv"
        fieldnames = list(next(iter(strategies_output.values())).keys())
        with csv_path.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for row in strategies_output.values():
                writer.writerow(row)
    return report


if __name__ == "__main__":
    summary = run_chunking_experiment(export_files=True)
    print(json.dumps(summary["results"], indent=2))
