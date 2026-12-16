"""Task 1 verification script for local CPU inference with BAAI/bge-small-en-v1.5."""
from __future__ import annotations

import ctypes
import importlib.metadata
import json
import math
from pathlib import Path
import platform
import time

from backend.app.core.config import REPO_ROOT
from backend.app.embeddings.provider import (
    BGE_V15_QUERY_INSTRUCTION,
    DEFAULT_PINNED_BGE_REVISION,
    EmbeddingConfig,
    SentenceTransformerEmbeddingProvider,
)


def _process_rss_mb() -> float | None:
    """Measure current process WorkingSetSize via Windows GetProcessMemoryInfo (MB)."""
    if platform.system() != "Windows":
        return None
    from ctypes import wintypes

    class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    try:
        kernel32 = ctypes.windll.kernel32
        psapi = ctypes.windll.psapi
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
            wintypes.DWORD,
        ]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
        handle = kernel32.GetCurrentProcess()
        if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            return None
        return round(counters.WorkingSetSize / (1024 * 1024), 2)
    except OSError:
        return None


def _dot(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b, strict=True))


def run_bge_verification() -> dict:
    rss_before_mb = _process_rss_mb()
    t_load0 = time.perf_counter()
    cfg = EmbeddingConfig(
        model_name="BAAI/bge-small-en-v1.5",
        model_revision=DEFAULT_PINNED_BGE_REVISION,
        device="cpu",
        local_files_only=True,
        normalize_embeddings=True,
        query_instruction=BGE_V15_QUERY_INSTRUCTION,
        reject_over_max_tokens=True,
    )
    provider = SentenceTransformerEmbeddingProvider(cfg)
    meta = provider.runtime_metadata()
    load_seconds = round(time.perf_counter() - t_load0, 3)
    rss_after_load_mb = _process_rss_mb()

    # Synthetic enterprise examples with independently labeled semantic relatedness
    corpus_passages = [
        "Employees earn 20 days of annual paid time off accrued monthly with carryover capped at 5 days.",
        "Executive variable compensation plans require Compensation Committee approval prior to payout.",
        "Zero-trust network segmentation mandates mutual TLS between internal Kubernetes microservices.",
        "Customer master service agreements impose a 12-month confidentiality tail after termination.",
    ]
    query_pto = "How many annual vacation leave days do employees accrue?"
    query_sec = "What encryption protocol secures internal service-to-service traffic?"

    # Measure single-query latency (after warmup)
    _ = provider.embed_query("warmup query")
    t_q0 = time.perf_counter()
    q_pto_vec = provider.embed_query(query_pto)
    q_pto_latency_ms = round((time.perf_counter() - t_q0) * 1000.0, 2)
    q_sec_vec = provider.embed_query(query_sec)

    # Batch encode passages and repeat for determinism/batch consistency
    t_b0 = time.perf_counter()
    passage_vecs_batch = provider.embed_texts(corpus_passages)
    batch_seconds = time.perf_counter() - t_b0
    passage_vecs_single = [provider.embed_texts([p])[0] for p in corpus_passages]
    passage_vecs_repeat = provider.embed_texts(corpus_passages)

    # L2 norms and tolerances
    norms = [math.sqrt(sum(v * v for v in vec)) for vec in passage_vecs_batch + [q_pto_vec, q_sec_vec]]
    max_norm_err = max(abs(n - 1.0) for n in norms)
    max_batch_vs_single_diff = max(
        abs(a - b)
        for v1, v2 in zip(passage_vecs_batch, passage_vecs_single, strict=True)
        for a, b in zip(v1, v2, strict=True)
    )
    max_repeat_diff = max(
        abs(a - b)
        for v1, v2 in zip(passage_vecs_batch, passage_vecs_repeat, strict=True)
        for a, b in zip(v1, v2, strict=True)
    )

    # Throughput on 64 synthetic chunks
    benchmark_texts = [corpus_passages[i % len(corpus_passages)] + f" Section clause {i}." for i in range(64)]
    t_tp0 = time.perf_counter()
    _ = provider.embed_texts(benchmark_texts)
    tp_seconds = time.perf_counter() - t_tp0
    throughput_chunks_per_sec = round(len(benchmark_texts) / tp_seconds, 2) if tp_seconds > 0 else 0.0

    # Tokenizer overflow check (>512 tokens must fail closed, no silent truncation)
    over_limit_text = " ".join(["compliance"] * 600)
    over_limit_rejected = False
    over_limit_tokens = provider.count_tokens(over_limit_text)
    try:
        provider.embed_texts([over_limit_text])
    except ValueError:
        over_limit_rejected = True

    # Related vs unrelated semantic similarity
    pto_related_sim = round(_dot(q_pto_vec, passage_vecs_batch[0]), 4)
    pto_unrelated_sim = round(_dot(q_pto_vec, passage_vecs_batch[2]), 4)
    sec_related_sim = round(_dot(q_sec_vec, passage_vecs_batch[2]), 4)
    sec_unrelated_sim = round(_dot(q_sec_vec, passage_vecs_batch[0]), 4)

    rss_end_mb = _process_rss_mb()

    report = {
        "model": meta,
        "dependencies": {
            pkg: importlib.metadata.version(pkg)
            for pkg in ("sentence-transformers", "transformers", "torch", "huggingface-hub")
        },
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "processor": platform.processor(),
        },
        "metrics": {
            "model_load_seconds": load_seconds,
            "single_query_latency_ms": q_pto_latency_ms,
            "batch_4_seconds": round(batch_seconds, 4),
            "batch_64_seconds": round(tp_seconds, 4),
            "throughput_chunks_per_sec": throughput_chunks_per_sec,
            "rss_before_load_mb": rss_before_mb,
            "rss_after_load_mb": rss_after_load_mb,
            "rss_end_mb": rss_end_mb,
            "rss_model_delta_mb": (
                round(rss_after_load_mb - rss_before_mb, 2)
                if rss_before_mb is not None and rss_after_load_mb is not None
                else None
            ),
        },
        "numerical_checks": {
            "dimensions": len(q_pto_vec),
            "all_finite": all(math.isfinite(x) for vec in passage_vecs_batch + [q_pto_vec, q_sec_vec] for x in vec),
            "max_l2_norm_error": max_norm_err,
            "max_batch_vs_single_diff": max_batch_vs_single_diff,
            "max_repeat_diff": max_repeat_diff,
            "over_limit_token_count": over_limit_tokens,
            "over_limit_rejected_without_silent_truncation": over_limit_rejected,
        },
        "semantic_pairs": {
            "pto_query_vs_pto_passage": pto_related_sim,
            "pto_query_vs_mtls_passage": pto_unrelated_sim,
            "sec_query_vs_mtls_passage": sec_related_sim,
            "sec_query_vs_pto_passage": sec_unrelated_sim,
            "related_beats_unrelated": (pto_related_sim > pto_unrelated_sim) and (sec_related_sim > sec_unrelated_sim),
        },
    }
    return report


def main() -> None:
    report = run_bge_verification()
    out_path = Path(REPO_ROOT) / "research" / "results" / "phase5_bge_model_verification.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
