"""Run the 9-configuration Phase 1 baseline experiment with full reproducibility metadata."""
import argparse
import csv
import json
import os
from pathlib import Path
import platform
import sys
from time import perf_counter
from typing import Any

from backend.app.core.config import DATASET_DIR, RESULTS_DIR
from backend.app.retrieval.baseline import Corpus


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile from a sorted non-empty list."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (len(sorted_values) - 1) * (pct / 100.0)
    low = int(rank)
    high = min(low + 1, len(sorted_values) - 1)
    frac = rank - low
    return sorted_values[low] + (sorted_values[high] - sorted_values[low]) * frac


def measure_authorization_error_rates(corpus: Corpus) -> dict[str, Any]:
    """Compute false allow and false deny rates across every user x span pair."""
    false_allow = 0
    false_deny = 0
    expected_allow_total = 0
    expected_deny_total = 0

    for uid in corpus.users:
        for span in corpus.spans:
            expected = uid in corpus.truth[span["id"]]
            actual = corpus.allows(uid, span)
            if expected:
                expected_allow_total += 1
                if not actual:
                    false_deny += 1
            else:
                expected_deny_total += 1
                if actual:
                    false_allow += 1

    return {
        "total_decisions": expected_allow_total + expected_deny_total,
        "expected_allow_total": expected_allow_total,
        "expected_deny_total": expected_deny_total,
        "false_allow_count": false_allow,
        "false_deny_count": false_deny,
        "false_allow_rate": round(false_allow / expected_deny_total, 6) if expected_deny_total else 0.0,
        "false_deny_rate": round(false_deny / expected_allow_total, 6) if expected_allow_total else 0.0,
    }


def evaluate_baseline(corpus: Corpus, top_k: int = 5, repeats: int = 1) -> list[dict[str, Any]]:
    """Evaluate all 9 (granularity, timing) configurations with per-query latency and scorer metrics."""
    if repeats < 1:
        raise ValueError("repeats must be >= 1")

    expected_by_user = {
        uid: {sid for sid, allowed in corpus.truth.items() if uid in allowed}
        for uid in corpus.users
    }
    results: list[dict[str, Any]] = []

    for granularity in ("document", "section", "chunk"):
        for timing in ("pre", "during", "post"):
            latencies_ms: list[float] = []
            unauthorized_scoring_ops = 0
            unique_unauthorized_spans: set[str] = set()
            unauthorized_candidates = 0
            unauthorized_returned = 0
            total_scored = 0
            total_candidates = 0
            total_returned = 0
            hits = 0
            positive = 0

            bench_started = perf_counter()
            for _ in range(repeats):
                for case in corpus.evaluation:
                    uid = case["user_id"]
                    expected = expected_by_user[uid]
                    q_start = perf_counter()
                    outcome = corpus.search(
                        uid,
                        case["query"],
                        granularity=granularity,
                        timing=timing,
                        top_k=top_k,
                    )
                    latencies_ms.append((perf_counter() - q_start) * 1000.0)

                    invoked = outcome["scorer_invoked_ids"]
                    unauth_invoked = [sid for sid in invoked if sid not in expected]
                    unauthorized_scoring_ops += len(unauth_invoked)
                    unique_unauthorized_spans.update(unauth_invoked)
                    total_scored += len(invoked)

                    candidate_set = set(outcome["candidate_ids"])
                    returned_set = set(outcome["returned_ids"])
                    unauthorized_candidates += len(candidate_set - expected)
                    total_candidates += len(candidate_set)
                    unauthorized_returned += len(returned_set - expected)
                    total_returned += len(returned_set)

                    if case["expected_target_allowed"]:
                        positive += 1
                        hits += int(case["target_span_id"] in returned_set)

            total_elapsed = perf_counter() - bench_started
            sorted_lat = sorted(latencies_ms)
            mean_lat = sum(sorted_lat) / len(sorted_lat) if sorted_lat else 0.0

            results.append(
                {
                    "granularity": granularity,
                    "timing": timing,
                    "queries": len(corpus.evaluation) * repeats,
                    "unauthorized_scored": unauthorized_scoring_ops,
                    "unique_unauthorized_spans_scored": len(unique_unauthorized_spans),
                    "total_scored": total_scored,
                    "unauthorized_candidates": unauthorized_candidates,
                    "total_candidates": total_candidates,
                    "unauthorized_returned": unauthorized_returned,
                    "total_returned": total_returned,
                    "authorized_target_hits": hits,
                    "authorized_target_total": positive,
                    "authorized_target_hit_rate": round(hits / positive, 4) if positive else 0.0,
                    "elapsed_seconds": round(total_elapsed, 3),
                    "mean_query_latency_ms": round(mean_lat, 4),
                    "p50_query_latency_ms": round(_percentile(sorted_lat, 50.0), 4),
                    "p95_query_latency_ms": round(_percentile(sorted_lat, 95.0), 4),
                    "p99_query_latency_ms": round(_percentile(sorted_lat, 99.0), 4),
                }
            )
    return results


def collect_runtime_metadata(dataset_dir: Path, top_k: int, repeats: int) -> dict[str, Any]:
    """Capture dataset provenance, scoring parameters, and local execution environment."""
    meta_path = dataset_dir / "metadata.json"
    dataset_meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    return {
        "dataset_version": dataset_meta.get("dataset_version", "unknown"),
        "seed": dataset_meta.get("seed"),
        "reference_time": dataset_meta.get("reference_time"),
        "dataset_counts": dataset_meta.get("counts", {}),
        "scoring_algorithm": "token_count_cosine",
        "top_k": top_k,
        "repeats": repeats,
        "python_version": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
    }


def export_detailed_report(
    corpus: Corpus,
    results: list[dict[str, Any]],
    metadata: dict[str, Any],
    results_dir: Path = RESULTS_DIR,
) -> tuple[Path, Path]:
    """Export detailed reproducibility report (JSON + CSV) while preserving phase1_baseline.*."""
    results_dir.mkdir(parents=True, exist_ok=True)
    report_json = results_dir / "phase1_benchmark_report.json"
    report_csv = results_dir / "phase1_benchmark_report.csv"

    payload = {
        "metadata": metadata,
        "authorization_accuracy": measure_authorization_error_rates(corpus),
        "configurations": results,
    }
    report_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    fieldnames = list(results[0].keys())
    with report_csv.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)
    return report_json, report_csv


def main() -> None:
    parser = argparse.ArgumentParser(description="Run reproducible Phase 1 baseline benchmark")
    parser.add_argument("--dataset-dir", type=Path, default=DATASET_DIR)
    parser.add_argument("--results-dir", type=Path, default=RESULTS_DIR)
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--repeats", type=int, default=1)
    args = parser.parse_args()

    corpus = Corpus(root=args.dataset_dir)
    results = evaluate_baseline(corpus, top_k=args.top_k, repeats=args.repeats)
    metadata = collect_runtime_metadata(args.dataset_dir, top_k=args.top_k, repeats=args.repeats)
    report_json, report_csv = export_detailed_report(corpus, results, metadata, results_dir=args.results_dir)

    for row in results:
        print(
            f"{row['granularity']:8s} | {row['timing']:6s} | "
            f"unauth_ops={row['unauthorized_scored']:6d} | "
            f"uniq_unauth={row['unique_unauthorized_spans_scored']:3d} | "
            f"unauth_cand={row['unauthorized_candidates']:5d} | "
            f"hits={row['authorized_target_hits']}/{row['authorized_target_total']} ({row['authorized_target_hit_rate']:.4f}) | "
            f"p95={row['p95_query_latency_ms']:.3f}ms"
        )
    print(f"Exported detailed report: {report_json} and {report_csv}")


if __name__ == "__main__":
    main()
