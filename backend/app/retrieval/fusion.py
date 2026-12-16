"""Modular Reciprocal Rank Fusion (RRF) with strict tenant deduplication and ranking provenance."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from backend.app.retrieval.strict_retriever import RetrievedChunk


@dataclass
class _AccumEntry:
    chunk: RetrievedChunk
    rrf_score: float
    best_rank: int
    dense_rank: int | None = None
    dense_score: float | None = None
    lexical_rank: int | None = None
    lexical_score: float | None = None
    branches: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class FusedCandidate:
    """Deduplicated candidate carrying per-branch rank/score provenance."""

    chunk: RetrievedChunk
    rrf_score: float
    best_branch_rank: int
    dense_rank: int | None = None
    dense_score: float | None = None
    lexical_rank: int | None = None
    lexical_score: float | None = None
    contributing_branches: tuple[str, ...] = field(default_factory=tuple)


class ReciprocalRankFusion:
    """Reciprocal Rank Fusion: RRF(d) = sum(weight_b / (k + rank_b(d))).

    Deduplicates strictly by trusted `(tenant_id, chunk_id)` identity and preserves
    deterministic tie-breaking: `(-rrf_score, best_branch_rank, chunk_id)`.
    """

    def __init__(
        self,
        *,
        k: int = 60,
        branch_weights: Mapping[str, float] | None = None,
    ) -> None:
        if k <= 0 or k > 1000:
            raise ValueError("RRF smoothing constant k must be in 1..1000")
        self.k = k
        weights = dict(branch_weights or {"dense": 1.0, "lexical": 1.0})
        for b, w in weights.items():
            if w <= 0.0:
                raise ValueError(f"RRF branch weight for '{b}' must be > 0")
        self.branch_weights = weights

    def fuse(
        self,
        branches: Mapping[str, Sequence[RetrievedChunk]],
        *,
        expected_tenant_id: str | None = None,
        max_candidates: int = 20,
    ) -> list[FusedCandidate]:
        if max_candidates <= 0 or max_candidates > 200:
            raise ValueError("max_candidates must be in 1..200")

        accum: dict[tuple[str, str], _AccumEntry] = {}
        for branch_name, ranked_list in branches.items():
            if not ranked_list:
                continue
            weight = self.branch_weights.get(branch_name, 1.0)
            seen_in_branch: set[tuple[str, str]] = set()
            for idx, item in enumerate(ranked_list, start=1):
                if expected_tenant_id is not None and item.tenant_id != expected_tenant_id:
                    raise PermissionError(
                        f"Cross-tenant candidate '{item.chunk_id}' rejected prior to RRF fusion"
                    )
                key = (item.tenant_id, item.chunk_id)
                if key in seen_in_branch:
                    continue
                seen_in_branch.add(key)

                entry = accum.get(key)
                if entry is None:
                    entry = _AccumEntry(chunk=item, rrf_score=0.0, best_rank=idx)
                    accum[key] = entry
                entry.rrf_score = entry.rrf_score + (weight / (self.k + idx))
                entry.best_rank = min(entry.best_rank, idx)
                entry.branches.append(branch_name)
                if branch_name == "dense":
                    entry.dense_rank = idx
                    entry.dense_score = item.similarity_score
                elif branch_name == "lexical":
                    entry.lexical_rank = idx
                    entry.lexical_score = item.similarity_score

        fused = [
            FusedCandidate(
                chunk=entry.chunk,
                rrf_score=round(entry.rrf_score, 8),
                best_branch_rank=entry.best_rank,
                dense_rank=entry.dense_rank,
                dense_score=entry.dense_score,
                lexical_rank=entry.lexical_rank,
                lexical_score=entry.lexical_score,
                contributing_branches=tuple(entry.branches),
            )
            for entry in accum.values()
        ]
        fused.sort(key=lambda fc: (-fc.rrf_score, fc.best_branch_rank, fc.chunk.chunk_id))
        return fused[:max_candidates]
