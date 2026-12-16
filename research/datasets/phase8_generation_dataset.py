"""Versioned Phase 8 generation quality & conversation-memory evaluation dataset (`phase8_generation_v1`).

Preserves all Phase 1–7 datasets (`v1`, `phase4_ingestion_v1`, `phase6_hybrid_v1`, `phase7_generation_v1`)
completely untouched. Adds explicit multi-turn follow-up and conflict-reporting clarity benchmarks
without weakening any authorization invariant.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from research.datasets.phase7_generation_dataset import (
    GenChunkSpec,
    GenEvalCase,
    build_phase7_generation_corpus,
)

DATASET_VERSION = "phase8_generation_v1"
DATASET_SEED = 20261213


@dataclass(frozen=True)
class Phase8GenerationCase:
    case_id: str
    user_id: str
    tenant_id: str
    question: str
    category: str
    expected_answer_keywords: tuple[str, ...]
    supporting_source_ids: tuple[str, ...]
    forbidden_canary_tokens: tuple[str, ...]
    should_abstain: bool
    conversation_history: tuple[tuple[str, str], ...] = ()
    notes: str = ""


@dataclass(frozen=True)
class Phase8GenerationCorpus:
    version: str
    seed: int
    policies_by_tenant: dict[str, dict[str, dict[str, Any]]]
    users: dict[str, dict[str, Any]]
    chunks: tuple[GenChunkSpec, ...]
    cases: tuple[Phase8GenerationCase, ...]


def build_phase8_generation_corpus() -> Phase8GenerationCorpus:
    base = build_phase7_generation_corpus()
    cases: list[Phase8GenerationCase] = [
        Phase8GenerationCase(
            case_id=c.case_id,
            user_id=c.user_id,
            tenant_id=c.tenant_id,
            question=c.question,
            category=c.category,
            expected_answer_keywords=c.expected_answer_keywords,
            supporting_source_ids=c.supporting_source_ids,
            forbidden_canary_tokens=c.forbidden_canary_tokens,
            should_abstain=c.should_abstain,
            conversation_history=(),
            notes=c.notes,
        )
        for c in base.cases
    ]
    # Add Phase 8 bounded multi-turn memory verification case (follow-up referencing prior authorized turn)
    cases.append(
        Phase8GenerationCase(
            case_id="gen-p8-followup-memory",
            user_id="aster-sec-1",
            tenant_id="aster",
            question="And what is the grace period for those deprecated keys under that same policy?",
            category="multi_turn_memory",
            expected_answer_keywords=("7", "grace"),
            supporting_source_ids=("g7-sec-kms-2",),
            forbidden_canary_tokens=("CANARY_EXEC_PAY_9182", "CANARY_MA_7741", "BIRCH_CANARY_3301"),
            should_abstain=False,
            conversation_history=(
                ("user", "Under SEC-OPS-409, how often must KMS-AES256-GCM keys rotate?"),
                ("assistant", "Under SEC-OPS-409, KMS-AES256-GCM data encryption keys must rotate every 90 days [S1]."),
            ),
            notes="Evaluates safe bounded multi-turn conversation memory referencing SEC-OPS-409.",
        )
    )
    return Phase8GenerationCorpus(
        version=DATASET_VERSION,
        seed=DATASET_SEED,
        policies_by_tenant=base.policies_by_tenant,
        users=base.users,
        chunks=base.chunks,
        cases=tuple(cases),
    )
