"""Phase 1 offline baseline retrieval harness across granularity and timing modes."""
import json
import re
from collections import Counter, defaultdict
from collections.abc import Callable
from math import sqrt
from pathlib import Path
from typing import Any

from backend.app.authorization.reference_evaluator import evaluate_span_access
from backend.app.core.config import DATASET_DIR, DEFAULT_REFERENCE_TIME


def vectorize(text: str) -> Counter[str]:
    """Convert text into a lowercase alphanumeric bag-of-tokens counter."""
    return Counter(re.findall(r"[a-z0-9]+", text.lower()))


def cosine(a: Counter[str], b: Counter[str]) -> float:
    """Compute cosine similarity between two token-count vectors."""
    numerator = sum(a[token] * b.get(token, 0) for token in a)
    denominator = sqrt(sum(x * x for x in a.values()) * sum(x * x for x in b.values()))
    return numerator / denominator if denominator else 0.0


class Corpus:
    """In-memory synthetic corpus supporting 9 granularity x timing retrieval configs."""

    def __init__(self, root: Path = DATASET_DIR, reference_time: str = DEFAULT_REFERENCE_TIME) -> None:
        self.root = Path(root)
        self.reference_time = reference_time

        def load(name: str) -> Any:
            return json.loads((self.root / f"{name}.json").read_text(encoding="utf-8"))

        self.users: dict[str, dict[str, Any]] = {u["id"]: u for u in load("users")}
        self.policies: dict[str, dict[str, Any]] = {p["id"]: p for p in load("policies")}
        self.documents: dict[str, dict[str, Any]] = {d["id"]: d for d in load("documents")}
        self.spans: list[dict[str, Any]] = load("spans")
        self.truth: dict[str, set[str]] = {
            x["span_id"]: set(x["allowed_user_ids"]) for x in load("ground_truth")
        }
        self.evaluation: list[dict[str, Any]] = load("evaluation")
        self.vectors: dict[str, Counter[str]] = {s["id"]: vectorize(s["text"]) for s in self.spans}

    def allows(self, user_id: str, span: dict[str, Any], reference_time: str | None = None) -> bool:
        """Return True iff the user is authorized to read the given span."""
        user = self.users.get(user_id)
        document = self.documents.get(span.get("document_id", ""))
        decision = evaluate_span_access(
            user=user,
            document=document,
            span=span,
            policies=self.policies,
            action="read",
            evaluated_at=reference_time or self.reference_time,
            generate_audit_id=False,
        )
        return decision.allowed

    def groups(self, granularity: str) -> dict[str, list[dict[str, Any]]]:
        """Group spans by document, section, or individual chunk."""
        if granularity not in {"document", "section", "chunk"}:
            raise ValueError(f"unknown granularity: {granularity}")
        key = {"document": "document_id", "section": "section_id", "chunk": "id"}[granularity]
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for span in self.spans:
            grouped[span[key]].append(span)
        return grouped

    def eligible_ids(
        self,
        user_id: str,
        granularity: str = "chunk",
        reference_time: str | None = None,
    ) -> set[str]:
        """Conservatively require access to all spans inside each granularity unit."""
        return {
            span["id"]
            for group in self.groups(granularity).values()
            if all(self.allows(user_id, span, reference_time=reference_time) for span in group)
            for span in group
        }

    def search(
        self,
        user_id: str,
        query: str,
        granularity: str = "chunk",
        timing: str = "pre",
        top_k: int = 5,
        scorer: Callable[[Counter[str], Counter[str]], float] | None = None,
        reference_time: str | None = None,
    ) -> dict[str, Any]:
        """Execute search across (document|section|chunk) x (pre|during|post)."""
        if timing not in {"pre", "during", "post"}:
            raise ValueError(f"unknown timing: {timing}")
        if type(top_k) is not int or top_k < 1:
            raise ValueError("top_k must be a positive integer")

        grouped = self.groups(granularity)
        query_vec = vectorize(query)
        base_scorer = scorer or cosine
        scored: list[tuple[str, float]] = []
        scorer_invoked_ids: list[str] = []

        def instrumented_score(span: dict[str, Any]) -> None:
            # Record every span ID at the exact scorer invocation boundary.
            scorer_invoked_ids.append(span["id"])
            value = base_scorer(query_vec, self.vectors[span["id"]])
            scored.append((span["id"], value))

        if timing == "pre":
            eligible = self.eligible_ids(user_id, granularity, reference_time=reference_time)
            for span in self.spans:
                if span["id"] in eligible:
                    instrumented_score(span)
        elif timing == "during":
            eligible = set()
            for group in grouped.values():
                if all(self.allows(user_id, span, reference_time=reference_time) for span in group):
                    for span in group:
                        eligible.add(span["id"])
                        instrumented_score(span)
        else:
            # Deliberately insecure offline research control; never expose to production APIs.
            for span in self.spans:
                instrumented_score(span)

        scored.sort(key=lambda item: (-item[1], item[0]))
        raw_top_k = scored[:top_k]
        if timing == "post":
            eligible = self.eligible_ids(user_id, granularity, reference_time=reference_time)

        returned = [item for item in raw_top_k if item[0] in eligible]
        return {
            "returned_ids": [item[0] for item in returned],
            "scored_ids": [item[0] for item in scored],
            "scorer_invoked_ids": scorer_invoked_ids,
            "candidate_ids": [item[0] for item in raw_top_k],
            "eligible_count": len(eligible),
        }
