"""Local CPU Cross-Encoder reranker (cross-encoder/ms-marco-MiniLM-L-6-v2) with strict authorization checks."""
from __future__ import annotations

import logging
import math
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from backend.app.core.exceptions import SecureRAGError
from backend.app.retrieval.fusion import FusedCandidate

logger = logging.getLogger("securerag.retrieval.reranker")

DEFAULT_CROSS_ENCODER_MODEL = "cross-encoder/ms-marco-MiniLM-L-6-v2"
DEFAULT_PINNED_CROSS_ENCODER_REVISION = "233902d25c440f23af6f7d6e94d2946bac0bee0a"
_EXTERNAL_URL_PREFIXES = ("http://", "https://", "openai:", "cohere:", "bedrock:", "vertex:")


class CrossEncoderUnavailableError(SecureRAGError):
    """Raised when local cross-encoder weights fail to load and degraded fallback is disabled."""

    def __init__(self, message: str = "Cross-encoder reranking service unavailable") -> None:
        super().__init__(status_code=503, error_code="CROSS_ENCODER_UNAVAILABLE", message=message)


@dataclass(frozen=True)
class CrossEncoderConfig:
    model_name: str = DEFAULT_CROSS_ENCODER_MODEL
    model_revision: str = DEFAULT_PINNED_CROSS_ENCODER_REVISION
    device: str = "cpu"
    max_length: int = 512
    batch_size: int = 16
    local_files_only: bool = True
    external_provider_authorized: bool = False

    def __post_init__(self) -> None:
        if not self.model_name.strip() or not self.model_revision.strip():
            raise ValueError("cross-encoder model_name and model_revision must be non-empty")
        if self.max_length <= 0 or self.max_length > 2048:
            raise ValueError("max_length must be in 1..2048")
        if self.batch_size <= 0 or self.batch_size > 128:
            raise ValueError("batch_size must be in 1..128")
        lowered = self.model_name.strip().lower()
        if any(lowered.startswith(prefix) for prefix in _EXTERNAL_URL_PREFIXES) and not self.external_provider_authorized:
            raise PermissionError("Sending enterprise query-passage pairs to external reranker is prohibited")


@dataclass(frozen=True)
class RerankedCandidate:
    """Candidate scored by cross-encoder (raw uncalibrated logits — NOT probabilities)."""

    fused: FusedCandidate
    rerank_logit: float


class CrossEncoderReranker:
    """Local CPU cross-encoder scoring authorized (query, passage) pairs deterministically."""

    def __init__(
        self,
        config: CrossEncoderConfig | None = None,
        *,
        model_instance: Any = None,
    ) -> None:
        self.config = config or CrossEncoderConfig()
        self._model = model_instance

    @property
    def model_name(self) -> str:
        return self.config.model_name

    @property
    def model_revision(self) -> str:
        return self.config.model_revision

    def resolve_snapshot_revision(self) -> str:
        repo_dir = (
            Path.home()
            / ".cache"
            / "huggingface"
            / "hub"
            / f"models--{self.config.model_name.replace('/', '--')}"
        )
        ref_file = repo_dir / "refs" / self.config.model_revision
        if ref_file.exists():
            return ref_file.read_text(encoding="utf-8").strip()
        return self.config.model_revision

    def _get_model(self) -> Any:
        if self._model is None:
            try:
                from sentence_transformers import CrossEncoder

                self._model = CrossEncoder(
                    self.config.model_name,
                    revision=self.config.model_revision,
                    device=self.config.device,
                    max_length=self.config.max_length,
                    local_files_only=self.config.local_files_only,
                )
            except Exception as exc:
                raise CrossEncoderUnavailableError(
                    f"Failed loading local cross-encoder '{self.config.model_name}'"
                ) from exc
        return self._model

    def score_pairs(self, query: str, passages: Sequence[str]) -> list[float]:
        """Compute finite raw cross-encoder logits for validated query-passage pairs."""
        if not query or not query.strip():
            raise ValueError("Query must be non-empty for cross-encoder reranking")
        if not passages:
            return []
        cleaned_query = query.strip()
        cleaned_passages = [p.strip() if isinstance(p, str) and p.strip() else "" for p in passages]
        if any(not p for p in cleaned_passages):
            raise ValueError("All passage texts for cross-encoder reranking must be non-empty")

        model = self._get_model()
        pairs = [(cleaned_query, p) for p in cleaned_passages]
        # §5 combined (query, passage) token-limit observability without altering output ranking:
        tokenizer = getattr(model, "tokenizer", None)
        if tokenizer is not None:
            try:
                encoded = tokenizer(
                    pairs,
                    truncation=False,
                    padding=False,
                )
                over_limit = sum(1 for ids in encoded.get("input_ids", []) if len(ids) > self.config.max_length)
                if over_limit:
                    logger.warning(
                        "Cross-encoder combined (query, passage) length exceeded max_length=%d for %d pair(s); tokenizer will truncate tail tokens",
                        self.config.max_length,
                        over_limit,
                    )
            except (RuntimeError, TypeError, ValueError) as exc:
                logger.debug("Cross-encoder tokenizer length check skipped: %s", type(exc).__name__)
        # Never log raw query or passage contents; log only candidate count.
        logger.debug("Cross-encoder scoring %d authorized query-passage pairs", len(pairs))
        try:
            raw_scores = model.predict(
                pairs,
                batch_size=self.config.batch_size,
                show_progress_bar=False,
            )
        except CrossEncoderUnavailableError:
            raise
        except Exception as exc:
            raise CrossEncoderUnavailableError("Cross-encoder batch prediction failed") from exc

        scores = [float(s) for s in raw_scores]
        if len(scores) != len(pairs):
            raise ValueError(f"Expected {len(pairs)} rerank scores, received {len(scores)}")
        if not all(math.isfinite(s) for s in scores):
            raise ValueError("Cross-encoder produced non-finite logit score")
        return scores

    def rerank(
        self,
        query: str,
        candidates: Sequence[FusedCandidate],
        *,
        top_k: int = 5,
    ) -> list[RerankedCandidate]:
        """Score pre-authorized fused candidates and sort deterministically by (-logit, rrf_score, chunk_id)."""
        if not candidates:
            return []
        if top_k <= 0:
            raise ValueError("top_k must be >= 1")
        scores = self.score_pairs(query, [c.chunk.content for c in candidates])
        combined = [
            RerankedCandidate(fused=cand, rerank_logit=round(sc, 6))
            for cand, sc in zip(candidates, scores, strict=True)
        ]
        combined.sort(
            key=lambda rc: (-rc.rerank_logit, -rc.fused.rrf_score, rc.fused.chunk.chunk_id)
        )
        return combined[:top_k]
