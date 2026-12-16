"""Configurable local embedding providers (BAAI/bge-small-en-v1.5 + test providers)."""
import hashlib
import math
import re
import time
from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_EXTERNAL_URL_PREFIXES = ("http://", "https://", "openai:", "cohere:", "bedrock:", "vertex:")
_TOKEN_RE = re.compile(r"[a-z0-9]+")
BGE_V15_QUERY_INSTRUCTION = "Represent this sentence for searching relevant passages: "
DEFAULT_PINNED_BGE_REVISION = "5c38ec7c405ec4b44b94cc5a9bb96e735b38267a"


@dataclass(frozen=True)
class EmbeddingConfig:
    """Validated configuration for dense embedding generation."""

    model_name: str = "BAAI/bge-small-en-v1.5"
    model_revision: str = "main"
    expected_dimensions: int = 384
    max_seq_tokens: int = 512
    reject_over_max_tokens: bool = True
    device: str = "cpu"
    batch_size: int = 32
    max_retries: int = 2
    retry_backoff_seconds: float = 0.2
    normalize_embeddings: bool = True
    query_instruction: str = ""
    local_files_only: bool = False
    external_provider_authorized: bool = False

    def __post_init__(self) -> None:
        if not self.model_name.strip() or not self.model_revision.strip():
            raise ValueError("embedding model_name and model_revision must be non-empty")
        if self.expected_dimensions != 384:
            raise ValueError("Phase 5 schema currently requires exact 384-dimensional embeddings")
        if self.max_seq_tokens <= 0 or self.max_seq_tokens > 8192:
            raise ValueError("max_seq_tokens must be in 1..8192")
        if self.batch_size <= 0 or self.batch_size > 256:
            raise ValueError("batch_size must be in 1..256")
        if not self.device.strip():
            raise ValueError("device must be non-empty")
        lowered = self.model_name.strip().lower()
        if any(lowered.startswith(prefix) for prefix in _EXTERNAL_URL_PREFIXES) and not self.external_provider_authorized:
            raise PermissionError(
                "Sending enterprise content to an external embedding provider is disabled without explicit authorization"
            )


class EmbeddingProvider(ABC):
    """Interface for embedding generators with strict input and dimension validation."""

    @property
    @abstractmethod
    def model_name(self) -> str:
        """Identifier of the active embedding model."""

    @property
    @abstractmethod
    def model_revision(self) -> str:
        """Pinned model revision or version."""

    @property
    @abstractmethod
    def dimensions(self) -> int:
        """Vector dimensionality produced by this provider."""

    @abstractmethod
    def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        """Encode validated non-empty document chunks in batches."""

    def embed_query(self, query: str) -> list[float]:
        """Encode a single validated query string."""
        res = self.embed_texts([query])
        return res[0]


def validate_texts_and_vectors(
    texts: Sequence[str],
    vectors: Sequence[Sequence[float]],
    expected_dims: int,
    *,
    require_unit_norm: bool = False,
    norm_tolerance: float = 1e-3,
) -> list[list[float]]:
    """Validate outputs match input count, exact dimension, finite floats, and optional L2 unit norm."""
    if len(vectors) != len(texts):
        raise ValueError(f"Expected {len(texts)} embeddings, received {len(vectors)}")
    validated: list[list[float]] = []
    for vec in vectors:
        floats = [float(x) for x in vec]
        if len(floats) != expected_dims:
            raise ValueError(f"Expected {expected_dims}-dimensional vector, got {len(floats)}")
        if not all(math.isfinite(x) for x in floats):
            raise ValueError("Embedding output contains non-finite values")
        norm = math.sqrt(sum(x * x for x in floats))
        if norm == 0.0:
            raise ValueError("Embedding output norm cannot be zero")
        if require_unit_norm and abs(norm - 1.0) > norm_tolerance:
            raise ValueError(f"Normalized embedding output L2 norm {norm:.6f} deviates from 1.0")
        validated.append(floats)
    return validated


def validate_embedding_texts(texts: Sequence[str]) -> list[str]:
    if not texts:
        raise ValueError("At least one text is required for embedding generation")
    cleaned: list[str] = []
    for t in texts:
        if not isinstance(t, str) or not t.strip():
            raise ValueError("Embedding input text must be a non-empty string")
        cleaned.append(t.strip())
    return cleaned


class SentenceTransformerEmbeddingProvider(EmbeddingProvider):
    """Local SentenceTransformer encoder (defaults to BAAI/bge-small-en-v1.5, 384-dim)."""

    def __init__(self, config: EmbeddingConfig | None = None, *, model_instance: Any = None) -> None:
        self.config = config or EmbeddingConfig()
        self._model = model_instance

    @property
    def model_name(self) -> str:
        return self.config.model_name

    @property
    def model_revision(self) -> str:
        return self.config.model_revision

    @property
    def dimensions(self) -> int:
        return self.config.expected_dimensions

    def _get_model(self) -> Any:
        if self._model is None:
            from sentence_transformers import SentenceTransformer

            self._model = SentenceTransformer(
                self.config.model_name,
                revision=self.config.model_revision,
                device=self.config.device,
                local_files_only=self.config.local_files_only,
            )
            dim = self._model.get_sentence_embedding_dimension()
            if dim != self.config.expected_dimensions:
                raise ValueError(
                    f"Loaded model '{self.config.model_name}' produces {dim} dims, expected {self.config.expected_dimensions}"
                )
        return self._model

    def _effective_max_tokens(self, model: Any) -> int:
        model_max = getattr(model, "max_seq_length", None)
        if isinstance(model_max, int) and model_max > 0:
            return min(self.config.max_seq_tokens, model_max)
        return self.config.max_seq_tokens

    def _validate_token_limits(self, model: Any, texts: Sequence[str]) -> None:
        tokenizer = getattr(model, "tokenizer", None)
        if tokenizer is None:
            return
        limit = self._effective_max_tokens(model)
        for idx, text in enumerate(texts):
            encoded = tokenizer(text, truncation=False, add_special_tokens=True)
            token_count = len(encoded["input_ids"])
            if token_count > limit and self.config.reject_over_max_tokens:
                raise ValueError(
                    f"Input index {idx} contains {token_count} tokens exceeding model limit {limit}; "
                    "silent source truncation is disabled"
                )

    def count_tokens(self, text: str) -> int:
        """Return exact tokenizer token count (with special tokens) or whitespace fallback."""
        model = self._get_model()
        tokenizer = getattr(model, "tokenizer", None)
        if tokenizer is None:
            return len(_TOKEN_RE.findall(text))
        return len(tokenizer(text, truncation=False, add_special_tokens=True)["input_ids"])

    def resolve_snapshot_revision(self) -> str:
        """Resolve local HuggingFace cache snapshot commit hash when available."""
        repo_dir = Path.home() / ".cache" / "huggingface" / "hub" / f"models--{self.config.model_name.replace('/', '--')}"
        ref_file = repo_dir / "refs" / self.config.model_revision
        if ref_file.exists():
            return ref_file.read_text(encoding="utf-8").strip()
        return self.config.model_revision

    def runtime_metadata(self) -> dict[str, Any]:
        """Return non-secret model runtime metadata for reproducibility logs."""
        model = self._get_model()
        return {
            "model_name": self.config.model_name,
            "requested_revision": self.config.model_revision,
            "resolved_snapshot_revision": self.resolve_snapshot_revision(),
            "dimensions": self.config.expected_dimensions,
            "max_seq_length": self._effective_max_tokens(model),
            "device": str(getattr(model, "device", self.config.device)),
            "normalize_embeddings": self.config.normalize_embeddings,
            "local_files_only": self.config.local_files_only,
            "query_instruction_enabled": bool(self.config.query_instruction),
        }

    def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        cleaned = validate_embedding_texts(texts)
        all_vectors: list[list[float]] = []

        model = self._get_model()
        self._validate_token_limits(model, cleaned)

        for start in range(0, len(cleaned), self.config.batch_size):
            batch = cleaned[start : start + self.config.batch_size]
            last_exc: Exception | None = None
            for attempt in range(self.config.max_retries + 1):
                try:
                    raw = model.encode(
                        batch,
                        batch_size=len(batch),
                        normalize_embeddings=self.config.normalize_embeddings,
                        show_progress_bar=False,
                    )
                    batch_vecs = validate_texts_and_vectors(
                        batch,
                        [list(map(float, row)) for row in raw],
                        self.config.expected_dimensions,
                        require_unit_norm=self.config.normalize_embeddings,
                    )
                    all_vectors.extend(batch_vecs)
                    last_exc = None
                    break
                except ValueError:
                    raise
                except (RuntimeError, OSError, TypeError, TimeoutError, ConnectionError, LookupError) as exc:
                    last_exc = exc
                    if attempt < self.config.max_retries:
                        time.sleep(self.config.retry_backoff_seconds * (attempt + 1))
            if last_exc is not None:
                raise RuntimeError(f"Embedding generation failed after retries: {type(last_exc).__name__}") from last_exc
        return all_vectors

    def embed_query(self, query: str) -> list[float]:
        cleaned = validate_embedding_texts([query])[0]
        formatted = f"{self.config.query_instruction}{cleaned}" if self.config.query_instruction else cleaned
        return self.embed_texts([formatted])[0]


class LocalDeterministicEmbeddingProvider(EmbeddingProvider):
    """Offline lexical+trigram hashing 384-dim unit-norm encoder for offline unit/benchmark tests.

    NOT a neural semantic model; keeps offline tests reproducible without network downloads.
    """

    def __init__(
        self,
        model_name: str = "local-deterministic-lexical-384",
        model_revision: str = "v1",
        dimensions: int = 384,
    ) -> None:
        if dimensions != 384:
            raise ValueError("Only 384 dimensions supported")
        self._model_name = model_name
        self._model_revision = model_revision
        self._dimensions = dimensions

    @property
    def model_name(self) -> str:
        return self._model_name

    @property
    def model_revision(self) -> str:
        return self._model_revision

    @property
    def dimensions(self) -> int:
        return self._dimensions

    def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        cleaned = validate_embedding_texts(texts)
        results: list[list[float]] = []
        for text in cleaned:
            buckets = [0.0] * self._dimensions
            tokens = _TOKEN_RE.findall(text.lower()) or ["empty"]
            features = list(tokens)
            for tok in tokens:
                if len(tok) >= 3:
                    for i in range(len(tok) - 2):
                        features.append(tok[i : i + 3])
            for feat in features:
                digest = hashlib.sha256(feat.encode("utf-8")).digest()
                idx = int.from_bytes(digest[:4], "big") % self._dimensions
                sign = 1.0 if (digest[4] & 1) == 0 else -1.0
                buckets[idx] += sign
            norm = math.sqrt(sum(v * v for v in buckets)) or 1.0
            results.append([round(v / norm, 8) for v in buckets])
        return validate_texts_and_vectors(cleaned, results, self._dimensions)
