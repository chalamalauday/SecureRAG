"""Phase 5 neural semantic splitter operating strictly inside a single SecurityRegion."""
from __future__ import annotations

import hashlib
import logging
import math
import threading
from collections import OrderedDict
from collections.abc import Sequence
from dataclasses import dataclass

from backend.app.chunking.models import ChunkingConfig, SemanticSplitterInterface, SplitSegment
from backend.app.chunking.permission_aware import estimate_tokens, split_sentences, tokenize_words
from backend.app.embeddings.provider import EmbeddingProvider
from backend.app.ingestion.models import SecurityRegion

logger = logging.getLogger("securerag.chunking.neural")


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _cosine(a: Sequence[float], b: Sequence[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    denom = na * nb
    return dot / denom if denom > 0.0 else 0.0


@dataclass(frozen=True)
class _ScopedCacheKey:
    """Opaque security-scoped cache key carrying zero plaintext chunk content."""

    tenant_id: str
    document_id: str
    doc_content_hash: str
    model_name: str
    model_revision: str
    security_context_hash: str
    window_text_sha256: str


@dataclass(frozen=True)
class _SentenceUnit:
    text: str
    token_count: int
    span_id: str
    offset_start: int
    offset_end: int
    page_number: int | None


class NeuralSemanticSplitter(SemanticSplitterInterface):
    """Embedding-driven semantic boundary splitter confined to a single SecurityRegion.

    Security boundaries are ALREADY resolved into isolated `SecurityRegion` instances before
    this splitter runs; adjacent sentences from incompatible regions are never compared or merged.
    Window embeddings are isolated per `(tenant_id, document_id, doc_content_hash, model_name,
    model_revision, region_signature)` in a thread-safe bounded LRU cache.
    """

    name = "neural-semantic-v1"

    def __init__(
        self,
        embedding_provider: EmbeddingProvider,
        *,
        similarity_threshold: float = 0.72,
        window_size: int = 1,
        breakpoint_percentile: float | None = 25.0,
        max_cache_entries: int = 2048,
    ) -> None:
        if window_size < 0 or window_size > 3:
            raise ValueError("window_size must be in 0..3")
        if not (-1.0 <= similarity_threshold <= 1.0):
            raise ValueError("similarity_threshold must be in [-1.0, 1.0]")
        if breakpoint_percentile is not None and not (0.0 < breakpoint_percentile < 100.0):
            raise ValueError("breakpoint_percentile must be in (0, 100)")
        if max_cache_entries < 0 or max_cache_entries > 100_000:
            raise ValueError("max_cache_entries must be in 0..100000")
        self._provider = embedding_provider
        self.similarity_threshold = similarity_threshold
        self.window_size = window_size
        self.breakpoint_percentile = breakpoint_percentile
        self.max_cache_entries = max_cache_entries
        self._cache_lock = threading.RLock()
        self._window_cache: OrderedDict[_ScopedCacheKey, tuple[float, ...]] = OrderedDict()
        self.cache_hits = 0
        self.cache_misses = 0
        self.cache_evictions = 0
        self.cache_invalidations = 0

    def cache_size(self) -> int:
        with self._cache_lock:
            return len(self._window_cache)

    def cache_stats(self) -> dict[str, int]:
        """Return safe numeric cache telemetry without plaintext text or raw vectors."""
        with self._cache_lock:
            return {
                "entries": len(self._window_cache),
                "max_entries": self.max_cache_entries,
                "hits": self.cache_hits,
                "misses": self.cache_misses,
                "evictions": self.cache_evictions,
                "invalidations": self.cache_invalidations,
            }

    def invalidate_cache(
        self,
        *,
        tenant_id: str | None = None,
        document_id: str | None = None,
        model_name: str | None = None,
        model_revision: str | None = None,
    ) -> int:
        """Invalidate matching cached embeddings cleanly (full clear if no filters provided)."""
        with self._cache_lock:
            if tenant_id is None and document_id is None and model_name is None and model_revision is None:
                removed = len(self._window_cache)
                self._window_cache.clear()
                self.cache_invalidations += removed
                return removed
            to_delete = [
                key
                for key in self._window_cache
                if (tenant_id is None or key.tenant_id == tenant_id)
                and (document_id is None or key.document_id == document_id)
                and (model_name is None or key.model_name == model_name)
                and (model_revision is None or key.model_revision == model_revision)
            ]
            for key in to_delete:
                del self._window_cache[key]
            self.cache_invalidations += len(to_delete)
            return len(to_delete)

    def _region_content_hash(self, region: SecurityRegion) -> str:
        joined = "\n".join(f"{sp.span_id}:{sp.offset_start}:{sp.offset_end}:{sp.text}" for sp in region.spans)
        return _sha256_hex(joined)

    def _make_cache_key(self, region: SecurityRegion, doc_content_hash: str, window_text: str) -> _ScopedCacheKey:
        return _ScopedCacheKey(
            tenant_id=region.tenant_id,
            document_id=region.document_id,
            doc_content_hash=doc_content_hash,
            model_name=self._provider.model_name,
            model_revision=self._provider.model_revision,
            security_context_hash=_sha256_hex(region.region_signature),
            window_text_sha256=_sha256_hex(window_text),
        )

    def _count_model_tokens(self, text: str) -> int:
        counter = getattr(self._provider, "count_tokens", None)
        if callable(counter):
            return int(counter(text))
        return estimate_tokens(text)

    def _clamp_window_tokens(self, text: str, max_window_tokens: int = 384) -> str:
        if self._count_model_tokens(text) <= max_window_tokens:
            return text
        words = tokenize_words(text)
        lo, hi = 1, len(words)
        best = words[0] if words else ""
        while lo <= hi:
            mid = (lo + hi) // 2
            candidate = " ".join(words[:mid])
            if self._count_model_tokens(candidate) <= max_window_tokens:
                best = candidate
                lo = mid + 1
            else:
                hi = mid - 1
        return best

    def _embed_with_cache(self, scoped_items: Sequence[tuple[_ScopedCacheKey, str]]) -> list[tuple[float, ...]]:
        if not scoped_items:
            return []
        results: list[tuple[float, ...] | None] = [None] * len(scoped_items)
        missing_by_key: dict[_ScopedCacheKey, str] = {}

        with self._cache_lock:
            for idx, (key, raw_text) in enumerate(scoped_items):
                if self.max_cache_entries > 0 and key in self._window_cache:
                    self._window_cache.move_to_end(key)
                    results[idx] = self._window_cache[key]
                    self.cache_hits += 1
                else:
                    self.cache_misses += 1
                    missing_by_key.setdefault(key, raw_text)

        if missing_by_key:
            missing_keys = list(missing_by_key.keys())
            missing_texts = [missing_by_key[k] for k in missing_keys]
            encoded = self._provider.embed_texts(missing_texts)
            encoded_map = {k: tuple(float(v) for v in vec) for k, vec in zip(missing_keys, encoded, strict=True)}
            logger.debug(
                "Embedded %d uncached semantic windows for model=%s revision=%s",
                len(missing_keys),
                self._provider.model_name,
                self._provider.model_revision,
            )
            with self._cache_lock:
                for key, vec_tuple in encoded_map.items():
                    if self.max_cache_entries > 0:
                        self._window_cache[key] = vec_tuple
                        self._window_cache.move_to_end(key)
                        while len(self._window_cache) > self.max_cache_entries:
                            self._window_cache.popitem(last=False)
                            self.cache_evictions += 1
                for idx, (key, _) in enumerate(scoped_items):
                    if results[idx] is None:
                        results[idx] = encoded_map[key]

        return [vec for vec in results if vec is not None]

    def _extract_sentences(self, region: SecurityRegion, config: ChunkingConfig) -> list[_SentenceUnit]:
        units: list[_SentenceUnit] = []
        for span in region.spans:
            sentences = split_sentences(span.text)
            cursor = span.offset_start
            for sent in sentences:
                words = tokenize_words(sent)
                if len(words) <= config.max_chunk_tokens:
                    end_pos = min(span.offset_end, cursor + len(sent))
                    units.append(
                        _SentenceUnit(
                            text=sent,
                            token_count=len(words),
                            span_id=span.span_id,
                            offset_start=cursor,
                            offset_end=end_pos,
                            page_number=span.page_number,
                        )
                    )
                    cursor = end_pos + 1
                else:
                    for start_i in range(0, len(words), config.target_chunk_tokens):
                        piece = " ".join(words[start_i : start_i + config.target_chunk_tokens])
                        end_pos = min(span.offset_end, cursor + len(piece))
                        units.append(
                            _SentenceUnit(
                                text=piece,
                                token_count=len(words[start_i : start_i + config.target_chunk_tokens]),
                                span_id=span.span_id,
                                offset_start=cursor,
                                offset_end=end_pos,
                                page_number=span.page_number,
                            )
                        )
                        cursor = end_pos + 1
        return units

    def _build_window_pairs(self, units: list[_SentenceUnit]) -> tuple[list[str], list[str]]:
        """Build disjoint left/right sentence windows strictly within a single SecurityRegion."""
        if len(units) <= 1:
            return [], []
        left_texts: list[str] = []
        right_texts: list[str] = []
        for idx in range(len(units) - 1):
            l_lo = max(0, idx - self.window_size)
            l_hi = idx + 1
            r_lo = idx + 1
            r_hi = min(len(units), idx + 2 + self.window_size)
            l_win = self._clamp_window_tokens(" ".join(u.text for u in units[l_lo:l_hi]))
            r_win = self._clamp_window_tokens(" ".join(u.text for u in units[r_lo:r_hi]))
            left_texts.append(l_win)
            right_texts.append(r_win)
        return left_texts, right_texts

    def _adjacent_similarities(self, region: SecurityRegion, units: list[_SentenceUnit]) -> list[float]:
        """Compare disjoint left vs right sentence windows using tenant/content/model-scoped cache."""
        left_texts, right_texts = self._build_window_pairs(units)
        if not left_texts:
            return []
        doc_hash = self._region_content_hash(region)
        scoped_items = [
            (self._make_cache_key(region, doc_hash, txt), txt)
            for txt in (left_texts + right_texts)
        ]
        all_vecs = self._embed_with_cache(scoped_items)
        n_pairs = len(left_texts)
        return [_cosine(all_vecs[i], all_vecs[n_pairs + i]) for i in range(n_pairs)]

    def split_regions_batch(
        self, regions: Sequence[SecurityRegion], config: ChunkingConfig
    ) -> list[list[SplitSegment]]:
        """Pre-warm window cache in one batched call across isolated regions, then split per region."""
        scoped_items: list[tuple[_ScopedCacheKey, str]] = []
        for r in regions:
            units = self._extract_sentences(r, config)
            left_t, right_t = self._build_window_pairs(units)
            if left_t:
                doc_hash = self._region_content_hash(r)
                for txt in left_t + right_t:
                    scoped_items.append((self._make_cache_key(r, doc_hash, txt), txt))
        if scoped_items:
            self._embed_with_cache(scoped_items)
        return [self.split_region(r, config) for r in regions]

    def split_region(self, region: SecurityRegion, config: ChunkingConfig) -> list[SplitSegment]:
        """Segment a single SecurityRegion by sentence-window embedding similarity."""
        units = self._extract_sentences(region, config)
        if not units:
            return []
        if len(units) == 1:
            u = units[0]
            return [
                SplitSegment(
                    text=u.text,
                    token_count=u.token_count,
                    source_span_ids=(u.span_id,),
                    offset_start=u.offset_start,
                    offset_end=u.offset_end,
                    page_number=u.page_number,
                    semantic_break_after=False,
                )
            ]

        sims = self._adjacent_similarities(region, units)
        effective_threshold = self.similarity_threshold
        if self.breakpoint_percentile is not None and sims:
            sorted_sims = sorted(sims)
            pct_idx = max(0, min(len(sorted_sims) - 1, int((self.breakpoint_percentile / 100.0) * (len(sorted_sims) - 1))))
            # Only cut deeper when similarity falls below either fixed threshold or region percentile drop
            effective_threshold = min(self.similarity_threshold, sorted_sims[pct_idx])

        segments: list[SplitSegment] = []
        group: list[_SentenceUnit] = [units[0]]
        group_tokens = units[0].token_count

        def _flush(semantic_break: bool) -> None:
            nonlocal group, group_tokens
            if not group:
                return
            piece = " ".join(u.text for u in group)
            span_ids = tuple(dict.fromkeys(u.span_id for u in group))
            pages = [u.page_number for u in group if u.page_number is not None]
            segments.append(
                SplitSegment(
                    text=piece,
                    token_count=estimate_tokens(piece),
                    source_span_ids=span_ids,
                    offset_start=min(u.offset_start for u in group),
                    offset_end=max(u.offset_end for u in group),
                    page_number=min(pages) if pages else None,
                    semantic_break_after=semantic_break,
                )
            )
            group = []
            group_tokens = 0

        for idx in range(1, len(units)):
            nxt = units[idx]
            adj_sim = sims[idx - 1]
            token_overflow = (group_tokens + nxt.token_count) > config.target_chunk_tokens
            semantic_shift = (adj_sim < effective_threshold) and (group_tokens >= config.min_chunk_tokens)
            if token_overflow or semantic_shift:
                _flush(semantic_break=semantic_shift)
            group.append(nxt)
            group_tokens += nxt.token_count

        _flush(semantic_break=False)
        return segments
