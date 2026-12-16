"""Permission-aware structure/lexical chunker guaranteeing zero cross-boundary merging or overlap."""
import hashlib
import re
from typing import Any

from backend.app.chunking.models import (
    ChunkingConfig,
    GeneratedChunk,
    SemanticSplitterInterface,
    SplitSegment,
)
from backend.app.ingestion.models import (
    AuthorizedSourceSpan,
    IngestionQuarantineError,
    SecurityRegion,
)

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\[(])")


def tokenize_words(text: str) -> list[str]:
    return re.findall(r"\S+", text)


def estimate_tokens(text: str) -> int:
    return len(tokenize_words(text))


def split_sentences(text: str) -> list[str]:
    stripped = text.strip()
    if not stripped:
        return []
    parts = [p.strip() for p in _SENTENCE_SPLIT_RE.split(stripped) if p.strip()]
    return parts if parts else [stripped]


class StructureLexicalSplitter(SemanticSplitterInterface):
    """Splits a single SecurityRegion along paragraph, table, and sentence boundaries."""

    name = "structure-lexical-v1"

    def split_region(self, region: SecurityRegion, config: ChunkingConfig) -> list[SplitSegment]:
        segments: list[SplitSegment] = []
        for span in region.spans:
            tok_count = estimate_tokens(span.text)
            if tok_count <= config.target_chunk_tokens:
                segments.append(
                    SplitSegment(
                        text=span.text,
                        token_count=tok_count,
                        source_span_ids=(span.span_id,),
                        offset_start=span.offset_start,
                        offset_end=span.offset_end,
                        page_number=span.page_number,
                    )
                )
                continue

            # Oversized span: split strictly within the span by sentences, falling back to word slices.
            sentences = split_sentences(span.text)
            cur_words: list[str] = []
            char_cursor = span.offset_start

            def _flush_words(
                _words: list[str] = cur_words,
                _span: AuthorizedSourceSpan = span,
            ) -> None:
                nonlocal char_cursor
                if not _words:
                    return
                piece = " ".join(_words)
                seg_end = min(_span.offset_end, char_cursor + len(piece))
                segments.append(
                    SplitSegment(
                        text=piece,
                        token_count=len(_words),
                        source_span_ids=(_span.span_id,),
                        offset_start=char_cursor,
                        offset_end=seg_end,
                        page_number=_span.page_number,
                    )
                )
                char_cursor = seg_end + 1
                _words.clear()

            for sent in sentences:
                s_words = tokenize_words(sent)
                if len(s_words) > config.max_chunk_tokens:
                    _flush_words()
                    for start_i in range(0, len(s_words), config.target_chunk_tokens):
                        slice_w = s_words[start_i : start_i + config.target_chunk_tokens]
                        cur_words.extend(slice_w)
                        _flush_words()
                elif len(cur_words) + len(s_words) > config.target_chunk_tokens:
                    _flush_words()
                    cur_words.extend(s_words)
                else:
                    cur_words.extend(s_words)
            _flush_words()
        return segments


class ChunkValidator:
    """Fails closed if any generated chunk violates provenance, policy, size, or boundary invariants."""

    @staticmethod
    def validate_chunk(
        chunk: GeneratedChunk,
        region: SecurityRegion,
        config: ChunkingConfig,
    ) -> None:
        if chunk.tenant_id != region.tenant_id or chunk.document_id != region.document_id:
            raise IngestionQuarantineError("CHUNK_TENANT_MISMATCH", "Chunk tenant/document mismatch")
        if chunk.security_region_id != region.region_id or chunk.region_signature != region.region_signature:
            raise IngestionQuarantineError("CHUNK_REGION_MISMATCH", "Chunk security region mismatch")
        if not chunk.effective_policy_ids or region.source_policy_id not in chunk.effective_policy_ids:
            raise IngestionQuarantineError("CHUNK_MISSING_SOURCE_POLICY", "Chunk missing authoritative source policy")
        if set(chunk.effective_policy_ids) != set(region.effective_policy_ids):
            raise IngestionQuarantineError("CHUNK_POLICY_DRIFT", "Chunk policies diverged from SecurityRegion")
        region_span_ids = {s.span_id for s in region.spans}
        if not chunk.source_span_ids or not set(chunk.source_span_ids).issubset(region_span_ids):
            raise IngestionQuarantineError("CHUNK_SPAN_PROVENANCE_ERROR", "Chunk references unknown/foreign source span")
        if not set(chunk.overlap_source_span_ids).issubset(region_span_ids):
            raise IngestionQuarantineError("CHUNK_CROSS_BOUNDARY_OVERLAP", "Overlap crossed security region boundary")
        if chunk.token_count <= 0 or chunk.token_count > config.max_chunk_tokens:
            raise IngestionQuarantineError("CHUNK_SIZE_VIOLATION", f"Chunk token count {chunk.token_count} invalid")
        if len(chunk.content_sha256) != 64:
            raise IngestionQuarantineError("CHUNK_HASH_INVALID", "Chunk content hash invalid")


class PermissionAwareSemanticChunker:
    """Permission-aware structure and lexical chunker ensuring security overrides size & overlap.

    Uses pluggable `SemanticSplitterInterface` (`StructureLexicalSplitter` in Phase 4); neural
    embedding-based semantic splitting is deferred cleanly until Phase 5.
    """

    def __init__(
        self,
        config: ChunkingConfig | None = None,
        splitter: SemanticSplitterInterface | None = None,
    ) -> None:
        self.config = config or ChunkingConfig()
        self.splitter = splitter or StructureLexicalSplitter()

    def chunk_regions(
        self,
        regions: list[SecurityRegion],
        document_version: int,
    ) -> list[GeneratedChunk]:
        """Generate validated, deterministic chunks preserving every security boundary."""
        all_chunks: list[GeneratedChunk] = []
        ordinal = 0

        batch_fn = getattr(self.splitter, "split_regions_batch", None)
        per_region_segments = (
            batch_fn(regions, self.config)
            if callable(batch_fn)
            else [self.splitter.split_region(region, self.config) for region in regions]
        )

        for region, segments in zip(regions, per_region_segments, strict=True):
            if not segments:
                continue

            span_by_id: dict[str, AuthorizedSourceSpan] = {s.span_id: s for s in region.spans}
            # Pack contiguous segments ONLY inside this single SecurityRegion.
            region_chunks_raw: list[tuple[list[SplitSegment], str, tuple[str, ...], int]] = []
            cur_segs: list[SplitSegment] = []
            cur_tokens = 0
            pending_overlap_text = ""
            pending_overlap_spans: tuple[str, ...] = ()
            pending_overlap_toks = 0

            def _emit_current(
                _segs: list[SplitSegment] = cur_segs,
                _region_chunks: list[Any] = region_chunks_raw,
            ) -> None:
                nonlocal pending_overlap_text, pending_overlap_spans, pending_overlap_toks, cur_tokens
                if not _segs:
                    return
                body_text = "\n\n".join(seg.text for seg in _segs)
                combined_text = f"{pending_overlap_text}\n{body_text}".strip() if pending_overlap_text else body_text
                # Enforce hard cap even with overlap.
                if estimate_tokens(combined_text) > self.config.max_chunk_tokens:
                    pending_overlap_text = ""
                    pending_overlap_spans = ()
                    pending_overlap_toks = 0
                    combined_text = body_text

                _region_chunks.append(
                    (list(_segs), combined_text, pending_overlap_spans, pending_overlap_toks)
                )

                # Compute next overlap strictly from the END of this same SecurityRegion chunk.
                if self.config.overlap_tokens > 0:
                    last_seg = _segs[-1]
                    words = tokenize_words(last_seg.text)
                    tail_words = words[-self.config.overlap_tokens :] if words else []
                    pending_overlap_text = " ".join(tail_words)
                    pending_overlap_spans = tuple(last_seg.source_span_ids)
                    pending_overlap_toks = len(tail_words)
                else:
                    pending_overlap_text = ""
                    pending_overlap_spans = ()
                    pending_overlap_toks = 0

                _segs.clear()
                cur_tokens = 0

            for seg in segments:
                overlap_cost = pending_overlap_toks if not cur_segs else 0
                if cur_segs and (
                    overlap_cost + cur_tokens + seg.token_count > self.config.max_chunk_tokens
                    or cur_tokens >= self.config.target_chunk_tokens
                ):
                    _emit_current()
                cur_segs.append(seg)
                cur_tokens += seg.token_count
                if seg.semantic_break_after and cur_tokens >= self.config.min_chunk_tokens:
                    _emit_current()
            _emit_current()

            for seg_group, text, ov_spans, ov_toks in region_chunks_raw:
                ordinal += 1
                contributing_spans = list(dict.fromkeys(list(ov_spans) + [sid for sg in seg_group for sid in sg.source_span_ids]))
                offset_start = min(sg.offset_start for sg in seg_group)
                offset_end = max(sg.offset_end for sg in seg_group)
                pages = [sg.page_number for sg in seg_group if sg.page_number is not None]
                first_page = min(pages) if pages else None
                content_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
                tok_cnt = estimate_tokens(text)
                digest = hashlib.sha256(
                    f"{region.tenant_id}|{region.document_id}|{document_version}|{region.region_id}|{ordinal}|{content_sha}".encode()
                ).hexdigest()[:10]
                chunk_id = f"{region.document_id}__v{document_version}__ch_{ordinal:04d}_{digest}"
                # Ensure all contributing span references exist in region.
                for sid in contributing_spans:
                    if sid not in span_by_id:
                        raise IngestionQuarantineError("PROVENANCE_SPAN_MISSING", f"Unknown span {sid}")

                chunk = GeneratedChunk(
                    chunk_id=chunk_id,
                    tenant_id=region.tenant_id,
                    document_id=region.document_id,
                    document_version=document_version,
                    section_id=region.section_id,
                    section_title=region.section_title,
                    section_ordinal=region.section_ordinal,
                    ordinal=ordinal,
                    source_span_ids=tuple(contributing_spans),
                    offset_start=offset_start,
                    offset_end=offset_end,
                    page_number=first_page,
                    text=text,
                    token_count=tok_cnt,
                    source_policy_id=region.source_policy_id,
                    primary_policy_id=region.primary_policy_id,
                    primary_policy_version=region.primary_policy_version,
                    effective_policy_ids=region.effective_policy_ids,
                    effective_policy_versions=dict(region.effective_policy_versions),
                    classification=region.classification,
                    security_region_id=region.region_id,
                    region_signature=region.region_signature,
                    content_sha256=content_sha,
                    strategy_version=f"{self.config.strategy_version}:{self.splitter.name}",
                    overlap_token_count=ov_toks,
                    overlap_source_span_ids=ov_spans,
                    active=True,
                )
                ChunkValidator.validate_chunk(chunk, region, self.config)
                all_chunks.append(chunk)

        return all_chunks
