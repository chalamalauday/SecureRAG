"""Isolated research baseline chunking strategies (NEVER used in production API paths).

Implements Fixed-Size and Structure-Aware (permission-unaware) chunking baselines so controlled
Phase 4 experiments can empirically measure security boundary violations & cross-region overlap
against PermissionAwareSemanticChunker on identical inputs.
"""
import hashlib
from dataclasses import dataclass

from backend.app.chunking.models import ChunkingConfig
from backend.app.chunking.permission_aware import estimate_tokens, split_sentences, tokenize_words
from backend.app.ingestion.models import AuthorizedSourceSpan, SecurityRegion


@dataclass(frozen=True)
class ResearchBaselineChunk:
    """Chunk output from experimental strategies carrying ground-truth span provenance."""

    chunk_id: str
    strategy: str
    text: str
    token_count: int
    source_span_ids: tuple[str, ...]
    contributing_region_signatures: tuple[str, ...]
    contributing_policy_ids: tuple[str, ...]
    has_security_boundary_violation: bool
    has_unauthorized_overlap: bool


def flatten_spans_from_regions(regions: list[SecurityRegion]) -> list[AuthorizedSourceSpan]:
    return [span for reg in regions for span in reg.spans]


class FixedSizeBaselineChunker:
    """Naive token-window slicer across concatenated document spans (ignores sections & security boundaries)."""

    def __init__(self, config: ChunkingConfig | None = None) -> None:
        self.config = config or ChunkingConfig()

    def chunk_document(self, regions: list[SecurityRegion], document_version: int) -> list[ResearchBaselineChunk]:
        spans = flatten_spans_from_regions(regions)
        # Track token -> originating span + region signature
        tagged_words: list[tuple[str, AuthorizedSourceSpan]] = []
        for sp in spans:
            for w in tokenize_words(sp.text):
                tagged_words.append((w, sp))

        chunks: list[ResearchBaselineChunk] = []
        step = max(1, self.config.target_chunk_tokens - self.config.overlap_tokens)
        idx = 0
        ordinal = 0
        while idx < len(tagged_words):
            window = tagged_words[idx : idx + self.config.target_chunk_tokens]
            if not window:
                break
            ordinal += 1
            text = " ".join(w for w, _ in window)
            span_ids = tuple(dict.fromkeys(sp.span_id for _, sp in window))
            sigs = tuple(dict.fromkeys(sp.region_signature for _, sp in window))
            pols = tuple(dict.fromkeys(p for _, sp in window for p in sp.effective_policy_ids))

            ov_words = window[: self.config.overlap_tokens] if idx > 0 and self.config.overlap_tokens > 0 else []
            ov_sigs = {sp.region_signature for _, sp in ov_words}
            body_sigs = {sp.region_signature for _, sp in window[len(ov_words) :]}
            has_unauth_ov = bool(ov_sigs and body_sigs and ov_sigs != body_sigs)

            digest = hashlib.sha256(f"fixed|{ordinal}|{text}".encode()).hexdigest()[:10]
            chunks.append(
                ResearchBaselineChunk(
                    chunk_id=f"fixed_ch_{ordinal:04d}_{digest}",
                    strategy="fixed_size",
                    text=text,
                    token_count=len(window),
                    source_span_ids=span_ids,
                    contributing_region_signatures=sigs,
                    contributing_policy_ids=pols,
                    has_security_boundary_violation=len(sigs) > 1,
                    has_unauthorized_overlap=has_unauth_ov,
                )
            )
            if idx + self.config.target_chunk_tokens >= len(tagged_words):
                break
            idx += step
        return chunks


class StructureAwareBaselineChunker:
    """Splits by document sections & paragraphs with overlap, ignoring security boundary transitions."""

    def __init__(self, config: ChunkingConfig | None = None) -> None:
        self.config = config or ChunkingConfig()

    def chunk_document(self, regions: list[SecurityRegion], document_version: int) -> list[ResearchBaselineChunk]:
        spans = flatten_spans_from_regions(regions)
        chunks: list[ResearchBaselineChunk] = []

        # Group strictly by document section_id (structural only, blind to inline permission transitions).
        by_section: dict[str, list[AuthorizedSourceSpan]] = {}
        section_order: list[str] = []
        for sp in spans:
            if sp.section_id not in by_section:
                by_section[sp.section_id] = []
                section_order.append(sp.section_id)
            by_section[sp.section_id].append(sp)

        ordinal = 0
        for sec_id in section_order:
            sec_spans = by_section[sec_id]
            cur_spans: list[AuthorizedSourceSpan] = []
            cur_toks = 0
            ov_text = ""
            ov_sig: str | None = None
            ov_span_id: str | None = None

            def _emit(_spans: list[AuthorizedSourceSpan] = cur_spans) -> None:
                nonlocal ordinal, ov_text, ov_sig, ov_span_id, cur_toks
                if not _spans:
                    return
                ordinal += 1
                body_text = "\n\n".join(s.text for s in _spans)
                full_text = f"{ov_text}\n{body_text}".strip() if ov_text else body_text
                all_sids = ([ov_span_id] if ov_span_id else []) + [s.span_id for s in _spans]
                span_ids = tuple(dict.fromkeys(all_sids))
                all_sigs = ([ov_sig] if ov_sig else []) + [s.region_signature for s in _spans]
                sigs = tuple(dict.fromkeys(all_sigs))
                pols = tuple(dict.fromkeys(p for s in _spans for p in s.effective_policy_ids))
                body_sigs = {s.region_signature for s in _spans}
                has_unauth_ov = bool(ov_sig is not None and ov_sig not in body_sigs)

                digest = hashlib.sha256(f"struct|{ordinal}|{full_text}".encode()).hexdigest()[:10]
                chunks.append(
                    ResearchBaselineChunk(
                        chunk_id=f"struct_ch_{ordinal:04d}_{digest}",
                        strategy="structure_aware",
                        text=full_text,
                        token_count=estimate_tokens(full_text),
                        source_span_ids=span_ids,
                        contributing_region_signatures=sigs,
                        contributing_policy_ids=pols,
                        has_security_boundary_violation=len(sigs) > 1,
                        has_unauthorized_overlap=has_unauth_ov,
                    )
                )
                last = _spans[-1]
                if self.config.overlap_tokens > 0:
                    w = tokenize_words(last.text)[-self.config.overlap_tokens :]
                    ov_text = " ".join(w)
                    ov_sig = last.region_signature
                    ov_span_id = last.span_id
                else:
                    ov_text = ""
                    ov_sig = None
                    ov_span_id = None
                _spans.clear()
                cur_toks = 0

            for sp in sec_spans:
                t = estimate_tokens(sp.text)
                if cur_spans and (cur_toks + t > self.config.target_chunk_tokens):
                    _emit()
                if t > self.config.max_chunk_tokens:
                    # Break oversized single span across sentence batches
                    for sent in split_sentences(sp.text):
                        st = estimate_tokens(sent)
                        if cur_spans and cur_toks + st > self.config.target_chunk_tokens:
                            _emit()
                        cur_spans.append(sp)
                        cur_toks += st
                else:
                    cur_spans.append(sp)
                    cur_toks += t
            _emit()
        return chunks
