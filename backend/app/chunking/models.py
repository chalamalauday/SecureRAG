"""Chunking domain models, pluggable splitter interface, and validator."""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from backend.app.ingestion.models import SecurityRegion


@dataclass(frozen=True)
class ChunkingConfig:
    """Configurable Phase 4 chunking limits (security boundaries override min/overlap)."""

    target_chunk_tokens: int = 384
    max_chunk_tokens: int = 512
    min_chunk_tokens: int = 64
    overlap_tokens: int = 64
    strategy_version: str = "phase4-boundary-v1"

    def __post_init__(self) -> None:
        if self.target_chunk_tokens <= 0 or self.max_chunk_tokens < self.target_chunk_tokens:
            raise ValueError("Require 0 < target_chunk_tokens <= max_chunk_tokens")
        if self.overlap_tokens < 0 or self.overlap_tokens >= self.max_chunk_tokens:
            raise ValueError("Require 0 <= overlap_tokens < max_chunk_tokens")
        if self.min_chunk_tokens <= 0:
            raise ValueError("Require min_chunk_tokens > 0")


@dataclass(frozen=True)
class SplitSegment:
    """Atomic text segment produced within a single SecurityRegion prior to packing."""

    text: str
    token_count: int
    source_span_ids: tuple[str, ...]
    offset_start: int
    offset_end: int
    page_number: int | None
    semantic_break_after: bool = False


@dataclass(frozen=True)
class GeneratedChunk:
    """Validated, traceable chunk inheriting full source authorization metadata."""

    chunk_id: str
    tenant_id: str
    document_id: str
    document_version: int
    section_id: str
    section_title: str
    section_ordinal: int
    ordinal: int
    source_span_ids: tuple[str, ...]
    offset_start: int
    offset_end: int
    page_number: int | None
    text: str
    token_count: int
    source_policy_id: str
    primary_policy_id: str
    primary_policy_version: int
    effective_policy_ids: tuple[str, ...]
    effective_policy_versions: dict[str, int]
    classification: str
    security_region_id: str
    region_signature: str
    content_sha256: str
    strategy_version: str
    overlap_token_count: int = 0
    overlap_source_span_ids: tuple[str, ...] = ()
    active: bool = True
    metadata: dict[str, str] = field(default_factory=dict)


class SemanticSplitterInterface(ABC):
    """Pluggable within-region splitter (structure/lexical today; neural optional in Phase 5)."""

    name: str = "base"

    @abstractmethod
    def split_region(self, region: SecurityRegion, config: ChunkingConfig) -> list[SplitSegment]:
        """Partition a single SecurityRegion into bounded atomic segments without crossing boundaries."""
