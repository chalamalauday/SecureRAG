"""Structured ingestion domain models for parsed blocks, spans, and security regions."""
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ParsedBlock:
    """Single structural block extracted from a source document."""

    block_id: str
    block_type: str  # "heading" | "paragraph" | "list" | "table"
    text: str
    section_title: str
    section_ordinal: int
    heading_level: int | None
    offset_start: int
    offset_end: int
    page_number: int | None = None
    untrusted_label_hint: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ParsedDocument:
    """Normalized structural output produced by a document parser."""

    title: str
    file_format: str
    blocks: tuple[ParsedBlock, ...]
    raw_text_sha256: str
    parser_name: str
    parser_version: str
    page_count: int | None = None
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class AuthorizedSourceSpan:
    """Source span paired with trusted, validated effective authorization policies."""

    span_id: str
    tenant_id: str
    document_id: str
    section_id: str
    section_title: str
    section_ordinal: int
    block_type: str
    text: str
    offset_start: int
    offset_end: int
    page_number: int | None
    source_policy_id: str
    primary_policy_id: str
    primary_policy_version: int
    classification: str
    effective_policy_ids: tuple[str, ...]
    effective_policy_versions: dict[str, int]
    region_signature: str


@dataclass(frozen=True)
class SecurityRegion:
    """Maximal contiguous group of source spans sharing an identical security boundary."""

    region_id: str
    tenant_id: str
    document_id: str
    section_id: str
    section_title: str
    section_ordinal: int
    source_policy_id: str
    primary_policy_id: str
    primary_policy_version: int
    classification: str
    effective_policy_ids: tuple[str, ...]
    effective_policy_versions: dict[str, int]
    region_signature: str
    spans: tuple[AuthorizedSourceSpan, ...]


class IngestionQuarantineError(Exception):
    """Raised when missing, ambiguous, or conflicting security metadata requires quarantine."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.message = message


class IngestionValidationError(Exception):
    """Raised when uploaded file type, signature, size, or structure fails validation."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
