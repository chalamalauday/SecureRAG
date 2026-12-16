"""Document, version, section, chunk, and ingestion job ORM models."""
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.base import Base, TimestampMixin


class Document(Base, TimestampMixin):
    __tablename__ = "documents"
    __table_args__ = (
        CheckConstraint("current_version > 0", name="doc_version_positive"),
        ForeignKeyConstraint(
            ["tenant_id", "department_id"],
            ["rag.departments.tenant_id", "rag.departments.id"],
            name="fk_documents_department",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "source_policy_id"],
            ["rag.policies.tenant_id", "rag.policies.id"],
            name="fk_documents_source_policy",
        ),
    )

    tenant_id: Mapped[str] = mapped_column(Text, primary_key=True)
    id: Mapped[str] = mapped_column(Text, primary_key=True)
    department_id: Mapped[str] = mapped_column(Text, nullable=False)
    document_type: Mapped[str] = mapped_column(Text, nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    source_policy_id: Mapped[str] = mapped_column(Text, nullable=False)
    current_version: Mapped[int] = mapped_column(Integer, nullable=False, server_default="1")
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")


class DocumentVersion(Base):
    __tablename__ = "document_versions"
    __table_args__ = (
        CheckConstraint("version > 0", name="doc_ver_positive"),
        CheckConstraint("length(content_sha256) = 64", name="doc_ver_sha256_len"),
        ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["rag.documents.tenant_id", "rag.documents.id"],
            name="fk_document_versions_document",
        ),
    )

    tenant_id: Mapped[str] = mapped_column(Text, primary_key=True)
    document_id: Mapped[str] = mapped_column(Text, primary_key=True)
    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_uri: Mapped[str] = mapped_column(Text, nullable=False, server_default="")
    content_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_sha256: Mapped[str] = mapped_column(
        Text, nullable=False, server_default="0" * 64
    )
    created_by: Mapped[str] = mapped_column(Text, nullable=False, server_default="system")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class DocumentSection(Base):
    __tablename__ = "document_sections"
    __table_args__ = (
        CheckConstraint("ordinal > 0", name="section_ordinal_positive"),
        ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["rag.documents.tenant_id", "rag.documents.id"],
            name="fk_document_sections_document",
        ),
    )

    tenant_id: Mapped[str] = mapped_column(Text, primary_key=True)
    document_id: Mapped[str] = mapped_column(Text, primary_key=True)
    id: Mapped[str] = mapped_column(Text, primary_key=True)
    title: Mapped[str] = mapped_column(Text, nullable=False, server_default="")
    ordinal: Mapped[int] = mapped_column(Integer, nullable=False, server_default="1")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class DocumentChunk(Base, TimestampMixin):
    __tablename__ = "document_chunks"
    __table_args__ = (
        CheckConstraint("ordinal > 0", name="chunk_ordinal_positive"),
        CheckConstraint("document_version > 0", name="chunk_doc_ver_positive"),
        CheckConstraint("policy_version > 0", name="chunk_policy_ver_positive"),
        CheckConstraint("length(content_sha256) = 64", name="chunk_sha256_len"),
        UniqueConstraint(
            "tenant_id", "document_id", "document_version", "ordinal",
            name="uq_document_chunks_doc_ver_ordinal",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "document_id", "document_version"],
            ["rag.document_versions.tenant_id", "rag.document_versions.document_id", "rag.document_versions.version"],
            name="fk_document_chunks_doc_version",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "document_id", "section_id"],
            ["rag.document_sections.tenant_id", "rag.document_sections.document_id", "rag.document_sections.id"],
            name="fk_document_chunks_section",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["rag.policies.tenant_id", "rag.policies.id"],
            name="fk_document_chunks_policy",
        ),
        Index("ix_document_chunks_doc_sec", "tenant_id", "document_id", "section_id"),
        Index("ix_document_chunks_policy", "tenant_id", "policy_id"),
    )

    tenant_id: Mapped[str] = mapped_column(Text, primary_key=True)
    id: Mapped[str] = mapped_column(Text, primary_key=True)
    document_id: Mapped[str] = mapped_column(Text, nullable=False)
    document_version: Mapped[int] = mapped_column(Integer, nullable=False, server_default="1")
    section_id: Mapped[str] = mapped_column(Text, nullable=False)
    ordinal: Mapped[int] = mapped_column(Integer, nullable=False)
    policy_id: Mapped[str] = mapped_column(Text, nullable=False)
    policy_version: Mapped[int] = mapped_column(BigInteger, nullable=False, server_default="1")
    classification: Mapped[str] = mapped_column(Text, nullable=False, server_default="internal")
    content: Mapped[str] = mapped_column(Text, nullable=False)
    content_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    marker: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_offset_start: Mapped[int | None] = mapped_column(Integer, nullable=True)
    source_offset_end: Mapped[int | None] = mapped_column(Integer, nullable=True)
    page_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    source_span_ids: Mapped[list[str]] = mapped_column(JSONB, nullable=False, server_default="[]")
    effective_policy_ids: Mapped[list[str]] = mapped_column(JSONB, nullable=False, server_default="[]")
    effective_policy_versions: Mapped[dict[str, int]] = mapped_column(JSONB, nullable=False, server_default="{}")
    security_region_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    token_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    strategy_version: Mapped[str] = mapped_column(
        Text, nullable=False, server_default="phase4-boundary-v1"
    )
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="false")


class IngestionJob(Base, TimestampMixin):
    __tablename__ = "ingestion_jobs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('uploaded','validating','parsing','resolving_permissions','chunking',"
            "'validating_chunks','persisting','ready','failed','quarantined')",
            name="ingestion_job_status_valid",
        ),
        CheckConstraint("file_size_bytes >= 0", name="ingestion_file_size_nonneg"),
        CheckConstraint("length(file_sha256) = 64", name="ingestion_file_sha256_len"),
        ForeignKeyConstraint(
            ["tenant_id", "submitted_by"],
            ["rag.users.tenant_id", "rag.users.id"],
            name="fk_ingestion_jobs_submitter",
        ),
        Index("ix_ingestion_jobs_tenant_created", "tenant_id", "created_at"),
        Index("ix_ingestion_jobs_tenant_doc", "tenant_id", "document_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(Text, ForeignKey("rag.tenants.id"), nullable=False)
    submitted_by: Mapped[str] = mapped_column(Text, nullable=False)
    document_id: Mapped[str] = mapped_column(Text, nullable=False)
    document_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    filename: Mapped[str] = mapped_column(Text, nullable=False)
    content_type: Mapped[str] = mapped_column(Text, nullable=False)
    file_extension: Mapped[str] = mapped_column(Text, nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    file_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False, server_default="uploaded")
    strategy: Mapped[str] = mapped_column(Text, nullable=False, server_default="permission_aware")
    error_code: Mapped[str | None] = mapped_column(Text, nullable=True)
    safe_error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    quarantine_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    chunk_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    security_region_count: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default="{}")
