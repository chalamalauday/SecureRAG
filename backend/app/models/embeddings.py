"""SQLAlchemy 2.x ORM model for pgvector-backed chunk embeddings."""
import uuid
from datetime import datetime

from pgvector.sqlalchemy import Vector
from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.base import Base, TimestampMixin

EMBEDDING_DIMENSIONS = 384


class ChunkEmbedding(Base, TimestampMixin):
    """384-dimensional vector representation inheriting source chunk permissions."""

    __tablename__ = "chunk_embeddings"
    __table_args__ = (
        CheckConstraint("document_version > 0", name="emb_doc_version_positive"),
        CheckConstraint("length(source_content_hash) = 64", name="emb_content_hash_len"),
        CheckConstraint("length(trim(embedding_model)) > 0", name="emb_model_nonempty"),
        CheckConstraint("length(trim(embedding_model_revision)) > 0", name="emb_model_rev_nonempty"),
        CheckConstraint(
            f"vector_dims(embedding) = {EMBEDDING_DIMENSIONS}",
            name="emb_vector_dims_384",
        ),
        UniqueConstraint(
            "tenant_id",
            "chunk_id",
            "document_version",
            "source_content_hash",
            "embedding_model",
            "embedding_model_revision",
            name="uq_chunk_embeddings_versioned_identity",
        ),
        Index(
            "uq_chunk_embeddings_active_per_model",
            "tenant_id",
            "chunk_id",
            "embedding_model",
            "embedding_model_revision",
            unique=True,
            postgresql_where=text("is_valid = true AND invalidated_at IS NULL"),
        ),
        ForeignKeyConstraint(
            ["tenant_id", "chunk_id"],
            ["rag.document_chunks.tenant_id", "rag.document_chunks.id"],
            ondelete="CASCADE",
            name="fk_chunk_embeddings_chunk",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "document_id", "document_version"],
            [
                "rag.document_versions.tenant_id",
                "rag.document_versions.document_id",
                "rag.document_versions.version",
            ],
            ondelete="CASCADE",
            name="fk_chunk_embeddings_doc_version",
        ),
        Index("ix_chunk_embeddings_tenant_chunk", "tenant_id", "chunk_id"),
        Index("ix_chunk_embeddings_model_rev", "embedding_model", "embedding_model_revision"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(Text, nullable=False)
    chunk_id: Mapped[str] = mapped_column(Text, nullable=False)
    document_id: Mapped[str] = mapped_column(Text, nullable=False)
    document_version: Mapped[int] = mapped_column(Integer, nullable=False)
    document_version_id: Mapped[str] = mapped_column(Text, nullable=False)
    source_content_hash: Mapped[str] = mapped_column(Text, nullable=False)
    embedding_model: Mapped[str] = mapped_column(Text, nullable=False)
    embedding_model_revision: Mapped[str] = mapped_column(Text, nullable=False)
    embedding: Mapped[list[float]] = mapped_column(Vector(EMBEDDING_DIMENSIONS), nullable=False)
    is_valid: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    invalidated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
