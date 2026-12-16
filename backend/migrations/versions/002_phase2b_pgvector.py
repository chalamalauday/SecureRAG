"""Phase 2B pgvector embedding storage, inherited RLS, and privilege separation.

Revision ID: 002_phase2b_pgvector
Revises: 001_phase2a_relational_rls
Create Date: 2026-12-10
"""
from typing import Sequence, Union

from alembic import op
import pgvector.sqlalchemy
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "002_phase2b_pgvector"
down_revision: Union[str, None] = "001_phase2a_relational_rls"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("SET LOCAL ROLE rag_owner")

    # Verify pgvector was installed by an administrator without elevating rag_migrator.
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector') THEN
                RAISE EXCEPTION 'pgvector extension is not installed; run admin install-pgvector first';
            END IF;
        END;
        $$;
        """
    )

    op.create_table(
        "chunk_embeddings",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("chunk_id", sa.Text(), nullable=False),
        sa.Column("document_id", sa.Text(), nullable=False),
        sa.Column("document_version", sa.Integer(), nullable=False),
        sa.Column("document_version_id", sa.Text(), nullable=False),
        sa.Column("source_content_hash", sa.Text(), nullable=False),
        sa.Column("embedding_model", sa.Text(), nullable=False),
        sa.Column("embedding_model_revision", sa.Text(), nullable=False),
        sa.Column("embedding", pgvector.sqlalchemy.Vector(dim=384), nullable=False),
        sa.Column("is_valid", sa.Boolean(), server_default="true", nullable=False),
        sa.Column("invalidated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("document_version > 0", name="ck_chunk_embeddings_emb_doc_version_positive"),
        sa.CheckConstraint("length(source_content_hash) = 64", name="ck_chunk_embeddings_emb_content_hash_len"),
        sa.CheckConstraint("length(trim(embedding_model)) > 0", name="ck_chunk_embeddings_emb_model_nonempty"),
        sa.CheckConstraint("length(trim(embedding_model_revision)) > 0", name="ck_chunk_embeddings_emb_model_rev_nonempty"),
        sa.CheckConstraint("vector_dims(embedding) = 384", name="ck_chunk_embeddings_emb_vector_dims_384"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "chunk_id"],
            ["rag.document_chunks.tenant_id", "rag.document_chunks.id"],
            name="fk_chunk_embeddings_chunk",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id", "document_version"],
            [
                "rag.document_versions.tenant_id",
                "rag.document_versions.document_id",
                "rag.document_versions.version",
            ],
            name="fk_chunk_embeddings_doc_version",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_chunk_embeddings"),
        sa.UniqueConstraint(
            "tenant_id",
            "chunk_id",
            "document_version",
            "source_content_hash",
            "embedding_model",
            "embedding_model_revision",
            name="uq_chunk_embeddings_versioned_identity",
        ),
        schema="rag",
    )
    op.create_index("ix_chunk_embeddings_tenant_chunk", "chunk_embeddings", ["tenant_id", "chunk_id"], schema="rag")
    op.create_index("ix_chunk_embeddings_model_rev", "chunk_embeddings", ["embedding_model", "embedding_model_revision"], schema="rag")
    op.create_index(
        "uq_chunk_embeddings_active_per_model",
        "chunk_embeddings",
        ["tenant_id", "chunk_id", "embedding_model", "embedding_model_revision"],
        unique=True,
        schema="rag",
        postgresql_where=sa.text("is_valid = true AND invalidated_at IS NULL"),
    )
    # Deliberately NO shared HNSW or IVFFlat index in Phase 2B.

    # Inherit effective authorization directly from the source chunk & document version.
    # Also allow rag_owner read-only chunk access inside SECURITY DEFINER helper without recursion.
    op.execute(
        """
        CREATE POLICY chunks_owner_select_rls ON rag.document_chunks
            FOR SELECT TO rag_owner
            USING (true);

        CREATE FUNCTION rag.can_read_chunk_embedding(
            p_tenant text,
            p_chunk_id text,
            p_doc_version integer,
            p_source_hash text
        )
        RETURNS boolean
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, rag
        AS $$
            SELECT EXISTS (
                SELECT 1
                FROM rag.document_chunks c
                WHERE c.tenant_id = p_tenant
                  AND c.id = p_chunk_id
                  AND c.active
                  AND c.document_version = p_doc_version
                  AND c.content_sha256 = p_source_hash
                  AND rag.can_read_chunk(c.tenant_id, c.document_id, c.policy_id)
            );
        $$;

        REVOKE ALL ON FUNCTION rag.can_read_chunk_embedding(text, text, integer, text) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION rag.can_read_chunk_embedding(text, text, integer, text) TO rag_runtime, rag_reader;

        ALTER TABLE rag.chunk_embeddings ENABLE ROW LEVEL SECURITY;
        ALTER TABLE rag.chunk_embeddings FORCE ROW LEVEL SECURITY;

        CREATE POLICY chunk_embeddings_read_rls ON rag.chunk_embeddings
            FOR SELECT TO rag_runtime, rag_reader
            USING (
                is_valid
                AND invalidated_at IS NULL
                AND rag.can_read_chunk_embedding(tenant_id, chunk_id, document_version, source_content_hash)
            );

        CREATE POLICY chunk_embeddings_ingest_rls ON rag.chunk_embeddings
            FOR ALL TO rag_ingestor
            USING (true) WITH CHECK (true);

        REVOKE ALL ON TABLE rag.chunk_embeddings FROM PUBLIC, rag_runtime, rag_reader, rag_ingestor;
        GRANT SELECT ON TABLE rag.chunk_embeddings TO rag_runtime, rag_reader;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE rag.chunk_embeddings TO rag_ingestor;
        -- rag_ingestor also needs SELECT on document_chunks to validate source hashes/versions.
        GRANT SELECT ON TABLE rag.document_chunks TO rag_ingestor;
        """
    )


def downgrade() -> None:
    op.execute("SET LOCAL ROLE rag_owner")
    op.drop_table("chunk_embeddings", schema="rag")
    op.execute("DROP POLICY IF EXISTS chunks_owner_select_rls ON rag.document_chunks")
    op.execute("DROP FUNCTION IF EXISTS rag.can_read_chunk_embedding(text, text, integer, text)")
