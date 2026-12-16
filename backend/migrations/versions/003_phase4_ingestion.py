"""Phase 4 secure ingestion lifecycle, provenance metadata, and multi-policy chunk RLS.

Revision ID: 003_phase4_ingestion
Revises: 001_phase2a_relational_rls
Branch Labels: ('phase4',)
Note: Intentionally branches from 001_phase2a_relational_rls so Phase 4 operates
without requiring pending Phase 2B pgvector migration 002_phase2b_pgvector.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "003_phase4_ingestion"
down_revision: Union[str, None] = "001_phase2a_relational_rls"
branch_labels: Union[str, Sequence[str], None] = ("phase4",)
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("SET LOCAL ROLE rag_owner")

    # Additive provenance & derived-policy conjunction columns on rag.document_chunks.
    op.add_column(
        "document_chunks",
        sa.Column("source_span_ids", postgresql.JSONB(astext_type=sa.Text()), server_default="[]", nullable=False),
        schema="rag",
    )
    op.add_column(
        "document_chunks",
        sa.Column("effective_policy_ids", postgresql.JSONB(astext_type=sa.Text()), server_default="[]", nullable=False),
        schema="rag",
    )
    op.add_column(
        "document_chunks",
        sa.Column("effective_policy_versions", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False),
        schema="rag",
    )
    op.add_column(
        "document_chunks",
        sa.Column("security_region_id", sa.Text(), nullable=True),
        schema="rag",
    )
    op.add_column(
        "document_chunks",
        sa.Column("token_count", sa.Integer(), nullable=True),
        schema="rag",
    )
    op.add_column(
        "document_chunks",
        sa.Column("strategy_version", sa.Text(), server_default="phase4-boundary-v1", nullable=False),
        schema="rag",
    )

    # Derived-content conjunction helper: preserves source doc policy, primary chunk policy,
    # and every contributing policy in effective_policy_ids with explicit-deny precedence.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION rag.can_read_chunk_policies(
            p_tenant text,
            p_document_id text,
            p_primary_policy_id text,
            p_effective_policies jsonb
        )
        RETURNS boolean
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, rag
        AS $$
            SELECT
                rag.can_read_chunk(p_tenant, p_document_id, p_primary_policy_id)
                AND (
                    p_effective_policies IS NULL
                    OR jsonb_typeof(p_effective_policies) <> 'array'
                    OR jsonb_array_length(p_effective_policies) = 0
                    OR NOT EXISTS (
                        SELECT 1
                        FROM jsonb_array_elements_text(p_effective_policies) AS ep(policy_id)
                        WHERE NOT rag.can_read_chunk(p_tenant, p_document_id, ep.policy_id)
                    )
                );
        $$;

        REVOKE ALL ON FUNCTION rag.can_read_chunk_policies(text, text, text, jsonb) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION rag.can_read_chunk_policies(text, text, text, jsonb) TO rag_runtime, rag_reader;

        DROP POLICY IF EXISTS chunks_read_rls ON rag.document_chunks;
        CREATE POLICY chunks_read_rls ON rag.document_chunks
            FOR SELECT TO rag_runtime, rag_reader
            USING (active AND rag.can_read_chunk_policies(tenant_id, document_id, policy_id, effective_policy_ids));
        """
    )

    op.create_table(
        "ingestion_jobs",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("submitted_by", sa.Text(), nullable=False),
        sa.Column("document_id", sa.Text(), nullable=False),
        sa.Column("document_version", sa.Integer(), nullable=True),
        sa.Column("filename", sa.Text(), nullable=False),
        sa.Column("content_type", sa.Text(), nullable=False),
        sa.Column("file_extension", sa.Text(), nullable=False),
        sa.Column("file_size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("file_sha256", sa.Text(), nullable=False),
        sa.Column("status", sa.Text(), server_default="uploaded", nullable=False),
        sa.Column("strategy", sa.Text(), server_default="permission_aware", nullable=False),
        sa.Column("error_code", sa.Text(), nullable=True),
        sa.Column("safe_error_message", sa.Text(), nullable=True),
        sa.Column("quarantine_reason", sa.Text(), nullable=True),
        sa.Column("chunk_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("security_region_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "status IN ('uploaded','validating','parsing','resolving_permissions','chunking',"
            "'validating_chunks','persisting','ready','failed','quarantined')",
            name="ck_ingestion_jobs_ingestion_job_status_valid",
        ),
        sa.CheckConstraint("file_size_bytes >= 0", name="ck_ingestion_jobs_ingestion_file_size_nonneg"),
        sa.CheckConstraint("length(file_sha256) = 64", name="ck_ingestion_jobs_ingestion_file_sha256_len"),
        sa.ForeignKeyConstraint(["tenant_id"], ["rag.tenants.id"], name="fk_ingestion_jobs_tenant_id_tenants"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "submitted_by"],
            ["rag.users.tenant_id", "rag.users.id"],
            name="fk_ingestion_jobs_submitter",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_ingestion_jobs"),
        schema="rag",
    )
    op.create_index("ix_ingestion_jobs_tenant_created", "ingestion_jobs", ["tenant_id", "created_at"], schema="rag")
    op.create_index("ix_ingestion_jobs_tenant_doc", "ingestion_jobs", ["tenant_id", "document_id"], schema="rag")

    op.execute(
        """
        CREATE OR REPLACE FUNCTION rag.is_current_tenant(p_tenant text)
        RETURNS boolean
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, rag
        AS $$
            SELECT EXISTS (
                SELECT 1
                FROM rag.current_identity() ci
                JOIN rag.users u
                  ON u.tenant_id = ci.tenant_id
                 AND u.id = ci.user_id
                JOIN rag.tenants t
                  ON t.id = ci.tenant_id
                WHERE ci.tenant_id = p_tenant
                  AND u.active
                  AND t.active
            );
        $$;

        REVOKE ALL ON FUNCTION rag.is_current_tenant(text) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION rag.is_current_tenant(text) TO rag_runtime;

        ALTER TABLE rag.ingestion_jobs ENABLE ROW LEVEL SECURITY;
        ALTER TABLE rag.ingestion_jobs FORCE ROW LEVEL SECURITY;

        CREATE POLICY ingestion_jobs_ingest_rls ON rag.ingestion_jobs
            FOR ALL TO rag_ingestor
            USING (true) WITH CHECK (true);

        CREATE POLICY ingestion_jobs_runtime_read_rls ON rag.ingestion_jobs
            FOR SELECT TO rag_runtime
            USING (rag.is_current_tenant(tenant_id));

        REVOKE ALL ON rag.ingestion_jobs FROM PUBLIC, rag_reader, rag_runtime, rag_ingestor;
        GRANT SELECT, INSERT, UPDATE ON rag.ingestion_jobs TO rag_ingestor;
        GRANT SELECT ON rag.ingestion_jobs TO rag_runtime;
        """
    )


def downgrade() -> None:
    op.execute("SET LOCAL ROLE rag_owner")
    op.execute(
        """
        DROP POLICY IF EXISTS chunks_read_rls ON rag.document_chunks;
        CREATE POLICY chunks_read_rls ON rag.document_chunks
            FOR SELECT TO rag_runtime, rag_reader
            USING (active AND rag.can_read_chunk(tenant_id, document_id, policy_id));
        DROP FUNCTION IF EXISTS rag.can_read_chunk_policies(text, text, text, jsonb);
        """
    )
    op.drop_table("ingestion_jobs", schema="rag")
    op.execute("DROP FUNCTION IF EXISTS rag.is_current_tenant(text)")
    for col in (
        "strategy_version",
        "token_count",
        "security_region_id",
        "effective_policy_versions",
        "effective_policy_ids",
        "source_span_ids",
    ):
        op.drop_column("document_chunks", col, schema="rag")
