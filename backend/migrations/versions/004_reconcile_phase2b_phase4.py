"""Reconcile Phase 2B (pgvector) and Phase 4 (secure ingestion) migration branches.

Revision ID: 004_reconcile_phase2b_phase4
Revises: ('002_phase2b_pgvector', '003b_phase4_security_hardening')
Execution status: Prepared and offline-SQL checked; live execution requires Phase 2B pgvector installation.
"""
from typing import Sequence, Union

from alembic import op

revision: str = "004_reconcile_phase2b_phase4"
down_revision: Union[str, Sequence[str], None] = (
    "002_phase2b_pgvector",
    "003b_phase4_security_hardening",
)
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("SET LOCAL ROLE rag_owner")

    # Ensure Phase 2B chunk_embeddings inherits Phase 4 multi-policy conjunction semantics
    # AND rag.ingestor_tenant_allows(tenant_id) tenant isolation on embedding writes.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION rag.can_read_chunk_embedding(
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
                  AND rag.can_read_chunk_policies(
                      c.tenant_id,
                      c.document_id,
                      c.policy_id,
                      c.effective_policy_ids,
                      c.effective_policy_versions
                  )
            );
        $$;

        REVOKE ALL ON FUNCTION rag.can_read_chunk_embedding(text, text, integer, text) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION rag.can_read_chunk_embedding(text, text, integer, text) TO rag_runtime, rag_reader;

        DROP POLICY IF EXISTS chunk_embeddings_ingest_rls ON rag.chunk_embeddings;
        CREATE POLICY chunk_embeddings_ingest_rls ON rag.chunk_embeddings
            FOR ALL TO rag_ingestor
            USING (rag.ingestor_tenant_allows(tenant_id))
            WITH CHECK (rag.ingestor_tenant_allows(tenant_id));
        """
    )


def downgrade() -> None:
    op.execute("SET LOCAL ROLE rag_owner")
    op.execute(
        """
        DROP POLICY IF EXISTS chunk_embeddings_ingest_rls ON rag.chunk_embeddings;
        CREATE POLICY chunk_embeddings_ingest_rls ON rag.chunk_embeddings
            FOR ALL TO rag_ingestor
            USING (true) WITH CHECK (true);

        CREATE OR REPLACE FUNCTION rag.can_read_chunk_embedding(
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
        """
    )
