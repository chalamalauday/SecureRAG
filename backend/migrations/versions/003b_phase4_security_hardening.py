"""Phase 4 security hardening: fail-closed policy conjunctions, metadata_sha256, and rag_ingestor tenant RLS.

Revision ID: 003b_phase4_security_hardening
Revises: 003_phase4_ingestion
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "003b_phase4_security_hardening"
down_revision: Union[str, None] = "003_phase4_ingestion"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("SET LOCAL ROLE rag_owner")

    # 1. Track canonical policy-metadata hash on document_versions so duplicate SHA-256
    #    files with different permission policies are never conflated.
    op.add_column(
        "document_versions",
        sa.Column("metadata_sha256", sa.Text(), server_default="0" * 64, nullable=False),
        schema="rag",
    )
    op.create_check_constraint(
        "doc_ver_meta_sha256_len",
        "document_versions",
        "length(metadata_sha256) = 64",
        schema="rag",
    )

    # 2. Backfill existing Phase 1/2A chunks so EVERY row carries non-empty effective_policy_ids
    #    and positive integer effective_policy_versions.
    op.execute(
        """
        UPDATE rag.document_chunks
        SET effective_policy_ids = jsonb_build_array(policy_id),
            effective_policy_versions = jsonb_build_object(policy_id, policy_version)
        WHERE jsonb_typeof(effective_policy_ids) <> 'array'
           OR jsonb_array_length(effective_policy_ids) = 0
           OR jsonb_typeof(effective_policy_versions) <> 'object'
           OR NOT (effective_policy_versions ? policy_id);
        """
    )

    # 3. Harden rag.can_read_chunk_policies to FAIL CLOSED on empty lists, NULLs,
    #    malformed JSON, missing/deleted/expired/cross-tenant policies, and invalid versions.
    op.execute(
        """
        DROP POLICY IF EXISTS chunks_read_rls ON rag.document_chunks;
        DROP FUNCTION IF EXISTS rag.can_read_chunk_policies(text, text, text, jsonb);

        CREATE FUNCTION rag.can_read_chunk_policies(
            p_tenant text,
            p_document_id text,
            p_primary_policy_id text,
            p_effective_policies jsonb,
            p_effective_versions jsonb
        )
        RETURNS boolean
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, rag
        AS $$
            SELECT
                p_effective_policies IS NOT NULL
                AND p_effective_versions IS NOT NULL
                AND jsonb_typeof(p_effective_policies) = 'array'
                AND jsonb_typeof(p_effective_versions) = 'object'
                AND jsonb_array_length(p_effective_policies) > 0
                AND rag.can_read_chunk(p_tenant, p_document_id, p_primary_policy_id)
                AND NOT EXISTS (
                    SELECT 1
                    FROM jsonb_array_elements(p_effective_policies) AS elem(val)
                    WHERE jsonb_typeof(elem.val) <> 'string'
                       OR length(trim(elem.val #>> '{}')) = 0
                       OR NOT (p_effective_versions ? (elem.val #>> '{}'))
                       OR (p_effective_versions ->> (elem.val #>> '{}')) !~ '^[1-9][0-9]*$'
                       OR NOT EXISTS (
                           SELECT 1
                           FROM rag.policies pol
                           WHERE pol.tenant_id = p_tenant
                             AND pol.id = (elem.val #>> '{}')
                             AND pol.active
                             AND ((p_effective_versions ->> (elem.val #>> '{}'))::bigint) <= pol.version
                       )
                       OR NOT rag.can_read_chunk(p_tenant, p_document_id, elem.val #>> '{}')
                );
        $$;

        REVOKE ALL ON FUNCTION rag.can_read_chunk_policies(text, text, text, jsonb, jsonb) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION rag.can_read_chunk_policies(text, text, text, jsonb, jsonb) TO rag_runtime, rag_reader;

        CREATE POLICY chunks_read_rls ON rag.document_chunks
            FOR SELECT TO rag_runtime, rag_reader
            USING (
                active
                AND rag.can_read_chunk_policies(
                    tenant_id,
                    document_id,
                    policy_id,
                    effective_policy_ids,
                    effective_policy_versions
                )
            );
        """
    )

    # 4. Enforce database-level HMAC-sealed tenant isolation for rag_ingestor.
    op.execute(
        """
        CREATE FUNCTION rag.set_ingestor_tenant_context(
            p_tenant text,
            p_issued_at timestamptz,
            p_nonce text,
            p_sig text
        )
        RETURNS void
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, rag, rag_internal
        AS $$
        DECLARE
            v_app_key bytea;
            v_seal_key bytea;
            v_payload bytea;
            v_expected bytea;
            v_provided bytea;
            v_seal bytea;
            v_now timestamptz := clock_timestamp();
            v_scoped_nonce text;
        BEGIN
            IF p_tenant IS NULL OR length(trim(p_tenant)) = 0 THEN
                RAISE EXCEPTION 'Missing tenant identifier for ingestor context';
            END IF;
            IF p_issued_at IS NULL OR p_nonce IS NULL OR length(p_nonce) < 8 THEN
                RAISE EXCEPTION 'Invalid ingestor context timestamp or nonce';
            END IF;
            IF p_issued_at > v_now + interval '30 seconds' OR p_issued_at < v_now - interval '5 minutes' THEN
                RAISE EXCEPTION 'Expired or future ingestor context timestamp';
            END IF;

            SELECT key_value INTO v_app_key FROM rag_internal.context_keys WHERE key_name = 'app_signing_key';
            SELECT key_value INTO v_seal_key FROM rag_internal.context_keys WHERE key_name = 'db_seal_key';
            IF v_app_key IS NULL OR v_seal_key IS NULL THEN
                RAISE EXCEPTION 'Context verification keys are not initialized';
            END IF;

            v_payload := convert_to(
                'ingestor|' || p_tenant || '|' || to_char(p_issued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') || '|' || p_nonce,
                'UTF8'
            );
            v_expected := rag_internal.hmac_sha256(v_app_key, v_payload);
            BEGIN
                v_provided := decode(p_sig, 'hex');
            EXCEPTION WHEN others THEN
                RAISE EXCEPTION 'Invalid ingestor context signature encoding';
            END;
            IF NOT rag_internal.constant_time_eq(v_expected, v_provided) THEN
                RAISE EXCEPTION 'Untrusted ingestor context signature';
            END IF;

            DELETE FROM rag_internal.used_nonces WHERE expires_at <= v_now;
            v_scoped_nonce := 'ingestor|' || p_nonce;
            INSERT INTO rag_internal.used_nonces (nonce, expires_at)
            VALUES (v_scoped_nonce, v_now + interval '10 minutes')
            ON CONFLICT (nonce) DO NOTHING;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'Ingestor context replay rejected';
            END IF;

            IF NOT EXISTS (SELECT 1 FROM rag.tenants WHERE id = p_tenant AND active) THEN
                RAISE EXCEPTION 'Inactive or unknown tenant for ingestion';
            END IF;

            v_seal := rag_internal.hmac_sha256(
                v_seal_key,
                convert_to('ingestor|' || p_tenant || '|' || pg_backend_pid()::text || '|' || txid_current()::text, 'UTF8')
            );
            PERFORM set_config('securerag.ingestor_tenant', p_tenant, true);
            PERFORM set_config('securerag.ingestor_seal', encode(v_seal, 'hex'), true);
        END;
        $$;

        CREATE FUNCTION rag.ingestor_tenant_allows(p_row_tenant text)
        RETURNS boolean
        LANGUAGE plpgsql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, rag, rag_internal
        AS $$
        DECLARE
            v_tenant text := nullif(current_setting('securerag.ingestor_tenant', true), '');
            v_seal_hex text := nullif(current_setting('securerag.ingestor_seal', true), '');
            v_seal_key bytea;
            v_expected bytea;
            v_provided bytea;
        BEGIN
            IF p_row_tenant IS NULL OR v_tenant IS NULL OR v_seal_hex IS NULL THEN
                RETURN false;
            END IF;
            IF v_tenant <> p_row_tenant THEN
                RETURN false;
            END IF;
            SELECT key_value INTO v_seal_key FROM rag_internal.context_keys WHERE key_name = 'db_seal_key';
            IF v_seal_key IS NULL THEN
                RETURN false;
            END IF;
            v_expected := rag_internal.hmac_sha256(
                v_seal_key,
                convert_to('ingestor|' || v_tenant || '|' || pg_backend_pid()::text || '|' || txid_current()::text, 'UTF8')
            );
            BEGIN
                v_provided := decode(v_seal_hex, 'hex');
            EXCEPTION WHEN others THEN
                RETURN false;
            END;
            IF NOT rag_internal.constant_time_eq(v_expected, v_provided) THEN
                RETURN false;
            END IF;
            RETURN EXISTS (SELECT 1 FROM rag.tenants t WHERE t.id = v_tenant AND t.active);
        END;
        $$;

        REVOKE ALL ON FUNCTION rag.set_ingestor_tenant_context(text, timestamptz, text, text) FROM PUBLIC;
        REVOKE ALL ON FUNCTION rag.ingestor_tenant_allows(text) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION rag.set_ingestor_tenant_context(text, timestamptz, text, text) TO rag_ingestor;
        GRANT EXECUTE ON FUNCTION rag.ingestor_tenant_allows(text) TO rag_ingestor;

        DROP POLICY IF EXISTS documents_ingest_rls ON rag.documents;
        CREATE POLICY documents_ingest_rls ON rag.documents
            FOR ALL TO rag_ingestor
            USING (rag.ingestor_tenant_allows(tenant_id))
            WITH CHECK (rag.ingestor_tenant_allows(tenant_id));

        DROP POLICY IF EXISTS doc_versions_ingest_rls ON rag.document_versions;
        CREATE POLICY doc_versions_ingest_rls ON rag.document_versions
            FOR ALL TO rag_ingestor
            USING (rag.ingestor_tenant_allows(tenant_id))
            WITH CHECK (rag.ingestor_tenant_allows(tenant_id));

        DROP POLICY IF EXISTS doc_sections_ingest_rls ON rag.document_sections;
        CREATE POLICY doc_sections_ingest_rls ON rag.document_sections
            FOR ALL TO rag_ingestor
            USING (rag.ingestor_tenant_allows(tenant_id))
            WITH CHECK (rag.ingestor_tenant_allows(tenant_id));

        DROP POLICY IF EXISTS chunks_ingest_rls ON rag.document_chunks;
        CREATE POLICY chunks_ingest_rls ON rag.document_chunks
            FOR ALL TO rag_ingestor
            USING (rag.ingestor_tenant_allows(tenant_id))
            WITH CHECK (rag.ingestor_tenant_allows(tenant_id));

        DROP POLICY IF EXISTS ingestion_jobs_ingest_rls ON rag.ingestion_jobs;
        CREATE POLICY ingestion_jobs_ingest_rls ON rag.ingestion_jobs
            FOR ALL TO rag_ingestor
            USING (rag.ingestor_tenant_allows(tenant_id))
            WITH CHECK (rag.ingestor_tenant_allows(tenant_id));

        DROP POLICY IF EXISTS audit_logs_ingest_insert_rls ON rag.audit_logs;
        CREATE POLICY audit_logs_ingest_insert_rls ON rag.audit_logs
            FOR INSERT TO rag_ingestor
            WITH CHECK (rag.ingestor_tenant_allows(tenant_id));
        """
    )


def downgrade() -> None:
    op.execute("SET LOCAL ROLE rag_owner")
    op.execute(
        """
        DROP POLICY IF EXISTS audit_logs_ingest_insert_rls ON rag.audit_logs;
        CREATE POLICY audit_logs_ingest_insert_rls ON rag.audit_logs
            FOR INSERT TO rag_ingestor WITH CHECK (true);

        DROP POLICY IF EXISTS ingestion_jobs_ingest_rls ON rag.ingestion_jobs;
        CREATE POLICY ingestion_jobs_ingest_rls ON rag.ingestion_jobs
            FOR ALL TO rag_ingestor USING (true) WITH CHECK (true);

        DROP POLICY IF EXISTS chunks_ingest_rls ON rag.document_chunks;
        CREATE POLICY chunks_ingest_rls ON rag.document_chunks
            FOR ALL TO rag_ingestor USING (true) WITH CHECK (true);

        DROP POLICY IF EXISTS doc_sections_ingest_rls ON rag.document_sections;
        CREATE POLICY doc_sections_ingest_rls ON rag.document_sections
            FOR ALL TO rag_ingestor USING (true) WITH CHECK (true);

        DROP POLICY IF EXISTS doc_versions_ingest_rls ON rag.document_versions;
        CREATE POLICY doc_versions_ingest_rls ON rag.document_versions
            FOR ALL TO rag_ingestor USING (true) WITH CHECK (true);

        DROP POLICY IF EXISTS documents_ingest_rls ON rag.documents;
        CREATE POLICY documents_ingest_rls ON rag.documents
            FOR ALL TO rag_ingestor USING (true) WITH CHECK (true);

        DROP FUNCTION IF EXISTS rag.ingestor_tenant_allows(text);
        DROP FUNCTION IF EXISTS rag.set_ingestor_tenant_context(text, timestamptz, text, text);

        DROP POLICY IF EXISTS chunks_read_rls ON rag.document_chunks;
        DROP FUNCTION IF EXISTS rag.can_read_chunk_policies(text, text, text, jsonb, jsonb);

        CREATE FUNCTION rag.can_read_chunk_policies(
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

        CREATE POLICY chunks_read_rls ON rag.document_chunks
            FOR SELECT TO rag_runtime, rag_reader
            USING (active AND rag.can_read_chunk_policies(tenant_id, document_id, policy_id, effective_policy_ids));
        """
    )
    op.drop_constraint("ck_document_versions_doc_ver_meta_sha256_len", "document_versions", schema="rag", type_="check")
    op.drop_column("document_versions", "metadata_sha256", schema="rag")
