"""Phase 2A relational schema, separated privileges, trusted identity context, and RLS.

Revision ID: 001_phase2a_relational_rls
Revises:
Create Date: 2026-12-09
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "001_phase2a_relational_rls"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("SET LOCAL ROLE rag_owner")
    op.execute("ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC")

    # Internal key store and replay-nonce registry (never accessible to runtime, ingestor, or reader roles).
    op.execute(
        """
        CREATE TABLE rag_internal.context_keys (
            key_name text PRIMARY KEY,
            key_value bytea NOT NULL,
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE rag_internal.used_nonces (
            nonce text PRIMARY KEY,
            expires_at timestamptz NOT NULL
        );
        CREATE INDEX ix_used_nonces_expires_at ON rag_internal.used_nonces (expires_at);
        REVOKE ALL ON TABLE rag_internal.context_keys, rag_internal.used_nonces
            FROM PUBLIC, rag_migrator, rag_ingestor, rag_runtime, rag_reader;
        """
    )

    # Pure built-in PostgreSQL RFC 2104 HMAC-SHA256 & constant-time equality.
    op.execute(
        """
        CREATE FUNCTION rag_internal.hmac_sha256(p_key bytea, p_msg bytea)
        RETURNS bytea
        LANGUAGE plpgsql
        IMMUTABLE
        SET search_path = pg_catalog
        AS $$
        DECLARE
            v_key bytea;
            v_ipad bytea := decode(repeat('00', 64), 'hex');
            v_opad bytea := decode(repeat('00', 64), 'hex');
            v_kb integer;
            i integer;
        BEGIN
            IF octet_length(p_key) > 64 THEN
                v_key := sha256(p_key);
            ELSE
                v_key := p_key;
            END IF;
            FOR i IN 0..63 LOOP
                v_kb := CASE WHEN i < octet_length(v_key) THEN get_byte(v_key, i) ELSE 0 END;
                v_ipad := set_byte(v_ipad, i, v_kb # 54);
                v_opad := set_byte(v_opad, i, v_kb # 92);
            END LOOP;
            RETURN sha256(v_opad || sha256(v_ipad || p_msg));
        END;
        $$;

        CREATE FUNCTION rag_internal.constant_time_eq(a bytea, b bytea)
        RETURNS boolean
        LANGUAGE plpgsql
        IMMUTABLE
        SET search_path = pg_catalog
        AS $$
        DECLARE
            diff integer := 0;
            i integer;
        BEGIN
            IF a IS NULL OR b IS NULL OR octet_length(a) <> octet_length(b) THEN
                RETURN false;
            END IF;
            FOR i IN 0..(octet_length(a) - 1) LOOP
                diff := diff | (get_byte(a, i) # get_byte(b, i));
            END LOOP;
            RETURN diff = 0;
        END;
        $$;

        REVOKE ALL ON FUNCTION rag_internal.hmac_sha256(bytea, bytea) FROM PUBLIC;
        REVOKE ALL ON FUNCTION rag_internal.constant_time_eq(bytea, bytea) FROM PUBLIC;
        """
    )

    # Core relational tables in schema `rag`.
    op.create_table(
        "tenants",
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("active", sa.Boolean(), server_default="true", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_tenants"),
        schema="rag",
    )

    op.create_table(
        "departments",
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["rag.tenants.id"], name="fk_departments_tenant_id_tenants"),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_departments"),
        schema="rag",
    )

    op.create_table(
        "users",
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("db_login", sa.String(length=63), nullable=True),
        sa.Column("department_id", sa.Text(), nullable=False),
        sa.Column("clearance", sa.Integer(), nullable=False),
        sa.Column("active", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("clearance BETWEEN 0 AND 4", name="ck_users_user_clearance_range"),
        sa.ForeignKeyConstraint(["tenant_id"], ["rag.tenants.id"], name="fk_users_tenant_id_tenants"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "department_id"],
            ["rag.departments.tenant_id", "rag.departments.id"],
            name="fk_users_tenant_department",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_users"),
        sa.UniqueConstraint("db_login", name="uq_users_db_login"),
        schema="rag",
    )

    op.create_table(
        "roles",
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), server_default="", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["rag.tenants.id"], name="fk_roles_tenant_id_tenants"),
        sa.PrimaryKeyConstraint("tenant_id", "name", name="pk_roles"),
        schema="rag",
    )

    op.create_table(
        "permissions",
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_permissions"),
        schema="rag",
    )

    op.create_table(
        "user_roles",
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Text(), nullable=False),
        sa.Column("role_name", sa.Text(), nullable=False),
        sa.Column("assigned_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id", "role_name"],
            ["rag.roles.tenant_id", "rag.roles.name"],
            name="fk_user_roles_role",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["rag.users.tenant_id", "rag.users.id"],
            name="fk_user_roles_user",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "user_id", "role_name", name="pk_user_roles"),
        schema="rag",
    )

    op.create_table(
        "user_attributes",
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Text(), nullable=False),
        sa.Column("attribute_key", sa.Text(), nullable=False),
        sa.Column("attribute_value", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["rag.users.tenant_id", "rag.users.id"],
            name="fk_user_attributes_user",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "user_id", "attribute_key", "attribute_value", name="pk_user_attributes"),
        schema="rag",
    )

    op.create_table(
        "policies",
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), server_default="", nullable=False),
        sa.Column("classification", sa.Text(), server_default="internal", nullable=False),
        sa.Column("department_id", sa.Text(), nullable=True),
        sa.Column("allowed_departments", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("required_project", sa.Text(), nullable=True),
        sa.Column("min_clearance", sa.Integer(), nullable=False),
        sa.Column("allowed_actions", postgresql.JSONB(astext_type=sa.Text()), server_default='["read"]', nullable=False),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=True),
        sa.Column("valid_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("active", sa.Boolean(), server_default="true", nullable=False),
        sa.Column("version", sa.BigInteger(), server_default="1", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("min_clearance BETWEEN 0 AND 4", name="ck_policies_policy_clearance_range"),
        sa.CheckConstraint("version > 0", name="ck_policies_policy_version_positive"),
        sa.ForeignKeyConstraint(["tenant_id"], ["rag.tenants.id"], name="fk_policies_tenant_id_tenants"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "department_id"],
            ["rag.departments.tenant_id", "rag.departments.id"],
            name="fk_policies_department",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_policies"),
        schema="rag",
    )

    op.create_table(
        "policy_versions",
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("policy_id", sa.Text(), nullable=False),
        sa.Column("version", sa.BigInteger(), nullable=False),
        sa.Column("snapshot", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_by", sa.Text(), server_default="system", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("version > 0", name="ck_policy_versions_policy_version_history_positive"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["rag.policies.tenant_id", "rag.policies.id"],
            name="fk_policy_versions_policy",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "policy_id", "version", name="pk_policy_versions"),
        schema="rag",
    )

    op.create_table(
        "policy_role_grants",
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("policy_id", sa.Text(), nullable=False),
        sa.Column("role_name", sa.Text(), nullable=False),
        sa.Column("effect", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("effect IN ('allow', 'deny')", name="ck_policy_role_grants_role_grant_effect"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["rag.policies.tenant_id", "rag.policies.id"],
            name="fk_policy_role_grants_policy",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "role_name"],
            ["rag.roles.tenant_id", "rag.roles.name"],
            name="fk_policy_role_grants_role",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "policy_id", "role_name", "effect", name="pk_policy_role_grants"),
        schema="rag",
    )

    op.create_table(
        "policy_user_grants",
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("policy_id", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Text(), nullable=False),
        sa.Column("effect", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("effect IN ('allow', 'deny')", name="ck_policy_user_grants_user_grant_effect"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["rag.policies.tenant_id", "rag.policies.id"],
            name="fk_policy_user_grants_policy",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["rag.users.tenant_id", "rag.users.id"],
            name="fk_policy_user_grants_user",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "policy_id", "user_id", "effect", name="pk_policy_user_grants"),
        schema="rag",
    )

    op.create_table(
        "documents",
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("department_id", sa.Text(), nullable=False),
        sa.Column("document_type", sa.Text(), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("source_policy_id", sa.Text(), nullable=False),
        sa.Column("current_version", sa.Integer(), server_default="1", nullable=False),
        sa.Column("active", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("current_version > 0", name="ck_documents_doc_version_positive"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "department_id"],
            ["rag.departments.tenant_id", "rag.departments.id"],
            name="fk_documents_department",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "source_policy_id"],
            ["rag.policies.tenant_id", "rag.policies.id"],
            name="fk_documents_source_policy",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_documents"),
        schema="rag",
    )

    op.create_table(
        "document_versions",
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("document_id", sa.Text(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("source_uri", sa.Text(), server_default="", nullable=False),
        sa.Column("content_sha256", sa.Text(), nullable=False),
        sa.Column("created_by", sa.Text(), server_default="system", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("version > 0", name="ck_document_versions_doc_ver_positive"),
        sa.CheckConstraint("length(content_sha256) = 64", name="ck_document_versions_doc_ver_sha256_len"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["rag.documents.tenant_id", "rag.documents.id"],
            name="fk_document_versions_document",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "document_id", "version", name="pk_document_versions"),
        schema="rag",
    )

    op.create_table(
        "document_sections",
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("document_id", sa.Text(), nullable=False),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("title", sa.Text(), server_default="", nullable=False),
        sa.Column("ordinal", sa.Integer(), server_default="1", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("ordinal > 0", name="ck_document_sections_section_ordinal_positive"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id"],
            ["rag.documents.tenant_id", "rag.documents.id"],
            name="fk_document_sections_document",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "document_id", "id", name="pk_document_sections"),
        schema="rag",
    )

    op.create_table(
        "document_chunks",
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("document_id", sa.Text(), nullable=False),
        sa.Column("document_version", sa.Integer(), server_default="1", nullable=False),
        sa.Column("section_id", sa.Text(), nullable=False),
        sa.Column("ordinal", sa.Integer(), nullable=False),
        sa.Column("policy_id", sa.Text(), nullable=False),
        sa.Column("policy_version", sa.BigInteger(), server_default="1", nullable=False),
        sa.Column("classification", sa.Text(), server_default="internal", nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("content_sha256", sa.Text(), nullable=False),
        sa.Column("marker", sa.Text(), nullable=True),
        sa.Column("source_offset_start", sa.Integer(), nullable=True),
        sa.Column("source_offset_end", sa.Integer(), nullable=True),
        sa.Column("page_number", sa.Integer(), nullable=True),
        sa.Column("active", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("ordinal > 0", name="ck_document_chunks_chunk_ordinal_positive"),
        sa.CheckConstraint("document_version > 0", name="ck_document_chunks_chunk_doc_ver_positive"),
        sa.CheckConstraint("policy_version > 0", name="ck_document_chunks_chunk_policy_ver_positive"),
        sa.CheckConstraint("length(content_sha256) = 64", name="ck_document_chunks_chunk_sha256_len"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id", "document_version"],
            ["rag.document_versions.tenant_id", "rag.document_versions.document_id", "rag.document_versions.version"],
            name="fk_document_chunks_doc_version",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "document_id", "section_id"],
            ["rag.document_sections.tenant_id", "rag.document_sections.document_id", "rag.document_sections.id"],
            name="fk_document_chunks_section",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["rag.policies.tenant_id", "rag.policies.id"],
            name="fk_document_chunks_policy",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_document_chunks"),
        sa.UniqueConstraint(
            "tenant_id", "document_id", "document_version", "ordinal",
            name="uq_document_chunks_doc_ver_ordinal",
        ),
        schema="rag",
    )
    op.create_index("ix_document_chunks_doc_sec", "document_chunks", ["tenant_id", "document_id", "section_id"], schema="rag")
    op.create_index("ix_document_chunks_policy", "document_chunks", ["tenant_id", "policy_id"], schema="rag")

    op.create_table(
        "conversations",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Text(), nullable=False),
        sa.Column("title", sa.Text(), server_default="", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["rag.users.tenant_id", "rag.users.id"],
            name="fk_conversations_user",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_conversations"),
        schema="rag",
    )
    op.create_index("ix_conversations_tenant_user", "conversations", ["tenant_id", "user_id"], schema="rag")

    op.create_table(
        "messages",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("conversation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Text(), nullable=False),
        sa.Column("role", sa.Text(), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("citations", postgresql.JSONB(astext_type=sa.Text()), server_default="[]", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("role IN ('user', 'assistant', 'system')", name="ck_messages_message_role_valid"),
        sa.ForeignKeyConstraint(
            ["conversation_id"],
            ["rag.conversations.id"],
            name="fk_messages_conversation_id_conversations",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["rag.users.tenant_id", "rag.users.id"],
            name="fk_messages_user",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_messages"),
        schema="rag",
    )
    op.create_index("ix_messages_conversation", "messages", ["conversation_id", "created_at"], schema="rag")

    op.create_table(
        "audit_logs",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Text(), nullable=False),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("resource_type", sa.Text(), nullable=False),
        sa.Column("resource_id", sa.Text(), nullable=False),
        sa.Column("decision", sa.Text(), nullable=False),
        sa.Column("reason_code", sa.Text(), nullable=False),
        sa.Column("policy_version", sa.BigInteger(), nullable=True),
        sa.Column("details", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("decision IN ('allow', 'deny', 'info')", name="ck_audit_logs_audit_decision_valid"),
        sa.PrimaryKeyConstraint("id", name="pk_audit_logs"),
        schema="rag",
    )
    op.create_index("ix_audit_logs_tenant_created", "audit_logs", ["tenant_id", "created_at"], schema="rag")

    op.create_table(
        "evaluation_queries",
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("dataset_version", sa.Text(), nullable=False),
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Text(), nullable=False),
        sa.Column("target_span_id", sa.Text(), nullable=False),
        sa.Column("query_text", sa.Text(), nullable=False),
        sa.Column("expected_allowed", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["rag.tenants.id"], name="fk_evaluation_queries_tenant_id_tenants"),
        sa.PrimaryKeyConstraint("id", name="pk_evaluation_queries"),
        schema="rag",
    )

    op.create_table(
        "evaluation_results",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("run_id", sa.Text(), nullable=False),
        sa.Column("dataset_version", sa.Text(), nullable=False),
        sa.Column("granularity", sa.Text(), nullable=False),
        sa.Column("timing", sa.Text(), nullable=False),
        sa.Column("metrics", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_evaluation_results"),
        schema="rag",
    )

    # Cryptographically verified, transaction-local identity broker + RLS predicates.
    op.execute(
        """
        CREATE FUNCTION rag.set_trusted_context(
            p_tenant text,
            p_user text,
            p_issued_at timestamptz,
            p_nonce text,
            p_sig text
        )
        RETURNS boolean
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, rag, rag_internal
        AS $$
        DECLARE
            v_app_key bytea;
            v_seal_key bytea;
            v_payload text;
            v_expected_sig bytea;
            v_given_sig bytea;
            v_seal text;
            v_nonce_count integer := 0;
        BEGIN
            IF p_tenant IS NULL OR p_user IS NULL OR p_nonce IS NULL OR length(p_nonce) < 8 OR p_sig IS NULL OR p_issued_at IS NULL THEN
                RAISE EXCEPTION 'Invalid trusted context arguments';
            END IF;
            IF p_issued_at < (clock_timestamp() - interval '60 seconds')
               OR p_issued_at > (clock_timestamp() + interval '10 seconds') THEN
                RAISE EXCEPTION 'Trusted context timestamp outside allowed window';
            END IF;

            SELECT key_value INTO v_app_key FROM rag_internal.context_keys WHERE key_name = 'app_signing_key';
            SELECT key_value INTO v_seal_key FROM rag_internal.context_keys WHERE key_name = 'db_seal_key';
            IF v_app_key IS NULL OR v_seal_key IS NULL THEN
                RAISE EXCEPTION 'Context verification keys are not initialized';
            END IF;

            v_payload := p_tenant || '|' || p_user || '|' ||
                         to_char(p_issued_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') ||
                         '|' || p_nonce;
            v_expected_sig := rag_internal.hmac_sha256(v_app_key, convert_to(v_payload, 'UTF8'));
            BEGIN
                v_given_sig := decode(p_sig, 'hex');
            EXCEPTION WHEN OTHERS THEN
                RAISE EXCEPTION 'Malformed trusted context signature';
            END;

            IF NOT rag_internal.constant_time_eq(v_expected_sig, v_given_sig) THEN
                RAISE EXCEPTION 'Trusted context signature verification failed';
            END IF;

            DELETE FROM rag_internal.used_nonces WHERE expires_at < clock_timestamp();
            INSERT INTO rag_internal.used_nonces (nonce, expires_at)
            VALUES (p_nonce, p_issued_at + interval '70 seconds')
            ON CONFLICT (nonce) DO NOTHING;
            GET DIAGNOSTICS v_nonce_count = ROW_COUNT;
            IF v_nonce_count = 0 THEN
                RAISE EXCEPTION 'Trusted context nonce replay detected';
            END IF;

            v_seal := encode(
                rag_internal.hmac_sha256(
                    v_seal_key,
                    convert_to(pg_backend_pid()::text || ':' || txid_current()::text || ':' || p_tenant || ':' || p_user, 'UTF8')
                ),
                'hex'
            );

            PERFORM set_config('securerag.ctx_tenant', p_tenant, true);
            PERFORM set_config('securerag.ctx_user', p_user, true);
            PERFORM set_config('securerag.ctx_seal', v_seal, true);
            RETURN true;
        END;
        $$;

        CREATE FUNCTION rag.current_identity()
        RETURNS TABLE(tenant_id text, user_id text)
        LANGUAGE plpgsql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, rag, rag_internal
        AS $$
        DECLARE
            v_ctx_tenant text;
            v_ctx_user text;
            v_ctx_seal text;
            v_seal_key bytea;
            v_expected bytea;
            v_given bytea;
        BEGIN
            -- Path 1: Per-user PostgreSQL reader login bound strictly to session_user.
            RETURN QUERY
            SELECT u.tenant_id, u.id
            FROM rag.users u
            WHERE u.db_login = session_user;
            IF FOUND THEN
                RETURN;
            END IF;

            -- Path 2: Pooled runtime connection carrying a cryptographically sealed local context.
            IF session_user <> 'rag_runtime' THEN
                RETURN;
            END IF;

            v_ctx_tenant := nullif(current_setting('securerag.ctx_tenant', true), '');
            v_ctx_user := nullif(current_setting('securerag.ctx_user', true), '');
            v_ctx_seal := nullif(current_setting('securerag.ctx_seal', true), '');
            IF v_ctx_tenant IS NULL OR v_ctx_user IS NULL OR v_ctx_seal IS NULL THEN
                RETURN;
            END IF;

            SELECT key_value INTO v_seal_key FROM rag_internal.context_keys WHERE key_name = 'db_seal_key';
            IF v_seal_key IS NULL THEN
                RETURN;
            END IF;

            v_expected := rag_internal.hmac_sha256(
                v_seal_key,
                convert_to(pg_backend_pid()::text || ':' || txid_current()::text || ':' || v_ctx_tenant || ':' || v_ctx_user, 'UTF8')
            );
            BEGIN
                v_given := decode(v_ctx_seal, 'hex');
            EXCEPTION WHEN OTHERS THEN
                RETURN;
            END;

            IF rag_internal.constant_time_eq(v_expected, v_given) THEN
                tenant_id := v_ctx_tenant;
                user_id := v_ctx_user;
                RETURN NEXT;
            END IF;
            RETURN;
        END;
        $$;

        CREATE FUNCTION rag.policy_allows(
            p_tenant text,
            p_user text,
            p_policy text,
            p_action text DEFAULT 'read'
        )
        RETURNS boolean
        LANGUAGE sql
        STABLE
        SET search_path = pg_catalog, rag
        AS $$
            SELECT EXISTS (
                SELECT 1
                FROM rag.users u
                JOIN rag.tenants t ON t.id = u.tenant_id AND t.active
                JOIN rag.policies p ON p.tenant_id = u.tenant_id AND p.id = p_policy
                WHERE u.tenant_id = p_tenant
                  AND u.id = p_user
                  AND u.active
                  AND p.active
                  AND p.version >= 1
                  AND (p.valid_from IS NULL OR clock_timestamp() >= p.valid_from)
                  AND (p.valid_until IS NULL OR clock_timestamp() < p.valid_until)
                  AND (p.allowed_actions ? p_action)
                  AND u.clearance >= p.min_clearance
                  AND (p.department_id IS NULL OR u.department_id = p.department_id)
                  AND (p.allowed_departments IS NULL OR p.allowed_departments ? u.department_id)
                  AND (
                      p.required_project IS NULL
                      OR EXISTS (
                          SELECT 1
                          FROM rag.user_attributes ua
                          WHERE ua.tenant_id = u.tenant_id
                            AND ua.user_id = u.id
                            AND ua.attribute_key = 'project'
                            AND ua.attribute_value = p.required_project
                      )
                  )
                  AND NOT EXISTS (
                      SELECT 1
                      FROM rag.policy_user_grants g
                      WHERE g.tenant_id = p.tenant_id
                        AND g.policy_id = p.id
                        AND g.user_id = u.id
                        AND g.effect = 'deny'
                  )
                  AND NOT EXISTS (
                      SELECT 1
                      FROM rag.policy_role_grants g
                      JOIN rag.user_roles ur
                        ON ur.tenant_id = g.tenant_id
                       AND ur.role_name = g.role_name
                      WHERE g.tenant_id = p.tenant_id
                        AND g.policy_id = p.id
                        AND ur.user_id = u.id
                        AND g.effect = 'deny'
                  )
                  AND (
                      EXISTS (
                          SELECT 1
                          FROM rag.policy_user_grants g
                          WHERE g.tenant_id = p.tenant_id
                            AND g.policy_id = p.id
                            AND g.user_id = u.id
                            AND g.effect = 'allow'
                      )
                      OR EXISTS (
                          SELECT 1
                          FROM rag.policy_role_grants g
                          JOIN rag.user_roles ur
                            ON ur.tenant_id = g.tenant_id
                           AND ur.role_name = g.role_name
                          WHERE g.tenant_id = p.tenant_id
                            AND g.policy_id = p.id
                            AND ur.user_id = u.id
                            AND g.effect = 'allow'
                      )
                  )
            );
        $$;

        CREATE FUNCTION rag.can_read_document(p_tenant text, p_document text)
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
                JOIN rag.documents d
                  ON d.tenant_id = u.tenant_id
                 AND d.id = p_document
                WHERE ci.tenant_id = p_tenant
                  AND u.active
                  AND d.active
                  AND rag.policy_allows(u.tenant_id, u.id, d.source_policy_id, 'read')
            );
        $$;

        CREATE FUNCTION rag.can_read_chunk(p_tenant text, p_document text, p_policy text)
        RETURNS boolean
        LANGUAGE sql
        STABLE
        SECURITY DEFINER
        SET search_path = pg_catalog, rag
        AS $$
            SELECT EXISTS (
                SELECT 1
                FROM rag.current_identity() ci
                WHERE ci.tenant_id = p_tenant
                  AND rag.can_read_document(p_tenant, p_document)
                  AND rag.policy_allows(ci.tenant_id, ci.user_id, p_policy, 'read')
            );
        $$;

        CREATE FUNCTION rag.is_current_user(p_tenant text, p_user text)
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
                WHERE ci.tenant_id = p_tenant
                  AND ci.user_id = p_user
                  AND u.active
            );
        $$;
        """
    )

    # Enable and FORCE Row-Level Security on sensitive tables.
    op.execute(
        """
        ALTER TABLE rag.documents ENABLE ROW LEVEL SECURITY;
        ALTER TABLE rag.documents FORCE ROW LEVEL SECURITY;
        CREATE POLICY documents_owner_select_rls ON rag.documents
            FOR SELECT TO rag_owner
            USING (true);
        CREATE POLICY documents_read_rls ON rag.documents
            FOR SELECT TO rag_runtime, rag_reader
            USING (active AND rag.can_read_document(tenant_id, id));
        CREATE POLICY documents_ingest_rls ON rag.documents
            FOR ALL TO rag_ingestor
            USING (true) WITH CHECK (true);

        ALTER TABLE rag.document_versions ENABLE ROW LEVEL SECURITY;
        ALTER TABLE rag.document_versions FORCE ROW LEVEL SECURITY;
        CREATE POLICY doc_versions_read_rls ON rag.document_versions
            FOR SELECT TO rag_runtime, rag_reader
            USING (rag.can_read_document(tenant_id, document_id));
        CREATE POLICY doc_versions_ingest_rls ON rag.document_versions
            FOR ALL TO rag_ingestor
            USING (true) WITH CHECK (true);

        ALTER TABLE rag.document_sections ENABLE ROW LEVEL SECURITY;
        ALTER TABLE rag.document_sections FORCE ROW LEVEL SECURITY;
        CREATE POLICY doc_sections_read_rls ON rag.document_sections
            FOR SELECT TO rag_runtime, rag_reader
            USING (rag.can_read_document(tenant_id, document_id));
        CREATE POLICY doc_sections_ingest_rls ON rag.document_sections
            FOR ALL TO rag_ingestor
            USING (true) WITH CHECK (true);

        ALTER TABLE rag.document_chunks ENABLE ROW LEVEL SECURITY;
        ALTER TABLE rag.document_chunks FORCE ROW LEVEL SECURITY;
        CREATE POLICY chunks_read_rls ON rag.document_chunks
            FOR SELECT TO rag_runtime, rag_reader
            USING (active AND rag.can_read_chunk(tenant_id, document_id, policy_id));
        CREATE POLICY chunks_ingest_rls ON rag.document_chunks
            FOR ALL TO rag_ingestor
            USING (true) WITH CHECK (true);

        ALTER TABLE rag.conversations ENABLE ROW LEVEL SECURITY;
        ALTER TABLE rag.conversations FORCE ROW LEVEL SECURITY;
        CREATE POLICY conversations_owner_rls ON rag.conversations
            FOR ALL TO rag_runtime
            USING (rag.is_current_user(tenant_id, user_id))
            WITH CHECK (rag.is_current_user(tenant_id, user_id));

        ALTER TABLE rag.messages ENABLE ROW LEVEL SECURITY;
        ALTER TABLE rag.messages FORCE ROW LEVEL SECURITY;
        CREATE POLICY messages_owner_rls ON rag.messages
            FOR ALL TO rag_runtime
            USING (rag.is_current_user(tenant_id, user_id))
            WITH CHECK (rag.is_current_user(tenant_id, user_id));

        ALTER TABLE rag.audit_logs ENABLE ROW LEVEL SECURITY;
        ALTER TABLE rag.audit_logs FORCE ROW LEVEL SECURITY;
        CREATE POLICY audit_logs_read_own_rls ON rag.audit_logs
            FOR SELECT TO rag_runtime
            USING (rag.is_current_user(tenant_id, user_id));
        CREATE POLICY audit_logs_insert_own_rls ON rag.audit_logs
            FOR INSERT TO rag_runtime
            WITH CHECK (rag.is_current_user(tenant_id, user_id));
        CREATE POLICY audit_logs_ingest_insert_rls ON rag.audit_logs
            FOR INSERT TO rag_ingestor
            WITH CHECK (true);
        """
    )

    # Strict privilege grants per role.
    op.execute(
        """
        REVOKE ALL ON ALL TABLES IN SCHEMA rag FROM PUBLIC, rag_reader, rag_runtime, rag_ingestor;
        REVOKE ALL ON FUNCTION rag.set_trusted_context(text, text, timestamptz, text, text) FROM PUBLIC;
        REVOKE ALL ON FUNCTION rag.current_identity() FROM PUBLIC;
        REVOKE ALL ON FUNCTION rag.policy_allows(text, text, text, text) FROM PUBLIC;
        REVOKE ALL ON FUNCTION rag.can_read_document(text, text) FROM PUBLIC;
        REVOKE ALL ON FUNCTION rag.can_read_chunk(text, text, text) FROM PUBLIC;
        REVOKE ALL ON FUNCTION rag.is_current_user(text, text) FROM PUBLIC;

        GRANT USAGE ON SCHEMA rag TO rag_reader, rag_runtime, rag_ingestor;

        -- rag_reader: minimal read-only chunk surface bound to session_user.
        GRANT SELECT ON rag.document_chunks TO rag_reader;
        GRANT EXECUTE ON FUNCTION rag.can_read_chunk(text, text, text) TO rag_reader;

        -- rag_runtime: read documents/chunks + manage own conversations/messages/audit logs.
        GRANT SELECT ON rag.documents, rag.document_versions, rag.document_sections, rag.document_chunks TO rag_runtime;
        GRANT SELECT, INSERT ON rag.conversations, rag.messages, rag.audit_logs TO rag_runtime;
        GRANT EXECUTE ON FUNCTION rag.set_trusted_context(text, text, timestamptz, text, text) TO rag_runtime;
        GRANT EXECUTE ON FUNCTION rag.can_read_document(text, text) TO rag_runtime;
        GRANT EXECUTE ON FUNCTION rag.can_read_chunk(text, text, text) TO rag_runtime;
        GRANT EXECUTE ON FUNCTION rag.is_current_user(text, text) TO rag_runtime;

        -- rag_ingestor: write documents/versions/sections/chunks + audit logs; read tenants/depts/policies.
        GRANT SELECT ON rag.tenants, rag.departments, rag.policies TO rag_ingestor;
        GRANT SELECT, INSERT, UPDATE ON rag.documents, rag.document_versions, rag.document_sections, rag.document_chunks TO rag_ingestor;
        GRANT INSERT ON rag.audit_logs TO rag_ingestor;
        """
    )


def downgrade() -> None:
    op.execute("SET LOCAL ROLE rag_owner")
    for table in (
        "evaluation_results",
        "evaluation_queries",
        "audit_logs",
        "messages",
        "conversations",
        "document_chunks",
        "document_sections",
        "document_versions",
        "documents",
        "policy_user_grants",
        "policy_role_grants",
        "policy_versions",
        "policies",
        "user_attributes",
        "user_roles",
        "permissions",
        "roles",
        "users",
        "departments",
        "tenants",
    ):
        op.drop_table(table, schema="rag")
    for fn in (
        "rag.is_current_user(text, text)",
        "rag.can_read_chunk(text, text, text)",
        "rag.can_read_document(text, text)",
        "rag.policy_allows(text, text, text, text)",
        "rag.current_identity()",
        "rag.set_trusted_context(text, text, timestamptz, text, text)",
    ):
        op.execute(f"DROP FUNCTION IF EXISTS {fn}")
    op.execute("DROP TABLE IF EXISTS rag_internal.used_nonces")
    op.execute("DROP TABLE IF EXISTS rag_internal.context_keys")
    op.execute("DROP FUNCTION IF EXISTS rag_internal.constant_time_eq(bytea, bytea)")
    op.execute("DROP FUNCTION IF EXISTS rag_internal.hmac_sha256(bytea, bytea)")
