"""Phase 8A migration: conversation lifecycle, source dependency tracking, summaries, and FORCE RLS.

Revision ID: 005_phase8_conversations
Revises: 004_reconcile_phase2b_phase4
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "005_phase8_conversations"
down_revision: Union[str, Sequence[str], None] = "004_reconcile_phase2b_phase4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.execute("SET LOCAL ROLE rag_owner")

    # 1. Extend rag.conversations for archive, soft lifecycle, and ordering
    op.add_column(
        "conversations",
        sa.Column("archived", sa.Boolean(), server_default="false", nullable=False),
        schema="rag",
    )
    op.add_column(
        "conversations",
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True),
        schema="rag",
    )
    op.add_column(
        "conversations",
        sa.Column(
            "last_message_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        schema="rag",
    )
    op.create_index(
        "ix_conversations_tenant_user_archived",
        "conversations",
        ["tenant_id", "user_id", "archived", "last_message_at"],
        schema="rag",
    )

    # 2. Extend rag.messages with invalidation status, model provenance, security metadata, and feedback
    op.add_column(
        "messages",
        sa.Column("status", sa.Text(), server_default="active", nullable=False),
        schema="rag",
    )
    op.create_check_constraint(
        "message_status_valid",
        "messages",
        "status IN ('active', 'invalidated', 'abstained')",
        schema="rag",
    )
    op.add_column(
        "messages",
        sa.Column("invalidation_reason", sa.Text(), nullable=True),
        schema="rag",
    )
    op.add_column(
        "messages",
        sa.Column("invalidated_at", sa.DateTime(timezone=True), nullable=True),
        schema="rag",
    )
    op.add_column(
        "messages",
        sa.Column("parent_message_id", postgresql.UUID(as_uuid=True), nullable=True),
        schema="rag",
    )
    op.create_foreign_key(
        "fk_messages_parent_message",
        "messages",
        "messages",
        ["parent_message_id"],
        ["id"],
        source_schema="rag",
        referent_schema="rag",
        ondelete="SET NULL",
    )
    op.add_column(
        "messages",
        sa.Column("model_name", sa.Text(), nullable=True),
        schema="rag",
    )
    op.add_column(
        "messages",
        sa.Column("model_digest", sa.Text(), nullable=True),
        schema="rag",
    )
    op.add_column(
        "messages",
        sa.Column("retrieval_mode", sa.Text(), nullable=True),
        schema="rag",
    )
    op.add_column(
        "messages",
        sa.Column("security_metadata", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False),
        schema="rag",
    )
    op.add_column(
        "messages",
        sa.Column("feedback", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        schema="rag",
    )

    # 3. Source dependency tracking per generated assistant message
    op.create_table(
        "message_dependencies",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Text(), nullable=False),
        sa.Column("conversation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("message_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("citation_id", sa.Text(), nullable=False),
        sa.Column("chunk_id", sa.Text(), nullable=False),
        sa.Column("document_id", sa.Text(), nullable=False),
        sa.Column("document_version", sa.Integer(), nullable=False),
        sa.Column("content_hash", sa.Text(), nullable=False),
        sa.Column("source_policy_id", sa.Text(), nullable=False),
        sa.Column("chunk_policy_id", sa.Text(), nullable=False),
        sa.Column("effective_policy_ids", postgresql.JSONB(astext_type=sa.Text()), server_default="[]", nullable=False),
        sa.Column("effective_policy_versions", postgresql.JSONB(astext_type=sa.Text()), server_default="{}", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("document_version > 0", name="msg_dep_doc_ver_positive"),
        sa.CheckConstraint("length(content_hash) = 64", name="msg_dep_hash_len"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["rag.users.tenant_id", "rag.users.id"],
            name="fk_message_dependencies_user",
        ),
        sa.ForeignKeyConstraint(
            ["conversation_id"],
            ["rag.conversations.id"],
            name="fk_message_dependencies_conversation",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["message_id"],
            ["rag.messages.id"],
            name="fk_message_dependencies_message",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_message_dependencies"),
        schema="rag",
    )
    op.create_index("ix_message_deps_message", "message_dependencies", ["message_id"], schema="rag")
    op.create_index("ix_message_deps_tenant_chunk", "message_dependencies", ["tenant_id", "chunk_id"], schema="rag")
    op.create_index("ix_message_deps_tenant_doc", "message_dependencies", ["tenant_id", "document_id"], schema="rag")

    # 4. Permission-aware bounded conversation summaries with tracked source & message dependencies
    op.create_table(
        "conversation_summaries",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Text(), nullable=False),
        sa.Column("conversation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("summary_text", sa.Text(), nullable=False),
        sa.Column("source_message_ids", postgresql.JSONB(astext_type=sa.Text()), server_default="[]", nullable=False),
        sa.Column("source_chunk_dependencies", postgresql.JSONB(astext_type=sa.Text()), server_default="[]", nullable=False),
        sa.Column("token_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("status", sa.Text(), server_default="active", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("invalidated_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("status IN ('active', 'invalidated')", name="conv_summary_status_valid"),
        sa.CheckConstraint("token_count >= 0", name="conv_summary_tokens_nonneg"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["rag.users.tenant_id", "rag.users.id"],
            name="fk_conversation_summaries_user",
        ),
        sa.ForeignKeyConstraint(
            ["conversation_id"],
            ["rag.conversations.id"],
            name="fk_conversation_summaries_conv",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_conversation_summaries"),
        schema="rag",
    )
    op.create_index("ix_conv_summaries_conv", "conversation_summaries", ["conversation_id", "created_at"], schema="rag")

    # 5. FORCE RLS + strict owner-only runtime grants (rag_admin remains blocked from private conversations)
    op.execute(
        """
        ALTER TABLE rag.message_dependencies ENABLE ROW LEVEL SECURITY;
        ALTER TABLE rag.message_dependencies FORCE ROW LEVEL SECURITY;
        CREATE POLICY message_dependencies_owner_rls ON rag.message_dependencies
            FOR ALL TO rag_runtime
            USING (rag.is_current_user(tenant_id, user_id))
            WITH CHECK (rag.is_current_user(tenant_id, user_id));

        ALTER TABLE rag.conversation_summaries ENABLE ROW LEVEL SECURITY;
        ALTER TABLE rag.conversation_summaries FORCE ROW LEVEL SECURITY;
        CREATE POLICY conversation_summaries_owner_rls ON rag.conversation_summaries
            FOR ALL TO rag_runtime
            USING (rag.is_current_user(tenant_id, user_id))
            WITH CHECK (rag.is_current_user(tenant_id, user_id));

        REVOKE ALL ON rag.message_dependencies, rag.conversation_summaries FROM PUBLIC, rag_reader, rag_ingestor, rag_admin;
        GRANT SELECT, INSERT, UPDATE, DELETE ON rag.conversations, rag.messages, rag.message_dependencies, rag.conversation_summaries TO rag_runtime;
        """
    )


def downgrade() -> None:
    op.execute("SET LOCAL ROLE rag_owner")
    op.execute(
        """
        REVOKE UPDATE, DELETE ON rag.conversations, rag.messages FROM rag_runtime;
        """
    )
    op.drop_table("conversation_summaries", schema="rag")
    op.drop_table("message_dependencies", schema="rag")
    for col in (
        "feedback",
        "security_metadata",
        "retrieval_mode",
        "model_digest",
        "model_name",
        "parent_message_id",
        "invalidated_at",
        "invalidation_reason",
        "status",
    ):
        op.drop_column("messages", col, schema="rag")
    op.drop_index("ix_conversations_tenant_user_archived", table_name="conversations", schema="rag")
    for col in ("last_message_at", "archived_at", "archived"):
        op.drop_column("conversations", col, schema="rag")
