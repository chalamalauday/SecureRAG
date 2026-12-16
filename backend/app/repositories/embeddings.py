"""Parameterized SQLAlchemy 2.x + pgvector repository for chunk embeddings."""
import math
import re
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Engine, create_engine, delete, func, select, text, update
from sqlalchemy.orm import Session, sessionmaker

from backend.app.database.config import DatabaseSettings, load_database_settings
from backend.app.database.session import RuntimeDatabaseBroker, sign_ingestor_context
from backend.app.models.documents import DocumentChunk
from backend.app.models.embeddings import EMBEDDING_DIMENSIONS, ChunkEmbedding

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class EmbeddingInput:
    """Validated embedding creation payload."""

    tenant_id: str
    chunk_id: str
    document_id: str
    document_version: int
    document_version_id: str
    source_content_hash: str
    embedding_model: str
    embedding_model_revision: str
    embedding: Sequence[float]


def validate_embedding_input(payload: EmbeddingInput) -> list[float]:
    """Validate embedding metadata and exact 384-dimensional finite float vector."""
    if not payload.tenant_id.strip():
        raise ValueError("tenant_id must be non-empty")
    if not payload.chunk_id.strip():
        raise ValueError("chunk_id must be non-empty")
    if not payload.document_id.strip():
        raise ValueError("document_id must be non-empty")
    if payload.document_version < 1:
        raise ValueError("document_version must be >= 1")
    if not _SHA256_RE.fullmatch(payload.source_content_hash):
        raise ValueError("source_content_hash must be a 64-character lowercase SHA-256 hex string")
    if not payload.embedding_model.strip() or not payload.embedding_model_revision.strip():
        raise ValueError("embedding_model and embedding_model_revision must be non-empty")

    vec = [float(x) for x in payload.embedding]
    if len(vec) != EMBEDDING_DIMENSIONS:
        raise ValueError(
            f"Expected {EMBEDDING_DIMENSIONS}-dimensional embedding, got {len(vec)}"
        )
    if not all(math.isfinite(x) for x in vec):
        raise ValueError("Embedding vector must contain only finite floating-point values")
    return vec


class ChunkEmbeddingRepository:
    """Separates privileged ingestion writes (`rag_ingestor`) from RLS-enforced reads (`rag_runtime`)."""

    def __init__(
        self,
        settings: DatabaseSettings | None = None,
        database: str | None = None,
    ) -> None:
        self.settings = settings or load_database_settings()
        self.database = database or self.settings.db_name
        self._ingestor_engine: Engine = create_engine(
            self.settings.dsn(role="ingestor", database=self.database),
            pool_pre_ping=True,
        )
        self._ingestor_sessions = sessionmaker(bind=self._ingestor_engine, expire_on_commit=False)
        self._runtime_broker = RuntimeDatabaseBroker(settings=self.settings, database=self.database)

    @contextmanager
    def _ingestor_tx(self, tenant_id: str | None = None) -> Iterator[Session]:
        """Run an ingestor transaction, setting HMAC tenant context if 003b+ RLS is active."""
        with self._ingestor_sessions() as session, session.begin():
            if tenant_id and self.settings.context_secret:
                has_fn = session.execute(
                    text(
                        "SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
                        "WHERE n.nspname = 'rag' AND p.proname = 'set_ingestor_tenant_context'"
                    )
                ).scalar_one_or_none()
                if has_fn:
                    ts_iso, nonce, sig = sign_ingestor_context(tenant_id, self.settings.context_secret)
                    session.execute(
                        text(
                            "SELECT rag.set_ingestor_tenant_context("
                            ":tenant_id, CAST(:issued_at AS timestamptz), :nonce, :sig)"
                        ),
                        {"tenant_id": tenant_id, "issued_at": ts_iso, "nonce": nonce, "sig": sig},
                    )
            yield session

    def create_embedding(self, payload: EmbeddingInput) -> uuid.UUID:
        """Validate and insert a single chunk embedding via rag_ingestor."""
        vec = validate_embedding_input(payload)
        with self._ingestor_tx(payload.tenant_id) as session:
            row = ChunkEmbedding(
                id=uuid.uuid4(),
                tenant_id=payload.tenant_id,
                chunk_id=payload.chunk_id,
                document_id=payload.document_id,
                document_version=payload.document_version,
                document_version_id=payload.document_version_id,
                source_content_hash=payload.source_content_hash,
                embedding_model=payload.embedding_model,
                embedding_model_revision=payload.embedding_model_revision,
                embedding=vec,
                is_valid=True,
            )
            session.add(row)
            session.flush()
            return row.id

    def batch_insert_embeddings(self, payloads: Sequence[EmbeddingInput]) -> list[uuid.UUID]:
        """Validate and batch-insert embeddings per-tenant under HMAC-sealed ingestor transactions."""
        grouped: dict[str, list[ChunkEmbedding]] = {}
        for payload in payloads:
            vec = validate_embedding_input(payload)
            grouped.setdefault(payload.tenant_id, []).append(
                ChunkEmbedding(
                    id=uuid.uuid4(),
                    tenant_id=payload.tenant_id,
                    chunk_id=payload.chunk_id,
                    document_id=payload.document_id,
                    document_version=payload.document_version,
                    document_version_id=payload.document_version_id,
                    source_content_hash=payload.source_content_hash,
                    embedding_model=payload.embedding_model,
                    embedding_model_revision=payload.embedding_model_revision,
                    embedding=vec,
                    is_valid=True,
                )
            )
        inserted_ids: list[uuid.UUID] = []
        for tenant_id, tenant_rows in grouped.items():
            with self._ingestor_tx(tenant_id) as session:
                session.add_all(tenant_rows)
                session.flush()
                inserted_ids.extend(r.id for r in tenant_rows)
        return inserted_ids

    def list_authorized_chunk_ids(
        self,
        tenant_id: str,
        user_id: str,
        model_name: str | None = None,
        model_revision: str | None = None,
    ) -> list[str]:
        """Return chunk IDs of authorized valid embeddings via rag_runtime + RLS."""
        with self._runtime_broker.session_for_user(tenant_id, user_id) as session:
            stmt = select(ChunkEmbedding.chunk_id).order_by(ChunkEmbedding.chunk_id)
            if model_name is not None:
                stmt = stmt.where(ChunkEmbedding.embedding_model == model_name)
            if model_revision is not None:
                stmt = stmt.where(ChunkEmbedding.embedding_model_revision == model_revision)
            return [row[0] for row in session.execute(stmt).all()]

    def get_authorized_embedding(
        self,
        tenant_id: str,
        user_id: str,
        chunk_id: str,
    ) -> dict[str, Any] | None:
        """Fetch a single embedding record strictly through rag_runtime + RLS."""
        with self._runtime_broker.session_for_user(tenant_id, user_id) as session:
            stmt = select(ChunkEmbedding).where(ChunkEmbedding.chunk_id == chunk_id)
            row = session.execute(stmt).scalar_one_or_none()
            if row is None:
                return None
            return {
                "id": str(row.id),
                "tenant_id": row.tenant_id,
                "chunk_id": row.chunk_id,
                "document_version": row.document_version,
                "document_version_id": row.document_version_id,
                "source_content_hash": row.source_content_hash,
                "embedding_model": row.embedding_model,
                "embedding_model_revision": row.embedding_model_revision,
                "dimensions": len(row.embedding),
                "is_valid": row.is_valid,
            }

    def has_duplicate(
        self,
        tenant_id: str,
        chunk_id: str,
        embedding_model: str,
        embedding_model_revision: str,
    ) -> bool:
        """Check whether an embedding already exists for (tenant, chunk, model, revision)."""
        with self._ingestor_tx(tenant_id) as session:
            stmt = select(func.count()).select_from(ChunkEmbedding).where(
                ChunkEmbedding.tenant_id == tenant_id,
                ChunkEmbedding.chunk_id == chunk_id,
                ChunkEmbedding.embedding_model == embedding_model,
                ChunkEmbedding.embedding_model_revision == embedding_model_revision,
            )
            return int(session.execute(stmt).scalar_one()) > 0

    def has_exact_versioned_embedding(
        self,
        tenant_id: str,
        chunk_id: str,
        document_version: int,
        source_content_hash: str,
        embedding_model: str,
        embedding_model_revision: str,
    ) -> bool:
        """Check whether an active exact (version, content_hash, model, revision) row already exists."""
        with self._ingestor_tx(tenant_id) as session:
            stmt = select(func.count()).select_from(ChunkEmbedding).where(
                ChunkEmbedding.tenant_id == tenant_id,
                ChunkEmbedding.chunk_id == chunk_id,
                ChunkEmbedding.document_version == document_version,
                ChunkEmbedding.source_content_hash == source_content_hash,
                ChunkEmbedding.embedding_model == embedding_model,
                ChunkEmbedding.embedding_model_revision == embedding_model_revision,
                ChunkEmbedding.is_valid.is_(True),
                ChunkEmbedding.invalidated_at.is_(None),
            )
            return int(session.execute(stmt).scalar_one()) > 0

    def _target_tenants(self, tenant_id: str | None) -> list[str]:
        if tenant_id is not None:
            return [tenant_id]
        with self._ingestor_sessions() as session:
            rows = session.execute(text("SELECT id FROM rag.tenants ORDER BY id")).all()
            return [str(r[0]) for r in rows]

    def detect_stale_embeddings(self, tenant_id: str | None = None) -> list[dict[str, Any]]:
        """Detect embeddings whose source_content_hash or document_version drifted from source chunks."""
        out: list[dict[str, Any]] = []
        for tid in self._target_tenants(tenant_id):
            with self._ingestor_tx(tid) as session:
                stmt = (
                    select(
                        ChunkEmbedding.id,
                        ChunkEmbedding.tenant_id,
                        ChunkEmbedding.chunk_id,
                        ChunkEmbedding.document_version,
                        DocumentChunk.document_version.label("current_doc_version"),
                        ChunkEmbedding.source_content_hash,
                        DocumentChunk.content_sha256.label("current_content_hash"),
                    )
                    .join(
                        DocumentChunk,
                        (DocumentChunk.tenant_id == ChunkEmbedding.tenant_id)
                        & (DocumentChunk.id == ChunkEmbedding.chunk_id),
                    )
                    .where(
                        ChunkEmbedding.tenant_id == tid,
                        (ChunkEmbedding.source_content_hash != DocumentChunk.content_sha256)
                        | (ChunkEmbedding.document_version != DocumentChunk.document_version),
                    )
                )
                for r in session.execute(stmt).all():
                    out.append(
                        {
                            "embedding_id": str(r.id),
                            "tenant_id": r.tenant_id,
                            "chunk_id": r.chunk_id,
                            "embedding_doc_version": r.document_version,
                            "current_doc_version": r.current_doc_version,
                            "embedding_hash": r.source_content_hash,
                            "current_hash": r.current_content_hash,
                        }
                    )
        return out

    def list_model_revisions(self, tenant_id: str | None = None) -> list[tuple[str, str, int]]:
        """Return (embedding_model, embedding_model_revision, active_count) summaries."""
        counts: dict[tuple[str, str], int] = {}
        for tid in self._target_tenants(tenant_id):
            with self._ingestor_tx(tid) as session:
                stmt = (
                    select(
                        ChunkEmbedding.embedding_model,
                        ChunkEmbedding.embedding_model_revision,
                        func.count(ChunkEmbedding.id),
                    )
                    .where(
                        ChunkEmbedding.tenant_id == tid,
                        ChunkEmbedding.is_valid.is_(True),
                        ChunkEmbedding.invalidated_at.is_(None),
                    )
                    .group_by(ChunkEmbedding.embedding_model, ChunkEmbedding.embedding_model_revision)
                )
                for mod, rev, cnt in session.execute(stmt).all():
                    counts[(str(mod), str(rev))] = counts.get((str(mod), str(rev)), 0) + int(cnt)
        return [(mod, rev, cnt) for (mod, rev), cnt in sorted(counts.items())]

    def regenerate_embedding(self, payload: EmbeddingInput) -> uuid.UUID:
        """Invalidate prior active embedding for the same model/revision and insert the updated version.

        Locks the parent source chunk row FOR UPDATE so concurrent regenerations serialize
        cleanly without partial invalidation or unique-index races.
        """
        vec = validate_embedding_input(payload)
        with self._ingestor_tx(payload.tenant_id) as session:
            session.execute(
                select(DocumentChunk.id)
                .where(
                    DocumentChunk.tenant_id == payload.tenant_id,
                    DocumentChunk.id == payload.chunk_id,
                )
                .with_for_update()
            ).scalar_one()
            session.execute(
                update(ChunkEmbedding)
                .where(
                    ChunkEmbedding.tenant_id == payload.tenant_id,
                    ChunkEmbedding.chunk_id == payload.chunk_id,
                    ChunkEmbedding.embedding_model == payload.embedding_model,
                    ChunkEmbedding.embedding_model_revision == payload.embedding_model_revision,
                    ChunkEmbedding.is_valid.is_(True),
                    ChunkEmbedding.invalidated_at.is_(None),
                )
                .values(is_valid=False, invalidated_at=datetime.now(UTC))
            )
            row = ChunkEmbedding(
                id=uuid.uuid4(),
                tenant_id=payload.tenant_id,
                chunk_id=payload.chunk_id,
                document_id=payload.document_id,
                document_version=payload.document_version,
                document_version_id=payload.document_version_id,
                source_content_hash=payload.source_content_hash,
                embedding_model=payload.embedding_model,
                embedding_model_revision=payload.embedding_model_revision,
                embedding=vec,
                is_valid=True,
            )
            session.add(row)
            session.flush()
            return row.id

    def invalidate_embeddings(
        self,
        tenant_id: str,
        *,
        chunk_id: str | None = None,
        model_name: str | None = None,
        model_revision: str | None = None,
    ) -> int:
        """Soft-invalidate embeddings matching the given filter."""
        with self._ingestor_tx(tenant_id) as session:
            stmt = (
                update(ChunkEmbedding)
                .where(ChunkEmbedding.tenant_id == tenant_id)
                .values(is_valid=False, invalidated_at=datetime.now(UTC))
            )
            if chunk_id is not None:
                stmt = stmt.where(ChunkEmbedding.chunk_id == chunk_id)
            if model_name is not None:
                stmt = stmt.where(ChunkEmbedding.embedding_model == model_name)
            if model_revision is not None:
                stmt = stmt.where(ChunkEmbedding.embedding_model_revision == model_revision)
            result = session.execute(stmt)
            return int(result.rowcount or 0)

    def delete_embeddings(
        self,
        tenant_id: str,
        *,
        chunk_id: str | None = None,
        model_name: str | None = None,
        model_revision: str | None = None,
    ) -> int:
        """Delete embeddings matching the given filter via rag_ingestor."""
        with self._ingestor_tx(tenant_id) as session:
            stmt = delete(ChunkEmbedding).where(ChunkEmbedding.tenant_id == tenant_id)
            if chunk_id is not None:
                stmt = stmt.where(ChunkEmbedding.chunk_id == chunk_id)
            if model_name is not None:
                stmt = stmt.where(ChunkEmbedding.embedding_model == model_name)
            if model_revision is not None:
                stmt = stmt.where(ChunkEmbedding.embedding_model_revision == model_revision)
            result = session.execute(stmt)
            return int(result.rowcount or 0)

    def dispose(self) -> None:
        self._ingestor_engine.dispose()
        self._runtime_broker.dispose()
