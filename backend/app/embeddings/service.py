"""Phase 5 embedding indexing & re-embedding service backed by PostgreSQL rag_ingestor."""
from typing import Any

from sqlalchemy import select, text

from backend.app.core.exceptions import VectorUnavailableError
from backend.app.database.config import DatabaseSettings
from backend.app.database.session import IngestorDatabaseBroker
from backend.app.embeddings.provider import EmbeddingProvider
from backend.app.models.documents import DocumentChunk


class EmbeddingIndexingService:
    """Generates and persists 384-dim embeddings for active chunks via rag_ingestor."""

    def __init__(
        self,
        *,
        db_settings: DatabaseSettings,
        database: str | None,
        ingestor_broker: IngestorDatabaseBroker,
        provider: EmbeddingProvider,
    ) -> None:
        self._db_settings = db_settings
        self._database = database or db_settings.db_name
        self._ingestor_broker = ingestor_broker
        self._provider = provider

    def ensure_vector_ready(self) -> None:
        """Fail closed unless PostgreSQL pgvector and rag.chunk_embeddings are installed."""
        with self._ingestor_broker.unauthenticated_session() as session:
            has_ext = session.execute(
                text("SELECT 1 FROM pg_extension WHERE extname = 'vector'")
            ).scalar_one_or_none()
            has_tbl = session.execute(
                text("SELECT to_regclass('rag.chunk_embeddings') IS NOT NULL")
            ).scalar_one_or_none()
            if not has_ext or not has_tbl:
                raise VectorUnavailableError()

    def index_tenant_chunks(
        self,
        tenant_id: str,
        *,
        document_id: str | None = None,
        reembed_existing: bool = False,
    ) -> dict[str, Any]:
        """Generate and store/regenerate embeddings for active tenant chunks."""
        self.ensure_vector_ready()
        with self._ingestor_broker.session_for_tenant(tenant_id) as session:
            stmt = (
                select(DocumentChunk)
                .where(DocumentChunk.tenant_id == tenant_id, DocumentChunk.active.is_(True))
                .order_by(DocumentChunk.document_id, DocumentChunk.ordinal)
            )
            if document_id is not None:
                stmt = stmt.where(DocumentChunk.document_id == document_id)
            chunks = session.execute(stmt).scalars().all()

        if not chunks:
            return {
                "tenant_id": tenant_id,
                "model_name": self._provider.model_name,
                "model_revision": self._provider.model_revision,
                "indexed_count": 0,
                "skipped_count": 0,
            }

        from backend.app.repositories.embeddings import ChunkEmbeddingRepository, EmbeddingInput

        repo = ChunkEmbeddingRepository(settings=self._db_settings, database=self._database)
        try:
            vectors = self._provider.embed_texts([c.content for c in chunks])
            indexed = 0
            skipped = 0
            for ch, vec in zip(chunks, vectors, strict=True):
                payload = EmbeddingInput(
                    tenant_id=ch.tenant_id,
                    chunk_id=ch.id,
                    document_id=ch.document_id,
                    document_version=int(ch.document_version),
                    document_version_id=f"{ch.document_id}:v{int(ch.document_version)}",
                    source_content_hash=ch.content_sha256,
                    embedding_model=self._provider.model_name,
                    embedding_model_revision=self._provider.model_revision,
                    embedding=vec,
                )
                if repo.has_exact_versioned_embedding(
                    ch.tenant_id,
                    ch.id,
                    int(ch.document_version),
                    ch.content_sha256,
                    self._provider.model_name,
                    self._provider.model_revision,
                ):
                    skipped += 1
                elif repo.has_duplicate(
                    ch.tenant_id, ch.id, self._provider.model_name, self._provider.model_revision
                ):
                    if reembed_existing:
                        repo.regenerate_embedding(payload)
                        indexed += 1
                    else:
                        skipped += 1
                else:
                    repo.create_embedding(payload)
                    indexed += 1
            return {
                "tenant_id": tenant_id,
                "model_name": self._provider.model_name,
                "model_revision": self._provider.model_revision,
                "indexed_count": indexed,
                "skipped_count": skipped,
            }
        finally:
            repo.dispose()
