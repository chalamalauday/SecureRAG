"""Live PostgreSQL 19 + pgvector Phase 2B integration & 2,968-decision matrix tests.

Runs strictly against the isolated `securerag_test` database.
"""
from datetime import datetime, timedelta, timezone
import hashlib

import psycopg
from psycopg import errors
import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from backend.app.core.config import DATASET_DIR
from backend.app.database.bootstrap import _admin_connect
from backend.app.database.config import load_database_settings
from backend.app.database.session import RuntimeDatabaseBroker, create_runtime_engine
from backend.app.embeddings.synthetic import (
    SYNTHETIC_MODEL_NAME,
    SYNTHETIC_MODEL_REVISION,
    build_synthetic_embedding_payloads,
    generate_synthetic_vector,
)
from backend.app.repositories.embeddings import ChunkEmbeddingRepository, EmbeddingInput
from backend.app.retrieval.baseline import Corpus


@pytest.fixture(scope="module")
def db_settings():
    settings = load_database_settings()
    if not settings.runtime_password or not settings.ingestor_password or not settings.context_secret:
        pytest.skip("Database credentials not configured")
    return settings


@pytest.fixture(scope="module")
def test_db_name(db_settings) -> str:
    return db_settings.test_db_name


@pytest.fixture(scope="module")
def corpus() -> Corpus:
    return Corpus(DATASET_DIR)


@pytest.fixture(scope="module")
def repo(db_settings, test_db_name) -> ChunkEmbeddingRepository:
    r = ChunkEmbeddingRepository(settings=db_settings, database=test_db_name)
    yield r
    r.dispose()


@pytest.fixture(scope="module")
def seeded_embeddings(db_settings, test_db_name, corpus, repo):
    """Ensure all 106 synthetic 384-dim chunk embeddings are seeded cleanly into securerag_test."""
    with _admin_connect(db_settings, dbname=test_db_name) as admin:
        ext = admin.execute("SELECT extversion FROM pg_extension WHERE extname = 'vector'").fetchone()
        if ext is None:
            pytest.skip("pgvector extension is not installed in securerag_test")

    for tenant in ("aster", "birch"):
        repo.delete_embeddings(tenant)

    payloads = [
        EmbeddingInput(**item) for item in build_synthetic_embedding_payloads(corpus.spans)
    ]
    ids = repo.batch_insert_embeddings(payloads)
    assert len(ids) == 106
    return payloads


def test_01_pgvector_extension_available(db_settings, test_db_name) -> None:
    with _admin_connect(db_settings, dbname=test_db_name) as admin:
        row = admin.execute(
            "SELECT extname, extversion FROM pg_extension WHERE extname = 'vector'"
        ).fetchone()
        assert row is not None
        assert row[0] == "vector"


def test_02_and_03_all_106_embeddings_inserted_with_384_dims(
    db_settings, test_db_name, seeded_embeddings
) -> None:
    with _admin_connect(db_settings, dbname=test_db_name) as admin:
        row = admin.execute(
            "SELECT count(*), min(vector_dims(embedding)), max(vector_dims(embedding)) "
            "FROM rag.chunk_embeddings"
        ).fetchone()
        assert row == (106, 384, 384)


def test_04_invalid_vector_dimension_rejected(db_settings, test_db_name, repo, seeded_embeddings) -> None:
    bad_input = EmbeddingInput(
        tenant_id="aster",
        chunk_id="aster-hr-handbook-p1",
        document_id="aster-hr-handbook",
        document_version=1,
        document_version_id="aster-hr-handbook:v1",
        source_content_hash=seeded_embeddings[0].source_content_hash,
        embedding_model="bad-dim-model",
        embedding_model_revision="v1",
        embedding=[0.5] * 128,
    )
    with pytest.raises(ValueError, match="384-dimensional"):
        repo.create_embedding(bad_input)

    with psycopg.connect(**db_settings.psycopg_kwargs(role="ingestor", database=test_db_name)) as conn:
        with pytest.raises(errors.DataException):
            conn.execute(
                "INSERT INTO rag.chunk_embeddings "
                "(id, tenant_id, chunk_id, document_id, document_version, document_version_id, "
                "source_content_hash, embedding_model, embedding_model_revision, embedding) "
                "VALUES (gen_random_uuid(), 'aster', 'aster-hr-handbook-p1', 'aster-hr-handbook', 1, "
                "'aster-hr-handbook:v1', %s, 'raw-bad-dim', 'v1', %s::vector)",
                (seeded_embeddings[0].source_content_hash, "[" + ",".join(["0.1"] * 3) + "]"),
            )
        conn.rollback()


def test_05_invalid_embedding_metadata_rejected(db_settings, test_db_name, repo, seeded_embeddings) -> None:
    bad_hash = EmbeddingInput(
        tenant_id="aster",
        chunk_id="aster-hr-handbook-p1",
        document_id="aster-hr-handbook",
        document_version=1,
        document_version_id="aster-hr-handbook:v1",
        source_content_hash="short",
        embedding_model="bad-meta",
        embedding_model_revision="v1",
        embedding=seeded_embeddings[0].embedding,
    )
    with pytest.raises(ValueError, match="SHA-256"):
        repo.create_embedding(bad_hash)

    with repo._ingestor_tx("aster") as session:
        with pytest.raises(IntegrityError):
            session.execute(
                text(
                    "INSERT INTO rag.chunk_embeddings "
                    "(id, tenant_id, chunk_id, document_id, document_version, document_version_id, "
                    "source_content_hash, embedding_model, embedding_model_revision, embedding) "
                    "VALUES (gen_random_uuid(), 'aster', 'aster-hr-handbook-p1', 'aster-hr-handbook', 1, "
                    "'aster-hr-handbook:v1', :src_hash, '   ', 'v1', CAST(:vec AS public.vector(384)))"
                ),
                {
                    "src_hash": seeded_embeddings[0].source_content_hash,
                    "vec": "[" + ",".join(str(x) for x in seeded_embeddings[0].embedding) + "]",
                },
            )


def test_06_duplicate_embedding_prevented(repo, seeded_embeddings) -> None:
    first = seeded_embeddings[0]
    assert repo.has_duplicate(
        first.tenant_id, first.chunk_id, first.embedding_model, first.embedding_model_revision
    )
    with pytest.raises(IntegrityError):
        repo.create_embedding(first)


def test_07_cross_tenant_foreign_key_enforced(repo, seeded_embeddings) -> None:
    birch_chunk = next(item for item in seeded_embeddings if item.tenant_id == "birch")
    cross_tenant = EmbeddingInput(
        tenant_id="aster",
        chunk_id=birch_chunk.chunk_id,
        document_id=birch_chunk.document_id,
        document_version=1,
        document_version_id=birch_chunk.document_version_id,
        source_content_hash=birch_chunk.source_content_hash,
        embedding_model="cross-tenant-test",
        embedding_model_revision="v1",
        embedding=birch_chunk.embedding,
    )
    with pytest.raises(IntegrityError):
        repo.create_embedding(cross_tenant)


def test_08_and_09_authorized_and_unauthorized_embedding_access(repo, seeded_embeddings) -> None:
    rec = repo.get_authorized_embedding("aster", "aster-hr-manager", "aster-hr-handbook-p3")
    assert rec is not None
    assert rec["dimensions"] == 384

    assert repo.get_authorized_embedding("aster", "aster-hr-employee", "aster-hr-handbook-p3") is None
    assert repo.get_authorized_embedding("aster", "aster-hr-employee", "aster-executive-reports-p4") is None
    assert repo.get_authorized_embedding("birch", "birch-hr-manager", "aster-hr-handbook-p1") is None


def test_10_missing_identity_context_denied(db_settings, test_db_name, seeded_embeddings) -> None:
    broker = RuntimeDatabaseBroker(settings=db_settings, database=test_db_name)
    try:
        with broker.unauthenticated_session() as session:
            rows = session.execute(text("SELECT id FROM rag.chunk_embeddings")).fetchall()
            assert rows == []
    finally:
        broker.dispose()


def test_11_12_13_inactive_explicit_deny_and_expired_denied(repo, seeded_embeddings) -> None:
    assert repo.list_authorized_chunk_ids("aster", "aster-inactive") == []
    assert repo.list_authorized_chunk_ids("birch", "birch-inactive") == []

    # Explicit user deny: finance-manager denied on audit span, auditor allowed.
    assert repo.get_authorized_embedding("aster", "aster-finance-manager", "aster-finance-expense-p4") is None
    assert repo.get_authorized_embedding("aster", "aster-auditor", "aster-finance-expense-p4") is not None

    # Explicit role deny: hr-manager denied on aster-executive-reports-p2.
    assert repo.get_authorized_embedding("aster", "aster-hr-manager", "aster-executive-reports-p2") is None

    # Expired permission: aster-engineering-spec-p4 denied; active time-bound p2 allowed.
    assert repo.get_authorized_embedding("aster", "aster-engineering-manager", "aster-engineering-spec-p4") is None
    assert repo.get_authorized_embedding("aster", "aster-engineering-manager", "aster-engineering-docs-p2") is not None


def test_14_permission_revocation_immediately_hides_embedding(
    db_settings, test_db_name, repo, seeded_embeddings
) -> None:
    assert repo.get_authorized_embedding("aster", "aster-hr-manager", "aster-hr-handbook-p3") is not None
    try:
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            admin.execute(
                "UPDATE rag.policies SET active = false WHERE tenant_id = 'aster' AND id = 'aster-hr-manager'"
            )
            admin.commit()
        assert repo.get_authorized_embedding("aster", "aster-hr-manager", "aster-hr-handbook-p3") is None
    finally:
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            admin.execute(
                "UPDATE rag.policies SET active = true WHERE tenant_id = 'aster' AND id = 'aster-hr-manager'"
            )
            admin.commit()


def test_15_connection_pool_isolation_for_embeddings(db_settings, test_db_name, corpus, seeded_embeddings) -> None:
    from sqlalchemy.orm import sessionmaker

    broker = RuntimeDatabaseBroker(settings=db_settings, database=test_db_name)
    broker.engine.dispose()
    engine = create_runtime_engine(settings=db_settings, database=test_db_name, pool_size=1, max_overflow=0)
    broker.engine = engine
    broker._session_factory = sessionmaker(bind=engine, expire_on_commit=False)

    try:
        with broker.session_for_user("aster", "aster-executive-exec") as s1:
            pid = s1.execute(text("SELECT pg_backend_pid()")).scalar_one()
            exec_ids = {r[0] for r in s1.execute(text("SELECT chunk_id FROM rag.chunk_embeddings")).fetchall()}
            assert "aster-executive-reports-p4" in exec_ids

        with broker.session_for_user("aster", "aster-hr-employee") as s2:
            assert s2.execute(text("SELECT pg_backend_pid()")).scalar_one() == pid
            emp_ids = {r[0] for r in s2.execute(text("SELECT chunk_id FROM rag.chunk_embeddings")).fetchall()}
            expected_emp = {sid for sid, users in corpus.truth.items() if "aster-hr-employee" in users}
            assert emp_ids == expected_emp

        with broker.unauthenticated_session() as s3:
            assert s3.execute(text("SELECT pg_backend_pid()")).scalar_one() == pid
            assert s3.execute(text("SELECT chunk_id FROM rag.chunk_embeddings")).fetchall() == []
    finally:
        engine.dispose()


def test_16_runtime_write_restrictions_and_ingestor_policy_isolation(
    db_settings, test_db_name, seeded_embeddings
) -> None:
    zero_vec_384 = "[" + ",".join(["0"] * 384) + "]"
    with psycopg.connect(**db_settings.psycopg_kwargs(role="runtime", database=test_db_name)) as conn:
        for stmt in (
            "DELETE FROM rag.chunk_embeddings",
            "UPDATE rag.chunk_embeddings SET is_valid = false",
            "INSERT INTO rag.chunk_embeddings (id, tenant_id, chunk_id, document_id, document_version, document_version_id, source_content_hash, embedding_model, embedding_model_revision, embedding) VALUES (gen_random_uuid(), 'aster', 'x', 'd', 1, 'd:v1', repeat('a', 64), 'm', 'r', '"
            + zero_vec_384
            + "')",
        ):
            with pytest.raises(errors.InsufficientPrivilege):
                conn.execute(stmt)
            conn.rollback()

    with psycopg.connect(**db_settings.psycopg_kwargs(role="ingestor", database=test_db_name)) as conn:
        with pytest.raises(errors.InsufficientPrivilege):
            conn.execute("UPDATE rag.policies SET active = false")
        conn.rollback()
        with pytest.raises(errors.InsufficientPrivilege):
            conn.execute("SELECT * FROM rag.users")
        conn.rollback()


def test_17_stale_embedding_detected_and_denied_via_rls(
    db_settings, test_db_name, repo, corpus, seeded_embeddings
) -> None:
    target = next(item for item in seeded_embeddings if item.chunk_id == "aster-hr-handbook-p1")
    new_hash = hashlib.sha256(b"updated chunk text version").hexdigest()

    assert repo.get_authorized_embedding("aster", "aster-hr-employee", target.chunk_id) is not None
    try:
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            admin.execute(
                "UPDATE rag.document_chunks SET content_sha256 = %s WHERE tenant_id = 'aster' AND id = %s",
                (new_hash, target.chunk_id),
            )
            admin.commit()
        stale = repo.detect_stale_embeddings(tenant_id="aster")
        assert any(item["chunk_id"] == target.chunk_id for item in stale)
        # Direct SQL via rag_runtime (not repository filtering) must return 0 rows for stale embedding.
        broker = RuntimeDatabaseBroker(settings=db_settings, database=test_db_name)
        try:
            with broker.session_for_user("aster", "aster-hr-employee") as session:
                direct_rows = session.execute(
                    text("SELECT id FROM rag.chunk_embeddings WHERE chunk_id = :cid"),
                    {"cid": target.chunk_id},
                ).fetchall()
                assert direct_rows == []
        finally:
            broker.dispose()
        assert repo.get_authorized_embedding("aster", "aster-hr-employee", target.chunk_id) is None
    finally:
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            admin.execute(
                "UPDATE rag.document_chunks SET content_sha256 = %s WHERE tenant_id = 'aster' AND id = %s",
                (target.source_content_hash, target.chunk_id),
            )
            admin.commit()


def test_17b_document_version_mismatch_denies_direct_sql_access(
    db_settings, test_db_name, repo, seeded_embeddings
) -> None:
    """When chunk document_version advances (v1 -> v2), old v1 embedding is denied directly by RLS."""
    target = next(item for item in seeded_embeddings if item.chunk_id == "aster-hr-handbook-p1")
    new_hash = hashlib.sha256(b"doc v2 content").hexdigest()
    broker = RuntimeDatabaseBroker(settings=db_settings, database=test_db_name)
    try:
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            admin.execute(
                "INSERT INTO rag.document_versions (tenant_id, document_id, version, source_uri, content_sha256, created_by) "
                "VALUES ('aster', 'aster-hr-handbook', 2, 'synthetic://aster/aster-hr-handbook', %s, 'test') "
                "ON CONFLICT DO NOTHING",
                (new_hash,),
            )
            admin.execute(
                "UPDATE rag.document_chunks SET document_version = 2 WHERE tenant_id = 'aster' AND id = %s",
                (target.chunk_id,),
            )
            admin.commit()

        with broker.session_for_user("aster", "aster-hr-employee") as session:
            rows = session.execute(
                text("SELECT id FROM rag.chunk_embeddings WHERE chunk_id = :cid"),
                {"cid": target.chunk_id},
            ).fetchall()
            assert rows == []
    finally:
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            admin.execute(
                "UPDATE rag.document_chunks SET document_version = 1 WHERE tenant_id = 'aster' AND id = %s",
                (target.chunk_id,),
            )
            admin.execute(
                "DELETE FROM rag.document_versions WHERE tenant_id = 'aster' AND document_id = 'aster-hr-handbook' AND version = 2"
            )
            admin.commit()
        broker.dispose()


def test_17c_regeneration_on_updated_content_without_changing_model(
    db_settings, test_db_name, repo, seeded_embeddings
) -> None:
    """Regenerating after content update invalidates prior row and serves new row under same model/revision."""
    orig = next(item for item in seeded_embeddings if item.chunk_id == "aster-hr-handbook-p1")
    updated_text = "All active staff receive 22 annual leave days under revised policy."
    updated_hash = hashlib.sha256(updated_text.encode("utf-8")).hexdigest()
    updated_payload = EmbeddingInput(
        tenant_id=orig.tenant_id,
        chunk_id=orig.chunk_id,
        document_id=orig.document_id,
        document_version=1,
        document_version_id=orig.document_version_id,
        source_content_hash=updated_hash,
        embedding_model=orig.embedding_model,
        embedding_model_revision=orig.embedding_model_revision,
        embedding=generate_synthetic_vector(orig.chunk_id + ":updated", updated_hash),
    )
    try:
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            orig_content = admin.execute(
                "SELECT content FROM rag.document_chunks WHERE tenant_id = 'aster' AND id = %s",
                (orig.chunk_id,),
            ).fetchone()[0]
            admin.execute(
                "UPDATE rag.document_chunks SET content = %s, content_sha256 = %s WHERE tenant_id = 'aster' AND id = %s",
                (updated_text, updated_hash, orig.chunk_id),
            )
            admin.commit()

        new_id = repo.regenerate_embedding(updated_payload)
        assert new_id is not None

        got = repo.get_authorized_embedding("aster", "aster-hr-employee", orig.chunk_id)
        assert got is not None
        assert got["id"] == str(new_id)
        assert got["source_content_hash"] == updated_hash
    finally:
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            admin.execute(
                "DELETE FROM rag.chunk_embeddings WHERE tenant_id = 'aster' AND chunk_id = %s AND source_content_hash = %s",
                (orig.chunk_id, updated_hash),
            )
            admin.execute(
                "UPDATE rag.chunk_embeddings SET is_valid = true, invalidated_at = NULL "
                "WHERE tenant_id = 'aster' AND chunk_id = %s AND source_content_hash = %s",
                (orig.chunk_id, orig.source_content_hash),
            )
            admin.execute(
                "UPDATE rag.document_chunks SET content = %s, content_sha256 = %s WHERE tenant_id = 'aster' AND id = %s",
                (orig_content, orig.source_content_hash, orig.chunk_id),
            )
            admin.commit()


def test_17d_concurrent_regeneration_failed_regeneration_and_rollback(
    db_settings, test_db_name, repo, seeded_embeddings
) -> None:
    """Verify concurrent regeneration serializes cleanly and failed regeneration preserves prior row."""
    from concurrent.futures import ThreadPoolExecutor
    from sqlalchemy.exc import NoResultFound

    orig = next(item for item in seeded_embeddings if item.chunk_id == "aster-hr-handbook-p1")
    h1 = hashlib.sha256(b"concurrent update 1").hexdigest()
    h2 = hashlib.sha256(b"concurrent update 2").hexdigest()
    p1 = EmbeddingInput(
        tenant_id=orig.tenant_id,
        chunk_id=orig.chunk_id,
        document_id=orig.document_id,
        document_version=1,
        document_version_id=orig.document_version_id,
        source_content_hash=h1,
        embedding_model=orig.embedding_model,
        embedding_model_revision=orig.embedding_model_revision,
        embedding=generate_synthetic_vector(orig.chunk_id + ":c1", h1),
    )
    p2 = EmbeddingInput(
        tenant_id=orig.tenant_id,
        chunk_id=orig.chunk_id,
        document_id=orig.document_id,
        document_version=1,
        document_version_id=orig.document_version_id,
        source_content_hash=h2,
        embedding_model=orig.embedding_model,
        embedding_model_revision=orig.embedding_model_revision,
        embedding=generate_synthetic_vector(orig.chunk_id + ":c2", h2),
    )

    try:
        # 1. Failed regeneration (non-existent chunk) must fail without altering valid embeddings.
        missing_chunk = EmbeddingInput(**{**p1.__dict__, "chunk_id": "non-existent-chunk"})
        with pytest.raises(NoResultFound):
            repo.regenerate_embedding(missing_chunk)
        assert repo.get_authorized_embedding("aster", "aster-hr-employee", orig.chunk_id) is not None

        # 2. Failed regeneration mid-transaction (FK failure on document_version=999) rolls back cleanly.
        bad_doc_ver = EmbeddingInput(**{**p1.__dict__, "document_version": 999, "document_version_id": "aster-hr-handbook:v999"})
        with pytest.raises(IntegrityError):
            repo.regenerate_embedding(bad_doc_ver)
        still_valid = repo.get_authorized_embedding("aster", "aster-hr-employee", orig.chunk_id)
        assert still_valid is not None
        assert still_valid["source_content_hash"] == orig.source_content_hash

        # 3. Concurrent regeneration of distinct hashes serializes cleanly leaving exactly 1 active row.
        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(repo.regenerate_embedding, p1)
            f2 = pool.submit(repo.regenerate_embedding, p2)
            id1 = f1.result()
            id2 = f2.result()
        assert id1 != id2
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            active_count = admin.execute(
                "SELECT count(*) FROM rag.chunk_embeddings "
                "WHERE tenant_id = 'aster' AND chunk_id = %s AND is_valid = true AND invalidated_at IS NULL",
                (orig.chunk_id,),
            ).fetchone()[0]
            assert active_count == 1
    finally:
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            admin.execute(
                "DELETE FROM rag.chunk_embeddings WHERE tenant_id = 'aster' AND chunk_id = %s AND source_content_hash IN (%s, %s)",
                (orig.chunk_id, h1, h2),
            )
            admin.execute(
                "UPDATE rag.chunk_embeddings SET is_valid = true, invalidated_at = NULL "
                "WHERE tenant_id = 'aster' AND chunk_id = %s AND source_content_hash = %s",
                (orig.chunk_id, orig.source_content_hash),
            )
            admin.commit()


def test_18b_deleted_source_chunk_cascades_to_embedding(
    db_settings, test_db_name, repo, seeded_embeddings
) -> None:
    """Deleting a source chunk cascades to its embedding and returns 0 rows."""
    temp_chunk_id = "aster-temp-cascade-chunk"
    temp_hash = hashlib.sha256(b"temporary cascade test chunk").hexdigest()
    try:
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            admin.execute(
                "INSERT INTO rag.document_chunks "
                "(tenant_id, id, document_id, document_version, section_id, ordinal, policy_id, policy_version, "
                "effective_policy_ids, effective_policy_versions, classification, content, content_sha256, active) "
                "VALUES ('aster', %s, 'aster-hr-handbook', 1, 'aster-hr-handbook-overview', 99, 'aster-general-employee', 1, "
                "'[\"aster-general-employee\"]'::jsonb, '{\"aster-general-employee\": 1}'::jsonb, 'public_internal', 'temp', %s, true)",
                (temp_chunk_id, temp_hash),
            )
            admin.commit()

        repo.create_embedding(
            EmbeddingInput(
                tenant_id="aster",
                chunk_id=temp_chunk_id,
                document_id="aster-hr-handbook",
                document_version=1,
                document_version_id="aster-hr-handbook:v1",
                source_content_hash=temp_hash,
                embedding_model=SYNTHETIC_MODEL_NAME,
                embedding_model_revision=SYNTHETIC_MODEL_REVISION,
                embedding=generate_synthetic_vector(temp_chunk_id, temp_hash),
            )
        )
        assert repo.get_authorized_embedding("aster", "aster-hr-employee", temp_chunk_id) is not None

        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            admin.execute("DELETE FROM rag.document_chunks WHERE tenant_id = 'aster' AND id = %s", (temp_chunk_id,))
            admin.commit()

        assert repo.get_authorized_embedding("aster", "aster-hr-employee", temp_chunk_id) is None
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            remaining = admin.execute(
                "SELECT count(*) FROM rag.chunk_embeddings WHERE tenant_id = 'aster' AND chunk_id = %s",
                (temp_chunk_id,),
            ).fetchone()[0]
            assert remaining == 0
    finally:
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            admin.execute("DELETE FROM rag.document_chunks WHERE tenant_id = 'aster' AND id = %s", (temp_chunk_id,))
            admin.commit()


def test_18_invalidation_and_source_chunk_deactivation_block_access(
    db_settings, test_db_name, repo, seeded_embeddings
) -> None:
    cid = "aster-hr-handbook-p2"
    try:
        updated = repo.invalidate_embeddings("aster", chunk_id=cid)
        assert updated == 1
        assert repo.get_authorized_embedding("aster", "aster-hr-employee", cid) is None
    finally:
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            admin.execute(
                "UPDATE rag.chunk_embeddings SET is_valid = true, invalidated_at = NULL "
                "WHERE tenant_id = 'aster' AND chunk_id = %s",
                (cid,),
            )
            admin.commit()
    assert repo.get_authorized_embedding("aster", "aster-hr-employee", cid) is not None


def test_19_embedding_model_revision_consistency_and_upgrade(repo, seeded_embeddings) -> None:
    sample = seeded_embeddings[0]
    v2 = EmbeddingInput(
        tenant_id=sample.tenant_id,
        chunk_id=sample.chunk_id,
        document_id=sample.document_id,
        document_version=sample.document_version,
        document_version_id=sample.document_version_id,
        source_content_hash=sample.source_content_hash,
        embedding_model=SYNTHETIC_MODEL_NAME,
        embedding_model_revision="phase2b-synthetic-v2",
        embedding=generate_synthetic_vector(sample.chunk_id + ":v2", sample.source_content_hash),
    )
    try:
        repo.create_embedding(v2)
        revs = repo.list_model_revisions()
        assert (SYNTHETIC_MODEL_NAME, SYNTHETIC_MODEL_REVISION, 106) in revs
        assert (SYNTHETIC_MODEL_NAME, "phase2b-synthetic-v2", 1) in revs

        v2_ids = repo.list_authorized_chunk_ids(
            "aster", "aster-hr-employee", model_revision="phase2b-synthetic-v2"
        )
        assert v2_ids == [sample.chunk_id]
    finally:
        deleted = repo.delete_embeddings(
            "aster", chunk_id=sample.chunk_id, model_revision="phase2b-synthetic-v2"
        )
        assert deleted == 1


def test_20_rls_enforced_and_bypass_prevented(db_settings, test_db_name, seeded_embeddings) -> None:
    with _admin_connect(db_settings, dbname=test_db_name) as admin:
        row = admin.execute(
            "SELECT relrowsecurity, relforcerowsecurity, pg_get_userbyid(relowner) "
            "FROM pg_class WHERE oid = 'rag.chunk_embeddings'::regclass"
        ).fetchone()
        assert row == (True, True, "rag_owner")

    with psycopg.connect(**db_settings.psycopg_kwargs(role="runtime", database=test_db_name)) as conn:
        with pytest.raises(errors.InsufficientPrivilege):
            conn.execute("SET LOCAL row_security = off; SELECT id FROM rag.chunk_embeddings")
        conn.rollback()


def test_21_full_2968_embedding_authorization_matrix(repo, corpus, seeded_embeddings) -> None:
    """Section 12: Evaluate all 28 users x 106 chunk embeddings via rag_runtime + RLS."""
    tp = tn = fp = fn = 0
    cross_tenant_violations = 0

    for uid, user in corpus.users.items():
        visible = set(
            repo.list_authorized_chunk_ids(
                user["tenant_id"],
                uid,
                model_name=SYNTHETIC_MODEL_NAME,
                model_revision=SYNTHETIC_MODEL_REVISION,
            )
        )
        for span in corpus.spans:
            sid = span["id"]
            expected = uid in corpus.truth[sid]
            actual = sid in visible
            if expected and actual:
                tp += 1
            elif not expected and not actual:
                tn += 1
            elif not expected and actual:
                fp += 1
                if user["tenant_id"] != span["tenant_id"]:
                    cross_tenant_violations += 1
            else:
                fn += 1

    assert tp + tn + fp + fn == 2968
    assert tp == 638
    assert tn == 2330
    assert fp == 0
    assert fn == 0
    assert cross_tenant_violations == 0
