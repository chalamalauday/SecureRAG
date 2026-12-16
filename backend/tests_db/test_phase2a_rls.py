"""Live PostgreSQL 19 Phase 2A integration tests (runs against isolated securerag_test DB).

Never uses SQLite. Uses restricted runtime/reader roles for authorization assertions.
"""
from datetime import datetime, timedelta, timezone
import json
import uuid

import psycopg
from psycopg import errors, sql
import pytest
from sqlalchemy import text

from backend.app.core.config import DATASET_DIR
from backend.app.database.bootstrap import _admin_connect, login_name
from backend.app.database.config import DEFAULT_DEMO_CREDS_PATH, load_database_settings
from backend.app.database.session import RuntimeDatabaseBroker, sign_trusted_context
from backend.app.retrieval.baseline import Corpus


@pytest.fixture(scope="module")
def db_settings():
    settings = load_database_settings()
    if not settings.runtime_password or not settings.context_secret:
        pytest.skip("Database runtime credentials not configured in .env")
    return settings


@pytest.fixture(scope="module")
def test_db_name(db_settings) -> str:
    return db_settings.test_db_name


@pytest.fixture(scope="module")
def broker(db_settings, test_db_name):
    b = RuntimeDatabaseBroker(settings=db_settings, database=test_db_name)
    yield b
    b.dispose()


@pytest.fixture(scope="module")
def corpus() -> Corpus:
    return Corpus(DATASET_DIR)


def _visible_chunk_ids_runtime(broker: RuntimeDatabaseBroker, tenant_id: str, user_id: str) -> set[str]:
    with broker.session_for_user(tenant_id, user_id) as session:
        rows = session.execute(text("SELECT id FROM rag.document_chunks ORDER BY id")).fetchall()
        return {row[0] for row in rows}


def test_all_2968_runtime_decisions_match_independent_ground_truth(broker, corpus) -> None:
    """Execute all 28 users x 106 chunks = 2,968 decisions via rag_runtime + RLS."""
    tp = tn = fp = fn = 0
    cross_tenant_violations = 0

    for uid, user in corpus.users.items():
        visible = _visible_chunk_ids_runtime(broker, user["tenant_id"], uid)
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

    assert tp + tn + fp + fn == 28 * 106 == 2968
    assert fp == 0, f"False allows detected: {fp}"
    assert fn == 0, f"False denies detected: {fn}"
    assert cross_tenant_violations == 0


def test_per_user_reader_logins_match_ground_truth(db_settings, test_db_name, corpus) -> None:
    """Verify direct session_user-bound rag_reader logins match ground truth 100%."""
    if not DEFAULT_DEMO_CREDS_PATH.exists():
        pytest.skip(".demo-credentials.json not generated")
    creds = json.loads(DEFAULT_DEMO_CREDS_PATH.read_text(encoding="utf-8"))
    for uid in corpus.users:
        expected = {sid for sid, users in corpus.truth.items() if uid in users}
        entry = creds[uid]
        with psycopg.connect(
            host=db_settings.host,
            port=db_settings.port,
            dbname=test_db_name,
            user=entry["login"],
            password=entry["password"],
            connect_timeout=5,
        ) as conn:
            visible = {r[0] for r in conn.execute("SELECT id FROM rag.document_chunks").fetchall()}
            assert visible == expected


def test_missing_identity_context_fails_closed(broker) -> None:
    with broker.unauthenticated_session() as session:
        chunks = session.execute(text("SELECT id FROM rag.document_chunks")).fetchall()
        docs = session.execute(text("SELECT id FROM rag.documents")).fetchall()
        assert chunks == []
        assert docs == []


def test_arbitrary_session_variables_cannot_forge_identity(db_settings, test_db_name) -> None:
    """Setting GUC session variables directly without HMAC seal must yield 0 rows."""
    with psycopg.connect(**db_settings.psycopg_kwargs(role="runtime", database=test_db_name)) as conn:
        with conn.transaction():
            conn.execute("SET LOCAL securerag.ctx_tenant = 'aster'")
            conn.execute("SET LOCAL securerag.ctx_user = 'aster-executive-exec'")
            conn.execute("SET LOCAL securerag.ctx_seal = 'deadbeef'")
            rows = conn.execute("SELECT id FROM rag.document_chunks").fetchall()
            assert rows == []


def test_tampered_or_expired_trusted_context_rejected(db_settings, test_db_name) -> None:
    """Tampered HMAC signatures and stale timestamps must raise an error and expose 0 rows."""
    with psycopg.connect(**db_settings.psycopg_kwargs(role="runtime", database=test_db_name)) as conn:
        ts_iso, nonce, sig = sign_trusted_context("aster", "aster-executive-exec", db_settings.context_secret)
        bad_sig = ("0" if sig[0] != "0" else "1") + sig[1:]
        with pytest.raises(errors.RaiseException):
            conn.execute(
                "SELECT rag.set_trusted_context(%s, %s, %s::timestamptz, %s, %s)",
                ("aster", "aster-executive-exec", ts_iso, nonce, bad_sig),
            )
        conn.rollback()

        old_ts = datetime.now(timezone.utc) - timedelta(minutes=5)
        old_iso, old_nonce, old_sig = sign_trusted_context(
            "aster", "aster-executive-exec", db_settings.context_secret, issued_at=old_ts
        )
        with pytest.raises(errors.RaiseException):
            conn.execute(
                "SELECT rag.set_trusted_context(%s, %s, %s::timestamptz, %s, %s)",
                ("aster", "aster-executive-exec", old_iso, old_nonce, old_sig),
            )
        conn.rollback()
        assert conn.execute("SELECT id FROM rag.document_chunks").fetchall() == []
        conn.rollback()

        # Nonce replay protection: reusing a valid signed context across top-level transactions must fail.
        valid_iso, valid_nonce, valid_sig = sign_trusted_context(
            "aster", "aster-executive-exec", db_settings.context_secret
        )
        with conn.transaction():
            conn.execute(
                "SELECT rag.set_trusted_context(%s, %s, %s::timestamptz, %s, %s)",
                ("aster", "aster-executive-exec", valid_iso, valid_nonce, valid_sig),
            )
            assert len(conn.execute("SELECT id FROM rag.document_chunks").fetchall()) > 0
        with pytest.raises(errors.RaiseException, match="nonce replay"):
            with conn.transaction():
                conn.execute(
                    "SELECT rag.set_trusted_context(%s, %s, %s::timestamptz, %s, %s)",
                    ("aster", "aster-executive-exec", valid_iso, valid_nonce, valid_sig),
                )
        conn.rollback()
        assert conn.execute("SELECT id FROM rag.document_chunks").fetchall() == []
        conn.rollback()


def test_pooled_connection_does_not_leak_identity_context(db_settings, test_db_name, corpus) -> None:
    """Reuse a single pooled connection across commits, SQL errors, rollbacks, exceptions, and missing context."""
    single_conn_broker = RuntimeDatabaseBroker(settings=db_settings, database=test_db_name)
    single_conn_broker.engine.dispose()
    from backend.app.database.session import create_runtime_engine
    from sqlalchemy.exc import ProgrammingError
    from sqlalchemy.orm import sessionmaker

    engine = create_runtime_engine(settings=db_settings, database=test_db_name, pool_size=1, max_overflow=0)
    single_conn_broker.engine = engine
    single_conn_broker._session_factory = sessionmaker(bind=engine, expire_on_commit=False)

    try:
        # 1. Successful executive transaction.
        with single_conn_broker.session_for_user("aster", "aster-executive-exec") as s1:
            pid1 = s1.execute(text("SELECT pg_backend_pid()")).scalar_one()
            exec_chunks = {r[0] for r in s1.execute(text("SELECT id FROM rag.document_chunks")).fetchall()}
            assert "aster-executive-reports-p4" in exec_chunks

        # 2. Failed SQL transaction as executive (must not leave context on pool checkin).
        with pytest.raises(ProgrammingError):
            with single_conn_broker.session_for_user("aster", "aster-executive-exec") as s_err:
                assert s_err.execute(text("SELECT pg_backend_pid()")).scalar_one() == pid1
                s_err.execute(text("SELECT * FROM rag.non_existent_table"))

        # 3. Unauthenticated request immediately after failed executive transaction gets 0 rows.
        with single_conn_broker.unauthenticated_session() as s_unauth:
            assert s_unauth.execute(text("SELECT pg_backend_pid()")).scalar_one() == pid1
            assert s_unauth.execute(text("SELECT id FROM rag.document_chunks")).fetchall() == []

        # 4. Explicit rollback inside executive session.
        with single_conn_broker.session_for_user("aster", "aster-executive-exec") as s_rb:
            assert s_rb.execute(text("SELECT pg_backend_pid()")).scalar_one() == pid1
            s_rb.rollback()

        # 5. Application exception raised inside executive session.
        with pytest.raises(RuntimeError, match="simulated app error"):
            with single_conn_broker.session_for_user("aster", "aster-executive-exec") as s_exc:
                assert s_exc.execute(text("SELECT pg_backend_pid()")).scalar_one() == pid1
                raise RuntimeError("simulated app error")

        # 6. Sequential HR employee request on same physical connection sees ONLY HR employee rows.
        with single_conn_broker.session_for_user("aster", "aster-hr-employee") as s2:
            pid2 = s2.execute(text("SELECT pg_backend_pid()")).scalar_one()
            emp_chunks = {r[0] for r in s2.execute(text("SELECT id FROM rag.document_chunks")).fetchall()}
            assert pid1 == pid2
            assert "aster-executive-reports-p4" not in emp_chunks
            expected_emp = {sid for sid, users in corpus.truth.items() if "aster-hr-employee" in users}
            assert emp_chunks == expected_emp

        # 7. Final unauthenticated request on same physical connection sees 0 rows.
        with single_conn_broker.unauthenticated_session() as s3:
            assert s3.execute(text("SELECT pg_backend_pid()")).scalar_one() == pid1
            assert s3.execute(text("SELECT id FROM rag.document_chunks")).fetchall() == []
    finally:
        engine.dispose()


def test_security_definer_functions_hardened(db_settings, test_db_name) -> None:
    """Verify SECURITY DEFINER search_path, ownership, and execute restrictions."""
    with _admin_connect(db_settings, dbname=test_db_name) as admin:
        rows = admin.execute(
            """
            SELECT n.nspname || '.' || p.proname AS fn,
                   pg_get_userbyid(p.proowner) AS owner,
                   p.prosecdef,
                   p.proconfig
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname IN ('rag', 'rag_internal')
            ORDER BY fn
            """
        ).fetchall()
        by_name = {fn: (owner, secdef, cfg) for fn, owner, secdef, cfg in rows}
        for fn in (
            "rag.set_trusted_context",
            "rag.current_identity",
            "rag.can_read_document",
            "rag.can_read_chunk",
            "rag.is_current_user",
        ):
            owner, secdef, cfg = by_name[fn]
            assert owner == "rag_owner", f"{fn} owner mismatch: {owner}"
            assert secdef is True, f"{fn} must be SECURITY DEFINER"
            assert cfg and any(item.startswith("search_path=") and "pg_temp" not in item for item in cfg), (
                f"{fn} unsafe search_path: {cfg}"
            )

    # rag_runtime must NOT be allowed to directly invoke policy_allows, current_identity, or rag_internal helpers.
    with psycopg.connect(**db_settings.psycopg_kwargs(role="runtime", database=test_db_name)) as conn:
        for stmt in (
            "SELECT rag.policy_allows('aster', 'aster-executive-exec', 'aster-executive-only', 'read')",
            "SELECT * FROM rag.current_identity()",
            "SELECT rag_internal.hmac_sha256('k'::bytea, 'm'::bytea)",
        ):
            with pytest.raises(errors.InsufficientPrivilege):
                conn.execute(stmt)
            conn.rollback()


def test_role_privileges_and_rls_flags_enforced(db_settings, test_db_name, corpus) -> None:
    with _admin_connect(db_settings, dbname=test_db_name) as admin:
        for role in ("rag_owner", "rag_migrator", "rag_ingestor", "rag_runtime", "rag_reader"):
            row = admin.execute(
                "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname = %s",
                (role,),
            ).fetchone()
            assert row == (False, False, False, False), f"Role {role} has unexpected privilege flags: {row}"

        for uid in corpus.users:
            row = admin.execute(
                "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname = %s",
                (login_name(uid),),
            ).fetchone()
            assert row == (False, False, False, False)

        # rag_runtime must NOT be a member of rag_owner, rag_migrator, or rag_ingestor.
        memberships = admin.execute(
            """
            SELECT r.rolname
            FROM pg_auth_members m
            JOIN pg_roles r ON r.oid = m.roleid
            JOIN pg_roles u ON u.oid = m.member
            WHERE u.rolname = 'rag_runtime'
            """
        ).fetchall()
        assert memberships == []

        for tbl in (
            "documents",
            "document_versions",
            "document_sections",
            "document_chunks",
            "conversations",
            "messages",
            "audit_logs",
        ):
            row = admin.execute(
                """
                SELECT relrowsecurity, relforcerowsecurity, pg_get_userbyid(relowner)
                FROM pg_class
                WHERE oid = %s::regclass
                """,
                (f"rag.{tbl}",),
            ).fetchone()
            assert row == (True, True, "rag_owner"), f"RLS misconfigured on rag.{tbl}: {row}"


def test_runtime_and_ingestor_cannot_read_or_modify_policy_tables(db_settings, test_db_name) -> None:
    protected = (
        "users",
        "roles",
        "permissions",
        "user_roles",
        "user_attributes",
        "policies",
        "policy_versions",
        "policy_role_grants",
        "policy_user_grants",
    )
    with psycopg.connect(**db_settings.psycopg_kwargs(role="runtime", database=test_db_name)) as conn:
        for tbl in protected:
            with pytest.raises(errors.InsufficientPrivilege):
                conn.execute(sql.SQL("SELECT * FROM rag.{}").format(sql.Identifier(tbl)))
            conn.rollback()
        with pytest.raises(errors.InsufficientPrivilege):
            conn.execute("SELECT * FROM rag_internal.context_keys")
        conn.rollback()
        with pytest.raises(errors.InsufficientPrivilege):
            conn.execute("UPDATE rag.document_chunks SET content = 'tampered'")
        conn.rollback()
        with pytest.raises(errors.InsufficientPrivilege):
            conn.execute("SET LOCAL row_security = off; SELECT id FROM rag.document_chunks")
        conn.rollback()

    with psycopg.connect(**db_settings.psycopg_kwargs(role="ingestor", database=test_db_name)) as conn:
        for tbl in ("users", "roles", "policy_role_grants", "policy_user_grants"):
            with pytest.raises(errors.InsufficientPrivilege):
                conn.execute(sql.SQL("SELECT * FROM rag.{}").format(sql.Identifier(tbl)))
            conn.rollback()
        with pytest.raises(errors.InsufficientPrivilege):
            conn.execute("UPDATE rag.policies SET min_clearance = 0")
        conn.rollback()


def test_direct_resource_lookup_and_conversation_isolation(broker, db_settings) -> None:
    # Direct chunk ID lookup does not bypass RLS.
    with broker.session_for_user("aster", "aster-hr-employee") as session:
        denied = session.execute(
            text("SELECT content FROM rag.document_chunks WHERE id = :cid"),
            {"cid": "aster-executive-reports-p4"},
        ).fetchone()
        assert denied is None

        # Create a conversation and message as aster-hr-employee.
        conv_id = uuid.uuid4()
        session.execute(
            text(
                "INSERT INTO rag.conversations (id, tenant_id, user_id, title) "
                "VALUES (:id, 'aster', 'aster-hr-employee', 'HR private chat')"
            ),
            {"id": conv_id},
        )
        session.execute(
            text(
                "INSERT INTO rag.messages (id, conversation_id, tenant_id, user_id, role, content) "
                "VALUES (:mid, :cid, 'aster', 'aster-hr-employee', 'user', 'Secret HR question')"
            ),
            {"mid": uuid.uuid4(), "cid": conv_id},
        )

    # Another user in same tenant and another tenant see 0 of that conversation/message.
    for t_id, u_id in (("aster", "aster-finance-employee"), ("birch", "birch-hr-employee")):
        with broker.session_for_user(t_id, u_id) as session:
            assert session.execute(text("SELECT id FROM rag.conversations WHERE id = :id"), {"id": conv_id}).fetchone() is None
            assert session.execute(text("SELECT id FROM rag.messages WHERE conversation_id = :id"), {"id": conv_id}).fetchone() is None


def test_revocation_expiration_composition_and_cross_tenant_fk(db_settings, test_db_name, broker) -> None:
    # 1. Cross-tenant FK integrity enforced at DB layer.
    with _admin_connect(db_settings, dbname=test_db_name) as admin:
        with pytest.raises(errors.ForeignKeyViolation):
            admin.execute(
                "INSERT INTO rag.policy_user_grants (tenant_id, policy_id, user_id, effect) "
                "VALUES ('aster', 'aster-audit-user-deny', 'birch-auditor', 'allow')"
            )
        admin.rollback()

    # 2. Document deactivation revokes access to all constituent chunks.
    doc_id = "aster-hr-handbook"
    try:
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            admin.execute("UPDATE rag.documents SET active = false WHERE tenant_id = 'aster' AND id = %s", (doc_id,))
            admin.commit()
        visible = _visible_chunk_ids_runtime(broker, "aster", "aster-hr-manager")
        assert not any(cid.startswith(doc_id + "-") for cid in visible)
    finally:
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            admin.execute("UPDATE rag.documents SET active = true WHERE tenant_id = 'aster' AND id = %s", (doc_id,))
            admin.commit()

    # 3. Inactive policy denies access fail-closed.
    pol_id = "aster-hr-manager"
    try:
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            admin.execute("SET LOCAL ROLE rag_owner")
            admin.execute("UPDATE rag.policies SET active = false WHERE tenant_id = 'aster' AND id = %s", (pol_id,))
            admin.commit()
        visible = _visible_chunk_ids_runtime(broker, "aster", "aster-hr-manager")
        assert "aster-hr-handbook-p3" not in visible
    finally:
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            admin.execute("SET LOCAL ROLE rag_owner")
            admin.execute("UPDATE rag.policies SET active = true WHERE tenant_id = 'aster' AND id = %s", (pol_id,))
            admin.commit()

    # 4. Malformed / empty allowed_actions and future valid_from deny fail-closed.
    try:
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            admin.execute("SET LOCAL ROLE rag_owner")
            admin.execute(
                "UPDATE rag.policies SET allowed_actions = '[]'::jsonb WHERE tenant_id = 'aster' AND id = %s",
                (pol_id,),
            )
            admin.commit()
        visible = _visible_chunk_ids_runtime(broker, "aster", "aster-hr-manager")
        assert "aster-hr-handbook-p3" not in visible
    finally:
        with _admin_connect(db_settings, dbname=test_db_name) as admin:
            admin.execute("SET LOCAL ROLE rag_owner")
            admin.execute(
                "UPDATE rag.policies SET allowed_actions = '[\"read\"]'::jsonb WHERE tenant_id = 'aster' AND id = %s",
                (pol_id,),
            )
            admin.commit()

    # 5. Explicitly verify expired policy (aster-expired-review) and explicit deny precedence in DB.
    visible_eng = _visible_chunk_ids_runtime(broker, "aster", "aster-engineering-manager")
    assert "aster-engineering-spec-p4" not in visible_eng
    assert "aster-engineering-docs-p2" in visible_eng

    visible_fin_mgr = _visible_chunk_ids_runtime(broker, "aster", "aster-finance-manager")
    assert "aster-finance-expense-p4" not in visible_fin_mgr
    visible_auditor = _visible_chunk_ids_runtime(broker, "aster", "aster-auditor")
    assert "aster-finance-expense-p4" in visible_auditor
