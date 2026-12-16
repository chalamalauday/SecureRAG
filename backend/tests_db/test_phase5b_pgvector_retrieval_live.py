"""Live PostgreSQL 19 + pgvector Phase 5B strict retrieval, EXPLAIN ANALYZE, BGE-small matrix, and revocation tests.

Runs strictly against isolated `securerag_test`.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from time import perf_counter

import pytest
from sqlalchemy import text

from backend.app.auth.identity import AuthenticatedSubject
from backend.app.auth.oidc import OIDCProviderClient, ValidatedTokenClaims
from backend.app.core.config import DATASET_DIR, REPO_ROOT
from backend.app.core.settings import AppSettings
from backend.app.database.bootstrap import _admin_connect
from backend.app.embeddings.provider import (
    BGE_V15_QUERY_INSTRUCTION,
    DEFAULT_PINNED_BGE_REVISION,
    EmbeddingConfig,
    SentenceTransformerEmbeddingProvider,
)
from backend.app.repositories.embeddings import ChunkEmbeddingRepository, EmbeddingInput
from backend.app.retrieval.baseline import Corpus
from backend.app.retrieval.strict_retriever import StrictVectorRetriever
from backend.tests.oidc_test_provider import LocalOIDCTestProvider
from backend.tests_db.test_phase3_api_integration import ASGITestClient


@pytest.fixture(scope="module")
def bge_pg_live_env():
    settings = AppSettings.load()
    if (
        not settings.database.runtime_password
        or not settings.database.ingestor_password
        or not settings.database.policy_admin_password
    ):
        pytest.skip("PostgreSQL runtime/ingestor/policy_admin credentials not configured")

    with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
        ext = admin.execute("SELECT extversion FROM pg_extension WHERE extname = 'vector'").fetchone()
        tbl = admin.execute("SELECT to_regclass('rag.chunk_embeddings') IS NOT NULL").fetchone()
        if ext is None or not (tbl and tbl[0]):
            pytest.skip("pgvector extension or migration 004 rag.chunk_embeddings not installed in securerag_test")

    test_provider = LocalOIDCTestProvider(
        issuer_url=settings.oidc_issuer_url,
        default_audience=settings.oidc_audience,
    )
    http_client = test_provider.create_http_client()
    oidc_client = OIDCProviderClient(
        test_provider.issuer_url,
        cache_ttl_seconds=300,
        refresh_cooldown_seconds=0,
        http_client=http_client,
    )
    provider = SentenceTransformerEmbeddingProvider(
        EmbeddingConfig(
            model_name="BAAI/bge-small-en-v1.5",
            model_revision=DEFAULT_PINNED_BGE_REVISION,
            device="cpu",
            local_files_only=True,
            normalize_embeddings=True,
            query_instruction=BGE_V15_QUERY_INSTRUCTION,
            reject_over_max_tokens=True,
        )
    )
    test_settings = AppSettings(
        app_env="test",
        log_level="INFO",
        oidc_issuer_url=test_provider.issuer_url,
        oidc_audience=test_provider.default_audience,
        oidc_allowed_algorithms=("RS256", "ES256"),
        oidc_jwks_cache_ttl_seconds=300,
        oidc_clock_leeway_seconds=2,
        cors_allowed_origins=settings.cors_allowed_origins,
        database=settings.database,
        target_db=settings.database.test_db_name,
    )
    from backend.app.main import create_app

    app = create_app(test_settings, oidc_client=oidc_client, embedding_provider=provider)
    with ASGITestClient(app) as client:
        for t_id in ("aster", "birch"):
            app.state.embedding_indexing_service.index_tenant_chunks(t_id, reembed_existing=True)
        yield client, test_provider, app, test_settings, provider
    http_client.close()


def _resolve_subject(app, settings, user_id: str, tenant_id: str) -> AuthenticatedSubject:
    now_ts = int(perf_counter()) + 1_800_000_000
    return app.state.identity_service.resolve_subject(
        ValidatedTokenClaims(
            iss=settings.oidc_issuer_url,
            sub=user_id,
            aud=settings.oidc_audience,
            tenant_claim=tenant_id,
            exp=now_ts + 300,
            nbf=now_ts - 60,
            iat=now_ts - 60,
            jti="live-test-jti",
        )
    )


def test_01_live_bge_strict_retrieval_and_security_controls(bge_pg_live_env) -> None:
    client, oidc, app, settings, provider = bge_pg_live_env
    corpus = Corpus(DATASET_DIR)

    # 1. Authorized retrieval with real BGE query instruction & EXPLAIN verification
    emp_tok = oidc.issue_token("aster-hr-employee", tenant_id="aster")
    res = client.post(
        "/api/v1/search",
        headers={"Authorization": f"Bearer {emp_tok}"},
        json={"query": "What is the annual paid leave carryover rule?", "top_k": 5, "verify_query_plan": True},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["model_name"] == "BAAI/bge-small-en-v1.5"
    assert body["model_revision"] == DEFAULT_PINNED_BGE_REVISION
    assert body["security"]["query_plan_verified"] is True
    assert body["security"]["query_plan_summary"]["ann_index_scan_detected"] is False
    assert body["security"]["final_authorization_denials"] == 0
    for item in body["items"]:
        assert item["tenant_id"] == "aster"
        assert "embedding" not in item
        assert "aster-hr-employee" in corpus.truth[item["chunk_id"]]

    # 2. Unauthorized high-similarity exclusion & cross-tenant isolation
    exec_tok = oidc.issue_token("aster-executive-exec", tenant_id="aster")
    exec_search = client.post(
        "/api/v1/search",
        headers={"Authorization": f"Bearer {exec_tok}"},
        json={"query": "executive salary compensation bonus equity", "top_k": 5},
    )
    assert exec_search.status_code == 200
    exec_ids = {it["chunk_id"] for it in exec_search.json()["items"]}
    emp_exec_query = client.post(
        "/api/v1/search",
        headers={"Authorization": f"Bearer {emp_tok}"},
        json={"query": "executive salary compensation bonus equity", "top_k": 5},
    )
    assert emp_exec_query.status_code == 200
    for item in emp_exec_query.json()["items"]:
        assert item["chunk_id"] not in (exec_ids - {c for c, u in corpus.truth.items() if "aster-hr-employee" in u})
        assert "aster-hr-employee" in corpus.truth[item["chunk_id"]]

    # 3. Inactive user -> API 403 AND direct StrictVectorRetriever returns 0 candidates
    inactive_tok = oidc.issue_token("aster-inactive", tenant_id="aster")
    assert (
        client.post(
            "/api/v1/search",
            headers={"Authorization": f"Bearer {inactive_tok}"},
            json={"query": "leave policy", "top_k": 5},
        ).status_code
        == 403
    )
    retriever = app.state.strict_retriever
    inactive_subject = AuthenticatedSubject(
        user_id="aster-inactive",
        tenant_id="aster",
        department_id="hr",
        clearance=1,
        active=False,
        roles=frozenset({"employee"}),
        projects=frozenset(),
        oidc_sub="aster-inactive",
    )
    inactive_res = retriever.search(inactive_subject, "leave policy", top_k=5)
    assert inactive_res.items == ()
    assert inactive_res.trace.authorized_candidate_count == 0

    # 4. Model revision mismatch -> empty candidate set cleanly (0 hits, 200 OK)
    subject = _resolve_subject(app, settings, "aster-hr-employee", "aster")
    wrong_rev_provider = SentenceTransformerEmbeddingProvider(
        EmbeddingConfig(
            model_name="BAAI/bge-small-en-v1.5",
            model_revision="nonexistent-revision-999",
            device="cpu",
            local_files_only=True,
        ),
        model_instance=provider._get_model(),
    )
    mismatch_retriever = StrictVectorRetriever(
        runtime_broker=app.state.runtime_broker,
        authz_service=app.state.authz_service,
        embedding_provider=wrong_rev_provider,
    )
    empty_res = mismatch_retriever.search(subject, "leave policy", top_k=5)
    assert empty_res.items == ()
    assert empty_res.trace.authorized_candidate_count == 0


def test_02_live_strict_edge_cases_engineered_high_sim_conjunction_stale_malformed(bge_pg_live_env) -> None:
    """Verify Tasks 5/6 edge cases: high-similarity unauthorized exclusion, conjunction, deny, expiry, stale, invalid, malformed, missing ctx."""
    client, oidc, app, settings, provider = bge_pg_live_env
    retriever = app.state.strict_retriever
    subject_emp = _resolve_subject(app, settings, "aster-hr-employee", "aster")
    corpus = Corpus(DATASET_DIR)
    exec_pol_id = corpus.spans[[sp["id"] for sp in corpus.spans].index("aster-executive-reports-p4")]["policy_id"]

    probe_query = "ultra specific high similarity boundary probe phrase"
    qvec = provider.embed_query(probe_query)

    temp_specs = [
        ("aster", "aster-exec-highsim-probe", "aster-hr-handbook", exec_pol_id, [exec_pol_id], {exec_pol_id: 1}, True, True),
        ("aster", "aster-src-inherit-probe", "aster-executive-reports", "aster-general-employee", ["aster-general-employee", exec_pol_id], {"aster-general-employee": 1, exec_pol_id: 1}, True, True),
        ("aster", "aster-conj-probe", "aster-hr-handbook", "aster-general-employee", ["aster-general-employee", exec_pol_id], {"aster-general-employee": 1, exec_pol_id: 1}, True, True),
        ("aster", "aster-deny-probe", "aster-hr-handbook", "aster-pol-temp-deny", ["aster-pol-temp-deny"], {"aster-pol-temp-deny": 1}, True, True),
        ("aster", "aster-exp-probe", "aster-hr-handbook", "aster-pol-temp-exp", ["aster-pol-temp-exp"], {"aster-pol-temp-exp": 1}, True, True),
        ("aster", "aster-stale-probe", "aster-hr-handbook", "aster-general-employee", ["aster-general-employee"], {"aster-general-employee": 1}, True, False),
        ("aster", "aster-inv-probe", "aster-hr-handbook", "aster-general-employee", ["aster-general-employee"], {"aster-general-employee": 1}, False, True),
        ("aster", "aster-malformed-probe", "aster-hr-handbook", "aster-general-employee", [], {}, True, True),
        ("birch", "birch-highsim-probe", "birch-hr-handbook", "birch-general-employee", ["birch-general-employee"], {"birch-general-employee": 1}, True, True),
    ]
    repo = ChunkEmbeddingRepository(settings=settings.database, database=settings.database.test_db_name)
    try:
        with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
            admin.execute(
                """
                INSERT INTO rag.policies (id, tenant_id, classification, min_clearance, allowed_actions, valid_from, valid_until, active, version)
                VALUES
                  ('aster-pol-temp-deny', 'aster', 'internal', 1, '["read"]'::jsonb, '2020-01-01T00:00:00Z', '2099-01-01T00:00:00Z', true, 1),
                  ('aster-pol-temp-exp', 'aster', 'internal', 1, '["read"]'::jsonb, '2020-01-01T00:00:00Z', '2021-01-01T00:00:00Z', true, 1)
                ON CONFLICT (tenant_id, id) DO NOTHING
                """
            )
            admin.execute(
                """
                INSERT INTO rag.policy_user_grants (tenant_id, policy_id, user_id, effect)
                VALUES
                  ('aster', 'aster-pol-temp-deny', 'aster-hr-employee', 'allow'),
                  ('aster', 'aster-pol-temp-deny', 'aster-hr-employee', 'deny'),
                  ('aster', 'aster-pol-temp-exp', 'aster-hr-employee', 'allow')
                ON CONFLICT DO NOTHING
                """
            )
            for idx, (tid, cid, did, pid, epids, epvers, is_valid_emb, match_hash) in enumerate(temp_specs):
                sec_id = f"{did}-overview"
                txt = f"Synthetic probe {cid} content"
                chash = hashlib.sha256(txt.encode("utf-8")).hexdigest()
                admin.execute(
                    "INSERT INTO rag.document_chunks "
                    "(tenant_id, id, document_id, document_version, section_id, ordinal, policy_id, policy_version, "
                    "effective_policy_ids, effective_policy_versions, classification, content, content_sha256, active) "
                    "VALUES (%s, %s, %s, 1, %s, %s, %s, 1, %s::jsonb, %s::jsonb, 'restricted', %s, %s, true)",
                    (tid, cid, did, sec_id, 500 + idx, pid, json.dumps(epids), json.dumps(epvers), txt, chash),
                )
            admin.commit()

        for tid, cid, did, pid, epids, epvers, is_valid_emb, match_hash in temp_specs:
            txt = f"Synthetic probe {cid} content"
            chash = hashlib.sha256(txt.encode("utf-8")).hexdigest()
            emb_hash = chash if match_hash else hashlib.sha256(b"stale mismatch hash").hexdigest()
            repo.create_embedding(
                EmbeddingInput(
                    tenant_id=tid,
                    chunk_id=cid,
                    document_id=did,
                    document_version=1,
                    document_version_id=f"{did}:v1",
                    source_content_hash=emb_hash,
                    embedding_model="BAAI/bge-small-en-v1.5",
                    embedding_model_revision=DEFAULT_PINNED_BGE_REVISION,
                    embedding=qvec,
                )
            )
            if not is_valid_emb:
                repo.invalidate_embeddings(tid, chunk_id=cid, model_name="BAAI/bge-small-en-v1.5", model_revision=DEFAULT_PINNED_BGE_REVISION)

        # Employee searches for exact engineered query vector: NONE of those 8 chunks may return!
        emp_res = retriever.search(subject_emp, probe_query, top_k=10, min_similarity=0.90)
        emp_returned_ids = {it.chunk_id for it in emp_res.items}
        forbidden_for_emp = {spec[1] for spec in temp_specs}
        assert emp_returned_ids.isdisjoint(forbidden_for_emp)

        # Missing identity check: unauthenticated rag_runtime returns 0 rows directly
        with app.state.runtime_broker.unauthenticated_session() as s_anon:
            assert s_anon.execute(text("SELECT id FROM rag.chunk_embeddings")).fetchall() == []
    finally:
        with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
            for tid, cid, *_ in temp_specs:
                admin.execute("DELETE FROM rag.chunk_embeddings WHERE tenant_id = %s AND chunk_id = %s", (tid, cid))
                admin.execute("DELETE FROM rag.document_chunks WHERE tenant_id = %s AND id = %s", (tid, cid))
            admin.execute("DELETE FROM rag.policy_user_grants WHERE tenant_id = 'aster' AND policy_id IN ('aster-pol-temp-deny', 'aster-pol-temp-exp')")
            admin.execute("DELETE FROM rag.policies WHERE tenant_id = 'aster' AND id IN ('aster-pol-temp-deny', 'aster-pol-temp-exp')")
            admin.commit()
        repo.dispose()


def test_03_live_2968_bge_embedding_matrix(bge_pg_live_env) -> None:
    _, _, app, settings, _ = bge_pg_live_env
    corpus = Corpus(DATASET_DIR)

    repo = ChunkEmbeddingRepository(settings=settings.database, database=settings.database.test_db_name)
    try:
        tp = tn = fp = fn = cross = 0
        for uid, u in corpus.users.items():
            visible = set(
                repo.list_authorized_chunk_ids(
                    u["tenant_id"],
                    uid,
                    model_name="BAAI/bge-small-en-v1.5",
                    model_revision=DEFAULT_PINNED_BGE_REVISION,
                )
            )
            for sp in corpus.spans:
                sid = sp["id"]
                exp = uid in corpus.truth[sid]
                act = sid in visible
                if exp and act:
                    tp += 1
                elif not exp and not act:
                    tn += 1
                elif not exp and act:
                    fp += 1
                    if u["tenant_id"] != sp["tenant_id"]:
                        cross += 1
                else:
                    fn += 1
        assert (tp + tn + fp + fn) == 2968
        assert (tp, tn, fp, fn, cross) == (638, 2330, 0, 0, 0)
    finally:
        repo.dispose()


def test_04_live_explain_analyze_and_distance_instrumentation(bge_pg_live_env) -> None:
    _, _, app, settings, provider = bge_pg_live_env
    retriever = app.state.strict_retriever
    subject = _resolve_subject(app, settings, "aster-hr-employee", "aster")
    res = retriever.search(subject, "annual leave carryover entitlement", top_k=5, verify_plan=True)
    assert res.trace.query_plan_verified is True
    assert res.trace.query_plan_summary["materialized_cte_present"] is True
    assert res.trace.query_plan_summary["ann_index_scan_detected"] is False
    expected_auth_count = sum(1 for allowed_users in Corpus(DATASET_DIR).truth.values() if "aster-hr-employee" in allowed_users)
    assert res.trace.authorized_candidate_count == expected_auth_count

    qvec = provider.embed_query("annual leave carryover entitlement")
    lit = "[" + ",".join(f"{v:.8f}" for v in qvec) + "]"
    params = {
        "tenant_id": "aster",
        "model_name": "BAAI/bge-small-en-v1.5",
        "model_revision": DEFAULT_PINNED_BGE_REVISION,
        "query_vector": lit,
        "min_similarity": 0.0,
        "top_k": 5,
    }
    with app.state.runtime_broker.session_for_user("aster", "aster-hr-employee") as session:
        raw_plan = session.execute(
            text("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + StrictVectorRetriever._STRICT_SQL.text),
            params,
        ).scalar_one()

    with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
        admin.execute(
            """
            CREATE TABLE IF NOT EXISTS rag_internal.test_scorer_probe (
                probe_id text NOT NULL,
                chunk_id text NOT NULL,
                distance_calls integer NOT NULL DEFAULT 0,
                PRIMARY KEY (probe_id, chunk_id)
            )
            """
        )
        admin.execute(
            """
            CREATE OR REPLACE FUNCTION rag.instrumented_cosine_sim(
                p_probe_id text,
                p_chunk_id text,
                a public.vector(384),
                b public.vector(384)
            ) RETURNS double precision
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public, rag_internal
            AS $$
            BEGIN
                INSERT INTO rag_internal.test_scorer_probe(probe_id, chunk_id, distance_calls)
                VALUES (p_probe_id, p_chunk_id, 1)
                ON CONFLICT (probe_id, chunk_id) DO UPDATE
                SET distance_calls = rag_internal.test_scorer_probe.distance_calls + 1;
                RETURN 1.0 - (a <=> b);
            END;
            $$;
            REVOKE ALL ON FUNCTION rag.instrumented_cosine_sim(text, text, public.vector(384), public.vector(384)) FROM PUBLIC;
            GRANT EXECUTE ON FUNCTION rag.instrumented_cosine_sim(text, text, public.vector(384), public.vector(384)) TO rag_runtime;
            DELETE FROM rag_internal.test_scorer_probe WHERE probe_id = 'hr-emp-probe';
            """
        )
        admin.commit()

    try:
        instrumented_sql = text(
            StrictVectorRetriever._STRICT_SQL.text.replace(
                "(1.0 - (embedding <=> CAST(:query_vector AS public.vector(384))))",
                "rag.instrumented_cosine_sim('hr-emp-probe', chunk_id, embedding, CAST(:query_vector AS public.vector(384)))",
            )
        )
        with app.state.runtime_broker.session_for_user("aster", "aster-hr-employee") as session:
            session.execute(instrumented_sql, params).all()
        expected_truth_ids = {
            sid for sid, allowed_users in Corpus(DATASET_DIR).truth.items() if "aster-hr-employee" in allowed_users
        }
        with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
            probe_rows = admin.execute(
                "SELECT chunk_id, distance_calls FROM rag_internal.test_scorer_probe WHERE probe_id = 'hr-emp-probe'"
            ).fetchall()
            scored_chunk_ids = {str(r[0]) for r in probe_rows}
            observed_distance_calls = sum(int(r[1]) for r in probe_rows)
        assert scored_chunk_ids == expected_truth_ids
        assert observed_distance_calls == expected_auth_count
        assert observed_distance_calls == res.trace.actual_similarity_computations
        assert observed_distance_calls < 106
    finally:
        with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
            admin.execute("DROP FUNCTION IF EXISTS rag.instrumented_cosine_sim(text, text, public.vector(384), public.vector(384))")
            admin.execute("DROP TABLE IF EXISTS rag_internal.test_scorer_probe")
            admin.commit()

    out_artifact = REPO_ROOT / "research" / "results" / "phase5b_pg_explain_analyze.json"
    out_artifact.write_text(
        json.dumps(
            {
                "authorized_candidate_count": res.trace.authorized_candidate_count,
                "observed_distance_calls": observed_distance_calls,
                "total_stored_embeddings": 106,
                "unauthorized_vectors_scored": 0,
                "plan_summary": res.trace.query_plan_summary,
                "explain_analyze_json": raw_plan,
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def test_05_live_concurrent_permission_revocation_consistency(bge_pg_live_env) -> None:
    """Task 7: Verify revocation before SQL candidate selection vs snapshot window between SQL fetch & Python revalidation."""
    _, _, app, settings, provider = bge_pg_live_env
    retriever = app.state.strict_retriever
    subject = _resolve_subject(app, settings, "aster-hr-employee", "aster")
    repo = ChunkEmbeddingRepository(settings=settings.database, database=settings.database.test_db_name)
    probe_text = "Unique revocation test sentence about corporate travel stipends"
    probe_hash = hashlib.sha256(probe_text.encode("utf-8")).hexdigest()
    probe_vec = provider.embed_texts([probe_text])[0]

    try:
        with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
            admin.execute(
                "INSERT INTO rag.policies (id, tenant_id, classification, min_clearance, allowed_actions, valid_from, valid_until, active, version) "
                "VALUES ('aster-pol-revlive', 'aster', 'internal', 1, '[" + '"read"' + "]'::jsonb, '2020-01-01T00:00:00Z', '2099-01-01T00:00:00Z', true, 1) "
                "ON CONFLICT (tenant_id, id) DO UPDATE SET active = true"
            )
            admin.execute(
                "INSERT INTO rag.policy_user_grants (tenant_id, policy_id, user_id, effect) "
                "VALUES ('aster', 'aster-pol-revlive', 'aster-hr-employee', 'allow') ON CONFLICT DO NOTHING"
            )
            admin.execute(
                "INSERT INTO rag.document_chunks "
                "(tenant_id, id, document_id, document_version, section_id, ordinal, policy_id, policy_version, "
                "effective_policy_ids, effective_policy_versions, classification, content, content_sha256, active) "
                "VALUES ('aster', 'aster-revlive-chunk', 'aster-hr-handbook', 1, 'aster-hr-handbook-overview', 990, "
                "'aster-pol-revlive', 1, '[\"aster-pol-revlive\"]'::jsonb, '{\"aster-pol-revlive\": 1}'::jsonb, 'internal', %s, %s, true)",
                (probe_text, probe_hash),
            )
            admin.commit()

        repo.create_embedding(
            EmbeddingInput(
                tenant_id="aster",
                chunk_id="aster-revlive-chunk",
                document_id="aster-hr-handbook",
                document_version=1,
                document_version_id="aster-hr-handbook:v1",
                source_content_hash=probe_hash,
                embedding_model="BAAI/bge-small-en-v1.5",
                embedding_model_revision=DEFAULT_PINNED_BGE_REVISION,
                embedding=probe_vec,
            )
        )

        # Stage A: Authorized before revocation -> candidate present and returned
        before = retriever.search(subject, probe_text, top_k=5, min_similarity=0.80)
        assert any(it.chunk_id == "aster-revlive-chunk" for it in before.items)

        # Stage B: Revocation committed BEFORE candidate selection -> immediately excluded by FORCE RLS (0 hits)
        with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
            admin.execute("UPDATE rag.policies SET active = false WHERE tenant_id = 'aster' AND id = 'aster-pol-revlive'")
            admin.commit()
        after_pre_select = retriever.search(subject, probe_text, top_k=5, min_similarity=0.80)
        assert not any(it.chunk_id == "aster-revlive-chunk" for it in after_pre_select.items)

        # Stage C: Re-enable, then revoke mid-flight AFTER SQL candidate fetch and BEFORE final Python revalidation:
        # StrictVectorRetriever refreshes committed policies prior to final revalidation and blocks delivery!
        with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
            admin.execute("UPDATE rag.policies SET active = true WHERE tenant_id = 'aster' AND id = 'aster-pol-revlive'")
            admin.commit()

        orig_load = retriever._authz.load_tenant_policies
        call_num = {"n": 0}

        def _midflight_revoke_on_revalidation(tenant_id: str):
            call_num["n"] += 1
            if call_num["n"] == 2:
                # Commit revocation right between SQL candidate selection and final revalidation
                with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
                    admin.execute("UPDATE rag.policies SET active = false WHERE tenant_id = 'aster' AND id = 'aster-pol-revlive'")
                    admin.commit()
            return orig_load(tenant_id)

        retriever._authz.load_tenant_policies = _midflight_revoke_on_revalidation
        try:
            midflight_res = retriever.search(subject, probe_text, top_k=5, min_similarity=0.80)
        finally:
            retriever._authz.load_tenant_policies = orig_load

        assert not any(it.chunk_id == "aster-revlive-chunk" for it in midflight_res.items)
        assert midflight_res.trace.final_authorization_denials >= 1

        # Stage D: Concurrent worker search + revocation stability
        with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
            admin.execute("UPDATE rag.policies SET active = true WHERE tenant_id = 'aster' AND id = 'aster-pol-revlive'")
            admin.commit()

        def _search_worker():
            return [it.chunk_id for it in retriever.search(subject, probe_text, top_k=5, min_similarity=0.80).items]

        def _revoke_worker():
            with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
                admin.execute("UPDATE rag.policies SET active = false WHERE tenant_id = 'aster' AND id = 'aster-pol-revlive'")
                admin.commit()

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_s = pool.submit(_search_worker)
            f_r = pool.submit(_revoke_worker)
            res_concurrent = f_s.result()
            f_r.result()
        assert isinstance(res_concurrent, list)

        # Post-commit next request MUST always deny cleanly
        final_after = retriever.search(subject, probe_text, top_k=5, min_similarity=0.80)
        assert not any(it.chunk_id == "aster-revlive-chunk" for it in final_after.items)
    finally:
        with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
            admin.execute("DELETE FROM rag.chunk_embeddings WHERE tenant_id = 'aster' AND chunk_id = 'aster-revlive-chunk'")
            admin.execute("DELETE FROM rag.document_chunks WHERE tenant_id = 'aster' AND id = 'aster-revlive-chunk'")
            admin.execute("DELETE FROM rag.policy_user_grants WHERE tenant_id = 'aster' AND policy_id = 'aster-pol-revlive'")
            admin.execute("DELETE FROM rag.policies WHERE tenant_id = 'aster' AND id = 'aster-pol-revlive'")
            admin.commit()
        repo.dispose()
