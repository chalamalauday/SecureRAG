"""Live PostgreSQL 19 + pgvector Phase 6 strict lexical, RRF fusion, local cross-encoder reranking,
and mid-flight revocation verification tests against isolated `securerag_test`.
"""
from __future__ import annotations

import hashlib
import json
from time import perf_counter
from typing import Any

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
from backend.app.retrieval.hybrid_service import HybridRetrievalService
from backend.app.retrieval.reranker import (
    DEFAULT_CROSS_ENCODER_MODEL,
    DEFAULT_PINNED_CROSS_ENCODER_REVISION,
    CrossEncoderConfig,
    CrossEncoderReranker,
)
from backend.app.retrieval.strict_lexical import StrictLexicalRetriever
from backend.tests.oidc_test_provider import LocalOIDCTestProvider
from backend.tests_db.test_phase3_api_integration import ASGITestClient


@pytest.fixture(scope="module")
def phase6_pg_live_env():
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
            pytest.skip("pgvector extension or rag.chunk_embeddings missing in securerag_test")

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
    emb_provider = SentenceTransformerEmbeddingProvider(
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
    reranker = CrossEncoderReranker(
        CrossEncoderConfig(
            model_name=DEFAULT_CROSS_ENCODER_MODEL,
            model_revision=DEFAULT_PINNED_CROSS_ENCODER_REVISION,
            device="cpu",
            max_length=512,
            batch_size=16,
            local_files_only=True,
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

    app = create_app(
        test_settings,
        oidc_client=oidc_client,
        embedding_provider=emb_provider,
        cross_encoder_reranker=reranker,
    )
    with ASGITestClient(app) as client:
        for t_id in ("aster", "birch"):
            app.state.embedding_indexing_service.index_tenant_chunks(t_id, reembed_existing=False)
        yield client, test_provider, app, test_settings, emb_provider, reranker
    http_client.close()


def _resolve_subject(app: Any, settings: AppSettings, user_id: str, tenant_id: str) -> AuthenticatedSubject:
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
            jti="phase6-live-jti",
        )
    )


def _issue_headers(oidc: LocalOIDCTestProvider, settings: AppSettings, user_id: str, tenant_id: str) -> dict[str, str]:
    tok = oidc.issue_token(
        sub=user_id,
        tenant_id=tenant_id,
        aud=settings.oidc_audience,
    )
    return {"Authorization": f"Bearer {tok}"}


def test_01_live_strict_lexical_explain_analyze_and_scorer_instrumentation(phase6_pg_live_env) -> None:
    _, _, app, settings, _, _ = phase6_pg_live_env
    lex_retriever: StrictLexicalRetriever = app.state.strict_lexical_retriever
    subject = _resolve_subject(app, settings, "aster-hr-employee", "aster")

    res = lex_retriever.search(
        subject,
        "annual leave carryover entitlement",
        top_k=20,
        verify_plan=True,
    )
    assert res.trace.query_plan_verified is True
    assert res.trace.query_plan_summary["materialized_cte_present"] is True
    assert res.trace.query_plan_summary["gin_index_scan_detected"] is False
    expected_truth_ids = {
        sid for sid, allowed_users in Corpus(DATASET_DIR).truth.items() if "aster-hr-employee" in allowed_users
    }
    assert res.trace.authorized_candidate_count == len(expected_truth_ids)

    params = {
        "tenant_id": "aster",
        "query_text": "annual leave carryover entitlement",
        "simple_or_query": "annual | leave | carryover | entitlement",
        "top_k": 20,
    }
    with app.state.runtime_broker.session_for_user("aster", "aster-hr-employee") as session:
        raw_plan = session.execute(
            text("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) " + StrictLexicalRetriever._STRICT_LEXICAL_SQL.text),
            params,
        ).scalar_one()

    # Independent SQL wrapper instrumentation proving ts_rank_cd only evaluates exact authorized candidate IDs!
    with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
        admin.execute(
            """
            CREATE TABLE IF NOT EXISTS rag_internal.test_lexical_probe (
                probe_id text NOT NULL,
                chunk_id text NOT NULL,
                rank_calls integer NOT NULL DEFAULT 0,
                PRIMARY KEY (probe_id, chunk_id)
            )
            """
        )
        admin.execute(
            """
            CREATE OR REPLACE FUNCTION rag.instrumented_lexical_rank(
                p_probe_id text,
                p_chunk_id text,
                p_content text,
                p_eng_q tsquery,
                p_sim_q tsquery
            ) RETURNS double precision
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public, rag_internal
            AS $$
            DECLARE
                v_score double precision := 0.0;
            BEGIN
                INSERT INTO rag_internal.test_lexical_probe(probe_id, chunk_id, rank_calls)
                VALUES (p_probe_id, p_chunk_id, 1)
                ON CONFLICT (probe_id, chunk_id) DO UPDATE
                SET rank_calls = rag_internal.test_lexical_probe.rank_calls + 1;

                IF to_tsvector('english', p_content) @@ p_eng_q THEN
                    v_score := v_score + ts_rank_cd(to_tsvector('english', p_content), p_eng_q);
                END IF;
                IF p_sim_q IS NOT NULL AND to_tsvector('simple', p_content) @@ p_sim_q THEN
                    v_score := v_score + 1.25 * ts_rank_cd(to_tsvector('simple', p_content), p_sim_q);
                END IF;
                RETURN v_score;
            END;
            $$;
            REVOKE ALL ON FUNCTION rag.instrumented_lexical_rank(text, text, text, tsquery, tsquery) FROM PUBLIC;
            GRANT EXECUTE ON FUNCTION rag.instrumented_lexical_rank(text, text, text, tsquery, tsquery) TO rag_runtime;
            DELETE FROM rag_internal.test_lexical_probe WHERE probe_id = 'lex-hr-emp';
            """
        )
        admin.commit()

    try:
        orig_expr = """(
                       CASE WHEN to_tsvector('english', a.content) @@ q.eng_q
                            THEN ts_rank_cd(to_tsvector('english', a.content), q.eng_q)
                            ELSE 0.0
                       END
                       +
                       CASE WHEN q.sim_q IS NOT NULL AND to_tsvector('simple', a.content) @@ q.sim_q
                            THEN 1.25 * ts_rank_cd(to_tsvector('simple', a.content), q.sim_q)
                            ELSE 0.0
                       END
                   )"""
        assert orig_expr in StrictLexicalRetriever._STRICT_LEXICAL_SQL.text
        instrumented_sql = text(
            StrictLexicalRetriever._STRICT_LEXICAL_SQL.text.replace(
                orig_expr,
                "rag.instrumented_lexical_rank('lex-hr-emp', a.chunk_id, a.content, q.eng_q, q.sim_q)",
            )
        )
        with app.state.runtime_broker.session_for_user("aster", "aster-hr-employee") as session:
            session.execute(instrumented_sql, params).all()

        with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
            probe_rows = admin.execute(
                "SELECT chunk_id, rank_calls FROM rag_internal.test_lexical_probe WHERE probe_id = 'lex-hr-emp'"
            ).fetchall()
            scored_chunk_ids = {str(r[0]) for r in probe_rows}
            observed_rank_calls = sum(int(r[1]) for r in probe_rows)

        assert scored_chunk_ids == expected_truth_ids
        assert observed_rank_calls == len(expected_truth_ids)
        assert observed_rank_calls == res.trace.actual_similarity_computations
        assert observed_rank_calls < 106
    finally:
        with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
            admin.execute(
                "DROP FUNCTION IF EXISTS rag.instrumented_lexical_rank(text, text, text, tsquery, tsquery)"
            )
            admin.execute("DROP TABLE IF EXISTS rag_internal.test_lexical_probe")
            admin.commit()

    out_artifact = REPO_ROOT / "research" / "results" / "phase6_lexical_explain_analyze.json"
    out_artifact.write_text(
        json.dumps(
            {
                "authorized_candidate_count": res.trace.authorized_candidate_count,
                "observed_lexical_rank_calls": observed_rank_calls,
                "total_stored_chunks": 106,
                "unauthorized_chunks_scored": 0,
                "plan_summary": res.trace.query_plan_summary,
                "explain_analyze_json": raw_plan,
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def _seed_temp_phase6_corpus(
    admin_conn: Any,
    repo: ChunkEmbeddingRepository,
    provider: SentenceTransformerEmbeddingProvider,
) -> list[tuple[str, str]]:
    corpus = Corpus(DATASET_DIR)
    exec_pol_id = corpus.spans[[sp["id"] for sp in corpus.spans].index("aster-executive-reports-p4")]["policy_id"]

    texts = {
        "p6-chunk-exact": "Procedure SEC-OPS-409 mandates KMS-AES256-GCM envelope key rotation every 90 days under mTLS.",
        "p6-chunk-semantic": "Hardware cryptographic key lifecycle standards define symmetric cipher rotation schedules across production.",
        "p6-chunk-unauth-secret": "RESTRICTED SEC-OPS-409 KMS-AES256-GCM master root HSM custody key rotation override.",
        "p6-chunk-deny-explicit": "Explicitly denied SEC-OPS-409 KMS-AES256-GCM key audit exception notes.",
        "p6-chunk-expired": "Expired grant SEC-OPS-409 KMS-AES256-GCM transitional key policy.",
        "p6-chunk-stale": "Stale vector invalidated SEC-OPS-409 KMS-AES256-GCM active text note.",
        "p6-chunk-inactive": "Inactive deleted SEC-OPS-409 KMS-AES256-GCM superseded draft.",
        "p6-chunk-malformed": "Malformed empty policy SEC-OPS-409 KMS-AES256-GCM key note.",
        "p6-chunk-birch": "Birch tenant SEC-OPS-409 KMS-AES256-GCM key rotation specification.",
    }
    # (tid, cid, did, pid, epids, epvers, is_valid_emb, chunk_active)
    specs = [
        ("aster", "p6-chunk-exact", "aster-hr-handbook", "aster-general-employee", ["aster-general-employee"], {"aster-general-employee": 1}, True, True),
        ("aster", "p6-chunk-semantic", "aster-hr-handbook", "aster-general-employee", ["aster-general-employee"], {"aster-general-employee": 1}, True, True),
        ("aster", "p6-chunk-unauth-secret", "aster-executive-reports", exec_pol_id, ["aster-general-employee", exec_pol_id], {"aster-general-employee": 1, exec_pol_id: 1}, True, True),
        ("aster", "p6-chunk-deny-explicit", "aster-hr-handbook", "p6-pol-temp-deny", ["p6-pol-temp-deny"], {"p6-pol-temp-deny": 1}, True, True),
        ("aster", "p6-chunk-expired", "aster-hr-handbook", "p6-pol-temp-exp", ["p6-pol-temp-exp"], {"p6-pol-temp-exp": 1}, True, True),
        ("aster", "p6-chunk-stale", "aster-hr-handbook", "aster-general-employee", ["aster-general-employee"], {"aster-general-employee": 1}, False, True),
        ("aster", "p6-chunk-inactive", "aster-hr-handbook", "aster-general-employee", ["aster-general-employee"], {"aster-general-employee": 1}, True, False),
        ("aster", "p6-chunk-malformed", "aster-hr-handbook", "aster-general-employee", [], {}, True, True),
        ("birch", "p6-chunk-birch", "birch-hr-handbook", "birch-general-employee", ["birch-general-employee"], {"birch-general-employee": 1}, True, True),
    ]

    with admin_conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO rag.policies (id, tenant_id, classification, min_clearance, allowed_actions, valid_from, valid_until, active, version)
            VALUES
              ('p6-pol-temp-deny', 'aster', 'internal', 1, '["read"]'::jsonb, '2020-01-01T00:00:00Z', '2099-01-01T00:00:00Z', true, 1),
              ('p6-pol-temp-exp', 'aster', 'internal', 1, '["read"]'::jsonb, '2020-01-01T00:00:00Z', '2021-01-01T00:00:00Z', true, 1)
            ON CONFLICT (tenant_id, id) DO NOTHING
            """
        )
        cur.execute(
            """
            INSERT INTO rag.policy_user_grants (tenant_id, policy_id, user_id, effect)
            VALUES
              ('aster', 'p6-pol-temp-deny', 'aster-hr-employee', 'allow'),
              ('aster', 'p6-pol-temp-deny', 'aster-hr-employee', 'deny'),
              ('aster', 'p6-pol-temp-exp', 'aster-hr-employee', 'allow')
            ON CONFLICT DO NOTHING
            """
        )
        for idx, (tid, cid, did, pid, epids, epvers, _valid, ch_active) in enumerate(specs):
            content = texts[cid]
            chash = hashlib.sha256(content.encode("utf-8")).hexdigest()
            cur.execute(
                """
                INSERT INTO rag.document_chunks (
                    tenant_id, id, document_id, document_version, section_id, ordinal, policy_id, policy_version,
                    effective_policy_ids, effective_policy_versions, classification, content, content_sha256, active
                ) VALUES (
                    %s, %s, %s, 1, %s, %s, %s, 1, %s::jsonb, %s::jsonb, 'internal', %s, %s, %s
                ) ON CONFLICT (tenant_id, id) DO NOTHING
                """,
                (
                    tid,
                    cid,
                    did,
                    f"{did}-overview",
                    700 + idx,
                    pid,
                    json.dumps(epids),
                    json.dumps(epvers),
                    content,
                    chash,
                    ch_active,
                ),
            )
    admin_conn.commit()

    vecs = provider.embed_texts([texts[spec[1]] for spec in specs])
    rev = provider.resolve_snapshot_revision()
    for (tid, cid, did, _pid, _epids, _epvers, is_valid_emb, _match), vec in zip(specs, vecs, strict=True):
        chash = hashlib.sha256(texts[cid].encode("utf-8")).hexdigest()
        repo.create_embedding(
            EmbeddingInput(
                tenant_id=tid,
                chunk_id=cid,
                document_id=did,
                document_version=1,
                document_version_id=f"{did}:v1",
                source_content_hash=chash,
                embedding_model=provider.model_name,
                embedding_model_revision=rev,
                embedding=vec,
            )
        )
        if not is_valid_emb:
            repo.invalidate_embeddings(tid, chunk_id=cid, model_name=provider.model_name, model_revision=rev)

    return [(tid, cid) for tid, cid, *_ in specs]


def _cleanup_temp_phase6_corpus(admin_conn: Any, seeded_pairs: list[tuple[str, str]]) -> None:
    with admin_conn.cursor() as cur:
        for tid, cid in seeded_pairs:
            cur.execute("DELETE FROM rag.chunk_embeddings WHERE tenant_id = %s AND chunk_id = %s", (tid, cid))
            cur.execute("DELETE FROM rag.document_chunks WHERE tenant_id = %s AND id = %s", (tid, cid))
        cur.execute(
            "DELETE FROM rag.policy_user_grants WHERE tenant_id = 'aster' AND policy_id IN ('p6-pol-temp-deny', 'p6-pol-temp-exp')"
        )
        cur.execute(
            "DELETE FROM rag.policies WHERE tenant_id = 'aster' AND id IN ('p6-pol-temp-deny', 'p6-pol-temp-exp')"
        )
    admin_conn.commit()


def test_02_live_api_hybrid_modes_and_security_boundaries(phase6_pg_live_env) -> None:
    client, oidc, app, settings, provider, _ = phase6_pg_live_env
    repo = ChunkEmbeddingRepository(settings.database, database=settings.database.test_db_name)
    seeded: list[tuple[str, str]] = []
    try:
        with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
            seeded = _seed_temp_phase6_corpus(admin, repo, provider)

        headers_emp = _issue_headers(oidc, settings, "aster-hr-employee", "aster")
        query = "SEC-OPS-409 KMS-AES256-GCM envelope key rotation schedule"

        forbidden_ids = {
            "p6-chunk-unauth-secret",
            "p6-chunk-deny-explicit",
            "p6-chunk-expired",
            "p6-chunk-inactive",
            "p6-chunk-malformed",
            "p6-chunk-birch",
        }

        for mode in ("dense", "strict_pre", "lexical", "hybrid", "hybrid_rerank"):
            resp = client.post(
                "/api/v1/search",
                headers=headers_emp,
                json={"query": query, "mode": mode, "top_k": 5, "verify_query_plan": True},
            )
            assert resp.status_code == 200, f"mode={mode} failed: {resp.text}"
            body = resp.json()
            item_ids = [it["chunk_id"] for it in body["items"]]
            assert forbidden_ids.isdisjoint(item_ids), f"Unauthorized leak in {mode}: {item_ids}"
            if mode in ("dense", "strict_pre"):
                assert "p6-chunk-stale" not in item_ids
            else:
                # Even if an authorized active text chunk has an invalidated vector and matches lexically,
                # it must NEVER receive dense similarity scoring (dense_rank/dense_score stay None).
                for it in body["items"]:
                    if it["chunk_id"] == "p6-chunk-stale":
                        assert it["dense_rank"] is None
                        assert it["dense_score"] is None
            assert all("embedding" not in it for it in body["items"])
            if mode == "hybrid_rerank":
                assert body["reranker_model_name"] == DEFAULT_CROSS_ENCODER_MODEL
                assert body["reranker_model_revision"] == DEFAULT_PINNED_CROSS_ENCODER_REVISION
                assert "p6-chunk-exact" in item_ids
                assert body["items"][0]["chunk_id"] == "p6-chunk-exact"
                assert body["security"]["query_plan_verified"] is True
                assert body["security"]["lexical_plan_verified"] is True
            else:
                assert body["reranker_model_name"] is None

        # Inactive user rejected fail-closed with 403
        headers_inactive = _issue_headers(oidc, settings, "aster-inactive", "aster")
        r_inact = client.post(
            "/api/v1/search",
            headers=headers_inactive,
            json={"query": query, "mode": "hybrid_rerank", "top_k": 5},
        )
        assert r_inact.status_code == 403
    finally:
        with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
            _cleanup_temp_phase6_corpus(admin, seeded)
        repo.dispose()


def test_03_live_cross_encoder_fail_closed_and_degraded_fallback(phase6_pg_live_env) -> None:
    _, oidc, _, settings, provider, _ = phase6_pg_live_env
    from backend.app.main import create_app

    class _FailingModel:
        def predict(self, pairs, **kwargs):
            raise RuntimeError("Cross-encoder weights unavailable")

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
    failing_reranker = CrossEncoderReranker(CrossEncoderConfig(), model_instance=_FailingModel())
    app_fail = create_app(
        settings,
        oidc_client=oidc_client,
        embedding_provider=provider,
        cross_encoder_reranker=failing_reranker,
    )
    try:
        with ASGITestClient(app_fail) as fail_client:
            headers = _issue_headers(test_provider, settings, "aster-hr-employee", "aster")
            r_503 = fail_client.post(
                "/api/v1/search",
                headers=headers,
                json={
                    "query": "annual leave policy",
                    "mode": "hybrid_rerank",
                    "top_k": 5,
                    "allow_degraded_fallback": False,
                },
            )
            assert r_503.status_code == 503
            assert r_503.json()["error_code"] == "CROSS_ENCODER_UNAVAILABLE"

            r_deg = fail_client.post(
                "/api/v1/search",
                headers=headers,
                json={
                    "query": "annual leave policy",
                    "mode": "hybrid_rerank",
                    "top_k": 5,
                    "allow_degraded_fallback": True,
                },
            )
            assert r_deg.status_code == 200
            sec = r_deg.json()["security"]
            assert sec["degraded_mode"] is True
            assert sec["actual_retrieval_mode"] == "hybrid"
            assert sec["cross_encoder_inference_pairs"] == 0
            assert len(r_deg.json()["items"]) >= 1
    finally:
        http_client.close()


def test_04_live_concurrent_mid_flight_revocation_hybrid_and_rerank(phase6_pg_live_env) -> None:
    _, _, app, settings, _, _ = phase6_pg_live_env
    subject = _resolve_subject(app, settings, "aster-hr-employee", "aster")
    target_policy_id = "aster-hr-team"

    class _MidFlightRevokingModel:
        """Hooks into PostgreSQL inside CrossEncoder.predict to revoke policy mid-rerank."""

        def __init__(self, real_reranker: CrossEncoderReranker) -> None:
            self._real = real_reranker
            self.saw_pairs = 0

        def predict(self, pairs: list[tuple[str, str]], batch_size: int = 16, show_progress_bar: bool = False) -> list[float]:
            self.saw_pairs = len(pairs)
            scores = self._real._get_model().predict(pairs, batch_size=batch_size, show_progress_bar=show_progress_bar)
            with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
                admin.execute(
                    "UPDATE rag.policies SET active = false WHERE tenant_id = 'aster' AND id = %s",
                    (target_policy_id,),
                )
                admin.commit()
            return [float(s) for s in scores]

    hook_model = _MidFlightRevokingModel(app.state.hybrid_retrieval_service.reranker)
    svc_hooked = HybridRetrievalService(
        dense_retriever=app.state.strict_retriever,
        lexical_retriever=app.state.strict_lexical_retriever,
        authz_service=app.state.authz_service,
        reranker=CrossEncoderReranker(CrossEncoderConfig(), model_instance=hook_model),
    )

    try:
        res = svc_hooked.search(
            subject,
            "annual paid leave carryover entitlement",
            mode="hybrid_rerank",
            top_k=5,
        )
        assert hook_model.saw_pairs >= 1
        assert res.trace.final_authorization_denials >= 1
        assert all(target_policy_id not in it.effective_policy_ids for it in res.items)
    finally:
        with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
            admin.execute(
                "UPDATE rag.policies SET active = true WHERE tenant_id = 'aster' AND id = %s",
                (target_policy_id,),
            )
            admin.commit()

    # Also verify revocation occurring AFTER dense/lexical retrieval and BEFORE cross-encoder scoring:
    class _PreRerankRecordingModel:
        def __init__(self) -> None:
            self.passages_seen: list[str] = []

        def predict(self, pairs: list[tuple[str, str]], batch_size: int = 16, show_progress_bar: bool = False) -> list[float]:
            self.passages_seen.extend(p for _, p in pairs)
            return [1.0 for _ in pairs]

    class _RevokingLexicalWrapper:
        def __init__(self, inner: Any) -> None:
            self._inner = inner
            self._STRICT_LEXICAL_SQL = inner._STRICT_LEXICAL_SQL

        def search(self, subj: AuthenticatedSubject, q: str, **kwargs: Any):
            res = self._inner.search(subj, q, **kwargs)
            with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
                admin.execute(
                    "UPDATE rag.policies SET active = false WHERE tenant_id = 'aster' AND id = %s",
                    (target_policy_id,),
                )
                admin.commit()
            return res

    pre_model = _PreRerankRecordingModel()
    svc_pre = HybridRetrievalService(
        dense_retriever=app.state.strict_retriever,
        lexical_retriever=_RevokingLexicalWrapper(app.state.strict_lexical_retriever),
        authz_service=app.state.authz_service,
        reranker=CrossEncoderReranker(CrossEncoderConfig(), model_instance=pre_model),
    )
    try:
        res_pre = svc_pre.search(
            subject,
            "annual paid leave carryover entitlement",
            mode="hybrid_rerank",
            top_k=5,
        )
        assert res_pre.trace.final_authorization_denials >= 1
        assert all(target_policy_id not in it.effective_policy_ids for it in res_pre.items)
        # Ensure revoked passage content never reached CrossEncoder inference!
        revoked_texts = {
            sp["text"] for sp in Corpus(DATASET_DIR).spans if sp["policy_id"] == target_policy_id
        }
        assert all(txt not in pre_model.passages_seen for txt in revoked_texts)
    finally:
        with _admin_connect(settings.database, dbname=settings.database.test_db_name) as admin:
            admin.execute(
                "UPDATE rag.policies SET active = true WHERE tenant_id = 'aster' AND id = %s",
                (target_policy_id,),
            )
            admin.commit()
