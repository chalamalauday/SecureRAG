"""Phase 6 offline unit, security-isolation, and property tests for strict lexical retrieval,
Reciprocal Rank Fusion (RRF), local Cross-Encoder reranking, HybridRetrievalService, and cache invalidation.
"""
from __future__ import annotations

import logging
import math
from typing import Any
from unittest.mock import MagicMock

from hypothesis import HealthCheck, given, settings as hyp_settings, strategies as st
import pytest

from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import AuthorizationService
from backend.app.chunking.neural_semantic import NeuralSemanticSplitter, _ScopedCacheKey
from backend.app.embeddings.provider import LocalDeterministicEmbeddingProvider
from backend.app.ingestion.service import SecureIngestionService
from backend.app.main import create_app
from backend.app.policies.service import PolicyAdminService
from backend.app.retrieval.fusion import ReciprocalRankFusion
from backend.app.retrieval.hybrid_service import HybridRetrievalService
from backend.app.retrieval.reranker import (
    CrossEncoderConfig,
    CrossEncoderReranker,
    CrossEncoderUnavailableError,
)
from backend.app.retrieval.strict_lexical import (
    InMemoryStrictLexicalRetriever,
    StrictLexicalRetriever,
    build_safe_or_tsquery,
    extract_lexical_tokens,
)
from backend.app.retrieval.strict_retriever import (
    IndexedVectorRecord,
    InMemoryStrictVectorRetriever,
    RetrievedChunk,
    analyze_pg_execution_plan,
)
from backend.app.schemas.search import SearchChunkResult, StrictSearchRequest


def _make_chunk(
    chunk_id: str,
    *,
    tenant_id: str = "aster",
    score: float = 0.8,
    doc_id: str = "doc-1",
    policy_id: str = "pol-1",
    content: str = "Enterprise PTO and annual leave policy requires manager approval.",
) -> RetrievedChunk:
    return RetrievedChunk(
        chunk_id=chunk_id,
        tenant_id=tenant_id,
        document_id=doc_id,
        document_version=1,
        section_id=f"{doc_id}-sec",
        ordinal=1,
        classification="internal",
        content=content,
        similarity_score=score,
        page_number=1,
        source_offset_start=0,
        source_offset_end=len(content),
        effective_policy_ids=(policy_id,),
        policy_version=1,
        source_policy_id=policy_id,
        chunk_policy_id=policy_id,
        effective_policy_versions={policy_id: 1},
    )


class _DummyCrossEncoderModel:
    """Offline fake cross-encoder tracking exact pairs sent for scoring."""

    def __init__(self, score_fn: Any = None, fail: bool = False) -> None:
        self.recorded_pairs: list[tuple[str, str]] = []
        self._score_fn = score_fn
        self._fail = fail

    def predict(self, pairs: list[tuple[str, str]], batch_size: int = 16, show_progress_bar: bool = False) -> list[float]:
        self.recorded_pairs.extend(pairs)
        if self._fail:
            raise RuntimeError("Simulated CPU model failure")
        if self._score_fn is not None:
            return [float(self._score_fn(q, p)) for q, p in pairs]
        return [-1.5 + 0.1 * idx for idx, _ in enumerate(pairs)]


def test_rrf_formula_dedup_tie_breaking_weights_and_cross_tenant_guard() -> None:
    rrf = ReciprocalRankFusion(k=60)
    c1 = _make_chunk("chunk-a", score=0.92)
    c2 = _make_chunk("chunk-b", score=0.85)
    c3 = _make_chunk("chunk-c", score=0.77)

    # Dense: [c1 (r=1), c2 (r=2), c1 duplicate ignored]; Lexical: [c2 (r=1), c3 (r=2)]
    fused = rrf.fuse(
        {"dense": [c1, c2, c1], "lexical": [c2, c3]},
        expected_tenant_id="aster",
        max_candidates=10,
    )
    by_id = {f.chunk.chunk_id: f for f in fused}
    assert len(fused) == 3
    # c2 appears rank 2 in dense + rank 1 in lexical -> highest score
    expected_c2 = (1.0 / 62.0) + (1.0 / 61.0)
    expected_c1 = 1.0 / 61.0
    expected_c3 = 1.0 / 62.0
    assert fused[0].chunk.chunk_id == "chunk-b"
    assert abs(by_id["chunk-b"].rrf_score - expected_c2) < 1e-7
    assert by_id["chunk-b"].dense_rank == 2 and by_id["chunk-b"].lexical_rank == 1
    assert fused[1].chunk.chunk_id == "chunk-a"
    assert abs(by_id["chunk-a"].rrf_score - expected_c1) < 1e-7
    assert by_id["chunk-a"].lexical_rank is None
    assert fused[2].chunk.chunk_id == "chunk-c"
    assert abs(by_id["chunk-c"].rrf_score - expected_c3) < 1e-7

    # Tie breaking when two docs have identical branch ranks across dense vs lexical
    # chunk-z is dense rank 1 (best_rank=1), lexical rank 2; chunk-a is dense rank 2, lexical rank 1
    # Equal score & equal best_rank=1 -> deterministic lexicographical chunk_id order ("chunk-a" < "chunk-z")
    cz = _make_chunk("chunk-z", score=0.9)
    ca = _make_chunk("chunk-a", score=0.8)
    tied = rrf.fuse({"dense": [cz, ca], "lexical": [ca, cz]}, expected_tenant_id="aster")
    assert [f.chunk.chunk_id for f in tied] == ["chunk-a", "chunk-z"]

    # Optional branch weighting shifts ranking cleanly
    weighted_rrf = ReciprocalRankFusion(k=60, branch_weights={"dense": 2.0, "lexical": 1.0})
    weighted = weighted_rrf.fuse({"dense": [cz, ca], "lexical": [ca, cz]}, expected_tenant_id="aster")
    assert [f.chunk.chunk_id for f in weighted] == ["chunk-z", "chunk-a"]

    # Missing lexical branch degrades cleanly to dense-only RRF
    dense_only = rrf.fuse({"dense": [c1, c3], "lexical": []}, expected_tenant_id="aster")
    assert [f.chunk.chunk_id for f in dense_only] == ["chunk-a", "chunk-c"]

    # Cross-tenant guard rejects contaminated branch immediately
    foreign = _make_chunk("foreign-1", tenant_id="birch")
    with pytest.raises(PermissionError, match="Cross-tenant"):
        rrf.fuse({"dense": [c1], "lexical": [foreign]}, expected_tenant_id="aster")


@hyp_settings(max_examples=40, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(
    dense_ids=st.lists(st.sampled_from([f"chunk-{i:02d}" for i in range(12)]), min_size=0, max_size=12),
    lex_ids=st.lists(st.sampled_from([f"chunk-{i:02d}" for i in range(12)]), min_size=0, max_size=12),
    k=st.integers(min_value=1, max_value=120),
)
def test_rrf_properties_deduplication_bounds_and_determinism(
    dense_ids: list[str],
    lex_ids: list[str],
    k: int,
) -> None:
    rrf = ReciprocalRankFusion(k=k)
    dense_chunks = [_make_chunk(cid, score=0.9) for cid in dense_ids]
    lex_chunks = [_make_chunk(cid, score=1.2) for cid in lex_ids]
    res1 = rrf.fuse({"dense": dense_chunks, "lexical": lex_chunks}, expected_tenant_id="aster", max_candidates=50)
    res2 = rrf.fuse({"dense": dense_chunks, "lexical": lex_chunks}, expected_tenant_id="aster", max_candidates=50)
    assert [r.chunk.chunk_id for r in res1] == [r.chunk.chunk_id for r in res2]
    unique_ids = set(dense_ids) | set(lex_ids)
    assert len(res1) == len(unique_ids)
    for item in res1:
        assert 0.0 < item.rrf_score <= (2.0 / (k + 1)) + 1e-7


def test_lexical_tokenization_sql_structure_and_gin_plan_detection() -> None:
    q = "What is KMS-AES256-GCM key rotation SLA under SEC-OPS-409 & mTLS?"
    tokens = extract_lexical_tokens(q)
    assert "kms-aes256-gcm" in tokens
    assert "sec-ops-409" in tokens
    assert "mtls" in tokens
    assert "sla" in tokens

    or_q = build_safe_or_tsquery("Check '; DROP TABLE rag.users; -- SOC2-Type-II!")
    assert ";" not in or_q and "--" not in or_q and "'" not in or_q
    assert "soc2typeii" in or_q or "soc2" in or_q

    sql_text = StrictLexicalRetriever._STRICT_LEXICAL_SQL.text
    assert sql_text.index("authorized_candidates AS MATERIALIZED") < sql_text.index("ts_rank_cd")

    gin_plan = analyze_pg_execution_plan(
        [
            {
                "Plan": {
                    "Node Type": "Bitmap Index Scan",
                    "Index Name": "ix_chunks_content_gin",
                    "Actual Rows": 50,
                    "Plans": [],
                }
            }
        ]
    )
    assert "ix_chunks_content_gin" in gin_plan["index_names"]


def _build_phase6_in_memory_fixture() -> tuple[
    AuthorizationService,
    dict[str, dict[str, dict[str, Any]]],
    list[IndexedVectorRecord],
    AuthenticatedSubject,
]:
    authz = AuthorizationService(admin_broker=None)
    policies = {
        "aster": {
            "pol-public": {
                "policy_id": "pol-public",
                "tenant_id": "aster",
                "version": 1,
                "active": True,
                "effect": "allow",
                "roles": ["employee", "sec_engineer"],
                "users": [],
                "denied_users": [],
                "denied_roles": [],
                "allowed_departments": None,
                "min_clearance": 1,
                "required_project": None,
                "valid_from": None,
                "valid_until": None,
            },
            "pol-secret": {
                "policy_id": "pol-secret",
                "tenant_id": "aster",
                "version": 1,
                "active": True,
                "effect": "allow",
                "roles": ["hr_director"],
                "users": [],
                "denied_users": [],
                "denied_roles": [],
                "allowed_departments": ["executive"],
                "min_clearance": 4,
                "required_project": None,
                "valid_from": None,
                "valid_until": None,
            },
        },
        "birch": {
            "pol-birch": {
                "policy_id": "pol-birch",
                "tenant_id": "birch",
                "version": 1,
                "active": True,
                "effect": "allow",
                "roles": ["employee"],
                "users": [],
                "denied_users": [],
                "denied_roles": [],
                "allowed_departments": None,
                "min_clearance": 1,
                "required_project": None,
                "valid_from": None,
                "valid_until": None,
            }
        },
    }

    vec_a = [1.0, 0.0] + [0.0] * 382
    vec_b = [0.99, 0.141] + [0.0] * 382
    vec_c = [0.7, 0.7] + [0.0] * 382
    records = [
        # Authorized semantic + partial lexical match
        IndexedVectorRecord(
            chunk_id="aster-auth-semantic",
            tenant_id="aster",
            document_id="doc-eng",
            document_version=1,
            section_id="sec-eng",
            ordinal=1,
            classification="internal",
            content="All service-to-service traffic uses mTLS certificates rotated quarterly.",
            embedding=vec_b,
            effective_policy_ids=("pol-public",),
            effective_policy_versions={"pol-public": 1},
            source_policy_id="pol-public",
            chunk_policy_id="pol-public",
            page_number=1,
            source_offset_start=0,
            source_offset_end=70,
            document_active=True,
            chunk_active=True,
        ),
        # Authorized exact identifier match (would sit lower in dense)
        IndexedVectorRecord(
            chunk_id="aster-auth-exact",
            tenant_id="aster",
            document_id="doc-kms",
            document_version=1,
            section_id="sec-kms",
            ordinal=1,
            classification="internal",
            content="Procedure SEC-OPS-409 mandates KMS-AES256-GCM envelope key rotation every 90 days.",
            embedding=vec_c,
            effective_policy_ids=("pol-public",),
            effective_policy_versions={"pol-public": 1},
            source_policy_id="pol-public",
            chunk_policy_id="pol-public",
            page_number=2,
            source_offset_start=0,
            source_offset_end=82,
            document_active=True,
            chunk_active=True,
        ),
        # Unauthorized high-similarity + exact keyword distractor in same tenant!
        IndexedVectorRecord(
            chunk_id="aster-unauth-secret",
            tenant_id="aster",
            document_id="doc-exec",
            document_version=1,
            section_id="sec-exec",
            ordinal=1,
            classification="restricted",
            content="RESTRICTED: KMS-AES256-GCM root HSM custody and SEC-OPS-409 executive override.",
            embedding=vec_a,
            effective_policy_ids=("pol-public", "pol-secret"),
            effective_policy_versions={"pol-public": 1, "pol-secret": 1},
            source_policy_id="pol-public",
            chunk_policy_id="pol-secret",
            page_number=1,
            source_offset_start=0,
            source_offset_end=80,
            document_active=True,
            chunk_active=True,
        ),
        # Cross-tenant exact keyword + high-similarity distractor!
        IndexedVectorRecord(
            chunk_id="birch-foreign-secret",
            tenant_id="birch",
            document_id="doc-birch",
            document_version=1,
            section_id="sec-birch",
            ordinal=1,
            classification="internal",
            content="Birch KMS-AES256-GCM and SEC-OPS-409 rotation specification.",
            embedding=vec_a,
            effective_policy_ids=("pol-birch",),
            effective_policy_versions={"pol-birch": 1},
            source_policy_id="pol-birch",
            chunk_policy_id="pol-birch",
            page_number=1,
            source_offset_start=0,
            source_offset_end=60,
            document_active=True,
            chunk_active=True,
        ),
    ]
    subject = AuthenticatedSubject(
        user_id="alice",
        tenant_id="aster",
        department_id="engineering",
        clearance=2,
        active=True,
        roles=frozenset({"employee"}),
        projects=frozenset(),
        oidc_sub="alice",
    )
    return authz, policies, records, subject


def test_in_memory_strict_lexical_and_hybrid_zero_unauthorized_scoring() -> None:
    authz, policies, records, subject = _build_phase6_in_memory_fixture()
    dense = InMemoryStrictVectorRetriever(
        records=records,
        policies_by_tenant=policies,
        authz_service=authz,
        embedding_provider=LocalDeterministicEmbeddingProvider(),
    )
    lexical = InMemoryStrictLexicalRetriever(
        records=records,
        policies_by_tenant=policies,
        authz_service=authz,
    )

    # research_post lexical is blocked unless explicitly enabled
    with pytest.raises(PermissionError, match="prohibited"):
        lexical.search(subject, "KMS-AES256-GCM", mode="research_post")

    post_lex = lexical.search(
        subject,
        "KMS-AES256-GCM SEC-OPS-409",
        mode="research_post",
        allow_insecure_research_mode=True,
    )
    assert post_lex.trace.unauthorized_scoring_count == 2  # aster-unauth-secret + birch-foreign-secret
    assert post_lex.trace.final_authorization_denials >= 1

    strict_lex = lexical.search(subject, "KMS-AES256-GCM SEC-OPS-409", mode="strict_pre")
    assert strict_lex.trace.unauthorized_scoring_count == 0
    assert [it.chunk_id for it in strict_lex.items] == ["aster-auth-exact"]

    dummy_model = _DummyCrossEncoderModel(
        score_fn=lambda q, p: 4.25 if "SEC-OPS-409" in p else -0.75
    )
    reranker = CrossEncoderReranker(CrossEncoderConfig(), model_instance=dummy_model)
    svc = HybridRetrievalService(
        dense_retriever=dense,
        lexical_retriever=lexical,
        authz_service=authz,
        reranker=reranker,
    )

    res = svc.search(
        subject,
        "KMS-AES256-GCM key rotation under SEC-OPS-409",
        mode="hybrid_rerank",
        top_k=5,
        policies_override=policies["aster"],
        precomputed_query_vector=[1.0, 0.0] + [0.0] * 382,
    )
    returned_ids = [it.chunk_id for it in res.items]
    assert returned_ids[0] == "aster-auth-exact"
    assert "aster-unauth-secret" not in returned_ids
    assert "birch-foreign-secret" not in returned_ids
    assert res.trace.unauthorized_scoring_count == 0
    assert res.trace.unauthorized_dense_scoring == 0
    assert res.trace.unauthorized_lexical_scoring == 0
    assert res.trace.unauthorized_reranking_pairs == 0
    assert res.trace.cross_encoder_inference_pairs == 2
    # Confirm mocked CrossEncoder never received unauthorized passages!
    assert all("RESTRICTED:" not in p and "Birch" not in p for _, p in dummy_model.recorded_pairs)


def test_hybrid_mid_flight_revocation_degraded_fallback_and_log_redaction(caplog: pytest.LogCaptureFixture) -> None:
    authz, policies, records, subject = _build_phase6_in_memory_fixture()
    dense = InMemoryStrictVectorRetriever(
        records=records,
        policies_by_tenant=policies,
        authz_service=authz,
        embedding_provider=LocalDeterministicEmbeddingProvider(),
    )
    lexical = InMemoryStrictLexicalRetriever(
        records=records,
        policies_by_tenant=policies,
        authz_service=authz,
    )

    # 1. Fail-closed 503 when CrossEncoder fails and allow_degraded_fallback=False
    failing_reranker = CrossEncoderReranker(CrossEncoderConfig(), model_instance=_DummyCrossEncoderModel(fail=True))
    svc_fail = HybridRetrievalService(
        dense_retriever=dense,
        lexical_retriever=lexical,
        authz_service=authz,
        reranker=failing_reranker,
    )
    with pytest.raises(CrossEncoderUnavailableError) as exc_info:
        svc_fail.search(
            subject,
            "SEC-OPS-409",
            mode="hybrid_rerank",
            allow_degraded_fallback=False,
            policies_override=policies["aster"],
            precomputed_query_vector=[1.0, 0.0] + [0.0] * 382,
        )
    assert exc_info.value.status_code == 503
    assert exc_info.value.error_code == "CROSS_ENCODER_UNAVAILABLE"

    # 2. Controlled degradation to RRF when allow_degraded_fallback=True
    degraded_res = svc_fail.search(
        subject,
        "SEC-OPS-409",
        mode="hybrid_rerank",
        allow_degraded_fallback=True,
        policies_override=policies["aster"],
        precomputed_query_vector=[1.0, 0.0] + [0.0] * 382,
    )
    assert degraded_res.trace.degraded_mode is True
    assert degraded_res.trace.actual_retrieval_mode == "hybrid"
    assert degraded_res.trace.cross_encoder_inference_pairs == 0
    assert len(degraded_res.items) == 2

    # 3. Mid-flight revocation during reranking triggers final post-rerank authorization denial
    mutable_policies = {k: dict(v) for k, v in policies["aster"].items()}

    class _RevokingMidRerankModel:
        def __init__(self) -> None:
            self.pairs: list[tuple[str, str]] = []

        def predict(self, pairs: list[tuple[str, str]], batch_size: int = 16, show_progress_bar: bool = False) -> list[float]:
            self.pairs.extend(pairs)
            # Revoke pol-public while reranker is executing!
            mutable_policies["pol-public"]["active"] = False
            return [3.5 for _ in pairs]

    rev_reranker = CrossEncoderReranker(CrossEncoderConfig(), model_instance=_RevokingMidRerankModel())
    # Fake DB-free refresh hook via monkeypatched authz.load_tenant_policies
    authz_live_sim = AuthorizationService(admin_broker=MagicMock())
    authz_live_sim.load_tenant_policies = lambda _tid: mutable_policies  # type: ignore[method-assign]
    svc_mid = HybridRetrievalService(
        dense_retriever=dense,
        lexical_retriever=lexical,
        authz_service=authz_live_sim,
        reranker=rev_reranker,
    )
    revoked_res = svc_mid.search(
        subject,
        "SEC-OPS-409",
        mode="hybrid_rerank",
        precomputed_query_vector=[1.0, 0.0] + [0.0] * 382,
    )
    assert revoked_res.items == ()
    assert revoked_res.trace.final_authorization_denials >= 2

    # 4. External URL guard, non-finite logit guard, and confidential log redaction
    with pytest.raises(PermissionError, match="external reranker is prohibited"):
        CrossEncoderConfig(model_name="https://api.example.com/rerank")

    class _NaNModel:
        def predict(self, pairs: list[tuple[str, str]], **kwargs: Any) -> list[float]:
            return [math.nan]

    nan_reranker = CrossEncoderReranker(CrossEncoderConfig(), model_instance=_NaNModel())
    with pytest.raises(ValueError, match="non-finite"):
        nan_reranker.score_pairs("secret query text", ["CONFIDENTIAL_PASSAGE_BODY"])

    caplog.set_level(logging.DEBUG, logger="securerag.retrieval.reranker")
    ok_reranker = CrossEncoderReranker(CrossEncoderConfig(), model_instance=_DummyCrossEncoderModel())
    ok_reranker.score_pairs("CONFIDENTIAL_QUERY_XYZ", ["CONFIDENTIAL_PASSAGE_ABC"])
    log_output = "\n".join(rec.getMessage() for rec in caplog.records)
    assert "CONFIDENTIAL_QUERY_XYZ" not in log_output
    assert "CONFIDENTIAL_PASSAGE_ABC" not in log_output


def test_cache_invalidation_connected_to_ingestion_and_policy_lifecycle() -> None:
    splitter = NeuralSemanticSplitter(LocalDeterministicEmbeddingProvider())
    k_a = _ScopedCacheKey("aster", "doc-alpha", "hash-1", "m", "r", "sec-a", "w-a")
    k_b = _ScopedCacheKey("birch", "doc-beta", "hash-2", "m", "r", "sec-b", "w-b")
    with splitter._cache_lock:
        splitter._window_cache[k_a] = (1.0, 0.0)
        splitter._window_cache[k_b] = (0.0, 1.0)

    ing_svc = SecureIngestionService(
        admin_broker=MagicMock(),
        ingestor_broker=MagicMock(),
        runtime_broker=MagicMock(),
        authz_service=AuthorizationService(admin_broker=None),
        audit_service=MagicMock(),
        splitter=splitter,
    )
    ing_svc._invalidate_doc_caches("aster", "doc-alpha")
    assert splitter.cache_stats()["entries"] == 1
    assert k_b in splitter._window_cache

    pol_svc = PolicyAdminService(
        admin_broker=MagicMock(),
        authz_service=AuthorizationService(admin_broker=None),
        audit_service=MagicMock(),
        cache_invalidators=[splitter],
    )
    pol_svc._invalidate_tenant_caches("birch")
    assert splitter.cache_stats()["entries"] == 0


def test_phase6_search_schema_and_fastapi_openapi_invariants() -> None:
    req = StrictSearchRequest(
        query="annual PTO leave",
        mode="hybrid_rerank",
        top_k=5,
        dense_candidates=20,
        lexical_candidates=20,
        fused_candidates=20,
        allow_degraded_fallback=True,
    )
    assert req.mode == "hybrid_rerank" and req.allow_degraded_fallback is True
    assert "embedding" not in SearchChunkResult.model_fields
    assert "rerank_score" in SearchChunkResult.model_fields
    assert "rrf_score" in SearchChunkResult.model_fields

    app = create_app()
    spec = app.openapi()
    search_schema = spec["components"]["schemas"]["StrictSearchResponse"]["properties"]
    assert "reranker_model_name" in search_schema
    assert "reranker_model_revision" in search_schema
    item_props = spec["components"]["schemas"]["SearchChunkResult"]["properties"]
    assert "embedding" not in item_props
    assert "rrf_score" in item_props and "rerank_score" in item_props
