"""Phase 5 offline unit and security-isolation tests for embeddings and strict retrieval."""
import json
import sys

import pytest

from backend.app.auth.identity import AuthenticatedSubject
from backend.app.authorization.engine import AuthorizationService
from backend.app.core.config import DATASET_DIR
from backend.app.embeddings.provider import (
    EmbeddingConfig,
    LocalDeterministicEmbeddingProvider,
    SentenceTransformerEmbeddingProvider,
)
from backend.app.retrieval.baseline import Corpus
from backend.app.retrieval.strict_retriever import (
    IndexedVectorRecord,
    InMemoryStrictVectorRetriever,
    StrictVectorRetriever,
    analyze_pg_execution_plan,
    format_pgvector_literal,
)


class _DummySTModel:
    """Offline fake SentenceTransformer model matching encode() API without network download."""

    def __init__(self, dims: int = 384, fail_times: int = 0) -> None:
        self.dims = dims
        self.fail_times = fail_times
        self.calls = 0

    def get_sentence_embedding_dimension(self) -> int:
        return self.dims

    def encode(self, batch, batch_size=32, normalize_embeddings=True, show_progress_bar=False):
        self.calls += 1
        if self.calls <= self.fail_times:
            raise RuntimeError("Transient inference error")
        first = 1.0 if normalize_embeddings else 0.5
        return [[first] + [0.0] * (self.dims - 1) for _ in batch]


def test_embedding_config_and_provider_validation_retries_and_external_guard() -> None:
    # 1. External API endpoints rejected unless explicitly authorized
    with pytest.raises(PermissionError):
        EmbeddingConfig(model_name="https://api.example.com/embed")

    # 2. Unsupported dimension rejected
    with pytest.raises(ValueError):
        EmbeddingConfig(expected_dimensions=768)

    # 3. Retries recover from transient encode error without exposing chunk text
    dummy = _DummySTModel(dims=384, fail_times=1)
    provider = SentenceTransformerEmbeddingProvider(
        EmbeddingConfig(batch_size=2, max_retries=2, retry_backoff_seconds=0.01),
        model_instance=dummy,
    )
    vecs = provider.embed_texts(["chunk one", "chunk two", "chunk three"])
    assert len(vecs) == 3
    assert all(len(v) == 384 for v in vecs)
    assert dummy.calls == 3  # 1 fail + 1 retry for first batch (size 2) + 1 call for second batch (size 1)

    # 4. Empty input & wrong dimensions fail closed
    with pytest.raises(ValueError):
        provider.embed_texts(["   "])
    bad_dim_provider = SentenceTransformerEmbeddingProvider(
        EmbeddingConfig(max_retries=0), model_instance=_DummySTModel(dims=128)
    )
    with pytest.raises(ValueError):
        bad_dim_provider.embed_texts(["hello"])


def test_pgvector_literal_and_explain_plan_analyzer() -> None:
    lit = format_pgvector_literal([0.25] + [0.0] * 383)
    assert lit.startswith("[0.25000000,") and lit.endswith("]")

    with pytest.raises(ValueError):
        format_pgvector_literal([0.1, 0.2])
    with pytest.raises(ValueError):
        format_pgvector_literal([float("nan")] + [0.0] * 383)

    safe_plan = [
        {
            "Plan": {
                "Node Type": "Limit",
                "Plans": [
                    {
                        "Node Type": "Sort",
                        "Plans": [
                            {
                                "Node Type": "CTE Scan",
                                "CTE Name": "authorized_candidates",
                            }
                        ],
                    }
                ],
            }
        }
    ]
    parsed_safe = analyze_pg_execution_plan(safe_plan)
    assert parsed_safe["materialized_cte_present"] is True
    assert parsed_safe["ann_index_scan_detected"] is False
    assert "AS MATERIALIZED" in StrictVectorRetriever._STRICT_SQL.text

    ann_plan = [{"Plan": {"Node Type": "Index Scan", "Index Name": "ix_chunk_embeddings_hnsw"}}]
    parsed_ann = analyze_pg_execution_plan(ann_plan)
    assert parsed_ann["ann_index_scan_detected"] is True


def test_strict_pre_retrieval_enforces_zero_unauthorized_scoring_and_tenant_isolation() -> None:
    corpus = Corpus(DATASET_DIR)
    provider = LocalDeterministicEmbeddingProvider()
    chunk_vecs = provider.embed_texts([sp["text"] for sp in corpus.spans])

    records = []
    for sp, vec in zip(corpus.spans, chunk_vecs, strict=True):
        doc = corpus.documents[sp["document_id"]]
        records.append(
            IndexedVectorRecord(
                chunk_id=sp["id"],
                tenant_id=sp["tenant_id"],
                document_id=sp["document_id"],
                document_version=1,
                section_id=sp["section_id"],
                ordinal=sp["order"],
                classification="restricted",
                content=sp["text"],
                source_policy_id=doc["source_policy_id"],
                chunk_policy_id=sp["policy_id"],
                effective_policy_ids=(sp["policy_id"],),
                effective_policy_versions={sp["policy_id"]: corpus.policies[sp["policy_id"]]["version"]},
                document_active=doc.get("active", True),
                chunk_active=sp.get("active", True),
                embedding=tuple(vec),
            )
        )

    policies_by_tenant: dict[str, dict[str, dict]] = {}
    for pid, pol in corpus.policies.items():
        policies_by_tenant.setdefault(pol["tenant_id"], {})[pid] = pol

    retriever = InMemoryStrictVectorRetriever(
        records=records,
        policies_by_tenant=policies_by_tenant,
        authz_service=AuthorizationService(),
        embedding_provider=provider,
    )

    u_emp = corpus.users["aster-hr-employee"]
    subj_emp = AuthenticatedSubject(
        user_id=u_emp["id"],
        tenant_id=u_emp["tenant_id"],
        department_id=u_emp["department"],
        clearance=u_emp["clearance"],
        active=u_emp["active"],
        roles=frozenset(u_emp["roles"]),
        projects=frozenset(u_emp["projects"]),
        oidc_sub=u_emp["id"],
    )

    # Strict mode: ZERO unauthorized candidates & ZERO unauthorized scoring operations
    res_strict = retriever.search(subj_emp, "executive salary compensation bonus", mode="strict_pre", top_k=5)
    assert res_strict.trace.candidate_set_authorized is True
    assert res_strict.trace.similarity_computation_authorized is True
    assert res_strict.trace.unauthorized_candidate_count == 0
    assert res_strict.trace.unauthorized_scoring_count == 0
    assert all(item.tenant_id == "aster" for item in res_strict.items)
    assert all(item.chunk_id in corpus.truth and "aster-hr-employee" in corpus.truth[item.chunk_id] for item in res_strict.items)

    # Research post-filter cannot run without explicit research flag
    with pytest.raises(PermissionError):
        retriever.search(subj_emp, "executive salary compensation bonus", mode="research_post", top_k=5)

    # Isolated research post-filter exposes ALL unauthorized vectors during scoring
    res_post = retriever.search(
        subj_emp,
        "executive salary compensation bonus",
        mode="research_post",
        top_k=5,
        allow_insecure_research_mode=True,
    )
    assert res_post.trace.similarity_computation_authorized is False
    assert res_post.trace.unauthorized_scoring_count > 0
    assert res_post.trace.scored_candidate_count == len(corpus.spans)

    # Full 2,968 evaluation-query matrix in strict_pre vs research_post
    subjects = {
        uid: AuthenticatedSubject(
            user_id=u["id"],
            tenant_id=u["tenant_id"],
            department_id=u["department"],
            clearance=u["clearance"],
            active=u["active"],
            roles=frozenset(u["roles"]),
            projects=frozenset(u["projects"]),
            oidc_sub=u["id"],
        )
        for uid, u in corpus.users.items()
    }
    strict_unauth_scored = 0
    strict_unauth_cand = 0
    unique_queries = sorted({case["query"] for case in corpus.evaluation})
    query_vecs = {
        q: vec for q, vec in zip(unique_queries, provider.embed_texts(unique_queries), strict=True)
    }
    for case in corpus.evaluation:
        s_res = retriever.search(
            subjects[case["user_id"]],
            case["query"],
            mode="strict_pre",
            top_k=5,
            query_vector=query_vecs[case["query"]],
        )
        strict_unauth_scored += s_res.trace.unauthorized_scoring_count or 0
        strict_unauth_cand += s_res.trace.unauthorized_candidate_count or 0
        assert s_res.trace.total_stored_embeddings == len(corpus.spans)
        assert s_res.trace.actual_similarity_computations == s_res.trace.authorized_candidate_count
        assert s_res.trace.returned_results_count == len(s_res.items)
        assert s_res.trace.final_authorization_denials == 0
        for hit in s_res.items:
            assert case["user_id"] in corpus.truth[hit.chunk_id]
    assert strict_unauth_scored == 0
    assert strict_unauth_cand == 0


def test_strict_sql_defensive_predicates_and_final_denial_instrumentation() -> None:
    sql_txt = StrictVectorRetriever._STRICT_SQL.text
    assert "AS MATERIALIZED" in sql_txt
    assert "COUNT(*) OVER () AS _authorized_candidate_count" in sql_txt
    assert "jsonb_array_length(c.effective_policy_ids)" in sql_txt
    assert "c.effective_policy_ids ? c.policy_id" in sql_txt
    assert "e.source_content_hash = c.content_sha256" in sql_txt
    assert "e.is_valid" in sql_txt
    assert "e.invalidated_at IS NULL" in sql_txt


def test_app_and_search_schema_never_expose_raw_embeddings_or_load_pgvector() -> None:
    from backend.app.main import app

    spec = app.openapi()
    assert "/api/v1/search" in spec["paths"]
    search_item_props = spec["components"]["schemas"]["SearchChunkResult"]["properties"]
    assert "embedding" not in search_item_props
    assert "pgvector" not in sys.modules
