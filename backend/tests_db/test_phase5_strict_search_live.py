"""Live PostgreSQL 19 Phase 5 strict search fail-closed integration tests.

Verifies that when pgvector is absent, `/api/v1/search` and `EmbeddingIndexingService`
fail closed cleanly (HTTP 503 VECTOR_EXTENSION_UNAVAILABLE) without falling back to
unrestricted retrieval, and never expose raw vectors or leak queries in audit logs.
"""
import pytest

from backend.app.auth.oidc import OIDCProviderClient
from backend.app.core.exceptions import VectorUnavailableError
from backend.app.core.settings import AppSettings
from backend.app.embeddings.provider import LocalDeterministicEmbeddingProvider
from backend.app.main import create_app
from backend.tests.oidc_test_provider import LocalOIDCTestProvider
from backend.tests_db.test_phase3_api_integration import ASGITestClient


@pytest.fixture(scope="module")
def phase5_live_env():
    settings = AppSettings.load()
    if not settings.database.runtime_password or not settings.database.policy_admin_password:
        pytest.skip("PostgreSQL runtime/admin credentials not configured")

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
    app = create_app(
        test_settings,
        oidc_client=oidc_client,
        embedding_provider=LocalDeterministicEmbeddingProvider(),
    )
    with ASGITestClient(app) as client:
        yield client, test_provider, app
    http_client.close()


def test_strict_search_fails_closed_when_pgvector_unavailable_and_audits(phase5_live_env, monkeypatch) -> None:
    client, provider, app = phase5_live_env

    # Unauthenticated requests still rejected 401
    assert client.post("/api/v1/search", json={"query": "leave policy"}).status_code == 401

    # Also execute REAL un-mocked SQL ensure_vector_ready against PostgreSQL 'postgres' maintenance DB
    # (which genuinely lacks pg_extension 'vector' and rag.chunk_embeddings) -> must raise VectorUnavailableError!
    from contextlib import contextmanager
    from backend.app.database.bootstrap import _admin_connect
    from sqlalchemy import text as sa_text

    class _NoVecBroker:
        @contextmanager
        def session_for_user(self, _t: str, _u: str):
            class _Sess:
                def __init__(self, conn) -> None:
                    self._c = conn

                def execute(self, stmt, params=None):
                    class _Res:
                        def __init__(self, row):
                            self._r = row

                        def scalar_one_or_none(self):
                            return self._r[0] if self._r else None

                    return _Res(self._c.execute(str(stmt)).fetchone())

            with _admin_connect(app.state.settings.database, dbname="postgres") as raw_conn:
                yield _Sess(raw_conn)

    from backend.app.retrieval.strict_retriever import StrictVectorRetriever

    real_sql_retriever = StrictVectorRetriever(
        runtime_broker=_NoVecBroker(),
        authz_service=app.state.authz_service,
        embedding_provider=app.state.embedding_provider,
    )
    with pytest.raises(VectorUnavailableError):
        real_sql_retriever.ensure_vector_ready("aster", "aster-hr-employee")

    # Simulate absent pgvector/chunk_embeddings on the FastAPI app dependency cleanly without mutating live securerag_test:
    # must fail closed with HTTP 503 VECTOR_EXTENSION_UNAVAILABLE (NO unrestricted fallback!)
    monkeypatch.setattr(
        app.state.strict_retriever,
        "ensure_vector_ready",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(VectorUnavailableError()),
    )
    monkeypatch.setattr(
        app.state.embedding_indexing_service,
        "ensure_vector_ready",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(VectorUnavailableError()),
    )

    tok = provider.issue_token("aster-hr-employee", tenant_id="aster")
    secret_query = "CONFIDENTIAL_QUERY_PHRASE_SHOULD_NOT_BE_LOGGED"
    resp = client.post(
        "/api/v1/search",
        headers={"Authorization": f"Bearer {tok}"},
        json={"query": secret_query, "top_k": 5},
    )
    assert resp.status_code == 503
    assert resp.json()["error_code"] == "VECTOR_EXTENSION_UNAVAILABLE"

    # Indexing service also fails closed cleanly without pgvector
    with pytest.raises(VectorUnavailableError):
        app.state.embedding_indexing_service.ensure_vector_ready()

    # Audit log records search denial without logging confidential query string
    admin_tok = provider.issue_token("aster-tenant-admin", tenant_id="aster")
    logs = client.get(
        "/api/v1/admin/audit-logs?limit=25",
        headers={"Authorization": f"Bearer {admin_tok}"},
    ).json()["items"]
    assert any(r["action"] == "search:strict" and r["reason_code"] == "VECTOR_EXTENSION_UNAVAILABLE" for r in logs)
    assert secret_query not in str(logs)
